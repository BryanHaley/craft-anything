//! Running one routine of a classic Mac program in an emulated Macintosh, through qvm (its MAME
//! machines): the 68k routines that our CPU emulator ([`crate::emulate`]) doesn't run. A real
//! machine is booted to its start-up screen (no disk), so the ROM's traps, low memory and the
//! hardware are there as a routine expects them; the routine is called with its arguments on the
//! stack and runs until it returns.
//!
//! Each run boots its own machine in Craft Anything's own qvm home (never the person's own VMs),
//! and stops and deletes it afterwards. A machine a run that ended without cleaning up left behind
//! (its process is gone) is removed by the next run.

use craft_anything_platform::process::Process;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// The engine id (Settings → Engines → qvm).
pub const ID: &str = "qvm";
/// Where a run's own things go in the machine's RAM: a return address that loops on itself, then
/// the routine's code when it comes from a resource file. Free at the start-up screen of a machine
/// with no disk (the application heap is empty then).
pub const SCRATCH: u32 = 0x0030_0000;
/// Where a loaded routine's code starts, and the most it may take.
pub const LOAD_AT: u32 = SCRATCH + 0x100;
pub const MAX_LOAD: usize = 0x6_0000;
/// The stack the routine runs on (it grows down from here).
pub const STACK_TOP: u32 = 0x0037_f000;
/// The most bytes one `qvm mem write` takes (its data is on the command line).
const WRITE_CHUNK: usize = 4096;
/// How long the machine may take to reach its start-up screen.
const BOOT_LIMIT: Duration = Duration::from_secs(120);
/// How long one qvm command may take, beyond what it waits for.
const COMMAND_LIMIT: Duration = Duration::from_secs(60);
/// Says when to stop (the tool call was cancelled).
pub type Cancel = Arc<dyn Fn() -> bool + Send + Sync>;
/// What a stopped run says.
pub const STOPPED: &str = "stopped";
/// The prefix of the machines runs make, then the process id and a count.
const VM_PREFIX: &str = "ca-emulate-";

/// How to run qvm and where its machines live.
#[derive(Debug, Clone)]
pub struct Qvm {
    /// The qvm program, or the folder of a qvm checkout (run as `python -m qvm` there).
    pub program: PathBuf,
    /// Craft Anything's own qvm home (`QVM_HOME`).
    pub home: PathBuf,
    /// MAME's ROM sets (`QVM_ROMPATH`), when known.
    pub rompath: Option<PathBuf>,
}

/// Which Macintosh to boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Machine {
    /// The SE/30 with this ROM image in its ROM slot (MAME `macse30c`): a ROM's own routines.
    Se30WithRom(PathBuf),
    /// The SE/30 with Apple's ROM from the ROM sets (MAME `macse30`): code from a System file, an
    /// INIT or an application, copied into RAM.
    Se30,
}

/// One call.
#[derive(Debug, Clone)]
pub struct MacCall {
    pub machine: Machine,
    /// Code to copy to [`LOAD_AT`] first (the routine's code resource), with the address its first
    /// byte has in the program, so `entry` moves with it.
    pub load: Option<(u64, Vec<u8>)>,
    /// The routine, at its address in the program.
    pub entry: u64,
    /// Pushed as longs, the last first (as C pushes them); the return address goes on top.
    pub args: Vec<u32>,
    /// Registers set first: d0-d7, a0-a7 (a6 is also `fp`, a7 `sp`), sr.
    pub registers: Vec<(String, u32)>,
    /// Memory set first, at the machine's addresses.
    pub memory: Vec<(u64, Vec<u8>)>,
    /// Memory read back after, at the machine's addresses.
    pub watch: Vec<(u64, usize)>,
    pub timeout: Duration,
}

/// What a call did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MacOutcome {
    pub returned: bool,
    /// Why it didn't return.
    pub stop: Option<String>,
    /// D0 after: what a routine returns.
    pub d0: u32,
    /// Every register after.
    pub registers: BTreeMap<String, u32>,
    pub watched: Vec<(u64, Vec<u8>)>,
    /// Where the routine ran in the machine (moved from its address in the program when loaded).
    pub ran_at: u64,
    pub machine: String,
}

/// The machine's name for a register as people write it (`a6` is `fp`, `a7` is `sp`, `sr` is `ps`).
pub fn register_name(name: &str) -> Option<&'static str> {
    const NAMES: [&str; 16] = ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "a0", "a1", "a2", "a3", "a4", "a5", "fp", "sp"];
    let n = name.trim().to_ascii_lowercase();
    match n.as_str() {
        "a6" => Some("fp"),
        "a7" => Some("sp"),
        "sr" | "ps" => Some("ps"),
        "pc" => Some("pc"),
        _ => NAMES.iter().find(|r| **r == n).copied(),
    }
}

/// The stack a call starts with: the return address on top, then the arguments, first one
/// nearest (the last pushed first), each a big-endian long.
pub fn stack_bytes(ret: u32, args: &[u32]) -> Vec<u8> {
    let mut out = ret.to_be_bytes().to_vec();
    for a in args {
        out.extend_from_slice(&a.to_be_bytes());
    }
    out
}

/// Where the routine runs in the machine: its own address for a ROM's routine, else moved with its
/// code to [`LOAD_AT`].
pub fn entry_in_machine(call: &MacCall) -> Result<u64, String> {
    match &call.load {
        None => Ok(call.entry),
        Some((base, code)) => {
            if code.len() > MAX_LOAD {
                return Err(format!("its code is {} bytes, more than the {} a run loads", code.len(), MAX_LOAD));
            }
            let off = call.entry.checked_sub(*base).filter(|o| (*o as usize) < code.len()).ok_or("the routine isn't in the code loaded for it")?;
            Ok(u64::from(LOAD_AT) + off)
        }
    }
}

/// The pid in a machine name a run made (`ca-emulate-<pid>-<n>`).
pub fn owner_pid(vm: &str) -> Option<u32> {
    vm.strip_prefix(VM_PREFIX)?.split('-').next()?.parse().ok()
}

/// A number qvm printed (`0x0000002a`, or a plain number).
fn hex_value(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => {
            let s = s.trim();
            s.strip_prefix("0x").map_or_else(|| s.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        }
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

/// The registers in `qvm regs --json`'s answer, by name.
pub fn parse_registers(answer: &Value) -> BTreeMap<String, u32> {
    answer["registers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| Some((r["name"].as_str()?.to_string(), u32::try_from(hex_value(&r["value"])? & 0xffff_ffff).ok()?)))
        .collect()
}

static COUNT: AtomicU32 = AtomicU32::new(0);

impl Qvm {
    /// One qvm command with `--json`: its `result`, or why it failed in qvm's words.
    fn call(&self, args: &[String], wait: Duration, cancel: &Cancel) -> Result<Value, String> {
        let mut p = if self.program.is_dir() { Process::new("python").arg("-m").arg("qvm").cwd(&self.program) } else { Process::new(&self.program) };
        p = p.arg("--json").env("QVM_HOME", &self.home).env("PYTHONUTF8", "1").env("PYTHONIOENCODING", "utf-8");
        if let Some(r) = &self.rompath {
            p = p.env("QVM_ROMPATH", r);
        }
        for a in args {
            p = p.arg(a);
        }
        if cancel() {
            return Err(STOPPED.into());
        }
        let c = cancel.clone();
        let out = p
            .timeout(wait + COMMAND_LIMIT)
            .cancel_when(move || c())
            .stdout_cap(8 << 20)
            .label("qvm")
            .remediation("Set Settings → Engines → qvm to the qvm program or its folder.")
            .run()
            .map_err(|e| e.message)?;
        let text = out.stdout_text();
        let answer: Value = serde_json::from_str(text.trim()).unwrap_or(Value::Null);
        if answer["ok"] == true {
            return Ok(answer["result"].clone());
        }
        let said = answer["error"].as_str().map(str::to_string).or_else(|| answer["error"]["message"].as_str().map(str::to_string));
        let why = said.unwrap_or_else(|| {
            let err = out.stderr_text();
            let line = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(text.trim());
            line.chars().take(300).collect()
        });
        Err(format!("qvm {} failed: {why}", args.first().map(String::as_str).unwrap_or_default()))
    }

    /// Stop and delete the machines runs left behind whose process has ended.
    fn clear_leftovers(&self, cancel: &Cancel) {
        let Ok(list) = self.call(&["vm".into(), "list".into()], Duration::ZERO, cancel) else { return };
        let names: Vec<String> = match &list {
            Value::Array(a) => a.iter().filter_map(|v| v["name"].as_str().or(v.as_str()).map(str::to_string)).collect(),
            other => other["vms"].as_array().into_iter().flatten().filter_map(|v| v["name"].as_str().map(str::to_string)).collect(),
        };
        for name in names {
            if owner_pid(&name).is_some_and(|pid| pid != std::process::id() && !craft_anything_platform::process::pid_alive(pid)) {
                self.remove(&name);
            }
        }
    }

    fn remove(&self, vm: &str) {
        let never: Cancel = Arc::new(|| false);
        let _ = self.call(&["vm".into(), "stop".into(), vm.into()], Duration::ZERO, &never);
        let _ = self.call(&["vm".into(), "delete".into(), vm.into(), "--force".into()], Duration::ZERO, &never);
    }

    /// Write `bytes` at `at` in a few commands (each one's data is on its command line).
    fn write(&self, vm: &str, at: u64, bytes: &[u8], cancel: &Cancel) -> Result<(), String> {
        for (i, chunk) in bytes.chunks(WRITE_CHUNK).enumerate() {
            let addr = at + (i * WRITE_CHUNK) as u64;
            let hex: String = chunk.iter().map(|b| format!("{b:02x}")).collect();
            self.call(&["mem".into(), "write".into(), vm.into(), format!("{addr:#x}"), hex], Duration::ZERO, cancel)?;
        }
        Ok(())
    }

    fn read(&self, vm: &str, at: u64, len: usize, cancel: &Cancel) -> Result<Vec<u8>, String> {
        let r = self.call(&["mem".into(), "read".into(), vm.into(), format!("{at:#x}"), "--length".into(), len.to_string()], Duration::ZERO, cancel)?;
        let hex = r["hex"].as_str().unwrap_or_default().replace([' ', '\n'], "");
        (0..hex.len() / 2)
            .map(|i| hex.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or_else(|| "qvm read back something that isn't hex".to_string()))
            .collect()
    }
}

/// Stops and deletes a run's machine however the run ends.
struct Booted<'a> {
    q: &'a Qvm,
    vm: String,
}

impl Drop for Booted<'_> {
    fn drop(&mut self) {
        self.q.remove(&self.vm);
    }
}

/// Boot the machine, call the routine, read back what it left, and delete the machine.
pub fn run(q: &Qvm, call: &MacCall, cancel: &Cancel) -> Result<MacOutcome, String> {
    let entry = entry_in_machine(call)?;
    std::fs::create_dir_all(&q.home).map_err(|e| format!("qvm's home {} couldn't be made: {e}", q.home.display()))?;
    q.clear_leftovers(cancel);
    let vm = format!("{VM_PREFIX}{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::SeqCst));
    let (machine, rom) = match &call.machine {
        Machine::Se30WithRom(rom) => ("macse30c", Some(rom.clone())),
        Machine::Se30 => ("macse30", None),
    };
    let mut create: Vec<String> =
        ["vm", "create", &vm, "--backend", "mame", "--arch", "m68k", "--machine", machine, "--memory", "8M", "--no-throttle", "--no-sound"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    if let Some(r) = &rom {
        create.extend(["--kernel".to_string(), r.display().to_string()]);
    }
    if let Some(r) = &q.rompath {
        create.extend(["--rompath".to_string(), r.display().to_string()]);
    }
    create.extend(["--description".to_string(), "Craft Anything: running one routine".to_string(), "--force".to_string()]);
    q.call(&create, Duration::ZERO, cancel)?;
    let booted = Booted { q, vm: vm.clone() };
    q.call(&["vm".into(), "start".into(), vm.clone()], Duration::ZERO, cancel)?;
    // The start-up screen (no disk: the ROM shows its disk icon and waits), drawn and still.
    q.call(
        &[
            "screen".into(),
            "wait".into(),
            vm.clone(),
            "--until".into(),
            "stable".into(),
            "--stable-secs".into(),
            "2".into(),
            "--timeout".into(),
            BOOT_LIMIT.as_secs().to_string(),
        ],
        BOOT_LIMIT,
        cancel,
    )?;
    q.call(&["pause".into(), vm.clone()], Duration::ZERO, cancel)?;
    // A return address that loops on itself, where the run stops.
    q.write(&vm, u64::from(SCRATCH), &[0x60, 0xfe], cancel)?;
    if let Some((_, code)) = &call.load {
        q.write(&vm, u64::from(LOAD_AT), code, cancel)?;
    }
    for (at, bytes) in &call.memory {
        q.write(&vm, *at, bytes, cancel)?;
    }
    let args: Vec<u32> = call.args.clone();
    let stack = stack_bytes(SCRATCH, &args);
    q.write(&vm, u64::from(STACK_TOP), &stack, cancel)?;
    let set = |name: &str, value: u64| q.call(&["reg".into(), "write".into(), vm.clone(), name.into(), format!("{value:#x}")], Duration::ZERO, cancel);
    for (name, value) in &call.registers {
        let reg = register_name(name).ok_or_else(|| format!("{name} isn't a 68k register (d0-d7, a0-a7, sr)"))?;
        set(reg, u64::from(*value))?;
    }
    // A ROM routine may return with `jmp (a6)`: a6 holds the return address too, unless it was set.
    if !call.registers.iter().any(|(n, _)| register_name(n) == Some("fp")) {
        set("fp", u64::from(SCRATCH))?;
    }
    set("sp", u64::from(STACK_TOP))?;
    set("pc", entry)?;
    let secs = call.timeout.as_secs_f64().ceil().max(1.0) as u64;
    let until = q.call(&["until".into(), vm.clone(), format!("{SCRATCH:#x}"), "--timeout".into(), secs.to_string()], Duration::from_secs(secs), cancel);
    let returned = matches!(&until, Ok(r) if r["reached"] == true);
    if !returned {
        // Stopped where it is, to say where that was.
        let _ = q.call(&["pause".into(), vm.clone()], Duration::ZERO, cancel);
    }
    let regs = parse_registers(&q.call(&["regs".into(), vm.clone()], Duration::ZERO, cancel)?);
    let stop = if returned {
        None
    } else {
        let at = regs.get("pc").map(|pc| format!(" it was at {pc:#x}")).unwrap_or_default();
        Some(match until {
            Err(e) => format!("{e};{at}"),
            Ok(_) => format!("still running after {secs} s;{at}"),
        })
    };
    let mut watched = Vec::new();
    for (at, len) in &call.watch {
        watched.push((*at, q.read(&vm, *at, (*len).min(4096), cancel)?));
    }
    drop(booted);
    Ok(MacOutcome { returned, stop, d0: regs.get("d0").copied().unwrap_or(0), registers: regs, watched, ran_at: entry, machine: machine.to_string() })
}

/// Whether a VM in `home` (its folder `home/vms/<name>`) was made at or after `since` and nothing
/// in it has changed for `idle`: a build's leftover, not one still in use.
pub fn made_since_and_idle(home: &Path, name: &str, since: std::time::SystemTime, idle: Duration, now: std::time::SystemTime) -> bool {
    let dir = home.join("vms").join(name);
    let Ok(meta) = std::fs::metadata(&dir) else { return false };
    let made = meta.created().or_else(|_| meta.modified()).ok();
    if made.is_none_or(|m| m < since) {
        return false;
    }
    let newest = std::fs::read_dir(&dir).into_iter().flatten().flatten().filter_map(|e| e.metadata().ok()?.modified().ok()).chain(meta.modified().ok()).max();
    newest.is_some_and(|t| now.duration_since(t).is_ok_and(|d| d >= idle))
}

/// Remove the stopped VMs in `q`'s home that a build left behind: `owned` says which names are
/// the build's (its own commands used them), and each must have been made at or after `since` and
/// been idle for `idle`. A running VM, or one older than the build, is never touched. Returns the
/// names removed.
pub fn remove_idle_stopped(q: &Qvm, owned: &dyn Fn(&str) -> bool, since: std::time::SystemTime, idle: Duration, cancel: &Cancel) -> Vec<String> {
    let Ok(list) = q.call(&["vm".into(), "list".into()], Duration::ZERO, cancel) else { return Vec::new() };
    let now = std::time::SystemTime::now();
    let stopped: Vec<String> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["state"].as_str() == Some("stopped"))
        .filter_map(|v| v["name"].as_str().map(str::to_string))
        .filter(|n| owned(n) && made_since_and_idle(&q.home, n, since, idle, now))
        .collect();
    let mut removed = Vec::new();
    for name in stopped {
        if cancel() {
            break;
        }
        if q.call(&["vm".into(), "delete".into(), name.clone(), "--force".into()], Duration::ZERO, cancel).is_ok() {
            removed.push(name);
        }
    }
    removed
}

/// Stop (`vm stop`) the machines still running in `q`'s home that a build left behind: `owned`
/// says which names are the build's, and each must have been made at or after `since` and had
/// nothing in its folder change for `idle` (no serial output, no command). The System 6 builder's
/// probes left 18 running at once, the emulator slowed, and a SysBench run hit its 30-minute limit.
/// Returns the names stopped.
pub fn stop_idle_running(q: &Qvm, owned: &dyn Fn(&str) -> bool, since: std::time::SystemTime, idle: Duration, cancel: &Cancel) -> Vec<String> {
    let Ok(list) = q.call(&["vm".into(), "list".into()], Duration::ZERO, cancel) else { return Vec::new() };
    let mut stopped = Vec::new();
    for name in idle_running(&list, &q.home, owned, since, idle, std::time::SystemTime::now()) {
        if cancel() {
            break;
        }
        if q.call(&["vm".into(), "stop".into(), name.clone()], Duration::ZERO, cancel).is_ok() {
            stopped.push(name);
        }
    }
    stopped
}

/// The running machines in a `vm list` answer that are the build's (`owned`), made since `since`
/// and idle for `idle` at `now` (see [`made_since_and_idle`]).
pub fn idle_running(
    list: &Value,
    home: &Path,
    owned: &dyn Fn(&str) -> bool,
    since: std::time::SystemTime,
    idle: Duration,
    now: std::time::SystemTime,
) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["state"].as_str().is_some_and(|s| s != "stopped"))
        .filter_map(|v| v["name"].as_str().map(str::to_string))
        .filter(|n| owned(n) && made_since_and_idle(home, n, since, idle, now))
        .collect()
}

/// Stop (`vm kill`) the machines in `q`'s home still running that started at or after `since`:
/// the ones a command stopped at its time limit left behind. qvm runs each machine under a
/// supervisor detached from the command, so stopping the command doesn't reach it, and the
/// System 6 builder's next boot found its disk held by one. Returns the names stopped.
pub fn kill_started_since(q: &Qvm, since: std::time::SystemTime, cancel: &Cancel) -> Vec<String> {
    let Ok(list) = q.call(&["vm".into(), "list".into()], Duration::ZERO, cancel) else { return Vec::new() };
    let running: Vec<String> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["state"].as_str() != Some("stopped"))
        .filter_map(|v| v["name"].as_str().map(str::to_string))
        .collect();
    let mut stopped = Vec::new();
    for name in running {
        let Ok(status) = q.call(&["vm".into(), "status".into(), name.clone()], Duration::ZERO, cancel) else { continue };
        let started_then = status["uptime_s"].as_f64().is_some_and(|u| started_since(u, since, std::time::SystemTime::now()));
        if started_then && q.call(&["vm".into(), "kill".into(), name.clone()], Duration::ZERO, cancel).is_ok() {
            stopped.push(name);
        }
    }
    stopped
}

/// Whether a machine up for `uptime_s` seconds at `now` started at or after `since` (with two
/// seconds' slack for the clocks the two sides read).
pub fn started_since(uptime_s: f64, since: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    if !uptime_s.is_finite() || uptime_s < 0.0 {
        return false;
    }
    now.checked_sub(Duration::from_secs_f64(uptime_s)).is_some_and(|started| started + Duration::from_secs(2) >= since)
}

/// The qvm homes a build's own commands named (`QVM_HOME=C:\…`, as `set` or an environment
/// prefix writes it), in the order first named.
pub fn homes_named(text: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for (at, _) in text.match_indices("QVM_HOME=") {
        let rest = text.get(at + "QVM_HOME=".len()..).unwrap_or_default();
        let value: String = rest.trim_start_matches(['"', '\'']).chars().take_while(|c| !matches!(c, '&' | '"' | '\'' | ' ' | '\n' | '\r' | ';')).collect();
        // The activity log keeps commands as JSON too, where each backslash is doubled.
        let value = value.replace("\\\\", "\\");
        let value = value.trim_end_matches(['\\', '/']);
        // Only absolute Windows or Unix paths: a variable (`$HOME/…`) can't be resolved here.
        let absolute = value.get(1..3) == Some(":\\") || value.get(1..3) == Some(":/") || value.starts_with('/');
        if absolute && !out.iter().any(|p| p.as_os_str() == value) {
            out.push(PathBuf::from(value));
        }
    }
    out
}

/// The ROM image to boot for a ROM's routine: the file it was opened from, or its bytes kept in
/// qvm's home by their hash.
pub fn rom_file(home: &Path, opened_from: &Path, bytes: &[u8], sha256: &str) -> Result<PathBuf, String> {
    if std::fs::read(opened_from).is_ok_and(|b| b == bytes) {
        return Ok(opened_from.to_path_buf());
    }
    let dir = home.join("roms");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("{}.rom", sha256.get(..16).unwrap_or(sha256)));
    if !path.is_file() {
        std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_are_named_as_the_machine_names_them() {
        assert_eq!(register_name("D0"), Some("d0"));
        assert_eq!(register_name("a6"), Some("fp"));
        assert_eq!(register_name("a7"), Some("sp"));
        assert_eq!(register_name("sp"), Some("sp"));
        assert_eq!(register_name("sr"), Some("ps"));
        assert_eq!(register_name("rax"), None);
        assert_eq!(register_name("d8"), None);
    }

    /// The return address on top, then the first argument: what `4(sp)` reads first.
    #[test]
    fn the_stack_holds_the_return_address_then_the_arguments_in_order() {
        assert_eq!(stack_bytes(0x30_0000, &[5, 37]), [0, 0x30, 0, 0, 0, 0, 0, 5, 0, 0, 0, 37]);
    }

    /// A ROM's routine runs where it is; a resource's moves with its code, and one outside it or
    /// too big to load is refused.
    #[test]
    fn a_loaded_routine_moves_with_its_code() {
        let call = |load: Option<(u64, Vec<u8>)>, entry| MacCall {
            machine: Machine::Se30,
            load,
            entry,
            args: vec![],
            registers: vec![],
            memory: vec![],
            watch: vec![],
            timeout: Duration::from_secs(1),
        };
        assert_eq!(entry_in_machine(&call(None, 0x4080_002a)), Ok(0x4080_002a));
        assert_eq!(entry_in_machine(&call(Some((0x2_7600, vec![0; 0x100])), 0x2_7660)), Ok(u64::from(LOAD_AT) + 0x60));
        assert!(entry_in_machine(&call(Some((0x2_7600, vec![0; 0x10])), 0x2_7660)).is_err());
        assert!(entry_in_machine(&call(Some((0x2_7600, vec![0; MAX_LOAD + 1])), 0x2_7600)).is_err());
    }

    #[test]
    fn qvm_answers_are_read() {
        let regs = parse_registers(
            &serde_json::json!({"registers": [{"name": "d0", "value": "0x0000002a"}, {"name": "pc", "value": "0x00300000"}, {"name": "x", "value": []}]}),
        );
        assert_eq!((regs.get("d0"), regs.get("pc"), regs.len()), (Some(&0x2a), Some(&0x30_0000), 2));
        assert_eq!(owner_pid("ca-emulate-4242-3"), Some(4242));
        assert_eq!(owner_pid("win11"), None);
        assert_eq!(owner_pid("ca-emulate-x-1"), None);
    }

    /// The homes a build's commands named, as cmd's `set` and a shell prefix write them; relative
    /// paths and variables can't be resolved, so they're left out.
    #[test]
    fn qvm_homes_named_in_commands_are_read() {
        let log = r#"cd /d D:\p && set QVM_HOME=D:\Projects\qemu-mcp\build\qvm-verify&& set QVM_ROMPATH=x&& python -m qvm vm create bp3
            QVM_HOME="/home/me/qvm" qvm vm list ; QVM_HOME=$HOME/q qvm ; QVM_HOME=rel\dir qvm
            set QVM_HOME=D:\Projects\qemu-mcp\build\qvm-verify\&& again"#;
        let homes = homes_named(log);
        assert_eq!(homes, vec![PathBuf::from(r"D:\Projects\qemu-mcp\build\qvm-verify"), PathBuf::from("/home/me/qvm")]);
        assert!(homes_named("no homes here").is_empty());
        // As the activity log's JSON keeps it: the same home, once.
        let json = r#"{"command":"set QVM_HOME=D:\\Projects\\q\\qvm-verify&& qvm"} set QVM_HOME=D:\Projects\q\qvm-verify&& qvm"#;
        assert_eq!(homes_named(json), vec![PathBuf::from(r"D:\Projects\q\qvm-verify")]);
    }

    /// Live (qvm and MAME's SE/30 ROMs, named by CA_QVM and CA_QVM_ROMS): a machine started after
    /// a time is stopped, one started before it is left running.
    #[test]
    #[ignore = "starts an emulator: run by hand with CA_QVM and CA_QVM_ROMS set"]
    fn live_machines_a_stopped_command_left_are_stopped() {
        let (Some(program), Some(roms)) = (std::env::var_os("CA_QVM"), std::env::var_os("CA_QVM_ROMS")) else { return };
        let home = tempfile::Builder::new().prefix("qvm-live").tempdir().unwrap();
        let q = Qvm { program: program.into(), home: home.path().to_path_buf(), rompath: Some(roms.into()) };
        let never: Cancel = Arc::new(|| false);
        let make = |name: &str| {
            q.call(
                &[
                    "vm".into(),
                    "create".into(),
                    name.into(),
                    "--backend".into(),
                    "mame".into(),
                    "--arch".into(),
                    "m68k".into(),
                    "--machine".into(),
                    "macse30".into(),
                    "--no-throttle".into(),
                    "--no-sound".into(),
                ],
                Duration::ZERO,
                &never,
            )
            .unwrap();
            q.call(&["vm".into(), "start".into(), name.into()], Duration::ZERO, &never).unwrap();
        };
        make("older");
        std::thread::sleep(Duration::from_secs(5));
        let began = std::time::SystemTime::now();
        make("newer");
        let stopped = kill_started_since(&q, began, &never);
        let older_up = q.call(&["vm".into(), "status".into(), "older".into()], Duration::ZERO, &never).unwrap()["running"] == true;
        q.remove("older");
        q.remove("newer");
        assert_eq!(stopped, vec!["newer".to_string()]);
        assert!(older_up, "the one already running stays");
    }

    /// A machine counts as started by a stopped command only when its uptime reaches back no
    /// further than the command's start; a nonsense uptime counts as not.
    #[test]
    fn a_machine_started_during_a_command_is_told_from_one_already_running() {
        let now = std::time::SystemTime::now();
        let began = now - Duration::from_secs(600);
        assert!(started_since(300.0, began, now), "up 5 min, the command ran 10");
        assert!(started_since(601.0, began, now), "within the slack");
        assert!(!started_since(3600.0, began, now), "up an hour: it was running before");
        assert!(!started_since(f64::NAN, began, now));
        assert!(!started_since(-1.0, began, now));
    }

    /// A VM made before the build, or touched within the idle time, is left alone.
    #[test]
    fn only_a_vm_made_since_the_build_and_idle_is_a_leftover() {
        let home = tempfile::tempdir().unwrap();
        let vm = home.path().join("vms").join("dp-vm");
        std::fs::create_dir_all(&vm).unwrap();
        std::fs::write(vm.join("serial.log"), b"x").unwrap();
        let now = std::time::SystemTime::now();
        let hour = Duration::from_secs(3600);
        let before = now - hour;
        assert!(made_since_and_idle(home.path(), "dp-vm", before, Duration::ZERO, now + Duration::from_secs(1)), "made since, idle long enough");
        assert!(!made_since_and_idle(home.path(), "dp-vm", before, hour, now), "touched just now");
        assert!(!made_since_and_idle(home.path(), "dp-vm", now + hour, Duration::ZERO, now + 2 * hour), "made before the build");
        assert!(!made_since_and_idle(home.path(), "gone", before, Duration::ZERO, now));
    }

    /// The System 6 builder's probes left 18 machines running at once, and a SysBench run slowed
    /// past its limit. A running machine is stopped when it's the build's, made since the build
    /// and quiet for the idle time; a stopped one, someone else's, or one still printing is not.
    #[test]
    fn only_the_builds_running_machines_left_quiet_are_stopped() {
        let home = tempfile::tempdir().unwrap();
        for name in ["quiet", "mine-stopped", "theirs"] {
            let vm = home.path().join("vms").join(name);
            std::fs::create_dir_all(&vm).unwrap();
            std::fs::write(vm.join("serial.log"), b"booted").unwrap();
        }
        let list = serde_json::json!([
            {"name": "quiet", "state": "running"},
            {"name": "mine-stopped", "state": "stopped"},
            {"name": "theirs", "state": "running"},
            {"name": "gone", "state": "running"},
        ]);
        let owned = |n: &str| n != "theirs";
        let now = std::time::SystemTime::now();
        let hour = Duration::from_secs(3600);
        let later = now + 2 * hour;
        assert_eq!(idle_running(&list, home.path(), &owned, now - hour, hour, later), ["quiet"]);
        assert!(idle_running(&list, home.path(), &owned, now - hour, hour, now).is_empty(), "printed just now");
        assert!(idle_running(&list, home.path(), &owned, later, hour, later + 2 * hour).is_empty(), "made before the build");
        assert!(idle_running(&serde_json::json!({"oops": 1}), home.path(), &owned, now - hour, hour, later).is_empty());
    }

    #[test]
    fn a_rom_opened_from_its_file_boots_that_file_and_bytes_alone_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let rom = d.path().join("se30.rom");
        std::fs::write(&rom, b"rom bytes").unwrap();
        assert_eq!(rom_file(d.path(), &rom, b"rom bytes", "abcdef0123456789ff").unwrap(), rom);
        let kept = rom_file(d.path(), &d.path().join("gone.rom"), b"other", "abcdef0123456789ff").unwrap();
        assert_eq!((kept.file_name().unwrap().to_str(), std::fs::read(&kept).unwrap()), (Some("abcdef0123456789.rom"), b"other".to_vec()));
    }
}

//! A safe adapter around the Frida command-line tools (`frida`, `frida-ps`, `frida-ls-devices`).
//!
//! This is **not** a native binding: every operation shells out to the Frida CLI through
//! [`craft_anything_platform::process`] with a deadline, closed stdin and capped output, so a hung
//! or chatty session can never lock Craft Anything up. The companion CLIs (`frida-ps`,
//! `frida-ls-devices`) are found next to the located `frida` binary.
//!
//! Remote-device authentication (token, certificate, origin) is accepted only to be forwarded to
//! the CLI as process arguments. It is never logged, returned, or placed in evidence.

use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Cancel, Output, Process, RunningProcess, StdinMode};
use serde::Serialize;
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ChildStdin;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// Default deadline for a quick Frida query (listing devices or processes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_IDLE: Duration = Duration::from_secs(30);
pub const MAX_LINES: usize = 200_000;
pub const MAX_LINE: usize = 64 * 1024;

/// How to reach a Frida device. The remote half carries secrets and is never serialized.
#[derive(Debug, Clone, Default)]
pub struct Selector {
    pub device_id: Option<String>,
    pub remote: Option<Remote>,
}

/// A remote frida-server. All fields except `address` are authentication material that must never
/// be returned to a caller or written to evidence.
#[derive(Debug, Clone)]
pub struct Remote {
    pub address: String,
    pub token: Option<String>,
    pub certificate: Option<String>,
    pub origin: Option<String>,
    pub keepalive_interval: Option<u32>,
}

impl Selector {
    /// True when the caller gave exactly one of `device_id` / `remote`.
    pub fn is_specified(&self) -> bool {
        self.device_id.is_some() ^ self.remote.is_some()
    }

    /// Build the device-selection CLI arguments. Returns an error if neither or both are set, or if
    /// a value fails validation.
    pub fn args(&self) -> Result<Vec<OsString>, ToolError> {
        match (&self.device_id, &self.remote) {
            (Some(id), None) => {
                validate_device_id(id)?;
                Ok(vec![OsStr::new("-D").into(), OsStr::new(id).into()])
            }
            (None, Some(r)) => {
                validate_address(&r.address)?;
                let mut v = vec![OsStr::new("-H").to_owned(), OsStr::new(&r.address).to_owned()];
                if let Some(t) = &r.token {
                    v.push(OsStr::new("--token").into());
                    v.push(OsStr::new(t).into());
                }
                if let Some(c) = &r.certificate {
                    v.push(OsStr::new("--certificate").into());
                    v.push(OsStr::new(c).into());
                }
                if let Some(o) = &r.origin {
                    v.push(OsStr::new("--origin").into());
                    v.push(OsStr::new(o).into());
                }
                if let Some(k) = r.keepalive_interval {
                    v.push(OsStr::new("--keepalive-interval").into());
                    v.push(OsString::from(k.to_string()));
                }
                Ok(v)
            }
            (None, None) => Err(ToolError::invalid("a device is required: pass device_id or remote")
                .with_remediation("List devices with frida_devices_find, then pass its device_id (e.g. \"usb\", \"local\") or a remote address.")),
            (Some(_), Some(_)) => Err(ToolError::invalid("pass only one of device_id or remote, not both")),
        }
    }
}

fn validate_device_id(id: &str) -> Result<(), ToolError> {
    let ok = !id.is_empty() && id.len() <= 256 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok { Ok(()) } else { Err(ToolError::invalid(format!("not a valid frida device id: {id:?}"))) }
}

fn validate_address(addr: &str) -> Result<(), ToolError> {
    // host[:port]; letters, digits, dots, dashes, colon for port and IPv6-in-brackets.
    let ok = !addr.is_empty() && addr.len() <= 256 && addr.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    if ok { Ok(()) } else { Err(ToolError::invalid(format!("not a valid remote address: {addr:?}"))) }
}

/// A configured handle to the Frida CLI.
#[derive(Clone)]
pub struct Frida {
    path: PathBuf,
    wall: Duration,
    idle: Option<Duration>,
    cancel: Option<Cancel>,
}

impl Frida {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Frida { path: path.into(), wall: DEFAULT_TIMEOUT, idle: Some(DEFAULT_IDLE), cancel: None }
    }

    pub fn timeout(mut self, d: Duration) -> Self {
        self.wall = d;
        self
    }

    pub fn idle_timeout(mut self, d: Duration) -> Self {
        self.idle = Some(d);
        self
    }

    pub fn cancel(mut self, c: Cancel) -> Self {
        self.cancel = Some(c);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A sibling CLI (`frida-ps`, `frida-ls-devices`) next to the located `frida`, keeping the same
    /// extension (e.g. `.exe`) as the main binary.
    pub fn sibling(&self, stem: &str) -> PathBuf {
        let ext = self.path.extension();
        let name = match ext {
            Some(e) => format!("{stem}.{}", e.to_string_lossy()),
            None => stem.to_string(),
        };
        match self.path.parent() {
            Some(dir) => dir.join(name),
            None => PathBuf::from(name),
        }
    }

    fn proc(&self, program: &Path, remediation: &str) -> Process {
        let mut p =
            Process::new(program).timeout(self.wall).stdout_cap(8 * 1024 * 1024).stderr_cap(512 * 1024).label("frida").remediation(remediation.to_string());
        if let Some(idle) = self.idle {
            p = p.idle_timeout(idle);
        }
        if let Some(c) = &self.cancel {
            p = p.cancel(c.clone());
        }
        p
    }

    /// `frida --version`.
    pub fn version(&self) -> Result<String, ToolError> {
        let out = self.proc(&self.path, INSTALL).arg("--version").run()?;
        Ok(out.stdout_text().lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default().to_string())
    }

    /// `frida-ls-devices`, parsed.
    pub fn list_devices(&self, selector: Option<&Selector>) -> Result<Vec<FridaDevice>, ToolError> {
        // frida-ls-devices has no -H flag, so a remote address can't be listed with it; report the
        // remote as a single device instead, the way frida-ps/frida take -H. The entry is made up
        // from the address: nothing is contacted here, so a typo still "finds" a device.
        if let Some(sel) = selector
            && let Some(r) = &sel.remote
        {
            validate_address(&r.address)?;
            return Ok(vec![FridaDevice {
                device_id: r.address.clone(),
                kind: "remote".into(),
                name: format!("Remote ({}) (not contacted; frida-ps -H checks it)", r.address),
            }]);
        }
        let prog = self.sibling("frida-ls-devices");
        let args: Vec<OsString> = Vec::new();
        // On Windows this tool crashes without a real console, then hangs instead of exiting.
        #[cfg(windows)]
        {
            if !prog.is_file() {
                return Err(ToolError::new(ErrorCode::EngineMissing, "frida-ls-devices isn't next to frida.").with_remediation(INSTALL));
            }
            let (text, code) = craft_anything_platform::capture::console_text(&prog, &args, self.wall, self.cancel.clone())?;
            if code != Some(0) {
                let last = text.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no output");
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("frida-ls-devices failed: {last}")));
            }
            Ok(parse_devices(&text))
        }
        #[cfg(not(windows))]
        {
            let out = self.proc(&prog, INSTALL).args(args).run()?;
            if !out.success && out.stdout.is_empty() {
                return Err(cli_failed("frida-ls-devices", &out));
            }
            Ok(parse_devices(&out.stdout_text()))
        }
    }

    /// `frida-ps` for the selected device, parsed.
    pub fn list_processes(&self, selector: &Selector) -> Result<Vec<FridaProcess>, ToolError> {
        let prog = self.sibling("frida-ps");
        let args = selector.args()?;
        // `-ai` lists installed applications with identifiers; it degrades to processes on devices
        // that don't support it. We ask for applications first; failing that, plain processes.
        let app_out = self
            .proc(&prog, INSTALL)
            .args({
                let mut a = args.clone();
                a.push(OsStr::new("-ai").into());
                a
            })
            .run()?;
        if app_out.success && !app_out.stdout.is_empty() {
            let apps = parse_processes(&app_out.stdout_text());
            if !apps.is_empty() {
                return Ok(apps);
            }
        }
        let out = self.proc(&prog, INSTALL).args(args).run()?;
        if !out.success && out.stdout.is_empty() {
            return Err(cli_failed("frida-ps", &out));
        }
        Ok(parse_processes(&out.stdout_text()))
    }

    /// Attach to `pid` (or spawn `program`), load `script_file`, and run for up to the configured
    /// wall deadline, capturing the script's console/`send` output line by line. Returns the raw
    /// [`Output`]; the caller turns captured lines into evidence. `-q` runs in quiet batch mode and
    /// closed stdin makes the REPL exit instead of waiting for input.
    pub fn run_script(&self, selector: &Selector, attach: &Attach, script_file: &Path) -> Result<Output, ToolError> {
        let mut args = selector.args()?;
        match attach {
            Attach::Pid(pid) => {
                args.push(OsStr::new("-p").into());
                args.push(OsString::from(pid.to_string()));
            }
            Attach::Spawn { program, argv } => {
                args.push(OsStr::new("-f").into());
                args.push(program.as_os_str().to_owned());
                for a in argv {
                    args.push(OsString::from(a));
                }
            }
        }
        args.push(OsStr::new("-l").into());
        args.push(script_file.as_os_str().to_owned());
        args.push(OsStr::new("-q").into());
        self.proc(&self.path, INSTALL).args(args).run()
    }
}

/// The helper a [`FridaHost`] runs: it holds one Frida session through Frida's own Python module.
const HOST_PY: &str = include_str!("frida_host.py");
/// How long a host may take to say it's ready (Python starting and importing frida).
const HOST_READY: Duration = Duration::from_secs(20);
/// A host lives at most this long; it also ends itself after 30 minutes without a request.
const HOST_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Longest line a host may answer with (a script's messages, handed out together).
const HOST_LINE: usize = 16 * 1024 * 1024;

impl Frida {
    /// The Python interpreters that may have Frida's module, best first: the one beside `frida`
    /// (a virtual environment's `bin/` or `Scripts\`, pipx's included), the install above a
    /// Windows `Scripts\` folder, the one `frida`'s `#!` line names, then `python3` and `python`.
    pub fn python_candidates(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let dir = self.path.parent().map(Path::to_path_buf).unwrap_or_default();
        for name in ["python.exe", "python3", "python"] {
            out.push(dir.join(name));
        }
        if let Some(up) = dir.parent() {
            out.push(up.join("python.exe"));
        }
        if let Some(interpreter) = shebang_interpreter(&self.path) {
            out.push(interpreter);
        }
        for name in ["python3", "python"] {
            out.extend(craft_anything_platform::which::which(name));
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|p| p.is_file() && seen.insert(p.clone()));
        out
    }

    /// Start a session host with the first of `pythons` that imports Frida's module.
    /// `module_dir` goes first on its module path (tests put a stand-in there).
    pub fn host(&self, pythons: &[PathBuf], module_dir: Option<&Path>) -> Result<FridaHost, ToolError> {
        let mut tried = Vec::new();
        for python in pythons {
            match FridaHost::start(python, module_dir, self.cancel.clone()) {
                Ok(host) => return Ok(host),
                Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
                Err(e) => tried.push(format!("{}: {}", python.display(), e.message)),
            }
        }
        let tried = if tried.is_empty() { " No Python was found.".to_string() } else { format!(" Tried: {}", tried.join("; ")) };
        Err(ToolError::new(ErrorCode::EngineMissing, "No Python with Frida's module was found for a lasting session.").with_remediation(format!(
            "Lasting sessions use the Python that frida-tools was installed into: install frida-tools with that Python (`python -m pip install frida-tools`), or use frida_instrument_run, which needs only the frida command.{tried}"
        )))
    }
}

/// The program a script's `#!` line runs, unless it's `env` (then PATH decides, as below).
fn shebang_interpreter(script: &Path) -> Option<PathBuf> {
    let mut head = vec![0u8; 512];
    let n = std::io::Read::read(&mut std::fs::File::open(script).ok()?, &mut head).ok()?;
    let head = head.get(..n)?;
    let line = head.split(|c| *c == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let first = line.strip_prefix("#!")?.split_whitespace().next()?.to_string();
    (!first.ends_with("/env")).then(|| PathBuf::from(first))
}

/// One lasting Frida session, held by a helper process ([`HOST_PY`]) that answers one request per
/// line. Dropping it ends the helper: its stdin closes, so it detaches and exits, and one that
/// doesn't is stopped.
pub struct FridaHost {
    process: RunningProcess,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next: u64,
    dir: PathBuf,
    /// The Frida version the helper imported.
    pub frida_version: Option<String>,
}

impl FridaHost {
    fn start(python: &Path, module_dir: Option<&Path>, cancel: Option<Cancel>) -> Result<FridaHost, ToolError> {
        let dir = private_dir()?;
        let script = dir.join("frida_host.py");
        let started = (|| {
            craft_anything_platform::fs::write_atomic(&script, HOST_PY.as_bytes())?;
            let (tx, lines) = channel();
            let mut p = Process::new(python)
                .arg("-X")
                .arg("utf8")
                .arg("-E")
                .arg(&script)
                .stdin(StdinMode::Piped)
                .timeout(HOST_LIFETIME)
                .stdout_cap(HOST_LINE)
                .on_stdout_line(move |l| {
                    let _ = tx.send(l.to_string());
                })
                .label("Frida's session host")
                .remediation(INSTALL);
            if let Some(m) = module_dir {
                p = p.arg("--path").arg(m);
            }
            if let Some(c) = cancel {
                p = p.cancel(c);
            }
            let mut process = p.spawn()?;
            let stdin = process.take_stdin();
            let mut host = FridaHost { process, stdin, lines, next: 1, dir: dir.clone(), frida_version: None };
            let ready = host.read_answer(0, Instant::now() + HOST_READY)?;
            host.frida_version = ready.get("frida").and_then(Value::as_str).map(str::to_string);
            Ok(host)
        })();
        if started.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        started
    }

    /// Send one request (`op` and its fields) and wait up to `limit` for its answer.
    pub fn request(&mut self, op: &str, mut fields: Value, limit: Duration) -> Result<Value, ToolError> {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        if let Some(o) = fields.as_object_mut() {
            o.insert("id".into(), Value::from(id));
            o.insert("op".into(), Value::from(op));
        }
        let mut line = fields.to_string();
        line.push('\n');
        let stdin = self.stdin.as_mut().ok_or_else(ended)?;
        stdin.write_all(line.as_bytes()).and_then(|()| stdin.flush()).map_err(|_| ended())?;
        self.read_answer(id, Instant::now() + limit)
    }

    fn read_answer(&mut self, id: u64, deadline: Instant) -> Result<Value, ToolError> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ToolError::new(ErrorCode::TimedOut, "Frida's session host didn't answer in time.")
                    .with_remediation("The target may be busy or stopped in a debugger. End the session and begin a new one."));
            }
            match self.lines.recv_timeout(left.min(Duration::from_millis(200))) {
                Ok(line) => {
                    let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
                    if v.get("id").and_then(Value::as_u64) != Some(id) {
                        continue;
                    }
                    if v.get("ok").and_then(Value::as_bool) == Some(true) {
                        return Ok(v);
                    }
                    let error = v.get("error").and_then(Value::as_str).unwrap_or("it gave no reason").to_string();
                    let missing = v.get("missing_module").and_then(Value::as_bool) == Some(true);
                    let code = if missing { ErrorCode::EngineMissing } else { ErrorCode::ProgramFailed };
                    return Err(ToolError::new(code, format!("Frida: {error}")));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if self.process.is_finished() {
                        return Err(ended());
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return Err(ended()),
            }
        }
    }

    /// Whether the helper is still running.
    pub fn alive(&mut self) -> bool {
        !self.process.is_finished()
    }
}

impl Drop for FridaHost {
    fn drop(&mut self) {
        // Closing stdin tells the helper to detach and exit; one that doesn't is stopped.
        self.stdin = None;
        if self.process.wait_timeout(Duration::from_secs(3)).is_none() {
            self.process.kill_and_wait(Duration::from_secs(3));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ended() -> ToolError {
    ToolError::new(ErrorCode::ProgramFailed, "Frida's session host has ended.").with_remediation("Begin a new session with frida_session_begin.")
}

/// A new folder of our own for the helper script: Python puts a script's folder first on its
/// module path, so a shared folder could hand it someone else's `frida.py`.
fn private_dir() -> Result<PathBuf, ToolError> {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..16 {
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("craft-anything-frida-{}-{n}-{nanos}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(ToolError::io(dir.display(), e)),
        }
    }
    Err(ToolError::internal("couldn't make a folder for Frida's session host"))
}

/// How a script run attaches to its target.
#[derive(Debug, Clone)]
pub enum Attach {
    Pid(u32),
    Spawn { program: PathBuf, argv: Vec<String> },
}

const INSTALL: &str = "Install Frida (for example `pipx install frida-tools`), or set its path in Settings → Engines.";

fn cli_failed(what: &str, out: &Output) -> ToolError {
    let tail = {
        let s = out.stderr_end_text();
        let n = s.chars().count();
        s.chars().skip(n.saturating_sub(1500)).collect::<String>()
    };
    let msg = tail.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output").trim().to_string();
    ToolError::new(ErrorCode::ProgramFailed, format!("{what} failed: {msg}"))
        .with_remediation(format!(
            "Check the device is reachable and frida-server is running on it. What Frida printed last:\n{}",
            craft_anything_platform::process::output_excerpt(&tail)
        ))
        .with_details(serde_json::json!({"exit_code": out.code, "stderr_tail": tail}))
}

/// A device from `frida-ls-devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FridaDevice {
    pub device_id: String,
    pub kind: String,
    pub name: String,
}

/// Parse the `frida-ls-devices` table (`Id  Type  Name`, with a `----` separator row).
pub fn parse_devices(text: &str) -> Vec<FridaDevice> {
    let mut out = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let line = crate::capped_line(line, MAX_LINE);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("----") {
            continue;
        }
        // Columns are at least two spaces apart; a name has single spaces in it. A later column
        // (newer versions add the device's OS) isn't part of the name.
        let mut it = trimmed.split("  ").map(str::trim).filter(|c| !c.is_empty());
        let Some(first) = it.next() else { continue };
        let Some(second) = it.next() else { continue };
        if first.eq_ignore_ascii_case("id") && second.eq_ignore_ascii_case("type") {
            continue; // header
        }
        let name = it.next().unwrap_or_default().to_string();
        out.push(FridaDevice { device_id: first.to_string(), kind: second.to_string(), name });
    }
    out
}

/// A process from `frida-ps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FridaProcess {
    pub pid: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// Parse `frida-ps` output. Columns are `PID  Name` or `PID  Name  Identifier`; the header and a
/// separator row are skipped.
pub fn parse_processes(text: &str) -> Vec<FridaProcess> {
    let mut out = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let line = crate::capped_line(line, MAX_LINE);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("----") {
            continue;
        }
        let mut it = trimmed.split_whitespace();
        let Some(first) = it.next() else { continue };
        let Ok(pid) = first.parse::<u32>() else { continue }; // skips the "PID Name" header too
        let rest: Vec<&str> = it.collect();
        // When an identifier column exists it's the last whitespace-free token containing a dot.
        let (name, identifier) = match rest.split_last() {
            Some((last, head)) if !head.is_empty() && last.contains('.') && !last.contains(' ') => (head.join(" "), Some(last.to_string())),
            _ => (rest.join(" "), None),
        };
        out.push(FridaProcess { pid, name, identifier });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1095 follow-up: a device name with a multibyte character at the boundary is cut, not kept
    /// whole.
    #[test]
    fn a_multibyte_character_at_the_cap_does_not_keep_the_whole_device_name() {
        let prefix = "usb  usb  ";
        let mut line = format!("{prefix}{}", "n".repeat(MAX_LINE - prefix.len() - 1));
        line.push('é');
        line.push_str(&"x".repeat(64));
        let d = parse_devices(&format!("{line}\n"));
        assert_eq!(d.len(), 1);
        assert!(d[0].name.len() < MAX_LINE, "the line cap is kept: {}", d[0].name.len());
    }

    #[test]
    fn selector_requires_exactly_one() {
        assert!(Selector::default().args().is_err());
        let both = Selector {
            device_id: Some("usb".into()),
            remote: Some(Remote { address: "127.0.0.1:27042".into(), token: None, certificate: None, origin: None, keepalive_interval: None }),
        };
        assert!(both.args().is_err());
        let one = Selector { device_id: Some("usb".into()), remote: None };
        assert_eq!(one.args().unwrap(), vec![OsString::from("-D"), OsString::from("usb")]);
    }

    #[test]
    fn remote_auth_is_forwarded_as_args() {
        let sel = Selector {
            device_id: None,
            remote: Some(Remote {
                address: "10.0.0.5:27042".into(),
                token: Some("secret".into()),
                certificate: Some("/tmp/c.pem".into()),
                origin: None,
                keepalive_interval: Some(15),
            }),
        };
        let args = sel.args().unwrap();
        assert!(args.contains(&OsString::from("-H")));
        assert!(args.contains(&OsString::from("--token")));
        assert!(args.contains(&OsString::from("--keepalive-interval")));
        // The Remote type is not Serialize, so auth cannot leak into evidence via serde_json.
    }

    #[test]
    fn sibling_keeps_extension() {
        assert_eq!(Frida::new("/opt/frida/bin/frida").sibling("frida-ps"), PathBuf::from("/opt/frida/bin/frida-ps"));
        assert_eq!(Frida::new("C:/frida/frida.exe").sibling("frida-ps"), PathBuf::from("C:/frida/frida-ps.exe"));
    }

    #[test]
    fn parses_devices_and_processes() {
        let devs =
            "Id              Type    Name\n--------------  ------  ------------\nlocal           local   Local System\nusb             usb     Pixel 5\n";
        let d = parse_devices(devs);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].device_id, "local");
        assert_eq!(d[1].name, "Pixel 5");

        let with_os = "Id     Type   Name          OS\n-----  -----  ------------  ----------\nlocal  local  Local System  Windows 11\n";
        assert_eq!(parse_devices(with_os)[0].name, "Local System");

        let ps = " PID  Name            Identifier\n----  --------------  ----------------\n1234  Example         com.example.app\n 56  init\n";
        let p = parse_processes(ps);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].pid, 1234);
        assert_eq!(p[0].identifier.as_deref(), Some("com.example.app"));
        assert_eq!(p[1].pid, 56);
        assert_eq!(p[1].name, "init");
        assert!(p[1].identifier.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_device_without_applications_lists_its_processes() {
        // A stand-in for frida-ps that, like Windows, has processes but no applications.
        let dir = tempfile::tempdir().unwrap();
        let frida = {
            use std::os::unix::fs::PermissionsExt;
            let ps = dir.path().join("frida-ps");
            std::fs::write(&ps, "#!/bin/sh\ncase \"$*\" in *-a*) exit 0;; esac\nprintf '  PID  Name\\n----  ---------\\n   12  notes.exe\\n'\n").unwrap();
            std::fs::set_permissions(&ps, std::fs::Permissions::from_mode(0o755)).unwrap();
            dir.path().join("frida")
        };
        let selector = Selector { device_id: Some("local".into()), remote: None };
        let processes = Frida::new(frida).list_processes(&selector).unwrap();
        assert_eq!(processes.len(), 1, "{processes:?}");
        assert_eq!(processes[0].pid, 12);
    }

    #[test]
    fn a_remote_selector_lists_one_uncontacted_device() {
        // The remote branch answers from the address alone: a path that cannot run proves no
        // program is started.
        let frida = Frida::new("/nonexistent/definitely/not/frida");
        let selector = Selector {
            device_id: None,
            remote: Some(Remote { address: "10.0.0.5:27042".into(), token: None, certificate: None, origin: None, keepalive_interval: None }),
        };
        let devices = frida.list_devices(Some(&selector)).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].kind, "remote");
        assert_eq!(devices[0].device_id, "10.0.0.5:27042");
        assert!(devices[0].name.contains("not contacted"));
    }

    #[test]
    fn an_invalid_remote_address_is_refused() {
        let frida = Frida::new("/nonexistent/definitely/not/frida");
        let selector = Selector {
            device_id: None,
            remote: Some(Remote { address: "not an address!".into(), token: None, certificate: None, origin: None, keepalive_interval: None }),
        };
        let err = frida.list_devices(Some(&selector)).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadInput);
    }

    /// A Python that runs, for the session host's tests; none (the test says so and passes) on a
    /// machine without one. The Microsoft Store's `python3` alias is skipped: it doesn't run.
    fn test_python() -> Option<PathBuf> {
        ["python3", "python"]
            .into_iter()
            .flat_map(craft_anything_platform::which::which_all)
            .find(|p| Process::new(p).arg("-c").arg("pass").timeout(Duration::from_secs(20)).run().is_ok_and(|o| o.success))
    }

    /// A folder with the stand-in `frida` module, and its record of what it was asked.
    fn stand_in() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("frida.py"), include_str!("frida_stand_in.py")).unwrap();
        let log = dir.path().join("events.log");
        (dir, log)
    }

    /// R3.3: a session stays attached between calls. One host spawns a program paused, loads a
    /// script whose output is kept, calls one of its exports with given arguments, resumes the
    /// program, unloads the script and detaches, each as its own request.
    #[test]
    fn a_session_host_keeps_one_session_across_requests() {
        let Some(python) = test_python() else {
            eprintln!("no Python here: the session host isn't tested");
            return;
        };
        let (dir, log) = stand_in();
        let mut host = Frida::new("/nonexistent/frida").host(&[python], Some(dir.path())).unwrap();
        assert_eq!(host.frida_version.as_deref(), Some("0.0-stand-in"));
        let t = Duration::from_secs(20);
        let begun =
            host.request("begin", serde_json::json!({"mode": "spawn", "program": "C:/Games/game.exe", "argv": ["-w"], "device_id": "local"}), t).unwrap();
        assert_eq!((begun["pid"].as_u64(), begun["state"].as_str()), (Some(4242), Some("paused")));
        let source = "console.log(\"hello\"); send(7); rpc.exports = { add(a, b) { return a + b; } };";
        let loaded = host.request("load", serde_json::json!({"source": source}), t).unwrap();
        let script = loaded["script_id"].as_str().unwrap().to_string();
        let got = host.request("messages", serde_json::json!({"wait_ms": 0}), t).unwrap();
        let kinds: Vec<&str> = got["messages"].as_array().unwrap().iter().filter_map(|m| m["kind"].as_str()).collect();
        assert_eq!(kinds, ["log", "send"], "{got}");
        assert_eq!(got["messages"][1]["payload"], 7);
        let called = host.request("call", serde_json::json!({"script_id": script, "export": "add", "args": [2, 3]}), t).unwrap();
        assert_eq!(called["result"], 5, "the export ran with the arguments given");
        let missing = host.request("call", serde_json::json!({"script_id": "s99", "export": "add", "args": []}), t).unwrap_err();
        assert!(missing.message.contains("no script s99"), "{}", missing.message);
        assert!(host.alive(), "a refused request doesn't end the session");
        host.request("resume", serde_json::json!({}), t).unwrap();
        host.request("unload", serde_json::json!({"script_id": script}), t).unwrap();
        let ended = host.request("end", serde_json::json!({}), t).unwrap();
        assert_eq!(ended["target_stopped"], false, "a resumed program is left running");
        drop(host);
        let events = std::fs::read_to_string(&log).unwrap();
        assert_eq!(events.lines().collect::<Vec<_>>(), ["spawn C:/Games/game.exe -w", "attach 4242 on local", "load", "resume 4242", "unload", "detach"]);
    }

    /// A program spawned paused and never resumed never ran; left alone it would wait for good.
    /// When its session's owner goes away without ending it, the host stops it.
    #[test]
    fn a_spawned_program_never_resumed_is_stopped_when_its_session_goes() {
        let Some(python) = test_python() else { return };
        let (dir, log) = stand_in();
        let mut host = Frida::new("/nonexistent/frida").host(&[python], Some(dir.path())).unwrap();
        host.request("begin", serde_json::json!({"mode": "spawn", "program": "C:/Games/game.exe"}), Duration::from_secs(20)).unwrap();
        drop(host);
        let events = std::fs::read_to_string(&log).unwrap();
        assert!(events.lines().any(|l| l == "kill 4242"), "{events}");
    }

    /// A Python without Frida's module is named, with what to install; a remote device's
    /// options reach Frida through the pipe, never the command line.
    #[test]
    fn a_python_without_frida_says_what_to_install() {
        let Some(python) = test_python() else { return };
        let probe = Process::new(&python).arg("-E").arg("-c").arg("import frida").timeout(Duration::from_secs(20)).run();
        if probe.is_ok_and(|o| o.success) {
            eprintln!("this Python has Frida's module: the missing case isn't tested");
            return;
        }
        let empty = tempfile::tempdir().unwrap();
        let err = Frida::new("/nonexistent/frida").host(&[python], Some(empty.path())).err().unwrap();
        assert_eq!(err.code, ErrorCode::EngineMissing);
        assert!(err.remediation.as_deref().unwrap_or("").contains("pip install frida-tools"), "{err:?}");
        let (dir, log) = stand_in();
        let python = test_python().unwrap();
        let mut host = Frida::new("/nonexistent/frida").host(&[python], Some(dir.path())).unwrap();
        let remote = serde_json::json!({"address": "10.0.0.5:27042", "token": "sk-test"});
        host.request("begin", serde_json::json!({"mode": "attach", "pid": 77, "remote": remote}), Duration::from_secs(20)).unwrap();
        drop(host);
        let events = std::fs::read_to_string(&log).unwrap();
        assert!(events.contains("remote 10.0.0.5:27042 with token") && events.contains("attach 77 on 10.0.0.5:27042"), "{events}");
    }

    #[test]
    fn missing_frida_is_provider_unavailable() {
        let frida = Frida::new("/nonexistent/definitely/not/frida");
        let err = frida.list_devices(None).unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineMissing);
    }
}

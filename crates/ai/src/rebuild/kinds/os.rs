//! Operating systems and firmware: a kernel that QEMU boots (RISC-V's `virt` machine for now),
//! rebuilt as a bare-metal Rust kernel and judged by booting both and comparing their console
//! sessions: the same commands typed into the original and the rebuild, the same output back.
//!
//! The rebuild lives in two cargo projects: `app/kernel/` (no_std, built for the target) and
//! `app/host/` (an ordinary program on this computer that runs High accuracy mode's
//! `--interfaces` and `--routine-tests` against the kernel's pure modules).

use super::*;
use craft_anything_engine::workspace::Claim;
use craft_anything_platform::process::{Process, StdinMode};
use craft_anything_platform::sync::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::sync::Arc;

/// The stack a kernel is rebuilt with.
/// The builder's own boot of its kernel (`rebuild_kernel_boot`).
pub const KERNEL_BOOT_TOOL: &str = "rebuild_kernel_boot";
pub const KERNEL_STACK: &str = "Rust (bare-metal kernel)";
/// Any other operating system's stack: Rust with no standard library, for whatever machine the
/// original runs on (a 68k Mac's ROM and System, say), with nothing RISC-V or QEMU about it.
pub const BARE_METAL_STACK: &str = "Rust (bare-metal)";
/// The kernel crate's folder in app/.
pub const KERNEL_DIR: &str = "kernel";
/// The host program's folder in app/ (High accuracy mode's tests).
pub const HOST_DIR: &str = "host";
/// RISC-V's target triple, for the kernel's build output.
pub const RISCV_TARGET: &str = "riscv64gc-unknown-none-elf";
/// Commands typed into both shells, unless capture/os/commands.txt lists others (one a line).
pub const DEFAULT_COMMANDS: &[&str] = &[
    "ls",
    "echo hello from the shell",
    "cat README",
    "wc README",
    "grep Unix README",
    "mkdir d",
    "echo hi > d/f",
    "cat d/f",
    "ls d",
    "rm d/f",
    "ls d",
    "forktest",
];
/// Where the person may list the commands, and where the original's session is kept.
pub const SESSION_DIR: &str = "os";
/// How long the boot may take before the first command.
const BOOT_LIMIT: Duration = Duration::from_secs(60);
/// Output stops for this long: the command is taken to be done.
const QUIET: Duration = Duration::from_millis(900);
/// The most one command may take.
const COMMAND_LIMIT: Duration = Duration::from_secs(60);
/// The most one of the disk's own test programs may take (xv6's usertests runs for minutes).
const TEST_LIMIT: Duration = Duration::from_secs(20 * 60);
/// The most test programs from the disk that are run.
const MAX_TESTS: usize = 4;
/// Where the original's run of its own test programs is kept.
const ORIGINAL_TESTS: &str = "original-tests.json";

/// The test programs on the original's own disk, from its session's `ls`: files whose names say
/// test or stress (`usertests`, `stressfs`, `logstress`), not already among `commands`. The xv6
/// rebuild passed every typed command while truncation, inode reuse, sbrk failure and a full
/// descriptor table were all wrong; the disk's own tests exercise exactly those.
pub fn test_programs(original: &Transcript, commands: &[String]) -> Vec<String> {
    let Some((_, listing)) = original.commands.iter().find(|(c, _)| c.trim() == "ls") else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    for line in listing {
        let mut words = line.split_whitespace();
        let (Some(name), Some(kind)) = (words.next(), words.next()) else { continue };
        let lower = name.to_ascii_lowercase();
        let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if kind == "2"
            && plain
            && (lower.contains("test") || lower.contains("stress"))
            && !commands.iter().any(|c| c.trim() == name)
            && !out.iter().any(|o| o == name)
        {
            out.push(name.to_string());
        }
        if out.len() >= MAX_TESTS {
            break;
        }
    }
    out
}

/// The lines of a test program's output that state a result (OK, passed, failed, an error or a
/// panic), in order: what two runs of the same tests must agree on, when the rest (pids, timings)
/// may differ between runs.
pub fn verdicts(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| {
            let w = l.to_ascii_lowercase();
            ["ok", "pass", "passed", "fail", "failed", "error", "panic"].iter().any(|k| w.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == *k))
        })
        .map(|l| l.trim().to_string())
        .collect()
}

pub struct OsKind;

impl OsKind {
    pub const ID: &'static str = "os";
}

/// What QEMU boots: a kernel (an ELF that loads no interpreter) and, beside it, a disk image.
#[derive(Debug, Clone, PartialEq)]
pub struct Boot {
    pub kernel: PathBuf,
    pub disk: Option<PathBuf>,
}

/// Whether `path` is a RISC-V kernel: a 64-bit RISC-V ELF executable with no interpreter.
pub fn is_kernel(path: &Path) -> bool {
    use std::io::Read as _;
    let mut head = Vec::new();
    if std::fs::File::open(path).and_then(|f| f.take(64 * 1024).read_to_end(&mut head)).is_err() {
        return false;
    }
    let u16_at = |o: usize| head.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| head.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let u64_at = |o: usize| head.get(o..o + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
    // ELF, 64-bit, little-endian, executable, RISC-V.
    if head.get(..4) != Some(b"\x7fELF") || head.get(4) != Some(&2) || head.get(5) != Some(&1) || u16_at(16) != Some(2) || u16_at(18) != Some(243) {
        return false;
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(32), u16_at(54), u16_at(56)) else { return false };
    // No PT_INTERP among the program headers.
    !(0..usize::from(phnum))
        .any(|i| usize::try_from(phoff).ok().and_then(|o| o.checked_add(i.checked_mul(usize::from(phentsize))?)).and_then(u32_at) == Some(3))
}

/// The original's kernel and disk: the target itself when it's a kernel (with an image beside it),
/// or the kernel and the image in the target folder.
pub fn original_boot(target: &TargetRef) -> Option<Boot> {
    let TargetRef::Local { path } = target else { return None };
    let (dir, kernel) = if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(path).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        files.sort();
        (path.clone(), files.into_iter().find(|p| is_kernel(p))?)
    } else if is_kernel(path) {
        (path.parent()?.to_path_buf(), path.clone())
    } else {
        return None;
    };
    let mut images: Vec<PathBuf> =
        std::fs::read_dir(&dir).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("img"))).collect();
    images.sort();
    Some(Boot { kernel, disk: images.into_iter().next() })
}

/// The copy of the original's disk every boot starts from, in capture/os/, and its record.
const KEPT_DISK: &str = "original-disk.img";
const KEPT_DISK_RECORD: &str = "original-disk.json";

/// What the kept disk was when it was kept (versioned, as everything we persist).
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct KeptDisk {
    version: u32,
    sha256: String,
    /// The original's own disk at that moment, to notice when something writes to it later.
    source_sha256: String,
}

/// The SHA-256 of a file, read in pieces.
fn sha256_of(path: &Path) -> Option<String> {
    use sha2::Digest as _;
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n)?);
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The disk every boot copies, kept in capture/os/ the first time one is needed. QEMU writes to
/// the disk it boots, and the xv6 builder's own probe scripts booted the original's disk itself,
/// so its `mkdir d` stayed on it and every later boot of the rebuild started from a disk the
/// original's recorded session never saw. A kept copy that no longer matches its record, or a
/// first keeping, takes the original's session again from the same disk, so both sides of the
/// comparison always start from one disk.
fn kept_disk(ws: &Workspace, original: &Path, say: &mut dyn FnMut(&str)) -> Result<PathBuf, String> {
    let dir = ws.capture_dir().join(SESSION_DIR);
    let (img, rec) = (dir.join(KEPT_DISK), dir.join(KEPT_DISK_RECORD));
    let source = sha256_of(original).ok_or_else(|| format!("the original's disk ({}) couldn't be read.", original.display()))?;
    let record = std::fs::read(&rec).ok().and_then(|b| serde_json::from_slice::<KeptDisk>(&b).ok());
    if let Some(r) = &record
        && sha256_of(&img).as_deref() == Some(r.sha256.as_str())
    {
        if r.source_sha256 != source {
            say("The original's own disk has changed since Craft Anything kept a copy (something booted or wrote to it); boots use the kept copy.");
        }
        return Ok(img);
    }
    if record.is_some() {
        say("The kept copy of the original's disk was changed, so it's taken again from the original's disk, with the original's session.");
    } else {
        say("Keeping a copy of the original's disk, so every boot starts from the same one…");
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("capture/os/ couldn't be made: {e}"))?;
    std::fs::copy(original, &img).map_err(|e| format!("the original's disk couldn't be copied: {e}"))?;
    let kept = KeptDisk { version: 1, sha256: source.clone(), source_sha256: source };
    let json = serde_json::to_vec_pretty(&kept).map_err(|e| e.to_string())?;
    craft_anything_engine::project::write_atomic(&rec, &json).map_err(|e| e.message)?;
    // Recorded from another disk: taken again from this one.
    for old in ["original-session.json", ORIGINAL_TESTS] {
        let _ = std::fs::remove_file(dir.join(old));
    }
    Ok(img)
}

/// The rebuild's kernel: app/kernel's package, built for RISC-V (release first, then debug).
pub fn rebuild_kernel(app: &Path) -> Option<PathBuf> {
    let crate_dir = app.join(KERNEL_DIR);
    let manifest: toml::Table = std::fs::read_to_string(crate_dir.join("Cargo.toml")).ok()?.parse().ok()?;
    let name = manifest.get("package")?.get("name")?.as_str()?.to_string();
    ["release", "debug"].iter().map(|p| crate_dir.join("target").join(RISCV_TARGET).join(p).join(&name)).find(|p| is_kernel(p))
}

/// The host program High accuracy mode runs for an OS rebuild: app/host's, when there's a kernel.
pub fn host_program(app: &Path) -> Option<(PathBuf, Vec<String>)> {
    if !app.join(KERNEL_DIR).join("Cargo.toml").is_file() {
        return None;
    }
    craft_anything_engine::outputs::built_program(&app.join(HOST_DIR)).map(|p| (p, Vec::new()))
}

/// QEMU's arguments for `boot`, with the disk at `disk` (a copy: the session writes to it).
pub fn qemu_args(kernel: &Path, disk: Option<&Path>) -> Vec<String> {
    let mut a: Vec<String> =
        ["-machine", "virt", "-bios", "none", "-m", "128M", "-smp", "3", "-nographic", "-global", "virtio-mmio.force-legacy=false", "-kernel"]
            .map(String::from)
            .to_vec();
    a.push(kernel.display().to_string());
    if let Some(d) = disk {
        a.push("-drive".into());
        a.push(format!("file={},if=none,format=raw,id=x0", d.display()));
        a.push("-device".into());
        a.push("virtio-blk-device,drive=x0,bus=virtio-mmio-bus.0".into());
    }
    a
}

/// One console session: what the boot printed, then each command and what it printed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Transcript {
    pub boot: Vec<String>,
    pub commands: Vec<(String, Vec<String>)>,
    /// Why it stopped early, when it did.
    #[serde(default)]
    pub ended: Option<String>,
}

/// A console line as compared: no carriage return, no shell prompts before it, no trailing spaces.
pub fn clean(line: &str) -> String {
    let mut l = line.replace('\r', "");
    while let Some(rest) = l.strip_prefix("$ ") {
        l = rest.to_string();
    }
    l.trim_end().to_string()
}

/// The marker typed after each command, so its end is a line of its own.
fn marker(i: usize) -> String {
    format!("__cmd_end_{i}__")
}

/// The console's lines with each marker typed in the middle of a program's output taken back out.
/// The marker is typed once the console is quiet, and a test program can be quiet mid-line:
/// usertests printed `test copyin: `, went quiet while the test ran, and the console echoed the
/// typed `echo __cmd_end_1__` onto that line, the verdict's `OK` going to the next. That line was
/// dropped as a marker's, so the rebuild seemed to lose a verdict the original kept. The echo (and
/// the newline typed with it) is removed and the two halves joined.
fn without_typed_markers(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut carry: Option<String> = None;
    for line in lines {
        let line = match carry.take() {
            Some(before) => format!("{before}{line}"),
            None => line.clone(),
        };
        let typed = line.rfind("echo __cmd_end_").filter(|&at| {
            let echo = line.get(at..).unwrap_or_default().trim_end_matches(['\r', ' ']);
            let n = echo.strip_prefix("echo __cmd_end_").and_then(|r| r.strip_suffix("__"));
            let before = clean(line.get(..at).unwrap_or_default());
            n.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) && !before.is_empty()
        });
        match typed {
            Some(at) => carry = Some(line.get(..at).unwrap_or_default().to_string()),
            None => out.push(line),
        }
    }
    if let Some(rest) = carry {
        out.push(rest);
    }
    out
}

/// Split console `lines` into a session: lines before the first command are the boot; each command's
/// output runs from after its echoed line to the marker that follows it, the echoes left out.
pub fn split_session(lines: &[String], commands: &[String]) -> Transcript {
    let cleaned: Vec<String> = without_typed_markers(lines).iter().map(|l| clean(l)).collect();
    let mut s = Transcript::default();
    let mut at = 0usize;
    for (i, cmd) in commands.iter().enumerate() {
        let echo = cleaned.iter().skip(at).position(|l| l == cmd).map(|p| p + at);
        if i == 0 {
            s.boot = cleaned.get(..echo.unwrap_or(cleaned.len())).unwrap_or_default().iter().filter(|l| !l.is_empty()).cloned().collect();
        }
        let start = echo.map_or(at, |e| e + 1);
        let mark = marker(i);
        let end = cleaned.iter().skip(start).position(|l| *l == mark).map(|p| p + start);
        let out: Vec<String> = cleaned
            .get(start..end.unwrap_or(cleaned.len()))
            .unwrap_or_default()
            .iter()
            .filter(|l| !l.contains("__cmd_end_") && !l.is_empty())
            .cloned()
            .collect();
        s.commands.push((cmd.clone(), out));
        at = end.map_or(cleaned.len(), |e| e + 1);
    }
    // Harts start in any order: the boot is compared as a set of lines.
    s.boot.sort();
    s
}

/// Boot `boot` in `qemu`, type `commands`, and record the console. The disk is copied into `work`
/// first, so the original's stays as it was.
pub fn run_session(qemu: &Path, boot: &Boot, commands: &[String], work: &Path, stop: &CheckStop) -> Result<Transcript, ToolError> {
    run_session_within(qemu, boot, commands, work, stop, COMMAND_LIMIT)
}

/// [`run_session`] with each command allowed up to `limit`.
fn run_session_within(qemu: &Path, boot: &Boot, commands: &[String], work: &Path, stop: &CheckStop, limit: Duration) -> Result<Transcript, ToolError> {
    std::fs::create_dir_all(work).map_err(|e| ToolError::io(work.display(), e))?;
    let disk = match &boot.disk {
        Some(d) => {
            let copy = work.join("disk.img");
            std::fs::copy(d, &copy).map_err(|e| ToolError::io(d.display(), e))?;
            Some(copy)
        }
        None => None,
    };
    let lines: Arc<SyncMutex<Vec<String>>> = Arc::new(SyncMutex::new(Vec::new()));
    let last: Arc<SyncMutex<Instant>> = Arc::new(SyncMutex::new(Instant::now()));
    let (sink, seen) = (lines.clone(), last.clone());
    let s = stop.clone();
    let total = BOOT_LIMIT + limit * u32::try_from(commands.len() + 1).unwrap_or(u32::MAX);
    let mut child = Process::new(qemu)
        .args(qemu_args(&boot.kernel, disk.as_deref()))
        .stdin(StdinMode::Piped)
        .timeout(stop.time_left().map_or(total, |left| total.min(left)))
        .stdout_cap(4 << 20)
        .on_stdout_line(move |l| {
            if let Ok(mut v) = sink.lock() {
                v.push(l.to_string());
            }
            if let Ok(mut t) = seen.lock() {
                *t = Instant::now();
            }
        })
        .cancel_when(move || s.paused())
        .label("QEMU")
        .spawn()?;
    let Some(mut stdin) = child.take_stdin() else {
        child.kill_and_wait(Duration::from_secs(5));
        return Err(ToolError::internal("QEMU's console input couldn't be opened."));
    };
    let count = |l: &Arc<SyncMutex<Vec<String>>>| l.lock().map(|v| v.len()).unwrap_or(0);
    let quiet = |since: Duration| last.lock().map(|t| t.elapsed() >= since).unwrap_or(true);
    let has = |l: &Arc<SyncMutex<Vec<String>>>, want: &str| l.lock().map(|v| v.iter().any(|x| clean(x) == want)).unwrap_or(false);
    let mut ended = None;
    // The boot: wait for output, then for it to go quiet.
    let started = Instant::now();
    while started.elapsed() < BOOT_LIMIT && !(count(&lines) > 0 && quiet(Duration::from_secs(2))) {
        if child.is_finished() {
            ended = Some("QEMU exited during the boot".to_string());
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if ended.is_none() && count(&lines) == 0 {
        ended = Some(format!("nothing on the console within {} s", BOOT_LIMIT.as_secs()));
    }
    for (i, cmd) in commands.iter().enumerate() {
        if ended.is_some() {
            break;
        }
        stop.check()?;
        if stdin.write_all(format!("{cmd}\n").as_bytes()).and_then(|()| stdin.flush()).is_err() {
            ended = Some(format!("the console stopped taking input at {cmd:?}"));
            break;
        }
        // Done when it goes quiet; then the marker proves the shell is back.
        let sent = Instant::now();
        std::thread::sleep(QUIET);
        while sent.elapsed() < limit && !quiet(QUIET) && panicked(&lines).is_none() {
            std::thread::sleep(Duration::from_millis(100));
        }
        let mark = marker(i);
        if stdin.write_all(format!("echo {mark}\n").as_bytes()).and_then(|()| stdin.flush()).is_err() {
            ended = Some(format!("the console stopped taking input after {cmd:?}"));
            break;
        }
        let waited = Instant::now();
        while waited.elapsed() < limit && !has(&lines, &mark) {
            if child.is_finished() || panicked(&lines).is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // A kernel that panicked never brings the shell back: say so now, not after the time limit.
        if let Some(line) = panicked(&lines).filter(|_| !has(&lines, &mark)) {
            ended = Some(format!("the kernel panicked during {cmd:?}: {line}"));
        } else if !has(&lines, &mark) {
            ended = Some(format!("the shell didn't come back after {cmd:?} within {} s", limit.as_secs()));
        }
    }
    drop(stdin);
    child.kill_and_wait(Duration::from_secs(10));
    let all = lines.lock().map(|v| v.clone()).unwrap_or_default();
    let mut session = split_session(&all, commands);
    session.ended = ended;
    Ok(session)
}

/// The first line on the console where the kernel says it panicked (xv6's `panic: …`, Linux's
/// `Kernel panic - …`). A panicked kernel stops for good, so a session waiting for its shell ends
/// there rather than at the time limit: a panic in usertests' first test held the check 20 minutes.
fn panicked(lines: &SyncMutex<Vec<String>>) -> Option<String> {
    lines.lock().ok()?.iter().map(|l| clean(l)).find(|l| is_panic(l))
}

fn is_panic(line: &str) -> bool {
    let l = line.trim_start();
    l.starts_with("panic:") || l.starts_with("Kernel panic")
}

/// The commands typed into both: capture/os/commands.txt when the person wrote one, else the defaults.
pub fn session_commands(ws: &Workspace) -> Vec<String> {
    let listed = std::fs::read_to_string(ws.capture_dir().join(SESSION_DIR).join("commands.txt")).unwrap_or_default();
    let mine: Vec<String> = listed.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect();
    if mine.is_empty() { DEFAULT_COMMANDS.iter().map(|c| c.to_string()).collect() } else { mine }
}

/// The differences between two sessions, each named: the boot's lines, then each command's.
pub fn compare_sessions(original: &Transcript, rebuild: &Transcript) -> Vec<(String, bool, String)> {
    let mut out = Vec::new();
    let boot_same = original.boot == rebuild.boot;
    let boot_detail = if boot_same {
        String::new()
    } else {
        let missing: Vec<&String> = original.boot.iter().filter(|l| !rebuild.boot.contains(l)).take(4).collect();
        let extra: Vec<&String> = rebuild.boot.iter().filter(|l| !original.boot.contains(l)).take(4).collect();
        format!("missing {missing:?}; extra {extra:?}")
    };
    out.push(("The boot prints what the original's does".to_string(), boot_same, boot_detail));
    for (i, (cmd, want)) in original.commands.iter().enumerate() {
        let got = rebuild.commands.get(i).map(|(_, o)| o.clone()).unwrap_or_default();
        let same = &got == want;
        let detail = if same {
            String::new()
        } else {
            let at = want.iter().zip(&got).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
            format!(
                "line {}: original {:?}, rebuild {:?} ({} lines against {})",
                at + 1,
                want.get(at).map(String::as_str).unwrap_or("<end>"),
                got.get(at).map(String::as_str).unwrap_or("<end>"),
                want.len(),
                got.len()
            )
        };
        out.push((format!("`{cmd}` prints what the original's does"), same, detail));
    }
    out
}

/// What a first brief says about an OS rebuild.
pub const OS_BRIEF: &str = "The original is an operating system kernel. Craft Anything boots it in QEMU (RISC-V's virt machine: -machine virt -bios none -m 128M -smp 3, the kernel with -kernel, its disk image as a virtio block device) and types shell commands into its console; your kernel is booted the same way, with a copy of the original's own disk image (Craft Anything keeps its own copy in capture/os/; when your scripts boot either kernel, boot a fresh copy of that, never the original's own image, as QEMU writes to the disk it boots), and must print the same for every command (the commands are in capture/os/commands.txt when it exists, else the shell's usual ones: ls, echo, cat, wc, grep, mkdir, rm, forktest). Rebuild the kernel only: the disk image and its programs stay the original's, so your kernel runs them unchanged: the same system calls and numbers, the same on-disk format, the same console behaviour. Lay the rebuild out as two cargo projects: app/kernel/ (the kernel: no_std, built with `cargo build --release` inside app/kernel for riscv64gc-unknown-none-elf, set in app/kernel/.cargo/config.toml with a linker script at 0x80000000) and app/host/ (an ordinary program on this computer for High accuracy mode's --interfaces and --routine-tests, including the kernel's pure modules with #[path]). The original's folder (original/) has notes on its architecture; its symbols name the functions, and native_function_pseudocode reads each with Ghidra (the built-in decoder doesn't read RISC-V). Read the original's assembly (its entry, trap vectors, trampoline and context switch) instruction by instruction with native_function_disassemble, which has Ghidra decode it, and reproduce it exactly; never write it from memory, as one register restored or a stack size misread breaks the kernel only now and then. QEMU isn't on your PATH: once the kernel builds, boot it yourself with rebuild_kernel_boot, which boots it as the check does, types the same commands and compares each with the original, and boot it again after each change to the boot, traps, processes, the file system or the console, rather than waiting for the check. Before you finish, boot it with thorough: true: it boots twice and runs the original disk's own test programs on both kernels, which reach the error paths the typed commands don't (a full table, a failed allocation, a truncated file).";

/// An operating system that isn't a RISC-V kernel (a 68k Mac's ROM and System, say): nothing here
/// boots it, so the person's own check (`Manifest::check`) is what says it works.
pub const GENERIC_OS_BRIEF: &str = "The original is an operating system. Before you plan, read how it starts, what it provides and how its programs call it, from its own files and the project's notes. Rebuild it for the machine it runs on, with the toolchain the project provides when it has one (read the toolchain's own notes first, and build the way they say). Craft Anything doesn't boot this kind of system itself: the person's own check, when they've set one, says whether your build works, so make it pass and keep it passing, and run its command yourself with build_command_run before you ask for a check. Boot the original and your rebuild the same way, each from a fresh copy of any disk image it boots from (an emulator writes to the disk it boots), and when they behave differently, read what the original does in the emulator (breakpoints, memory and register dumps) rather than guessing.";

/// Whether the project's original is a RISC-V kernel, the one kind of system Craft Anything boots
/// and compares itself (QEMU's virt machine).
fn boots_riscv(target: &TargetRef) -> bool {
    original_boot(target).is_some()
}

/// The original is an OS project's source/ ([`craft_anything_engine::workspace::Layout::Os`]).
fn in_os_project(target: &TargetRef) -> bool {
    let TargetRef::Local { path } = target else { return false };
    path.file_name().is_some_and(|n| n == craft_anything_engine::workspace::OS_SOURCE)
        && path.parent().is_some_and(craft_anything_engine::workspace::is_os_layout)
}

impl TargetKind for OsKind {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn words(&self) -> KindWords {
        KindWords { button: "Boot it", icon: "cpu", ready: "Your kernel boots", change_hint: "Ask for a change, e.g. \"add an uptime command\"" }
    }

    /// A kernel target (or a folder with one), a kernel stack, or a request for one.
    fn detect(&self, cx: &DetectCx) -> Option<u32> {
        if stacks::get(cx.stack).is_some_and(|s| s.kernel) {
            return Some(300);
        }
        if original_boot(cx.target).is_some() || in_os_project(cx.target) {
            return Some(150);
        }
        cx.says(&["operating system", " kernel ", "firmware", "bootloader", " os "]).then_some(120)
    }

    fn default_stack(&self, cx: &DetectCx) -> &'static str {
        if boots_riscv(cx.target) { KERNEL_STACK } else { BARE_METAL_STACK }
    }

    /// The xv6 builder wasn't offered the boot tool in its pick of 30, and debugged a boot that
    /// printed nothing with QEMU by hand instead.
    fn builder_tools(&self) -> &'static [&'static str] {
        &[KERNEL_BOOT_TOOL]
    }

    /// The kernel QEMU boots, or else the largest file with code (a ROM, a System file).
    fn program_in(&self, folder: &Path) -> Option<PathBuf> {
        original_boot(&TargetRef::Local { path: folder.to_path_buf() })
            .map(|b| b.kernel)
            .or_else(|| super::super::locate::programs_in(folder).into_iter().next())
    }

    /// An operating system is many programs: its ROM, its System file, drivers, control panels and
    /// applications are all studied and decompiled, not only the biggest.
    fn studies_every_program(&self) -> bool {
        true
    }

    fn goal(&self) -> &'static str {
        "an operating system that boots and behaves like the original"
    }

    fn brief_sections(&self, cx: &BriefCx) -> Vec<String> {
        let riscv = boots_riscv(&cx.ws.manifest.target);
        let mut s = vec![if riscv { OS_BRIEF } else { GENERIC_OS_BRIEF }.to_string()];
        if cx.deep {
            s.push(super::super::brief::decompile_note(false, cx.ghidra).trim_start().to_string());
        }
        s
    }

    fn checks(&self, ws: &Workspace) -> Vec<Box<dyn Check>> {
        // Any other system is booted by the person's own check, which every project runs.
        if !boots_riscv(&ws.manifest.target) {
            return vec![Box::new(super::accuracy::AccuracyCheck), Box::new(super::audit::AccuracyAuditCheck), Box::new(super::lint::LintCheck)];
        }
        vec![
            Box::new(KernelBuildCheck),
            Box::new(BootCheck),
            Box::new(super::accuracy::AccuracyCheck),
            Box::new(super::audit::AccuracyAuditCheck),
            Box::new(super::lint::LintCheck),
        ]
    }
}

/// Builds app/kernel (for the target) and app/host (for this computer).
pub struct KernelBuildCheck;

impl Check for KernelBuildCheck {
    fn id(&self) -> &'static str {
        CheckResult::BUILD
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let app = cx.ws.app_dir();
        let stop = cx.stop();
        let kernel = app.join(KERNEL_DIR);
        if !kernel.join("Cargo.toml").is_file() {
            return Ok(CheckResult::new(self.id(), cx.round, false, "No kernel project yet: app/kernel/Cargo.toml is missing."));
        }
        let args = ["build".to_string(), "--release".to_string(), "--quiet".to_string()];
        let mut notes = Vec::new();
        let mut passed = true;
        for (dir, what) in [(kernel.clone(), "the kernel"), (app.join(HOST_DIR), "the host program")] {
            if !dir.join("Cargo.toml").is_file() {
                continue;
            }
            match super::super::check::run_in(&dir, Path::new("cargo"), &args, 10, &stop, &[]) {
                Ok((true, _)) => {}
                Ok((false, out)) => {
                    passed = false;
                    notes.push(format!("Building {what} failed: {}", super::super::check::error_lines(&out)));
                }
                Err(e) => {
                    passed = false;
                    notes.push(format!("Couldn't build {what}: {}", e.message));
                }
            }
        }
        if passed && rebuild_kernel(&app).is_none() {
            passed = false;
            notes.push(format!(
                "The build left no kernel at app/kernel/target/{RISCV_TARGET}/release/<package name>: set the target in app/kernel/.cargo/config.toml."
            ));
        }
        let note = if passed { "Build succeeded.".to_string() } else { notes.join(" ") };
        Ok(CheckResult::new(self.id(), cx.round, passed, note))
    }
}

/// Boots the original and the rebuild in QEMU and compares their console sessions.
/// What booting the rebuild beside the original found.
pub struct BootReport {
    /// Each part compared (the boot, then each command): what, whether it matched, the difference.
    pub rows: Vec<(String, bool, String)>,
    /// The rebuild's console session.
    pub session: Transcript,
    pub commands: usize,
    /// What a thorough boot compared beyond the commands (a second boot, the disk's test programs
    /// and how far), for the note even when everything passed.
    pub checked: Vec<String>,
}

impl BootReport {
    pub fn passed(&self) -> bool {
        self.session.ended.is_none() && self.rows.iter().all(|r| r.1)
    }

    /// One paragraph for the builder and the feed.
    pub fn note(&self) -> String {
        let failed: Vec<String> = self.rows.iter().filter(|r| !r.1).map(|r| format!("{} ({})", r.0, r.2)).collect();
        let mut note = if failed.is_empty() {
            format!("Your kernel boots and prints what the original's does for all {} commands.", self.commands)
        } else {
            format!("{} of {} differ from the original: {}.", failed.len(), self.rows.len(), failed.iter().take(6).cloned().collect::<Vec<_>>().join("; "))
        };
        if let Some(why) = &self.session.ended {
            note.push_str(&format!(" The session stopped: {why}."));
        }
        if !self.checked.is_empty() {
            note.push_str(&format!(" Also compared: {}.", self.checked.join("; ")));
        }
        note
    }
}

/// Why booting couldn't compare anything (no QEMU, no original, the original's own session
/// failing), as opposed to the rebuild not matching.
pub enum BootBlocked {
    CouldntCheck(String),
    NotBuilt(String),
}

/// Boot the original (once per command list: its session is kept in capture/os/) and the rebuild's
/// kernel in QEMU, type the same commands into each, and compare. Sessions go under `work`.
pub fn boot_and_compare(
    ws: &Workspace,
    qemu: &Path,
    work: &Path,
    stop: &CheckStop,
    say: &mut dyn FnMut(&str),
    thorough: bool,
) -> Result<Result<BootReport, BootBlocked>, ToolError> {
    let Some(original) = original_boot(&ws.manifest.target) else {
        return Ok(Err(BootBlocked::CouldntCheck("the original's kernel wasn't found.".into())));
    };
    // Nothing to boot is said before the original is booted for nothing.
    let Some(kernel) = rebuild_kernel(&ws.app_dir()) else {
        return Ok(Err(BootBlocked::NotBuilt(format!(
            "No kernel built yet at app/kernel/target/{RISCV_TARGET}/release/ (build it with cargo build --release in app/kernel)."
        ))));
    };
    let commands = session_commands(ws);
    // Both kernels boot copies of the kept disk, never the original's own (which may have changed).
    let original = match &original.disk {
        Some(d) => match kept_disk(ws, d, say) {
            Ok(k) => Boot { kernel: original.kernel.clone(), disk: Some(k) },
            Err(why) => return Ok(Err(BootBlocked::CouldntCheck(why))),
        },
        None => original,
    };
    let kept = ws.capture_dir().join(SESSION_DIR).join("original-session.json");
    let original_session = match std::fs::read(&kept).ok().and_then(|b| serde_json::from_slice::<(Vec<String>, Transcript)>(&b).ok()) {
        Some((cmds, s)) if cmds == commands && s.ended.is_none() => s,
        _ => {
            say("Booting the original in QEMU and typing the commands…");
            let s = run_session(qemu, &original, &commands, &work.join("original"), stop)?;
            if let Some(why) = &s.ended {
                return Ok(Err(BootBlocked::CouldntCheck(format!("the original's own session stopped: {why}"))));
            }
            if let Some(dir) = kept.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&kept, serde_json::to_vec_pretty(&(&commands, &s)).unwrap_or_default());
            s
        }
    };
    say("Booting your kernel in QEMU and typing the same commands…");
    let rebuilt = Boot { kernel, disk: original.disk.clone() };
    let mine = run_session(qemu, &rebuilt, &commands, &work.join("rebuild"), stop)?;
    let _ = std::fs::write(work.join("session.json"), serde_json::to_vec_pretty(&mine).unwrap_or_default());
    let mut rows = compare_sessions(&original_session, &mine);
    // What else was compared, said in the note even when it all passed.
    let mut checked: Vec<String> = Vec::new();
    // A second boot: a race (the xv6 rebuild's rare kerneltrap panic) shows up on some boots only.
    if thorough && mine.ended.is_none() && rows.iter().all(|r| r.1) {
        say("Booting your kernel a second time, as a race may show on one boot only…");
        let again = run_session(qemu, &rebuilt, &commands, &work.join("rebuild-2"), stop)?;
        let differs: Vec<String> = compare_sessions(&original_session, &again).into_iter().filter(|r| !r.1).map(|r| format!("{} ({})", r.0, r.2)).collect();
        let fine = again.ended.is_none() && differs.is_empty();
        let detail = match &again.ended {
            Some(why) => format!("the second boot stopped: {why}"),
            None => differs.join("; "),
        };
        if fine {
            checked.push("a second boot matched too".into());
        }
        rows.push(("A second boot prints what the original's does too".to_string(), fine, detail));
    }
    // The original's own test programs, run on both: their verdicts must agree.
    let tests = test_programs(&original_session, &commands);
    if thorough && !tests.is_empty() && mine.ended.is_none() {
        let kept = ws.capture_dir().join(SESSION_DIR).join(ORIGINAL_TESTS);
        let original_tests = match std::fs::read(&kept).ok().and_then(|b| serde_json::from_slice::<(Vec<String>, Transcript)>(&b).ok()) {
            Some((t, s)) if t == tests => s,
            _ => {
                say(&format!("Running the original's own test programs ({}), which takes a while…", tests.join(", ")));
                let s = run_session_within(qemu, &original, &tests, &work.join("original-tests"), stop, TEST_LIMIT)?;
                // Kept even when the time limit cut it: what it reached is what the rebuild is held to.
                let _ = std::fs::write(&kept, serde_json::to_vec_pretty(&(&tests, &s)).unwrap_or_default());
                s
            }
        };
        say(&format!("Running the same test programs on your kernel ({})…", tests.join(", ")));
        let mine_tests = run_session_within(qemu, &rebuilt, &tests, &work.join("rebuild-tests"), stop, TEST_LIMIT)?;
        let _ = std::fs::write(work.join("tests-session.json"), serde_json::to_vec_pretty(&mine_tests).unwrap_or_default());
        let (test_rows, notes) = judge_tests(&original_tests, &mine_tests, TEST_LIMIT.as_secs() / 60);
        rows.extend(test_rows);
        checked.extend(notes);
    } else if thorough && tests.is_empty() {
        checked.push("the original's disk has no test programs to run (none named test or stress in its ls)".into());
    }
    Ok(Ok(BootReport { rows, session: mine, commands: commands.len(), checked }))
}

/// The original's own test programs compared with the rebuild's run of them, by their verdict
/// lines in order, and what was compared, for the note. A program the original didn't finish in
/// the time limit (xv6's usertests runs longer than 20 minutes under QEMU) is compared as far as
/// the original got: the rebuild must give the same verdicts that far, and one it gave that the
/// original didn't (a panic, a FAILED) fails it, but one it hadn't reached when its own time ran
/// out doesn't. Before, such a program was skipped without a word, and the check read as a pass.
pub fn judge_tests(original: &Transcript, mine: &Transcript, limit_min: u64) -> (Vec<(String, bool, String)>, Vec<String>) {
    let ran_to = |t: &Transcript| if t.ended.is_some() { t.commands.iter().rposition(|(_, o)| !o.is_empty()).map_or(0, |i| i + 1) } else { t.commands.len() };
    let (ran, mine_ran) = (ran_to(original), ran_to(mine));
    let mine_timed_out = mine.ended.as_deref().is_some_and(|w| w.contains("didn't come back"));
    let (mut rows, mut notes) = (Vec::new(), Vec::new());
    for (i, (name, out)) in original.commands.iter().enumerate().take(ran) {
        let want = verdicts(out);
        let got = mine.commands.get(i).map(|(_, o)| verdicts(o)).unwrap_or_default();
        let original_cut = original.ended.is_some() && i + 1 == ran;
        let mine_cut = mine.ended.is_some() && i + 1 >= mine_ran;
        let title = format!("The original's own `{name}` gives the same results");
        let (same, scope) = if original_cut {
            if want.is_empty() {
                notes.push(format!("`{name}`: the original's own run printed no results within {limit_min} min, so it couldn't judge"));
                continue;
            }
            let n = want.len();
            let shown = got.get(..n.min(got.len())).unwrap_or_default();
            let prefix = want.get(..shown.len()).unwrap_or_default();
            // Fewer results are fine only when the rebuild's own time ran out too.
            let same = shown == prefix && (got.len() >= n || (mine_cut && mine_timed_out));
            (same, format!("the first {n} results, as far as the original's own run got in {limit_min} min"))
        } else {
            (got == want && !mine_cut, format!("all {} results", want.len()))
        };
        notes.push(format!("`{name}`: {scope}{}", if same { " matched" } else { "" }));
        let detail = if same {
            String::new()
        } else {
            let at = want.iter().zip(&got).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
            let stopped = if mine_cut { mine.ended.as_deref().map(|w| format!("; it stopped: {w}")).unwrap_or_default() } else { String::new() };
            format!(
                "compared {scope}; result {}: original {:?}, rebuild {:?} ({} results against {}){stopped}",
                at + 1,
                want.get(at).map(String::as_str).unwrap_or("<end>"),
                got.get(at).map(String::as_str).unwrap_or("<end>"),
                want.len(),
                got.len()
            )
        };
        rows.push((title, same, detail));
    }
    (rows, notes)
}

/// After a build command that succeeded in an OS rebuild: boot the kernel it built (once per new
/// kernel file) and compare it with the original, as `rebuild_kernel_boot` does, for the command's
/// result. `None` for another kind of project, no kernel built, the same kernel as last time, or no
/// QEMU.
pub fn after_build(session: &craft_anything_engine::Session, ws: &Workspace, cancel: &craft_anything_engine::CancelToken) -> Option<serde_json::Value> {
    if !stacks::get(&ws.manifest.stack).is_some_and(|s| s.kernel) {
        return None;
    }
    let kernel = rebuild_kernel(&ws.app_dir())?;
    let meta = std::fs::metadata(&kernel).ok()?;
    let stamp = format!("{}:{:?}", meta.len(), meta.modified().ok());
    let work = ws.checks_dir().join("self-boot");
    let mark = work.join("booted-kernel.txt");
    if std::fs::read_to_string(&mark).ok().as_deref() == Some(stamp.as_str()) {
        return None;
    }
    let qemu = craft_anything_engines::locate("qemu", &session.settings.engines.tools, &session.settings.engine_store_dir())?;
    let _ = std::fs::remove_dir_all(&work);
    let stop = CheckStop::from(cancel);
    let report = match boot_and_compare(ws, &qemu, &work, &stop, &mut |_| {}, false) {
        Ok(Ok(r)) => r,
        Ok(Err(BootBlocked::CouldntCheck(why) | BootBlocked::NotBuilt(why))) => return Some(serde_json::json!({"boot": format!("Couldn't boot it: {why}")})),
        Err(e) => return Some(serde_json::json!({"boot": format!("Couldn't boot it: {}", e.message)})),
    };
    let _ = std::fs::write(&mark, &stamp);
    Some(serde_json::json!({
        "boot": format!("Booted the kernel this build made, beside the original: {}", report.note()),
        "matches": report.passed(),
        "session_file": "checks/self-boot/session.json",
    }))
}

pub struct BootCheck;

impl BootCheck {
    pub const ID: &'static str = "boot";
}

impl Check for BootCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn applies(&self, cx: &CheckCx) -> bool {
        original_boot(&cx.ws.manifest.target).is_some()
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let Some(qemu) = cx.engine_program("qemu") else {
            return Ok(CheckResult::couldnt_check(self.id(), round, "QEMU isn't installed or set: set its path (qemu-system-riscv64) in Settings → Engines."));
        };
        let stop = cx.stop();
        let work = cx.ws.checks_dir().join(format!("round-{round}"));
        let ws = cx.ws.clone();
        let report = boot_and_compare(&ws, &qemu, &work, &stop, &mut |text| cx.say(text), true)?;
        let report = match report {
            Ok(r) => r,
            Err(BootBlocked::CouldntCheck(why)) => return Ok(CheckResult::couldnt_check(self.id(), round, why)),
            Err(BootBlocked::NotBuilt(why)) => return Ok(CheckResult::new(self.id(), round, false, why)),
        };
        let passed = report.passed();
        let mut note = report.note();
        if report.session.ended.is_some() {
            note.push_str(&format!(" Your console session is in checks/round-{round}/session.json."));
        }
        let claims = report.rows.into_iter().map(|(title, ok, detail)| Claim::new(title, ok, detail)).collect();
        Ok(CheckResult { claims, ..CheckResult::new(self.id(), round, passed, note) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After a build, the kernel is booted only in an OS rebuild, only when a kernel was built,
    /// and once per kernel file; a failure to boot is said, not hidden.
    #[test]
    fn a_new_kernel_is_booted_after_its_build_and_only_once() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "xv6", "Recreate it", TargetRef::None).unwrap();
        let mut s = craft_anything_engine::testing::session();
        let qemu = d.path().join("qemu-system-riscv64.exe");
        std::fs::write(&qemu, b"not a program").unwrap();
        s.settings.engines.tools.qemu = Some(qemu);
        let cancel = craft_anything_engine::CancelToken::default();
        ws.manifest.stack = "Rust (console)".into();
        assert!(after_build(&s, &ws, &cancel).is_none(), "not an OS rebuild");
        ws.manifest.stack = KERNEL_STACK.into();
        assert!(after_build(&s, &ws, &cancel).is_none(), "no kernel built yet");
        // A kernel built: with no original to boot beside it, it says it couldn't.
        let crate_dir = ws.app_dir().join(KERNEL_DIR);
        std::fs::create_dir_all(&crate_dir).unwrap();
        std::fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]
name = \"xv6rs\"
",
        )
        .unwrap();
        let out = crate_dir.join("target").join(RISCV_TARGET).join("release");
        std::fs::create_dir_all(&out).unwrap();
        let mut elf = vec![0u8; 0x200];
        elf[..4].copy_from_slice(b"ELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&243u16.to_le_bytes());
        std::fs::write(out.join("xv6rs"), &elf).unwrap();
        let said = after_build(&s, &ws, &cancel).unwrap();
        assert!(said["boot"].as_str().unwrap().starts_with("Couldn't boot it"), "{said}");
        // The same kernel file, once booted, isn't booted again.
        let meta = std::fs::metadata(out.join("xv6rs")).unwrap();
        let work = ws.checks_dir().join("self-boot");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("booted-kernel.txt"), format!("{}:{:?}", meta.len(), meta.modified().ok())).unwrap();
        assert!(after_build(&s, &ws, &cancel).is_none());
    }

    /// A RISC-V executable with no interpreter is a kernel; a program that loads one, another
    /// architecture or a non-ELF isn't.
    #[test]
    fn a_kernel_is_a_riscv_executable_with_no_interpreter() {
        let elf = |machine: u16, interp: bool| {
            let mut b = vec![0u8; 0x200];
            b[..4].copy_from_slice(b"\x7fELF");
            b[4] = 2;
            b[5] = 1;
            b[16..18].copy_from_slice(&2u16.to_le_bytes());
            b[18..20].copy_from_slice(&machine.to_le_bytes());
            b[32..40].copy_from_slice(&64u64.to_le_bytes());
            b[54..56].copy_from_slice(&56u16.to_le_bytes());
            b[56..58].copy_from_slice(&2u16.to_le_bytes());
            b[64..68].copy_from_slice(&1u32.to_le_bytes());
            b[120..124].copy_from_slice(&(if interp { 3u32 } else { 1 }).to_le_bytes());
            b
        };
        let d = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let p = d.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        assert!(is_kernel(&write("kernel", &elf(243, false))));
        assert!(!is_kernel(&write("prog", &elf(243, true))), "loads an interpreter");
        assert!(!is_kernel(&write("x86", &elf(62, false))));
        assert!(!is_kernel(&write("text", b"hello")));
        write("fs.img", &[0u8; 512]);
        let boot = original_boot(&TargetRef::Local { path: d.path().to_path_buf() }).unwrap();
        assert!(boot.kernel.ends_with("kernel") && boot.disk.unwrap().ends_with("fs.img"));
    }

    /// A panic line ends a session at once (usertests' first test panicked and the check waited
    /// 20 minutes for a shell that couldn't come back), and a panic counts as a stop, not a timeout.
    #[test]
    fn a_kernel_panic_ends_the_session_and_fails_the_test_program() {
        for l in ["panic: kerneltrap: not from supervisor mode", "  panic: init exiting", "Kernel panic - not syncing: Attempted to kill init!"] {
            assert!(is_panic(l), "{l}");
        }
        for l in ["test copyin: OK", "usertrap(): unexpected scause 0xd pid=6485", "no panic: here", "dontpanic: x"] {
            assert!(!is_panic(l), "{l}");
        }
        let lines = SyncMutex::new(vec!["usertests starting".to_string(), "panic: kerneltrap: not from supervisor mode".to_string()]);
        assert_eq!(panicked(&lines).as_deref(), Some("panic: kerneltrap: not from supervisor mode"));
        let t = |out: &[&str], ended: Option<&str>| Transcript {
            boot: Vec::new(),
            commands: vec![("usertests".to_string(), out.iter().map(|s| s.to_string()).collect())],
            ended: ended.map(str::to_string),
        };
        let original = t(&["test copyin: OK", "test copyout: OK"], Some("the shell didn't come back after \"usertests\" within 1200 s"));
        let mine =
            t(&["panic: kerneltrap: not from supervisor mode"], Some("the kernel panicked during \"usertests\": panic: kerneltrap: not from supervisor mode"));
        let (rows, _) = judge_tests(&original, &mine, 20);
        assert!(!rows[0].1 && rows[0].2.contains("it stopped: the kernel panicked"), "{rows:?}");
    }

    /// xv6's usertests runs past the 20-minute limit under QEMU: the rebuild is held to the
    /// results the original reached, a panic it adds fails it, and what was compared is said.
    #[test]
    fn a_test_program_the_original_didnt_finish_is_compared_as_far_as_it_got() {
        let lines = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let t = |cmds: Vec<(&str, Vec<String>)>, ended: Option<&str>| Transcript {
            boot: Vec::new(),
            commands: cmds.into_iter().map(|(c, o)| (c.to_string(), o)).collect(),
            ended: ended.map(str::to_string),
        };
        let timed_out = Some("the shell didn't come back after \"usertests\" within 1200 s");
        let original = t(vec![("usertests", lines(&["test copyin: OK", "test copyout: OK", "test sbrkfail: OK"])), ("stressfs", Vec::new())], timed_out);
        // Mine reached two of the three in its own 20 minutes: no failure.
        let mine = t(vec![("usertests", lines(&["test copyin: OK", "test copyout: OK"])), ("stressfs", Vec::new())], timed_out);
        let (rows, notes) = judge_tests(&original, &mine, 20);
        assert_eq!(rows.len(), 1, "stressfs never ran on the original");
        assert!(rows[0].1, "{rows:?}");
        assert!(notes[0].contains("first 3 results, as far as the original's own run got in 20 min"), "{notes:?}");
        // Mine panicked where the original passed.
        let mine = t(vec![("usertests", lines(&["test copyin: OK", "panic: kerneltrap"])), ("stressfs", Vec::new())], Some("QEMU exited during the boot"));
        let (rows, _) = judge_tests(&original, &mine, 20);
        assert!(!rows[0].1 && rows[0].2.contains("result 2") && rows[0].2.contains("panic: kerneltrap"), "{rows:?}");
        // Mine stopped early for another reason: fewer results fail it.
        let mine = t(vec![("usertests", lines(&["test copyin: OK"])), ("stressfs", Vec::new())], Some("QEMU exited during the boot"));
        assert!(!judge_tests(&original, &mine, 20).0[0].1);
        // A finished original: all of its results, and mine must finish too.
        let done = t(vec![("forktest", lines(&["fork test OK"]))], None);
        let (rows, notes) = judge_tests(&done, &done, 20);
        assert!(rows[0].1 && notes[0] == "`forktest`: all 1 results matched", "{notes:?}");
        // An original that printed nothing in time can't judge, and says so.
        let silent = t(vec![("usertests", lines(&["usertests starting"]))], timed_out);
        let (rows, notes) = judge_tests(&silent, &mine, 20);
        assert!(rows.is_empty() && notes[0].contains("couldn't judge"), "{notes:?}");
    }

    /// Boots start from a kept copy of the original's disk: a later write to the original's own
    /// disk changes nothing, and a changed kept copy is taken again with the original's session.
    #[test]
    fn every_boot_starts_from_a_kept_copy_of_the_originals_disk() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("xv6");
        std::fs::create_dir_all(&target).unwrap();
        let disk = target.join("fs.img");
        std::fs::write(&disk, b"pristine").unwrap();
        let ws = Workspace::create(d.path(), "xv6", "Rebuild this kernel", TargetRef::Local { path: target.clone() }).unwrap();
        let os = ws.capture_dir().join(SESSION_DIR);
        std::fs::create_dir_all(&os).unwrap();
        // A session recorded before any disk was kept may come from another disk.
        std::fs::write(os.join("original-session.json"), b"[]").unwrap();
        let mut said = Vec::new();
        let kept = kept_disk(&ws, &disk, &mut |s: &str| said.push(s.to_string())).unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), b"pristine");
        assert!(!os.join("original-session.json").exists(), "taken again from the kept disk");
        // The builder's probe boots the original's own disk: boots still use the kept copy.
        std::fs::write(os.join("original-session.json"), b"[]").unwrap();
        std::fs::write(&disk, b"has d/").unwrap();
        said.clear();
        assert_eq!(kept_disk(&ws, &disk, &mut |s: &str| said.push(s.to_string())).unwrap(), kept);
        assert_eq!(std::fs::read(&kept).unwrap(), b"pristine");
        assert!(said[0].contains("has changed since") && os.join("original-session.json").exists(), "{said:?}");
        // Something wrote to the kept copy: it's kept again, and the session with it.
        std::fs::write(&kept, b"dirty").unwrap();
        said.clear();
        kept_disk(&ws, &disk, &mut |s: &str| said.push(s.to_string())).unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), b"has d/");
        assert!(said[0].contains("was changed") && !os.join("original-session.json").exists(), "{said:?}");
    }

    /// The console is cut into the boot and each command's output, with prompts, echoes and the
    /// markers left out; harts starting in another order is the same boot.
    /// The xv6 rebuild matched every typed command while truncation, inode reuse, sbrk failure
    /// and a full descriptor table were wrong: the disk's own test programs exercise those.
    #[test]
    fn the_disks_own_test_programs_are_found_and_judged_by_their_verdicts() {
        let listing: Vec<String> = [
            ".              1 1 1024",
            "README         2 2 2441",
            "forktest       2 5 17864",
            "usertests      2 15 206936",
            "stressfs       2 14 36936",
            "logstress      2 19 38104",
            "testdir        1 30 64",
            "console        3 23 0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let original = Transcript { boot: Vec::new(), commands: vec![("ls".into(), listing)], ended: None };
        let typed: Vec<String> = DEFAULT_COMMANDS.iter().map(|c| c.to_string()).collect();
        assert_eq!(test_programs(&original, &typed), ["usertests", "stressfs", "logstress"], "files only, and forktest is typed already");
        assert!(test_programs(&Transcript { boot: Vec::new(), commands: Vec::new(), ended: None }, &typed).is_empty());
        let out: Vec<String> = ["usertests starting", "test copyin: OK", "pid 12 badarg: ok", "test sbrkfail: FAILED", "  some noise 42", "ALL TESTS PASSED"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(verdicts(&out), ["test copyin: OK", "pid 12 badarg: ok", "test sbrkfail: FAILED", "ALL TESTS PASSED"]);
        assert!(verdicts(&["looking at the token".to_string(), "okay".to_string()]).is_empty(), "whole words only");
    }

    /// The end marker, typed while usertests sat quiet after `test copyin: `, was echoed onto that
    /// line; the line was dropped as a marker's and the verdict lost on the rebuild's side only.
    #[test]
    fn a_marker_typed_into_a_programs_output_is_taken_back_out() {
        let commands = vec!["usertests".to_string()];
        let lines = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let merged = split_session(
            &lines(&[
                "$ usertests",
                "usertests starting",
                "test copyin: echo __cmd_end_0__\r",
                "OK",
                "test copyout: OK",
                "ALL TESTS PASSED",
                "$ __cmd_end_0__",
            ]),
            &commands,
        );
        let plain = split_session(
            &lines(&["$ usertests", "usertests starting", "test copyin: OK", "test copyout: OK", "ALL TESTS PASSED", "$ echo __cmd_end_0__", "__cmd_end_0__"]),
            &commands,
        );
        assert_eq!(merged.commands[0].1, ["usertests starting", "test copyin: OK", "test copyout: OK", "ALL TESTS PASSED"]);
        assert_eq!(merged.commands, plain.commands);
        assert_eq!(verdicts(&merged.commands[0].1), ["test copyin: OK", "test copyout: OK", "ALL TESTS PASSED"]);
        // A program that itself prints the words is left alone, and so is a typed marker after a prompt.
        let said = without_typed_markers(&lines(&["it said echo __cmd_end_x__", "$ echo __cmd_end_3__"]));
        assert_eq!(said, ["it said echo __cmd_end_x__", "$ echo __cmd_end_3__"]);
    }

    #[test]
    fn a_console_is_cut_into_commands_and_compared() {
        let commands: Vec<String> = ["ls", "echo hi"].iter().map(|s| s.to_string()).collect();
        let console = |boot: &[&str], ls: &[&str], hi: &str| {
            let mut v: Vec<String> = boot.iter().map(|s| s.to_string()).collect();
            v.push("$ ls".into());
            v.extend(ls.iter().map(|s| format!("{s}\r")));
            v.push("$ echo __cmd_end_0__".into());
            v.push("__cmd_end_0__".into());
            v.push("$ echo hi".into());
            v.push(hi.into());
            v.push("$ echo __cmd_end_1__".into());
            v.push("__cmd_end_1__".into());
            v
        };
        let original = split_session(
            &console(&["xv6 kernel is booting", "", "hart 1 starting", "hart 2 starting", "init: starting sh"], &[".  1 1 1024", "README 2 2 2441"], "hi"),
            &commands,
        );
        assert_eq!(original.commands[0], ("ls".to_string(), vec![".  1 1 1024".to_string(), "README 2 2 2441".to_string()]));
        assert_eq!(original.commands[1].1, ["hi"]);
        let same = split_session(
            &console(&["xv6 kernel is booting", "hart 2 starting", "hart 1 starting", "init: starting sh"], &[".  1 1 1024", "README 2 2 2441"], "hi"),
            &commands,
        );
        assert!(compare_sessions(&original, &same).iter().all(|r| r.1), "{:?}", compare_sessions(&original, &same));
        let wrong = split_session(&console(&["xv6 kernel is booting", "hart 1 starting", "init: starting sh"], &[".  1 1 1024"], "hi there"), &commands);
        let rows = compare_sessions(&original, &wrong);
        assert!(!rows[0].1 && rows[0].2.contains("hart 2 starting"), "{rows:?}");
        assert!(!rows[1].1 && rows[1].2.contains("line 2"), "{rows:?}");
        assert!(!rows[2].1 && rows[2].2.contains("\"hi there\""), "{rows:?}");
    }

    /// The real thing, run by hand: `CRAFT_ANYTHING_LIVE_QEMU=<qemu-system-riscv64>` and
    /// `CRAFT_ANYTHING_LIVE_OS=<folder with kernel and fs.img>`.
    #[test]
    #[ignore = "needs QEMU and an OS image"]
    fn the_original_boots_and_answers_commands_live() {
        let (Some(qemu), Some(os)) = (std::env::var_os("CRAFT_ANYTHING_LIVE_QEMU"), std::env::var_os("CRAFT_ANYTHING_LIVE_OS")) else { return };
        let boot = original_boot(&TargetRef::Local { path: PathBuf::from(os) }).unwrap();
        let work = tempfile::tempdir().unwrap();
        let commands: Vec<String> = DEFAULT_COMMANDS.iter().map(|s| s.to_string()).collect();
        let s = run_session(Path::new(&qemu), &boot, &commands, work.path(), &CheckStop::default()).unwrap();
        eprintln!("{}", serde_json::to_string_pretty(&s).unwrap());
        assert!(s.ended.is_none(), "{:?}", s.ended);
        assert!(s.boot.iter().any(|l| l.contains("init: starting sh")));
        assert!(s.commands[0].1.iter().any(|l| l.starts_with("README")));
        assert_eq!(s.commands[1].1, ["hello from the shell"]);
        assert_eq!(s.commands[7].1, ["hi"], "cat d/f");
        // The same again gives the same session.
        let again = run_session(Path::new(&qemu), &boot, &commands, work.path(), &CheckStop::default()).unwrap();
        assert!(compare_sessions(&s, &again).iter().all(|r| r.1), "{:?}", compare_sessions(&s, &again));
    }
}

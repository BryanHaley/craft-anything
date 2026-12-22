//! Running a program under a debugger to see which of its places it ran, and what its registers
//! and memory held there. Instruction matching uses it on the original's compiler: two compiles
//! that come out differently part ways at a few of the hundred thousand blocks in its optimiser,
//! and those are the ones worth reading.
//!
//! Windows only (its debugging API, for 64- and 32-bit programs on a 64-bit PC); elsewhere
//! [`trace`] says it isn't supported. This is the one module of the workspace that has `unsafe`:
//! the system calls, each with its reason. Everything read back is bounds-checked data.

use craft_anything_evidence::{ErrorCode, ToolError};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// One step of a value to work out where a place is reached, last in, first out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    /// A register, lower case (`eax`, `r8`).
    Register(String),
    Number(u64),
    /// An address in the module as its file has it, moved to where it was loaded.
    Address(u64),
    Add,
    Sub,
    Mul,
    /// The 1, 2, 4 or 8 bytes at the address before it.
    Load(u8),
}

/// A place to stop at each time, and the values to read there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    /// From the module's start.
    pub at: u64,
    pub show: Vec<Vec<Term>>,
}

/// What to run and look for.
pub struct Trace<'a> {
    /// The program and its arguments.
    pub argv: &'a [String],
    pub cwd: &'a Path,
    /// Added to this process's environment.
    pub env: &'a BTreeMap<String, String>,
    /// The file name of the program or library to look in (`c2.dll`), in whichever process of the
    /// run loads it.
    pub module: &'a str,
    /// The address its file says it loads at, and its size in memory.
    pub base: u64,
    pub size: u64,
    /// Whether it is 64-bit.
    pub wide: bool,
    /// Places to note the first time each is run, from the module's start.
    pub places: &'a [u64],
    pub watches: &'a [Watch],
    /// The most times watched places are read; later ones are only counted.
    pub max_hits: usize,
    pub timeout: Duration,
    pub cancel: &'a dyn Fn() -> bool,
}

/// A watched place reached: its values, `None` for memory that couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub at: u64,
    pub values: Vec<Option<u64>>,
}

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traced {
    /// Whether the module was loaded at all.
    pub loaded: bool,
    /// The places that were run, in the order each was first.
    pub ran: Vec<u64>,
    pub hits: Vec<Hit>,
    /// How often watched places were reached, `hits` and past the most read.
    pub hits_total: usize,
    pub exit: i32,
}

/// A command line as Windows programs take one apart: each argument quoted where it must be.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
fn command_line(argv: &[String]) -> String {
    let quote = |a: &String| {
        if !a.is_empty() && !a.contains([' ', '\t', '"']) {
            return a.clone();
        }
        let mut out = String::from("\"");
        let mut slashes = 0;
        for c in a.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    out.push_str(&"\\".repeat(slashes * 2 + 1));
                    out.push('"');
                    slashes = 0;
                    continue;
                }
                _ => {
                    out.push_str(&"\\".repeat(slashes));
                    slashes = 0;
                    out.push(c);
                    continue;
                }
            }
        }
        out.push_str(&"\\".repeat(slashes * 2));
        out.push('"');
        out
    };
    argv.iter().map(quote).collect::<Vec<_>>().join(" ")
}

/// Run `t` to its end, or stop it at its time limit or when it is cancelled (each an error). The
/// program and what it starts end with this process.
#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn trace(_t: &Trace<'_>) -> Result<Traced, ToolError> {
    Err(ToolError::new(ErrorCode::NotSupported, "Following what a program runs works only on 64-bit Windows so far."))
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use native::trace;

#[cfg(all(windows, target_arch = "x86_64"))]
#[allow(unsafe_code)]
mod native {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::time::Instant;
    use windows::Win32::Foundation::{
        CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, HANDLE, NTSTATUS, STATUS_WX86_BREAKPOINT,
        STATUS_WX86_SINGLE_STEP,
    };
    use windows::Win32::Storage::FileSystem::{GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW};
    use windows::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_ALL_AMD64, CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
        FlushInstructionCache, GetThreadContext, LOAD_DLL_DEBUG_EVENT, ReadProcessMemory, SetThreadContext, WOW64_CONTEXT, WOW64_CONTEXT_ALL,
        WaitForDebugEvent, Wow64GetThreadContext, Wow64SetThreadContext, WriteProcessMemory,
    };
    use windows::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS, VirtualProtectEx};
    use windows::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DEBUG_PROCESS, OpenThread, PROCESS_INFORMATION, STARTUPINFOW, THREAD_GET_CONTEXT,
        THREAD_SET_CONTEXT, TerminateProcess,
    };
    use windows::core::{PCWSTR, PWSTR};

    const PAGE: u64 = 0x1000;
    const INT3: u8 = 0xCC;
    /// The flag that stops a thread after its next instruction.
    const TRAP: u32 = 0x100;

    /// A handle this module opened, closed when dropped.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was opened here (or handed over by a debug event to be closed)
            // and nothing else closes it.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// The registers of a stopped thread, in either width.
    enum Registers {
        Wide(Box<Aligned>),
        Narrow(Box<WOW64_CONTEXT>),
    }

    /// The system wants this 16-byte aligned.
    #[repr(C, align(16))]
    struct Aligned(CONTEXT);

    impl Registers {
        fn of(thread: &Owned, wide: bool) -> Option<Registers> {
            if wide {
                let mut c = Box::new(Aligned(CONTEXT { ContextFlags: CONTEXT_ALL_AMD64, ..Default::default() }));
                // SAFETY: the thread is stopped at a debug event, and the context is ours, aligned
                // and the size the call writes.
                unsafe { GetThreadContext(thread.0, &mut c.0) }.ok()?;
                return Some(Registers::Wide(c));
            }
            let mut c = Box::new(WOW64_CONTEXT { ContextFlags: WOW64_CONTEXT_ALL, ..Default::default() });
            // SAFETY: as above, for a 32-bit thread.
            unsafe { Wow64GetThreadContext(thread.0, &mut *c) }.ok()?;
            Some(Registers::Narrow(c))
        }

        fn put(&self, thread: &Owned) {
            // SAFETY: the thread is still stopped, and the context is the one read from it with
            // only its next instruction and trap flag changed.
            let _ = unsafe {
                match self {
                    Registers::Wide(c) => SetThreadContext(thread.0, &c.0),
                    Registers::Narrow(c) => Wow64SetThreadContext(thread.0, &**c),
                }
            };
        }

        /// Go on from `at`, stopping after one instruction when `step`.
        fn resume_at(&mut self, at: u64, step: bool) {
            let trap = if step { TRAP } else { 0 };
            match self {
                Registers::Wide(c) => {
                    c.0.Rip = at;
                    c.0.EFlags |= trap;
                }
                Registers::Narrow(c) => {
                    c.Eip = at as u32;
                    c.EFlags |= trap;
                }
            }
        }

        fn get(&self, name: &str) -> Option<u64> {
            Some(match self {
                Registers::Wide(c) => match name {
                    "rax" => c.0.Rax,
                    "rbx" => c.0.Rbx,
                    "rcx" => c.0.Rcx,
                    "rdx" => c.0.Rdx,
                    "rsi" => c.0.Rsi,
                    "rdi" => c.0.Rdi,
                    "rbp" => c.0.Rbp,
                    "rsp" => c.0.Rsp,
                    "r8" => c.0.R8,
                    "r9" => c.0.R9,
                    "r10" => c.0.R10,
                    "r11" => c.0.R11,
                    "r12" => c.0.R12,
                    "r13" => c.0.R13,
                    "r14" => c.0.R14,
                    "r15" => c.0.R15,
                    _ => return None,
                },
                Registers::Narrow(c) => u64::from(match name {
                    "eax" => c.Eax,
                    "ebx" => c.Ebx,
                    "ecx" => c.Ecx,
                    "edx" => c.Edx,
                    "esi" => c.Esi,
                    "edi" => c.Edi,
                    "ebp" => c.Ebp,
                    "esp" => c.Esp,
                    _ => return None,
                }),
            })
        }
    }

    /// A process of the run: its handle (the system's own, closed by it), and where the module
    /// is in it.
    struct Debugged {
        handle: HANDLE,
        module: Option<u64>,
    }

    impl Debugged {
        fn read(&self, at: u64, len: usize) -> Option<Vec<u8>> {
            let mut b = vec![0u8; len];
            let mut done = 0usize;
            // SAFETY: `b` has room for the `len` bytes asked for; a bad address in the other
            // process is an error from the call.
            unsafe { ReadProcessMemory(self.handle, at as *const c_void, b.as_mut_ptr().cast(), len, Some(&mut done)) }.ok()?;
            (done == len).then_some(b)
        }

        fn write(&self, at: u64, bytes: &[u8]) {
            // SAFETY: `bytes` is read for its own length; the call checks the other process's side.
            unsafe {
                let _ = WriteProcessMemory(self.handle, at as *const c_void, bytes.as_ptr().cast(), bytes.len(), None);
                let _ = FlushInstructionCache(self.handle, Some(at as *const c_void), bytes.len());
            }
        }
    }

    /// The breakpoints of a run: each place's own byte, by its distance from the module's start.
    struct Breaks<'a> {
        t: &'a Trace<'a>,
        watched: HashMap<u64, &'a Watch>,
        own: HashMap<u64, u8>,
    }

    impl Breaks<'_> {
        /// Put a breakpoint at every place of the module, loaded at `base`, a page at a time.
        fn arm(&mut self, p: &Debugged, base: u64) {
            let mut old = PAGE_PROTECTION_FLAGS::default();
            // SAFETY: changes the protection of the module's own pages in a process we debug.
            let _ = unsafe { VirtualProtectEx(p.handle, base as *const c_void, self.t.size as usize, PAGE_EXECUTE_READWRITE, &mut old) };
            let mut pages: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for &r in self.t.places.iter().chain(self.watched.keys()).filter(|r| **r < self.t.size) {
                pages.entry(r / PAGE * PAGE).or_default().push(r);
            }
            for (page, places) in pages {
                let Some(mut b) = p.read(base + page, PAGE as usize) else { continue };
                for r in places {
                    if let Some(byte) = b.get_mut((r - page) as usize) {
                        self.own.entry(r).or_insert(*byte);
                        *byte = INT3;
                    }
                }
                p.write(base + page, &b);
            }
        }
    }

    fn value(terms: &[Term], regs: &Registers, p: &Debugged, moved: u64, wide: bool) -> Option<u64> {
        let fit = |v: u64| if wide { v } else { v & 0xffff_ffff };
        let mut s: Vec<u64> = Vec::new();
        for t in terms {
            let v = match t {
                Term::Register(r) => regs.get(r)?,
                Term::Number(n) => *n,
                Term::Address(a) => a.wrapping_add(moved),
                Term::Load(n) => {
                    let b = p.read(fit(s.pop()?), usize::from(*n).min(8))?;
                    b.iter().rev().fold(0u64, |v, b| v << 8 | u64::from(*b))
                }
                Term::Add | Term::Sub | Term::Mul => {
                    let (y, x) = (s.pop()?, s.pop()?);
                    match t {
                        Term::Add => x.wrapping_add(y),
                        Term::Sub => x.wrapping_sub(y),
                        _ => x.wrapping_mul(y),
                    }
                }
            };
            s.push(fit(v));
        }
        s.pop()
    }

    /// Whether the file a debug event names is the module; the event's handle is ours to close.
    fn is_module(file: HANDLE, module: &str) -> bool {
        if file.is_invalid() {
            return false;
        }
        let file = Owned(file);
        let mut b = [0u16; 1024];
        // SAFETY: `b` is ours and its length goes with it.
        let n = unsafe { GetFinalPathNameByHandleW(file.0, &mut b, GETFINALPATHNAMEBYHANDLE_FLAGS(0)) } as usize;
        let path = String::from_utf16_lossy(b.get(..n).unwrap_or_default());
        path.rsplit('\\').next().is_some_and(|name| name.eq_ignore_ascii_case(module))
    }

    fn wide_text(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    /// This process's environment with `more` over it, as the system takes one.
    fn environment(more: &BTreeMap<String, String>) -> Vec<u16> {
        let mut all: BTreeMap<String, (std::ffi::OsString, std::ffi::OsString)> =
            std::env::vars_os().map(|(k, v)| (k.to_string_lossy().to_uppercase(), (k, v))).collect();
        for (k, v) in more {
            all.insert(k.to_uppercase(), (k.into(), v.into()));
        }
        let mut out = Vec::new();
        for (k, v) in all.values() {
            out.extend(k.encode_wide().chain([u16::from(b'=')]).chain(v.encode_wide()).chain([0]));
        }
        out.push(0);
        out
    }

    /// See the other systems' [`trace`](super::trace).
    pub fn trace(t: &Trace<'_>) -> Result<Traced, ToolError> {
        let mut line = wide_text(std::ffi::OsStr::new(&command_line(t.argv)));
        let cwd = wide_text(t.cwd.as_os_str());
        let env = environment(t.env);
        let si = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: every pointer is to a buffer above that outlives the call, each ended by a zero
        // (the environment by two), and the command line is one the call may write to.
        unsafe {
            CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(line.as_mut_ptr())),
                None,
                None,
                false,
                DEBUG_PROCESS | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                Some(env.as_ptr().cast()),
                PCWSTR(cwd.as_ptr()),
                &si,
                &mut pi,
            )
        }
        .map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("{} couldn't be started: {e}", t.argv.first().map_or("the program", String::as_str))))?;
        let _held = (Owned(pi.hProcess), Owned(pi.hThread));
        let mut breaks = Breaks { t, watched: t.watches.iter().map(|w| (w.at, w)).collect(), own: HashMap::new() };
        let mut processes: HashMap<u32, Debugged> = HashMap::new();
        // Threads stepping over a watched place, whose breakpoint goes back after one instruction.
        let mut stepping: HashMap<u32, u64> = HashMap::new();
        let mut out = Traced::default();
        let started = Instant::now();
        loop {
            let ended = if (t.cancel)() {
                Some(ToolError::cancelled())
            } else if started.elapsed() > t.timeout {
                Some(ToolError::new(ErrorCode::TimedOut, format!("It ran out of time ({} s) while being followed.", t.timeout.as_secs())))
            } else {
                None
            };
            if let Some(e) = ended {
                for p in processes.values() {
                    // SAFETY: ends a process this run started.
                    let _ = unsafe { TerminateProcess(p.handle, 1) };
                }
                return Err(e);
            }
            let mut ev = DEBUG_EVENT::default();
            // SAFETY: `ev` is ours; no event within the time is an error from the call.
            if unsafe { WaitForDebugEvent(&mut ev, 200) }.is_err() {
                continue;
            }
            let mut status: NTSTATUS = DBG_CONTINUE;
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    // SAFETY: the event's code says this is the union's member.
                    let i = unsafe { ev.u.CreateProcessInfo };
                    let base = i.lpBaseOfImage as u64;
                    let mut p = Debugged { handle: i.hProcess, module: None };
                    if is_module(i.hFile, t.module) {
                        p.module = Some(base);
                        out.loaded = true;
                        breaks.arm(&p, base);
                    }
                    processes.insert(ev.dwProcessId, p);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    // SAFETY: as above.
                    let i = unsafe { ev.u.LoadDll };
                    let base = i.lpBaseOfDll as u64;
                    if is_module(i.hFile, t.module)
                        && let Some(p) = processes.get_mut(&ev.dwProcessId)
                    {
                        p.module = Some(base);
                        out.loaded = true;
                        breaks.arm(p, base);
                    }
                }
                EXCEPTION_DEBUG_EVENT => {
                    // SAFETY: as above.
                    let r = unsafe { ev.u.Exception }.ExceptionRecord;
                    let at = r.ExceptionAddress as u64;
                    let is = |a: NTSTATUS, b: NTSTATUS| r.ExceptionCode == a || r.ExceptionCode == b;
                    if is(EXCEPTION_BREAKPOINT, STATUS_WX86_BREAKPOINT) {
                        let here = processes.get(&ev.dwProcessId).and_then(|p| Some((p, p.module?)));
                        if let Some((p, base)) = here
                            && let Some(place) = at.checked_sub(base)
                            && let Some(&own) = breaks.own.get(&place)
                        {
                            p.write(at, &[own]);
                            // SAFETY: opens a thread of the event's process for its registers.
                            let thread = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, false, ev.dwThreadId) }.map(Owned);
                            if let Ok(thread) = thread
                                && let Some(mut regs) = Registers::of(&thread, t.wide)
                            {
                                let watch = breaks.watched.get(&place);
                                if let Some(w) = watch {
                                    out.hits_total += 1;
                                    if out.hits.len() < t.max_hits {
                                        let moved = base.wrapping_sub(t.base);
                                        out.hits.push(Hit { at: place, values: w.show.iter().map(|e| value(e, &regs, p, moved, t.wide)).collect() });
                                    }
                                } else {
                                    out.ran.push(place);
                                }
                                regs.resume_at(at, watch.is_some());
                                if watch.is_some() {
                                    stepping.insert(ev.dwThreadId, at);
                                }
                                regs.put(&thread);
                            }
                        }
                    } else if is(EXCEPTION_SINGLE_STEP, STATUS_WX86_SINGLE_STEP) && stepping.contains_key(&ev.dwThreadId) {
                        if let (Some(at), Some(p)) = (stepping.remove(&ev.dwThreadId), processes.get(&ev.dwProcessId)) {
                            p.write(at, &[INT3]);
                        }
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    if ev.dwProcessId == pi.dwProcessId {
                        // SAFETY: as above.
                        out.exit = unsafe { ev.u.ExitProcess }.dwExitCode as i32;
                    }
                    processes.remove(&ev.dwProcessId);
                }
                _ => {}
            }
            // SAFETY: goes on from the event just handled, on the thread that started the run.
            let _ = unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status) };
            if ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && processes.is_empty() {
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_quoted_as_windows_programs_read_them() {
        let line = |a: &[&str]| command_line(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert_eq!(line(&["a.exe", "/c", "x y", ""]), "a.exe /c \"x y\" \"\"");
        assert_eq!(line(&[r#"say "hi""#, r"C:\with space\"]), r#""say \"hi\"" "C:\with space\\""#);
    }

    /// A real program, in each width: its first instruction is run and noted once, a watched place
    /// gives its values wherever the program was loaded, and it still ends as it would alone.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn a_programs_places_and_values_are_seen_and_it_still_runs() {
        let root = std::env::var("SystemRoot").unwrap();
        for (dir, wide) in [("System32", true), ("SysWOW64", false)] {
            let exe = Path::new(&root).join(dir).join("where.exe");
            let Ok(b) = std::fs::read(&exe) else { continue };
            let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
            let pe = u32_at(0x3c) as usize;
            let entry = u64::from(u32_at(pe + 40));
            let base = if wide { u64::from_le_bytes(b[pe + 48..pe + 56].try_into().unwrap()) } else { u64::from(u32_at(pe + 52)) };
            let argv = [exe.display().to_string(), "no-such-program-here".to_string()];
            let sp = if wide { "rsp" } else { "esp" };
            let run = |places: &[u64], watches: &[Watch]| {
                let t = Trace {
                    argv: &argv,
                    cwd: Path::new(&root),
                    env: &BTreeMap::new(),
                    module: "WHERE.EXE",
                    base,
                    size: u64::from(u32_at(pe + 80)),
                    wide,
                    places,
                    watches,
                    max_hits: 5,
                    timeout: Duration::from_secs(60),
                    cancel: &|| false,
                };
                trace(&t).unwrap()
            };
            let seen = run(&[entry], &[]);
            assert_eq!((seen.loaded, seen.ran.as_slice(), seen.exit), (true, &[entry][..], 1), "{dir}");
            // The module's first two bytes, at its address in the file, are MZ where it is now.
            let header = vec![Term::Address(base), Term::Load(2)];
            let above = vec![Term::Register(sp.into()), Term::Number(8), Term::Add, Term::Register(sp.into()), Term::Sub];
            let bad = vec![Term::Number(0), Term::Load(4)];
            let seen = run(&[], &[Watch { at: entry, show: vec![header, above, bad] }]);
            assert_eq!((seen.hits_total, seen.exit), (1, 1), "{dir}");
            assert_eq!(seen.hits, [Hit { at: entry, values: vec![Some(0x5A4D), Some(8), None] }], "{dir}");
        }
    }
}

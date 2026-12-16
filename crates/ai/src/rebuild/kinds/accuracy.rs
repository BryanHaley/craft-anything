//! High accuracy mode ([`craft_anything_engine::accuracy`]): three analysis phases before the
//! build (symbols, interfaces, routines), then proof that the build matches. [`AccuracyCheck`]
//! holds a build to it: the phases' files are there and readable, the build's own program writes
//! its interfaces with `--interfaces <file>` and they match the original's exactly, and it runs
//! every routine case with `--routine-tests <file>` and every case passes. A .NET rebuild (a Unity
//! game rebuilt from ILSpy's C#) may instead name its compiled assembly and each routine's method:
//! the check then calls those methods with each case by reflection (`managed_run`).

use super::screenshot::{NO_PROGRAM, OwnRun, run_with};
use super::*;
use craft_anything_engine::accuracy::{self, Interfaces, Routine, RoutineReport, Routines};
use craft_anything_engine::managed_run::{self, MethodCall};
use craft_anything_engine::workspace::Claim;

/// What a first brief adds in high accuracy mode. "Never invent code" comes first: in the lz4 run
/// Qwen recalled XXH32 from memory (wrongly) instead of reading the original's.
pub const ACCURACY_BRIEF: &str = "\n\nHigh accuracy mode is on: the build must prove it behaves like the original, not only look like it.\n\
Never invent code. Every routine you write translates a routine you decompiled from the original, and says which one: put its address or name in a comment above it and in app/accuracy/map.json. Don't write an algorithm the way it usually goes, from memory, even a well-known one (a checksum, a hash, a codec): read the original's own code, or emulate it, and translate what it does. Only glue may be new (argument parsing, file and console I/O, the program's entry), and the map says why for each.\n\
Work in three phases first, each its own checklist step, in this order, as the first three steps of your checklist: \"Symbol analysis: name what matters, in app/accuracy/symbols.md\", \"Interface analysis: exact layouts, in app/accuracy/interfaces.json\", \"Routine analysis: cases from the original, in app/accuracy/routines.json\". Until symbols.md names things and every routine in routines.json has a case taken from the original, writes to app/ (other than app/accuracy/) are refused; scratch/ is always open for notes and probes.\n\
1. Symbol analysis: if the program carries debug information (native_types_list says), start from it: its types and their layouts (native_type_show) are the names and structs this phase looks for, and the interface phase's struct layouts too, exact. Then decompile the parts that matter and name the functions, structs and their members, globals and locals you work out (native_name_set with confidence and evidence, native_struct_define then native_type_apply, native_variable_rename). Write app/accuracy/symbols.md: one line per name, where it is, and how sure you are; write each routine as `- fn FUN_00401000: hash_xxh32 (confirmed)`, as the check looks for every `fn` line's translation.\n\
2. Interface analysis: find the important interfaces (file formats and saved data, network messages, structs passed between parts, function signatures, the controls) and write each one's exact layout to app/accuracy/interfaces.json: {\"version\": 1, \"interfaces\": [{\"name\": \"save header\", \"kind\": \"save\", \"size\": 16, \"source\": \"FUN_00439400\", \"fields\": [{\"name\": \"magic\", \"offset\": 0, \"size\": 4, \"type\": \"char[4]\"}]}]}.\n\
3. Routine analysis: pick the important routines (the rules it runs on: damage, movement, scoring, parsing, encoding) and write cases for each to app/accuracy/routines.json: {\"version\": 1, \"routines\": [{\"name\": \"grab damage\", \"address\": \"0x487432\", \"summary\": \"what it does\", \"cases\": [{\"input\": {\"rnd\": 0.5}, \"output\": 15, \"how\": \"emulated\"}]}]}. Take each output from the original, and say how in how: emulated (native_function_emulate runs one of its functions on an emulated CPU with the inputs you give, without running the program; answer the imports it calls with imports), ran (build_program_run runs the original with exact arguments; with runtime study on, Frida calls one of its functions in a running copy: frida_session_begin with mode=spawn and the original's program, frida_script_run with a script whose rpc.exports wraps the function (new NativeFunction(Process.mainModule.base.add(0x1000), 'int', ['int', 'int']) and returns what it gives: the offset is the function's address minus the program's image base, as a program may load elsewhere), frida_session_continue if it must run first, then frida_script_call with each case's inputs; for a .NET program or Unity game, managed_method_run calls its methods in the original assembly, e.g. *_Data/Managed/Assembly-CSharp.dll) or read (worked out from its code exactly, only as an extra case: every routine needs at least one emulated or ran case). Cover the sizes and shapes its inputs come in, not only small ones: empty, tiny, exactly one block or buffer, many blocks, the largest it takes, and data that doesn't compress or match; a behaviour that depends on size (a block size chosen from the input's) shows only across sizes.\n\
Then build from those files: translate each routine, and write app/accuracy/map.json: {\"version\": 1, \"functions\": [{\"name\": \"compress_block\", \"file\": \"src/block.rs\", \"original\": \"FUN_1400295e0\"}, {\"name\": \"main\", \"file\": \"src/main.rs\", \"glue\": \"argument parsing\"}]}, one entry for every function you write. The --routine-tests program tests the build's own types and functions (include its modules with #[path] or link them), never copies of them kept for the tests; it takes every expected value from routines.json, never from a literal in its own code, and compares every value the same way. Give the app's program two options the checks run: --interfaces <file> writes your build's layouts of the same interfaces in the same shape, and --routine-tests <file> runs every case in app/accuracy/routines.json against your version of each routine and writes {\"version\": 1, \"results\": [{\"routine\": \"grab damage\", \"case\": 0, \"passed\": true, \"detail\": \"what yours gave, when it differs\"}]}. A .NET build (C#, e.g. a Unity game rebuilt from ILSpy's output) may instead add \"build_assembly\": \"<its compiled .dll, relative to app/>\" to routines.json and give each routine \"method\": {\"type\": \"Namespace.Type\", \"method\": \"Name\"}: the check then calls each case on that method (input: the arguments as an array, or {\"args\": [..], \"fields\": {..}}), so it needs no --routine-tests. The accuracy check fails until every interface matches exactly, every case passes, and every function maps to the original or is glue. Last, an audit goes through each function in map.json line by line against the original's routine (your own model, one function at a time; the check keeps its own record): every difference it finds fails the build until the function does what the original does.";

/// High accuracy's brief for an instruction matching build: its rule and three analysis phases,
/// without how a new program is built and checked (the matching build is the original's own,
/// rewritten in C, and its check is [`super::matching::MatchCheck`]).
pub fn accuracy_phases() -> &'static str {
    ACCURACY_BRIEF
        .split_once(
            "
Then build from those files",
        )
        .map_or(ACCURACY_BRIEF, |(phases, _)| phases)
}

/// What a brief adds when High accuracy files are still missing as a build starts (or carries
/// on): which phase each belongs to, in order. Empty when they're all there.
pub fn missing_phase_files(app: &std::path::Path) -> String {
    let dir = app.join(accuracy::DIR);
    let missing: Vec<String> = [(accuracy::SYMBOLS, "symbol analysis"), (accuracy::INTERFACES, "interface analysis"), (accuracy::ROUTINES, "routine analysis")]
        .iter()
        .filter(|(file, _)| std::fs::metadata(dir.join(file)).map_or(true, |m| m.len() == 0))
        .map(|(file, phase)| format!("app/{}/{file} ({phase})", accuracy::DIR))
        .collect();
    if missing.is_empty() {
        return String::new();
    }
    format!("\n\nStill missing for High accuracy mode, in this order: {}. Finish these before the rebuild's own files.", missing.join(", "))
}

pub struct AccuracyCheck;

impl AccuracyCheck {
    pub const ID: &'static str = "accuracy";
}

impl Check for AccuracyCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    /// High accuracy mode on a program on this computer.
    fn applies(&self, cx: &CheckCx) -> bool {
        matches!(cx.ws.manifest.target, TargetRef::Local { .. }) && cx.accurate()
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let dir = cx.ws.app_dir().join(accuracy::DIR);
        let mut problems: Vec<String> = Vec::new();
        let mut claims: Vec<Claim> = Vec::new();
        let symbols = std::fs::read_to_string(dir.join(accuracy::SYMBOLS)).unwrap_or_default();
        if symbols.trim().is_empty() {
            problems.push(format!("app/{}/{} (the symbol analysis) is missing or empty.", accuracy::DIR, accuracy::SYMBOLS));
        }
        let interfaces = accuracy::read::<Interfaces>(&dir.join(accuracy::INTERFACES)).map_err(|e| problems.push(format!("Interface analysis: {e}."))).ok();
        let routines = accuracy::read::<Routines>(&dir.join(accuracy::ROUTINES)).map_err(|e| problems.push(format!("Routine analysis: {e}."))).ok();
        if interfaces.as_ref().is_some_and(|i| i.interfaces.is_empty()) {
            problems.push("app/accuracy/interfaces.json lists no interfaces.".into());
        }
        if let Some(r) = &routines {
            if r.routines.is_empty() {
                problems.push("app/accuracy/routines.json lists no routines.".into());
            }
            for routine in r.routines.iter().filter(|r| r.cases.is_empty() || r.cases.iter().any(|c| !accuracy::HOW.contains(&c.how.as_str()))) {
                problems.push(format!("Routine {:?} needs at least one case, each with how: ran, emulated or read.", routine.name));
            }
            if r.build_assembly.is_some() && r.routines.iter().all(|r| r.method.is_none()) {
                problems.push("routines.json names build_assembly, but no routine names its method.".into());
            }
        }
        // Nothing invented: each function the build wrote maps to one of the original's routines
        // (or is glue, with a reason), and each routine symbols.md lists has a translation.
        let app = cx.ws.app_dir();
        let (defined, unread) = source_functions(&app, &cx.store_dir(), &cx.stop());
        match accuracy::read::<accuracy::FunctionMap>(&dir.join(accuracy::MAP)) {
            Ok(mut map) => {
                // A file nobody could read (no clang, a missing header) says nothing about its
                // functions: its map entries aren't "not in the source".
                map.functions.retain(|m| !unread.iter().any(|(f, _)| *f == m.file));
                let gaps = accuracy::compare_map(&defined, &map, &accuracy::symbol_routines(&symbols));
                claims.push(Claim::new(
                    "Every function translates one of the original's routines (or is glue)",
                    gaps.is_empty(),
                    gaps.iter().take(20).cloned().collect::<Vec<_>>().join("; "),
                ));
                if !gaps.is_empty() {
                    // All of them, where the builder can read them: the note shows 8, and the xv6
                    // builder spent an hour working out the other 169 from its own scripts.
                    let file = cx.ws.checks_dir().join(format!("round-{round}")).join("map-gaps.txt");
                    let listed = file.strip_prefix(&cx.ws.root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
                    let written = std::fs::create_dir_all(cx.ws.checks_dir().join(format!("round-{round}")))
                        .and_then(|()| std::fs::write(&file, gaps.join("\n") + "\n"))
                        .is_ok();
                    problems.push(format!(
                        "{} gaps between the build's functions and the original's{}: {}.",
                        gaps.len(),
                        if written && gaps.len() > 8 { format!(" (all of them in {listed})") } else { String::new() },
                        gaps.iter().take(8).cloned().collect::<Vec<_>>().join("; ")
                    ));
                }
            }
            Err(e) if !defined.is_empty() => problems.push(format!("The map from the build's functions to the original's: {e}.")),
            Err(_) => {}
        }
        let checks = cx.ws.checks_dir().join(format!("round-{round}"));
        // The build's interfaces, compared exactly.
        if let Some(original) = interfaces.as_ref().filter(|i| !i.interfaces.is_empty()) {
            match run_with(cx, "--interfaces", &checks.join("interfaces.json"))? {
                OwnRun::NoProgram => problems.push(NO_PROGRAM.to_string()),
                OwnRun::NoFile(why) => problems.push(format!("The program didn't write its interfaces with --interfaces.{why}")),
                OwnRun::Saved { bytes, .. } => match serde_json::from_slice::<Interfaces>(&bytes) {
                    Ok(rebuild) => {
                        let diff = accuracy::compare_interfaces(original, &rebuild);
                        for i in &original.interfaces {
                            let mine: Vec<&String> =
                                diff.iter().filter(|d| d.starts_with(&format!("{}:", i.name)) || d.starts_with(&format!("{} field", i.name))).collect();
                            let detail = mine.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; ");
                            claims.push(Claim::new(format!("Interface {} matches the original exactly", i.name), mine.is_empty(), detail));
                        }
                        if !diff.is_empty() {
                            problems.push(format!("{} interface differences: {}.", diff.len(), diff.iter().take(8).cloned().collect::<Vec<_>>().join("; ")));
                        }
                    }
                    Err(e) => problems.push(format!("The program's --interfaces file doesn't have the expected shape: {e}.")),
                },
            }
        }
        // A .NET build's routines named by method: each case called on its method.
        let assembly = routines.as_ref().and_then(|r| r.build_assembly.as_ref()).map(|a| cx.ws.app_dir().join(a));
        let by_method = |r: &&Routine| assembly.is_some() && r.method.is_some();
        if let (Some(original), Some(assembly)) = (routines.as_ref(), assembly.as_ref()) {
            let named: Vec<&Routine> = original.routines.iter().filter(by_method).collect();
            if !named.is_empty() {
                let failed = managed_cases(cx, assembly, &named, &mut claims, &mut problems)?;
                if failed > 0 {
                    problems.push(format!("{failed} routine cases called on the build's .NET methods don't give the original's output."));
                }
            }
        }
        // The original's other routine cases, run by the build's program.
        let rest = routines.as_ref().map(|r| Routines { routines: r.routines.iter().filter(|x| !by_method(x)).cloned().collect(), ..r.clone() });
        if let Some(original) = rest.as_ref().filter(|r| !r.routines.is_empty()) {
            match run_with(cx, "--routine-tests", &checks.join("routine-tests.json"))? {
                OwnRun::NoProgram => problems.push(NO_PROGRAM.to_string()),
                OwnRun::NoFile(why) => problems.push(format!("The program didn't write a report with --routine-tests.{why}")),
                OwnRun::Saved { bytes, .. } => match serde_json::from_slice::<RoutineReport>(&bytes) {
                    Ok(report) => {
                        let mut failed = 0usize;
                        for r in &original.routines {
                            for (i, _) in r.cases.iter().enumerate() {
                                let got = report.results.iter().find(|x| x.routine == r.name && x.case == i);
                                let (passed, detail) = match got {
                                    Some(x) => (x.passed, x.detail.clone()),
                                    None => (false, "not run".to_string()),
                                };
                                failed += usize::from(!passed);
                                if claims.len() < 200 {
                                    claims.push(Claim::new(format!("{} case {} gives the original's output", r.name, i + 1), passed, detail));
                                }
                            }
                        }
                        if failed > 0 {
                            problems.push(format!("{failed} routine cases don't give the original's output (or weren't run)."));
                        }
                    }
                    Err(e) => problems.push(format!("The program's --routine-tests report doesn't have the expected shape: {e}.")),
                },
            }
        }
        let passed = problems.is_empty();
        let note = if passed {
            let (n, c) = routines.as_ref().map_or((0, 0), |r| (r.routines.len(), r.routines.iter().map(|r| r.cases.len()).sum()));
            format!(
                "Every interface matches the original exactly ({}), and all {c} cases of {n} routines give the original's output.",
                interfaces.as_ref().map_or(0, |i| i.interfaces.len())
            )
        } else {
            format!("{} {}", problems.join(" "), ACCURACY_CONTRACT)
        };
        let note = if unread.is_empty() { note } else { format!("{note} {}", unread_note(&unread)) };
        Ok(CheckResult { claims, ..CheckResult::new(self.id(), round, passed, note) })
    }
}

/// What the check says about files it couldn't read for their functions: their functions weren't
/// compared, which isn't a failure of the build.
fn unread_note(unread: &[(String, String)]) -> String {
    let shown: Vec<String> = unread.iter().take(5).map(|(f, why)| format!("{f} ({why})")).collect();
    let more = unread.len().saturating_sub(shown.len());
    format!(
        "Couldn't read {} file(s) for their functions, so their functions weren't compared with map.json: {}{}.",
        unread.len(),
        shown.join("; "),
        if more > 0 { format!(" and {more} more") } else { String::new() }
    )
}

/// The functions the build's source defines, with their files relative to app/, and the files that
/// couldn't be read with why: Rust, Go, Python, JavaScript and TypeScript by their keywords; C, C++
/// and C# through clang's and Roslyn's syntax trees ([`craft_anything_engine::source_fns`]). Build
/// output, dependencies, tests and app/accuracy/ are left out.
fn source_functions(app: &std::path::Path, store: &std::path::Path, stop: &CheckStop) -> (Vec<NamedInFile>, Vec<NamedInFile>) {
    let mut out = keyword_functions(app);
    let compiled = compiled_sources(app);
    if compiled.is_empty() {
        return (out, Vec::new());
    }
    let s = stop.clone();
    let limit = stop.time_left().map_or(SOURCE_READ_LIMIT, |left| SOURCE_READ_LIMIT.min(left));
    let read = craft_anything_engine::source_fns::read(app, &compiled, store, limit, std::sync::Arc::new(move || s.paused()));
    out.extend(read.functions.into_iter().map(|f| (f.name, f.file)));
    (out, read.unread)
}

/// A function's name and its file (relative to app/); for an unread file, the file and why.
type NamedInFile = (String, String);

/// How long reading the C, C++ and C# files may take in one check.
const SOURCE_READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);

/// The C, C++ and C# files under app/, outside the folders the keyword reader skips too.
fn compiled_sources(app: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(app.to_path_buf(), 0u8)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if depth < 8 && !SOURCE_SKIP.contains(&name.as_str()) && !name.starts_with('.') {
                    stack.push((path, depth + 1));
                }
            } else if craft_anything_engine::source_fns::reads(&path) && out.len() < 2000 {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Folders no function reader looks in: build output, dependencies, tests, the accuracy files.
const SOURCE_SKIP: &[&str] = &["target", "node_modules", "dist", "build", ".git", "tests", "test", "accuracy", "vendor", "Original", "obj", "bin"];

/// The functions of the files read by their keywords (Rust, Go, Python, JavaScript, TypeScript,
/// GDScript). A Godot rebuild's .gd files weren't read, so every function of SCZ's map was "not
/// in the source", and its builder gave up on the check as one that can't read Godot's language.
fn keyword_functions(app: &std::path::Path) -> Vec<(String, String)> {
    const SKIP: &[&str] = SOURCE_SKIP;
    const SOURCE: &[&str] = &["rs", "go", "py", "js", "ts", "mjs", "gd"];
    let mut out = Vec::new();
    let mut stack = vec![(app.to_path_buf(), 0u8)];
    let mut files = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if depth < 8 && !SKIP.contains(&name.as_str()) && !name.starts_with('.') {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !path.extension().and_then(|x| x.to_str()).is_some_and(|x| SOURCE.contains(&x)) || files >= 2000 {
                continue;
            }
            files += 1;
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let rel = path.strip_prefix(app).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or(name);
            out.extend(accuracy::defined_functions(&text).into_iter().map(|f| (f, rel.clone())));
        }
    }
    out
}

/// Call each case of `routines` on its method in the build's .NET `assembly`, adding a claim per
/// case. Returns how many failed; a run that couldn't start is one problem, not a failure per case.
fn managed_cases(
    cx: &CheckCx,
    assembly: &std::path::Path,
    routines: &[&Routine],
    claims: &mut Vec<Claim>,
    problems: &mut Vec<String>,
) -> Result<usize, ToolError> {
    let mut calls = Vec::new();
    let mut which = Vec::new();
    for r in routines {
        let Some(m) = &r.method else { continue };
        for (i, case) in r.cases.iter().enumerate() {
            calls.push(MethodCall::for_case(&m.type_name, &m.method, &case.input));
            which.push((r.name.clone(), i, case.output.clone()));
        }
    }
    let calls: Vec<MethodCall> = calls.into_iter().take(managed_run::MAX_CALLS).collect();
    let stop = cx.stop();
    let timeout = stop.time_left().map_or(MANAGED_LIMIT, |left| MANAGED_LIMIT.min(left));
    stop.check()?;
    let store = cx.store_dir();
    let results = match managed_run::run(&store, assembly, &[], &calls, timeout, move || stop.paused()) {
        Ok(r) => r,
        Err(e) => {
            problems.push(format!("The build's .NET routines couldn't be called: {}", e.message));
            return Ok(0);
        }
    };
    let mut failed = 0usize;
    for ((name, i, expected), result) in which.iter().zip(results.iter().map(Some).chain(std::iter::repeat(None))) {
        let (passed, detail) = match result.map(managed_run::outcome_of) {
            Some(Ok(got)) if managed_run::same(expected, &got) => (true, String::new()),
            Some(Ok(got)) => (false, format!("gave {got}, the original {expected}")),
            Some(Err(why)) => (false, why),
            None => (false, "not run (over the limit of calls in one run)".to_string()),
        };
        failed += usize::from(!passed);
        if claims.len() < 200 {
            claims.push(Claim::new(format!("{name} case {} gives the original's output", i + 1), passed, detail));
        }
    }
    Ok(failed)
}

/// The most a run of the build's .NET methods may take (the first also builds the helper).
const MANAGED_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// What the note ends with when the check fails: where the contract is.
pub const ACCURACY_CONTRACT: &str = "High accuracy mode needs app/accuracy/symbols.md, interfaces.json and routines.json, and the program's --interfaces <file> and --routine-tests <file> options (a .NET build may name build_assembly and each routine's method instead of --routine-tests).";

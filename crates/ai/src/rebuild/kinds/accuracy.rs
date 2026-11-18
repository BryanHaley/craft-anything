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

/// What a first brief adds in high accuracy mode.
pub const ACCURACY_BRIEF: &str = "\n\nHigh accuracy mode is on: the build must prove it behaves like the original, not only look like it. Before you build, work in three phases, each its own checklist step, finishing each one's file before the next:\n\
1. Symbol analysis: decompile the parts that matter and name the functions, structs and their members, globals and locals you work out (native_name_set with confidence and evidence, native_struct_define then native_type_apply, native_variable_rename). Write app/accuracy/symbols.md: each name, where it is, and how sure you are.\n\
2. Interface analysis: find the important interfaces (file formats and saved data, network messages, structs passed between parts, function signatures, the controls) and write each one's exact layout to app/accuracy/interfaces.json: {\"version\": 1, \"interfaces\": [{\"name\": \"save header\", \"kind\": \"save\", \"size\": 16, \"source\": \"FUN_00439400\", \"fields\": [{\"name\": \"magic\", \"offset\": 0, \"size\": 4, \"type\": \"char[4]\"}]}]}.\n\
3. Routine analysis: pick the important routines (the rules it runs on: damage, movement, scoring, parsing) and write cases for each to app/accuracy/routines.json: {\"version\": 1, \"routines\": [{\"name\": \"grab damage\", \"address\": \"0x487432\", \"summary\": \"what it does\", \"cases\": [{\"input\": {\"rnd\": 0.5}, \"output\": 15, \"how\": \"read\"}]}]}. Take each output from the original, and say how in how: emulated (native_function_emulate runs one of its functions on an emulated CPU with the inputs you give, without running the program; answer the imports it calls with imports), ran (Frida's tools call the function in a running copy; for a .NET program or Unity game, managed_method_run calls its methods in the original assembly, e.g. *_Data/Managed/Assembly-CSharp.dll) or read (worked out from its code exactly, only when neither can run it).\n\
Then build from those files, and give the app's program two options the checks run: --interfaces <file> writes your build's layouts of the same interfaces in the same shape, and --routine-tests <file> runs every case in app/accuracy/routines.json against your version of each routine and writes {\"version\": 1, \"results\": [{\"routine\": \"grab damage\", \"case\": 0, \"passed\": true, \"detail\": \"what yours gave, when it differs\"}]}. A .NET build (C#, e.g. a Unity game rebuilt from ILSpy's output) may instead add \"build_assembly\": \"<its compiled .dll, relative to app/>\" to routines.json and give each routine \"method\": {\"type\": \"Namespace.Type\", \"method\": \"Name\"}: the check then calls each case on that method (input: the arguments as an array, or {\"args\": [..], \"fields\": {..}}), so it needs no --routine-tests. The accuracy check fails until every interface matches exactly and every case passes.";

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
        Ok(CheckResult { claims, ..CheckResult::new(self.id(), round, passed, note) })
    }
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

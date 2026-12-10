//! A module rebuilt whole (step 10's `rebuild = "whole"` entries: Rust, Go, Swift, Delphi and
//! Free Pascal, Visual Basic 6, .NET, Java): the module's own build command makes it from the
//! rebuild's source, and the output is scored against the original module, function by function
//! or unit by unit, as `native_instructions_compare` scores them. The command, the output and
//! the last score are kept in the module's folder (`whole.json`), so each check round builds and
//! scores it again from there.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::tools::build_tools::{workspace, write_checked};
use crate::tools::native_common::spec;
use craft_anything_evidence::{Confidence, ErrorCode, Limitation, Subject, ToolError};
use craft_anything_platform::process::{Process, printable_command};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The tool's id.
pub const WHOLE_TOOL: &str = "native_reasm_whole";
/// The record in the module's folder.
pub const WHOLE: &str = "whole.json";
const WHOLE_VERSION: u32 = 1;
const DEFAULT_SECONDS: u64 = 1_800;
const MAX_SECONDS: u64 = 3_600;
const MAX_ARGS: usize = 256;
/// Most of the build's output kept.
const MAX_OUTPUT: usize = 4_000;
/// Rows of the score kept in the result, worst first.
const ROWS: usize = 40;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        WHOLE_TOOL,
        "Rebuild a module whole",
        "Build a module whole with its own build command and score it against the original module (instruction matching for a module whose toolchain rebuilds it whole: Rust, Go, Swift, Delphi and Free Pascal, Visual Basic 6, .NET, Java; native_toolchain_identify's matching.rebuild says whole). folder is the module's folder (app/match/<module>, absolute); original the original module; command the build's program and arguments (a build script such as build.cmd works), run in cwd (the folder when left out) with env; output the file it makes (relative to the folder, or absolute). The build has seconds (default 1800, at most 3600). The output is scored as native_instructions_compare scores it: machine code function by function, IL, bytecode and P-code unit by unit. The command, output and score are kept in folder/whole.json; with only folder the tool builds and scores again from there, which is what each matching check round does. A build that fails or makes no output is reported with its output, never scored. Runs the command you give (Deep mode).",
        "Build a module from its rebuilt source with its own build command, and score it against the original.",
        Toolset::Native,
        Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        Requires::Nothing,
        schema_of::<Params>,
        native_reasm_whole,
    )]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// The module's folder (app/match/<module>, absolute).
    pub folder: String,
    /// The original module (absolute); whole.json's when left out.
    #[serde(default)]
    pub original: Option<String>,
    /// The build's program and arguments; whole.json's when left out.
    #[serde(default)]
    pub command: Vec<String>,
    /// The folder the build runs in (absolute); the module's folder when left out.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Environment the build needs.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The file the build makes (relative to the folder, or absolute); whole.json's when left out.
    #[serde(default)]
    pub output: Option<String>,
    /// The build's time limit (at most 3600).
    #[serde(default)]
    pub seconds: Option<u64>,
}

/// `whole.json`: how the module is built, and its last score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct WholeRecord {
    pub version: u32,
    pub original: String,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<WholeScore>,
}

/// One build's score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WholeScore {
    pub percent: f64,
    pub matched: u64,
    pub out_of: u64,
    pub functions: u64,
    pub exact: u64,
}

/// Read a module folder's `whole.json`; `None` when it has none.
pub fn read_whole(folder: &Path) -> Option<WholeRecord> {
    let bytes = std::fs::read(folder.join(WHOLE)).ok()?;
    serde_json::from_slice::<WholeRecord>(&bytes).ok().filter(|r| r.version <= WHOLE_VERSION)
}

fn excerpt(text: &str) -> String {
    let t = text.trim();
    if t.len() <= MAX_OUTPUT {
        return t.to_string();
    }
    let mut cut = t.len() - MAX_OUTPUT;
    while !t.is_char_boundary(cut) {
        cut += 1;
    }
    format!("…{}", &t[cut..])
}

/// The record this call builds with: what it gives over what the folder keeps.
fn merged(p: &Params, kept: Option<WholeRecord>) -> Result<WholeRecord, ToolError> {
    let mut r = kept.unwrap_or(WholeRecord { version: WHOLE_VERSION, ..Default::default() });
    if let Some(o) = &p.original {
        r.original = o.clone();
    }
    if !p.command.is_empty() {
        r.command = p.command.clone();
        r.cwd = p.cwd.clone();
        r.env = p.env.clone();
    }
    if let Some(o) = &p.output {
        r.output = o.clone();
    }
    if r.original.is_empty() || r.command.is_empty() || r.output.is_empty() {
        return Err(ToolError::invalid("give original, command and output: the folder has no whole.json that names them"));
    }
    if r.command.len() > MAX_ARGS {
        return Err(ToolError::invalid(format!("command can have at most {MAX_ARGS} arguments")));
    }
    if !Path::new(&r.original).is_absolute() {
        return Err(ToolError::invalid(format!("{} isn't an absolute path", r.original)));
    }
    r.version = WHOLE_VERSION;
    Ok(r)
}

/// One run of the build: its output text, or why it didn't build (as the result says it).
fn build_once(ctx: &Ctx<'_>, rec: &WholeRecord, cwd: &Path, output: &Path, seconds: u64) -> Result<Result<String, Value>, ToolError> {
    let Some((program, args)) = rec.command.split_first() else { return Err(ToolError::invalid("command is empty")) };
    let line = printable_command(std::ffi::OsStr::new(program), args);
    // A stale output never passes for this build's.
    let _ = std::fs::remove_file(output);
    let mut proc = Process::new(program).args(args).cwd(cwd.to_path_buf()).timeout(Duration::from_secs(seconds)).stdout_cap(256 << 10).stderr_cap(256 << 10);
    for (k, v) in &rec.env {
        proc = proc.env(k, v);
    }
    let cancel = ctx.cancel.clone();
    proc = proc.cancel_when(move || cancel.is_cancelled());
    let failed = |why: String, detail: String| -> Value { json!({"built": false, "command": line, "why": why, "output": excerpt(&detail)}) };
    Ok(match proc.run() {
        Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
        Err(e) => Err(failed(
            match e.code {
                ErrorCode::TimedOut => format!("the build ran out of its {seconds} s"),
                ErrorCode::EngineMissing => format!("{program:?} couldn't be started"),
                _ => "the build couldn't be run".into(),
            },
            e.message,
        )),
        Ok(out) if !out.success => Err(failed(format!("the build failed (exit {:?})", out.code), format!("{}\n{}", out.stdout_text(), out.stderr_text()))),
        Ok(_) if !output.is_file() => Err(failed(format!("the build succeeded but made no {}", output.display()), String::new())),
        Ok(out) => Ok(excerpt(&format!("{}\n{}", out.stdout_text(), out.stderr_text()))),
    })
}

fn native_reasm_whole(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params.clone())?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid(format!("{:?} isn't an absolute path", p.folder)));
    }
    std::fs::create_dir_all(&folder).map_err(|e| ToolError::io(folder.display().to_string(), e))?;
    let seconds = p.seconds.unwrap_or(DEFAULT_SECONDS);
    if seconds == 0 || seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds can be 1 to {MAX_SECONDS}")));
    }
    let mut rec = merged(&p, read_whole(&folder))?;
    let output = if Path::new(&rec.output).is_absolute() { PathBuf::from(&rec.output) } else { folder.join(&rec.output) };
    let cwd = rec.cwd.as_ref().map(PathBuf::from).unwrap_or_else(|| folder.clone());
    // A stale output never passes for this build's.
    let _ = std::fs::remove_file(&output);
    let Some((program, args)) = rec.command.split_first() else { return Err(ToolError::invalid("command is empty")) };
    ctx.report(None, format!("Building: {}", printable_command(std::ffi::OsStr::new(program), args)));
    let ran = build_once(ctx, &rec, &cwd, &output, seconds)?;
    // Bytecode is built a second time: what two builds of one source disagree on (a random name,
    // a time stamp) doesn't count. The first build is set aside while the second runs, then put
    // back; the second is kept as <output>.again.
    let (mut again, mut again_note): (Option<PathBuf>, Option<String>) = (None, None);
    let is_bytecode = std::fs::read(&output).ok().as_deref().and_then(super::super::unit_compare::bytecode_of).is_some();
    if ran.is_ok() && is_bytecode {
        let named = |suffix: &str| {
            let mut n = output.file_name().map(|n| n.to_os_string()).unwrap_or_default();
            n.push(suffix);
            output.with_file_name(n)
        };
        let (first, second) = (named(".first"), named(".again"));
        if std::fs::rename(&output, &first).is_ok() {
            ctx.report(None, "Building again, to see what differs between two builds");
            match build_once(ctx, &rec, &cwd, &output, seconds) {
                Ok(Ok(_)) if std::fs::rename(&output, &second).is_ok() => again = Some(second),
                Ok(Ok(_)) => again_note = Some("the second build couldn't be set aside, so nothing was found varying".into()),
                Ok(Err(v)) => again_note = Some(format!("the second build failed ({}), so nothing was found varying", v["why"].as_str().unwrap_or("?"))),
                Err(e) => {
                    let _ = std::fs::rename(&first, &output);
                    return Err(e);
                }
            }
            let _ = std::fs::remove_file(&output);
            let _ = std::fs::rename(&first, &output);
        }
    }
    let ws = workspace(ctx).ok();
    let save = |ctx: &mut Ctx<'_>, rec: &WholeRecord| -> Result<(), ToolError> {
        let text = serde_json::to_string_pretty(rec).map_err(|e| ToolError::internal(e.to_string()))?;
        if ws.is_some() {
            write_checked(ctx, &folder.join(WHOLE), &text)
        } else {
            std::fs::write(folder.join(WHOLE), text).map_err(|e| ToolError::io(folder.display().to_string(), e))
        }
    };
    let (result, summary, confidence) = match ran {
        Err(v) => {
            rec.last = None;
            save(ctx, &rec)?;
            let why = v["why"].as_str().unwrap_or("it didn't build").to_string();
            (v, format!("The module didn't build: {why}."), Confidence::Observed)
        }
        Ok(build_output) => {
            ctx.cancel.check()?;
            let mut cp = json!({"original": rec.original, "rebuild": output.display().to_string(), "detail": "summary"});
            if let Some(a) = &again {
                cp["rebuild_again"] = json!(a.display().to_string());
            }
            let scored = super::super::program_facts_tools::instructions_compare(ctx, cp).map(|o| o.to_json());
            match scored {
                Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
                Err(e) => {
                    rec.last = None;
                    save(ctx, &rec)?;
                    (
                        json!({"built": true, "scored": false, "why": e.message, "build_output": build_output}),
                        format!("The module built but couldn't be scored: {}", e.message),
                        Confidence::Observed,
                    )
                }
                Ok(v) => {
                    let r = &v["result"];
                    let n = |k: &str| r.get(k).and_then(Value::as_u64).unwrap_or(0);
                    let score = WholeScore {
                        percent: r.get("percent").and_then(Value::as_f64).unwrap_or(0.0),
                        matched: n("matched"),
                        out_of: n("out_of"),
                        functions: n("functions_in_scope"),
                        exact: n("functions_exact"),
                    };
                    rec.last = Some(score.clone());
                    save(ctx, &rec)?;
                    let rows: Vec<Value> = r.get("functions").and_then(Value::as_array).into_iter().flatten().take(ROWS).cloned().collect();
                    let summary = format!(
                        "The rebuilt module matches {}% of the original's instructions ({} of {}): {} of {} functions exactly.",
                        score.percent, score.matched, score.out_of, score.exact, score.functions
                    );
                    (
                        json!({"built": true, "scored": true, "program": rec.output, "score": score, "functions": rows, "code": r.get("code"), "build_output": build_output,
                            "varies_between_builds": r.get("varies_between_builds").cloned().or_else(|| again_note.as_ref().map(|n| json!(n)))}),
                        summary,
                        Confidence::Derived,
                    )
                }
            }
        }
    };
    let mut result = result;
    result["saved"] = json!(format!("{}/{WHOLE}", folder.display()));
    let mut limits = vec![Limitation::new(
        "library_code_counts",
        "Every function of the original is in scope, so library code the toolchain links in whole (a language's standard library, its runtime's start-up) counts too: it matches when the toolchain and its version are the original's.",
    )];
    if ws.is_none() {
        limits.push(Limitation::new("no_project", "No build is running, so whole.json was written without the project's write checks."));
    }
    let ev = crate::tools::native_formats::builder(ctx, WHOLE_TOOL, Subject::default(), params)
        .result(result)
        .summary(summary)
        .confidence(confidence)
        .limitations(limits)
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A build that copies the original "rebuilds" it exactly; one that fails is reported with
    /// its output and not scored; whole.json keeps the command for the next round.
    #[test]
    fn a_module_is_built_by_its_command_scored_and_rebuilt_from_its_record() {
        let dir = crate::testing::temp_dir();
        let class = craft_anything_testkit::java::hello_class();
        let original = dir.join("Hello.class");
        std::fs::write(&original, &class).unwrap();
        let folder = dir.join("match").join("Hello.class");
        let command = if cfg!(windows) { json!(["cmd", "/c", "copy", "/y", original, "Hello.class"]) } else { json!(["cp", original, "Hello.class"]) };
        let e = crate::Engine::new(crate::testing::session());
        let call = |p: Value| e.call(WHOLE_TOOL, p, crate::CallOptions::new(crate::Caller::Agent)).map(|o| o.to_json()).unwrap_or_else(|e| panic!("{e:?}"));
        let v = call(json!({"folder": folder, "original": original, "command": command, "output": "Hello.class", "seconds": 60}));
        assert_eq!(v["result"]["score"]["percent"], json!(100.0), "{v}");
        let again = call(json!({"folder": folder}));
        assert_eq!(again["result"]["score"]["percent"], json!(100.0), "built again from whole.json: {again}");
        let fails = if cfg!(windows) { json!(["cmd", "/c", "exit", "3"]) } else { json!(["sh", "-c", "exit 3"]) };
        let v = call(json!({"folder": folder, "command": fails}));
        assert_eq!(v["result"]["built"], json!(false), "{v}");
        assert!(v["result"].get("score").is_none() && v["summary"].as_str().unwrap().contains("didn't build"), "{v}");
        assert!(read_whole(&folder).is_some_and(|r| r.last.is_none()), "a failed build leaves no score standing");
    }

    /// A build that puts something new into every class it makes (here a string, as a compiler
    /// might a time stamp or a random name) still matches: what two builds disagree on doesn't count.
    #[test]
    fn what_varies_from_build_to_build_doesnt_count() {
        let dir = crate::testing::temp_dir();
        let class = craft_anything_testkit::java::hello_class();
        let variant = |tail: &[u8]| {
            let at = class.windows(craft_anything_testkit::java::HELLO.len()).position(|w| w == craft_anything_testkit::java::HELLO.as_bytes()).unwrap_or(0);
            let mut c = class.clone();
            let end = at + craft_anything_testkit::java::HELLO.len();
            c[end - tail.len()..end].copy_from_slice(tail);
            c
        };
        let (original, a, b) = (dir.join("Hello.class"), dir.join("a.class"), dir.join("b.class"));
        std::fs::write(&original, variant(b"0!")).unwrap();
        std::fs::write(&a, variant(b"1!")).unwrap();
        std::fs::write(&b, variant(b"2!")).unwrap();
        let folder = dir.join("match").join("Hello.class");
        std::fs::create_dir_all(&folder).unwrap();
        // Each run makes the other class.
        let command = if cfg!(windows) {
            let script = dir.join("build.cmd");
            std::fs::write(
                &script,
                format!(
                    "@echo off\r\nif exist n (del n\r\ncopy /y \"{}\" Hello.class >nul) else (echo x>n\r\ncopy /y \"{}\" Hello.class >nul)\r\n",
                    b.display(),
                    a.display()
                ),
            )
            .unwrap();
            json!(["cmd", "/c", script])
        } else {
            let script = dir.join("build.sh");
            std::fs::write(&script, format!("if [ -e n ]; then rm n; cp '{}' Hello.class; else touch n; cp '{}' Hello.class; fi\n", b.display(), a.display()))
                .unwrap();
            json!(["sh", script])
        };
        let e = crate::Engine::new(crate::testing::session());
        let v = e
            .call(
                WHOLE_TOOL,
                json!({"folder": folder, "original": original, "command": command, "output": "Hello.class", "seconds": 60}),
                crate::CallOptions::new(crate::Caller::Agent),
            )
            .map(|o| o.to_json())
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(v["result"]["score"]["percent"], json!(100.0), "{v}");
        assert!(v["result"]["varies_between_builds"]["patterns"].as_u64().is_some_and(|n| n > 0), "{v}");
        // The first build is the one kept and scored.
        assert_eq!(std::fs::read(folder.join("Hello.class")).ok(), Some(variant(b"1!")));
    }
}

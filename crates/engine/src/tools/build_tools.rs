//! A builder's own hands, for coding agents that don't bring their own (an API-key model driven
//! by our agent loop): list, read, write and edit files in the project it's building, and run its
//! build commands. They work in the session's workspace (the one a rebuild run attached), paths
//! relative to its folder. Writes and commands go through the same approval policy as Claude
//! Code's (`interaction_tools::approve`): edits inside app/ and the usual build commands go ahead,
//! dev servers are refused, anything else asks the person (or goes ahead in Auto mode, except
//! what's never done unasked). Ids follow docs/tool-ids.md.

use super::interaction_tools::{approve, inbox, inside, really_inside, resolve, workspace_of};
use crate::history;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::Workspace;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::Process;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Largest file one read returns (the rest is paged with offset/limit).
const MAX_READ: usize = 256 * 1024;
/// Largest project file a read holds in memory at once (16 MiB); larger files are refused.
const MAX_READ_FILE: u64 = 16 * 1024 * 1024;
/// Largest file a write may create.
const MAX_WRITE: usize = 8 * 1024 * 1024;
/// Most entries one listing returns.
const MAX_ENTRIES: usize = 2_000;
/// Output kept from a command (its tail, where errors are).
const OUTPUT_TAIL: usize = 24 * 1024;
/// Folders of build output and dependencies that listings and searches don't go into.
const SKIP: [&str; 9] = ["node_modules", "target", "vendor", "dist", "build", ".git", "Library", "Temp", "Intermediate"];
/// Most folder entries one search reads (skipped and failed ones too).
const MAX_SEARCHED: usize = 20_000;
/// Longest piece of a matching line a search returns.
const MATCH_LINE: usize = 300;

pub fn specs() -> Vec<ToolSpec> {
    let spec = |id, title, summary, beginner, effects, schema, run| ToolSpec {
        id,
        title,
        summary,
        beginner,
        toolset: Toolset::Build,
        effects,
        requires: Requires::Nothing,
        input_schema: schema,
        run,
    };
    vec![
        spec(
            "build_files_list",
            "List project files",
            "List files and folders in the app: app/ usually, or the project folder when the app is edited in place. A few levels deep; paths are relative to the project folder; build output and dependencies (node_modules, target, vendor, dist…) are skipped. In Deep mode, path original/ lists the original program's own folder (read-only).",
            "Shows the files being built.",
            Effects::READ_ONLY.union(Effects::CARRIES_TARGET_CONTENT),
            schema_of::<ListParams>,
            build_files_list,
        ),
        spec(
            "build_file_read",
            "Read a project file",
            "Read a text file in the project (app/, capture/, reference/…), paged by lines with offset/limit for big files. In Deep mode, original/<path> reads a file in the original program's own folder (read-only).",
            "Reads one of the project's files.",
            Effects::READ_ONLY.union(Effects::CARRIES_TARGET_CONTENT),
            schema_of::<ReadParams>,
            build_file_read,
        ),
        spec(
            "build_files_search",
            "Search project files",
            "Find text in the project's files (app/ by default, or a folder or file you name): each match's path, its line as build_file_read's offset, and the line itself. Exact, case-sensitive text; build output and dependencies are skipped.",
            "Finds text in the files being built.",
            Effects::READ_ONLY,
            schema_of::<SearchParams>,
            build_files_search,
        ),
        spec(
            "build_file_write",
            "Write a project file",
            "Create or replace a text file. Inside app/ this goes ahead; anywhere else asks the person.",
            "Writes one of the project's files.",
            Effects::WRITES_FILESYSTEM,
            schema_of::<WriteParams>,
            build_file_write,
        ),
        spec(
            "build_file_edit",
            "Edit a project file",
            "Replace exact text in a file: old_text must appear exactly once (or set replace_all). Inside app/ this goes ahead; anywhere else asks the person.",
            "Changes part of one of the project's files.",
            Effects::WRITES_FILESYSTEM,
            schema_of::<EditParams>,
            build_file_edit,
        ),
        spec(
            "build_file_restore",
            "Restore a project file",
            "Bring back a file in app/ or scratch/ from the project's history (snapshots before each build command and after each turn): the newest version unlike the file now, or a named snapshot.",
            "Brings back an earlier version of one of the project's files.",
            Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS),
            schema_of::<RestoreParams>,
            build_file_restore,
        ),
        spec(
            "build_checklist",
            "Update the checklist",
            "Show the person your plan as a short checklist and keep it current: todos with content (a plain step), activeForm (\"Drawing the map\") and status (pending, in_progress or completed). Call it again whenever a step changes; the app pins it above the prompt box.",
            "Shows the builder's plan as a checklist.",
            Effects::CHANGES_UI_STATE,
            schema_of::<ChecklistParams>,
            build_checklist,
        ),
        spec(
            "build_command_run",
            "Run a build command",
            "Run a command in app/ (npm install, npm run build, cargo build, the game engine's build…) and return its exit code and the end of its output. Common build commands go ahead; dev servers and watchers are refused (they never exit); anything else asks the person. Default limit 10 minutes, at most 2 hours. The command goes to cmd.exe on Windows (sh elsewhere). Don't pipe a build's output into grep/head/tail: the exit code is then the filter's; read `warnings` when there are any.",
            "Runs a build step.",
            Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM).union(Effects::EXECUTES_FOREIGN_CODE),
            schema_of::<CommandParams>,
            build_command_run,
        ),
        spec(
            "build_program_run",
            "Run a program with arguments, no shell",
            "Run one program with an argument list, without a shell, so nothing is quoted or split: program \"original\" is the original program (Deep mode), or a path (in app/ or scratch/, or an absolute one); args are passed exactly as given. Optional stdin (text, or stdin_file: a project path), cwd (\"app\", the default, or \"scratch\"). Returns the exit code, stdout and stderr (stdout also as hex when it isn't text, or with hex: true), and the files it created or changed in cwd with their sizes. For probing the original's behaviour (options, messages, output files) and comparing your build's with it; one call per run, no scripts.",
            "Runs a program the way you'd type it, and shows what it did.",
            Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM).union(Effects::EXECUTES_FOREIGN_CODE),
            schema_of::<ProgramParams>,
            build_program_run,
        ),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProgramParams {
    /// "original" (the program being rebuilt), or a path: in app/ or scratch/, or absolute.
    pub program: String,
    /// The arguments, each passed exactly as written. Nothing is quoted or split. `arguments` is
    /// read as this too: the System 6 builder called it that, and the call was refused.
    #[serde(default, alias = "arguments")]
    pub args: Vec<String>,
    /// Text given to it on stdin.
    #[serde(default)]
    pub stdin: Option<String>,
    /// A file (a project path) given to it on stdin, instead of `stdin`.
    #[serde(default)]
    pub stdin_file: Option<String>,
    /// Where it runs: "app" (default) or "scratch"; in an OS project also "bin" (and "rebuild",
    /// the same as "app").
    #[serde(default)]
    pub cwd: Option<String>,
    /// Show stdout as hex too. It's shown as hex anyway when it isn't text.
    #[serde(default)]
    pub hex: bool,
    /// Time limit in seconds (default 60, at most 1800).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Files directly in `dir` and one level down: name → (size, modified).
fn snapshot(dir: &Path) -> std::collections::BTreeMap<PathBuf, (u64, Option<std::time::SystemTime>)> {
    let mut out = std::collections::BTreeMap::new();
    let walk = |d: &Path, depth: u8, out: &mut std::collections::BTreeMap<PathBuf, (u64, Option<std::time::SystemTime>)>| {
        let Ok(rd) = std::fs::read_dir(d) else { return Vec::new() };
        let mut subdirs = Vec::new();
        for e in rd.flatten().take(5000) {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                // A build's output folder holds thousands of files nobody asked about.
                let name = e.file_name();
                if depth == 0 && name != "target" && name != "node_modules" && name != ".git" {
                    subdirs.push(e.path());
                }
            } else {
                out.insert(e.path(), (m.len(), m.modified().ok()));
            }
        }
        subdirs
    };
    for sub in walk(dir, 0, &mut out) {
        walk(&sub, 1, &mut out);
    }
    out
}

/// The program a `build_program_run` names: the original's, or a file in the project or anywhere.
fn program_path(ctx: &Ctx<'_>, ws: &Workspace, program: &str) -> Result<PathBuf, ToolError> {
    if program.trim() == "original" {
        if ctx.session.clean_room() {
            return Err(ToolError::new(ErrorCode::FeatureMissing, "Clean room never runs the original's code this way.")
                .with_remediation("Turn on Deep mode to probe the original program."));
        }
        return match &ws.manifest.target {
            crate::workspace::TargetRef::Local { path } if path.is_file() => Ok(path.clone()),
            _ => Err(ToolError::invalid("This project's original isn't a program on this computer.")),
        };
    }
    let p = Path::new(program);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    let given = program.replace('\\', "/");
    if given.starts_with("scratch/") || (given.starts_with("app/") && !ws.manifest.layout.is_laid_out()) {
        return Ok(ws.root.join(&given));
    }
    // An OS project's own folders by name: rebuild/ (or app/), bin/ and tools/; source/ holds the
    // original, which only Deep mode runs.
    if ws.manifest.layout.is_laid_out() {
        let first = given.split('/').next().unwrap_or_default();
        if first == "app" {
            return in_project(ws, &given);
        }
        if [crate::workspace::OS_REBUILD, crate::workspace::OS_BIN, crate::workspace::OS_TOOLS].contains(&first) {
            return Ok(ws.root.join(&given));
        }
        if first == crate::workspace::OS_SOURCE {
            if ctx.session.clean_room() {
                return Err(ToolError::new(ErrorCode::FeatureMissing, "Clean room never runs the original's code this way.")
                    .with_remediation("Turn on Deep mode to probe the original program."));
            }
            return Ok(ws.root.join(&given));
        }
    }
    // A bare name (cargo, python) is looked up on PATH by the runner.
    if !given.contains('/') {
        return Ok(PathBuf::from(program));
    }
    Ok(ws.app_dir().join(given))
}

/// Text when it's text, else none (the caller shows hex).
fn as_text(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    let controls = s.chars().filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')).count();
    (controls * 50 <= s.len().max(1)).then(|| s.to_string())
}

/// The tool `program` names, when it names one of ours rather than a program: the System 6
/// builder ran `build_program_run` on `native_function_emulate` twice and was told the program
/// "isn't installed or isn't on your PATH", which points the wrong way.
fn tool_named(program: &str) -> Option<&'static str> {
    let name = program.trim();
    if name.is_empty() || name.contains(['/', '\\', '.', ' ']) {
        return None;
    }
    crate::tools::all().into_iter().map(|s| s.id).find(|id| *id == name)
}

/// A note for a failed run whose relative paths name files that aren't in the folder it ran in
/// but are in the project folder: the System 6 builder ran `python -I scratch/x.py bin/probe/…`
/// from rebuild/ (and was told it ran in app/), and Python couldn't find the script. Paths are
/// also read inside an argument: its `python -I -c "…sys.path.insert(0,'tools/macfiles')…"` named
/// them in quotes inside the script.
fn paths_from_elsewhere(cwd: &std::path::Path, root: &std::path::Path, ran_in: &str, program: &str, args: &[String]) -> Option<String> {
    let path_char = |c: char| c.is_alphanumeric() || matches!(c, '/' | '\\' | '.' | '_' | '-');
    let mut misplaced: Vec<&str> = Vec::new();
    for arg in std::iter::once(program).chain(args.iter().map(String::as_str)) {
        // The whole argument, then each path-like piece of it (split at quotes, commas, brackets…).
        for piece in std::iter::once(arg).chain(arg.split(|c: char| !path_char(c))) {
            let piece = piece.trim();
            let looks = piece.contains(['/', '\\']) && !std::path::Path::new(piece).is_absolute() && !piece.starts_with('-');
            if looks && !misplaced.contains(&piece) && !cwd.join(piece).exists() && root.join(piece).exists() {
                misplaced.push(piece);
            }
        }
    }
    misplaced.truncate(5);
    let first = misplaced.first()?;
    let up = if ran_in == "the project folder" { String::new() } else { "../".repeat(ran_in.trim_end_matches('/').split('/').count()) };
    Some(format!(
        "It ran in {ran_in}, but {} {} in the project folder, not there: give {} from {ran_in} (like {up}{}), or use build_command_run with `cd` to the project folder first.",
        misplaced.join(", "),
        if misplaced.len() == 1 { "is" } else { "are" },
        if misplaced.len() == 1 { "its path" } else { "their paths" },
        first.replace('\\', "/"),
    ))
}

fn build_program_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ProgramParams = parse_params(params)?;
    if let Some(id) = tool_named(&p.program) {
        return Err(ToolError::invalid(format!("{id} is one of your tools, not a program: call {id} itself, with its own parameters."))
            .with_remediation("build_program_run runs a program file: one in the project (a path like bin/tool.exe) or one on PATH."));
    }
    let ws = workspace(ctx)?;
    let program = program_path(ctx, &ws, &p.program)?;
    let (cwd, ran_in) = match (p.cwd.as_deref().unwrap_or("app"), ws.bin_dir()) {
        ("app" | "rebuild", _) => (ws.app_dir(), ws.app_place()),
        ("scratch", _) => (ws.scratch_dir(), "scratch/"),
        ("bin", Some(bin)) => (bin, "bin/"),
        (other, None) => return Err(ToolError::invalid(format!("cwd is \"app\" or \"scratch\", not {other:?}"))),
        (other, Some(_)) => return Err(ToolError::invalid(format!("cwd is \"rebuild\", \"bin\" or \"scratch\", not {other:?}"))),
    };
    std::fs::create_dir_all(&cwd).map_err(|e| ToolError::io(cwd.display(), e))?;
    let stdin = match (&p.stdin, &p.stdin_file) {
        (Some(_), Some(_)) => return Err(ToolError::invalid("Give stdin or stdin_file, not both.")),
        (Some(t), None) => Some(t.clone().into_bytes()),
        (None, Some(f)) => {
            let (path, _) = readable(ctx, &ws, f)?;
            Some(std::fs::read(&path).map_err(|e| ToolError::io(path.display(), e))?)
        }
        (None, None) => None,
    };
    // Shown to the person (and judged by Auto mode) as the command it amounts to.
    let shown = std::iter::once(program.display().to_string())
        .chain(p.args.iter().map(|a| if a.is_empty() || a.contains([' ', '"', '&', '|', '<', '>']) { format!("\"{a}\"") } else { a.clone() }))
        .collect::<Vec<_>>()
        .join(" ");
    approve(ctx, "Bash", &json!({"command": shown}))?.map_err(refused)?;
    let before = snapshot(&cwd);
    let before_top = top_files(&ws.app_dir());
    let cancel = ctx.cancel.clone();
    ctx.report(None, format!("Running {}", shown.chars().take(120).collect::<String>()));
    // Python in isolated mode reads UTF-8 mode only from its command line.
    let args = python_utf8_args(&program, &p.args).unwrap_or_else(|| p.args.clone());
    let mut run = builder_env(Process::new(&program), &ctx.session.settings)
        .args(&args)
        .cwd(&cwd)
        .timeout(Duration::from_secs(p.timeout_secs.unwrap_or(60).clamp(1, 1800)))
        .stdout_cap(4 * 1024 * 1024)
        .stderr_cap(1024 * 1024)
        .cancel_when(move || cancel.is_cancelled())
        .label("the program");
    if let Some(bytes) = stdin {
        run = run.stdin_bytes(bytes);
    }
    let began = std::time::SystemTime::now();
    let result = run.run();
    if let Err(e) = &result {
        stop_machines_left_by(ctx, &ws, &shown, began, e);
    }
    let out = match result {
        Ok(out) => out,
        // A program that keeps running (an emulator, a server, a game) is stopped at the limit:
        // what it printed until then is the answer, not a failure (the xv6 builder ran QEMU this way
        // and got only "took longer than 25 s and was stopped").
        Err(e) if e.code == ErrorCode::TimedOut && e.details.as_ref().is_some_and(|d| d["deadline"] == "wall") => {
            let partial = e.details.as_ref().map(|d| d["partial"].clone()).unwrap_or(Value::Null);
            let after = snapshot(&cwd);
            let files: Vec<Value> = after
                .iter()
                .filter(|(path, now)| before.get(*path) != Some(*now))
                .take(200)
                .map(|(path, (size, _))| {
                    let rel = path.strip_prefix(&ws.root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| path.display().to_string());
                    json!({"path": rel, "bytes": size, "new": !before.contains_key(path)})
                })
                .collect();
            return Ok(ToolOutput::Value(json!({
                "program": shown,
                "timed_out": true,
                "note": format!("It was still running at the {} s limit and was stopped (an emulator or a server keeps running): this is the end of what it printed by then. Raise timeout_secs to let it run longer, or have it write to a file.", p.timeout_secs.unwrap_or(60).clamp(1, 1800)),
                "stdout": partial["stdout_tail"],
                "stderr": partial["stderr_tail"],
                "files": files,
            })));
        }
        Err(e) => return Err(e),
    };
    let after = snapshot(&cwd);
    let files: Vec<Value> = after
        .iter()
        .filter(|(path, now)| before.get(*path) != Some(*now))
        .take(200)
        .map(|(path, (size, _))| {
            let rel = path.strip_prefix(&ws.root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| path.display().to_string());
            json!({"path": rel, "bytes": size, "new": !before.contains_key(path)})
        })
        .collect();
    let tail = |b: &[u8]| -> Vec<u8> { b.get(b.len().saturating_sub(OUTPUT_TAIL)..).unwrap_or_default().to_vec() };
    let stdout = tail(&out.stdout);
    let text = as_text(&stdout);
    let mut v = json!({
        "program": shown,
        "ran_in": ran_in,
        "exit_code": out.code,
        "succeeded": out.success,
        "stdout": text.clone().unwrap_or_default(),
        "stdout_bytes": out.stdout.len(),
        "stderr": String::from_utf8_lossy(&tail(&out.stderr)),
        "files": files,
    });
    if !out.success
        && let Some(note) = paths_from_elsewhere(&cwd, &ws.root, ran_in, &p.program, &p.args)
    {
        v["note"] = json!(note);
    }
    if text.is_none() || p.hex {
        v["stdout_hex"] = json!(hex::encode(stdout.get(..4096).unwrap_or(&stdout)));
    }
    let new_top: Vec<String> = top_files(&ws.app_dir()).difference(&before_top).cloned().collect();
    let stray = stray_files(&ws.app_dir(), &new_top);
    if !stray.is_empty() {
        v["warnings"] = json!([stray_warning(&stray)]);
    }
    Ok(ToolOutput::Value(v))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// A folder relative to the project (default: the app folder; for a project edited in
    /// place, the project folder itself).
    #[serde(default)]
    pub path: Option<String>,
    /// How many levels down (default 4, at most 8).
    #[serde(default)]
    pub depth: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadParams {
    /// A file relative to the project, e.g. `app/src/main.rs` or `capture/README.md`.
    pub path: String,
    /// First line to return (0-based).
    #[serde(default)]
    pub offset: Option<usize>,
    /// How many lines (default: up to 256 KB).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchParams {
    /// The exact text to find (case-sensitive).
    pub text: String,
    /// A folder or file relative to the project (default: the app folder; for a project edited
    /// in place, the project folder itself).
    #[serde(default)]
    pub path: Option<String>,
    /// Most matches to return (default 50, at most 200).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteParams {
    /// A file relative to the project, e.g. `app/src/main.rs`.
    pub path: String,
    /// The whole new contents.
    pub content: String,
    /// Add `content` to the end instead of replacing the file.
    #[serde(default)]
    pub append: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreParams {
    /// A file in app/ or scratch/, e.g. `app/src/main.rs`.
    pub path: String,
    /// A snapshot id from an earlier result.
    #[serde(default)]
    pub snapshot: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditParams {
    /// A file relative to the project.
    pub path: String,
    /// The exact text to replace.
    pub old_text: String,
    /// What replaces it.
    pub new_text: String,
    /// Replace every occurrence instead of exactly one.
    #[serde(default)]
    pub replace_all: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChecklistParams {
    /// The steps, in order.
    pub todos: Vec<Todo>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct Todo {
    /// The step, in plain words.
    pub content: String,
    /// What it says while doing it ("Drawing the map").
    #[serde(default, rename = "activeForm")]
    pub active_form: Option<String>,
    /// `pending`, `in_progress` or `completed`.
    pub status: String,
}

/// The checklist is shown from the call itself (the run folds it into the project's feed); this
/// only checks it and says how far along it is.
/// The steps a High accuracy checklist starts with, in order: a word each step's text must have,
/// and the step as the builder is told to write it.
pub const ACCURACY_STEPS: [(&str, &str); 3] = [
    ("symbol", "Symbol analysis: name what matters, in app/accuracy/symbols.md"),
    ("interface", "Interface analysis: exact layouts, in app/accuracy/interfaces.json"),
    ("routine", "Routine analysis: cases from the original, in app/accuracy/routines.json"),
];

/// Which of the three High accuracy phases a checklist doesn't start with, in order (the lz4 run's
/// Qwen folded them into one step and wrote only one of the three files).
pub fn missing_phases(todos: &[Todo]) -> Vec<&'static str> {
    ACCURACY_STEPS
        .iter()
        .enumerate()
        .filter(|(i, (word, _))| !todos.get(*i).is_some_and(|t| t.content.to_lowercase().contains(word)))
        .map(|(_, (_, step))| *step)
        .collect()
}

fn build_checklist(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ChecklistParams = parse_params(params)?;
    if p.todos.is_empty() || p.todos.len() > 30 {
        return Err(ToolError::invalid("Give 1 to 30 steps."));
    }
    if let Some(bad) = p.todos.iter().find(|t| !["pending", "in_progress", "completed"].contains(&t.status.as_str())) {
        return Err(ToolError::invalid(format!("status {:?} must be pending, in_progress or completed", bad.status)));
    }
    // High accuracy mode on a program: the three phases are the first three steps, one each.
    let program = workspace(ctx).ok().is_some_and(|ws| matches!(&ws.manifest.target, crate::workspace::TargetRef::Local { path } if !path.is_dir()));
    if ctx.session.accurate() && program {
        let missing = missing_phases(&p.todos);
        if !missing.is_empty() {
            let steps = ACCURACY_STEPS.iter().map(|(_, s)| format!("\"{s}\"")).collect::<Vec<_>>().join(", ");
            return Err(ToolError::invalid(format!("High accuracy mode: the checklist starts with the three analysis phases, one step each and in this order: {steps}. Missing or out of place: {}.", missing.join("; ")))
                .with_remediation("Call build_checklist again with those three steps first (keep their words short), then your own."));
        }
    }
    let done = p.todos.iter().filter(|t| t.status == "completed").count();
    Ok(ToolOutput::Value(json!({"steps": p.todos.len(), "done": done})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandParams {
    /// The command, run in app/ (`&&` joins steps).
    pub command: String,
    /// Time limit in seconds (default 600, at most 7200).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// The workspace this session is building, from the inbox a rebuild run attached.
pub(super) fn workspace(ctx: &Ctx<'_>) -> Result<Workspace, ToolError> {
    inbox(ctx).as_ref().and_then(workspace_of).ok_or_else(|| {
        ToolError::new(ErrorCode::FeatureMissing, "These tools work only while a project is being built.")
            .with_remediation(
                "Start a build (rebuild_start or the app), then use them from the builder. An agent working outside a build attaches the project by starting `craft-anything-cli mcp` with `--inbox <project>/scratch/craft/inbox`.",
            )
    })
}

/// `rel` inside the project folder, or an error (no escaping with `..`, an absolute path or a
/// link that leads out of the project).
/// Models often write the project's folders from the root (`/app/src/main.rs`): a path like that
/// whose first folder the project has is read inside the project, where it was meant (#24).
fn in_project(ws: &Workspace, rel: &str) -> Result<PathBuf, ToolError> {
    // A laid-out project's build is rebuild/: `app/...`, as briefs and checks name the app, means
    // it, from the top or not. Craft Anything's records the brief names (capture/, reference/,
    // checks/, attachments/) are in scratch/craft/ when the project has no such folder of its own.
    let aliased;
    let rel = match records_alias(ws, rel) {
        Some(a) => {
            aliased = a;
            aliased.as_str()
        }
        None => rel,
    };
    let from_root = rel.trim_start_matches(['/', '\\']);
    let names_a_folder = from_root != rel
        && from_root.split(['/', '\\']).next().is_some_and(|first| !first.is_empty() && (ws.root.join(first).is_dir() || ws.root.join(first) == ws.app_dir()));
    [Some(rel), names_a_folder.then_some(from_root)].into_iter().flatten().find_map(|r| resolve(&ws.root, r).filter(|p| really_inside(&ws.root, p))).ok_or_else(
        || ToolError::invalid(format!("{rel} is outside the project.")).with_remediation("Use a path relative to the project folder, like app/src/main.rs."),
    )
}

/// Where `rel` really is when it names the app as app/ in a laid-out project (rebuild/), or a
/// record the brief names by its old place (capture/…, now in scratch/craft/). `None`: as given.
pub(crate) fn records_alias(ws: &Workspace, rel: &str) -> Option<String> {
    const RECORDS_NAMED: [&str; 5] = ["capture", "reference", "checks", "attachments", "CODE-STANDARDS.md"];
    let norm = rel.replace('\\', "/");
    let mut trimmed = norm.trim_start_matches('/');
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest.trim_start_matches('/');
    }
    let (first, rest) = trimmed.split_once('/').unwrap_or((trimmed, ""));
    let join = |dir: &str| if rest.is_empty() { dir.to_string() } else { format!("{dir}/{rest}") };
    if ws.manifest.layout.is_laid_out() && first == "app" && !ws.root.join("app").exists() {
        return Some(join(crate::workspace::OS_REBUILD));
    }
    let records = ws.records_dir();
    if records != ws.root && RECORDS_NAMED.contains(&first) && !ws.root.join(first).exists() {
        let under = records.strip_prefix(&ws.root).ok()?.to_string_lossy().replace('\\', "/");
        return Some(join(&format!("{under}/{first}")));
    }
    None
}

/// How the builder names the original program's own folder when reading it in Deep mode.
pub const ORIGINAL_PREFIX: &str = "original/";

/// The original program's folder, for reading in Deep mode: the folder of a program the project
/// was made from (a file's own folder, or the folder itself). A program copied into source/ is
/// read in the folder it came from, with the files beside it (a game's data beside its .exe),
/// while it's still there. `None` in Clean room, which never looks inside the original, and for
/// a website or no target.
fn original_dir(ctx: &Ctx<'_>, ws: &Workspace) -> Option<PathBuf> {
    if ctx.session.clean_room() {
        return None;
    }
    let crate::workspace::TargetRef::Local { path } = &ws.manifest.target else { return None };
    let path = ws.manifest.original_from.as_ref().filter(|p| p.exists()).unwrap_or(path);
    if path.is_dir() { Some(path.clone()) } else { path.parent().map(Path::to_path_buf) }
}

/// `rel` for reading: inside the project, or, in Deep mode, inside the original's own folder,
/// as `original/<path>` or as an absolute path there (a Deep build of SCZ couldn't read the
/// game's `missions/start.scm`, "outside the project"). Never for writing.
fn readable(ctx: &Ctx<'_>, ws: &Workspace, rel: &str) -> Result<(PathBuf, bool), ToolError> {
    let base = original_dir(ctx, ws);
    let given = rel.replace('\\', "/");
    let inner = given.strip_prefix(ORIGINAL_PREFIX).or_else(|| (given.trim_end_matches('/') == "original").then_some("."));
    let outside = match (&base, inner) {
        // Deep mode: original/ names the original's folder, whatever the project holds.
        (Some(_), Some(_)) => ToolError::invalid(format!("{rel} is outside the original's folder.")),
        _ => match in_project_or_app(ws, rel, false) {
            // An OS project's source/ is the original: Clean room never looks inside it.
            Ok(p) if ctx.session.clean_room() && ws.source_dir().is_some_and(|s| really_inside(&s, &p)) => {
                return Err(ToolError::new(ErrorCode::FeatureMissing, format!("{rel} is in source/, the original, which Clean room never looks inside."))
                    .with_remediation("Work from what the person and the studies say about it; Deep mode reads the original."));
            }
            Ok(p) => return Ok((p, false)),
            Err(e) => e,
        },
    };
    let Some(base) = base else { return Err(outside) };
    let candidate = match inner {
        Some(inner) => resolve(&base, inner),
        None if Path::new(rel).is_absolute() => resolve(&base, rel),
        None => None,
    };
    candidate.filter(|p| really_inside(&base, p)).map(|p| (p, true)).ok_or_else(|| {
        outside.with_remediation(format!(
            "Use a path relative to the project folder, like app/src/main.rs; in Deep mode, read the original's own folder as {ORIGINAL_PREFIX}<path>."
        ))
    })
}

/// `rel` for writing: inside the project only. In Deep mode `original/…` names the original's
/// folder, which is read-only, so it's refused rather than made as a project folder of that name.
pub(super) fn writable(ctx: &Ctx<'_>, ws: &Workspace, rel: &str) -> Result<PathBuf, ToolError> {
    let given = rel.replace('\\', "/");
    if original_dir(ctx, ws).is_some() && (given.starts_with(ORIGINAL_PREFIX) || given.trim_end_matches('/') == "original") {
        return Err(ToolError::invalid(format!("{rel} is in the original's folder, which is read-only."))
            .with_remediation("Write the app's files in app/, and your own scripts and notes in scratch/."));
    }
    let path = in_project_or_app(ws, rel, true)?;
    // An OS project's source/, supporting/ and tools/ are read (and the tools run), never written.
    if let Some((_, what)) = ws.read_only_dirs().iter().find(|(d, _)| really_inside(d, &path)) {
        return Err(ToolError::invalid(format!("{rel} is in {what}, which is read-only."))
            .with_remediation("Write the rebuild in rebuild/, what it builds in bin/, and your own scripts and notes in scratch/."));
    }
    if super::reasm_tools::roadmap::is_notes(&path) {
        return Err(ToolError::invalid(format!("{rel} holds what every builder has learned about the compiler, and is changed one note at a time."))
            .with_remediation("Use native_match_note: it adds a note, and with replaces corrects one."));
    }
    Ok(path)
}

/// A path in the original's folder as the builder names it (`original/<path>`).
fn shown_original(base: &Path, p: &Path) -> String {
    let root = real_path_or(base);
    let rel = p.strip_prefix(&root).or_else(|_| p.strip_prefix(base)).unwrap_or(p);
    let rel = rel.to_string_lossy().replace('\\', "/");
    if rel.is_empty() { "original".to_string() } else { format!("{ORIGINAL_PREFIX}{rel}") }
}

fn real_path_or(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Resolve `rel` inside `ws`, falling back to `ws.app_dir()` when `rel` is missing at `ws.root`
/// and doesn't already start with `app/`. Commands via `build_command_run` execute inside `app/`,
/// so compiler diagnostics report paths relative to `app/` rather than the workspace root.
fn in_project_or_app(ws: &Workspace, rel: &str, for_write: bool) -> Result<PathBuf, ToolError> {
    let path = in_project(ws, rel)?;
    if ws.manifest.app_in_root || path.exists() || rel.starts_with(['/', '\\']) {
        return Ok(path);
    }
    let starts_with_app = inside(&ws.app_dir(), &path) || rel.split(['/', '\\']).find(|c| !c.is_empty() && *c != ".").is_none_or(|first| first == "app");
    if starts_with_app {
        return Ok(path);
    }
    let Some(app_path) = resolve(&ws.app_dir(), rel).filter(|p| really_inside(&ws.app_dir(), p) && really_inside(&ws.root, p)) else {
        return Ok(path);
    };
    if app_path.exists() {
        return Ok(app_path);
    }
    if for_write {
        let app_parent_exists = app_path.parent().is_some_and(|parent| parent != ws.app_dir() && parent.is_dir());
        let root_parent_exists = path.parent().is_some_and(|parent| parent != ws.root && parent.is_dir());
        if app_parent_exists && !root_parent_exists {
            return Ok(app_path);
        }
    }
    Ok(path)
}

pub(super) fn shown(ws: &Workspace, p: &Path) -> String {
    let root = resolve(&ws.root, ".").unwrap_or_else(|| ws.root.clone());
    let rel = p.strip_prefix(&root).unwrap_or(p);
    if rel.as_os_str().is_empty() { ".".to_string() } else { rel.to_string_lossy().replace('\\', "/") }
}

fn refused(why: String) -> ToolError {
    ToolError::new(ErrorCode::ConsentRequired, why)
}

fn build_files_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let default = if ws.manifest.app_in_root { "." } else { "app" };
    let (root, in_original) = readable(ctx, &ws, p.path.as_deref().unwrap_or(default))?;
    let base = if in_original { original_dir(ctx, &ws) } else { None };
    let show = |path: &Path| match &base {
        Some(b) => shown_original(b, path),
        None => shown(&ws, path),
    };
    // Our records are hidden from a listing of the project, but a listing of one of them (the
    // builder is told to read capture/ and reference/) shows what is in it.
    let listing_own = in_original || ws.is_own_record(&root);
    let depth = p.depth.unwrap_or(4).min(8);
    let mut entries = Vec::new();
    let mut stack = vec![(root.clone(), 0usize)];
    let mut truncated = false;
    while let Some((dir, d)) = stack.pop() {
        let mut items: Vec<_> = std::fs::read_dir(&dir).into_iter().flatten().flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            if entries.len() >= MAX_ENTRIES {
                truncated = true;
                break;
            }
            let path = e.path();
            // Craft Anything's own records are not the app, even when the app is the project
            // folder; the brief names them and the builder must leave them alone.
            if !listing_own && ws.is_own_record(&path) {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            // A link is listed but never followed: it may lead out of the project.
            if e.file_type().is_ok_and(|t| t.is_symlink()) {
                entries.push(json!({"path": show(&path), "link": true}));
            } else if path.is_dir() {
                entries.push(json!({"path": format!("{}/", show(&path))}));
                if d + 1 < depth && !SKIP.contains(&name.as_str()) {
                    stack.push((path, d + 1));
                }
            } else {
                entries.push(json!({"path": show(&path), "bytes": e.metadata().map(|m| m.len()).unwrap_or(0)}));
            }
        }
    }
    Ok(ToolOutput::Value(json!({"root": show(&root), "entries": entries, "truncated": truncated})))
}

/// Without this a builder searched its project with `native_bytes_find`, which gives byte offsets,
/// not lines, and reread the same page of a file until it ran out of steps (#2251).
fn build_files_search(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SearchParams = parse_params(params)?;
    if p.text.is_empty() || p.text.contains('\n') {
        return Err(ToolError::invalid("Give the text to find, on one line."));
    }
    let ws = workspace(ctx)?;
    let default = if ws.manifest.app_in_root { "." } else { "app" };
    let root = in_project_or_app(&ws, p.path.as_deref().unwrap_or(default), false)?;
    // Missing, not outside: "isn't in the project" read as a refusal, and the System 6 builder
    // took a header the toolchain generates elsewhere for one it wasn't allowed to search.
    if !root.exists() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Nothing is at {} in the project.", shown(&ws, &root)))
            .with_remediation("List the folder it should be in with build_files_list; a file made by a build may be somewhere else."));
    }
    let searching_own = ws.is_own_record(&root);
    let limit = p.limit.unwrap_or(50).clamp(1, 200);
    let mut matches = Vec::new();
    let mut more = false;
    let mut left = MAX_SEARCHED;
    // Folders that couldn't be listed in full: the search didn't see what's in them.
    let mut unreadable = Vec::new();
    let mut stack = vec![root.clone()];
    'walk: while let Some(path) = stack.pop() {
        if path.is_dir() {
            // Out of budget: a queued folder isn't opened, only said to be unsearched.
            if left == 0 {
                more = true;
                continue;
            }
            let Ok(dir) = std::fs::read_dir(&path) else {
                unreadable.push(shown(&ws, &path));
                continue;
            };
            let (mut items, failed, cut) = take_entries(dir, &mut left);
            if failed {
                unreadable.push(shown(&ws, &path));
            }
            more |= cut;
            // Popped from the end, so reversed to search in name order (a cut folder keeps the
            // entries the system listed first).
            items.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
            for e in items {
                let name = e.file_name();
                // A link is never followed: it may lead out of the project.
                let skip = e.file_type().map_or(true, |t| t.is_symlink() || (t.is_dir() && SKIP.contains(&name.to_string_lossy().as_ref())));
                if !skip && (searching_own || !ws.is_own_record(&e.path())) {
                    stack.push(e.path());
                }
            }
            continue;
        }
        // Too big for a builder to read, or binary: not text it can edit.
        let Ok(bytes) = craft_anything_platform::fs::read_file_capped(&path, MAX_READ_FILE) else { continue };
        if bytes.iter().take(8000).any(|b| *b == 0) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for (offset, line) in text.lines().enumerate().filter(|(_, l)| l.contains(&p.text)) {
            if matches.len() == limit {
                more = true;
                break 'walk;
            }
            let line = line.trim();
            let at = line.find(&p.text).unwrap_or(0);
            // A minified file's line can be huge: show the part around the match.
            let start = line.floor_char_boundary(at.saturating_sub(MATCH_LINE / 2));
            let shown_line = line.get(start..line.floor_char_boundary(start + MATCH_LINE)).unwrap_or(line);
            matches.push(json!({"path": shown(&ws, &path), "offset": offset, "text": shown_line}));
        }
    }
    let mut v = json!({"root": shown(&ws, &root), "matches": matches, "more": more});
    if !unreadable.is_empty() {
        v["unreadable"] = json!(unreadable);
    }
    Ok(ToolOutput::Value(v))
}

/// Take a folder's entries while `left` allows, each read (a failed one too) counting against it.
/// Returns them, whether any read failed, and whether entries were left unread.
fn take_entries<T>(mut entries: impl Iterator<Item = std::io::Result<T>>, left: &mut usize) -> (Vec<T>, bool, bool) {
    let (mut taken, mut failed) = (Vec::new(), false);
    loop {
        if *left == 0 {
            // One more read says whether there was more.
            return match entries.next() {
                Some(e) => (taken, failed || e.is_err(), true),
                None => (taken, failed, false),
            };
        }
        let Some(e) = entries.next() else { return (taken, failed, false) };
        *left -= 1;
        match e {
            Ok(e) => taken.push(e),
            Err(_) => failed = true,
        }
    }
}

/// Read a project file a builder can hold in memory, with a plain error for one over the cap.
fn read_file_for_builder(path: &Path, shown: &str) -> Result<Vec<u8>, ToolError> {
    capped_for_builder(path, shown, "read", "Read a smaller file, or use a build command to print the part you need.")
}

/// Read a project file as text for an edit, refusing one over the same cap before it is loaded.
pub(super) fn read_text_for_edit(path: &Path, shown: &str) -> Result<String, ToolError> {
    let bytes = capped_for_builder(path, shown, "edit", "Edit a smaller file, or use a build command to change it.")?;
    String::from_utf8(bytes).map_err(|e| ToolError::io(path.display(), std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}

/// Read a whole project file with the builder's memory cap, so no path loads an oversized file.
fn capped_for_builder(path: &Path, shown: &str, action: &str, remedy: &str) -> Result<Vec<u8>, ToolError> {
    craft_anything_platform::fs::read_file_capped(path, MAX_READ_FILE).map_err(|e| {
        if e.code == ErrorCode::OverLimit {
            ToolError::new(ErrorCode::OverLimit, format!("{shown} is larger than the {} MB a builder can {action} at once.", MAX_READ_FILE / (1024 * 1024)))
                .with_remediation(remedy)
        } else {
            e
        }
    })
}

/// The most entries a folder read lists.
const FOLDER_ENTRIES: usize = 300;

/// A folder's entries for a read of it (`shown` is the path as asked): folders first, each with
/// a trailing slash, then files with their sizes, by name.
fn folder_listing(dir: &Path, shown: &str) -> Value {
    let mut entries: Vec<(bool, String, u64)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| {
                    let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
                    (!is_dir, e.file_name().to_string_lossy().into_owned(), e.metadata().map_or(0, |m| m.len()))
                })
                .collect()
        })
        .unwrap_or_default();
    entries.sort();
    let total = entries.len();
    let listed: Vec<Value> = entries
        .into_iter()
        .take(FOLDER_ENTRIES)
        .map(|(file, name, len)| if file { json!({"name": name, "bytes": len}) } else { json!({"name": format!("{name}/")}) })
        .collect();
    let mut v = json!({"path": shown, "folder": true, "entries": listed, "total": total});
    if total > FOLDER_ENTRIES {
        v["note"] = json!(format!("The first {FOLDER_ENTRIES} of {total} entries; read a subfolder, or run dir in build_command_run, for the rest."));
    }
    v
}

fn build_file_read(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ReadParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let (path, _) = readable(ctx, &ws, &p.path)?;
    // A file the builder remembers in the wrong folder: the System 6 builder read
    // rebuild/src/finder/src/placement.rs twice, and "cannot find the file" didn't say it was in
    // rebuild/src/system/s6-support/src/.
    if !path.exists()
        && let Some(name) = path.file_name()
    {
        let mut found = same_name_in_project(&ws.root, name);
        // Clean room never looks inside the original, not even at its file names.
        if ctx.session.clean_room()
            && let Some(source) = ws.source_dir()
        {
            found.retain(|f| !really_inside(&source, f));
        }
        if !found.is_empty() {
            let at = found.iter().map(|f| shown(&ws, f)).collect::<Vec<_>>().join(", ");
            return Err(ToolError::new(ErrorCode::NotFound, format!("There's no {}.", p.path))
                .with_remediation(format!("A file named {} is at {at}.", name.to_string_lossy())));
        }
    }
    // A folder is listed: FDNY's function job read rebuild/match/D3DDrv.dll/src to see what was
    // there, and "not a regular file" told it nothing.
    if path.is_dir() {
        return Ok(ToolOutput::Value(folder_listing(&path, &p.path)));
    }
    let bytes = read_file_for_builder(&path, &p.path)?;
    if bytes.iter().take(8000).any(|b| *b == 0) {
        return Err(ToolError::invalid(format!("{} is a binary file.", p.path)).with_remediation("Read text files; look at pictures with your own viewer."));
    }
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    if p.offset.is_none()
        && p.limit.is_none()
        && let Some(v) = outline_read(&ws, &path, &lines)
    {
        return Ok(ToolOutput::Value(v));
    }
    let start = p.offset.unwrap_or(0).min(lines.len());
    let mut out = String::new();
    let mut n = 0usize;
    let mut cut = false;
    for line in lines.iter().skip(start) {
        if p.limit.is_some_and(|l| n >= l) || (n > 0 && out.len() + line.len() > MAX_READ) {
            break;
        }
        // A line longer than a page comes cut to one, so reading always moves on (#280).
        let part = line.get(..line.floor_char_boundary(MAX_READ)).unwrap_or(line);
        cut |= part.len() < line.len();
        out.push_str(part);
        out.push('\n');
        n += 1;
    }
    let mut v = json!({"path": shown(&ws, &path), "offset": start, "lines": n, "total_lines": lines.len(), "more": start + n < lines.len(), "text": out});
    if cut {
        v["note"] = json!(format!("Line {} is longer than {} KiB, so only its start is shown.", start + 1, MAX_READ / 1024));
    }
    Ok(ToolOutput::Value(v))
}

/// Above this many lines, a whole read of scratch/FACTS.md gives its outline.
const FACTS_OUTLINE_LINES: usize = 300;

/// A matching roadmap's rows a whole read gives: the functions next in line.
const ROADMAP_ROWS_SHOWN: usize = 10;

/// What a whole read (no offset, no limit) of a long file the builder rereads gives instead of
/// all of it: a matching roadmap's cycle and its next rows, or a long scratch/FACTS.md's parts
/// with where each starts and its newest part in full. FDNY's builder read the exe's 2,016-line
/// ROADMAP.md and its 1,176-line FACTS.md whole before writing one function's C; reading them
/// costs a slow local model minutes each time. Any part still reads with offset and limit.
fn outline_read(ws: &Workspace, path: &Path, lines: &[&str]) -> Option<Value> {
    // Small model mode's (`match_small_model`): a larger model reads a file whole when it asks to.
    ws.manifest.match_small_model.as_ref()?;
    let shown_path = shown(ws, path);
    let reply = |text: String, note: String| json!({"path": shown_path, "offset": 0, "total_lines": lines.len(), "more": true, "text": text, "note": note});
    let in_match = path.parent().and_then(Path::parent).is_some_and(|m| m == ws.app_dir().join("match"));
    if in_match && path.file_name().is_some_and(|n| n == "ROADMAP.md") {
        let table = lines.iter().position(|l| l.starts_with("|---"))?;
        let end = (table + 1 + ROADMAP_ROWS_SHOWN).min(lines.len());
        if end >= lines.len() {
            return None;
        }
        let rest = lines.len() - end;
        return Some(reply(
            lines[..end].join("\n"),
            format!(
                "These are the cycle and the next {ROADMAP_ROWS_SHOWN} functions; native_match_next gives the one to work on now. The other {rest} rows start at line {end}: read on with offset {end} only if you need one of them."
            ),
        ));
    }
    if let Some(v) = split_folded(path, lines) {
        return Some(reply(v.0, v.1));
    }
    if path == ws.scratch_dir().join("FACTS.md") && lines.len() > FACTS_OUTLINE_LINES {
        let parts: Vec<(usize, &str)> = lines.iter().enumerate().filter(|(_, l)| l.starts_with("## ")).map(|(i, l)| (i, l.trim())).collect();
        let &(newest, _) = parts.last()?;
        let mut text = String::from("Its parts, and the line each starts at:\n");
        for (i, (at, heading)) in parts.iter().enumerate() {
            let next = parts.get(i + 1).map_or(lines.len(), |n| n.0);
            text.push_str(&format!("- line {at} ({} lines): {heading}\n", next - at));
        }
        text.push_str(&format!("\nIts newest part, from line {newest}:\n"));
        text.push_str(&lines[newest..].join("\n"));
        return Some(reply(
            text,
            format!(
                "scratch/FACTS.md is {} lines, so a whole read gives its parts and its newest part. Read the part you need with offset (its line) and limit (its lines).",
                lines.len()
            ),
        ));
    }
    None
}

/// How each folded run of a whole read's line ends: text the read shows, never the file's own. A
/// write or edit carrying it is refused, since it would put one comment where hundreds of
/// functions were (FDNY's builder copied it into a script that rewrote SArray.h).
pub(super) const SPLIT_FOLD_MARK: &str = "functions still in assembly, folded] */";

/// What a write or edit carrying [`SPLIT_FOLD_MARK`] is told.
pub(super) const SPLIT_FOLD_REFUSED: &str = "It carries a folded-run line from a whole read (\"/* [lines at offset … functions still in assembly, folded] */\"). That line is how the read shows a run of INCLUDE_ASM lines, not text in the file: written, it would replace those functions with a comment. Edit only the part of the file you're changing, and copy old_text from the lines shown as they are.";

/// The fewest lines in a row of a split file's functions still in assembly that a whole read
/// folds into one line.
const SPLIT_FOLD_RUN: usize = 6;

/// A whole read of a matching split's source file (`match/<program>/src/<file>`) with its
/// functions still in assembly folded: each run of their `INCLUDE_ASM` lines (with the comment
/// naming each and the blank lines between) becomes one line saying which lines it stands for, so
/// the C written in it, word for word, is on the one page. FDNY's SArray.h had 745 such
/// functions around one written in C, and its builder, reading from the top, saw only stubs and
/// sent edits for text it had never seen. `None` for another file or when nothing folds.
fn split_folded(path: &Path, lines: &[&str]) -> Option<(String, String)> {
    let src = path.parent()?;
    let in_split = src.file_name().is_some_and(|n| n == "src") && src.parent().and_then(Path::parent).and_then(Path::file_name).is_some_and(|n| n == "match");
    if !in_split {
        return None;
    }
    let stub = |l: &str| {
        let t = l.trim();
        t.is_empty()
            || t.starts_with(crate::tools::reasm_tools::hybrid::SPLIT_ASM_MACRO)
            || (t.starts_with("/* sub_") && t.ends_with("*/") && !t[2..t.len() - 2].trim().contains(' '))
            || t.starts_with("/* More of ")
    };
    let mut text = String::new();
    let (mut folded, mut i) = (0usize, 0usize);
    while i < lines.len() {
        let end = (i..lines.len()).find(|&j| !stub(lines[j])).unwrap_or(lines.len());
        let asm = lines[i..end].iter().filter(|l| l.trim().starts_with(crate::tools::reasm_tools::hybrid::SPLIT_ASM_MACRO)).count();
        if end - i >= SPLIT_FOLD_RUN && asm > 0 {
            text.push_str(&format!("/* [lines at offset {i} to {}: {asm} {SPLIT_FOLD_MARK}\n", end - 1));
            folded += asm;
            i = end;
        } else {
            let stop = if end == i { i + 1 } else { end };
            for l in &lines[i..stop] {
                text.push_str(l);
                text.push('\n');
            }
            i = stop;
        }
    }
    if folded == 0 || text.len() > MAX_READ {
        return None;
    }
    Some((
        text,
        format!(
            "This is the whole file with its {folded} functions still in assembly folded: every other line is shown exactly as the file has it, so copy edits' old_text from here. A folded run's lines are read with offset and limit."
        ),
    ))
}

/// Up to three files called `name` in the project, outside build output and dependencies, looked
/// for in at most 20,000 entries so a large project answers at once.
fn same_name_in_project(root: &Path, name: &std::ffi::OsStr) -> Vec<PathBuf> {
    const SKIP: &[&str] = &["target", "node_modules", ".git", "dist", "out", "obj"];
    let (mut found, mut seen, mut stack) = (Vec::new(), 0usize, vec![root.to_path_buf()]);
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > 20_000 || found.len() >= 3 {
                return found;
            }
            let p = e.path();
            let file_name = e.file_name();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                if !SKIP.iter().any(|s| file_name == *s) {
                    stack.push(p);
                }
            } else if file_name == name {
                found.push(p);
            }
        }
    }
    found.sort();
    found
}

/// A split's file in `src/` holds a line for every function still in assembly (`INCLUDE_ASM`): a
/// write of the whole file that drops more than one loses those functions from it (FDNY's builder
/// wrote SArray.h over with one function's declaration, dropping the 745 others). A function's C
/// takes the place of its own line, by an edit.
fn split_lines_kept(ws: &Workspace, path: &Path, before: Option<&str>, after: &str) -> Result<(), ToolError> {
    let macro_line = |text: &str| -> std::collections::BTreeSet<String> {
        text.lines().map(str::trim).filter(|l| l.starts_with(super::reasm_tools::hybrid::SPLIT_ASM_MACRO)).map(str::to_string).collect()
    };
    let Some(before) = before else { return Ok(()) };
    let had = macro_line(before);
    let now = macro_line(after);
    let dropped = had.difference(&now).count();
    if dropped <= 1 {
        return Ok(());
    }
    Err(ToolError::invalid(format!(
        "{} holds {} functions still in assembly (their INCLUDE_ASM lines); writing it whole as given would drop {dropped} of them from it, so nothing was written.",
        shown(ws, path),
        had.len()
    ))
    .with_remediation("Put one function's C in place of its own INCLUDE_ASM line with build_file_edit (old_text: that line), and leave the others: they stay assembly until their turn."))
}

/// What a command that dropped a split file's functions still in assembly is told.
const SPLIT_RESTORED_NOTE: &str = "This command dropped functions still in assembly (their INCLUDE_ASM lines) from these split files, so each was put back as it was before the command; nothing else the command did was undone. Put one function's C in place of its own INCLUDE_ASM line with build_files_edit, and leave the others.";

/// A matching split's source files (`match/<program>/src/*`) that hold functions still in
/// assembly, with their text: what a command is checked against afterwards.
fn split_sources(app: &Path) -> Vec<(PathBuf, String)> {
    let Ok(programs) = std::fs::read_dir(app.join("match")) else { return Vec::new() };
    let mut out = Vec::new();
    for program in programs.flatten() {
        let Ok(files) = std::fs::read_dir(program.path().join("src")) else { continue };
        for f in files.flatten().filter(|f| f.file_type().is_ok_and(|t| t.is_file())) {
            if let Ok(text) = std::fs::read_to_string(f.path())
                && text.contains(super::reasm_tools::hybrid::SPLIT_ASM_MACRO)
            {
                out.push((f.path(), text));
            }
        }
    }
    out
}

/// Each split file a command left without more than one of its functions still in assembly (or
/// removed), put back as it was before the command; the ones put back, as shown paths. The write
/// and edit tools refuse such a change, but FDNY's builder made it with a Python script, which
/// replaced SArray.h's 745 functions with one.
fn splits_restored(ws: &Workspace, before: &[(PathBuf, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (path, was) in before {
        let now = std::fs::read_to_string(path).unwrap_or_default();
        if split_lines_kept(ws, path, Some(was), &now).is_err() && std::fs::write(path, was).is_ok() {
            out.push(shown(ws, path));
        }
    }
    out
}

/// Files that are assembly by their extension.
const ASSEMBLY_FILES: &[&str] = &["s", "asm", "nasm", "masm", "a51"];

/// The rebuild is the program's code in its own language: a builder's write in rebuild/ may not
/// add assembly, either an assembly file or inline assembly in C or C++ (more uses than the file
/// had). An operating system's project may, for the boot code that can only be assembly. The
/// person's own inline assembly is theirs: a line of it ([`persons_assembly`]) can be kept,
/// adapted, or brought with its function into another file, and doesn't count as added. Craft
/// Anything's own tools (the matching split) write their assembly without this check.
///
/// [`persons_assembly`]: super::reasm_tools::hybrid::persons_assembly
pub(super) fn assembly_refused(ws: &Workspace, path: &Path, before: Option<&str>, after: &str) -> Result<(), ToolError> {
    use crate::workspace::Layout;
    if !ws.manifest.layout.is_laid_out() || ws.manifest.layout == Layout::Os || !really_inside(&ws.app_dir(), path) {
        return Ok(());
    }
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let shown_path = shown(ws, path);
    let remedy = "Write it in the program's own language (C here), as its author would have: start from the person's source or the decompiled C (native_function_pseudocode) and give it real names and types. Only an operating system's boot code may be assembly.";
    if ASSEMBLY_FILES.contains(&ext.as_str()) && before != Some(after) {
        return Err(ToolError::invalid(format!("{shown_path} is an assembly file, and the rebuild has no assembly of its own.")).with_remediation(remedy));
    }
    use super::reasm_tools::hybrid::{C_FAMILY, assembly_in, persons_assembly};
    if C_FAMILY.contains(&ext.as_str()) {
        let now = assembly_in(after);
        if now.is_empty() {
            return Ok(());
        }
        let persons = persons_assembly(&ws.app_dir());
        // Uses on a line of the person's own assembly don't count.
        let not_theirs = |text: &str, uses: Vec<(usize, String)>| -> Vec<(usize, String)> {
            let lines: Vec<&str> = text.lines().collect();
            uses.into_iter()
                .filter(|(n, _)| {
                    let line = n.checked_sub(1).and_then(|i| lines.get(i)).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default();
                    !persons.contains(&line)
                })
                .collect()
        };
        // In the person's own files (outside Craft Anything's folders), their assembly is adapted
        // in place: an edit may change it as long as it adds no more of it.
        let own_tree = path
            .strip_prefix(ws.app_dir())
            .ok()
            .and_then(|r| r.components().next())
            .is_some_and(|c| !matches!(c.as_os_str().to_str(), Some("match" | "accuracy")));
        if own_tree && before.is_some_and(|b| now.len() <= assembly_in(b).len()) {
            return Ok(());
        }
        let had = before.map_or(0, |b| not_theirs(b, assembly_in(b)).len());
        let now = not_theirs(after, now);
        if now.len() > had
            && let Some((line, word)) = now.first()
        {
            return Err(ToolError::invalid(format!(
                "This would add inline assembly to {shown_path} (`{word}`, first at line {line}), and the rebuild has no assembly of its own."
            ))
            .with_remediation(remedy));
        }
    }
    Ok(())
}

/// What clang's syntax check says about a C or C++ source just written in the app's folder, when
/// it says anything: its errors, or why it couldn't check. Nothing for a clean file, a file
/// elsewhere or another kind of file, or without clang. The builder sees bad C as it writes it,
/// in clang's words, instead of later as an older compiler's terse message (FDNY's builder read
/// VC7's "syntax error : 'type'" on a `(*int *)` cast as an optimizer bug for half an hour).
pub(super) fn syntax_said(ws: &Workspace, path: &Path) -> Option<Value> {
    if !really_inside(&ws.app_dir(), path) {
        return None;
    }
    let comments = process_comments(path);
    let said = crate::lint::c_syntax(path, ws.tools_dir().as_deref());
    let clean = said.as_ref().is_none_or(|s| s["checked"] == true && s["errors"].as_array().is_some_and(Vec::is_empty));
    if clean && comments.is_empty() {
        return None;
    }
    let mut said = said.unwrap_or_else(|| json!({}));
    if !comments.is_empty() {
        said["comments"] = json!({"note": PROCESS_COMMENTS_NOTE, "lines": comments});
    }
    Some(said)
}

/// Words in a comment that tell how the code was made rather than what it does: FDNY's builder
/// ended nearly every comment with "as the .s does".
const PROCESS_WORDS: &[&str] =
    &[".s does", "the .s", ".s file", "disassembl", "decompil", "ghidra", "pseudo-c", "pseudocode", "the asm", "assembly does", "as the assembly"];

/// The most comment lines a write's answer quotes.
const PROCESS_SHOWN: usize = 8;

const PROCESS_COMMENTS_NOTE: &str = "These comments tell how the code was made (the disassembly, the .s file, the decompiler). A comment says what the code does and why, in the program's own terms, as its author would have written it, or nothing: rewrite or remove them.";

/// The comment lines in a C or C++ file that talk about the disassembly or the decompiler, as
/// `line: text`.
fn process_comments(path: &Path) -> Vec<String> {
    let c_like = path.extension().and_then(|e| e.to_str()).is_some_and(|e| ["c", "h", "cpp", "cc", "hpp", "cxx"].contains(&e.to_ascii_lowercase().as_str()));
    let Some(text) = c_like.then(|| std::fs::read_to_string(path).ok()).flatten() else { return Vec::new() };
    let mut out = Vec::new();
    let mut in_block = false;
    for (n, line) in text.lines().enumerate() {
        let comment = if in_block { Some(line) } else { line.find("/*").or_else(|| line.find("//")).map(|i| &line[i..]) };
        if line.contains("/*") {
            in_block = true;
        }
        if in_block && line.contains("*/") {
            in_block = false;
        }
        let Some(c) = comment else { continue };
        let lower = c.to_ascii_lowercase();
        if PROCESS_WORDS.iter().any(|w| lower.contains(w)) {
            if out.len() < PROCESS_SHOWN {
                out.push(format!("{}: {}", n + 1, line.trim()));
            } else {
                break;
            }
        }
    }
    out
}

pub(super) fn write_checked(ctx: &mut Ctx<'_>, path: &Path, content: &str) -> Result<(), ToolError> {
    if content.len() > MAX_WRITE {
        return Err(ToolError::invalid("That file is too big to write in one go (8 MB at most)."));
    }
    approve(ctx, "Write", &json!({"file_path": path.display().to_string()}))?.map_err(refused)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| ToolError::io(dir.display(), e))?;
    }
    crate::project::write_atomic(path, content.as_bytes())
}

/// High accuracy mode on a program: the rebuild's files wait for the analysis. A write in app/
/// (other than app/accuracy/) is refused until app/accuracy/symbols.md names something, and then
/// until every routine in app/accuracy/routines.json has a case taken from the original (`ran` or
/// `emulated`): in the lz4 run Qwen wrote 1,300 lines before any symbols or cases, and recalled an
/// algorithm instead of reading it.
pub fn accuracy_gate(accurate: bool, ws: &Workspace, path: &Path) -> Result<(), ToolError> {
    use crate::accuracy;
    let program = matches!(&ws.manifest.target, crate::workspace::TargetRef::Local { path } if !path.is_dir());
    let app = ws.app_dir();
    let dir = app.join(accuracy::DIR);
    if !accurate || !program || !inside(&app, path) || inside(&dir, path) {
        return Ok(());
    }
    let symbols = std::fs::read_to_string(dir.join(accuracy::SYMBOLS)).unwrap_or_default();
    // A name and where it is on one line: `FUN_00401000: hash_xxh32`, a table row, `a = b`.
    let named = symbols.lines().any(|l| {
        let l = l.trim().trim_start_matches(['-', '*', ' ']);
        !l.starts_with('#')
            && l.chars().filter(|c| c.is_alphanumeric()).count() >= 3
            && [":", "=", "|", "->", "	"].iter().any(|sep| l.trim_matches('|').contains(sep))
    });
    let gate = |what: String, how: &str| {
        Err(ToolError::new(ErrorCode::ConsentRequired, format!("High accuracy mode: {what}, so the rebuild's files can't be written yet."))
            .with_remediation(how))
    };
    if !named {
        return gate(
            format!("app/{}/{} doesn't name anything yet (the symbol analysis comes first)", accuracy::DIR, accuracy::SYMBOLS),
            "Decompile the parts that matter, name what you work out (native_name_set and friends), and list each name with where it is and how sure you are in app/accuracy/symbols.md. Scratch notes go in scratch/.",
        );
    }
    let routines = match accuracy::read::<accuracy::Routines>(&dir.join(accuracy::ROUTINES)) {
        Ok(r) => r,
        Err(why) => {
            return gate(
                format!("the routine cases aren't ready ({why})"),
                "Write app/accuracy/routines.json with the important routines and cases taken from the original (native_function_emulate or running it: how emulated or ran) before writing the rebuild.",
            );
        }
    };
    let missing: Vec<&str> =
        routines.routines.iter().filter(|r| !r.cases.iter().any(|c| matches!(c.how.as_str(), "ran" | "emulated"))).map(|r| r.name.as_str()).collect();
    if routines.routines.is_empty() {
        return gate(
            "app/accuracy/routines.json lists no routines".into(),
            "List the important routines and give each a case taken from the original (how emulated or ran).",
        );
    }
    if !missing.is_empty() {
        return gate(
            format!("these routines have no case taken from the original yet: {}", missing.join(", ")),
            "Give each at least one case from native_function_emulate or from running the original (how emulated or ran); a routine you can't run that way stays out of routines.json, with why in scratch/FACTS.md.",
        );
    }
    Ok(())
}

/// Endings of files that are a probe's input or output, not part of an app.
const PROBE_ENDINGS: &[&str] = &["txt", "log", "out", "tmp", "bin", "dat", "hex", "lz4", "zst", "gz", "ps1", "bat", "cmd", "diff", "orig"];

/// Files at the top of app/ (of `names`) that look like probes and that nothing in app/ refers to:
/// app/ is what ships, and the lz4 run left e.txt, o.txt and s.*.lz4 there as it probed.
pub fn stray_files(app: &Path, names: &[String]) -> Vec<String> {
    let probe = |n: &str| n.rsplit_once('.').is_some_and(|(_, ext)| PROBE_ENDINGS.contains(&ext.to_lowercase().as_str()));
    let candidates: Vec<&String> = names.iter().filter(|n| probe(n)).collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    // What app/'s own text says (sources, manifests, scripts), outside build output.
    let mut text = String::new();
    let mut stack = vec![(app.to_path_buf(), 0u8)];
    let mut read = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if depth < 6 && !["target", "node_modules", ".git", "dist", "build"].contains(&name.as_str()) {
                    stack.push((path, depth + 1));
                }
            } else if !probe(&name)
                && read < 4 * 1024 * 1024
                && e.metadata().is_ok_and(|m| m.len() < 512 * 1024)
                && let Ok(t) = std::fs::read_to_string(&path)
            {
                read += t.len();
                text.push_str(&t);
            }
        }
    }
    candidates.into_iter().filter(|n| !text.contains(n.as_str())).map(|n| format!("app/{n}")).collect()
}

/// The top-level files of `dir`, by name.
fn top_files(dir: &Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()
}

/// The warning for stray files a run or a write left in app/.
fn stray_warning(stray: &[String]) -> Value {
    json!({
        "kind": "stray_files",
        "text": format!("These look like probe files and nothing in app/ uses them: {}. app/ is what ships: run probes in scratch/ (build_program_run with cwd \"scratch\") and delete these.", stray.join(", ")),
    })
}

/// What a write's result adds about where the file went: a facts file other than the one kept
/// through compaction, or a file outside app/ that isn't a scratch note.
fn place_note(ws: &Workspace, path: &Path) -> Option<&'static str> {
    let scratch = ws.scratch_dir();
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name.starts_with("facts") && name.ends_with(".md") && path != scratch.join("FACTS.md") {
        return Some(
            "Only scratch/FACTS.md is kept word for word when the conversation is compacted: add these facts to it rather than keeping a second file.",
        );
    }
    // Scratch is where the brief sends notes and helper scripts; an OS project's bin/ is where its
    // builds go.
    if inside(&scratch, path) || ws.bin_dir().is_some_and(|b| inside(&b, path)) {
        return None;
    }
    // A model that leaves out `app/` would otherwise build beside the app, where no check looks.
    (!inside(&ws.app_dir(), path)).then_some(if ws.manifest.layout.is_laid_out() {
        "This file is outside rebuild/: the rebuild's own files go in rebuild/ (paths like rebuild/package.json), your notes and scripts in scratch/."
    } else {
        "This file is outside app/: the app's own files go in app/ (paths like app/package.json)."
    })
}

fn build_file_write(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WriteParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let path = writable(ctx, &ws, &p.path)?;
    accuracy_gate(ctx.session.accurate(), &ws, &path)?;
    let before = std::fs::read_to_string(&path).ok();
    let appended = |old: &str| if !old.is_empty() && !old.ends_with('\n') { format!("{old}\n{}", p.content) } else { format!("{old}{}", p.content) };
    let mut content = match (&before, p.append) {
        (Some(old), true) => appended(old),
        _ => p.content.clone(),
    };
    // Replacing a long scratch/FACTS.md with a short text would drop most of its facts. Refusing
    // kept them, but the System 6 builder then went on without its new ones (four times), so
    // they're added at the end instead, and the result says so.
    let mut appended_instead = None;
    if path == ws.scratch_dir().join("FACTS.md")
        && let Some(old) = &before
        && old.len() >= FACTS_GUARD
        && content.len() < old.len() / 2
    {
        appended_instead = Some(old.len());
        content = appended(old);
    }
    assembly_refused(&ws, &path, before.as_deref(), &content)?;
    if content.contains(SPLIT_FOLD_MARK) {
        return Err(ToolError::invalid(format!("Nothing was written to {}.", p.path)).with_remediation(SPLIT_FOLD_REFUSED));
    }
    split_lines_kept(&ws, &path, before.as_deref(), &content)?;
    let kept = keep_facts_version(&ws, &path, &content);
    write_checked(ctx, &path, &content)?;
    let mut out = json!({"written": shown(&ws, &path), "bytes": content.len()});
    if let Some(s) = syntax_said(&ws, &path) {
        out["syntax"] = s;
    }
    if let Some(old) = appended_instead {
        out["appended_instead"] = json!(true);
        out["note"] = json!(format!(
            "scratch/FACTS.md holds {old} bytes, and replacing it with {} would have dropped most of its facts, so these were added at its end instead. Add facts with append: true, and correct one with build_file_edit.",
            p.content.len()
        ));
    }
    if let Some(kept) = kept {
        out["kept_earlier"] = json!(kept);
    }
    if let Some(note) = place_note(&ws, &path).filter(|_| appended_instead.is_none()) {
        out["note"] = json!(note);
    }
    if path.parent() == Some(ws.app_dir().as_path()) {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let stray = stray_files(&ws.app_dir(), &[name]);
        if !stray.is_empty() {
            out["warnings"] = json!([stray_warning(&stray)]);
        }
    }
    Ok(ToolOutput::Value(out))
}

/// Below this size, a rewrite of scratch/FACTS.md isn't checked for what it drops.
const FACTS_GUARD: usize = 1024;

/// Where earlier versions of scratch/FACTS.md are kept when a write shortens it: searchable, and
/// never read into the conversation unless the builder looks.
pub const FACTS_HISTORY_DIR: &str = "scratch/facts-history";
/// Earlier versions kept; the oldest go past this.
const FACTS_HISTORY_KEEP: usize = 10;
/// At most one kept version in this long: a tidy made of many small edits keeps the version
/// before its first one.
const FACTS_HISTORY_EVERY: Duration = Duration::from_secs(30 * 60);

/// Before a write makes scratch/FACTS.md shorter, keep the version on disk in
/// [`FACTS_HISTORY_DIR`], so what's corrected or tidied away can still be searched for. Asked
/// to keep its 1.3 MB of notes consistent, the System 6 builder would drop entries, and nothing
/// would have held them. Returns the kept copy's path as the builder names it.
pub(super) fn keep_facts_version(ws: &Workspace, path: &Path, new: &str) -> Option<String> {
    if path != ws.scratch_dir().join("FACTS.md") {
        return None;
    }
    let old = std::fs::read_to_string(path).ok()?;
    if new.len() >= old.len() || old.len() < FACTS_GUARD {
        return None;
    }
    let dir = ws.root.join(FACTS_HISTORY_DIR);
    let mut kept: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("FACTS-"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    kept.sort();
    let now = std::time::SystemTime::now();
    if kept.last().is_some_and(|(t, _)| now.duration_since(*t).is_ok_and(|d| d < FACTS_HISTORY_EVERY)) {
        return None;
    }
    std::fs::create_dir_all(&dir).ok()?;
    let secs = now.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let copy = dir.join(format!("FACTS-{secs}.md"));
    craft_anything_platform::fs::write_atomic(&copy, old.as_bytes()).ok()?;
    kept.push((now, copy.clone()));
    for (_, gone) in kept.iter().take(kept.len().saturating_sub(FACTS_HISTORY_KEEP)) {
        let _ = std::fs::remove_file(gone);
    }
    Some(shown(ws, &copy))
}

fn build_file_restore(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RestoreParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let path = writable(ctx, &ws, &p.path)?;
    if ws.manifest.app_in_root || !(inside(&ws.app_dir(), &path) || inside(&ws.scratch_dir(), &path)) {
        return Err(ToolError::invalid(format!("{} isn't in app/ or scratch/, the folders the project history keeps.", p.path)));
    }
    if p.snapshot.as_deref().is_some_and(|id| !(4..=40).contains(&id.len()) || !id.chars().all(|c| c.is_ascii_hexdigit())) {
        return Err(ToolError::invalid("That isn't a snapshot id (4-40 hexadecimal digits).").with_remediation("Use an id from the snapshots this tool lists."));
    }
    accuracy_gate(ctx.session.accurate(), &ws, &path)?;
    let enabled = ctx.session.settings.build.history;
    let rel = path.strip_prefix(&ws.root).map(|r| r.to_string_lossy().replace('\\', "/")).map_err(|_| ToolError::invalid("That file isn't in the project."))?;
    let off = |o: history::Off| ToolError::unsupported(format!("There's no history to restore from: {}.", o.words()));
    let current = std::fs::read(&path).ok();
    let Some((snap, bytes)) = history::contents(&ws, enabled, &rel, p.snapshot.as_deref(), current.as_deref()).map_err(off)? else {
        let kept = history::snapshots_of(&ws, enabled, &rel).unwrap_or_default().len();
        return Err(ToolError::invalid(format!("No snapshot holds a different version of {rel} ({kept} snapshot(s) have it)."))
            .with_remediation("Name a snapshot from an earlier call, or rebuild the file from what you know."));
    };
    // Keep the file as it is now first, so this restore can be undone the same way.
    let _ = history::snapshot(&ws, enabled, &format!("Before restoring {rel}"));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| ToolError::io(dir.display(), e))?;
    }
    craft_anything_platform::fs::write_atomic(&path, &bytes)?;
    let snapshots: Vec<Value> =
        history::snapshots_of(&ws, enabled, &rel).unwrap_or_default().iter().map(|s| json!({"snapshot": s.id, "when": s.when, "why": s.why})).collect();
    Ok(ToolOutput::Value(json!({
        "restored": rel,
        "from": {"snapshot": snap.id, "when": snap.when, "why": snap.why},
        "bytes": bytes.len(),
        "snapshots": snapshots,
    })))
}

fn build_file_edit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EditParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let path = writable(ctx, &ws, &p.path)?;
    accuracy_gate(ctx.session.accurate(), &ws, &path)?;
    let text = read_text_for_edit(&path, &p.path)?;
    let (old, new_text) = super::build_edits::as_meant(&text, &p.old_text, &p.new_text);
    let old = super::build_edits::at_end(&text, old);
    let count = if old.is_empty() { 0 } else { text.matches(old.as_ref()).count() };
    let new = match (count, p.replace_all) {
        (0, _) => {
            let near = super::build_edits::closest(&text, &p.old_text).map(|n| format!(" Copy it exactly: {n}")).unwrap_or_default();
            return Err(ToolError::invalid(format!("old_text isn't in {}.{near}", p.path))
                .with_remediation("Copy the text from the file exactly (read it again if the closest line isn't it)."));
        }
        (1, _) | (_, true) => text.replace(old.as_ref(), &new_text),
        (n, false) => {
            return Err(ToolError::invalid(format!("old_text appears {n} times in {}.", p.path))
                .with_remediation("Include more surrounding text so it appears once, or set replace_all."));
        }
    };
    assembly_refused(&ws, &path, Some(&text), &new)?;
    let kept = keep_facts_version(&ws, &path, &new);
    write_checked(ctx, &path, &new)?;
    let mut out = json!({"edited": shown(&ws, &path), "replaced": if p.replace_all { count } else { 1 }});
    if let Some(s) = syntax_said(&ws, &path) {
        out["syntax"] = s;
    }
    if let Some(kept) = kept {
        out["kept_earlier"] = json!(kept);
    }
    Ok(ToolOutput::Value(out))
}

/// What to run after a build command that succeeded, set by a higher layer (the OS kind boots the
/// kernel just built and compares it with the original). Its result goes in the command's result
/// as `after_build`, so every build comes with evidence of what it does: the xv6 builder said its
/// shell prompt appeared when the kernel still faulted, and nothing checked. `None` when it has
/// nothing to say for this project (another kind, nothing new built).
pub struct AfterBuild(pub AfterBuildFn);

/// The check [`AfterBuild`] runs: the session, the project, and the call's cancel.
pub type AfterBuildFn = std::sync::Arc<dyn Fn(&crate::Session, &Workspace, &crate::CancelToken) -> Option<Value> + Send + Sync>;

/// Whether `command` builds or tests (one of [`BUILD_WORDS`]).
fn builds(command: &str) -> bool {
    let lower = command.to_lowercase();
    BUILD_WORDS.iter().any(|w| lower.contains(w))
}

/// Commands that build or test: their exit code is the result a builder acts on.
const BUILD_WORDS: &[&str] = &[
    "cargo build",
    "cargo test",
    "cargo check",
    "cargo run",
    "cargo clippy",
    "npm run build",
    "npm test",
    "npx tsc",
    "dotnet build",
    "dotnet test",
    "go build",
    "go test",
    "cmake --build",
    "msbuild",
    "make",
    "ninja",
    "gradle",
    "mvn",
    "godot",
    "python -m compileall",
];

/// Programs that read another's output; at the end of a pipe, the pipe's exit code is theirs.
const FILTERS: &[&str] = &["grep", "head", "tail", "findstr", "select-string", "sort", "more", "less", "find", "awk", "sed", "cut", "wc", "tee"];

/// Text that means a step failed even when the command's exit code says it didn't.
const FAILURE_TEXT: &[&str] = &[
    "error[e",
    "error: could not compile",
    "method invocation failed",
    "is not recognized as an internal or external command",
    "is not recognized as the name of a cmdlet",
    "traceback (most recent call last)",
    "cannot find path",
    "the system cannot find the",
    "command not found",
    "fatal error",
    "build failed",
];

/// What a failed compile says in instruction matching, beside the lines it names.
pub(crate) const MATCHING_COMPILER_NOTE: &str = "The original was built by this compiler, so it isn't the thing to get around: an error here is in the C, never a compiler bug. Read each line beside its message and write C this compiler accepts, the way the program's author did; don't rewrite it to dodge the compiler.";

/// The most source lines a failed command's result quotes.
const QUOTED_LINES: usize = 16;

/// The lines a failed compile's messages point at (`file(12) : error C2059`, `file:12:3: error`),
/// read from disk as they are now, each with the message: one per line, at most [`QUOTED_LINES`].
/// The paths are taken from the folder the command changed to (`cd /d <dir> &&`), else the app's
/// folder. A builder that reads a message as being about something else sees what the line holds;
/// one told its file "doesn't match" what the compiler says sees that it does.
pub(crate) fn quoted_lines(command: &str, app: &Path, output: &str) -> Vec<Value> {
    static AT: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?m)^\s*((?:[A-Za-z]:)?[^\s:(][^:(\r\n]*?\.[A-Za-z0-9+]{1,4})(?:\((\d+)(?:,\d+)?\)\s*:|:(\d+):(?:\d+:)?)\s*((?:fatal )?error[^\r\n]*)",
        )
        .ok()
    });
    let Some(at) = AT.as_ref() else { return Vec::new() };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for step in command.split("&&") {
        let words: Vec<&str> = step.split_whitespace().collect();
        if let Some(first) = words.first()
            && first.eq_ignore_ascii_case("cd")
        {
            let rest: Vec<&str> = words.iter().skip(1).copied().filter(|w| !w.eq_ignore_ascii_case("/d")).collect();
            let dir = PathBuf::from(rest.join(" ").trim_matches('"'));
            dirs.insert(0, if dir.is_absolute() { dir } else { dirs.first().cloned().unwrap_or_else(|| app.to_path_buf()).join(dir) });
        }
    }
    dirs.push(app.to_path_buf());
    let mut files: std::collections::HashMap<PathBuf, Option<Vec<String>>> = std::collections::HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for c in at.captures_iter(output) {
        if out.len() >= QUOTED_LINES {
            break;
        }
        let (Some(file), Some(message)) = (c.get(1), c.get(4)) else { continue };
        let Some(line) = c.get(2).or_else(|| c.get(3)).and_then(|m| m.as_str().parse::<usize>().ok()) else { continue };
        let file = file.as_str().trim();
        if !seen.insert((file.to_string(), line)) {
            continue;
        }
        let path = Path::new(file);
        let Some(found) = (if path.is_absolute() { Some(path.to_path_buf()) } else { dirs.iter().map(|d| d.join(path)).find(|p| p.is_file()) }) else {
            continue;
        };
        let text = files.entry(found.clone()).or_insert_with(|| {
            let meta = std::fs::metadata(&found).ok()?;
            (meta.len() <= 16 * 1024 * 1024)
                .then(|| std::fs::read(&found).ok())
                .flatten()
                .map(|b| String::from_utf8_lossy(&b).lines().map(str::to_string).collect())
        });
        let Some(source) = text.as_ref().and_then(|t| line.checked_sub(1).and_then(|i| t.get(i))) else { continue };
        out.push(json!({"at": format!("{file}({line})"), "message": message.as_str().trim(), "line": source.chars().take(240).collect::<String>()}));
    }
    out
}

/// What a builder could misread in a command's result: a build piped into a filter (the exit code
/// is the filter's), and failure text in a run that exited 0. Kinds: `exit_code_not_the_builds`,
/// `failure_text`.
pub fn command_warnings(command: &str, stdout: &str, stderr: &str, success: bool) -> Vec<Value> {
    let mut out = Vec::new();
    let lower = command.to_lowercase();
    // Pipes, not `||` (or) between steps.
    let pieces: Vec<&str> = lower.split('|').collect();
    let mut i = 0;
    while i + 1 < pieces.len() {
        let (left, right) = (pieces.get(i).copied().unwrap_or(""), pieces.get(i + 1).copied().unwrap_or(""));
        if right.is_empty() || left.is_empty() {
            i += 2;
            continue;
        }
        let first = right.split_whitespace().next().unwrap_or("").trim_start_matches('(').trim_end_matches(".exe");
        // The last step before the pipe (`a && b | c` pipes b); `2>&1` isn't a step boundary.
        let step = ["&&", ";", " & "].iter().fold(left, |s, sep| s.rsplit(sep).next().unwrap_or(s));
        if FILTERS.contains(&first) && BUILD_WORDS.iter().any(|w| step.contains(w)) {
            out.push(json!({
                "kind": "exit_code_not_the_builds",
                "text": format!("The build's output went through `{first}`, so this exit code is `{first}`'s, not the build's: it may have failed. Run the build without a pipe (or send its output to a file and read that) to know."),
            }));
            break;
        }
        i += 1;
    }
    // PowerShell inline through cmd.exe (the command's shell on Windows): cmd reads |, &, ^ and
    // quotes first, so `$_`, pipes and quoted patterns reach PowerShell changed (the xv6 builder
    // lost `$_` twice and its quoted greps found nothing).
    let ps_inline = (lower.contains("powershell") || lower.contains("pwsh")) && (lower.contains(" -command") || lower.contains(" -c "));
    if ps_inline && (command.contains("$_") || command.contains('|') || command.matches('"').count() > 2) {
        out.push(json!({
            "kind": "shell_quoting",
            "text": "This runs PowerShell inline through cmd.exe, which handles |, &, ^ and quotes first, so $_, pipes and quoted text may not reach PowerShell as written. Write the script to scratch/ (a .ps1) and run powershell -File with it, or run the program with build_program_run (no shell).",
        }));
    }
    if success {
        let text = format!("{stdout}\n{stderr}");
        if let Some(line) = text.lines().find(|l| {
            let l = l.to_lowercase();
            FAILURE_TEXT.iter().any(|m| l.contains(m))
        }) {
            out.push(json!({
                "kind": "failure_text",
                "text": format!("It exited 0, but its output says something failed: {}", line.trim().chars().take(200).collect::<String>()),
            }));
        }
    }
    out
}

/// When a run ended at its time limit or was stopped, stop the emulated machines it started that
/// are still running (qvm's supervisor isn't the command's child, so ending the command left them):
/// in Craft Anything's qvm home and the homes the command or the build's activity log named.
fn stop_machines_left_by(ctx: &mut Ctx<'_>, ws: &Workspace, command: &str, began: std::time::SystemTime, e: &ToolError) {
    if !matches!(e.code, ErrorCode::TimedOut | ErrorCode::Cancelled) {
        return;
    }
    let stopped = stop_machines_started_since(&ctx.session.settings, ws, command, began);
    if !stopped.is_empty() {
        log::info!("stopped the emulated machines a stopped command left running: {}", stopped.join(", "));
        ctx.report(None, format!("Stopped the emulated machines it left running: {}", stopped.join(", ")));
    }
}

/// Stop the emulated machines started since `began` that are still running, in Craft Anything's
/// qvm home and the homes `command` or the build's activity log named; their names. For a command
/// that ended at its limit or was stopped, as qvm's supervisor outlives it.
pub fn stop_machines_started_since(settings: &crate::settings::Settings, ws: &Workspace, command: &str, began: std::time::SystemTime) -> Vec<String> {
    use craft_anything_engines::qvm;
    let Some(program) = settings.engine_path(qvm::ID) else { return Vec::new() };
    let log = std::fs::read_to_string(ws.records_dir().join(crate::workspace::ACTIVITY_LOG)).unwrap_or_default();
    let mut homes = qvm::homes_named(command);
    for h in qvm::homes_named(&log).into_iter().chain([settings.qvm_home()]) {
        if !homes.contains(&h) {
            homes.push(h);
        }
    }
    let never: qvm::Cancel = std::sync::Arc::new(|| false);
    let mut stopped = Vec::new();
    for home in homes.into_iter().filter(|h| h.join("vms").is_dir()) {
        let q = qvm::Qvm { program: program.clone(), home, rompath: settings.engines.mame_roms.clone() };
        stopped.extend(qvm::kill_started_since(&q, began, &never));
    }
    stopped
}

/// The builder's programs write their output as UTF-8, which is how it's read back. Python on
/// Windows writes to a pipe in the ANSI code page (cp1252), so the System 6 builder's scripts failed
/// with `UnicodeEncodeError` on a ✓ and it learned to print ASCII only.
pub fn utf8_output(p: Process) -> Process {
    p.env("PYTHONUTF8", "1").env("PYTHONIOENCODING", "utf-8")
}

/// Programs that keep their state in the person's home folder, by the variable that moves it, and
/// Craft Anything's own place for it. The System 6 builder ran qvm with no `QVM_HOME` and made its
/// machines among the person's own VMs in `~/.qvm`.
pub fn tool_homes(settings: &crate::settings::Settings) -> Vec<(&'static str, PathBuf)> {
    let mut homes = vec![("QVM_HOME", settings.qvm_home())];
    if let Some(roms) = &settings.engines.mame_roms {
        homes.push(("QVM_ROMPATH", roms.clone()));
    }
    homes
}

/// `homes` given to `p`, each unless this process's own environment already sets it (the
/// person's choice stands); a command can still set its own.
pub fn with_tool_homes(mut p: Process, homes: &[(&'static str, PathBuf)]) -> Process {
    for (var, path) in homes {
        if std::env::var_os(var).is_none() {
            p = p.env(var, path);
        }
    }
    p
}

/// How the builder's programs start: writing UTF-8 ([`utf8_output`]), with Craft Anything's own
/// homes for tools that keep state ([`tool_homes`]).
pub fn builder_env(p: Process, settings: &crate::settings::Settings) -> Process {
    with_tool_homes(utf8_output(p), &tool_homes(settings))
}

/// `python -I` ignores every `PYTHON*` variable, [`utf8_output`]'s too (the System 6 builder ran
/// it that way 26 times); `-X utf8` on its command line is read even then. `cmd` with `-X utf8`
/// put before each Python's `-I`, or `None` when nothing needed it.
pub fn python_utf8_command(cmd: &str) -> Option<String> {
    static PY: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#"(?i)(^|[\s"&|;(])((?:[^\s"&|;()]*[\\/])?(?:python[0-9.]*|py)(?:\.exe)?"?)(\s+)-I\b"#).ok());
    let re = PY.as_ref()?;
    if cmd.contains("-X utf8") || !re.is_match(cmd) {
        return None;
    }
    Some(re.replace_all(cmd, "${1}${2}${3}-X utf8 -I").into_owned())
}

/// [`python_utf8_command`] for a program run with its arguments: `-X utf8` first when it's Python
/// in isolated mode.
pub fn python_utf8_args(program: &Path, args: &[String]) -> Option<Vec<String>> {
    let stem = program.file_stem()?.to_str()?.to_ascii_lowercase();
    let python = stem == "py" || (stem.starts_with("python") && stem.trim_start_matches("python").chars().all(|c| c.is_ascii_digit() || c == '.'));
    let isolated = args.iter().take_while(|a| a.starts_with('-')).any(|a| a == "-I");
    let already = args.windows(2).any(|w| w[0] == "-X" && w[1] == "utf8");
    (python && isolated && !already).then(|| ["-X".to_string(), "utf8".to_string()].into_iter().chain(args.iter().cloned()).collect())
}

/// Why a command line with a line break in it is refused where commands run in cmd (Windows): cmd
/// reads a command only up to its first line break and runs that, so the rest was dropped and the
/// command still exited 0. The System 6 builder sent 104 such commands in two days (`python -I -c
/// "` and the program on the next lines), each printing nothing, and came to know it as "the
/// empty-stdout issue".
pub fn multi_line_refusal(command: &str, windows: bool) -> Option<ToolError> {
    let lines = command.trim().lines().filter(|l| !l.trim().is_empty()).count();
    (windows && lines > 1).then(|| {
        ToolError::invalid(format!(
            "This command has {lines} lines, and commands here run in cmd, which reads only up to the first line break: the rest would be dropped without a word."
        ))
        .with_remediation("Write the program to a script file with build_file_write and run the file (`python -I scratch\\x.py`), give a program its text as one argument with build_program_run (program `python`, args `[\"-I\", \"-c\", \"…\"]`), or join commands on one line with `&&`.")
        .with_details(json!({"reason": "multi_line_command", "lines": lines}))
    })
}

/// How many programs this process has written for [`python_c_program`], naming each file.
static PROGRAMS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A command whose only line breaks are in a Python program given with `-c "…"`, as it can run
/// where commands run in cmd: that program (the text to the command's last `"`) is written to
/// `script` and run from there. Returns the command to run and the program. The System 6 builder
/// sent 52 commands so after their refusal said how to run them (`cd /d … && python -I -c "` with
/// the program on the next lines), each a turn of its own. A Python not isolated with `-I` finds
/// modules in the folder it runs in, as with `-c`, not in the script's.
pub fn python_c_program(command: &str, script: &str) -> Option<(String, String)> {
    let start = command.find(" -c \"")?;
    let (before, rest) = command.split_at(start);
    let code_start = rest.find('"')? + 1;
    let after_quote = rest.get(code_start..)?;
    let close = after_quote.rfind('"')?;
    let (code, after) = (after_quote.get(..close)?, after_quote.get(close + 1..)?);
    let python_word = before.rsplit(['&', '|', '(']).next()?.split_whitespace().any(|w| {
        let stem = std::path::Path::new(w.trim_matches('"')).file_stem().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        stem == "py" || (stem.starts_with("python") && stem.trim_start_matches("python").chars().all(|c| c.is_ascii_digit() || c == '.'))
    });
    if !python_word || !code.contains('\n') || before.contains('\n') || after.contains('\n') {
        return None;
    }
    let isolated = before.split_whitespace().any(|w| w == "-I");
    let program = if isolated {
        code.to_string()
    } else {
        // On the program's first line when it's empty (as `-c "` then a line break leaves it), so
        // a traceback's line numbers stay the program's own.
        let fix = "import sys; sys.path.insert(0, '')";
        match code.strip_prefix('\n').or_else(|| code.strip_prefix("\r\n")) {
            Some(body) => format!("{fix}\n{body}"),
            None => format!("{fix}\n{code}"),
        }
    };
    Some((format!("{before} \"{script}\"{after}"), program))
}

/// Why a `find` from the file system's root is refused: under WSL `/` holds every Windows drive
/// (`/mnt/c`, `/mnt/d`…), so the System 6 builder's `find / -name LowMem.h` walked them all and was
/// stopped at its time limit, twice (10 and 5 minutes). One that stays on the root's own file
/// system (`-xdev`, `-mount`) goes ahead, as does a find from any folder.
pub fn whole_disk_find_refusal(command: &str) -> Option<ToolError> {
    // A `find` that starts a command: at the beginning, after a separator, or first in a quoted
    // script (`wsl … bash -lc "find / …"`), and given `/` as where to start. Words mentioning it
    // (`echo find / is slow`) don't count.
    let starts = command.match_indices("find").any(|(at, _)| {
        let before = command.get(..at).unwrap_or("").trim_end();
        let starts_command = before.is_empty() || before.ends_with([';', '&', '|', '(', '`', '"', '\'']);
        let rest = command.get(at + 4..).unwrap_or("");
        let root = rest.trim_start().strip_prefix('/').is_some_and(|r| r.is_empty() || r.starts_with(|c: char| c.is_whitespace() || c == '"' || c == '\''));
        starts_command && rest.starts_with(char::is_whitespace) && root
    });
    let stays = command.split_whitespace().any(|w| w.trim_matches(['"', '\'']) == "-xdev" || w.trim_matches(['"', '\'']) == "-mount");
    (starts && !stays).then(|| {
        ToolError::invalid(
            "`find /` searches the whole file system, and under WSL that includes every Windows drive (/mnt/c, /mnt/d…): it runs until its time limit.",
        )
        .with_remediation(
            "Start it from the folder the file should be in (a toolchain's include folder, the project), or keep it to one file system with -xdev.",
        )
        .with_details(json!({"reason": "whole_disk_find"}))
    })
}

/// A failed command that couldn't find a path: where it ran, as relative paths in it start there
/// (FDNY's builder listed `rebuild\\match` three times from inside rebuild/).
fn not_found_here(success: bool, output: &str, place: &str, ran_in: &Path, root: &Path) -> Option<String> {
    let lower = output.to_ascii_lowercase();
    let missing = ["file not found", "cannot find the path", "cannot find the file", "no such file or directory", "the system cannot find"];
    if success || !missing.iter().any(|m| lower.contains(m)) || ran_in == root {
        return None;
    }
    let up = ran_in.strip_prefix(root).map(|r| r.components().count()).unwrap_or(0);
    Some(format!(
        "Something it names wasn't found. The command ran in {place} ({}), so a relative path in it starts there, not at the project folder ({}): from here the project folder is {}, or give the full path.",
        ran_in.display(),
        root.display(),
        if up == 0 { ".".to_string() } else { vec![".."; up].join(if cfg!(windows) { "\\" } else { "/" }) }
    ))
}

fn build_command_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: CommandParams = parse_params(params)?;
    // A Python program on the lines after `-c "` runs from a file, where cmd would drop it.
    let mut from_file = None;
    if multi_line_refusal(&p.command, cfg!(windows)).is_some() {
        let dir = ctx.session.settings.engine_store_dir().join("command-programs");
        let script = dir.join(format!("{}-{}.py", std::process::id(), PROGRAMS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        if let Some((command, program)) = python_c_program(&p.command, &script.display().to_string()) {
            std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
            std::fs::write(&script, program).map_err(|e| ToolError::io(script.display(), e))?;
            from_file = Some((std::mem::replace(&mut p.command, command), script));
        }
    }
    if let Some(e) = multi_line_refusal(&p.command, cfg!(windows)) {
        return Err(e);
    }
    if let Some(e) = whole_disk_find_refusal(&p.command) {
        return Err(e);
    }
    let ws = workspace(ctx)?;
    approve(ctx, "Bash", &json!({"command": p.command}))?.map_err(refused)?;
    let app = ws.app_dir();
    std::fs::create_dir_all(&app).map_err(|e| ToolError::io(app.display(), e))?;
    let inner = app.join("app");
    let had_inner = inner.is_dir();
    let before_top = top_files(&app);
    let splits = split_sources(&app);
    // A command can change any file: keep the project as it is first (when anything changed).
    let snapshot = history::snapshot(&ws, ctx.session.settings.build.history, &format!("Before running: {}", p.command.chars().take(160).collect::<String>()));
    let cancel = ctx.cancel.clone();
    ctx.report(None, format!("Running {}", p.command.chars().take(120).collect::<String>()));
    // Python in isolated mode reads UTF-8 mode only from its command line: said in the result.
    let utf8_command = python_utf8_command(&p.command);
    let began = std::time::SystemTime::now();
    let out = builder_env(craft_anything_platform::process::shell(utf8_command.as_deref().unwrap_or(&p.command)), &ctx.session.settings)
        .cwd(&app)
        .timeout(Duration::from_secs(p.timeout_secs.unwrap_or(600).clamp(1, 7200)))
        .stdout_cap(4 * 1024 * 1024)
        .stderr_cap(4 * 1024 * 1024)
        .cancel_when(move || cancel.is_cancelled())
        .label("the build command")
        .run()
        .inspect_err(|e| stop_machines_left_by(ctx, &ws, &p.command, began, e))?;
    let tail = |s: String| -> String {
        let skip = s.len().saturating_sub(OUTPUT_TAIL);
        let mut start = skip;
        while !s.is_char_boundary(start) {
            start += 1;
        }
        s.get(start..).unwrap_or_default().to_string()
    };
    let mut warnings = command_warnings(&p.command, &out.stdout_text(), &out.stderr_text(), out.success);
    if let Some(w) = not_found_here(out.success, &format!("{}\n{}", out.stdout_text(), out.stderr_text()), ws.app_place(), &app, &ws.root) {
        warnings.push(json!(w));
    }
    let restored = splits_restored(&ws, &splits);
    let new_top: Vec<String> = top_files(&app).difference(&before_top).cloned().collect();
    let stray = stray_files(&app, &new_top);
    if !stray.is_empty() {
        warnings.push(stray_warning(&stray));
    }
    let mut v = json!({
        "command": p.command,
        "ran_in": ws.app_place(),
        "exit_code": out.code,
        "succeeded": out.success,
        "stdout": tail(out.stdout_text()),
        "stderr": tail(out.stderr_text()),
    });
    if !warnings.is_empty() {
        v["warnings"] = json!(warnings);
    }
    if !restored.is_empty() {
        v["split_files_restored"] = json!({"files": restored, "note": SPLIT_RESTORED_NOTE});
    }
    // A failed compile: the lines its messages name, as they are on disk now.
    if !out.success {
        let quoted = quoted_lines(&p.command, &app, &format!("{}\n{}", out.stdout_text(), out.stderr_text()));
        if !quoted.is_empty() {
            v["source_lines"] = json!(quoted);
            // Instruction matching: the original's compiler made the original, so its errors are
            // the C's (FDNY's builder spent half an hour on a "VC7 optimizer bug" that was its
            // own invalid cast, then rewrote the C to dodge it).
            if ctx.session.matching() {
                v["compiler_note"] = json!(MATCHING_COMPILER_NOTE);
            }
        }
    }
    if let Some(ran) = &utf8_command {
        v["ran"] = json!(ran);
    }
    if let Some((asked, script)) = &from_file {
        v["ran"] = json!(utf8_command.as_deref().unwrap_or(&p.command));
        v["command"] = json!(asked);
        v["program_from"] = json!(format!(
            "cmd reads a command only to its first line break, so the Python program after -c was written to {} and run from there.",
            script.display()
        ));
    }
    if let Ok(Some(s)) = snapshot {
        v["snapshot_before"] = json!(s.id);
    }
    if out.success
        && builds(&p.command)
        && let Some(after) = ctx.session.ext.get::<AfterBuild>()
    {
        ctx.report(None, "Checking what the new build does…");
        if let Some(result) = (after.0)(ctx.session, &ws, &ctx.cancel) {
            v["after_build"] = result;
        }
    }
    // A model that reads file paths and commands from one base starts with `cd app`, or makes its
    // project with `cargo new app`, from inside app/.
    let first = p.command.split(['&', ';', '\n']).next().unwrap_or_default().trim().replace('\\', "/");
    if ["cd app", "cd app/", "cd ./app", "cd ./app/"].contains(&first.as_str()) && !inner.is_dir() {
        v["note"] = json!(format!("Commands already run in {}: leave out `cd app`.", ws.app_place()));
    } else if !had_inner && app != ws.root && ["Cargo.toml", "package.json"].iter().any(|m| inner.join(m).is_file()) {
        // Only a project: a folder named app is fine there (Next.js keeps its routes in one).
        v["note"] = json!(
            "This made a project in app/app/: commands already run in app/, so the app's project goes in app/ itself (app/Cargo.toml, app/package.json)."
        );
    }
    Ok(ToolOutput::Value(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command that fails to find a path is told where it ran; one that worked, or failed for
    /// another reason, isn't.
    #[test]
    fn a_path_not_found_is_told_where_the_command_ran() {
        let root = Path::new("p");
        let here = root.join("rebuild");
        let told = not_found_here(false, "File Not Found\r\n", "rebuild/", &here, root).unwrap_or_default();
        assert!(told.contains("rebuild/") && told.contains(".."), "{told}");
        assert!(not_found_here(true, "File Not Found", "rebuild/", &here, root).is_none());
        assert!(not_found_here(false, "error C2065: undeclared", "rebuild/", &here, root).is_none());
        assert!(not_found_here(false, "File Not Found", "the project folder", root, root).is_none());
    }

    /// Comments that narrate the disassembly or the decompiler are found; ones about what the code
    /// does, and the same words outside a comment, aren't.
    #[test]
    fn comments_about_how_the_code_was_made_are_found() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.c");
        std::fs::write(&f, "/* Allocate a handle from the pool, as the .s does. */\nint x; /* the pool's size */\nconst char *s = \"decompiled\";\n/* from Ghidra's\n   output */\n").unwrap();
        let found = process_comments(&f);
        assert!(found.iter().any(|l| l.starts_with("1:")) && found.iter().any(|l| l.starts_with("4:")), "{found:?}");
        assert!(!found.iter().any(|l| l.starts_with("2:") || l.starts_with("3:")), "{found:?}");
    }
    use crate::inbox::InboxDir;
    use crate::workspace::{ExistingFiles, TargetRef};
    use crate::{CallOptions, Caller, Consent, Engine};
    use std::sync::Arc;

    fn building() -> (std::path::PathBuf, Workspace, Engine) {
        let mut s = crate::testing::session();
        let dir = s.config_dir();
        let ws = Workspace::create(&dir, "Snake", "A snake game", TargetRef::None).unwrap();
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        (dir, ws, Engine::new(s))
    }

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, ToolError> {
        e.call(id, p, CallOptions::new(Caller::Mcp).with_consent(Consent::Granted)).map(|o| o.to_json()["result"].clone())
    }

    /// A project made from a program in its own folder, in Deep mode or Clean room.
    fn from_program(deep: bool) -> (tempfile::TempDir, Workspace, Engine) {
        let game = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game.path().join("missions")).unwrap();
        std::fs::write(game.path().join("missions").join("start.scm"), "\"The Beginning Of The End\"\n2\n").unwrap();
        std::fs::write(game.path().join("SCZ.exe"), b"MZ\0\0").unwrap();
        let mut s = crate::testing::session();
        s.settings.deep_mode = deep;
        let dir = s.config_dir();
        let ws = Workspace::create(&dir, "SCZ", "The same game", TargetRef::Local { path: game.path().join("SCZ.exe") }).unwrap();
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        (game, ws, Engine::new(s))
    }

    /// An OS project ([`crate::workspace::Layout::Os`]) in Deep mode or Clean room.
    fn os_project(deep: bool) -> (tempfile::TempDir, Workspace, Engine) {
        let dir = tempfile::tempdir().unwrap();
        for d in ["source", "tools/bin", "supporting"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        std::fs::write(dir.path().join("source").join("rom.txt"), "the original\n").unwrap();
        std::fs::write(dir.path().join("tools").join("bin").join("cc.txt"), "a tool\n").unwrap();
        let mut s = crate::testing::session();
        s.settings.deep_mode = deep;
        let ws = Workspace::create_os(dir.path(), "os", "Rebuild this OS", None).unwrap();
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        (dir, ws, Engine::new(s))
    }

    /// The System 6 builder ran `python -I scratch/x.py bin/probe/…` with build_program_run; it ran
    /// in rebuild/, was told it ran in app/ (a folder the project doesn't have), and the script
    /// wasn't found, 54 times over the build. A run says the folder it really ran in, and a failed
    /// one whose paths are in the project folder instead says so and how to give them.
    #[test]
    fn a_program_says_where_it_ran_and_which_paths_are_from_the_project_folder() {
        let (dir, _ws, e) = os_project(true);
        e.session().settings.auto_mode = true;
        std::fs::create_dir_all(dir.path().join("scratch")).unwrap();
        std::fs::write(dir.path().join("scratch").join("x.txt"), "notes\n").unwrap();
        let (program, args): (&str, Vec<&str>) = if cfg!(windows) { ("cmd", vec!["/C", "type", "scratch\\x.txt"]) } else { ("cat", vec!["scratch/x.txt"]) };
        let ran = call(&e, "build_program_run", json!({"program": program, "args": args})).unwrap();
        assert_eq!((ran["ran_in"].as_str(), ran["succeeded"].as_bool()), (Some("rebuild/"), Some(false)), "{ran}");
        let note = ran["note"].as_str().unwrap_or_default();
        assert!(note.contains("It ran in rebuild/") && note.contains("../scratch/x.txt"), "{ran}");
        let bin = call(&e, "build_program_run", json!({"program": program, "args": args, "cwd": "bin"})).unwrap();
        assert_eq!(bin["ran_in"], "bin/", "{bin}");
        let scratch_args: Vec<&str> = if cfg!(windows) { vec!["/C", "type", "x.txt"] } else { vec!["x.txt"] };
        let found = call(&e, "build_program_run", json!({"program": program, "args": scratch_args, "cwd": "scratch"})).unwrap();
        assert_eq!((found["ran_in"].as_str(), found["succeeded"].as_bool(), found.get("note")), (Some("scratch/"), Some(true), None), "{found}");
        // Only paths: a flag or a word is left alone, and a path that's nowhere gets no note.
        let root = dir.path();
        let rebuild = root.join("rebuild");
        assert_eq!(paths_from_elsewhere(&rebuild, root, "rebuild/", "python", &["-I".into(), "scratch/gone.py".into()]), None);
        let two = paths_from_elsewhere(&rebuild, root, "rebuild/", "python", &["scratch/x.txt".into(), "source/rom.txt".into()]).unwrap();
        assert!(two.contains("scratch/x.txt, source/rom.txt are in the project folder"), "{two}");
        // Inside a script given with -c: `sys.path.insert(0,'tools/bin')` and a quoted file.
        let script = "import sys,pathlib; sys.path.insert(0,'tools/bin'); import cc; print(pathlib.Path('source/rom.txt').read_bytes())";
        let inside = paths_from_elsewhere(&rebuild, root, "rebuild/", "python", &["-I".into(), "-c".into(), script.into()]).unwrap();
        assert!(inside.contains("tools/bin, source/rom.txt are in the project folder") && inside.contains("../tools/bin"), "{inside}");
        assert_eq!(paths_from_elsewhere(&rebuild, root, "rebuild/", "python", &["-c".into(), "print('a/b', 1/2)".into()]), None);
    }

    #[test]
    fn an_os_project_writes_only_its_own_three_folders() {
        let (dir, _ws, e) = os_project(true);
        for p in ["rebuild/src/main.rs", "bin/kernel", "scratch/notes.md"] {
            call(&e, "build_file_write", json!({"path": p, "content": "x"})).unwrap();
        }
        // app/ means rebuild/ there.
        call(&e, "build_file_write", json!({"path": "app/Cargo.toml", "content": "[package]"})).unwrap();
        assert!(dir.path().join("rebuild").join("Cargo.toml").is_file());
        assert!(!dir.path().join("app").exists());
        for p in ["source/new", "tools/bin/cc.txt", "supporting/notes.md"] {
            let err = call(&e, "build_file_write", json!({"path": p, "content": "x"})).unwrap_err();
            assert!(err.message.contains("read-only"), "{p}: {}", err.message);
        }
        assert_eq!(std::fs::read_to_string(dir.path().join("tools").join("bin").join("cc.txt")).unwrap(), "a tool\n");
        // Deep mode reads the original and the tools.
        assert!(call(&e, "build_file_read", json!({"path": "source/rom.txt"})).unwrap()["text"].as_str().unwrap().contains("original"));
        assert!(call(&e, "build_file_read", json!({"path": "tools/bin/cc.txt"})).is_ok());
    }

    #[test]
    fn clean_room_never_reads_an_os_projects_source() {
        let (_dir, _ws, e) = os_project(false);
        let err = call(&e, "build_file_read", json!({"path": "source/rom.txt"})).unwrap_err();
        assert!(err.message.contains("Clean room"), "{}", err.message);
        assert!(call(&e, "build_files_list", json!({"path": "source"})).is_err());
        assert!(call(&e, "build_file_read", json!({"path": "tools/bin/cc.txt"})).is_ok(), "the toolchain is still read");
    }

    #[test]
    fn a_deep_build_reads_the_originals_own_folder_but_never_writes_there() {
        let (game, _ws, e) = from_program(true);
        let r = call(&e, "build_file_read", json!({"path": "original/missions/start.scm"})).unwrap();
        assert!(r["text"].as_str().unwrap().contains("Beginning Of The End"), "{r}");
        let abs = game.path().join("missions").join("start.scm");
        assert_eq!(call(&e, "build_file_read", json!({"path": abs.display().to_string()})).unwrap()["total_lines"], 2);
        let list = call(&e, "build_files_list", json!({"path": "original"})).unwrap();
        assert_eq!(list["root"], "original");
        assert!(list["entries"].to_string().contains("original/missions/start.scm"), "{list}");
        // Never above its folder, and never written.
        assert!(call(&e, "build_file_read", json!({"path": "original/../../etc/passwd"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": "original/missions/new.scm", "content": "x"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": abs.display().to_string(), "content": "x"})).is_err());
        assert!(std::fs::read_to_string(&abs).unwrap().contains("Beginning"));
        // A file outside both still says to use original/.
        let outside = call(&e, "build_file_read", json!({"path": "../elsewhere.txt"})).unwrap_err();
        assert!(outside.remediation.unwrap_or_default().contains("original/"));
    }

    #[test]
    fn clean_room_never_reads_the_originals_folder() {
        let (game, _ws, e) = from_program(false);
        assert!(call(&e, "build_file_read", json!({"path": "original/missions/start.scm"})).is_err());
        let abs = game.path().join("missions").join("start.scm");
        let err = call(&e, "build_file_read", json!({"path": abs.display().to_string()})).unwrap_err();
        assert!(!err.remediation.unwrap_or_default().contains("original/"), "Clean room isn't told about it");
        // original/ is only a (missing) project folder there: nothing of the game is listed.
        let list = call(&e, "build_files_list", json!({"path": "original"}));
        assert!(list.map_or(true, |l| !l.to_string().contains("start.scm")));
    }

    /// A search's folder reads stop at its entry budget, failed reads included.
    #[test]
    fn a_folder_listing_stops_reading_at_the_budget() {
        let reads = std::cell::Cell::new(0);
        let entries = std::iter::repeat_with(|| {
            reads.set(reads.get() + 1);
            Err::<(), _>(std::io::Error::other("unreadable"))
        });
        let mut left = 5;
        let (taken, failed, cut) = take_entries(entries.take(100_000), &mut left);
        assert!(taken.is_empty() && failed && cut && left == 0);
        assert!(reads.get() < 10, "{} reads for a budget of 5", reads.get());
    }

    /// In small model mode, a whole read of a matching roadmap gives its cycle and next rows, and of
    /// a long FACTS.md its parts and newest part; a read with an offset still gives the lines asked
    /// for. Outside it, a whole read is the whole file.
    #[test]
    fn a_long_roadmap_or_facts_file_read_whole_gives_its_outline() {
        let (_d, mut ws, e) = building();
        let folder = ws.app_dir().join("match").join("p.exe");
        std::fs::create_dir_all(&folder).unwrap();
        let rows: String = (0..50).map(|i| format!("| [ ] | {i:#x} | f{i} | 9 | not started |  |\n")).collect();
        // The compiler notes are changed by their own tool, a note at a time.
        for rel in ["rebuild/match/COMPILER_NOTES.md", "rebuild/match/compiler-notes-history.jsonl"] {
            let e = call(&e, "build_file_write", json!({"path": rel, "content": "- Mine."})).unwrap_err();
            assert!(e.remediation.as_deref().is_some_and(|r| r.contains("native_match_note")), "{e:?}");
        }
        std::fs::write(folder.join("ROADMAP.md"), format!("# Roadmap\n\nThe cycle\n\n| | Address |\n|---|---|\n{rows}")).unwrap();
        let v = call(&e, "build_file_read", json!({"path": "rebuild/match/p.exe/ROADMAP.md"})).unwrap();
        assert!(v["text"].as_str().unwrap().contains("| f40 |"), "not in small model mode: {v}");
        ws.set_person(|m| m.match_small_model = Some(crate::workspace::SmallModelMode::default())).unwrap();
        let v = call(&e, "build_file_read", json!({"path": "rebuild/match/p.exe/ROADMAP.md"})).unwrap();
        let text = v["text"].as_str().unwrap();
        assert!(text.contains("The cycle") && text.contains("| f0 |") && !text.contains("| f40 |"), "{text}");
        let v = call(&e, "build_file_read", json!({"path": "rebuild/match/p.exe/ROADMAP.md", "offset": 40})).unwrap();
        assert!(v["text"].as_str().unwrap().contains("f38"));
        let facts: String = (0..400).map(|i| if i % 100 == 0 { format!("## part {i}\n") } else { format!("- fact {i}\n") }).collect();
        std::fs::write(ws.scratch_dir().join("FACTS.md"), facts).unwrap();
        let v = call(&e, "build_file_read", json!({"path": "scratch/FACTS.md"})).unwrap();
        let text = v["text"].as_str().unwrap();
        assert!(text.contains("line 100") && text.contains("- fact 399") && !text.contains("- fact 150"), "{text}");
        // A split's source file folds its functions still in assembly, so C written past them
        // shows, exactly; read at an offset, the stubs are there.
        let src = folder.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let stubs =
            |from: usize| -> String { (from..from + 400).map(|i| format!("/* sub_{i:x} */\nINCLUDE_ASM(\"asm/0_text/{i:08x}_sub_{i:x}.s\");\n\n")).collect() };
        let c = "struct TCamera {\n    int mode;\n};\n";
        std::fs::write(src.join("SArray.h"), format!("#include \"../include/context.h\"\n{}{c}{}", stubs(0x1000), stubs(0x2000))).unwrap();
        let v = call(&e, "build_file_read", json!({"path": "rebuild/match/p.exe/src/SArray.h"})).unwrap();
        let text = v["text"].as_str().unwrap();
        assert!(text.contains(c) && text.contains("context.h") && !text.contains("sub_1005") && text.len() < 2000, "{text}");
        let v = call(&e, "build_file_read", json!({"path": "rebuild/match/p.exe/src/SArray.h", "offset": 4, "limit": 3})).unwrap();
        assert!(v["text"].as_str().unwrap().contains("INCLUDE_ASM"), "{v}");
        // The folded line copied back, written or edited in, is refused: it'd put a comment where
        // the functions were.
        let fold = text.lines().find(|l| l.contains(SPLIT_FOLD_MARK)).unwrap().to_string();
        let whole = format!("#include \"../include/context.h\"\n{fold}\n{c}");
        assert!(call(&e, "build_file_write", json!({"path": "rebuild/match/p.exe/src/SArray.h", "content": whole})).is_err());
        let edit = json!({"path": "rebuild/match/p.exe/src/SArray.h", "edits": [{"old_text": c, "new_text": format!("{fold}\n{c}")}]});
        assert!(call(&e, "build_files_edit", edit).is_err());
        assert!(std::fs::read_to_string(src.join("SArray.h")).unwrap().contains("sub_1005"), "the file is as it was");
    }

    /// A command that leaves a split file without its functions still in assembly has that file
    /// put back; one that changes a single function's line, or another file, doesn't.
    #[test]
    fn a_command_that_empties_a_split_file_is_undone_for_that_file() {
        let (_d, ws, _e) = building();
        let src = ws.app_dir().join("match/p.exe/src");
        std::fs::create_dir_all(&src).unwrap();
        let split = "INCLUDE_ASM(\"asm/a.s\");\nINCLUDE_ASM(\"asm/b.s\");\nINCLUDE_ASM(\"asm/c.s\");\n";
        std::fs::write(src.join("SArray.h"), split).unwrap();
        std::fs::write(src.join("other.h"), split).unwrap();
        let before = split_sources(&ws.app_dir());
        assert_eq!(before.len(), 2);
        std::fs::write(src.join("SArray.h"), "int a(void) { return 0; }\n").unwrap();
        let one = split.replace("INCLUDE_ASM(\"asm/a.s\");", "int a(void) { return 0; }");
        std::fs::write(src.join("other.h"), &one).unwrap();
        let restored = splits_restored(&ws, &before);
        assert_eq!(restored.len(), 1, "{restored:?}");
        assert_eq!(std::fs::read_to_string(src.join("SArray.h")).unwrap(), split);
        assert_eq!(std::fs::read_to_string(src.join("other.h")).unwrap(), one, "one function's line replaced stays");
    }

    /// #2251: a builder that can only find byte offsets rereads the same page until it runs out
    /// of steps. A search gives the line, and reading at it shows the match.
    #[test]
    fn a_search_finds_the_line_a_read_then_opens() {
        let (_d, ws, e) = building();
        let body: String =
            (0..500).map(|i| if i == 420 { "ipcMain.handle('form-popup:set-db', setDb);\n".to_string() } else { format!("// line {i}\n") }).collect();
        call(&e, "build_file_write", json!({"path": "app/electron/main.cjs", "content": body})).unwrap();
        std::fs::create_dir_all(ws.app_dir().join("node_modules/dep")).unwrap();
        std::fs::write(ws.app_dir().join("node_modules/dep/index.js"), "form-popup:set-db").unwrap();
        let found = call(&e, "build_files_search", json!({"text": "form-popup:set-db"})).unwrap();
        let m = found["matches"].as_array().unwrap();
        assert_eq!(m.len(), 1, "dependencies aren't searched: {found}");
        assert_eq!(m[0]["path"], "rebuild/electron/main.cjs");
        let page = call(&e, "build_file_read", json!({"path": m[0]["path"], "offset": m[0]["offset"], "limit": 1})).unwrap();
        assert!(page["text"].as_str().unwrap().contains("form-popup:set-db"), "{page}");
        let capped = call(&e, "build_files_search", json!({"text": "// line", "limit": 3})).unwrap();
        assert!(capped["matches"].as_array().unwrap().len() == 3 && capped["more"] == true, "{capped}");
        // A path that isn't there is missing, not outside the project (a builder read "isn't in the
        // project" as a refusal).
        let missing = call(&e, "build_files_search", json!({"text": "x", "path": "app/missing"})).unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound, "{}", missing.message);
        assert!(missing.message.contains("Nothing is at rebuild/missing") && !missing.message.contains("isn't in the project"), "{}", missing.message);
    }

    #[test]
    fn a_builder_reads_writes_and_edits_inside_its_project() {
        let (_d, ws, e) = building();
        call(&e, "build_file_write", json!({"path": "app/src/main.rs", "content": "fn main() {\n    println!(\"hi\");\n}\n"})).unwrap();
        let r = call(&e, "build_file_read", json!({"path": "app/src/main.rs"})).unwrap();
        assert_eq!(r["total_lines"], 3);
        call(&e, "build_file_edit", json!({"path": "app/src/main.rs", "old_text": "\"hi\"", "new_text": "\"hello\""})).unwrap();
        assert!(std::fs::read_to_string(ws.app_dir().join("src/main.rs")).unwrap().contains("hello"));
        let list = call(&e, "build_files_list", json!({})).unwrap();
        assert_eq!(list["root"], "rebuild");
        assert!(list["entries"].to_string().contains("rebuild/src/main.rs"), "{list}");
        let page = call(&e, "build_file_read", json!({"path": "app/src/main.rs", "offset": 1, "limit": 1})).unwrap();
        assert_eq!(page["text"], "    println!(\"hello\");\n");
        assert_eq!(page["more"], true);
        // Not found, ambiguous, outside the project.
        assert!(call(&e, "build_file_edit", json!({"path": "app/src/main.rs", "old_text": "nope", "new_text": "x"})).is_err());
        let near = call(&e, "build_file_edit", json!({"path": "app/src/main.rs", "old_text": "println!(\"hullo\");", "new_text": "x"})).unwrap_err();
        assert!(near.message.contains("closest line is 2"), "{near:?}");
        assert!(call(&e, "build_file_read", json!({"path": "../../etc/passwd"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": "../outside.txt", "content": "x"})).is_err());
    }

    /// A read comes back inside JSON, where a backslash in the file shows as two; the System 6
    /// builder copied `tools\\Retro68` from one into old_text three times and every edit failed. An
    /// edit whose old_text is there only with its doubled backslashes made single goes ahead, its new
    /// text read the same way, in both edit tools; text that really holds two backslashes still
    /// matches as written.
    #[test]
    fn an_edit_copied_from_a_read_with_its_backslashes_doubled_still_applies() {
        let (_d, ws, e) = building();
        let file = ws.app_dir().join("src/toolbox.c");
        call(&e, "build_file_write", json!({"path": "app/src/toolbox.c", "content": "/* see tools\\Retro68\\defs */\nconst char *esc = \"a\\\\b\";\n"}))
            .unwrap();
        call(&e, "build_file_edit", json!({"path": "app/src/toolbox.c", "old_text": "tools\\\\Retro68\\\\defs", "new_text": "tools\\\\Retro68\\\\include"}))
            .unwrap();
        let after = std::fs::read_to_string(&file).unwrap();
        assert!(after.starts_with("/* see tools\\Retro68\\include */"), "{after:?}");
        call(
            &e,
            "build_files_edit",
            json!({"edits": [{"path": "app/src/toolbox.c", "old_text": "tools\\\\Retro68\\\\include", "new_text": "tools\\\\multiversal"}]}),
        )
        .unwrap();
        let after = std::fs::read_to_string(&file).unwrap();
        assert!(after.starts_with("/* see tools\\multiversal */"), "{after:?}");
        // The file's own `a\\b` matches as written, and its replacement keeps its backslashes.
        call(&e, "build_file_edit", json!({"path": "app/src/toolbox.c", "old_text": "\"a\\\\b\"", "new_text": "\"c\\\\d\""})).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("\"c\\\\d\""));
    }

    /// The xv6 build replaced its 24 KB FACTS.md with 5.7 KB of new facts, then rebuilt it from
    /// memory: facts are appended, and a write that would drop most of them adds its text at the
    /// end instead. Refusing it kept the old facts, but the System 6 builder then went on without
    /// its new ones, four times.
    #[test]
    fn facts_are_appended_and_never_wiped_by_one_write() {
        let (_dir, ws, e) = building();
        let facts = ws.scratch_dir().join("FACTS.md");
        let first: String = (0..60).map(|i| format!("- fact {i}: offset 0x{i:x}\n")).collect();
        call(&e, "build_file_write", json!({"path": "scratch/FACTS.md", "content": first})).unwrap();
        call(&e, "build_file_write", json!({"path": "scratch/FACTS.md", "content": "- NOFILE is 16 (fdalloc)", "append": true})).unwrap();
        let text = std::fs::read_to_string(&facts).unwrap();
        assert!(text.starts_with("- fact 0:") && text.ends_with("- fact 59: offset 0x3b\n- NOFILE is 16 (fdalloc)"), "{text}");
        let out = call(&e, "build_file_write", json!({"path": "scratch/FACTS.md", "content": "- only the new facts\n"})).unwrap();
        assert_eq!(out["appended_instead"], true, "{out}");
        assert!(out["note"].as_str().unwrap_or("").contains("added at its end instead"), "{out}");
        let text = std::fs::read_to_string(&facts).unwrap();
        assert!(
            text.starts_with("- fact 0:") && text.ends_with("- NOFILE is 16 (fdalloc)\n- only the new facts\n"),
            "nothing dropped, the new fact kept: {text}"
        );
        // A correction in place, and a rewrite that keeps the facts, go ahead.
        call(&e, "build_file_edit", json!({"path": "scratch/FACTS.md", "old_text": "NOFILE is 16", "new_text": "NOFILE is 16 (argfd too)"})).unwrap();
        call(&e, "build_file_write", json!({"path": "scratch/FACTS.md", "content": format!("# Facts\n{text}")})).unwrap();
        // Other files are written as before.
        call(&e, "build_file_write", json!({"path": "app/notes.txt", "content": "x"})).unwrap();
    }

    /// The System 6 builder read rebuild/src/finder/src/placement.rs twice; the file is in
    /// rebuild/src/system/s6-support/src/. A read of a missing file names where one of that name is.
    #[test]
    fn a_missing_file_says_where_one_of_that_name_is() {
        let (_dir, _ws, e) = building();
        call(&e, "build_file_write", json!({"path": "app/src/system/support/src/placement.rs", "content": "pub fn place() {}\n"})).unwrap();
        let err = e
            .call("build_file_read", json!({"path": "app/src/finder/src/placement.rs"}), CallOptions::new(Caller::Mcp).with_consent(Consent::Granted))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "{err:?}");
        assert!(err.remediation.as_deref().is_some_and(|r| r.contains("rebuild/src/system/support/src/placement.rs")), "{err:?}");
        // A name found nowhere still says the file can't be found.
        let none = e.call("build_file_read", json!({"path": "app/nowhere.rs"}), CallOptions::new(Caller::Mcp).with_consent(Consent::Granted)).unwrap_err();
        assert!(!none.remediation.as_deref().unwrap_or("").contains("is at"), "{none:?}");
    }

    /// Asked to keep its 1.3 MB facts file consistent, the System 6 builder would correct and drop
    /// entries, and nothing would hold what it dropped. A write that shortens the file keeps the
    /// version before in scratch/facts-history/ (at most one each half hour, ten in all), searchable
    /// and never read unless the builder looks; one that grows it, or another file, keeps nothing.
    #[test]
    fn a_write_that_shortens_the_facts_keeps_the_version_before() {
        let (_dir, ws, e) = building();
        let history = ws.root.join(FACTS_HISTORY_DIR);
        let kept = || std::fs::read_dir(&history).map(|d| d.flatten().map(|f| f.path()).collect::<Vec<_>>()).unwrap_or_default();
        let facts: String = (0..80).map(|i| format!("- fact {i}: offset 0x{i:x}\n")).collect();
        let v = call(&e, "build_file_write", json!({"path": "scratch/FACTS.md", "content": facts})).unwrap();
        assert!(v.get("kept_earlier").is_none() && kept().is_empty(), "a new file: nothing before it");
        call(&e, "build_file_write", json!({"path": "scratch/FACTS.md", "content": "- fact 80\n", "append": true})).unwrap();
        assert!(kept().is_empty(), "growing it keeps nothing");
        // Corrected in place, shorter: the version before is kept, and the result says where.
        let before = std::fs::read_to_string(ws.scratch_dir().join("FACTS.md")).unwrap();
        let v = call(&e, "build_file_edit", json!({"path": "scratch/FACTS.md", "old_text": "- fact 3: offset 0x3\n", "new_text": ""})).unwrap();
        let named = v["kept_earlier"].as_str().expect("named in the result").to_string();
        assert!(named.starts_with("scratch/facts-history/FACTS-") && named.ends_with(".md"), "{named}");
        assert_eq!(kept().len(), 1);
        assert_eq!(std::fs::read_to_string(&kept()[0]).unwrap(), before, "the version before, whole");
        // Another shortening within the half hour (a tidy of many edits) keeps no second copy.
        let v = call(&e, "build_files_edit", json!({"edits": [{"path": "scratch/FACTS.md", "old_text": "- fact 4: offset 0x4\n", "new_text": ""}]})).unwrap();
        assert!(v.get("kept_earlier").is_none() && kept().len() == 1, "{v}");
        // Once the last copy is older than that, the next shortening keeps another.
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options().write(true).open(&kept()[0]).unwrap().set_modified(old).unwrap();
        let v = call(&e, "build_files_edit", json!({"edits": [{"path": "scratch/FACTS.md", "old_text": "- fact 5: offset 0x5\n", "new_text": ""}]})).unwrap();
        assert!(v["kept_earlier"].is_string() && kept().len() == 2, "{v}");
        // Any other file shortened keeps nothing.
        call(&e, "build_file_write", json!({"path": "scratch/notes.md", "content": "a long note\n".repeat(200)})).unwrap();
        call(&e, "build_file_write", json!({"path": "scratch/notes.md", "content": "short"})).unwrap();
        assert_eq!(kept().len(), 2);
    }

    /// The xv6 build broke three files with a PowerShell replace and rebuilt them from its own
    /// transcript: a snapshot before each command brings a file back in one call.
    #[test]
    fn a_file_a_command_broke_is_restored_from_the_snapshot_before_it() {
        let has_git = Process::new("git").arg("--version").timeout(Duration::from_secs(20)).run().is_ok_and(|o| o.success);
        if !has_git {
            eprintln!("git isn't installed: skipped");
            return;
        }
        let (_dir, ws, e) = building();
        call(&e, "build_file_write", json!({"path": "app/src/main.rs", "content": "fn main() { run(1); }\n"})).unwrap();
        let breaking = if cfg!(windows) { "echo fn main* { run*1); }> src\\main.rs" } else { "echo 'fn main* { run*1); }' > src/main.rs" };
        let ran = call(&e, "build_command_run", json!({"command": breaking})).unwrap();
        assert!(ran["snapshot_before"].is_string(), "{ran}");
        let main = ws.app_dir().join("src").join("main.rs");
        assert!(std::fs::read_to_string(&main).unwrap().contains("main*"));
        let restored = call(&e, "build_file_restore", json!({"path": "app/src/main.rs"})).unwrap();
        assert_eq!(std::fs::read_to_string(&main).unwrap(), "fn main() { run(1); }\n");
        assert_eq!(restored["from"]["snapshot"], ran["snapshot_before"]);
        // The broken version was kept before the restore, so the restore can be undone.
        assert!(restored["snapshots"].as_array().unwrap().len() >= 2, "{restored}");
        // Nothing different to bring back, a bad id, and a file outside app/ and scratch/.
        assert!(call(&e, "build_file_restore", json!({"path": "app/src/main.rs", "snapshot": "--output=x"})).is_err());
        assert!(call(&e, "build_file_restore", json!({"path": "checks/notes.md"})).is_err());
        // Turned off: nothing is kept.
        let mut s = crate::testing::session();
        s.settings.build.history = false;
        let dir = s.config_dir();
        let ws2 = Workspace::create(&dir, "Off", "A notes app", crate::workspace::TargetRef::None).unwrap();
        s.ext.insert(Arc::new(InboxDir(ws2.inbox_dir())));
        let e2 = Engine::new(s);
        let ran = call(&e2, "build_command_run", json!({"command": "echo hi"})).unwrap();
        assert!(ran.get("snapshot_before").is_none() && !ws2.root.join(".git").exists(), "{ran}");
    }

    /// A project file over the read cap is refused instead of being read whole; a file exactly at
    /// the cap still reads, with only its first page returned.
    #[test]
    fn a_file_over_the_read_cap_is_refused() {
        let (_d, ws, e) = building();
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        let cap = MAX_READ_FILE as usize;
        std::fs::write(ws.app_dir().join("over-cap.txt"), "a".repeat(cap + 1)).unwrap();
        let err = call(&e, "build_file_read", json!({"path": "app/over-cap.txt"})).unwrap_err();
        assert_eq!(err.code, ErrorCode::OverLimit);
        assert!(err.message.contains("16 MB"), "{err:?}");
        std::fs::write(ws.app_dir().join("at-cap.txt"), "a".repeat(cap)).unwrap();
        let ok = call(&e, "build_file_read", json!({"path": "app/at-cap.txt"})).unwrap();
        assert_eq!((ok["lines"].as_u64(), ok["text"].as_str().map(str::len)), (Some(1), Some(MAX_READ + 1)));
    }

    /// An edit refuses a project file over the 16 MiB cap before reading it, and changes nothing.
    #[test]
    fn a_file_over_the_edit_cap_is_refused_and_left_unchanged() {
        let (_d, ws, e) = building();
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        let original = format!("old{}", "a".repeat(MAX_READ_FILE as usize));
        let path = ws.app_dir().join("over-cap.txt");
        std::fs::write(&path, &original).unwrap();
        let err = call(&e, "build_file_edit", json!({"path": "app/over-cap.txt", "old_text": "old", "new_text": "new"})).unwrap_err();
        assert_eq!(err.code, ErrorCode::OverLimit);
        assert!(err.message.contains("16 MB"), "{err:?}");
        assert_eq!(std::fs::read(&path).unwrap(), original.as_bytes(), "a refused edit must not change the file");
    }

    /// A file exactly at the edit cap still reads, and an edit that fits the write cap is saved.
    #[test]
    fn a_file_at_the_edit_cap_can_be_edited() {
        let (_d, ws, e) = building();
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        let cap = MAX_READ_FILE as usize;
        let head = "start\n";
        let mut original = String::with_capacity(cap);
        original.push_str(head);
        original.push_str(&"a".repeat(cap - head.len()));
        let path = ws.app_dir().join("at-cap.txt");
        std::fs::write(&path, &original).unwrap();
        // Long enough that replacing it brings the file under the 8 MB a write may hold.
        let old = "a".repeat(9 * 1024 * 1024);
        let out = call(&e, "build_file_edit", json!({"path": "app/at-cap.txt", "old_text": old, "new_text": "b"})).unwrap();
        assert_eq!(out["replaced"], 1);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.starts_with("start\nb"), "{:.20}", saved);
        assert_eq!(saved.len(), cap - old.len() + 1);
    }

    /// "Work on my project" keeps the app in the project root: the default listing must be that
    /// root, not a missing or nested `app/`, and not Craft Anything's own records.
    #[test]
    fn a_project_edited_in_place_is_listed_from_its_own_folder() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("main.py"), "print('hi')\n").unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/app.py"), "x = 1\n").unwrap();
        // A nested app/ would be the wrong default: the app itself is the root.
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(d.path().join("app/other.txt"), "not the app\n").unwrap();
        let mut s = crate::testing::session();
        let ws = Workspace::create_at(d.path(), "Mine", "Add a page", TargetRef::None, Some(ExistingFiles::Edit)).unwrap();
        // checks/ isn't a Craft Anything record the builder must avoid: it keeps its own notes there.
        std::fs::create_dir_all(ws.checks_dir()).unwrap();
        std::fs::write(ws.checks_dir().join("notes.md"), "note\n").unwrap();
        // capture/ is an own record in the root listing, but the brief tells the builder to read it.
        std::fs::create_dir_all(ws.capture_dir().join("pages")).unwrap();
        std::fs::write(ws.capture_dir().join("README.md"), "evidence\n").unwrap();
        std::fs::write(ws.capture_dir().join("pages/index.html"), "<p>evidence</p>\n").unwrap();
        // A dependency tree bigger than the entry cap must not crowd out the app's own files.
        std::fs::create_dir_all(d.path().join("vendor")).unwrap();
        for i in 0..MAX_ENTRIES + 10 {
            std::fs::write(d.path().join("vendor").join(format!("f{i:04}.txt")), b"x").unwrap();
        }
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        let e = Engine::new(s);

        let list = call(&e, "build_files_list", json!({})).unwrap();
        assert_eq!(list["root"], ".");
        let entries = list["entries"].to_string();
        assert!(entries.contains("main.py") && entries.contains("src/app.py"), "{list}");
        assert!(entries.contains("app/other.txt"), "a real nested folder is still part of the root: {list}");
        assert!(entries.contains("checks/notes.md"), "the builder's own check notes stay visible: {list}");
        assert!(!entries.contains("craft.json"), "Craft Anything's own records are not app files: {list}");
        assert!(!entries.contains("capture/"), "capture stays out of the default root listing: {list}");
        assert!(entries.contains("vendor/"), "the dependency folder is listed but not walked: {list}");
        assert_eq!(list["truncated"], false, "vendor must not consume the entry cap: {list}");

        // The brief tells the builder to read capture/, so an explicit listing is allowed.
        let capture = call(&e, "build_files_list", json!({"path": "capture"})).unwrap();
        assert!(capture["root"].as_str().is_some_and(|r| r.ends_with("capture")), "{capture}");
        assert!(capture["entries"].to_string().contains("capture/README.md"), "{capture}");
        assert!(capture["entries"].to_string().contains("capture/pages/"), "{capture}");
        let pages = call(&e, "build_files_list", json!({"path": "capture/pages"})).unwrap();
        assert!(pages["root"].as_str().is_some_and(|r| r.ends_with("capture/pages")), "{pages}");
        assert!(pages["entries"].to_string().contains("capture/pages/index.html"), "{pages}");
        std::fs::create_dir_all(d.path().join("reference")).unwrap();
        std::fs::write(d.path().join("reference/look.png"), "x").unwrap();
        let reference = call(&e, "build_files_list", json!({"path": "reference"})).unwrap();
        assert!(reference["entries"].to_string().contains("reference/look.png"), "{reference}");

        // An explicit nested folder is still listed by that path.
        let nested = call(&e, "build_files_list", json!({"path": "app"})).unwrap();
        assert_eq!(nested["root"], "app");
        assert!(nested["entries"].to_string().contains("app/other.txt"), "{nested}");
    }

    /// A project path with `..` must not make listing paths absolute or hide an explicit capture.
    #[test]
    fn an_explicit_capture_listing_handles_a_project_path_with_dot_dot() {
        let base = tempfile::tempdir().unwrap();
        let project = base.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let dotted = project.join("..").join("project");
        let mut s = crate::testing::session();
        let ws = Workspace::create_at(&dotted, "Mine", "Look at the evidence", TargetRef::None, None).unwrap();
        std::fs::create_dir_all(ws.capture_dir()).unwrap();
        std::fs::write(ws.capture_dir().join("README.md"), "evidence\n").unwrap();
        assert!(ws.is_own_record(&ws.capture_dir().join("README.md")), "capture is an own record");
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        let e = Engine::new(s);

        let capture = call(&e, "build_files_list", json!({"path": "capture"})).unwrap();
        assert!(capture["root"].as_str().is_some_and(|r| r.ends_with("capture")), "{capture}");
        let entries = capture["entries"].to_string();
        assert!(entries.contains("capture/README.md"), "{capture}");
        let absolute = base.path().to_string_lossy().into_owned();
        assert!(!entries.contains(&absolute), "paths stay relative: {capture}");
    }

    /// A link to a folder; false where this system won't let a test make one.
    fn link_dir(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(target, link);
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(target, link);
        made.is_ok()
    }

    #[test]
    fn a_link_in_the_project_cannot_lead_outside_it() {
        let (_d, ws, e) = building();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "secret").unwrap();
        std::fs::create_dir_all(ws.app_dir().join("src")).unwrap();
        if !link_dir(outside.path(), &ws.app_dir().join("out")) {
            eprintln!("skipped: this system won't make links for tests");
            return;
        }
        assert!(call(&e, "build_file_read", json!({"path": "app/out/secret.txt"})).is_err());
        assert!(call(&e, "build_file_edit", json!({"path": "app/out/secret.txt", "old_text": "secret", "new_text": "x"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": "app/out/new.txt", "content": "x"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": "app/out/deeper/new.txt", "content": "x"})).is_err());
        assert_eq!(std::fs::read_to_string(outside.path().join("secret.txt")).unwrap(), "secret");
        assert!(!outside.path().join("new.txt").exists() && !outside.path().join("deeper").exists());
        // Listing shows the link but doesn't walk into it.
        let list = call(&e, "build_files_list", json!({})).unwrap();
        assert!(list["entries"].as_array().unwrap().iter().any(|x| x["path"] == "rebuild/out" && x["link"] == true), "{list}");
        assert!(!list.to_string().contains("secret.txt"), "{list}");
        assert!(call(&e, "build_files_list", json!({"path": "app/out"})).is_err());
        // A link that stays inside the project still works.
        assert!(link_dir(&ws.app_dir().join("src"), &ws.app_dir().join("alias")));
        call(&e, "build_file_write", json!({"path": "app/alias/lib.rs", "content": "x"})).unwrap();
        assert!(ws.app_dir().join("src/lib.rs").is_file());
    }

    /// #280: a line longer than a page left reading stuck at it, with nothing shown.
    #[test]
    fn a_line_longer_than_a_page_is_shown_cut() {
        let (_d, _ws, e) = building();
        let long = "x".repeat(MAX_READ + 44_000);
        call(&e, "build_file_write", json!({"path": "app/min.js", "content": format!("{long}\nend\n")})).unwrap();
        let first = call(&e, "build_file_read", json!({"path": "app/min.js"})).unwrap();
        assert_eq!((first["lines"].as_u64(), first["more"].as_bool()), (Some(1), Some(true)));
        assert_eq!(first["text"].as_str().map(str::len), Some(MAX_READ + 1));
        assert!(first["note"].as_str().is_some_and(|n| n.contains("Line 1")), "{first}");
        let next = call(&e, "build_file_read", json!({"path": "app/min.js", "offset": 1})).unwrap();
        assert_eq!((next["text"].as_str(), next["more"].as_bool(), next.get("note")), (Some("end\n"), Some(false), None));
    }

    /// #24: a model that writes `/app/…` builds the app, and one that leaves out `app/` is told.
    #[test]
    fn paths_from_the_root_name_the_project_folders() {
        let (_d, ws, e) = building();
        let r = call(&e, "build_file_write", json!({"path": "/app/package.json", "content": "{}"})).unwrap();
        assert_eq!((r["written"].as_str(), r.get("note")), (Some("rebuild/package.json"), None));
        assert!(ws.app_dir().join("package.json").is_file());
        // Backslashes separate folders only on Windows; elsewhere they're part of a name.
        let read = if cfg!(windows) { "\\app\\package.json" } else { "/app/package.json" };
        assert_eq!(call(&e, "build_file_read", json!({"path": read})).unwrap()["text"], "{}\n");
        assert!(call(&e, "build_files_list", json!({"path": "/app"})).unwrap()["entries"].to_string().contains("rebuild/package.json"));
        // A folder the project doesn't have stays outside it.
        assert!(call(&e, "build_file_read", json!({"path": "/etc/passwd"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": "/nowhere/x.txt", "content": "x"})).is_err());
        assert!(call(&e, "build_file_write", json!({"path": "/../outside.txt", "content": "x"})).is_err());
        let stray = call(&e, "build_file_write", json!({"path": "index.html", "content": "<p>hi</p>"})).unwrap();
        assert!(stray["note"].as_str().unwrap().contains("outside rebuild/"), "{stray}");
    }

    #[test]
    fn writes_outside_app_and_dev_servers_follow_the_policy() {
        let (_d, ws, e) = building();
        // Auto mode is on by default: outside app/ (but inside the project) goes ahead.
        call(&e, "build_file_write", json!({"path": "checks/notes.md", "content": "ok"})).unwrap();
        // The person's own records are never written unasked.
        assert!(call(&e, "build_file_write", json!({"path": "craft.json", "content": "{}"})).is_err());
        assert!(ws.root.join("craft.json").is_file(), "untouched");
        // Dev servers never exit: refused before anything runs.
        let err = call(&e, "build_command_run", json!({"command": "npm run dev"})).unwrap_err();
        assert!(err.message.contains("dev servers"), "{}", err.message);
    }

    /// A Python program after `-c "` on lines of its own runs from a file, as cmd can run it: the
    /// System 6 builder sent 52 so after their refusal said how to run them.
    #[test]
    fn a_python_program_on_the_lines_after_dash_c_runs_from_a_file() {
        let asked = "cd /d D:\\p && python -I -c \"\nimport re\nprint(re.sub('a', 'b', 'aa'))\" && echo done";
        let (command, program) = python_c_program(asked, "S.py").unwrap();
        assert_eq!(command, "cd /d D:\\p && python -I \"S.py\" && echo done");
        assert_eq!(program, "\nimport re\nprint(re.sub('a', 'b', 'aa'))");
        // Not isolated: it finds modules where it runs, said on the program's empty first line.
        let (_, program) = python_c_program("py -c \"\nimport helper\"", "S.py").unwrap();
        assert_eq!(program, "import sys; sys.path.insert(0, '')\nimport helper");
        // Not Python's -c, a program on one line, or a line break outside the program: left alone.
        assert!(python_c_program("bash -c \"\necho a\"", "S.py").is_none());
        assert!(python_c_program("python -c \"print(1)\"", "S.py").is_none());
        assert!(python_c_program("python -c \"\nprint(1)\"\necho x", "S.py").is_none());
        // Through the tool it runs, and says how.
        let (_d, _ws, e) = building();
        let got = call(&e, "build_command_run", json!({"command": "python -I -c \"\nprint('one')\nprint('two')\""}));
        if cfg!(windows) {
            let got = got.unwrap();
            let out = got["stdout"].as_str().unwrap();
            assert!(out.contains("one") && out.contains("two"), "{got}");
            assert!(got["program_from"].as_str().unwrap().contains("command-programs"), "{got}");
            // A line after the program is still refused.
            let late = call(&e, "build_command_run", json!({"command": "python -c \"\nprint(1)\"\necho three"}));
            assert!(late.unwrap_err().message.contains("first line break"));
        }
    }

    /// cmd runs a command only up to its first line break: the System 6 builder's 104 multi-line
    /// commands (`python -I -c "` with the program below it) each exited 0 having printed nothing.
    /// Where commands run in cmd, one with more than one line is refused, saying how to run it.
    #[test]
    fn a_multi_line_command_is_refused_where_cmd_would_drop_its_other_lines() {
        let program = "cd /d D:\\p && python -I -c \"\nimport re\nprint(1)\"";
        let e = multi_line_refusal(program, true).expect("refused on Windows");
        assert!(e.message.contains("3 lines") && e.message.contains("first line break"), "{}", e.message);
        let how = e.remediation.unwrap();
        assert!(how.contains("build_file_write") && how.contains("build_program_run") && how.contains("&&"), "{how}");
        assert_eq!(e.details.unwrap()["reason"], "multi_line_command");
        assert!(multi_line_refusal(program, false).is_none(), "sh reads every line");
        assert!(multi_line_refusal("cargo build\n", true).is_none(), "a trailing line break is one line");
        assert!(multi_line_refusal("cargo build && cargo test", true).is_none());
        assert!(multi_line_refusal("\n\ncargo build\n\n", true).is_none());
        // Through the tool, before anything runs.
        let (_d, _ws, e) = building();
        let got = call(&e, "build_command_run", json!({"command": "echo one\necho two"}));
        if cfg!(windows) {
            assert!(got.unwrap_err().message.contains("first line break"));
        } else {
            assert!(got.is_ok());
        }
    }

    /// The System 6 builder's `find / -name LowMem.h` inside WSL walked every Windows drive under
    /// /mnt and was stopped at its time limit, twice. A find from the root is refused before it runs;
    /// one from a folder, or kept to one file system, goes ahead.
    #[test]
    fn a_find_from_the_root_is_refused() {
        let refused = |c: &str| whole_disk_find_refusal(c).is_some();
        assert!(refused(r#"wsl -d Ubuntu-24.04 bash -lc "find / -name 'LowMem.h' -path '*m68k*' 2>/dev/null | head""#));
        assert!(refused("find / -name x"));
        assert!(refused("ls x; find / -iname '*.h'"));
        assert!(!refused("find /home/bryan/Retro68-build -name Multiverse.h"));
        assert!(!refused("find / -xdev -name x"), "kept to one file system");
        assert!(!refused("find . -name '*.rs'"));
        assert!(!refused("echo find / is slow"), "words about find aren't a find");
        assert!(!refused("findstr /n /c:x file.txt"), "findstr isn't find");
        // Through the tool, before anything runs.
        let (_d, _ws, e) = building();
        let err = call(&e, "build_command_run", json!({"command": "find / -name nothing-here"})).unwrap_err();
        assert!(err.message.contains("whole file system") && err.remediation.as_deref().unwrap_or("").contains("-xdev"), "{err:?}");
    }

    /// The lz4 run: `cargo build 2>&1 | grep … | head` exited 0 with nothing printed while the
    /// build had 9 errors, and a script printed a PowerShell error but exited 0.
    #[test]
    fn a_piped_build_and_failure_text_are_flagged() {
        let kinds =
            |c: &str, out: &str, ok: bool| command_warnings(c, out, "", ok).iter().map(|w| w["kind"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>();
        assert_eq!(kinds(r#"cargo build 2>&1 | grep -E "^error" -A 12 | head -120"#, "", true), ["exit_code_not_the_builds"]);
        assert_eq!(kinds("cargo build 2>&1 | findstr /C:\"error\"", "", false), ["exit_code_not_the_builds"]);
        assert_eq!(kinds("cd sub && cargo test | tail -20", "", true), ["exit_code_not_the_builds"]);
        assert!(kinds("cargo build", "", true).is_empty());
        // PowerShell inline through cmd.exe.
        assert_eq!(kinds(r#"powershell -NoProfile -Command "Get-ChildItem | ForEach-Object { $_.Name }""#, "", true), ["shell_quoting"]);
        assert_eq!(kinds(r#"powershell -Command "Select-String -Path 'a.rs' -Pattern \"x\" ""#, "", true), ["shell_quoting"]);
        assert!(kinds(r"powershell -ExecutionPolicy Bypass -File scratch\grep.ps1", "", true).is_empty(), "a script file is fine");
        assert!(kinds("cargo build > out.txt 2>&1", "", true).is_empty(), "a file, not a pipe");
        assert!(kinds("dir | findstr lz4", "", true).is_empty(), "not a build");
        assert!(kinds("cargo build || echo failed", "", true).is_empty(), "|| is or, not a pipe");
        assert_eq!(kinds("call mkref2.bat", "Method invocation failed because [System.Object[]]", true), ["failure_text"]);
        assert!(kinds("call x.bat", "error[E0308]: mismatched types", false).is_empty(), "a failed run says so already");
        assert!(kinds("echo ok", "all fine", true).is_empty());
    }

    /// High accuracy mode on a program: the rebuild's files wait for the symbol analysis, then for
    /// a case from the original for every routine (the lz4 run wrote 1,300 lines before either).
    /// scratch/ and app/accuracy/ stay writable throughout; other modes aren't held.
    #[test]
    fn high_accuracy_holds_the_rebuild_until_symbols_and_cases_exist() {
        let (_g, ws, e) = from_program(true);
        e.session().settings.accurate_mode = true;
        e.session().settings.auto_mode = true;
        let write = |path: &str| call(&e, "build_file_write", json!({"path": path, "content": "x"}));
        let err = write("app/src/main.rs").unwrap_err();
        assert!(err.message.contains("symbols.md"), "{}", err.message);
        assert!(write("scratch/notes.md").is_ok() && write("app/accuracy/interfaces.json").is_ok(), "the analysis' own places stay open");
        write("app/accuracy/symbols.md").unwrap();
        assert!(write("app/src/main.rs").unwrap_err().message.contains("symbols.md"), "an x isn't a list of names and places");
        call(&e, "build_file_write", json!({"path": "app/accuracy/symbols.md", "content": "# Symbols\n- FUN_00401000: hash_xxh32 (confirmed)\n"})).unwrap();
        let err = write("app/src/main.rs").unwrap_err();
        assert!(err.message.contains("routine"), "{}", err.message);
        let routines = |cases: &str| {
            call(&e, "build_file_write", json!({"path": "app/accuracy/routines.json", "content": format!(
                r#"{{"version": 1, "routines": [{{"name": "xxh32", "address": "0x401000", "cases": [{cases}]}}, {{"name": "level table", "address": "0x402000", "cases": [{{"input": 1, "output": 2, "how": "emulated"}}]}}]}}"#)}))
            .unwrap();
        };
        routines(r#"{"input": "", "output": 46947589, "how": "read"}"#);
        let err = write("app/src/main.rs").unwrap_err();
        assert!(err.message.contains("xxh32") && !err.message.contains("level table"), "names only the routines without one: {}", err.message);
        routines(r#"{"input": "", "output": 46947589, "how": "emulated"}"#);
        write("app/src/main.rs").unwrap();
        assert!(ws.app_dir().join("src/main.rs").is_file());
        // Not in High accuracy mode: nothing waits.
        let (_g2, _ws2, deep) = from_program(true);
        deep.session().settings.auto_mode = true;
        call(&deep, "build_file_write", json!({"path": "app/src/main.rs", "content": "x"})).unwrap();
    }

    /// The phases are the checklist's first three steps, one each, in High accuracy mode only.
    #[test]
    fn a_high_accuracy_checklist_starts_with_the_three_phases() {
        let (_g, _ws, e) = from_program(true);
        e.session().settings.accurate_mode = true;
        let todo = |c: &str| json!({"content": c, "status": "pending"});
        let folded = json!({"todos": [todo("Study the original"), todo("Write the symbols, interfaces and routines sheets"), todo("Build it")]});
        let err = call(&e, "build_checklist", folded.clone()).unwrap_err();
        assert!(err.message.contains("Symbol analysis") && err.message.contains("Routine analysis"), "{}", err.message);
        let good = json!({"todos": [todo("Symbol analysis of the codec"), todo("Interface analysis: frame header"), todo("Routine analysis: cases"), todo("Build it")]});
        assert_eq!(call(&e, "build_checklist", good).unwrap()["steps"], 4);
        let (_g2, _ws2, deep) = from_program(true);
        assert!(call(&deep, "build_checklist", folded).is_ok(), "Deep without High accuracy keeps its own plan");
    }

    /// The lz4 run: a second facts file (FACTS2.md) that compaction doesn't keep, and an "outside
    /// app/" warning on a scratch note the brief asked for.
    #[test]
    fn writes_say_when_a_facts_file_wont_be_kept_and_scratch_gets_no_warning() {
        let (_d, _ws, e) = building();
        e.session().settings.auto_mode = true;
        let note = |path: &str| call(&e, "build_file_write", json!({"path": path, "content": "x"})).unwrap()["note"].as_str().unwrap_or("").to_string();
        assert!(note("scratch/FACTS2.md").contains("Only scratch/FACTS.md"));
        assert!(note("scratch/facts-codec.md").contains("Only scratch/FACTS.md"));
        assert_eq!(note("scratch/FACTS.md"), "");
        assert_eq!(note("scratch/probe.ps1"), "", "scratch is where helper scripts go");
        assert!(note("notes.txt").contains("outside rebuild/"));
        assert_eq!(note("app/src/main.rs"), "");
    }

    /// The lz4 run left its probes' files in app/ (e.txt, o.txt, s.*.lz4), which is what ships. A
    /// probe-like file at the top of app/ that nothing there refers to is flagged, from a write or a
    /// command; one the app names (a sample it reads) and ordinary source aren't.
    #[test]
    fn probe_files_left_in_app_are_flagged() {
        let (_d, ws, e) = building();
        e.session().settings.auto_mode = true;
        let warned = |v: &Value| v["warnings"].as_array().is_some_and(|w| w.iter().any(|w| w["kind"] == "stray_files"));
        let v = call(&e, "build_file_write", json!({"path": "app/o.txt", "content": "probe"})).unwrap();
        assert!(warned(&v) && v["warnings"][0]["text"].as_str().unwrap().contains("app/o.txt"), "{v}");
        call(&e, "build_file_write", json!({"path": "app/src/main.rs", "content": "fn main() { let _ = std::fs::read(\"sample.bin\"); }"})).unwrap();
        let v = call(&e, "build_file_write", json!({"path": "app/sample.bin", "content": "x"})).unwrap();
        assert!(!warned(&v), "the app reads it: {v}");
        assert!(!warned(&call(&e, "build_file_write", json!({"path": "app/Cargo.toml", "content": "[package]"})).unwrap()));
        assert!(!warned(&call(&e, "build_file_write", json!({"path": "scratch/e.txt", "content": "x"})).unwrap()), "scratch is for probes");
        let v = call(&e, "build_command_run", json!({"command": "echo probe> s.plain.lz4"})).unwrap();
        assert!(warned(&v) && v["warnings"].to_string().contains("app/s.plain.lz4"), "{v}");
        assert!(ws.app_dir().join("s.plain.lz4").is_file());
        let v = call(&e, "build_command_run", json!({"command": "echo built"})).unwrap();
        assert!(v.get("warnings").is_none(), "only files this run made: {v}");
    }

    /// The System 6 builder ran `build_program_run` on `native_function_emulate` and was told it
    /// "isn't installed or isn't on your PATH". A tool's name is answered as a tool, before
    /// anything is looked up or run; a program that only looks like one is still looked for.
    #[test]
    fn a_tools_name_given_as_a_program_says_to_call_the_tool() {
        let (_d, _ws, e) = building();
        let err = call(&e, "build_program_run", json!({"program": "native_function_emulate"})).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadInput);
        assert!(
            err.message.contains("native_function_emulate is one of your tools") && err.message.contains("call native_function_emulate itself"),
            "{}",
            err.message
        );
        assert_eq!(tool_named(" build_file_read "), Some("build_file_read"));
        for not in ["native_function_emulate.exe", "bin/native_function_emulate", "python", "", "run tools"] {
            assert_eq!(tool_named(not), None, "{not:?}");
        }
    }

    /// The lz4 run lost about 25 minutes to quoting in probe scripts. A program runs with its
    /// arguments exactly as given: one with a space reaches it as one argument. This test's own
    /// program stands in (libtest takes each argument as a filter: two filters would list the
    /// test, one with a space lists nothing). The original runs only in Deep mode.
    #[test]
    fn a_program_runs_with_its_arguments_as_given_and_no_shell() {
        let (_d, _ws, e) = building();
        e.session().settings.auto_mode = true;
        let me = std::env::current_exe().unwrap().display().to_string();
        let name = "a_program_runs_with_its_arguments_as_given_and_no_shell";
        let one = call(&e, "build_program_run", json!({"program": me, "args": ["--list", name]})).unwrap();
        assert_eq!(one["succeeded"], true, "{one}");
        assert!(one["stdout"].as_str().unwrap().contains(name), "{one}");
        let spaced = call(&e, "build_program_run", json!({"program": me, "args": ["--list", "a_program_runs_with its_arguments"]})).unwrap();
        assert!(!spaced["stdout"].as_str().unwrap().contains(name), "an argument with a space stayed one argument: {spaced}");
        // `arguments`, as the System 6 builder called them, is read as `args`.
        let named = call(&e, "build_program_run", json!({"program": me, "arguments": ["--list", name]})).unwrap();
        assert!(named["stdout"].as_str().unwrap().contains(name), "{named}");
        assert_eq!(one["ran_in"], "rebuild/");
        assert!(one["files"].as_array().unwrap().is_empty());
        let err = call(&e, "build_program_run", json!({"program": "original"})).unwrap_err();
        assert!(err.message.contains("original"), "{}", err.message);
        let (_g, _ws2, clean) = from_program(false);
        let err = call(&clean, "build_program_run", json!({"program": "original"})).unwrap_err();
        assert!(err.message.contains("Clean room"), "{}", err.message);
        assert!(call(&e, "build_program_run", json!({"program": me, "cwd": "elsewhere"})).unwrap_err().message.contains("cwd"));
    }

    /// The xv6 builder ran QEMU with build_program_run, which never exits on its own, and every run
    /// came back as a failure. A run stopped at its limit gives back what it printed by then.
    #[test]
    fn a_program_still_running_at_its_limit_gives_back_its_output() {
        let (_d, _ws, e) = building();
        e.session().settings.auto_mode = true;
        let (program, args) = if cfg!(windows) {
            (
                std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into()),
                vec!["/C".to_string(), "echo booting & ping -n 30 127.0.0.1 >NUL".to_string()],
            )
        } else {
            ("/bin/sh".to_string(), vec!["-c".to_string(), "echo booting; sleep 30".to_string()])
        };
        let started = std::time::Instant::now();
        let out = call(&e, "build_program_run", json!({"program": program, "args": args, "timeout_secs": 2})).unwrap();
        assert!(started.elapsed() < Duration::from_secs(20), "stopped at its limit");
        assert_eq!(out["timed_out"], true, "{out}");
        assert!(out["stdout"].as_str().unwrap().contains("booting"), "{out}");
        assert!(out["note"].as_str().unwrap().contains("still running"), "{out}");
    }

    /// The original itself, run by hand: `CRAFT_ANYTHING_LIVE_PROGRAM=<lz4.exe> cargo test … --ignored`.
    /// Compresses a file whose name has a space, from scratch/, and lists the file it wrote.
    #[test]
    #[ignore = "needs a real program; set CRAFT_ANYTHING_LIVE_PROGRAM"]
    fn the_original_runs_with_exact_arguments_live() {
        let Some(program) = std::env::var_os("CRAFT_ANYTHING_LIVE_PROGRAM") else { return };
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        s.settings.auto_mode = true;
        let dir = s.config_dir();
        let ws = Workspace::create(&dir, "lz4", "The same program", TargetRef::Local { path: program.into() }).unwrap();
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        let e = Engine::new(s);
        std::fs::create_dir_all(ws.scratch_dir()).unwrap();
        std::fs::write(ws.scratch_dir().join("probe in.txt"), "hello lz4 hello lz4 hello lz4\n").unwrap();
        let v = call(&e, "build_program_run", json!({"program": "original", "args": ["-V"]})).unwrap();
        eprintln!("-V: {v}");
        let v = call(&e, "build_program_run", json!({"program": "original", "args": ["-f", "probe in.txt", "probe in.txt.lz4"], "cwd": "scratch"})).unwrap();
        eprintln!("compress: {v}");
        assert_eq!(v["succeeded"], true, "{v}");
        assert!(v["files"].as_array().unwrap().iter().any(|f| f["path"] == "scratch/probe in.txt.lz4" && f["new"] == true), "{v}");
        let v = call(&e, "build_program_run", json!({"program": "original", "args": ["-d", "-c", "probe in.txt.lz4"], "cwd": "scratch"})).unwrap();
        eprintln!("decompress: {v}");
        assert_eq!(v["stdout"], "hello lz4 hello lz4 hello lz4\n");
        let v = call(&e, "build_program_run", json!({"program": "original", "args": ["-c", "probe in.txt"], "cwd": "scratch"})).unwrap();
        assert!(v["stdout_hex"].as_str().unwrap().starts_with("04224d18"), "binary output comes back as hex: {v}");
    }

    /// R5.4: a local model ran `cd app && cargo build` from inside app/, reading file paths and
    /// commands from one base.
    /// The xv6 builder said its shell prompt appeared when the kernel still faulted: a build that
    /// succeeded comes back with what the after-build check (set by a higher layer) found.
    #[test]
    fn a_build_that_succeeds_comes_back_with_the_after_build_check() {
        let (_dir, _ws, e) = building();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = seen.clone();
        e.session().ext.insert(Arc::new(AfterBuild(Arc::new(move |_, _, _| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(json!({"boot": "init faults at 0xbc"}))
        }))));
        let built = call(&e, "build_command_run", json!({"command": "echo make done"})).unwrap();
        assert_eq!(built["after_build"]["boot"], "init faults at 0xbc", "{built}");
        let failed = call(&e, "build_command_run", json!({"command": "echo make && exit 1"})).unwrap();
        assert!(failed.get("after_build").is_none(), "only after a build that succeeded: {failed}");
        let other = call(&e, "build_command_run", json!({"command": "echo hi"})).unwrap();
        assert!(other.get("after_build").is_none(), "only after a build: {other}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A builder's qvm runs go to Craft Anything's own qvm home with the ROM sets the settings
    /// name, never the person's `~/.qvm` (the System 6 builder made VMs there).
    #[test]
    fn the_builders_programs_get_craft_anythings_qvm_home() {
        if std::env::var_os("QVM_HOME").is_some() || std::env::var_os("QVM_ROMPATH").is_some() {
            return; // the person's own setting stands, so there's nothing to see here
        }
        let (_d, _ws, e) = building();
        let roms = tempfile::tempdir().unwrap();
        e.session().settings.engines.mame_roms = Some(roms.path().to_path_buf());
        let home = e.session().settings.qvm_home();
        let show = if cfg!(windows) { "echo %QVM_HOME%^|%QVM_ROMPATH%" } else { "echo \"$QVM_HOME|$QVM_ROMPATH\"" };
        let ran = call(&e, "build_command_run", json!({"command": show})).unwrap();
        assert_eq!(ran["stdout"].as_str().map(str::trim), Some(format!("{}|{}", home.display(), roms.path().display()).as_str()), "{ran}");
        let homes = super::tool_homes(&e.session().settings);
        assert_eq!(homes.iter().map(|(k, _)| *k).collect::<Vec<_>>(), ["QVM_HOME", "QVM_ROMPATH"]);
    }

    /// `python -I` ignores the UTF-8 variables, so it gets `-X utf8` on its command line; other
    /// commands, other `-I`s and a Python already in UTF-8 mode are left as they are.
    #[test]
    fn isolated_python_gets_utf8_mode_on_its_command_line() {
        use super::{python_utf8_args, python_utf8_command};
        assert_eq!(python_utf8_command("python -I scratch\\x.py").as_deref(), Some("python -X utf8 -I scratch\\x.py"));
        assert_eq!(
            python_utf8_command("cd /d D:\\p && python3.13 -I a.py & \"C:\\Py\\python.exe\" -I b.py").as_deref(),
            Some("cd /d D:\\p && python3.13 -X utf8 -I a.py & \"C:\\Py\\python.exe\" -X utf8 -I b.py")
        );
        assert_eq!(python_utf8_command("py -I x.py").as_deref(), Some("py -X utf8 -I x.py"));
        for same in ["python x.py", "gcc -I include x.c", "python -X utf8 -I x.py", "mypython -I x"] {
            assert_eq!(python_utf8_command(same), None, "{same}");
        }
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(python_utf8_args(Path::new("python.exe"), &a(&["-I", "x.py"])), Some(a(&["-X", "utf8", "-I", "x.py"])));
        assert_eq!(python_utf8_args(Path::new("/usr/bin/python3"), &a(&["-I", "x.py"])), Some(a(&["-X", "utf8", "-I", "x.py"])));
        assert_eq!(python_utf8_args(Path::new("python"), &a(&["x.py", "-I"])), None, "an -I for the script");
        assert_eq!(python_utf8_args(Path::new("clang"), &a(&["-I", "inc"])), None);
        assert_eq!(python_utf8_args(Path::new("python"), &a(&["-X", "utf8", "-I", "x.py"])), None);
    }

    /// Commands and programs are told to write UTF-8 (Python's output to a pipe was cp1252 on Windows,
    /// and a ✓ failed the System 6 builder's scripts).
    #[test]
    fn commands_and_programs_write_utf8() {
        let (_d, _ws, e) = building();
        let show = if cfg!(windows) { "echo %PYTHONUTF8% %PYTHONIOENCODING%" } else { "echo $PYTHONUTF8 $PYTHONIOENCODING" };
        let ran = call(&e, "build_command_run", json!({"command": show})).unwrap();
        assert_eq!(ran["stdout"].as_str().map(str::trim), Some("1 utf-8"), "{ran}");
        let (program, args) = if cfg!(windows) { ("cmd", vec!["/C", "echo %PYTHONIOENCODING%"]) } else { ("sh", vec!["-c", "echo $PYTHONIOENCODING"]) };
        let ran = call(&e, "build_program_run", json!({"program": program, "args": args})).unwrap();
        assert_eq!(ran["stdout"].as_str().map(str::trim), Some("utf-8"), "{ran}");
    }

    #[test]
    fn a_command_says_where_it_ran() {
        let (_d, _ws, e) = building();
        let ok = call(&e, "build_command_run", json!({"command": "echo built"})).unwrap();
        assert_eq!((ok["ran_in"].as_str(), ok["succeeded"].as_bool(), ok.get("note")), (Some("rebuild/"), Some(true), None));
        let lost = call(&e, "build_command_run", json!({"command": "cd app && echo built"})).unwrap();
        assert_eq!(lost["succeeded"], false, "{lost}");
        assert!(lost["note"].as_str().is_some_and(|n| n.contains("already run in rebuild/")), "{lost}");
        let lines = call(&e, "build_command_run", json!({"command": "cd app\necho built"}));
        if cfg!(windows) {
            // cmd would run only the first line: refused (see multi_line_refusal).
            assert!(lines.unwrap_err().message.contains("first line break"));
        } else {
            let lines = lines.unwrap();
            assert!(lines["note"].as_str().is_some_and(|n| n.contains("already run in rebuild/")), "{lines}");
        }
        // Live, its first command was `cargo new app`, which made a project in app/app/.
        let nested = call(&e, "build_command_run", json!({"command": "mkdir app && cd app && echo [package]> Cargo.toml"})).unwrap();
        assert!(nested["note"].as_str().is_some_and(|n| n.contains("This made a project in app/app/")), "{nested}");
        // Once there, it's a folder of the app's own: going into it is left alone.
        let inner = call(&e, "build_command_run", json!({"command": "cd app && echo built"})).unwrap();
        assert_eq!((inner["succeeded"].as_bool(), inner.get("note")), (Some(true), None));
        // A folder named app with no project in it is fine (Next.js keeps its routes in one).
        let (_d, _ws, e) = building();
        let routes = call(&e, "build_command_run", json!({"command": "mkdir app"})).unwrap();
        assert_eq!(routes.get("note"), None, "{routes}");
    }

    #[test]
    fn the_checklist_is_checked() {
        let (_d, _ws, e) = building();
        let ok = call(&e, "build_checklist", json!({"todos": [{"content": "Draw the map", "activeForm": "Drawing the map", "status": "completed"}, {"content": "Add the snake", "status": "in_progress"}]})).unwrap();
        assert_eq!((ok["steps"].as_u64(), ok["done"].as_u64()), (Some(2), Some(1)));
        assert!(call(&e, "build_checklist", json!({"todos": [{"content": "x", "status": "maybe"}]})).is_err());
        assert!(call(&e, "build_checklist", json!({"todos": []})).is_err());
    }

    #[test]
    fn only_while_building() {
        let e = Engine::new(crate::testing::session());
        let err = call(&e, "build_files_list", json!({})).unwrap_err();
        assert_eq!(err.code, ErrorCode::FeatureMissing);
    }

    #[test]
    fn app_relative_paths_fall_back_to_app_dir() {
        let (_d, ws, e) = building();
        call(&e, "build_file_write", json!({"path": "app/crates/example/src/board.rs", "content": "pub struct Board;\n"})).unwrap();

        // Compiler errors from build_command_run emit paths relative to app/ (without app/ prefix).
        let r = call(&e, "build_file_read", json!({"path": "crates/example/src/board.rs"})).unwrap();
        assert_eq!(r["path"], "rebuild/crates/example/src/board.rs");
        assert_eq!(r["text"], "pub struct Board;\n");

        // build_file_edit falls back to the existing file in app/.
        let ed = call(&e, "build_file_edit", json!({"path": "crates/example/src/board.rs", "old_text": "Board", "new_text": "CanvasBoard"})).unwrap();
        assert_eq!(ed["edited"], "rebuild/crates/example/src/board.rs");
        assert!(std::fs::read_to_string(ws.app_dir().join("crates/example/src/board.rs")).unwrap().contains("CanvasBoard"));

        // build_files_list falls back when listing an app-relative subdirectory.
        let list = call(&e, "build_files_list", json!({"path": "crates/example"})).unwrap();
        assert_eq!(list["root"], "rebuild/crates/example");
        assert!(list["entries"].to_string().contains("rebuild/crates/example/src/board.rs"), "{list}");

        // build_file_write writes inside app/ when the parent folder already exists in app/ and not at root.
        let wr = call(&e, "build_file_write", json!({"path": "crates/example/src/new_mod.rs", "content": "pub struct NewMod;\n"})).unwrap();
        assert_eq!((wr["written"].as_str(), wr.get("note")), (Some("rebuild/crates/example/src/new_mod.rs"), None));
        assert!(ws.app_dir().join("crates/example/src/new_mod.rs").is_file());
        assert!(!ws.root.join("crates/example/src/new_mod.rs").exists());

        // Overwriting an existing file via build_file_write without app/ also targets app/.
        let ov = call(&e, "build_file_write", json!({"path": "crates/example/src/board.rs", "content": "pub struct Updated;\n"})).unwrap();
        assert_eq!(ov["written"], "rebuild/crates/example/src/board.rs");

        // Root-level stray file without an app-specific parent still writes to root with the note.
        let stray = call(&e, "build_file_write", json!({"path": "README.md", "content": "hi"})).unwrap();
        assert!(stray["note"].as_str().unwrap().contains("outside rebuild/"), "{stray}");

        // Explicit app/ paths (including ./app/...) must never fall back into a nested app/app/.
        call(&e, "build_file_write", json!({"path": "app/app/page.tsx", "content": "nested"})).unwrap();
        let err_plain = call(&e, "build_file_read", json!({"path": "app/page.tsx"})).unwrap_err();
        let err_dot = call(&e, "build_file_read", json!({"path": "./app/page.tsx"})).unwrap_err();
        assert_eq!(err_plain.code, err_dot.code);
        let written = call(&e, "build_file_write", json!({"path": "./app/page.tsx", "content": "top"})).unwrap();
        assert_eq!(written["written"], "rebuild/page.tsx");
        assert_eq!(std::fs::read_to_string(ws.app_dir().join("app/page.tsx")).unwrap(), "nested");
        assert_eq!(std::fs::read_to_string(ws.app_dir().join("page.tsx")).unwrap(), "top");
    }

    /// A failed compile's result quotes the lines its messages name, as they are on disk, from the
    /// folder the command changed to: MSVC's and GCC's forms, each line once.
    #[test]
    fn a_failed_compile_quotes_the_lines_it_names() {
        let d = tempfile::tempdir().unwrap();
        let module = d.path().join("match").join("m");
        std::fs::create_dir_all(module.join("src")).unwrap();
        std::fs::write(module.join("src").join("a.c"), "int f(void)\n{\n    return (*int *)0;\n}\n").unwrap();
        let command = format!("cd /d {} && cl /c src\\a.c", module.display());
        let output = "a.c\nsrc\\a.c(3) : error C2059: syntax error : 'type'\nsrc\\a.c(3) : error C2059: syntax error : ')'\nsrc/a.c:1:5: error: expected\nnot.c(9) : error C1: gone\n";
        let quoted = quoted_lines(&command, d.path(), output);
        assert_eq!(quoted.len(), 2, "{quoted:?}");
        assert!(quoted[0]["line"].as_str().unwrap().contains("(*int *)") && quoted[0]["message"].as_str().unwrap().contains("C2059"));
        assert_eq!(quoted[1]["line"], "int f(void)");
        assert!(quoted_lines("cl /c x.c", d.path(), "all good").is_empty());
    }

    /// In a laid-out rebuild a write may not add assembly, as a file or inline; assembly a file
    /// already had can stay while it's edited, and an OS project may write its boot code.
    #[test]
    fn a_write_that_adds_assembly_to_the_rebuild_is_refused() {
        use crate::workspace::{ExistingFiles, Layout};
        let d = tempfile::tempdir().unwrap();
        for f in ["rebuild/a.c", "source/p.exe"] {
            std::fs::create_dir_all(d.path().join(f).parent().unwrap()).unwrap();
            std::fs::write(d.path().join(f), "x").unwrap();
        }
        let mut ws = Workspace::create_at(d.path(), "P", "Same", crate::workspace::TargetRef::None, Some(ExistingFiles::StartFrom)).unwrap();
        assert!(ws.manifest.layout.is_laid_out());
        let c = ws.app_dir().join("a.c");
        assert!(assembly_refused(&ws, &ws.app_dir().join("boot.asm"), None, "mov eax, 1").is_err());
        // A split's file keeps its functions still in assembly: one line may give way to a
        // function's C, more may not.
        let split = "#include \"../include/context.h\"\nINCLUDE_ASM(\"asm/a.s\");\nINCLUDE_ASM(\"asm/b.s\");\nINCLUDE_ASM(\"asm/c.s\");\n";
        let unit = ws.app_dir().join("match/p.exe/src/SArray.h");
        assert!(split_lines_kept(&ws, &unit, Some(split), &split.replace("INCLUDE_ASM(\"asm/b.s\");", "int b(void) { return 1; }")).is_ok());
        assert!(split_lines_kept(&ws, &unit, Some(split), "#include \"../include/context.h\"\nint b(void);\n").is_err());
        assert!(split_lines_kept(&ws, &unit, None, "int b(void);\n").is_ok());
        assert!(assembly_refused(&ws, &c, Some("int f(void) { return 1; }"), "int f(void) { __asm { nop } return 1; }").is_err());
        let had = "void g(void) { __asm { nop } }\n";
        assert!(assembly_refused(&ws, &c, Some(had), &format!("{had}int h(void) {{ return 2; }}\n")).is_ok());
        assert!(assembly_refused(&ws, &ws.scratch_dir().join("probe.asm"), None, "nop").is_ok());
        // The person's own line of assembly can go with its function into the matching build;
        // a line of the builder's own can't.
        std::fs::write(&c, had).unwrap();
        let unit = ws.app_dir().join("match").join("src").join("g.c");
        assert!(assembly_refused(&ws, &unit, None, had).is_ok());
        assert!(assembly_refused(&ws, &unit, None, "void k(void) { __asm { int 3 } }\n").is_err());
        ws.manifest.layout = Layout::Os;
        assert!(assembly_refused(&ws, &ws.app_dir().join("boot.asm"), None, "cli").is_ok());
    }
}

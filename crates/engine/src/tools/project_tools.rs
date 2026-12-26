//! Projects (what the person is making) as tools, so every client — the app, the CLI, an MCP
//! agent — can list them, read one with its conversation, and answer its questions without the
//! app. Ids follow docs/tool-ids.md.

use crate::feed;
use crate::inbox::{Answer, Inbox};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::{ACTION_KINDS, ActionKind, Approval, USAGE_FILE, Workspace};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

/// Most feed items one call returns.
const MAX_ITEMS: usize = 200;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "project_list",
            title: "List projects",
            summary: "List the projects in every project folder from settings (where new projects go, then `project_folders`), or in one folder, newest first: name, folder, app folder, request, target, stack, status, the latest check and how many questions are waiting.",
            beginner: "Shows everything you're making.",
            toolset: Toolset::Projects,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ListParams>,
            run: project_list,
        },
        ToolSpec {
            id: "project_show",
            title: "Show a project",
            summary: "One project: its request, target, stack, status, checks, questions still waiting for an answer, and its conversation (paged with offset/limit, newest last).",
            beginner: "Shows one project and what happened in it.",
            toolset: Toolset::Projects,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ShowParams>,
            run: project_show,
        },
        ToolSpec {
            id: "project_inbox_answer",
            title: "Answer a project's question",
            summary: "Answer a question or approval a project is waiting on (an id from project_show): a choice or text for questions, allow (and always) for approvals. The answer reaches a running build at once and is kept in the project's conversation.",
            beginner: "Answers a question the builder asked you.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::CHANGES_UI_STATE),
            requires: Requires::Nothing,
            input_schema: schema_of::<AnswerParams>,
            run: project_inbox_answer,
        },
        ToolSpec {
            id: "project_play",
            title: "Play a project's result",
            summary: "Start the finished game or app a project built (its program, a Unity or Unreal package, or a Godot project in Godot), in its own window. If it's already running, says so instead of starting a second copy, unless `another` is true. A start that quits within two seconds is reported with its exit code and last output. It runs the code the builder wrote, so it needs the person's consent. Websites use project_preview instead. Known limit on Windows: when the caller's output is a pipe, the started program inherits it, so a caller reading that output to its end waits until the program exits (#207).",
            beginner: "Opens the game or app that was made.",
            toolset: Toolset::Projects,
            effects: Effects::LAUNCHES_PROCESS.union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<PlayParams>,
            run: project_play,
        },
        ToolSpec {
            id: "project_preview",
            title: "Preview a project's website",
            summary: "Serve a project's built website on this computer only (loopback) and return its address. It keeps serving for this session; with `wait`, the call itself serves until it's cancelled (Ctrl+C in the CLI).",
            beginner: "Shows the website that was made.",
            toolset: Toolset::Projects,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<PreviewParams>,
            run: project_preview,
        },
        ToolSpec {
            id: "project_open_folder",
            title: "Open a project's folder",
            summary: "Open the project's folder (or its app/ folder) in the file manager, or one of its pinned builds' folders.",
            beginner: "Opens the project's files.",
            toolset: Toolset::Projects,
            effects: Effects::LAUNCHES_PROCESS,
            requires: Requires::Nothing,
            input_schema: schema_of::<FolderParams>,
            run: project_open_folder,
        },
        ToolSpec {
            id: "project_rename",
            title: "Rename a project",
            summary: "Give a project a new name (its folder stays where it is).",
            beginner: "Renames something you're making.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<RenameParams>,
            run: project_rename,
        },
        ToolSpec {
            id: "project_plan_fold",
            title: "Fold a project's plan",
            summary: "Fold the builder's plan card away (#504). The steps stay in the project's conversation, and a later run's plan shows again. Call it between builds: a build saves its conversation as it goes, so a fold made during one can be overwritten by that build's next save.",
            beginner: "Hides the builder's checklist until it makes a new one.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<FoldPlanParams>,
            run: project_plan_fold,
        },
        ToolSpec {
            id: "project_duplicate",
            title: "Duplicate a project",
            summary: "Copy a project beside it under a new name, to try something else from where it is: what was built, the pictures of the original and the study come along; the conversation, questions and usage don't, and neither do dependencies or compiler output (the next build makes them again). An app edited in place is copied into the copy's app/ folder.",
            beginner: "Makes a copy to try something different.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<DuplicateParams>,
            run: project_duplicate,
        },
        ToolSpec {
            id: "project_delete",
            title: "Delete a project",
            summary: "Delete a project: everything Craft Anything made in its folder (its records, checks, and what was built in app/). The person's own files stay (an app edited in place, the files a project started from). Can't be undone, so `confirm` must be true; stop a build first.",
            beginner: "Deletes something you made. Your own files are kept.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<DeleteParams>,
            run: project_delete,
        },
        ToolSpec {
            id: "project_questions_set",
            title: "Choose what the builder's questions get",
            summary: "Choose whether the builder's questions (core_person_ask) in a project are shown to the person to answer (`ask`) or answered with \"decide yourself and say what you chose\" (`decide`); `default` follows the app's setting (`questions` in settings, which follows Auto mode until set). With no mode, says what applies now. Takes effect from the builder's next question, also mid-build.",
            beginner: "Chooses whether the builder asks you or decides by itself.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<QuestionsParams>,
            run: project_questions_set,
        },
        ToolSpec {
            id: "project_approvals_set",
            title: "Choose what the builder's approvals get",
            summary: "Choose, for one kind of builder action in a project, whether it goes ahead (`allow`), waits for the person's OK on a card (`ask`) or is refused (`refuse`); `default` follows Auto mode. Kinds: `web` (reading websites, searching), `commands` (outside the usual build commands), `outside_files` (changing files outside the project), `publish` (git push, npm publish, gh pr create…), `delete_outside`, `system` (system changes and files, Craft Anything's own records), `other_tools`. With no kind, says what every kind gets now. Takes effect from the builder's next action, also mid-build. Only the person changes these: an agent's call may only make a kind stricter.",
            beginner: "Chooses what the builder may do without asking you.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<ApprovalsParams>,
            run: project_approvals_set,
        },
        ToolSpec {
            id: "project_build_finish",
            title: "Call the build done",
            summary: "The person is happy with the build as it is (#210): its status becomes Ready and the conversation says they called it done, so a paused, stopped or failed build no longer offers to carry on. Everything so far is kept, and a new message carries on from here. It doesn't stop a build that is still running: pause it first.",
            beginner: "Keeps the build as it is and stops offering to carry on.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<FinishParams>,
            run: project_build_finish,
        },
        ToolSpec {
            id: "project_assets_budget",
            title: "Set a project's asset budget",
            summary: "Set what a project may spend on generated pictures and 3D models (US dollars), or read it with no amount. Shows what's been spent so far.",
            beginner: "Changes how much a project may spend on generated art.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<BudgetParams>,
            run: project_assets_budget,
        },
        ToolSpec {
            id: "project_tools_always",
            title: "Tools always offered in a project",
            summary: "The tools a project's builder is always offered when its tools are picked for each step (a local model that takes only some): set the list (`tools`), add or remove some, or read it with none. Ids are checked against the tools there are.",
            beginner: "Chooses tools the AI always has for this project.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<AlwaysToolsParams>,
            run: project_tools_always,
        },
        ToolSpec {
            id: "project_check_set",
            title: "Project check",
            summary: "The person's own check for a project: a command line run in the project's folder in every check round (and when the builder checks its own work), which passes when it exits 0 and whose output the builder is shown. Set `command` (and `minutes`, how long it may run, 60 unless set), clear it with `clear`, or read it with neither. The builder isn't offered this tool, so it can't change the bar it's held to.",
            beginner: "Sets a test of your own that every build must pass.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<CheckParams>,
            run: project_check_set,
        },
        ToolSpec {
            id: "project_match_set",
            title: "Project match goal",
            summary: "What an instruction matching build of a project is held to: `goal`, the share of the original's instructions it aims for (percent, 0 to 100), and `stall_rounds`, how many check rounds without a better share it waits before it gives up and says so. A project records Settings' values when its first matching build starts, so a later change in Settings doesn't change its verdict; set either here, or read them with neither. `exclude` leaves modules out of matching (a file name such as D3DDrv.dll, or a pattern such as D3D*.dll): they aren't rebuilt and don't count in the share; `include` takes an exclusion back. `small_model` turns small model mode on or off (off by default): Craft Anything picks each function, gives the model only that function (its disassembly, the declarations it touches, the compiler and flags) in a session of its own, splices the C it answers into the split's file, updates hybrid.json, builds and scores it, and keeps the best of `small_model_attempts` answers (default 8). `small_model_model` and `small_model_effort` pick the AI backend (by its name in Settings → AI) and thinking level its sessions use; unset, the builder's and the backend's own. `swarm` turns swarm mode on in small model mode: `swarm_workers` workers (default 2; `swarm_model` and `swarm_effort` pick their backend and level, else the lead's; `swarm_also` adds one more worker on each backend it lists) translate functions in parallel with the lead, each on its own copy of the split, then the lead merges every answer into the build in the program's order and any that don't hold up there are done again in the next round, so the build is as if the lead had done each in turn. In swarm mode each function gets a cycle: its first session; if that doesn't match, the permuter's `permuter_passes` mechanical rewrites of its best C (statement order, control flow, values kept in locals, copies and assignments, casts, types and others; default 1000, 0 for none), each compiled by itself, and the ones that come nearer built with the program and kept when they match more; then, if still not matching, a second session told where the first left off, what the permuter kept and what didn't help, and every difference from the original; and the permuter once more when that session got further. `second_session_model` and `second_session_effort` pick that session's backend and level, else the lane's. In small model mode the model only translates functions: Craft Anything makes the split itself (modules, compiler, probe, split, library code), the builder's own conversation doesn't run, and the later whole-program steps (grouping functions into files, the build system) are skipped. The builder isn't offered this tool, so it can't change the bar it's held to.",
            beginner: "Sets how closely this project's rebuild must match the original.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<MatchParams>,
            run: project_match_set,
        },
        ToolSpec {
            id: "project_run_control",
            title: "Pause or resume a build",
            summary: "Pause a project's build, or resume it (where it left off, or with a message for the builder), from outside the app: the desktop app acts on it within a few seconds, as its own Pause and Continue do (a pause once the builder's reply in progress is in, which a slow model can take many minutes over), and a request made while the app is closed waits until it next starts. Returns where the request was left.",
            beginner: "Pauses or continues a build without opening the app.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<RunControlParams>,
            run: project_run_control,
        },
        ToolSpec {
            id: "project_assets_allow",
            title: "Let a project generate assets",
            summary: "Turn on or off whether the builder may generate pictures and 3D models for a project (paid per asset from its asset budget, and only with an asset provider's key), or read it with no value. Off until the person turns it on.",
            beginner: "Chooses whether your game may get generated pictures and 3D models.",
            toolset: Toolset::Projects,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<AllowAssetsParams>,
            run: project_assets_allow,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameParams {
    /// The project's folder.
    pub project: PathBuf,
    /// Its new name.
    pub name: String,
}

fn project_rename(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RenameParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    ws.rename(&p.name)?;
    Ok(ToolOutput::Value(json!({"project": ws.root, "name": ws.manifest.name})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FoldPlanParams {
    /// The project's folder.
    pub project: PathBuf,
}

fn project_plan_fold(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FoldPlanParams = parse_params(params)?;
    let ws = open(&p.project)?;
    // `folded` is false when there's no plan to fold, or it's folded already.
    let folded = crate::feed::dismiss_plan_saved(&ws)?;
    Ok(ToolOutput::Value(json!({"project": ws.root, "folded": folded})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DuplicateParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The copy's name (default: "<name> copy").
    #[serde(default)]
    pub name: Option<String>,
}

fn project_duplicate(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DuplicateParams = parse_params(params)?;
    let ws = open(&p.project)?;
    let name = p.name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| format!("{} copy", ws.manifest.name));
    let copy = ws.duplicate(&name)?;
    Ok(ToolOutput::Value(json!({"project": copy.root, "name": copy.manifest.name})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteParams {
    /// The project's folder.
    pub project: PathBuf,
    /// Must be true: deleting can't be undone.
    #[serde(default)]
    pub confirm: bool,
}

fn project_delete(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DeleteParams = parse_params(params)?;
    if !p.confirm {
        return Err(ToolError::invalid("Deleting a project can't be undone.").with_remediation("Pass confirm: true to delete it."));
    }
    let ws = open(&p.project)?;
    let kept = ws.manifest.app_in_root || !ws.manifest.start_files.is_empty();
    ws.delete()?;
    Ok(ToolOutput::Value(json!({"deleted": p.project, "your_files_kept": kept})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BudgetParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The new budget in US dollars (0 to 10 000); leave out to only read it.
    #[serde(default)]
    pub budget_usd: Option<f64>,
}

fn project_assets_budget(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BudgetParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    if let Some(b) = p.budget_usd {
        if !b.is_finite() || !(0.0..=10_000.0).contains(&b) {
            return Err(ToolError::invalid("budget_usd must be between 0 and 10000."));
        }
        ws.set_person(|m| m.asset_budget_usd = b)?;
    }
    Ok(ToolOutput::Value(json!({"budget_usd": ws.manifest.asset_budget_usd, "spent_usd": ws.assets_spent()})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunControlParams {
    /// The project's folder.
    pub project: PathBuf,
    /// pause or resume.
    pub action: crate::run_requests::RunAction,
    /// For resume: a message for the builder, sent as yours (leave it out to carry on where it
    /// stopped).
    #[serde(default)]
    pub message: Option<String>,
}

fn project_run_control(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    use crate::run_requests::{self, RunAction};
    let p: RunControlParams = parse_params(params)?;
    // Only a project: a request for anything else would wait for nothing.
    let ws = open(&p.project)?;
    let message = p.message.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
    if message.is_some() && p.action == RunAction::Pause {
        return Err(ToolError::invalid("A message goes with resume, not pause."));
    }
    // A pause goes to the run itself, which watches its project for one (in the app or the CLI);
    // a resume to the app, which starts the run.
    let (file, note) = match p.action {
        RunAction::Pause => (
            run_requests::ask_pause(&ws.inbox_dir())?,
            "The build pauses within a few seconds of the builder's reply in progress arriving and its tools running (at once between turns), wherever it runs: a model reading a long conversation may take many minutes to reply, and the reply isn't cut short, so the model server isn't left working on a request nobody waits for. A pause asked while nothing is building is dropped.",
        ),
        RunAction::Resume => (
            run_requests::ask(&ctx.session.config_dir(), p.action, &ws.root, message)?,
            "The desktop app acts on it within a few seconds; if it isn't open, when it next starts.",
        ),
    };
    Ok(ToolOutput::Value(json!({
        "requested": p.action,
        "project": ws.root.display().to_string(),
        "request": file.display().to_string(),
        "note": note,
    })))
}

/// The most tools a project may always offer.
pub const MAX_ALWAYS_TOOLS: usize = 40;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The command line to run (in the project's folder, with the system's shell).
    #[serde(default)]
    pub command: Option<String>,
    /// How long it may run, in minutes (1 to 1440).
    #[serde(default)]
    pub minutes: Option<u32>,
    /// Remove the project's check.
    #[serde(default)]
    pub clear: bool,
}

fn project_check_set(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CheckParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    let shown = |ws: &Workspace| json!({"check": ws.manifest.check});
    if p.clear {
        ws.set_person(|m| m.check = None)?;
        return Ok(ToolOutput::Value(shown(&ws)));
    }
    if p.command.is_none() && p.minutes.is_none() {
        return Ok(ToolOutput::Value(shown(&ws)));
    }
    if let Some(m) = p.minutes
        && !(1..=1440).contains(&m)
    {
        return Err(ToolError::invalid(format!("minutes is {m}: a check may run from 1 to 1440 minutes.")));
    }
    let command = match p.command.as_deref().map(str::trim) {
        Some("") => return Err(ToolError::invalid("The check's command is empty.").with_remediation("Give a command line, or pass clear to remove the check.")),
        Some(c) => c.to_string(),
        None => match &ws.manifest.check {
            Some(c) => c.command.clone(),
            None => return Err(ToolError::invalid("This project has no check yet.").with_remediation("Give its command line too.")),
        },
    };
    // A line break would end the command early in cmd and run the rest as another command.
    if command.contains(['\n', '\r']) {
        return Err(ToolError::invalid("The check's command is one line.").with_remediation("Put several steps in a script and run that."));
    }
    let minutes = p.minutes.or(ws.manifest.check.as_ref().map(|c| c.minutes)).unwrap_or(crate::workspace::CHECK_MINUTES);
    ws.set_person(|m| m.check = Some(crate::workspace::ProjectCheck { command, minutes }))?;
    Ok(ToolOutput::Value(shown(&ws)))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MatchParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The share of the original's instructions to aim for, in percent (0 to 100).
    #[serde(default)]
    pub goal: Option<f64>,
    /// Check rounds without a better share before the build gives up (at least 1).
    #[serde(default)]
    pub stall_rounds: Option<u32>,
    /// Modules to leave out of matching: file names such as D3DDrv.dll, or patterns with * and ?
    /// (D3D*.dll), any case. They aren't rebuilt and don't count in the share.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Exclusions to take back, written as they were added.
    #[serde(default)]
    pub include: Vec<String>,
    /// Small model mode: Craft Anything gives the model one function at a time, each in a session
    /// of its own with only what it needs, and splices, builds and scores each answer itself.
    /// Off keeps the one builder conversation.
    #[serde(default)]
    pub small_model: Option<bool>,
    /// In small model mode, the most answers each function gets (1 to 50) before its best one is
    /// kept and the next function starts.
    #[serde(default)]
    pub small_model_attempts: Option<u32>,
    /// In small model mode, the AI backend (its name in Settings → AI) whose model answers; ""
    /// goes back to the builder's.
    #[serde(default)]
    pub small_model_model: Option<String>,
    /// How hard small model mode's model thinks: none, minimal, low, medium, high, xhigh or max;
    /// "" goes back to the backend's own setting.
    #[serde(default)]
    pub small_model_effort: Option<String>,
    /// Swarm mode, in small model mode: workers translate functions in parallel with the lead
    /// model, each on a copy of the split, and the lead merges their answers into the build.
    #[serde(default)]
    pub swarm: Option<bool>,
    /// Workers beside the lead (1 to 8; 2 when swarm mode is turned on without it).
    #[serde(default)]
    pub swarm_workers: Option<u32>,
    /// The workers' AI backend; "" goes back to the lead's.
    #[serde(default)]
    pub swarm_model: Option<String>,
    /// How hard the workers' model thinks (as small_model_effort); "" goes back to the backend's own.
    #[serde(default)]
    pub swarm_effort: Option<String>,
    /// More workers, one on each AI backend named (at most 4); an empty list goes back to none.
    #[serde(default)]
    pub swarm_also: Option<Vec<String>>,
    /// The permuter's passes over a function's best C when its first session doesn't match (0 to
    /// 100000; 1000 unless set; 0 turns it off).
    #[serde(default)]
    pub permuter_passes: Option<u32>,
    /// The AI backend of each function's second session; "" goes back to the lane's own.
    #[serde(default)]
    pub second_session_model: Option<String>,
    /// How hard the second session's model thinks (as small_model_effort); "" goes back to the lane's.
    #[serde(default)]
    pub second_session_effort: Option<String>,
}

/// The thinking levels a model can be asked for, as Settings → AI names them.
const EFFORTS: [&str; 7] = ["none", "minimal", "low", "medium", "high", "xhigh", "max"];

/// A level or backend as given: `None` left as it was, `Some(None)` cleared by "".
fn chosen(given: &Option<String>, what: &str, check_effort: bool) -> Result<Option<Option<String>>, ToolError> {
    let Some(v) = given else { return Ok(None) };
    let v = v.trim();
    if v.is_empty() {
        return Ok(Some(None));
    }
    if check_effort && !EFFORTS.contains(&v.to_ascii_lowercase().as_str()) {
        return Err(ToolError::invalid(format!("{what} is {v:?}: one of {}, or \"\" for the backend's own.", EFFORTS.join(", "))));
    }
    Ok(Some(Some(if check_effort { v.to_ascii_lowercase() } else { v.to_string() })))
}

/// Longest module name or pattern kept, and most kept.
const MAX_EXCLUDE_LEN: usize = 260;
const MAX_EXCLUDES: usize = 1000;

fn project_match_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MatchParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    if let Some(g) = p.goal
        && !(g.is_finite() && (0.0..=100.0).contains(&g))
    {
        return Err(ToolError::invalid(format!("goal is {g}: a share is a percentage from 0 to 100.")));
    }
    let max = crate::settings::MAX_MATCH_STALL_ROUNDS;
    if let Some(r) = p.stall_rounds
        && !(1..=max).contains(&r)
    {
        return Err(ToolError::invalid(format!("stall_rounds is {r}: from 1 to {max} rounds.")));
    }
    for e in &p.exclude {
        let e = e.trim();
        if e.is_empty() || e.len() > MAX_EXCLUDE_LEN || e.contains(['/', '\\']) || e.chars().any(char::is_control) {
            return Err(ToolError::invalid(format!(
                "exclude {e:?} isn't a module's file name: give a name such as D3DDrv.dll, or a pattern such as D3D*.dll."
            )));
        }
    }
    let most = crate::workspace::MAX_SMALL_MODEL_ATTEMPTS;
    if let Some(a) = p.small_model_attempts
        && !(1..=most).contains(&a)
    {
        return Err(ToolError::invalid(format!("small_model_attempts is {a}: from 1 to {most} answers.")));
    }
    let most_workers = crate::workspace::MAX_SWARM_WORKERS;
    if let Some(w) = p.swarm_workers
        && !(1..=most_workers).contains(&w)
    {
        return Err(ToolError::invalid(format!("swarm_workers is {w}: from 1 to {most_workers} workers.")));
    }
    let model = chosen(&p.small_model_model, "small_model_model", false)?;
    let effort = chosen(&p.small_model_effort, "small_model_effort", true)?;
    let swarm_model = chosen(&p.swarm_model, "swarm_model", false)?;
    let swarm_effort = chosen(&p.swarm_effort, "swarm_effort", true)?;
    let second_model = chosen(&p.second_session_model, "second_session_model", false)?;
    let second_effort = chosen(&p.second_session_effort, "second_session_effort", true)?;
    let most_passes = crate::workspace::MAX_PERMUTER_PASSES;
    if let Some(n) = p.permuter_passes
        && n > most_passes
    {
        return Err(ToolError::invalid(format!("permuter_passes is {n}: from 0 to {most_passes} passes.")));
    }
    let also: Option<Vec<String>> = p.swarm_also.as_ref().map(|a| a.iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect());
    let most_also = crate::workspace::MAX_SWARM_ALSO;
    if let Some(a) = &also
        && a.len() > most_also
    {
        return Err(ToolError::invalid(format!("swarm_also names {} backends: at most {most_also}.", a.len())));
    }
    let swarm_given = p.swarm.is_some()
        || also.is_some()
        || p.swarm_workers.is_some()
        || swarm_model.is_some()
        || swarm_effort.is_some()
        || p.permuter_passes.is_some()
        || second_model.is_some()
        || second_effort.is_some();
    let now = ctx.session.match_goal_for(ws.manifest.matching);
    if p.small_model.is_some() || p.small_model_attempts.is_some() || model.is_some() || effort.is_some() || swarm_given {
        let was = ws.manifest.match_small_model.clone();
        // Setting any of small model mode's own choices turns it on, as swarm mode is part of it.
        let on = p.small_model.unwrap_or(true);
        let mut mode = was.unwrap_or_default();
        if let Some(a) = p.small_model_attempts {
            mode.attempts = a;
        }
        if let Some(m) = model {
            mode.model = m;
        }
        if let Some(e) = effort {
            mode.effort = e;
        }
        if swarm_given {
            let swarm_on = p.swarm.unwrap_or(true);
            let mut swarm = mode.swarm.take().unwrap_or(crate::workspace::SwarmMode::of(2));
            if let Some(w) = p.swarm_workers {
                swarm.workers = w;
            }
            if let Some(m) = swarm_model {
                swarm.model = m;
            }
            if let Some(e) = swarm_effort {
                swarm.effort = e;
            }
            if let Some(a) = also {
                swarm.also = a;
            }
            if let Some(n) = p.permuter_passes {
                swarm.permuter_passes = Some(n);
            }
            if let Some(m) = second_model {
                swarm.second_model = m;
            }
            if let Some(e) = second_effort {
                swarm.second_effort = e;
            }
            mode.swarm = swarm_on.then_some(swarm);
        }
        ws.set_person(|m| m.match_small_model = on.then_some(mode))?;
    }
    if p.goal.is_some() || p.stall_rounds.is_some() {
        let next = crate::workspace::MatchGoal { goal: p.goal.unwrap_or(now.goal), stall_rounds: p.stall_rounds.unwrap_or(now.stall_rounds) };
        ws.set_person(|m| m.matching = Some(next))?;
    }
    let mut not_listed = Vec::new();
    if !p.exclude.is_empty() || !p.include.is_empty() {
        let mut list = ws.manifest.match_exclude.clone();
        for e in &p.exclude {
            if !list.iter().any(|x| x.eq_ignore_ascii_case(e.trim())) {
                list.push(e.trim().to_string());
            }
        }
        for i in &p.include {
            let before = list.len();
            list.retain(|x| !x.eq_ignore_ascii_case(i.trim()));
            if list.len() == before {
                not_listed.push(i.trim().to_string());
            }
        }
        if list.len() > MAX_EXCLUDES {
            return Err(ToolError::invalid(format!(
                "That's {} exclusions; a project keeps at most {MAX_EXCLUDES}. Use a pattern such as D3D*.dll.",
                list.len()
            )));
        }
        ws.set_person(|m| m.match_exclude = list)?;
    }
    let recorded = ws.manifest.matching;
    let mut out = json!({
        "matching": recorded.unwrap_or(now),
        "from": if recorded.is_some() { "the project" } else { "Settings (the project records them when its first matching build starts)" },
        "exclude": ws.manifest.match_exclude,
        "small_model": match &ws.manifest.match_small_model {
            Some(s) => json!({
                "on": true,
                "attempts": s.attempts,
                "model": s.model.as_deref().unwrap_or("the builder's"),
                "effort": s.effort.as_deref().unwrap_or("the backend's own"),
                "swarm": match &s.swarm {
                    Some(w) => json!({
                        "on": true,
                        "workers": w.workers,
                        "model": w.model.as_deref().unwrap_or("the lead's"),
                        "effort": w.effort.as_deref().unwrap_or("the backend's own"),
                        "also": w.also,
                        "permuter_passes": w.passes(),
                        "second_session_model": w.second_model.as_deref().unwrap_or("the lane's own"),
                        "second_session_effort": w.second_effort.as_deref().unwrap_or("the lane's"),
                    }),
                    None => json!({"on": false}),
                },
            }),
            None => json!({"on": false}),
        },
    });
    if !not_listed.is_empty() {
        out["not_excluded"] = json!(not_listed);
        out["note"] = json!(format!("These weren't excluded, so nothing was taken back: {}", not_listed.join(", ")));
    }
    Ok(ToolOutput::Value(out))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlwaysToolsParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The whole list, replacing what's there.
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    /// Tools to add to the list.
    #[serde(default)]
    pub add: Vec<String>,
    /// Tools to take off the list.
    #[serde(default)]
    pub remove: Vec<String>,
}

/// A tool id as written anywhere (`native-xrefs-list`, `mcp__craft-anything__native_xrefs_list`),
/// as the tool's own id.
fn bare_tool_id(id: &str) -> String {
    let id = id.trim();
    let bare = id.strip_prefix("mcp__").and_then(|rest| rest.split_once("__").map(|(_, t)| t)).unwrap_or(id);
    bare.to_lowercase().replace('-', "_")
}

/// [`bare_tool_id`], checked: an engine tool, or an id in the scheme in a known area.
fn always_tool_id(id: &str, known: &[&str]) -> Result<String, ToolError> {
    let bare = bare_tool_id(id);
    let in_scheme = bare.split('_').count() >= 2
        && bare.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && bare.split('_').next().is_some_and(|area| crate::registry::AREAS.contains(&area));
    if known.contains(&bare.as_str()) || (in_scheme && !bare.starts_with("native_") && !bare.starts_with("core_")) {
        Ok(bare)
    } else {
        Err(ToolError::invalid(format!("There's no tool {id:?}.")).with_remediation("Find tools with `craft-anything-cli commands <words>` or search_tools."))
    }
}

fn project_tools_always(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AlwaysToolsParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    if p.tools.is_none() && p.add.is_empty() && p.remove.is_empty() {
        return Ok(ToolOutput::Value(json!({"tools": ws.manifest.always_tools})));
    }
    // Each id as tools have it (their CLI and `mcp__…__` spellings too). An engine tool must exist;
    // a tool a higher layer adds (rebuild_check) is known only to the apps, so its id must follow
    // the scheme in a known area. Anything else is refused rather than kept, as it'd never be offered.
    let known: Vec<&'static str> = crate::tools::all().iter().map(|s| s.id).collect();
    let canon = |id: &str| -> Result<String, ToolError> { always_tool_id(id, &known) };
    let mut list: Vec<String> = match &p.tools {
        Some(t) => t.iter().map(|id| canon(id)).collect::<Result<_, _>>()?,
        None => ws.manifest.always_tools.clone(),
    };
    for id in &p.add {
        let id = canon(id)?;
        if !list.contains(&id) {
            list.push(id);
        }
    }
    let gone: Vec<String> = p.remove.iter().map(|id| bare_tool_id(id)).collect();
    list.retain(|id| !gone.contains(id));
    list.dedup();
    if list.len() > MAX_ALWAYS_TOOLS {
        return Err(ToolError::invalid(format!("At most {MAX_ALWAYS_TOOLS} tools can always be offered.")));
    }
    ws.set_person(|m| m.always_tools = list)?;
    Ok(ToolOutput::Value(json!({"tools": ws.manifest.always_tools})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowAssetsParams {
    /// The project's folder.
    pub project: PathBuf,
    /// true lets the builder generate assets, false stops it; leave out to only read it.
    #[serde(default)]
    pub allow: Option<bool>,
}

fn project_assets_allow(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AllowAssetsParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    if let Some(allow) = p.allow {
        ws.set_person(|m| m.generate_assets = allow)?;
    }
    Ok(ToolOutput::Value(json!({"generate_assets": ws.manifest.generate_assets})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectParams {
    /// The project's folder.
    pub project: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewParams {
    /// The project's folder.
    pub project: PathBuf,
    /// Serve until the call is cancelled instead of returning at once (for the CLI).
    #[serde(default)]
    pub wait: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FolderParams {
    /// The project's folder.
    pub project: PathBuf,
    /// Open the app/ folder (what was built) instead of the project folder.
    #[serde(default)]
    pub app: bool,
    /// Open a pinned build's folder.
    #[serde(default)]
    pub pin: Option<u32>,
}

/// Websites being previewed in this session, by project folder (kept serving until it ends).
#[derive(Default)]
struct Previews(Mutex<HashMap<PathBuf, craft_anything_platform::serve::StaticServer>>);

/// What a project's questions should get.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuestionsChoice {
    Ask,
    Decide,
    /// The app's setting.
    Default,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FinishParams {
    /// The project's folder.
    pub project: PathBuf,
}

/// What the conversation and the project say when the person calls a build done.
pub const CALLED_DONE: &str = "Ready: you called it done. Everything so far is kept; a new message carries on from here.";

fn project_build_finish(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    use crate::workspace::{Status, Step};
    let p: FinishParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    ws.set_status(Status::Ready, CALLED_DONE)?;
    let mut items = feed::load(&ws);
    items.push(feed::FeedItem::Step { step: Step::Done, text: CALLED_DONE.into() });
    feed::save(&ws.root, &items)?;
    Ok(ToolOutput::Value(json!({"project": ws.root, "status": ws.manifest.status})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuestionsParams {
    /// The project's folder.
    pub project: PathBuf,
    /// `ask`, `decide` or `default`; none just reads what applies.
    #[serde(default)]
    pub mode: Option<QuestionsChoice>,
}

fn project_questions_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    use crate::workspace::Questions;
    let p: QuestionsParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    if let Some(mode) = p.mode {
        let chosen = match mode {
            QuestionsChoice::Ask => Some(Questions::Ask),
            QuestionsChoice::Decide => Some(Questions::Decide),
            QuestionsChoice::Default => None,
        };
        ws.set_person(|m| m.questions = chosen)?;
    }
    let settings = &ctx.session.settings;
    Ok(ToolOutput::Value(json!({
        "project": ws.root,
        "questions": settings.questions_in(Some(&ws.manifest)),
        "chosen": ws.manifest.questions,
        "app_default": settings.questions(),
    })))
}

/// What one kind of a project's builder actions should get.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalChoice {
    Allow,
    Ask,
    Refuse,
    /// What Auto mode gives it.
    Default,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The kind of action (`publish`, `web`…); none just reads what every kind gets.
    #[serde(default)]
    pub kind: Option<ActionKind>,
    /// `allow`, `ask`, `refuse` or `default`; needed with `kind`.
    #[serde(default)]
    pub mode: Option<ApprovalChoice>,
}

fn project_approvals_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ApprovalsParams = parse_params(params)?;
    let mut ws = open(&p.project)?;
    let auto_mode = ctx.session.settings.auto_mode;
    let mut set = None;
    match (p.kind, p.mode) {
        (Some(kind), Some(mode)) => {
            set = Some(kind);
            let chosen = match mode {
                ApprovalChoice::Allow => Some(Approval::Allow),
                ApprovalChoice::Ask => Some(Approval::Ask),
                ApprovalChoice::Refuse => Some(Approval::Refuse),
                ApprovalChoice::Default => None,
            };
            // A builder (or any agent) can't let itself do more: what it's held to is the person's
            // to loosen, from the app or the CLI. Checked with Auto mode on and off, so switching it
            // later doesn't hand over what the agent changed (an unchosen kind set to its default
            // now, or a refusal given back to a default that asks).
            let agent = matches!(ctx.caller, crate::Caller::Mcp | crate::Caller::Agent);
            let looser = [true, false]
                .into_iter()
                .any(|auto| chosen.unwrap_or_else(|| kind.default_in(auto)).strictness() < ws.manifest.approval(kind, auto).strictness());
            if agent && looser {
                return Err(ToolError::new(ErrorCode::NoPermission, format!("An agent can't loosen what \"{}\" gets in this project.", kind.name()))
                    .with_remediation("Ask the person to change it in the app (the project's approvals) or with the CLI."));
            }
            ws.set_person(|m| match chosen {
                Some(a) => {
                    m.approvals.insert(kind, a);
                }
                None => {
                    m.approvals.remove(&kind);
                }
            })?;
        }
        (Some(_), None) => return Err(ToolError::invalid("mode is needed with kind: allow, ask, refuse or default")),
        (None, Some(_)) => return Err(ToolError::invalid("kind is needed with mode")),
        (None, None) => {}
    }
    let kinds: Vec<Value> = ACTION_KINDS
        .iter()
        .map(|r| {
            json!({
                "kind": r.kind,
                "what": r.what,
                "gets": ws.manifest.approval(r.kind, auto_mode),
                "chosen": ws.manifest.approvals.get(&r.kind),
                "default": r.kind.default_in(auto_mode),
            })
        })
        .collect();
    // The kind just set and what it gets now, so a client can say what changed.
    let set = set.map(|k| json!({"kind": k, "gets": ws.manifest.approval(k, auto_mode), "chosen": ws.manifest.approvals.get(&k)}));
    Ok(ToolOutput::Value(json!({"project": ws.root, "auto_mode": auto_mode, "set": set, "kinds": kinds})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlayParams {
    /// The project's folder.
    pub project: PathBuf,
    /// Start another copy even if one is running.
    #[serde(default)]
    pub another: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// Only this folder (default: every project folder from settings).
    #[serde(default)]
    pub projects_dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShowParams {
    /// The project's folder.
    pub project: PathBuf,
    /// Skip this many conversation items from the start.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Return at most this many items (default and maximum 200; the newest when no offset).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnswerParams {
    /// The project's folder.
    pub project: PathBuf,
    /// The question's or approval's id.
    pub id: String,
    /// The chosen suggestion (questions).
    #[serde(default)]
    pub choice: Option<String>,
    /// A typed answer (questions), or a reason (approvals).
    #[serde(default)]
    pub text: Option<String>,
    /// Allow the action (approvals).
    #[serde(default)]
    pub allow: Option<bool>,
    /// Allow this kind of action for the rest of the project (approvals).
    #[serde(default)]
    pub always: bool,
}

fn open(project: &std::path::Path) -> Result<Workspace, ToolError> {
    Workspace::open(project).map_err(|e| {
        let why = e.message.clone();
        ToolError::new(ErrorCode::NotFound, format!("{} isn't a project folder: {why}", project.display()))
            .with_remediation("Pass a folder from project_list (it holds craft.json).")
    })
}

fn summary(ws: &Workspace) -> Value {
    let m = &ws.manifest;
    // An unreadable usage.json is never shown as zeros: `usage` is null and `usage_unreadable` says why.
    let usage = ws.usage();
    let usage_unreadable = usage.is_unreadable();
    let mut out = json!({
        "name": m.name,
        "folder": ws.root.display().to_string(),
        "app_folder": ws.app_dir().display().to_string(),
        "request": m.request,
        "target": m.target,
        "stack": m.stack,
        "status": m.status,
        "status_label": m.status.label(),
        "note": m.note,
        "updated_ms": m.updated_ms,
        "last_check": m.checks.last(),
        "waiting": Inbox::new(ws.inbox_dir()).pending().len(),
        "usage": usage.known(),
        "usage_unreadable": usage_unreadable,
    });
    if usage_unreadable && let Some(o) = out.as_object_mut() {
        o.insert("usage_note".into(), json!(format!("The project's {USAGE_FILE} couldn't be read, so what its builds used and spent isn't known.")));
    }
    out
}

fn project_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListParams = parse_params(params)?;
    let settings = &ctx.session.settings;
    let locations = p.projects_dir.map_or_else(|| settings.project_locations(), |d| vec![d]);
    let projects: Vec<Value> = Workspace::list_in(&locations).iter().map(summary).collect();
    Ok(ToolOutput::Value(json!({
        "projects_dir": settings.projects_dir().display().to_string(),
        "locations": locations.iter().map(|l| l.display().to_string()).collect::<Vec<_>>(),
        "count": projects.len(),
        "projects": projects,
    })))
}

fn project_show(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ShowParams = parse_params(params)?;
    let ws = open(&p.project)?;
    let items = feed::load(&ws);
    let limit = p.limit.unwrap_or(MAX_ITEMS).clamp(1, MAX_ITEMS);
    let offset = p.offset.unwrap_or_else(|| items.len().saturating_sub(limit)).min(items.len());
    let page: Vec<&feed::FeedItem> = items.iter().skip(offset).take(limit).collect();
    let mut out = summary(&ws);
    if let Some(o) = out.as_object_mut() {
        o.insert("checks".into(), json!(ws.manifest.checks));
        o.insert("last_reply".into(), json!(ws.manifest.last_reply));
        o.insert("questions".into(), json!(Inbox::new(ws.inbox_dir()).pending()));
        o.insert("conversation".into(), json!({"total": items.len(), "offset": offset, "items": page}));
    }
    Ok(ToolOutput::Value(out))
}

fn project_inbox_answer(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AnswerParams = parse_params(params)?;
    let ws = open(&p.project)?;
    let inbox = Inbox::new(ws.inbox_dir());
    // Taken before it's answered: the session that asked may read and remove it right after.
    let Some(question) = inbox.pending().into_iter().find(|r| r.id == p.id) else {
        return Err(ToolError::new(ErrorCode::NotFound, format!("No question {} is waiting in this project.", p.id))
            .with_remediation("Use project_show to see the questions still waiting."));
    };
    let answer = Answer { choice: p.choice, text: p.text, allow: p.allow, always: p.always };
    let shown = match answer.allow {
        Some(true) if answer.always => "Always allowed".to_string(),
        Some(true) => "Allowed".to_string(),
        Some(false) => "Not allowed".to_string(),
        None => answer.as_text(),
    };
    inbox.answer(&p.id, &answer)?;
    // Into the saved conversation; a running build keeps answers it finds there when it saves.
    if let Err(e) = feed::record_answer(&ws, &question, &shown) {
        log::warn!("answer not added to the conversation: {}", e.message);
    }
    Ok(ToolOutput::Value(json!({"answered": p.id, "shown": shown})))
}

fn project_play(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PlayParams = parse_params(params)?;
    let ws = open(&p.project)?;
    let app = ws.app_dir();
    if crate::outputs::site_dir(&app).is_some() {
        return Err(ToolError::new(ErrorCode::NotSupported, "This project made a website.").with_remediation("Use project_preview to see it."));
    }
    let out = super::pin_tools::start(ctx, &app, &crate::pins::play_log(&ws), p.another, "the finished project")?;
    Ok(ToolOutput::Value(out))
}

fn project_preview(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PreviewParams = parse_params(params)?;
    let ws = open(&p.project)?;
    let Some(site) = crate::outputs::site_dir(&ws.app_dir()) else {
        return Err(ToolError::new(ErrorCode::NotFound, "There's no built website in this project yet.")
            .with_remediation("Finish a build first (rebuild); a game or app is started with project_play."));
    };
    let previews = match ctx.session.ext.get::<Previews>() {
        Some(p) => p,
        None => {
            let p = Arc::new(Previews::default());
            ctx.session.ext.insert(p.clone());
            p
        }
    };
    let url = {
        let mut map = previews.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(server) = map.get(&ws.root) {
            server.url()
        } else {
            let server = craft_anything_platform::serve::serve_dir(&site).map_err(|e| ToolError::io(site.display(), e))?;
            let url = server.url();
            map.insert(ws.root.clone(), server);
            url
        }
    };
    if p.wait {
        ctx.report(None, format!("Serving {url} (stop to end)"));
        while !ctx.cancel.is_cancelled() {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        previews.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&ws.root);
    }
    Ok(ToolOutput::Value(json!({"url": url, "site": site.display().to_string()})))
}

fn project_open_folder(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FolderParams = parse_params(params)?;
    let ws = open(&p.project)?;
    let dir = folder_to_open(&ws, p.app, p.pin)?;
    craft_anything_platform::open_path(&dir)?;
    Ok(ToolOutput::Value(json!({"opened": dir.display().to_string()})))
}

/// The folder `project_open_folder` opens: the project, its app, or a pinned build's copy.
fn folder_to_open(ws: &Workspace, app: bool, pin: Option<u32>) -> Result<PathBuf, ToolError> {
    Ok(match (pin, app) {
        (Some(id), app) => {
            let pin = crate::pins::get(ws, id)?;
            if app { pin.app_dir(ws) } else { pin.dir(ws) }
        }
        (None, true) => ws.app_dir(),
        (None, false) => ws.root.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbox::RequestKind;
    use crate::workspace::TargetRef;
    use crate::{CallOptions, Caller, Engine};

    /// The person's own check: set, read, changed in part and cleared; refused when it's empty,
    /// on more than one line or given an impossible limit; and kept when a run saves the project
    /// from an older copy, as it's theirs. It's in the Projects toolset, which builders aren't
    /// offered, and it works in Clean room, where the test session starts.
    /// A pause or resume asked from outside is left for the app in the config folder, for a real
    /// project only, a message only with resume; it works in Clean room and isn't a builder's tool.
    #[test]
    fn a_build_is_paused_and_resumed_from_outside_through_requests() {
        use crate::run_requests::{self, RunAction};
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "p", "r", TargetRef::None).unwrap();
        let mut s = crate::testing::session();
        s.deep_for_run = Some(false);
        let config = s.config_dir();
        let e = Engine::new(s);
        let call = |p: Value| e.call("project_run_control", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        // A pause goes to the project, where its run watches for it; a resume to the app.
        let before = run_requests::now_millis();
        let r = call(json!({"project": ws.root, "action": "pause"})).unwrap();
        assert_eq!(r["requested"], "pause", "{r}");
        assert!(run_requests::take_pause(&ws.inbox_dir(), before), "left in the project's inbox");
        call(json!({"project": ws.root, "action": "resume", "message": "  Carry on with Dequeue.  "})).unwrap();
        let got = run_requests::take(&config);
        assert_eq!(got.iter().map(|r| (r.action, r.message.clone())).collect::<Vec<_>>(), [(RunAction::Resume, Some("Carry on with Dequeue.".into()))]);
        assert!(got.iter().all(|r| r.project == ws.root));
        assert!(call(json!({"project": d.path().join("nothing"), "action": "pause"})).is_err(), "not a project");
        assert!(call(json!({"project": ws.root, "action": "pause", "message": "x"})).unwrap_err().message.contains("resume"));
        assert!(call(json!({"project": ws.root, "action": "stop"})).is_err());
        assert!(run_requests::take(&config).is_empty(), "refused ones left nothing");
        let spec = crate::tools::all().into_iter().find(|s| s.id == "project_run_control").unwrap();
        assert_eq!(spec.toolset, Toolset::Projects, "never offered to a builder");
    }

    #[test]
    fn the_persons_own_check_is_set_read_and_cleared() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "p", "r", TargetRef::None).unwrap();
        let mut s = crate::testing::session();
        s.deep_for_run = Some(false);
        let e = Engine::new(s);
        assert!(e.session().clean_room());
        let call = |p: Value| e.call("project_check_set", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        let root = ws.root.display().to_string();
        assert_eq!(call(json!({"project": root})).unwrap()["check"], Value::Null);
        let r = call(json!({"project": root, "command": " python scratch/check.py ", "minutes": 90})).unwrap();
        assert_eq!(r["check"], json!({"command": "python scratch/check.py", "minutes": 90}));
        // A run holding a copy from before it was set doesn't undo it.
        let mut older = ws.clone();
        older.manifest.check = None;
        older.save().unwrap();
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.check.map(|c| c.minutes), Some(90));
        assert_eq!(call(json!({"project": root, "minutes": 30})).unwrap()["check"], json!({"command": "python scratch/check.py", "minutes": 30}));
        assert!(call(json!({"project": root, "minutes": 0})).is_err());
        assert!(call(json!({"project": root, "command": "build.bat\npython check.py"})).is_err(), "one line");
        assert!(call(json!({"project": root, "command": "   "})).is_err());
        assert_eq!(call(json!({"project": root, "clear": true})).unwrap()["check"], Value::Null);
        assert!(call(json!({"project": root, "minutes": 5})).is_err(), "a limit alone needs a command");
        let spec = crate::tools::all().into_iter().find(|s| s.id == "project_check_set").unwrap();
        assert_eq!(spec.toolset, Toolset::Projects);
    }

    /// A project's matching bar: Settings' until set, then the project's, kept when Settings
    /// change and when a run saves an older copy; a run's own goal goes over the recorded one.
    #[test]
    fn a_projects_match_goal_is_its_own_once_set() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "p", "r", TargetRef::None).unwrap();
        let mut s = crate::testing::session();
        s.deep_for_run = Some(false);
        s.settings.match_goal = 97.0;
        let e = Engine::new(s);
        let call = |p: Value| e.call("project_match_set", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        let root = ws.root.display().to_string();
        let r = call(json!({"project": root})).unwrap();
        assert_eq!(r["matching"]["goal"], 97.0);
        assert!(r["from"].as_str().is_some_and(|f| f.starts_with("Settings")));
        assert_eq!(call(json!({"project": root, "stall_rounds": 12})).unwrap()["matching"], json!({"goal": 97.0, "stall_rounds": 12}));
        e.session().settings.match_goal = 50.0;
        let mut older = ws.clone();
        older.manifest.matching = None;
        older.save().unwrap();
        let kept = Workspace::open(&ws.root).unwrap().manifest.matching;
        assert_eq!(kept.map(|m| (m.goal, m.stall_rounds)), Some((97.0, 12)), "Settings changed and an older copy was saved");
        e.session().match_goal_for_run = Some(80.0);
        assert_eq!(e.session().match_goal_for(kept).goal, 80.0, "the run's own goal");
        assert_eq!(e.session().match_goal_for(kept).stall_rounds, 12);
        assert!(call(json!({"project": root, "goal": 101})).is_err());
        assert!(call(json!({"project": root, "stall_rounds": 0})).is_err());
        // Modules left out: added once in any case, kept across a builder's save of an older copy,
        // taken back as written, and a path is refused.
        let r = call(json!({"project": root, "exclude": ["D3DDrv.dll", "d3ddrv.DLL", "Core*.dll"]})).unwrap();
        assert_eq!(r["exclude"], json!(["D3DDrv.dll", "Core*.dll"]), "{r}");
        let mut older = Workspace::open(&ws.root).unwrap();
        older.manifest.match_exclude.clear();
        older.save().unwrap();
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.match_exclude, ["D3DDrv.dll", "Core*.dll"], "an older copy was saved");
        let r = call(json!({"project": root, "include": ["core*.dll", "Engine.dll"]})).unwrap();
        assert_eq!(r["exclude"], json!(["D3DDrv.dll"]), "{r}");
        assert_eq!(r["not_excluded"], json!(["Engine.dll"]), "{r}");
        assert!(call(json!({"project": root, "exclude": ["System/D3DDrv.dll"]})).is_err());
        // Small model mode: off until set, its attempts kept when it's turned off and on again,
        // and kept when a builder saves an older copy.
        assert_eq!(call(json!({"project": root})).unwrap()["small_model"]["on"], false);
        let r = call(json!({"project": root, "small_model": true, "small_model_attempts": 3})).unwrap();
        assert_eq!((&r["small_model"]["on"], &r["small_model"]["attempts"]), (&json!(true), &json!(3)), "{r}");
        // Its model, level and swarm: a choice given leaves the others as they were, "" goes
        // back to the default, and a level that isn't one is refused.
        let r = call(json!({"project": root, "small_model_model": "Flash", "swarm_workers": 3, "swarm_effort": "LOW"})).unwrap();
        let mode = Workspace::open(&ws.root).unwrap().manifest.match_small_model.unwrap();
        assert_eq!((mode.attempts, mode.model.as_deref()), (3, Some("Flash")), "{r}");
        let swarm = mode.swarm.unwrap();
        assert_eq!((swarm.workers, swarm.model, swarm.effort.as_deref()), (3, None, Some("low")));
        call(json!({"project": root, "small_model_model": ""})).unwrap();
        let mode = Workspace::open(&ws.root).unwrap().manifest.match_small_model.unwrap();
        assert!(mode.model.is_none() && mode.swarm.is_some(), "{mode:?}");
        assert!(call(json!({"project": root, "small_model_effort": "hard"})).is_err());
        assert!(call(json!({"project": root, "swarm_workers": 0})).is_err());
        // The cycle's choices are kept with the swarm's, and too many passes are refused.
        call(json!({"project": root, "permuter_passes": 0, "second_session_model": "Flash", "second_session_effort": "high"})).unwrap();
        let swarm = Workspace::open(&ws.root).unwrap().manifest.match_small_model.unwrap().swarm.unwrap();
        assert_eq!((swarm.passes(), swarm.second_model.as_deref(), swarm.second_effort.as_deref()), (0, Some("Flash"), Some("high")));
        assert!(call(json!({"project": root, "permuter_passes": crate::workspace::MAX_PERMUTER_PASSES + 1})).is_err());
        // A worker on another backend, kept until an empty list takes it back.
        call(json!({"project": root, "swarm_also": ["Local"]})).unwrap();
        let r = call(json!({"project": root, "swarm_workers": 2})).unwrap();
        assert_eq!(r["small_model"]["swarm"]["also"], json!(["Local"]), "{r}");
        let r = call(json!({"project": root, "swarm_also": []})).unwrap();
        assert_eq!(r["small_model"]["swarm"]["also"], json!([]), "{r}");
        call(json!({"project": root, "swarm": false})).unwrap();
        assert!(Workspace::open(&ws.root).unwrap().manifest.match_small_model.unwrap().swarm.is_none());
        let mut older = Workspace::open(&ws.root).unwrap();
        older.manifest.match_small_model = None;
        older.save().unwrap();
        assert!(Workspace::open(&ws.root).unwrap().manifest.match_small_model.is_some(), "an older copy was saved");
        assert_eq!(call(json!({"project": root, "small_model": false})).unwrap()["small_model"]["on"], false);
        assert!(call(json!({"project": root, "small_model_attempts": 0})).is_err());
        let spec = crate::tools::all().into_iter().find(|s| s.id == "project_match_set").unwrap();
        assert_eq!(spec.toolset, Toolset::Projects, "never offered to a builder");
    }

    /// #210: "enough now". A paused build becomes Ready, says so in its conversation, and keeps
    /// everything it had.
    #[test]
    fn a_build_called_done_is_ready_and_says_so() {
        use crate::workspace::{Status, Step};
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Site", "A website", TargetRef::None).unwrap();
        ws.set_status(Status::Stopped, "Paused.").unwrap();
        let e = Engine::new(crate::testing::session());
        let r = e.call("project_build_finish", json!({"project": ws.root}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(r["result"]["status"], "ready", "{r}");
        let ws = Workspace::open(&ws.root).unwrap();
        assert_eq!((ws.manifest.status, ws.manifest.note.as_str()), (Status::Ready, CALLED_DONE));
        let items = feed::load(&ws);
        assert!(
            matches!(items.as_slice(), [feed::FeedItem::User(a), feed::FeedItem::Step { step: Step::Done, text }] if a.text() == "A website" && text == CALLED_DONE),
            "{items:?}"
        );
        let err = e.call("project_build_finish", json!({"project": d.path().join("nope")}), CallOptions::new(Caller::Cli)).unwrap_err();
        assert!(err.message.contains("isn't a project folder"), "{err:?}");
    }

    #[test]
    fn list_show_and_answer_a_project_without_the_app() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Snake", "A snake game", TargetRef::None).unwrap();
        let q = Inbox::new(ws.inbox_dir()).post(RequestKind::Question, "Blue or red?", "", vec!["Blue".into(), "Red".into()], true, None).unwrap();
        let e = Engine::new(crate::testing::session());
        let call = |id: &str, p: Value| e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());

        let list = call("project_list", json!({"projects_dir": d.path()})).unwrap();
        assert_eq!(list["count"], 1);
        assert_eq!(list["projects"][0]["name"], "Snake");
        assert_eq!(list["projects"][0]["waiting"], 1);

        let show = call("project_show", json!({"project": ws.root})).unwrap();
        assert_eq!(show["questions"][0]["id"], q.as_str());
        assert_eq!(show["conversation"]["items"][0]["User"], "A snake game");

        let r = call("project_inbox_answer", json!({"project": ws.root, "id": q, "choice": "Blue"})).unwrap();
        assert_eq!(r["shown"], "Blue");
        assert!(Inbox::new(ws.inbox_dir()).pending().is_empty(), "answered");
        let again = call("project_inbox_answer", json!({"project": ws.root, "id": q, "choice": "Red"}));
        assert!(again.is_err(), "a question is answered once");
        assert!(call("project_show", json!({"project": d.path().join("nope")})).is_err());
    }

    /// A local model's pick missed the tools SCZ's build needed most; the person can name tools
    /// that are always offered in a project, checked against the tools there are.
    #[test]
    fn a_projects_always_offered_tools_are_set_added_removed_and_checked() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "SCZ", "The same game", TargetRef::None).unwrap();
        let e = Engine::new(crate::testing::session());
        let call = |p: Value| e.call("project_tools_always", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        assert_eq!(call(json!({"project": ws.root})).unwrap()["tools"], json!([]));
        let set =
            call(json!({"project": ws.root, "tools": ["native-function-pseudocode", "mcp__craft-anything__native_xrefs_list", "rebuild_check"]})).unwrap();
        assert_eq!(set["tools"], json!(["native_function_pseudocode", "native_xrefs_list", "rebuild_check"]), "any spelling is the tool's id");
        let added = call(json!({"project": ws.root, "add": ["native_strings_find", "native_xrefs_list"], "remove": ["rebuild-check"]})).unwrap();
        assert_eq!(added["tools"], json!(["native_function_pseudocode", "native_xrefs_list", "native_strings_find"]));
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.always_tools, ["native_function_pseudocode", "native_xrefs_list", "native_strings_find"]);
        assert!(call(json!({"project": ws.root, "add": ["native_function_psuedocode"]})).is_err(), "a misspelt engine tool is refused");
        assert!(call(json!({"project": ws.root, "add": ["nonsense"]})).is_err());
        // The person's, like the budget: a run saving the project keeps it.
        let mut run = Workspace::open(&ws.root).unwrap();
        run.manifest.always_tools.clear();
        run.save().unwrap();
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.always_tools.len(), 3);
    }

    /// An unreadable usage.json is said to be unknown, never shown as zeros.
    #[test]
    fn a_projects_unreadable_usage_is_unknown_not_zero() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Snake", "A snake game", TargetRef::None).unwrap();
        let e = Engine::new(crate::testing::session());
        let show = || e.call("project_show", json!({"project": ws.root}), CallOptions::new(Caller::Cli)).unwrap().to_json()["result"].clone();

        let none = show();
        assert_eq!((none["usage_unreadable"].clone(), none["usage"]["cost_usd"].clone()), (json!(false), json!(0.0)), "{none}");
        assert!(none.get("usage_note").is_none());

        std::fs::write(ws.records_dir().join(USAGE_FILE), b"{ not json").unwrap();
        let bad = show();
        assert_eq!(bad["usage_unreadable"], true, "{bad}");
        assert!(bad["usage"].is_null(), "no zeros stand in for it: {bad}");
        assert!(bad["usage_note"].as_str().unwrap().contains("isn't known"));
        let list = e.call("project_list", json!({"projects_dir": d.path()}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(list["result"]["projects"][0]["usage_unreadable"], true);

        std::fs::write(ws.records_dir().join(USAGE_FILE), br#"{"version":1,"cost_usd":2.5,"priced":true}"#).unwrap();
        let known = show();
        assert_eq!((known["usage_unreadable"].clone(), known["usage"]["cost_usd"].clone()), (json!(false), json!(2.5)), "{known}");
    }

    #[test]
    fn a_projects_asset_budget_is_read_and_set() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Game", "A game", TargetRef::None).unwrap();
        let e = Engine::new(crate::testing::session());
        let call = |p: Value| e.call("project_assets_budget", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        assert_eq!(call(json!({"project": ws.root})).unwrap()["budget_usd"], 5.0);
        assert_eq!(call(json!({"project": ws.root, "budget_usd": 12.5})).unwrap()["budget_usd"], 12.5);
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.asset_budget_usd, 12.5);
        assert!(call(json!({"project": ws.root, "budget_usd": -1})).is_err());
        // #1825: a model wrote the number as text; it is read as the number it is, not refused.
        assert_eq!(call(json!({"project": ws.root, "budget_usd": "7.5"})).unwrap()["budget_usd"], 7.5);
    }

    /// #504: the plan card is folded by a tool too (the app's button calls it), and says whether
    /// it folded anything.
    #[test]
    fn a_plan_is_folded_by_its_tool_and_says_whether_it_did() {
        use crate::feed::{FeedItem, PlanStep, UserItem, save, visible_plan};
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Game", "A game", TargetRef::None).unwrap();
        let steps = vec![PlanStep { text: "Lay out".into(), doing: "Laying out".into(), status: crate::feed::PlanStatus::Todo }];
        save(&ws.root, &[FeedItem::User(UserItem::Text("A game".into())), FeedItem::Plan(steps)]).unwrap();
        let e = Engine::new(crate::testing::session());
        let fold = || e.call("project_plan_fold", json!({"project": ws.root}), CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"]["folded"].clone());
        assert_eq!(fold().unwrap(), true);
        assert!(visible_plan(&crate::feed::load(&ws)).is_none());
        assert_eq!(fold().unwrap(), false, "already folded");
    }

    #[test]
    fn a_project_generates_assets_only_once_allowed() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Game", "A game", TargetRef::None).unwrap();
        let e = Engine::new(crate::testing::session());
        let call = |p: Value| e.call("project_assets_allow", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        assert_eq!(call(json!({"project": ws.root})).unwrap()["generate_assets"], false, "off until the person turns it on");
        assert_eq!(call(json!({"project": ws.root, "allow": true})).unwrap()["generate_assets"], true);
        assert!(Workspace::open(&ws.root).unwrap().manifest.generate_assets, "saved with the project");
        assert_eq!(call(json!({"project": ws.root, "allow": false})).unwrap()["generate_assets"], false);
        assert!(call(json!({"project": ws.root, "allow": "yes"})).is_err());
    }

    #[test]
    fn a_built_site_is_previewed_and_nothing_to_play_says_so() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Site", "A page", TargetRef::None).unwrap();
        let e = Engine::new(crate::testing::session());
        let granted = || CallOptions::new(Caller::Cli).with_consent(crate::Consent::Granted);
        let call = |id: &str, p: Value| e.call(id, p, granted()).map(|o| o.to_json()["result"].clone());
        assert!(call("project_preview", json!({"project": ws.root})).is_err(), "nothing built yet");
        assert!(call("project_play", json!({"project": ws.root})).is_err(), "nothing to start yet");
        std::fs::create_dir_all(ws.app_dir().join("dist")).unwrap();
        std::fs::write(ws.app_dir().join("dist").join("index.html"), b"<h1>hi</h1>").unwrap();
        let first = call("project_preview", json!({"project": ws.root})).unwrap();
        let url = first["url"].as_str().unwrap().to_string();
        assert!(url.starts_with("http://127.0.0.1:"), "{url}");
        assert_eq!(call("project_preview", json!({"project": ws.root})).unwrap()["url"], url.as_str(), "one server per project");
        let err = call("project_play", json!({"project": ws.root})).unwrap_err();
        assert!(err.remediation.unwrap_or_default().contains("project_preview"));
        // Playing runs the builder's code: refused without consent.
        assert!(e.call("project_play", json!({"project": ws.root}), CallOptions::new(Caller::Mcp)).is_err());
    }

    #[test]
    fn a_pinned_builds_folder_is_opened_from_its_project() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Snake", "A snake game", TargetRef::None).unwrap();
        let pin = ws.records_dir().join(crate::pins::PINNED).join("7");
        std::fs::create_dir_all(pin.join("app")).unwrap();
        std::fs::write(pin.join(crate::pins::PIN_FILE), r#"{"version":1,"id":7,"name":"Pinned","mode":"frozen","created_ms":0}"#).unwrap();
        assert_eq!(folder_to_open(&ws, false, Some(7)).unwrap(), pin);
        assert_eq!(folder_to_open(&ws, true, Some(7)).unwrap(), pin.join("app"));
        assert_eq!(folder_to_open(&ws, false, None).unwrap(), ws.root);
        assert_eq!(folder_to_open(&ws, true, None).unwrap(), ws.app_dir());
        assert!(folder_to_open(&ws, false, Some(8)).is_err(), "no such pin");
    }
}

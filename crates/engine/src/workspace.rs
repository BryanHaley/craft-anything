//! A workspace is one thing the person is making: a folder that holds what we learned about the
//! target and what we built from it. Every project is laid out the same way ([`Layout::Standard`]):
//!
//! ```text
//! <project>/
//!   craft.json   the manifest (request, target, status, history): the only file at the top
//!   rebuild/     the rebuilt source, versioned in the project's history (an OS's: its own git
//!                repository); the builder reads, writes and runs here
//!   bin/         what the rebuild builds, ready to run (read, write, run)
//!   scratch/     the builder's own scripts, notes and experiments, never part of the rebuild
//!     craft/     Craft Anything's records, which the builder reads but never changes:
//!                investigation.cany/, capture/, reference/, checks/, inbox/, transcript.json,
//!                feed.json, usage.json, build-activity.log…
//!   source/      the original (copied in when it's under 2 GB): read only, and only in Deep mode
//!   supporting/  material that's neither the original nor the rebuild: documentation, related code,
//!                symbols for similar programs (read only; support/ when the folder already names it so)
//!   tools/       a toolchain the rebuild needs that isn't on the PATH (read and run, never written)
//! ```
//!
//! Anything else at the top is loose: `tools::project_layout` lists it, each run says so, and the
//! builder sorts it into the folders (`build_project_sort`). An operating system's project
//! ([`Layout::Os`]) has the same folders and is built as an OS. A project from before
//! version 9 ([`Layout::App`]: app/ and its records beside craft.json) is moved when opened. A
//! project started in the person's own app folder to edit in place keeps their files where they
//! are; only its records go in scratch/craft/.

use crate::inbox::{next_counter, now_ms};
use crate::project::write_atomic;
use crate::versioned::{self, upgrade};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::fs::read_file_capped;
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

pub mod progress;

pub const MANIFEST: &str = "craft.json";

/// Folders a copy of a project leaves out: what a build makes again, which can be gigabytes.
const REBUILT: &[&str] = &["node_modules", "target", ".godot", "Library", "Temp", ".venv", "__pycache__", ".next", ".turbo"];
/// An `obj` directory is ambiguous: these neighbouring project files identify managed build output.
const MANAGED_PROJECTS: &[&str] = &["csproj", "fsproj", "vbproj"];
/// How deep a copy of a project's folders goes.
const COPY_DEPTH: usize = 64;

pub(crate) fn rebuilt(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { return false };
    if name != "obj" {
        return REBUILT.contains(&name) && p.is_dir();
    }
    if !p.is_dir() {
        return false;
    }
    // Runtime models commonly live in assets/obj. Without evidence that a folder is compiler
    // output, keep it; an unreadable or unusually large parent must not cause data to be omitted.
    p.parent().and_then(|parent| std::fs::read_dir(parent).ok()).is_some_and(|entries| {
        entries.take(4096).flatten().any(|entry| {
            entry.path().extension().and_then(|e| e.to_str()).is_some_and(|ext| MANAGED_PROJECTS.iter().any(|project| ext.eq_ignore_ascii_case(project)))
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
    })
}

/// Copy a folder's files and folders (links are skipped), leaving out what `skip` says.
fn copy_tree(from: &Path, to: &Path, skip: &dyn Fn(&Path) -> bool, depth: usize) -> Result<(), ToolError> {
    if depth > COPY_DEPTH {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("{} is nested more than {COPY_DEPTH} folders deep.", from.display())));
    }
    std::fs::create_dir_all(to).map_err(|e| ToolError::io(to.display(), e))?;
    for entry in std::fs::read_dir(from).map_err(|e| ToolError::io(from.display(), e))? {
        let entry = entry.map_err(|e| ToolError::io(from.display(), e))?;
        let (path, kind) = (entry.path(), entry.file_type().map_err(|e| ToolError::io(entry.path().display(), e))?);
        if skip(&path) || kind.is_symlink() {
            continue;
        }
        let dest = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&path, &dest, skip, depth + 1)?;
        } else if kind.is_file() {
            std::fs::copy(&path, &dest).map_err(|e| ToolError::io(path.display(), e))?;
        }
    }
    Ok(())
}

/// Ghidra was stopped for this project's builds (`tools::deep::STOPPED`), and its lock file.
pub const GHIDRA_STOPPED: &str = "ghidra-stopped";
pub const GHIDRA_STOP_LOCK: &str = "ghidra-stop.lock";

/// The current `craft.json` format version. Bumping it means appending a step to [`MANIFEST_STEPS`].
pub const MANIFEST_VERSION: u32 = 9;

/// The steps that bring an older `craft.json` forward; step `i` goes from version `i` to `i + 1`.
const MANIFEST_STEPS: &[versioned::Step<Value>] = &[
    manifest_v0_to_v1,
    manifest_v1_to_v2,
    manifest_v2_to_v3,
    manifest_v3_to_v4,
    manifest_v4_to_v5,
    manifest_v5_to_v6,
    manifest_v6_to_v7,
    manifest_v7_to_v8,
    manifest_v8_to_v9,
];
const _: () = assert!(MANIFEST_STEPS.len() == MANIFEST_VERSION as usize, "one step per craft.json version");

/// Version 0 (no `version` field) has the same shape as version 1; only the number is new.
fn manifest_v0_to_v1(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Version 2 adds where the app is (`app_in_root`) and the files a picked folder started with;
/// both default to a project made the usual way. The number is new so an older build, which would
/// look for the app in app/, opens such a project read-only instead of saving over it.
fn manifest_v1_to_v2(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Version 3 adds the person's approval choices (`approvals`), none by default. The number is new
/// so an older build, which would drop them when it saves (a refused kind would then follow Auto
/// mode again), opens such a project read-only instead.
fn manifest_v2_to_v3(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Version 4 adds the mode a saved builder session ran in (`agent_session_deep`). A version-3
/// manifest predates the field; a session it saved is the legacy case this build treats as Deep,
/// so the step fills `true` for it. A mode an early build of this change already wrote is kept.
fn manifest_v3_to_v4(doc: &mut Value) -> Result<(), String> {
    let obj = doc.as_object_mut().ok_or("the manifest isn't a JSON object")?;
    let has_session = obj.get("agent_session").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
    if has_session && !obj.contains_key("agent_session_deep") {
        obj.insert("agent_session_deep".into(), Value::Bool(true));
    }
    Ok(())
}

/// Version 5 adds how the folders are laid out (`layout`), the usual one by default. The number is
/// new so an older build, which would look for an OS project's rebuild in app/, opens it read-only.
fn manifest_v4_to_v5(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Version 6 adds the person's own check (`check`), absent until they set one.
fn manifest_v5_to_v6(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Version 7 adds the mode the current `capture/` was studied in (`capture_deep`). An older
/// manifest predates the field; a capture it left is the legacy case this build treats as Deep,
/// so the step fills `true` for it. A mode an early build of this change already wrote is kept.
/// (Upstream numbers this 5; this branch's 5 and 6 were taken by `layout` and `check` first.)
fn manifest_v6_to_v7(doc: &mut Value) -> Result<(), String> {
    let obj = doc.as_object_mut().ok_or("the manifest isn't a JSON object")?;
    if !obj.contains_key("capture_deep") {
        obj.insert("capture_deep".into(), Value::Bool(true));
    }
    Ok(())
}

/// Version 8 adds the toolchain a move to another language was confirmed with (`toolchain`), none
/// by default. The number is new so an older build, which would drop it when it saves (and a
/// Java port's checks could go back to Maven), opens such a project read-only instead.
fn manifest_v7_to_v8(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Version 9 projects keep their records in scratch/craft/ and their build in rebuild/
/// ([`Layout::Standard`]); the folders move when the project is next opened ([`Workspace::open`]).
/// The number changes so an older Craft Anything, which looks for them beside craft.json, opens a
/// moved project read only instead of starting its records again.
fn manifest_v8_to_v9(doc: &mut Value) -> Result<(), String> {
    if doc.is_object() { Ok(()) } else { Err("the manifest isn't a JSON object".into()) }
}

/// Read a `craft.json` document of any version this build understands. A newer manifest is read
/// as far as its fields are known and keeps its version, so [`Workspace::save`] refuses to write it.
pub fn read_manifest(bytes: &[u8]) -> Result<Manifest, ToolError> {
    let mut doc: Value = serde_json::from_slice(bytes).map_err(|e| ToolError::invalid(format!("it isn't valid JSON: {e}")))?;
    let found = match doc.get("version") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| ToolError::invalid(format!("its version ({v}) isn't a whole number")))?,
    };
    if found > MANIFEST_VERSION {
        return serde_json::from_value(doc).map_err(|e| {
            ToolError::unsupported(format!(
                "This project was made by a newer Craft Anything (craft.json version {found}; this one reads up to {MANIFEST_VERSION}) and can't be read: {e}"
            ))
            .with_remediation("Update Craft Anything to open it.")
        });
    }
    let reached = upgrade(&mut doc, found, 0, MANIFEST_STEPS).map_err(|e| ToolError::invalid(format!("it couldn't be brought up to date: {e}")))?;
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("version".into(), Value::from(reached));
    }
    serde_json::from_value(doc).map_err(|e| ToolError::invalid(e.to_string()))
}

/// The JSON Schema of `craft.json` as published in `docs/schemas/craft.schema.json`.
pub fn manifest_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<Manifest>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}

/// What is being rebuilt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetRef {
    Website {
        url: String,
    },
    /// An app, game, executable, archive or folder on this computer.
    Local {
        path: PathBuf,
    },
    /// Only a description.
    None,
}

impl TargetRef {
    /// A URL becomes a website; an existing path a local target; anything else nothing.
    pub fn parse(s: &str) -> TargetRef {
        let t = s.trim().trim_matches('"');
        if t.starts_with("http://") || t.starts_with("https://") {
            return TargetRef::Website { url: t.to_string() };
        }
        let p = PathBuf::from(t);
        if !t.is_empty() && p.is_absolute() && p.exists() { TargetRef::Local { path: p } } else { TargetRef::None }
    }

    pub fn label(&self) -> String {
        match self {
            TargetRef::Website { url } => url.clone(),
            TargetRef::Local { path } => path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string()),
            TargetRef::None => String::new(),
        }
    }
}

/// Where a workspace is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    New,
    Inspecting,
    Building,
    Checking,
    /// Waiting for the person (a question, an approval, or after an error).
    NeedsYou,
    Ready,
    Stopped,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::New => "New",
            Status::Inspecting => "Studying",
            Status::Building => "Building",
            Status::Checking => "Checking",
            Status::NeedsYou => "Needs you",
            Status::Ready => "Ready",
            Status::Stopped => "Paused",
        }
    }
}

/// The four stages the person sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Study,
    Build,
    Check,
    Done,
}

impl Step {
    pub const ALL: [Step; 4] = [Step::Study, Step::Build, Step::Check, Step::Done];

    pub fn label(self) -> &'static str {
        match self {
            Step::Study => "Study",
            Step::Build => "Build",
            Step::Check => "Check",
            Step::Done => "Ready",
        }
    }
}

/// One check of the build: whether it works and, when it could be compared with the original,
/// how alike it is. Decisions read `passed` and `similarity`, never `note` (which is for people).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(from = "CheckRecord")]
pub struct CheckResult {
    pub round: u32,
    /// Which check ran: [`CheckResult::BUILD`], [`CheckResult::WEB_VISUAL`], or another check's id.
    pub check: String,
    /// The build works: it built, or it was served and compared.
    pub passed: bool,
    /// 0..=100, higher is closer. `None` when the build wasn't compared.
    pub similarity: Option<f64>,
    pub note: String,
    /// Files the check made, relative to the project folder (screenshots…).
    pub artifacts: Vec<PathBuf>,
    pub at_ms: u64,
    /// This check's own bar for `similarity` (e.g. likeness to the person's pictures), instead of
    /// the run's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub good_enough: Option<f64>,
    /// Each page compared, for a website with several (`similarity` is their mean).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<PageLikeness>,
    /// What the check meant to compare but couldn't ("/about at 768 px couldn't be pictured").
    /// Missing evidence never counts as alike, so a check with any isn't good enough.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<String>,
    /// The things the build must do, each judged on its own; one that fails keeps the check from
    /// being good enough, however alike the rest looks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<Claim>,
    /// The check couldn't look, for a reason that isn't the build's (the person moved the mouse,
    /// the original closed): it says nothing about the build, so the build isn't sent to fix it,
    /// and the note says why. `passed` stays true so it doesn't count as not working.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inconclusive: bool,
    /// Numbers the check measured, each with which way is better: High accuracy keeps each one's
    /// best and holds a round worse than it (`craft_anything_ai::rebuild::gates`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scores: Vec<Score>,
    /// Where the build first parts from the original, when the check can tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergence: Option<Divergence>,
}

/// A number a check measured ("15-list-view: pixels that differ").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Score {
    pub name: String,
    pub value: f64,
    /// Lower is better (pixels that differ, a time); otherwise higher is (a likeness).
    #[serde(default)]
    pub lower_is_better: bool,
    /// How far it moves between two runs of the same build, when the check measured that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noise: Option<f64>,
}

impl Score {
    pub fn higher(name: &str, value: f64) -> Score {
        Score { name: name.to_string(), value, lower_is_better: false, noise: None }
    }

    pub fn lower(name: &str, value: f64) -> Score {
        Score { name: name.to_string(), value, lower_is_better: true, noise: None }
    }

    /// Worse than `best` by more than `noise`.
    pub fn worse_than(&self, best: f64, noise: f64) -> bool {
        if self.lower_is_better { self.value > best + noise } else { self.value < best - noise }
    }

    /// Better than `best` by more than `noise`.
    pub fn better_than(&self, best: f64, noise: f64) -> bool {
        if self.lower_is_better { self.value < best - noise } else { self.value > best + noise }
    }
}

/// Where a build first parts from the original: a line of output, a trap, a tick.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Divergence {
    /// Where, in the check's own terms ("line 12", "trap $A11E", "tick 3,402").
    pub at: String,
    /// What the original has there.
    pub expected: String,
    /// What the build has there.
    pub got: String,
}

/// One thing a build must do, checked on its own ("The start page doesn't scroll sideways at
/// 390 px").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Claim {
    pub title: String,
    pub passed: bool,
    /// Why it failed, in plain words (empty when it passed).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl Claim {
    pub fn new(title: impl Into<String>, passed: bool, detail: impl Into<String>) -> Claim {
        Claim { title: title.into(), passed, detail: if passed { String::new() } else { detail.into() } }
    }
}

/// How alike one page of a website and its rebuild are.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PageLikeness {
    /// What people see: "start page" or the page's path ("/about").
    pub name: String,
    /// Its screenshots' folder inside `capture/` and `checks/round-N/`: "" for the start page,
    /// `routes/<slug>` for another.
    pub dir: String,
    /// 0..=100, as [`CheckResult::similarity`].
    pub similarity: f64,
}

impl CheckResult {
    /// The project's own build ran (cargo, npm, or the game engine's).
    pub const BUILD: &'static str = "build";
    /// The built site was served and its screenshots compared with the original's.
    pub const WEB_VISUAL: &'static str = "web-visual";
    /// The app's own code passed the code standards' lint rulesets (`crate::lint`).
    pub const LINT: &'static str = "lint";

    pub fn new(check: &str, round: u32, passed: bool, note: impl Into<String>) -> CheckResult {
        CheckResult {
            round,
            check: check.into(),
            passed,
            similarity: None,
            note: note.into(),
            artifacts: Vec::new(),
            at_ms: crate::inbox::now_ms(),
            good_enough: None,
            pages: Vec::new(),
            unknowns: Vec::new(),
            claims: Vec::new(),
            inconclusive: false,
            scores: Vec::new(),
            divergence: None,
        }
    }

    /// A check that couldn't look for a reason that isn't the build's: "Couldn't check: <why>".
    pub fn couldnt_check(check: &str, round: u32, why: impl AsRef<str>) -> CheckResult {
        CheckResult { inconclusive: true, ..CheckResult::new(check, round, true, format!("Couldn't check: {}", why.as_ref().trim())) }
    }

    /// Passed with nothing left unknown and every claim holding, and (when compared) at least as
    /// alike as its own bar, else `good_enough`.
    pub fn good(&self, good_enough: f64) -> bool {
        self.passed
            && self.unknowns.is_empty()
            && self.claims.iter().all(|c| c.passed)
            && self.similarity.is_none_or(|s| s >= self.good_enough.unwrap_or(good_enough))
    }

    /// The claims that don't hold yet.
    pub fn failed_claims(&self) -> impl Iterator<Item = &Claim> {
        self.claims.iter().filter(|c| !c.passed)
    }
}

/// A check as stored. Projects from before `check` and `passed` existed are read the way their
/// results were judged then: compared means it worked, else the note said "Build succeeded".
#[derive(Deserialize, JsonSchema)]
struct CheckRecord {
    round: u32,
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    passed: Option<bool>,
    similarity: Option<f64>,
    note: String,
    #[serde(default)]
    artifacts: Vec<PathBuf>,
    at_ms: u64,
    #[serde(default)]
    good_enough: Option<f64>,
    #[serde(default)]
    pages: Vec<PageLikeness>,
    #[serde(default)]
    unknowns: Vec<String>,
    #[serde(default)]
    claims: Vec<Claim>,
    #[serde(default)]
    inconclusive: bool,
    #[serde(default)]
    scores: Vec<Score>,
    #[serde(default)]
    divergence: Option<Divergence>,
}

impl From<CheckRecord> for CheckResult {
    /// Turn a stored check record into the result the manifest keeps.
    fn from(r: CheckRecord) -> CheckResult {
        let compared = r.similarity.is_some();
        CheckResult {
            round: r.round,
            check: r.check.unwrap_or_else(|| (if compared { CheckResult::WEB_VISUAL } else { CheckResult::BUILD }).into()),
            passed: r.passed.unwrap_or(compared || r.note.starts_with("Build succeeded")),
            similarity: r.similarity,
            note: r.note,
            artifacts: r.artifacts,
            at_ms: r.at_ms,
            good_enough: r.good_enough,
            pages: r.pages,
            unknowns: r.unknowns,
            claims: r.claims,
            inconclusive: r.inconclusive,
            scores: r.scores,
            divergence: r.divergence,
        }
    }
}

/// A workspace's manifest (`craft.json`): what the person asked for, the target, status and history.
/// Its schema is published in `docs/schemas/craft.schema.json` (`cargo xtask schemas`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Manifest {
    /// The craft.json format version. Missing means 0: written before files had versions.
    #[serde(default)]
    pub version: u32,
    pub name: String,
    /// What the person asked for, in their words.
    pub request: String,
    pub target: TargetRef,
    /// The stack chosen for the build ("React + TypeScript (Vite)", "Rust + Bevy"…).
    #[serde(default)]
    pub stack: String,
    /// The toolchain a move to `stack` was confirmed with ("Gradle", for a Java port that wrote
    /// build.gradle.kts beside an old pom.xml), when the stack has more than one; none: not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
    #[serde(default)]
    pub status: Status,
    /// One line on what's happening or what went wrong.
    #[serde(default)]
    pub note: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    #[serde(default)]
    pub checks: Vec<CheckResult>,
    /// The coding agent's session, so a later request continues the same conversation.
    #[serde(default)]
    pub agent_session: Option<String>,
    /// The coding agent that saved `agent_session` (`claude-code`, `codex`…); none: saved before
    /// this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_by: Option<String>,
    /// The mode `agent_session` was saved in (`true`: Deep); none: saved before the mode was
    /// kept, so it is only resumed in Deep (it may have read the original there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_deep: Option<bool>,
    /// The mode the current `capture/` was studied in (`true`: Deep); none: no study by this
    /// build recorded it (a failed study, or a capture copied in), so a run studies again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_deep: Option<bool>,
    /// Kinds of agent action the person allowed for this workspace ("bash:npm", "web_fetch"…).
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    /// The agent's last plain-words summary, shown when the project is reopened.
    #[serde(default)]
    pub last_reply: String,
    /// What generated pictures and 3D models may cost before the person is asked (US dollars).
    #[serde(default = "default_asset_budget")]
    pub asset_budget_usd: f64,
    /// The person lets the builder generate pictures and 3D models (paid, so off until they turn
    /// it on; it also needs a key for an asset provider).
    #[serde(default)]
    pub generate_assets: bool,
    /// The app is the project folder itself: the person's own files, which the builder edits in
    /// place, instead of app/.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub app_in_root: bool,
    /// How the project's folders are laid out ([`Layout`]): the usual app/ when left out.
    #[serde(default, skip_serializing_if = "Layout::is_legacy")]
    pub layout: Layout,
    /// The names in the person's folder when the project started there (at most
    /// [`START_FILES_SHOWN`]), so the builder knows what to start from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start_files: Vec<String>,
    /// The AI the person chose to build this project (a backend's name); none: the default
    /// builder. The person's, like the budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder: Option<String>,
    /// What the builder's questions get in this project; none: the app's default
    /// (`Settings::questions`). The person's, like the budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub questions: Option<Questions>,
    /// What the builder's approvals get in this project, by kind of action; a kind that isn't here
    /// follows Auto mode ([`ActionKind::default_in`]). The person's, like the budget.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[schemars(schema_with = "approvals_schema")]
    pub approvals: std::collections::BTreeMap<ActionKind, Approval>,
    /// The builder finished its turn and the run's checks haven't reported on it yet, so a run
    /// that picks this up only needs to check: nothing is left to build.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_check: bool,
    /// Checks in a row, across runs, that found the build not working (it didn't build or serve).
    /// A run stops when this reaches the limit; a new request from the person starts it again.
    /// Kept in the project so "Try again" can't restart the count.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub not_working_checks: u32,
    /// The builder has read the original's code (a decompiled function) in this project, in any run.
    /// Deep mode reminds a builder that hasn't; kept here because every request starts a new run, so
    /// a run-only flag repeated the reminder after each request. An older build drops it when it
    /// saves, which costs at most one more reminder, so the format version stays.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decompiled: bool,
    /// The model that built it last (`claude-opus-5-5`, `qwen3.8-flash-next`), written by the run.
    /// When another model takes over, its first message asks it to check what the build assumes
    /// (a SCZ build carried a local model's wrong premises into Opus's turns). Missing: not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_with_model: Option<String>,
    /// What the builder opened last with `core_target_open` (path, hash, and for raw machine code
    /// its architecture and entry point), written by the run. A later run opens it again: the
    /// program the study looked at may not be the one the builder was reading (a ROM beside the
    /// System file), and its next calls were refused as outside the code. Missing: not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_target: Option<crate::target::TargetContext>,
    /// Tools this project's builder is always offered when its tools are picked for each step (a
    /// local model that takes only some): the person's, like the budget. Ids as the tools have them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_tools: Vec<String>,
    /// The person's own check ([`ProjectCheck`]): a command every check round runs, which passes
    /// when it exits 0. The person's, like the budget: a build never changes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<ProjectCheck>,
    /// Instruction matching's bar for this project ([`MatchGoal`]): recorded from Settings when
    /// its first matching build starts, so a later change there doesn't change this project's
    /// verdict. The person's, like the budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching: Option<MatchGoal>,
    /// Modules an instruction matching build leaves out, at the person's word: file names such as
    /// `D3DDrv.dll`, or patterns with `*` and `?` (`D3D*.dll`), any case. They aren't rebuilt and
    /// don't count in the share. The person's, like the goal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_exclude: Vec<String>,
    /// Small model mode for instruction matching ([`SmallModelMode`]): when set, Craft Anything
    /// picks each function, gives it to the model in a session of its own with only what that
    /// function needs, and does all the file work itself. Off (none) keeps the one builder
    /// conversation. The person's, like the goal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_small_model: Option<SmallModelMode>,
    /// Where the original was when it was copied into source/: Clean room keeps the builder away
    /// from it there too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_from: Option<PathBuf>,
}

/// Whether `name` (a module's file name, or its path in the target, whose last part is used) is one
/// of the person's exclusions: a file name or a pattern with `*` (any run) and `?` (one
/// character), compared in any case.
pub fn match_excluded(exclude: &[String], name: &str) -> bool {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name).to_lowercase();
    exclude.iter().any(|p| wildcard(&p.trim().to_lowercase().chars().collect::<Vec<_>>(), &file.chars().collect::<Vec<_>>()))
}

fn wildcard(p: &[char], s: &[char]) -> bool {
    // The last `*` seen and where in `s` it was tried, so it can take one more character.
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < s.len() {
        if i < p.len() && (p[i] == '?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(st) = star {
            i = st + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    !p.is_empty() && i == p.len()
}

/// What an instruction matching build of a project is held to: the share of the original's
/// instructions it aims for, and how many check rounds without a better share it waits before it
/// gives up.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MatchGoal {
    /// Percent, 0 to 100.
    pub goal: f64,
    /// Check rounds, at least 1.
    pub stall_rounds: u32,
}

/// Instruction matching in small model mode: Craft Anything, not the model, works through the
/// program a function at a time, each in a fresh session holding only that function's
/// disassembly, the declarations it touches and its compiler, and splices, builds and scores
/// each answer itself. For a model that loses its place in the whole program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SmallModelMode {
    /// The most answers a function's session gets before its best one is kept and the next
    /// function starts.
    pub attempts: u32,
    /// The AI backend (its name in Settings → AI) whose model answers; unset, the builder's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// How hard that model thinks (`none`, `minimal`, `low`, `medium`, `high`, `xhigh` or
    /// `max`); unset, the backend's own setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// Swarm mode: workers translate functions alongside the lead model, each on a copy of the
    /// split, and the lead then puts every answer into the build. Unset, one function at a time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm: Option<SwarmMode>,
}

impl Default for SmallModelMode {
    fn default() -> Self {
        SmallModelMode { attempts: SMALL_MODEL_ATTEMPTS, model: None, effort: None, swarm: None }
    }
}

/// Small model mode's swarm: `workers` models translate functions in parallel with the lead, each
/// on its own copy of the split; the lead then merges their answers into the build in the
/// program's order, as if it had answered each itself, and any that don't hold up there are done again in the next round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SwarmMode {
    /// Workers beside the lead (1 to [`MAX_SWARM_WORKERS`]).
    pub workers: u32,
    /// The workers' AI backend (its name in Settings → AI); unset, the lead's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// How hard the workers' model thinks; unset, the backend's own setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// More workers beside those, one for each AI backend named here (its name in Settings → AI).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
    /// The permuter's passes over a function's best C when its first session doesn't match: each
    /// a mechanical rewrite, built and kept when it matches more. Unset,
    /// [`DEFAULT_PERMUTER_PASSES`]; 0, none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permuter_passes: Option<u32>,
    /// The AI backend of each function's second session, after the permuter; unset, the lane's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_model: Option<String>,
    /// How hard the second session's model thinks; unset, the lane's level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_effort: Option<String>,
}

impl SwarmMode {
    /// A swarm of `workers` with every other choice its default.
    pub fn of(workers: u32) -> SwarmMode {
        SwarmMode { workers, model: None, effort: None, also: Vec::new(), permuter_passes: None, second_model: None, second_effort: None }
    }

    /// The permuter's passes as set, or the default.
    pub fn passes(&self) -> u32 {
        self.permuter_passes.unwrap_or(DEFAULT_PERMUTER_PASSES)
    }
}

/// The most workers a swarm may have beside its lead.
pub const MAX_SWARM_WORKERS: u32 = 8;
/// The most workers on other backends beside those.
pub const MAX_SWARM_ALSO: usize = 4;
/// The permuter's passes per function unless the person sets another number: a few minutes for
/// FDNY Firefighter's exe, where a version compiled by itself takes under a second.
pub const DEFAULT_PERMUTER_PASSES: u32 = 1000;
/// The most passes the permuter may be given per function.
pub const MAX_PERMUTER_PASSES: u32 = 100_000;

/// How many answers a function gets in small model mode unless the person says otherwise.
pub const SMALL_MODEL_ATTEMPTS: u32 = 8;
/// The most answers a function may be given in small model mode.
pub const MAX_SMALL_MODEL_ATTEMPTS: u32 = 50;

/// A check the person sets for their project: a command line, run in the project's folder each
/// check round (and when the builder checks its own work), that passes when it exits 0. Its output
/// is what the builder is shown. For what Craft Anything can't judge itself, such as a test program
/// booted in an emulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectCheck {
    /// The command line, as the system's shell runs it (cmd on Windows, sh elsewhere).
    pub command: String,
    /// The longest it may run, in minutes; it's stopped and fails after that.
    #[serde(default = "default_check_minutes")]
    pub minutes: u32,
}

/// How long a project's own check may run unless the person says otherwise.
pub const CHECK_MINUTES: u32 = 60;

fn default_check_minutes() -> u32 {
    CHECK_MINUTES
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Manifest {
    /// The person's own project: their files are the app, edited in place, with nothing to recreate.
    pub fn own_project(&self) -> bool {
        self.app_in_root && self.target == TargetRef::None
    }

    /// The manifest for a new project, at the current format version.
    fn new(name: &str, request: &str, target: TargetRef) -> Manifest {
        let now = now_ms();
        Manifest {
            version: MANIFEST_VERSION,
            name: name.trim().to_string(),
            request: request.trim().to_string(),
            target,
            stack: String::new(),
            status: Status::New,
            note: String::new(),
            created_ms: now,
            updated_ms: now,
            checks: Vec::new(),
            agent_session: None,
            agent_session_by: None,
            toolchain: None,
            agent_session_deep: None,
            capture_deep: None,
            allowed_actions: Vec::new(),
            last_reply: String::new(),
            asset_budget_usd: ASSET_BUDGET_USD,
            generate_assets: false,
            app_in_root: false,
            layout: Layout::Standard,
            start_files: Vec::new(),
            builder: None,
            questions: None,
            approvals: Default::default(),
            awaiting_check: false,
            not_working_checks: 0,
            decompiled: false,
            built_with_model: None,
            builder_target: None,
            always_tools: Vec::new(),
            check: None,
            matching: None,
            match_exclude: Vec::new(),
            match_small_model: None,
            original_from: None,
        }
    }

    /// The saved session, if `agent` (`claude-code`, `codex`…) saved it: another agent can't
    /// continue it (#469). One saved before the agent was kept counts.
    pub fn agent_session_for(&self, agent: &str) -> Option<&str> {
        self.agent_session.as_deref().filter(|_| self.agent_session_by.as_deref().is_none_or(|a| a == agent))
    }

    /// The session `agent` saved in this mode. One saved before the mode was kept counts as
    /// Deep: resuming it in Clean room could carry what it read there.
    pub fn agent_session_for_mode(&self, agent: &str, deep: bool) -> Option<&str> {
        self.agent_session_for(agent).filter(|_| self.agent_session_deep.unwrap_or(true) == deep)
    }

    /// Take the fields the person owns from `other` (what's on disk).
    fn take_person_fields(&mut self, other: &Manifest) {
        self.asset_budget_usd = other.asset_budget_usd;
        self.generate_assets = other.generate_assets;
        self.allowed_actions = other.allowed_actions.clone();
        self.builder.clone_from(&other.builder);
        self.questions = other.questions;
        self.approvals.clone_from(&other.approvals);
        self.name.clone_from(&other.name);
        self.always_tools.clone_from(&other.always_tools);
        self.check.clone_from(&other.check);
        self.matching = other.matching;
        self.match_exclude.clone_from(&other.match_exclude);
        self.match_small_model = other.match_small_model.clone();
    }
}

/// The starting budget for generated assets.
pub const ASSET_BUDGET_USD: f64 = 5.0;

fn default_asset_budget() -> f64 {
    ASSET_BUDGET_USD
}

/// One generated asset (a picture or a 3D model) and what it cost.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssetRecord {
    /// Where it was saved, relative to app/.
    pub file: String,
    /// "image" or "model".
    pub kind: String,
    /// What it was made from (the description, or the picture it was made from).
    pub prompt: String,
    pub cost_usd: f64,
    pub at_ms: u64,
}

/// The list of generated assets, in the workspace folder.
const ASSETS: &str = "assets.json";

/// What a project's builds and questions have taken and used, every run together (`usage.json`).
/// A rebuild turn and a question can add to it; everything else reads it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectUsage {
    /// The usage.json format version ([`USAGE_VERSION`]).
    pub version: u32,
    /// How long the builds have worked, in milliseconds.
    pub work_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// At least one turn didn't report tokens. The counts only include reported usage.
    pub tokens_incomplete: bool,
    /// Everything reported, in US dollars: what API keys were charged plus coding agents' own
    /// estimates at API prices.
    pub cost_usd: f64,
    /// The part of `cost_usd` charged to an API key. The rest is an estimate, which is all files
    /// from before this field held.
    pub api_billed_usd: f64,
    /// Some of it came with a price; agents that report none leave tokens only.
    pub priced: bool,
    /// The turn under way, so far (not yet in the totals above); none between turns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn: Option<TurnSoFar>,
}

/// A build turn's usage while it runs: tokens so far, and the context's size at its last request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnSoFar {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub context_tokens: u64,
    /// When it was last updated (ms since the Unix epoch).
    pub updated_ms: u64,
}

/// What a project's runs did, line by line; the run is its only writer.
pub const ACTIVITY_LOG: &str = "build-activity.log";
/// The log before it, set aside when it grew long.
pub const ACTIVITY_LOG_OLD: &str = "build-activity.old.log";

/// Where [`ProjectUsage`] is kept in the project folder.
pub const USAGE_FILE: &str = "usage.json";
/// The code standards (and their lint rulesets) Craft Anything writes into a project for its
/// builder, replaced at the start of each run: it's ours, so the builder never changes it.
pub const CODE_STANDARDS: &str = "CODE-STANDARDS.md";
pub const USAGE_VERSION: u32 = 1;
/// A build's turn and a question can record their cost at the same time. The save is
/// read-modify-write, so both go through one lock or one would overwrite the other.
static USAGE_UPDATE: Mutex<()> = Mutex::new(());
/// A real usage.json is a few hundred bytes; anything this big isn't one.
const MAX_USAGE_BYTES: u64 = 1024 * 1024;

/// What reading a project's usage.json found.
#[derive(Debug, Clone, PartialEq)]
pub enum UsageRead {
    /// There is no file: nothing has been used yet.
    None,
    Known(ProjectUsage),
    /// The file is there but couldn't be read or understood, so what was used isn't known.
    /// It is never shown as zero.
    Unreadable,
}

impl UsageRead {
    /// The usage as far as it's known: `None` when the file couldn't be read.
    pub fn known(self) -> Option<ProjectUsage> {
        match self {
            UsageRead::None => Some(ProjectUsage::default()),
            UsageRead::Known(u) => Some(u),
            UsageRead::Unreadable => None,
        }
    }

    pub fn is_unreadable(&self) -> bool {
        matches!(self, UsageRead::Unreadable)
    }
}

impl ProjectUsage {
    /// Read the saved usage of the project at `root`. Only a missing file means nothing was used;
    /// any other failure, or a file that doesn't parse, is [`UsageRead::Unreadable`].
    pub fn read(root: &Path) -> UsageRead {
        match read_file_capped(&records_in(root).join(USAGE_FILE), MAX_USAGE_BYTES) {
            Err(e) if e.code == ErrorCode::NotFound => UsageRead::None,
            Err(_) => UsageRead::Unreadable,
            Ok(bytes) => serde_json::from_slice(&bytes).map_or(UsageRead::Unreadable, UsageRead::Known),
        }
    }

    /// Change the saved usage (the run's job). A file from a newer Craft Anything, or one that
    /// can't be read, is left alone: writing over it would lose what it counted.
    pub fn update(root: &Path, f: impl FnOnce(&mut ProjectUsage)) -> Result<(), ToolError> {
        let _updating = USAGE_UPDATE.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(mut u) = ProjectUsage::read(root).known() else {
            return Err(ToolError::invalid(format!("{USAGE_FILE} couldn't be read, so it isn't changed.")));
        };
        if u.version > USAGE_VERSION {
            return Err(ToolError::unsupported(format!("{USAGE_FILE} was written by a newer Craft Anything, so it isn't changed.")));
        }
        f(&mut u);
        u.version = USAGE_VERSION;
        let json = serde_json::to_vec_pretty(&u).map_err(|e| ToolError::internal(e.to_string()))?;
        write_atomic(&records_in(root).join(USAGE_FILE), &json)
    }

    /// One agent turn's tokens and reported cost (a price that isn't a sensible number is skipped).
    /// `estimate`: the cost is the agent's own guess at API prices, not a key's charge.
    pub fn add_turn(&mut self, input: u64, output: u64, cost_usd: Option<f64>, estimate: bool) {
        self.input_tokens = self.input_tokens.saturating_add(input);
        self.output_tokens = self.output_tokens.saturating_add(output);
        if let Some(c) = cost_usd.filter(|c| c.is_finite() && *c >= 0.0) {
            self.cost_usd += c;
            if !estimate {
                self.api_billed_usd += c;
            }
            self.priced = true;
        }
    }

    /// The part of the cost that is a coding agent's estimate rather than a key's charge.
    pub fn estimated_usd(&self) -> f64 {
        (self.cost_usd - self.api_billed_usd).max(0.0)
    }

    pub fn tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    pub fn used_anything(&self) -> bool {
        self.tokens() > 0 || self.tokens_incomplete || self.priced
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Workspace {
    pub root: PathBuf,
    pub manifest: Manifest,
}

/// The absolute form of a project path, for a child that changes into the project folder. An
/// already-absolute path is kept; one that can't be made absolute is returned unchanged.
pub fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// `path` with `.` and `..` resolved lexically (no symlinks), made absolute when relative.
pub fn normalized(path: &Path) -> PathBuf {
    let path = absolute(path);
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// A folder-name slug: lower-case words joined by dashes, at most 40 characters.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "project".into() } else { out }
}

/// A short name from a request and target: the site's host, the file's stem, or the first words.
pub fn suggest_name(request: &str, target: &TargetRef) -> String {
    match target {
        TargetRef::Website { url } => {
            let host = url.split("://").nth(1).unwrap_or(url).split(['/', '?', '#', ':']).next().unwrap_or_default();
            host.trim_start_matches("www.").to_string()
        }
        TargetRef::Local { path } => path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
        TargetRef::None => request.split_whitespace().take(5).collect::<Vec<_>>().join(" "),
    }
}

impl Workspace {
    /// Create a new workspace folder under `projects_dir` (a fresh, unique folder).
    pub fn create(projects_dir: &Path, name: &str, request: &str, target: TargetRef) -> Result<Workspace, ToolError> {
        let root = Self::new_folder(projects_dir, name, &target)?;
        let from = target.clone();
        let target = lay_out(&root, target)?;
        let mut manifest = Manifest::new(name, request, target);
        manifest.original_from = copied_from(&from, &manifest.target);
        let ws = Workspace { root, manifest };
        ws.save()?;
        Ok(ws)
    }

    /// A new OS project ([`Layout::Os`]) in a new folder inside `projects_dir`, with `original`
    /// copied into its source/.
    pub fn create_os_in(projects_dir: &Path, name: &str, request: &str, original: &Path) -> Result<Workspace, ToolError> {
        let root = Self::new_folder(projects_dir, name, &TargetRef::Local { path: original.to_path_buf() })?;
        Self::create_os(&root, name, request, Some(original))
    }

    /// A new, empty folder for a project named `name` in `projects_dir`, never one that exists.
    fn new_folder(projects_dir: &Path, name: &str, target: &TargetRef) -> Result<PathBuf, ToolError> {
        std::fs::create_dir_all(projects_dir).map_err(|e| ToolError::io(projects_dir.display(), e))?;
        let mut base = slug(name);
        // A target folder that sits in the projects folder under the same name (the xv6 target
        // in D:/Projects/xv6-target) made its project `xv6-target-2`: name it for what it is.
        let target_dir = match target {
            TargetRef::Local { path } if path.is_dir() => Some(path.clone()),
            TargetRef::Local { path } => path.parent().map(Path::to_path_buf),
            _ => None,
        };
        let same = |a: &Path, b: &Path| a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(x), Ok(y)) if x == y);
        if target_dir.is_some_and(|t| same(&projects_dir.join(&base), &t)) {
            base = format!("{base}-rebuild");
        }
        let mut root = projects_dir.join(&base);
        let mut n = 2;
        // create_dir (not _all) fails if the folder exists, so two creators never share one.
        while let Err(e) = std::fs::create_dir(&root) {
            if e.kind() != std::io::ErrorKind::AlreadyExists || n > 999 {
                return Err(ToolError::io(root.display(), e));
            }
            root = projects_dir.join(format!("{base}-{n}"));
            n += 1;
        }
        Ok(root)
    }

    /// Rename the project (its name, not its folder). The name is the person's: a run saving the
    /// project meanwhile keeps it.
    pub fn rename(&mut self, name: &str) -> Result<(), ToolError> {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(ToolError::invalid("A project needs a name."));
        }
        self.set_person(|m| m.name = name)
    }

    /// A copy of the project beside it, named `name`, to try something else from where this one
    /// is: what was built, the pictures of the original and the study, not the conversation,
    /// questions or usage. An app edited in place is copied into the copy's app/. What a build
    /// makes again (dependencies, compiler output) is left out.
    pub fn duplicate(&self, name: &str) -> Result<Workspace, ToolError> {
        let parent = self.root.parent().ok_or_else(|| ToolError::invalid(format!("{} has no parent folder to copy it into.", self.root.display())))?;
        let m = &self.manifest;
        let mut copy = Workspace::create(parent, name, &m.request, m.target.clone())?;
        let in_place = m.app_in_root;
        let app = self.app_dir();
        if app.is_dir() {
            let scratch = self.scratch_dir();
            copy_tree(&app, &copy.app_dir(), &|p| rebuilt(p) || (in_place && (self.is_own_record(p) || inside(&scratch, p))), 0)?;
        }
        for dir in ["reference", "capture"] {
            let from = self.records_dir().join(dir);
            if from.is_dir() {
                copy_tree(&from, &copy.records_dir().join(dir), &rebuilt, 0)?;
            }
        }
        copy.manifest.stack.clone_from(&m.stack);
        copy.manifest.checks.clone_from(&m.checks);
        copy.manifest.last_reply.clone_from(&m.last_reply);
        // Ready stays ready; anything else can carry on (with a new conversation).
        copy.manifest.status = if m.status == Status::Ready { Status::Ready } else { Status::Stopped };
        copy.save()?;
        let (budget, generate, builder, allowed, questions, approvals) =
            (m.asset_budget_usd, m.generate_assets, m.builder.clone(), m.allowed_actions.clone(), m.questions, m.approvals.clone());
        copy.set_person(|c| {
            c.asset_budget_usd = budget;
            c.generate_assets = generate;
            c.builder = builder;
            c.allowed_actions = allowed;
            c.questions = questions;
            c.approvals = approvals;
        })?;
        Ok(copy)
    }

    /// Delete the project: everything Craft Anything made in its folder (its records, checks and
    /// what was built in app/). The person's own files stay: an app edited in place, and the
    /// files a project started from. A folder left empty is removed. This can't be undone.
    pub fn delete(self) -> Result<(), ToolError> {
        if !self.root.join(MANIFEST).is_file() {
            return Err(ToolError::invalid(format!("{} isn't a project folder.", self.root.display())));
        }
        let gone = |p: &Path| -> Result<(), ToolError> {
            let r = if p.is_dir() { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
            match r {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(ToolError::io(p.display(), e)),
                _ => Ok(()),
            }
        };
        if !self.manifest.app_in_root {
            gone(&self.app_dir())?;
        }
        if let Some(bin) = self.bin_dir() {
            gone(&bin)?;
        }
        // craft.json last: a delete that stops part-way leaves a project that can be deleted again.
        let records = self.records_dir();
        for name in OWN_NAMES.iter().filter(|n| **n != MANIFEST) {
            gone(&records.join(name))?;
        }
        gone(&self.root.join(MANIFEST))?;
        // The layout's folders it made go when nothing of the person's is left in them.
        let empty = |d: &Path| std::fs::read_dir(d).is_ok_and(|mut e| e.next().is_none());
        for d in [records.clone(), self.root.join("scratch"), self.root.join(OS_SOURCE), supporting_in(&self.root), self.root.join(OS_TOOLS), self.root.clone()]
        {
            if d != self.root.join(MANIFEST) && empty(&d) {
                let _ = std::fs::remove_dir(&d);
            }
        }
        Ok(())
    }

    /// Start a project in `folder` itself, a folder the person picked. A missing or empty folder
    /// is used as it is. One that has their files needs `existing` to say what those files are:
    /// the app, edited in place, or material to start from, with the app built in app/ beside
    /// them. A folder that's already a project, or that has something named like a file Craft
    /// Anything keeps there, is refused, so nothing of theirs is ever replaced.
    pub fn create_at(folder: &Path, name: &str, request: &str, target: TargetRef, existing: Option<ExistingFiles>) -> Result<Workspace, ToolError> {
        let mut manifest = Manifest::new(name, request, target);
        match folder_state(folder)? {
            FolderState::Empty => {
                std::fs::create_dir_all(folder).map_err(|e| ToolError::io(folder.display(), e))?;
                let from = manifest.target.clone();
                manifest.target = lay_out(folder, manifest.target)?;
                manifest.original_from = copied_from(&from, &manifest.target);
            }
            FolderState::Project => {
                return Err(ToolError::invalid(format!("{} is already a project.", folder.display()))
                    .with_remediation("Open it to keep working on it, or pick another folder for a new one."));
            }
            FolderState::HasFiles { names, .. } => {
                let Some(existing) = existing else {
                    return Err(ToolError::invalid(format!("{} already has files.", folder.display())).with_remediation(
                        "Say what they are: the app itself, to edit in place (existing: edit), or material to start from, with the app built in app/ beside them (existing: start_from).",
                    ));
                };
                let clash = clashes(folder, existing);
                if !clash.is_empty() {
                    return Err(ToolError::invalid(format!(
                        "{} already has {}, which Craft Anything would keep its own files in.",
                        folder.display(),
                        clash.join(", ")
                    ))
                    .with_remediation("Pick another folder, or move those out of it first; Craft Anything never replaces your files."));
                }
                manifest.app_in_root = existing == ExistingFiles::Edit;
                manifest.start_files = names;
                if manifest.app_in_root {
                    // The person's own app stays where it is; only the records go in scratch/craft/.
                    manifest.layout = Layout::App;
                    made_dir(&folder.join("scratch").join(RECORDS))?;
                } else {
                    // Their files are material to start from: loose at the top until the builder sorts
                    // them into the layout (`project_sort`).
                    let from = manifest.target.clone();
                    manifest.target = lay_out(folder, manifest.target)?;
                    manifest.original_from = copied_from(&from, &manifest.target);
                }
            }
        }
        let ws = Workspace { root: folder.to_path_buf(), manifest };
        ws.save()?;
        Ok(ws)
    }

    /// Start an operating system's project in `folder`, laid out as [`Layout::Os`]. The layout's
    /// folders the person already has are used as they are and the missing ones made; rebuild/
    /// becomes a git repository when it isn't one (when git is installed). `original`, when it's
    /// somewhere else and source/ is empty, is copied into source/. The project's target is
    /// source/. A folder that's already a project, or has a file Craft Anything keeps, is refused.
    pub fn create_os(folder: &Path, name: &str, request: &str, original: Option<&Path>) -> Result<Workspace, ToolError> {
        if folder.join(MANIFEST).exists() {
            return Err(ToolError::invalid(format!("{} is already a project.", folder.display())).with_remediation("Open it to keep working on it."));
        }
        let clash: Vec<&str> = OWN_NAMES.iter().copied().filter(|n| folder.join(n).exists()).collect();
        if !clash.is_empty() {
            return Err(ToolError::invalid(format!(
                "{} already has {}, which Craft Anything would keep its own files in.",
                folder.display(),
                clash.join(", ")
            ))
            .with_remediation("Pick another folder, or move those out of it first; Craft Anything never replaces your files."));
        }
        let made = |d: &Path| std::fs::create_dir_all(d).map_err(|e| ToolError::io(d.display(), e));
        for name in [OS_REBUILD, OS_BIN, "scratch", OS_SOURCE, OS_TOOLS] {
            made(&folder.join(name))?;
        }
        made(&folder.join("scratch").join(RECORDS))?;
        made(&supporting_in(folder))?;
        let source = folder.join(OS_SOURCE);
        if let Some(original) = original.filter(|o| !inside(folder, o)) {
            let empty = std::fs::read_dir(&source).map(|mut e| e.next().is_none()).unwrap_or(false);
            if empty {
                if original.is_dir() {
                    copy_tree(original, &source, &|_| false, 0)?;
                } else if let Some(file) = original.file_name() {
                    std::fs::copy(original, source.join(file)).map_err(|e| ToolError::io(original.display(), e))?;
                }
            }
        }
        let rebuild = folder.join(OS_REBUILD);
        if !rebuild.join(".git").exists() {
            // Without git the project still starts; the builder can make the repository itself.
            if let Err(e) = crate::history::init_repo(&rebuild) {
                log::warn!("rebuild/ wasn't made a git repository: {}", e.message);
            }
        }
        let mut manifest = Manifest::new(name, request, TargetRef::Local { path: source });
        manifest.layout = Layout::Os;
        let ws = Workspace { root: folder.to_path_buf(), manifest };
        ws.save()?;
        Ok(ws)
    }

    pub fn open(root: &Path) -> Result<Workspace, ToolError> {
        let path = root.join(MANIFEST);
        let bytes = std::fs::read(&path).map_err(|e| ToolError::io(path.display(), e))?;
        let manifest = read_manifest(&bytes)
            .map_err(|e| if e.code == ErrorCode::NotSupported { e } else { ToolError::invalid(format!("{} is unreadable: {}", path.display(), e.message)) })?;
        let mut ws = Workspace { root: root.to_path_buf(), manifest };
        if ws.manifest.layout.is_legacy() && !ws.is_read_only() {
            // Never fails the open: what couldn't move now is tried again next time.
            if let Err(e) = ws.move_to_layout() {
                log::warn!("{} wasn't moved to the project layout yet: {}", root.display(), e.message);
            }
        }
        Ok(ws)
    }

    /// Bring a project from before version 9 ([`Layout::App`]) to the layout every project has:
    /// its records into scratch/craft/ (all of them or, when one is in use, none), then app/ to
    /// rebuild/ and the other folders made. An app edited in place stays where it is. Opening does
    /// this ([`Workspace::open`]); it's done once.
    fn move_to_layout(&mut self) -> Result<(), ToolError> {
        let root = self.root.clone();
        let records = root.join("scratch").join(RECORDS);
        if !records.is_dir() {
            let staging = root.join("scratch").join("craft-moving");
            made_dir(&staging)?;
            let mut moved: Vec<&str> = Vec::new();
            for name in OWN_NAMES.iter().copied().filter(|n| *n != MANIFEST) {
                let from = root.join(name);
                if !from.exists() {
                    continue;
                }
                if let Err(e) = std::fs::rename(&from, staging.join(name)) {
                    // Put back what moved, so the records stay together.
                    for back in moved {
                        let _ = std::fs::rename(staging.join(back), root.join(back));
                    }
                    let _ = std::fs::remove_dir(&staging);
                    return Err(ToolError::io(from.display(), e));
                }
                moved.push(name);
            }
            std::fs::rename(&staging, &records).map_err(|e| ToolError::io(staging.display(), e))?;
        }
        if self.manifest.app_in_root {
            return Ok(());
        }
        let (app, rebuild) = (root.join("app"), root.join(OS_REBUILD));
        if app.exists() {
            if rebuild.exists() {
                return Err(ToolError::invalid(format!("{} has both app/ and rebuild/, so neither is moved.", root.display())));
            }
            std::fs::rename(&app, &rebuild).map_err(|e| ToolError::io(app.display(), e))?;
        }
        // The original keeps its path (what was learned names it); sorting it into source/ is the
        // builder's (`project_sort`).
        lay_out(&root, TargetRef::None)?;
        self.manifest.layout = Layout::Standard;
        // Not save(), which reads the project back through open().
        self.write_manifest(&self.manifest)
    }

    /// Made by a newer Craft Anything: it can be looked at but not changed (saving is refused, so
    /// fields this build doesn't know are never lost).
    pub fn is_read_only(&self) -> bool {
        self.manifest.version > MANIFEST_VERSION
    }

    /// Re-read the manifest from disk (another process may have changed it).
    pub fn reload(&mut self) -> Result<(), ToolError> {
        *self = Workspace::open(&self.root)?;
        Ok(())
    }

    /// Save the manifest. The fields the person owns (see [`Workspace::set_person`]) are kept as
    /// they are on disk, so a writer holding an older copy (a run that started before the person
    /// raised the budget) can't undo their change.
    pub fn save(&self) -> Result<(), ToolError> {
        let mut m = self.manifest.clone();
        if let Ok(disk) = Workspace::open(&self.root) {
            m.take_person_fields(&disk.manifest);
        }
        self.write_manifest(&m)
    }

    /// Change the fields the person owns (the asset budget, whether assets are generated, the
    /// actions always allowed): start from what's on disk, apply `f` and save. This is the only
    /// way they change.
    pub fn set_person(&mut self, f: impl FnOnce(&mut Manifest)) -> Result<(), ToolError> {
        if let Ok(disk) = Workspace::open(&self.root) {
            self.manifest.take_person_fields(&disk.manifest);
        }
        f(&mut self.manifest);
        self.write_manifest(&self.manifest)
    }

    fn write_manifest(&self, m: &Manifest) -> Result<(), ToolError> {
        let newer = self.manifest.version.max(self.version_on_disk());
        if newer > MANIFEST_VERSION {
            return Err(ToolError::unsupported(format!(
                "{} was made by a newer Craft Anything (craft.json version {newer}), so this one doesn't change it.",
                self.manifest.name
            ))
            .with_remediation("Update Craft Anything to keep working on this project. Nothing was written."));
        }
        let bytes = serde_json::to_vec_pretty(m).map_err(|e| ToolError::internal(e.to_string()))?;
        write_atomic(&self.root.join(MANIFEST), &bytes)
    }

    /// The version of the `craft.json` on disk now (0 when it can't be read). A newer build running
    /// at the same time may have brought the file forward since this copy was read, and a save from
    /// this copy would drop the fields it added (review of #2099).
    fn version_on_disk(&self) -> u32 {
        std::fs::read(self.root.join(MANIFEST))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|d| d.get("version")?.as_u64())
            .map_or(0, |v| u32::try_from(v).unwrap_or(u32::MAX))
    }

    /// Set the status and note, and save.
    pub fn set_status(&mut self, status: Status, note: impl Into<String>) -> Result<(), ToolError> {
        self.manifest.status = status;
        self.manifest.note = note.into();
        self.manifest.updated_ms = now_ms();
        self.save()
    }

    /// Where Craft Anything keeps its records: scratch/craft/ ([`records_in`]).
    pub fn records_dir(&self) -> PathBuf {
        records_in(&self.root)
    }
    pub fn investigation_dir(&self) -> PathBuf {
        self.records_dir().join("investigation.cany")
    }
    pub fn capture_dir(&self) -> PathBuf {
        self.records_dir().join("capture")
    }
    /// The app: app/, or the project folder itself when the person's files are edited in place,
    /// or rebuild/ for an operating system's project.
    pub fn app_dir(&self) -> PathBuf {
        match self.manifest.layout {
            Layout::Os | Layout::Standard => self.root.join(OS_REBUILD),
            Layout::App if self.manifest.app_in_root => self.root.clone(),
            Layout::App => self.root.join("app"),
        }
    }
    /// Where the app is, in words for messages: "app/", "rebuild/", or "the project folder" (#174).
    pub fn app_place(&self) -> &'static str {
        match self.manifest.layout {
            Layout::Os | Layout::Standard => "rebuild/",
            Layout::App if self.manifest.app_in_root => "the project folder",
            Layout::App => "app/",
        }
    }
    /// The folder for what the rebuild builds (bin/); none for a project not yet moved.
    pub fn bin_dir(&self) -> Option<PathBuf> {
        self.manifest.layout.is_laid_out().then(|| self.root.join(OS_BIN))
    }
    /// The folder holding the original (source/); none for a project not yet moved.
    pub fn source_dir(&self) -> Option<PathBuf> {
        self.manifest.layout.is_laid_out().then(|| self.root.join(OS_SOURCE))
    }
    /// Supporting material (documentation, related code, symbols for similar programs): supporting/,
    /// or support/ when that's what the person's folder has; none for a project not yet moved.
    pub fn supporting_dir(&self) -> Option<PathBuf> {
        self.manifest.layout.is_laid_out().then(|| supporting_in(&self.root))
    }
    /// The project's own toolchain, not on the PATH (tools/).
    pub fn tools_dir(&self) -> Option<PathBuf> {
        self.manifest.layout.is_laid_out().then(|| self.root.join(OS_TOOLS))
    }
    /// The folders the builder reads but never writes, each with what it is in words: source/,
    /// supporting/ and tools/. None for a project not yet moved.
    pub fn read_only_dirs(&self) -> Vec<(PathBuf, &'static str)> {
        [
            self.source_dir().map(|d| (d, "the original")),
            self.supporting_dir().map(|d| (d, "supporting material")),
            self.tools_dir().map(|d| (d, "the toolchain")),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
    /// The folders the builder writes in without asking: rebuild/ (the app), scratch/ and bin/.
    pub fn writable_dirs(&self) -> Vec<PathBuf> {
        [Some(self.app_dir()), Some(self.scratch_dir()), self.bin_dir()].into_iter().flatten().collect()
    }

    /// One of Craft Anything's own records in this project (the manifest, the feed, the inbox,
    /// the person's pictures…), which the builder never changes, even when the app is the
    /// project folder itself. checks/ isn't one: the builder keeps its notes there.
    pub fn is_own_record(&self, p: &Path) -> bool {
        let records = self.records_dir();
        let own = |root: &Path, records: &Path, p: &Path| {
            inside(&root.join(MANIFEST), p) || OWN_NAMES.iter().filter(|n| **n != "checks").any(|n| inside(&records.join(n), p))
        };
        // Also where a link would really take it.
        own(&self.root, &records, p)
            || matches!((real_path(&self.root), real_path(&records), real_path(p)), (Some(root), Some(r), Some(p)) if own(&root, &r, &p))
    }
    /// The builder's own helper scripts and notes, outside the app so they never ship in it (a
    /// SCZ build kept its measuring scripts and notes in app/tools and app/notes). Writes there go
    /// ahead without asking, as in app/.
    pub fn scratch_dir(&self) -> PathBuf {
        self.root.join("scratch")
    }
    /// Separate from capture/, which a website study replaces.
    pub fn reference_dir(&self) -> PathBuf {
        self.records_dir().join("reference")
    }

    /// The person's pictures of the original, in the order they were added.
    pub fn references(&self) -> Vec<PathBuf> {
        pictures_in(&self.reference_dir())
    }

    /// Copy pictures of the original into reference/ as picture-N.ext. Returns how many were
    /// added; files that aren't PNG, JPEG, WebP or GIF are skipped, and a picture over 20 MB
    /// refuses the whole call before anything is copied.
    pub fn add_references(&self, files: &[PathBuf]) -> Result<usize, ToolError> {
        copy_pictures(&self.reference_dir(), files).map(|v| v.len())
    }

    /// Every generated asset so far, oldest first.
    pub fn assets(&self) -> Vec<AssetRecord> {
        std::fs::read(self.records_dir().join(ASSETS)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// What the builds have taken and used so far, or that it can't be known.
    pub fn usage(&self) -> UsageRead {
        ProjectUsage::read(&self.root)
    }

    /// What generated assets have cost so far.
    pub fn assets_spent(&self) -> f64 {
        // A fold from 0.0: an empty `sum()` of floats is -0.0, which prints as "$-0.00".
        self.assets().iter().fold(0.0, |spent, a| spent + a.cost_usd)
    }

    /// Add a generated asset to the list.
    pub fn record_asset(&self, rec: AssetRecord) -> Result<(), ToolError> {
        let mut all = self.assets();
        all.push(rec);
        let json = serde_json::to_vec_pretty(&all).map_err(|e| ToolError::internal(e.to_string()))?;
        write_atomic(&self.records_dir().join(ASSETS), &json)
    }

    /// Pictures attached to messages (what the person wants changed), kept apart from the
    /// pictures of the original.
    pub fn attachments_dir(&self) -> PathBuf {
        self.records_dir().join("attachments")
    }

    /// Copy a message's files into attachments/: pictures as picture-N.ext (up to 20 MB), any
    /// other file under its own name (up to [`MAX_ATTACHMENT_BYTES`]), so the builder can read or
    /// examine it with its tools. Every file is checked before any is copied; a folder or a file
    /// that's gone is refused. Returns where each one went, in order.
    pub fn add_attachments(&self, files: &[PathBuf]) -> Result<Vec<PathBuf>, ToolError> {
        if let Some(e) = files.iter().find_map(|f| attachment_refusal(f)) {
            return Err(e);
        }
        let dir = self.attachments_dir();
        std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
        let mut added = Vec::new();
        for f in files {
            let to = if is_picture(f) {
                let next = pictures_in(&dir).iter().map(|p| picture_number(p)).max().unwrap_or(0) + 1;
                let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("png").to_ascii_lowercase();
                dir.join(format!("picture-{next}.{ext}"))
            } else {
                free_name(&dir, f)
            };
            std::fs::copy(f, &to).map_err(|e| ToolError::io(to.display(), e))?;
            added.push(to);
        }
        Ok(added)
    }
    pub fn checks_dir(&self) -> PathBuf {
        self.records_dir().join("checks")
    }
    /// The builder's sheet of how the rebuild plays (`crate::mechanics`).
    pub fn mechanics_path(&self) -> PathBuf {
        self.app_dir().join(crate::mechanics::MECHANICS)
    }
    pub fn inbox_dir(&self) -> PathBuf {
        self.records_dir().join("inbox")
    }
    /// A coding agent's session saved for this project in `deep` mode. A session saved before the
    /// mode was kept counts as Deep, since it may have read inside the original.
    pub fn builder_session_in(&self, deep: bool) -> bool {
        self.manifest.agent_session.as_ref().is_some_and(|_| self.manifest.agent_session_deep.unwrap_or(true) == deep)
    }

    /// The API builder's conversation, kept so a follow-up continues it (`ai::context`).
    pub fn transcript_path(&self) -> PathBuf {
        self.records_dir().join("transcript.json")
    }

    /// A copy of the coding agent's own session (Claude Code's), kept after every turn so the
    /// conversation travels with the project folder to another computer.
    pub fn agent_session_path(&self) -> PathBuf {
        self.records_dir().join(AGENT_SESSION_FILE)
    }

    /// Every workspace under `projects_dir`, most recently updated first. Folders without a
    /// readable manifest are skipped.
    pub fn list(projects_dir: &Path) -> Vec<Workspace> {
        Workspace::list_in(&[projects_dir.to_path_buf()])
    }

    /// Every workspace in `locations`, most recently updated first, each once. A location is a
    /// folder of projects or a project itself (one started in a folder the person picked).
    pub fn list_in(locations: &[PathBuf]) -> Vec<Workspace> {
        let mut roots: Vec<PathBuf> = Vec::new();
        for loc in locations {
            if loc.join(MANIFEST).is_file() {
                roots.push(loc.clone());
            } else if let Ok(rd) = std::fs::read_dir(loc) {
                roots.extend(rd.flatten().map(|e| e.path()).filter(|p| p.join(MANIFEST).is_file()));
            }
        }
        // The same project reached twice (a project listed, and its parent folder listed too).
        let mut seen = std::collections::HashSet::new();
        roots.retain(|r| seen.insert(std::fs::canonicalize(r).unwrap_or_else(|_| r.clone())));
        let mut v: Vec<Workspace> = roots.iter().filter_map(|r| Workspace::open(r).ok()).collect();
        v.sort_by_key(|w| std::cmp::Reverse(w.manifest.updated_ms));
        v
    }
}

/// The coding agent's session, copied into the project ([`Workspace::agent_session_path`]).
pub const AGENT_SESSION_FILE: &str = "agent-session.jsonl";

/// The names Craft Anything keeps in a project folder beside app/. A folder the person picks
/// mustn't already have any of them.
/// High accuracy's record of each check's best scores, noise and proofs (`rebuild::gates`).
pub const GATES_FILE: &str = "gates.json";

pub const OWN_NAMES: &[&str] = &[
    MANIFEST,
    GHIDRA_STOPPED,
    GHIDRA_STOP_LOCK,
    crate::feed::FEED_FILE,
    crate::questions::QUESTIONS_FILE,
    USAGE_FILE,
    GATES_FILE,
    CODE_STANDARDS,
    ACTIVITY_LOG,
    ACTIVITY_LOG_OLD,
    ASSETS,
    "transcript.json",
    "extract-transcript.json",
    "transcript-archive.jsonl",
    "extract-transcript-archive.jsonl",
    AGENT_SESSION_FILE,
    "inbox",
    "checks",
    "capture",
    "reference",
    "attachments",
    "investigation.cany",
    crate::pins::PINNED,
];

/// `p` is `dir` or inside it (case-insensitive on Windows, where paths are).
pub fn inside(dir: &Path, p: &Path) -> bool {
    if cfg!(windows) {
        let (d, p) = (dir.to_string_lossy().to_lowercase().replace('\\', "/"), p.to_string_lossy().to_lowercase().replace('\\', "/"));
        p == d || p.starts_with(&format!("{}/", d.trim_end_matches('/')))
    } else {
        p.starts_with(dir)
    }
}

/// Where `p` really is: its deepest part that exists, with every link in it followed, then the
/// rest as written (parts that don't exist yet can't be links). `None` when an existing part
/// can't be followed, such as a link to nothing, since writing there would follow it.
pub fn real_path(p: &Path) -> Option<PathBuf> {
    let mut existing = p;
    let mut missing = Vec::new();
    while existing.symlink_metadata().is_err() {
        missing.push(existing.file_name()?);
        existing = existing.parent()?;
    }
    let mut real = std::fs::canonicalize(existing).ok()?;
    real.extend(missing.iter().rev());
    Some(real)
}

/// [`inside`], after following links: `p` is inside `dir` where the file system really puts
/// them both, so a link inside `dir` can't lead out of it. Only the real paths are compared: `p`
/// may already be partly resolved (`..` after a link) while `dir` is as written, and a `dir`
/// that sits behind a link (macOS's `/var` → `/private/var`) is still the same folder.
pub fn really_inside(dir: &Path, p: &Path) -> bool {
    matches!((real_path(dir), real_path(p)), (Some(d), Some(p)) if inside(&d, &p))
}

/// The other side of [`really_inside`], for places that must be kept out of: `p` may land in
/// `dir` as written, once links are followed (also links in `dir`'s own path, such as macOS's
/// `/etc` → `/private/etc`), or because a link in `p` can't be followed to tell.
pub fn may_reach(dir: &Path, p: &Path) -> bool {
    inside(dir, p)
        || match real_path(p) {
            Some(real) => inside(dir, &real) || real_path(dir).is_some_and(|d| inside(&d, &real)),
            None => true,
        }
}

/// How many of a picked folder's names are kept for the builder.
pub const START_FILES_SHOWN: usize = 40;

/// What a folder picked for a new project already holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum FolderState {
    /// Missing or empty: the project starts there as usual.
    Empty,
    /// Already a Craft Anything project.
    Project,
    /// The person's files: the first names (sorted, at most [`START_FILES_SHOWN`]) and how many.
    HasFiles { names: Vec<String>, count: usize },
}

/// What the builder's questions (`core_person_ask`) get.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Questions {
    /// Shown to the person as a card; the builder waits for the answer.
    Ask,
    /// Answered at once with "decide yourself and say what you chose".
    Decide,
}

/// A kind of builder action that asks for approval, which a project can decide about ahead of time
/// (`Manifest::approvals`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Reading websites and searching the web.
    Web,
    /// Commands outside the usual build commands.
    Commands,
    /// Changing files outside the project.
    OutsideFiles,
    /// Pushing to a git server or publishing anywhere (`git push`, `npm publish`, `gh pr create`…).
    Publish,
    /// Deleting anything outside the project or the temp folder.
    DeleteOutside,
    /// Changing the system, its settings or users, system files, or Craft Anything's own records.
    System,
    /// Tools with no rule of their own.
    OtherTools,
}

/// What an action of one [`ActionKind`] gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    /// Done without asking.
    Allow,
    /// A card for the person, and the builder waits for the answer.
    Ask,
    /// Not done, without asking: the builder is told to find another way.
    Refuse,
}

/// `Manifest::approvals` in the published schema: only the kinds' names as keys, which a map's
/// own schema leaves open.
fn approvals_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let names: Vec<&str> = ACTION_KINDS.iter().map(|r| r.name).collect();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": { "enum": names },
        "additionalProperties": generator.subschema_for::<Approval>(),
    })
}

/// One row of [`ACTION_KINDS`].
#[derive(Debug, Clone, Copy)]
pub struct KindRow {
    pub kind: ActionKind,
    /// Its name in tools and slash commands.
    pub name: &'static str,
    /// What it covers, as the builder is told when it's refused ("pushing or publishing anything").
    pub what: &'static str,
    /// What it gets when the project hasn't chosen, with Auto mode on and off.
    pub auto: Approval,
    pub manual: Approval,
}

/// Every kind. Auto mode lets through what can be undone and refuses the rest; without it,
/// everything but reading the web asks.
pub const ACTION_KINDS: &[KindRow] = &[
    KindRow { kind: ActionKind::Web, name: "web", what: "reading the web", auto: Approval::Allow, manual: Approval::Allow },
    KindRow { kind: ActionKind::Commands, name: "commands", what: "commands outside the usual build commands", auto: Approval::Allow, manual: Approval::Ask },
    KindRow { kind: ActionKind::OutsideFiles, name: "outside_files", what: "changing files outside the project", auto: Approval::Allow, manual: Approval::Ask },
    KindRow { kind: ActionKind::Publish, name: "publish", what: "pushing or publishing anything", auto: Approval::Refuse, manual: Approval::Ask },
    KindRow {
        kind: ActionKind::DeleteOutside,
        name: "delete_outside",
        what: "deleting anything outside the project or the temp folder",
        auto: Approval::Refuse,
        manual: Approval::Ask,
    },
    KindRow {
        kind: ActionKind::System,
        name: "system",
        what: "changing the system, its settings or users, system files, or Craft Anything's own records, or stopping programs by name (that stops every one of that name on the computer, the person's too: stop the ones you started by their process id, or a VM with `qvm vm stop`)",
        auto: Approval::Refuse,
        manual: Approval::Ask,
    },
    KindRow {
        kind: ActionKind::OtherTools,
        name: "other_tools",
        what: "tools with no approval rule of their own",
        auto: Approval::Refuse,
        manual: Approval::Ask,
    },
];

impl ActionKind {
    fn row(self) -> Option<&'static KindRow> {
        ACTION_KINDS.iter().find(|r| r.kind == self)
    }

    /// Its name in tools and slash commands (`publish`).
    pub fn name(self) -> &'static str {
        self.row().map_or("", |r| r.name)
    }

    /// What it covers, in words for the builder.
    pub fn what(self) -> &'static str {
        self.row().map_or("", |r| r.what)
    }

    /// The kind named `name`, in any case.
    pub fn named(name: &str) -> Option<ActionKind> {
        ACTION_KINDS.iter().find(|r| r.name.eq_ignore_ascii_case(name)).map(|r| r.kind)
    }

    /// What it gets when the project hasn't chosen.
    pub fn default_in(self, auto_mode: bool) -> Approval {
        self.row().map_or(Approval::Ask, |r| if auto_mode { r.auto } else { r.manual })
    }
}

impl Approval {
    /// How much it holds back: allow, then ask, then refuse.
    pub fn strictness(self) -> u8 {
        match self {
            Approval::Allow => 0,
            Approval::Ask => 1,
            Approval::Refuse => 2,
        }
    }
}

impl Manifest {
    /// What an action of `kind` gets in this project.
    pub fn approval(&self, kind: ActionKind, auto_mode: bool) -> Approval {
        self.approvals.get(&kind).copied().unwrap_or_else(|| kind.default_in(auto_mode))
    }
}

/// How a project's folders are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// Before version 9: the build in app/ (or the project folder itself, `app_in_root`) and the
    /// records beside craft.json. Moved to [`Layout::Standard`] when opened.
    #[default]
    App,
    /// Every project's: rebuild/, bin/, scratch/ (with Craft Anything's records in scratch/craft/),
    /// source/, supporting/ and tools/, and craft.json, nothing else, at the top.
    Standard,
    /// An operating system's: rebuild/, bin/, scratch/, source/, supporting/ and tools/ (see the
    /// module's notes for what each holds and what the builder may do in it).
    Os,
}

impl Layout {
    /// Not an operating system's project.
    pub fn is_app(&self) -> bool {
        *self != Layout::Os
    }
    /// Left out of craft.json when it's the old default, which a missing field reads as.
    pub fn is_legacy(&self) -> bool {
        *self == Layout::App
    }
    /// Laid out in rebuild/, bin/, scratch/, source/, supporting/ and tools/.
    pub fn is_laid_out(&self) -> bool {
        *self != Layout::App
    }
}

/// Where Craft Anything keeps its own records in a project: scratch/craft/.
pub const RECORDS: &str = "craft";

/// The folder holding the records of the project at `root`: scratch/craft/, or, for a project not
/// yet moved to [`Layout::Standard`] (and the bare folders tests make), `root` itself.
/// The project whose records folder is `records` ([`records_in`]): two folders up from
/// scratch/craft/, or `records` itself for a project not yet moved.
pub fn project_of_records(records: &Path) -> PathBuf {
    let up = records.parent().and_then(Path::parent);
    match up {
        Some(root) if records.file_name().is_some_and(|n| n == RECORDS) && records.parent().and_then(Path::file_name).is_some_and(|n| n == "scratch") => {
            root.to_path_buf()
        }
        _ => records.to_path_buf(),
    }
}

pub fn records_in(root: &Path) -> PathBuf {
    let dir = root.join("scratch").join(RECORDS);
    if dir.is_dir() { dir } else { root.to_path_buf() }
}

/// An OS project's folders, by name.
pub const OS_REBUILD: &str = "rebuild";
pub const OS_BIN: &str = "bin";
pub const OS_SOURCE: &str = "source";
pub const OS_SUPPORTING: &str = "supporting";
/// The name a person's folder may already use for supporting material.
pub const OS_SUPPORT: &str = "support";
pub const OS_TOOLS: &str = "tools";

/// The largest original copied into a new project's source/ (2 GB); a bigger one is studied where
/// it is, and the project says so ([`Workspace::layout_problems`]).
pub const MAX_SOURCE_COPY: u64 = 2 << 30;

fn made_dir(d: &Path) -> Result<(), ToolError> {
    std::fs::create_dir_all(d).map_err(|e| ToolError::io(d.display(), e))
}

/// Make [`Layout::Standard`]'s folders in `root` (the ones it has are kept) and copy a local
/// original into source/ when it fits ([`MAX_SOURCE_COPY`]) and isn't
/// already inside the project. Returns the target: the copy in source/, or `target` as it was.
fn lay_out(root: &Path, target: TargetRef) -> Result<TargetRef, ToolError> {
    for name in [OS_REBUILD, OS_BIN, "scratch", OS_SOURCE, OS_TOOLS] {
        made_dir(&root.join(name))?;
    }
    made_dir(&supporting_in(root))?;
    made_dir(&root.join("scratch").join(RECORDS))?;
    // rebuild/ is kept in the project's own history (snapshots before each build command, which
    // bring back a file a command broke: `crate::history`), so it isn't a repository of its own,
    // which that history couldn't see inside. An operating system's is ([`Workspace::create_os`]).
    let TargetRef::Local { path: original } = &target else { return Ok(target) };
    let source = root.join(OS_SOURCE);
    if inside(root, original) || !original.exists() {
        return Ok(target);
    }
    // A program is copied with its folder, its distribution (a game's data, an app's resources
    // beside its .exe), unless that folder is one of the person's own (Downloads, Desktop…): then
    // the file alone, or one that holds the project, which its copy would hold too.
    let folder = if original.is_dir() { Some(original.as_path()) } else { original.parent().filter(|f| !personal_folder(f) && !inside(f, root)) };
    let copied = folder.unwrap_or(original);
    if inside(copied, root) || size_over(copied, MAX_SOURCE_COPY) {
        return Ok(target);
    }
    let Some(name) = copied.file_name() else { return Ok(target) };
    let to = source.join(name);
    if !to.exists() {
        if copied.is_dir() {
            copy_tree(copied, &to, &|_| false, 0)?;
        } else {
            std::fs::copy(copied, &to).map_err(|e| ToolError::io(copied.display(), e))?;
        }
    }
    let path = match original.strip_prefix(copied) {
        Ok(rest) if !rest.as_os_str().is_empty() => to.join(rest),
        _ => to,
    };
    Ok(TargetRef::Local { path })
}

/// A folder of the person's own that holds much besides a program: their home folder, a drive's
/// top, or Downloads, Desktop or Documents in it.
fn personal_folder(f: &Path) -> bool {
    if f.parent().is_none() {
        return true;
    }
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from);
    home.is_some_and(|h| {
        let same = |a: &Path, b: &Path| a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy());
        same(f, &h) || ["Downloads", "Desktop", "Documents"].iter().any(|d| same(f, &h.join(d)))
    })
}

/// The original's own path, when [`lay_out`] copied it into source/ (`before` was it, `after` is
/// the copy).
fn copied_from(before: &TargetRef, after: &TargetRef) -> Option<PathBuf> {
    match (before, after) {
        (TargetRef::Local { path: a }, TargetRef::Local { path: b }) if a != b => Some(a.clone()),
        _ => None,
    }
}

/// Whether the file or folder at `p` holds more than `cap` bytes (stops counting once it does).
fn size_over(p: &Path, cap: u64) -> bool {
    fn walk(p: &Path, total: &mut u64, cap: u64, depth: usize) -> bool {
        let Ok(meta) = std::fs::symlink_metadata(p) else { return false };
        if meta.is_file() {
            *total += meta.len();
            return *total > cap;
        }
        if !meta.is_dir() || depth > COPY_DEPTH {
            return false;
        }
        std::fs::read_dir(p).into_iter().flatten().flatten().any(|e| walk(&e.path(), total, cap, depth + 1))
    }
    walk(p, &mut 0, cap, 0)
}

/// The supporting-material folder in `folder`: support/ when that's what it has (and no
/// supporting/), else supporting/.
fn supporting_in(folder: &Path) -> PathBuf {
    if folder.join(OS_SUPPORT).is_dir() && !folder.join(OS_SUPPORTING).exists() { folder.join(OS_SUPPORT) } else { folder.join(OS_SUPPORTING) }
}

/// Whether `folder` is already laid out as an operating system's project: a source/ folder and at
/// least one of the layout's others.
pub fn is_os_layout(folder: &Path) -> bool {
    folder.join(OS_SOURCE).is_dir() && [OS_REBUILD, OS_BIN, "scratch", OS_SUPPORTING, OS_SUPPORT, OS_TOOLS].iter().any(|n| folder.join(n).is_dir())
}

/// The programs in a project folder picked for an instruction-matching rebuild, likeliest first:
/// those in its source/ (the original), else those loose at its top, which the builder sorts
/// into source/. A program is a Windows, ELF or Mach-O executable or library, told by its first
/// bytes; .exe files come before libraries, then larger before smaller. The walk is bounded
/// (depth and entries), so a huge folder can't stall the caller.
pub fn programs_in(folder: &Path) -> Vec<PathBuf> {
    fn is_program(p: &Path) -> bool {
        let mut magic = [0u8; 4];
        let read = std::fs::File::open(p).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic));
        read.is_ok()
            && (magic.starts_with(b"MZ")
                || magic == *b"\x7fELF"
                || matches!(u32::from_le_bytes(magic), 0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xbeba_feca))
    }
    fn walk(dir: &Path, depth: usize, budget: &mut usize, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_file() && is_program(&p) => out.push(p),
                Ok(t) if t.is_dir() && depth > 0 => walk(&p, depth - 1, budget, out),
                _ => {}
            }
        }
    }
    let mut found = Vec::new();
    walk(&folder.join(OS_SOURCE), 4, &mut 5000, &mut found);
    if found.is_empty() {
        walk(folder, 0, &mut 5000, &mut found);
    }
    let exe = |p: &PathBuf| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"));
    let size = |p: &PathBuf| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    found.sort_by_key(|p| (!exe(p), std::cmp::Reverse(size(p))));
    found
}

/// What the files already in a picked folder are to a new project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExistingFiles {
    /// The app itself: the builder edits them in place.
    Edit,
    /// Material to start from: the builder reads them and builds the app in app/ beside them.
    StartFrom,
}

/// What's already in `folder` under a name Craft Anything would keep its own files in (app/ too
/// when the app goes beside the person's files). A project can start there only when it's empty.
pub fn clashes(folder: &Path, _existing: ExistingFiles) -> Vec<&'static str> {
    [MANIFEST, "scratch/craft"].into_iter().filter(|n| folder.join(n).exists()).collect()
}

/// What `folder` holds, for starting a project there.
pub fn folder_state(folder: &Path) -> Result<FolderState, ToolError> {
    if folder.join(MANIFEST).is_file() {
        return Ok(FolderState::Project);
    }
    let rd = match std::fs::read_dir(folder) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FolderState::Empty),
        Err(e) => return Err(ToolError::io(folder.display(), e)),
    };
    let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    if names.is_empty() {
        return Ok(FolderState::Empty);
    }
    names.sort();
    let count = names.len();
    names.truncate(START_FILES_SHOWN);
    Ok(FolderState::HasFiles { names, count })
}

/// Picture types the builder agent can open and look at.
pub fn is_picture(p: &Path) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| ["png", "jpg", "jpeg", "webp", "gif"].contains(&e.to_ascii_lowercase().as_str()))
}

/// The pictures in `dir`, in the order they were added.
fn pictures_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file() && is_picture(p)).collect();
    v.sort_by_key(|p| picture_number(p));
    v
}

/// Copy pictures into `dir` as picture-N.ext, numbering on from what's there. Files that aren't
/// PNG, JPEG, WebP or GIF are skipped; a picture over 20 MB is refused before anything is copied.
fn copy_pictures(dir: &Path, files: &[PathBuf]) -> Result<Vec<PathBuf>, ToolError> {
    // Check the whole list first: a mixed add must not leave the valid pictures half-copied when
    // one is too large.
    for f in files {
        if picture_too_large(f) {
            let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| f.display().to_string());
            return Err(ToolError::new(ErrorCode::OverLimit, format!("{name} can't be attached: a message takes pictures up to 20 MB."))
                .with_remediation("Attach a smaller picture, or save it as a JPEG."));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let mut next = pictures_in(dir).iter().map(|p| picture_number(p)).max().unwrap_or(0);
    let mut added = Vec::new();
    for f in files {
        if !attachable_picture(f) {
            continue;
        }
        next += 1;
        let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("png").to_ascii_lowercase();
        let to = dir.join(format!("picture-{next}.{ext}"));
        std::fs::copy(f, &to).map_err(|e| ToolError::io(to.display(), e))?;
        added.push(to);
    }
    Ok(added)
}

/// N in `picture-N.ext` (0 for anything else), for ordering and numbering.
fn picture_number(p: &Path) -> u32 {
    p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.strip_prefix("picture-")).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// The most pixels a pasted picture may have (a 16K screen): more is refused before encoding.
const MAX_PASTED_PIXELS: u64 = 15360 * 8640;

/// The largest picture a message sends ([`copy_pictures`] refuses bigger files).
const MAX_PICTURE_BYTES: u64 = 20 * 1024 * 1024;

/// Whether the file starts the way a PNG, JPEG, GIF or WebP picture does, whatever its name says.
/// Reads its first bytes, so not while drawing.
pub fn picture_content(p: &Path) -> bool {
    use std::io::Read as _;
    let mut head = Vec::with_capacity(12);
    if std::fs::File::open(p).and_then(|f| f.take(12).read_to_end(&mut head)).is_err() {
        return false;
    }
    head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(&[0xFF, 0xD8, 0xFF])
        || head.starts_with(b"GIF87a")
        || head.starts_with(b"GIF89a")
        || (head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP".as_slice()))
}

/// The largest file other than a picture a message takes: room for a game's archive or a
/// program, not for a whole disk image copied into the project by accident.
pub const MAX_ATTACHMENT_BYTES: u64 = 1 << 30;

/// Why a message can't take `p` (a folder, a file that isn't there, a picture over 20 MB or
/// another file over 1 GB), or `None` when it can. Reads its metadata, so not while drawing.
pub fn attachment_refusal(p: &Path) -> Option<ToolError> {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string());
    Some(match unattachable(p)? {
        Unattachable::Unreadable => {
            ToolError::invalid(format!("{name} can't be attached: it can't be read.")).with_remediation("Check the file is still there.")
        }
        Unattachable::Folder => ToolError::invalid(format!("{name} can't be attached: it's a folder.")).with_remediation("Attach the files in it."),
        Unattachable::PictureTooLarge => ToolError::new(ErrorCode::OverLimit, format!("{name} can't be attached: a message takes pictures up to 20 MB."))
            .with_remediation("Attach a smaller picture, or save it as a JPEG."),
        Unattachable::TooLarge => ToolError::new(ErrorCode::OverLimit, format!("{name} can't be attached: a message takes files up to 1 GB."))
            .with_remediation("Tell the builder where the file is instead."),
    })
}

/// Why a message can't take a file ([`unattachable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unattachable {
    /// It isn't there, or its details can't be read.
    Unreadable,
    Folder,
    /// A picture over 20 MB.
    PictureTooLarge,
    /// Another file over [`MAX_ATTACHMENT_BYTES`].
    TooLarge,
}

/// Why a message can't take `p`, or `None` when it can. Reads its metadata, so not while drawing.
pub fn unattachable(p: &Path) -> Option<Unattachable> {
    unattachable_within(p, MAX_ATTACHMENT_BYTES)
}

/// [`unattachable`] with `max` for files other than pictures (tests use a small one).
fn unattachable_within(p: &Path, max: u64) -> Option<Unattachable> {
    let Ok(meta) = p.metadata() else { return Some(Unattachable::Unreadable) };
    if meta.is_dir() {
        Some(Unattachable::Folder)
    } else if is_picture(p) && meta.len() > MAX_PICTURE_BYTES {
        Some(Unattachable::PictureTooLarge)
    } else if meta.len() > max {
        Some(Unattachable::TooLarge)
    } else {
        None
    }
}

/// `dir/<f's name>`, or `<stem>-2.<ext>` and so on when that's taken.
fn free_name(dir: &Path, f: &Path) -> PathBuf {
    let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| "file".into());
    let first = dir.join(&name);
    if !first.exists() {
        return first;
    }
    let path = Path::new(&name);
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| name.clone());
    let ext = path.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    (2u32..10_000).map(|n| dir.join(format!("{stem}-{n}{ext}"))).find(|p| !p.exists()).unwrap_or(first)
}

/// Whether `p` is a picture larger than a message can take. Reads its size, so not while drawing.
pub fn picture_too_large(p: &Path) -> bool {
    is_picture(p) && p.metadata().is_ok_and(|m| m.is_file() && m.len() > MAX_PICTURE_BYTES)
}

/// A picture file a message can take: a picture ([`is_picture`]) of at most 20 MB. Reads its
/// size, so not while drawing.
pub fn attachable_picture(p: &Path) -> bool {
    is_picture(p) && p.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_PICTURE_BYTES)
}

/// Where pictures pasted from the clipboard wait until their message is sent: this person's own
/// cache folder (never a temp folder other users can read).
pub fn pasted_dir() -> PathBuf {
    dirs::cache_dir().or_else(|| dirs::home_dir().map(|h| h.join(".cache"))).unwrap_or_else(std::env::temp_dir).join("Craft Anything").join("pasted")
}

/// Save a picture pasted from the clipboard (8-bit RGBA, `width`×`height`) as `pasted-<time>-<n>.png`
/// in `dir`, readable only by this person, where it waits until its message is sent (which
/// copies it into the project). Pastes from earlier days are cleared out first, except those in
/// `keep` (still attached to a draft or a message).
pub fn save_pasted_picture(dir: &Path, width: u32, height: u32, rgba: Vec<u8>, keep: &[PathBuf]) -> Result<PathBuf, ToolError> {
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if pixels == 0 || pixels > MAX_PASTED_PIXELS {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("the pasted picture is {width}×{height}; at most a 16K screen fits")));
    }
    if pixels.checked_mul(4) != Some(rgba.len() as u64) {
        return Err(ToolError::invalid("the pasted picture's pixels don't match its size"));
    }
    // Encoded against the limit, so a picture that won't fit never takes a second copy's memory.
    let image = crate::tools::web_common::Image { width, height, rgba };
    let max = usize::try_from(MAX_PICTURE_BYTES).unwrap_or(usize::MAX);
    let Some(png) = crate::tools::web_common::encode_png_within(&image, max)? else {
        return Err(ToolError::new(ErrorCode::OverLimit, "the pasted picture is over 20 MB as a PNG; a message takes pictures up to 20 MB")
            .with_remediation("Paste a smaller part of the screen, or save it as a JPEG and attach the file."));
    };
    std::fs::create_dir_all(dir).map_err(|e| ToolError::io(dir.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    forget_old_pastes(dir, keep);
    // The counter makes the name unique within this process, so a paste never reuses a name that
    // forget_old_pastes just freed in the same millisecond; create_new still guards two app copies.
    let ms = now_ms();
    let c = next_counter();
    let mut n = 1u32;
    let path = loop {
        let path = if n == 1 { dir.join(format!("pasted-{ms}-{c}.png")) } else { dir.join(format!("pasted-{ms}-{c}-{n}.png")) };
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => break path,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => n = n.saturating_add(1),
            Err(e) => return Err(ToolError::io(path.display(), e)),
        }
    };
    craft_anything_platform::fs::write_atomic_private(&path, &png)?;
    Ok(path)
}

/// Remove pastes over a day old from `dir` (only ours: `pasted-….png`), except those in `keep`.
fn forget_old_pastes(dir: &Path, keep: &[PathBuf]) {
    let day = std::time::Duration::from_secs(24 * 60 * 60);
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let ours = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("pasted-") && n.ends_with(".png"));
        let old = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).is_some_and(|age| age > day);
        if ours && old && !keep.contains(&p) {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// The default projects folder: `Documents/Craft Anything`, else `~/Craft Anything`.
pub fn default_projects_dir() -> PathBuf {
    dirs::document_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from(".")).join("Craft Anything")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A matching rebuild's folder: its programs are found by their first bytes in source/ (data
    /// and text beside them aren't), an .exe before a larger library; with no source/ the loose
    /// files at the top are looked at.
    #[test]
    fn a_folders_programs_are_found_in_source_exe_first() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join(OS_SOURCE);
        std::fs::create_dir_all(src.join("Drivers")).unwrap();
        let program = |len: usize| {
            let mut b = b"MZ".to_vec();
            b.resize(len, 0);
            b
        };
        std::fs::write(src.join("Game.exe"), program(100)).unwrap();
        std::fs::write(src.join("Big.dll"), program(1000)).unwrap();
        std::fs::write(src.join("Drivers").join("kernel"), b"\x7fELF\x02").unwrap();
        std::fs::write(src.join("game.cfg"), b"MZ is how it starts").unwrap();
        std::fs::write(src.join("notes.txt"), b"hello").unwrap();
        std::fs::write(d.path().join("Loose.exe"), program(5000)).unwrap();
        let found = programs_in(d.path());
        assert_eq!(found.first(), Some(&src.join("Game.exe")), "{found:?}");
        assert!(found.contains(&src.join("Big.dll")) && found.contains(&src.join("Drivers").join("kernel")), "{found:?}");
        assert!(!found.iter().any(|p| p.ends_with("notes.txt") || p.ends_with("Loose.exe")), "{found:?}");

        let loose = tempfile::tempdir().unwrap();
        std::fs::write(loose.path().join("Tool.EXE"), program(10)).unwrap();
        std::fs::write(loose.path().join("readme.md"), b"#").unwrap();
        assert_eq!(programs_in(loose.path()), vec![loose.path().join("Tool.EXE")]);
    }

    /// A module is left out by its file name or a pattern, in any case, wherever it sits in the
    /// target; a pattern must cover the whole name.
    #[test]
    fn a_module_is_excluded_by_its_name_or_a_pattern_in_any_case() {
        let ex = vec!["D3DDrv.dll".to_string(), "Core*.u?x".to_string()];
        for name in ["D3DDrv.dll", "d3ddrv.DLL", "System/D3DDrv.dll", "System\\d3ddrv.dll", "Core.utx", "CoreFonts.uax"] {
            assert!(match_excluded(&ex, name), "{name}");
        }
        for name in ["D3DDrv.dll.bak", "MyD3DDrv.dll", "Engine.dll", "Core.u", "Core.uaxx"] {
            assert!(!match_excluded(&ex, name), "{name}");
        }
        assert!(!match_excluded(&[String::new()], "x.dll"), "an empty pattern leaves nothing out");
        assert!(match_excluded(&["*".to_string()], "x.dll"));
    }

    /// An OS project in an empty folder gets all six folders, rebuild/ as a git repository, the
    /// original copied into source/, and a manifest that reads back as the OS layout.
    #[test]
    fn a_new_os_project_gets_its_six_folders() {
        let dir = tempfile::tempdir().unwrap();
        let original = tempfile::tempdir().unwrap();
        std::fs::write(original.path().join("kernel"), b"\x7fELF").unwrap();
        let folder = dir.path().join("os");
        let ws = Workspace::create_os(&folder, "os", "Rebuild this OS", Some(original.path())).unwrap();
        for d in ["rebuild", "bin", "scratch", "source", "supporting", "tools"] {
            assert!(folder.join(d).is_dir(), "{d}/");
        }
        assert!(folder.join("source").join("kernel").is_file(), "the original is copied into source/");
        assert!(is_os_layout(&folder));
        assert_eq!(ws.app_dir(), folder.join("rebuild"));
        assert_eq!(ws.app_place(), "rebuild/");
        assert_eq!(ws.manifest.target, TargetRef::Local { path: folder.join("source") });
        if crate::history::init_repo(dir.path()).is_ok() {
            assert!(folder.join("rebuild").join(".git").exists(), "rebuild/ is a git repository");
        }
        let back = Workspace::open(&folder).unwrap();
        assert_eq!(back.manifest.layout, Layout::Os);
        assert_eq!(back.read_only_dirs().iter().map(|(_, w)| *w).collect::<Vec<_>>(), ["the original", "supporting material", "the toolchain"]);
        assert_eq!(back.writable_dirs().len(), 3);
        // Any other project has the same folders, without being an OS.
        let app = Workspace::create(&dir.path().join("apps"), "a", "An app", TargetRef::None).unwrap();
        assert_eq!(app.manifest.layout, Layout::Standard);
        assert!(app.bin_dir().is_some_and(|b| b.is_dir()) && app.read_only_dirs().len() == back.read_only_dirs().len());
    }

    /// A folder already laid out that way keeps everything it has: its rebuild, its own
    /// repository and its `support/` folder, which stands for supporting/.
    #[test]
    fn an_os_folder_that_exists_keeps_what_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        for d in ["rebuild/.git", "source", "support/docs", "tools/bin", "bin"] {
            std::fs::create_dir_all(folder.join(d)).unwrap();
        }
        std::fs::write(folder.join("rebuild").join("disk.img"), b"keep").unwrap();
        std::fs::write(folder.join("source").join("rom"), b"rom").unwrap();
        assert!(is_os_layout(folder));
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("other"), b"x").unwrap();
        let ws = Workspace::create_os(folder, "os", "Rebuild it", Some(elsewhere.path())).unwrap();
        assert!(folder.join("scratch").is_dir(), "a missing folder is made");
        assert!(!folder.join("supporting").exists(), "support/ is used as it is");
        assert_eq!(ws.supporting_dir(), Some(folder.join("support")));
        assert_eq!(std::fs::read(folder.join("rebuild").join("disk.img")).unwrap(), b"keep");
        assert!(!folder.join("source").join("other").exists(), "a source/ with files is never added to");
        assert!(Workspace::create_os(folder, "os", "Again", None).is_err(), "never made twice");
        // A folder without source/ isn't one.
        let plain = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(plain.path().join("bin")).unwrap();
        assert!(!is_os_layout(plain.path()));
    }

    /// The xv6 target sat in the projects folder as `xv6-target`, so its project became
    /// `xv6-target-2`. A project named after a target folder beside it says what it is.
    #[test]
    fn a_project_beside_its_target_folder_is_named_as_its_rebuild() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("xv6-target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("kernel"), b"\x7fELF").unwrap();
        let ws = Workspace::create(d.path(), "xv6-target", "Rebuild it", TargetRef::Local { path: target.clone() }).unwrap();
        assert!(ws.root.ends_with("xv6-target-rebuild"), "{}", ws.root.display());
        // A file in that folder as the target, too.
        let ws = Workspace::create(d.path(), "xv6-target", "Rebuild it", TargetRef::Local { path: target.join("kernel") }).unwrap();
        assert!(ws.root.ends_with("xv6-target-rebuild-2"), "{}", ws.root.display());
        // A name that only happens to match another folder still gets a number.
        std::fs::create_dir_all(d.path().join("Snake")).unwrap();
        let ws = Workspace::create(d.path(), "Snake", "A snake game", TargetRef::None).unwrap();
        assert!(ws.root.ends_with("Snake-2") || ws.root.ends_with("snake-2"), "{}", ws.root.display());
    }

    #[test]
    fn a_message_takes_picture_files_up_to_20_mb() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("small.png");
        std::fs::write(&small, b"png").unwrap();
        let big = dir.path().join("big.PNG");
        std::fs::File::create(&big).unwrap().set_len(MAX_PICTURE_BYTES + 1).unwrap();
        let exact = dir.path().join("exact.png");
        std::fs::File::create(&exact).unwrap().set_len(MAX_PICTURE_BYTES).unwrap();
        let text = dir.path().join("notes.txt");
        std::fs::write(&text, b"hi").unwrap();
        let folder = dir.path().join("folder.png");
        std::fs::create_dir(&folder).unwrap();
        assert!(attachable_picture(&small));
        for no in [&big, &text, &folder, &dir.path().join("gone.png")] {
            assert!(!attachable_picture(no), "{}", no.display());
        }
        assert!(picture_too_large(&big));
        assert!(attachable_picture(&exact));
        assert!(!picture_too_large(&exact), "exactly 20 MB is allowed");
        assert!(!picture_too_large(&small));
        let attachments = dir.path().join("attachments");
        let err = copy_pictures(&attachments, &[small, big]).unwrap_err();
        assert_eq!(err.code, ErrorCode::OverLimit, "{err:?}");
        assert!(!attachments.join("picture-1.png").exists(), "nothing is copied before the refusal");
    }

    #[test]
    fn an_oversized_picture_is_refused_by_references_and_attachments() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::create(dir.path(), "Game", "Copy it", TargetRef::None).unwrap();
        let small = dir.path().join("small.png");
        std::fs::write(&small, b"png").unwrap();
        let big = dir.path().join("big.png");
        std::fs::File::create(&big).unwrap().set_len(MAX_PICTURE_BYTES + 1).unwrap();

        let err = ws.add_references(&[small, big.clone()]).unwrap_err();
        assert_eq!(err.code, ErrorCode::OverLimit, "{err:?}");
        assert!(ws.references().is_empty(), "nothing is copied before the refusal");

        let err = ws.add_attachments(&[big]).unwrap_err();
        assert_eq!(err.code, ErrorCode::OverLimit, "{err:?}");
        assert!(!ws.attachments_dir().join("picture-1.png").exists());
    }

    #[test]
    fn a_picture_is_told_by_its_first_bytes_not_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        for yes in [
            file("a.png", b"\x89PNG\r\n\x1a\n...."),
            file("b.jpg", &[0xFF, 0xD8, 0xFF, 0xE0]),
            file("c.gif", b"GIF89a.."),
            file("d.webp", b"RIFF\x10\0\0\0WEBPVP8 "),
            file("e.png", &[0xFF, 0xD8, 0xFF, 0xDB]),
        ] {
            assert!(picture_content(&yes), "{}", yes.display());
        }
        for no in [file("f.png", b"png"), file("g.webp", b"RIFF\0\0\0\0WAVE"), file("h.png", b""), dir.path().join("gone.png")] {
            assert!(!picture_content(&no), "{}", no.display());
        }
    }

    #[test]
    fn a_pasted_picture_is_saved_as_a_png_and_bad_sizes_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = save_pasted_picture(dir.path(), 2, 1, vec![255, 0, 0, 255, 0, 255, 0, 255], &[]).unwrap();
        assert!(is_picture(&p));
        let bytes = std::fs::read(&p).unwrap();
        assert_eq!(crate::tools::web_common::png_dimensions(&bytes).unwrap(), (2, 1));
        let second = save_pasted_picture(dir.path(), 2, 1, vec![0; 8], &[]).unwrap();
        assert_ne!(p, second, "two pastes in one millisecond don't overwrite each other");
        assert!(save_pasted_picture(dir.path(), 2, 2, vec![0; 8], &[]).is_err(), "pixels that don't match the size");
        assert!(save_pasted_picture(dir.path(), 0, 0, Vec::new(), &[]).is_err());
        assert!(save_pasted_picture(dir.path(), u32::MAX, u32::MAX, Vec::new(), &[]).is_err());
        assert_eq!(pictures_in(dir.path()).len(), 2, "fresh pastes are kept");
        // A day later, a paste clears out old ones, but not one still attached somewhere.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 24 * 60 * 60);
        for f in [&p, &second] {
            std::fs::File::options().write(true).open(f).unwrap().set_modified(old).unwrap();
        }
        let third = save_pasted_picture(dir.path(), 2, 1, vec![0; 8], std::slice::from_ref(&second)).unwrap();
        // In the same millisecond as the first, the third takes the name its removal freed.
        assert!((third == p || !p.exists()) && second.exists() && third.exists());
        assert_ne!(std::fs::read(&third).ok(), Some(bytes), "the first paste is gone");
        let mut names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        names.sort();
        assert_eq!(names.len(), 2, "no temp files left behind: {names:?}");
    }

    #[test]
    fn a_projects_usage_adds_up_across_runs_and_a_newer_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(ProjectUsage::read(dir.path()), UsageRead::None, "nothing yet");
        for cost in [Some(1.25), None, Some(f64::NAN), Some(2.0)] {
            ProjectUsage::update(dir.path(), |u| {
                u.work_ms += 1_000;
                u.add_turn(100, 10, cost, true);
            })
            .unwrap();
        }
        let u = ProjectUsage::read(dir.path()).known().unwrap();
        assert_eq!((u.version, u.work_ms, u.tokens(), u.cost_usd, u.priced), (USAGE_VERSION, 4_000, 440, 3.25, true));
        std::fs::write(dir.path().join(USAGE_FILE), r#"{"version": 99, "work_ms": 5}"#).unwrap();
        assert!(ProjectUsage::update(dir.path(), |u| u.work_ms = 0).is_err());
        assert_eq!(ProjectUsage::read(dir.path()).known().unwrap().work_ms, 5, "read as far as it's known, never written over");
    }

    /// An unreadable usage.json is unknown, never zeros, and a run doesn't write over it.
    #[test]
    fn an_unreadable_usage_file_is_unknown_and_left_alone() {
        let unreadable = |root: &Path, why: &str| {
            assert_eq!(ProjectUsage::read(root), UsageRead::Unreadable, "{why}");
            assert!(ProjectUsage::read(root).known().is_none(), "{why}");
            assert!(ProjectUsage::update(root, |u| u.add_turn(1, 1, Some(1.0), false)).is_err(), "{why}");
        };
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(USAGE_FILE);
        for bytes in [&b"{ not json"[..], b"", b"null", b"\xff\xfe"] {
            std::fs::write(&file, bytes).unwrap();
            unreadable(dir.path(), &format!("{bytes:?}"));
            assert_eq!(std::fs::read(&file).unwrap(), bytes, "the bytes are left as they were");
        }

        // A folder where the file should be.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(USAGE_FILE)).unwrap();
        unreadable(dir.path(), "a folder");
        assert!(dir.path().join(USAGE_FILE).is_dir());

        // Too big to be a real one.
        let dir = tempfile::tempdir().unwrap();
        std::fs::File::create(dir.path().join(USAGE_FILE)).unwrap().set_len(MAX_USAGE_BYTES + 1).unwrap();
        unreadable(dir.path(), "too big");

        // A file it may not read.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(USAGE_FILE);
            std::fs::write(&file, br#"{"version":1,"cost_usd":2.0}"#).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads it anyway; the case only means something where the permission holds.
            if std::fs::read(&file).is_err() {
                unreadable(dir.path(), "no read permission");
            }
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // A readable one is known, with the fields it has.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(USAGE_FILE), br#"{"version":1,"cost_usd":2.0,"priced":true}"#).unwrap();
        let UsageRead::Known(u) = ProjectUsage::read(dir.path()) else { panic!("a readable file is known") };
        assert_eq!((u.cost_usd, u.priced), (2.0, true));
    }

    /// A build turn and a question can save their cost together: neither may overwrite the other.
    #[test]
    fn concurrent_usage_updates_all_count() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                let start = &start;
                s.spawn(move || {
                    start.wait();
                    for _ in 0..25 {
                        ProjectUsage::update(root, |u| u.add_turn(0, 0, Some(0.01), true)).unwrap();
                    }
                });
            }
        });
        let u = ProjectUsage::read(root).known().unwrap();
        assert!((u.cost_usd - 2.0).abs() < 1e-6, "{u:?}");
        assert!(u.priced);
    }

    #[test]
    fn a_run_holding_an_old_copy_keeps_the_persons_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = Workspace::create(dir.path(), "game", "A snake game", TargetRef::None).unwrap();
        // While the run works, the person raises the budget, turns assets on and always allows npm.
        let mut person = Workspace::open(&run.root).unwrap();
        person
            .set_person(|m| {
                m.asset_budget_usd = 20.0;
                m.generate_assets = true;
                m.allowed_actions.push("bash:npm".into());
            })
            .unwrap();
        // The run saves its own progress from the copy it started with.
        run.manifest.status = Status::Building;
        run.manifest.note = "Building".into();
        run.save().unwrap();
        let disk = Workspace::open(&run.root).unwrap().manifest;
        assert_eq!((disk.asset_budget_usd, disk.generate_assets), (20.0, true));
        assert_eq!(disk.allowed_actions, ["bash:npm"]);
        assert_eq!((disk.status, disk.note.as_str()), (Status::Building, "Building"), "the run's own fields are saved");
        // A setter on the old copy starts from what's on disk too.
        run.set_person(|m| m.asset_budget_usd = 25.0).unwrap();
        let disk = Workspace::open(&run.root).unwrap().manifest;
        assert_eq!((disk.asset_budget_usd, disk.generate_assets), (25.0, true));
    }

    #[test]
    fn slugs_and_names() {
        assert_eq!(slug("  My Cool Site!! "), "my-cool-site");
        assert_eq!(slug("***"), "project");
        assert!(slug(&"a".repeat(100)).len() <= 40);
        assert_eq!(suggest_name("x", &TargetRef::Website { url: "https://www.example.com/a?b".into() }), "example.com");
        assert_eq!(suggest_name("Make a snake game in Rust please", &TargetRef::None), "Make a snake game in");
    }

    #[test]
    fn targets_parse() {
        assert_eq!(TargetRef::parse(" https://a.com "), TargetRef::Website { url: "https://a.com".into() });
        assert_eq!(TargetRef::parse("just words"), TargetRef::None);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(TargetRef::parse(&dir.path().display().to_string()), TargetRef::Local { path: dir.path().to_path_buf() });
    }

    #[test]
    fn pictures_of_the_original_are_copied_numbered_and_kept_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::create(dir.path(), "Game", "Copy it", TargetRef::None).unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        for f in ["a.webp", "b.PNG", "notes.txt"] {
            std::fs::write(src.join(f), "x").unwrap();
        }
        assert_eq!(ws.add_references(&[src.join("a.webp"), src.join("notes.txt"), src.join("missing.png")]).unwrap(), 1);
        assert_eq!(ws.add_references(&[src.join("b.PNG")]).unwrap(), 1);
        let names: Vec<_> = ws.references().iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["picture-1.webp", "picture-2.png"]);
        // A message's pictures go to attachments/, numbered on their own; other files keep their name.
        let got = ws.add_attachments(&[src.join("b.PNG"), src.join("notes.txt")]).unwrap();
        assert_eq!(got, vec![ws.attachments_dir().join("picture-1.png"), ws.attachments_dir().join("notes.txt")]);
        assert_eq!(ws.references().len(), 2, "attachments aren't pictures of the original");
    }

    /// Only pictures could be attached to a message; the builder can read or examine any file.
    #[test]
    fn a_message_takes_any_file_under_its_own_name_and_refuses_folders() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::create(dir.path(), "Game", "Copy it", TargetRef::None).unwrap();
        let src = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let p = src.path().join(name);
            std::fs::write(&p, name).unwrap();
            p
        };
        let (save, log, plain) = (file("slot1.sav"), file("crash.log"), file("README"));
        let got = ws.add_attachments(&[save.clone(), log, plain]).unwrap();
        let names: Vec<_> = got.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["slot1.sav", "crash.log", "README"]);
        assert_eq!(std::fs::read(&got[0]).unwrap(), b"slot1.sav");
        // The same name again doesn't replace the first.
        assert_eq!(ws.add_attachments(std::slice::from_ref(&save)).unwrap(), vec![ws.attachments_dir().join("slot1-2.sav")]);
        // A folder, or a file that's gone, refuses the whole message before anything is copied.
        let folder = src.path().join("Saves");
        std::fs::create_dir(&folder).unwrap();
        let err = ws.add_attachments(&[file("one.txt"), folder]).unwrap_err();
        assert!(err.message.contains("Saves can't be attached: it's a folder"), "{err:?}");
        assert!(!ws.attachments_dir().join("one.txt").exists());
        assert!(ws.add_attachments(&[src.path().join("gone.bin")]).is_err());
        // Over the limit for files (a smaller one here, so the test writes nothing large).
        let big = file("disk.img");
        assert_eq!(unattachable_within(&big, 3), Some(Unattachable::TooLarge));
        assert!(unattachable_within(&big, 1 << 20).is_none() && attachment_refusal(&big).is_none());
        assert_eq!(unattachable(src.path()), Some(Unattachable::Folder));
    }

    #[test]
    fn create_list_reload() {
        let dir = tempfile::tempdir().unwrap();
        let a = Workspace::create(dir.path(), "Example", "Clone it", TargetRef::Website { url: "https://example.com".into() }).unwrap();
        let mut b = Workspace::create(dir.path(), "Example", "Again", TargetRef::None).unwrap();
        assert_ne!(a.root, b.root, "same name gets a fresh folder");
        assert!(b.root.ends_with("example-2"));
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.set_status(Status::Building, "Writing the page").unwrap();
        let all = Workspace::list(dir.path());
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].root, b.root, "most recently updated first");
        let mut a2 = a.clone();
        a2.reload().unwrap();
        assert_eq!(a2.manifest.request, "Clone it");
        std::fs::create_dir(dir.path().join("junk")).unwrap();
        assert_eq!(Workspace::list(dir.path()).len(), 2, "folders without a manifest are skipped");
    }

    #[test]
    fn project_copies_keep_runtime_obj_folders() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::create(dir.path(), "Models", "a model viewer", TargetRef::None).unwrap();
        let app = ws.app_dir();
        std::fs::create_dir_all(app.join("assets/obj")).unwrap();
        std::fs::write(app.join("assets/obj/hero.obj"), "v 0 0 0\n").unwrap();
        std::fs::create_dir_all(app.join("managed/obj")).unwrap();
        std::fs::write(app.join("managed/Viewer.csproj"), "<Project />").unwrap();
        std::fs::write(app.join("managed/obj/intermediate.bin"), [7; 256]).unwrap();
        let copy = ws.duplicate("Models copy").unwrap().app_dir();
        assert!(copy.join("assets/obj/hero.obj").is_file(), "a project copy keeps its runtime model");
        assert_eq!(std::fs::read_to_string(copy.join("assets/obj/hero.obj")).unwrap(), "v 0 0 0\n");
        assert!(copy.join("managed/Viewer.csproj").is_file());
        assert!(!copy.join("managed/obj").exists());
    }

    /// Older check records are judged by the fields they have.
    #[test]
    fn checks_from_older_projects_are_judged_as_they_were() {
        let old = |json: &str| serde_json::from_str::<CheckResult>(json).unwrap();
        let built = old(r#"{"round":1,"similarity":null,"note":"Build succeeded.","at_ms":5}"#);
        assert!(built.passed && built.check == CheckResult::BUILD && built.artifacts.is_empty());
        let failed = old(r#"{"round":2,"similarity":null,"note":"Build failed: error[E0308]","at_ms":5}"#);
        assert!(!failed.passed);
        let compared = old(r#"{"round":1,"similarity":71.0,"note":"1440 px: 71% alike","at_ms":5}"#);
        assert!(compared.passed && compared.check == CheckResult::WEB_VISUAL);
        // Written back with every field, and read the same.
        let again: CheckResult = serde_json::from_str(&serde_json::to_string(&compared).unwrap()).unwrap();
        assert_eq!(again, compared);
        assert!(compared.pages.is_empty() && !serde_json::to_string(&compared).unwrap().contains("pages"));
        let page = PageLikeness { name: "/about".into(), dir: "routes/about".into(), similarity: 80.0 };
        let multi = CheckResult { pages: vec![page], ..compared };
        let again: CheckResult = serde_json::from_str(&serde_json::to_string(&multi).unwrap()).unwrap();
        assert_eq!(again, multi, "each page's likeness is kept");
    }

    /// A craft.json as written before versions existed (and before checks were structured).
    const MANIFEST_V0: &str = r#"{
  "name": "Example",
  "request": "Clone it",
  "target": { "kind": "website", "url": "https://example.com" },
  "stack": "React + TypeScript (Vite)",
  "status": "ready",
  "note": "",
  "created_ms": 1700000000000,
  "updated_ms": 1700000005000,
  "checks": [ { "round": 1, "similarity": 71.0, "note": "1440 px: 71% alike", "at_ms": 1700000004000 } ],
  "agent_session": "abc",
  "allowed_actions": ["bash:npm"],
  "last_reply": "Done."
}"#;

    /// A version-0 manifest opens as current, with its legacy session counting as Deep.
    #[test]
    fn manifests_from_before_versions_open_and_are_saved_as_current() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(MANIFEST), MANIFEST_V0).unwrap();
        let ws = Workspace::open(dir.path()).unwrap();
        assert_eq!(ws.manifest.version, MANIFEST_VERSION);
        assert_eq!(ws.manifest.agent_session_deep, Some(true), "a session from before the mode was kept counts as Deep");
        assert_eq!(ws.manifest.layout, Layout::Standard, "a project from before layouts is moved into the layout when opened");
        assert_eq!(ws.manifest.capture_deep, Some(true), "a capture from before the mode was kept counts as Deep");
        assert_eq!(ws.manifest.agent_session_for_mode("claude-code", false), None);
        assert_eq!(ws.manifest.status, Status::Ready);
        assert_eq!(ws.manifest.asset_budget_usd, ASSET_BUDGET_USD);
        assert!(!ws.manifest.generate_assets, "assets are generated only once the person turns it on");
        assert!(ws.manifest.checks[0].passed && !ws.is_read_only());
        ws.save().unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.path().join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(saved["version"], MANIFEST_VERSION);
        assert_eq!(Workspace::open(dir.path()).unwrap().manifest, ws.manifest);
    }

    /// Approval choices survive an old manifest, a stale save and a copy.
    #[test]
    fn approval_choices_survive_an_old_manifest_a_stale_save_and_a_copy() {
        // A version-2 craft.json (before approvals) opens with none chosen and is saved as current.
        let dir = tempfile::tempdir().unwrap();
        let v2 = MANIFEST_V0.replacen('{', r#"{ "version": 2,"#, 1);
        std::fs::write(dir.path().join(MANIFEST), &v2).unwrap();
        let mut run = Workspace::open(dir.path()).unwrap();
        assert_eq!((run.manifest.version, run.manifest.approvals.is_empty(), run.is_read_only()), (MANIFEST_VERSION, true, false));
        run.save().unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.path().join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(saved["version"], MANIFEST_VERSION);
        assert!(saved.get("approvals").is_none(), "nothing chosen, nothing written");
        // The person chooses while a run holds an older copy; the run's save keeps the choice.
        Workspace::open(dir.path())
            .unwrap()
            .set_person(|m| {
                m.approvals.insert(ActionKind::Publish, Approval::Ask);
                m.approvals.insert(ActionKind::Commands, Approval::Refuse);
            })
            .unwrap();
        run.manifest.note = "Building".into();
        run.save().unwrap();
        let disk = Workspace::open(dir.path()).unwrap().manifest;
        assert_eq!(disk.approvals.get(&ActionKind::Publish), Some(&Approval::Ask));
        assert_eq!(disk.approval(ActionKind::Commands, true), Approval::Refuse);
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.path().join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(saved["approvals"], serde_json::json!({"commands": "refuse", "publish": "ask"}));
        // A copy keeps them.
        let copy = Workspace::open(dir.path()).unwrap().duplicate("Example copy").unwrap();
        assert_eq!(Workspace::open(&copy.root).unwrap().manifest.approvals, disk.approvals);
        // An unknown kind isn't read as something else.
        let unknown = MANIFEST_V0.replacen('{', r#"{ "version": 3, "approvals": {"everything": "allow"},"#, 1);
        assert!(read_manifest(unknown.as_bytes()).is_err());
    }

    #[test]
    fn newer_manifests_open_read_only_and_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let newer = MANIFEST_V0.replacen('{', r#"{ "version": 99, "a_field_from_the_future": [1, 2],"#, 1);
        std::fs::write(dir.path().join(MANIFEST), &newer).unwrap();
        let mut ws = Workspace::open(dir.path()).unwrap();
        assert!(ws.is_read_only());
        assert_eq!(ws.manifest.name, "Example");
        let err = ws.set_status(Status::Building, "x").unwrap_err();
        assert_eq!(err.code, ErrorCode::NotSupported);
        assert!(err.message.contains("newer") && err.remediation.is_some());
        assert_eq!(std::fs::read_to_string(dir.path().join(MANIFEST)).unwrap(), newer, "the file is untouched");
        assert_eq!(Workspace::list(dir.path().parent().unwrap()).iter().filter(|w| w.root == dir.path()).count(), 1, "still listed");

        // A newer manifest whose shape this build can't read at all is refused, in plain words.
        std::fs::write(dir.path().join(MANIFEST), format!(r#"{{"version": {}, "name": {{"parts": []}}}}"#, MANIFEST_VERSION + 1)).unwrap();
        let err = Workspace::open(dir.path()).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotSupported);
        assert!(err.message.contains("newer Craft Anything") && err.remediation.is_some());
    }

    #[test]
    fn broken_versions_are_unreadable_not_crashes() {
        for bad in [r#"{"version": "one"}"#, r#"{"version": -1}"#, r#"{"version": 5000000000}"#, "[1, 2]", "", "{"] {
            assert!(read_manifest(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_published_schema_is_current() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/craft.schema.json");
        let published = std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
        assert!(published == manifest_schema(), "docs/schemas/craft.schema.json is stale: run `cargo xtask schemas`");
        let schema: Value = serde_json::from_str(&published).unwrap();
        assert!(schema["properties"]["version"].is_object() && schema["properties"]["checks"].is_object());
    }

    #[test]
    fn good_means_working_and_alike_enough() {
        let web = |s: f64| CheckResult { similarity: Some(s), ..CheckResult::new(CheckResult::WEB_VISUAL, 1, true, "") };
        assert!(web(92.0).good(90.0));
        assert!(!web(80.0).good(90.0));
        assert!(CheckResult::new(CheckResult::BUILD, 1, true, "Build succeeded.").good(90.0), "nothing to compare: working is enough");
        assert!(!CheckResult::new(CheckResult::BUILD, 1, false, "Build failed").good(0.0));
        // A check with its own bar (likeness to the person's pictures) uses it instead.
        let pics = CheckResult { similarity: Some(70.0), good_enough: Some(60.0), ..CheckResult::new("app-screenshot", 1, true, "") };
        assert!(pics.good(90.0), "70% clears its own 60% bar");
        assert!(!CheckResult { good_enough: Some(80.0), ..pics.clone() }.good(0.0));
        assert!(!CheckResult { unknowns: vec!["/about couldn't be pictured".into()], ..pics.clone() }.good(0.0), "missing evidence is never good enough");
        let held = Claim::new("No sideways scroll at 390 px", true, "it's 512 px wide");
        assert!(held.detail.is_empty(), "a claim that holds has nothing to explain");
        let broken = Claim::new("Every file loads", false, "/logo.png (404)");
        assert!(CheckResult { claims: vec![held.clone()], ..pics.clone() }.good(0.0));
        let c = CheckResult { claims: vec![held, broken], ..pics };
        assert!(!c.good(0.0), "a failed claim never rolls up into a pass");
        assert_eq!(c.failed_claims().map(|c| c.detail.as_str()).collect::<Vec<_>>(), ["/logo.png (404)"]);
    }

    #[test]
    fn a_project_starts_in_a_picked_folder_that_is_missing_or_empty() {
        let d = tempfile::tempdir().unwrap();
        for folder in [d.path().join("new"), d.path().join("empty")] {
            if folder.ends_with("empty") {
                std::fs::create_dir(&folder).unwrap();
            }
            assert_eq!(folder_state(&folder).unwrap(), FolderState::Empty);
            let ws = Workspace::create_at(&folder, "Notes", "A notes app", TargetRef::None, None).unwrap();
            assert_eq!(ws.root, folder, "the folder itself, not a new one inside it");
            assert_eq!(ws.app_dir(), folder.join(OS_REBUILD));
            assert!(ws.manifest.start_files.is_empty() && !ws.manifest.app_in_root);
            assert_eq!(folder_state(&folder).unwrap(), FolderState::Project);
            let again = Workspace::create_at(&folder, "Notes", "x", TargetRef::None, None).unwrap_err();
            assert!(again.message.contains("already a project"), "{}", again.message);
        }
    }

    #[test]
    fn a_folder_with_files_says_what_they_are_and_keeps_them() {
        let d = tempfile::tempdir().unwrap();
        let mine = |name: &str| {
            let f = d.path().join(name);
            std::fs::create_dir_all(f.join("src")).unwrap();
            std::fs::write(f.join("Cargo.toml"), "[package]").unwrap();
            std::fs::write(f.join("src/main.rs"), "fn main() {}").unwrap();
            f
        };
        let edit = mine("edit");
        assert_eq!(folder_state(&edit).unwrap(), FolderState::HasFiles { names: vec!["Cargo.toml".into(), "src".into()], count: 2 });
        let e = Workspace::create_at(&edit, "Mine", "Add tabs", TargetRef::None, None).unwrap_err();
        assert!(e.remediation.unwrap_or_default().contains("existing: edit"), "it says how to answer");
        assert!(!edit.join(MANIFEST).exists(), "nothing written until it's answered");

        let ws = Workspace::create_at(&edit, "Mine", "Add tabs", TargetRef::None, Some(ExistingFiles::Edit)).unwrap();
        assert!(ws.manifest.app_in_root);
        assert_eq!(ws.app_dir(), edit, "their files are the app");
        assert_eq!(ws.manifest.start_files, ["Cargo.toml", "src"]);
        assert_eq!(std::fs::read_to_string(edit.join("src/main.rs")).unwrap(), "fn main() {}", "their files are left as they were");
        let reopened = Workspace::open(&edit).unwrap();
        assert_eq!(reopened.app_dir(), edit, "it's saved");

        let start = mine("start");
        let ws = Workspace::create_at(&start, "Mine", "Add tabs", TargetRef::None, Some(ExistingFiles::StartFrom)).unwrap();
        assert!(!ws.manifest.app_in_root);
        assert_eq!(ws.app_dir(), start.join(OS_REBUILD), "the app goes in rebuild/, beside them");
        assert_eq!(ws.manifest.start_files, ["Cargo.toml", "src"]);
        assert!(start.join("Cargo.toml").is_file() && start.join("src/main.rs").is_file(), "their files stay until the builder sorts them");
    }

    #[test]
    fn a_folder_with_names_craft_anything_uses_is_refused() {
        let d = tempfile::tempdir().unwrap();
        // Records already where Craft Anything keeps its own (scratch/craft/) are never replaced.
        let checks = d.path().join("records-here");
        std::fs::create_dir_all(checks.join("scratch").join(RECORDS)).unwrap();
        for how in [ExistingFiles::Edit, ExistingFiles::StartFrom] {
            assert_eq!(clashes(&checks, how), ["scratch/craft"]);
            let e = Workspace::create_at(&checks, "x", "x", TargetRef::None, Some(how)).unwrap_err();
            assert!(e.message.contains("scratch/craft"), "{}", e.message);
        }
        // A folder of theirs named like an old record (checks/, app/) is just theirs: loose, to sort.
        let app = d.path().join("app-here");
        std::fs::create_dir_all(app.join("app")).unwrap();
        std::fs::create_dir_all(app.join("checks")).unwrap();
        assert!(clashes(&app, ExistingFiles::StartFrom).is_empty());
        assert!(Workspace::create_at(&app, "x", "x", TargetRef::None, Some(ExistingFiles::StartFrom)).is_ok());
        assert!(app.join("checks").is_dir() && app.join("app").is_dir(), "kept");
        assert!(!checks.join(MANIFEST).exists());
    }

    #[test]
    fn projects_are_listed_from_every_location_once() {
        let d = tempfile::tempdir().unwrap();
        let (many, own) = (d.path().join("many"), d.path().join("elsewhere").join("mine"));
        let a = Workspace::create(&many, "Alpha", "x", TargetRef::None).unwrap();
        let b = Workspace::create(&many, "Beta", "x", TargetRef::None).unwrap();
        let c = Workspace::create_at(&own, "Mine", "x", TargetRef::None, None).unwrap();
        let roots = |locs: &[PathBuf]| {
            let mut v: Vec<PathBuf> = Workspace::list_in(locs).into_iter().map(|w| w.root).collect();
            v.sort();
            v
        };
        let mut all = vec![a.root.clone(), b.root.clone(), c.root.clone()];
        all.sort();
        // A folder of projects, a project itself, the same project again and a folder that's gone.
        assert_eq!(roots(&[many.clone(), own.clone(), a.root.clone(), d.path().join("gone")]), all);
        assert_eq!(roots(std::slice::from_ref(&many)), [a.root.clone(), b.root.clone()]);
        assert_eq!(Workspace::list(&many).len(), 2);
    }

    #[test]
    fn a_version_1_manifest_reads_as_a_usual_project_and_new_fields_are_saved_only_when_set() {
        let v1 = br#"{"version":1,"name":"Old","request":"x","target":{"kind":"none"},"created_ms":1,"updated_ms":1}"#;
        let m = read_manifest(v1).unwrap();
        assert_eq!(m.version, MANIFEST_VERSION, "brought forward");
        assert!(!m.app_in_root && m.start_files.is_empty());
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "New", "x", TargetRef::None).unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(ws.root.join(MANIFEST)).unwrap()).unwrap();
        assert!(saved.get("app_in_root").is_none() && saved.get("start_files").is_none(), "a usual project's craft.json is unchanged");
    }

    /// A project's own records are recognized even when the app is the folder.
    #[test]
    fn craft_anythings_records_are_its_own_even_when_the_app_is_the_folder() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("index.html"), "<p>hi</p>").unwrap();
        let ws = Workspace::create_at(d.path(), "Site", "x", TargetRef::None, Some(ExistingFiles::Edit)).unwrap();
        assert!(ws.is_own_record(&ws.root.join("craft.json")));
        for own in ["feed.json", "inbox/a.json", "reference/picture-1.png", "investigation.cany/x"] {
            assert!(ws.is_own_record(&ws.records_dir().join(own)), "{own}");
        }
        assert!(ws.records_dir().starts_with(ws.root.join("scratch")), "the records are in scratch/, out of their files' way");
        for theirs in ["index.html", "src/main.rs", "scratch/craft/checks/round-1/notes.md", "craft.json.bak", "feed.json"] {
            assert!(!ws.is_own_record(&ws.root.join(theirs)), "{theirs}");
        }
        if cfg!(windows) {
            assert!(ws.is_own_record(&ws.root.join("CRAFT.JSON")), "paths on Windows ignore case");
        }
    }

    /// R2.9: version 3 predates the saved session's mode; a session is migrated as Deep, while a
    /// mode an early build of the change already wrote is kept.
    #[test]
    fn a_version_3_session_is_migrated_as_deep_without_overwriting_a_recorded_mode() {
        let v3 = MANIFEST_V0.replacen('{', r#"{ "version": 3,"#, 1);
        assert_session_migrated(&v3, Some(true));
        let recorded = v3.replace(r#""agent_session": "abc","#, r#""agent_session": "abc", "agent_session_deep": false,"#);
        assert_session_migrated(&recorded, Some(false));
    }

    /// R2.9: version 4 predates the capture's mode. A capture it left is recorded as Deep (the
    /// legacy case), and a mode an early build of the change already wrote is kept.
    #[test]
    fn a_version_4_capture_mode_is_kept_and_an_older_one_migrates_as_deep() {
        let v4 = MANIFEST_V0.replacen('{', r#"{ "version": 4,"#, 1);
        assert_eq!(read_manifest(v4.as_bytes()).unwrap().capture_deep, Some(true), "a capture from before the field counts as Deep");
        let recorded = v4.replace(r#""agent_session": "abc","#, r#""agent_session": "abc", "capture_deep": false,"#);
        assert_eq!(read_manifest(recorded.as_bytes()).unwrap().capture_deep, Some(false), "a recorded mode is kept");

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(MANIFEST), &v4).unwrap();
        let mut ws = Workspace::open(dir.path()).unwrap();
        assert_eq!((ws.manifest.version, ws.manifest.capture_deep), (MANIFEST_VERSION, Some(true)));
        ws.save().unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.path().join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(saved["version"], MANIFEST_VERSION);
        assert_eq!(saved["capture_deep"], true, "the legacy capture is recorded as Deep");
        ws.manifest.capture_deep = Some(false);
        ws.save().unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.path().join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(saved["capture_deep"], false);
    }

    /// Read a literal `craft.json` sample, check both modes and the saved document.
    fn assert_session_migrated(doc: &str, want: Option<bool>) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(MANIFEST), doc).unwrap();
        let ws = Workspace::open(dir.path()).unwrap();
        assert_eq!((ws.manifest.version, ws.manifest.agent_session_deep), (MANIFEST_VERSION, want));
        let deep = ws.manifest.agent_session_for_mode("claude-code", true);
        let clean = ws.manifest.agent_session_for_mode("claude-code", false);
        assert_eq!((deep, clean), if want == Some(false) { (None, Some("abc")) } else { (Some("abc"), None) });
        ws.save().unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.path().join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(saved["version"], MANIFEST_VERSION);
        assert_eq!(saved["agent_session_deep"], want == Some(true));
    }

    /// Review of #2099: a version-5 build can't save over a recorded toolchain, and a version-5
    /// manifest opens here unchanged but for its number.
    #[test]
    fn a_recorded_toolchain_is_kept_from_older_builds() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "a game", TargetRef::None).unwrap();
        ws.manifest.toolchain = Some("Gradle".into());
        ws.save().unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(ws.root.join("craft.json")).unwrap()).unwrap();
        assert_eq!((saved["version"].as_u64(), saved["toolchain"].as_str()), (Some(u64::from(MANIFEST_VERSION)), Some("Gradle")));
        // A version-5 build reads up to 5, so it opens this one read-only (newer_manifests_open_read_only_and_are_never_overwritten).
        let mut old = saved.clone();
        old["version"] = 5.into();
        old.as_object_mut().unwrap().remove("toolchain");
        let m = read_manifest(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!((m.version, m.toolchain), (MANIFEST_VERSION, None), "brought forward with no toolchain");
    }

    /// Review of #2099: a build holding a copy read before a newer build brought the file forward
    /// (both running at once) doesn't save over it, by any of the ways it saves.
    #[test]
    fn a_copy_read_before_a_newer_build_saved_doesnt_overwrite_it() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "a game", TargetRef::None).unwrap();
        let mut newer: Value = serde_json::from_slice(&std::fs::read(ws.root.join(MANIFEST)).unwrap()).unwrap();
        newer["version"] = (MANIFEST_VERSION + 1).into();
        newer["a_field_from_the_future"] = "kept".into();
        let newer = serde_json::to_string_pretty(&newer).unwrap();
        std::fs::write(ws.root.join(MANIFEST), &newer).unwrap();
        assert!(!ws.is_read_only(), "this copy was read before");
        let err = ws.set_status(Status::Building, "x").unwrap_err();
        assert_eq!(err.code, ErrorCode::NotSupported);
        assert!(err.message.contains(&format!("version {}", MANIFEST_VERSION + 1)), "{}", err.message);
        assert_eq!(ws.save().unwrap_err().code, ErrorCode::NotSupported);
        assert_eq!(ws.set_person(|m| m.note = "x".into()).unwrap_err().code, ErrorCode::NotSupported);
        assert_eq!(std::fs::read_to_string(ws.root.join(MANIFEST)).unwrap(), newer, "the file is untouched");
        // Its own version on disk still saves.
        std::fs::write(ws.root.join(MANIFEST), b"not json").unwrap();
        ws.save().unwrap();
    }

    /// #469: a saved session is only for the agent that saved it.
    #[test]
    fn a_session_is_only_for_the_agent_that_saved_it() {
        let mut m = Manifest::new("x", "A thing", TargetRef::None);
        assert_eq!(m.agent_session_for("codex"), None);
        m.agent_session = Some("s1".into());
        assert_eq!(m.agent_session_for("codex"), Some("s1"), "one saved before the agent was kept counts");
        m.agent_session_by = Some("claude-code".into());
        assert_eq!(m.agent_session_for("claude-code"), Some("s1"));
        assert_eq!(m.agent_session_for("codex"), None);
        assert_eq!(m.agent_session_for_mode("claude-code", true), Some("s1"), "one saved before the mode was kept counts as Deep");
        assert_eq!(m.agent_session_for_mode("claude-code", false), None, "Deep may have read the original, so Clean room starts fresh");
        m.agent_session_deep = Some(false);
        assert_eq!(m.agent_session_for_mode("claude-code", false), Some("s1"));
        assert_eq!(m.agent_session_for_mode("claude-code", true), None);
        m.agent_session_deep = Some(true);
        assert_eq!(m.agent_session_for_mode("claude-code", true), Some("s1"));
        m.agent_session_deep = None;
        let text = serde_json::to_string(&m).unwrap();
        let back: Manifest = serde_json::from_str(&text).unwrap();
        assert_eq!((back.agent_session_by.as_deref(), back.agent_session_deep), (Some("claude-code"), None));
    }

    /// A saved session is history only in the mode it ran in; one from before the mode was kept
    /// counts as Deep.
    #[test]
    fn a_saved_session_counts_as_history_only_in_its_mode() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "x", "A thing", TargetRef::None).unwrap();
        assert!(!ws.builder_session_in(true) && !ws.builder_session_in(false), "nothing saved yet");
        ws.manifest.agent_session = Some("s1".into());
        assert!(ws.builder_session_in(true), "one saved before the mode was kept counts as Deep");
        assert!(!ws.builder_session_in(false), "Deep may have read the original");
        ws.manifest.agent_session_deep = Some(false);
        assert!(!ws.builder_session_in(true));
        assert!(ws.builder_session_in(false));
    }

    /// A rename survives a stale save, a copy takes the build but not the conversation (nor its
    /// kept session), and a delete leaves the person's own files.
    #[test]
    fn a_project_is_renamed_duplicated_and_deleted_without_touching_the_persons_files() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Snake", "A snake game", TargetRef::None).unwrap();
        std::fs::create_dir_all(ws.app_dir().join("src")).unwrap();
        std::fs::write(ws.app_dir().join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::create_dir_all(ws.app_dir().join("target/debug")).unwrap();
        std::fs::write(ws.app_dir().join("target/debug/big.bin"), "x").unwrap();
        std::fs::create_dir_all(ws.reference_dir()).unwrap();
        std::fs::write(ws.reference_dir().join("picture-1.png"), "x").unwrap();
        ws.manifest.agent_session = Some("old".into());
        ws.save().unwrap();
        std::fs::write(ws.agent_session_path(), "{}\n").unwrap();

        ws.rename("  Snake II ").unwrap();
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.name, "Snake II");
        assert!(ws.rename(" ").is_err());
        // A run saving its own copy keeps the person's new name.
        let mut stale = ws.clone();
        stale.manifest.name = "Snake".into();
        stale.save().unwrap();
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.name, "Snake II");

        let copy = ws.duplicate("Snake III").unwrap();
        assert_ne!(copy.root, ws.root);
        assert_eq!(std::fs::read_to_string(copy.app_dir().join("src/main.rs")).unwrap(), "fn main() {}");
        assert!(copy.reference_dir().join("picture-1.png").is_file());
        assert!(!copy.app_dir().join("target").exists(), "compiler output is made again, not copied");
        assert!(copy.manifest.agent_session.is_none(), "a copy has its own conversation");
        assert!(!copy.agent_session_path().exists(), "and doesn't carry the original's");

        ws.delete().unwrap();
        assert!(!d.path().join("snake").exists(), "a project of its own goes with its folder");

        // An app edited in place: Craft Anything's records go, the person's files stay.
        let mine = d.path().join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::write(mine.join("index.html"), "<p>hi</p>").unwrap();
        let ws = Workspace::create_at(&mine, "Site", "x", TargetRef::None, Some(ExistingFiles::Edit)).unwrap();
        std::fs::create_dir_all(ws.inbox_dir()).unwrap();
        std::fs::write(ws.agent_session_path(), "{}\n").unwrap();
        let copy = ws.duplicate("Site copy").unwrap();
        assert!(copy.app_dir().join("index.html").is_file() && !copy.manifest.app_in_root, "the copy's app is in its rebuild/");
        assert!(!copy.app_dir().join(MANIFEST).exists(), "without the original's records");
        ws.delete().unwrap();
        assert_eq!(std::fs::read_to_string(mine.join("index.html")).unwrap(), "<p>hi</p>");
        assert!(!mine.join(MANIFEST).exists() && !mine.join("inbox").exists() && !mine.join(AGENT_SESSION_FILE).exists());
    }

    #[test]
    fn normalized_resolves_dot_and_parent_components() {
        let root = std::env::current_dir().unwrap();
        assert_eq!(normalized(&root.join("a/../b/./c")), root.join("b/c"));
    }
}

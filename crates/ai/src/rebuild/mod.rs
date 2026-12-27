//! The rebuild workflow: study a target, have a coding agent build it in the workspace's `app/`
//! folder, check the build against the target, and refine — asking the person when needed.
//!
//! ```text
//! Study   website: web_site_open + web_site_capture → capture/   (screenshots, blueprint, HTML)
//!         local:   triage (+ app graph for JS apps)  → capture/README.md
//! Build   the coding agent (an agent CLI such as Claude Code) works in the workspace with our
//!         MCP server; edits outside app/ and unusual commands ask the person (core_action_approve),
//!         questions arrive as cards (core_person_ask). Both go through the workspace inbox.
//! Check   website: serve app/dist on loopback, capture it the same way, compare screenshots
//!         (layout similarity per width). Other stacks: the build must succeed.
//! Refine  measured differences go back to the agent, up to `max_rounds`.
//! ```
//!
//! Everything runs on one worker thread; the UI drains [`RunEvent`]s with [`RebuildRun::poll`].
//!
//! Modules: `kinds` (what is made: [`TargetKind`]s and [`Check`]s), `study`, `brief` (the builder's prompts), `check`,
//! `locate` (what to study in a local target) and `output` (what a build produced).

use crate::cli_agents::{Builder, CliSpec};
use crate::{AgentEvent, AiHub, BackendKind, Conversation, Role};
use craft_anything_engine::inbox::{Answer, Inbox, InboxDir, Request};
use craft_anything_engine::project::{Project, Purpose};
use craft_anything_engine::questions::AskedQuestion;
use craft_anything_engine::workspace::progress::{AppFingerprintCache, BuildProgress};
use craft_anything_engine::workspace::{CheckResult, ProjectUsage, Status, TargetRef, Workspace};
use craft_anything_engine::{CallOptions, Caller, CancelToken, Engine, ToolOutput};
use craft_anything_engines::game;
use craft_anything_evidence::{ErrorCode, ToolError};
pub use craft_anything_platform::serve::StaticServer;
use craft_anything_platform::serve::serve_dir;
use craft_anything_platform::sync::Mutex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

pub mod activity;
mod brief;
mod check;
pub mod feed;
pub mod gates;
#[cfg(test)]
mod gates_tests;
mod kept_check;
pub mod kinds;
mod locate;
pub mod notes;
mod output;
mod permuter;
pub mod project;
pub mod question;
mod queued_request;
pub mod recall;
pub mod runs;
pub mod self_check;
mod small_model;
mod small_model_bench;
mod small_model_setup;
mod small_model_shuffle;
pub mod stacks;
pub mod stages;
mod stand_in;
mod study;
mod swarm;
#[cfg(test)]
mod tests;
pub mod tools;

use brief::*;
pub use kinds::{
    AppKind, BriefCx, BuildCheck, Check, CheckCx, CheckStop, DetectCx, GameKind, KindRegistry, KindWords, MechanicsCheck, TargetKind, WebVisualCheck,
    WebsiteKind,
};
pub use locate::game_folder;
use locate::*;
use output::*;
pub use output::{built_program, launch, site_dir};
pub use runs::{RunSet, Started, Stopped, keep_queue_moving};
pub use stand_in::StandIns;

pub use craft_anything_engine::workspace::Step;

/// What the UI shows, in order.
#[derive(Debug, Clone, PartialEq)]
pub enum RunEvent {
    /// A stage started (with a plain-words line on what's happening).
    Step { step: Step, text: String },
    /// Something from the coding agent (text, tool calls, errors).
    Agent(AgentEvent),
    /// A note the person added while it worked, now read by the agent (as the feed shows it),
    /// with the pictures attached to it (their copies in the project).
    Note { shown: String, pictures: Vec<PathBuf> },
    /// A question or approval waiting for the person.
    Ask(Request),
    /// A check finished.
    Checked(CheckResult),
    /// The build can be previewed here.
    Preview(String),
    Finished {
        ok: bool,
        message: String,
        /// The person paused it: not a failure.
        paused: bool,
    },
}

/// Called after each event a run sends, so a window draws it at once instead of checking on a
/// timer.
#[derive(Clone, Default)]
pub struct Wake(Option<Arc<dyn Fn() + Send + Sync>>);

impl Wake {
    pub fn new(f: impl Fn() + Send + Sync + 'static) -> Wake {
        Wake(Some(Arc::new(f)))
    }

    fn call(&self) {
        if let Some(f) = &self.0 {
            f();
        }
    }
}

impl std::fmt::Debug for Wake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Wake(set)" } else { "Wake(none)" })
    }
}

/// Options for one run.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// The agent backend by name; `None` picks the Builder role, else the first agent app.
    pub backend: Option<String>,
    /// A follow-up request on an existing build (skips Study).
    pub message: Option<String>,
    /// How the person's message is shown in the project's feed (it can differ from `message`,
    /// which carries attachment paths). `None` adds nothing to the feed.
    pub shown: Option<String>,
    /// The pictures attached to `shown` (their copies in the project), so the feed keeps them
    /// with the message for Up to bring back.
    pub shown_pictures: Vec<PathBuf>,
    /// Waiting notes already included in `message`, with their saved identities. Other waiting
    /// notes must still be delivered, including after a queued request is restored.
    pub carried_notes: Vec<notes::Carried>,
    /// Pick up a build whose last run stopped part-way (paused, the app closed, the computer
    /// stopped): Study isn't repeated when it was done, and an agent with a saved session is
    /// told to carry on rather than given the brief again. A run with no message on a project
    /// whose builder has already worked does the same, so "Try again" never starts over.
    pub continuing: bool,
    /// Refinement rounds after the first build (each fixes what the last check found).
    pub max_rounds: u32,
    /// Stop refining once the build looks at least this alike (percent).
    pub good_enough: f64,
    pub beginner: bool,
    /// The kinds of thing this run can make (website, app, game, and any a fork registers).
    pub kinds: KindRegistry,
    /// How each coding agent is driven (Claude Code, Codex, Gemini CLI, and any a fork registers).
    pub adapters: crate::cli_agents::AgentAdapters,
    /// Told after each event (the app repaints).
    pub wake: Wake,
    /// The run's mode when the caller knows it and the session may be busy (a tool starts a run).
    /// A free session is read first; this is the fallback while it is held; the saved settings
    /// are the last fallback.
    pub clean_room: Option<bool>,
    /// When the person made the request: a stop of Ghidra after it holds even if the run starts
    /// later (it waited in the queue, or for a key store). Set when the options are made.
    pub asked: std::time::SystemTime,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions {
            backend: None,
            message: None,
            shown: None,
            shown_pictures: Vec::new(),
            carried_notes: Vec::new(),
            continuing: false,
            max_rounds: 6,
            good_enough: 90.0,
            beginner: true,
            kinds: KindRegistry::built_in(),
            adapters: Default::default(),
            wake: Wake::default(),
            clean_room: None,
            asked: std::time::SystemTime::now(),
        }
    }
}

/// Something the person added while a run works, until the agent reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    /// Unique in this process, so the app can take a note back.
    pub id: u64,
    /// What the agent reads.
    pub text: String,
    /// How it appears in the project's feed.
    pub shown: String,
    /// The pictures attached to it (their copies in the project), for the feed's history.
    pub pictures: Vec<PathBuf>,
    /// The Just-ask answers the note's hand-over file carries (see [`RebuildRun::add_note`]), so
    /// they're marked told when the builder reads the note or when the after-turn path sends it.
    /// The raw note text stays in [`text`](Self::text), so a later run filters them by its mode.
    pub questions: Vec<AskedQuestion>,
    /// When the person added it: a note from before they stopped Ghidra doesn't start it again.
    pub added: std::time::SystemTime,
}

/// The note text with the latest Just-ask answers this mode may show. `skip` holds answers an
/// earlier waiting note already carries, so two notes don't repeat the same ones.
fn note_with_just_asked(text: String, ws: &Workspace, clean_room: bool, skip: &[AskedQuestion]) -> (String, Vec<AskedQuestion>) {
    let asked: Vec<AskedQuestion> =
        craft_anything_engine::questions::untold(ws, !clean_room).into_iter().filter(|q| !skip.iter().any(|s| same_question(s, q))).collect();
    if asked.is_empty() {
        return (text, asked);
    }
    (format!("{}{text}", just_asked(&asked)), asked)
}

/// A note is a new request, so Ghidra may be used again if the person stopped it before adding
/// the newest of `notes` (#948). A failed removal leaves it off, which the built-in engine
/// covers, so it's only logged.
fn resume_ghidra<'a>(ws: &Workspace, notes: impl IntoIterator<Item = &'a Note>) {
    let Some(asked) = notes.into_iter().filter(|n| !n.text.trim().is_empty()).map(|n| n.added).max() else { return };
    let_ghidra_run_again(&ws.root, asked);
}

/// A request made at `asked` (a message or a note): Ghidra may be used again for `project` if the
/// person stopped it before then (#948). Neither kind of request fails when that can't be done (the
/// stop's lock is busy, a file can't be removed): Ghidra stays off, the built-in engine covers it,
/// and it's logged.
fn let_ghidra_run_again(project: &std::path::Path, asked: std::time::SystemTime) {
    if let Err(e) = craft_anything_engine::tools::deep::resume_for(project, asked) {
        log::warn!("couldn't let Ghidra be used again for this project: {e}");
    }
}

fn same_question(a: &AskedQuestion, b: &AskedQuestion) -> bool {
    a.at_ms == b.at_ms && a.question == b.question
}

/// A conversation the project kept: in this run's mode, in the other mode, or both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct KeptHistory {
    /// A conversation is kept for this run's mode.
    in_mode: bool,
    /// A conversation is kept for the other mode (a saved session or a transcript).
    elsewhere: bool,
}

/// Whether a run without a new request is carrying on work already under way in this mode.
/// `history_in_mode` says the project has a conversation kept for this mode (an API transcript or
/// a coding agent's session); one from the other mode isn't carried on, so the run studies again.
fn is_carrying_on(opts: &RunOptions, history_in_mode: bool) -> bool {
    history_in_mode && (opts.continuing || opts.message.is_none())
}

/// Whether the project's `capture/` was made in this run's mode. A capture with no recorded mode
/// (a failed study, or one copied in) isn't usable: the run studies again. A capture from before
/// the mode was kept was recorded as Deep by the version-5 migration, like a saved session.
pub(super) fn capture_in_mode(ws: &Workspace, deep: bool) -> bool {
    ws.capture_dir().exists() && ws.manifest.capture_deep == Some(deep)
}

/// The mode a run starts in: the session's when it can be read, else the run's own choice, else
/// the saved setting. Shared with the queue, so it and the run agree about the capture.
pub(super) fn run_deep_mode(hub: &AiHub, opts: &RunOptions) -> bool {
    !hub.engine
        .try_session()
        .map(|s| s.clean_room())
        .or(opts.clean_room)
        .unwrap_or_else(|| !craft_anything_engine::Settings::load_from(&hub.settings_path()).deep_mode)
}

/// Whether a run starts by studying: its capture isn't from this mode, or the project's kept
/// conversation is for the other mode. A capture from the other mode must not be handed to this
/// run's builder. A follow-up with no conversation at all studies when the capture isn't usable;
/// with a usable one it keeps the old no-study path.
fn starts_with_study(opts: &RunOptions, kept: KeptHistory, usable_capture: bool) -> bool {
    !usable_capture || (!kept.in_mode && (opts.message.is_none() || kept.elsewhere))
}

/// A running (or finished) rebuild.
pub struct RebuildRun {
    rx: Receiver<RunEvent>,
    stop: CancelToken,
    inbox: Inbox,
    running: Arc<AtomicBool>,
    preview: Arc<Mutex<Option<StaticServer>>>,
    /// What the person added while it works; the agent reads them at its next step.
    notes: Arc<Mutex<Vec<Note>>>,
    /// The mode this run started in, so a note carries only the Just-ask answers that mode may see.
    clean_room: bool,
    /// The project's conversation, kept in its folder.
    feed: Arc<Mutex<feed::FeedLog>>,
    pub root: PathBuf,
    started: Instant,
    activity: Arc<activity::Activity>,
}

impl RebuildRun {
    /// Start a run on a worker thread. Fails fast (before any work) when no coding agent is set up.
    pub fn start(hub: &AiHub, ws: Workspace, mut opts: RunOptions) -> Result<RebuildRun, ToolError> {
        // The project as it is now. A run that waited in the queue, or one started as the project's
        // last run was ending, holds a copy from before that run's last saves (its session), and
        // everything below, the worker's saves included, works from this copy.
        let ws = Workspace::open(&ws.root).unwrap_or(ws);
        let queued = queued_request::restore(&ws, &mut opts)?;
        let run = Self::start_prepared(hub, ws.clone(), opts)?;
        queued_request::finished(&ws, queued.as_ref());
        Ok(run)
    }

    /// Start the snapshot already prepared by `RunSet`, which owns its queued-request cleanup.
    /// Reading the saved request again here could retire a newer request than the one starting.
    fn start_prepared(hub: &AiHub, mut ws: Workspace, mut opts: RunOptions) -> Result<RebuildRun, ToolError> {
        let cfg = hub.config();
        let entry = builder_backend(&cfg, opts.backend.as_deref().or_else(|| project_builder(&cfg, &ws)))?;
        // The person's choice of mode is a session setting. A run that waited its turn uses the mode
        // now, not the one when it was queued; a tool holds the session while it starts a run, so it
        // passes the mode instead, and the saved settings are the last fallback.
        let run_deep = run_deep_mode(hub, &opts);
        let clean_room = !run_deep;
        // A study is only carried on in the mode it was made in. A session kept in the other mode
        // may have read inside the original, and its capture must not be handed to this run.
        let saved_in_mode = ws.builder_session_in(run_deep);
        let transcript_in_mode = crate::context::load(&ws.transcript_path(), run_deep).is_some();
        let kept_without_api = KeptHistory {
            in_mode: saved_in_mode || transcript_in_mode,
            elsewhere: (ws.manifest.agent_session.is_some() && !saved_in_mode) || (ws.transcript_path().is_file() && !transcript_in_mode),
        };
        // From the same read of the settings as the builder, so a change between two reads can't
        // pair one entry's name with another's settings.
        let extractor_entry = cfg.roles.get(crate::config::role_key(Role::Extractor)).and_then(|n| cfg.get(n)).filter(|b| b.config.enabled).cloned();
        // Every run works in an engine of its own, in the mode it starts in. The app's session points
        // at one project at a time, so a run working in it beside another would send its files,
        // journal and asset spending to the other's project.
        let run_hub = hub.for_a_run(run_deep);
        run_hub.engine.session().carry_on_matching(ws.manifest.matching.is_some());
        let hub = &run_hub;
        // An API backend builds with our own agent loop and the Build tools; its conversation is
        // kept in the project and continued by follow-ups (a fresh build starts a new one).
        // The person's request as it reads now replaces the one a kept conversation began with,
        // before the builder's loop loads it (it keeps its own copy, saved over the file), so
        // compaction, which keeps the first message, keeps it too.
        let request_refreshed =
            entry.config.kind != BackendKind::AgentCli && kept_without_api.in_mode && refresh_request(&ws.transcript_path(), &ws.manifest.request);
        let api = match entry.config.kind {
            BackendKind::AgentCli => None,
            _ => {
                // A run carrying on keeps its transcript, so `ApiConversation::resumed` can tell
                // the run which conversation it continues. Only a genuinely fresh build (no
                // continuation and no study kept in this mode) starts a new one.
                let continuing = opts.continuing || (opts.message.is_none() && kept_without_api.in_mode);
                if !continuing && !ws.capture_dir().exists() {
                    crate::context::forget(&ws.transcript_path());
                }
                let notes = notes::notes_dir(&ws.inbox_dir());
                Some(hub.start_builder(&entry, opts.beginner, Some(ws.transcript_path()), run_deep, Some(notes), Some(ws.root.clone()))?)
            }
        };
        // A changed request is told like a follow-up from the person, with whatever they said now.
        if request_refreshed && api.is_some() {
            opts.message = Some(match opts.message.take().filter(|m| !m.trim().is_empty()) {
                Some(m) => format!("{REQUEST_CHANGED}\n\n{m}"),
                None => REQUEST_CHANGED.to_string(),
            });
        }
        // A chosen extractor (an API backend, e.g. Kimi K3) takes a game's files out after a fresh
        // study; the run only uses it in Deep mode on a game (see Worker::extract).
        let fresh = opts.message.is_none() || !capture_in_mode(&ws, run_deep);
        let extractor = match extractor_entry {
            Some(e) if fresh && e.config.kind != BackendKind::AgentCli && !clean_room => {
                crate::context::forget(&ws.records_dir().join(EXTRACT_TRANSCRIPT));
                Some((e.config.name.clone(), hub.start_extractor(&e, opts.beginner, Some(ws.records_dir().join(EXTRACT_TRANSCRIPT)))?))
            }
            _ => None,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = CancelToken::default();
        let quiet: Arc<AtomicBool> = Arc::default();
        let running = Arc::new(AtomicBool::new(true));
        let preview: Arc<Mutex<Option<StaticServer>>> = Arc::default();
        let notes: Arc<Mutex<Vec<Note>>> = Arc::default();
        let inbox = Inbox::new(ws.inbox_dir());
        // Notes an earlier run never handed over (the app closed while they waited, #1620) wait for
        // this run's builder; their old files go before the app can add any to this one.
        let carried = if opts.message.as_ref().is_some_and(|message| !message.trim().is_empty()) { opts.carried_notes.as_slice() } else { &[] };
        let left = notes::take_uncarried(&notes::notes_dir(&ws.inbox_dir()), carried);
        craft_anything_engine::inbox::clear_activity(&ws.inbox_dir());
        if !left.is_empty() {
            left_notes_are_a_request(&mut ws);
        }
        let root = ws.root.clone();
        // The project's conversation: the run keeps it in the folder as it goes.
        let feed = Arc::new(Mutex::new(feed::FeedLog::open(&ws)));
        if let Some(shown) = opts.shown.clone() {
            feed.lock().unwrap_or_else(PoisonError::into_inner).push(feed::FeedItem::User(feed::UserItem::new(shown, opts.shown_pictures.clone())));
        }
        // The play check's judge is the builder's own model, when it can look at pictures. A coding
        // agent opens the pictures itself.
        let play_check = hub
            .engine
            .try_session()
            .map(|s| s.settings.build.play_check)
            .unwrap_or_else(|| craft_anything_engine::Settings::load_from(&hub.settings_path()).build.play_check);
        // High accuracy mode's audit asks it too, pictures or not.
        let accurate =
            hub.engine.try_session().map(|s| s.accurate()).unwrap_or_else(|| craft_anything_engine::Settings::load_from(&hub.settings_path()).accurate_mode);
        let sees_pictures = entry.sees_pictures();
        let judge = (entry.config.kind != BackendKind::AgentCli && ((play_check && sees_pictures) || accurate))
            .then(|| match hub.build_model(&entry) {
                Ok(slot) => Some(Mutex::new(kinds::play::Judge { slot, prices: cfg.prices.clone(), sees_pictures })),
                Err(e) => {
                    log::warn!("The play check's judge couldn't start: {}", e.message);
                    None
                }
            })
            .flatten();
        // Small model mode's sessions run outside the builder's conversation, on the model the
        // project chose for them (the builder's unless it chose one), with swarm mode's workers.
        let small_model =
            ws.manifest.match_small_model.clone().filter(|_| entry.config.kind != BackendKind::AgentCli).and_then(|mode| {
                match small_model::start(&cfg, &entry, &mode, &|e| hub.build_model(e)) {
                    Ok(small) => Some(Mutex::new(small)),
                    Err(e) => {
                        log::warn!("Small model mode's model couldn't start: {}", e.message);
                        None
                    }
                }
            });
        let ctx = Worker {
            wake: opts.wake.clone(),
            engine: hub.engine.clone(),
            tx,
            stop: stop.clone(),
            quiet: quiet.clone(),
            preview: preview.clone(),
            seen: HashSet::new(),
            inbox: inbox.clone(),
            editor: None,
            notes: notes.clone(),
            feed: feed.clone(),
            assets: false,
            usage: Some(UsageClock { root: root.clone(), since: Instant::now() }),
            self_check: None,
            reset_progress_after_notes: false,
            taken_in_turn: Vec::new(),
            keys: hub.keys.clone(),
            kept_checks: Mutex::default(),
            judge,
            small_model,
        };
        // A pause asked from outside (`project_run_control`) is watched for here, so it lands
        // wherever the run is (the app, minimized or not, or the CLI) and whatever it's doing.
        watch_pause_requests(ws.inbox_dir(), stop.clone(), quiet, running.clone());
        let r2 = running.clone();
        let key_store = hub.keys.clone();
        std::thread::Builder::new()
            .name("rebuild".into())
            .spawn(move || {
                let mut ctx = ctx;
                let mut ws = ws;
                // A clone can run for hours: keep the computer from sleeping until it ends.
                let awake = craft_anything_platform::keep_awake();
                let _here = self_check::BuildingHere::new(&ws.root);
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ctx.load_asset_keys(&key_store);
                    ctx.run(&mut ws, entry, api, extractor, kept_without_api, &opts)
                }));
                let (ok, message, paused) = run_outcome(result, &mut ws);
                ctx.record_usage(None);
                // The CLI can exit as soon as it sees completion: release the helper while its
                // supervisor threads are still available to stop it.
                drop(awake);
                ctx.emit(RunEvent::Finished { ok, message, paused });
                r2.store(false, Ordering::SeqCst);
            })
            .map_err(|e| ToolError::internal(e.to_string()))?;
        let activity = feed.lock().unwrap_or_else(PoisonError::into_inner).activity();
        let run = RebuildRun { rx, stop, inbox, running, preview, notes, clean_room, feed, root, started: Instant::now(), activity };
        run.restore_left(left);
        Ok(run)
    }

    /// Notes an earlier run left, waiting again with files of their own: the builder takes them at
    /// its next step or after its turn, and a run that ends first hands them to the next one, as
    /// with any note. Each keeps the time it was added, so one from before a stop doesn't undo it.
    fn restore_left(&self, left: Vec<notes::Left>) {
        for n in left {
            let added = n.added.unwrap_or_else(std::time::SystemTime::now);
            self.add_note_at(n.text, n.shown, n.pictures, added);
        }
    }

    /// Add something while it works; the agent reads it at its next step, and only then does it
    /// join the feed (as `shown`, with `pictures`). Returns its id, to take it back with `unsend`
    /// until then.
    ///
    /// The hand-over file also carries the latest Just-ask answers this mode may show, so a
    /// hand-over that bypasses the next message (Claude Code's tool hook) still has the context.
    /// The in-memory text stays raw, and the answers are marked told only when the note is read or
    /// sent.
    pub fn add_note(&self, text: String, shown: String, pictures: Vec<PathBuf>) -> u64 {
        self.add_note_at(text, shown, pictures, std::time::SystemTime::now())
    }

    /// [`Self::add_note`] for a note the person added at `added` (one an earlier run left).
    fn add_note_at(&self, text: String, shown: String, pictures: Vec<PathBuf>, added: std::time::SystemTime) -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut file_text = text.clone();
        let mut questions = Vec::new();
        if !text.trim().is_empty() {
            // A note already waiting carries what it carries; this one adds only what's new.
            let waiting: Vec<AskedQuestion> = {
                let notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
                notes.iter().flat_map(|n| n.questions.iter().cloned()).collect()
            };
            if let Ok(ws) = Workspace::open(&self.root) {
                (file_text, questions) = note_with_just_asked(file_text, &ws, self.clean_room, &waiting);
            }
        }
        // Also left for an agent that takes notes at its next step; without it, after the turn.
        // The in-memory note keeps the raw text: if a later run takes it, that run filters the
        // answers by its own mode instead of inheriting this run's.
        let left = notes::Left { text: text.clone(), shown: shown.clone(), pictures: pictures.clone(), added: Some(added) };
        if let Err(e) = notes::hand_over(&notes::notes_dir(self.inbox.dir()), id, &file_text, Some(&left)) {
            log::warn!("A note waits for the builder's turn to end: {}", e.message);
        }
        self.notes.lock().unwrap_or_else(PoisonError::into_inner).push(Note { id, text, shown, pictures, questions, added });
        id
    }

    /// The notes still waiting for the agent, oldest first.
    pub fn waiting(&self) -> Vec<Note> {
        self.notes.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Take back a note the agent hasn't read yet; `None` once it has.
    pub fn unsend(&self, id: u64) -> Option<Note> {
        let mut notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
        let i = notes.iter().position(|n| n.id == id)?;
        let dir = notes::notes_dir(self.inbox.dir());
        // Taking its file back first means the agent can't claim it after this.
        if !notes::take_back(&dir, id) && notes::was_read(&dir, id) {
            return None;
        }
        Some(notes.remove(i))
    }

    /// How many notes are still waiting for the agent.
    pub fn queued(&self) -> usize {
        self.notes.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Notes the agent never got to (the run ended first), to send as the next message. Their
    /// raw text leaves the Just-ask answers to the next run's own mode and message.
    pub fn take_notes(&self) -> Vec<Note> {
        std::mem::take(&mut *self.notes.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn poll(&mut self) -> Vec<RunEvent> {
        self.rx.try_iter().collect()
    }

    /// The project's conversation as the run has it now, for showing a project that is already
    /// building. Events not yet polled are in it, so they're dropped from the queue.
    pub fn feed_now(&mut self) -> Vec<feed::FeedItem> {
        let feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        while self.rx.try_recv().is_ok() {}
        feed.items().to_vec()
    }

    /// Answer a question or approval card.
    pub fn answer(&self, id: &str, answer: &Answer) -> Result<(), ToolError> {
        self.answer_as(id, answer, &answer.as_text())
    }

    /// Answer a card; `shown` is how the answer appears in the project's feed.
    pub fn answer_as(&self, id: &str, answer: &Answer, shown: &str) -> Result<(), ToolError> {
        self.inbox.answer(id, answer)?;
        self.feed.lock().unwrap_or_else(PoisonError::into_inner).answered(id, shown);
        Ok(())
    }

    pub fn stop(&self) {
        self.stop.cancel();
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// When it began working (a queued run begins when its turn comes).
    pub fn started(&self) -> Instant {
        self.started
    }

    /// How long since the run last had anything to say. Cheap: safe to read while drawing.
    pub fn quiet_for(&self) -> Duration {
        self.activity.quiet_for()
    }

    /// What it's on now. Cheap: safe to read while drawing.
    pub fn activity_now(&self) -> activity::ActivityNow {
        self.activity.now()
    }

    /// How many lines of its activity are at hand for [`RebuildRun::activity_lines`].
    pub fn activity_len(&self) -> usize {
        self.activity.len()
    }

    /// Some of its latest activity. Cheap: safe to read while drawing.
    pub fn activity_lines(&self, range: std::ops::Range<usize>) -> Vec<activity::ActivityLine> {
        self.activity.lines_in(range)
    }

    /// The file with all of it.
    pub fn activity_log(&self) -> PathBuf {
        craft_anything_engine::workspace::records_in(&self.root).join(craft_anything_engine::workspace::ACTIVITY_LOG)
    }

    pub fn preview_url(&self) -> Option<String> {
        self.preview.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(StaticServer::url)
    }
}

impl Drop for RebuildRun {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Serve a workspace's built site for previewing (without running the workflow).
pub fn preview(ws: &Workspace) -> Result<StaticServer, ToolError> {
    let site = site_dir(&ws.app_dir()).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, "There's no built website to show yet.").with_remediation("Ask for a rebuild, or open the project folder.")
    })?;
    serve_dir(&site).map_err(|e| ToolError::io(site.display(), e))
}

/// Deep mode on a program requires decompiling, so a build turn that ends without the builder
/// ever having decompiled in this project gets [`DECOMPILE_FIRST`] (once per run). A decompile in
/// an earlier run counts: each request from the person starts a new run.
fn needs_decompile_reminder(deep: bool, manifest: &craft_anything_engine::workspace::Manifest) -> bool {
    deep && matches!(manifest.target, TargetRef::Local { .. }) && !manifest.decompiled
}

/// Deep builds think at `high` unless the person set a level ([`crate::prompt::choose_effort`]); a
/// level set lower for the backend is kept, and said, once a run: Opus rebuilt SCZ at `medium`
/// for 23 hours, reading little of the code.
fn deep_effort_note(entry: &crate::BackendEntry, deep: bool) -> Option<String> {
    let set = entry.options.effort.filter(|e| deep && *e < crate::model::Effort::High)?;
    let name = &entry.config.name;
    Some(format!(
        "{name} thinks at {} effort (its effort setting). Reading a program's code in Deep mode goes better at high: set effort = \"high\" for {name}, or leave it unset.",
        set.as_str()
    ))
}

/// Claude through its API builds in our own loop; Claude Code, when it's installed, brings its own
/// file tools, context handling and caching. The same model built SCZ far further through Claude
/// Code than through the API, so a build on the API says it's there (nothing is changed for the
/// person).
fn claude_code_note(entry: &crate::BackendEntry, claude_code_found: bool) -> Option<String> {
    (entry.config.kind == crate::BackendKind::Anthropic && claude_code_found).then(|| {
        format!(
            "{} builds through the Claude API here. Claude Code is installed too: as the builder (add it in Settings → AI, then choose it for this project) it brings its own file tools, context handling and caching.",
            entry.config.name
        )
    })
}

/// The model that built the project until now, when it isn't `model` and something was built:
/// a model taking over a build.
fn taken_over_from(m: &craft_anything_engine::workspace::Manifest, model: &str) -> Option<String> {
    let before = m.built_with_model.as_deref().map(str::trim).filter(|b| !b.is_empty())?;
    (before != model.trim() && !m.checks.is_empty()).then(|| before.to_string())
}

/// What a model taking over a build is asked first: a SCZ build's local model left wrong premises
/// in its notes (the shipped map instead of the account's, a tick of 1/24 s instead of 24 ms, a HUD
/// the original doesn't have), and Opus built on them for days.
fn premises_check(before: &str, deep: bool) -> String {
    let against = if deep {
        "the original itself: its code (native_function_pseudocode) or its own files (original/<path>)"
    } else {
        "the evidence in capture/ and reference/ and what the person said"
    };
    format!(
        "You're taking over this build from another model ({before}). Its code, notes and checklist may rest on premises it never checked. \
Before you build on them: list the main things the build assumes about the original (which of its files it reads, sizes, timings and units, \
what each screen shows and what's on it), check each against {against}, and record each with core_finding_record as confirmed or wrong, \
with its evidence. Fix what's wrong first, then carry on.\n\n"
    )
}

/// The key in [`Worker::seen`] that marks the Deep-mode fallback note as said in this run.
const SAID_DEEP_FALLBACK: &str = "said:deep-fallback";

/// The feed's note when Deep mode reads code with the built-in decompiler although Ghidra is
/// installed: a broken Ghidra project left a week of SCZ builds reading rough pseudo-C unnoticed.
fn deep_fallback_note(why: &str) -> String {
    format!(
        "Deep mode isn't decompiling with Ghidra: {why} The builder is reading the built-in decompiler's rougher output, and that doesn't count as decompiling. Check Ghidra in Settings → Engines, or restart the build to try it again."
    )
}

/// The tools picked for the builder's current message, which its tool server lists
/// (`crate::tool_pick`; format in `engine::tool_selection`). Written only by the run.
pub(crate) const TOOL_SELECTION_FILE: &str = "tool-selection.json";

struct Worker {
    /// Told after each event.
    wake: Wake,
    engine: Arc<Engine>,
    tx: Sender<RunEvent>,
    stop: CancelToken,
    /// A pause asked from outside, waiting for the builder's reply in hand ([`watch_pause_requests`]).
    quiet: Arc<AtomicBool>,
    preview: Arc<Mutex<Option<StaticServer>>>,
    seen: HashSet<String>,
    inbox: Inbox,
    /// The game engine's editor for this run (Unity, Unreal or Godot stacks).
    editor: Option<PathBuf>,
    notes: Arc<Mutex<Vec<Note>>>,
    feed: Arc<Mutex<feed::FeedLog>>,
    /// An asset provider's key is set up, so the builder can generate pictures and 3D models if the
    /// project allows it.
    assets: bool,
    /// Where this run adds its working time, tokens and cost (`None` in tests that don't build).
    usage: Option<UsageClock>,
    /// The kind and bar the builder's own checks (`rebuild_check`) are judged by, once known.
    self_check: Option<(Arc<dyn kinds::TargetKind>, f64)>,
    /// A hook consumed a new request; persist its reset only after the builder finishes.
    reset_progress_after_notes: bool,
    /// Notes the builder's hook took during the turn under way. If that turn ends with its
    /// conversation lost or too long, they go to the new one (review of #2043).
    taken_in_turn: Vec<Note>,
    /// The backends' stored keys, for an agent CLI that asks the host to authenticate (Devin).
    keys: crate::keys::KeyStore,
    /// The last check round in which everything worked, kept while nothing it looks at changes.
    kept_checks: Mutex<kept_check::KeptChecks>,
    /// The builder's own model, judging the play check's pictures (an API builder that sees
    /// pictures, when the play check is on).
    judge: Option<Mutex<kinds::play::Judge>>,
    /// The builder's model for instruction matching's small model mode, when the project has it
    /// on and the builder is an API backend: each function gets a session of its own on it.
    small_model: Option<Mutex<small_model::SmallModel>>,
}

/// The project a run records its usage in, and when it last did.
struct UsageClock {
    root: PathBuf,
    since: Instant,
}

/// How often a long agent turn saves the time worked so far, so a crash loses little of it.
const USAGE_FLUSH: Duration = Duration::from_secs(60);

/// How long a turn that ends early waits for the session to show what its finished tools wrote.
const LEAVING_REFRESH_WAIT: Duration = Duration::from_secs(2);

/// How often one turn is tried again at a rate limit before the build stops (#2379). Each try of a
/// coding agent can cost tokens, so it ends even when the service never says the limit can't lift.
const RATE_LIMIT_TRIES: u64 = 15;
/// Tries at a rate limit that wait only as long as the service asks; later ones wait at least as
/// long as without its advice, so a service asking for a second doesn't use the tries up at once.
const RATE_LIMIT_ADVISED: u64 = 3;
/// The longest wait, in seconds, between tries at a rate limit unless the service asks for more.
const RATE_LIMIT_WAIT: u64 = 5 * 60;

/// Record `e` in the feed, send it and wake the window, under one lock.
fn emit_event(feed: &Mutex<feed::FeedLog>, tx: &Sender<RunEvent>, wake: &Wake, e: RunEvent) {
    let mut feed = feed.lock().unwrap_or_else(PoisonError::into_inner);
    feed.record(&e);
    let _ = tx.send(e);
    drop(feed);
    wake.call();
}

/// The sessions saved Claude Code `--resume`/`-r` arguments name, in order.
fn configured_resumes(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--resume" || arg == "-r" {
            if let Some(id) = rest.next() {
                out.push(id.as_str());
            }
        } else if let Some(id) = arg.strip_prefix("--resume=") {
            out.push(id);
        }
    }
    out
}

/// Whether saved Claude Code arguments ask for the most recent conversation (`-c`/`--continue`).
fn configured_continues(args: &[String]) -> bool {
    args.iter().any(|a| a == "--continue" || a == "-c")
}

/// Refuse saved Claude Code arguments that would continue the project's Deep session in Clean
/// room: a `--resume` of its id or a `--continue`/`-c` of the latest conversation bypasses the
/// mode filter and carries what that session read.
fn refuse_deep_session_reuse_in_clean_room(ws: &Workspace, model: &str, args: &[String], deep: bool) -> Result<(), ToolError> {
    if deep || !crate::cli_agents::adapter_for(model).ids().contains(&"claude-code") {
        return Ok(());
    }
    let Some(saved) = ws.manifest.agent_session_for(model).filter(|_| ws.manifest.agent_session_deep.unwrap_or(true)) else {
        return Ok(());
    };
    if configured_resumes(args).contains(&saved) {
        return Err(ToolError::new(
            ErrorCode::BadSettings,
            format!("The saved Claude Code arguments resume session {saved}, which was saved in Deep mode, so this Clean room run is refused: that session may have read inside the original."),
        )
        .with_remediation(format!("Remove `--resume {saved}` from the Claude Code backend's extra arguments (config.toml), or run this in Deep mode.")));
    }
    if configured_continues(args) {
        return Err(ToolError::new(
            ErrorCode::BadSettings,
            "The saved Claude Code arguments continue the most recent conversation, which may be this project's Deep session, so this Clean room run is refused: that session may have read inside the original.",
        )
        .with_remediation("Remove `--continue`/`-c` from the Claude Code backend's extra arguments (config.toml), or run this in Deep mode."));
    }
    Ok(())
}

impl Worker {
    /// Add the time worked since the last record (and an agent turn's tokens and reported cost)
    /// to the project's usage.json. A question can add its own cost at the same time; a failure is
    /// logged and the build carries on.
    fn record_usage(&mut self, turn: Option<&AgentEvent>) {
        let Some(clock) = self.usage.as_mut() else { return };
        let ms = u64::try_from(clock.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        clock.since = Instant::now();
        let saved = ProjectUsage::update(&clock.root, |u| {
            u.work_ms = u.work_ms.saturating_add(ms);
            if let Some(AgentEvent::TurnDone { input_tokens, output_tokens, tokens_unknown, cost_usd, cost_is_estimate, .. }) = turn {
                u.tokens_incomplete |= *tokens_unknown;
                u.add_turn(*input_tokens, *output_tokens, *cost_usd, *cost_is_estimate);
                // The turn is in the totals now.
                u.turn = None;
            }
        });
        if let Err(e) = saved {
            log::warn!("Couldn't save the project's usage in {}: {}", clock.root.display(), e.message);
        }
    }

    /// The turn so far, saved as it goes ([`AgentEvent::Progress`]): in the lz4 run usage.json
    /// said 0 tokens through a 6.5-hour turn, so neither the person nor anything else could see the
    /// context filling.
    fn record_progress(&mut self, input: u64, output: u64, context: u64) {
        let Some(clock) = self.usage.as_ref() else { return };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let saved = ProjectUsage::update(&clock.root, |u| {
            u.turn = Some(craft_anything_engine::workspace::TurnSoFar { input_tokens: input, output_tokens: output, context_tokens: context, updated_ms: now });
        });
        if let Err(e) = saved {
            log::warn!("Couldn't save the turn's usage in {}: {}", clock.root.display(), e.message);
        }
    }

    /// Recorded and sent under one lock, so [`RebuildRun::feed_now`] sees each event once.
    fn emit(&self, e: RunEvent) {
        emit_event(&self.feed, &self.tx, &self.wake, e);
    }

    fn step(&self, ws: &mut Workspace, step: Step, status: Status, text: &str) -> Result<(), ToolError> {
        self.stop.check()?;
        ws.set_status(status, text)?;
        self.emit(RunEvent::Step { step, text: text.to_string() });
        Ok(())
    }

    fn call(&self, tool: &str, params: Value) -> Result<ToolOutput, ToolError> {
        self.stop.check()?;
        // The person started this run for this target, which is the consent for opening it.
        let opts = CallOptions::new(Caller::Ui).with_consent(craft_anything_engine::Consent::Granted).with_cancel(self.stop.clone());
        // Said as it happens, so a long step shows what it's doing and the feed counts it.
        let call_id = format!("run-{tool}");
        self.emit(RunEvent::Agent(AgentEvent::ToolStarted { call_id: call_id.clone(), tool: tool.to_string(), input: Value::Null }));
        let result = self.engine.call(tool, params, opts);
        // A failure says why, so the activity log names more than "FAIL" (an audit's retried
        // pseudo-C call once left no trace of what went wrong).
        let summary = result.as_ref().err().map(|e| e.message.clone()).unwrap_or_default();
        self.emit(RunEvent::Agent(AgentEvent::ToolFinished { call_id, tool: tool.to_string(), ok: result.is_ok(), summary, evidence_id: None }));
        result
    }

    /// An API backend's builder runs its tools in this session, not in a tool server that loads the
    /// keys itself (#923). Read on the worker because the keychain can block, and for each run so a
    /// key saved outside the app since the last one counts. They're shared with the app's engine
    /// and the runs beside it, so a key saved or removed in any of them updates all
    /// ([`Engine::load_asset_keys`]), and keys read before a change can't land after it. What the
    /// brief says about assets comes from the same read, so the two agree.
    fn load_asset_keys(&mut self, store: &crate::KeyStore) {
        let mut session = self.engine.session();
        session.label("Load the asset keys");
        let providers = session.ext.get::<craft_anything_engines::assets::AssetProviders>().map(|p| p.as_ref().clone()).unwrap_or_default();
        let image_apis = session.settings.assets.image_apis.clone();
        let keys = self.engine.load_asset_keys(&mut session, || crate::keys::asset_keys(store, &providers, &image_apis));
        // The brief offers the built-in models, so a key for another provider doesn't count; a
        // picture server of the person's own counts once it's chosen, with or without a key.
        let own_pictures = session.settings.assets.picture_model().is_ok_and(|m| m.provider == craft_anything_engines::assets::openai_images::ID);
        self.assets = own_pictures || keys.get(craft_anything_engines::assets::fal::ID).is_some();
    }

    /// The engine whose session the app shows: the app's, beside a run with an engine of its own.
    fn shown(&self) -> Arc<Engine> {
        self.engine.app().unwrap_or_else(|| self.engine.clone())
    }

    /// Point the engine at this workspace: its investigation project and inbox. A run with an
    /// engine of its own opens the project in the app's session too, for what the app shows, as
    /// a run in that session does. Not its inbox: none of this run's tools ask there, and a run
    /// working in the app's session beside it would post its questions to this project (#943).
    fn attach(&self, ws: &Workspace) -> Result<(), ToolError> {
        let dir = ws.investigation_dir();
        let project = Project::open(&dir).or_else(|_| Project::create(&dir, &ws.manifest.name, Purpose::default()))?;
        if let Some(app) = self.engine.app() {
            app.session().open_project(project.clone())?;
        }
        let mut s = self.engine.session();
        s.open_project(project)?;
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        s.ext.insert(Arc::new(craft_anything_engine::tools::build_tools::AfterBuild(Arc::new(kinds::os::after_build))));
        drop(s);
        // The standards this version checks, for the builder to read; a run goes on without them.
        if !ws.manifest.own_project()
            && let Err(e) = kinds::lint::write_standards(ws)
        {
            log::warn!("Couldn't write the code standards into the project: {}", e.message);
        }
        Ok(())
    }

    /// The prompt for notes the person added while the agent worked, if there are any, and the
    /// Just-ask answers it carries so they're marked told once the turn finishes.
    fn added(&self, ws: &mut Workspace, deep: bool, sees_pictures: bool) -> Option<(String, Vec<AskedQuestion>)> {
        let mut notes = std::mem::take(&mut *self.notes.lock().unwrap_or_else(PoisonError::into_inner));
        if notes.is_empty() {
            return None;
        }
        // They go in this message, so no hook hands them over again.
        let dir = notes::notes_dir(&ws.inbox_dir());
        for n in &notes {
            notes::forget(&dir, n.id);
        }
        notes.retain(|n| !n.text.trim().is_empty());
        if notes.is_empty() {
            return None;
        }
        resume_ghidra(ws, &notes);
        for n in &notes {
            self.emit(RunEvent::Note { shown: n.shown.clone(), pictures: n.pictures.clone() });
        }
        // A cancelled step can't be reported, but the notes go in either way.
        let _ = self.step(ws, Step::Build, Status::Building, "Reading what you added…");
        let attached: Vec<AskedQuestion> = notes.iter().flat_map(|n| n.questions.iter().cloned()).collect();
        // A note taken before the person asked something carries no answer for it; put the
        // remaining ones before the notes so the builder has both in this turn.
        let extra: Vec<AskedQuestion> =
            craft_anything_engine::questions::untold(ws, deep).into_iter().filter(|q| !attached.iter().any(|a| same_question(a, q))).collect();
        let mut questions = attached;
        questions.extend(extra);
        let context = just_asked(&questions);
        let texts: Vec<String> = notes.into_iter().map(|n| n.text).collect();
        Some((context + &added_prompt(&texts) + &pictures_reminder(ws, sees_pictures), questions))
    }

    /// Decides an ACP builder's permission requests with the same policy Claude Code's approval
    /// tool uses: allowed, refused, or asked of the person through this project's inbox.
    fn approver(&self, ws: &Workspace) -> crate::cli_agents::acp::Approver {
        let inbox = ws.inbox_dir();
        let (auto_mode, clean_room) = {
            let s = self.engine.session();
            (s.settings.auto_mode, s.clean_room())
        };
        let stop = self.stop.clone();
        Arc::new(move |tool: &str, input: &Value| {
            let r = craft_anything_engine::tools::interaction_tools::approve_with(
                Some(Inbox::new(inbox.clone())),
                auto_mode,
                clean_room,
                tool,
                input,
                &|| stop.is_cancelled(),
                &mut || {},
            );
            matches!(r, Ok(Ok(())))
        })
    }

    /// The editor for a game-engine stack. An engine that isn't ready stops the run before any
    /// work, with the way to get it.
    fn find_editor(&self, stack: &str) -> Result<Option<PathBuf>, ToolError> {
        let Some(b) = game::Builder::from_stack(stack).filter(|b| *b != game::Builder::Rust) else { return Ok(None) };
        let store = self.engine.session().settings.engine_store_dir();
        let inv = game::inventory(&game::Places::here(store));
        match inv.best(b) {
            Some(i) if inv.ready(b) => Ok(Some(i.program.clone())),
            _ => Err(ToolError::new(ErrorCode::BadSettings, format!("{} isn't ready on this computer yet.", b.name())).with_remediation(
                "Get it (Settings → Engines in the app), or pick another engine (\"Build with\" in the app, --build-with in the CLI) and start again.",
            )),
        }
    }

    /// How the builder's agent runs. Reads the session once: a lock taken twice in one statement
    /// is held by the first until the statement ends, and the second then waits forever. A saved
    /// Claude `--resume` that would continue the project's Deep session in Clean room is refused.
    fn agent_spec(&self, ws: &Workspace, entry: &crate::BackendEntry, opts: &RunOptions) -> Result<CliSpec, ToolError> {
        let (deep, bar, config_dir, targets) = {
            let session = self.engine.session();
            let bar = if session.matching() {
                crate::cli_agents::RunBar::Matching
            } else if session.accurate() {
                crate::cli_agents::RunBar::Accurate
            } else {
                crate::cli_agents::RunBar::Ordinary
            };
            (!session.clean_room(), bar, session.config_dir(), session.shared_targets())
        };
        refuse_deep_session_reuse_in_clean_room(ws, &entry.config.model, &entry.options.args, deep)?;
        Ok(CliSpec {
            builder: Some(Builder { investigation: Some(ws.investigation_dir()), inbox: ws.inbox_dir() }),
            deep,
            bar,
            targets,
            logs: Some(crate::failure_log::dir_in(&config_dir)),
            key: crate::cli_agents::acp::key_for(&self.keys, &entry.config.model, &entry.config.name, entry.config.kind),
            cost_totals: Some(crate::cli_agents::claude_cost::path_in(&config_dir)),
            resume: ws.manifest.agent_session_for_mode(&entry.config.model, deep).map(str::to_string),
            preamble: Some(
                "You work inside Craft Anything for a person who doesn't code. The message below is your task.

"
                .into(),
            ),
            adapters: opts.adapters.clone(),
            ..CliSpec::new(entry.config.clone(), entry.options.clone(), opts.beginner, Some(ws.root.clone()))
        })
    }

    /// The builder's conversation: the API loop, or the coding agent `spec` describes. With
    /// `pick_tools` on, each message first picks the tools it's offered (`tool_pick`): the API
    /// loop offers the pick itself, and a coding agent's tool server lists it from the project's
    /// [`TOOL_SELECTION_FILE`]. A tool server on another computer can't read that file, so a
    /// remote coding agent is offered its tools as usual, and the feed says so.
    fn builder_agent(
        &self,
        ws: &Workspace,
        entry: &crate::BackendEntry,
        api: Option<crate::agent::ApiConversation>,
        mut spec: CliSpec,
        remote: bool,
        kind_tools: &[&str],
    ) -> Box<dyn Conversation> {
        use crate::tool_pick::{self, SelectionSink};
        let catalog = tool_pick::catalog(self.engine.registry(), !spec.deep, None);
        if let Some(note) = deep_effort_note(entry, spec.deep) {
            self.emit(RunEvent::Agent(AgentEvent::Status { text: note }));
        }
        let claude_code = entry.config.kind == crate::BackendKind::Anthropic && crate::cli_agents::find_program("claude").is_some();
        if let Some(note) = claude_code_note(entry, claude_code) {
            self.emit(RunEvent::Agent(AgentEvent::Status { text: note }));
        }
        let plan = tool_pick::plan_for(entry, catalog.len());
        let budget = plan.budget;
        if let Some(note) = plan.note {
            self.emit(RunEvent::Agent(AgentEvent::Status { text: note }));
        }
        // The offer leaves room for search_tools and call_tool, which reach the tools it leaves out.
        let picks = plan.limit.filter(|l| catalog.len() > *l).map(tool_pick::pick_size);
        // A Deep build of a program keeps the tools it reads the original with.
        let program = matches!(ws.manifest.target, TargetRef::Local { .. });
        let accurate = self.engine.session().accurate();
        let dotnet = accurate && matches!(&ws.manifest.target, TargetRef::Local { path } if tool_pick::is_dotnet(path));
        // The tools the person chose to always offer in this project come first (`always_tools`).
        let mut kit = ws.manifest.always_tools.clone();
        kit.extend(tool_pick::kit_for(spec.deep, program, accurate, dotnet));
        if program && self.engine.session().matching() {
            kit.extend(tool_pick::MATCHING_KIT.iter().map(|s| s.to_string()));
        }
        // The kind's own tools (an OS build's boot) are always offered, whatever the budget.
        let mut required: Vec<String> = kind_tools.iter().map(|t| t.to_string()).collect();
        // Instruction matching starts each function's C from the decompiler's ([`HEAD_START`]):
        // kept whatever the budget, as the kit's tools aren't (FDNY's Qwen builder wasn't offered
        // it, and translated D3DDrv.dll from its disassembly by hand).
        //
        // [`HEAD_START`]: kinds::matching::HEAD_START
        if program && self.engine.session().matching() {
            required.extend(tool_pick::MATCHING_REQUIRED.iter().map(|s| s.to_string()));
        }
        // One list for the whole run (`tool_pick::offer`), so the prompt starts the same each time.
        let offer = |limit: usize| {
            let tools = tool_pick::offer(&catalog, limit, &required, &kit, budget);
            self.emit(RunEvent::Agent(AgentEvent::Status {
                text: format!(
                    "Offering {} of {} tools for the whole build: the ones it always keeps, then the ones builders use most. search_tools and call_tool reach the rest.",
                    tools.len(),
                    catalog.len()
                ),
            }));
            tools
        };
        match api {
            Some(mut a) => {
                a.require_tools(required.clone());
                if let (Some(limit), Some(picked)) = (picks, a.take_tool_picking()) {
                    // A shared set can't refuse.
                    let _ = tool_pick::SharedSink(picked).apply(&offer(limit));
                }
                Box::new(a)
            }
            None => match picks {
                Some(_) if remote => {
                    self.emit(RunEvent::Agent(AgentEvent::Status {
                        text: format!("{} runs on another computer, so its tools can't be limited: it's offered them all.", entry.config.name),
                    }));
                    crate::cli_agents::builder_conversation(spec, self.approver(ws))
                }
                Some(limit) => {
                    let path = ws.records_dir().join(TOOL_SELECTION_FILE);
                    match tool_pick::FileSink(path.clone()).apply(&offer(limit)) {
                        Ok(()) => spec.tool_selection = Some(path),
                        Err(e) => self.emit(RunEvent::Agent(AgentEvent::Status {
                            text: format!("Couldn't save the list of tools to offer ({}), so {} is offered them all.", e.message, entry.config.name),
                        })),
                    }
                    crate::cli_agents::builder_conversation(spec, self.approver(ws))
                }
                None => crate::cli_agents::builder_conversation(spec, self.approver(ws)),
            },
        }
    }

    /// The whole run: checks the builder can start, studies a new project, then builds and checks
    /// in rounds until it's good enough or the rounds run out. A coding agent's saved session is
    /// put back from the project first when this computer doesn't have it, and the project keeps
    /// a copy after every turn; when it can't be resumed, a new one starts from the brief and what
    /// the project kept. Returns the summary shown when it's ready.
    fn run(
        &mut self,
        ws: &mut Workspace,
        entry: crate::BackendEntry,
        api: Option<crate::agent::ApiConversation>,
        extractor: Option<(String, crate::agent::ApiConversation)>,
        kept_without_api: KeptHistory,
        opts: &RunOptions,
    ) -> Result<String, ToolError> {
        let mut progress = BuildProgress::load(&ws.root)?;
        *self.kept_checks.lock().unwrap_or_else(PoisonError::into_inner) = kept_check::KeptChecks::from_saved(&progress, ws);
        let mut progress_available = true;
        let mut fingerprints = AppFingerprintCache::default();
        // Try again has no message. Only an explicit new request starts another attempt on
        // unchanged files; restarting the app or resuming a paused run keeps the saved count.
        if opts.message.as_deref().is_some_and(|m| !m.trim().is_empty()) {
            progress.reset();
            progress.save(&ws.root)?;
            // Ghidra, if the person stopped it for this project, may be used again (#948).
            let_ghidra_run_again(&ws.root, opts.asked);
        }
        // Fail before any work when the agent's tools are missing or it can't sign in.
        let remote_host = entry.config.ssh_host.as_deref().map(str::trim).filter(|h| !h.is_empty());
        let remote = remote_host.is_some();
        if api.is_none() {
            let adapter = opts.adapters.for_backend(&entry.config.model, &entry.options);
            if let Some(host) = remote_host {
                adapter.check_remote_tool_server(host, &self.stop)?;
                // The settings check may be slow (one ssh read), so it follows the run's stop.
                let stop = crate::model::Stop::for_tool(self.stop.clone());
                adapter.check_remote_options(&entry.options, host, &stop)?;
            } else {
                crate::cli_agents::check_builder_tools(adapter.as_ref(), &entry.config.model, &entry.options, &ws.root, &self.stop)?;
                let program = crate::cli_agents::program_of(&entry.config, &entry.options)?;
                // A saved path that's gone (an update moved it) or would start the wrong app runs another program: say which (#721).
                if let Some(saved) = crate::cli_agents::replaced_program(&entry.options, &program) {
                    self.emit(RunEvent::Agent(AgentEvent::Status {
                        text: format!("Settings → AI names {saved}, but {program} runs instead. To use a different one, choose it in Settings → AI."),
                    }));
                }
                if adapter.signed_in(&program) == Some(false) {
                    return Err(ToolError::new(ErrorCode::BadSettings, not_signed_in(&entry.config.model, adapter.signed_in_before()))
                        .with_remediation(adapter.sign_in_fix().unwrap_or_default()));
                }
            }
        }
        self.attach(ws)?;
        let run_deep = !self.engine.session().clean_room();
        std::fs::create_dir_all(ws.app_dir()).map_err(|e| ToolError::io(ws.app_dir().display(), e))?;
        let no_kind = || {
            ToolError::new(ErrorCode::BadSettings, "No kind of project matches this request.")
                .with_remediation("Describe what to make: a website, an app or a game.")
        };
        if ws.manifest.stack.is_empty() {
            ws.manifest.stack = project::first_stack(&opts.kinds, ws, run_deep).ok_or_else(no_kind)?.to_string();
            ws.save()?;
        }
        let kind = opts.kinds.detect(&ws.manifest.request, &ws.manifest.target, &ws.manifest.stack).ok_or_else(no_kind)?;
        self.self_check = Some((kind.clone(), opts.good_enough));
        let kind = kind.as_ref();
        self.editor = self.find_editor(&ws.manifest.stack)?;
        // A new build whose stack's program is missing would learn so only at its first check,
        // after a whole turn (#1837). A project already in app/ isn't stopped: the person may
        // have moved it to another stack, which the recorded one doesn't show. An API builder over
        // SSH builds here, so only a coding agent on the other computer skips it.
        if !study::tools_run_remotely(remote, api.is_some()) && stacks::toolchain_in(&ws.app_dir()).is_none() {
            missing_program_stop(&ws.manifest.stack, |p| craft_anything_platform::which(p).is_some())?;
        }
        // Every project is laid out the same way: what's out of place is said where the person sees
        // it, and the builder's brief has it sort the loose files first.
        let layout = craft_anything_engine::tools::project_layout::problems(ws);
        if !layout.is_empty() {
            self.emit(RunEvent::Step { step: Step::Build, text: format!("Project layout: {}", layout.join(" ")) });
        }
        let api_resumed = api.as_ref().is_some_and(crate::agent::ApiConversation::resumed);
        let kept = KeptHistory { in_mode: kept_without_api.in_mode || api_resumed, elsewhere: kept_without_api.elsewhere };
        let carrying_on = is_carrying_on(opts, kept.in_mode);
        let first = starts_with_study(opts, kept, capture_in_mode(ws, run_deep));
        if first {
            self.study(ws, kind, run_deep)?;
            if let Some((name, ex)) = extractor {
                self.extract(ws, kind, &name, ex)?;
            }
        } else {
            // An API builder over SSH still calls tools in this process, so only a coding agent
            // on the other computer has a tool server this one can't hand the program to.
            self.reopen_target(ws, kind, study::tools_run_remotely(remote, api.is_some()), run_deep)?;
        }
        // A coding agent resumes its own session; our loop resumes its kept transcript.
        let resumable = api.as_ref().is_none_or(crate::agent::ApiConversation::resumed);
        let api_loop = api.is_some();
        // Agent apps open pictures with their Read tool; the API loop sends a picture its builder
        // reads only to a model marked as able to see (`vision`), and tells any other what to use.
        let sees_pictures = !api_loop || entry.sees_pictures();
        // A session another coding agent saved can't be continued by this one (#469).
        if !api_loop && ws.manifest.agent_session_by.as_deref() != Some(entry.config.model.as_str()) {
            ws.manifest.agent_session = ws.manifest.agent_session_for(&entry.config.model).map(str::to_string);
            ws.manifest.agent_session_by = Some(entry.config.model.clone());
            if ws.manifest.agent_session.is_none() {
                ws.manifest.agent_session_deep = None;
            }
            ws.save()?;
        }
        // The run's mode comes from the same read as the resume decision: a settings change while
        // the run starts can't make the brief, the tool server and the recorded session disagree.
        let spec = self.agent_spec(ws, &entry, opts)?;
        let deep = spec.deep;
        // A session from the other mode is not resumed (it may have read the original there),
        // so the builder needs the brief as if it had none.
        let resumed = spec.resume.is_some();
        // A coding agent on this computer whose session the project keeps a copy of (#451).
        let keeper = (!api_loop && !remote).then(|| opts.adapters.for_backend(&entry.config.model, &entry.options));
        if resumed && let Some(a) = &keeper {
            self.restore_session(ws, a.as_ref());
        }
        self.step(ws, Step::Build, Status::Building, "Getting the builder ready…")?;
        // A coding agent that never saved a session starts over, so it needs the brief.
        let has_history = resumable && (api_loop || resumed);
        let mut agent = self.builder_agent(ws, &entry, api, spec, remote, kind.builder_tools());
        // The builder's tool server is started in this run's mode (`--deep` or `--clean-room`).
        let s = self.engine.session();
        let ghidra = s.settings.ghidra_launcher().is_some();
        let accurate = s.accurate();
        // Instruction matching on a program: held to the project's own goal and stall limit,
        // recorded now if it had none (or this run was given its own).
        let matching = s.matching() && matches!(ws.manifest.target, TargetRef::Local { .. }) && !ws.manifest.own_project();
        let match_goal = s.match_goal_for(ws.manifest.matching);
        let image_model = s.settings.assets.picture_model().ok();
        drop(s);
        if matching && ws.manifest.matching != Some(match_goal) {
            ws.set_person(|m| m.matching = Some(match_goal))?;
        }
        // Small model mode needs the builder's model to itself: said when it can't have it.
        if matching && ws.manifest.match_small_model.is_some() {
            let text = match (&self.small_model, api_loop) {
                (Some(_), _) => {
                    "Small model mode is on: the model only translates functions to C, one at a time, each in a session of its own. Craft Anything makes the split and does the file work itself, and the later steps (grouping functions into files, the build system and other whole-program work) are skipped. Your latest message goes to every function's session, until you send another."
                }
                (None, false) => {
                    "Small model mode is on, but this build's builder is a coding agent app, which runs its own conversation, so the builder carries on in one conversation. Choose an API backend as the builder for small model mode."
                }
                (None, true) => "Small model mode is on, but its model couldn't be started, so the builder carries on in one conversation.",
            };
            self.emit(RunEvent::Agent(AgentEvent::Status { text: text.to_string() }));
        }
        // Which model built it before this run, recorded now for the next one.
        let model = entry.config.model.trim().to_string();
        let taken_over = taken_over_from(&ws.manifest, &model);
        if !model.is_empty() && ws.manifest.built_with_model.as_deref() != Some(model.as_str()) {
            ws.manifest.built_with_model = Some(model);
            ws.save()?;
        }
        let cx = BriefCx { ws, deep, ghidra, editor: self.editor.as_deref(), assets: self.assets, image_model: image_model.as_ref(), sees_pictures };
        // The project's settings as they are now, for an agent that carries on its session.
        let standards = if ws.manifest.own_project() { String::new() } else { format!("\n\n{}", brief::STANDARDS_REMINDER) };
        let now = || kind.follow_up_sections(&cx).iter().map(|s| format!("\n\n{s}")).collect::<String>() + &standards + &pictures_reminder(ws, sees_pictures);
        let mut prompt = match &opts.message {
            // An agent with a saved session gets the follow-up; one without (an API loop) starts
            // from the brief with the request added.
            Some(m) if !first && has_history => follow_up(m, kind, api_loop) + &now(),
            // Carrying on after a stop: the same, told to finish what it was doing.
            None if carrying_on && !first && has_history => continue_prompt(kind, api_loop) + &now(),
            _ => {
                let b = brief(kind, &cx, opts.message.as_deref());
                if api_loop { format!("{API_BUILDER}{}\n\n{b}", if sees_pictures { SIGHTED_BUILDER } else { BLIND_BUILDER }) } else { b }
            }
        };
        // A kept conversation begins with the brief as it was then, and compaction keeps it word for
        // word: the brief as it reads now takes its place (FDNY's builder still had a day-old brief
        // telling it to work biggest first and to run the person's check whenever it liked).
        if api_loop && has_history && !first {
            let mut now_brief = format!("{API_BUILDER}{}\n\n{}", if sees_pictures { SIGHTED_BUILDER } else { BLIND_BUILDER }, brief(kind, &cx, None));
            if matching {
                now_brief.push_str(&kinds::matching::matching_brief(&ws.app_dir().join(kinds::matching::MATCH_DIR), match_goal, self.first_pass_minutes()));
            }
            if accurate && matches!(ws.manifest.target, TargetRef::Local { .. }) {
                now_brief.push_str(if matching { kinds::accuracy::accuracy_phases() } else { kinds::accuracy::ACCURACY_BRIEF });
            }
            if kept_brief(&ws.transcript_path()).is_some_and(|kept| kept != now_brief) {
                agent.refresh_first(&now_brief);
                prompt.insert_str(0, &format!("{BRIEF_CHANGED}\n\n"));
            }
        }
        // The extraction step left the original's files in app/Original/: the builder starts from them.
        if first && ws.app_dir().join(ORIGINALS_MANIFEST).is_file() {
            prompt.push_str(ORIGINALS_READY);
        }
        // Instruction matching on a program: its own phases come first, then High accuracy's.
        if matching && first {
            prompt.push_str(&kinds::matching::matching_brief(&ws.app_dir().join(kinds::matching::MATCH_DIR), match_goal, self.first_pass_minutes()));
        }
        // High accuracy mode on a program: the three analysis phases come before the build.
        if accurate && first && matches!(ws.manifest.target, TargetRef::Local { .. }) {
            prompt.push_str(if matching { kinds::accuracy::accuracy_phases() } else { kinds::accuracy::ACCURACY_BRIEF });
        }
        if matching {
            prompt.push_str(&kinds::matching::missing_match_phases_except(&ws.app_dir(), &ws.manifest.match_exclude));
        }
        // Source the person put in rebuild/ is the starting point, said whenever it starts or
        // carries on (a build begun before this note was written gets it too).
        if let Some(note) = brief::given_rebuild_note(ws, matching) {
            prompt.push_str(&format!("\n\n{note}"));
        }
        // Where each function's C starts from: the first brief has it; carrying on, it's said again.
        if matching && !first {
            prompt.push_str(&format!("\n\n{}", kinds::matching::HEAD_START));
        }
        // Whenever it starts or carries on, it's told which phases' files are still missing.
        if accurate && matches!(ws.manifest.target, TargetRef::Local { .. }) {
            prompt.push_str(&kinds::accuracy::missing_phase_files(&ws.app_dir()));
        }
        // Another model built it until now: its premises are checked before anything is built on them.
        if let Some(before) = &taken_over {
            prompt.insert_str(0, &premises_check(before, deep));
        }
        // A saved session may not be on this computer (the project was copied here): then a new
        // one starts from the brief and what the project already has.
        let mut fresh = (!api_loop && resumed).then(|| {
            let handoff = keeper.as_ref().and_then(|a| a.handoff(&kept_session(ws)?, HANDOFF_CHARS));
            resumed_elsewhere(&brief(kind, &cx, opts.message.as_deref()), &ws.manifest.last_reply, handoff.as_deref())
        });
        // "Just ask" runs apart from the builder's session, and the person's message may follow on from it (#857).
        let new_request = opts.message.as_deref().is_some_and(|m| !m.trim().is_empty());
        let mut asked = if new_request { craft_anything_engine::questions::untold(ws, deep) } else { Vec::new() };
        let just_asked = just_asked(&asked);
        prompt.insert_str(0, &just_asked);
        fresh = fresh.map(|f| format!("{just_asked}{f}"));
        let mut round = ws.manifest.checks.iter().map(|c| c.round).max().unwrap_or(0);
        // A new request starts the count of checks that found no working build again. "Try again" on
        // a build that already reached the limit stops before another builder turn is paid for (#736).
        if opts.message.is_some() {
            if ws.manifest.not_working_checks != 0 {
                ws.manifest.not_working_checks = 0;
                ws.save()?;
            }
        } else if ws.manifest.not_working_checks >= NOT_WORKING_CHECK_LIMIT {
            return Err(not_working(ws));
        }
        let mut refinements = 0;
        let mut reminded = false;
        // The builder finished and only the check didn't: the build is there to check.
        let mut only_check = carrying_on && !first && opts.message.is_none() && ws.manifest.awaiting_check;
        // Small model mode: the model only translates functions. Craft Anything makes what its
        // sessions need itself, and the builder's conversation never runs.
        let small_on = matching && self.small_model.is_some();
        if small_on {
            self.small_model_prepare(ws)?;
            // What the person said in starting or resuming the run becomes the note every
            // function's session gets (the changed-request preface is for a conversation).
            let said = opts.message.as_deref().map(|m| m.strip_prefix(REQUEST_CHANGED).unwrap_or(m).trim().to_string());
            self.small_model_note_from(ws, said.into_iter().collect());
        }
        let mut compilers = std::collections::BTreeSet::new();
        // Small model mode's sessions don't look in the compiler, but the swarm's do.
        let looks = matching && self.small_model.as_ref().is_none_or(|m| !m.lock().unwrap_or_else(PoisonError::into_inner).workers.is_empty());
        loop {
            // The compiler is analysed like the original, as soon as it is known, so the builder's
            // looks into it don't wait.
            if looks {
                self.prepare_compilers(ws, &mut compilers);
            }
            if !std::mem::take(&mut only_check) {
                progress = BuildProgress::load(&ws.root)?;
                if let Some(fingerprint) = self.progress_fingerprint(ws, &mut progress, &mut progress_available, &mut fingerprints)? {
                    progress.before_turn(fingerprint);
                    if progress.stalled() {
                        return Err(no_build_progress(ws));
                    }
                    progress.save(&ws.root)?;
                }
                let doing = match (round, carrying_on) {
                    (0, false) => "Building the first version…",
                    (0, true) => "Carrying on with the build…",
                    _ => "Improving the build…",
                };
                self.step(ws, Step::Build, Status::Building, doing)?;
                ws.manifest.awaiting_check = false;
                let language_files = stacks::language_files(&ws.app_dir());
                // Small model mode: a round of functions, each in a session of its own, in place of
                // the builder's turn.
                let reply = if small_on { self.small_model_turn(ws) } else { self.turn(ws, agent.as_mut(), &prompt, deep, fresh.take()) };
                // Kept even when the turn failed: the conversation is still worth carrying.
                if let Some(a) = &keeper {
                    self.keep_session(ws, a.as_ref());
                }
                let reply = match reply {
                    Ok(reply) => reply,
                    Err(error) => {
                        // Consumed instructions start a fresh attempt even if this turn fails
                        // or is cancelled. The provider retry loop has ended; stop any remaining
                        // work before touching the record, and retain the original failure.
                        agent.stop();
                        drop(agent);
                        if self.reset_progress_after_notes
                            && let Err(reset_error) = self.progress_after_notes(ws)
                        {
                            self.emit(RunEvent::Agent(AgentEvent::Status {
                                text: format!("The new request couldn't reset the unchanged-turn count ({}).", reset_error.message),
                            }));
                        }
                        return Err(error);
                    }
                };
                // Only a finished turn counts: telling the builder twice costs little, and a turn that
                // failed may not have told it at all.
                let told = std::mem::take(&mut asked);
                if !told.is_empty()
                    && let Err(e) = craft_anything_engine::questions::mark_told(ws, &told)
                {
                    log::warn!("couldn't record which questions the builder was told: {}", e.message);
                }
                if !reply.trim().is_empty() {
                    ws.manifest.last_reply = reply.trim().to_string();
                }
                // The stack is recorded as the one the build uses, once it shows: left to the builder,
                // or another than the default because the request asked for it. A game engine stays
                // (it says the project is a game, and its editor is found for it), unless a follow-up
                // asked for a stack in another language and the build moved to it (#1837).
                let moved = opts.message.as_deref().and_then(|m| opts.kinds.named(m, &ws.manifest.target));
                if let Some((s, tool)) = moved.and_then(|s| stacks::moved_to(&ws.manifest.stack, s, &ws.app_dir(), &language_files)) {
                    ws.manifest.stack = s.to_string();
                    ws.manifest.toolchain = Some(tool.to_string());
                } else if game::Builder::from_stack(&ws.manifest.stack).is_none() {
                    if !stacks::holds_its_language(&ws.manifest.stack, &ws.app_dir())
                        && let Some(s) = stacks::used_in(&ws.app_dir())
                    {
                        ws.manifest.stack = s.name.clone();
                        ws.manifest.toolchain = None;
                    }
                } else if let Some(s) = switched_engine(&ws.manifest.stack, &ws.app_dir()) {
                    // A game moved to another engine (Unity to Godot): its project file says so, and
                    // the checks must build with that engine, not the one it started with.
                    log::info!("the game is now a {} project (it was recorded as {})", s.name, ws.manifest.stack);
                    ws.manifest.stack = s.name.clone();
                    self.editor = self.find_editor(&ws.manifest.stack)?;
                    ws.manifest.toolchain = None;
                }
                ws.manifest.awaiting_check = true;
                ws.save()?;
                // Keep the finished turn before scanning: a cancellation during the scan
                // must not make Try again repeat work that only needs its checks.
                // A consumed note starts another attempt, but its record I/O must not
                // interrupt a live builder or enter the provider retry path.
                progress = self.progress_after_notes(ws)?;
                if let Some(fingerprint) = self.progress_fingerprint(ws, &mut progress, &mut progress_available, &mut fingerprints)? {
                    progress.after_turn(fingerprint);
                    progress.save(&ws.root)?;
                }
                // What the person added while the agent worked goes in before anything else. In
                // small model mode it waits: no conversation reads it.
                if !small_on && let Some((p, more)) = self.added(ws, deep, sees_pictures) {
                    asked.extend(more);
                    progress.reset();
                    progress.save(&ws.root)?;
                    ws.manifest.not_working_checks = 0;
                    prompt = p;
                    continue;
                }
                if !small_on && !reminded && needs_decompile_reminder(deep, &ws.manifest) {
                    reminded = true;
                    prompt = DECOMPILE_FIRST.to_string();
                    continue;
                }
            }
            round += 1;
            let checking = if ws.manifest.target == TargetRef::None { "Checking the build…" } else { "Checking the build against the original…" };
            self.step(ws, Step::Check, Status::Checking, checking)?;
            let checks = self.checks_with_a_retry(ws, kind, round)?;
            // A pause the last check didn't notice, or took for a failure: the round doesn't count,
            // and the build still awaits its check (#2430).
            self.stop.check()?;
            ws.manifest.checks.extend(checks.iter().cloned());
            ws.manifest.awaiting_check = false;
            // A round in which every check works (built and served) ends the streak; any other
            // round adds to it, across runs, until the limit stops the build.
            ws.manifest.not_working_checks = if checks.iter().all(|c| c.passed) { 0 } else { ws.manifest.not_working_checks.saturating_add(1) };
            ws.save()?;
            // Kept for the next prompt when every check worked; saved after craft.json has the round.
            progress.checked = self.kept_checks.lock().unwrap_or_else(PoisonError::into_inner).saved_for(round);
            progress.save(&ws.root)?;
            for c in &checks {
                self.emit(RunEvent::Checked(c.clone()));
            }
            if !small_on && let Some((p, more)) = self.added(ws, deep, sees_pictures) {
                asked.extend(more);
                progress.reset();
                progress.save(&ws.root)?;
                ws.manifest.not_working_checks = 0;
                prompt = p;
                continue;
            }
            let kind_checks = kinds::checks_for(kind, ws, self.engine.session().matching());
            let not_good = checks.iter().find(|c| !c.good(opts.good_enough) && kinds::can_refine(&kind_checks, c));
            // A matching build whose best share hasn't risen in the project's stall limit stops,
            // and says why: never a pass. Only while the share is what falls short: at the goal,
            // the person's additional check failing isn't the share stalling.
            // In small model mode the rounds end by themselves once every function has had its
            // turns, and a round's few functions often add nothing, so the stall rule doesn't apply.
            if matching
                && !small_on
                && not_good.is_some_and(|c| c.check == kinds::matching::ID)
                && let Some(best) = kinds::matching::stalled(&ws.manifest.checks, round, match_goal.stall_rounds)
            {
                return Err(ToolError::new(ErrorCode::OverLimit, kinds::matching::stall_message(ws, best, round, match_goal)).with_remediation(
                    "Correct the original's compiler (native_toolchain_identify with stated) or its flags, then resume; or give the project a lower goal or more rounds (project_match_set).",
                ));
            }
            if not_good.is_some() && progress_available && progress.stalled() {
                // A check-only resume skipped the builder's before-turn scan. A real edit
                // while the project was closed (or during this check) still starts an attempt.
                if let Some(fingerprint) = self.progress_fingerprint(ws, &mut progress, &mut progress_available, &mut fingerprints)? {
                    progress.before_turn(fingerprint);
                    progress.save(&ws.root)?;
                    if progress.stalled() {
                        return Err(no_build_progress(ws));
                    }
                }
            }
            let Some(check) = not_good else { break };
            // At the goal the person's own check ran once and failed: what it finds is whole-program
            // work small model mode doesn't take on, so the run ends here rather than running it
            // again after every round.
            if small_on && check.check == kinds::project_check::ProjectCommandCheck::ID {
                return Err(ToolError::new(
                    ErrorCode::ProgramFailed,
                    format!("The instruction match reached its goal, but the project's additional check failed: {}", check.note.trim()),
                )
                .with_remediation("Small model mode only translates functions: turn it off for the builder to work on what the check found."));
            }
            if ws.manifest.not_working_checks >= NOT_WORKING_CHECK_LIMIT {
                return Err(not_working(ws));
            }
            // A matching build refines until it reaches its goal or stalls.
            if refinements >= opts.max_rounds && !matching {
                break;
            }
            refinements += 1;
            // Nothing written yet: a fix for a build that doesn't exist sends the builder looking for one.
            // It is asked to write the project and to show its build output (#736).
            let refined = if app_is_empty(ws) { NO_PROJECT_PROMPT.to_string() } else { kind.refine(check, sees_pictures) };
            prompt = refined + &pictures_reminder(ws, sees_pictures);
            if !api_loop {
                prompt.push_str(CHECK_BEFORE_REPLYING);
            }
        }
        if let Some(url) = self.preview.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(StaticServer::url) {
            self.emit(RunEvent::Preview(url));
        }
        let last = ws.manifest.checks.last().cloned();
        // A site that builds but isn't close enough is still usable; no working build is not.
        let usable = last.as_ref().is_some_and(|c| c.passed);
        if !usable {
            let why = last.map(|c| c.note).unwrap_or_default();
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("The build isn't working yet. {why}").trim().to_string())
                .with_remediation("Ask for a fix in the box below, or press Try again."));
        }
        let last = ws.manifest.checks.last().cloned();
        // The last round's checks, all of them: the last one alone (say a mechanics sheet) isn't the verdict.
        let last_round: Vec<CheckResult> = last.map(|l| ws.manifest.checks.iter().filter(|c| c.round == l.round).cloned().collect()).unwrap_or_default();
        let mut summary = if last_round.is_empty() { "Ready.".to_string() } else { format!("Ready: {}.", self_check::summary(&last_round, opts.good_enough)) };
        // What the builder couldn't find out is said, not hidden.
        match self_check::open_questions(ws).len() {
            0 => {}
            1 => summary.push_str(" 1 question about the original is still open."),
            n => summary.push_str(&format!(" {n} questions about the original are still open.")),
        }
        ws.set_status(Status::Ready, summary.clone())?;
        self.emit(RunEvent::Step { step: Step::Done, text: summary.clone() });
        if matches!(ws.manifest.target, TargetRef::Website { .. })
            && let Some(list) = kinds::carry_over::carry_over(&kinds::carry_over::pages(ws))
        {
            self.emit(RunEvent::Step { step: Step::Done, text: list });
        }
        Ok(summary)
    }

    /// Read progress after the turn has ended. A consumed request resets the allowance on
    /// success, failure or cancellation; a failed save never acknowledges the pending reset.
    fn progress_after_notes(&mut self, ws: &Workspace) -> Result<BuildProgress, ToolError> {
        let mut progress = BuildProgress::load(&ws.root)?;
        if self.reset_progress_after_notes {
            progress.reset();
            progress.save(&ws.root)?;
            self.reset_progress_after_notes = false;
        }
        Ok(progress)
    }

    /// File scanning is an optional guard, not a prerequisite for building or checking. Once
    /// it is unavailable, skip it for this run and start a new comparison on the next run.
    fn progress_fingerprint(
        &self,
        ws: &Workspace,
        progress: &mut BuildProgress,
        available: &mut bool,
        fingerprints: &mut AppFingerprintCache,
    ) -> Result<Option<String>, ToolError> {
        self.stop.check()?;
        if !*available {
            return Ok(None);
        }
        match fingerprints.scan(ws, &self.stop) {
            Ok(fingerprint) => Ok(Some(fingerprint)),
            Err(e) if e.code == ErrorCode::Cancelled => Err(e),
            Err(e) => {
                *available = false;
                progress.invalidate();
                // Record errors remain errors: never overwrite a broken or newer record.
                progress.save(&ws.root)?;
                self.emit(RunEvent::Agent(AgentEvent::Status {
                    text: format!("Build progress couldn't be checked ({}). Continuing without the unchanged-turn limit for this run.", e.message),
                }));
                Ok(None)
            }
        }
    }

    /// One builder turn. Its session is kept even when the turn fails, so nothing is lost; a turn
    /// cut short (a time limit, a crash, a dropped connection) is picked up where it stopped, up to
    /// three times. Problems only the person can fix (sign-in, credit, a missing app) end the run.
    /// Deep mode on a game: the chosen extractor takes the game's own files out into app/Original/
    /// before the build (the person owns the game and chose this; nothing is decrypted).
    fn extract(&mut self, ws: &mut Workspace, kind: &dyn kinds::TargetKind, name: &str, mut ex: crate::agent::ApiConversation) -> Result<(), ToolError> {
        let TargetRef::Local { path } = ws.manifest.target.clone() else { return Ok(()) };
        if kind.id() != kinds::GameKind::ID || self.engine.session().clean_room() {
            return Ok(());
        }
        let folder = locate::game_folder(&path).unwrap_or(path);
        self.step(ws, Step::Study, Status::Inspecting, &format!("{name} is taking the game's own files out…"))?;
        std::fs::create_dir_all(ws.app_dir().join("Original")).map_err(|e| ToolError::io(ws.app_dir().display(), e))?;
        // A failed extraction doesn't stop the build: it says why, and the builder uses what's there.
        match self.converse(ws, &mut ex, &extract_brief(&folder)) {
            Err(e) if e.code == ErrorCode::Cancelled => Err(e),
            Err(e) => {
                let why = e.message.chars().take(200).collect::<String>();
                self.step(ws, Step::Study, Status::Inspecting, &format!("{name} couldn't finish taking the files out ({why}). Building with what's there."))
            }
            Ok(_) => Ok(()),
        }
    }

    /// The round's checks. A check that fails says what's wrong with the build; one that returns
    /// an error couldn't look at all (a browser that went away), which says nothing about the
    /// build, so it gets a second go before the run stops, and the run says what is really wrong.
    fn checks_with_a_retry(&self, ws: &Workspace, kind: &dyn kinds::TargetKind, round: u32) -> Result<Vec<CheckResult>, ToolError> {
        self.checks_unless_unchanged(ws, kind, round, || self.checks_with_a_retry_now(ws, kind, round))
    }

    fn checks_with_a_retry_now(&self, ws: &Workspace, kind: &dyn kinds::TargetKind, round: u32) -> Result<Vec<CheckResult>, ToolError> {
        let e = match self.run_checks(ws, kind, round) {
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) if check::is_unavailable_tool_error(&e) => return Err(unchecked_build_error(e)),
            Err(e) => e,
            done => return done,
        };
        self.emit(RunEvent::Agent(AgentEvent::Status { text: format!("The check couldn't finish ({}). Trying it once more…", e.message) }));
        self.run_checks(ws, kind, round).map_err(|e| {
            if e.code == ErrorCode::Cancelled {
                return e;
            }
            unchecked_build_error(e)
        })
    }

    /// A copy of the builder's session in the project, so the conversation travels with the
    /// folder (#451). A copy that can't be made doesn't stop the build, but it's said.
    fn keep_session(&self, ws: &Workspace, adapter: &dyn crate::cli_agents::AgentAdapter) {
        let Some(from) = ws.manifest.agent_session.as_deref().and_then(|id| adapter.session_file(id)) else { return };
        let kept = match std::fs::metadata(&from) {
            Ok(m) if m.len() > MAX_KEPT_SESSION => Err(format!("it's over {} MB", MAX_KEPT_SESSION / 1_000_000)),
            Ok(_) => std::fs::read(&from)
                .map_err(|e| e.to_string())
                .and_then(|b| craft_anything_platform::fs::write_atomic_private(&ws.agent_session_path(), &b).map_err(|e| e.message)),
            Err(e) => Err(e.to_string()),
        };
        if let Err(why) = kept {
            let text =
                format!("Couldn't keep a copy of the builder's conversation in the project ({why}), so it won't go with the folder to another computer.");
            self.emit(RunEvent::Agent(AgentEvent::Status { text }));
        }
    }

    /// The project came from another computer with its builder's session kept in it: put it back
    /// where the agent looks, so the same conversation carries on (#451). If that fails, a new one
    /// starts from what the project has when the turn finds the session missing.
    fn restore_session(&self, ws: &Workspace, adapter: &dyn crate::cli_agents::AgentAdapter) {
        let (Some(id), Some(saved)) = (ws.manifest.agent_session.as_deref(), kept_session_bytes(ws)) else { return };
        let text = match adapter.restore_session(id, &saved, &ws.root) {
            Ok(false) => return,
            Ok(true) => "Brought the builder's earlier conversation over from the project folder.".to_string(),
            Err(e) => format!("Couldn't bring the builder's earlier conversation over from the project folder ({}).", e.message),
        };
        self.emit(RunEvent::Agent(AgentEvent::Status { text }));
    }

    /// `fresh`: what to send instead when the agent's saved session turns out not to be on this
    /// computer.
    fn turn(&mut self, ws: &mut Workspace, agent: &mut dyn Conversation, prompt: &str, deep: bool, fresh: Option<String>) -> Result<String, ToolError> {
        let result = self.turn_with_wait(ws, agent, prompt, deep, fresh, |stop, seconds| {
            for _ in 0..seconds {
                stop.check()?;
                std::thread::sleep(Duration::from_secs(1));
            }
            stop.check()
        });
        // However the turn ended, keep what it left in the project's history.
        let history = self.engine.session().settings.build.history;
        for s in small_model::splits(ws).iter().filter(|s| craft_anything_engine::tools::reasm_tools::format::kept(&s.folder)) {
            if let Err(e) = self.call(craft_anything_engine::tools::reasm_tools::format::FORMAT_TOOL, json!({"folder": s.folder.display().to_string()})) {
                log::warn!("{}'s source couldn't be laid out before its commit: {}", s.module, e.message);
            }
        }
        match craft_anything_engine::history::snapshot(ws, history, "After a builder turn") {
            Ok(_) | Err(craft_anything_engine::history::Off::TurnedOff | craft_anything_engine::history::Off::AppInPlace) => {}
            Err(off) => log::info!("no project history: {}", off.words()),
        }
        result
    }

    /// Keep the session the agent reported, with the mode it ran in; a lost one leaves neither.
    fn remember_session(ws: &mut Workspace, session: Option<String>, deep: bool) -> Result<(), ToolError> {
        ws.manifest.agent_session_deep = session.is_some().then_some(deep);
        ws.manifest.agent_session = session;
        ws.save()
    }

    /// Run one turn, retrying what the adapter calls retryable, and keep the session it reports
    /// with the mode this run started in.
    fn turn_with_wait(
        &mut self,
        ws: &mut Workspace,
        agent: &mut dyn Conversation,
        prompt: &str,
        deep: bool,
        mut fresh: Option<String>,
        mut wait_for: impl FnMut(&CancelToken, u64) -> Result<(), ToolError>,
    ) -> Result<String, ToolError> {
        let mut prompt = prompt.to_string();
        let (mut tries, mut limited) = (0u64, 0u64);
        // A server that can't be reached is waited for apart from `tries`, for up to
        // UNREACHABLE_WAIT in all, with longer waits as it stays down.
        let mut unreachable_tries = 0u32;
        let mut unreachable_waited = 0u64;
        let mut retry = false;
        // Kept across retries and the fresh start: whichever conversation is lost, every note
        // taken in this turn so far is one the feed already shows as delivered.
        self.taken_in_turn.clear();
        loop {
            let result = self.converse_turn(ws, agent, &prompt, retry);
            let lost = result.is_err() && agent.session_lost();
            if lost {
                // The id is for a session this computer doesn't have: never ask for it again.
                Self::remember_session(ws, None, deep).map_err(|e| self.give_back_taken(ws, e))?;
            } else if let Some(id) = agent.session_id() {
                Self::remember_session(ws, Some(id), deep)?;
            }
            match result {
                Err(_) if lost && let Some(f) = fresh.take() => {
                    self.step(
                        ws,
                        Step::Build,
                        Status::Building,
                        "The builder's earlier conversation isn't on this computer, or has grown too long to continue. Starting a new one from what the project already has…",
                    )
                    .map_err(|e| self.give_back_taken(ws, e))?;
                    prompt = f + &taken_prompt(&self.taken_in_turn);
                    retry = false;
                }
                // Nothing to start a new conversation from: the run ends, and the next one sends them.
                Err(e) if lost => return Err(self.give_back_taken(ws, e)),
                // A missing session can only start fresh above, never resume. Only backend
                // Error events become ProgramFailed here; a simultaneous backend failure must
                // not make an inbox or workspace write failure retryable.
                Err(e)
                    if !lost
                        && e.code == ErrorCode::ProgramFailed
                        && unreachable_waited < crate::failure::UNREACHABLE_WAIT
                        && agent.last_failure().is_some_and(|f| f.kind == crate::FailureKind::Unreachable) =>
                {
                    unreachable_tries += 1;
                    let seconds = crate::failure::unreachable_wait(unreachable_tries).min(crate::failure::UNREACHABLE_WAIT - unreachable_waited);
                    let why = e.message.chars().take(160).collect::<String>();
                    // What it has waited before this wait, not counting the one about to start.
                    let so_far = match unreachable_waited / 60 {
                        0 => String::new(),
                        m => format!("; {m} min so far"),
                    };
                    unreachable_waited = unreachable_waited.saturating_add(seconds);
                    let note = format!(
                        "The AI's server can't be reached ({why}). Trying again in {} (waiting up to {} hours in all{so_far})…",
                        if seconds >= 60 { format!("{} min", seconds / 60) } else { format!("{seconds} s") },
                        crate::failure::UNREACHABLE_WAIT / 3600
                    );
                    self.step(ws, Step::Build, Status::Building, &note)?;
                    wait_for(&self.stop, seconds)?;
                    self.stop.check()?;
                    retry = true;
                }
                // An unreachable server's own wait (above) is its whole allowance. A rate limit
                // usually lifts by itself, so it gets more tries than other retryable failures'
                // three (#2379).
                Err(e)
                    if !lost
                        && e.code == ErrorCode::ProgramFailed
                        && let Some(failure) = agent.last_failure().filter(|f| f.retryable() && f.kind != crate::FailureKind::Unreachable)
                        && (tries < 3 || failure.kind == crate::FailureKind::RateLimited) =>
                {
                    let rate_limited = failure.kind == crate::FailureKind::RateLimited;
                    if rate_limited && limited >= RATE_LIMIT_TRIES {
                        let m = format!("The AI's rate limit hadn't lifted after {RATE_LIMIT_TRIES} more tries, so the build stopped. {}", e.message);
                        return Err(ToolError::new(e.code, m)
                            .with_remediation("Check the limits of this AI's account or plan, or choose another AI, then press Try again."));
                    }
                    let count = if rate_limited { &mut limited } else { &mut tries };
                    *count += 1;
                    let n = *count;
                    let why = e.message.chars().take(160).collect::<String>();
                    // Typed status decides whether to retry. A display-only wait remains a
                    // compatibility hint, and never overrides a structured provider delay.
                    let delay = failure.retry_after_secs.or_else(|| crate::failure::retry_after(&e.message));
                    let seconds = match delay {
                        _ if rate_limited => {
                            let own = (30 * n).min(RATE_LIMIT_WAIT);
                            let secs = match delay.map(|secs| secs.saturating_add(1).min(crate::failure::MAX_RETRY_WAIT)) {
                                Some(asked) if n <= RATE_LIMIT_ADVISED => asked,
                                asked => asked.unwrap_or(0).max(own),
                            };
                            let note = format!(
                                "The AI's rate limit was reached. Trying again in {secs} s (try {n} of {RATE_LIMIT_TRIES}; the build stops if the limit hasn't lifted by the last one). It said: {why}"
                            );
                            self.step(ws, Step::Build, Status::Building, &note)?;
                            secs
                        }
                        Some(secs) => {
                            let note = format!("The AI service is busy, and asked to wait {secs} s. Trying again then…");
                            self.step(ws, Step::Build, Status::Building, &note)?;
                            secs.saturating_add(1).min(crate::failure::MAX_RETRY_WAIT)
                        }
                        None => {
                            self.step(ws, Step::Build, Status::Building, &format!("The builder stopped ({why}). Picking up where it left off…"))?;
                            30 * n
                        }
                    };
                    wait_for(&self.stop, seconds)?;
                    self.stop.check()?;
                    retry = true;
                }
                r => return r,
            }
        }
    }

    /// Send one message and pump the agent until its turn ends, relaying events and inbox
    /// requests. Returns the agent's reply text.
    fn converse(&mut self, ws: &mut Workspace, agent: &mut dyn Conversation, text: &str) -> Result<String, ToolError> {
        self.converse_turn(ws, agent, text, false)
    }

    fn converse_turn(&mut self, ws: &mut Workspace, agent: &mut dyn Conversation, text: &str, retry: bool) -> Result<String, ToolError> {
        // A pause asked between turns lands before the next one starts.
        if self.quiet.load(Ordering::SeqCst) {
            self.stop.cancel();
            self.stop.check()?;
        }
        if retry {
            agent.retry(text);
        } else {
            agent.send(text);
        }
        let mut reply = String::new();
        let mut failed = None;
        let mut swept = std::time::Instant::now();
        let mut said = HashMap::new();
        // An API builder's next tool (a decompile waiting on Ghidra, #1714) may already hold the
        // session when its last one finishes: the refresh waits for a free moment, so the loop
        // keeps reading what that tool says meanwhile.
        let mut refresh = false;
        loop {
            if self.stop.is_cancelled() {
                agent.stop();
            } else if self.quiet.load(Ordering::SeqCst) {
                // Every time round: the conversation clears its stop as a message starts.
                agent.stop_between_requests();
            }
            if swept.elapsed() >= VM_SWEEP {
                swept = std::time::Instant::now();
                self.clear_idle_vms(ws);
            }
            for e in agent.poll() {
                refresh |= matches!(e, AgentEvent::ToolFinished { .. });
                if matches!(e, AgentEvent::TurnDone { .. }) {
                    refresh_investigation(&mut self.shown().session(), ws);
                    refresh = false;
                }
                // A consent request the build answered itself: allowed ones aren't news, refused ones
                // say who refused (the lz4 run's log said "Asking permission" before every command,
                // with nobody being asked).
                let mut answered: Option<String> = None;
                match &e {
                    AgentEvent::TextDelta { text } => reply.push_str(text),
                    // Our own loop asks before tools that need consent. The Build tools are the
                    // builder's job (they apply the approval policy themselves). Running the
                    // original and the build (the Runtime tools: playing, picturing, watching) is
                    // allowed when the person turned on runtime study or the play check, which
                    // are their say-so for exactly that. Frida, which runs code inside the
                    // original (High accuracy's routine cases), only with runtime study, and the
                    // tools reach only the project's and the original's programs. Nothing else.
                    AgentEvent::ConsentNeeded { call_id, tool, .. } => {
                        let toolset = self.engine.registry().get(tool).map(|s| s.toolset);
                        let allowed_runs = {
                            let s = self.engine.session();
                            RunsAllowed { runtime: s.settings.runtime_study || s.settings.build.play_check, study: s.settings.runtime_study }
                        };
                        let allowed = build_consent(toolset, allowed_runs);
                        if allowed {
                            agent.answer_consent(call_id, true);
                        } else {
                            // Nobody was asked: say so, or the model invents a reason (#1938).
                            agent.refuse_consent(call_id, &format!("{tool}: {BUILD_REFUSES_CONSENT}. {}", consent_refused_note(tool)));
                        }
                        answered = Some(if allowed { String::new() } else { consent_refused_note(tool) });
                    }
                    // Decided on the tool's own id (its CLI and `mcp__…__` names included). A read
                    // through the built-in decompiler while Ghidra is installed but failing doesn't
                    // count, and the feed says so once (`deep_fallback`).
                    AgentEvent::ToolFinished { tool, ok, evidence_id, .. }
                        if *ok && self.engine.registry().canonical(tool) == Some(craft_anything_engine::tools::native_function::PSEUDOCODE_TOOL) =>
                    {
                        match self.deep_fallback(evidence_id.as_deref()) {
                            Some(why) => {
                                if self.seen.insert(SAID_DEEP_FALLBACK.to_string()) {
                                    self.emit(RunEvent::Agent(AgentEvent::Status { text: deep_fallback_note(&why) }));
                                }
                            }
                            None => ws.manifest.decompiled = true,
                        }
                    }
                    // What the builder opened, so a later run opens it again (`reopen_target`).
                    AgentEvent::ToolFinished { tool, ok, .. }
                        if *ok && self.engine.registry().canonical(tool) == Some(craft_anything_engine::tools::session_tools::OPEN_TOOL) =>
                    {
                        let active = self.engine.session().active().ok().map(|open| craft_anything_engine::target::TargetContext::from_target(&open.target));
                        // Saved now: a builder's turn lasts hours, and a run that stops mid-turn
                        // would reopen what it had before.
                        if active.is_some() && active != ws.manifest.builder_target {
                            ws.manifest.builder_target = active;
                            if let Err(e) = ws.save() {
                                log::warn!("Couldn't save the builder's target: {}", e.message);
                            }
                        }
                    }
                    AgentEvent::Error { message, remediation, .. } => failed = Some((message.clone(), remediation.clone())),
                    _ => {}
                }
                if let AgentEvent::Progress { input_tokens, output_tokens, context_tokens } = &e {
                    self.record_progress(*input_tokens, *output_tokens, *context_tokens);
                }
                let done = matches!(e, AgentEvent::TurnDone { .. });
                if done {
                    self.record_usage(Some(&e));
                }
                // A saved session that isn't on this computer isn't the build failing: the turn
                // starts a new one (or, with nothing to start it from, the run's error says why).
                match answered {
                    Some(note) if note.is_empty() => {}
                    Some(note) => self.emit(RunEvent::Agent(AgentEvent::Status { text: note })),
                    None if !(matches!(e, AgentEvent::Error { .. }) && agent.session_lost()) => self.emit(RunEvent::Agent(e)),
                    None => {}
                }
                if done {
                    self.relay_read_notes(ws);
                    // Before the stop check, so a pause cleans up too.
                    self.clear_idle_vms(ws);
                    for line in newly_said(&ws.inbox_dir(), &mut said) {
                        self.emit(RunEvent::Step { step: Step::Build, text: line });
                    }
                    // A pause that waited for the reply in hand lands now.
                    if self.quiet.load(Ordering::SeqCst) {
                        self.stop.cancel();
                    }
                    self.stop.check()?;
                    // An agent-level error (sign-in, crash, limits) ends the run: checking a
                    // build that never happened would only mislead.
                    if let Some((m, r)) = failed {
                        return Err(ToolError::new(ErrorCode::ProgramFailed, m).with_remediation(r.unwrap_or_default()));
                    }
                    return Ok(reply);
                }
            }
            if refresh && let Some(mut session) = self.shown().try_session() {
                refresh_investigation(&mut session, ws);
                refresh = false;
            }
            self.relay_inbox();
            self.relay_read_notes(ws);
            for line in newly_said(&ws.inbox_dir(), &mut said) {
                self.emit(RunEvent::Step { step: Step::Build, text: line });
            }
            if let Err(error) = self.answer_self_checks(ws) {
                // Leaving before `TurnDone`: what the finished tools wrote still reaches the view,
                // but a stop never waits long on a tool that holds the session (#1746 review).
                if refresh {
                    let until = Instant::now() + LEAVING_REFRESH_WAIT;
                    loop {
                        if let Some(mut session) = self.shown().try_session() {
                            refresh_investigation(&mut session, ws);
                            break;
                        }
                        if Instant::now() >= until {
                            log::warn!("Left without refreshing the investigation: another tool still holds the session.");
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                return Err(error);
            }
            if self.usage.as_ref().is_some_and(|c| c.since.elapsed() >= USAGE_FLUSH) {
                self.record_usage(None);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }

    /// The emulated machines this build left running unused ([`IDLE_RUNNING_VM`]: stopped) or
    /// stopped and idle ([`IDLE_VM`]: removed) in the qvm homes it used (its commands' `QVM_HOME`,
    /// and Craft Anything's own), every [`VM_SWEEP`] during a turn and when it ends: the System 6
    /// builder made a new one for each probe and left twenty behind, and once 18 running at once.
    /// Only machines made since the project was and named in its activity log are its.
    fn clear_idle_vms(&mut self, ws: &Workspace) {
        let (program, own_home, roms) = {
            let s = self.engine.session();
            (s.settings.engine_path(craft_anything_engines::qvm::ID), s.settings.qvm_home(), s.settings.engines.mame_roms.clone())
        };
        let Some(program) = program else { return };
        let Ok(log) = std::fs::read_to_string(ws.records_dir().join(craft_anything_engine::workspace::ACTIVITY_LOG)) else { return };
        let mut homes = craft_anything_engines::qvm::homes_named(&log);
        if !homes.contains(&own_home) {
            homes.push(own_home);
        }
        let since = std::time::UNIX_EPOCH + Duration::from_millis(ws.manifest.created_ms);
        let named = |name: &str| vm_named_in(&log, name);
        // Not stopped by a pause: it runs at a pause too, and takes seconds.
        let cancel: craft_anything_engines::qvm::Cancel = Arc::new(|| false);
        let (mut removed, mut stopped) = (Vec::new(), Vec::new());
        for home in homes.into_iter().filter(|h| h.join("vms").is_dir()) {
            let q = craft_anything_engines::qvm::Qvm { program: program.clone(), home, rompath: roms.clone() };
            stopped.extend(craft_anything_engines::qvm::stop_idle_running(&q, &named, since, IDLE_RUNNING_VM, &cancel));
            removed.extend(craft_anything_engines::qvm::remove_idle_stopped(&q, &named, since, IDLE_VM, &cancel));
        }
        if !stopped.is_empty() {
            let text = format!("Stopped {} emulated machine(s) this build had left running unused for an hour: {}.", stopped.len(), stopped.join(", "));
            self.emit(RunEvent::Agent(AgentEvent::Status { text }));
        }
        if !removed.is_empty() {
            let text = format!("Removed {} stopped emulated machine(s) this build had left idle: {}.", removed.len(), removed.join(", "));
            self.emit(RunEvent::Agent(AgentEvent::Status { text }));
        }
    }

    /// A turn whose conversation was lost ends with `e`: the notes it took wait for the next run.
    /// That run is sent their text alone, so the Just-ask answers they carried are untold again.
    fn give_back_taken(&mut self, ws: &Workspace, e: ToolError) -> ToolError {
        let taken = std::mem::take(&mut self.taken_in_turn);
        let questions: Vec<AskedQuestion> = taken.iter().flat_map(|n| n.questions.iter().cloned()).collect();
        if !questions.is_empty()
            && let Err(e) = craft_anything_engine::questions::mark_untold(ws, &questions)
        {
            log::warn!("couldn't record that the builder's lost conversation was told questions: {}", e.message);
        }
        self.notes.lock().unwrap_or_else(PoisonError::into_inner).splice(0..0, taken);
        e
    }

    /// Notes the builder took at a step of this turn (its hook claimed them): they join the feed
    /// now and aren't sent again after the turn.
    fn relay_read_notes(&mut self, ws: &Workspace) {
        let dir = notes::notes_dir(&ws.inbox_dir());
        let read: Vec<Note> = {
            let mut notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
            let (read, waiting) = std::mem::take(&mut *notes).into_iter().partition(|n| notes::was_read(&dir, n.id));
            *notes = waiting;
            read
        };
        let new_request = read.iter().any(|n| !n.text.trim().is_empty());
        resume_ghidra(ws, &read);
        self.taken_in_turn.extend(read.iter().cloned());
        for n in read {
            // The agent's hook took the note, so the Just-ask answers in its text were told.
            if !n.questions.is_empty()
                && let Err(e) = craft_anything_engine::questions::mark_told(ws, &n.questions)
            {
                log::warn!("couldn't record which questions the builder was told: {}", e.message);
            }
            notes::forget(&dir, n.id);
            self.emit(RunEvent::Note { shown: n.shown, pictures: n.pictures });
        }
        self.reset_progress_after_notes |= new_request;
    }

    /// Why a decompile came from the built-in decompiler although Ghidra is installed (its
    /// evidence's `deep_engine_unavailable` limitation), or `None` when it didn't: Ghidra
    /// answered, Ghidra isn't installed (the brief says the built-in one is all there is), or the
    /// evidence can't be found to tell.
    fn deep_fallback(&self, evidence_id: Option<&str>) -> Option<String> {
        let s = self.engine.session();
        s.settings.ghidra_launcher()?;
        let ev = s.resolve_evidence(evidence_id?).ok()?;
        ev.limitations.iter().find(|l| l.code == "deep_engine_unavailable").map(|l| l.message.clone())
    }

    fn relay_inbox(&mut self) {
        for r in self.inbox.pending() {
            if self.seen.insert(r.id.clone()) {
                self.emit(RunEvent::Ask(r));
            }
        }
    }
}

/// How often a run looks for a pause asked from outside.
pub const PAUSE_POLL: Duration = Duration::from_secs(2);

/// Watch `inbox_dir` for a pause request ([`craft_anything_engine::run_requests::ask_pause`]) while
/// `running`, and pause the run when one comes: once the builder's reply in hand is in and its
/// tools have run (`quiet`), so the model server isn't left working on a request nobody waits for.
/// Between the builder's turns, it pauses at once. One left from before the run started doesn't
/// count.
fn watch_pause_requests(inbox_dir: PathBuf, stop: CancelToken, quiet: Arc<AtomicBool>, running: Arc<AtomicBool>) {
    use craft_anything_engine::run_requests::{now_millis, take_pause};
    let since = now_millis();
    // A request from before this run is dropped now, not acted on.
    let _ = take_pause(&inbox_dir, u64::MAX);
    let spawned = std::thread::Builder::new().name("pause-requests".into()).spawn(move || {
        // The run sets `running` as it starts: give it a moment before reading it as ended.
        let started = Instant::now();
        loop {
            std::thread::sleep(PAUSE_POLL);
            if stop.is_cancelled() || (!running.load(Ordering::SeqCst) && started.elapsed() > PAUSE_POLL * 3) {
                return;
            }
            if take_pause(&inbox_dir, since) {
                quiet.store(true, Ordering::SeqCst);
                return;
            }
        }
    });
    if let Err(e) = spawned {
        log::warn!("A build won't see pauses asked from outside: {e}");
    }
}

/// How long a stopped machine a build made sits untouched before it's taken as left behind.
pub const IDLE_VM: Duration = Duration::from_secs(30 * 60);
/// How long a running machine a build made goes with nothing in its folder changing (no serial
/// output, no command) before it's stopped: longer than [`IDLE_VM`], as a long program run may be
/// using one quietly.
pub const IDLE_RUNNING_VM: Duration = Duration::from_secs(60 * 60);
/// How often, during a turn, the build's idle machines are looked for: a builder's turn can run
/// for hours, and the System 6 builder's left 18 running before one ended.
pub const VM_SWEEP: Duration = Duration::from_secs(5 * 60);

/// Whether `name` appears in `log` as a whole word (a VM name the build's own commands used:
/// `vm create bp3`, `--vm s6-q`, `quickprobe.py … dp-vm …`).
pub fn vm_named_in(log: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    !name.is_empty()
        && log.match_indices(name).any(|(at, _)| {
            let before = log.get(..at).and_then(|b| b.chars().next_back());
            let after = log.get(at + name.len()..).and_then(|a| a.chars().next());
            !before.is_some_and(word) && !after.is_some_and(word)
        })
}

/// What a new conversation is sent, after its start, for the notes the lost one took; nothing
/// when they asked for nothing.
fn taken_prompt(taken: &[Note]) -> String {
    let texts: Vec<String> = taken.iter().map(|n| n.text.clone()).filter(|t| !t.trim().is_empty()).collect();
    if texts.is_empty() {
        return String::new();
    }
    let questions: Vec<AskedQuestion> = taken.iter().flat_map(|n| n.questions.iter().cloned()).collect();
    format!("\n\n{}{}", just_asked(&questions), added_prompt(&texts))
}

/// Notes an earlier run left are a request the person made, as a message is: they start the counts
/// of unchanged turns and of checks that found no working build again, or a run carrying on from a
/// build that reached either limit would stop before its builder reads them. Their files are gone
/// by now, so a count that can't be saved is logged and the run starts anyway. The count is saved
/// on the project as it is on disk: a run that waited in the queue holds a copy from before the
/// run ahead of it finished, and saving that would undo what that run recorded (its session).
fn left_notes_are_a_request(ws: &mut Workspace) {
    let progress = BuildProgress::load(&ws.root).and_then(|mut p| {
        p.reset();
        p.save(&ws.root)
    });
    ws.manifest.not_working_checks = 0;
    let checks = Workspace::open(&ws.root).and_then(|mut now| {
        if now.manifest.not_working_checks == 0 {
            return Ok(());
        }
        now.manifest.not_working_checks = 0;
        now.save()
    });
    if let Err(e) = progress.and(checks) {
        log::warn!("Couldn't start the build's counts again for the notes left waiting: {}", e.message);
    }
}

/// Read the investigation again after the builder's tools changed it; a view refresh, so a failure
/// is only logged.
fn refresh_investigation(session: &mut craft_anything_engine::Session, ws: &Workspace) {
    let project = session.project.clone().filter(|project| project.root == ws.investigation_dir());
    if let Some(project) = project
        && let Err(error) = session.open_project(project)
    {
        log::warn!("Couldn't refresh the investigation: {}", error.message);
    }
}

/// What the tools working for the builder say that the feed hasn't shown yet (a decompile waiting
/// on Ghidra, #1714): each wait's line once per change, as the one-time analysis is shown.
fn newly_said(inbox: &Path, said: &mut HashMap<String, String>) -> Vec<String> {
    let mut lines = Vec::new();
    for (wait, line) in craft_anything_engine::inbox::activity(inbox) {
        if said.get(&wait) != Some(&line) {
            said.insert(wait, line.clone());
            lines.push(line);
        }
    }
    lines
}

/// What the run says, and the status it leaves on the project, when it ends: paused, failed, or
/// a caught bug. A caught bug must not leave the saved status as it last was ("Checking" while
/// nothing runs), or the project looks stuck rather than stopped.
fn run_outcome(result: Result<Result<String, ToolError>, Box<dyn std::any::Any + Send>>, ws: &mut Workspace) -> (bool, String, bool) {
    match result {
        Ok(Ok(m)) => (true, m, false),
        Ok(Err(e)) if e.code == ErrorCode::Cancelled => {
            let _ = ws.set_status(Status::Stopped, "Paused. Send a message to continue.");
            (false, "Paused.".to_string(), true)
        }
        Ok(Err(e)) => {
            let msg = e.for_people();
            let _ = ws.set_status(Status::NeedsYou, msg.clone());
            (false, msg, false)
        }
        Err(_) => {
            let msg = "The workflow hit a bug and stopped safely. Your files are untouched.".to_string();
            let _ = ws.set_status(Status::NeedsYou, msg.clone());
            (false, msg, false)
        }
    }
}

/// What a builder on an API model is told when it calls a tool that needs consent outside the
/// Build tools: the build refuses those itself, without asking the person (#1938).
pub const BUILD_REFUSES_CONSENT: &str = "Nobody was asked: a build doesn't run tools that need the person's consent, so this one didn't run. \
For a plugin's tool, the plugin's `consent` setting in the person's config.toml decides whether it needs consent";

/// Checks in a row that may find the build not working before the run stops and asks for a new
/// request. Each "Try again" used to start another `max_rounds` of checks, with nothing counting
/// across runs, so a build that never came up was checked 40 and 49 times (#736).
pub const NOT_WORKING_CHECK_LIMIT: u32 = 10;

/// Wrap a check error that prevented verifying the finished build, preserving tool-setup
/// remediation alongside the "Try again" guidance (#2178).
fn unchecked_build_error(e: ToolError) -> ToolError {
    const TRY_AGAIN: &str = "Press Try again to check it again. Nothing needs building again.";
    let remediation = match e.remediation.as_deref().map(str::trim) {
        Some(fix) if check::is_unavailable_tool_error(&e) && !fix.is_empty() => {
            if fix.ends_with(['.', '!', '?', ':']) {
                format!("{fix} {TRY_AGAIN}")
            } else {
                format!("{fix}. {TRY_AGAIN}")
            }
        }
        _ => TRY_AGAIN.to_string(),
    };
    let mut out = ToolError::new(e.code, format!("The build is finished, but it couldn't be checked: {}", e.message)).with_remediation(remediation);
    if let Some(details) = e.details {
        out = out.with_details(details);
    }
    out
}

fn not_working(ws: &Workspace) -> ToolError {
    ToolError::new(ErrorCode::OverLimit, format!("The build still isn't working after {} checks in a row, so it stopped.", ws.manifest.not_working_checks))
        .with_remediation("Send a new request with a concrete correction to start again. The last check's note in the feed says what it found.")
}

/// The builder's next request when app/ holds no files: write the project first, then say what the
/// build printed. The reporter's agent claimed `npm run build` had passed while app/ was empty (#736).
const NO_PROJECT_PROMPT: &str = "The check found no project: app/ has no files, so nothing has been written yet and nothing can be built. Create the project's files in app/ now (for a website, a package.json and an index.html or the source files), then build it. Reply with the exact command you ran and the last lines of its output. Say something is built only when that output says so.";

fn no_build_progress(ws: &Workspace) -> ToolError {
    let stop = format!("The build stopped after two builder turns changed no files in {}.", ws.app_place());
    // #736: an empty app/ means the builder never wrote the project, whatever its replies said.
    if app_is_empty(ws) {
        ToolError::new(ErrorCode::OverLimit, format!("{stop} {}", no_files_yet(ws)))
            .with_remediation("Send a new request that asks for the project's files in app/ (such as package.json and index.html), or try another builder.")
    } else {
        ToolError::new(ErrorCode::OverLimit, stop)
            .with_remediation("Send a new request with a concrete correction, or edit the app's files before trying again.")
    }
}

/// Whether the builder has written nothing into app/ (#736). A project folder always holds the
/// workspace's own files, so only app/ can be empty.
fn app_is_empty(ws: &Workspace) -> bool {
    !ws.manifest.app_in_root && folder_is_empty(&ws.app_dir())
}

/// Whether a folder holds nothing: no files or folders, or no folder at all. Its git repository
/// (.git, which every new rebuild/ starts with) isn't something the builder wrote.
fn folder_is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).map(|entries| entries.flatten().all(|e| e.file_name() == ".git")).unwrap_or(true)
}

/// Said when app/ is empty, so a builder that claims it built the project can't hide that nothing
/// was written (#736).
fn no_files_yet(ws: &Workspace) -> String {
    format!("{} has no files yet, so the builder hasn't written the project.", ws.app_place())
}

/// Why a coding agent can't build: never signed in, or signed in `before` with a sign-in that no
/// longer works (expired, or signed out), which the person may not expect.
fn not_signed_in(agent: &str, before: bool) -> String {
    let who = crate::cli_agents::display_for(agent);
    if before { format!("{who}'s sign-in on this computer has expired or was signed out.") } else { format!("{who} isn't signed in on this computer.") }
}

/// Largest builder session the project keeps a copy of.
const MAX_KEPT_SESSION: u64 = 64_000_000;
/// How much of a kept session a new one is handed when the old one isn't on this computer.
const HANDOFF_CHARS: usize = 16_000;

/// The builder's session as the project kept it, if it did.
fn kept_session_bytes(ws: &Workspace) -> Option<Vec<u8>> {
    let path = ws.agent_session_path();
    if std::fs::metadata(&path).ok()?.len() > MAX_KEPT_SESSION {
        return None;
    }
    std::fs::read(path).ok()
}

/// The kept session as text, for a handoff (a broken byte doesn't lose the rest).
fn kept_session(ws: &Workspace) -> Option<String> {
    kept_session_bytes(ws).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// What an API-backend builder is told first: its tools differ from an agent app's.
/// Told to a builder carrying on after the person changed their request.
/// Said to a builder carrying on whose first message now holds the brief as it reads now.
const BRIEF_CHANGED: &str = "Your first message now holds Craft Anything's brief as it reads today, in place of the one this conversation began with: its rules and the request in it may have changed. Where it differs from what you understood before, it stands; the notes after it are still yours.";

/// The brief a kept conversation began with: its first message's first text.
fn kept_brief(path: &Path) -> Option<String> {
    let t: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    t.pointer("/history/0/blocks")?.as_array()?.iter().find(|b| b["type"] == "text")?["text"].as_str().map(str::to_string)
}

const REQUEST_CHANGED: &str = "The person has changed their request since this conversation began: the first message now quotes it as it reads now. Where it differs from what you understood before, the request as it reads now stands; reread it there.";

/// Replace the request quoted in a kept conversation's first message (`Their request: "…"` in
/// the brief) with `request` as it reads now: FDNY's person moved the engine source and wrote the
/// standing hints into the request, and the builder, carrying on, still had the old one, which
/// compaction keeps word for word. Whether it changed anything.
fn refresh_request(path: &Path, request: &str) -> bool {
    const OPEN: &str = "Their request: \"";
    const CLOSE: &str = "\"\nTarget: ";
    let Ok(bytes) = std::fs::read(path) else { return false };
    let Ok(mut t) = serde_json::from_slice::<Value>(&bytes) else { return false };
    let Some(text) = t
        .pointer_mut("/history/0/blocks")
        .and_then(Value::as_array_mut)
        .and_then(|blocks| blocks.iter_mut().find_map(|b| b.get_mut("text").filter(|x| x.as_str().is_some_and(|x| x.contains(OPEN)))))
    else {
        return false;
    };
    let Some(old) = text.as_str() else { return false };
    let Some(start) = old.find(OPEN).map(|i| i + OPEN.len()) else { return false };
    let Some(len) = old[start..].find(CLOSE) else { return false };
    if &old[start..start + len] == request {
        return false;
    }
    *text = Value::String(format!("{}{request}{}", &old[..start], &old[start + len..]));
    serde_json::to_vec(&t).is_ok_and(|b| craft_anything_engine::project::write_atomic(path, &b).is_ok())
}

const API_BUILDER: &str = "Your tools: build_files_list, build_files_search, build_file_read, build_file_write and build_file_edit for the project's files (paths relative to the project folder, e.g. app/src/main.rs), and build_command_run for commands, which run in app/ (never start dev servers or watchers). Where the steps below mention Read, Write, Edit or Bash, use these. For the checklist step use build_checklist (the same shape as TodoWrite: todos with content, activeForm and status) and call it again as you go. Ask the person with core_person_ask only when a choice really changes the result. Other Craft Anything tools are available too; enable a toolset with enable_toolset when you need it. rebuild_check isn't available in this loop: Craft Anything checks your build after each turn instead.";

/// Added to the API loop's note for a builder whose model can see (`vision`).
const SIGHTED_BUILDER: &str = " You can look at pictures: build_file_read on a .png, .jpg, .gif or .webp file shows it to you.";

/// Added to the API loop's note for a builder that can't look at pictures.
const BLIND_BUILDER: &str = " You can't look at pictures: use capture/README.md, capture/capture.json and the evidence instead.";

/// Added to a refinement for a builder that can check its own work.
const CHECK_BEFORE_REPLYING: &str = " Before you reply, check your build again with rebuild_check. Fix the results it says another builder turn can resolve, and state any remaining unverified comparisons.";

/// The backend the person chose for this project, while it's still set up and on (else the
/// default builds it).
pub fn project_builder<'a>(cfg: &crate::AiConfig, ws: &'a Workspace) -> Option<&'a str> {
    ws.manifest.builder.as_deref().filter(|n| cfg.get(n).is_some_and(|b| b.config.enabled))
}

/// A project's saved builder that is no longer usable, and the AI that builds in its place.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BuilderReplacement {
    /// The AI the project saved, which is off or gone.
    pub saved: String,
    /// The AI that builds in its place.
    pub used: String,
}

/// When a project's saved builder is off or gone, who builds instead. An explicitly named backend
/// is not a replacement: it is refused if unusable, and nothing falls back.
pub fn builder_replacement(cfg: &crate::AiConfig, ws: &Workspace, explicit: Option<&str>) -> Option<BuilderReplacement> {
    if explicit.is_some() {
        return None;
    }
    let saved = ws.manifest.builder.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
    if project_builder(cfg, ws).is_some() {
        return None;
    }
    let used = builder_backend(cfg, None).ok()?.config.name;
    (used != saved).then(|| BuilderReplacement { saved: saved.to_string(), used })
}

/// The words for a saved builder that was turned off or removed and the one building instead.
/// English for headless callers; the UI formats its own catalog entry from the literal names.
pub fn replaced_builder_notice(saved: &str, used: &str) -> String {
    format!("The AI chosen for this project ({saved}) is turned off or no longer set up. {used} builds instead.")
}

/// The game engine `app` is now a project of, when it isn't `recorded` (a game that moved from Unity
/// to Godot): an engine's own project file decides, never a guess.
pub(crate) fn switched_engine(recorded: &str, app: &Path) -> Option<&'static stacks::Stack> {
    stacks::found_in(app).filter(|s| s.engine.is_some() && s.name != recorded)
}

/// Whether a build lets its API builder run a tool that needs consent: the Build tools always (they
/// apply the project's approval policy themselves), the Runtime tools (playing and picturing the
/// original and the build) when the person turned on runtime study or the play check, nothing else.
/// What the feed says when the build refuses a tool for its builder: who refused, and how the
/// person can allow it.
pub(crate) fn consent_refused_note(tool: &str) -> String {
    format!(
        "The build didn't let the builder run {tool}: a build allows its Build tools, the runtime tools when runtime study or the play check is on, and Frida when runtime study is on. To allow it, run {tool} yourself or turn those on in Settings."
    )
}

/// What the person's settings let a build's builder run besides its Build tools.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RunsAllowed {
    /// Runtime study or the play check is on: playing, picturing and watching programs.
    pub runtime: bool,
    /// Runtime study is on: studying the original as it runs, Frida's instrumentation included.
    pub study: bool,
}

pub(crate) fn build_consent(toolset: Option<craft_anything_engine::Toolset>, allowed: RunsAllowed) -> bool {
    match toolset {
        Some(craft_anything_engine::Toolset::Build) => true,
        Some(craft_anything_engine::Toolset::Runtime) => allowed.runtime,
        Some(craft_anything_engine::Toolset::Frida) => allowed.study,
        _ => false,
    }
}

/// The backend that builds: the one named while it is set up and on, else the Builder role's,
/// else an agent app, else any enabled AI backend (which builds with our own agent loop and the
/// Build tools).
pub fn builder_backend(cfg: &crate::AiConfig, named: Option<&str>) -> Result<crate::BackendEntry, ToolError> {
    if let Some(n) = named {
        let Some(entry) = cfg.get(n) else {
            return Err(
                ToolError::invalid(format!("No AI backend named {n:?}")).with_remediation("See `craft-anything-cli ai list`, or add one in Settings → AI.")
            );
        };
        if !entry.config.enabled {
            return Err(ToolError::new(ErrorCode::BadSettings, format!("{} is turned off.", entry.config.name))
                .with_remediation("Turn it on in Settings → AI, or choose another backend for this build."));
        }
        return Ok(entry.clone());
    }
    cfg.backend_for(Role::Builder)
        .or_else(|| cfg.enabled().find(|b| b.config.kind == BackendKind::AgentCli))
        .or_else(|| cfg.enabled().next())
        .cloned()
        .ok_or_else(|| {
            ToolError::new(ErrorCode::BadSettings, "Building needs a coding agent (such as Claude Code) or an AI backend with an API key.")
                .with_remediation("Install a coding agent or add an API key in Settings → AI, then try again.")
        })
}

/// Stops a build whose stack needs a program (`cargo`) this computer doesn't have, with how to get it.
fn missing_program_stop(stack: &str, have: impl Fn(&str) -> bool) -> Result<(), ToolError> {
    let Some((program, from)) = stacks::missing_program(stack, have) else { return Ok(()) };
    Err(ToolError::new(ErrorCode::BadSettings, format!("{stack} is built with {program}, which isn't on this computer.")).with_remediation(format!(
        "{from}, then try again; or start the project again with another stack (\"Build with\" in the app, --build-with in the CLI)."
    )))
}

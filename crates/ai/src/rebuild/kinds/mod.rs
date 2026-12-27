//! What is being made. Each kind of target (website, app, game) is a [`TargetKind`]: how a
//! request is recognised as one, its default stack, what the builder is told, and the
//! [`Check`]s that judge a build. A [`KindRegistry`] holds them; add a kind by implementing the
//! trait and calling [`KindRegistry::register`].

pub mod a11y_floor;
pub mod accuracy;
mod app;
pub mod audit;
pub mod carry_over;
mod game;
pub mod hygiene;
pub mod lint;
pub mod matching;
pub mod matching_modules;
pub mod mechanics;
pub mod os;
pub mod own;
pub mod play;
pub mod plugin_check;
pub mod project_check;
pub mod runs;
pub mod screenshot;
pub mod self_test;
pub mod website;

pub use app::{AppKind, CONSOLE_BRIEF, RUNS_BRIEF};
pub use game::{CreditsCheck, GameKind};
pub use mechanics::MechanicsCheck;
pub use runs::RunsCheck;
pub use screenshot::ScreenshotCheck;
pub use self_test::SelfTestCheck;
pub use website::{WebVisualCheck, WebsiteKind};

use super::check::build_check;
use super::*;
use craft_anything_engine::tools::standin_tools;

/// What a kind is recognised from: the person's words, the target and the stack (when chosen).
pub struct DetectCx<'a> {
    /// Lower-case request padded with spaces (`" clone this website "`), for phrase matching.
    pub request: String,
    /// The request as whole lower-case words padded with spaces, punctuation removed.
    pub words: String,
    pub target: &'a TargetRef,
    /// The project's stack, or empty before one is chosen.
    pub stack: &'a str,
    /// Deep mode: the kind may look inside a local target (its files) to pick a stack.
    pub deep: bool,
}

impl<'a> DetectCx<'a> {
    pub fn new(request: &str, target: &'a TargetRef, stack: &'a str) -> DetectCx<'a> {
        let words = stacks::words(request);
        let request = format!(" {} ", request.to_lowercase());
        DetectCx { request, words, target, stack, deep: false }
    }

    /// Any of these phrases appears in the request.
    pub fn says(&self, phrases: &[&str]) -> bool {
        phrases.iter().any(|p| self.request.contains(p))
    }
}

/// Estonian website words: *veebileht*, *koduleht* and *veebisait* with their inflected forms.
/// *veebilehitseja* (a browser) is not a website.
fn is_site_word(w: &str) -> bool {
    (w.starts_with("veebileh") || w.starts_with("koduleh") || w.starts_with("veebisai")) && !w.starts_with("veebilehitseja")
}

/// Whether an Estonian word is in a case that marks a complement (source, means, place or topic)
/// rather than the head of a noun phrase: elative (-st), comitative (-ga), adessive (-l),
/// allative (-le), ablative (-lt), inessive (-s), illative (-sse), translative (-ks),
/// terminative (-ni), abessive (-ta) or essive (-na). The longer endings come first.
fn is_complement_case(w: &str) -> bool {
    const ENDINGS: &[&str] = &["sse", "st", "ga", "le", "lt", "ks", "ni", "ta", "na", "l", "s"];
    ENDINGS.iter().any(|e| w.ends_with(e))
}

/// What the brief is written from.
pub struct BriefCx<'a> {
    pub ws: &'a Workspace,
    /// Deep mode: decompiling the target is allowed (and required for programs).
    pub deep: bool,
    /// Ghidra is installed, so decompiling uses it.
    pub ghidra: bool,
    /// The game engine's editor for engine stacks.
    pub editor: Option<&'a Path>,
    /// An asset provider's key is set up; assets are offered only if the project also allows them
    /// (`Manifest::generate_assets`).
    pub assets: bool,
    /// The picture model chosen in Settings (the table's or one of the person's image APIs); `None` = the table's default.
    pub image_model: Option<&'a craft_anything_engines::assets::ImageModel>,
    /// The builder can look at pictures (an agent app opens them with its Read tool). One that
    /// can't (the API loop) is never sent to open a screenshot; it's told what to use instead.
    pub sees_pictures: bool,
}

/// The words the app uses for a kind's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindWords {
    pub button: &'static str,
    pub icon: &'static str,
    pub ready: &'static str,
    pub change_hint: &'static str,
}

/// A kind of thing Craft Anything can make.
pub trait TargetKind: Send + Sync {
    /// Stable id, stored with the project: `"website"`, `"app"`, `"game"`.
    fn id(&self) -> &'static str;
    /// How the app talks about the result.
    fn words(&self) -> KindWords;
    /// How strongly the request, target and stack say "this kind" (higher wins); `None` if not.
    fn detect(&self, cx: &DetectCx) -> Option<u32>;
    /// The stack used when the person names none.
    fn default_stack(&self, cx: &DetectCx) -> &'static str;
    /// A stack the request names that only this kind understands ("in Godot" for a game).
    fn named_stack(&self, _cx: &DetectCx) -> Option<&'static str> {
        None
    }
    /// Tools a builder of this kind is always offered, however its tools are chosen (each step's
    /// pick, a server's tool limit, a local model's short list): its brief sends it to them.
    fn builder_tools(&self) -> &'static [&'static str] {
        &[]
    }
    /// For a folder target: the program in it to study, when this kind knows one that the usual
    /// search (the biggest program beside a launcher) wouldn't find, such as a kernel ELF.
    fn program_in(&self, _folder: &Path) -> Option<PathBuf> {
        None
    }
    /// For a folder target: also study the folder around the program (a game's content).
    fn studies_folder(&self) -> bool {
        false
    }
    /// For a folder target: study every file in it that holds code, not one program (an
    /// operating system's ROM, System file, drivers and applications).
    fn studies_every_program(&self) -> bool {
        false
    }
    /// "What to build" in the brief.
    fn goal(&self) -> &'static str;
    /// Extra brief sections after the shared steps and rules.
    fn brief_sections(&self, _cx: &BriefCx) -> Vec<String> {
        Vec::new()
    }
    /// Sections added to a follow-up message (a builder that resumes its session sees only that),
    /// for what may have changed since the brief: the project's settings as they are now.
    fn follow_up_sections(&self, _cx: &BriefCx) -> Vec<String> {
        Vec::new()
    }
    /// The result can't be photographed from outside, so the builder screenshots its own.
    fn self_screenshots(&self) -> bool {
        true
    }
    /// How a follow-up tells the builder to rebuild.
    fn rebuild_words(&self) -> &'static str {
        "build it again"
    }
    /// The checks that judge a build of this kind for this project, in order.
    fn checks(&self, ws: &Workspace) -> Vec<Box<dyn Check>>;
    /// The next round's message after a check that wasn't good enough, for a builder that can
    /// look at pictures or one that can't ([`BriefCx::sees_pictures`]).
    fn refine(&self, check: &CheckResult, _sees_pictures: bool) -> String {
        format!(
            "Check {}: {}\n\nFix this in app/, build again until it succeeds, and reply with 1-2 plain sentences on what you changed.",
            check.round, check.note
        )
    }
}

/// What a check works with.
pub struct CheckCx<'a> {
    worker: &'a Worker,
    pub ws: &'a Workspace,
    pub round: u32,
    /// When this round must stop, when it has a time limit (the builder's own checks do).
    until: Option<Instant>,
    /// This run is High accuracy's sabotage ([`crate::rebuild::gates::Sabotage`]): the check
    /// should fail.
    pub sabotage: bool,
}

/// Refuses once a round's time limit has passed. A check still running then gets this error from
/// its next tool call, and its own program runs are stopped by [`CheckStop`].
fn within_limit(until: Option<Instant>, now: Instant) -> Result<(), ToolError> {
    match until {
        Some(t) if now >= t => Err(ToolError::new(craft_anything_evidence::ErrorCode::TimedOut, "The check ran past its time limit, so it was stopped.")),
        _ => Ok(()),
    }
}

/// How a check's own long steps are stopped: the person's pause, and the round's time limit when
/// it has one. A program run watches [`CheckStop::paused`] to stop at a pause and clamps its own
/// deadline with [`CheckStop::time_left`], so a step is cut at the limit even while the check is
/// between tool calls, where a pause can't reach it.
#[derive(Clone, Default)]
pub struct CheckStop {
    stop: CancelToken,
    until: Option<Instant>,
}

impl CheckStop {
    /// A stop that also runs out at `until` (a round's time limit).
    #[cfg(all(test, unix))]
    pub(crate) fn limited(until: Instant) -> CheckStop {
        CheckStop { stop: CancelToken::default(), until: Some(until) }
    }

    /// The person paused or stopped the run.
    pub fn paused(&self) -> bool {
        self.stop.is_cancelled()
    }

    /// The round's time limit has passed.
    pub fn expired(&self) -> bool {
        self.until.is_some_and(|t| Instant::now() >= t)
    }

    /// Either of them: a running program is stopped, and one about to start is refused.
    pub fn cancelled(&self) -> bool {
        self.paused() || self.expired()
    }

    /// How much of the round is left; `None` without a limit.
    pub fn time_left(&self) -> Option<Duration> {
        self.until.map(|t| t.saturating_duration_since(Instant::now()))
    }

    /// Refuses, with the reason, when it's time to stop; for steps that can report one.
    pub fn check(&self) -> Result<(), ToolError> {
        self.stop.check()?;
        within_limit(self.until, Instant::now())
    }
}

impl From<&CancelToken> for CheckStop {
    fn from(stop: &CancelToken) -> CheckStop {
        CheckStop { stop: stop.clone(), until: None }
    }
}

impl Worker {
    /// What compares the rebuilt program's behaviour with the original's, run once on `program`: the
    /// person's own check, or the original's kept runs. None when there is neither.
    pub(super) fn stage_check(&self, ws: &Workspace, program: Option<&Path>) -> Result<Option<CheckResult>, ToolError> {
        let round = crate::rebuild::self_check::SELF_CHECK_ROUND;
        let mut cx = CheckCx { worker: self, ws, round, until: None, sabotage: false };
        let own = project_check::ProjectCommandCheck;
        if own.applies(&cx) {
            return own.run(&mut cx).map(Some);
        }
        let Some(program) = program.filter(|_| !runs::captured(ws).is_empty()) else { return Ok(None) };
        let mut r = CheckResult::new(matching::ID, round, true, String::new());
        matching::behaviour_of(&cx, program, &mut r)?;
        Ok(Some(r))
    }
}

impl CheckCx<'_> {
    /// Open the project's original program as the active target, unless one is open already.
    pub fn open_original(&self) -> Result<(), ToolError> {
        let TargetRef::Local { path } = &self.ws.manifest.target else { return Ok(()) };
        let open = self.worker.engine.session().active().is_ok();
        if open {
            return Ok(());
        }
        self.call("core_target_open", json!({"path": path})).map(|_| ())
    }

    /// An external engine's program (`qemu`, `ffmpeg`…), from Settings → Engines or where it's
    /// installed; none when it isn't.
    pub fn engine_program(&self, id: &str) -> Option<PathBuf> {
        let (tools, store) = {
            let s = self.worker.engine.session();
            (s.settings.engines.tools.clone(), s.settings.engine_store_dir())
        };
        craft_anything_engines::locate(id, &tools, &store)
    }

    /// Craft Anything's own homes for tools that keep state (qvm's machines), so a check's
    /// programs, like the builder's, stay out of the person's own.
    pub fn tool_homes(&self) -> Vec<(&'static str, PathBuf)> {
        craft_anything_engine::tools::build_tools::tool_homes(&self.worker.engine.session().settings)
    }

    /// Stop the emulated machines started since `began` and still running, which a check program
    /// stopped by a pause or its limit left behind; their names.
    pub fn stop_machines_since(&self, command: &str, began: std::time::SystemTime) -> Vec<String> {
        craft_anything_engine::tools::build_tools::stop_machines_started_since(&self.worker.engine.session().settings, self.ws, command, began)
    }

    /// Where the person's own check may keep what it measured for held-out cases: outside the
    /// project, where the builder can't read it. `None` unless held-out cases are on.
    pub fn holdout_dir(&self) -> Option<PathBuf> {
        let s = self.worker.engine.session();
        (s.accurate() && s.settings.build.holdout)
            .then(|| crate::rebuild::gates::holdout_file(&s.settings.engine_store_dir(), &self.ws.root).with_extension("files"))
    }

    /// A line in the feed about what the check is doing now.
    pub fn say(&self, text: &str) {
        self.worker.emit(RunEvent::Agent(crate::AgentEvent::Status { text: text.to_string() }));
    }

    /// Run an engine tool (the same ones the builder has).
    pub fn call(&self, tool: &str, params: Value) -> Result<ToolOutput, ToolError> {
        within_limit(self.until, Instant::now())?;
        self.worker.call(tool, params)
    }

    /// Serve a folder on loopback as the run's preview; returns its address.
    pub fn serve_preview(&self, dir: &Path) -> Result<String, ToolError> {
        let server = serve_dir(dir).map_err(|e| ToolError::io(dir.display(), e))?;
        let url = server.url();
        *self.worker.preview.lock().unwrap_or_else(PoisonError::into_inner) = Some(server);
        self.worker.emit(RunEvent::Preview(url.clone()));
        Ok(url)
    }

    /// The game engine's editor for this run (engine stacks).
    pub fn editor(&self) -> Option<&Path> {
        self.worker.editor.as_deref()
    }

    /// How this check's own program runs are stopped: the person's pause, and the round's time
    /// limit when it has one (see [`CheckStop`]). The clone is cheap.
    pub fn stop(&self) -> CheckStop {
        CheckStop { stop: self.worker.stop.clone(), until: self.until }
    }

    /// How builds are judged (`[build]` in settings).
    pub fn build_settings(&self) -> craft_anything_engine::settings::BuildSettings {
        self.worker.engine.session().settings.build.clone()
    }

    /// Add the near misses of the build's cited constants to a lint report (none in Clean room).
    pub fn cite_check(&self, report: &mut craft_anything_engine::lint::Report) {
        let originals = craft_anything_engine::cited::originals(&self.worker.engine.session());
        craft_anything_engine::cited::add_to(report, &self.ws.app_dir(), &originals);
    }

    /// Deep mode is on (Ghidra enabled): the builder had to decompile a program target.
    pub fn deep(&self) -> bool {
        !self.worker.engine.session().clean_room()
    }

    /// High accuracy mode ([`craft_anything_engine::session::Session::accurate`]).
    pub fn accurate(&self) -> bool {
        self.worker.engine.session().accurate()
    }

    /// Ask the builder's own model to judge the play check's pictures (one turn, no tools), and add
    /// its tokens and cost to the project's usage. None when there's no judge: the builder is a
    /// coding agent (which opens the pictures itself) or its model can't see pictures.
    pub fn judge(&self, blocks: Vec<crate::model::Block>) -> Option<Result<String, ToolError>> {
        let sees = self.worker.judge.as_ref()?.lock().unwrap_or_else(PoisonError::into_inner).sees_pictures;
        if !sees {
            return None;
        }
        self.ask_builder_model(play::JUDGE_SYSTEM, blocks)
    }

    /// Whether checks can ask the builder's own model (an API builder; a coding agent can't be).
    pub fn can_ask_builder_model(&self) -> bool {
        self.worker.judge.is_some()
    }

    /// Ask the builder's own model one question (one turn, no tools) with `system` as its
    /// instructions, adding its tokens and cost to the project's usage. None when there's no such
    /// model for checks.
    pub fn ask_builder_model(&self, system: &str, blocks: Vec<crate::model::Block>) -> Option<Result<String, ToolError>> {
        let judge = self.worker.judge.as_ref()?;
        let mut judge = judge.lock().unwrap_or_else(PoisonError::into_inner);
        let stop = crate::model::Stop::for_tool(self.worker.stop.clone());
        let asked = within_limit(self.until, Instant::now()).and_then(|()| judge.ask_with(system, blocks, &stop));
        Some(asked.map(|(text, usage, cost)| {
            if let Some(clock) = &self.worker.usage {
                let saved = ProjectUsage::update(&clock.root, |u| u.add_turn(usage.input_tokens, usage.output_tokens, cost, false));
                if let Err(e) = saved {
                    log::warn!("Couldn't save the project's usage: {}", e.message);
                }
            }
            text
        }))
    }

    /// Where engines and helpers are kept (the .NET method runner is built there).
    pub fn store_dir(&self) -> PathBuf {
        self.worker.engine.session().settings.engine_store_dir()
    }

    /// The Godot installed on this computer, which opens a Godot project.
    pub fn godot(&self) -> Option<PathBuf> {
        let store = self.worker.engine.session().settings.engine_store_dir();
        use craft_anything_engines::game as engine_game;
        engine_game::inventory(&engine_game::Places::here(store)).best(engine_game::Builder::Godot).map(|i| i.program.clone())
    }
}

/// The checks that judge this project's build: a project of Craft Anything's own has its own;
/// in instruction matching mode a program's rebuild is held only to [`matching::MatchCheck`] (the
/// original split and rewritten in C, not a new program); otherwise the kind's.
pub(super) fn checks_for(kind: &dyn TargetKind, ws: &Workspace, matching: bool) -> Vec<Box<dyn Check>> {
    if ws.manifest.own_project() {
        own::checks()
    } else if matching_checks(ws, matching) {
        matching::checks()
    } else {
        kind.checks(ws)
    }
}

/// Whether this project's build is held to the instruction match ([`matching::MatchCheck`]).
fn matching_checks(ws: &Workspace, matching: bool) -> bool {
    !ws.manifest.own_project() && matching && matches!(ws.manifest.target, TargetRef::Local { .. })
}

/// The ids of the WASM plugins' checks that join `kind`'s.
pub(super) fn plugin_ids(session: &craft_anything_engine::Session, kind: &dyn TargetKind) -> Vec<String> {
    craft_anything_engine::wasm_plugins::checks(session)
        .iter()
        .filter(|c| c.kinds.is_empty() || c.kinds.iter().any(|k| k == kind.id()))
        .map(|c| c.id.to_string())
        .collect()
}

impl Worker {
    /// Run the checks the kind asks for in this round, in order, then the WASM plugins' checks for
    /// this kind. One that fails stops the rest: a later check needs what an earlier one proved (a
    /// screenshot needs a build).
    pub(super) fn run_checks(&self, ws: &Workspace, kind: &dyn TargetKind, round: u32) -> Result<Vec<CheckResult>, ToolError> {
        self.run_checks_within(ws, kind, round, None)
    }

    /// As [`Worker::run_checks`], with a time limit for the whole round when `limit` is given. The
    /// person's pause is looked at before each check, and so is the limit; a check that would
    /// start past the limit is reported as not run, and one already running is stopped by its own
    /// program runs watching [`CheckStop`]. Each check is said before it runs, as its own step, so
    /// a stall names the check it is in.
    pub(super) fn run_checks_within(&self, ws: &Workspace, kind: &dyn TargetKind, round: u32, limit: Option<Duration>) -> Result<Vec<CheckResult>, ToolError> {
        let until = limit.map(|l| Instant::now() + l);
        // The check reads a stand-in backend from the start of its recording, whatever the builder
        // wrote to it before, and says how many writes it refused, since those changed nothing.
        let refused_before = standin_tools::start_of_check(&self.engine.session());
        let mut cx = CheckCx { worker: self, ws, round, until, sabotage: false };
        let mut gates = cx.accurate().then(|| Gates::open(self, ws, until));
        let from_plugins = craft_anything_engine::wasm_plugins::checks(&self.engine.session());
        let plugin_checks = from_plugins
            .into_iter()
            .filter(|c| c.kinds.is_empty() || c.kinds.iter().any(|k| k == kind.id()))
            .map(|check| Box::new(plugin_check::PluginJudge { check, kind: kind.id() }) as Box<dyn Check>);
        let matching = self.engine.session().matching();
        let all = checks_for(kind, ws, matching);
        let theirs = std::iter::once(Box::new(project_check::ProjectCommandCheck) as Box<dyn Check>);
        // The person's own check comes first: it's the bar they set, and its output is what the
        // builder most needs when it fails. In instruction matching the share comes first instead:
        // it's taken every round, and their check is in addition to it, so a check of theirs that
        // fails can't keep the share from being scored.
        let ordered: Vec<Box<dyn Check>> = if matching_checks(ws, matching) { all.into_iter().chain(theirs).collect() } else { theirs.chain(all).collect() };
        // A check that doesn't run in this run leaves no result, and isn't numbered or named.
        let checks: Vec<Box<dyn Check>> = ordered.into_iter().chain(plugin_checks).filter(|c| c.applies(&cx)).collect();
        let mut out = Vec::new();
        for (i, c) in checks.iter().enumerate() {
            // Pause, or a round past its limit, stops before this check starts. A check that
            // couldn't start is a failed result, so its reason reaches the builder and the feed.
            if let Err(e) = cx.stop().check() {
                if e.code == craft_anything_evidence::ErrorCode::Cancelled {
                    return Err(e);
                }
                out.push(CheckResult::new(c.id(), round, false, format!("Not run: {}", e.message)));
                break;
            }
            // Said before the check runs, so a stall names the check it is in. The builder's own
            // checks are part of its working turn; a real round's are the Check stage the feed,
            // the CLI and the progress panel show.
            // In instruction matching the person's check judges the finished rebuild: until the
            // share reaches the goal the program is still mostly the original's assembly, so
            // passing it says little and failing it isn't what to work on. It waits for the goal.
            if c.id() == project_check::ProjectCommandCheck::ID
                && matching_checks(ws, matching)
                && let Some(m) = out.iter_mut().find(|r| r.check == matching::ID)
                && let (Some(share), Some(goal)) = (m.similarity, m.good_enough)
                && share < goal
            {
                let said =
                    format!("The project's additional check runs once the match reaches its goal ({goal:.1}%); at {share:.1}% it wasn't run this round.");
                m.note = if m.note.is_empty() { said } else { format!("{}\n{said}", m.note) };
                continue;
            }
            let (step, doing) = if round == self_check::SELF_CHECK_ROUND { (Step::Build, "Checking its work") } else { (Step::Check, "Checking the build") };
            self.emit(RunEvent::Step { step, text: format!("{doing} ({} of {}): {}…", i + 1, checks.len(), c.id()) });
            let mut r = c.run(&mut cx)?;
            if let Some(g) = gates.as_mut() {
                g.judge(self, ws, c.as_ref(), &mut r)?;
            }
            let failed = !r.passed;
            out.push(r);
            if failed {
                break;
            }
        }
        if let Some(g) = gates {
            g.save();
        }
        let refused = standin_tools::writes_refused(&self.engine.session()).saturating_sub(refused_before);
        if let (true, Some(last)) = (refused > 0, out.last_mut()) {
            let writes = if refused == 1 { "1 write".to_string() } else { format!("{refused} writes") };
            let said = format!("The stand-in backend refused {writes} nobody recorded during this check, so what they would have changed wasn't seen.");
            last.note = if last.note.is_empty() { said } else { format!("{} {said}", last.note) };
        }
        Ok(out)
    }
}

/// High accuracy's gates for one round ([`crate::rebuild::gates`]): opened before its first
/// check (stopping the build's running machines), consulted after each, saved at the end.
struct Gates {
    record: gates::GateRecord,
    held: gates::GateRecord,
    record_path: PathBuf,
    held_path: PathBuf,
    holdout: bool,
    /// The person's own check's command, which names its version.
    command: Option<String>,
    /// A round of the builder's own checks (`rebuild_check`): compared and ratcheted, but the
    /// extra runs (sabotage, twin) wait for a real round, which has no time limit.
    own_round: bool,
    /// When the round must end.
    until: Option<Instant>,
}

use crate::rebuild::gates;

impl Gates {
    fn open(worker: &Worker, ws: &Workspace, until: Option<Instant>) -> Gates {
        let (store, holdout) = {
            let s = worker.engine.session();
            (s.settings.engine_store_dir(), s.settings.build.holdout)
        };
        let stopped = worker.quiet_machines(ws);
        if !stopped.is_empty() {
            worker.emit(RunEvent::Agent(crate::AgentEvent::Status {
                text: format!("High accuracy checks on a quiet machine: stopped the build's emulated machines still running ({}).", stopped.join(", ")),
            }));
        }
        let record_path = ws.records_dir().join(gates::GATES_FILE);
        let held_path = gates::holdout_file(&store, &ws.root);
        Gates {
            record: gates::GateRecord::load(&record_path),
            held: if holdout { gates::GateRecord::load(&held_path) } else { gates::GateRecord::default() },
            record_path,
            held_path,
            holdout,
            command: ws.manifest.check.as_ref().map(|c| c.command.clone()),
            own_round: false,
            until,
        }
    }

    fn save(&self) {
        if let Err(e) = self.record.save(&self.record_path) {
            log::warn!("couldn't keep High accuracy's gate record: {e}");
        }
        if self.holdout
            && let Err(e) = self.held.save(&self.held_path)
        {
            log::warn!("couldn't keep the held-out cases' record: {e}");
        }
    }

    /// Hold `r` to the gates: where it first diverges leads its note; a pass counts once the
    /// check has been seen to fail; a first pass with scores runs twice for their noise; each
    /// score is held to its best; held-out scores are hidden.
    fn judge(&mut self, worker: &Worker, ws: &Workspace, c: &dyn Check, r: &mut CheckResult) -> Result<(), ToolError> {
        let until = self.until;
        self.own_round = r.round == self_check::SELF_CHECK_ROUND;
        gates::lead_with_divergence(r);
        let command = if r.check == project_check::ProjectCommandCheck::ID { self.command.clone() } else { None };
        let fp = gates::fingerprint(r, command.as_deref());
        if r.passed && !r.inconclusive {
            self.prove(worker, ws, c, r, &fp, command.as_deref())?;
            if !self.own_round && !gates::scores_of(r).is_empty() && !self.record.twinned.contains(&fp) {
                worker.emit(RunEvent::Agent(crate::AgentEvent::Status {
                    text: format!("High accuracy: running {} again on the same build, once, to measure how much its scores move by themselves…", r.check),
                }));
                let mut cx = CheckCx { worker, ws, round: r.round, until, sabotage: false };
                let again = c.run(&mut cx)?;
                for (key, moved) in gates::noise_between(r, &again) {
                    let name = key.split_once('/').map_or(key.as_str(), |(_, n)| n).to_string();
                    let rec = if self.holdout && gates::held_out(&r.check, &name) { &mut self.held } else { &mut self.record };
                    let n = rec.noise.entry(key).or_insert(0.0);
                    *n = n.max(moved);
                }
                self.record.twinned.insert(fp.clone());
            }
        }
        let (shown, hidden) = gates::ratchet(r, &mut self.record, &mut self.held, self.holdout);
        gates::mark_regressions(r, &shown, hidden);
        if self.holdout {
            gates::hide_held_out(r);
        }
        Ok(())
    }

    /// Whether the check has been seen to fail: before, in this project, or now on a sabotaged
    /// build. A pass that hasn't carries a failed claim saying so.
    fn prove(&mut self, worker: &Worker, ws: &Workspace, c: &dyn Check, r: &mut CheckResult, fp: &str, command: Option<&str>) -> Result<(), ToolError> {
        if let Some(how) = self.record.proven.get(fp) {
            if let Some(why) = how.strip_prefix(gates::UNTRIED) {
                r.note = format!("{}\n(High accuracy couldn't show this check can fail: {why})", r.note);
            }
            return Ok(());
        }
        if gates::failed_before(ws, r, command) {
            self.record.proven.insert(fp.to_string(), "failed in an earlier round of this project".into());
            return Ok(());
        }
        if self.own_round {
            r.claims.push(gates::unproven("Not yet: the next check round tries it on a sabotaged build."));
            return Ok(());
        }
        worker.emit(RunEvent::Agent(crate::AgentEvent::Status { text: format!("High accuracy: checking that {} can fail, on a sabotaged build…", r.check) }));
        match worker.sabotaged(c, ws, r.round, self.until) {
            Ok(s) if !s.passed && !s.inconclusive => {
                self.record.proven.insert(fp.to_string(), "failed on a sabotaged build".into());
            }
            Ok(s) if s.inconclusive => {
                let why = format!("the sabotaged build couldn't be checked ({})", s.note.lines().next().unwrap_or_default());
                r.note = format!("{}\n(High accuracy couldn't show this check can fail: {why})", r.note);
                self.record.proven.insert(fp.to_string(), format!("{}{why}", gates::UNTRIED));
            }
            Ok(_) => r.claims.push(gates::unproven(&if c.id() == project_check::ProjectCommandCheck::ID {
                "It passed with CRAFT_SABOTAGE=1 too. A check High accuracy can count must fail when that is set (break what it checks: an empty ROM, a missing file)."
                    .to_string()
            } else {
                format!("It passed on a sabotaged build too (an empty {}), so it can't tell a broken build from a working one.", ws.app_place())
            })),
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => r.claims.push(gates::unproven(&format!("The sabotaged run couldn't be made: {}", e.message))),
        }
        Ok(())
    }
}

impl Worker {
    /// Stop the emulated machines this build started that are still running, before High
    /// accuracy's checks: the build's own, named in its activity log, made since the project was.
    fn quiet_machines(&self, ws: &Workspace) -> Vec<String> {
        let (program, own_home, roms) = {
            let s = self.engine.session();
            (s.settings.engine_path(craft_anything_engines::qvm::ID), s.settings.qvm_home(), s.settings.engines.mame_roms.clone())
        };
        let Some(program) = program else { return Vec::new() };
        let Ok(log) = std::fs::read_to_string(ws.records_dir().join(craft_anything_engine::workspace::ACTIVITY_LOG)) else { return Vec::new() };
        let mut homes = craft_anything_engines::qvm::homes_named(&log);
        if !homes.contains(&own_home) {
            homes.push(own_home);
        }
        let since = std::time::UNIX_EPOCH + Duration::from_millis(ws.manifest.created_ms);
        let named = |name: &str| super::vm_named_in(&log, name);
        let never: craft_anything_engines::qvm::Cancel = Arc::new(|| false);
        let mut stopped = Vec::new();
        for home in homes.into_iter().filter(|h| h.join("vms").is_dir()) {
            let q = craft_anything_engines::qvm::Qvm { program: program.clone(), home, rompath: roms.clone() };
            stopped.extend(craft_anything_engines::qvm::stop_idle_running(&q, &named, since, Duration::ZERO, &never));
        }
        stopped
    }

    /// Run `c` so that it should fail: the person's own check told `CRAFT_SABOTAGE=1`, any other
    /// on an empty copy of the project's app ([`gates::Sabotage`]).
    fn sabotaged(&self, c: &dyn Check, ws: &Workspace, round: u32, until: Option<Instant>) -> Result<CheckResult, ToolError> {
        if c.id() == project_check::ProjectCommandCheck::ID {
            let mut cx = CheckCx { worker: self, ws, round, until, sabotage: true };
            return c.run(&mut cx);
        }
        let store = self.engine.session().settings.engine_store_dir();
        let dir = store.join("sabotage").join(format!("{}-{round}", std::process::id()));
        let copy = gates::empty_project(ws, &dir).map_err(|e| ToolError::io(dir.display(), e))?;
        let mut cx = CheckCx { worker: self, ws: &copy, round, until, sabotage: true };
        let result = c.run(&mut cx);
        let _ = std::fs::remove_dir_all(&dir);
        result
    }
}

/// One way of judging a build.
pub trait Check: Send + Sync {
    /// Stable id, stored in each [`CheckResult`].
    fn id(&self) -> &'static str;
    /// Whether it runs in this run at all (a skipped check leaves no result).
    fn applies(&self, _cx: &CheckCx) -> bool {
        true
    }
    /// Whether another builder turn can address this result. Missing measurement support stays
    /// unverified, but asking the builder to change its code cannot provide the check's oracle.
    fn can_refine(&self, _result: &CheckResult) -> bool {
        true
    }
    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError>;
}

/// A plugin check absent from the kind's own list retains the default refinement behavior.
pub(super) fn can_refine(checks: &[Box<dyn Check>], result: &CheckResult) -> bool {
    checks.iter().find(|check| check.id() == result.check).is_none_or(|check| check.can_refine(result))
}

/// A check that runs only in Deep mode on a program target, where the brief asked for what it
/// checks (an app's mechanics sheet, the credits for a game's original files).
pub struct DeepOnly<C>(pub C);

impl<C: Check> Check for DeepOnly<C> {
    fn id(&self) -> &'static str {
        self.0.id()
    }
    fn applies(&self, cx: &CheckCx) -> bool {
        matches!(cx.ws.manifest.target, TargetRef::Local { .. }) && cx.deep() && self.0.applies(cx)
    }
    fn can_refine(&self, result: &CheckResult) -> bool {
        self.0.can_refine(result)
    }
    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        self.0.run(cx)
    }
}

/// The project's own build must succeed (cargo, npm, or the game engine's); a static site has none.
pub struct BuildCheck;

impl Check for BuildCheck {
    fn id(&self) -> &'static str {
        CheckResult::BUILD
    }
    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let (passed, note) =
            build_check(&cx.ws.app_dir(), cx.ws.app_place(), &cx.ws.manifest.stack, cx.ws.manifest.toolchain.as_deref(), cx.editor(), &cx.stop(), &[])?;
        // #736: a failed build of an empty app/ says first that nothing was written.
        let note = if !passed && app_is_empty(cx.ws) { format!("{} {note}", no_files_yet(cx.ws)) } else { note };
        Ok(CheckResult::new(self.id(), cx.round, passed, note))
    }
}

/// The kinds a run can choose from.
#[derive(Clone)]
pub struct KindRegistry {
    kinds: Vec<Arc<dyn TargetKind>>,
}

impl std::fmt::Debug for KindRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.kinds.iter().map(|k| k.id())).finish()
    }
}

impl Default for KindRegistry {
    fn default() -> Self {
        KindRegistry::built_in()
    }
}

impl KindRegistry {
    /// Website, game and app.
    pub fn built_in() -> KindRegistry {
        KindRegistry { kinds: vec![Arc::new(WebsiteKind), Arc::new(GameKind), Arc::new(os::OsKind), Arc::new(AppKind)] }
    }

    /// Add a kind, or replace the one with the same id.
    pub fn register(&mut self, kind: Arc<dyn TargetKind>) {
        self.kinds.retain(|k| k.id() != kind.id());
        self.kinds.push(kind);
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn TargetKind>> {
        self.kinds.iter().find(|k| k.id() == id).cloned()
    }

    pub fn ids(&self) -> Vec<&'static str> {
        self.kinds.iter().map(|k| k.id()).collect()
    }

    /// The kind that claims the project most strongly; ties go to the one registered first.
    pub fn detect(&self, request: &str, target: &TargetRef, stack: &str) -> Option<Arc<dyn TargetKind>> {
        let cx = DetectCx::new(request, target, stack);
        let mut best: Option<(u32, &Arc<dyn TargetKind>)> = None;
        for k in &self.kinds {
            if let Some(score) = k.detect(&cx)
                && best.is_none_or(|(b, _)| score > b)
            {
                best = Some((score, k));
            }
        }
        best.map(|(_, k)| k.clone())
    }

    /// The kind and stack for a new project: a stack the person names wins, else the kind's. In
    /// Deep mode (`deep`) the kind's default may come from looking inside the target.
    pub fn choose(&self, request: &str, target: &TargetRef, deep: bool) -> Option<(Arc<dyn TargetKind>, &'static str)> {
        let kind = self.detect(request, target, "")?;
        let cx = DetectCx { deep, ..DetectCx::new(request, target, "") };
        let stack = kind.named_stack(&cx).or_else(|| named_stack(&cx)).unwrap_or_else(|| kind.default_stack(&cx));
        Some((kind, stack))
    }

    /// The stack the request names, if it names one any kind knows ("in Godot", "use Electron").
    pub fn named(&self, request: &str, target: &TargetRef) -> Option<&'static str> {
        let cx = DetectCx::new(request, target, "");
        self.kinds.iter().find_map(|k| k.named_stack(&cx)).or_else(|| named_stack(&cx))
    }
}

/// Stacks any kind can be asked for by name (`asked_by` in `stacks.toml`).
fn named_stack(cx: &DetectCx) -> Option<&'static str> {
    stacks::asked_for(&cx.words).map(|s| s.name.as_str())
}

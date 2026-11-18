//! Playing a game: the original and the rebuild alike. `runtime_game_start` starts one and keeps it
//! running across calls, `runtime_game_input_send` presses keys and clicks in its window (Windows
//! for now), `runtime_game_frames_capture` pictures it now or over time, `runtime_game_stop` ends
//! it, and `runtime_games_compare` plays the same steps on the original and the rebuild and puts
//! their pictures side by side with a likeness score. The builder (a model that can see) plays,
//! looks and compares, instead of trusting the build's own self-test.
//!
//! Pictures are saved as PNG files (in the project's `play/` folder when there is a project) and
//! named in the result, for the model to open: they never travel inline. Real input reaches a game
//! only while its window is in front, so playing takes over the screen; with `guard` on (the
//! default) it stops as soon as the person moves the mouse or puts another window in front.

use super::web_common::{Image, decode_png, encode_png};
use super::window_tools::process_tree;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::tools::interaction_tools::{inbox, workspace_of};
use craft_anything_evidence::{Confidence, Coverage, ErrorCode, EvidenceBuilder, Limitation, Location, Subject, ToolError};
use craft_anything_platform::process::{Process, RunningProcess};
use craft_anything_platform::sync::Mutex;
use craft_anything_platform::window::WindowRef;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

/// Games running at once in one session.
const MAX_GAMES: usize = 4;
/// Steps in one call.
const MAX_STEPS: usize = 1000;
/// One hold or wait.
const MAX_HOLD_MS: u32 = 10_000;
/// The shortest hold a picture can be taken in the middle of (`look_while_held`).
const MIN_HELD_LOOK_MS: u32 = 300;
const MAX_WAIT_MS: u32 = 60_000;
/// All the steps of one call together.
const MAX_CALL_MS: u64 = 30 * 60 * 1000;
/// Pictures in one burst.
const MAX_FRAMES: u32 = 30;
/// Characters typed in one step.
const MAX_TEXT: usize = 500;
/// Checkpoints compared in one comparison: the start and 100 looks.
const MAX_CHECKPOINTS: usize = 101;

const EFFECTS_START: Effects =
    Effects::LAUNCHES_PROCESS.union(Effects::EXECUTES_FOREIGN_CODE).union(Effects::WRITES_FILESYSTEM).union(Effects::MUTATES_SESSION);

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "runtime_game_start",
            title: "Start a game to play",
            summary: "Start a game, the original (`game.program`: the full path of its program, as found in the original's folder) or this project's build (`game.build: true`), wait for its window (wait_secs, default 30), and keep it running for runtime_game_input_send, runtime_game_frames_capture and runtime_game_stop (it's ended after `minutes`, default 60, or when the session ends). Returns the session id, the window's size and the path of a first picture (open it to look; pictures go in the project's play/<session>/ folder). Runs the program, so it needs consent.",
            beginner: "Starts a game so it can be played and watched.",
            toolset: Toolset::Runtime,
            effects: EFFECTS_START,
            requires: Requires::Nothing,
            input_schema: schema_of::<StartParams>,
            run: runtime_game_start,
        },
        ToolSpec {
            id: "runtime_game_input_send",
            title: "Play a game",
            summary: "Press keys and click in a game started with runtime_game_start (Windows). `steps` run in order, each one of: {key: \"Left\", hold_ms?} (one key, held hold_ms, default 80), {keys: [\"Ctrl\", \"S\"], hold_ms?} (pressed together), {text: \"name\"}, {click: [x, y], button?: left|right|middle, count?, hold_ms?}, {move: [x, y]} or {wait_ms: 500}; x and y are pixels in the game's picture, from its top-left. Add look: true to a step to take a picture right after it (look_while_held: true takes it halfway through a held key or click instead); with none, one is taken after the last step. {still_ms: 3000} waits until the picture stops changing, for at most that long. Keys: letters, digits, F1-F12, Up, Down, Left, Right, Space, Enter, Escape, Tab, Backspace, Shift, Ctrl, Alt, Insert, Delete, Home, End, PageUp, PageDown, Numpad0-9 and punctuation (Minus, Equals, Comma, Period, Slash, Semicolon, Quote, BracketLeft, BracketRight, Backslash, Backquote). The game's window is brought to the front and takes over the screen while this runs; it stops at once when the person moves the mouse or another window comes to the front (`stopped` says so; don't retry against the person, ask them). Returns how many steps ran and the pictures' paths (open them to look).",
            beginner: "Presses keys and clicks in a running game, then looks at it.",
            toolset: Toolset::Runtime,
            effects: Effects::CHANGES_UI_STATE.union(Effects::LAUNCHES_PROCESS).union(Effects::WRITES_FILESYSTEM).union(Effects::MUTATES_SESSION),
            requires: Requires::Nothing,
            input_schema: schema_of::<InputParams>,
            run: runtime_game_input_send,
        },
        ToolSpec {
            id: "runtime_game_frames_capture",
            title: "Watch a game",
            summary: "Picture a game started with runtime_game_start: one picture now, or `count` pictures (up to 30) `interval_ms` apart (default 500) to see movement and animation, saved as PNGs with a contact sheet of them all. Doesn't press anything or bring the window to the front. Returns the pictures' paths (open the sheet, or a picture, to look).",
            beginner: "Takes pictures of a running game, one or several over time.",
            toolset: Toolset::Runtime,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::MUTATES_SESSION),
            requires: Requires::Nothing,
            input_schema: schema_of::<FramesParams>,
            run: runtime_game_frames_capture,
        },
        ToolSpec {
            id: "runtime_game_pause",
            title: "Pause a game",
            summary: "Freeze a game started with runtime_game_start (paused: true, the default) after taking its picture, or let it run again (paused: false), on Windows. While it's paused, nothing in it moves: open the picture, choose the next second or two of inputs and send them with runtime_game_input_send, which lets it run for those steps and pauses it again with a new picture (then_pause). Play a game step by step this way: look, decide, act, look. Its clock may jump when it runs again.",
            beginner: "Freezes a game so the next moves can be planned.",
            toolset: Toolset::Runtime,
            effects: Effects::CHANGES_UI_STATE.union(Effects::LAUNCHES_PROCESS).union(Effects::WRITES_FILESYSTEM).union(Effects::MUTATES_SESSION),
            requires: Requires::Nothing,
            input_schema: schema_of::<PauseParams>,
            run: runtime_game_pause,
        },
        ToolSpec {
            id: "runtime_game_stop",
            title: "Stop a game",
            summary: "End a game started with runtime_game_start (and everything it started). Its pictures stay where they were saved.",
            beginner: "Closes a game that was being played.",
            toolset: Toolset::Runtime,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<StopParams>,
            run: runtime_game_stop,
        },
        ToolSpec {
            id: "runtime_games_compare",
            title: "Play the original and the rebuild",
            summary: "Play the same steps (as runtime_game_input_send takes them) on the original (`original.program`) and then on the rebuild (`rebuild.build: true`, or a program), each started fresh and given settle_ms (default 3000) after its window appears. A picture is taken at the start, after every step marked look: true (or after the last step when none is), and the pairs are saved side by side with a likeness score (0-100, how alike the two pictures are, scaled to the same size). Returns, for each checkpoint, the side-by-side picture's path (open it to see where they differ), the score and both pictures, and an overview sheet. Timing and randomness differ between runs, so read the pictures, not only the scores. Runs both programs and takes over the screen while it plays (Windows); needs consent.",
            beginner: "Plays the original game and your rebuild the same way and shows them side by side.",
            toolset: Toolset::Runtime,
            effects: EFFECTS_START.union(Effects::CHANGES_UI_STATE),
            requires: Requires::Nothing,
            input_schema: schema_of::<CompareParams>,
            run: runtime_games_compare,
        },
    ]
}

/// Which game to start.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GameSpec {
    /// The program to start: a full path (the original's own .exe, for example).
    #[serde(default)]
    pub program: Option<PathBuf>,
    /// Arguments for it.
    #[serde(default)]
    pub args: Vec<String>,
    /// Its working folder (a full path); its program's folder when left out.
    #[serde(default)]
    pub working_directory: Option<PathBuf>,
    /// Start this project's build (as Play does) instead of a program.
    #[serde(default)]
    pub build: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartParams {
    pub game: GameSpec,
    /// Seconds to wait for its window (default 30, at most 180).
    #[serde(default)]
    pub wait_secs: Option<u64>,
    /// Minutes before it's ended anyway (default 60, at most 240).
    #[serde(default)]
    pub minutes: Option<u64>,
    /// Where to save its pictures (a full path); the project's play/<session>/ by default.
    #[serde(default)]
    pub frames_dir: Option<PathBuf>,
}

/// One thing to do in the game. Exactly one of key, keys, text, click, move and wait_ms.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub keys: Option<Vec<String>>,
    #[serde(default)]
    pub text: Option<String>,
    /// [x, y] in the game's picture.
    #[serde(default)]
    pub click: Option<[i64; 2]>,
    /// [x, y] in the game's picture.
    #[serde(default, rename = "move")]
    pub move_to: Option<[i64; 2]>,
    #[serde(default)]
    pub wait_ms: Option<u32>,
    /// How long a key or button is held (milliseconds).
    #[serde(default)]
    pub hold_ms: Option<u32>,
    /// left (default), right or middle.
    #[serde(default)]
    pub button: Option<String>,
    /// Clicks in a row (2 for a double click).
    #[serde(default)]
    pub count: Option<u32>,
    /// Take a picture right after this step.
    #[serde(default)]
    pub look: bool,
    /// Take the picture halfway through this step's hold instead, while the key or button is
    /// still down (a menu that's open only while a key is held). Needs hold_ms of 300 at least.
    #[serde(default)]
    pub look_while_held: bool,
    /// Wait until the picture stops changing (two pictures in a row alike), for at most this many
    /// milliseconds, instead of a fixed wait (a fade that takes longer on one run than another).
    #[serde(default)]
    pub still_ms: Option<u32>,
    /// A name for this checkpoint in a comparison.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputParams {
    /// From runtime_game_start.
    pub session: String,
    pub steps: Vec<Step>,
    /// Stop when the person moves the mouse or another window comes to the front (default true).
    #[serde(default)]
    pub guard: Option<bool>,
    /// Pause the game again after these steps (default: if it was paused). With runtime_game_pause,
    /// play in steps: look, choose the next second or two of inputs, let it run, look again.
    #[serde(default)]
    pub then_pause: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PauseParams {
    pub session: String,
    /// true (default) freezes the game after taking its picture; false lets it run again.
    #[serde(default)]
    pub paused: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FramesParams {
    pub session: String,
    /// Pictures to take (default 1, at most 30).
    #[serde(default)]
    pub count: Option<u32>,
    /// Milliseconds between them (default 500, 50 to 10000).
    #[serde(default)]
    pub interval_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopParams {
    pub session: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompareParams {
    pub original: GameSpec,
    pub rebuild: GameSpec,
    /// The same steps for both (see runtime_game_input_send); may be empty to compare how they start.
    #[serde(default)]
    pub steps: Vec<Step>,
    /// Seconds to wait for each window (default 30, at most 180).
    #[serde(default)]
    pub wait_secs: Option<u64>,
    /// Milliseconds after a window appears before playing (default 3000, at most 60000): loading and intros.
    #[serde(default)]
    pub settle_ms: Option<u32>,
    /// Where to save the pictures (a full path); the project's play/compare-<n>/ by default.
    #[serde(default)]
    pub frames_dir: Option<PathBuf>,
}

// ---------------------------------------------------------------------------------------------
// Running games

/// One game being played.
struct Game {
    process: RunningProcess,
    window: WindowRef,
    program: PathBuf,
    frames: PathBuf,
    /// Shown in paths: relative to the project when the pictures are inside it.
    shown: Option<PathBuf>,
    started: Instant,
    pictures: u32,
    /// Frozen by runtime_game_pause (or input sent with then_pause).
    paused: bool,
    /// The last picture taken, as shown: what a frozen game looks like.
    last_picture: Option<String>,
}

/// The games running in this session, by id; each is ended when it's stopped, when its time is up,
/// or when the session (and this) is dropped.
#[derive(Default)]
struct Games {
    next: Mutex<u32>,
    running: Mutex<BTreeMap<String, Game>>,
}

fn games(ctx: &mut Ctx<'_>) -> Arc<Games> {
    if let Some(g) = ctx.session.ext.get::<Games>() {
        return g;
    }
    let g = Arc::new(Games::default());
    ctx.session.ext.insert(g.clone());
    g
}

fn unknown(id: &str, g: &Games) -> ToolError {
    let open: Vec<String> = g.running.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect();
    let what = if open.is_empty() { "No game is running; start one with runtime_game_start.".to_string() } else { format!("Running: {}.", open.join(", ")) };
    ToolError::new(ErrorCode::NotFound, format!("There's no game called {id:?} running.")).with_remediation(what)
}

/// What a game needs to be looked at or played, read under a short lock.
struct Seen {
    window: WindowRef,
    frames: PathBuf,
    shown: Option<PathBuf>,
    paused: bool,
    last_picture: Option<String>,
}

impl Games {
    fn seen(&self, id: &str) -> Result<Seen, ToolError> {
        let mut map = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(game) = map.get_mut(id) else {
            drop(map);
            return Err(unknown(id, self));
        };
        if game.process.is_finished() {
            map.remove(id);
            return Err(
                ToolError::new(ErrorCode::ProgramFailed, format!("The game {id} has closed.")).with_remediation("Start it again with runtime_game_start.")
            );
        }
        Ok(Seen {
            window: game.window.clone(),
            frames: game.frames.clone(),
            shown: game.shown.clone(),
            paused: game.paused,
            last_picture: game.last_picture.clone(),
        })
    }

    fn set_paused(&self, id: &str, paused: bool) {
        if let Some(g) = self.running.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
            g.paused = paused;
        }
    }

    fn set_last_picture(&self, id: &str, path: &str) {
        if let Some(g) = self.running.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
            g.last_picture = Some(path.to_string());
        }
    }

    /// The next picture's number for game `id`.
    fn next_picture(&self, id: &str) -> u32 {
        let mut map = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        map.get_mut(id).map_or(0, |g| {
            g.pictures = g.pictures.saturating_add(1);
            g.pictures
        })
    }

    /// The window moved or was resized: keep where it is now.
    fn moved(&self, id: &str, window: &WindowRef) {
        if let Some(g) = self.running.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
            g.window = window.clone();
        }
    }
}

/// The program, arguments and working folder for a game.
fn resolve(ctx: &Ctx<'_>, spec: &GameSpec) -> Result<(PathBuf, Vec<String>, PathBuf), ToolError> {
    match (&spec.program, spec.build) {
        (Some(_), true) => Err(ToolError::invalid("give either program or build: true, not both")),
        (None, false) => Err(ToolError::invalid("give the game's program (a full path) or build: true for this project's build")),
        (None, true) => {
            let ws = inbox(ctx).and_then(|i| workspace_of(&i)).ok_or_else(|| {
                ToolError::new(ErrorCode::FeatureMissing, "build: true starts a project's build, and there's no project here.")
                    .with_remediation("Pass the built game's program instead.")
            })?;
            let app = ws.app_dir();
            let (program, args) = crate::outputs::launch(&app, super::pin_tools::godot(ctx).as_deref()).ok_or_else(|| {
                ToolError::new(ErrorCode::NotFound, "There's no built game to start yet.")
                    .with_remediation("Build it first (the build's own command), then play it.")
            })?;
            Ok((program, args.into_iter().chain(spec.args.iter().cloned()).collect(), spec.working_directory.clone().unwrap_or(app)))
        }
        (Some(p), false) => {
            if !p.is_absolute() || !p.is_file() {
                return Err(ToolError::invalid(format!("{} isn't a program file.", p.display())).with_remediation("Give the full path of the game's program."));
            }
            if spec.working_directory.as_ref().is_some_and(|d| !d.is_absolute() || !d.is_dir()) {
                return Err(ToolError::invalid("working_directory must be an existing full path"));
            }
            let dir = spec.working_directory.clone().or_else(|| p.parent().map(Path::to_path_buf)).unwrap_or_default();
            Ok((p.clone(), spec.args.clone(), dir))
        }
    }
}

/// Where pictures go: the folder asked for, else the project's `play/<name>/`; and the folder as
/// shown in results (relative to the project when inside it).
fn frames_dir(ctx: &Ctx<'_>, asked: Option<&Path>, name: &str) -> Result<(PathBuf, Option<PathBuf>), ToolError> {
    let ws = inbox(ctx).and_then(|i| workspace_of(&i));
    let dir = match (asked, &ws) {
        (Some(d), _) if !d.is_absolute() => return Err(ToolError::invalid("frames_dir must be a full path")),
        (Some(d), _) => d.to_path_buf(),
        (None, Some(ws)) => ws.root.join("play").join(name),
        (None, None) => {
            return Err(ToolError::invalid("Outside a project, say where to save the pictures (frames_dir, a full path)."));
        }
    };
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let shown = ws.and_then(|w| dir.strip_prefix(&w.root).ok().map(Path::to_path_buf));
    Ok((dir, shown))
}

/// A path as results show it: relative to the project (forward slashes) when inside it.
fn show(frames: &Path, shown: Option<&Path>, file: &str) -> String {
    match shown {
        Some(rel) => rel.join(file).display().to_string().replace('\\', "/"),
        None => frames.join(file).display().to_string(),
    }
}

/// Start a game and wait for its window.
fn launch(ctx: &mut Ctx<'_>, spec: &GameSpec, wait: Duration, lifetime: Duration) -> Result<(RunningProcess, WindowRef, PathBuf), ToolError> {
    let (program, args, dir) = resolve(ctx, spec)?;
    if !craft_anything_platform::window::SUPPORTED {
        return Err(craft_anything_platform::window::unsupported());
    }
    craft_anything_platform::window::check_can_see_windows()?;
    ctx.report(None, format!("Starting {}…", program.display()));
    let started = Process::new(&program).args(&args).cwd(&dir).timeout(lifetime).stdout_cap(64 * 1024).stderr_cap(64 * 1024).label("the game").spawn();
    let mut running = match started {
        Ok(r) => r,
        // A game Windows will only run as administrator (an old one's compatibility mode often
        // asks for it). It's never started that way from here: where Windows elevates without
        // asking, it would quietly run as administrator, and an elevated game can't be played
        // anyway, since Windows keeps a normal program's keys and pauses away from it.
        Err(e) if e.details.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str) == Some(craft_anything_platform::process::NEEDS_ELEVATION) => {
            return Err(elevation_refused(&program, &compat_layers(ctx, &program)));
        }
        Err(e) => return Err(e),
    };
    let name = program.file_stem().map(|s| s.to_string_lossy().into_owned());
    let pid = running.pid();
    let until = Instant::now() + wait;
    let found = process_tree::keep_looking(
        || {
            if ctx.cancel.is_cancelled() {
                return Err(ToolError::cancelled());
            }
            process_tree::capture(pid, || process_tree::snapshot(&ctx.cancel), |pid| craft_anything_platform::window::find_window(pid, None))
        },
        || Instant::now() < until && !ctx.cancel.is_cancelled() && !running.is_finished(),
        Duration::from_millis(300),
    )
    // A launcher hands over to a program that isn't its child: last, its name finds the window.
    .or_else(|e| match e.code {
        ErrorCode::NotFound if !running.is_finished() => craft_anything_platform::window::find_window(running.pid(), name.as_deref()).map(|w| (w.pid, w)),
        _ => Err(e),
    });
    match found {
        Ok((_, window)) => Ok((running, window, program)),
        Err(e) => {
            let closed = running.is_finished();
            running.kill_and_wait(Duration::from_secs(10));
            if closed && e.code == ErrorCode::NotFound {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} closed before showing a window.", program.display()))
                    .with_remediation("Check it starts by hand; an old game may need compatibility settings."));
            }
            Err(e)
        }
    }
}

/// Why a game Windows will only run as administrator isn't started, naming the compatibility modes
/// that ask for it (the ones Windows elevates for: an old Windows version's mode).
fn elevation_refused(program: &Path, layers: &[String]) -> ToolError {
    let modes: Vec<&str> = layers.iter().map(String::as_str).filter(|l| l.to_ascii_uppercase().starts_with("WIN")).collect();
    let why = if modes.is_empty() {
        "Windows will only run it as administrator".to_string()
    } else {
        format!("its compatibility mode ({}) makes Windows run it as administrator", modes.join(", "))
    };
    ToolError::new(ErrorCode::NoPermission, format!("{} can't be played from here: {why}, and Windows keeps other programs' keys and pauses away from a program running as administrator.", program.display()))
        .with_remediation("Ask the person to turn off the compatibility mode in the program's Properties → Compatibility (the screen settings such as 640×480 or 16-bit colour can stay), then start it again.")
        .with_details(json!({"reason": craft_anything_platform::process::NEEDS_ELEVATION, "compatibility": layers}))
}
/// The compatibility settings Windows keeps for `program` (Properties → Compatibility, and the
/// ones Windows set itself), as layer names, without the ones that ask for administrator rights.
fn compat_layers(ctx: &Ctx<'_>, program: &Path) -> Vec<String> {
    #[cfg(windows)]
    {
        let windir = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let key = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
        let mut out = Vec::new();
        for hive in ["HKCU", "HKLM"] {
            let ct = ctx.cancel.clone();
            let Ok(o) = Process::new(windir.join(r"System32\reg.exe"))
                .args(["query".to_string(), format!(r"{hive}\{key}")])
                .timeout(Duration::from_secs(10))
                .stdout_cap(1 << 20)
                .cancel_when(move || ct.is_cancelled())
                .label("reg")
                .run()
            else {
                continue;
            };
            out.extend(layers_for(&o.stdout_text(), program));
        }
        let mut seen = std::collections::BTreeSet::new();
        out.retain(|l| seen.insert(l.to_ascii_uppercase()));
        out
    }
    #[cfg(not(windows))]
    {
        let _ = (ctx, program);
        Vec::new()
    }
}

/// From `reg query`'s listing of the Layers key, the layer names set for `program`.
pub fn layers_for(listing: &str, program: &Path) -> Vec<String> {
    let want = program.display().to_string().to_ascii_lowercase();
    listing
        .lines()
        .filter_map(|line| {
            let (name, value) = line.trim().split_once("REG_SZ")?;
            (name.trim().to_ascii_lowercase() == want).then(|| value.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        })
        .flatten()
        // `~`, `$` and `#` are markers, not layers; the rest that elevate are left out.
        .filter(|l| !matches!(l.as_str(), "~" | "$" | "#") && !l.eq_ignore_ascii_case("RUNASADMIN") && !l.eq_ignore_ascii_case("RUNASHIGHEST"))
        .filter(|l| l.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .collect()
}

/// The window's own copy of itself, given up after `limit` (the program may never answer); the
/// worker finishes or not on its own.
fn window_copy_within(id: u32, limit: Duration) -> Result<craft_anything_platform::window::WindowShot, ToolError> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("window-picture".into())
        .spawn(move || {
            let _ = tx.send(craft_anything_platform::window::capture_window_id(id).map(|(_, shot)| shot));
        })
        .map_err(|e| ToolError::internal(format!("couldn't start the picture: {e}")))?;
    rx.recv_timeout(limit).unwrap_or_else(|_| {
        Err(ToolError::new(ErrorCode::TimedOut, "The game's window didn't give a picture in time.").with_remediation("Bring it on screen, then look again."))
    })
}

/// The game's window as it is now: its process's largest visible window, since a game may swap
/// its first window for another (a launcher form, then the game's own); else the one it had.
fn current_window(seen: &Seen) -> Result<WindowRef, ToolError> {
    craft_anything_platform::window::find_window(seen.window.pid, None).or_else(|_| craft_anything_platform::window::locate_window(seen.window.id))
}

/// Picture a game's window into its folder as `<n>.png` (or `name`); returns the window as it is
/// now, the picture and its path as shown.
fn picture(games: &Games, id: &str, seen: &Seen, name: Option<&str>) -> Result<(WindowRef, Image, String), ToolError> {
    let window = current_window(seen)?;
    // From the screen first: asking a busy game to draw a copy can take a minute or never answer.
    let shot = match craft_anything_platform::window::capture_screen_area(&window) {
        Ok(shot) => shot,
        Err(_) => window_copy_within(window.id, Duration::from_secs(10))?,
    };
    games.moved(id, &window);
    let img = Image { width: shot.width, height: shot.height, rgba: shot.rgba };
    let shown = save_picture(games, id, seen, &img, name)?;
    Ok((window, img, shown))
}

/// Save a game's picture in its frames folder (named `name`, or numbered) and return its path
/// as shown.
fn save_picture(games: &Games, id: &str, seen: &Seen, img: &Image, name: Option<&str>) -> Result<String, ToolError> {
    let png = encode_png(img)?;
    let file = match name {
        Some(n) => format!("{n}.png"),
        None => format!("{:04}.png", games.next_picture(id)),
    };
    crate::project::write_atomic(&seen.frames.join(&file), &png)?;
    let shown = show(&seen.frames, seen.shown.as_deref(), &file);
    games.set_last_picture(id, &shown);
    Ok(shown)
}

fn start_game(
    ctx: &mut Ctx<'_>,
    spec: &GameSpec,
    wait: Duration,
    lifetime: Duration,
    asked_dir: Option<&Path>,
    prefix: &str,
) -> Result<(String, Arc<Games>), ToolError> {
    let g = games(ctx);
    if g.running.lock().unwrap_or_else(PoisonError::into_inner).len() >= MAX_GAMES {
        return Err(
            ToolError::new(ErrorCode::OverLimit, format!("{MAX_GAMES} games are already running.")).with_remediation("Stop one with runtime_game_stop first.")
        );
    }
    let id = {
        let mut n = g.next.lock().unwrap_or_else(PoisonError::into_inner);
        *n = n.saturating_add(1);
        format!("{prefix}{n}")
    };
    // The game is checked first: a wrong program says so before anything else.
    resolve(ctx, spec)?;
    let (frames, shown) = frames_dir(ctx, asked_dir, &id)?;
    let (process, window, program) = launch(ctx, spec, wait, lifetime)?;
    // In front at once: a game started behind another window (Windows doesn't let a program
    // started in the background take the front) can fail to set up its screen. SCZ stopped on a
    // DirectDraw error box hidden behind its own window and took no keys.
    if cfg!(windows)
        && let Err(e) = send(ctx, &window, &[json!({"kind": "wait", "ms": 1})], false)
    {
        log::warn!("Couldn't bring {} to the front: {}", program.display(), e.message);
    }
    g.running
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(id.clone(), Game { process, window, program, frames, shown, started: Instant::now(), pictures: 0, paused: false, last_picture: None });
    Ok((id, g))
}

fn stop_game(g: &Games, id: &str) -> Option<Game> {
    let mut game = g.running.lock().unwrap_or_else(PoisonError::into_inner).remove(id)?;
    if !game.process.kill_and_wait(Duration::from_secs(10)) {
        log::warn!("{} may still be running", game.program.display());
    }
    Some(game)
}

fn runtime_game_start(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StartParams = parse_params(params)?;
    let wait = Duration::from_secs(p.wait_secs.unwrap_or(30).clamp(1, 180));
    let lifetime = Duration::from_secs(p.minutes.unwrap_or(60).clamp(1, 240) * 60);
    let (id, g) = start_game(ctx, &p.game, wait, lifetime, p.frames_dir.as_deref(), "g")?;
    let seen = g.seen(&id)?;
    let (window, _, path) = match picture(&g, &id, &seen, None) {
        Ok(shot) => shot,
        Err(e) => {
            stop_game(&g, &id);
            return Err(e);
        }
    };
    Ok(ToolOutput::Value(json!({
        "session": id,
        "window": {"title": window.title, "app": window.app, "width": window.width, "height": window.height},
        "picture": path,
        "frames_dir": show(&seen.frames, seen.shown.as_deref(), ""),
        "next": "Open the picture to look; play with runtime_game_input_send, watch with runtime_game_frames_capture, end with runtime_game_stop.",
    })))
}

// ---------------------------------------------------------------------------------------------
// Input

/// A key's Windows virtual-key code, and whether it's an extended key (sent with that flag, as
/// DirectInput games read the arrows and the editing keys).
pub fn key_code(name: &str) -> Option<(u16, bool)> {
    let n = name.trim().to_ascii_lowercase();
    let one = |c: char| -> Option<(u16, bool)> {
        match c {
            'a'..='z' => Some((c.to_ascii_uppercase() as u16, false)),
            '0'..='9' => Some((c as u16, false)),
            _ => None,
        }
    };
    let mut chars = n.chars();
    if let (Some(c), None) = (chars.next(), chars.next())
        && let Some(k) = one(c)
    {
        return Some(k);
    }
    if let Some(f) = n.strip_prefix('f').and_then(|d| d.parse::<u16>().ok()).filter(|f| (1..=24).contains(f)) {
        return Some((0x6F + f, false));
    }
    if let Some(d) = n.strip_prefix("numpad").and_then(|d| d.parse::<u16>().ok()).filter(|d| *d <= 9) {
        return Some((0x60 + d, false));
    }
    Some(match n.as_str() {
        "up" | "arrowup" => (0x26, true),
        "down" | "arrowdown" => (0x28, true),
        "left" | "arrowleft" => (0x25, true),
        "right" | "arrowright" => (0x27, true),
        "space" | "spacebar" => (0x20, false),
        "enter" | "return" => (0x0D, false),
        "escape" | "esc" => (0x1B, false),
        "tab" => (0x09, false),
        "backspace" => (0x08, false),
        "shift" => (0x10, false),
        "ctrl" | "control" => (0x11, false),
        "alt" => (0x12, false),
        "insert" => (0x2D, true),
        "delete" | "del" => (0x2E, true),
        "home" => (0x24, true),
        "end" => (0x23, true),
        "pageup" => (0x21, true),
        "pagedown" => (0x22, true),
        "minus" => (0xBD, false),
        "equals" | "equal" => (0xBB, false),
        "comma" => (0xBC, false),
        "period" => (0xBE, false),
        "slash" => (0xBF, false),
        "semicolon" => (0xBA, false),
        "quote" => (0xDE, false),
        "bracketleft" => (0xDB, false),
        "bracketright" => (0xDD, false),
        "backslash" => (0xDC, false),
        "backquote" | "grave" => (0xC0, false),
        _ => return None,
    })
}

/// Check `steps` against the window's size and turn them into the input helper's steps, with the
/// indexes after which a picture is taken. Errors name the step.
pub fn plan(steps: &[Step], width: u32, height: u32) -> Result<(Vec<Value>, Vec<usize>), ToolError> {
    if steps.len() > MAX_STEPS {
        return Err(ToolError::invalid(format!("at most {MAX_STEPS} steps in one call")));
    }
    let mut out = Vec::with_capacity(steps.len());
    let mut looks = Vec::new();
    let mut total: u64 = 0;
    for (i, s) in steps.iter().enumerate() {
        let n = i.saturating_add(1);
        let bad = |why: String| ToolError::invalid(format!("step {n}: {why}"));
        let actions = [s.key.is_some(), s.keys.is_some(), s.text.is_some(), s.click.is_some(), s.move_to.is_some(), s.wait_ms.is_some(), s.still_ms.is_some()];
        if actions.iter().filter(|a| **a).count() != 1 {
            return Err(bad("give exactly one of key, keys, text, click, move, wait_ms and still_ms".into()));
        }
        let hold = s.hold_ms.unwrap_or(80);
        if hold > MAX_HOLD_MS {
            return Err(bad(format!("hold_ms is at most {MAX_HOLD_MS}")));
        }
        if s.look_while_held && (s.key.is_none() && s.keys.is_none() && s.click.is_none() || hold < MIN_HELD_LOOK_MS) {
            return Err(bad(format!("look_while_held needs a key, keys or click held for hold_ms {MIN_HELD_LOOK_MS} or more")));
        }
        let at = |[x, y]: [i64; 2]| -> Result<(i64, i64), ToolError> {
            if x < 0 || y < 0 || x >= i64::from(width) || y >= i64::from(height) {
                return Err(bad(format!("[{x}, {y}] is outside the game's {width}×{height} picture")));
            }
            Ok((x, y))
        };
        let step = if let Some(k) = &s.key {
            let (vk, ext) = key_code(k).ok_or_else(|| bad(format!("{k:?} isn't a key name")))?;
            total = total.saturating_add(u64::from(hold));
            json!({"kind": "key", "keys": [{"vk": vk, "ext": ext}], "hold_ms": hold})
        } else if let Some(ks) = &s.keys {
            if ks.is_empty() || ks.len() > 4 {
                return Err(bad("keys takes 1 to 4 keys".into()));
            }
            let codes = ks.iter().map(|k| key_code(k).map(|(vk, ext)| json!({"vk": vk, "ext": ext})).ok_or_else(|| bad(format!("{k:?} isn't a key name"))));
            total = total.saturating_add(u64::from(hold));
            json!({"kind": "key", "keys": codes.collect::<Result<Vec<_>, _>>()?, "hold_ms": hold})
        } else if let Some(t) = &s.text {
            if t.is_empty() || t.chars().count() > MAX_TEXT {
                return Err(bad(format!("text is 1 to {MAX_TEXT} characters")));
            }
            total = total.saturating_add(15u64.saturating_mul(t.chars().count() as u64));
            json!({"kind": "text", "text": t})
        } else if let Some(c) = s.click {
            let (x, y) = at(c)?;
            let button = s.button.as_deref().unwrap_or("left");
            if !matches!(button, "left" | "right" | "middle") {
                return Err(bad("button is left, right or middle".into()));
            }
            let count = s.count.unwrap_or(1);
            if !(1..=3).contains(&count) {
                return Err(bad("count is 1 to 3".into()));
            }
            let hold = s.hold_ms.unwrap_or(60);
            total = total.saturating_add(u64::from(count).saturating_mul(u64::from(hold).saturating_add(60)));
            json!({"kind": "click", "x": x, "y": y, "button": button, "count": count, "hold_ms": hold})
        } else if let Some(m) = s.move_to {
            let (x, y) = at(m)?;
            json!({"kind": "move", "x": x, "y": y})
        } else if let Some(ms) = s.still_ms {
            if ms > MAX_WAIT_MS {
                return Err(bad(format!("still_ms is at most {MAX_WAIT_MS}")));
            }
            total = total.saturating_add(u64::from(ms));
            // Nothing for the helper to do: the waiting is done between its runs (`play`).
            json!({"kind": "wait", "ms": 0})
        } else {
            let ms = s.wait_ms.unwrap_or(0);
            if ms > MAX_WAIT_MS {
                return Err(bad(format!("wait_ms is at most {MAX_WAIT_MS}")));
            }
            total = total.saturating_add(u64::from(ms));
            json!({"kind": "wait", "ms": ms})
        };
        out.push(step);
        if s.look || s.look_while_held {
            looks.push(i);
        }
    }
    if total > MAX_CALL_MS {
        return Err(ToolError::invalid(format!("the steps take {} s; at most {} s in one call", total / 1000, MAX_CALL_MS / 1000)));
    }
    Ok((out, looks))
}

/// How the input helper's run ended.
struct Sent {
    done: usize,
    stopped: Option<String>,
    /// What was in front when it stopped: "Title" (program).
    front: Option<String>,
}

#[cfg(windows)]
fn send(ctx: &Ctx<'_>, window: &WindowRef, steps: &[Value], guard: bool) -> Result<Sent, ToolError> {
    use craft_anything_platform::process::StdinMode;
    const INPUT_PS1: &str = include_str!("game_play_tools/input_windows.ps1");
    if steps.is_empty() {
        return Ok(Sent { done: 0, stopped: None, front: None });
    }
    // -EncodedCommand takes the script as base64 of UTF-16LE, so nothing in it needs quoting.
    let utf16: Vec<u8> = INPUT_PS1.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let windir = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let shell = windir.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]
        .map(String::from)
        .into_iter()
        .chain([super::web_common::b64_encode(&utf16)]);
    let request = json!({"hwnd": window.id, "pid": window.pid, "x": window.x, "y": window.y, "guard": guard, "steps": steps});
    let longest: u64 = steps
        .iter()
        .map(|s| {
            s.get("hold_ms").and_then(Value::as_u64).unwrap_or(0).saturating_mul(s.get("count").and_then(Value::as_u64).unwrap_or(1))
                + s.get("ms").and_then(Value::as_u64).unwrap_or(0)
                + s.get("text").and_then(Value::as_str).map_or(0, |t| 20 * t.chars().count() as u64)
                + 100
        })
        .fold(0u64, u64::saturating_add);
    let ct = ctx.cancel.clone();
    let out = Process::new(&shell)
        .args(args)
        .stdin(StdinMode::Bytes(serde_json::to_vec(&request).unwrap_or_default()))
        .timeout(Duration::from_millis(longest.saturating_add(60_000)))
        .stdout_cap(1 << 20)
        .cancel_when(move || ct.is_cancelled())
        .label("game input")
        .run_checked()?;
    let text = out.stdout.strip_prefix(b"\xEF\xBB\xBF".as_slice()).unwrap_or(&out.stdout);
    let v: Value =
        serde_json::from_slice(text).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("the input helper's answer was not JSON: {e}")))?;
    let front = v.get("front").filter(|f| f.is_object()).map(|f| {
        let title = f.get("title").and_then(Value::as_str).unwrap_or_default();
        let program = f.get("program").and_then(Value::as_str).unwrap_or_default();
        if title.is_empty() { program.to_string() } else { format!("\"{title}\" ({program})") }
    });
    Ok(Sent { done: v.get("done").and_then(Value::as_u64).unwrap_or(0) as usize, stopped: v.get("stopped").and_then(Value::as_str).map(str::to_string), front })
}

#[cfg(not(windows))]
fn send(_ctx: &Ctx<'_>, _window: &WindowRef, steps: &[Value], _guard: bool) -> Result<Sent, ToolError> {
    if steps.is_empty() {
        return Ok(Sent { done: 0, stopped: None, front: None });
    }
    Err(ToolError::new(ErrorCode::FeatureMissing, "Playing a game (keys and clicks) works on Windows, not on this system yet.")
        .with_remediation("Watch it with runtime_game_frames_capture, or play it on Windows."))
}

/// Steps done, why playing stopped (if it did), and the pictures taken (step index, image, path).
type Played = (usize, Option<String>, Vec<(usize, Image, String)>);

/// Why playing stopped, in words for the result: the reason, and what was in front then when the
/// helper said (`why|"Title" (program)`).
fn stopped_words(why: &str) -> String {
    let (why, front) = why.split_once('|').unwrap_or((why, ""));
    let base = match why {
        "person_moved_mouse" => "The person moved the mouse, so playing stopped. Ask them before playing again.",
        "lost_focus" => "Another window came to the front, so playing stopped. Ask the person before playing again.",
        "not_in_front" => "The game's window couldn't be brought to the front, so nothing was pressed.",
        "game_closed" => "The game closed (or crashed) while it was being played; look at the last picture for why.",
        _ => "Playing stopped early.",
    };
    if front.is_empty() { base.to_string() } else { format!("{base} In front then: {front}.") }
}

/// Play `steps` in game `id`, picturing after each step marked look (or the last). Returns the
/// steps done, why it stopped (if it did), and the pictures (step index, image, path).
fn play(ctx: &mut Ctx<'_>, g: &Games, id: &str, steps: &[Step], guard: bool, look_at_end: bool) -> Result<Played, ToolError> {
    let seen = g.seen(id)?;
    let window = current_window(&seen)?;
    g.moved(id, &window);
    let (planned, mut looks) = plan(steps, window.width, window.height)?;
    if looks.is_empty() && look_at_end && !planned.is_empty() {
        looks.push(planned.len() - 1);
    }
    let mut pictures = Vec::new();
    let mut from = 0usize;
    let mut done = 0usize;
    let mut stopped = None;
    // A wait until the picture is still ends the helper's run there too, without a picture.
    let stills: Vec<usize> = steps.iter().enumerate().filter(|(_, s)| s.still_ms.is_some()).map(|(i, _)| i).collect();
    let mut ends: Vec<usize> = looks.iter().chain(stills.iter()).map(|i| i.saturating_add(1)).chain(std::iter::once(planned.len())).collect();
    ends.sort_unstable();
    ends.dedup();
    for end in ends {
        if end <= from {
            continue;
        }
        let window = current_window(&seen)?;
        let Some(segment) = planned.get(from..end) else { break };
        ctx.report(None, format!("Playing steps {}–{}…", from + 1, end));
        let last = steps.get(end - 1);
        // The picture halfway through a hold is taken while the helper holds the key: pictures are
        // taken all through its run, and the one nearest the middle of the hold is kept.
        let held = last.filter(|s| s.look_while_held).map(|s| s.hold_ms.unwrap_or(80));
        let filming = held.map(|_| Filming::start(window.clone()));
        let sent = send(ctx, &window, segment, guard)?;
        let held_shot = match (filming, held) {
            (Some(f), Some(hold)) => f.stop().and_then(|frames| pick_held(frames, Instant::now(), Duration::from_millis(u64::from(hold)))),
            _ => None,
        };
        done = from.saturating_add(sent.done);
        if let Some(why) = sent.stopped {
            // Kept as "why|what was in front", for stopped_words.
            stopped = Some(match sent.front {
                Some(front) => format!("{why}|{front}"),
                None => why,
            });
            break;
        }
        if let Some(ms) = last.and_then(|s| s.still_ms) {
            wait_until_still(ctx, &seen, Duration::from_millis(u64::from(ms)))?;
        }
        if looks.contains(&(end - 1)) {
            let (img, path) = match held_shot {
                Some(img) => {
                    let path = save_picture(g, id, &seen, &img, None)?;
                    (img, path)
                }
                // Missed (the hold was too short to film, or capture failed): after the step, said.
                None if held.is_some() => {
                    let (_, img, path) = picture(g, id, &seen, None)?;
                    ctx.report(None, "The picture during the hold couldn't be taken, so it was taken after the step.".to_string());
                    (img, path)
                }
                None => {
                    let (_, img, path) = picture(g, id, &seen, None)?;
                    (img, path)
                }
            };
            pictures.push((end - 1, for_pairs(img), path));
        }
        from = end;
    }
    Ok((done, stopped, pictures))
}

/// The file name at the end of a path as shown, whichever separator it uses.
pub(crate) fn file_name_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

/// The columns and cell width for an overview of `n` side-by-side pictures, so it stays readable:
/// 12 checkpoints in one column of 4:3 cells made a 972 × 8718 px sheet.
pub(crate) fn overview_layout(n: usize) -> (u32, u32) {
    match n {
        0..=3 => (1, 960),
        4..=8 => (2, 640),
        _ => (3, 480),
    }
}

/// How often the window is pictured while waiting for it to be still, and while a hold is filmed.
const FILM_EVERY: Duration = Duration::from_millis(100);
/// Pictures kept while filming a hold: the last few seconds.
const FILM_KEEP: usize = 40;
/// Two pictures this alike (`likeness`) count as the same.
const STILL_LIKENESS: f64 = 99.5;

/// Wait until two pictures in a row are alike, for at most `within`, from outside the game.
fn wait_until_still(ctx: &Ctx<'_>, seen: &Seen, within: Duration) -> Result<(), ToolError> {
    let until = Instant::now() + within;
    let mut last: Option<Image> = None;
    while Instant::now() < until {
        if ctx.cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        let window = current_window(seen)?;
        if let Ok(shot) = craft_anything_platform::window::capture_screen_area(&window) {
            let img = Image { width: shot.width, height: shot.height, rgba: shot.rgba };
            if last.as_ref().is_some_and(|l| likeness(l, &img) >= STILL_LIKENESS) {
                return Ok(());
            }
            last = Some(img);
        }
        std::thread::sleep(FILM_EVERY);
    }
    Ok(())
}

/// Pictures of a window taken on a thread until stopped, each with when it was taken.
struct Filming {
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<Vec<(Instant, Image)>>>,
}

impl Filming {
    fn start(window: WindowRef) -> Filming {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let handle = std::thread::Builder::new()
            .name("game-film".into())
            .spawn(move || {
                let mut frames: std::collections::VecDeque<(Instant, Image)> = std::collections::VecDeque::new();
                while !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Ok(shot) = craft_anything_platform::window::capture_screen_area(&window) {
                        frames.push_back((Instant::now(), Image { width: shot.width, height: shot.height, rgba: shot.rgba }));
                        while frames.len() > FILM_KEEP {
                            frames.pop_front();
                        }
                    }
                    std::thread::sleep(FILM_EVERY);
                }
                frames.into_iter().collect()
            })
            .ok();
        Filming { stop, handle }
    }

    fn stop(mut self) -> Option<Vec<(Instant, Image)>> {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.handle.take().and_then(|h| h.join().ok())
    }
}

impl Drop for Filming {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The picture nearest the middle of a hold that ended about at `ended` (the helper's run ends as
/// the held step lets go): within the hold, or none.
pub(crate) fn pick_held(frames: Vec<(Instant, Image)>, ended: Instant, hold: Duration) -> Option<Image> {
    let start = ended.checked_sub(hold)?;
    let middle = ended.checked_sub(hold / 2)?;
    frames
        .into_iter()
        .filter(|(at, _)| *at >= start && *at <= ended)
        .min_by_key(|(at, _)| if *at > middle { *at - middle } else { middle - *at })
        .map(|(_, img)| img)
}

fn runtime_game_input_send(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InputParams = parse_params(params)?;
    if p.steps.is_empty() {
        return Err(ToolError::invalid("give at least one step"));
    }
    let g = games(ctx);
    let seen = g.seen(&p.session)?;
    // A frozen game runs for these steps; it's frozen again after them unless told otherwise.
    let pause_after = p.then_pause.unwrap_or(seen.paused);
    if seen.paused {
        freeze(ctx, seen.window.pid, false)?;
        g.set_paused(&p.session, false);
    }
    let played = play(ctx, &g, &p.session, &p.steps, p.guard.unwrap_or(true), true);
    if pause_after {
        freeze(ctx, seen.window.pid, true)?;
        g.set_paused(&p.session, true);
    }
    let (done, stopped, pictures) = played?;
    let mut out = json!({
        "session": p.session,
        "done": done,
        "of": p.steps.len(),
        "paused": pause_after,
        "pictures": pictures.iter().map(|(i, _, path)| json!({"after_step": i + 1, "path": path})).collect::<Vec<_>>(),
    });
    if let Some(why) = &stopped {
        out["stopped"] = json!(why.split('|').next().unwrap_or(why));
        out["note"] = json!(stopped_words(why));
    }
    Ok(ToolOutput::Value(out))
}

// ---------------------------------------------------------------------------------------------
// Watching

fn runtime_game_frames_capture(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FramesParams = parse_params(params)?;
    let count = p.count.unwrap_or(1).clamp(1, MAX_FRAMES);
    let interval = Duration::from_millis(u64::from(p.interval_ms.unwrap_or(500).clamp(50, 10_000)));
    let g = games(ctx);
    let seen = g.seen(&p.session)?;
    // A frozen window can't draw a new picture (asking it may wait for ever); it looks as it did.
    if seen.paused {
        return Ok(ToolOutput::Value(json!({
            "session": p.session,
            "paused": true,
            "pictures": seen.last_picture.into_iter().collect::<Vec<_>>(),
            "note": "The game is paused: this is how it looked when it stopped. Send the next inputs (runtime_game_input_send) to let it run.",
        })));
    }
    let mut paths = Vec::new();
    let mut images = Vec::new();
    let mut next = Instant::now();
    for i in 0..count {
        if ctx.cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        if i > 0 {
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
        }
        next = Instant::now() + interval;
        let (_, img, path) = picture(&g, &p.session, &seen, None)?;
        paths.push(path);
        images.push(img);
    }
    let mut out = json!({"session": p.session, "pictures": paths});
    if images.len() > 1 {
        let n = g.next_picture(&p.session);
        let file = format!("{n:04}-sheet.png");
        crate::project::write_atomic(&seen.frames.join(&file), &encode_png(&sheet(&images, 3, 400))?)?;
        out["sheet"] = json!(show(&seen.frames, seen.shown.as_deref(), &file));
        out["note"] = json!("The sheet shows the pictures in order, left to right and top to bottom.");
    }
    Ok(ToolOutput::Value(out))
}

/// Freeze (`suspend`) or unfreeze the game's process `pid`.
#[cfg(windows)]
fn freeze(ctx: &Ctx<'_>, pid: u32, suspend: bool) -> Result<(), ToolError> {
    use craft_anything_platform::process::StdinMode;
    const SUSPEND_PS1: &str = include_str!("game_play_tools/suspend_windows.ps1");
    let utf16: Vec<u8> = SUSPEND_PS1.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let windir = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let ct = ctx.cancel.clone();
    let out = Process::new(windir.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args(
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]
                .map(String::from)
                .into_iter()
                .chain([super::web_common::b64_encode(&utf16)]),
        )
        .stdin(StdinMode::Bytes(serde_json::to_vec(&json!({"pid": pid, "suspend": suspend})).unwrap_or_default()))
        .timeout(Duration::from_secs(30))
        .stdout_cap(64 * 1024)
        .cancel_when(move || ct.is_cancelled())
        .label("game pause")
        .run_checked()?;
    let text = out.stdout.strip_prefix(b"\xEF\xBB\xBF".as_slice()).unwrap_or(&out.stdout);
    let v: Value =
        serde_json::from_slice(text).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("the pause helper's answer was not JSON: {e}")))?;
    if v.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(())
    } else {
        let why = v.get("error").and_then(Value::as_str).unwrap_or("unknown");
        Err(ToolError::new(ErrorCode::ProgramFailed, format!("Couldn't {} the game: {why}", if suspend { "pause" } else { "resume" })))
    }
}

#[cfg(not(windows))]
fn freeze(_ctx: &Ctx<'_>, _pid: u32, _suspend: bool) -> Result<(), ToolError> {
    Err(ToolError::new(ErrorCode::FeatureMissing, "Pausing a game works on Windows, not on this system yet."))
}

fn runtime_game_pause(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PauseParams = parse_params(params)?;
    let pause = p.paused.unwrap_or(true);
    let g = games(ctx);
    let seen = g.seen(&p.session)?;
    if pause == seen.paused {
        return Ok(ToolOutput::Value(json!({"session": p.session, "paused": pause, "picture": seen.last_picture, "note": "It already was."})));
    }
    if !pause {
        freeze(ctx, seen.window.pid, false)?;
        g.set_paused(&p.session, false);
        return Ok(ToolOutput::Value(json!({"session": p.session, "paused": false})));
    }
    // Pictured first: a frozen window can't draw one.
    let (_, _, path) = picture(&g, &p.session, &seen, None)?;
    freeze(ctx, seen.window.pid, true)?;
    g.set_paused(&p.session, true);
    Ok(ToolOutput::Value(json!({
        "session": p.session,
        "paused": true,
        "picture": path,
        "next": "Open the picture, then send the next second or two of inputs with runtime_game_input_send: the game runs for them and pauses again with a picture.",
    })))
}

fn runtime_game_stop(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StopParams = parse_params(params)?;
    let g = games(ctx);
    let game = stop_game(&g, &p.session).ok_or_else(|| unknown(&p.session, &g))?;
    Ok(ToolOutput::Value(json!({
        "stopped": p.session,
        "ran_secs": game.started.elapsed().as_secs(),
        "pictures": game.pictures,
        "frames_dir": show(&game.frames, game.shown.as_deref(), ""),
    })))
}

// ---------------------------------------------------------------------------------------------
// Pictures side by side

/// `img` scaled to `w`×`h` (nearest pixel).
pub fn scaled(img: &Image, w: u32, h: u32) -> Image {
    let (w, h) = (w.max(1), h.max(1));
    let mut rgba = Vec::with_capacity((w as usize).saturating_mul(h as usize).saturating_mul(4));
    for y in 0..h {
        let sy = (u64::from(y) * u64::from(img.height) / u64::from(h)) as usize;
        for x in 0..w {
            let sx = (u64::from(x) * u64::from(img.width) / u64::from(w)) as usize;
            let at = sy.saturating_mul(img.width as usize).saturating_add(sx).saturating_mul(4);
            rgba.extend_from_slice(img.rgba.get(at..at.saturating_add(4)).unwrap_or(&[0, 0, 0, 255]));
        }
    }
    Image { width: w, height: h, rgba }
}

/// The size `img` takes at most `max_w`×`max_h`, keeping its shape.
fn fit(img: &Image, max_w: u32, max_h: u32) -> (u32, u32) {
    let (w, h) = (u64::from(img.width.max(1)), u64::from(img.height.max(1)));
    let (mw, mh) = (u64::from(max_w), u64::from(max_h));
    if w * mh > h * mw { (max_w, ((h * mw / w) as u32).max(1)) } else { (((w * mh / h) as u32).max(1), max_h) }
}

/// A picture kept for comparing, at no more than its side-by-side needs (360 high, 720 wide): the
/// full-size one is on disk, and 100 full-size pictures a side would take gigabytes of memory.
fn for_pairs(img: Image) -> Image {
    let (w, h) = fit(&img, 720, 360);
    if w >= img.width || h >= img.height { img } else { scaled(&img, w, h) }
}

/// Paste `src` into `dst` at (x, y), clipped.
fn paste(dst: &mut Image, src: &Image, x: u32, y: u32) {
    for row in 0..src.height {
        let dy = y.saturating_add(row);
        if dy >= dst.height {
            break;
        }
        let n = src.width.min(dst.width.saturating_sub(x)) as usize * 4;
        let s = (row as usize).saturating_mul(src.width as usize).saturating_mul(4);
        let d = (dy as usize).saturating_mul(dst.width as usize).saturating_add(x as usize).saturating_mul(4);
        if let (Some(from), Some(to)) = (src.rgba.get(s..s.saturating_add(n)), dst.rgba.get_mut(d..d.saturating_add(n))) {
            to.copy_from_slice(from);
        }
    }
}

fn canvas(w: u32, h: u32) -> Image {
    let n = (w as usize).saturating_mul(h as usize);
    Image { width: w, height: h, rgba: [32u8, 32, 32, 255].repeat(n) }
}

/// Pictures in a grid of `cols` columns, each at most `cell` wide (and 3/4 of that high).
pub fn sheet(images: &[Image], cols: u32, cell: u32) -> Image {
    const GAP: u32 = 6;
    let cols = cols.clamp(1, 8);
    // Cells shaped like the pictures (a side-by-side pair is about twice as wide as it is tall),
    // not 4:3, so a sheet of pairs isn't mostly empty space.
    let tall = images.iter().map(|i| (u64::from(i.height), u64::from(i.width.max(1)))).fold((0u64, 0u64), |(h, w), (a, b)| (h + a, w + b));
    let ch = u64::from(cell).saturating_mul(tall.0).checked_div(tall.1).map_or(cell * 3 / 4, |h| u32::try_from(h).unwrap_or(cell).clamp(cell / 4, cell));
    let rows = (images.len() as u32).div_ceil(cols).max(1);
    let mut out = canvas(cols * cell + (cols + 1) * GAP, rows * ch + (rows + 1) * GAP);
    for (i, img) in images.iter().enumerate() {
        let (c, r) = (i as u32 % cols, i as u32 / cols);
        let (w, h) = fit(img, cell, ch);
        paste(&mut out, &scaled(img, w, h), GAP + c * (cell + GAP), GAP + r * (ch + GAP));
    }
    out
}

/// Two pictures next to each other at the same height.
pub fn side_by_side(left: &Image, right: &Image, height: u32) -> Image {
    const GAP: u32 = 8;
    let (lw, lh) = fit(left, height * 2, height);
    let (rw, rh) = fit(right, height * 2, height);
    let mut out = canvas(lw + rw + GAP * 3, height + GAP * 2);
    paste(&mut out, &scaled(left, lw, lh), GAP, GAP);
    paste(&mut out, &scaled(right, rw, rh), lw + GAP * 2, GAP);
    out
}

/// Whether a picture is nearly all black (mean brightness under 6%).
pub fn mostly_dark(img: &Image) -> bool {
    let small = scaled(img, 64, 48);
    let (sum, n) = small.rgba.as_chunks::<4>().0.iter().fold((0u64, 0u64), |(s, n), px| (s + px.iter().take(3).map(|c| u64::from(*c)).sum::<u64>(), n + 3));
    n > 0 && (sum as f64 / n as f64) < 255.0 * 0.06
}

/// How alike two pictures look, 0-100: both scaled to 128×96, then 100 minus the mean colour
/// difference (as a share of the largest). Rough: layout, colours and what's on screen, not detail.
pub fn likeness(a: &Image, b: &Image) -> f64 {
    let (a, b) = (scaled(a, 128, 96), scaled(b, 128, 96));
    let mut sum: u64 = 0;
    let mut n: u64 = 0;
    for (pa, pb) in a.rgba.as_chunks::<4>().0.iter().zip(b.rgba.as_chunks::<4>().0.iter()) {
        for (ca, cb) in pa.iter().zip(pb.iter()).take(3) {
            sum = sum.saturating_add(u64::from(ca.abs_diff(*cb)));
            n = n.saturating_add(1);
        }
    }
    if n == 0 { 0.0 } else { ((1.0 - sum as f64 / (n as f64 * 255.0)) * 1000.0).round() / 10.0 }
}

// ---------------------------------------------------------------------------------------------
// Comparing

/// One side's run: its pictures by checkpoint label, and why it stopped early if it did.
struct Side {
    shots: Vec<(String, Image, String)>,
    stopped: Option<String>,
    window: Option<WindowRef>,
}

#[allow(clippy::too_many_arguments)]
fn run_side(
    ctx: &mut Ctx<'_>,
    which: &str,
    spec: &GameSpec,
    steps: &[Step],
    labels: &[String],
    wait: Duration,
    settle: Duration,
    dir: &Path,
) -> Result<Side, ToolError> {
    let (id, g) = start_game(ctx, spec, wait, Duration::from_millis(MAX_CALL_MS + 15 * 60 * 1000), Some(dir), which)?;
    let result = (|| {
        let started = Instant::now();
        while started.elapsed() < settle {
            if ctx.cancel.is_cancelled() {
                return Err(ToolError::cancelled());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let seen = g.seen(&id)?;
        let mut shots = Vec::new();
        let (window, img, path) = picture(&g, &id, &seen, Some(&format!("{which}-start")))?;
        shots.push(("start".to_string(), for_pairs(img), path));
        let mut stopped = None;
        if !steps.is_empty() {
            let (_, why, pictures) = play(ctx, &g, &id, steps, true, true)?;
            stopped = why;
            for (i, img, path) in pictures {
                // Saved under the checkpoint's name, so the two sides' files pair up.
                let label = labels.get(i).cloned().unwrap_or_else(|| format!("after step {}", i + 1));
                let name = format!("{which}-{:02}", shots.len());
                let named = seen.frames.join(format!("{name}.png"));
                // The path as shown may be a Windows one (`\`), when the folder is outside the
                // project: then the rebuild's pictures overwrote the original's.
                let _ = std::fs::rename(seen.frames.join(file_name_of(&path)), &named);
                shots.push((label, img, show(&seen.frames, seen.shown.as_deref(), &format!("{name}.png"))));
            }
        }
        Ok(Side { shots, stopped, window: Some(window) })
    })();
    stop_game(&g, &id);
    result
}

fn runtime_games_compare(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CompareParams = parse_params(params)?;
    // Both are checked before either starts.
    resolve(ctx, &p.original)?;
    resolve(ctx, &p.rebuild)?;
    plan(&p.steps, u32::MAX, u32::MAX)?;
    let checkpoints = 1 + p.steps.iter().filter(|s| s.look).count().max(usize::from(!p.steps.is_empty()));
    if checkpoints > MAX_CHECKPOINTS {
        return Err(ToolError::invalid(format!("at most {} steps with look: true; these steps have {}", MAX_CHECKPOINTS - 1, checkpoints - 1)));
    }
    let labels: Vec<String> = p.steps.iter().enumerate().map(|(i, s)| s.label.clone().unwrap_or_else(|| format!("after step {}", i + 1))).collect();
    let wait = Duration::from_secs(p.wait_secs.unwrap_or(30).clamp(1, 180));
    let settle = Duration::from_millis(u64::from(p.settle_ms.unwrap_or(3000).min(60_000)));
    let name = {
        let g = games(ctx);
        let mut n = g.next.lock().unwrap_or_else(PoisonError::into_inner);
        *n = n.saturating_add(1);
        format!("compare-{n}")
    };
    let (dir, shown) = frames_dir(ctx, p.frames_dir.as_deref(), &name)?;
    ctx.report(None, "Playing the original…");
    let original = run_side(ctx, "original", &p.original, &p.steps, &labels, wait, settle, &dir)?;
    ctx.report(None, "Playing the rebuild…");
    let rebuild = run_side(ctx, "rebuild", &p.rebuild, &p.steps, &labels, wait, settle, &dir)?;
    let mut rows = Vec::new();
    let mut pairs = Vec::new();
    for (i, ((label, a, a_path), (_, b, b_path))) in original.shots.iter().zip(rebuild.shots.iter()).enumerate() {
        let file = format!("side-by-side-{i:02}.png");
        let pair = side_by_side(a, b, 360);
        crate::project::write_atomic(&dir.join(&file), &encode_png(&pair)?)?;
        let score = likeness(a, b);
        let mut row =
            json!({"checkpoint": label, "likeness": score, "side_by_side": show(&dir, shown.as_deref(), &file), "original": a_path, "rebuild": b_path});
        // Two nearly black pictures score high whatever is on them (an intro, a dark level).
        if mostly_dark(a) || mostly_dark(b) {
            row["mostly_dark"] = json!(true);
            row["note"] = json!("Mostly dark: the score says little here. Look at the picture.");
        }
        rows.push(row);
        pairs.push(pair);
    }
    let compared_count = rows.len();
    let overview = "overview.png";
    crate::project::write_atomic(
        &dir.join(overview),
        &encode_png(&{
            let (cols, cell) = overview_layout(pairs.len());
            sheet(&pairs, cols, cell)
        })?,
    )?;
    let mean = if rows.is_empty() { 0.0 } else { rows.iter().filter_map(|r| r["likeness"].as_f64()).sum::<f64>() / rows.len() as f64 };
    let size = |w: &Option<WindowRef>| w.as_ref().map(|w| json!({"width": w.width, "height": w.height, "title": w.title}));
    let mut result = json!({
        "checkpoints": rows,
        // How many were asked for and how many both games reached: fewer compared is an incomplete
        // comparison, never a pass.
        "planned": checkpoints,
        "compared": compared_count,
        "original_pictures": original.shots.len(),
        "rebuild_pictures": rebuild.shots.len(),
        "overview": show(&dir, shown.as_deref(), overview),
        "mean_likeness": (mean * 10.0).round() / 10.0,
        "original_window": size(&original.window),
        "rebuild_window": size(&rebuild.window),
        "note": "Each side-by-side picture has the original on the left and the rebuild on the right. Open them to see what differs; the score is only a rough guide.",
    });
    for (key, code_key, side) in [("original_stopped", "original_stop", &original), ("rebuild_stopped", "rebuild_stop", &rebuild)] {
        if let Some(why) = &side.stopped {
            result[key] = json!(stopped_words(why));
            // The reason as a code, for whoever decides on it: person_moved_mouse, lost_focus,
            // not_in_front, game_closed (or another the helper names).
            result[code_key] = json!(why.split_once('|').map_or(why.as_str(), |(code, _)| code));
        }
    }
    let compared = rows.len();
    let ev =
        EvidenceBuilder::new("runtime_games_compare", Subject { kind: "game".into(), sha256: None, name: Some(name.clone()) }, super::artifact_tools::env(ctx))
            .params(
                json!({"original": game_label(&p.original), "rebuild": game_label(&p.rebuild), "steps": p.steps.len(), "settle_ms": settle.as_millis() as u64}),
            )
            .result(result)
            .summary(format!("Played the original and the rebuild: {compared} checkpoint(s), mean likeness {:.1}.", (mean * 10.0).round() / 10.0))
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(compared as u64))
            .limitation(Limitation::new(
                "timing",
                "Each game ran on its own clock, and randomness and loading times differ, so the same step can land at different moments.",
            ))
            .location(Location::new("path", dir.to_string_lossy()))
            .build()
            .map_err(|e| ToolError::new(ErrorCode::Internal, e.message))?;
    Ok(ToolOutput::evidence(ev))
}

fn game_label(spec: &GameSpec) -> String {
    match (&spec.program, spec.build) {
        (_, true) => "this project's build".into(),
        (Some(p), _) => p.display().to_string(),
        (None, false) => String::new(),
    }
}

/// A picture saved by these tools, read back (for tests and callers that hold only its path).
pub fn read_picture(path: &Path) -> Result<Image, ToolError> {
    decode_png(&std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))?)
}

#[cfg(test)]
mod tests;

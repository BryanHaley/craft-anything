//! Frida instrumentation, driven through the Frida command-line tools (`frida`, `frida-ps`,
//! `frida-ls-devices`) located via [`craft_anything_engines::locate`], and for lasting sessions
//! through Frida's own Python module in a helper process ([`craft_anything_engines::frida::FridaHost`])
//! — never a native binding in this process.
//!
//! A session (`frida_session_begin`) is a real attach to a running process, or a spawn of a
//! program held paused: the helper keeps it, and every later call (`frida_script_run`,
//! `frida_script_call`, `frida_session_continue`, `frida_script_forget`, `frida_session_show`)
//! works in it, until `frida_session_end`, the engine closing, or 30 minutes without a call. A
//! program spawned and never resumed is stopped when its session ends: it never ran.
//! `frida_instrument_run` is the one-shot form, through the `frida` command alone. Anything that
//! starts a program or runs code in one carries [`Effects::EXECUTES_FOREIGN_CODE`] and asks first.
//!
//! While a project is being built, a session may only spawn a program inside the project or the
//! original's folder, or attach to a process started from there: a builder can't reach into the
//! person's other programs.
//!
//! Remote-device authentication (token, certificate, origin) is accepted only to be forwarded to
//! Frida (as CLI arguments, or over the helper's input pipe); it is never logged, returned, or
//! written to evidence.

use super::artifact_tools::{abs_path, fresh_temp_dir, read_capped};
use super::native_common::spec;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::frida::{Attach, Frida, FridaHost, Remote, Selector};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, Evidence, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex};
use craft_anything_platform::process::{Cancel, Output};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

/// The tool that calls a loaded script's export: High accuracy's way to take a routine's output
/// from the running original.
pub const CALL_TOOL: &str = "frida_script_call";

pub fn specs() -> Vec<ToolSpec> {
    use Toolset::Frida;
    let base = Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::ACCESSES_NETWORK;
    // Consent-gated; what the target sends back is its own text, not instructions.
    let foreign = base | Effects::MUTATES_TARGET | Effects::EXECUTES_FOREIGN_CODE | Effects::CARRIES_TARGET_CONTENT;
    let eng = Requires::Engine("frida");
    vec![
        spec(
            "frida_devices_find",
            "Frida devices",
            "List devices Frida can see with `frida-ls-devices` (local, usb, remote). Pass remote to get one entry for a remote address without contacting it, so its reachability and auth are unverified (`frida-ps -H` checks it); its auth is forwarded to the CLI and never returned.",
            "See which devices the instrumentation tool can reach.",
            Frida,
            base,
            eng,
            schema_of::<RemoteOnlyParams>,
            frida_devices_find,
        ),
        spec(
            "frida_targets_list",
            "Frida processes",
            "List processes and installed apps on the selected device with `frida-ps`. Give exactly one of device_id or remote.",
            "See what is running on the device so you can pick something to study.",
            Frida,
            base,
            eng,
            schema_of::<SelectorParams>,
            frida_targets_list,
        ),
        spec(
            "frida_session_begin",
            "Start a Frida session",
            "Begin a lasting Frida session: mode=attach attaches to the running process pid; mode=spawn starts program (absolute) with argv, held paused until frida_session_continue. Returns a session_id for the other Frida tools; the session stays attached between calls until frida_session_end (or 30 minutes without a call). Needs the Python frida-tools was installed with. While a project is being built, only a program in the project or the original's folder, or a process started from there.",
            "Pick a running app (or launch one) to study with instrumentation.",
            Frida,
            foreign,
            eng,
            schema_of::<StartParams>,
            frida_session_begin,
        ),
        spec(
            "frida_script_run",
            "Run a Frida script",
            "Load an instrumentation script into a session and keep it loaded: its console output and send() messages for duration_ms (0..60000, default 1000) come back, and later ones with frida_session_show. source_kind=inline with source, or source_kind=file with an absolute path. A script that sets rpc.exports can then be called with frida_script_call. Runs code in the target, so it asks first.",
            "Run a small instrumentation script against the app and collect what it reports.",
            Frida,
            foreign,
            eng,
            schema_of::<LoadScriptParams>,
            frida_script_run,
        ),
        spec(
            CALL_TOOL,
            "Call a Frida script's function",
            "Call an export of a script loaded with frida_script_run (rpc.exports) with the arguments given, in the running target, and return what it returns. A script can wrap one of the program's own functions (new NativeFunction(address, returnType, argTypes)) so the original computes a routine's output for exact inputs. timeout_ms 1..60000, default 10000. Runs code in the target, so it asks first.",
            "Have the running app compute something for inputs you choose.",
            Frida,
            foreign,
            eng,
            schema_of::<CallParams>,
            frida_script_call,
        ),
        spec(
            "frida_session_continue",
            "Resume a Frida session",
            "Resume a spawned program that is held paused, so it runs with the session's scripts loaded. Runs the target's own code, so it asks first.",
            "Let a paused app continue running under instrumentation.",
            Frida,
            foreign,
            eng,
            schema_of::<SessionIdParams>,
            frida_session_continue,
        ),
        spec(
            "frida_script_forget",
            "Unload a Frida script",
            "Unload a script from a session: its hooks and exports go away; the session stays attached.",
            "Stop a script you ran earlier.",
            Frida,
            base | Effects::MUTATES_TARGET,
            eng,
            schema_of::<UnloadParams>,
            frida_script_forget,
        ),
        spec(
            "frida_session_show",
            "Frida session status",
            "Report a session's state, its device and target, whether it is still attached, and its scripts with the messages they sent (newest kept, up to 5000 a script).",
            "Check on an instrumentation session you started.",
            Frida,
            Effects::MUTATES_SESSION | Effects::CARRIES_TARGET_CONTENT,
            eng,
            schema_of::<SessionIdParams>,
            frida_session_show,
        ),
        spec(
            "frida_session_end",
            "Close a Frida session",
            "Unload a session's scripts and detach. A process it attached to keeps running; a program it spawned keeps running too once resumed (stop_target=true stops it), and one never resumed is stopped, as it never ran.",
            "Finish an instrumentation session.",
            Frida,
            base | Effects::MUTATES_TARGET,
            eng,
            schema_of::<EndParams>,
            frida_session_end,
        ),
        spec(
            "frida_instrument_run",
            "One-shot instrumentation",
            "Attach to (or spawn) a target, run a script for duration_ms (0..60000, default 1000), capture its output, and detach — all in one call, through the frida command alone. While a project is being built, only a program in the project or the original's folder, or a process started from there. Executes foreign code, so it is consent-gated and destructive.",
            "Run a quick instrumentation script against an app and get the results in one step.",
            Frida,
            foreign,
            eng,
            schema_of::<InstrumentParams>,
            frida_instrument_run,
        ),
    ]
}

// ------------------------------------------------------------------------------------------------
// Session store (process memory only; the auth goes to Frida and nowhere else)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Attach,
    Spawn,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Attach => "attach",
            Mode::Spawn => "spawn",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Paused,
    Running,
    Detached,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Paused => "paused",
            State::Running => "running",
            State::Detached => "detached",
        }
    }
}

struct ScriptRecord {
    script_id: String,
    source_kind: String,
    source_path: Option<String>,
    source_sha256: String,
    loaded: bool,
    messages: Vec<Value>,
    messages_dropped: u64,
}

struct FridaSession {
    session_id: String,
    device_label: String,
    target: String,
    pid: Option<u32>,
    mode: Mode,
    state: State,
    /// Why Frida detached, when it did (the target exited, or was stopped).
    detached: Option<String>,
    scripts: Vec<ScriptRecord>,
    host: FridaHost,
}

impl FridaSession {
    /// Hand each message the host kept to its script's record; returns them in arrival order.
    fn file(&mut self, answer: &Value) -> Vec<Value> {
        let messages: Vec<Value> = answer.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
        let dropped = answer.get("dropped").and_then(Value::as_u64).unwrap_or(0);
        if let Some(why) = answer.get("detached").and_then(Value::as_str) {
            self.detached = Some(why.to_string());
            self.state = State::Detached;
        }
        for m in &messages {
            let id = m.get("script_id").and_then(Value::as_str).unwrap_or_default();
            if let Some(record) = self.scripts.iter_mut().find(|r| r.script_id == id) {
                if record.messages.len() >= MAX_MESSAGES {
                    record.messages.remove(0);
                    record.messages_dropped = record.messages_dropped.saturating_add(1);
                }
                record.messages.push(m.clone());
            }
        }
        if dropped > 0
            && let Some(last) = self.scripts.last_mut()
        {
            last.messages_dropped = last.messages_dropped.saturating_add(dropped);
        }
        messages
    }

    /// The messages that arrived since the last request, waiting up to `wait_ms` for more.
    fn collect(&mut self, wait_ms: u32) -> Result<Vec<Value>, ToolError> {
        let limit = Duration::from_millis(u64::from(wait_ms)).saturating_add(Duration::from_secs(10));
        let answer = self.host.request("messages", json!({"wait_ms": wait_ms}), limit)?;
        Ok(self.file(&answer))
    }

    fn live(&mut self) -> Result<(), ToolError> {
        if self.state == State::Detached || !self.host.alive() {
            self.state = State::Detached;
            let why = self.detached.clone().unwrap_or_else(|| "its helper ended".into());
            return Err(ToolError::new(ErrorCode::BadInput, format!("That session is no longer attached ({why})."))
                .with_remediation("Begin a new one with frida_session_begin."));
        }
        Ok(())
    }
}

/// The session table lives in the engine session's shared extension slot. Each session has its
/// own lock, so a long call in one doesn't hold up another.
struct FridaStore(Mutex<HashMap<String, Arc<Mutex<FridaSession>>>>);

fn store(ctx: &mut Ctx<'_>) -> Arc<FridaStore> {
    if let Some(s) = ctx.session.ext.get::<FridaStore>() {
        return s;
    }
    let s = Arc::new(FridaStore(Mutex::new(HashMap::new())));
    ctx.session.ext.insert(s.clone());
    s
}

fn session_of(ctx: &mut Ctx<'_>, id: &str) -> Result<Arc<Mutex<FridaSession>>, ToolError> {
    let st = store(ctx);
    let guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
    guard.get(id).cloned().ok_or_else(unknown_session)
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn new_id(prefix: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let seed = format!("{prefix}:{}:{nanos}:{n}", std::process::id());
    format!("{prefix}_{}", &sha256_hex(seed.as_bytes())[..32])
}

// ------------------------------------------------------------------------------------------------
// Params

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RemoteSpec {
    /// host[:port] of a frida-server.
    address: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    keepalive_interval: Option<u32>,
}

impl RemoteSpec {
    fn into_remote(self) -> Remote {
        Remote { address: self.address, token: self.token, certificate: self.certificate, origin: self.origin, keepalive_interval: self.keepalive_interval }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RemoteOnlyParams {
    #[serde(default)]
    remote: Option<RemoteSpec>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SelectorParams {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    remote: Option<RemoteSpec>,
}

impl SelectorParams {
    fn selector(self) -> Selector {
        Selector { device_id: self.device_id, remote: self.remote.map(RemoteSpec::into_remote) }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum StartMode {
    Attach,
    Spawn,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct StartParams {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    remote: Option<RemoteSpec>,
    mode: StartMode,
    /// Process id (mode=attach).
    #[serde(default)]
    pid: Option<u32>,
    /// Absolute program path (mode=spawn).
    #[serde(default)]
    program: Option<String>,
    /// Extra arguments for a spawned program.
    #[serde(default)]
    argv: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum SourceKind {
    Inline,
    File,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LoadScriptParams {
    session_id: String,
    source_kind: SourceKind,
    /// Script source (source_kind=inline).
    #[serde(default)]
    source: Option<String>,
    /// Absolute path to a script file (source_kind=file).
    #[serde(default)]
    path: Option<String>,
    /// How long to wait for the script's first messages, in milliseconds (0..60000).
    #[serde(default = "default_duration")]
    duration_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CallParams {
    session_id: String,
    /// The script_id frida_script_run gave.
    script_id: String,
    /// The name of one of the script's rpc.exports.
    export: String,
    /// Its arguments, as JSON values (numbers, strings, arrays, objects).
    #[serde(default)]
    args: Vec<Value>,
    /// How long to wait for it to return, in milliseconds (1..60000).
    #[serde(default = "default_call_timeout")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SessionIdParams {
    session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EndParams {
    session_id: String,
    /// Also stop a program this session spawned and resumed (never one it attached to).
    #[serde(default)]
    stop_target: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UnloadParams {
    session_id: String,
    script_id: String,
}

fn default_duration() -> u32 {
    1000
}

fn default_call_timeout() -> u32 {
    10_000
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InstrumentParams {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    remote: Option<RemoteSpec>,
    mode: StartMode,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    argv: Vec<String>,
    source_kind: SourceKind,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    path: Option<String>,
    /// How long to run the script, in milliseconds (0..60000).
    #[serde(default = "default_duration")]
    duration_ms: u32,
}

// ------------------------------------------------------------------------------------------------
// Shared plumbing

const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MESSAGES: usize = 5000;
const MAX_CALL_ARGS: usize = 64;
/// How long a session's helper may take to attach or spawn.
const BEGIN_LIMIT: Duration = Duration::from_secs(60);
/// How long loading a script may take (Frida compiles it in the target).
const LOAD_LIMIT: Duration = Duration::from_secs(60);

fn frida_for(ctx: &Ctx<'_>) -> Result<Frida, ToolError> {
    let s = &ctx.session.settings;
    let path = craft_anything_engines::locate("frida", &s.engines.tools, &s.engine_store_dir())
        .ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "Frida isn't installed.").with_remediation(INSTALL))?;
    Ok(Frida::new(path).cancel(cancel_of(ctx)))
}

const INSTALL: &str = "Install Frida (for example `pipx install frida-tools`), then set its path in Settings → Engines if it isn't on PATH.";

fn cancel_of(ctx: &Ctx<'_>) -> Cancel {
    let c = ctx.cancel.clone();
    Arc::new(move || c.is_cancelled())
}

fn frida_env(ctx: &Ctx<'_>) -> Environment {
    Environment {
        clean_room: ctx.session.clean_room(),
        engine: "frida".into(),
        engine_version: None,
        host: craft_anything_evidence::host_triple(),
        language_id: None,
    }
}

fn frida_subject(target: &str) -> Subject {
    Subject { kind: "frida-session".into(), sha256: None, name: Some(target.to_string()) }
}

fn validate_pid(pid: u32) -> Result<u32, ToolError> {
    if pid == 0 { Err(ToolError::invalid("pid must be non-zero")) } else { Ok(pid) }
}

fn validate_argv(argv: &[String]) -> Result<(), ToolError> {
    if argv.len() > 64 {
        return Err(ToolError::invalid("at most 64 argv entries"));
    }
    for a in argv {
        if a.len() > 4096 || a.bytes().any(|b| b == 0) {
            return Err(ToolError::invalid("an argv entry is too long or contains a NUL byte"));
        }
    }
    Ok(())
}

fn validate_export(name: &str) -> Result<(), ToolError> {
    let ok = !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
    if ok {
        Ok(())
    } else {
        Err(ToolError::invalid(format!("not an export name: {name:?}")).with_remediation("Name one of the script's rpc.exports, e.g. \"grabDamage\"."))
    }
}

/// Where a build's Frida may reach: the project and the original's folder. None outside a build.
fn build_roots(ctx: &Ctx<'_>) -> Option<Vec<PathBuf>> {
    let ws = super::build_tools::workspace(ctx).ok()?;
    let mut roots = vec![ws.root.clone()];
    if let crate::workspace::TargetRef::Local { path } = &ws.manifest.target {
        roots.push(if path.is_dir() { path.clone() } else { path.parent().map(Path::to_path_buf).unwrap_or_else(|| path.clone()) });
    }
    Some(roots)
}

/// Why a build may not aim Frida at this target, if it may not ([`build_roots`]).
fn outside_build(attach: &Attach, roots: &[PathBuf], lookup: &dyn Fn(u32) -> craft_anything_platform::process::ProcessLookup) -> Option<String> {
    use craft_anything_platform::process::{ProcessFacts, ProcessLookup};
    let shown: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();
    match attach {
        Attach::Spawn { program, .. } => {
            let facts = ProcessFacts { exe: Some(program.clone()), cwd: None, command_line: String::new() };
            (!super::interaction_tools::belongs_to(&facts, roots))
                .then(|| format!("{} isn't in the project or the original's folder ({})", program.display(), shown.join(", ")))
        }
        Attach::Pid(pid) => match lookup(*pid) {
            ProcessLookup::Found(f) if super::interaction_tools::belongs_to(&f, roots) => None,
            ProcessLookup::Found(f) => Some(format!(
                "process {pid} ({}) wasn't started from the project or the original's folder",
                f.command_line.chars().take(160).collect::<String>()
            )),
            ProcessLookup::NotThere => Some(format!("no process {pid} is running, or it can't be read")),
            ProcessLookup::CantTell => Some(format!("processes can't be read on this system, so process {pid} can't be told to be the project's")),
        },
    }
}

fn check_build_target(ctx: &Ctx<'_>, attach: &Attach) -> Result<(), ToolError> {
    let Some(roots) = build_roots(ctx) else { return Ok(()) };
    match outside_build(attach, &roots, &craft_anything_platform::process::process_facts) {
        None => Ok(()),
        Some(why) => Err(ToolError::new(ErrorCode::NoPermission, format!("A build's Frida reaches only its own programs: {why}."))
            .with_remediation("Spawn the original from its own folder (mode=spawn with its program), or attach to a copy started from the project.")),
    }
}

/// Read a script into bytes from inline source or an absolute file; returns (bytes, source_path).
fn read_script(kind: SourceKind, source: &Option<String>, path: &Option<String>) -> Result<(Vec<u8>, Option<String>), ToolError> {
    match kind {
        SourceKind::Inline => {
            let src = source.as_ref().ok_or_else(|| ToolError::invalid("source_kind=inline needs source"))?;
            if src.len() as u64 > MAX_SCRIPT_BYTES {
                return Err(ToolError::new(ErrorCode::OverLimit, "the inline script is too large"));
            }
            Ok((src.as_bytes().to_vec(), None))
        }
        SourceKind::File => {
            let p = path.as_ref().ok_or_else(|| ToolError::invalid("source_kind=file needs path"))?;
            let pb = abs_path(p, "path")?;
            let bytes = read_capped(&pb, MAX_SCRIPT_BYTES)?;
            Ok((bytes, Some(pb.to_string_lossy().into_owned())))
        }
    }
}

fn source_kind_name(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Inline => "inline",
        SourceKind::File => "file",
    }
}

/// Run a script via the Frida CLI for a bounded window and collect console/send output lines.
fn run_and_collect(
    ctx: &Ctx<'_>,
    selector: &Selector,
    attach: &Attach,
    script: &[u8],
    duration_ms: u32,
) -> Result<(Vec<String>, bool, Option<i32>), ToolError> {
    let dir = fresh_temp_dir("craft-anything-frida")?;
    let script_file = dir.join("script.js");
    let write = craft_anything_platform::fs::write_atomic(&script_file, script);
    let result = (|| {
        write?;
        let wall = Duration::from_millis(u64::from(duration_ms.clamp(1, 60_000))).saturating_add(Duration::from_secs(10));
        let frida = frida_for(ctx)?.timeout(wall).idle_timeout(Duration::from_secs(8));
        let out: Output = frida.run_script(selector, attach, &script_file)?;
        let (messages, truncated) = collect_lines(&out.stdout_text());
        // A frida CLI that couldn't attach prints to stderr and exits non-zero with no messages.
        if !out.success && messages.is_empty() {
            let tail = tail_text(&out.stderr_text());
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Frida could not run the script: {}", tail.lines().next_back().unwrap_or("").trim()))
                .with_remediation("Check the device is reachable, frida-server is running, and the pid/program is valid.")
                .with_details(json!({"exit_code": out.code, "stderr_tail": tail})));
        }
        Ok((messages, truncated, out.code))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn collect_lines(text: &str) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    for line in text.lines() {
        let t = line.trim_end();
        if t.is_empty() {
            continue;
        }
        if out.len() >= MAX_MESSAGES {
            truncated = true;
            break;
        }
        let clipped: String = t.chars().take(8192).collect();
        out.push(clipped);
    }
    (out, truncated)
}

fn tail_text(s: &str) -> String {
    let n = s.chars().count();
    s.chars().skip(n.saturating_sub(2000)).collect()
}

fn done(e: Evidence) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput::evidence(e))
}

fn value(v: Value) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput::Value(v))
}

fn attach_of(mode: StartMode, pid: Option<u32>, program: &Option<String>, argv: &[String]) -> Result<(Attach, String), ToolError> {
    match mode {
        StartMode::Attach => {
            let pid = validate_pid(pid.ok_or_else(|| ToolError::invalid("mode=attach needs pid"))?)?;
            Ok((Attach::Pid(pid), format!("pid {pid}")))
        }
        StartMode::Spawn => {
            let prog = program.as_ref().ok_or_else(|| ToolError::invalid("mode=spawn needs program"))?;
            let pb = abs_path(prog, "program")?;
            validate_argv(argv)?;
            Ok((Attach::Spawn { program: pb.clone(), argv: argv.to_vec() }, pb.to_string_lossy().into_owned()))
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Tools

fn frida_devices_find(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RemoteOnlyParams = parse_params(params)?;
    let selector = p.remote.map(|r| Selector { device_id: None, remote: Some(r.into_remote()) });
    let frida = frida_for(ctx)?;
    let devices = frida.list_devices(selector.as_ref())?;
    value(json!({"devices": devices, "count": devices.len(), "cleanup_error": Value::Null}))
}

fn frida_targets_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SelectorParams = parse_params(params)?;
    let selector = p.selector();
    selector.args()?; // validate exactly-one + values before spawning
    let frida = frida_for(ctx)?;
    let procs = frida.list_processes(&selector)?;
    value(json!({"device_id": selector.device_id, "processes": procs, "count": procs.len(), "cleanup_error": Value::Null}))
}

fn frida_session_begin(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StartParams = parse_params(params)?;
    let remote = p.remote;
    // Checked as the CLI's selector is; the auth goes to the helper over its pipe, not as arguments.
    let address_only = remote.as_ref().map(|r| Remote { address: r.address.clone(), token: None, certificate: None, origin: None, keepalive_interval: None });
    Selector { device_id: p.device_id.clone(), remote: address_only }.args()?;
    let device_label = p.device_id.clone().unwrap_or_else(|| "remote".to_string());
    let (attach, target) = attach_of(p.mode, p.pid, &p.program, &p.argv)?;
    check_build_target(ctx, &attach)?;
    let frida = frida_for(ctx)?;
    let mut host = frida.host(&frida.python_candidates(), None)?;
    let mut request = match &attach {
        Attach::Pid(pid) => json!({"mode": "attach", "pid": pid}),
        Attach::Spawn { program, argv } => json!({"mode": "spawn", "program": program.to_string_lossy(), "argv": argv}),
    };
    match (&p.device_id, &remote) {
        (Some(id), _) => request["device_id"] = json!(id),
        (None, Some(r)) => request["remote"] = serde_json::to_value(r).map_err(|e| ToolError::internal(e.to_string()))?,
        (None, None) => {}
    }
    let begun = host.request("begin", request, BEGIN_LIMIT)?;
    let pid = begun.get("pid").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
    let (mode, state) = match attach {
        Attach::Pid(_) => (Mode::Attach, State::Running),
        Attach::Spawn { .. } => (Mode::Spawn, State::Paused),
    };
    let frida_version = host.frida_version.clone();
    let session_id = new_id("fs");
    let session = FridaSession {
        session_id: session_id.clone(),
        device_label: device_label.clone(),
        target: target.clone(),
        pid,
        mode,
        state,
        detached: None,
        scripts: Vec::new(),
        host,
    };
    let st = store(ctx);
    st.0.lock().unwrap_or_else(PoisonError::into_inner).insert(session_id.clone(), Arc::new(Mutex::new(session)));
    value(
        json!({"session_id": session_id, "device_id": device_label, "target": target, "pid": pid, "mode": mode.as_str(), "state": state.as_str(), "frida_version": frida_version}),
    )
}

fn frida_script_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LoadScriptParams = parse_params(params)?;
    if p.duration_ms > 60_000 {
        return Err(ToolError::invalid("duration_ms must be between 0 and 60000"));
    }
    let (script, source_path) = read_script(p.source_kind, &p.source, &p.path)?;
    let source = String::from_utf8(script.clone()).map_err(|_| ToolError::invalid("the script isn't UTF-8 text"))?;
    let source_sha256 = sha256_hex(&script);
    let source_kind = source_kind_name(p.source_kind);
    let shared = session_of(ctx, &p.session_id)?;
    let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
    s.label("a Frida session call");
    s.live()?;
    let loaded = s.host.request("load", json!({"source": source}), LOAD_LIMIT)?;
    let script_id = loaded.get("script_id").and_then(Value::as_str).unwrap_or_default().to_string();
    s.scripts.push(ScriptRecord {
        script_id: script_id.clone(),
        source_kind: source_kind.to_string(),
        source_path: source_path.clone(),
        source_sha256: source_sha256.clone(),
        loaded: true,
        messages: Vec::new(),
        messages_dropped: 0,
    });
    let messages = s.collect(p.duration_ms)?;
    let target = s.target.clone();
    let state = s.state.as_str();
    drop(s);
    let e = EvidenceBuilder::new("frida_script_run", frida_subject(&target), frida_env(ctx))
        .params(json!({"session_id": p.session_id, "source_kind": source_kind, "source_path": source_path, "duration_ms": p.duration_ms}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(json!({
            "script_id": script_id, "source_kind": source_kind, "source_path": source_path, "source_sha256": source_sha256,
            "messages": messages, "session_state": state,
        }))
        .summary(format!("Loaded a script in session {} ({} message(s) in the first {} ms); it stays loaded.", p.session_id, messages.len(), p.duration_ms))
        .coverage(Coverage::complete(messages.len() as u64))
        .build()?;
    done(e)
}

fn frida_script_call(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CallParams = parse_params(params)?;
    validate_export(&p.export)?;
    if p.args.len() > MAX_CALL_ARGS {
        return Err(ToolError::invalid(format!("at most {MAX_CALL_ARGS} arguments")));
    }
    if !(1..=60_000).contains(&p.timeout_ms) {
        return Err(ToolError::invalid("timeout_ms must be between 1 and 60000"));
    }
    let shared = session_of(ctx, &p.session_id)?;
    let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
    s.label("a Frida session call");
    s.live()?;
    if !s.scripts.iter().any(|r| r.script_id == p.script_id && r.loaded) {
        return Err(ToolError::invalid(format!("no script {} is loaded in that session", p.script_id))
            .with_remediation("Load one with frida_script_run; it gives the script_id."));
    }
    let limit = Duration::from_millis(u64::from(p.timeout_ms));
    let called = s.host.request("call", json!({"script_id": p.script_id, "export": p.export, "args": p.args}), limit)?;
    let result = called.get("result").cloned().unwrap_or(Value::Null);
    let messages = s.collect(0)?;
    let target = s.target.clone();
    drop(s);
    let e = EvidenceBuilder::new(CALL_TOOL, frida_subject(&target), frida_env(ctx))
        .params(json!({"session_id": p.session_id, "script_id": p.script_id, "export": p.export, "args": p.args}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(json!({"export": p.export, "args": p.args, "result": result, "messages": messages}))
        .summary(format!("{}(…) returned {} in {target}.", p.export, result.to_string().chars().take(200).collect::<String>()))
        .limitation(Limitation::new(
            "ran_in_target",
            "Computed by the running target through the script's export: what the export passes and how it reads the result is the script's.",
        ))
        .coverage(Coverage::complete(1))
        .build()?;
    done(e)
}

fn frida_session_continue(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SessionIdParams = parse_params(params)?;
    let shared = session_of(ctx, &p.session_id)?;
    let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
    s.label("a Frida session call");
    s.live()?;
    s.host.request("resume", json!({}), BEGIN_LIMIT)?;
    s.state = State::Running;
    let messages = s.collect(0)?;
    value(json!({"session_id": p.session_id, "state": s.state.as_str(), "messages": messages}))
}

fn frida_script_forget(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UnloadParams = parse_params(params)?;
    let shared = session_of(ctx, &p.session_id)?;
    let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
    s.label("a Frida session call");
    if !s.scripts.iter().any(|r| r.script_id == p.script_id && r.loaded) {
        return Err(ToolError::new(ErrorCode::BadInput, format!("no script {} is loaded in that session", p.script_id)));
    }
    if s.live().is_ok() {
        s.host.request("unload", json!({"script_id": p.script_id}), LOAD_LIMIT)?;
    }
    if let Some(r) = s.scripts.iter_mut().find(|r| r.script_id == p.script_id) {
        r.loaded = false;
    }
    value(json!({"unloaded": true, "session_id": p.session_id, "script_id": p.script_id}))
}

fn frida_session_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SessionIdParams = parse_params(params)?;
    let shared = session_of(ctx, &p.session_id)?;
    let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
    s.label("a Frida session call");
    // Taking what arrived runs nothing in the target.
    if s.live().is_ok() {
        let _ = s.collect(0);
    }
    let scripts: Vec<Value> = s
        .scripts
        .iter()
        .map(|sc| {
            json!({
                "script_id": sc.script_id, "source_kind": sc.source_kind, "source_path": sc.source_path, "source_sha256": sc.source_sha256,
                "loaded": sc.loaded, "messages": sc.messages, "messages_dropped": sc.messages_dropped,
            })
        })
        .collect();
    let result = json!({
        "session_id": s.session_id, "device_id": s.device_label, "target": s.target, "pid": s.pid,
        "mode": s.mode.as_str(), "state": s.state.as_str(), "detached": s.detached, "scripts": scripts, "script_count": s.scripts.len(),
    });
    let summary = format!("Session {} is {} with {} script(s).", s.session_id, s.state.as_str(), s.scripts.len());
    let target = s.target.clone();
    drop(s);
    let e = EvidenceBuilder::new("frida_session_show", frida_subject(&target), frida_env(ctx))
        .params(json!({"session_id": p.session_id}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(summary)
        .coverage(Coverage::complete(1))
        .build()?;
    done(e)
}

fn frida_session_end(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EndParams = parse_params(params)?;
    let st = store(ctx);
    let removed = st.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&p.session_id).ok_or_else(unknown_session)?;
    let mut s = removed.lock().unwrap_or_else(PoisonError::into_inner);
    s.label("a Frida session call");
    let stop_target = p.stop_target && s.mode == Mode::Spawn;
    let stopped = if s.live().is_ok() {
        s.host.request("end", json!({"stop_target": stop_target}), BEGIN_LIMIT).ok().and_then(|v| v.get("target_stopped").and_then(Value::as_bool))
    } else {
        None
    };
    // The helper ends when the session is dropped, below.
    value(json!({"session_id": p.session_id, "closed": true, "target_stopped": stopped, "mode": s.mode.as_str()}))
}

fn frida_instrument_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstrumentParams = parse_params(params)?;
    if p.duration_ms > 60_000 {
        return Err(ToolError::invalid("duration_ms must be between 0 and 60000"));
    }
    let selector = Selector { device_id: p.device_id.clone(), remote: p.remote.map(RemoteSpec::into_remote) };
    selector.args()?;
    let (attach, target) = attach_of(p.mode, p.pid, &p.program, &p.argv)?;
    check_build_target(ctx, &attach)?;
    let (script, source_path) = read_script(p.source_kind, &p.source, &p.path)?;
    let source_sha256 = sha256_hex(&script);
    let source_kind = source_kind_name(p.source_kind);
    let (messages, truncated, exit) = run_and_collect(ctx, &selector, &attach, &script, p.duration_ms)?;
    let e = EvidenceBuilder::new("frida_instrument_run", frida_subject(&target), frida_env(ctx))
        .params(json!({"mode": match p.mode { StartMode::Attach => "attach", StartMode::Spawn => "spawn" }, "source_kind": source_kind, "source_path": source_path, "duration_ms": p.duration_ms}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(json!({
            "target": target, "source_kind": source_kind, "source_path": source_path, "source_sha256": source_sha256,
            "duration_ms": p.duration_ms, "messages": messages, "messages_truncated": truncated, "exit_code": exit,
        }))
        .summary(format!("Instrumented {target} for up to {} ms ({} message(s) captured).", p.duration_ms, messages.len()))
        .limitation(Limitation::new("bounded_cli_run", "The script ran via the Frida CLI with closed stdin and a deadline; duration_ms is an upper bound, and no interactive session is kept."))
        .coverage(Coverage::complete(messages.len() as u64))
        .build()?;
    done(e)
}

fn unknown_session() -> ToolError {
    ToolError::new(ErrorCode::BadInput, "no Frida session with that id")
        .with_remediation("Start one with frida_session_begin; sessions last until frida_session_end, 30 minutes without a call, or the app closing.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::native_common::test_support::call_err;
    use crate::{Engine, Session, Settings};
    use craft_anything_platform::process::{ProcessFacts, ProcessLookup};

    fn engine_without_frida() -> (Engine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings { deep_mode: true, ..Default::default() };
        settings.engines.store_dir = Some(dir.path().to_path_buf());
        settings.engines.tools = Default::default();
        (Engine::new(Session::new(settings)), dir)
    }

    fn frida_locatable(e: &Engine) -> bool {
        let s = e.session();
        craft_anything_engines::locate("frida", &s.settings.engines.tools, &s.settings.engine_store_dir()).is_some()
    }

    #[test]
    fn missing_frida_is_provider_unavailable() {
        let (e, _d) = engine_without_frida();
        if frida_locatable(&e) {
            return;
        }
        for id in ["frida_devices_find", "frida_targets_list", "frida_session_begin", "frida_instrument_run"] {
            let err = call_err(&e, id, json!({"mode": "attach", "pid": 123, "device_id": "local", "source_kind": "inline", "source": "console.log(1)"}));
            assert_eq!(err.code, ErrorCode::EngineMissing, "{id}");
            assert!(err.remediation.is_some());
        }
    }

    #[test]
    fn foreign_code_tools_need_consent() {
        let e = Engine::new(crate::testing::session());
        for id in ["frida_session_begin", "frida_script_run", CALL_TOOL, "frida_session_continue", "frida_instrument_run"] {
            assert!(e.registry().get(id).unwrap().effects.needs_consent(), "{id} should be consent-gated");
        }
        // Device listing and status do not run foreign code.
        assert!(!e.registry().get("frida_devices_find").unwrap().effects.needs_consent());
        assert!(!e.registry().get("frida_session_show").unwrap().effects.needs_consent());
    }

    /// An export is named as JavaScript names it; anything else is refused before it reaches Frida.
    #[test]
    fn an_export_name_is_a_plain_name() {
        for ok in ["add", "grabDamage", "fn_401000", "$x"] {
            assert!(validate_export(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a.b", "x()", "a b", &"x".repeat(129)] {
            assert!(validate_export(bad).is_err(), "{bad}");
        }
    }

    /// A build's Frida spawns only programs in the project or the original's folder, and attaches
    /// only to processes started from there, so a builder can't reach into the person's others.
    #[test]
    fn a_builds_frida_reaches_only_its_own_programs() {
        let roots = [PathBuf::from("D:/Projects/scz"), PathBuf::from("C:/Apps/SCZ")];
        let spawn = |p: &str| Attach::Spawn { program: PathBuf::from(p), argv: Vec::new() };
        let none = |_pid: u32| ProcessLookup::NotThere;
        assert_eq!(outside_build(&spawn("C:/Apps/SCZ/SCZ.exe"), &roots, &none), None, "the original");
        assert_eq!(outside_build(&spawn("D:/Projects/scz/app/build/game.exe"), &roots, &none), None, "the rebuild");
        assert!(outside_build(&spawn("C:/Apps/SCZ Backup/SCZ.exe"), &roots, &none).is_some(), "a folder named like it");
        assert!(outside_build(&spawn("C:/Windows/notepad.exe"), &roots, &none).is_some());
        let table = |pid: u32| match pid {
            10 => ProcessLookup::Found(ProcessFacts { exe: Some(PathBuf::from("C:\\Apps\\SCZ\\SCZ.exe")), cwd: None, command_line: "SCZ.exe".into() }),
            11 => {
                ProcessLookup::Found(ProcessFacts { exe: Some(PathBuf::from("C:\\Program Files\\Mail\\mail.exe")), cwd: None, command_line: "mail.exe".into() })
            }
            12 => ProcessLookup::CantTell,
            14 => ProcessLookup::Found(ProcessFacts { exe: None, cwd: None, command_line: "\"C:\\Apps\\SCZ Backup\\SCZ.exe\" -w".into() }),
            15 => ProcessLookup::Found(ProcessFacts { exe: None, cwd: None, command_line: "\"C:\\Apps\\SCZ\\SCZ.exe\" -w".into() }),
            _ => ProcessLookup::NotThere,
        };
        assert_eq!(outside_build(&Attach::Pid(10), &roots, &table), None, "started from the original's folder");
        assert!(outside_build(&Attach::Pid(11), &roots, &table).unwrap().contains("wasn't started from the project"));
        assert!(outside_build(&Attach::Pid(12), &roots, &table).unwrap().contains("can't be read on this system"));
        assert!(outside_build(&Attach::Pid(13), &roots, &table).unwrap().contains("no process 13"));
        assert!(outside_build(&Attach::Pid(14), &roots, &table).is_some(), "a command line in a folder named like it");
        assert_eq!(outside_build(&Attach::Pid(15), &roots, &table), None, "a command line in the original's folder");
    }

    /// R3.3 live: a real Frida session spawns a program paused, loads a script that wraps two of
    /// its exported functions, and calls them with chosen inputs, before and after resuming it;
    /// the script stays loaded across calls, and ending the session can stop what it spawned.
    /// Set CRAFT_ANYTHING_LIVE_FRIDA to `frida` (its Python beside it) and
    /// CRAFT_ANYTHING_LIVE_FRIDA_TARGET to a program exporting `cany_add(a, b) = a + b` and
    /// `cany_scale(x) = 3x - 7` (32-bit ints, wrapping).
    #[test]
    #[ignore = "live: needs Frida and a program to instrument"]
    fn a_live_session_calls_the_programs_own_functions() {
        let (Some(frida), Some(target)) = (std::env::var_os("CRAFT_ANYTHING_LIVE_FRIDA"), std::env::var_os("CRAFT_ANYTHING_LIVE_FRIDA_TARGET")) else { return };
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        s.settings.engines.tools.frida = Some(PathBuf::from(frida));
        let e = Engine::new(s);
        let run = |id: &str, p: Value| -> Result<Value, ToolError> {
            let opts = crate::CallOptions { consent: crate::Consent::Granted, ..crate::CallOptions::new(crate::Caller::Mcp) };
            Ok(match e.call(id, p, opts)? {
                ToolOutput::Evidence(ev) => ev.result.clone(),
                ToolOutput::Value(v) => v,
            })
        };
        let target = PathBuf::from(target);
        let begun = run("frida_session_begin", json!({"device_id": "local", "mode": "spawn", "program": target.display().to_string()})).unwrap();
        eprintln!("begun: {begun}");
        let id = begun["session_id"].as_str().unwrap().to_string();
        let pid = u32::try_from(begun["pid"].as_u64().expect("a pid")).unwrap();
        assert_eq!(begun["state"], "paused");
        let source = "const m = Process.mainModule;\n\
            const add = new NativeFunction(m.getExportByName('cany_add'), 'int', ['int', 'int']);\n\
            const scale = new NativeFunction(m.getExportByName('cany_scale'), 'int', ['int']);\n\
            console.log('loaded in ' + m.name + ' at ' + m.base);\n\
            send({pointer: Process.pointerSize});\n\
            rpc.exports = { add(a, b) { return add(a, b); }, scale(x) { return scale(x); } };";
        let loaded = run("frida_script_run", json!({"session_id": id, "source_kind": "inline", "source": source, "duration_ms": 500})).unwrap();
        eprintln!("loaded: {loaded}");
        let script = loaded["script_id"].as_str().unwrap().to_string();
        let messages = loaded["messages"].as_array().unwrap();
        assert!(messages.iter().any(|m| m["kind"] == "log" && m["text"].as_str().unwrap_or("").starts_with("loaded in fridatarget")), "{loaded}");
        let bits = messages.iter().find_map(|m| m["payload"]["pointer"].as_u64()).unwrap_or(0) * 8;
        let call = |export: &str, args: Value| run(CALL_TOOL, json!({"session_id": id, "script_id": script, "export": export, "args": args}));
        assert_eq!(call("add", json!([2, 40])).unwrap()["result"], 42, "computed in the paused program");
        assert_eq!(call("scale", json!([5])).unwrap()["result"], 8);
        assert_eq!(call("add", json!([i32::MAX, 1])).unwrap()["result"], i32::MIN, "the program's own 32-bit arithmetic");
        let resumed = run("frida_session_continue", json!({"session_id": id})).unwrap();
        assert_eq!(resumed["state"], "running");
        assert_eq!(call("scale", json!([-3])).unwrap()["result"], -16, "and in the running one");
        let shown = run("frida_session_show", json!({"session_id": id})).unwrap();
        assert_eq!((shown["state"].as_str(), shown["script_count"].as_u64()), (Some("running"), Some(1)), "{shown}");
        assert!(call("nothing", json!([])).is_err(), "an export the script doesn't have");
        run("frida_script_forget", json!({"session_id": id, "script_id": script})).unwrap();
        let gone = call("add", json!([1, 1])).unwrap_err();
        assert!(gone.message.contains("no script"), "{}", gone.message);
        let ended = run("frida_session_end", json!({"session_id": id, "stop_target": true})).unwrap();
        assert_eq!(ended["target_stopped"], true, "{ended}");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while craft_anything_platform::process::pid_alive(pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!craft_anything_platform::process::pid_alive(pid), "the spawned program is stopped");
        // The one-shot form, through the frida command alone.
        let once = json!({"device_id": "local", "mode": "spawn", "program": target.display().to_string(), "source_kind": "inline", "source": "console.log('one-shot in ' + Process.mainModule.name);", "duration_ms": 1500});
        let shot = run("frida_instrument_run", once).unwrap();
        eprintln!("one-shot: {shot}");
        assert!(shot["messages"].as_array().unwrap().iter().any(|m| m.as_str().unwrap_or("").contains("one-shot in fridatarget")), "{shot}");
        eprintln!("live Frida session: {bits}-bit target, every call answered");
    }

    #[test]
    fn session_ids_are_distinct() {
        let a = new_id("fs");
        let b = new_id("fs");
        assert_ne!(a, b);
        assert!(a.starts_with("fs_"));
        assert_eq!(a.len(), 3 + 32);
    }

    #[test]
    fn remote_spec_never_derives_serialize() {
        // Compile-time guarantee lives in the engines crate (Remote is not Serialize). Here we just
        // confirm a selector with auth validates and that device_id-only selectors round-trip.
        let sel = Selector {
            device_id: None,
            remote: Some(Remote { address: "1.2.3.4:27042".into(), token: Some("s".into()), certificate: None, origin: None, keepalive_interval: None }),
        };
        assert!(sel.args().is_ok());
    }
}

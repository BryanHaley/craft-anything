//! `craft-anything-cli`: every tool as a subcommand, the MCP server, setup, doctor and headless chat.
//!
//! Exit codes: 0 success, 1 the operation failed (a structured error is printed), 2 usage error,
//! 130 interrupted.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

mod ai_cmd;
mod output;
mod rebuild_cmd;
mod setup_cmd;
mod tool_args;

use clap::{Parser, Subcommand};
use craft_anything_engine::project::{Project, Purpose};
use craft_anything_engine::{CallOptions, Caller, CancelToken, Consent, Engine, Requires, Session, Settings, ToolOutput};
use craft_anything_evidence::ToolError;
use output::Format;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub static INTERRUPTED: AtomicBool = AtomicBool::new(false);
/// `--accurate` was given: every engine this run makes is in high accuracy mode.
static ACCURATE_FOR_RUN: AtomicBool = AtomicBool::new(false);
/// `--matching` was given: every engine this run makes is in instruction matching mode.
static MATCHING_FOR_RUN: AtomicBool = AtomicBool::new(false);
/// `--match-goal` and `--match-stall-rounds`: what every engine this run makes holds a matching
/// build to, recorded in the project it builds.
static MATCH_FOR_RUN: std::sync::OnceLock<(Option<f64>, Option<u32>)> = std::sync::OnceLock::new();

/// A match goal: a percentage from 0 to 100.
fn match_goal_arg(s: &str) -> Result<f64, String> {
    match s.trim().trim_end_matches('%').parse::<f64>() {
        Ok(g) if (0.0..=100.0).contains(&g) => Ok(g),
        _ => Err(format!("{s:?} isn't a percentage from 0 to 100")),
    }
}

/// A stall limit: check rounds, from 1.
fn stall_rounds_arg(s: &str) -> Result<u32, String> {
    match s.trim().parse::<u32>() {
        Ok(n) if (1..=craft_anything_engine::settings::MAX_MATCH_STALL_ROUNDS).contains(&n) => Ok(n),
        _ => Err(format!("{s:?} isn't a number of rounds from 1 to {}", craft_anything_engine::settings::MAX_MATCH_STALL_ROUNDS)),
    }
}

#[derive(Debug, Parser)]
#[command(name = "craft-anything-cli", version, about = "Craft Anything on the command line: every tool, the MCP server, setup and doctor.")]
#[command(
    after_help = "Every tool is also a subcommand: `craft-anything-cli commands` lists them, `craft-anything-cli commands <words>` finds the ones for what you need (\"who calls this\"), `craft-anything-cli <tool> --help` shows its options.\n\
When a tool has its own --format option (core-target-open, ...), --format after the tool name goes to the tool; pick the output with --output-format (or --format before the tool name). `report` has no format option of its own: use `report --html` for HTML."
)]
pub struct Cli {
    /// Output format. `--output-format` always means this, even after a tool that has its own `--format`.
    #[arg(long, global = true, value_enum, default_value_t = Format::Json, alias = "output-format")]
    pub format: Format,
    /// Shorthand for --format json.
    #[arg(long, global = true)]
    pub json: bool,
    /// A project folder (`*.cany`): evidence, memory and the journal are kept there. Created if missing.
    #[arg(long, global = true)]
    pub project: Option<PathBuf>,
    /// Allow tools that run code or change a device without asking.
    #[arg(long, global = true)]
    pub allow_run: bool,
    /// Deep mode for this run only: tools may read a target's code, files and page source.
    #[arg(long, global = true, conflicts_with = "clean_room")]
    pub deep: bool,
    /// Clean room for this run only, whatever Settings say: nothing inside a target is read.
    #[arg(long, global = true)]
    pub clean_room: bool,
    /// High accuracy mode for this run only (implies --deep): a build analyses symbols, interfaces
    /// and routines first, and proves its routines and interfaces match the original's.
    #[arg(long, global = true, conflicts_with = "clean_room")]
    pub accurate: bool,
    /// Instruction matching mode for this run only (implies --accurate): a rebuild that compiles,
    /// with the original's compiler and flags, to the original's own instructions.
    #[arg(long, global = true, conflicts_with = "clean_room")]
    pub matching: bool,
    /// The share of the original's instructions a matching build aims for, in percent, for this
    /// run; the project it builds records it, over Settings' `match_goal`.
    #[arg(long, global = true, value_parser = match_goal_arg)]
    pub match_goal: Option<f64>,
    /// How many check rounds without a better share a matching build waits before it gives up, for
    /// this run; the project it builds records it, over Settings' `match_stall_rounds`.
    #[arg(long, global = true, value_parser = stall_rounds_arg)]
    pub match_stall_rounds: Option<u32>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the MCP server on stdin/stdout.
    Mcp {
        /// List every tool instead of the Essentials plus enabled toolsets.
        #[arg(long)]
        all_tools: bool,
        /// Run in restricted mode for shared hosts: turn off machine-acting tools,
        /// and turn off web and capture tools by default.
        #[arg(long)]
        restricted: bool,
        /// Turn on web tools (web_site_open) in restricted mode.
        #[arg(long)]
        allow_web: bool,
        /// Turn on capture tools (web_site_capture, web_page_states_capture) in restricted mode.
        #[arg(long)]
        allow_capture: bool,
        /// A folder where questions and approvals for the person are posted (`core_person_ask`,
        /// `core_action_approve`); the Craft Anything app answers them.
        #[arg(long)]
        inbox: Option<PathBuf>,
        /// Target metadata from the desktop (JSON); repeat for each target, active target last.
        #[arg(long = "target")]
        targets: Vec<String>,
        /// List only the tools named in this file (`{"version": 1, "tools": [ids]}`), re-read on
        /// every listing, for an agent whose model takes at most so many tools.
        #[arg(long)]
        tool_selection: Option<PathBuf>,
    },
    /// Connect Craft Anything to your coding-agent apps.
    Setup(setup_cmd::SetupArgs),
    /// Check the install, registrations, engines, AI backends and the MCP server.
    Doctor(setup_cmd::DoctorArgs),
    /// Remove Craft Anything's registrations and skill from agent apps.
    Uninstall(setup_cmd::UninstallArgs),
    /// List every tool, or with words, the tools that match them best ("who calls this").
    Commands {
        /// Words for what you need ("who calls this", "references to an address"), or a tool id.
        words: Vec<String>,
    },
    /// What this install can do: toolsets, tool availability, engines.
    Capabilities,
    /// Open a file and run a first look at it.
    Triage { path: String },
    /// Write a readable investigation report (Markdown or HTML) from findings and evidence.
    Report {
        /// Optional target to open first (its sha256 ties evidence to a file). Omit to report on
        /// the open project's memory and ledger.
        path: Option<String>,
        /// Write a self-contained HTML page instead of Markdown.
        #[arg(long)]
        html: bool,
        /// Write to this file instead of printing to stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Leave out the evidence-ledger appendix.
        #[arg(long)]
        no_evidence: bool,
    },
    /// Ask the AI agent a question about a target (streams to stdout).
    Chat(ai_cmd::ChatArgs),
    /// Study a website, app or game and have a coding agent rebuild it in a new project folder.
    Rebuild(rebuild_cmd::RebuildArgs),
    /// Manage AI backends.
    Ai {
        #[command(subcommand)]
        command: ai_cmd::AiCommand,
    },
    /// For a coding agent's hook, run after each of its tool calls: hand over the notes the person
    /// added while it works (printed as the hook's JSON; nothing when none wait).
    #[command(hide = true)]
    BuilderNotes { dir: PathBuf },
    /// Run a tool by name: `craft-anything-cli <tool> [path] [--key value] [--json '{..}' | @file.json | -]`.
    #[command(external_subcommand)]
    Tool(Vec<String>),
}

impl Cli {
    pub fn format(&self) -> Format {
        if self.json { Format::Json } else { self.format }
    }

    /// The mode `--deep`, `--accurate`, `--matching` or `--clean-room` asks for, if any
    /// (`--accurate` and `--matching` are Deep).
    pub fn deep_for_run(&self) -> Option<bool> {
        if self.accurate || self.matching {
            ACCURATE_FOR_RUN.store(true, Ordering::SeqCst);
        }
        if self.matching {
            MATCHING_FOR_RUN.store(true, Ordering::SeqCst);
        }
        if self.match_goal.is_some() || self.match_stall_rounds.is_some() {
            let _ = MATCH_FOR_RUN.set((self.match_goal, self.match_stall_rounds));
        }
        let deep = self.deep || self.accurate || self.matching;
        (deep || self.clean_room).then_some(deep)
    }
}

fn main() -> ExitCode {
    init_logging();
    let _ = ctrlc::set_handler(|| {
        if INTERRUPTED.swap(true, Ordering::SeqCst) {
            // second Ctrl-C: leave now
            std::process::exit(130);
        }
    });
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    let code = run(cli);
    if INTERRUPTED.load(Ordering::SeqCst) { ExitCode::from(130) } else { ExitCode::from(code) }
}

fn init_logging() {
    struct Stderr(log::LevelFilter);
    impl log::Log for Stderr {
        fn enabled(&self, m: &log::Metadata<'_>) -> bool {
            m.level() <= self.0
        }
        fn log(&self, r: &log::Record<'_>) {
            if self.enabled(r.metadata()) {
                eprintln!("[{}] {}: {}", r.level(), r.target(), r.args());
            }
        }
        fn flush(&self) {}
    }
    let level = match std::env::var("CRAFT_ANYTHING_LOG").unwrap_or_default().to_ascii_lowercase().as_str() {
        "trace" => log::LevelFilter::Trace,
        "debug" => log::LevelFilter::Debug,
        "info" => log::LevelFilter::Info,
        "warn" => log::LevelFilter::Warn,
        "error" => log::LevelFilter::Error,
        _ => log::LevelFilter::Off,
    };
    if level != log::LevelFilter::Off && log::set_logger(Box::leak(Box::new(Stderr(level)))).is_ok() {
        log::set_max_level(level);
    }
}

/// Print a line to stdout; a closed pipe (`| head`) is not an error worth crashing over.
pub fn out(s: &str) {
    use std::io::Write as _;
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes()).and_then(|_| o.write_all(b"\n")).and_then(|_| o.flush());
}

/// Print a value in the chosen format.
pub fn emit(v: &Value, f: Format) {
    out(&output::render(v, f));
}

/// Print an error (to stdout as structured output, so scripts can parse it) and return exit code 1.
pub fn fail(e: &ToolError, f: Format) -> u8 {
    emit(&json!({"error": e}), f);
    1
}

pub fn usage_error(msg: &str) -> u8 {
    usage(msg)
}

fn usage(msg: &str) -> u8 {
    eprintln!("error: {msg}");
    2
}

/// The engine with settings loaded, the run's mode, and the project (if any) opened.
pub fn make_engine(project: Option<&Path>, deep_for_run: Option<bool>) -> Result<Arc<Engine>, ToolError> {
    craft_anything_platform::sync::start_watchdog(craft_anything_engine::settings::config_dir().join("logs"));
    let mut session = Session::new(Settings::load());
    session.deep_for_run = deep_for_run;
    if ACCURATE_FOR_RUN.load(Ordering::SeqCst) {
        session.accurate_for_run = Some(true);
    }
    if MATCHING_FOR_RUN.load(Ordering::SeqCst) {
        session.matching_for_run = Some(true);
    }
    if let Some((goal, rounds)) = MATCH_FOR_RUN.get() {
        session.match_goal_for_run = *goal;
        session.match_stall_rounds_for_run = *rounds;
    }
    if let Some(dir) = project {
        session.open_project(open_or_create_project(dir)?)?;
    }
    let plugins = craft_anything_engine::plugins::install(&mut session);
    let mut layer_tools = craft_anything_ai::tools();
    layer_tools.extend(craft_anything_setup::tools::specs());
    Ok(Engine::shared_with(session, layer_tools, plugins))
}

fn open_or_create_project(dir: &Path) -> Result<Project, ToolError> {
    let dir = std::path::absolute(dir).map_err(|e| ToolError::io(dir.display(), e))?;
    if dir.join("project.toml").is_file() {
        return Project::open(&dir);
    }
    let name = dir.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "project".into());
    Project::create(&dir, &name, Purpose::default())
}

pub fn call_options(cli: &Cli, cancel: &CancelToken) -> CallOptions<'static> {
    let consent = if cli.allow_run { Consent::Granted } else { Consent::NotAsked };
    CallOptions::new(caller()).with_consent(consent).with_cancel(cancel.clone())
}

/// The person, unless a coding agent Craft Anything started is running this CLI (it then calls
/// tools as an agent, which can't loosen a project's approvals).
fn caller() -> Caller {
    if std::env::var_os(craft_anything_engine::AGENT_ENV).is_some() { Caller::Agent } else { Caller::Cli }
}

/// A cancel token that trips on Ctrl-C.
pub fn interrupt_token() -> CancelToken {
    let token = CancelToken::default();
    let t = token.clone();
    let _ = std::thread::Builder::new().name("ctrl-c-watch".into()).spawn(move || {
        while !INTERRUPTED.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        t.cancel();
    });
    token
}

fn run(cli: Cli) -> u8 {
    let f = cli.format();
    match &cli.command {
        // Runs after every tool call of a builder: no engine, nothing but the hook's JSON on stdout.
        Command::BuilderNotes { dir } => {
            use craft_anything_ai::rebuild::notes;
            if let Some(out) = notes::hook_output(&notes::claim(dir)) {
                println!("{out}");
            }
            0
        }
        Command::Mcp { all_tools, restricted, allow_web, allow_capture, inbox, targets, tool_selection } => {
            let engine = match make_engine(cli.project.as_deref(), cli.deep_for_run()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("craft-anything mcp: {}", e.message);
                    return 1;
                }
            };
            if let Some(dir) = inbox {
                engine.session().ext.insert(Arc::new(craft_anything_engine::inbox::InboxDir(dir.clone())));
                // A builder can generate game assets with the person's keys (one per asset
                // provider), read here from the keychain so none appears on a command line or in
                // a log.
                let providers = engine.session().ext.get::<craft_anything_engines::assets::AssetProviders>().map(|p| p.as_ref().clone()).unwrap_or_default();
                let image_apis = engine.session().settings.assets.image_apis.clone();
                let keys = craft_anything_ai::keys::asset_keys(&craft_anything_ai::KeyStore::system(), &providers, &image_apis);
                engine.session().ext.insert(Arc::new(keys));
            }
            let mut opts = craft_anything_mcp::ServerOptions::from_env();
            // Share target metadata without reading original files in Clean room.
            let targets: Result<Vec<craft_anything_engine::target::TargetContext>, _> = targets.iter().map(|target| serde_json::from_str(target)).collect();
            let restored = targets
                .map_err(|error| ToolError::invalid(format!("Invalid shared target: {error}")))
                .and_then(|targets| engine.session().restore_targets(&targets));
            if let Err(error) = restored {
                eprintln!("craft-anything mcp: {}", error.message);
                return 1;
            }
            opts.all_tools |= *all_tools;
            if tool_selection.is_some() {
                opts.tool_selection = tool_selection.clone();
            }
            opts.restricted |= *restricted;
            opts.allow_web |= *allow_web;
            opts.allow_capture |= *allow_capture;
            opts.allow_run = cli.allow_run;
            match craft_anything_mcp::serve_stdio(engine, opts) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("craft-anything mcp: {e}");
                    1
                }
            }
        }
        Command::Setup(a) => setup_cmd::setup(a, f),
        Command::Doctor(a) => setup_cmd::doctor(a, f),
        Command::Uninstall(a) => setup_cmd::uninstall(a, f),
        Command::Commands { words } => commands(f, words.clone()),
        Command::Capabilities => capabilities(&cli, f),
        Command::Triage { path } => triage(&cli, path, f),
        Command::Report { path, html, out, no_evidence } => {
            report(&cli, path.as_deref(), if *html { "html" } else { "markdown" }, out.as_deref(), *no_evidence, f)
        }
        Command::Chat(a) => ai_cmd::chat(&cli, a),
        Command::Rebuild(a) => rebuild_cmd::rebuild(&cli, a),
        Command::Ai { command } => ai_cmd::ai(&cli, command, f),
        Command::Tool(args) => tool(&cli, args, f),
    }
}

/// The tools matching `words` best, as `search_tools` ranks them (id, title and summary), the
/// best few first. Callers, references to an address and the function containing one were all
/// tools already, and were written again as scripts because a listing by toolset didn't lead to them.
fn matching_tools(engine: &craft_anything_engine::Engine, words: &[String]) -> Value {
    use craft_anything_engine::tool_selection::{ToolEntry, search};
    let entries: Vec<ToolEntry> = engine
        .registry()
        .all()
        .iter()
        .map(|s| ToolEntry { id: s.id.to_string(), summary: format!("{}. {}", s.title, s.summary), toolset: s.toolset.id().to_string(), schema: Value::Null })
        .collect();
    search(&entries, &Default::default(), &json!({"query": words.join(" "), "limit": 15}))
}

fn commands(f: Format, words: Vec<String>) -> u8 {
    // The same engine every command gets: settings, the AI layer's tools and plugins.
    let engine = match make_engine(None, None) {
        Ok(e) => e,
        Err(e) => return fail(&e, f),
    };
    if !words.is_empty() {
        let found = matching_tools(&engine, &words);
        let tools = found.get("tools").and_then(Value::as_array).cloned().unwrap_or_default();
        if f == Format::Json || f == Format::Jsonl {
            let v: Vec<Value> = tools
                .iter()
                .map(|t| {
                    let id = t.get("id").and_then(Value::as_str).unwrap_or_default();
                    json!({"command": id.replace('_', "-"), "tool": id, "toolset": t.get("toolset"), "summary": t.get("summary")})
                })
                .collect();
            emit(&Value::Array(v), f);
        } else if tools.is_empty() {
            out("No tool matches those words. `craft-anything-cli commands` lists them all.");
        } else {
            for t in &tools {
                let id = t.get("id").and_then(Value::as_str).unwrap_or_default();
                out(&format!("  {:<34} {}", id.replace('_', "-"), t.get("summary").and_then(Value::as_str).unwrap_or_default()));
            }
        }
        return 0;
    }
    if f == Format::Json || f == Format::Jsonl {
        let v: Vec<Value> = engine
            .registry()
            .all()
            .iter()
            .map(|s| json!({"command": s.cli_name(), "tool": s.id, "toolset": s.toolset.id(), "title": s.title, "summary": s.summary, "needs_target": s.requires == Requires::Target}))
            .collect();
        emit(&Value::Array(v), f);
    } else {
        for t in engine.registry().toolsets() {
            let specs: Vec<_> = engine.registry().in_toolset(t).collect();
            if specs.is_empty() {
                continue;
            }
            out(&format!("{}:", t.title()));
            for s in specs {
                out(&format!("  {:<34} {}", s.cli_name(), s.title));
            }
        }
    }
    0
}

fn capabilities(cli: &Cli, f: Format) -> u8 {
    let engine = match make_engine(cli.project.as_deref(), cli.deep_for_run()) {
        Ok(e) => e,
        Err(e) => return fail(&e, f),
    };
    let session = engine.session();
    let toolsets: Vec<Value> = engine
        .registry()
        .toolsets()
        .iter()
        .map(|t| {
            let tools: Vec<Value> = engine
                .registry()
                .in_toolset(*t)
                .map(|s| {
                    let a = engine.availability(s, &session);
                    // Before anything is open a target tool is still offered (needs_target says what
                    // it waits for), but not one the mode refuses (#249).
                    let refused = session.clean_room() && !craft_anything_engine::clean_room::allows(s.id);
                    let waived = s.requires == Requires::Target && !refused;
                    json!({"tool": s.id, "available": a.available || waived, "needs_target": s.requires == Requires::Target, "reason": if waived { None } else { a.reason }})
                })
                .collect();
            json!({"id": t.id(), "title": t.title(), "tools": tools})
        })
        .collect();
    let engines: Vec<Value> = craft_anything_engines::ENGINES
        .iter()
        .map(|e| {
            let found = session.settings.engine_path(e.id);
            json!({"id": e.id, "name": e.name, "needed_for": e.needed_for, "found": found.is_some(), "path": found, "installable_here": e.host_pin().is_some()})
        })
        .collect();
    emit(
        &json!({
            "version": env!("CARGO_PKG_VERSION"),
            "analysis_mode": if session.clean_room() { "clean-room" } else { "deep" },
            "high_accuracy": session.accurate(),
            "matching": session.matching(),
            "match_goal": session.match_goal_set().goal,
            "match_stall_rounds": session.match_goal_set().stall_rounds,
            "tools": engine.registry().len(),
            "toolsets": toolsets,
            "engines": engines,
            "host": craft_anything_evidence::host_triple(),
        }),
        f,
    );
    0
}

/// open → op → close for one target. `open` carries extra `core_target_open` params (raw-binary
/// architecture and entry point, a forced format, a Deep language pin).
fn with_target(
    engine: &Engine,
    cli: &Cli,
    cancel: &CancelToken,
    path: &str,
    open: &serde_json::Map<String, Value>,
    op: impl FnOnce() -> Result<ToolOutput, ToolError>,
) -> Result<ToolOutput, ToolError> {
    let abs = std::path::absolute(path).map_err(|e| ToolError::io(path, e))?;
    let mut params = open.clone();
    params.insert("path".into(), json!(abs));
    engine.call("core_target_open", Value::Object(params), call_options(cli, cancel))?;
    let out = op();
    let _ = engine.call("core_target_close", json!({}), call_options(cli, cancel));
    out
}

fn triage(cli: &Cli, path: &str, f: Format) -> u8 {
    let engine = match make_engine(cli.project.as_deref(), cli.deep_for_run()) {
        Ok(e) => e,
        Err(e) => return fail(&e, f),
    };
    let cancel = interrupt_token();
    let tool = ["core_target_triage", "core_overview_show"].into_iter().find(|t| engine.registry().get(t).is_some());
    let r = with_target(&engine, cli, &cancel, path, &Default::default(), || match tool {
        Some(t) => engine.call(t, json!({}), call_options(cli, &cancel)),
        None => {
            let mut v = engine.call("core_session_show", json!({}), call_options(cli, &cancel))?.to_json();
            if let Some(m) = v.as_object_mut() {
                m.insert("note".into(), json!("No triage tool is registered in this build yet; showing what was opened."));
            }
            Ok(ToolOutput::Value(v))
        }
    });
    match r {
        Ok(out) => {
            emit(&out.to_json(), f);
            0
        }
        Err(e) => fail(&e, f),
    }
}

fn report(cli: &Cli, path: Option<&str>, format: &str, out_file: Option<&Path>, no_evidence: bool, f: Format) -> u8 {
    let format = format.to_ascii_lowercase();
    if format != "markdown" && format != "html" {
        return usage("--format must be markdown or html");
    }
    let engine = match make_engine(cli.project.as_deref(), cli.deep_for_run()) {
        Ok(e) => e,
        Err(e) => return fail(&e, f),
    };
    let cancel = interrupt_token();
    // The report tool writes the file itself when given an absolute path; otherwise it returns the
    // text and we print it (raw, so the Markdown/HTML is usable directly).
    let out_abs = match out_file {
        Some(p) => match std::path::absolute(p) {
            Ok(a) => Some(a),
            Err(e) => return fail(&ToolError::io(p.display(), e), f),
        },
        None => None,
    };
    let mut params = json!({"format": format, "include_evidence": !no_evidence});
    if let (Some(a), Some(m)) = (&out_abs, params.as_object_mut()) {
        m.insert("path".into(), json!(a));
    }
    let run = || engine.call("core_report_write", params.clone(), call_options(cli, &cancel));
    let result = match path {
        Some(p) => with_target(&engine, cli, &cancel, p, &Default::default(), run),
        None => run(),
    };
    match result {
        Ok(output) => {
            let v = output.to_json();
            match (out_abs, v["result"]["report"].as_str()) {
                // Printed report: emit the raw text so it can be piped to a file or viewer.
                (None, Some(text)) => out(text),
                // Wrote a file (or an unexpected shape): show the structured result.
                _ => emit(&v, f),
            }
            0
        }
        Err(e) => fail(&e, f),
    }
}

fn tool(cli: &Cli, args: &[String], f: Format) -> u8 {
    let Some((name, rest)) = args.split_first() else { return usage("missing command") };
    // Global flags written after the tool name land here; pick them out.
    let mut f = f;
    let (mut allow_run, mut deep, mut clean_room, mut accurate, mut matching) = (cli.allow_run, cli.deep, cli.clean_room, cli.accurate, cli.matching);
    let (mut match_goal, mut match_stall_rounds) = (cli.match_goal, cli.match_stall_rounds);
    let mut rest_args = Vec::new();
    let mut it = rest.iter().peekable();
    // `--format` and `--project` are left to tool_args when the tool has an option of that name
    // (`project-show --project <folder>`); otherwise they're the global flags.
    while let Some(a) = it.next() {
        match a.as_str() {
            "--match-goal" => match it.next().map(|v| match_goal_arg(v)) {
                Some(Ok(g)) => match_goal = Some(g),
                Some(Err(e)) => return usage(&e),
                None => return usage("--match-goal needs a percentage"),
            },
            "--match-stall-rounds" => match it.next().map(|v| stall_rounds_arg(v)) {
                Some(Ok(n)) => match_stall_rounds = Some(n),
                Some(Err(e)) => return usage(&e),
                None => return usage("--match-stall-rounds needs a number of rounds"),
            },
            "--allow-run" => allow_run = true,
            "--deep" => deep = true,
            "--clean-room" => clean_room = true,
            "--accurate" => accurate = true,
            "--matching" => matching = true,
            "--json" if it.peek().is_none_or(|n| !(n.starts_with('{') || n.starts_with('@') || n.as_str() == "-")) => f = Format::Json,
            _ => rest_args.push(a.clone()),
        }
    }
    // The engine first (tools from higher layers are only known through it), with the project
    // given before the tool name.
    if (deep || accurate || matching) && clean_room {
        return usage("--deep (or --accurate, --matching) and --clean-room can't be used together");
    }
    let mut cli = Cli {
        format: f,
        json: false,
        project: cli.project.clone(),
        allow_run,
        deep,
        clean_room,
        accurate,
        matching,
        match_goal,
        match_stall_rounds,
        command: Command::Commands { words: Vec::new() },
    };
    let mut engine = match make_engine(cli.project.as_deref(), cli.deep_for_run()) {
        Ok(e) => e,
        Err(e) => return fail(&e, f),
    };
    let Some(spec) = engine.registry().get(name).copied() else {
        return usage(&format!("unknown command {name:?}. Run `craft-anything-cli commands` to list tools, or --help for built-in commands."));
    };
    let schema = engine.registry().input_schema(&spec);
    let tool_has_project = schema.pointer("/properties/project").is_some();
    if !tool_has_project && let Some(i) = rest_args.iter().position(|a| a == "--project") {
        let Some(p) = rest_args.get(i + 1).cloned() else { return usage("--project needs a folder") };
        rest_args.drain(i..i + 2);
        cli.project = Some(PathBuf::from(p));
        engine = match make_engine(cli.project.as_deref(), cli.deep_for_run()) {
            Ok(e) => e,
            Err(e) => return fail(&e, f),
        };
    }
    let cli = &cli;
    let rest = rest_args.as_slice();
    let inv = match tool_args::parse(&spec, &schema, rest) {
        Ok(i) => i,
        Err(m) => return usage(&m),
    };
    if let Some(v) = &inv.output_format {
        match <Format as clap::ValueEnum>::from_str(v, true) {
            Ok(v) => f = v,
            Err(_) => return usage("--output-format needs one of json, jsonl, md, text, csv, tsv"),
        }
    }
    if inv.help {
        out(&tool_args::help(&spec, &schema));
        return 0;
    }
    let cancel = interrupt_token();
    let result = match (&inv.open_path, spec.requires) {
        (Some(path), _) => with_target(&engine, cli, &cancel, path, &inv.open_params, || engine.call(spec.id, inv.params.clone(), call_options(cli, &cancel))),
        (None, Requires::Target) => {
            return usage(&format!("{} needs a target: craft-anything-cli {} <path> …", spec.cli_name(), spec.cli_name()));
        }
        (None, _) => engine.call(spec.id, inv.params.clone(), call_options(cli, &cancel)),
    };
    match result {
        Ok(out) => {
            emit(&out.to_json(), f);
            0
        }
        Err(e) => fail(&e, f),
    }
}

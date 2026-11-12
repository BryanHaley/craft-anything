//! Picking the tools an agent is offered, for models that refuse more than a fixed number.
//!
//! A Deep build lists every tool (300 and more), and some agents' models take at most 128 (GitHub
//! Copilot). With `pick_tools` on, each message to the builder (session A) first goes to a second
//! session (session B) on the same backend: it reads what session A has done and the latest
//! message, and answers with the ids of the tools it needs, up to the limit. Only those are then
//! offered: through a selection file our MCP server lists ([`FileSink`]), or a set the API loop
//! reads ([`SharedSink`]).
//!
//! [`ToolPicking`] wraps any [`Conversation`], so every kind of backend gets the same behaviour.
//! Session B's answer is checked against the catalogue and cut to the limit; when it can't answer
//! (it fails, stops, says nothing usable or takes too long) the tools are ranked by the words of
//! the message instead, and the feed says so. Either way the agent is never offered more than the
//! limit.

use crate::{AgentEvent, Conversation, TurnFailure};
use craft_anything_engine::tool_selection::ToolSelection;
use craft_anything_engine::{CancelToken, Registry, Toolset};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

/// The limit when `pick_tools` is on and `tool_limit` isn't set: GitHub Copilot's models take 128.
pub const DEFAULT_TOOL_LIMIT: usize = 128;
/// How long session B may take to answer before the words of the message decide instead.
pub const PICK_WAIT: Duration = Duration::from_secs(180);
/// The most of session A's recent conversation handed to session B, in characters.
pub const MAX_CONTEXT_CHARS: usize = 12_000;
/// The most of the latest message handed to session B, in characters (a brief can be long).
const MAX_MESSAGE_CHARS: usize = 24_000;
/// The most characters of a tool's summary in the catalogue session B reads.
const MAX_SUMMARY_CHARS: usize = 160;
/// The most of session B's answer read, in bytes.
const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// Entries of session A kept for session B.
const MAX_NOTES: usize = 64;

/// Tools a builder is always offered when they exist: its brief names them, and an agent app asks
/// for approvals through one of them.
pub const ALWAYS_OFFERED: &[&str] = &[
    craft_anything_engine::tools::interaction_tools::APPROVE_TOOL,
    "core_person_ask",
    "rebuild_check",
    "build_file_write",
    "build_file_read",
    "build_command_run",
];

/// One tool as session B sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolBrief {
    pub id: String,
    pub summary: String,
}

/// The tools the agent could be offered: those in `toolsets` (every toolset when `None`) that the
/// run's mode allows, in the registry's order.
pub fn catalog(registry: &Registry, clean_room: bool, toolsets: Option<&BTreeSet<Toolset>>) -> Vec<ToolBrief> {
    registry
        .all()
        .iter()
        .filter(|s| toolsets.is_none_or(|t| t.contains(&s.toolset)))
        .filter(|s| !clean_room || craft_anything_engine::clean_room::allows(s.id))
        .map(|s| ToolBrief { id: s.id.to_string(), summary: s.summary.to_string() })
        .collect()
}

/// The limit a backend's options ask for, when they turn picking on.
pub fn limit_for(options: &crate::config::BackendOptions) -> Option<usize> {
    if options.pick_tools != Some(true) {
        return None;
    }
    Some(options.tool_limit.filter(|n| *n > 0).and_then(|n| usize::try_from(n).ok()).unwrap_or(DEFAULT_TOOL_LIMIT))
}

/// How many tools a pick names under `limit`: the rest of the limit holds search_tools and
/// call_tool, offered beside every pick so the agent can reach the tools it left out
/// ([`craft_anything_engine::tool_selection`]).
pub fn pick_size(limit: usize) -> usize {
    limit.saturating_sub(craft_anything_engine::tool_selection::RESERVED_SLOTS).max(1)
}

/// Where a pick goes: what the agent reads its tools from.
pub trait SelectionSink: Send + Sync {
    fn apply(&self, tools: &[String]) -> Result<(), ToolError>;
}

/// The selection file our MCP server lists from (`mcp --tool-selection <file>`).
pub struct FileSink(pub PathBuf);

impl SelectionSink for FileSink {
    fn apply(&self, tools: &[String]) -> Result<(), ToolError> {
        ToolSelection::new(tools.to_vec()).save(&self.0)
    }
}

/// The set the API loop offers its model (`LoopConfig::picked_tools`); `None` until a pick.
pub type SharedSelection = Arc<Mutex<Option<BTreeSet<String>>>>;

/// A [`SharedSelection`] as a sink.
pub struct SharedSink(pub SharedSelection);

impl SelectionSink for SharedSink {
    fn apply(&self, tools: &[String]) -> Result<(), ToolError> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(tools.iter().cloned().collect());
        Ok(())
    }
}

/// Starts session B. It's given session A's saved session id, when it has one, so an agent that
/// can fork a session read-only reads session A itself.
pub type SessionB = Box<dyn Fn(Option<String>) -> Result<Box<dyn Conversation>, ToolError> + Send + Sync>;

/// Session B for an API backend: one step of our loop on the same backend, offered no tools (an
/// empty pick), reading the engine's investigation as session A does. It knows session A from the
/// notes in its prompt.
pub fn api_session_b(hub: crate::AiHub, entry: crate::BackendEntry) -> SessionB {
    Box::new(move |_session_a: Option<String>| -> Result<Box<dyn Conversation>, ToolError> {
        let mut slot = hub.build_model(&entry)?;
        slot.max_turns = 1;
        let host = Arc::new(crate::agent::ReadOnlyHost(crate::agent::EngineHost(hub.engine.clone())));
        let no_tools: SharedSelection = Arc::new(Mutex::new(Some(BTreeSet::new())));
        let cfg = crate::agent::LoopConfig {
            prices: hub.config().prices.clone(),
            picked_tools: Some(no_tools),
            reasoning: entry.options.pick_effort,
            ..Default::default()
        };
        let conv = crate::agent::ApiConversation::start_with(host, vec![slot], cfg, BTreeSet::new())?;
        Ok(Box::new(conv) as Box<dyn Conversation>)
    })
}

/// Session B for a coding agent: a read-only question to the same agent, about session A's own
/// session when the agent can read a copy of it (Claude Code forks it), else a fresh one that
/// knows session A from the notes in its prompt. Its own tool server lists no picked tools.
pub fn cli_session_b(builder: crate::cli_agents::CliSpec) -> SessionB {
    Box::new(move |session_a: Option<String>| -> Result<Box<dyn Conversation>, ToolError> {
        let mut spec = builder.clone();
        spec.question = true;
        spec.builder = None;
        spec.tool_selection = None;
        spec.cost_totals = None;
        spec.resume = session_a;
        if let Some(effort) = spec.options.pick_effort {
            spec.options.effort = Some(effort);
            spec.options.cli_reasoning_effort = None;
        }
        spec.preamble = Some("You help Craft Anything choose which tools another agent is offered. Answer only as asked.\n\n".into());
        Ok(crate::cli_agents::conversation(spec))
    })
}

/// What session B reads about session A, newest last.
#[derive(Debug, Default, Clone)]
pub struct SessionNotes {
    entries: VecDeque<Note>,
}

#[derive(Debug, Clone, PartialEq)]
enum Note {
    Person(String),
    Agent(String),
    Tool(String),
}

impl SessionNotes {
    fn push(&mut self, n: Note) {
        // Text arrives in pieces: add to the agent's last words rather than starting a new entry.
        if let (Note::Agent(more), Some(Note::Agent(last))) = (&n, self.entries.back_mut()) {
            if last.len() < MAX_CONTEXT_CHARS {
                last.push_str(more);
            }
            return;
        }
        self.entries.push_back(n);
        while self.entries.len() > MAX_NOTES {
            self.entries.pop_front();
        }
    }

    pub fn person(&mut self, text: &str) {
        self.push(Note::Person(cut(text, MAX_CONTEXT_CHARS)));
    }

    /// Record what session A did, from one of its events.
    pub fn saw(&mut self, e: &AgentEvent) {
        match e {
            AgentEvent::TextDelta { text } => self.push(Note::Agent(text.clone())),
            AgentEvent::ToolStarted { tool, .. } => self.push(Note::Tool(tool.clone())),
            _ => {}
        }
    }

    /// The notes as text, newest kept when they don't all fit in `budget` characters.
    pub fn render(&self, budget: usize) -> String {
        let mut lines: Vec<String> = Vec::new();
        let mut used = 0usize;
        for n in self.entries.iter().rev() {
            let line = match n {
                Note::Person(t) => format!("Person: {}", t.trim()),
                Note::Agent(t) => format!("Agent: {}", t.trim()),
                Note::Tool(t) => format!("Agent used tool: {t}"),
            };
            let len = line.chars().count().saturating_add(1);
            if used.saturating_add(len) > budget {
                let room = budget.saturating_sub(used);
                if room > 40 {
                    lines.push(format!("…{}", tail(&line, room.saturating_sub(1))));
                }
                break;
            }
            used = used.saturating_add(len);
            lines.push(line);
        }
        lines.reverse();
        lines.join("\n")
    }
}

/// The first `n` characters of `s`, with an ellipsis when cut.
fn cut(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((i, _)) => format!("{}…", s.get(..i).unwrap_or(s)),
        None => s.to_string(),
    }
}

/// The last `n` characters of `s`.
fn tail(s: &str, n: usize) -> String {
    let count = s.chars().count();
    s.chars().skip(count.saturating_sub(n)).collect()
}

/// The prompt session B answers.
pub fn pick_prompt(notes: &str, message: &str, catalog: &[ToolBrief], limit: usize) -> String {
    let mut p = format!(
        "You are choosing tools for another AI agent working in Craft Anything. Its model can be offered at most {limit} tools, \
and there are {} to choose from. Read what it has done so far and the person's latest message, then choose the tools it is most \
likely to need to carry out that message, including the ones the work obviously leads to next (reading, writing and building files, \
checking its work). Don't run any tools yourself and don't do the work.\n\n\
Answer with only a JSON object and nothing else: {{\"tools\": [\"tool_id\", ...]}}, with at most {limit} ids copied exactly \
from the list below, most needed first.\n\n",
        catalog.len()
    );
    let notes = notes.trim();
    p.push_str("## What the agent has done so far\n");
    p.push_str(if notes.is_empty() { "(nothing yet: this is its first message)" } else { notes });
    p.push_str("\n\n## The latest message to the agent\n");
    p.push_str(&cut(message.trim(), MAX_MESSAGE_CHARS));
    p.push_str("\n\n## Tools (id: what it does)\n");
    for t in catalog {
        let summary = cut(t.summary.lines().next().unwrap_or_default().trim(), MAX_SUMMARY_CHARS);
        p.push_str(&format!("- {}: {summary}\n", t.id));
    }
    p
}

/// The tool ids in session B's answer: the last JSON object with a `tools` list (or the last list
/// of strings) in it, as written. Names an agent app shows (`craft-anything-<id>`,
/// `mcp__craft-anything__<id>`) count as their ids. `None` when there's no such list.
pub fn parse_answer(answer: &str) -> Option<Vec<String>> {
    let answer = answer.get(..MAX_ANSWER_BYTES).unwrap_or(answer);
    // Try each opening bracket from the end, as a model's own thinking may hold earlier drafts.
    let starts: Vec<usize> = answer.char_indices().filter(|(_, c)| *c == '{' || *c == '[').map(|(i, _)| i).collect();
    for &i in starts.iter().rev().take(512) {
        let Some(rest) = answer.get(i..) else { continue };
        let Some(Ok(v)) = serde_json::Deserializer::from_str(rest).into_iter::<Value>().next() else { continue };
        let list = match &v {
            Value::Object(o) => o.get("tools").and_then(Value::as_array),
            Value::Array(a) => Some(a),
            _ => None,
        };
        let Some(list) = list else { continue };
        let ids: Vec<String> = list.iter().filter_map(Value::as_str).map(own_id).collect();
        if !ids.is_empty() || matches!(&v, Value::Object(_)) {
            return Some(ids);
        }
    }
    None
}

/// A tool's id from the name an agent app may show it by.
fn own_id(name: &str) -> String {
    let name = name.trim();
    let server = crate::cli_agents::MCP_NAME;
    let id = name
        .strip_prefix(&format!("mcp__{server}__"))
        .or_else(|| name.strip_prefix(&format!("{server}-")))
        .or_else(|| name.strip_prefix(&format!("{server}__")))
        .unwrap_or(name);
    id.to_string()
}

/// Words too common to tell tools apart.
const COMMON: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "what", "when", "your", "you", "are", "was", "but", "not", "all", "can", "its", "has", "have",
    "use", "make", "like", "one", "out", "get", "any", "how", "now", "then", "them", "they", "will", "please", "should",
];

fn words(text: &str) -> HashSet<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| w.chars().count() >= 3).map(str::to_lowercase).filter(|w| !COMMON.contains(&w.as_str())).collect()
}

/// The tools ranked by how many words of `text` they share (an id's words count three times its
/// summary's), ties in catalogue order. The fallback when session B can't answer.
pub fn rank_by_words(text: &str, catalog: &[ToolBrief]) -> Vec<String> {
    let wanted = words(text);
    let mut scored: Vec<(usize, usize, &str)> = catalog
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let in_id = words(&t.id.replace('_', " ")).intersection(&wanted).count();
            let in_summary = words(&t.summary).intersection(&wanted).count();
            (in_id.saturating_mul(3).saturating_add(in_summary), i, t.id.as_str())
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, id)| id.to_string()).collect()
}

/// The final list: the always-offered tools, then `picked`, keeping only ids in the catalogue, once
/// each, at most `limit`.
pub fn finish(picked: &[String], catalog: &[ToolBrief], limit: usize) -> Vec<String> {
    let known: HashSet<&str> = catalog.iter().map(|t| t.id.as_str()).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for id in ALWAYS_OFFERED.iter().map(|s| s.to_string()).chain(picked.iter().cloned()) {
        if out.len() >= limit {
            break;
        }
        if known.contains(id.as_str()) && seen.insert(id.clone()) {
            out.push(id);
        }
    }
    out
}

/// At most `limit` of `tools`, the always-offered ones first and then those sharing the most words
/// with `text`, in their original order. For a server that refused a request with more (it said
/// how many it takes) when no second session picks them.
pub fn trim_to(tools: Vec<crate::model::ToolDef>, text: &str, limit: usize) -> Vec<crate::model::ToolDef> {
    if tools.len() <= limit {
        return tools;
    }
    let catalog: Vec<ToolBrief> = tools.iter().map(|t| ToolBrief { id: t.name.clone(), summary: t.description.clone() }).collect();
    let keep: HashSet<String> = finish(&rank_by_words(text, &catalog), &catalog, limit).into_iter().collect();
    tools.into_iter().filter(|t| keep.contains(&t.name)).collect()
}

/// How a pick was made, for the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickedBy {
    /// Session B chose them.
    SessionB,
    /// Session B couldn't, for this reason: the words of the message chose them.
    Words(String),
}

/// One pick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    pub tools: Vec<String>,
    pub by: PickedBy,
}

/// Everything a pick needs besides the message.
pub struct Picker {
    /// The backend's name, for the feed and a turn that ends before it reaches session A.
    pub backend: String,
    pub catalog: Vec<ToolBrief>,
    pub limit: usize,
    pub sink: Box<dyn SelectionSink>,
    pub session_b: SessionB,
    pub wait: Duration,
}

impl Picker {
    /// Whether the catalogue is over the limit, so there's anything to pick.
    pub fn needed(catalog_len: usize, limit: usize) -> bool {
        catalog_len > limit
    }

    /// Pick the tools for `message` and hand them to the sink. Never offers more than the limit:
    /// when session B can't answer, the words of the message rank the tools. `Err` only when
    /// cancelled, or when the sink couldn't take the pick.
    pub fn pick(&self, notes: &SessionNotes, session_a: Option<String>, message: &str, cancel: &CancelToken) -> Result<Picked, ToolError> {
        let context = notes.render(MAX_CONTEXT_CHARS);
        let prompt = pick_prompt(&context, message, &self.catalog, self.limit);
        let answer = (self.session_b)(session_a).and_then(|mut b| ask(b.as_mut(), &prompt, cancel, self.wait));
        let picked = match answer {
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) => Err(e.message),
            Ok(text) => match parse_answer(&text) {
                Some(ids) => {
                    let tools = finish(&ids, &self.catalog, self.limit);
                    // Only the always-offered tools survived: it named nothing we have.
                    if tools.len() > finish(&[], &self.catalog, self.limit).len() { Ok(tools) } else { Err("it named no tool from the list".to_string()) }
                }
                None => Err("its answer had no list of tools".to_string()),
            },
        };
        let picked = match picked {
            Ok(tools) => Picked { tools, by: PickedBy::SessionB },
            Err(why) => {
                let ranked = rank_by_words(&format!("{message}\n{context}"), &self.catalog);
                Picked { tools: finish(&ranked, &self.catalog, self.limit), by: PickedBy::Words(why) }
            }
        };
        self.sink.apply(&picked.tools)?;
        Ok(picked)
    }
}

/// Send `prompt` to session B and wait for its whole answer. Anything it asks to run is refused.
pub fn ask(b: &mut dyn Conversation, prompt: &str, cancel: &CancelToken, wait: Duration) -> Result<String, ToolError> {
    b.send(prompt);
    let start = Instant::now();
    let mut text = String::new();
    let mut error: Option<String> = None;
    loop {
        if cancel.is_cancelled() {
            b.stop();
            return Err(ToolError::new(ErrorCode::Cancelled, "Stopped."));
        }
        if start.elapsed() > wait {
            b.stop();
            return Err(ToolError::new(ErrorCode::TimedOut, format!("it didn't answer within {} s", wait.as_secs())));
        }
        let mut done = false;
        for e in b.poll() {
            match e {
                AgentEvent::TextDelta { text: t } if text.len() < MAX_ANSWER_BYTES => text.push_str(&t),
                AgentEvent::ConsentNeeded { call_id, .. } => b.answer_consent(&call_id, false),
                AgentEvent::Error { message, .. } => error = Some(message),
                AgentEvent::TurnDone { .. } => done = true,
                _ => {}
            }
        }
        if done {
            return match error {
                Some(m) if text.trim().is_empty() => Err(ToolError::unavailable(m)),
                _ => Ok(text),
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A conversation whose every message first picks the tools it's offered (see the module docs).
pub struct ToolPicking {
    inner: Arc<Mutex<Box<dyn Conversation>>>,
    picker: Arc<Picker>,
    notes: Arc<Mutex<SessionNotes>>,
    tx: Sender<AgentEvent>,
    rx: Receiver<AgentEvent>,
    picking: Arc<AtomicBool>,
    cancel: Arc<Mutex<CancelToken>>,
    /// The message the last pick was for: a retry of it keeps that pick.
    last: Arc<Mutex<Option<String>>>,
}

impl ToolPicking {
    pub fn new(inner: Box<dyn Conversation>, picker: Picker) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        ToolPicking {
            inner: Arc::new(Mutex::new(inner)),
            picker: Arc::new(picker),
            notes: Arc::default(),
            tx,
            rx,
            picking: Arc::default(),
            cancel: Arc::default(),
            last: Arc::default(),
        }
    }

    fn inner(&self) -> craft_anything_platform::sync::MutexGuard<'_, Box<dyn Conversation>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pick on a worker, then hand the message to session A (`retry`: as a retry).
    fn start(&mut self, text: &str, retry: bool) {
        if self.picking.load(Ordering::SeqCst) {
            let _ = self.tx.send(AgentEvent::Error {
                message: "Still working on the last message.".into(),
                remediation: Some("Wait for it to finish or press stop.".into()),
                log: None,
            });
            return;
        }
        if self.inner().is_busy() {
            // Session A says so itself, in its own words.
            self.inner().send(text);
            return;
        }
        self.picking.store(true, Ordering::SeqCst);
        let cancel = CancelToken::default();
        *self.cancel.lock().unwrap_or_else(PoisonError::into_inner) = cancel.clone();
        let same = self.last.lock().unwrap_or_else(PoisonError::into_inner).as_deref() == Some(text);
        if !retry || !same {
            self.notes.lock().unwrap_or_else(PoisonError::into_inner).person(text);
        }
        let (inner, picker, notes, tx, picking, last) =
            (self.inner.clone(), self.picker.clone(), self.notes.clone(), self.tx.clone(), self.picking.clone(), self.last.clone());
        let text = text.to_string();
        let spawned = std::thread::Builder::new().name("ai-tool-pick".into()).spawn(move || {
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if retry && same {
                    return Ok(None);
                }
                let _ = tx.send(AgentEvent::Status { text: format!("Choosing up to {} of {} tools for this step…", picker.limit, picker.catalog.len()) });
                let notes = notes.lock().unwrap_or_else(PoisonError::into_inner).clone();
                let session_a = inner.lock().unwrap_or_else(PoisonError::into_inner).session_id();
                picker.pick(&notes, session_a, &text, &cancel).map(Some)
            }));
            let outcome = run.unwrap_or_else(|_| Err(ToolError::internal("Choosing the tools hit a bug.")));
            let go = match outcome {
                Ok(None) => true,
                Ok(Some(p)) => {
                    *last.lock().unwrap_or_else(PoisonError::into_inner) = Some(text.clone());
                    let how = match &p.by {
                        PickedBy::SessionB => "chosen by a second session".to_string(),
                        PickedBy::Words(why) => format!("matched to the words of the message, since the second session couldn't choose ({why})"),
                    };
                    let _ = tx.send(AgentEvent::Status { text: format!("Offering {} tools, {how}.", p.tools.len()) });
                    true
                }
                Err(e) if e.code == ErrorCode::Cancelled => {
                    let _ = tx.send(AgentEvent::Status { text: "Stopped.".into() });
                    false
                }
                Err(e) => {
                    let _ = tx.send(AgentEvent::Error {
                        message: format!("Couldn't hand the chosen tools to the agent: {}", e.message),
                        remediation: e.remediation.or_else(|| Some("Try again, or turn pick_tools off for this AI.".into())),
                        log: None,
                    });
                    false
                }
            };
            if go {
                let mut a = inner.lock().unwrap_or_else(PoisonError::into_inner);
                if retry {
                    a.retry(&text)
                } else {
                    a.send(&text)
                }
                // Still holding session A: nobody can see its turn end before picking does.
                picking.store(false, Ordering::SeqCst);
            } else {
                // Busy ends before the turn says it's done (see `cli_agents::end_turn`).
                picking.store(false, Ordering::SeqCst);
                let _ = tx.send(AgentEvent::TurnDone {
                    backend: picker.backend.clone(),
                    input_tokens: 0,
                    output_tokens: 0,
                    cost_usd: None,
                    cost_is_estimate: false,
                });
            }
        });
        if spawned.is_err() {
            self.picking.store(false, Ordering::SeqCst);
            let _ = self.tx.send(AgentEvent::Error { message: "Couldn't start choosing the tools.".into(), remediation: None, log: None });
            let _ = self.tx.send(AgentEvent::TurnDone {
                backend: self.picker.backend.clone(),
                input_tokens: 0,
                output_tokens: 0,
                cost_usd: None,
                cost_is_estimate: false,
            });
        }
    }
}

impl Conversation for ToolPicking {
    fn send(&mut self, text: &str) {
        self.start(text, false);
    }

    fn retry(&mut self, text: &str) {
        self.start(text, true);
    }

    fn last_failure(&self) -> Option<TurnFailure> {
        self.inner().last_failure()
    }

    fn session_id(&self) -> Option<String> {
        self.inner().session_id()
    }

    fn session_lost(&self) -> bool {
        self.inner().session_lost()
    }

    fn poll(&mut self) -> Vec<AgentEvent> {
        let mut out: Vec<AgentEvent> = self.rx.try_iter().collect();
        let theirs = self.inner().poll();
        {
            let mut notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
            for e in &theirs {
                notes.saw(e);
            }
        }
        out.extend(theirs);
        out
    }

    fn answer_consent(&mut self, call_id: &str, allow: bool) {
        self.inner().answer_consent(call_id, allow);
    }

    fn stop(&mut self) {
        self.cancel.lock().unwrap_or_else(PoisonError::into_inner).cancel();
        self.inner().stop();
    }

    fn is_busy(&self) -> bool {
        self.picking.load(Ordering::SeqCst) || self.inner().is_busy()
    }
}

#[cfg(test)]
#[path = "tool_pick_tests.rs"]
mod tests;

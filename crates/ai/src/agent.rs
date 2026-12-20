//! The built-in agent loop: a model, the engine's tools, consent, memory and the journal.
//!
//! Everything here runs on a background worker thread owned by [`ApiConversation`]; the UI only
//! ever calls the non-blocking [`Conversation`] methods.

use crate::anthropic::INVALID_INPUT_KEY;
use crate::config::ToolList;
use crate::context;
use crate::model::{Block, ChatModel, Delta, Effort, Msg, Speaker, Stop, StopReason, ToolDef, TurnRequest, Usage};
use crate::price::{self, Meter};
use crate::prompt;
use crate::{AgentEvent, Conversation, TurnFailure};
use craft_anything_engine::tool_selection;
use craft_anything_engine::{CallOptions, Caller, CancelToken, Consent, Engine, Registry, ToolOutput, Toolset};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

/// Byte budget for one tool result sent to the model.
pub const RESULT_BUDGET: usize = 16 * 1024;
/// Default most model turns per user message.
pub const DEFAULT_MAX_TURNS: u32 = 40;
/// Steps one builder message may take. Writing, building and fixing a project takes many: a
/// Godot rewrite of a game was still finishing its checklist at 400. What stops a builder going in
/// circles is [`MAX_FAILED_BUILDS`], not this.
pub const BUILDER_MAX_TURNS: u32 = 10_000;

/// The build tool whose result says whether the command succeeded (`succeeded`, typed).
const BUILD_COMMAND_TOOL: &str = "build_command_run";

/// Build commands that fail one after another, with none succeeding in between, before a step
/// stops (#399: a model wrote code against APIs that don't exist, never got it to compile, and
/// spent 9.4M tokens in one stage). Each failed build sends the whole conversation again.
pub const MAX_FAILED_BUILDS: u32 = 25;
/// Replies in a row cut off at the output limit with no tool call that the loop asks to carry on,
/// before it ends the step as it did before.
pub const MAX_CUT_OFFS: u32 = 2;
/// Replies in a row that end announcing a next step but call no tool (see [`announces_a_step`])
/// that the loop asks to make the call, before it takes the step as done.
pub const MAX_ANNOUNCED: u32 = 2;
/// What a model is told when its reply announced a step and made no call.
pub const ANNOUNCED_NOTE: &str = "Your reply ended announcing a next step but made no tool call, so nothing ran. Make the call now. If you're done, say so in a sentence that doesn't end with a colon.";

/// Empty replies in a row (no words, no tool call) that the loop asks to carry on, before it takes
/// the step as done.
pub const MAX_EMPTY: u32 = 2;
/// What a model is told when its reply was empty.
pub const EMPTY_NOTE: &str =
    "Your reply was empty: no words and no tool call, so nothing ran. Carry on with your next step. If you're done, say so in a sentence.";

/// Whether a reply's text ends announcing what comes next ("…and re-running:"), the way a model
/// writes just before a tool call it then didn't make.
pub fn announces_a_step(text: &str) -> bool {
    text.trim_end().trim_end_matches(['*', '_']).ends_with(':')
}

/// How full a builder's conversation is, in percent of the limit that compacts it, when it's
/// asked to write its findings down first ([`FACTS_BEFORE_COMPACTION`]).
pub const FACTS_NUDGE_PERCENT: u64 = 85;

/// A conversation over this fraction of its limit keeps its tools until the next compaction
/// ([`AgentLoop::new_pick_waits`]); a shorter one is cheap to read again.
pub const PICK_WAITS_DIVISOR: u64 = 8;
/// What a builder is told shortly before its conversation is compacted.
pub const FACTS_BEFORE_COMPACTION: &str = "Your conversation is close to its limit and will soon be compacted into a summary, which loses detail; scratch/FACTS.md comes back word for word. Before you carry on, write into scratch/FACTS.md everything you've worked out that isn't there yet: addresses, offsets, layouts, measured results, and what's verified and how.";
/// Characters of the facts file past which the reminder also asks for it to be kept consistent.
/// The System 6 builder's reached 1.3 MB of entries appended one after another, corrections
/// after the claims they corrected, and it spent two hours re-measuring a rule because "my notes
/// disagree".
pub const LARGE_FACTS_CHARS: usize = 200_000;

/// The reminder sent before a compaction, for a facts file of `chars` characters (`None`: not
/// there or unreadable). A large one comes back only in part, so it says so, and asks for wrong
/// entries to be corrected where they stand rather than contradicted further down.
pub fn facts_reminder(chars: Option<usize>, limit: u64) -> String {
    match chars {
        Some(n) if n >= LARGE_FACTS_CHARS => format!(
            "Your conversation is close to its limit and will soon be compacted into a summary, which loses detail. scratch/FACTS.md is {} KB now: only its first {} characters, its newest `## ` part and where its latest parts start come back after a compaction, and you find the rest by reading or searching it. Before you carry on, write into it what you've worked out that isn't there yet, and keep it one consistent record: where a measurement has shown an entry wrong, correct or delete that entry where it stands (build_files_edit), rather than adding a correction further down that contradicts it. Put what you rely on most near the top. Nothing is lost by shortening it: the version before is kept in {}/, to search when you need something you took out.",
            n / 1024,
            crate::compact::for_limit(crate::compact::MAX_FACTS_CHARS, limit),
            craft_anything_engine::tools::build_tools::FACTS_HISTORY_DIR
        ),
        _ => FACTS_BEFORE_COMPACTION.to_string(),
    }
}

/// Last lines of a long facts file read for its newest part ([`crate::compact::facts_block`]):
/// about 220 KB of the System 6 builder's, inside one 256 KiB page.
const FACTS_TAIL_LINES: usize = 3_000;

/// Pages of the facts file read to measure it ([`facts_size`]): 64 of 256 KiB is 16 MiB.
const MAX_FACTS_PAGES: usize = 64;

/// How many characters the facts file holds, all of it. `build_file_read` returns one page of up
/// to 256 KiB, and the System 6 builder's 1.4 MB file was measured from its first page alone, so
/// the reminder told it the file was 255 KB. Reads page after page; past [`MAX_FACTS_PAGES`] the
/// count is what was read. None: no facts file.
fn facts_size(host: &dyn ToolHost) -> Option<usize> {
    let mut chars = 0usize;
    let mut offset = 0usize;
    for _ in 0..MAX_FACTS_PAGES {
        let input = json!({"path": crate::compact::FACTS_FILE, "offset": offset});
        let v = host.call("build_file_read", input, false, CancelToken::default()).ok()?.to_json();
        let page = v.get("result").unwrap_or(&v);
        chars = chars.saturating_add(page.get("text").and_then(Value::as_str)?.chars().count());
        let lines = page.get("lines").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
        if page.get("more").and_then(Value::as_bool) != Some(true) || lines == 0 {
            break;
        }
        offset = offset.saturating_add(lines);
    }
    Some(chars)
}

/// The loop's own asks to carry on, sent as messages of their own: not the person's words, so a
/// compaction doesn't keep them as the person's requests.
pub const LOOP_NOTES: [&str; 4] = [CUT_OFF_NOTE, ANNOUNCED_NOTE, EMPTY_NOTE, THOUGHT_NOTE];

/// How each reminder the loop adds beside a step's results begins: the builder can tell it from
/// what the person said, and so can a compaction, which keeps the person's requests word for word.
pub const REMINDER_START: &str = "(A reminder from Craft Anything, not from the person.) ";

/// Words only the loop's reminders used before they carried [`REMINDER_START`]: notes made then
/// still hold those reminders as the person's requests.
const UNMARKED_REMINDERS: [&str; 6] = [
    " tool calls in a row without writing anything in app/.",
    " minutes since you last updated your checklist.",
    " minutes. Before the next probe, note each idea you've tested with build_hypothesis_note",
    "\", and the hypothesis record still has ",
    "Your conversation is close to its limit and will soon be compacted into a summary",
    "\", but your checklist still has \"",
];

/// Whether `text` is the loop's own (a reminder or an ask to carry on), not the person's words.
pub fn is_loop_text(text: &str) -> bool {
    let text = text.trim();
    text.starts_with(REMINDER_START.trim()) || LOOP_NOTES.iter().any(|n| n.trim() == text) || UNMARKED_REMINDERS.iter().any(|s| text.contains(s))
}

/// A reminder from the loop, marked as one.
fn reminder(text: String) -> Block {
    Block::Text { text: format!("{REMINDER_START}{text}") }
}

/// What a model is told when its reply was cut off at the output limit.
pub const CUT_OFF_NOTE: &str = "Your reply was cut off at the output limit before it finished. Carry on from where it stopped. Keep replies short, and write anything long (code, notes) to files with the file tools, in parts.";
/// What a model is told when its reply spent the whole output limit thinking and wrote nothing.
pub const THOUGHT_NOTE: &str = "Your last reply spent the whole output limit thinking and wrote nothing, so nothing ran. Take the next step now with less deliberation: make a tool call that tests an idea (compile it, run it, read more of the original) rather than working everything out in your head.";

/// The reminder when a checklist step is finished in a build with a git repository. The brief says
/// to commit as you go, but the System 6 builder took step 8 to 0 differing pixels, ticked it off,
/// and an hour later had still committed nothing, with edits on top that it had already had to undo
/// once: a later mistake would have lost the step.
pub fn commit_note(step: &str, repo: &str) -> String {
    format!(
        "You finished \"{step}\". If its work isn't committed to {repo} yet, commit it now, before the next step changes anything, so a later mistake can't lose it (take temporary probes out first, or commit them and remove them in the next commit)."
    )
}

/// The builder's own git repository in a project, as the builder names it: the folder it builds in
/// (`rebuild/` for an OS, `app/` otherwise) when that folder is a git work tree.
pub fn builder_repo(project: &std::path::Path) -> Option<String> {
    ["rebuild", "app"].into_iter().find(|dir| project.join(dir).join(".git").exists()).map(|dir| format!("{dir}/"))
}

/// The level to ask for once after a reply thought through the whole output limit: low, unless
/// the usual level is already that low (unset means the backend's own, which may be high), when
/// there's nothing lower worth asking for.
pub(crate) fn less_thinking(usual: Option<Effort>) -> Option<Effort> {
    match usual {
        Some(Effort::None | Effort::Minimal | Effort::Low) => None,
        _ => Some(Effort::Low),
    }
}

/// Minutes with nothing from the model between the feed's "Waiting for …" lines.
pub const WAIT_NOTE_MINUTES: u64 = 2;
/// Times a request that went silent ([`crate::http::went_silent`]) is asked again before the turn fails.
pub const MAX_SILENT_RETRIES: u32 = 2;

/// What the loop needs from the engine (a trait so tests can inject behaviour).
pub trait ToolHost: Send + Sync {
    /// Tool definitions for the enabled toolsets (without the meta-tools).
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef>;
    /// The toolset a tool belongs to, if it exists.
    fn toolset_of(&self, id: &str) -> Option<Toolset>;
    fn call(&self, id: &str, input: Value, consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError>;
    fn journal(&self, kind: &str, entry: Value);
    /// `core_investigation_show` as compact JSON text.
    fn investigation(&self) -> String;
    fn clean_room(&self) -> bool;
    /// A tool's title (for consent prompts).
    fn title(&self, id: &str) -> String;
    /// Every toolset in use (built-in and added at run time).
    fn toolsets(&self) -> Vec<Toolset> {
        Toolset::ALL.to_vec()
    }
}

/// The real host: the engine.
pub struct EngineHost(pub Arc<Engine>);

/// Remove keys model APIs dislike at the schema root, and write boolean sub-schemas as objects.
fn clean_schema(mut s: Value) -> Value {
    if let Some(o) = s.as_object_mut() {
        o.remove("$schema");
        o.remove("title");
        if !o.contains_key("type") {
            o.insert("type".into(), json!("object"));
        }
        if !o.contains_key("properties") && o.get("type") == Some(&json!("object")) {
            o.insert("properties".into(), json!({}));
        }
    }
    object_subschemas(&mut s, 0);
    s
}

/// Deepest schema nesting rewritten (run-time tools bring their own schemas).
const MAX_SCHEMA_DEPTH: usize = 64;

/// `true` and `false` as sub-schemas (schemars writes `"items": true` for a list of any JSON) become
/// `{}` and `{"not": {}}`: local servers such as LM Studio refuse anything but an object there.
/// `additionalProperties` stays as it is: a boolean is what every API expects in it.
fn object_subschemas(schema: &mut Value, depth: usize) {
    let Some(o) = schema.as_object_mut().filter(|_| depth < MAX_SCHEMA_DEPTH) else { return };
    for (key, sub) in o.iter_mut() {
        let subs: Vec<&mut Value> = match (key.as_str(), sub) {
            ("items" | "additionalItems" | "contains" | "not" | "if" | "then" | "else", s) => vec![s],
            ("properties" | "patternProperties" | "$defs" | "definitions", Value::Object(m)) => m.values_mut().collect(),
            ("anyOf" | "oneOf" | "allOf" | "prefixItems", Value::Array(a)) => a.iter_mut().collect(),
            _ => Vec::new(),
        };
        for s in subs {
            match s {
                Value::Bool(true) => *s = json!({}),
                Value::Bool(false) => *s = json!({"not": {}}),
                _ => object_subschemas(s, depth + 1),
            }
        }
    }
}

pub fn registry_tools(reg: &Registry, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
    reg.all()
        .iter()
        .filter(|s| enabled.contains(&s.toolset))
        .map(|s| ToolDef { name: s.id.to_string(), description: s.summary.to_string(), schema: clean_schema(reg.input_schema(s)) })
        .collect()
}

impl ToolHost for EngineHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        // Clean room offers only the tools it runs.
        let clean = self.clean_room();
        registry_tools(self.0.registry(), enabled).into_iter().filter(|t| !clean || craft_anything_engine::clean_room::allows(&t.name)).collect()
    }

    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.0.registry().get(id).map(|s| s.toolset)
    }

    fn toolsets(&self) -> Vec<Toolset> {
        self.0.registry().toolsets()
    }

    fn call(&self, id: &str, input: Value, consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        let opts = CallOptions::new(Caller::Agent).with_cancel(cancel).with_consent(if consent { Consent::Granted } else { Consent::NotAsked });
        self.0.call(id, input, opts)
    }

    fn journal(&self, kind: &str, entry: Value) {
        self.0.journal(kind, entry);
    }

    fn investigation(&self) -> String {
        match self.0.call("core_investigation_show", json!({}), CallOptions::new(Caller::Agent)) {
            Ok(o) => {
                let v = o.to_json();
                let inner = v.get("result").cloned().unwrap_or(v);
                truncate_json(&inner, 24 * 1024)
            }
            Err(e) => format!("(couldn't load: {})", e.message),
        }
    }

    fn clean_room(&self) -> bool {
        self.0.try_session().map(|s| s.clean_room()).unwrap_or(true)
    }

    fn title(&self, id: &str) -> String {
        self.0.registry().get(id).map(|s| s.title.to_string()).unwrap_or_else(|| id.to_string())
    }
}

/// The engine with only the tools that change nothing: no files written, nothing started, no
/// network, nobody asked (recording evidence in the session is fine). For questions about a build.
pub struct ReadOnlyHost(pub EngineHost);

impl ReadOnlyHost {
    fn changes_nothing(&self, id: &str) -> bool {
        use craft_anything_engine::Effects;
        let harmless = Effects::IDEMPOTENT.union(Effects::MUTATES_SESSION).union(Effects::CARRIES_TARGET_CONTENT);
        self.0.0.registry().get(id).is_some_and(|s| harmless.contains(s.effects))
    }
}

impl ToolHost for ReadOnlyHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        self.0.tools(enabled).into_iter().filter(|t| self.changes_nothing(&t.name)).collect()
    }
    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.0.toolset_of(id)
    }
    fn toolsets(&self) -> Vec<Toolset> {
        self.0.toolsets()
    }
    fn call(&self, id: &str, input: Value, _consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        if !self.changes_nothing(id) {
            return Err(ToolError::new(ErrorCode::NoPermission, format!("{id} changes something, and this is only a question."))
                .with_remediation("Answer from what you can read."));
        }
        // Nothing that needs consent is offered, so none is given.
        self.0.call(id, input, false, cancel)
    }
    fn journal(&self, kind: &str, entry: Value) {
        self.0.journal(kind, entry);
    }
    fn investigation(&self) -> String {
        self.0.investigation()
    }
    fn clean_room(&self) -> bool {
        self.0.clean_room()
    }
    fn title(&self, id: &str) -> String {
        self.0.title(id)
    }
}

/// JSON text no longer than `budget` bytes (cut on a char boundary with a note).
pub fn truncate_json(v: &Value, budget: usize) -> String {
    let s = v.to_string();
    if s.len() <= budget {
        return s;
    }
    let mut cut = budget.saturating_sub(120);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}… [truncated: {} of {} bytes shown; page with offset/limit or fetch the evidence by id]", s.get(..cut).unwrap_or_default(), cut, s.len())
}

/// The smallest share of a result a round still shows, however full the conversation is.
const MIN_RESULT_BUDGET: usize = 2 * 1024;

/// How many bytes each of a round's `calls` results may show: [`RESULT_BUDGET`], or, once the room
/// left in the conversation's budget is small, a quarter of that room (taken as about four bytes a
/// token) shared among them, but never under [`MIN_RESULT_BUDGET`]. So a large read late in a
/// conversation comes as a smaller page instead of filling what's left.
pub(crate) fn result_budget(budget_tokens: u64, used_tokens: u64, calls: usize) -> usize {
    // The room left in tokens, at four bytes a token, and a quarter of that.
    let room_bytes = budget_tokens.saturating_sub(used_tokens).saturating_mul(4) / 4;
    let each = usize::try_from(room_bytes).unwrap_or(usize::MAX) / calls.max(1);
    each.clamp(MIN_RESULT_BUDGET, RESULT_BUDGET)
}

/// A paged text read (`text`, `offset`, `lines`, `more`, as build_file_read returns) larger than
/// `budget`, cut at a line's end to a page that fits, with `more` and `next_offset` saying where the
/// rest starts; `None` for anything else, or a read that already fits. A cut in the middle of the
/// JSON would leave `more: false` above it and the builder thinking it had read the whole file.
fn page_read(v: &Value, budget: usize) -> Option<Value> {
    let o = v.as_object()?;
    let text = o.get("text")?.as_str()?;
    let offset = o.get("offset")?.as_u64()?;
    o.get("lines")?.as_u64()?;
    o.get("more")?.as_bool()?;
    if v.to_string().len() <= budget {
        return None;
    }
    let mut rest = o.clone();
    rest.remove("text");
    // What the other fields, the page's own additions and the JSON around the text take.
    let room = budget.saturating_sub(Value::Object(rest).to_string().len() + 300);
    let (mut kept, mut size, mut lines) = (0usize, 0usize, 0u64);
    for line in text.split_inclusive('\n') {
        // Its length as JSON text: quotes, backslashes and control characters grow when escaped.
        let grown = Value::String(line.to_string()).to_string().len() - 2;
        if size + grown > room {
            break;
        }
        size += grown;
        kept += line.len();
        lines += 1;
    }
    let mut page = o.clone();
    if lines == 0 {
        // One line longer than the page: its start, so reading still moves on.
        let mut end = room.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        page.insert("text".into(), json!(text.get(..end).unwrap_or_default()));
        page.insert("lines".into(), json!(1));
        page.insert("more".into(), json!(true));
        page.insert("next_offset".into(), json!(offset + 1));
        page.insert(
            "note".into(),
            json!(format!(
                "Line {} is longer than this page can show ({} bytes), so only its start is here; the next read starts at the line after it.",
                offset + 1,
                budget
            )),
        );
        return Some(Value::Object(page));
    }
    page.insert("text".into(), json!(text.get(..kept).unwrap_or_default()));
    page.insert("lines".into(), json!(lines));
    page.insert("more".into(), json!(true));
    page.insert("next_offset".into(), json!(offset + lines));
    page.insert(
        "note".into(),
        json!(format!(
            "A page of {lines} lines (from line {}) is what fits in one result now; the file goes on. Read the rest with offset {} (and a limit, to take it in parts).",
            offset + 1,
            offset + lines
        )),
    );
    Some(Value::Object(page))
}

/// What the model sees for a tool's output: evidence summary + id + (bounded) result.
pub fn compact(out: &ToolOutput) -> (String, String, Option<String>) {
    compact_within(out, RESULT_BUDGET)
}

/// [`compact`] within `budget` bytes: a paged read larger than that comes as a page that fits
/// ([`page_read`]); anything else is cut with a note.
pub fn compact_within(out: &ToolOutput, budget: usize) -> (String, String, Option<String>) {
    match out {
        ToolOutput::Evidence(ev) => {
            let mut v = ev.summary_view();
            let result_text = ev.result.to_string();
            let summary_len = v.to_string().len();
            if let Some(o) = v.as_object_mut() {
                if result_text.len() + summary_len <= budget {
                    o.insert("result".into(), ev.result.clone());
                } else {
                    o.insert("result_preview".into(), json!(truncate_json(&ev.result, budget.saturating_sub(summary_len).max(512))));
                    o.insert(
                        "note".into(),
                        json!("Result is large: this is a preview. Page with offset/limit, or get the full record with core_evidence_show {evidence_id}."),
                    );
                }
            }
            let summary = if ev.summary.is_empty() { ev.operation.clone() } else { ev.summary.clone() };
            (truncate_json(&v, budget + 1024), summary, Some(ev.id.clone()))
        }
        ToolOutput::Value(v) => {
            // {"result": …} wrapped as to_json does, less the wrapper's own bytes.
            let text = match page_read(v, budget.saturating_sub(16)) {
                Some(page) => json!({"result": page}).to_string(),
                None => truncate_json(&out.to_json(), budget),
            };
            let summary: String = v.to_string().chars().take(160).collect();
            (text, summary, None)
        }
    }
}

/// What a tool reached through `call_tool` is told when its input was wrong: the call's shape and
/// the tool's input schema. FDNY's Qwen builder called native_match_next through call_tool with no
/// `arguments` four times, told only "missing field `folder`" and to match a schema it never saw.
fn call_shape_note(name: &str, schema: Option<&Value>) -> String {
    let schema = schema.map_or_else(|| format!("{} shows it.", tool_selection::SEARCH_TOOL), |s| format!("Its input schema: {s}"));
    format!(
        "Through {}, the tool's input goes in `arguments`: {{\"tool\": \"{name}\", \"arguments\": {{...}}}}, with every field the schema requires; its fields may also go beside `tool` instead ({{\"tool\": \"{name}\", \"folder\": \"…\"}}). {schema}",
        tool_selection::CALL_TOOL
    )
}

/// The input of the latest call of `name` in `history` that had one, made directly or through
/// `call_tool`: what a builder that left out `arguments` (FDNY's, nine times in a row, after being
/// shown the schema) can copy from.
fn last_input_of(history: &[Msg], name: &str) -> Option<Value> {
    history.iter().rev().flat_map(|m| m.blocks.iter().rev()).find_map(|b| {
        let Block::ToolUse { name: called, input, .. } = b else { return None };
        let given = if called == name {
            Some(input)
        } else if called == tool_selection::CALL_TOOL && input.get("tool").and_then(Value::as_str).map(str::trim) == Some(name) {
            input.get("arguments")
        } else {
            None
        }?;
        let given = match given {
            Value::String(text) => serde_json::from_str::<Value>(text).ok()?,
            v => v.clone(),
        };
        given.as_object().is_some_and(|o| !o.is_empty()).then_some(given)
    })
}

fn error_text(e: &ToolError) -> String {
    serde_json::to_string(&json!({"error": e})).unwrap_or_else(|_| e.message.clone())
}

/// What the feed says after a compaction: the messages' size, and the whole request's against the
/// limit, so both numbers can be compared with the one that started it.
fn compacted_status(before: u64, after: u64, rest: u64, request_after: u64, limit: u64, parts: usize) -> String {
    let request_before = before.saturating_add(rest);
    format!(
        "Compacted the conversation's messages from about {before} to {after} tokens ({parts} part{} read). With the instructions and tools (about {rest} more), a request is now about {request_after} of its {limit}-token limit, down from {request_before}.",
        if parts == 1 { "" } else { "s" }
    )
}

/// The server's tokens per estimated token, from one request's reported count and our estimate of
/// it; kept between 0.5 and 2 (tokenizers differ from characters / 4 by up to about that: Qwen on
/// code and hex was about 1.6) so one odd count can't swing the budget far.
fn scale_from(reported: u64, estimated: u64) -> f64 {
    (reported as f64 / estimated.max(1) as f64).clamp(0.5, 2.0)
}

/// Consent waiters shared between the worker and the UI-facing handle.
type Waiters = Arc<Mutex<HashMap<String, Sender<Answer>>>>;

/// A consent answer: allowed, or refused, with why when nobody was asked (`None`: the person said no).
type Answer = Result<(), Option<String>>;

/// One model with its display name (a link in a fallback chain).
pub struct ModelSlot {
    pub name: String,
    pub model: Box<dyn ChatModel>,
    /// Local models cost nothing.
    pub local: bool,
    pub effort: Option<Effort>,
    pub max_turns: u32,
    /// The backend's conversation budget; zero uses the local/cloud default.
    pub context_tokens: u64,
    /// Compact the conversation in chunks when it outgrows the budget (`auto_compact`).
    pub compact: Option<crate::compact::Compaction>,
    /// How long one request may go with nothing from the model before it's given up and sent
    /// again (`stall_secs`); [`STALL_LIMIT`] when unset.
    pub stall: Option<Duration>,
    /// Which tools a builder on it is offered (see [`offers_lean`]).
    pub tools: ToolList,
}

/// How long one request may go with nothing from the model, waiting for it to start included,
/// before it's given up and sent again (each retry waits twice as long). Apart from the backend's
/// `timeout_secs`: the xv6 build's 12-hour limit (for long answers) also let one request that the
/// model never answered hold the build for 56 minutes, and it would have held it for 12 hours.
pub const STALL_LIMIT: Duration = Duration::from_secs(30 * 60);

/// Settings for one conversation.
pub struct LoopConfig {
    pub beginner: bool,
    pub prices: BTreeMap<String, crate::config::Price>,
    /// Keep the conversation in this file after every step, and continue it when it's there in
    /// this same mode.
    pub transcript: Option<std::path::PathBuf>,
    /// The mode the conversation runs in (`true`: Deep). A kept transcript from the other mode
    /// isn't loaded, since it may carry what a Deep run read. Must be set whenever `transcript`
    /// is `Some`; `Default` is Deep, the safe direction.
    pub deep: bool,
    /// Override the input tokens the conversation may grow to before it's trimmed. Zero uses
    /// the active backend's budget, or its local/cloud default (see [`crate::context`]).
    pub context_tokens: u64,
    /// A builder conversation: it may be offered the tools for building rather than the whole Core
    /// set, as each backend's tool list says (see [`offers_lean`] and [`lean_for_local`]).
    pub lean_for_local: bool,
    /// The folder a builder writes its code in, as it names it ([`builder_code_dir`]): writes there
    /// count as building for the study reminder. None is `app/`.
    pub code_dir: Option<String>,
    /// Where a model turn that failed writes a failure log (`logs/` in the config folder), as an
    /// agent CLI's failure does. `None`: no log (a test, or a fork's loop).
    pub logs: Option<std::path::PathBuf>,
    /// The tools picked for this message, for a model that takes only so many
    /// ([`crate::tool_pick`]). Once set, the model is offered exactly these, from every toolset,
    /// and no meta-tools; `None` inside offers the enabled toolsets as usual.
    pub picked_tools: Option<crate::tool_pick::SharedSelection>,
    /// Where the person's notes wait for a builder ([`crate::rebuild::notes`]): after each step's
    /// tools ran, the loop claims what's there and gives it to the model with their results, so
    /// a note reaches a long turn at its next step rather than after the whole turn.
    pub notes: Option<std::path::PathBuf>,
    /// A builder that keeps a checklist is reminded, with a step's tool results, to update it (or
    /// say where it is on it) after this long without touching it ([`PLAN_NUDGE_AFTER`]).
    pub plan_nudge: Option<Duration>,
    /// The builder's git repository, as it names it (`rebuild/`): when a checklist step is
    /// finished it's reminded to commit that step's work there ([`commit_note`]). None when the
    /// build has none.
    pub commit_to: Option<String>,
    /// A thinking level for every request, in place of the backend's own. None keeps the
    /// backend's.
    pub reasoning: Option<Effort>,
    /// The project folder of a builder whose model can see (`vision`): `build_file_read` on a
    /// picture in it sends the picture. None reads pictures as any other file (refused as binary).
    pub pictures: Option<std::path::PathBuf>,
    /// Tools the build requires in every offer ([`crate::tool_pick::RequiredTools`]): kept when a
    /// server's tool limit trims the list.
    pub required_tools: Option<crate::tool_pick::RequiredTools>,
    /// The longest one message's turn may run before it ends at its next step, so the run's
    /// checks can score what it has done ([`MATCH_TURN_LIMIT`] for an instruction matching build).
    /// None: the turn runs until the model ends it.
    pub turn_limit: Option<Duration>,
    /// The project is in instruction matching's small model mode: the guards written for a small
    /// local model that lost its place in the whole program apply (rereads pointed back to,
    /// repeated and circling calls refused, a failed build of unchanged files refused, edits
    /// undone and redone refused, and the reminders to build). A larger model is trusted with its
    /// own reads and builds.
    pub small_model: bool,
}

/// How long a matching build's builder works before its turn ends for a check round: a local
/// model's turn on ReactOS chkdsk + fmifs ran over six hours with no round, so its share was never
/// scored and its goal and stall count never applied.
pub const MATCH_TURN_LIMIT: Duration = Duration::from_secs(90 * 60);

/// Reads whose answer, when it's word for word one still in the conversation, is pointed back to
/// instead of given again: FDNY's Qwen builder read the same disassembly files three and four
/// times each, every copy still in its context, and wrote no C between them.
/// A decompile is compared by its pseudo-C, as its evidence carries a new id each time (FDNY's
/// builder decompiled the same function three times in eight minutes).
const REREAD_GUARDED: &[&str] = &["build_file_read", "native_function_pseudocode"];

/// What a result says, for telling a repeat: a decompile's function and pseudo-C, whatever its
/// evidence id; `None` for any other result, which must repeat word for word.
fn answer_of(content: &str) -> Option<(String, String)> {
    let v: Value = serde_json::from_str(content).ok()?;
    let r = &v["result"];
    let code = r["pseudo_code"].as_str().filter(|c| !c.trim().is_empty())?;
    Some((r["entry"].as_str().unwrap_or_default().to_string(), code.to_string()))
}

/// Whether two results of the same call say the same.
fn same_answer(a: &str, b: &str) -> bool {
    a == b || answer_of(a).is_some_and(|x| answer_of(b).is_some_and(|y| x == y))
}

/// Said instead of a read that answers exactly as one still above.
const REREAD_NOTE: &str = "Unchanged: you made this same read earlier in this conversation and its answer, word for word, is still above. Use that one instead of reading again; read again only after it changes. Then move on to writing or changing code with what you have.";

/// C files a matching builder may write into a split (`rebuild/match/<module>/`) before a write
/// reminds it to build: FDNY's builder wrote seven function files and built none of them.
const UNBUILT_FILES: usize = 3;

/// A C file in an instruction-matching split.
fn split_c_file(input: &Value) -> bool {
    let p = input["path"].as_str().unwrap_or_default().replace('\\', "/");
    p.contains("match/") && (p.ends_with(".c") || p.ends_with(".cpp"))
}

/// Said after a split's C file is written when several have been written since the last hybrid
/// build: how many, and to build before writing more.
fn unbuilt_note(history: &[Msg]) -> Option<String> {
    let mut files = BTreeSet::new();
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        if let Block::ToolUse { name, input, .. } = b {
            // A build reached through call_tool counts too: FDNY's builder built that way after
            // every write and was still told 13 files were unbuilt.
            let reached = (name == tool_selection::CALL_TOOL).then(|| input.get("tool").and_then(Value::as_str).map(str::trim)).flatten();
            if name == "native_reasm_hybrid" || reached == Some("native_reasm_hybrid") {
                break;
            }
            if name == "build_file_write" && split_c_file(input) {
                files.insert(input["path"].as_str().unwrap_or_default().to_string());
            }
        }
    }
    (files.len() >= UNBUILT_FILES).then(|| {
        format!(
            "Not built yet: {} C files in the split have been written since the last native_reasm_hybrid, so none of them has a score. Build now with native_reasm_hybrid and read each function's score and first difference before writing more.",
            files.len()
        )
    })
}

/// Beside the transcript: what the last request started with ([`Opening`]).
const OPENING_FILE: &str = "request-opening.json";

/// What a request starts with, as hashes: a server reads afresh everything from the first change.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct Opening {
    system: u64,
    tools: u64,
    reasoning: Option<String>,
    messages: Vec<u64>,
}

fn hash_of(t: &impl std::hash::Hash) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(t)
}

impl Opening {
    fn of(system: &str, tools: &[ToolDef], reasoning: Option<Effort>, history: &[Msg]) -> Self {
        let tools: Vec<String> = tools.iter().map(|t| format!("{}\n{}\n{}", t.name, t.description, t.schema)).collect();
        Opening {
            system: hash_of(&system),
            tools: hash_of(&tools),
            reasoning: reasoning.map(|r| r.as_str().to_string()),
            messages: history.iter().map(|m| hash_of(&serde_json::to_string(m).unwrap_or_default())).collect(),
        }
    }

    /// Where `now` stops starting the way this one did, when that's before this one's end (a
    /// request that only adds to the last one is read on from there), in words.
    fn reread(&self, now: &Opening) -> Option<String> {
        if self.system != now.system {
            return Some("the start: the system prompt changed".into());
        }
        if self.tools != now.tools {
            return Some("the start: the tools offered changed".into());
        }
        if self.reasoning != now.reasoning {
            let level = |r: &Option<String>| r.clone().unwrap_or_else(|| "unset".into());
            return Some(format!(
                "the start: the thinking level changed ({} to {}), which some servers put in the prompt",
                level(&self.reasoning),
                level(&now.reasoning)
            ));
        }
        let same = self.messages.iter().zip(&now.messages).take_while(|(a, b)| a == b).count();
        // The last message is the one the reply was to: a tool's results or a note added to it can
        // change it without changing what came before.
        (same + 1 < self.messages.len()).then(|| format!("message {} of {}: an earlier message changed", same + 1, now.messages.len()))
    }
}

/// Calls in a row, the same and answered the same, after which the next isn't run: FDNY's Qwen
/// builder read one file over 90 times in a row with nothing said between.
const SAME_CALLS: usize = 3;

/// The calls [`SAME_CALLS`] applies to: ones that only read, whose answer can't change unless
/// something else does, and a file write, which the same content again leaves as it was (FDNY's
/// builder wrote one C file with the same 3,294 bytes ten times in a row, each answer saying to
/// build). A build, a command or a check may be run again as it is (a failing build has a limit of
/// its own, [`MAX_FAILED_BUILDS`]).
const SAME_CALLS_READS: &[&str] = &[
    "build_file_read",
    "build_files_list",
    "build_files_search",
    "native_function_disassemble",
    "native_function_pseudocode",
    "native_functions_search",
    "native_match_next",
    "build_file_write",
];

/// Said instead of running a call made [`SAME_CALLS`] times in a row with the same answer.
const SAME_CALLS_NOTE: &str = "Not run: you've made this exact call several times in a row and got the same answer each time, and it's all still above. Repeating it won't change it. Take the next step instead: write or change code, build, or move on to the next part of the work.";

/// Reads in a row, each answered with the reread note (or this stop), after which no more reads
/// are run until something else is done: FDNY's Qwen builder, told each file was still above, read
/// nine of its files one after another again with nothing said between.
const REREADS_IN_A_ROW: usize = 4;

/// Said instead of running a read after [`REREADS_IN_A_ROW`] reads answered "still above".
const REREADS_STOP_NOTE: &str = "Not run: your last several reads were all of files whose contents are still above, unchanged, so reading more won't add anything. Stop reading now. Pick one function, write its change (build_file_write or build_file_edit), and build it; read again only after something has changed.";

/// Reads refused by [`REREADS_STOP_NOTE`] in a row, after which the turn ends: FDNY's Qwen builder
/// was refused 200 reads in a row over 21 minutes, never writing, until its conversation filled.
const REREADS_REFUSED_END_TURN: usize = 8;

/// How many of the latest tool results in `history`, in a row, are [`REREADS_STOP_NOTE`].
fn rereads_refused(history: &[Msg]) -> usize {
    history
        .iter()
        .rev()
        .flat_map(|m| m.blocks.iter().rev())
        .filter_map(|b| match b {
            Block::ToolResult { content, .. } => Some(content == REREADS_STOP_NOTE),
            _ => None,
        })
        .take_while(|&refused| refused)
        .count()
}

/// Whether the latest tool results in `history` are [`REREADS_IN_A_ROW`] or more reread notes (or
/// stops) in a row, nothing else answered between.
fn rereading_in_a_row(history: &[Msg]) -> bool {
    let mut n = 0;
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        if let Block::ToolResult { content, .. } = b {
            if !is_reread(content) && content != REREADS_STOP_NOTE {
                break;
            }
            n += 1;
            if n >= REREADS_IN_A_ROW {
                return true;
            }
        }
    }
    false
}

/// How many of the latest calls [`same_call_lately`] looks back over.
const LATELY: usize = 12;

/// Said instead of running a call made [`SAME_CALLS`] times among the last [`LATELY`] with the
/// same answer, other calls between.
const CIRCLE_NOTE: &str = "Not run: you've made this exact call several times in your last few steps, with other calls between, and it answered the same each time; its answers are all still above. You're going round in a circle. Use what those answers said: write or change the code or the file you were getting it for, build, or move on.";

const UNCHANGED_BUILD_NOTE: &str = "Not built: nothing has been written or run since the last build with these arguments, and it failed; its errors are still above, and building again gives the same ones. Change the code those errors name first, then build.";

/// Calls that may change what a build compiles.
const CHANGING_CALLS: &[&str] = &["build_file_write", "build_files_edit", "build_file_edit", "build_command_run", tool_selection::CALL_TOOL];

/// Whether `name` is a hybrid build with `input` whose last run, with the same input, failed and
/// nothing that may change the code ran without error since: FDNY's Qwen builder went round the
/// same function's pseudo-C and a build of unchanged files for minutes, and a build between reads
/// counted as something done, so neither read guard ever stopped it.
fn build_unchanged(history: &[Msg], name: &str, input: &Value) -> bool {
    if name != "native_reasm_hybrid" {
        return false;
    }
    let result = |id: &str| {
        history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
            Block::ToolResult { tool_use_id, content, is_error } if tool_use_id == id => Some((content.as_str(), *is_error)),
            _ => None,
        })
    };
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        let Block::ToolUse { id, name: n, input: i } = b else { continue };
        if n == name {
            return i == input && result(id).is_some_and(|(c, err)| !err && c.contains("\"built\":false"));
        }
        if CHANGING_CALLS.contains(&n.as_str()) && result(id).is_none_or(|(_, err)| !err) {
            return false;
        }
    }
    false
}

/// What an edit made again after it was undone is told instead of being made.
const UNDONE_EDIT_NOTE: &str = "Not made: you've made this same edit several times in your last few steps and undone it in between, so the file is going back and forth. Decide which way it should be and leave it that way, then take the step the edit was for (run the tool or build that needed it).";

/// Whether `name` is an edit with `input` made [`SAME_CALLS`] - 1 or more times among the last
/// [`LATELY`] calls, each time applied: an edit that applies again was undone in between. FDNY's
/// Qwen builder added a function to hybrid.json and took it out again, round and round, between
/// failed tries at the call it was for.
fn edit_undone_lately(history: &[Msg], name: &str, input: &Value) -> bool {
    if !matches!(name, "build_files_edit" | "build_file_edit") {
        return false;
    }
    let ids: Vec<&str> = history
        .iter()
        .rev()
        .flat_map(|m| m.blocks.iter().rev())
        .filter_map(|b| match b {
            Block::ToolUse { id, name, input: i } => Some((id.as_str(), name, i)),
            _ => None,
        })
        .take(LATELY)
        .filter(|(_, n, i)| *n == name && *i == input)
        .map(|(id, ..)| id)
        .collect();
    let applied = history
        .iter()
        .flat_map(|m| &m.blocks)
        .filter(|b| matches!(b, Block::ToolResult { tool_use_id, is_error: false, content } if ids.contains(&tool_use_id.as_str()) && content.contains("\"edited\"")))
        .count();
    applied >= SAME_CALLS - 1
}

/// Whether `name` with `input` was made [`SAME_CALLS`] or more times among the last [`LATELY`]
/// calls, each answered the same: a circle of a few calls, which [`same_call_again`] (the same
/// call in a row) doesn't see. FDNY's Qwen builder went round `findstr` over context.json, a read
/// of it and an edit of hybrid.json for ten minutes, each the same as before. A command counts
/// too, since the same answer means nothing it looks at changed.
fn same_call_lately(history: &[Msg], name: &str, input: &Value) -> bool {
    if !SAME_CALLS_READS.contains(&name) && name != "build_command_run" {
        return false;
    }
    let mut ids = Vec::new();
    let mut seen = 0;
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        if let Block::ToolUse { id, name: n, input: i } = b {
            seen += 1;
            if seen > LATELY {
                break;
            }
            if n == name && i == input {
                ids.push(id.as_str());
            }
        }
    }
    if ids.len() < SAME_CALLS {
        return false;
    }
    let answers: Vec<&str> = history
        .iter()
        .flat_map(|m| &m.blocks)
        .filter_map(|b| match b {
            Block::ToolResult { tool_use_id, content, .. } if ids.contains(&tool_use_id.as_str()) => Some(content.as_str()),
            _ => None,
        })
        .filter(|c| !is_reread(c) && *c != SAME_CALLS_NOTE && *c != CIRCLE_NOTE)
        .collect();
    answers.len() >= 2 && answers.windows(2).all(|w| same_answer(w[0], w[1]))
}

/// Whether the last [`SAME_CALLS`] calls in `history` were all `name` with `input`, nothing else
/// between, each answered the same (a reread note or a refusal counts as the same answer).
fn same_call_again(history: &[Msg], name: &str, input: &Value) -> bool {
    if !SAME_CALLS_READS.contains(&name) {
        return false;
    }
    // Refused last time and asked again straight away: it can't use the copy above, so it gets
    // the answer (FDNY's Qwen builder asked for one region of SArray.h every five seconds, refused
    // each time, for minutes).
    if refused_last_time(history, name, input) {
        return false;
    }
    let mut ids = Vec::new();
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        if let Block::ToolUse { id, name: n, input: i } = b {
            if n != name || i != input {
                break;
            }
            ids.push(id.as_str());
            if ids.len() == SAME_CALLS {
                break;
            }
        }
    }
    if ids.len() < SAME_CALLS {
        return false;
    }
    let answers: Vec<&str> = history
        .iter()
        .flat_map(|m| &m.blocks)
        .filter_map(|b| match b {
            Block::ToolResult { tool_use_id, content, .. } if ids.contains(&tool_use_id.as_str()) => Some(content.as_str()),
            _ => None,
        })
        .filter(|c| !is_reread(c) && *c != SAME_CALLS_NOTE)
        .collect();
    answers.windows(2).all(|w| same_answer(w[0], w[1]))
}

/// Whether the latest call of `name` with `input` in `history` was answered with the reread note:
/// a model that asks again straight after it can't use the copy above (FDNY's Qwen builder, after
/// a compaction, asked for one file six times in a minute), so it gets the file.
fn noted_last_time(history: &[Msg], name: &str, input: &Value) -> bool {
    let Some(id) = history.iter().flat_map(|m| &m.blocks).rev().find_map(|b| match b {
        Block::ToolUse { id, name: n, input: i } if n == name && i == input => Some(id.as_str()),
        _ => None,
    }) else {
        return false;
    };
    history.iter().flat_map(|m| &m.blocks).any(|b| matches!(b, Block::ToolResult { tool_use_id, content, .. } if tool_use_id == id && is_reread(content)))
}

/// Whether the latest call of `name` with `input` was refused with [`SAME_CALLS_NOTE`].
fn refused_last_time(history: &[Msg], name: &str, input: &Value) -> bool {
    let Some(id) = history.iter().flat_map(|m| &m.blocks).rev().find_map(|b| match b {
        Block::ToolUse { id, name: n, input: i } if n == name && i == input => Some(id.as_str()),
        _ => None,
    }) else {
        return false;
    };
    history
        .iter()
        .flat_map(|m| &m.blocks)
        .any(|b| matches!(b, Block::ToolResult { tool_use_id, content, .. } if tool_use_id == id && content == SAME_CALLS_NOTE))
}

/// Whether a tool result is the reread note, with or without [`reread_note`]'s page line.
fn is_reread(content: &str) -> bool {
    content.starts_with(REREAD_NOTE)
}

/// The reread note for a read whose answer is `content`: when that answer is one page of a longer
/// file, it also says where the next page starts. FDNY's builder read the first 470 of engine.c's
/// 2,366 lines, then asked for the same first page again and again, looking for a function at
/// line 1937, and was only told to use the copy above.
fn reread_note(content: &str) -> String {
    let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
    let page = if v["result"].is_object() { &v["result"] } else { &v };
    match page["next_offset"].as_u64().filter(|_| page["more"].as_bool() != Some(false)) {
        Some(next) => format!(
            "{REREAD_NOTE} That answer is one page and the file goes on: to read past it, ask with offset {next} (and a limit), or the offset of the line you want."
        ),
        None => REREAD_NOTE.to_string(),
    }
}

/// Whether `history` still holds a call of `name` with `input` whose result is `content`.
fn read_still_above(history: &[Msg], name: &str, input: &Value, content: &str) -> bool {
    let ids: Vec<&str> = history
        .iter()
        .flat_map(|m| &m.blocks)
        .filter_map(|b| match b {
            Block::ToolUse { id, name: n, input: i } if n == name && i == input => Some(id.as_str()),
            _ => None,
        })
        .collect();
    !ids.is_empty()
        && history.iter().flat_map(|m| &m.blocks).any(
            |b| matches!(b, Block::ToolResult { tool_use_id, content: c, is_error: false } if ids.contains(&tool_use_id.as_str()) && same_answer(c, content)),
        )
}

/// How long a builder may go without updating its checklist before the next step reminds it: the
/// person watches the checklist, and a local model kept working for hours without touching it.
pub const PLAN_NUDGE_AFTER: Duration = Duration::from_secs(60 * 60);

/// The reminder, added after a step's tool results so the model reads it with them and carries on.
/// Tool calls in a row with nothing written to app/ before a builder is asked to start building.
pub const STUDY_NUDGE_CALLS: u32 = 40;
/// How long one checklist step may stay current before the builder is reminded to keep a record
/// of what it has ruled out (`build_hypothesis_note`), and again after as long: the xv6 builder
/// spent hours on one boot step and went back to a cause it had ruled out.
pub const STEP_NUDGE_AFTER: Duration = Duration::from_secs(45 * 60);

/// The study reminder, naming the folder the builder writes its code in (`app/`, or `rebuild/`
/// for an OS): the System 6 builder, whose code is in rebuild/, was told 286 times that it had
/// written nothing in an app/ it doesn't have, its real edits never counting.
/// Writes to a matching split's files (under `match/`) in a row with no hybrid build between them
/// before the builder is told to build: FDNY's builder edited one function's C 15 times over 23
/// minutes without compiling it once.
pub const MATCH_BUILD_NUDGE_WRITES: u32 = 6;

/// What a builder is told after [`MATCH_BUILD_NUDGE_WRITES`] writes to a split's files unbuilt.
pub(crate) const MATCH_BUILD_NUDGE: &str = "That's several changes to this function's C without building it. Build it now with native_reasm_hybrid, even unfinished: the compiler's errors, the score and the first difference say what to change next better than reading more does.";

pub(crate) fn study_nudge_text(code_dir: &str) -> String {
    format!(
        "That's {STUDY_NUDGE_CALLS} tool calls in a row without writing anything in {code_dir}. Write what you've learned and the questions still open to scratch/FACTS.md, then build the parts you already know (in High accuracy mode, the phase files in {code_dir}accuracy/ first); come back to the open questions when the build needs them."
    )
}

/// The paths a call writes in the project: a file write or edit's `path`, and each of a multi-file
/// edit's (its edits' own `path`, or the call's for all of them).
fn written_paths(name: &str, input: &Value) -> Vec<String> {
    let one = input.get("path").and_then(Value::as_str);
    let paths: Vec<&str> = match name {
        "build_file_write" | "build_file_edit" => one.into_iter().collect(),
        "build_files_edit" => {
            let each = input.get("edits").and_then(Value::as_array).into_iter().flatten().filter_map(|e| e.get("path").and_then(Value::as_str));
            each.chain(one).collect()
        }
        _ => Vec::new(),
    };
    paths.into_iter().map(|p| p.replace('\\', "/")).collect()
}

/// The folder a builder writes its code in, as it names it: `app/`, or `rebuild/` for an OS
/// (whose project has no app/).
pub fn builder_code_dir(project: &std::path::Path) -> Option<String> {
    (!project.join("app").is_dir() && project.join("rebuild").is_dir()).then(|| "rebuild/".to_string())
}

/// Which checklist step a file in app/ belongs to: a High accuracy phase's file to its phase, any
/// other file to the first step about building or writing code. None when no step says.
fn step_of(checklist: &[(String, String)], path: &str) -> Option<usize> {
    let find = |words: &[&str]| {
        checklist.iter().position(|(text, _)| {
            let t = text.to_lowercase();
            words.iter().any(|w| t.contains(w))
        })
    };
    let file = path.rsplit('/').next().unwrap_or(path);
    // `app/accuracy/…`, or `rebuild/accuracy/…` for an OS.
    if path.split_once('/').is_some_and(|(_, rest)| rest.starts_with("accuracy/")) {
        return match file {
            "symbols.md" => find(&["symbol"]),
            "interfaces.json" => find(&["interface"]),
            "routines.json" => find(&["routine"]),
            _ => None,
        };
    }
    find(&["build", "write the", "implement", "code", "port", "translate"])
}

/// The note for a file written for a later step than the current one (the first not completed).
fn plan_moved_text(checklist: &[(String, String)], path: &str) -> Option<String> {
    let current = checklist.iter().position(|(_, status)| status != "completed")?;
    let step = step_of(checklist, path)?;
    if step <= current {
        return None;
    }
    let (now, _) = checklist.get(current)?;
    let (later, _) = checklist.get(step)?;
    Some(format!(
        "You wrote {path}, which belongs to the step \"{later}\", but your checklist still has \"{now}\" as the current step. Update it with build_checklist (mark what's done) so the person sees where the build is."
    ))
}

/// The open (or reopened) entries in a hypothesis record as the tool writes it: `H3 the idea`.
fn open_hypotheses(record: &str) -> Vec<String> {
    record
        .lines()
        .filter_map(|l| l.strip_prefix("- H"))
        .filter_map(|l| {
            let (id, rest) = l.split_once(' ')?;
            let text = rest.strip_prefix("[open] ").or_else(|| rest.strip_prefix("[reopened] "))?;
            Some(format!("H{id} {}", text.chars().take(80).collect::<String>()))
        })
        .collect()
}

fn step_nudge_text(step: &str, minutes: u64) -> String {
    format!(
        "You've been on \"{step}\" for {minutes} minutes. Before the next probe, note each idea you've tested with build_hypothesis_note (ruled out or confirmed, with the evidence) and read the record it returns, so you don't test one again. The record is working notes, not facts: if what you see now contradicts an entry, reopen it rather than trusting it. If every idea in it is ruled out, look again at the evidence for each before a new one."
    )
}

fn plan_nudge_text(minutes: u64) -> String {
    format!(
        "It's been {minutes} minutes since you last updated your checklist. Update it with build_checklist (what's done, what's next), or, if it's still right, say in one line where you are on it. Then resume where you left off."
    )
}

impl Default for LoopConfig {
    /// Deep, so a conversation started without an explicit mode keeps the old, safe behavior.
    fn default() -> Self {
        Self {
            beginner: false,
            prices: BTreeMap::new(),
            transcript: None,
            deep: true,
            context_tokens: 0,
            lean_for_local: false,
            code_dir: None,
            picked_tools: None,
            notes: None,
            plan_nudge: None,
            commit_to: None,
            reasoning: None,
            pictures: None,
            required_tools: None,
            logs: None,
            turn_limit: None,
            small_model: false,
        }
    }
}

/// A log of a model turn that stopped, beside the agent CLIs' failure logs: the backend, what
/// [`logged_error`] keeps of the error and what to do about it. `None` when nothing could be
/// written; the error itself is still shown.
fn write_failure_log(dir: &std::path::Path, backend: &str, e: &ToolError) -> Option<std::path::PathBuf> {
    let report = crate::failure_log::Report {
        what: format!("{backend}: a model turn stopped"),
        command: "the model request: no program ran".into(),
        check: format!("craft-anything-cli ai test {backend:?}"),
        diagnosis: e.remediation.clone(),
        error: Some(logged_error(e)),
        ..Default::default()
    };
    match crate::failure_log::write(dir, &report) {
        Ok(path) => Some(path),
        Err(write) => {
            log::warn!("couldn't write the failure log for {backend}: {}", write.message);
            None
        }
    }
}

/// What a failure log keeps of an API error: Craft Anything's code for it, the HTTP status, the
/// service's error code when it is a known one ([`crate::failure::KNOWN_PROVIDER_ERRORS`], written
/// from that list), and the context window and request size the service gave. The service's
/// message is left out, and so is a code that isn't known: a service, or a proxy in front of it,
/// can repeat the key or words from the request in either. The person saw the message with the
/// error.
fn logged_error(e: &ToolError) -> String {
    let field = |k: &str| e.details.as_ref().and_then(|d| d.get(k));
    let number = |k: &str| field(k).and_then(Value::as_u64);
    let mut s = format!("{:?} (the service's message is left out)", e.code);
    if let Some(status) = number("status") {
        s.push_str(&format!("\nHTTP status: {status}"));
    }
    if let Some(sent) = field("provider_error").and_then(Value::as_str) {
        match crate::failure::KNOWN_PROVIDER_ERRORS.iter().find(|known| **known == sent) {
            Some(known) => s.push_str(&format!("\nThe service's error code: {known}")),
            None => s.push_str("\nThe service's error code: not a known one, so it is left out"),
        }
    }
    if let Some(window) = number("context_window") {
        s.push_str(&format!("\nContext window: {window} tokens"));
    }
    if let Some(tokens) = number("prompt_tokens") {
        s.push_str(&format!("\nThe request: {tokens} tokens"));
    }
    s
}

/// The Core tools a builder on a local model keeps. The Core set is 25-odd tools for studying a
/// target (evidence, unknowns, hypotheses, reports…) that make a building model explore instead
/// of writing; their descriptions alone take about 5,000 tokens, more than Ollama's default
/// context holds (#417). Kept are the Build tools, every other enabled toolset, and the Core tools
/// the builder's brief names: asking the person, the check, the generated assets and the unknowns.
const LOCAL_BUILDER_CORE: &[&str] = &[
    "core_person_ask",
    "rebuild_check",
    "rebuild_words",
    "assets_image_generate",
    "assets_image_edit",
    "core_media_view",
    "assets_model_generate",
    "assets_spent",
    "assets_note",
    "core_unknowns_show",
    "core_unknown_add",
    "core_unknown_edit",
    crate::rebuild::tools::CONVERSATION_TOOL,
];

/// The most characters of a picked tool's description a local model is sent.
const SHORT_DESCRIPTION_CHARS: usize = 160;

/// The most characters of one parameter's description a local model is sent.
const SHORT_FIELD_CHARS: usize = 90;

/// A tool's input schema as a local model is sent it: each field's description cut to its first
/// sentence, and what a model doesn't use (`$schema`, `title`, `examples`) left out. Types,
/// required fields and enums stay as they are. In the lz4 run the schemas were 80% of the 30
/// picked tools' size (14,700 of 18,000 characters).
pub fn lean_schema(schema: &mut Value) {
    fn walk(v: &mut Value, depth: u8) {
        if depth > 12 {
            return;
        }
        match v {
            Value::Object(map) => {
                map.remove("$schema");
                map.remove("title");
                map.remove("examples");
                // The tool checks its parameters strictly when they arrive: these only cost tokens.
                map.remove("additionalProperties");
                map.remove("format");
                if map.get("default").is_some_and(Value::is_null) {
                    map.remove("default");
                }
                // An optional field is optional by not being required: `[T, "null"]` is `T`.
                if let Some(Value::Array(types)) = map.get("type")
                    && types.len() == 2
                    && let Some(one) = types.iter().find(|t| t.as_str() != Some("null")).cloned()
                    && types.iter().any(|t| t.as_str() == Some("null"))
                {
                    map.insert("type".into(), one);
                }
                if let Some(Value::String(d)) = map.get_mut("description") {
                    *d = first_sentence(d, SHORT_FIELD_CHARS);
                }
                for (_, child) in map.iter_mut() {
                    walk(child, depth + 1);
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|c| walk(c, depth + 1)),
            _ => {}
        }
    }
    walk(schema, 0);
}

/// The first sentence of `text` (to its first ". " or line break), at most `max` characters.
fn first_sentence(text: &str, max: usize) -> String {
    let t = text.trim();
    let end = [t.find(". ").map(|i| i + 1), t.find('\n')].into_iter().flatten().min().unwrap_or(t.len());
    let s = t.get(..end).unwrap_or(t).trim();
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", s.get(..i).unwrap_or(s)),
        None => s.to_string(),
    }
}

/// The smallest conversation budget Auto offers every tool at: a 64k window less the quarter kept
/// for the answer. The whole Core and Build list is about 6,000-8,000 tokens of descriptions; below
/// this it would take a large share of what the conversation may hold (#417).
pub const FULL_TOOLS_BUDGET: u64 = 49_152;

/// Whether a builder on a backend gets the lean list: `setting` is the backend's choice, `local`
/// whether it runs on the person's own server, `budget` the conversation's budget (see
/// [`context_budget_from`]). Auto keeps every tool on a paid service, whose windows are large.
pub fn offers_lean(setting: ToolList, local: bool, budget: u64) -> bool {
    match setting {
        ToolList::Lean => true,
        ToolList::Full => false,
        ToolList::Auto => local && budget < FULL_TOOLS_BUDGET,
    }
}

/// Drop the Core tools a lean builder doesn't need (see [`offers_lean`]).
fn lean_for_local(tools: Vec<ToolDef>, host: &dyn ToolHost) -> Vec<ToolDef> {
    tools.into_iter().filter(|t| host.toolset_of(&t.name) != Some(Toolset::Core) || LOCAL_BUILDER_CORE.contains(&t.name.as_str())).collect()
}

/// The state the worker keeps between user messages.
pub struct AgentLoop {
    host: Arc<dyn ToolHost>,
    chain: Vec<ModelSlot>,
    current: usize,
    history: Vec<Msg>,
    system: Option<String>,
    /// Whether `system` was written for the lean tool list (no memory steps).
    system_lean: bool,
    enabled: BTreeSet<Toolset>,
    cfg: LoopConfig,
    events: Sender<AgentEvent>,
    waiters: Waiters,
    stop: Stop,
    cancel: Arc<Mutex<CancelToken>>,
    pub meter: Meter,
    /// A brief to put in place of the first message's at the next turn.
    first: Arc<Mutex<Option<String>>>,
    /// The last turn's real input size (tokens), 0 before the first or after making room.
    last_input: u64,
    /// Estimated history size sent with that turn, before its reply and tool results were added.
    last_history_estimate: u64,
    /// The server's tokens per estimated token, learned from its reported counts (1 until one is):
    /// our estimate (characters / 4) undercounted Qwen's tokens on code and hex by about 60% in the
    /// lz4 run, so growth since the last count was underestimated and a request passed the limit.
    token_scale: f64,
    failure: Arc<Mutex<Option<TurnFailure>>>,
    /// Build commands that failed in a row in this step (see [`MAX_FAILED_BUILDS`]).
    failed_builds: u32,
    /// The most bytes one tool result may show the model this round: [`RESULT_BUDGET`], less
    /// as the conversation nears its budget (see [`result_budget`]).
    result_budget: usize,
    /// A thinking level for the next request only, after a reply spent the whole output limit
    /// thinking (see [`less_thinking`]); the request after it goes back to the usual level.
    think_less_once: Option<Effort>,
    /// The builder was told to write its findings down before the coming compaction
    /// ([`FACTS_BEFORE_COMPACTION`]); cleared when a compaction is done.
    facts_nudged: bool,
    /// Context windows servers said they have, by chain position: a request that didn't fit
    /// tells us the real size (#962), which may be smaller than the budget we assumed.
    server_windows: BTreeMap<usize, u64>,
    /// The most tools servers said a request may carry, by chain position (LiteLLM and OpenAI
    /// refuse more than 128): more are cut to this many by the words of the request.
    tool_limits: BTreeMap<usize, usize>,
    /// When the checklist was last updated, or the reminder last given (see
    /// [`LoopConfig::plan_nudge`]); set at the first step that could need one.
    plan_touched: Option<Instant>,
    /// When the person's (or the run's) current message started this turn, kept across retries
    /// after a rate limit (see [`LoopConfig::turn_limit`]).
    turn_since: Option<Instant>,
    /// Tool calls in a row that wrote nothing to app/ (see [`STUDY_NUDGE_CALLS`]).
    calls_without_app: u32,
    /// Writes to a split's files since the last hybrid build (see [`MATCH_BUILD_NUDGE_WRITES`]).
    match_writes_unbuilt: u32,
    /// The builder's checklist as last sent (step text and status), for [`AgentLoop::work_nudges`].
    checklist: Vec<(String, String)>,
    /// The checklist step a "the plan has moved on" note was last given for.
    plan_moved_told: Option<String>,
    /// The current checklist step and when it became current, with when the "this step is taking
    /// long" note was last given (see [`STEP_NUDGE_AFTER`]).
    step_since: Option<(String, Instant)>,
    step_told: Option<Instant>,
    /// The note that a set `context_tokens` holds the model well under its own window was said.
    said_window_cap: bool,
    /// The picked tools the requests offer ([`LoopConfig::picked_tools`]): a newer pick waits for
    /// the next compaction while the conversation is long ([`AgentLoop::new_pick_waits`]).
    offered_pick: Option<BTreeSet<String>>,
    /// A newer pick is waiting, and the feed was told.
    pick_waiting: bool,
    /// What each backend's server said its window is when asked ahead of time, by chain position:
    /// how many times it was asked and the window it named (see [`AgentLoop::ask_window`]).
    read_windows: BTreeMap<usize, (u8, Option<u64>)>,
}

/// How many times a server is asked for its window: before the backend's first turn, and once
/// after it, since Ollama and LM Studio say it only once the model is loaded.
const WINDOW_ASKS: u8 = 2;

/// The input tokens a conversation may take before room is made. `configured` is the budget the
/// person set (zero: none); `refused` the window a server named when it refused a request (#962);
/// `read` the window it named when asked ahead of time. Each window keeps a quarter free for the
/// answer. A refusal is the truth; a window read ahead may raise a local model's budget, but only
/// lowers a paid service's default, where a bigger window costs more on every request. A budget
/// the person set is kept up to the window, on any backend.
pub(crate) fn context_budget_from(configured: u64, refused: Option<u64>, read: Option<u64>, local: bool) -> u64 {
    let room = |window: u64| window - window / 4;
    let known = refused.map(room).or_else(|| read.map(room));
    match (configured, known) {
        (0, Some(room)) if refused.is_none() && !local => room.min(context::CLOUD_CONTEXT_TOKENS),
        (0, Some(room)) => room,
        (n, Some(room)) => n.min(room),
        (0, None) if local => context::LOCAL_CONTEXT_TOKENS,
        (0, None) => context::CLOUD_CONTEXT_TOKENS,
        (n, None) => n,
    }
}

impl AgentLoop {
    fn emit(&self, e: AgentEvent) {
        let _ = self.events.send(e);
    }

    /// The tools this build requires in every offer.
    fn required_tools(&self) -> Vec<String> {
        self.cfg.required_tools.as_ref().map(|r| r.lock().unwrap_or_else(PoisonError::into_inner).clone()).unwrap_or_default()
    }

    /// Whether this conversation offers the lean tool list now: only a builder does, as its
    /// backend's tool list and the budget known so far say.
    fn lean(&self) -> bool {
        self.cfg.lean_for_local && self.chain.get(self.current).is_some_and(|s| offers_lean(s.tools, s.local, self.context_budget()))
    }

    /// Write the system prompt, or write it again when the tool list it was written for changed:
    /// its memory steps follow the list, and Auto's choice can change once the server says how
    /// large its window is (Ollama and LM Studio say so only after the first turn).
    fn fit_system(&mut self) {
        let lean = self.lean();
        if self.system.is_some() && self.system_lean == lean {
            return;
        }
        if self.system.is_none() {
            self.emit(AgentEvent::Status { text: "Reading the investigation so far…".into() });
        }
        if self.system.is_some() {
            // The last turn was measured with the other prompt and tool list: count afresh.
            self.last_input = 0;
            self.last_history_estimate = 0;
        }
        let inv = self.host.investigation();
        self.system = Some(prompt::system_prompt(self.cfg.beginner, self.host.clean_room(), &inv, !lean));
        self.system_lean = lean;
        if self.cfg.lean_for_local
            && let Some(slot) = self.chain.get(self.current)
        {
            let list = if lean { "lean" } else { "full" };
            self.host.journal("tools", json!({"backend": slot.name, "setting": slot.tools.as_str(), "list": list, "budget": self.context_budget()}));
        }
    }

    fn tool_defs(&self) -> Vec<ToolDef> {
        let tools = self.all_tool_defs();
        match self.tool_limits.get(&self.current) {
            Some(&limit) => crate::tool_pick::trim_to(tools, &self.request_text(), limit, &self.required_tools()),
            None => tools,
        }
    }

    /// The words the tools are chosen by when a server takes only so many: the latest message the
    /// person (not a tool result) sent.
    fn request_text(&self) -> String {
        self.history.iter().rev().filter(|m| m.role == Speaker::User).map(Msg::text).find(|t| !t.trim().is_empty()).unwrap_or_default()
    }

    /// The picked tools the requests offer, once a pick was made ([`LoopConfig::picked_tools`]).
    fn picked(&self) -> Option<BTreeSet<String>> {
        self.offered_pick.clone()
    }

    /// The latest pick ([`LoopConfig::picked_tools`]), which may not be offered yet.
    fn latest_pick(&self) -> Option<BTreeSet<String>> {
        self.cfg.picked_tools.as_ref().and_then(|p| p.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }

    /// Whether a newer pick waits for the next compaction: the tools come before the conversation
    /// in a request, so another list has the server read all of it again. The System 6 builder's
    /// first request of a new step read 206,000 tokens afresh (4 minutes) when its tools were
    /// picked again. A loop that doesn't compact, or a short conversation, takes it at once.
    fn new_pick_waits(&self) -> bool {
        let compacts = self.chain.get(self.current).is_some_and(|s| s.compact.is_some());
        compacts && context::estimate_tokens(&self.history) > self.context_budget() / PICK_WAITS_DIVISOR
    }

    /// Offer the latest pick, unless it waits for the next compaction (`compacted`: one just ran).
    /// True when the tools offered changed.
    fn take_pick(&mut self, compacted: bool) -> bool {
        let latest = self.latest_pick();
        if latest == self.offered_pick {
            return false;
        }
        if !compacted && self.offered_pick.is_some() && latest.is_some() && self.new_pick_waits() {
            if !self.pick_waiting {
                self.pick_waiting = true;
                self.emit(AgentEvent::Status {
                    text: "Keeping the tools this conversation has: a new list would have the server read all of it again, so the new one comes in at the next compaction. Tool search still reaches the others.".into(),
                });
                self.host.journal("tool_pick_waits", json!({"offered": self.offered_pick, "waiting": latest}));
            }
            return false;
        }
        self.offered_pick = latest;
        self.pick_waiting = false;
        true
    }

    fn all_tool_defs(&self) -> Vec<ToolDef> {
        let picked = self.picked();
        if let Some(picked) = picked {
            // The pick names every tool offered: adding toolsets would only go over the limit. Two
            // more reach the tools it left out (the pick leaves room for them).
            let every: BTreeSet<Toolset> = self.host.toolsets().into_iter().collect();
            let all = self.host.tools(&every);
            let total = all.len();
            let mut tools: Vec<ToolDef> = all.into_iter().filter(|t| picked.contains(&t.name)).collect();
            let more = total.saturating_sub(tools.len());
            // A local model's context is small: each picked tool says only its first sentence.
            if self.cfg.lean_for_local && self.chain.get(self.current).is_some_and(|s| s.local) {
                for t in &mut tools {
                    t.description = first_sentence(&t.description, SHORT_DESCRIPTION_CHARS);
                    lean_schema(&mut t.schema);
                }
            }
            tools.push(ToolDef {
                name: tool_selection::SEARCH_TOOL.into(),
                description: tool_selection::search_description_with(more),
                schema: tool_selection::search_schema(),
            });
            tools.push(ToolDef {
                name: tool_selection::CALL_TOOL.into(),
                description: tool_selection::call_description(),
                schema: tool_selection::call_schema(),
            });
            return crate::anthropic::sorted(tools);
        }
        let mut tools = self.host.tools(&self.enabled);
        if self.lean() {
            tools = lean_for_local(tools, self.host.as_ref());
            for t in &mut tools {
                lean_schema(&mut t.schema);
            }
        }
        tools.push(ToolDef {
            name: "list_toolsets".into(),
            description: "List the groups of tools (toolsets), which are enabled, and what each covers.".into(),
            schema: json!({"type": "object", "properties": {}}),
        });
        tools.push(ToolDef {
            name: "enable_toolset".into(),
            description: "Enable a toolset so its tools become available from the next step on. Use list_toolsets to see the ids.".into(),
            schema: json!({"type": "object", "properties": {"toolset": {"type": "string", "enum": self.host.toolsets().iter().map(|t| t.id()).collect::<Vec<_>>()}}, "required": ["toolset"]}),
        });
        crate::anthropic::sorted(tools)
    }

    /// Handle one user message to completion.
    pub fn handle(&mut self, text: &str) {
        self.handle_turn(Some(text));
    }

    /// A retry has no new user message: keep completed tool calls and their results, then
    /// continue the failed model request using the same history.
    fn handle_turn(&mut self, text: Option<&str>) {
        self.stop.reset();
        let cancel = CancelToken::default();
        *self.cancel.lock().unwrap_or_else(PoisonError::into_inner) = cancel.clone();
        if let Some(text) = text {
            self.host.journal("user_message", json!({"text": crate::journal_text(text)}));
        }
        if let Some(brief) = self.first.lock().unwrap_or_else(PoisonError::into_inner).take() {
            replace_first_text(&mut self.history, brief);
        }
        if let Some(text) = text {
            context::push_user_text(&mut self.history, text);
        }
        // A retry (no new message) carries on the same turn's clock.
        if text.is_some() || self.turn_since.is_none() {
            self.turn_since = Some(Instant::now());
        }
        let max_turns = self.chain.get(self.current).map(|s| s.max_turns).unwrap_or(DEFAULT_MAX_TURNS).max(1);
        let mut msg_usage = Usage::default();
        let mut msg_cost: Option<f64> = Some(0.0);
        let mut turns = 0u32;
        // Replies in a row cut off at the output limit (see [`MAX_CUT_OFFS`]).
        let mut cut_offs = 0u32;
        // Replies in a row that announced a step and made no call (see [`MAX_ANNOUNCED`]).
        let mut announced = 0u32;
        // Empty replies in a row (see [`MAX_EMPTY`]).
        let mut empty = 0u32;
        self.failed_builds = 0;
        loop {
            if self.stop.stops_before_request() {
                self.emit(AgentEvent::Status { text: "Stopped.".into() });
                break;
            }
            if turns > 0
                && let (Some(limit), Some(since)) = (self.cfg.turn_limit, self.turn_since)
                && since.elapsed() >= limit
            {
                self.emit(AgentEvent::Status {
                    text: format!("This turn has run {} min, so it ends here and the checks score what it has done.", since.elapsed().as_secs() / 60),
                });
                break;
            }
            if turns >= max_turns {
                self.emit(AgentEvent::Error {
                    message: format!("Stopped after {max_turns} steps without a final answer."),
                    remediation: Some("Ask it to continue, or narrow the question.".into()),
                    log: None,
                });
                break;
            }
            turns += 1;
            // Ask the server for its window before choosing the tools, so Auto chooses from it.
            self.ask_window();
            let Some(result) = self.one_turn(&mut msg_usage, &mut msg_cost) else { break };
            self.last_input = result.usage.input_tokens + result.usage.cache_read_tokens + result.usage.cache_write_tokens;
            self.last_history_estimate = context::estimate_tokens(&self.history).max(1);
            // How the server counts against our estimate of the same request.
            if self.last_input > 0 {
                let (system, tools) = self.offer();
                let estimated = self.last_history_estimate.saturating_add(context::estimate_overhead(&system, &tools)).max(1);
                self.token_scale = scale_from(self.last_input, estimated);
            }
            let (slot_name, local, model_id) = match self.chain.get(self.current) {
                Some(s) => (s.name.clone(), s.local, result.model.clone()),
                None => break,
            };
            let cost = price::cost(&model_id, &result.usage, &self.cfg.prices, local);
            self.meter.add(result.usage, cost);
            msg_usage.add(result.usage);
            msg_cost = match (msg_cost, cost) {
                (Some(a), Some(b)) => Some(a + b),
                _ => None,
            };
            self.emit(AgentEvent::Progress {
                input_tokens: msg_usage.input_tokens.saturating_add(msg_usage.cache_read_tokens).saturating_add(msg_usage.cache_write_tokens),
                output_tokens: msg_usage.output_tokens,
                context_tokens: self.last_input,
            });
            self.host.journal(
                "model_turn",
                json!({
                    "backend": slot_name, "model": model_id, "input_tokens": result.usage.input_tokens,
                    "output_tokens": result.usage.output_tokens, "cache_read_tokens": result.usage.cache_read_tokens,
                    "cache_write_tokens": result.usage.cache_write_tokens, "cost_usd": cost, "stop_reason": result.stop.as_str(),
                    "effort": self.effort().as_str(),
                }),
            );
            let uses = result.message.tool_uses();
            if result.stop != StopReason::MaxTokens {
                cut_offs = 0;
            }
            if !uses.is_empty() {
                announced = 0;
                empty = 0;
            }
            match result.stop {
                StopReason::Refusal => {
                    self.emit(AgentEvent::Error {
                        message: "The model declined to answer this request.".into(),
                        remediation: Some("Rephrase the question, say why you're examining the software, or try another backend.".into()),
                        log: None,
                    });
                    self.host.journal("error", json!({"kind": "refusal", "backend": slot_name}));
                    // Drop the refused turn so the conversation stays usable.
                    break;
                }
                StopReason::PauseTurn => {
                    self.history.push(result.message);
                    self.record_unrun_tools(&uses);
                    if let Some(follow_up) = result.follow_up {
                        self.history.push(Msg::user_text(follow_up));
                    }
                    continue;
                }
                StopReason::ToolUse if !uses.is_empty() => {
                    self.history.push(result.message);
                    let mut results = self.run_tools(&uses);
                    // Notes the person added meanwhile go in after the results: their next step
                    // reads them (the run sees the claim and shows each note as read).
                    if let Some(dir) = self.cfg.notes.as_deref() {
                        let texts = crate::rebuild::notes::claim(dir);
                        if let Some(text) = crate::rebuild::notes::context(&texts) {
                            self.host.journal("notes_read", json!({"count": texts.len()}));
                            results.push(Block::Text { text });
                        }
                    }
                    if let Some(text) = self.plan_reminder(&uses, Instant::now()) {
                        self.host.journal("plan_nudge", json!({}));
                        results.push(reminder(text));
                    }
                    for text in self.work_nudges(&uses) {
                        self.host.journal("work_nudge", json!({"text": text}));
                        results.push(reminder(text));
                    }
                    if let Some(text) = self.step_reminder(Instant::now()) {
                        self.host.journal("step_nudge", json!({}));
                        results.push(reminder(text));
                    }
                    self.history.push(Msg { role: Speaker::User, blocks: results });
                    context::keep_recent_pictures(&mut self.history);
                    self.save_transcript();
                    if self.cfg.small_model && rereads_refused(&self.history) >= REREADS_REFUSED_END_TURN {
                        self.emit(AgentEvent::Status {
                            text: format!("Ending the builder's turn: {REREADS_REFUSED_END_TURN} reads in a row were refused as rereads of unchanged files, with nothing written."),
                        });
                        self.host.journal("rereads_end_turn", json!({"refused": REREADS_REFUSED_END_TURN}));
                        break;
                    }
                    if self.failed_builds >= MAX_FAILED_BUILDS {
                        self.emit(AgentEvent::Error {
                            message: format!("The build command failed {} times in a row, so this step stopped before spending more.", self.failed_builds),
                            remediation: Some(
                                "Ask for a fix (say what to change), or try a stronger model. Try again carries on from the project as it is.".into(),
                            ),
                            log: None,
                        });
                        break;
                    }
                }
                StopReason::MaxTokens if !uses.is_empty() => {
                    // Tool input may be cut off: don't run anything, tell the model.
                    self.history.push(result.message);
                    let blocks = uses
                        .iter()
                        .map(|(id, _, _)| Block::ToolResult {
                            tool_use_id: id.clone(),
                            content: "Not run: the reply hit the output limit, so this call may be incomplete. Retry it with smaller input.".into(),
                            is_error: true,
                        })
                        .collect();
                    self.history.push(Msg { role: Speaker::User, blocks });
                }
                // A reply that spent the whole output limit thinking has nothing to carry on from:
                // Qwen4 on a 68020 jump table thought for 32,000 tokens and wrote no word, and
                // asking the same again does the same. It's asked once more with less thinking
                // (that request only), the reply itself left out like an empty one.
                StopReason::MaxTokens if cut_offs < MAX_CUT_OFFS && result.message.text().trim().is_empty() => {
                    cut_offs += 1;
                    let usual = self.cfg.reasoning.or_else(|| self.chain.get(self.current).and_then(|s| s.effort));
                    // A server whose cache needs the level unchanged is only told to think less.
                    let keeps_level = self.chain.get(self.current).is_some_and(|s| s.model.keeps_thinking_level());
                    self.think_less_once = if keeps_level { None } else { less_thinking(usual) };
                    let level = self.think_less_once.map(Effort::as_str);
                    let text = if keeps_level {
                        "It spent the whole answer thinking and wrote nothing; asking again, told to think less (at the same thinking level, so the server can reuse what it has read)…"
                    } else {
                        "It spent the whole answer thinking and wrote nothing; asking again with less thinking…"
                    };
                    self.emit(AgentEvent::Status { text: text.into() });
                    self.host.journal("thought_to_the_limit", json!({"in_a_row": cut_offs, "retry_effort": level}));
                    match self.history.last_mut() {
                        Some(last) if last.role == Speaker::User => last.blocks.push(Block::Text { text: THOUGHT_NOTE.to_string() }),
                        _ => self.history.push(Msg::user_text(THOUGHT_NOTE.to_string())),
                    }
                    self.save_transcript();
                }
                // A reply cut off mid-thought isn't the end of the step: ending there made a
                // builder's turn look finished, and the System 6 run went to a check round with its
                // work half done. It's asked to carry on, a few times in a row at most.
                StopReason::MaxTokens if cut_offs < MAX_CUT_OFFS => {
                    cut_offs += 1;
                    self.history.push(result.message);
                    self.emit(AgentEvent::Status { text: "The answer hit the length limit; asking it to carry on…".into() });
                    self.host.journal("cut_off", json!({"in_a_row": cut_offs}));
                    self.history.push(Msg::user_text(CUT_OFF_NOTE.to_string()));
                    self.save_transcript();
                }
                StopReason::MaxTokens => {
                    self.history.push(result.message);
                    self.emit(AgentEvent::Status { text: "The answer hit the length limit and was cut off.".into() });
                    break;
                }
                // A reply that says what it'll do next and stops ("Fixing it and re-running:") isn't
                // done: taking it as done sent the System 6 builder to a check round in the middle of
                // a probe. It's asked to make the call, a few times in a row at most.
                StopReason::EndTurn if uses.is_empty() && announced < MAX_ANNOUNCED && announces_a_step(&result.message.text()) => {
                    announced += 1;
                    self.history.push(result.message);
                    self.emit(AgentEvent::Status { text: "It said what it would do next but didn't do it; asking it to carry on…".into() });
                    self.host.journal("announced_without_call", json!({"in_a_row": announced}));
                    self.history.push(Msg::user_text(ANNOUNCED_NOTE.to_string()));
                    self.save_transcript();
                }
                // An empty reply (the System 6 builder's, right after writing a script it meant to
                // run) isn't the step done either: taking it so sent the build to a check round in
                // the middle of measuring its image. The reply itself is left out (some APIs refuse
                // an empty message); the note joins the last message from the person's side.
                StopReason::EndTurn if uses.is_empty() && empty < MAX_EMPTY && result.message.text().trim().is_empty() => {
                    empty += 1;
                    self.emit(AgentEvent::Status { text: "Its reply was empty; asking it to carry on…".into() });
                    self.host.journal("empty_reply", json!({"in_a_row": empty}));
                    match self.history.last_mut() {
                        Some(last) if last.role == Speaker::User => last.blocks.push(Block::Text { text: EMPTY_NOTE.to_string() }),
                        _ => self.history.push(Msg::user_text(EMPTY_NOTE.to_string())),
                    }
                    self.save_transcript();
                }
                _ => {
                    self.history.push(result.message);
                    self.record_unrun_tools(&uses);
                    break;
                }
            }
        }
        self.save_transcript();
        let backend = self.chain.get(self.current).map(|s| s.name.clone()).unwrap_or_default();
        self.emit(AgentEvent::TurnDone {
            backend,
            input_tokens: msg_usage.input_tokens.saturating_add(msg_usage.cache_read_tokens).saturating_add(msg_usage.cache_write_tokens),
            output_tokens: msg_usage.output_tokens,
            tokens_unknown: false,
            cost_usd: msg_cost,
            cost_is_estimate: false,
        });
    }

    /// The checklist reminder for this step, if one is due: this step's calls didn't update the
    /// checklist (directly or through `call_tool`), and it's been [`LoopConfig::plan_nudge`] since
    /// it was last updated or reminded about. Starts counting at the first step it sees.
    fn plan_reminder(&mut self, uses: &[(String, String, Value)], now: Instant) -> Option<String> {
        let after = self.cfg.plan_nudge?;
        let checklist = |name: &str| crate::compact::CHECKLIST_TOOLS.contains(&name);
        let updated = uses
            .iter()
            .any(|(_, name, input)| checklist(name) || (name == tool_selection::CALL_TOOL && input.get("tool").and_then(Value::as_str).is_some_and(checklist)));
        let since = *self.plan_touched.get_or_insert(now);
        if updated {
            self.plan_touched = Some(now);
            return None;
        }
        let waited = now.checked_duration_since(since)?;
        if waited < after {
            return None;
        }
        self.plan_touched = Some(now);
        Some(plan_nudge_text(waited.as_secs() / 60))
    }

    /// The note for a finished checklist step when the hypothesis record still has open entries:
    /// close those the step settled (the xv6 builder left the cause it had fixed open for hours).
    /// `None` without a record or open entries.
    fn open_hypotheses_note(&self, step: &str) -> Option<String> {
        let input = json!({"path": crate::compact::HYPOTHESES_FILE});
        let out = self.host.call("build_file_read", input, false, CancelToken::default()).ok()?;
        let v = out.to_json();
        let text = v.get("result").and_then(|r| r.get("text")).or_else(|| v.get("text")).and_then(Value::as_str)?.to_string();
        let open = open_hypotheses(&text);
        (!open.is_empty()).then(|| {
            format!(
                "You finished \"{step}\", and the hypothesis record still has {} open: {}. Close each this step settled with build_hypothesis_note (confirm or rule out, with what showed it), and leave open only what still is.",
                if open.len() == 1 { "one entry".to_string() } else { format!("{} entries", open.len()) },
                open.iter().take(6).cloned().collect::<Vec<_>>().join("; ")
            )
        })
    }

    /// The "this step is taking long" note, if one is due: the checklist's current step has been
    /// current for [`STEP_NUDGE_AFTER`] since it became current or the note was last given. Only for
    /// a builder ([`LoopConfig::plan_nudge`]); a new current step starts the count again.
    fn step_reminder(&mut self, now: Instant) -> Option<String> {
        self.cfg.plan_nudge?;
        let current = self.checklist.iter().find(|(_, status)| status == "in_progress").map(|(step, _)| step.clone())?;
        match &self.step_since {
            Some((step, _)) if *step == current => {}
            _ => {
                self.step_since = Some((current, now));
                self.step_told = None;
                return None;
            }
        }
        let (step, since) = self.step_since.clone()?;
        let from = self.step_told.unwrap_or(since);
        if now.checked_duration_since(from)? < STEP_NUDGE_AFTER {
            return None;
        }
        self.step_told = Some(now);
        Some(step_nudge_text(&step, now.checked_duration_since(since)?.as_secs() / 60))
    }

    /// What this step's calls call for, for a builder (one with [`LoopConfig::plan_nudge`]): a note
    /// after [`STUDY_NUDGE_CALLS`] calls in a row that wrote nothing to app/ (the lz4 run spent three
    /// hours and 106 calls before its first line of Rust), and a note when a file for a later
    /// checklist step is written while an earlier step is still current (its checklist said step 1
    /// for an hour while it wrote step 3's files).
    fn work_nudges(&mut self, uses: &[(String, String, Value)]) -> Vec<String> {
        if self.cfg.plan_nudge.is_none() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (_, name, input) in uses {
            // A call through call_tool counts as the tool it calls.
            let (name, input) = match (name.as_str(), input.get("tool").and_then(Value::as_str)) {
                (tool_selection::CALL_TOOL, Some(inner)) => (inner, input.get("arguments").unwrap_or(&Value::Null)),
                _ => (name.as_str(), input),
            };
            if crate::compact::CHECKLIST_TOOLS.contains(&name)
                && let Some(todos) = input.get("todos").and_then(Value::as_array)
            {
                let updated: Vec<(String, String)> = todos
                    .iter()
                    .map(|t| {
                        (t.get("content").and_then(Value::as_str).unwrap_or("").to_string(), t.get("status").and_then(Value::as_str).unwrap_or("").to_string())
                    })
                    .collect();
                // A step just finished while ideas it may have settled are still open in the
                // hypothesis record (the xv6 builder left the cause it fixed open for hours).
                let finished: Vec<String> = updated
                    .iter()
                    .filter(|(step, status)| status == "completed" && !self.checklist.iter().any(|(s, st)| s == step && st == "completed"))
                    .map(|(step, _)| step.clone())
                    .collect();
                // The first list this loop sees (a new run, or one picked up after a restart)
                // finished nothing in it.
                let seen_before = !self.checklist.is_empty();
                self.checklist = updated;
                if let Some(step) = finished.first()
                    && let Some(text) = self.open_hypotheses_note(step)
                {
                    out.push(text);
                }
                if let (Some(step), Some(repo), true) = (finished.first(), self.cfg.commit_to.as_deref(), seen_before) {
                    out.push(commit_note(step, repo));
                }
            }
            let code_dir = self.cfg.code_dir.as_deref().unwrap_or("app/");
            if name == "native_reasm_hybrid" {
                self.match_writes_unbuilt = 0;
            } else if self.cfg.small_model && written_paths(name, input).iter().any(|p| p.starts_with(&format!("{code_dir}match/"))) {
                self.match_writes_unbuilt = self.match_writes_unbuilt.saturating_add(1);
                if self.match_writes_unbuilt >= MATCH_BUILD_NUDGE_WRITES {
                    self.match_writes_unbuilt = 0;
                    out.push(MATCH_BUILD_NUDGE.to_string());
                }
            }
            let written = written_paths(name, input).into_iter().find(|p| p.starts_with(code_dir));
            let Some(path) = written else {
                self.calls_without_app = self.calls_without_app.saturating_add(1);
                if self.calls_without_app >= STUDY_NUDGE_CALLS {
                    self.calls_without_app = 0;
                    out.push(study_nudge_text(code_dir));
                }
                continue;
            };
            self.calls_without_app = 0;
            if let Some(text) = plan_moved_text(&self.checklist, &path)
                && self.plan_moved_told.as_deref() != Some(text.as_str())
            {
                self.plan_moved_told = Some(text.clone());
                out.push(text);
            }
        }
        out
    }

    /// Pair retained calls left unexecuted by a stop reason before reusing the history.
    fn record_unrun_tools(&mut self, uses: &[(String, String, Value)]) {
        if uses.is_empty() {
            return;
        }
        let blocks = uses
            .iter()
            .map(|(id, _, _)| Block::ToolResult {
                tool_use_id: id.clone(),
                content: "Not run: the reply stopped without requesting tool execution.".into(),
                is_error: true,
            })
            .collect();
        self.history.push(Msg { role: Speaker::User, blocks });
    }

    /// Keep `replaced` (messages about to leave the conversation) in the transcript's archive,
    /// word for word. Returns whether they're kept, so the builder is told it can look them up.
    fn archive(&self, replaced: &[Msg]) -> bool {
        let Some(p) = &self.cfg.transcript else { return false };
        match context::archive(p, replaced, self.cfg.deep) {
            Ok(()) => true,
            Err(e) => {
                log::warn!("couldn't keep the replaced messages: {}", e.message);
                self.host.journal("error", json!({"kind": "archive", "message": e.message}));
                false
            }
        }
    }

    /// Keep the conversation in its transcript file, when it has one.
    /// Says where this request first differs from the last one sent (kept beside the transcript,
    /// so a restart compares too), when that's before the last one's end: a server that keeps
    /// what it read (llama.cpp's prompt cache) reads everything after it again. FDNY's Qwen4
    /// builder waited 50 minutes at a time while 200,000 tokens were read afresh, and nothing said why.
    fn note_opening(&mut self, system: &str, tools: &[ToolDef], reasoning: Option<Effort>) {
        let Some(path) = self.cfg.transcript.as_ref().map(|p| p.with_file_name(OPENING_FILE)) else { return };
        let now = Opening::of(system, tools, reasoning, &self.history);
        let before: Option<Opening> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(why) = before.as_ref().and_then(|b| b.reread(&now)) {
            self.emit(AgentEvent::Status { text: format!("The model reads this request afresh from {why}.") });
            self.host.journal("prompt_reread", json!({"from": why}));
        }
        if let Ok(bytes) = serde_json::to_vec(&now)
            && let Err(e) = craft_anything_engine::project::write_atomic(&path, &bytes)
        {
            log::warn!("couldn't keep the request's opening in {}: {}", path.display(), e.message);
        }
    }

    /// The input a bare `call_tool` call of `name` is run with: only the fields the tool requires,
    /// each from the builder's own last call of it that had input, and what to tell it. FDNY's Qwen
    /// builder called native_match_next and native_reasm_hybrid through call_tool with no input
    /// over twenty times, shown the schema and its own last call each time. `None` when the tool
    /// requires nothing, or that call lacked one of the fields.
    fn fill_bare(&self, name: &str) -> Option<(Value, String)> {
        let every: BTreeSet<Toolset> = self.host.toolsets().into_iter().collect();
        let schema = self.host.tools(&every).into_iter().find(|t| t.name == name)?.schema;
        let required: Vec<String> = schema.get("required")?.as_array()?.iter().filter_map(Value::as_str).map(str::to_string).collect();
        if required.is_empty() {
            return None;
        }
        let last = last_input_of(&self.history, name)?;
        let mut given = serde_json::Map::new();
        for field in &required {
            given.insert(field.clone(), last.get(field)?.clone());
        }
        let given = Value::Object(given);
        let note = format!(
            "This call of {name} came with no input, so it ran with what it requires from your last call of it: {given}. Next time give its input in `arguments`."
        );
        Some((given, note))
    }

    /// For a `call_tool` call naming search_tools or call_tool itself: the call of the tool its last
    /// search was for, with the input it last gave that tool. FDNY's Qwen builder searched for
    /// native_reasm_hybrid, then sent `call_tool {"tool": "search_tools"}` fourteen times, told only
    /// to call search_tools directly.
    fn searched_call_note(&self, input: &Value) -> Option<String> {
        let named = input.get("tool").and_then(Value::as_str).map(str::trim)?;
        if named != tool_selection::SEARCH_TOOL && named != tool_selection::CALL_TOOL {
            return None;
        }
        let query = self.history.iter().rev().flat_map(|m| m.blocks.iter().rev()).find_map(|b| match b {
            Block::ToolUse { name, input, .. } if name == tool_selection::SEARCH_TOOL => input.get("query").and_then(Value::as_str).map(str::to_string),
            _ => None,
        })?;
        let tool = query.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).find(|w| self.host.toolset_of(w).is_some())?;
        let every: BTreeSet<Toolset> = self.host.toolsets().into_iter().collect();
        let required: Vec<String> = self
            .host
            .tools(&every)
            .into_iter()
            .find(|t| t.name == tool)
            .and_then(|t| t.schema.get("required").and_then(Value::as_array).map(|r| r.iter().filter_map(Value::as_str).map(str::to_string).collect()))
            .unwrap_or_default();
        // Its own last input, or the fields it requires to fill in: never an empty input for a
        // tool that requires some (FDNY's builder ran native_match_next with the `{}` it was shown).
        let (arguments, whose) = match last_input_of(&self.history, tool) {
            Some(a) => (a.to_string(), "the input you last gave it; change it as needed"),
            None if required.is_empty() => ("{}".to_string(), "it requires no input"),
            None => (format!("{{{}}}", required.iter().map(|f| format!("\"{f}\": …")).collect::<Vec<_>>().join(", ")), "fill in each field it requires"),
        };
        Some(format!(
            "Your last search was for {tool}. If it's in your own tool list, call {tool} directly with {arguments} as its input; otherwise give this call {{\"tool\": \"{tool}\", \"arguments\": {arguments}}} ({whose})."
        ))
    }

    /// `content` with [`call_shape_note`] for `name` after it.
    fn with_call_shape(&self, name: &str, content: String, bare: bool) -> String {
        let every: BTreeSet<Toolset> = self.host.toolsets().into_iter().collect();
        let schema = self.host.tools(&every).into_iter().find(|t| t.name == name).map(|t| t.schema);
        let mut note = call_shape_note(name, schema.as_ref());
        if bare {
            let last = last_input_of(&self.history, name)
                .map(|a| format!(" Your last call of {name} with its input, in this conversation, was {}.", json!({"tool": name, "arguments": a})))
                .unwrap_or_default();
            note = format!("You sent no `arguments`, so {name} got no input at all.{last} {note}");
        }
        format!("{content}\n{note}")
    }

    fn save_transcript(&self) {
        if let Some(p) = &self.cfg.transcript
            && let Err(e) =
                context::save_with(p, &self.history, self.cfg.deep, self.system.clone().map(|text| context::KeptSystem { text, lean: self.system_lean }))
        {
            log::warn!("couldn't keep the conversation in {}: {}", p.display(), e.message);
        }
    }

    /// Input tokens the conversation may take before room is made.
    fn context_budget(&self) -> u64 {
        let slot = self.chain.get(self.current);
        let configured = if self.cfg.context_tokens == 0 { slot.map(|s| s.context_tokens).unwrap_or(0) } else { self.cfg.context_tokens };
        let refused = self.server_windows.get(&self.current).copied();
        let read = self.read_windows.get(&self.current).and_then(|(_, window)| *window);
        context_budget_from(configured, refused, read, slot.is_some_and(|s| s.local))
    }

    /// Ask the current backend's server how large its context window is, so the budget fits the
    /// model instead of a guess: up to [`WINDOW_ASKS`] times, until it names one.
    fn ask_window(&mut self) {
        let (asked, window) = self.read_windows.get(&self.current).copied().unwrap_or((0, None));
        if window.is_some() || asked >= WINDOW_ASKS {
            return;
        }
        let Some(slot) = self.chain.get(self.current) else { return };
        let read = slot.model.context_window();
        if let Some(w) = read {
            self.host.journal("context", json!({"action": "window", "backend": slot.name, "window": w.tokens, "source": w.source}));
        }
        self.read_windows.insert(self.current, (asked.saturating_add(1), read.map(|w| w.tokens)));
    }

    /// Make room when the conversation has outgrown its budget: trim old tool results first; when
    /// that isn't enough, replace the oldest part with a summary the model writes. Return the
    /// successful summary call's usage so the message and build account for it too. With
    /// `auto_compact`, the oldest part is compacted instead ([`crate::compact`]); when that can't
    /// reach its target, the error ends the turn rather than a request the server would refuse.
    /// The model's own window, asked from its service (the Models API for Claude) only once the
    /// conversation outgrows the guess, so a short chat sends nothing extra; it counts as reported,
    /// so a 1M-token model isn't held to the cloud default. True when one was learned.
    fn learn_window(&mut self) -> bool {
        if self.server_windows.contains_key(&self.current) {
            return false;
        }
        match self.chain.get(self.current).and_then(|s| s.model.context_window()) {
            Some(window) => {
                self.server_windows.insert(self.current, window.tokens);
                true
            }
            None => false,
        }
    }

    fn fit_context(&mut self, system: &str, tools: &[ToolDef]) -> Result<Option<(Usage, Option<f64>)>, ToolError> {
        let mut budget = self.context_budget();
        let estimate = context::estimate_tokens(&self.history).max(1);
        // Without a reported count (a local server often sends none), the system prompt and tool
        // schemas are added from their text; with one, it already includes them.
        let unreported = (self.last_input == 0).then(|| context::estimate_overhead(system, tools));
        // Reported input includes prompt/tool overhead. Add the history accumulated since it
        // was measured; comparing only with the current estimate can miss that growth.
        // Growth since the last count is in our estimate's units: scaled to the server's.
        let token_scale = self.token_scale;
        let scaled = |n: u64| (n as f64 * token_scale) as u64;
        let size = match unreported {
            None => self.last_input.saturating_add(scaled(estimate.saturating_sub(self.last_history_estimate))),
            Some(overhead) => scaled(estimate.saturating_add(overhead)),
        };
        if size > budget && self.learn_window() {
            budget = self.context_budget();
        }
        let compacts = self.chain.get(self.current).is_some_and(|slot| slot.compact.is_some());
        // A loop that compacts starts a little before the limit, with room for the notes to be asked
        // for after the conversation as it was sent (`compact::in_place_room`); at most a sixteenth of
        // the limit, which leaves the reminder below (at 85%) before it.
        let room = if compacts { scaled(crate::compact::in_place_room(budget)).min(budget / 16) } else { 0 };
        if size <= budget.saturating_sub(room) {
            // Nearly full: a builder that compacts is asked once to write its findings down first.
            // After the System 6 builder's compactions it redid work it had done but not written.
            if compacts
                && self.cfg.plan_nudge.is_some()
                && !self.facts_nudged
                && size.saturating_mul(100) >= budget.saturating_mul(FACTS_NUDGE_PERCENT)
                && self.history.last().is_some_and(|m| m.role == Speaker::User)
            {
                let facts = self.facts_chars();
                let text = facts_reminder(facts, budget);
                if let Some(last) = self.history.last_mut() {
                    self.facts_nudged = true;
                    last.blocks.push(reminder(text));
                    self.host.journal("facts_nudge", json!({"size": size, "budget": budget, "facts_chars": facts}));
                }
            }
            return Ok(None);
        }
        if let Some(cfg) = self.chain.get(self.current).and_then(|slot| slot.compact) {
            // The system prompt and the tools can't be compacted: when they are what's over, a
            // conversation already within a third has nothing to give, and compacting it on
            // every step would only lose it.
            if estimate <= budget / crate::compact::TARGET_DIVISOR {
                return Ok(None);
            }
            let overhead = scaled(context::estimate_overhead(system, tools));
            return self.compact(cfg, budget, size, overhead, system, tools);
        }
        // Use the same approximate scale to judge the trimmed history before the next turn.
        let scale = size as f64 / estimate as f64;
        let trimmed = context::trim_old(&mut self.history);
        let after = match unreported {
            None => (context::estimate_tokens(&self.history) as f64 * scale) as u64,
            Some(overhead) => context::estimate_tokens(&self.history).saturating_add(overhead),
        };
        self.last_input = 0;
        self.last_history_estimate = 0;
        self.host.journal("context", json!({"action": "trim", "blocks": trimmed, "tokens_before": size, "tokens_after": after, "budget": budget}));
        // floor(3 * budget / 4), without overflowing for a large configured budget.
        if trimmed > 0 && after <= budget - budget.div_ceil(4) {
            return Ok(None);
        }
        let Some(cut) = context::cut_point(&self.history) else { return Ok(None) };
        self.emit(AgentEvent::Status { text: "Making room: summarising the earlier work…".into() });
        let messages = context::with_summary_request(&self.history[..cut]);
        let req = TurnRequest { system, messages: &messages, tools: &[], effort: Effort::Low, max_tokens: crate::anthropic::MAX_TOKENS, reasoning: None };
        let (stop, events) = (self.stop.clone(), self.events.clone());
        let say = &mut |d| {
            if let Delta::Status(text) = d {
                let _ = events.send(AgentEvent::Status { text });
            }
        };
        let summary = self.chain.get_mut(self.current).map(|slot| slot.model.turn(&req, say, &stop));
        let mut accounted = None;
        let text = match summary {
            Some(Ok(r)) => {
                let local = self.chain.get(self.current).is_some_and(|s| s.local);
                let backend = self.chain.get(self.current).map(|s| s.name.as_str()).unwrap_or_default();
                let cost = price::cost(&r.model, &r.usage, &self.cfg.prices, local);
                self.meter.add(r.usage, cost);
                accounted = Some((r.usage, cost));
                self.host.journal(
                    "model_turn",
                    json!({
                        "backend": backend, "model": r.model, "input_tokens": r.usage.input_tokens,
                        "output_tokens": r.usage.output_tokens, "cache_read_tokens": r.usage.cache_read_tokens,
                        "cache_write_tokens": r.usage.cache_write_tokens, "cost_usd": cost, "stop_reason": r.stop.as_str(),
                        "effort": Effort::Low.as_str(), "purpose": "context_summary",
                    }),
                );
                r.message.text()
            }
            Some(Err(e)) => {
                self.host.journal("error", json!({"kind": "summary", "message": e.message}));
                String::new()
            }
            None => String::new(),
        };
        let text = if text.trim().is_empty() {
            "A summary of the earlier work couldn't be made. Look at the project's files (build_files_list) to see what's done.".to_string()
        } else {
            text
        };
        let text = if self.archive(&self.history[..cut]) { format!("{}\n\n{}", text.trim(), context::RECALL_HINT) } else { text };
        let before = self.history.len();
        self.history = context::summarised(&self.history, cut, &text);
        self.host.journal("context", json!({"action": "summary", "messages_before": before, "messages_after": self.history.len()}));
        self.save_transcript();
        Ok(accounted)
    }

    /// Compact the conversation to a third of `budget` with requests to this backend, none of
    /// which carry tools or the conversation besides the part being read. Returns their usage.
    /// The builder's facts file ([`crate::compact::FACTS_FILE`]) as the notes carry it, read with
    /// its own tool; `None` outside a build or before it wrote one. Cut to
    /// [`crate::compact::MAX_FACTS_CHARS`], saying so.
    fn hypotheses_text(&self, limit: u64) -> Option<String> {
        let input = json!({"path": crate::compact::HYPOTHESES_FILE});
        let out = self.host.call("build_file_read", input, false, CancelToken::default()).ok()?;
        let v = out.to_json();
        let text = v.get("result").and_then(|r| r.get("text")).or_else(|| v.get("text")).and_then(Value::as_str)?.trim().to_string();
        (!text.is_empty()).then(|| crate::compact::hypotheses_block(&text, limit))
    }

    /// The files the conversation worked on, with their length and outline as they are now, so
    /// after a compaction the builder reads the part it needs rather than each file again.
    fn working_set_text(&self) -> Option<String> {
        let files: Vec<(String, Option<(String, usize)>)> = crate::compact::files_worked_on(&self.history)
            .into_iter()
            .map(|path| {
                let read = self.host.call("build_file_read", json!({"path": path}), false, CancelToken::default()).ok().and_then(|out| {
                    let v = out.to_json();
                    let v = v.get("result").unwrap_or(&v);
                    let text = v.get("text").and_then(Value::as_str)?.to_string();
                    let lines = v.get("total_lines").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok()).unwrap_or_else(|| text.lines().count());
                    Some((text, lines))
                });
                (path, read)
            })
            .collect();
        crate::compact::working_set_block(&files)
    }

    /// How long the facts file is, in characters (up to the first page a read returns, which is
    /// past [`LARGE_FACTS_CHARS`]); `None` when it isn't there.
    fn facts_chars(&self) -> Option<usize> {
        facts_size(self.host.as_ref())
    }

    fn facts_text(&self, limit: u64) -> Option<String> {
        let read = |offset: usize| -> Option<Value> {
            let input = json!({"path": crate::compact::FACTS_FILE, "offset": offset});
            let v = self.host.call("build_file_read", input, false, CancelToken::default()).ok()?.to_json();
            Some(v.get("result").cloned().unwrap_or(v))
        };
        let first = read(0)?;
        let text = first.get("text").and_then(Value::as_str)?.to_string();
        if text.trim().is_empty() {
            return None;
        }
        // The file's end, where builders add what they learn last: the first page is all of it,
        // or one more read gets its last lines when that read reaches the end.
        let total = first.get("total_lines").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
        let tail = if first.get("more").and_then(Value::as_bool) == Some(true) {
            read(total.saturating_sub(FACTS_TAIL_LINES)).filter(|v| v.get("more").and_then(Value::as_bool) != Some(true)).and_then(|v| {
                let at = v.get("offset").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok())?;
                Some((v.get("text").and_then(Value::as_str)?.to_string(), at))
            })
        } else {
            Some((text.clone(), 0))
        };
        Some(crate::compact::facts_block(&text, tail.as_ref().map(|(t, at)| (t.as_str(), *at)), limit))
    }

    /// Where the work stands as Craft Anything recorded it ([`crate::compact::state_block`]): the
    /// project's latest check round and the last outcome of each command in the conversation.
    fn state_text(&self) -> Option<String> {
        let round = self.host.call("build_file_read", json!({"path": "craft.json"}), false, CancelToken::default()).ok().and_then(|out| {
            let v = out.to_json();
            let v = v.get("result").unwrap_or(&v);
            crate::compact::last_check_round(v.get("text").and_then(Value::as_str)?)
        });
        crate::compact::state_block(round.as_deref(), &crate::compact::commands_seen(&self.history))
    }

    /// What to say when the person's `context_tokens` holds the model to less than half of what its
    /// own window leaves room for: Opus on SCZ was held to 120,000 tokens and compacted 10 times in
    /// 23 hours, 91 minutes in all, each time losing detail.
    fn window_cap_note(&self) -> Option<String> {
        let slot = self.chain.get(self.current)?;
        let configured = if self.cfg.context_tokens == 0 { slot.context_tokens } else { self.cfg.context_tokens };
        let window = *self.server_windows.get(&self.current)?;
        let room = window - window / 4;
        (configured > 0 && room >= configured.saturating_mul(2)).then(|| {
            format!(
                "{} is held to {configured} tokens by its context_tokens setting, but its model takes {window}, so it compacts the conversation more often than it needs to, and each compaction loses detail. Raise or remove context_tokens for {} to use the model's own window.",
                slot.name, slot.name
            )
        })
    }

    /// `system` and `tools` are what the next request sends (and, within a turn, what the last one
    /// sent): the new notes are asked for after the conversation with them, so a server that keeps
    /// its cache reads only the request for notes.
    fn compact(
        &mut self,
        cfg: crate::compact::Compaction,
        budget: u64,
        size: u64,
        overhead: u64,
        system: &str,
        tools: &[ToolDef],
    ) -> Result<Option<(Usage, Option<f64>)>, ToolError> {
        if !self.said_window_cap
            && let Some(note) = self.window_cap_note()
        {
            self.said_window_cap = true;
            self.emit(AgentEvent::Status { text: note });
        }
        let name = self.chain.get(self.current).map(|s| s.name.clone()).unwrap_or_default();
        let local = self.chain.get(self.current).is_some_and(|s| s.local);
        let against = if size > budget {
            format!("over its {budget}-token limit")
        } else {
            format!("nearly its {budget}-token limit, with room left to write the notes")
        };
        self.emit(AgentEvent::Status {
            text: format!("A request is about {size} tokens with the instructions and tools, {against}; compacting the conversation's messages…"),
        });
        let mut total = Usage::default();
        let mut total_cost = Some(0.0);
        let history = self.history.clone();
        let events = self.events.clone();
        let stop = self.stop.clone();
        // The builder's facts file comes back word for word: notes round and reword the numbers it
        // keeps (addresses, offsets, layouts).
        let recall = [
            self.cfg.transcript.is_some().then(|| context::RECALL_HINT.to_string()),
            self.state_text(),
            self.facts_text(budget),
            self.hypotheses_text(budget),
            self.working_set_text(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("\n\n");
        let recall = (!recall.is_empty()).then_some(recall);
        let recall = recall.as_deref();
        // The request after the conversation asks for the thinking the loop's own turns ask for: a
        // different level renders a different prompt on some servers (llama.cpp with Qwen), and
        // the System 6 builder's first one at 256,000 tokens read nothing from the cache.
        let (usual_effort, usual_reasoning) = (self.effort(), self.cfg.reasoning);
        let result = {
            let current = self.current;
            let chain = &mut self.chain;
            let meter = &mut self.meter;
            let host = &self.host;
            let prices = &self.cfg.prices;
            let scale = self.token_scale;
            // One request to the backend, metered and journaled; both kinds of request use it, one
            // at a time.
            let send = std::cell::RefCell::new(|req: TurnRequest<'_>, in_place: bool| -> Result<crate::model::TurnResult, ToolError> {
                let slot = chain.get_mut(current).ok_or_else(|| ToolError::internal("No backend is left to compact with."))?;
                let req = if in_place { req } else { TurnRequest { reasoning: slot.compact.and_then(|c| c.effort), ..req } };
                let r = slot.model.turn(&req, &mut |_| {}, &stop)?;
                let cost = price::cost(&r.model, &r.usage, prices, local);
                meter.add(r.usage, cost);
                total.add(r.usage);
                total_cost = match (total_cost, cost) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
                host.journal(
                    "model_turn",
                    json!({
                        "backend": slot.name, "model": r.model, "input_tokens": r.usage.input_tokens,
                        "output_tokens": r.usage.output_tokens, "cache_read_tokens": r.usage.cache_read_tokens,
                        "cache_write_tokens": r.usage.cache_write_tokens, "cost_usd": cost, "stop_reason": r.stop.as_str(),
                        "effort": req.reasoning.unwrap_or(req.effort).as_str(), "purpose": "compaction", "in_place": in_place,
                    }),
                );
                Ok(r)
            });
            let busy = || ToolError::internal("A compaction request was sent while another was still going.");
            let mut ask = |a: crate::compact::Ask<'_>| -> Result<String, ToolError> {
                let messages = [Msg::user_text(a.prompt)];
                let req = TurnRequest { system: a.system, messages: &messages, tools: &[], effort: Effort::Low, max_tokens: a.max_tokens, reasoning: None };
                let r = (send.try_borrow_mut().map_err(|_| busy())?)(req, false)?;
                Ok(r.message.text())
            };
            let mut in_place = |p: crate::compact::InPlace<'_>| -> Result<Option<String>, ToolError> {
                // The conversation the server last read, with the request for notes after it (in the
                // same message as the last results, as a request can't have two from one side).
                let instructions = format!("\n\n{}", p.instructions);
                let mut messages = p.messages.to_vec();
                match messages.last_mut() {
                    Some(last) if last.role == Speaker::User => last.blocks.push(Block::Text { text: instructions }),
                    _ => messages.push(Msg::user_text(instructions)),
                }
                // With room for the answer: one that wouldn't fit isn't sent.
                let request = ((context::estimate_tokens(&messages) as f64 * scale) as u64).saturating_add(overhead).saturating_add(u64::from(p.max_tokens));
                if request > budget {
                    host.journal("compaction_in_place", json!({"sent": false, "request": request, "budget": budget}));
                    return Ok(None);
                }
                let req = TurnRequest { system, messages: &messages, tools, effort: usual_effort, max_tokens: p.max_tokens, reasoning: usual_reasoning };
                let r = match (send.try_borrow_mut().map_err(|_| busy())?)(req, true) {
                    Ok(r) => r,
                    Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
                    Err(e) => {
                        host.journal("compaction_in_place", json!({"sent": true, "error": e.message}));
                        return Ok(None);
                    }
                };
                // Asked not to, a model may still carry on with the task: its call isn't run, and
                // the notes are written the other way.
                if r.message.blocks.iter().any(|b| matches!(b, Block::ToolUse { .. })) {
                    host.journal("compaction_in_place", json!({"sent": true, "called_a_tool": true}));
                    return Ok(None);
                }
                Ok(Some(r.message.text()))
            };
            let mut progress = |p: crate::compact::Progress| {
                let text = if p.pass == 1 {
                    format!("Compacting the conversation: part {} of {}…", p.index, p.count)
                } else {
                    "The notes are still over a third of the limit; shortening them…".to_string()
                };
                let _ = events.send(AgentEvent::Status { text });
            };
            crate::compact::compact_in_place(&history, cfg, budget, recall, &mut ask, Some(&mut in_place), &mut progress)
        };
        match result {
            Ok(done) => {
                // Kept before they leave the conversation; a failure is logged and the work goes
                // on (the notes still have what matters).
                self.archive(&done.replaced);
                // `size` is the whole request that passed the limit; `done` measures the messages
                // alone. What isn't messages (the instructions, the tools, and how far the
                // estimate is from the server's count) goes with every request, so the request
                // after compaction is about that plus the compacted messages.
                // The messages in the server's tokens: the request less the instructions and tools.
                let scale = self.token_scale;
                let before = size.saturating_sub(overhead).max((done.before as f64 * scale) as u64);
                let after = (done.after as f64 * scale) as u64;
                let request_after = after.saturating_add(overhead);
                self.host.journal(
                    "context",
                    json!({"action": "compaction", "tokens_before": done.before, "tokens_after": done.after, "budget": budget,
                           "request_before": size, "request_after": request_after,
                           "chunks": done.chunks, "passes": done.passes, "messages_before": history.len(), "messages_after": done.history.len()}),
                );
                self.emit(AgentEvent::Status { text: compacted_status(before, after, overhead, request_after, budget, done.chunks) });
                self.history = done.history;
                self.last_input = 0;
                self.last_history_estimate = 0;
                self.save_transcript();
                self.facts_nudged = false;
                Ok(Some((total, total_cost)))
            }
            Err(crate::compact::CompactError::Model(e)) if e.code == ErrorCode::Cancelled => Err(e),
            Err(e) => {
                let e = e.to_tool_error(&name, budget);
                self.host.journal("error", json!({"kind": "compaction", "message": e.message}));
                Err(e)
            }
        }
    }

    /// Making room failed (or was stopped): end the turn, saying why.
    fn room_failed(&mut self, e: ToolError) -> Option<crate::model::TurnResult> {
        if e.code == ErrorCode::Cancelled {
            self.emit(AgentEvent::Status { text: "Stopped.".into() });
            return None;
        }
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(TurnFailure::from_api(&e));
        self.emit(AgentEvent::Error { message: e.message, remediation: e.remediation, log: None });
        None
    }

    /// The system prompt and tools for the backend now in use, its tool list chosen afresh.
    fn offer(&mut self) -> (String, Vec<ToolDef>) {
        self.fit_system();
        self.take_pick(false);
        (self.system.clone().unwrap_or_default(), self.tool_defs())
    }

    /// The effort the chain position in use was set to: a fallback is sent its own, not the
    /// failed backend's (an OpenAI-style API would refuse Claude's `max`, #1813).
    fn effort(&self) -> Effort {
        prompt::choose_effort(self.chain.get(self.current).and_then(|s| s.effort))
    }

    /// One model call, falling back along the chain when a backend fails before producing output.
    fn one_turn(&mut self, msg_usage: &mut Usage, msg_cost: &mut Option<f64>) -> Option<crate::model::TurnResult> {
        // Chain positions already fitted to a window their server reported: each is asked once more.
        let mut refitted = BTreeSet::new();
        // Requests that went silent (a server restarted or stuck mid-answer), asked again.
        let mut silent_retries = 0u32;
        // A lower level asked for this request alone; the next one goes back to the usual.
        let reasoning = self.think_less_once.take().or(self.cfg.reasoning);
        loop {
            // Each try is offered its backend's own tool list: a fallback can have another
            // setting, and a window a server names can change what Auto chooses.
            let (system, offered) = self.offer();
            // A server that takes only so many tools (this one, or a fallback) gets that many.
            let limited = self
                .tool_limits
                .get(&self.current)
                .filter(|&&limit| offered.len() > limit)
                .map(|&limit| crate::tool_pick::trim_to(offered.clone(), &self.request_text(), limit, &self.required_tools()));
            let tools = limited.unwrap_or(offered);
            let (system, tools) = (system.as_str(), tools.as_slice());
            // A fallback can have a smaller window than the backend that just failed (its server
            // is asked when it takes over).
            match self.fit_context(system, tools) {
                Ok(Some((usage, cost))) => {
                    msg_usage.add(usage);
                    *msg_cost = match (*msg_cost, cost) {
                        (Some(a), Some(b)) => Some(a + b),
                        _ => None,
                    };
                    // The server reads this request afresh anyway: a pick that waited comes in now.
                    if self.take_pick(true) {
                        continue;
                    }
                }
                Ok(None) => {}
                Err(e) => return self.room_failed(e),
            }
            let events = self.events.clone();
            let mut produced = false;
            let mut markup = CallMarkupFilter::default();
            let stop = self.stop.clone();
            self.note_opening(system, tools, reasoning);
            let req = TurnRequest { system, messages: &self.history, tools, effort: self.effort(), max_tokens: crate::anthropic::MAX_TOKENS, reasoning };
            let slot = self.chain.get_mut(self.current)?;
            let slot_name = slot.name.clone();
            // A request the model says nothing to for this long is given up and sent again, each
            // time waiting twice as long (a slow server reading a long prompt gets its time).
            let stall_limit = slot.stall.unwrap_or(STALL_LIMIT).saturating_mul(1u32 << silent_retries.min(4));
            let stalled = std::sync::Arc::new(AtomicBool::new(false));
            let stop = stop.with_request(stalled.clone());
            // While nothing comes from the model, the feed says how long it has been waiting.
            let heard = std::sync::Arc::new(AtomicU64::new(0));
            let done = std::sync::Arc::new(AtomicBool::new(false));
            let started = Instant::now();
            let r = std::thread::scope(|s| {
                let (heard_w, done_w, events_w, stalled_w) = (heard.clone(), done.clone(), events.clone(), stalled.clone());
                // Best effort: without the watcher the request still runs, the feed just says less
                // and a silent request waits for the backend's own time limit.
                let _ = std::thread::Builder::new().name("model-wait".into()).spawn_scoped(s, move || {
                    let mut told = 0u64;
                    while !done_w.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(250));
                        let since = started.elapsed().as_secs().saturating_sub(heard_w.load(Ordering::Relaxed));
                        if since >= stall_limit.as_secs() {
                            stalled_w.store(true, Ordering::SeqCst);
                        }
                        let minutes = since / 60;
                        if minutes >= WAIT_NOTE_MINUTES && minutes > told && minutes % WAIT_NOTE_MINUTES == 0 {
                            told = minutes;
                            let _ = events_w.send(AgentEvent::Status {
                                text: format!("Waiting for {slot_name}: nothing from it for {minutes} min (the request is still open)."),
                            });
                        }
                    }
                });
                let r = slot.model.turn(
                    &req,
                    &mut |d| {
                        heard.store(started.elapsed().as_secs(), Ordering::Relaxed);
                        match d {
                            Delta::Text(t) => {
                                produced = true;
                                let shown = markup.push(&t);
                                if !shown.is_empty() {
                                    let _ = events.send(AgentEvent::TextDelta { text: shown });
                                }
                            }
                            Delta::Status(text) => {
                                let _ = events.send(AgentEvent::Status { text });
                            }
                            // Heard above, which is all these are for.
                            Delta::Thinking(_) | Delta::ToolInput => {}
                        }
                    },
                    &stop,
                );
                done.store(true, Ordering::Relaxed);
                r
            });
            // Given up for its silence (not stopped by the person): ask again like a silent stream.
            let r = match r {
                Err(_) if stalled.load(Ordering::SeqCst) && !self.stop.is_stopped() => Err(crate::http::went_silent(stall_limit, false)),
                r => r,
            };
            match r {
                Ok(r) => {
                    // Markup the loop read as calls (run, or answered with a follow-up) isn't shown.
                    let rest = markup.finish(!r.message.tool_uses().is_empty() || r.follow_up.is_some());
                    if !rest.is_empty() {
                        self.emit(AgentEvent::TextDelta { text: rest });
                    }
                    return Some(r);
                }
                Err(e) if e.code == ErrorCode::Cancelled => {
                    self.emit(AgentEvent::Status { text: "Stopped.".into() });
                    return None;
                }
                Err(e) => {
                    let name = self.chain.get(self.current).map(|s| s.name.clone()).unwrap_or_default();
                    self.host.journal("error", json!({"backend": name, "code": e.code, "message": e.message}));
                    // It went silent: its server was likely restarted or stuck. The same request
                    // usually works once it's back, so ask again (twice at most) before failing.
                    if crate::http::is_silence(&e) && silent_retries < MAX_SILENT_RETRIES {
                        silent_retries += 1;
                        self.emit(AgentEvent::Status { text: format!("{name}: {} Asking again ({silent_retries} of {MAX_SILENT_RETRIES}).", e.message) });
                        continue;
                    }
                    // The request didn't fit the server's context window, and it said how large that
                    // is: make room to fit it, measured with the server's own count, and ask once more.
                    let detail = |k: &str| e.details.as_ref().and_then(|d| d.get(k)).and_then(Value::as_u64);
                    // It refused this many tools and said how many it takes: offer the ones the
                    // request's words call for, up to that many, and ask again.
                    if !produced
                        && let Some(limit) = detail("tool_limit").and_then(|n| usize::try_from(n).ok())
                        && tools.len() > limit
                        && self.tool_limits.insert(self.current, limit) != Some(limit)
                    {
                        self.emit(AgentEvent::Status {
                            text: format!(
                                "{name} takes at most {limit} tools; offering the {limit} that best match the request. Turn on pick_tools for {name} to offer the most used tools, the same for every request."
                            ),
                        });
                        continue;
                    }
                    if !produced
                        && let Some(window) = detail("context_window")
                        && refitted.insert(self.current)
                    {
                        self.server_windows.insert(self.current, window);
                        // The window can move Auto to the lean list: the next request is then smaller
                        // anyway, and is counted afresh.
                        let lean = self.system_lean;
                        let (system, tools) = self.offer();
                        let switched = self.system_lean != lean;
                        let before = context::estimate_tokens(&self.history);
                        if !switched {
                            // The refused request was larger than the window, whatever else is known.
                            self.last_input = detail("prompt_tokens").unwrap_or(0).max(window.saturating_add(1));
                            self.last_history_estimate = before;
                        }
                        self.emit(AgentEvent::Status { text: format!("{name} has room for {window} tokens; making room…") });
                        match self.fit_context(&system, &tools) {
                            Ok(Some((usage, cost))) => {
                                msg_usage.add(usage);
                                *msg_cost = match (*msg_cost, cost) {
                                    (Some(a), Some(b)) => Some(a + b),
                                    _ => None,
                                };
                            }
                            Ok(None) => {}
                            Err(e) => return self.room_failed(e),
                        }
                        // The same request would be refused the same way: ask again only when it changed.
                        if switched || context::estimate_tokens(&self.history) < before {
                            continue;
                        }
                    }
                    if !produced && self.current + 1 < self.chain.len() {
                        self.current += 1;
                        self.ask_window();
                        let next = self.chain.get(self.current).map(|s| s.name.clone()).unwrap_or_default();
                        self.emit(AgentEvent::Status { text: format!("{name} failed ({}). Trying {next}…", e.message) });
                        continue;
                    }
                    *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(TurnFailure::from_api(&e));
                    // The agent CLIs write a log of a failed run; an API backend does the same, with
                    // what `logged_error` keeps of the error.
                    let log = self.cfg.logs.clone().and_then(|dir| write_failure_log(&dir, &name, &e));
                    self.emit(AgentEvent::Error { message: format!("{name}: {}", e.message), remediation: e.remediation, log });
                    return None;
                }
            }
        }
    }

    /// Run every tool call of one assistant message; all results go back in one user message.
    fn run_tools(&mut self, uses: &[(String, String, Value)]) -> Vec<Block> {
        let used = (context::estimate_tokens(&self.history) as f64 * self.token_scale.max(1.0)) as u64;
        self.result_budget = result_budget(self.context_budget(), used, uses.len());
        let mut out = Vec::with_capacity(uses.len());
        let mut shown = Vec::new();
        for (id, name, input) in uses {
            if self.stop.is_stopped() {
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: "Not run: the user pressed stop.".into(), is_error: true });
                continue;
            }
            // The guards below are small model mode's ([`LoopConfig::small_model`]).
            let guarded = self.cfg.small_model;
            // Reads only: a write is what the stop asks for.
            if guarded && SAME_CALLS_READS.contains(&name.as_str()) && name != "build_file_write" && rereading_in_a_row(&self.history) {
                self.emit(AgentEvent::ToolFinished {
                    call_id: id.clone(),
                    tool: name.clone(),
                    ok: false,
                    summary: "Not run: reads of unchanged files in a row".into(),
                    evidence_id: None,
                });
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: REREADS_STOP_NOTE.into(), is_error: true });
                continue;
            }
            if guarded && same_call_again(&self.history, name, input) {
                self.emit(AgentEvent::ToolFinished {
                    call_id: id.clone(),
                    tool: name.clone(),
                    ok: false,
                    summary: "Not run: the same call again".into(),
                    evidence_id: None,
                });
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: SAME_CALLS_NOTE.into(), is_error: true });
                continue;
            }
            if guarded && edit_undone_lately(&self.history, name, input) {
                self.emit(AgentEvent::ToolFinished {
                    call_id: id.clone(),
                    tool: name.clone(),
                    ok: false,
                    summary: "Not made: the same edit again, undone in between".into(),
                    evidence_id: None,
                });
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: UNDONE_EDIT_NOTE.into(), is_error: true });
                continue;
            }
            if guarded && build_unchanged(&self.history, name, input) {
                self.emit(AgentEvent::ToolFinished {
                    call_id: id.clone(),
                    tool: name.clone(),
                    ok: false,
                    summary: "Not built: nothing changed since the last build failed".into(),
                    evidence_id: None,
                });
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: UNCHANGED_BUILD_NOTE.into(), is_error: true });
                continue;
            }
            if guarded && same_call_lately(&self.history, name, input) {
                self.emit(AgentEvent::ToolFinished {
                    call_id: id.clone(),
                    tool: name.clone(),
                    ok: false,
                    summary: "Not run: the same call again, going round in a circle".into(),
                    evidence_id: None,
                });
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: CIRCLE_NOTE.into(), is_error: true });
                continue;
            }
            let through_call = name == tool_selection::CALL_TOOL;
            let bare_call = through_call && input.get("arguments").is_none_or(|a| a.is_null() || a.as_object().is_some_and(serde_json::Map::is_empty));
            // `call_tool` runs the tool it names: the feed, the checks and the stall count see that tool.
            let (name, input) = if name == tool_selection::CALL_TOOL {
                match tool_selection::unwrap_call(input) {
                    Ok(call) => call,
                    Err(e) => {
                        let mut content = error_text(&e);
                        if let Some(note) = self.searched_call_note(input) {
                            content = format!("{content}\n{note}");
                        }
                        out.push(Block::ToolResult { tool_use_id: id.clone(), content, is_error: true });
                        continue;
                    }
                }
            } else {
                (name.clone(), input.clone())
            };
            // A bare call is given the fields its tool requires from the builder's own last call of
            // it, and told so.
            let (input, filled) = match bare_call.then(|| self.fill_bare(&name)).flatten() {
                Some((given, note)) => (given, Some(note)),
                None => (input, None),
            };
            // Another agent's name for one of our tools (`read`, `Bash`) runs as ours, and says so.
            let loop_tool = |n: &str| matches!(n, "list_toolsets" | "enable_toolset") || n == tool_selection::SEARCH_TOOL || n == tool_selection::CALL_TOOL;
            let (name, input, asked) = match crate::tool_alias::ours(&name, &input, |n| loop_tool(n) || self.host.toolset_of(n).is_some()) {
                Some((ours, mapped)) => (ours, mapped, Some(name)),
                None => (name, input, None),
            };
            let (name, input) = (&name, &input);
            self.emit(AgentEvent::ToolStarted { call_id: id.clone(), tool: name.clone(), input: input.clone() });
            let (content, ok, summary, evidence_id) = match self.picture(name, input) {
                Some(Ok(picture)) => {
                    let path = match &picture {
                        Block::Image { name: path, .. } => path.clone(),
                        _ => String::new(),
                    };
                    shown.push(picture);
                    (json!({"path": path, "picture": "shown to you below"}).to_string(), true, format!("Looked at {path}"), None)
                }
                Some(Err(e)) => (error_text(&e), false, e.message, None),
                None => self.run_one(id, name, input.clone()),
            };
            let content = match &asked {
                Some(asked) => format!("{}\n{content}", crate::tool_alias::note(asked, name)),
                None => content,
            };
            let content = if through_call && !ok && content.contains("invalid params") { self.with_call_shape(name, content, bare_call) } else { content };
            let content = match &filled {
                Some(note) => format!("{note}\n{content}"),
                None => content,
            };
            // The same read with the same answer still in the conversation is pointed back to.
            let content = if guarded
                && ok
                && REREAD_GUARDED.contains(&name.as_str())
                && !noted_last_time(&self.history, name, input)
                && read_still_above(&self.history, name, input, &content)
            {
                reread_note(&content)
            } else {
                content
            };
            // A matching builder writing function after function without building is told so.
            let content = match (guarded && ok && name == "build_file_write" && split_c_file(input)).then(|| unbuilt_note(&self.history)).flatten() {
                Some(note) => format!("{content}\n{note}"),
                None => content,
            };
            self.emit(AgentEvent::ToolFinished { call_id: id.clone(), tool: name.clone(), ok, summary, evidence_id });
            out.push(Block::ToolResult { tool_use_id: id.clone(), content, is_error: !ok });
        }
        // After every result: a tool message takes only text, so the pictures follow them.
        for picture in shown {
            if let Block::Image { name: path, .. } = &picture {
                out.push(Block::Text { text: format!("{path}:") });
            }
            out.push(picture);
        }
        out
    }

    /// For a builder that can see, `build_file_read` on a picture: the picture itself, or why it
    /// can't be shown. None for anything else, which runs as usual.
    fn picture(&self, name: &str, input: &Value) -> Option<Result<Block, ToolError>> {
        let root = self.cfg.pictures.as_deref()?;
        if name != "build_file_read" {
            return None;
        }
        let rel = input.get("path").and_then(Value::as_str)?;
        let ext = std::path::Path::new(rel).extension()?.to_string_lossy().to_ascii_lowercase();
        if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp") {
            return None;
        }
        Some(crate::picture::read(root, rel))
    }

    fn run_one(&mut self, call_id: &str, name: &str, input: Value) -> (String, bool, String, Option<String>) {
        if input.get(INVALID_INPUT_KEY).is_some() {
            let e = ToolError::invalid("INVALID_JSON: the tool input wasn't valid JSON (it may have been cut off). Send the call again with complete input.");
            return (error_text(&e), false, e.message, None);
        }
        match name {
            "list_toolsets" => {
                let list: Vec<Value> = self
                    .host
                    .toolsets()
                    .iter()
                    .map(|t| json!({"id": t.id(), "title": t.title(), "enabled": self.enabled.contains(t), "tools": self.host.tools(&BTreeSet::from([*t])).len()}))
                    .collect();
                let text = json!({"toolsets": list}).to_string();
                return (text, true, "Listed toolsets".into(), None);
            }
            tool_selection::SEARCH_TOOL => {
                let every: BTreeSet<Toolset> = self.host.toolsets().into_iter().collect();
                let entries: Vec<tool_selection::ToolEntry> = self
                    .host
                    .tools(&every)
                    .into_iter()
                    .map(|t| tool_selection::ToolEntry {
                        toolset: self.host.toolset_of(&t.name).map(|s| s.id().to_string()).unwrap_or_default(),
                        id: t.name,
                        summary: t.description,
                        schema: t.schema,
                    })
                    .collect();
                let found = tool_selection::search(&entries, &self.picked().unwrap_or_default(), &input);
                let n = found.get("total").and_then(Value::as_u64).unwrap_or(0);
                return (found.to_string(), true, format!("Found {n} tools"), None);
            }
            "enable_toolset" => {
                let id = input.get("toolset").and_then(Value::as_str).unwrap_or_default();
                return match self.host.toolsets().into_iter().find(|t| t.id() == id) {
                    Some(t) => {
                        self.enabled.insert(t);
                        let n = self.host.tools(&BTreeSet::from([t])).len();
                        (json!({"enabled": id, "tools_added": n}).to_string(), true, format!("Enabled {}", t.title()), None)
                    }
                    None => {
                        // The ids themselves, as list_toolsets may not be offered; and with a picked
                        // list, call_tool already reaches every toolset's tools.
                        let ids: Vec<&str> = self.host.toolsets().iter().map(|t| t.id()).collect();
                        let remedy = if self.picked().is_some() {
                            format!(
                                "No toolset needs enabling: call_tool runs any tool by its id (search_tools finds it). The toolsets are {}.",
                                ids.join(", ")
                            )
                        } else {
                            format!("Pass toolset= one of {}.", ids.join(", "))
                        };
                        let e = ToolError::invalid(format!("No toolset {id:?}")).with_remediation(remedy);
                        (error_text(&e), false, e.message, None)
                    }
                };
            }
            _ => {}
        }
        match self.host.toolset_of(name) {
            None => {
                let e = ToolError::invalid(format!("No tool named {name}"));
                return (error_text(&e), false, e.message, None);
            }
            // A picked list spans every toolset, and call_tool reaches any of them.
            Some(t) if !self.enabled.contains(&t) && self.picked().is_none() => {
                let e = ToolError::invalid(format!("{name} is in the {} toolset, which isn't enabled.", t.id()))
                    .with_remediation(format!("Call enable_toolset with toolset={} first.", t.id()));
                return (error_text(&e), false, e.message, None);
            }
            Some(_) => {}
        }
        let cancel = self.cancel.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut r = self.host.call(name, input.clone(), false, cancel.clone());
        if let Err(e) = &r
            && e.code == ErrorCode::ConsentRequired
        {
            r = match self.ask_consent(call_id, name, &e.message) {
                Some(Ok(())) => self.host.call(name, input, true, cancel),
                // Not always the person: a build answers for them by its settings. Say what's
                // known, so nobody is told they refused something they never saw.
                Some(Err(None)) => Err(ToolError::new(ErrorCode::ConsentRequired, "Running this tool wasn't allowed here.").with_remediation(
                    "Find another way that doesn't run code or change a device, or tell the person what it's for and how to allow it (in a build: Settings → Builds → Play to compare, or runtime study, for playing and picturing programs).",
                )),
                Some(Err(Some(why))) => Err(ToolError::new(ErrorCode::ConsentRequired, why)
                    .with_remediation("Find another way, or tell the person what this tool would have done and why it's needed.")),
                None => Err(ToolError::cancelled()),
            };
        }
        match r {
            Ok(out) => {
                // A build that ran and failed is still an Ok result: `succeeded` says which.
                if name == BUILD_COMMAND_TOOL
                    && let ToolOutput::Value(v) = &out
                {
                    match v.get("succeeded").and_then(Value::as_bool) {
                        Some(true) => self.failed_builds = 0,
                        Some(false) => self.failed_builds = self.failed_builds.saturating_add(1),
                        None => {}
                    }
                }
                let (text, summary, ev) = compact_within(&out, self.result_budget);
                (text, true, summary, ev)
            }
            Err(e) => (error_text(&e), false, e.message.clone(), None),
        }
    }

    /// Ask the UI and wait (this worker thread only) for the answer; `None` when stopped.
    fn ask_consent(&mut self, call_id: &str, tool: &str, explanation: &str) -> Option<Answer> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).insert(call_id.to_string(), tx);
        self.emit(AgentEvent::ConsentNeeded {
            call_id: call_id.to_string(),
            tool: tool.to_string(),
            title: self.host.title(tool),
            explanation: explanation.to_string(),
        });
        self.host.journal("consent", json!({"tool": tool, "call_id": call_id, "state": "asked"}));
        let answer = wait_answer(&rx, &self.stop);
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id);
        self.host.journal(
            "consent",
            json!({"tool": tool, "call_id": call_id, "state": match answer { Some(Ok(())) => "allowed", Some(Err(None)) => "declined", Some(Err(Some(_))) => "refused", None => "stopped" }}),
        );
        answer
    }
}

fn wait_answer(rx: &Receiver<Answer>, stop: &Stop) -> Option<Answer> {
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(a) => return Some(a),
            Err(RecvTimeoutError::Timeout) if !stop.is_stopped() => {}
            _ => return None,
        }
    }
}

/// A conversation with an API backend: a worker thread runs [`AgentLoop`].
pub struct ApiConversation {
    to_worker: Sender<Option<String>>,
    events: Receiver<AgentEvent>,
    busy: Arc<AtomicBool>,
    stop: Stop,
    cancel: Arc<Mutex<CancelToken>>,
    waiters: Waiters,
    queued: Vec<AgentEvent>,
    resumed: bool,
    /// A brief to put in place of the first message's before the next turn ([`Conversation::refresh_first`]).
    first: Arc<Mutex<Option<String>>>,
    failure: Arc<Mutex<Option<TurnFailure>>>,
    /// The set this loop offers from, for a backend with `pick_tools` on ([`crate::tool_pick`]);
    /// taken by whoever runs the build, which fills it.
    picking: Option<crate::tool_pick::SharedSelection>,
    required: Option<crate::tool_pick::RequiredTools>,
}

impl ApiConversation {
    pub fn start(host: Arc<dyn ToolHost>, chain: Vec<ModelSlot>, cfg: LoopConfig) -> Result<ApiConversation, ToolError> {
        ApiConversation::start_with(host, chain, cfg, BTreeSet::from([Toolset::Core]))
    }

    /// [`ApiConversation::start`] with these toolsets enabled from the start.
    pub fn start_with(host: Arc<dyn ToolHost>, chain: Vec<ModelSlot>, cfg: LoopConfig, enabled: BTreeSet<Toolset>) -> Result<ApiConversation, ToolError> {
        if chain.is_empty() {
            return Err(ToolError::unavailable("No AI backend could be started.").with_remediation("Add one in Settings → AI."));
        }
        let (etx, erx) = std::sync::mpsc::channel();
        let (wtx, wrx) = std::sync::mpsc::channel::<Option<String>>();
        let busy = Arc::new(AtomicBool::new(false));
        let stop = Stop::default();
        let cancel = Arc::new(Mutex::new(CancelToken::default()));
        let waiters: Waiters = Arc::default();
        let failure: Arc<Mutex<Option<TurnFailure>>> = Arc::default();
        let first: Arc<Mutex<Option<String>>> = Arc::default();
        let required = cfg.required_tools.clone();
        // A kept conversation continues where it stopped, in the mode it ran in.
        let mut history = cfg.transcript.as_deref().and_then(|p| context::load(p, cfg.deep)).unwrap_or_default();
        crate::picture::make_sendable(&mut history);
        let resumed = !history.is_empty();
        // A resumed conversation is sent with the system prompt it had (`context::kept_system`);
        // `fit_system` writes another only if the tool list it was written for changed.
        let kept = cfg.transcript.as_deref().filter(|_| resumed).and_then(|p| context::kept_system(p, cfg.deep));
        // A resumed builder's checklist, so its reminders count from now, not from its next update.
        let checklist = crate::compact::checklist_of(&history);
        // A new conversation replaces the kept one at its first save: the old one's archive goes
        // with it, so the builder never reads another conversation's messages as its own.
        if let Some(p) = cfg.transcript.as_deref().filter(|_| !resumed) {
            let _ = std::fs::remove_file(context::archive_path(p));
        }
        let mut agent = AgentLoop {
            host,
            chain,
            current: 0,
            history,
            system_lean: kept.as_ref().is_some_and(|k| k.lean),
            system: kept.map(|k| k.text),
            enabled,
            cfg,
            events: etx.clone(),
            waiters: waiters.clone(),
            stop: stop.clone(),
            cancel: cancel.clone(),
            first: first.clone(),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            token_scale: 1.0,
            failure: failure.clone(),
            failed_builds: 0,
            result_budget: RESULT_BUDGET,
            think_less_once: None,
            facts_nudged: false,
            server_windows: BTreeMap::new(),
            tool_limits: BTreeMap::new(),
            plan_touched: None,
            turn_since: None,
            calls_without_app: 0,
            match_writes_unbuilt: 0,
            checklist,
            plan_moved_told: None,
            step_since: None,
            step_told: None,
            said_window_cap: false,
            offered_pick: None,
            pick_waiting: false,
            read_windows: BTreeMap::new(),
        };
        let busy2 = busy.clone();
        std::thread::Builder::new()
            .name("ai-agent".into())
            .spawn(move || {
                while let Ok(text) = wrx.recv() {
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| agent.handle_turn(text.as_deref())));
                    if r.is_err() {
                        let _ = etx.send(AgentEvent::Error {
                            message: "The assistant hit a bug and stopped safely.".into(),
                            remediation: Some("Start a new chat.".into()),
                            log: None,
                        });
                    }
                    busy2.store(false, Ordering::SeqCst);
                }
            })
            .map_err(|e| ToolError::internal(format!("couldn't start the AI worker: {e}")))?;
        Ok(ApiConversation { to_worker: wtx, events: erx, busy, stop, cancel, waiters, queued: Vec::new(), resumed, first, failure, picking: None, required })
    }

    /// It continues a conversation kept in its transcript file.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    /// Offer only the tools in `picked` once it's filled (the set must be the one this loop's
    /// [`LoopConfig::picked_tools`] holds).
    pub fn set_tool_picking(&mut self, picked: crate::tool_pick::SharedSelection) {
        self.picking = Some(picked);
    }

    /// Tools this build requires in every offer: kept even when a server's tool limit trims the
    /// list (a loop started without the shared list, as in tests, ignores them).
    pub fn require_tools(&self, tools: Vec<String>) {
        if let Some(r) = &self.required {
            *r.lock().unwrap_or_else(PoisonError::into_inner) = tools;
        }
    }

    /// The set to fill, when this backend is offered only some tools (see
    /// [`ApiConversation::set_tool_picking`]).
    pub fn take_tool_picking(&mut self) -> Option<crate::tool_pick::SharedSelection> {
        self.picking.take()
    }

    fn submit(&mut self, text: Option<String>) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.busy.store(true, Ordering::SeqCst);
        if self.to_worker.send(text).is_err() {
            self.busy.store(false, Ordering::SeqCst);
            self.queued.push(AgentEvent::Error {
                message: "The assistant isn't running any more.".into(),
                remediation: Some("Start a new chat.".into()),
                log: None,
            });
        }
    }
}

/// Put `brief` in place of the first message's first text (the brief a conversation began with);
/// the rest of that message (notes compaction added) stays. Returns whether it changed.
pub(crate) fn replace_first_text(history: &mut [Msg], brief: String) -> bool {
    let Some(Msg { role: Speaker::User, blocks }) = history.first_mut() else { return false };
    match blocks.iter_mut().find(|b| matches!(b, Block::Text { .. })) {
        Some(Block::Text { text }) if *text != brief => {
            *text = brief;
            true
        }
        _ => false,
    }
}

impl Conversation for ApiConversation {
    fn send(&mut self, text: &str) {
        self.submit(Some(text.to_string()));
    }

    fn refresh_first(&mut self, brief: &str) {
        *self.first.lock().unwrap_or_else(PoisonError::into_inner) = Some(brief.to_string());
    }

    fn retry(&mut self, _text: &str) {
        self.submit(None);
    }

    fn last_failure(&self) -> Option<TurnFailure> {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn poll(&mut self) -> Vec<AgentEvent> {
        let mut v = std::mem::take(&mut self.queued);
        v.extend(self.events.try_iter());
        v
    }

    fn answer_consent(&mut self, call_id: &str, allow: bool) {
        if let Some(tx) = self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id) {
            let _ = tx.send(if allow { Ok(()) } else { Err(None) });
        }
    }

    fn refuse_consent(&mut self, call_id: &str, why: &str) {
        if let Some(tx) = self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id) {
            let _ = tx.send(Err(Some(why.to_string())));
        }
    }

    fn stop(&mut self) {
        self.stop.stop();
        self.cancel.lock().unwrap_or_else(PoisonError::into_inner).cancel();
    }

    fn stop_between_requests(&mut self) {
        self.stop.stop_between_requests();
    }

    fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }
}

/// Holds back a reply's words from a line that starts a tool call written as text
/// (`<tool_call>`, the markup a Qwen model writes when the server doesn't turn it into a call),
/// so the feed doesn't show markup the loop then reads as a call. Other lines stream as they
/// come; a line that might still become `<tool_call>` waits until it can't.
#[derive(Default)]
struct CallMarkupFilter {
    /// The current line, while it might still start a call.
    line: String,
    /// The current line has been shown: it doesn't start a call.
    shown: bool,
    /// Everything from the line that starts a call.
    held: Option<String>,
}

impl CallMarkupFilter {
    const MARK: &'static str = "<tool_call>";

    /// What of `text` can be shown now.
    fn push(&mut self, text: &str) -> String {
        let mut out = String::new();
        for piece in text.split_inclusive('\n') {
            if let Some(held) = &mut self.held {
                held.push_str(piece);
                continue;
            }
            let ends = piece.ends_with('\n');
            if self.shown {
                out.push_str(piece);
                self.shown = !ends;
                continue;
            }
            self.line.push_str(piece);
            let start = self.line.trim_start();
            if start.starts_with(Self::MARK) {
                self.held = Some(std::mem::take(&mut self.line));
            } else if ends || (!start.is_empty() && !Self::MARK.starts_with(start)) {
                out.push_str(&std::mem::take(&mut self.line));
                self.shown = !ends;
            }
        }
        out
    }

    /// The rest once the reply is complete: what was held is dropped when the loop read it as
    /// calls (`called`), and shown when it turned out to be words.
    fn finish(&mut self, called: bool) -> String {
        let mut rest = std::mem::take(&mut self.line);
        if let Some(held) = self.held.take()
            && !called
        {
            rest.push_str(&held);
        }
        rest
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::TurnResult;
    use std::collections::VecDeque;

    #[test]
    fn a_local_model_is_sent_the_first_sentence_of_a_picked_tool() {
        assert_eq!(first_sentence("Reads a file. Paged: offset and limit.", 160), "Reads a file.");
        assert_eq!(first_sentence("One line\nthen details", 160), "One line");
        assert_eq!(first_sentence("v1.2 is fine. More.", 160), "v1.2 is fine.", "a dot inside a word isn't an end");
        assert_eq!(first_sentence(&"é".repeat(300), 10), format!("{}…", "é".repeat(10)), "cut on characters");
        assert_eq!(first_sentence("  ", 10), "");
    }

    /// Qwen's tool-call markup reached the feed as text while the loop ran it (or told the model
    /// the tool doesn't exist): it's held back, words around it stream, and markup that turns out
    /// to be words is shown at the end.
    #[test]
    fn tool_call_markup_is_kept_out_of_the_feed() {
        let call = "<tool_call>\n<function=read>\n<parameter=path>\napp/game.gd\n</parameter>\n</function>\n</tool_call>";
        let reply = format!("I'll look at the script.\n\n{call}");
        // Every way the stream can be split.
        for size in 1..=reply.len() {
            let mut filter = CallMarkupFilter::default();
            let chars = reply.chars().collect::<Vec<_>>();
            let mut shown = chars.chunks(size).map(|c| filter.push(&c.iter().collect::<String>())).collect::<String>();
            assert_eq!(shown, "I'll look at the script.\n\n", "split every {size}");
            shown.push_str(&filter.finish(true));
            assert_eq!(shown, "I'll look at the script.\n\n");
        }
        let mut filter = CallMarkupFilter::default();
        assert_eq!(filter.push("  <tool_call>\nnot really"), "");
        assert_eq!(filter.finish(false), "  <tool_call>\nnot really", "words after all");
        let mut filter = CallMarkupFilter::default();
        assert_eq!(filter.push("<to"), "", "might still be a call");
        assert_eq!(filter.push("p of the file"), "<top of the file");
        assert_eq!(filter.push(" says <tool_call>\n"), " says <tool_call>\n", "only at the start of a line");
        assert_eq!(filter.push("<b>"), "<b>");
        assert_eq!(filter.finish(true), "");
        let mut filter = CallMarkupFilter::default();
        assert_eq!(filter.push("<tool"), "");
        assert_eq!(filter.finish(false), "<tool", "an unfinished line is shown at the end");
    }

    /// Paths of boolean sub-schemas in `v`.
    fn boolean_subschemas(v: &Value, path: &str, out: &mut Vec<String>) {
        let Value::Object(o) = v else { return };
        for (k, sub) in o {
            let subs: Vec<(String, &Value)> = match (k.as_str(), sub) {
                ("properties" | "$defs" | "definitions", Value::Object(m)) => m.iter().map(|(n, s)| (format!("{path}/{k}/{n}"), s)).collect(),
                ("anyOf" | "oneOf" | "allOf" | "prefixItems", Value::Array(a)) => a.iter().enumerate().map(|(i, s)| (format!("{path}/{k}/{i}"), s)).collect(),
                ("items" | "not", s) => vec![(format!("{path}/{k}"), s)],
                _ => Vec::new(),
            };
            for (p, s) in subs {
                if s.is_boolean() {
                    out.push(p);
                } else {
                    boolean_subschemas(s, &p, out);
                }
            }
        }
    }

    /// Every place a schema can sit holds an object, as LM Studio requires (#17).
    #[test]
    fn tool_schemas_have_only_object_subschemas() {
        let reg = Registry::with_all_tools();
        let all: BTreeSet<Toolset> = reg.toolsets().into_iter().collect();
        let raw = reg.get("app_call_path_find").map(|s| reg.input_schema(s)).unwrap_or_default();
        assert!(raw.to_string().contains("\"items\":true"), "the case from #17 is still covered");
        let mut bad = Vec::new();
        for t in registry_tools(&reg, &all) {
            boolean_subschemas(&t.schema, &t.name, &mut bad);
        }
        assert!(bad.is_empty(), "boolean sub-schemas left: {bad:?}");
    }

    #[test]
    fn boolean_subschemas_become_objects() {
        let s = clean_schema(json!({
            "type": "object", "additionalProperties": false,
            "properties": {"functions": {"type": "array", "items": true}, "never": false, "pick": {"anyOf": [true, {"items": false}]}}
        }));
        assert_eq!(s["properties"]["functions"]["items"], json!({}));
        assert_eq!(s["properties"]["never"], json!({"not": {}}));
        assert_eq!(s["properties"]["pick"]["anyOf"], json!([{}, {"items": {"not": {}}}]));
        assert_eq!(s["additionalProperties"], json!(false), "left as APIs expect");
        // Deeper than the limit: the rest is left as it is.
        let mut deep = json!(true);
        for _ in 0..(MAX_SCHEMA_DEPTH + 10) {
            deep = json!({"items": deep});
        }
        let mut bad = Vec::new();
        boolean_subschemas(&clean_schema(deep), "", &mut bad);
        assert_eq!(bad.len(), 1);
    }

    /// #417: a builder on a local model gets the Build tools and the question tool, not the whole
    /// Core set; other toolsets stay.
    #[test]
    fn a_local_builder_is_not_offered_the_study_tools() {
        let host = FakeHost { calls: Mutex::default(), journal: Mutex::default() };
        let all = host.tools(&BTreeSet::from([Toolset::Core, Toolset::Runtime]));
        let names = |v: &[ToolDef]| v.iter().map(|t| t.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&all), ["look", "danger"]);
        // `look` is a Core tool that isn't kept; `danger` belongs to another toolset.
        assert_eq!(names(&lean_for_local(all, &host)), ["danger"]);
        let ask = vec![ToolDef { name: "core_person_ask".into(), description: "d".into(), schema: json!({"type":"object"}) }];
        struct CoreHost;
        impl ToolHost for CoreHost {
            fn tools(&self, _: &BTreeSet<Toolset>) -> Vec<ToolDef> {
                Vec::new()
            }
            fn toolset_of(&self, _: &str) -> Option<Toolset> {
                Some(Toolset::Core)
            }
            fn call(&self, _: &str, _: Value, _: bool, _: CancelToken) -> Result<ToolOutput, ToolError> {
                Err(ToolError::internal("unused"))
            }
            fn journal(&self, _: &str, _: Value) {}
            fn investigation(&self) -> String {
                "{}".into()
            }
            fn clean_room(&self) -> bool {
                true
            }
            fn title(&self, id: &str) -> String {
                id.into()
            }
        }
        assert_eq!(names(&lean_for_local(ask, &CoreHost)), ["core_person_ask"], "the question tool stays");
    }

    /// #417, with the real tools: the tool descriptions a local builder is sent in Clean room fell
    /// from 33-41 tools (23,000-30,000 characters) to 13 (about 10,000).
    #[test]
    fn the_real_local_builder_tool_list_is_small_and_can_write_files() {
        let engine = craft_anything_engine::Engine::shared(craft_anything_engine::testing::session(), crate::tools());
        let host = EngineHost(engine);
        let enabled = BTreeSet::from([Toolset::Core, Toolset::Build]);
        let all = host.tools(&enabled);
        let mut lean = lean_for_local(all.clone(), &host);
        // As a local model is sent them: each parameter's description cut to its first sentence.
        for t in &mut lean {
            lean_schema(&mut t.schema);
        }
        let names: Vec<&str> = lean.iter().map(|t| t.name.as_str()).collect();
        let size = |v: &[ToolDef]| v.iter().map(|t| t.description.len() + t.schema.to_string().len()).sum::<usize>();
        for needed in ["build_file_write", "build_file_edit", "build_file_read", "build_files_list", "build_command_run", "core_person_ask", "rebuild_check"] {
            assert!(names.contains(&needed), "{needed} in {names:?}");
        }
        assert!(!names.contains(&"core_journal_read") && !names.contains(&"core_session_show"), "{names:?}");
        // As sent, below the smallest list that overflowed a local model's context in #417 (23,000
        // characters), and well under every tool's: each Build tool counts on both sides, so a
        // ratio alone tips over as the Build toolset grows. The count follows the Build toolset
        // (21 with the batch edit and hypothesis tools, 23 with the files search); the size is what a
        // context holds, and 24,000 keeps it about at #417's (the files search added 1,500).
        assert!(
            lean.len() <= 24 && size(&lean) < 24_000 && size(&lean) * 5 < size(&all) * 3,
            "{} tools, {} of {} characters",
            lean.len(),
            size(&lean),
            size(&all)
        );
    }

    /// A server that never answers its first request (it sends nothing and keeps the connection
    /// open, as GMK did for 56 minutes in the xv6 build), then answers the next at once.
    struct NeverAnswersFirst {
        calls: Arc<Mutex<u32>>,
    }

    impl ChatModel for NeverAnswersFirst {
        fn turn(&mut self, _req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), stop: &Stop) -> Result<TurnResult, ToolError> {
            let call = {
                let mut calls = self.calls.lock().unwrap();
                *calls += 1;
                *calls
            };
            if call == 1 {
                // The request stays open until something gives it up (bounded, so a broken test ends).
                let started = Instant::now();
                while !stop.is_stopped() && started.elapsed() < Duration::from_secs(30) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                return Err(ToolError::cancelled());
            }
            on_delta(Delta::Text("answered".into()));
            turn(vec![Block::Text { text: "answered".into() }], StopReason::EndTurn)
        }
        fn model(&self) -> String {
            "silent".into()
        }
    }

    /// A request the model says nothing to is given up after the backend's stall limit and sent
    /// again, instead of waiting for the backend's whole time limit (12 hours in the xv6 build).
    #[test]
    fn a_request_the_model_never_answers_is_sent_again_after_the_stall_limit() {
        let engine = craft_anything_engine::Engine::shared(craft_anything_engine::testing::session(), crate::tools());
        let host: Arc<dyn ToolHost> = Arc::new(EngineHost(engine));
        let calls = Arc::new(Mutex::new(0));
        let model = NeverAnswersFirst { calls: calls.clone() };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "GMK".into(),
            model: Box::new(model),
            local: true,
            effort: None,
            max_turns: 5,
            context_tokens: 0,
            compact: None,
            stall: Some(Duration::from_secs(1)),
        };
        let mut conversation = ApiConversation::start(host, vec![slot], LoopConfig::default()).unwrap();
        let started = Instant::now();
        conversation.send("hello");
        let events = drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        assert!(started.elapsed() < Duration::from_secs(20), "given up after its limit, not the model's 30 s: {:?}", started.elapsed());
        assert_eq!(*calls.lock().unwrap(), 2);
        assert!(
            events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("sent nothing") && text.contains("Asking again (1 of"))),
            "{events:?}"
        );
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "answered")), "{events:?}");
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text == "Stopped.")), "the conversation itself wasn't stopped: {events:?}");
    }

    /// A server behind LiteLLM that refuses more than `limit` tools, saying so, and records how many
    /// each request offered.
    struct TakesAtMost {
        limit: usize,
        offered: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl ChatModel for TakesAtMost {
        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.offered.lock().unwrap().push(req.tools.iter().map(|t| t.name.clone()).collect());
            if req.tools.len() > self.limit {
                return Err(ToolError::invalid(format!("GMK answered 400: 'tools' supports at most {} functions", self.limit))
                    .with_details(json!({"status": 400, "tool_limit": self.limit})));
            }
            on_delta(Delta::Text("done".into()));
            turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)
        }
        fn model(&self) -> String {
            "limited".into()
        }
    }

    /// A server that takes at most N tools got the builder's whole list, refused it, and the loop
    /// switched to writing tool calls as text for the rest of the session. It now offers N, chosen
    /// by the request's words with the builder's essentials first, asks again, and keeps to N.
    #[test]
    fn a_server_that_takes_only_so_many_tools_is_offered_that_many() {
        let engine = craft_anything_engine::Engine::shared(craft_anything_engine::testing::session(), crate::tools());
        let host: Arc<dyn ToolHost> = Arc::new(EngineHost(engine));
        let offered = Arc::new(Mutex::new(Vec::new()));
        let model = TakesAtMost { limit: 12, offered: offered.clone() };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "GMK".into(),
            model: Box::new(model),
            local: false,
            effort: None,
            max_turns: 5,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let mut conversation = ApiConversation::start(host, vec![slot], LoopConfig { deep: true, ..Default::default() }).unwrap();
        conversation.send("capture the web page and write the files");
        let events = drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("takes at most 12 tools"))), "{events:?}");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        conversation.send("and again");
        drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        let offered = offered.lock().unwrap();
        assert_eq!(offered.len(), 3, "refused once, then asked with fewer, then the next message asked with fewer at once");
        assert!(offered[0].len() > 12, "{}", offered[0].len());
        for tools in &offered[1..] {
            assert!(tools.len() <= 12, "{tools:?}");
            assert!(tools.iter().any(|t| t == "core_person_ask"), "the essentials come first: {tools:?}");
            assert!(tools.iter().all(|t| offered[0].contains(t)), "only tools it was going to be offered: {tools:?}");
        }
    }

    /// A scripted model: returns canned turns and records requests.
    pub struct Scripted {
        pub turns: VecDeque<Result<TurnResult, ToolError>>,
        pub seen: Arc<Mutex<Vec<Vec<Msg>>>>,
    }

    impl ChatModel for Scripted {
        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.seen.lock().unwrap().push(req.messages.to_vec());
            let r = self.turns.pop_front().unwrap_or_else(|| Err(ToolError::internal("script ended")));
            if let Ok(t) = &r {
                let text = t.message.text();
                if !text.is_empty() {
                    on_delta(Delta::Text(text));
                }
            }
            r
        }
        fn model(&self) -> String {
            "scripted".into()
        }
    }

    pub fn turn(blocks: Vec<Block>, stop: StopReason) -> Result<TurnResult, ToolError> {
        Ok(TurnResult {
            message: Msg { role: Speaker::Assistant, blocks },
            stop,
            usage: Usage { input_tokens: 10, output_tokens: 5, ..Default::default() },
            model: "claude-opus-5-5".into(),
            follow_up: None,
        })
    }

    /// A host whose `danger` tool needs consent.
    struct FakeHost {
        calls: Mutex<Vec<(String, bool)>>,
        journal: Mutex<Vec<(String, Value)>>,
    }

    impl ToolHost for FakeHost {
        fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
            let mut v = Vec::new();
            if enabled.contains(&Toolset::Core) {
                v.push(ToolDef { name: "look".into(), description: "d".into(), schema: json!({"type":"object"}) });
            }
            if enabled.contains(&Toolset::Runtime) {
                v.push(ToolDef { name: "danger".into(), description: "d".into(), schema: json!({"type":"object"}) });
            }
            v
        }
        fn toolset_of(&self, id: &str) -> Option<Toolset> {
            match id {
                "look" => Some(Toolset::Core),
                "build_command_run" | "build_file_read" => Some(Toolset::Core),
                "danger" => Some(Toolset::Runtime),
                _ => None,
            }
        }
        fn call(&self, id: &str, input: Value, consent: bool, _c: CancelToken) -> Result<ToolOutput, ToolError> {
            self.calls.lock().unwrap().push((id.to_string(), consent));
            if id == "danger" && !consent {
                return Err(ToolError::new(ErrorCode::ConsentRequired, "needs your OK"));
            }
            if id == "build_command_run" {
                return Ok(ToolOutput::Value(
                    json!({"command": "cargo build", "exit_code": 0, "succeeded": input.get("ok").and_then(Value::as_bool) == Some(true)}),
                ));
            }
            if id == "look" && input.get("large").and_then(Value::as_bool) == Some(true) {
                return Ok(ToolOutput::Value(json!({"content": "n".repeat(8000)})));
            }
            if id == "build_file_read" && input.get("path").and_then(Value::as_str) == Some(crate::compact::FACTS_FILE) {
                return Ok(ToolOutput::Value(
                    json!({"path": crate::compact::FACTS_FILE, "text": "Zombie sight: 400 world units (FUN_00482490 at 0x484920).\n"}),
                ));
            }
            if id == "build_file_read"
                && let Some(path) = input.get("path").and_then(Value::as_str).filter(|p| p.starts_with("app/src/part"))
            {
                return Ok(ToolOutput::Value(json!({"path": path, "text": "pub fn part() {}\nstruct Note;\n", "total_lines": 2})));
            }
            Ok(ToolOutput::Value(json!({"ran": id})))
        }
        fn journal(&self, kind: &str, entry: Value) {
            self.journal.lock().unwrap().push((kind.to_string(), entry));
        }
        fn investigation(&self) -> String {
            "{}".into()
        }
        fn clean_room(&self) -> bool {
            true
        }
        fn title(&self, id: &str) -> String {
            id.into()
        }
    }

    fn drain_until_done(c: &mut ApiConversation, mut on: impl FnMut(&AgentEvent, &mut ApiConversation)) -> Vec<AgentEvent> {
        let mut all = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            for e in c.poll() {
                on(&e, c);
                let done = matches!(e, AgentEvent::TurnDone { .. });
                all.push(e);
                if done {
                    return all;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out: {all:?}");
    }

    /// A turn past its limit ends at its next step, saying why, so the run's checks can score it;
    /// without a limit the same script runs to the model's own end.
    #[test]
    fn a_turn_past_its_limit_ends_at_its_next_step() {
        let run = |limit: Option<Duration>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let script = Scripted {
                turns: VecDeque::from([look("a"), look("b"), look("c"), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
                seen: seen.clone(),
            };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { turn_limit: limit, ..LoopConfig::default() }).unwrap();
            c.send("Build it.");
            let events = drain_until_done(&mut c, |_, _| {});
            let requests = seen.lock().unwrap().len();
            let said = events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("checks score")));
            (requests, said)
        };
        assert_eq!(run(None), (4, false), "no limit: every step, to the model's end");
        assert_eq!(run(Some(Duration::ZERO)), (1, true), "past its limit: one step, then the turn ends and says why");
    }

    /// A toolset that doesn't exist (FDNY's builder asked for "" after a compaction) is answered
    /// with the ids, not only a pointer to list_toolsets, which may not be offered.
    #[test]
    fn an_unknown_toolset_is_answered_with_the_ids() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let script = Scripted {
            turns: VecDeque::from([
                turn(vec![Block::ToolUse { id: "a".into(), name: "enable_toolset".into(), input: json!({"toolset": ""}) }], StopReason::ToolUse),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Fake".into(),
            model: Box::new(script),
            local: false,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let mut c = ApiConversation::start(host, vec![slot], LoopConfig::default()).unwrap();
        c.send("Go.");
        drain_until_done(&mut c, |_, _| {});
        let seen = seen.lock().unwrap();
        let r = seen[1].last().unwrap();
        assert!(matches!(&r.blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("runtime")), "{:?}", r.blocks[0]);
    }

    #[test]
    fn consent_toolsets_and_one_result_message() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let script = Scripted {
            turns: VecDeque::from([
                turn(vec![Block::ToolUse { id: "a".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(
                    vec![
                        Block::ToolUse { id: "b".into(), name: "enable_toolset".into(), input: json!({"toolset": "runtime"}) },
                        Block::ToolUse { id: "c".into(), name: "look".into(), input: json!({}) },
                        Block::ToolUse { id: "d".into(), name: "look".into(), input: json!({"__invalid_json_input": "{"}) },
                    ],
                    StopReason::ToolUse,
                ),
                turn(vec![Block::ToolUse { id: "e".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(vec![Block::ToolUse { id: "f".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(vec![Block::ToolUse { id: "g".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Fake".into(),
            model: Box::new(script),
            local: false,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let mut c = ApiConversation::start(host.clone(), vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
        c.send("How does it work?");
        assert!(c.is_busy());
        let mut asked = 0;
        let events = drain_until_done(&mut c, |e, c| {
            if let AgentEvent::ConsentNeeded { call_id, .. } = e {
                asked += 1;
                if call_id == "g" {
                    c.refuse_consent(call_id, "Nobody was asked: this run doesn't ask");
                } else {
                    c.answer_consent(call_id, call_id == "e");
                }
            }
        });
        assert_eq!(asked, 3);
        let seen = seen.lock().unwrap();
        // turn 1: danger not enabled → error, no consent asked
        let r1 = seen[1].last().unwrap();
        assert!(matches!(&r1.blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("enable_toolset")));
        // turn 2: three results in ONE user message
        let r2 = seen[2].last().unwrap();
        assert_eq!(r2.role, Speaker::User);
        assert_eq!(r2.blocks.len(), 3);
        assert!(matches!(&r2.blocks[2], Block::ToolResult { is_error: true, content, .. } if content.contains("INVALID_JSON")));
        // turn 3 allowed, turn 4 declined
        assert!(matches!(&seen[3].last().unwrap().blocks[0], Block::ToolResult { is_error: false, .. }));
        assert!(
            matches!(&seen[4].last().unwrap().blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("wasn't allowed here") && !content.contains("said no"))
        );
        // turn 5 refused without asking (#1938): the model gets the reason, not "said no"
        assert!(
            matches!(&seen[5].last().unwrap().blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("Nobody was asked") && !content.contains("said no"))
        );
        let calls = host.calls.lock().unwrap().clone();
        assert!(calls.contains(&("danger".into(), true)));
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
        let j = host.journal.lock().unwrap().clone();
        for kind in ["user_message", "model_turn", "consent"] {
            assert!(j.iter().any(|(k, _)| k == kind));
        }
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens: 60, .. })));
        // cost known for the priced model id
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { cost_usd: Some(_), .. })));
    }

    /// A note added during a long turn sat at "the builder reads it at its next step" for the whole
    /// turn: only Claude Code's hook claimed notes, and our loop never looked. It now claims them
    /// after a step's tools ran and sends them with the results; a note taken back isn't sent.
    #[test]
    fn a_note_added_during_a_turn_reaches_the_next_step() {
        let dir = tempfile::tempdir().unwrap();
        let notes = crate::rebuild::notes::notes_dir(dir.path());
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let script = Scripted {
            turns: VecDeque::from([look("a"), look("b"), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
            seen: seen.clone(),
        };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "GMK".into(),
            model: Box::new(script),
            local: true,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        crate::rebuild::notes::hand_over(&notes, 1, "make the header blue", None).unwrap();
        crate::rebuild::notes::hand_over(&notes, 2, "never mind", None).unwrap();
        assert!(crate::rebuild::notes::take_back(&notes, 2));
        let cfg = LoopConfig { notes: Some(notes.clone()), ..LoopConfig::default() };
        let mut c = ApiConversation::start(host.clone(), vec![slot], cfg).unwrap();
        c.send("Build it.");
        drain_until_done(&mut c, |e, _| assert!(!matches!(e, AgentEvent::Error { .. }), "{e:?}"));
        let seen = seen.lock().unwrap();
        let after_first = seen[1].last().unwrap();
        assert!(matches!(&after_first.blocks[0], Block::ToolResult { tool_use_id, .. } if tool_use_id == "a"), "the result comes first");
        let told = after_first.text();
        assert!(told.contains("- make the header blue") && !told.contains("never mind"), "{told}");
        assert!(crate::rebuild::notes::was_read(&notes, 1), "the run sees it was read and shows it in the feed");
        assert!(!seen[2].last().unwrap().text().contains("header"), "told once");
        assert!(host.journal.lock().unwrap().iter().any(|(k, v)| k == "notes_read" && v["count"] == 1));
        // The OpenAI-compatible wire: the tool's result, then the note as the person's message.
        let wire = crate::openai::messages_json(after_first, false);
        assert_eq!(wire.len(), 2, "{wire:?}");
        assert!(wire[0]["role"] == "tool" && wire[1]["role"] == "user", "{wire:?}");
    }

    /// A model that can see (`vision`) is sent the pictures its builder reads: the result says so,
    /// the picture follows every result, and each API gets it in its own shape. A builder without
    /// it, a path outside the project, a picture too large and a file that isn't one are told why.
    #[test]
    fn a_builder_that_can_see_is_sent_the_pictures_it_reads() {
        let dir = tempfile::tempdir().unwrap();
        // A real picture: one that doesn't decode is never sent.
        let mut png = Vec::new();
        image::DynamicImage::ImageRgb8(image::RgbImage::new(2, 2)).write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        let png = png.as_slice();
        std::fs::create_dir_all(dir.path().join("reference")).unwrap();
        std::fs::write(dir.path().join("reference/picture-1.png"), png).unwrap();
        std::fs::write(dir.path().join("reference/fake.png"), b"plain text").unwrap();
        let read = |id: &str, path: &str| Block::ToolUse { id: id.into(), name: "build_file_read".into(), input: json!({"path": path}) };
        let run = |pictures: Option<std::path::PathBuf>, uses: Vec<Block>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let script = Scripted {
                turns: VecDeque::from([turn(uses, StopReason::ToolUse), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
                seen: seen.clone(),
            };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "GMK".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host.clone(), vec![slot], LoopConfig { pictures, ..LoopConfig::default() }).unwrap();
            c.send("Look at the reference.");
            drain_until_done(&mut c, |_, _| {});
            let last = seen.lock().unwrap()[1].last().unwrap().clone();
            let calls = host.calls.lock().unwrap().len();
            (last, calls)
        };
        let (sent, calls) = run(Some(dir.path().to_path_buf()), vec![read("a", "reference/picture-1.png"), read("b", "notes.txt")]);
        assert_eq!(calls, 1, "only the text file reaches the engine's tool");
        assert!(matches!(&sent.blocks[0], Block::ToolResult { content, is_error: false, .. } if content.contains("shown to you below")), "{sent:?}");
        assert!(matches!(&sent.blocks[1], Block::ToolResult { tool_use_id, .. } if tool_use_id == "b"), "every result comes before the pictures");
        assert!(
            matches!(&sent.blocks[3], Block::Image { name: path, media_type, .. } if path == "reference/picture-1.png" && media_type == "image/png"),
            "{sent:?}"
        );
        let wire = crate::openai::messages_json(&sent, false);
        assert!(wire[0]["role"] == "tool" && wire[1]["role"] == "tool" && wire[2]["role"] == "user", "{wire:?}");
        let url = wire[2]["content"][1]["image_url"]["url"].as_str().unwrap();
        use base64::Engine as _;
        assert_eq!(url, format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png)));
        let claude = crate::anthropic::message_json(&sent);
        assert!(claude["content"][3]["type"] == "image" && claude["content"][3]["source"]["media_type"] == "image/png", "{claude}");

        let (blind, calls) = run(None, vec![read("a", "reference/picture-1.png")]);
        assert_eq!(calls, 1, "without vision a picture is read as any file");
        assert!(!blind.blocks.iter().any(|b| matches!(b, Block::Image { .. })));

        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.png"), png).unwrap();
        let escape = format!("../{}/secret.png", outside.path().file_name().unwrap().to_string_lossy());
        for (path, why) in [(escape.as_str(), "outside the project"), ("reference/fake.png", "isn't a PNG, JPEG, GIF or WebP")] {
            let (refused, _) = run(Some(dir.path().to_path_buf()), vec![read("a", path)]);
            assert!(matches!(&refused.blocks[0], Block::ToolResult { content, is_error: true, .. } if content.contains(why)), "{path}: {refused:?}");
            assert!(!refused.blocks.iter().any(|b| matches!(b, Block::Image { .. })));
        }
    }

    /// Each picture goes with every request, so only the latest few stay; older ones say where
    /// they were.
    #[test]
    fn only_the_latest_pictures_stay_in_the_conversation() {
        let picture = |n: usize| Block::Image { name: format!("p{n}.png"), media_type: "image/png".into(), data: "AAAA".into() };
        let mut history: Vec<Msg> = (0..6).map(|n| Msg { role: Speaker::User, blocks: vec![picture(n)] }).collect();
        assert_eq!(context::keep_recent_pictures(&mut history), 2);
        assert!(matches!(&history[0].blocks[0], Block::Text { text } if text.contains("p0.png") && text.contains("read it again")));
        assert!(matches!(&history[1].blocks[0], Block::Text { .. }));
        assert!(history[2..].iter().all(|m| matches!(m.blocks[0], Block::Image { .. })));
        assert_eq!(context::keep_recent_pictures(&mut history), 0);
        assert_eq!(context::estimate_tokens(&history[5..]), crate::model::IMAGE_TOKENS, "a picture's size isn't its base64's");
    }

    /// A [`Scripted`] model that also records the tools each request offers.
    struct OfferedTools {
        script: Scripted,
        offered: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl ChatModel for OfferedTools {
        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), stop: &Stop) -> Result<TurnResult, ToolError> {
            self.offered.lock().unwrap().push(req.tools.iter().map(|t| t.name.clone()).collect());
            self.script.turn(req, on_delta, stop)
        }
        fn model(&self) -> String {
            "scripted".into()
        }
    }

    /// A local model called `read` and `build_file_run` (names from other coding agents) and lost
    /// a turn each time. A name we know runs as our tool, with our argument names, and its result
    /// says which tool that was.
    #[test]
    fn another_agents_tool_name_runs_as_ours_and_says_so() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let use_ = |id: &str, name: &str, input: Value| turn(vec![Block::ToolUse { id: id.into(), name: name.into(), input }], StopReason::ToolUse);
        let script = Scripted {
            turns: VecDeque::from([
                use_("a", "Bash", json!({"command": "cargo build", "description": "Build it"})),
                use_("b", "frobnicate", json!({})),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Fake".into(),
            model: Box::new(script),
            local: true,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let mut c = ApiConversation::start(host.clone(), vec![slot], LoopConfig::default()).unwrap();
        c.send("Go");
        let events = drain_until_done(&mut c, |_, _| {});
        assert!(host.calls.lock().unwrap().contains(&("build_command_run".into(), false)), "{:?}", host.calls.lock().unwrap());
        assert!(
            events.iter().any(
                |e| matches!(e, AgentEvent::ToolStarted { tool, input, .. } if tool == "build_command_run" && input == &json!({"command": "cargo build"}))
            ),
            "{events:?}"
        );
        let seen = seen.lock().unwrap();
        let result = |i: usize| match &seen[i].last().unwrap().blocks[0] {
            Block::ToolResult { content, is_error, .. } => (content.clone(), *is_error),
            other => panic!("{other:?}"),
        };
        let (ran, failed) = result(1);
        assert!(!failed && ran.starts_with("(`Bash` isn't a tool here; it ran as build_command_run"), "{ran}");
        let (unknown, failed) = result(2);
        assert!(failed && unknown.contains("No tool named frobnicate"), "{unknown}");
    }

    /// A picked list can miss a tool the model needs. Beside the pick it's offered search_tools,
    /// which finds the tools left out (from any toolset, with their input), and call_tool, which runs
    /// one as if it were called by name: consent, the feed and the result are that tool's.
    #[test]
    fn a_picked_list_reaches_the_tools_it_left_out() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let offered = Arc::new(Mutex::new(Vec::new()));
        let use_ = |id: &str, name: &str, input: Value| turn(vec![Block::ToolUse { id: id.into(), name: name.into(), input }], StopReason::ToolUse);
        let script = Scripted {
            turns: VecDeque::from([
                use_("a", tool_selection::SEARCH_TOOL, json!({"query": "danger"})),
                use_("b", tool_selection::CALL_TOOL, json!({"tool": "danger", "arguments": {}})),
                use_("c", tool_selection::CALL_TOOL, json!({})),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let model = OfferedTools { script, offered: offered.clone() };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Fake".into(),
            model: Box::new(model),
            local: false,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let picked: crate::tool_pick::SharedSelection = Arc::new(Mutex::new(Some(BTreeSet::from(["look".to_string()]))));
        let cfg = LoopConfig { picked_tools: Some(picked), ..LoopConfig::default() };
        let mut c = ApiConversation::start(host.clone(), vec![slot], cfg).unwrap();
        c.send("Go");
        let events = drain_until_done(&mut c, |e, c| {
            if let AgentEvent::ConsentNeeded { call_id, .. } = e {
                c.answer_consent(call_id, true);
            }
        });
        assert_eq!(offered.lock().unwrap()[0], ["call_tool", "look", "search_tools"]);
        let seen = seen.lock().unwrap();
        let result = |i: usize| match &seen[i].last().unwrap().blocks[0] {
            Block::ToolResult { content, is_error, .. } => (content.clone(), *is_error),
            other => panic!("{other:?}"),
        };
        let (found, failed) = result(1);
        let found: Value = serde_json::from_str(&found).unwrap();
        assert!(!failed);
        assert_eq!(found["tools"][0]["id"], "danger", "{found}");
        assert_eq!(found["tools"][0]["offered"], false);
        assert_eq!(found["tools"][0]["toolset"], "runtime");
        assert!(found["tools"][0]["input_schema"].is_object());
        // The Runtime toolset was never enabled: a picked list doesn't need it to be.
        let (ran, failed) = result(2);
        assert!(!failed, "{ran}");
        assert!(host.calls.lock().unwrap().contains(&("danger".into(), true)), "asked for consent, then ran");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::ToolStarted { tool, .. } if tool == "danger")), "{events:?}");
        let (refused, failed) = result(3);
        assert!(failed && refused.contains("search_tools"), "{refused}");
    }

    /// #399: a model that never gets its code to compile kept going for 400 steps and 9.4M tokens.
    /// A step stops after [`MAX_FAILED_BUILDS`] failed build commands in a row, says why, and keeps
    /// what was done; a build that succeeds starts the count again.
    #[test]
    fn a_step_stops_after_many_failed_builds_in_a_row() {
        let build = |ok: bool, n: usize| {
            turn(vec![Block::ToolUse { id: format!("b{n}"), name: BUILD_COMMAND_TOOL.into(), input: json!({"ok": ok}) }], StopReason::ToolUse)
        };
        let run = |turns: Vec<Result<TurnResult, ToolError>>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let script = Scripted { turns: VecDeque::from(turns), seen: Arc::default() };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(script),
                local: false,
                effort: None,
                max_turns: 400,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            drain_until_done(&mut c, |_, _| {})
        };
        let n = MAX_FAILED_BUILDS as usize;
        // All failing: stopped at the limit with a reason, not by running out of script.
        let events = run((0..n + 5).map(|i| build(false, i)).collect());
        let stopped = events.iter().find_map(|e| match e {
            AgentEvent::Error { message, .. } => Some(message.clone()),
            _ => None,
        });
        assert!(stopped.as_deref().is_some_and(|m| m.contains(&format!("failed {n} times in a row"))), "{stopped:?}");
        assert_eq!(events.iter().filter(|e| matches!(e, AgentEvent::ToolFinished { .. })).count(), n, "no more builds after the limit");
        // A success in between starts the count again: the same number of failures, split, goes on.
        let mut turns: Vec<_> = (0..n - 1).map(|i| build(false, i)).collect();
        turns.push(build(true, 99));
        turns.extend((0..n - 1).map(|i| build(false, 100 + i)));
        turns.push(turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn));
        let events = run(turns);
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
    }

    /// A reply that ends announcing a step ("…and re-running:") with no call is asked to make it,
    /// not taken as done; one that ends otherwise is done, and after [`MAX_ANNOUNCED`] in a row the
    /// step ends as before.
    #[test]
    fn a_reply_announcing_a_step_without_a_call_is_asked_to_make_it() {
        assert!(announces_a_step("Fixing an ambiguity and re-running:\n"));
        assert!(announces_a_step("Now the **trap entry**:"));
        assert!(!announces_a_step("All done: SysBench matches."));
        assert!(!announces_a_step("Done."));
        let said = |t: &str| turn(vec![Block::Text { text: t.into() }], StopReason::EndTurn);
        let run = |turns: Vec<Result<TurnResult, ToolError>>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen: Arc<Mutex<Vec<Vec<Msg>>>> = Arc::default();
            let script = Scripted { turns: VecDeque::from(turns), seen: seen.clone() };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 50,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            drain_until_done(&mut c, |_, _| {});
            let n = seen.lock().unwrap().len();
            (n, seen)
        };
        let look = turn(vec![Block::ToolUse { id: "a".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let (asked, seen) = run(vec![said("Re-running the probe:"), look, said("It matches.")]);
        assert_eq!(asked, 3, "asked again, made the call, then finished");
        assert!(seen.lock().unwrap()[1].last().is_some_and(|m| m.text().contains("made no tool call")));
        let (asked, _) = run(vec![said("Done.")]);
        assert_eq!(asked, 1, "an ordinary ending ends the step");
        let (asked, _) = run((0..10).map(|i| said(&format!("Step {i}:"))).collect());
        assert_eq!(asked as u32, MAX_ANNOUNCED + 1, "not forever");
    }

    /// The System 6 builder wrote a script it meant to run and then sent an empty reply (3 tokens,
    /// no words, no call); taken as done, the build went to a check round in the middle of its
    /// measurement. An empty reply is asked to carry on, a few times in a row at most, and the
    /// empty message never reaches the next request.
    #[test]
    fn an_empty_reply_is_asked_to_carry_on() {
        let empty = || turn(vec![], StopReason::EndTurn);
        let said = |t: &str| turn(vec![Block::Text { text: t.into() }], StopReason::EndTurn);
        let run = |turns: Vec<Result<TurnResult, ToolError>>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen: Arc<Mutex<Vec<Vec<Msg>>>> = Arc::default();
            let script = Scripted { turns: VecDeque::from(turns), seen: seen.clone() };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 50,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            drain_until_done(&mut c, |_, _| {});
            let n = seen.lock().unwrap().len();
            (n, seen)
        };
        let look = turn(vec![Block::ToolUse { id: "a".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let (asked, seen) = run(vec![look, empty(), said("Measured: 17 KB.")]);
        assert_eq!(asked, 3, "asked again after the empty reply, then finished");
        let second = seen.lock().unwrap()[2].clone();
        assert!(second.last().is_some_and(|m| m.role == Speaker::User && m.text().contains("Your reply was empty")), "{second:?}");
        assert!(second.iter().all(|m| !(m.role == Speaker::Assistant && m.blocks.is_empty())), "no empty message is sent: {second:?}");
        let (asked, _) = run((0..10).map(|_| empty()).collect());
        assert_eq!(asked as u32, MAX_EMPTY + 1, "not forever");
    }

    /// A reply cut off at the output limit with no tool call is asked to carry on, not taken as the
    /// end of the step (a builder's step then went to a check round half done); after
    /// [`MAX_CUT_OFFS`] in a row the step ends as before, and a reply that isn't cut off resets it.
    #[test]
    fn a_reply_cut_off_at_the_limit_is_asked_to_carry_on() {
        let cut = |t: &str| turn(vec![Block::Text { text: t.into() }], StopReason::MaxTokens);
        let run = |turns: Vec<Result<TurnResult, ToolError>>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen: Arc<Mutex<Vec<Vec<Msg>>>> = Arc::default();
            let script = Scripted { turns: VecDeque::from(turns), seen: seen.clone() };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 50,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            let events = drain_until_done(&mut c, |_, _| {});
            let asked = seen.lock().unwrap().len();
            (events, asked, seen)
        };
        let status = |events: &[AgentEvent], want: &str| events.iter().filter(|e| matches!(e, AgentEvent::Status { text } if text.contains(want))).count();
        // Cut off once, then finished: the model is asked again and told why.
        let (events, asked, seen) = run(vec![cut("Planning the Enqueue"), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]);
        assert_eq!(asked, 2, "asked to carry on");
        assert_eq!(status(&events, "asking it to carry on"), 1);
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
        let second = seen.lock().unwrap()[1].clone();
        assert!(second.last().is_some_and(|m| m.text().contains("cut off at the output limit")), "{second:?}");
        // Cut off every time: the step ends after the limit, as before.
        let (events, asked, _) = run((0..10).map(|i| cut(&format!("part {i}"))).collect());
        assert_eq!(asked as u32, MAX_CUT_OFFS + 1);
        assert_eq!(status(&events, "was cut off"), 1);
        // A reply that isn't cut off starts the count again.
        let look = turn(vec![Block::ToolUse { id: "a".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let (_, asked, _) = run(vec![cut("a"), cut("b"), look, cut("c"), cut("d"), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]);
        assert_eq!(asked, 6, "all six replies were asked for");
    }

    /// Each request's thinking level and messages.
    type LevelsSeen = Arc<Mutex<Vec<(Option<Effort>, Vec<Msg>)>>>;

    /// Replies from a script, recording each request's thinking level and messages.
    struct ScriptedLevels {
        turns: VecDeque<Result<TurnResult, ToolError>>,
        seen: LevelsSeen,
        keeps_level: bool,
    }

    impl ChatModel for ScriptedLevels {
        fn turn(&mut self, req: &TurnRequest<'_>, _on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.seen.lock().unwrap().push((req.reasoning, req.messages.to_vec()));
            self.turns.pop_front().unwrap_or_else(|| Err(ToolError::internal("script ended")))
        }
        fn model(&self) -> String {
            "scripted-levels".into()
        }
        fn keeps_thinking_level(&self) -> bool {
            self.keeps_level
        }
    }

    /// A reply that spends the whole output limit thinking (Qwen4 on a 68020 jump table: 32,000
    /// reasoning tokens, no word) is asked again once with less thinking, told why, and left out of
    /// the conversation; the request after that goes back to the usual level.
    #[test]
    fn a_reply_that_only_thought_is_asked_again_with_less_thinking_then_the_level_returns() {
        let thought =
            || turn(vec![Block::Thinking { thinking: "Let me re-decode the branch opcode…".into(), signature: String::new() }], StopReason::MaxTokens);
        let look = || turn(vec![Block::ToolUse { id: "a".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let done = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        let run_on = |turns: Vec<Result<TurnResult, ToolError>>, reasoning: Option<Effort>, keeps_level: bool| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen: LevelsSeen = Arc::default();
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(ScriptedLevels { turns: VecDeque::from(turns), seen: seen.clone(), keeps_level }),
                local: true,
                effort: None,
                max_turns: 50,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let cfg = LoopConfig { beginner: true, reasoning, ..LoopConfig::default() };
            let mut c = ApiConversation::start(host, vec![slot], cfg).unwrap();
            c.send("decompile f4");
            let events = drain_until_done(&mut c, |_, _| {});
            let seen = seen.lock().unwrap().clone();
            (events, seen)
        };
        let run = |turns, reasoning| run_on(turns, reasoning, false);
        let (events, seen) = run(vec![thought(), look(), done()], None);
        let levels: Vec<_> = seen.iter().map(|(r, _)| *r).collect();
        assert_eq!(levels, [None, Some(Effort::Low), None], "low for the retry only, then the backend's own again");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("less thinking"))));
        let retry = &seen[1].1;
        assert!(retry.last().is_some_and(|m| m.role == Speaker::User && m.text().contains("spent the whole output limit thinking")), "{retry:?}");
        assert!(retry.iter().all(|m| m.role != Speaker::Assistant), "the thinking-only reply isn't sent back: {retry:?}");
        // A level the loop chose itself is the one it returns to.
        let (_, seen) = run(vec![thought(), look(), done()], Some(Effort::Xhigh));
        let levels: Vec<_> = seen.iter().map(|(r, _)| *r).collect();
        assert_eq!(levels, [Some(Effort::Xhigh), Some(Effort::Low), Some(Effort::Xhigh)]);
        // Already low: nothing lower is asked for, and it still stops after the usual limit.
        let (_, seen) = run((0..10).map(|_| thought()).collect(), Some(Effort::Low));
        assert_eq!(seen.len() as u32, MAX_CUT_OFFS + 1, "not forever");
        assert!(seen.iter().all(|(r, _)| *r == Some(Effort::Low)), "{:?}", seen.iter().map(|(r, _)| *r).collect::<Vec<_>>());
        // A server whose cache needs the level unchanged (Qwen4's template puts it first) is told
        // to think less, at the same level.
        let (_, seen) = run_on(vec![thought(), look(), done()], Some(Effort::Medium), true);
        assert!(seen.iter().all(|(r, _)| *r == Some(Effort::Medium)), "{:?}", seen.iter().map(|(r, _)| *r).collect::<Vec<_>>());
        assert!(seen[1].1.last().is_some_and(|m| m.text().contains("spent the whole output limit thinking")));
    }

    /// Each model request in a turn is followed by the turn's tokens so far and the request's size,
    /// so a long turn's usage is known before it ends.
    #[test]
    fn each_step_reports_the_turns_usage_so_far() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let look = turn(vec![Block::ToolUse { id: "a".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let script = Scripted { turns: VecDeque::from([look, turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]), seen: Arc::default() };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "GMK".into(),
            model: Box::new(script),
            local: true,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let mut c = ApiConversation::start(host, vec![slot], LoopConfig::default()).unwrap();
        c.send("go");
        let events = drain_until_done(&mut c, |_, _| {});
        let steps: Vec<(u64, u64, u64)> = events
            .iter()
            .filter_map(|e| {
                if let AgentEvent::Progress { input_tokens, output_tokens, context_tokens } = e {
                    Some((*input_tokens, *output_tokens, *context_tokens))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(steps, [(10, 5, 10), (20, 10, 10)], "after each request, the turn so far");
    }

    /// The lz4 run: the model's server was restarted mid-answer and the build waited on the dead
    /// request. A request that went silent is asked again (twice at most), saying so; a third
    /// silence fails the turn with the reason.
    #[test]
    fn a_request_that_went_silent_is_asked_again() {
        let silent = || Err(crate::http::went_silent(Duration::from_secs(600), true));
        let run = |turns: Vec<Result<TurnResult, ToolError>>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let script = Scripted { turns: VecDeque::from(turns), seen: Arc::default() };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "GMK".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig::default()).unwrap();
            c.send("go on");
            drain_until_done(&mut c, |_, _| {})
        };
        let events = run(vec![silent(), silent(), turn(vec![Block::Text { text: "back".into() }], StopReason::EndTurn)]);
        let said: Vec<String> = events.iter().filter_map(|e| if let AgentEvent::Status { text } = e { Some(text.clone()) } else { None }).collect();
        assert_eq!(said.iter().filter(|t| t.contains("sent nothing for 10 minutes") && t.contains("Asking again")).count(), 2, "{said:?}");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "back")));
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));
        let events = run(vec![silent(), silent(), silent()]);
        let failed = events.iter().find_map(|e| if let AgentEvent::Error { message, .. } = e { Some(message.clone()) } else { None });
        assert!(failed.is_some_and(|m| m.contains("sent nothing")), "the third silence fails the turn");
    }

    /// A note the person adds while an API-backend builder works reaches it at its next step,
    /// after that step's tool results, and is claimed so the build doesn't send it again after
    /// the turn. Without a notes folder the note waits.
    #[test]
    fn a_note_reaches_an_api_builder_between_tool_calls() {
        use crate::rebuild::notes;
        let run = |dir: Option<std::path::PathBuf>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen: Arc<Mutex<Vec<Vec<Msg>>>> = Arc::default();
            let turns = VecDeque::from([
                turn(vec![Block::ToolUse { id: "b1".into(), name: BUILD_COMMAND_TOOL.into(), input: json!({"ok": true}) }], StopReason::ToolUse),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]);
            let slot = ModelSlot {
                stall: None,
                compact: None,
                name: "Fake".into(),
                model: Box::new(Scripted { turns, seen: seen.clone() }),
                local: false,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                tools: Default::default(),
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { notes: dir, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            drain_until_done(&mut c, |_, _| {});
            let last = seen.lock().unwrap().get(1).and_then(|m| m.last().cloned()).expect("a second request");
            last.blocks
        };
        let d = tempfile::tempdir().unwrap();
        let dir = notes::notes_dir(d.path());
        notes::hand_over(&dir, 7, "make it blue", None).unwrap();
        let blocks = run(Some(dir.clone()));
        assert!(matches!(&blocks[0], Block::ToolResult { tool_use_id, .. } if tool_use_id == "b1"), "the result comes first: {blocks:?}");
        assert!(matches!(&blocks[1], Block::Text { text } if text.contains("- make it blue") && text.contains("while you were working")), "{blocks:?}");
        assert!(notes::was_read(&dir, 7), "claimed, so it goes to the feed and not into the next message");
        // Nothing waiting: the results alone.
        assert_eq!(run(Some(dir.clone())).len(), 1);
        // No folder (a chat, the extractor): a waiting note stays for after the turn.
        notes::hand_over(&dir, 8, "add a footer", None).unwrap();
        assert_eq!(run(None).len(), 1);
        assert!(!notes::was_read(&dir, 8));
    }

    #[test]
    fn the_build_tool_the_limit_counts_exists() {
        let e = craft_anything_engine::Engine::new(craft_anything_engine::testing::session());
        assert!(e.registry().get(BUILD_COMMAND_TOOL).is_some_and(|s| !s.effects.is_empty()));
    }

    /// A long conversation is summarised, saved after every message, and resumed in its mode.
    #[test]
    fn a_long_conversation_is_summarised_kept_and_resumed() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("transcript.json");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let mut summary = turn(vec![Block::Text { text: "Made index.html; the menu is left.".into() }], StopReason::EndTurn).unwrap();
        summary.usage = Usage { input_tokens: 30, output_tokens: 4, cache_read_tokens: 7, cache_write_tokens: 3 };
        let script = Scripted {
            turns: VecDeque::from([look("a"), look("b"), Ok(summary), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
            seen: seen.clone(),
        };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Fake".into(),
            model: Box::new(script),
            local: false,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        // Ordinary turns report 10 input tokens, over this budget, so room is made before the third.
        let cfg = || LoopConfig {
            transcript: Some(path.clone()),
            context_tokens: 5,
            prices: BTreeMap::from([(
                "claude-opus-5-5".into(),
                crate::config::Price { input_per_mtok: 1.0, output_per_mtok: 2.0, cache_read_per_mtok: Some(0.25), cache_write_per_mtok: Some(0.5) },
            )]),
            ..LoopConfig::default()
        };
        let mut c = ApiConversation::start(host.clone(), vec![slot], cfg()).unwrap();
        assert!(!c.resumed());
        c.send("Build it");
        let events = drain_until_done(&mut c, |_, _| {});
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 4, "two steps, the summary, the last step");
            assert!(seen[2].last().unwrap().text().contains("summary of the work so far"), "the summary request");
            assert!(seen[3][0].text().contains("Made index.html"), "the summary replaced the oldest part");
            assert!(seen[3].len() < seen[1].len() + 2);
        }
        assert!(
            // Cached tokens count as input (R5.4: Ollama 0.40 reports them, and usage.json left them out).
            matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens: 70, output_tokens: 19, cost_usd: Some(cost), .. }) if (cost - 0.00010125).abs() < 1e-12),
            "{events:?}"
        );
        {
            let journal = host.journal.lock().unwrap();
            assert!(journal.iter().any(|(kind, _)| kind == "context"));
            let turns: Vec<_> = journal.iter().filter(|(kind, _)| kind == "model_turn").map(|(_, entry)| entry).collect();
            assert_eq!(turns.len(), 4, "all model calls, including the summary, are journaled");
            let summary = turns.iter().find(|entry| entry["purpose"] == "context_summary").unwrap();
            assert_eq!(summary["input_tokens"], 30);
            assert_eq!(summary["output_tokens"], 4);
            assert_eq!(summary["cache_read_tokens"], 7);
            assert_eq!(summary["cache_write_tokens"], 3);
            assert_eq!(summary["effort"], "low");
            assert!((turns.iter().map(|entry| entry["cost_usd"].as_f64().unwrap()).sum::<f64>() - 0.00010125).abs() < 1e-12);
        }
        // A new conversation with the same file continues it.
        let seen2 = Arc::new(Mutex::new(Vec::new()));
        let script = Scripted { turns: VecDeque::from([turn(vec![Block::Text { text: "blue now".into() }], StopReason::EndTurn)]), seen: seen2.clone() };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Fake".into(),
            model: Box::new(script),
            local: false,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        let mut c = ApiConversation::start(host, vec![slot], LoopConfig { transcript: Some(path.clone()), deep: true, ..LoopConfig::default() }).unwrap();
        assert!(c.resumed());
        c.send("Make it blue");
        drain_until_done(&mut c, |_, _| {});
        let seen2 = seen2.lock().unwrap();
        assert!(seen2[0][0].text().contains("Made index.html") && seen2[0].last().unwrap().text().contains("Make it blue"));
        assert!(crate::context::load(&path, true).unwrap().last().unwrap().text().contains("blue now"), "kept after every message");
    }

    /// A host whose investigation is whatever it holds now.
    struct Investigating(Mutex<String>);

    impl ToolHost for Investigating {
        fn tools(&self, _enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
            Vec::new()
        }
        fn toolset_of(&self, _id: &str) -> Option<Toolset> {
            Some(Toolset::Core)
        }
        fn call(&self, _id: &str, _input: Value, _consent: bool, _c: CancelToken) -> Result<ToolOutput, ToolError> {
            Ok(ToolOutput::Value(json!({})))
        }
        fn journal(&self, _kind: &str, _entry: Value) {}
        fn investigation(&self) -> String {
            self.0.lock().unwrap().clone()
        }
        fn clean_room(&self) -> bool {
            false
        }
        fn title(&self, id: &str) -> String {
            id.into()
        }
    }

    /// The FDNY builder on Qwen4 waited 18 minutes after each resume: the system prompt, which
    /// holds the investigation, was written afresh from one that had grown, so the start of the
    /// request changed and the server read the whole conversation again. A resumed conversation
    /// is sent with the prompt it had.
    #[test]
    fn a_resumed_conversation_keeps_its_system_prompt_when_the_investigation_grew() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transcript.json");
        let host = Arc::new(Investigating(Mutex::new("{\"findings\": 1}".into())));
        let run = |host: Arc<Investigating>, words: &str| -> String {
            let seen: Requests = Arc::default();
            let model = RequestLog { turns: VecDeque::from([turn(vec![Block::Text { text: "ok".into() }], StopReason::EndTurn)]), seen: seen.clone() };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(model),
                local: false,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { transcript: Some(path.clone()), deep: true, ..LoopConfig::default() }).unwrap();
            c.send(words);
            drain_until_done(&mut c, |_, _| {});
            seen.lock().unwrap()[0].0.clone()
        };
        let first = run(host.clone(), "Build it");
        assert!(first.contains("\"findings\": 1"), "the prompt holds the investigation");
        *host.0.lock().unwrap() = "{\"findings\": 2}".into();
        assert_eq!(run(host.clone(), "Carry on"), first, "the same prompt after a resume");
        // A new conversation is written from the investigation as it is now.
        crate::context::forget(&path);
        assert!(run(host, "Start again").contains("\"findings\": 2"));
    }

    #[test]
    fn summary_accounting_keeps_unknown_prices_and_failed_calls_distinct() {
        for (local, failed) in [(false, false), (true, false), (false, true)] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let summary = if failed {
                Err(ToolError::internal("summary unavailable"))
            } else {
                let mut result = turn(vec![Block::Text { text: String::new() }], StopReason::EndTurn).unwrap();
                result.model = "unpriced-fixture-model".into();
                Ok(result)
            };
            let script = Scripted {
                turns: VecDeque::from([look("a"), look("b"), summary, turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
                seen: seen.clone(),
            };
            let slot = ModelSlot {
                tools: Default::default(),
                name: "Fake".into(),
                model: Box::new(script),
                local,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                compact: None,
                stall: None,
            };
            let mut c = ApiConversation::start(host.clone(), vec![slot], LoopConfig { context_tokens: 5, ..LoopConfig::default() }).unwrap();
            c.send("Build it");
            let events = drain_until_done(&mut c, |_, _| {});
            assert_eq!(seen.lock().unwrap().len(), 4, "the summary was attempted");
            let Some(AgentEvent::TurnDone { input_tokens, output_tokens, cost_usd, .. }) = events.last() else { panic!("{events:?}") };
            assert_eq!((*input_tokens, *output_tokens), if failed { (30, 15) } else { (40, 20) });
            if local {
                assert_eq!(*cost_usd, Some(0.0));
            } else if failed {
                assert!(cost_usd.is_some(), "a failed call supplies no usage or unknown price");
            } else {
                assert_eq!(*cost_usd, None, "the successful summary's unknown price makes the total unknown");
            }
            let journal = host.journal.lock().unwrap();
            assert_eq!(journal.iter().filter(|(kind, _)| kind == "model_turn").count(), if failed { 3 } else { 4 });
        }
    }

    /// A huge backend budget can trim a kept conversation without overflow.
    #[test]
    fn a_large_backend_budget_can_trim_without_overflow() {
        let budget = i64::MAX as u64;
        let dir = tempfile::tempdir().unwrap();
        let transcript = dir.path().join("transcript.json");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut history = vec![
            Msg::user_text("Build it"),
            Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] },
            Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(1000), is_error: false }] },
        ];
        for _ in 0..context::KEEP_RECENT / 2 {
            history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
            history.push(Msg::user_text("continue"));
        }
        context::save(&transcript, &history, true).unwrap();
        let mut first = turn(vec![Block::ToolUse { id: "new".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse).unwrap();
        first.usage.input_tokens = budget + 1;
        let script = Scripted { turns: VecDeque::from([Ok(first), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]), seen: seen.clone() };
        let slot = ModelSlot {
            tools: Default::default(),
            name: "Large".into(),
            model: Box::new(script),
            local: false,
            effort: None,
            max_turns: 5,
            context_tokens: budget,
            compact: None,
            stall: None,
        };
        let mut conversation =
            ApiConversation::start(host.clone(), vec![slot], LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
        assert!(conversation.resumed());
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |event, _| {
            assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}");
        });
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "trimming made enough room without a summary call");
        assert!(matches!(&seen[1][2].blocks[0], Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "old" && content.len() < 1000));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, entry)| kind == "context" && entry["budget"] == budget && entry["blocks"] == 1));
    }

    /// The xv6 builder fixed the cause in H8, then left H8 open for hours: finishing a step with
    /// open entries in the record says which, so the record stays true.
    #[test]
    fn open_entries_are_read_from_the_record_as_written() {
        let record = "# Hypotheses\n\nWorking notes, not facts: …\n\n- H1 [ruled out] wrong stack pointer\n  - ruled out: sp=0x3fe0\n- H8 [open] stvec set PC-relative from the trampoline\n- H9 [confirmed] same cause\n- H10 [reopened] sleep forgets its lock\n";
        assert_eq!(open_hypotheses(record), ["H8 stvec set PC-relative from the trampoline", "H10 sleep forgets its lock"]);
        assert!(open_hypotheses("no record").is_empty());
    }

    /// The xv6 builder spent hours on its boot step and went back to a cause it had ruled out: a
    /// step current for STEP_NUDGE_AFTER is reminded to keep (and doubt) a record of hypotheses,
    /// again after as long, and a new current step starts the count again.
    #[test]
    fn a_long_step_is_reminded_to_keep_a_record_it_can_doubt() {
        let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
        let call = |name: &str, input: Value| vec![("c".to_string(), name.to_string(), input)];
        let todo = |c: &str, s: &str| json!({"content": c, "status": s});
        let start = Instant::now();
        assert!(agent.step_reminder(start + STEP_NUDGE_AFTER * 3).is_none(), "off unless it's a builder");
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        assert!(agent.step_reminder(start + STEP_NUDGE_AFTER * 3).is_none(), "no checklist, no current step");
        agent.work_nudges(&call("build_checklist", json!({"todos": [todo("Boot to the shell", "in_progress")]})));
        assert!(agent.step_reminder(start).is_none(), "the count starts");
        assert!(agent.step_reminder(start + STEP_NUDGE_AFTER - Duration::from_secs(1)).is_none());
        let told = agent.step_reminder(start + STEP_NUDGE_AFTER).unwrap();
        assert!(told.contains("\"Boot to the shell\" for 45 minutes") && told.contains("build_hypothesis_note"), "{told}");
        assert!(told.contains("not facts") && told.contains("reopen it"), "the record can be wrong: {told}");
        assert!(agent.step_reminder(start + STEP_NUDGE_AFTER + Duration::from_secs(60)).is_none(), "not again at once");
        assert!(agent.step_reminder(start + STEP_NUDGE_AFTER * 2).unwrap().contains("for 90 minutes"));
        // The next step is current: counted from now.
        let later = start + STEP_NUDGE_AFTER * 2;
        agent.work_nudges(&call("build_checklist", json!({"todos": [todo("Boot to the shell", "completed"), todo("Run the commands", "in_progress")]})));
        assert!(agent.step_reminder(later).is_none());
        assert!(agent.step_reminder(later + STEP_NUDGE_AFTER).unwrap().contains("\"Run the commands\""));
        // The record is kept through compaction word for word, labelled as working notes.
        let block = crate::compact::hypotheses_block("- H1 [ruled out] wrong stack pointer\n  - ruled out: sp=0x3fe0", crate::compact::REFERENCE_LIMIT);
        assert!(block.contains("sp=0x3fe0") && block.contains("reopen an entry"), "{block}");
    }

    /// The System 6 builder took step 8 to 0 differing pixels, ticked it off, and an hour later
    /// had committed nothing: a build with a git repository is reminded to commit when a step is
    /// finished, once for that step, never for steps already done in the first list it sees (a
    /// restart), and not at all without a repository.
    #[test]
    fn a_finished_step_is_reminded_to_commit_its_work() {
        let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        let todo = |c: &str, s: &str| json!({"content": c, "status": s});
        let list = |todos: Vec<Value>| vec![("c".to_string(), "build_checklist".to_string(), json!({"todos": todos}))];
        let commit = |told: &[String]| told.iter().filter(|t| t.contains("commit it now")).cloned().collect::<Vec<_>>();
        // No repository: nothing.
        agent.work_nudges(&list(vec![todo("Step 8", "in_progress")]));
        assert!(commit(&agent.work_nudges(&list(vec![todo("Step 8", "completed"), todo("Step 9", "in_progress")]))).is_empty());
        // With one, after a restart: the first list's finished steps are old news.
        agent.cfg.commit_to = Some("rebuild/".into());
        agent.checklist.clear();
        assert!(commit(&agent.work_nudges(&list(vec![todo("Step 8", "completed"), todo("Step 9", "in_progress")]))).is_empty());
        let told = commit(&agent.work_nudges(&list(vec![todo("Step 8", "completed"), todo("Step 9", "completed"), todo("Step 10", "in_progress")])));
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("\"Step 9\"") && told[0].contains("rebuild/") && told[0].contains("temporary probes"), "{told:?}");
        assert!(
            commit(&agent.work_nudges(&list(vec![todo("Step 8", "completed"), todo("Step 9", "completed"), todo("Step 10", "in_progress")]))).is_empty(),
            "once"
        );
        // Which folder is the builder's repository.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(builder_repo(dir.path()), None);
        std::fs::create_dir_all(dir.path().join("rebuild/.git")).unwrap();
        assert_eq!(builder_repo(dir.path()).as_deref(), Some("rebuild/"));
    }

    /// FDNY's builder edited one function's C 15 times without building it: after
    /// MATCH_BUILD_NUDGE_WRITES writes to a split's files with no hybrid build, it's told to build;
    /// a build starts the count again, and writes elsewhere don't count.
    #[test]
    fn a_matching_builder_is_told_to_build_after_unbuilt_edits() {
        let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        let code_dir = agent.cfg.code_dir.clone().unwrap_or_else(|| "app/".into());
        let call = |name: &str, input: Value| vec![("c".to_string(), name.to_string(), input)];
        let edit = call("build_file_write", json!({"path": format!("{code_dir}match/p.exe/src/SArray.h"), "content": "x"}));
        let told = |v: &[String]| v.iter().any(|t| t == MATCH_BUILD_NUDGE);
        // Outside small model mode a builder is trusted to build when it chooses.
        for _ in 0..MATCH_BUILD_NUDGE_WRITES * 2 {
            assert!(!told(&agent.work_nudges(&edit)), "not in small model mode");
        }
        agent.cfg.small_model = true;
        for _ in 1..MATCH_BUILD_NUDGE_WRITES {
            assert!(!told(&agent.work_nudges(&edit)));
        }
        agent.work_nudges(&call("native_reasm_hybrid", json!({"folder": "x"})));
        agent.work_nudges(&call("build_file_write", json!({"path": format!("{code_dir}src/main.c"), "content": "x"})));
        for _ in 1..MATCH_BUILD_NUDGE_WRITES {
            assert!(!told(&agent.work_nudges(&edit)), "a build starts the count again");
        }
        assert!(told(&agent.work_nudges(&edit)));
    }

    /// The guards written for FDNY's small model hold back the same read made again only in small
    /// model mode: a larger model's reads run as asked.
    #[test]
    fn the_same_read_again_is_held_back_only_in_small_model_mode() {
        let read_four_times = |small: bool| {
            let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
            agent.cfg.small_model = small;
            let mut answers = Vec::new();
            for i in 0..4 {
                let uses = vec![(format!("r{i}"), "build_file_read".to_string(), json!({"path": crate::compact::FACTS_FILE}))];
                agent.history.push(Msg {
                    role: Speaker::Assistant,
                    blocks: uses.iter().map(|(id, name, input)| Block::ToolUse { id: id.clone(), name: name.clone(), input: input.clone() }).collect(),
                });
                let out = agent.run_tools(&uses);
                answers.extend(out.iter().filter_map(|b| match b {
                    Block::ToolResult { content, .. } => Some(content.clone()),
                    _ => None,
                }));
                agent.history.push(Msg { role: Speaker::User, blocks: out });
            }
            answers
        };
        let answered = |a: &[String]| a.iter().filter(|c| c.contains("Zombie sight")).count();
        assert_eq!(answered(&read_four_times(false)), 4, "every read runs");
        assert!(answered(&read_four_times(true)) < 4, "rereads are pointed back to");
    }

    /// The lz4 run: 106 calls in three hours before the first line of Rust, and a checklist that
    /// said step 1 while step 3's files were written. A builder is told after STUDY_NUDGE_CALLS
    /// calls in a row with nothing written to app/, and when it writes a later step's file while an
    /// earlier step is current (once per step), directly or through call_tool.
    #[test]
    fn a_builder_is_nudged_to_build_and_to_move_its_plan() {
        let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
        let call = |name: &str, input: Value| vec![("c".to_string(), name.to_string(), input)];
        let look = call("native_strings_find", json!({"text": "Usage"}));
        assert!(agent.work_nudges(&look).is_empty(), "off unless it's a builder");
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        for _ in 1..STUDY_NUDGE_CALLS {
            assert!(agent.work_nudges(&look).is_empty());
        }
        let told = agent.work_nudges(&look);
        assert!(told.len() == 1 && told[0].contains("40 tool calls in a row") && told[0].contains("scratch/FACTS.md"), "{told:?}");
        // A write to app/ starts the count again.
        agent.work_nudges(&call("build_file_write", json!({"path": "app/accuracy/symbols.md", "content": ""})));
        for _ in 1..STUDY_NUDGE_CALLS {
            assert!(agent.work_nudges(&look).is_empty());
        }
        let todo = |c: &str, s: &str| json!({"content": c, "status": s});
        let plan = json!({"todos": [todo("Symbol analysis", "in_progress"), todo("Interface analysis", "pending"), todo("Routine analysis", "pending"), todo("Build the Rust program", "pending")]});
        agent.work_nudges(&call("call_tool", json!({"tool": "build_checklist", "arguments": plan})));
        assert!(agent.work_nudges(&call("build_file_write", json!({"path": "app/accuracy/symbols.md"}))).is_empty(), "the current step's file");
        let moved = agent.work_nudges(&call("build_file_edit", json!({"path": "app/accuracy/routines.json"})));
        assert!(moved.len() == 1 && moved[0].contains("\"Routine analysis\"") && moved[0].contains("\"Symbol analysis\" as the current step"), "{moved:?}");
        assert!(agent.work_nudges(&call("build_file_edit", json!({"path": "app/accuracy/routines.json"}))).is_empty(), "once");
        let code = agent.work_nudges(&call("build_file_write", json!({"path": "app/src/main.rs"})));
        assert!(code.len() == 1 && code[0].contains("\"Build the Rust program\""), "{code:?}");
        let done = json!({"todos": [todo("Symbol analysis", "completed"), todo("Interface analysis", "completed"), todo("Routine analysis", "completed"), todo("Build the Rust program", "in_progress")]});
        agent.work_nudges(&call("build_checklist", done));
        assert!(agent.work_nudges(&call("build_file_write", json!({"path": "app/src/block.rs"}))).is_empty());
    }

    /// The System 6 builder writes its code in rebuild/ (an OS project has no app/), mostly with
    /// build_files_edit: it was told 286 times it had written nothing in app/, while its real edits
    /// never reset the count. The reminder names the builder's own folder, and a write there, by any
    /// of the write tools, starts the count again.
    #[test]
    fn the_study_reminder_counts_the_builders_own_folder_and_every_write_tool() {
        let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        agent.cfg.code_dir = Some("rebuild/".into());
        let call = |name: &str, input: Value| vec![("c".to_string(), name.to_string(), input)];
        let look = call("build_file_read", json!({"path": "rebuild/src/finder/src/window.rs"}));
        let almost = |agent: &mut AgentLoop| {
            for _ in 1..STUDY_NUDGE_CALLS {
                assert!(agent.work_nudges(&look).is_empty());
            }
        };
        almost(&mut agent);
        let told = agent.work_nudges(&look);
        assert!(told.len() == 1 && told[0].contains("without writing anything in rebuild/") && !told[0].contains("app/"), "{told:?}");
        // A write in rebuild/ is building, by a multi-file edit's own paths, its shared path, or a write.
        for (name, input) in [
            ("build_files_edit", json!({"edits": [{"path": "rebuild\\src\\finder\\toolbox.c", "old_text": "a", "new_text": "b"}]})),
            ("build_files_edit", json!({"path": "rebuild/src/finder/src/window.rs", "edits": [{"old_text": "a", "new_text": "b"}]})),
            ("build_file_edit", json!({"path": "rebuild/build.sh", "old_text": "a", "new_text": "b"})),
            ("build_file_write", json!({"path": "rebuild/notes.txt", "content": ""})),
        ] {
            almost(&mut agent);
            assert!(agent.work_nudges(&call(name, input.clone())).is_empty(), "{input} resets the count");
        }
        // Notes aren't building, nor is app/ in a project whose code is in rebuild/.
        almost(&mut agent);
        assert_eq!(agent.work_nudges(&call("build_file_write", json!({"path": "app/x.rs", "content": ""}))).len(), 1);
        // Which folder is the builder's.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(builder_code_dir(dir.path()), None, "app/, the default, when there's neither");
        std::fs::create_dir_all(dir.path().join("rebuild")).unwrap();
        assert_eq!(builder_code_dir(dir.path()).as_deref(), Some("rebuild/"));
        std::fs::create_dir_all(dir.path().join("app")).unwrap();
        assert_eq!(builder_code_dir(dir.path()), None, "app/ when there is one");
    }

    /// A local builder worked for hours without touching its checklist unless asked. After an hour
    /// without an update, a step's results end with a reminder to update it or say where it is on
    /// it, then carry on; an update (directly or through call_tool) restarts the hour.
    #[test]
    fn a_builder_is_reminded_of_its_checklist_after_an_hour_without_it() {
        let (mut agent, _events, _host) = compacting_loop(Vec::new(), 100_000, 1, vec![]);
        let call = |name: &str, input: Value| vec![("c".to_string(), name.to_string(), input)];
        let look = call("look", json!({}));
        let start = Instant::now();
        let at = |mins: u64| start + Duration::from_secs(mins * 60);
        assert_eq!(agent.plan_reminder(&look, at(0)), None, "off unless the builder asks for it");
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        assert_eq!(agent.plan_reminder(&look, at(0)), None, "the hour starts at the first step");
        assert_eq!(agent.plan_reminder(&look, at(59)), None);
        let text = agent.plan_reminder(&look, at(61)).unwrap();
        assert!(text.contains("61 minutes since you last updated your checklist") && text.contains("build_checklist"), "{text}");
        assert!(text.contains("say in one line where you are on it") && text.ends_with("Then resume where you left off."), "{text}");
        assert_eq!(agent.plan_reminder(&look, at(62)), None, "once an hour, not every step after");
        assert!(agent.plan_reminder(&look, at(122)).is_some());
        // An update restarts the hour, whichever way it's called.
        assert_eq!(agent.plan_reminder(&call("build_checklist", json!({})), at(200)), None);
        assert_eq!(agent.plan_reminder(&look, at(259)), None);
        assert_eq!(agent.plan_reminder(&call(tool_selection::CALL_TOOL, json!({"tool": "build_checklist"})), at(259)), None);
        assert_eq!(agent.plan_reminder(&look, at(318)), None);
        assert!(agent.plan_reminder(&look, at(320)).is_some());
    }

    /// A loop over these messages with `compact` on its one backend, which answers with `answers`.
    /// call_tool sent to run search_tools is shown the call of the tool its last search was for.
    #[test]
    fn call_tool_on_search_tools_is_shown_the_searched_tools_call() {
        let use_ = |name: &str, input: Value| Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "x".into(), name: name.into(), input }] };
        let history = vec![
            use_("call_tool", json!({"tool": "build_file_read", "arguments": {"path": "rebuild/a.c"}})),
            use_("search_tools", json!({"query": "build_file_read again"})),
        ];
        let (mut agent, _events, _host) = compacting_loop(history, 100_000, 1, vec![]);
        let note = agent.searched_call_note(&json!({"tool": "search_tools"})).unwrap_or_default();
        assert!(note.contains("call build_file_read directly") && note.contains("rebuild/a.c"), "{note}");
        assert_eq!(agent.searched_call_note(&json!({"tool": "build_file_read"})), None, "only a call naming the loop's own tools");
        agent.history.push(use_("search_tools", json!({"query": "nothing known"})));
        assert_eq!(agent.searched_call_note(&json!({"tool": "search_tools"})), None);
    }

    /// A refreshed brief takes the first message's first text; the notes compaction added after
    /// it, and every later message, stay.
    #[test]
    fn a_refreshed_brief_replaces_only_the_first_text() {
        let mut history = vec![
            Msg { role: Speaker::User, blocks: vec![Block::Text { text: "old brief".into() }, Block::Text { text: "notes".into() }] },
            Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "ok".into() }] },
        ];
        assert!(replace_first_text(&mut history, "new brief".into()));
        assert!(!replace_first_text(&mut history, "new brief".into()), "the same brief changes nothing");
        let texts: Vec<&str> =
            history.iter().flat_map(|m| &m.blocks).filter_map(|b| if let Block::Text { text } = b { Some(text.as_str()) } else { None }).collect();
        assert_eq!(texts, ["new brief", "notes", "ok"]);
    }

    fn compacting_loop(history: Vec<Msg>, budget: u64, keep: usize, answers: Vec<&str>) -> (AgentLoop, std::sync::mpsc::Receiver<AgentEvent>, Arc<FakeHost>) {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let turns = answers.into_iter().map(|a| turn(vec![Block::Text { text: a.into() }], StopReason::EndTurn)).collect();
        let script = Scripted { turns, seen: Arc::new(Mutex::new(Vec::new())) };
        let compact = Some(crate::compact::Compaction { chunk_tokens: 100_000, keep, effort: None });
        let (events, received) = std::sync::mpsc::channel();
        let agent = AgentLoop {
            read_windows: BTreeMap::new(),
            system_lean: false,
            host: host.clone(),
            chain: vec![ModelSlot {
                tools: Default::default(),
                name: "GMK".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: budget,
                compact,
                stall: None,
            }],
            current: 0,
            history,
            system: None,
            enabled: BTreeSet::from([Toolset::Core]),
            cfg: LoopConfig::default(),
            events,
            waiters: Arc::default(),
            stop: Stop::default(),
            cancel: Arc::new(Mutex::new(CancelToken::default())),
            first: Arc::default(),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            token_scale: 1.0,
            failure: Arc::default(),
            failed_builds: 0,
            result_budget: RESULT_BUDGET,
            think_less_once: None,
            facts_nudged: false,
            server_windows: BTreeMap::new(),
            tool_limits: BTreeMap::new(),
            plan_touched: None,
            turn_since: None,
            calls_without_app: 0,
            match_writes_unbuilt: 0,
            checklist: Vec::new(),
            plan_moved_told: None,
            step_since: None,
            step_told: None,
            said_window_cap: false,
            offered_pick: None,
            pick_waiting: false,
        };
        (agent, received, host)
    }

    /// A build's conversation: a request, then `steps` file reads with long results.
    fn long_build(steps: usize) -> Vec<Msg> {
        let mut history = vec![Msg::user_text("Build a notes app")];
        for i in 0..steps {
            let id = format!("r{i}");
            let path = format!("app/src/part{i}.rs");
            history.push(Msg {
                role: Speaker::Assistant,
                blocks: vec![Block::ToolUse { id: id.clone(), name: "build_file_read".into(), input: json!({"path": path}) }],
            });
            history.push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id, content: "x".repeat(4000), is_error: false }] });
        }
        history
    }

    /// `auto_compact` on a backend: past its limit, the oldest part becomes notes, and the
    /// conversation ends at a third of the limit, its usage counted for the message.
    #[test]
    fn auto_compaction_replaces_the_middle_with_notes_under_a_third_of_the_limit() {
        let history = long_build(30);
        let budget = context::estimate_tokens(&history) - 100;
        let (mut agent, events, host) = compacting_loop(history, budget, 1, vec!["Goal: a notes app. Read app/src/part0.rs to app/src/part28.rs."]);
        let used = agent.fit_context("A system prompt.", &[]).unwrap();
        assert!(used.is_some(), "the compaction request's usage is counted");
        assert!(context::estimate_tokens(&agent.history) <= budget / crate::compact::TARGET_DIVISOR);
        assert_eq!(agent.history[0].text(), "Build a notes app", "the request stays word for word");
        assert!(agent.history.iter().any(|m| m.text().contains("app/src/part28.rs")), "the notes replace the middle");
        let statuses: Vec<String> = events.try_iter().filter_map(|e| if let AgentEvent::Status { text } = e { Some(text) } else { None }).collect();
        assert!(statuses.iter().any(|s| s.starts_with("Compacting the conversation: part 1 of 1")), "{statuses:?}");
        assert!(statuses.iter().any(|s| s.starts_with("Compacted the conversation")), "{statuses:?}");
        // Both sizes are said, the whole request's next to the limit that started it.
        let done = statuses.iter().find(|s| s.starts_with("Compacted")).unwrap();
        assert!(done.contains(&format!("of its {budget}-token limit")), "{done}");
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, e)| kind == "context" && e["action"] == "compaction"), "{journal:?}");
    }

    /// A model that records each request's instructions, tool names and messages.
    /// Each request a [`RequestLog`] saw: its instructions, tool names and messages.
    type Requests = Arc<Mutex<Vec<(String, Vec<String>, Vec<Msg>)>>>;

    struct RequestLog {
        turns: VecDeque<Result<TurnResult, ToolError>>,
        seen: Requests,
    }

    impl ChatModel for RequestLog {
        fn turn(&mut self, req: &TurnRequest<'_>, _on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.seen.lock().unwrap().push((req.system.to_string(), req.tools.iter().map(|t| t.name.clone()).collect(), req.messages.to_vec()));
            self.turns.pop_front().unwrap_or_else(|| Err(ToolError::internal("script ended")))
        }
        fn model(&self) -> String {
            "recorded".into()
        }
    }

    /// A build past its limit, its last read long, and the compacting loop over it whose model
    /// answers `answers` and records what it's sent.
    fn recorded_compaction(answers: Vec<Result<TurnResult, ToolError>>) -> (Vec<Msg>, Vec<ToolDef>, AgentLoop, Arc<FakeHost>, Requests) {
        let mut history = long_build(30);
        history.push(Msg {
            role: Speaker::Assistant,
            blocks: vec![Block::ToolUse { id: "big".into(), name: "build_file_read".into(), input: json!({"path": "app/src/big.rs"}) }],
        });
        history.push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "big".into(), content: "y".repeat(32_000), is_error: false }] });
        let tools = vec![ToolDef { name: "build_file_read".into(), description: "Read a file".into(), schema: json!({"type": "object"}) }];
        let size = context::estimate_tokens(&history) + context::estimate_overhead("A system prompt.", &tools);
        let (mut agent, _events, host) = compacting_loop(history.clone(), size - 100, 1, vec![]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        agent.chain[0].model = Box::new(RequestLog { turns: answers.into(), seen: seen.clone() });
        (history, tools, agent, host, seen)
    }

    /// The notes are asked for after the conversation the server has just read, with the same
    /// instructions and tools, so a server that keeps its cache reads only the request: the System
    /// 6 builder's summariser read about 80,000 tokens afresh at each compaction, the builder's own
    /// requests 95,000 from the cache.
    #[test]
    fn compaction_asks_for_the_notes_after_the_conversation_the_server_has_read() {
        let notes = "Where things stand: app/src/part29.rs is read; app/src/big.rs next.";
        let (history, tools, mut agent, host, seen) = recorded_compaction(vec![turn(vec![Block::Text { text: notes.into() }], StopReason::EndTurn)]);
        agent.fit_context("A system prompt.", &tools).unwrap().expect("compacted");
        let seen = seen.lock().unwrap();
        let [(system, names, messages)] = seen.as_slice() else { panic!("one request: {}", seen.len()) };
        assert_eq!((system.as_str(), names.as_slice()), ("A system prompt.", ["build_file_read".to_string()].as_slice()));
        // Word for word as sent, the request added to the last message (two from one side aren't allowed).
        let n = messages.len();
        assert_eq!(&messages[..n - 1], &history[..n - 1]);
        let last = &messages[n - 1];
        assert_eq!(&last.blocks[..history[n - 1].blocks.len()], history[n - 1].blocks.as_slice());
        assert!(last.text().contains("This conversation is being compacted"), "{}", last.text());
        assert_eq!(n, history.len() - 2, "the last reply and its result (keep = 1) stay, so they aren't sent");
        assert!(agent.history.iter().any(|m| m.text().contains(notes)));
        assert!(!agent.history.iter().any(|m| m.text().contains("This conversation is being compacted")), "the request isn't kept");
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, e)| kind == "model_turn" && e["purpose"] == "compaction" && e["in_place"] == true), "{journal:?}");
    }

    /// Compaction starts just before the limit, so the request at the end of the conversation fits:
    /// started only past it, the System 6 builder's first request at 256,000 tokens would have been
    /// 257,791 and wasn't sent. Further below the limit, nothing happens.
    /// A long conversation keeps the tools it was offered when a new pick comes (another list has
    /// the server read all of it again), and offers the new pick from the next compaction on, in
    /// the request right after it; a short one takes the new pick at once.
    #[test]
    fn a_new_tool_pick_waits_for_the_next_compaction_in_a_long_conversation() {
        let history = long_build(30);
        let size = context::estimate_tokens(&history) + context::estimate_overhead("A system prompt.", &[]);
        let ok = || turn(vec![Block::Text { text: "ok".into() }], StopReason::EndTurn);
        let notes = turn(vec![Block::Text { text: "Where things stand: notes.".into() }], StopReason::EndTurn);
        let (mut agent, events, host) = compacting_loop(history.clone(), size * 2, 1, vec![]);
        let seen: Requests = Arc::default();
        agent.chain[0].model = Box::new(RequestLog { turns: VecDeque::from([ok(), ok(), notes, ok()]), seen: seen.clone() });
        let pick: crate::tool_pick::SharedSelection = Arc::new(Mutex::new(Some(BTreeSet::from(["look".to_string()]))));
        agent.cfg.picked_tools = Some(pick.clone());
        let offered = |i: usize| seen.lock().unwrap()[i].1.clone();
        let (mut usage, mut cost) = (Usage::default(), None);

        agent.one_turn(&mut usage, &mut cost).unwrap();
        assert!(offered(0).contains(&"look".to_string()), "{:?}", offered(0));
        *pick.lock().unwrap() = Some(BTreeSet::from(["danger".to_string()]));
        agent.one_turn(&mut usage, &mut cost).unwrap();
        assert_eq!(offered(1), offered(0), "the same tools, so the server's cache still matches");
        assert!(events.try_iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("next compaction"))));
        assert!(host.journal.lock().unwrap().iter().any(|(kind, _)| kind == "tool_pick_waits"));

        // Over the limit: the compaction's own request keeps the old tools, the next has the new.
        agent.chain[0].context_tokens = size - 100;
        agent.one_turn(&mut usage, &mut cost).unwrap();
        let seen_now = seen.lock().unwrap().clone();
        let last = &seen_now.last().unwrap().1;
        assert!(last.contains(&"danger".to_string()) && !last.contains(&"look".to_string()), "{seen_now:?}");
        assert_eq!(seen_now.len(), 4, "the notes, then one request with the new tools");

        // A short conversation takes a new pick at once.
        let (mut agent, _events, _host) = compacting_loop(vec![Msg::user_text("Hi")], 1_000_000, 1, vec![]);
        let seen: Requests = Arc::default();
        agent.chain[0].model = Box::new(RequestLog { turns: VecDeque::from([ok(), ok()]), seen: seen.clone() });
        let pick: crate::tool_pick::SharedSelection = Arc::new(Mutex::new(Some(BTreeSet::from(["look".to_string()]))));
        agent.cfg.picked_tools = Some(pick.clone());
        agent.one_turn(&mut usage, &mut cost).unwrap();
        *pick.lock().unwrap() = Some(BTreeSet::from(["danger".to_string()]));
        agent.one_turn(&mut usage, &mut cost).unwrap();
        assert!(seen.lock().unwrap()[1].1.contains(&"danger".to_string()));
    }

    #[test]
    fn compaction_starts_before_the_limit_with_room_for_the_request_at_the_end() {
        let notes = "Where things stand: app/src/big.rs next.";
        let answer = || vec![turn(vec![Block::Text { text: notes.into() }], StopReason::EndTurn)];
        let (history, tools, mut agent, host, seen) = recorded_compaction(answer());
        let size = context::estimate_tokens(&history) + context::estimate_overhead("A system prompt.", &tools);
        // Just under the limit, within the room the request needs.
        let budget = size + 100;
        agent.chain[0].context_tokens = budget;
        assert!(crate::compact::in_place_room(budget) > 100);
        agent.fit_context("A system prompt.", &tools).unwrap().expect("compacted before the limit");
        assert_eq!(seen.lock().unwrap().len(), 1, "the request at the end of the conversation, and nothing else");
        assert!(agent.history.iter().any(|m| m.text().contains(notes)));
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, e)| kind == "model_turn" && e["in_place"] == true), "{journal:?}");
        assert!(!journal.iter().any(|(kind, _)| kind == "compaction_in_place"), "sent, not refused: {journal:?}");
        drop(journal);
        // Below the room: not yet.
        let (_history, tools, mut agent, _host, seen) = recorded_compaction(answer());
        agent.chain[0].context_tokens = size + size / 15;
        assert!(agent.fit_context("A system prompt.", &tools).unwrap().is_none());
        assert!(seen.lock().unwrap().is_empty());
    }

    /// A model that carries on with the task instead (a tool call) has its call ignored, and the
    /// notes are written from the rendered conversation, with no tools.
    #[test]
    fn a_tool_call_instead_of_notes_falls_back_to_the_rendered_conversation() {
        let call = turn(vec![Block::ToolUse { id: "x".into(), name: "build_file_read".into(), input: json!({"path": "app/src/big.rs"}) }], StopReason::ToolUse);
        let notes = turn(vec![Block::Text { text: "Goal: a notes app. Read app/src/part0.rs to app/src/part29.rs.".into() }], StopReason::EndTurn);
        let (_history, tools, mut agent, host, seen) = recorded_compaction(vec![call, notes]);
        agent.fit_context("A system prompt.", &tools).unwrap().expect("compacted");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen[1].0.contains("You keep the working notes") && seen[1].1.is_empty(), "{:.100}", seen[1].0);
        assert!(agent.history.iter().any(|m| m.text().contains("app/src/part29.rs")));
        assert!(!agent.history.iter().any(|m| m.blocks.iter().any(|b| matches!(b, Block::ToolUse { id, .. } if id == "x"))), "the call isn't kept or run");
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, e)| kind == "compaction_in_place" && e["called_a_tool"] == true), "{journal:?}");
    }

    /// A builder's conversation past [`FACTS_NUDGE_PERCENT`] of the limit that compacts it is told
    /// once to write its findings down first; not below it, not twice, not for a loop that isn't a
    /// builder's, and again only after a compaction.
    #[test]
    fn a_builder_nearly_full_is_asked_to_write_its_findings_down_before_compaction() {
        let history = long_build(30);
        let size = context::estimate_tokens(&history) + context::estimate_overhead("A system prompt.", &[]);
        let nudged = |agent: &AgentLoop| agent.history.iter().filter(|m| m.text().contains("scratch/FACTS.md everything you've worked out")).count();
        // At 90% of the limit: told once.
        let (mut agent, _events, _host) = compacting_loop(history.clone(), size * 100 / 90, 1, vec![]);
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        assert!(agent.fit_context("A system prompt.", &[]).unwrap().is_none(), "not compacted yet");
        assert_eq!(nudged(&agent), 1);
        assert_eq!(agent.history.last().map(|m| m.role), Some(Speaker::User), "it goes with the results being sent");
        agent.fit_context("A system prompt.", &[]).unwrap();
        assert_eq!(nudged(&agent), 1, "once");
        // At 70%: nothing yet.
        let (mut agent, _e, _h) = compacting_loop(history.clone(), size * 100 / 70, 1, vec![]);
        agent.cfg.plan_nudge = Some(PLAN_NUDGE_AFTER);
        agent.fit_context("A system prompt.", &[]).unwrap();
        assert_eq!(nudged(&agent), 0);
        // Not a builder (a chat): nothing.
        let (mut agent, _e, _h) = compacting_loop(history, size * 100 / 90, 1, vec![]);
        agent.fit_context("A system prompt.", &[]).unwrap();
        assert_eq!(nudged(&agent), 0);
    }

    /// The System 6 builder's facts file reached 1.3 MB of entries appended one after another,
    /// corrections after the claims they corrected; it spent two hours re-measuring a rule because
    /// its notes disagreed, and the reminder still said the file "comes back word for word". Past
    /// [`LARGE_FACTS_CHARS`] the reminder says only its start and newest part come back and asks for wrong entries
    /// to be corrected where they stand; a small or missing file gets the reminder as it was.
    #[test]
    fn a_large_facts_file_is_asked_to_be_kept_consistent() {
        assert_eq!(facts_reminder(None, crate::compact::REFERENCE_LIMIT), FACTS_BEFORE_COMPACTION);
        assert_eq!(facts_reminder(Some(LARGE_FACTS_CHARS - 1), crate::compact::REFERENCE_LIMIT), FACTS_BEFORE_COMPACTION);
        let large = facts_reminder(Some(1_300_000), crate::compact::REFERENCE_LIMIT);
        assert!(large.contains("scratch/FACTS.md is 1269 KB now"), "{large}");
        assert!(large.contains(&format!("only its first {} characters, its newest `## ` part", crate::compact::MAX_FACTS_CHARS)), "{large}");
        assert!(large.contains("correct or delete that entry where it stands") && large.contains("rather than adding a correction further down"), "{large}");
        assert!(!large.contains("comes back word for word"), "not true of a large file: {large}");
        assert!(large.contains("the version before is kept in scratch/facts-history/"), "{large}");
    }

    /// A host whose facts file comes back in pages of two lines, as `build_file_read` pages a
    /// large one.
    struct PagedFacts(Vec<String>);

    impl ToolHost for PagedFacts {
        fn tools(&self, _enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
            Vec::new()
        }
        fn toolset_of(&self, _id: &str) -> Option<Toolset> {
            Some(Toolset::Core)
        }
        fn call(&self, _id: &str, input: Value, _consent: bool, _c: CancelToken) -> Result<ToolOutput, ToolError> {
            let start = input["offset"].as_u64().unwrap_or(0) as usize;
            let page: Vec<&String> = self.0.iter().skip(start).take(2).collect();
            let text: String = page
                .iter()
                .map(|l| {
                    format!(
                        "{l}
"
                    )
                })
                .collect();
            Ok(ToolOutput::Value(json!({"offset": start, "lines": page.len(), "more": start + page.len() < self.0.len(), "text": text})))
        }
        fn journal(&self, _kind: &str, _entry: Value) {}
        fn investigation(&self) -> String {
            String::new()
        }
        fn clean_room(&self) -> bool {
            false
        }
        fn title(&self, id: &str) -> String {
            id.into()
        }
    }

    /// The reminder told the System 6 builder its 1.4 MB facts file was 255 KB: it was measured
    /// from the first page `build_file_read` returns. Every page counts.
    #[test]
    fn the_facts_file_is_measured_whole_not_by_its_first_page() {
        let lines: Vec<String> = (0..5).map(|i| "x".repeat(10 + i)).collect();
        let whole: usize = lines.iter().map(|l| l.len() + 1).sum();
        assert_eq!(facts_size(&PagedFacts(lines)), Some(whole));
        assert_eq!(facts_size(&PagedFacts(Vec::new())), Some(0));
    }

    /// A live build's notes rounded and reworded the addresses it had found. The builder's facts
    /// file comes back after each compaction word for word, and again after the next one, once.
    #[test]
    fn the_facts_file_comes_back_word_for_word_after_each_compaction() {
        let history = long_build(30);
        let budget = context::estimate_tokens(&history) - 100;
        let (mut agent, _events, _host) = compacting_loop(history, budget, 1, vec!["Goal: a notes app.", "Goal: a notes app, still."]);
        agent.fit_context("A system prompt.", &[]).unwrap();
        let fact = "Zombie sight: 400 world units (FUN_00482490 at 0x484920).";
        let carried = |agent: &AgentLoop| agent.history.iter().map(Msg::text).filter(|t| t.contains(fact)).count();
        assert_eq!(carried(&agent), 1, "{:?}", agent.history.iter().map(Msg::text).collect::<Vec<_>>());
        assert!(agent.history.iter().any(|m| m.text().contains(crate::compact::FACTS_FILE)));
        // Grown past the limit again: still once, not twice.
        agent.history.extend(long_build(30).into_iter().skip(1));
        agent.cfg.context_tokens = context::estimate_tokens(&agent.history) - 100;
        agent.fit_context("A system prompt.", &[]).unwrap();
        assert_eq!(carried(&agent), 1);
    }

    /// After each compaction the System 6 builder read the same files again, whole, to find where
    /// it was. The notes list the files it worked on, newest first, with their length and outline
    /// as they are on disk now, so it can read only the part it needs.
    #[test]
    fn the_files_worked_on_come_back_with_their_outlines_after_a_compaction() {
        let history = long_build(30);
        let budget = context::estimate_tokens(&history) - 100;
        let (mut agent, _events, _host) = compacting_loop(history, budget, 1, vec!["Goal: a notes app."]);
        agent.fit_context("A system prompt.", &[]).unwrap();
        let notes = agent.history.iter().map(Msg::text).find(|t| t.contains("The files you worked on")).expect("the files are listed");
        let newest = notes.find("- app/src/part29.rs (2 lines)").expect("newest first, with its length");
        assert!(notes[newest..].starts_with("- app/src/part29.rs (2 lines)\n  L1: pub fn part() {}\n  L2: struct Note;"), "{notes}");
        let older = notes.find("- app/src/part20.rs").expect("ten of them");
        assert!(newest < older && !notes.contains("app/src/part19.rs"), "{notes}");
    }

    /// Opus was held to 120,000 tokens by a setting while its model takes far more. Once its window
    /// is known, the first compaction says so, once; a setting near the window says nothing.
    #[test]
    fn a_setting_far_under_the_models_window_is_said_once() {
        let history = long_build(30);
        let budget = context::estimate_tokens(&history) - 100;
        let (mut agent, events, _host) = compacting_loop(history, budget, 1, vec!["Goal: a notes app.", "Goal: still."]);
        agent.server_windows.insert(0, budget * 10);
        agent.fit_context("A system prompt.", &[]).unwrap();
        agent.history.extend(long_build(30).into_iter().skip(1));
        agent.fit_context("A system prompt.", &[]).unwrap();
        let said: Vec<String> = events
            .try_iter()
            .filter_map(|e| if let AgentEvent::Status { text } = e { Some(text) } else { None })
            .filter(|t| t.contains("context_tokens setting"))
            .collect();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(&format!("held to {budget} tokens")) && said[0].contains(&format!("takes {}", budget * 10)), "{}", said[0]);
        let (mut near, events, _host) = compacting_loop(long_build(30), budget, 1, vec!["Goal: a notes app."]);
        near.server_windows.insert(0, budget + budget / 2);
        near.fit_context("A system prompt.", &[]).unwrap();
        assert!(!events.try_iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("context_tokens setting"))));
    }

    #[test]
    fn a_long_facts_file_is_cut_and_says_where_the_rest_is() {
        let short = crate::compact::facts_block("a = 1", Some(("a = 1", 0)), crate::compact::REFERENCE_LIMIT);
        assert!(short.contains("<<<facts>>>\na = 1\n<<<end of facts>>>") && !short.contains("goes on"), "{short}");
        let long = crate::compact::facts_block(&"x".repeat(crate::compact::MAX_FACTS_CHARS + 50), None, crate::compact::REFERENCE_LIMIT);
        assert!(long.contains("It goes on") && long.len() < crate::compact::MAX_FACTS_CHARS + 400);
    }

    /// Records the thinking level each request asked for.
    type Seen = Arc<Mutex<Vec<(Effort, Option<Effort>)>>>;

    struct Levels {
        seen: Seen,
        /// Answers nothing when asked for notes after the conversation, so they're written from
        /// the rendered conversation too.
        not_in_place: bool,
    }

    impl ChatModel for Levels {
        fn turn(&mut self, req: &TurnRequest<'_>, _on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.seen.lock().unwrap().push((req.effort, req.reasoning));
            let in_place = req.messages.last().is_some_and(|m| m.text().contains("This conversation is being compacted"));
            let text = if in_place && self.not_in_place { "" } else { "Goal: a notes app." };
            turn(vec![Block::Text { text: text.into() }], StopReason::EndTurn)
        }
        fn model(&self) -> String {
            "levels".into()
        }
    }

    /// `compact_effort` reaches the compaction requests that read the rendered conversation; the
    /// one after the conversation as sent asks for the loop's own levels, or the server renders a
    /// different prompt and reads none of it from its cache. A loop's own level reaches its turns; unset, neither request names one, so the backend's applies.
    #[test]
    fn compaction_and_a_loops_chosen_level_reach_the_request() {
        // A long result kept at the end leaves room for the request after the conversation.
        let (_history, tools, mut agent, host, _) = recorded_compaction(vec![]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let slot = &mut agent.chain[0];
        slot.model = Box::new(Levels { seen: seen.clone(), not_in_place: true });
        slot.compact = slot.compact.map(|c| crate::compact::Compaction { effort: Some(Effort::Low), ..c });
        agent.cfg.reasoning = Some(Effort::Minimal);
        let usual = (agent.effort(), Some(Effort::Minimal));
        agent.fit_context("A system prompt.", &tools).unwrap();
        let asked = seen.lock().unwrap().clone();
        assert_eq!(asked.first(), Some(&usual), "after the conversation, as the loop asks: {asked:?}");
        assert!(asked.len() > 1 && asked[1..].iter().all(|(_, r)| *r == Some(Effort::Low)), "the rendered conversation: {asked:?}");
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, e)| kind == "model_turn" && e["purpose"] == "compaction" && e["effort"] == "low"), "{journal:?}");
        drop(journal);
        agent.cfg.reasoning = None;

        seen.lock().unwrap().clear();
        agent.history = vec![Msg::user_text("Which tools?")];
        let (mut usage, mut cost) = (Usage::default(), None);
        agent.one_turn(&mut usage, &mut cost).unwrap();
        assert_eq!(seen.lock().unwrap().last(), Some(&(Effort::High, None)), "unset: the backend's own level");
        agent.cfg.reasoning = Some(Effort::Minimal);
        agent.one_turn(&mut usage, &mut cost).unwrap();
        assert_eq!(seen.lock().unwrap().last(), Some(&(Effort::High, Some(Effort::Minimal))));
    }

    /// A kept conversation's replaced messages go to its archive word for word, the notes say how
    /// to search them, and the search finds a result the notes never mentioned.
    #[test]
    fn compaction_keeps_the_replaced_messages_where_the_builder_can_search_them() {
        let dir = tempfile::tempdir().unwrap();
        let transcript = dir.path().join("transcript.json");
        let mut history = long_build(30);
        if let Some(Block::ToolResult { content, .. }) = history.get_mut(6).and_then(|m| m.blocks.first_mut()) {
            *content = format!("save header: magic 0x53415645 at 0x0, slot table at 0x1C{}", "x".repeat(4000));
        }
        let budget = context::estimate_tokens(&history) - 100;
        let (mut agent, _events, _host) = compacting_loop(history, budget, 1, vec!["Goal: a notes app."]);
        agent.cfg = LoopConfig { transcript: Some(transcript.clone()), deep: false, ..Default::default() };
        agent.fit_context("A system prompt.", &[]).unwrap();
        assert!(agent.history.iter().any(|m| m.text().contains(crate::rebuild::tools::CONVERSATION_TOOL)), "the notes say how to look back");
        assert!(!agent.history.iter().any(|m| m.text().contains("0x1C")), "the detail left the conversation");
        let s = crate::rebuild::recall::Search { query: Some("slot table 0x1c".into()), ..Default::default() };
        let found = crate::rebuild::recall::search(dir.path(), &s).unwrap();
        assert_eq!(found["total"], 1, "{found}");
        assert_eq!(found["entries"][0]["part"], "compacted");
        // A new conversation in the same place doesn't inherit it.
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let slot = ModelSlot {
            tools: Default::default(),
            name: "GMK".into(),
            model: Box::new(Scripted { turns: VecDeque::new(), seen: Arc::default() }),
            local: true,
            effort: None,
            max_turns: 5,
            context_tokens: 0,
            compact: None,
            stall: None,
        };
        std::fs::remove_file(&transcript).unwrap();
        let fresh = ApiConversation::start(host, vec![slot], LoopConfig { transcript: Some(transcript.clone()), deep: false, ..Default::default() }).unwrap();
        assert!(!fresh.resumed());
        assert!(!context::archive_path(&transcript).exists(), "a new conversation starts without the old one's archive");
    }

    /// The finish message adds back what isn't messages, so its request size is comparable with
    /// the one that started compaction (a live run's "73,527" read as far under a 120,000 limit).
    #[test]
    fn the_compaction_message_says_the_whole_requests_size_too() {
        // The lz4 run: the instructions and tools are about 6,000 of a 121,000-token request; the
        // rest was messages our estimate undercounted (it said "48,848 more").
        let text = compacted_status(115_034, 19_000, 6_000, 25_000, 120_000, 4);
        assert!(text.contains("from about 115034 to 19000 tokens (4 parts read)"), "{text}");
        assert!(text.contains("about 6000 more") && text.contains("about 25000 of its 120000-token limit, down from 121034"), "{text}");
        assert!(compacted_status(10, 5, 0, 5, 100, 1).contains("(1 part read)"));
    }

    /// The fixed part of every request a local Deep builder sends (its picked tools, the search and
    /// call tools, the system prompt) stays small, and a lean schema keeps what a model needs to
    /// call the tool: types, required fields, enums, real defaults. The lz4 run's tools' schemas
    /// were 80% of their size.
    #[test]
    fn a_local_deep_builders_fixed_context_stays_small() {
        let engine = craft_anything_engine::Engine::shared(craft_anything_engine::testing::session(), crate::tools());
        let host = EngineHost(engine);
        let every: BTreeSet<Toolset> = host.toolsets().into_iter().collect();
        let all = host.tools(&every);
        let mut kit: Vec<&str> = crate::tool_pick::ALWAYS_OFFERED.to_vec();
        kit.extend(crate::tool_pick::DEEP_PROGRAM_KIT);
        kit.extend(["build_files_list", "build_file_edit", "build_checklist", "native_functions_list", "native_functions_decompile", "native_data_show"]);
        let mut size = 0;
        let (mut whole, mut lean) = (0, 0);
        for t in all.iter().filter(|t| kit.contains(&t.name.as_str())) {
            let mut s = t.schema.clone();
            lean_schema(&mut s);
            whole += t.schema.to_string().len();
            lean += s.to_string().len();
            size += t.name.len() + first_sentence(&t.description, SHORT_DESCRIPTION_CHARS).len() + s.to_string().len();
        }
        size += tool_selection::search_description().len() + tool_selection::search_schema().to_string().len();
        size += tool_selection::call_description().len() + tool_selection::call_schema().to_string().len();
        size += crate::prompt::system_prompt(false, false, "{}", false).len();
        // 20,000 until build_lint_run joined the kit: the lint check requires it after each build.
        assert!(size < 20_500, "{size} characters before any conversation");
        assert!(lean * 100 < whole * 85, "lean schemas are {lean} of {whole} characters");
        // What a model needs stays.
        let mut s = json!({"$schema": "x", "title": "P", "type": "object", "additionalProperties": false, "required": ["function"],
            "properties": {"function": {"type": "string", "description": "The function. Name or address, as listed."},
                           "limit": {"type": "integer", "format": "uint", "minimum": 0, "default": 100},
                           "path": {"type": ["string", "null"], "default": null},
                           "mode": {"type": "string", "enum": ["a", "b"]}}});
        lean_schema(&mut s);
        assert_eq!(
            s,
            json!({"type": "object", "required": ["function"],
                "properties": {"function": {"type": "string", "description": "The function."},
                               "limit": {"type": "integer", "minimum": 0, "default": 100},
                               "path": {"type": "string"},
                               "mode": {"type": "string", "enum": ["a", "b"]}}})
        );
    }

    /// Our estimate (characters / 4) undercounts some servers' tokens: the scale learned from a
    /// reported count is applied to growth since, and one odd count can't swing it far.
    #[test]
    fn the_servers_count_scales_the_estimate() {
        assert!((scale_from(121_034, 72_186 + 5_500) - 1.558).abs() < 0.01);
        assert_eq!(scale_from(1_000_000, 10), 2.0);
        assert_eq!(scale_from(1, 1_000), 0.5);
        assert_eq!(scale_from(100, 0), 2.0, "no estimate doesn't divide by zero");
    }

    /// Keeping too much word for word can't reach a third: compaction keeps less instead of
    /// stopping the turn (an unattended build has nobody to change compact_keep), and when even
    /// that can't fit, the turn ends with what to change.
    #[test]
    fn auto_compaction_that_keeps_too_much_keeps_less_and_says_so_only_when_nothing_fits() {
        let history = long_build(30);
        let budget = context::estimate_tokens(&history) - 100;
        let (mut agent, _events, _host) = compacting_loop(history.clone(), budget, 20, vec!["Goal: a notes app.", "Goal: a notes app."]);
        assert!(agent.fit_context("A system prompt.", &[]).unwrap().is_some(), "compacted");
        assert!(context::estimate_tokens(&agent.history) <= budget / crate::compact::TARGET_DIVISOR);
        // Notes that never get short enough: the turn ends, naming the settings.
        let long = "word ".repeat(40_000);
        let (mut agent, _events, _host) = compacting_loop(history, budget, 20, vec![long.as_str(); 12]);
        let err = agent.fit_context("A system prompt.", &[]).unwrap_err();
        assert!(err.remediation.unwrap_or_default().contains("GMK"), "{}", err.message);
    }

    /// Over the limit because of the system prompt and the tools, not the conversation: there's
    /// nothing to compact, so nothing is asked and the conversation stays.
    #[test]
    fn auto_compaction_leaves_a_short_conversation_alone_when_the_tools_are_what_is_large() {
        let history = long_build(2);
        let budget = context::estimate_tokens(&history) * 4 + 10;
        let (mut agent, _events, _host) = compacting_loop(history.clone(), budget, 1, vec![]);
        let tools = [ToolDef { name: "big".into(), description: "x".repeat(usize::try_from(budget).unwrap() * 8), schema: json!({"type": "object"}) }];
        assert!(agent.fit_context("A system prompt.", &tools).unwrap().is_none());
        assert_eq!(agent.history, history);
    }

    /// #731: a local server that reports no usage left the system prompt and tool schemas out of the
    /// count, so a conversation past its budget was never trimmed. They are counted from their text
    /// now; with nothing large in them, nothing is trimmed.
    #[test]
    fn an_unreported_turn_counts_the_system_prompt_and_tools() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let script = Scripted { turns: VecDeque::new(), seen: Arc::new(Mutex::new(Vec::new())) };
        let (events, _) = std::sync::mpsc::channel();
        let mut agent = AgentLoop {
            host: host.clone(),
            chain: vec![ModelSlot {
                tools: Default::default(),
                name: "Local".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 1000,
                compact: None,
                stall: None,
            }],
            current: 0,
            history: vec![Msg::user_text("Build it")],
            system: None,
            system_lean: false,
            enabled: BTreeSet::from([Toolset::Core]),
            cfg: LoopConfig::default(),
            events,
            waiters: Arc::default(),
            stop: Stop::default(),
            cancel: Arc::new(Mutex::new(CancelToken::default())),
            first: Arc::default(),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            token_scale: 1.0,
            failure: Arc::default(),
            failed_builds: 0,
            result_budget: RESULT_BUDGET,
            think_less_once: None,
            facts_nudged: false,
            server_windows: BTreeMap::new(),
            tool_limits: BTreeMap::new(),
            plan_touched: None,
            turn_since: None,
            calls_without_app: 0,
            match_writes_unbuilt: 0,
            checklist: Vec::new(),
            plan_moved_told: None,
            step_since: None,
            step_told: None,
            said_window_cap: false,
            offered_pick: None,
            pick_waiting: false,
            read_windows: BTreeMap::new(),
        };
        let tools = [ToolDef { name: "look".into(), description: "x".repeat(4000), schema: json!({"type": "object"}) }];

        // The model's own window (the Models API for Claude) counts as reported.
        struct Wide;
        impl ChatModel for Wide {
            fn turn(&mut self, _req: &TurnRequest<'_>, _on: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
                Err(ToolError::internal("not called"))
            }
            fn model(&self) -> String {
                "wide".into()
            }
            fn context_window(&self) -> Option<crate::window::Window> {
                Some(crate::window::Window { tokens: 1_000_000, source: "test" })
            }
        }
        let real = std::mem::replace(&mut agent.chain[0].model, Box::new(Wide));
        let set = std::mem::replace(&mut agent.chain[0].context_tokens, 0);
        assert!(agent.learn_window(), "asked once the conversation outgrows the guess");
        assert!(!agent.learn_window(), "and not again");
        assert_eq!(agent.context_budget(), 750_000, "three quarters of the model's own window");
        agent.chain[0].context_tokens = 900_000;
        assert_eq!(agent.context_budget(), 750_000, "a larger set budget doesn't pass the window");
        agent.chain[0].model = real;
        agent.chain[0].context_tokens = set;
        agent.server_windows.clear();
        // A window the server reported (#962) replaces the local guess but not a smaller set budget.
        agent.server_windows.insert(0, 65_536);
        assert_eq!(agent.context_budget(), 1000, "a budget that was set stays the most");
        agent.chain[0].context_tokens = 0;
        assert_eq!(agent.context_budget(), 49_152, "three quarters of the reported window");
        agent.server_windows.clear();
        assert_eq!(agent.context_budget(), context::LOCAL_CONTEXT_TOKENS);
        agent.chain[0].context_tokens = 1000;

        assert!(agent.fit_context("A short system prompt.", &[]).unwrap().is_none());
        assert!(host.journal.lock().unwrap().is_empty(), "a small prompt is not judged");

        agent.fit_context(&"s".repeat(4000), &tools).unwrap();
        let journal = host.journal.lock().unwrap();
        let (kind, entry) = journal.first().expect("the oversized prompt is judged");
        assert_eq!(kind, "context");
        assert_eq!(entry["budget"], 1000);
        assert!(entry["tokens_before"].as_u64().is_some_and(|n| n > 2000), "{entry}");
    }

    /// The last turn's measured input counts the prompt and tools it was sent with. When Auto
    /// switches lists (here, once the server names a small window), that count is forgotten, so
    /// history isn't trimmed for the full list's overhead after the lean one replaced it.
    #[test]
    fn switching_tool_lists_forgets_the_last_measured_input() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let script = Scripted { turns: VecDeque::new(), seen: Arc::new(Mutex::new(Vec::new())) };
        let (events, _) = std::sync::mpsc::channel();
        let mut agent = AgentLoop {
            token_scale: 1.0,
            facts_nudged: false,
            tool_limits: BTreeMap::new(),
            plan_touched: None,
            turn_since: None,
            calls_without_app: 0,
            match_writes_unbuilt: 0,
            checklist: Vec::new(),
            plan_moved_told: None,
            step_since: None,
            step_told: None,
            said_window_cap: false,
            offered_pick: None,
            pick_waiting: false,
            host,
            chain: vec![ModelSlot {
                stall: None,
                compact: None,
                name: "Local".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 100_000,
                tools: ToolList::Auto,
            }],
            current: 0,
            history: vec![Msg::user_text("Build it")],
            system: None,
            system_lean: false,
            enabled: BTreeSet::from([Toolset::Core]),
            cfg: LoopConfig { lean_for_local: true, ..Default::default() },
            events,
            waiters: Arc::default(),
            stop: Stop::default(),
            cancel: Arc::new(Mutex::new(CancelToken::default())),
            first: Arc::default(),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            failure: Arc::default(),
            failed_builds: 0,
            result_budget: RESULT_BUDGET,
            think_less_once: None,
            server_windows: BTreeMap::new(),
            read_windows: BTreeMap::new(),
        };
        agent.fit_system();
        assert!(!agent.system_lean, "a 100k budget gets every tool");
        (agent.last_input, agent.last_history_estimate) = (60_000, 1000);

        agent.fit_system();
        assert_eq!((agent.last_input, agent.last_history_estimate), (60_000, 1000), "same list: the measurement holds");

        agent.server_windows.insert(0, 32_768);
        agent.fit_system();
        assert!(agent.system_lean, "a 24k budget gets the lean list");
        assert_eq!((agent.last_input, agent.last_history_estimate), (0, 0), "the full list's count is forgotten");
    }

    #[test]
    fn a_window_read_from_the_server_sizes_the_budget() {
        let cloud = context::CLOUD_CONTEXT_TOKENS;
        for (configured, refused, read, local, budget) in [
            (0, None, None, true, context::LOCAL_CONTEXT_TOKENS),
            (0, None, Some(524_288), true, 393_216),
            (0, None, Some(8192), true, 6144),
            (1000, None, Some(524_288), true, 1000),
            (0, Some(65_536), Some(524_288), true, 49_152),
            (0, None, Some(1_000_000), false, cloud),
            (0, None, Some(32_768), false, 24_576),
            (0, None, None, false, cloud),
            // A budget set on a paid service isn't cut to the default, only to the window.
            (390_000, None, Some(1_000_000), false, 390_000),
            (390_000, None, Some(200_000), false, 150_000),
            (390_000, Some(1_000_000), None, false, 390_000),
            (0, Some(1_000_000), None, false, 750_000),
        ] {
            assert_eq!(context_budget_from(configured, refused, read, local), budget, "{configured} {refused:?} {read:?} local {local}");
        }
    }

    /// Says nothing the first time it's asked (the model isn't loaded yet), then `window`.
    struct Windowed {
        inner: Scripted,
        asks: Arc<std::sync::atomic::AtomicUsize>,
        window: Option<u64>,
    }

    impl ChatModel for Windowed {
        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), stop: &Stop) -> Result<TurnResult, ToolError> {
            self.inner.turn(req, on_delta, stop)
        }
        fn model(&self) -> String {
            "windowed".into()
        }
        fn context_window(&self) -> Option<crate::window::Window> {
            let n = self.asks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.window.filter(|_| n > 0).map(|tokens| crate::window::Window { tokens, source: "test" })
        }
    }

    /// A failing backend says where its log is, and the log holds the HTTP status without the
    /// server's words.
    #[test]
    fn a_failing_backend_writes_a_log_and_says_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let failure = Err(crate::http::status_error("Local", 503, "the server is busy"));
        let slot = ModelSlot {
            stall: None,
            compact: None,
            name: "Local".into(),
            model: Box::new(Scripted { turns: VecDeque::from([failure]), seen: Arc::default() }),
            local: true,
            effort: None,
            max_turns: 3,
            context_tokens: 0,
            tools: Default::default(),
        };
        let mut conversation = ApiConversation::start(host, vec![slot], LoopConfig { logs: Some(logs.clone()), ..Default::default() }).unwrap();
        conversation.send("Build it");
        let events = drain_until_done(&mut conversation, |_, _| {});
        let log = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::Error { log, .. } => log.clone(),
                _ => None,
            })
            .expect("the error names its log");
        assert!(log.starts_with(&logs), "{log:?}");
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("Local: a model turn stopped") && text.contains("HTTP status: 503"), "{text}");
        assert!(!text.contains("busy"), "{text}");
    }

    /// The agent CLIs write a log of a failed run; a model turn that stopped on an API backend
    /// does the same, with the error's code and the fix, and without the server's words.
    #[test]
    fn a_stopped_model_turn_writes_a_failure_log() {
        let dir = tempfile::tempdir().unwrap();
        let e = ToolError::new(ErrorCode::ProgramFailed, "the server said 503").with_remediation("Try again later.");
        let path = write_failure_log(dir.path(), "Local", &e).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for part in ["Local: a model turn stopped", "ProgramFailed", "Try again later.", "ai test"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("the server said"), "{text}");
        // Nothing set: no log, and the error still reaches the person.
        assert!(LoopConfig::default().logs.is_none());
    }

    #[test]
    fn a_server_is_asked_for_its_window_until_it_names_one() {
        for (window, asks) in [(Some(65_536), 2), (None, WINDOW_ASKS as usize)] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let turns = VecDeque::from([look("a"), look("b"), look("c"), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]);
            let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let model = Windowed { inner: Scripted { turns, seen: Arc::default() }, asks: counter.clone(), window };
            let slot = ModelSlot {
                stall: None,
                compact: None,
                name: "Local".into(),
                model: Box::new(model),
                local: true,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                tools: Default::default(),
            };
            let mut conversation = ApiConversation::start(host.clone(), vec![slot], LoopConfig::default()).unwrap();
            conversation.send("Build it");
            drain_until_done(&mut conversation, |_, _| {});
            assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), asks, "four turns, {window:?}");
            let journal = host.journal.lock().unwrap();
            let named = journal.iter().find(|(kind, entry)| kind == "context" && entry["action"] == "window");
            assert_eq!(named.map(|(_, entry)| entry["window"].as_u64()), window.map(Some), "{journal:?}");
        }
    }

    #[test]
    fn auto_offers_every_tool_from_a_64k_window_on_a_local_model() {
        let room = |window: u64| context_budget_from(0, None, Some(window), true);
        assert_eq!(room(65_536), FULL_TOOLS_BUDGET, "64k less a quarter");
        assert!(offers_lean(ToolList::Auto, true, FULL_TOOLS_BUDGET - 1) && !offers_lean(ToolList::Auto, true, FULL_TOOLS_BUDGET));
        assert!(offers_lean(ToolList::Auto, true, room(32_768)) && !offers_lean(ToolList::Auto, true, room(524_288)));
        assert!(offers_lean(ToolList::Auto, true, context::LOCAL_CONTEXT_TOKENS), "the usual local budget stays lean");
        assert!(!offers_lean(ToolList::Auto, false, 1), "a paid service keeps every tool");
        for (local, budget) in [(true, 1), (true, u64::MAX), (false, 1), (false, u64::MAX)] {
            assert!(offers_lean(ToolList::Lean, local, budget) && !offers_lean(ToolList::Full, local, budget));
        }
    }

    #[test]
    fn a_builders_tool_list_follows_its_setting_and_the_servers_window() {
        // (setting, local, configured budget, window named on the second ask, builder, [lean on turn 1, turn 2])
        let cases = [
            (ToolList::Auto, true, 0, Some(524_288), true, [true, false]),
            (ToolList::Auto, true, 0, Some(32_768), true, [true, true]),
            (ToolList::Auto, true, 0, None, true, [true, true]),
            (ToolList::Auto, true, 120_000, None, true, [false, false]),
            (ToolList::Auto, false, 0, None, true, [false, false]),
            (ToolList::Lean, true, 0, Some(524_288), true, [true, true]),
            (ToolList::Lean, false, 0, None, true, [true, true]),
            (ToolList::Full, true, 0, None, true, [false, false]),
            (ToolList::Lean, true, 0, None, false, [false, false]),
        ];
        for (setting, local, configured, window, builder, expected) in cases {
            let case = format!("{setting:?} local={local} configured={configured} window={window:?} builder={builder}");
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let call = turn(vec![Block::ToolUse { id: "a".into(), name: "list_toolsets".into(), input: json!({}) }], StopReason::ToolUse);
            let done = turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let model = Windowed { inner: Scripted { turns: VecDeque::new(), seen: Arc::default() }, asks: Arc::default(), window };
            let recorder = Recorded { windowed: model, turns: VecDeque::from([call, done]), seen: seen.clone() };
            let slot = ModelSlot {
                stall: None,
                compact: None,
                name: "Local".into(),
                model: Box::new(recorder),
                local,
                effort: None,
                max_turns: 5,
                context_tokens: configured,
                tools: setting,
            };
            let cfg = LoopConfig { lean_for_local: builder, ..Default::default() };
            let mut conversation = ApiConversation::start(host.clone(), vec![slot], cfg).unwrap();
            conversation.send("Build it");
            drain_until_done(&mut conversation, |e, _| assert!(!matches!(e, AgentEvent::Error { .. }), "{case}: {e:?}"));
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2, "{case}");
            for ((tools, memory), lean) in seen.iter().zip(expected) {
                assert_eq!(tools.contains(&"look".to_string()), !lean, "{case}: {tools:?}");
                assert_eq!(*memory, !lean, "{case}: the memory steps follow the tool list");
            }
            let journal = host.journal.lock().unwrap();
            let lists: Vec<&str> = journal.iter().filter(|(kind, _)| kind == "tools").filter_map(|(_, e)| e["list"].as_str()).collect();
            let mut want: Vec<&str> = expected.iter().map(|lean| if *lean { "lean" } else { "full" }).collect();
            want.dedup();
            assert_eq!(lists, if builder { want } else { Vec::new() }, "{case}: one entry per choice");
        }
    }

    /// A [`Windowed`] server that records what each request offered: its tools, and whether the
    /// system prompt has the memory steps.
    struct Recorded {
        windowed: Windowed,
        turns: VecDeque<Result<TurnResult, ToolError>>,
        seen: Arc<Mutex<Vec<Offer>>>,
    }

    /// What one request offered: its tools, and whether the system prompt has the memory steps.
    type Offer = (Vec<String>, bool);

    impl ChatModel for Recorded {
        fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
            let tools = req.tools.iter().map(|t| t.name.clone()).filter(|n| n != "list_toolsets" && n != "enable_toolset").collect();
            self.seen.lock().unwrap().push((tools, req.system.contains("core_brief_write")));
            self.turns.pop_front().unwrap_or_else(|| Err(ToolError::internal("script ended")))
        }
        fn model(&self) -> String {
            "recorded".into()
        }
        fn context_window(&self) -> Option<crate::window::Window> {
            self.windowed.context_window()
        }
    }

    #[test]
    fn backend_context_budgets_and_conversation_overrides() {
        for (backend_budget, override_budget, local, summarises) in [
            (5, 0, false, true),
            (5, 0, true, true),
            (0, 5, false, true),
            (100, 5, false, true),
            (5, 100, false, false),
            (0, 0, false, false),
            (0, 0, true, false),
        ] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let mut turns = VecDeque::from([look("a"), look("b")]);
            if summarises {
                turns.push_back(turn(vec![Block::Text { text: "Earlier work kept.".into() }], StopReason::EndTurn));
            }
            turns.push_back(turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn));
            let slot = ModelSlot {
                name: "Configured".into(),
                model: Box::new(Scripted { turns, seen: seen.clone() }),
                local,
                effort: None,
                max_turns: 5,
                context_tokens: backend_budget,
                compact: None,
                stall: None,
                tools: Default::default(),
            };
            let mut conversation = ApiConversation::start(host, vec![slot], LoopConfig { context_tokens: override_budget, ..Default::default() }).unwrap();
            conversation.send("Build it");
            let events = drain_until_done(&mut conversation, |_, _| {});
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), if summarises { 4 } else { 3 }, "backend {backend_budget}, override {override_budget}, local {local}");
            if summarises {
                assert!(seen[2].last().unwrap().text().contains("summary of the work so far"));
                assert!(seen[3][0].text().contains("Earlier work kept."));
            }
            assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
            assert!(matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens, .. }) if *input_tokens == if summarises { 40 } else { 30 }));
        }
    }

    /// A retry is offered the tool list of the backend it goes to, chosen with what the failure
    /// said: a Lean fallback after a Full backend, and the lean list once a refusal names a window
    /// too small for every tool (the refused request had them all).
    #[test]
    fn a_retry_offers_the_tool_list_chosen_for_it() {
        /// What a scripted backend answers, request by request.
        type Script = Vec<Result<TurnResult, ToolError>>;
        let done = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        let refused = || {
            Err(crate::http::status_error("Server", 400, &json!({"error": {"message": "This model's maximum context length is 32768 tokens."}}).to_string()))
        };
        let unavailable = || Err(ToolError::new(ErrorCode::EngineMissing, "temporarily unavailable"));
        let recorder = |turns: Script, seen: &Arc<Mutex<Vec<Offer>>>| {
            let windowed = Windowed { inner: Scripted { turns: VecDeque::new(), seen: Arc::default() }, asks: Arc::default(), window: None };
            Box::new(Recorded { windowed, turns: VecDeque::from(turns), seen: seen.clone() })
        };
        let slot = |name: &str, model: Box<Recorded>, tools: ToolList| ModelSlot {
            stall: None,
            compact: None,
            name: name.into(),
            model,
            local: true,
            effort: None,
            max_turns: 5,
            context_tokens: 120_000,
            tools,
        };
        // (case, the first backend's script, whether a Lean fallback follows, lean on each request offered)
        let cases: [(&str, Script, bool, [bool; 2]); 2] = [
            ("a Full backend fails over to a Lean one", vec![unavailable()], true, [false, true]),
            ("Auto refused for a 32k window", vec![refused(), done()], false, [false, true]),
        ];
        for (case, script, fallback, expected) in cases {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let first = if fallback { ToolList::Full } else { ToolList::Auto };
            let mut chain = vec![slot("A", recorder(script, &seen), first)];
            if fallback {
                chain.push(slot("B", recorder(vec![done()], &seen), ToolList::Lean));
            }
            let mut conversation = ApiConversation::start(host, chain, LoopConfig { lean_for_local: true, ..Default::default() }).unwrap();
            conversation.send("Build it");
            drain_until_done(&mut conversation, |e, _| assert!(!matches!(e, AgentEvent::Error { .. }), "{case}: {e:?}"));
            let seen = seen.lock().unwrap();
            let lean: Vec<bool> = seen
                .iter()
                .map(|(tools, memory)| {
                    assert_eq!(tools.contains(&"look".to_string()), *memory, "{case}: the memory steps follow the tool list");
                    !tools.contains(&"look".to_string())
                })
                .collect();
            assert_eq!(lean, expected, "{case}");
        }
    }

    #[test]
    fn fallback_refits_context_to_its_own_budget_and_accounts_for_the_summary() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let first = Scripted {
            turns: VecDeque::from([look("a"), look("b"), Err(ToolError::new(ErrorCode::EngineMissing, "temporarily unavailable"))]),
            seen: Arc::default(),
        };
        let fallback = Scripted {
            turns: VecDeque::from([
                turn(vec![Block::Text { text: "Earlier work kept.".into() }], StopReason::EndTurn),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let chain = vec![
            ModelSlot {
                tools: Default::default(),
                name: "Large".into(),
                model: Box::new(first),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 100,
                compact: None,
                stall: None,
            },
            ModelSlot {
                tools: Default::default(),
                name: "Small".into(),
                model: Box::new(fallback),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 5,
                compact: None,
                stall: None,
            },
        ];
        let mut conversation = ApiConversation::start(host.clone(), chain, LoopConfig::default()).unwrap();
        conversation.send("Build it");
        let events = drain_until_done(&mut conversation, |_, _| {});
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "the fallback summarises before answering");
        assert!(seen[0].last().unwrap().text().contains("summary of the work so far"));
        assert!(seen[1][0].text().contains("Earlier work kept."));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens: 40, output_tokens: 20, backend, .. }) if backend == "Small"));
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, entry)| kind == "context" && entry["budget"] == 5));
        assert!(journal.iter().any(|(kind, entry)| kind == "model_turn" && entry["purpose"] == "context_summary" && entry["backend"] == "Small"));
    }

    /// A fallback fits its own budget, counting new tool results since the last request.
    #[test]
    fn fallback_budget_counts_new_results_since_the_last_request() {
        let last_input = 10_000;
        let budget = 11_000;
        let dir = tempfile::tempdir().unwrap();
        let transcript = dir.path().join("transcript.json");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let mut history = vec![
            Msg::user_text("Build it"),
            Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] },
            Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(8000), is_error: false }] },
        ];
        for _ in 0..context::KEEP_RECENT / 2 {
            history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
            history.push(Msg::user_text("continue"));
        }
        context::save(&transcript, &history, true).unwrap();
        let mut first = turn(vec![Block::ToolUse { id: "new".into(), name: "look".into(), input: json!({"large": true}) }], StopReason::ToolUse).unwrap();
        first.usage.input_tokens = last_input;
        let primary_seen = Arc::new(Mutex::new(Vec::new()));
        let primary = Scripted {
            turns: VecDeque::from([Ok(first), Err(ToolError::new(ErrorCode::EngineMissing, "temporarily unavailable"))]),
            seen: primary_seen.clone(),
        };
        let answer = |text: &str| {
            let mut result = turn(vec![Block::Text { text: text.into() }], StopReason::EndTurn).unwrap();
            result.usage.input_tokens = last_input;
            Ok(result)
        };
        let fallback_seen = Arc::new(Mutex::new(Vec::new()));
        let fallback = Scripted { turns: VecDeque::from([answer("done"), answer("next done")]), seen: fallback_seen.clone() };
        let chain = vec![
            ModelSlot {
                tools: Default::default(),
                name: "Large".into(),
                model: Box::new(primary),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 30_000,
                compact: None,
                stall: None,
            },
            ModelSlot {
                tools: Default::default(),
                name: "Small".into(),
                model: Box::new(fallback),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: budget,
                compact: None,
                stall: None,
            },
        ];
        let mut conversation =
            ApiConversation::start(host.clone(), chain, LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")));
        {
            let seen = primary_seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            let before = context::estimate_tokens(&seen[0]);
            let grown = context::estimate_tokens(&seen[1]);
            assert!(grown < last_input && last_input < budget, "max(last_input, estimate) would still miss the growth");
            assert!(grown - before > budget - last_input, "the new result crosses the remaining budget");
        }
        let result_len = |history: &[Msg], id: &str| {
            history
                .iter()
                .flat_map(|message| &message.blocks)
                .find_map(|block| match block {
                    Block::ToolResult { tool_use_id, content, .. } if tool_use_id == id => Some(content.len()),
                    _ => None,
                })
                .unwrap()
        };
        {
            let seen = fallback_seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "trimming makes room without a summary request");
            assert!(result_len(&seen[0], "old") < 8000, "the fallback must trim after new tool output grows the history");
            assert!(result_len(&seen[0], "new") >= 8000, "the latest tool result stays complete");
        }
        // The successful fallback records the history it actually received. A short follow-up
        // must not count the already-sent tool result as new growth and summarise it again.
        conversation.send("again");
        let events = drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "next done")));
        assert_eq!(fallback_seen.lock().unwrap().len(), 2);
        let journal = host.journal.lock().unwrap();
        let trims: Vec<_> = journal.iter().filter(|(kind, entry)| kind == "context" && entry["action"] == "trim").collect();
        assert_eq!(trims.len(), 1, "the short follow-up does not compact the same growth twice");
        assert_eq!(trims[0].1["budget"], budget);
        assert!(trims[0].1["tokens_before"].as_u64().unwrap() > budget);
    }

    /// A request refused for the server's window is fitted and asked once more; a second refusal
    /// stops with the way to raise the window.
    #[test]
    fn a_request_too_long_for_the_servers_window_is_fitted_and_asked_once_more() {
        // #962: Ollama on its 64k default refused a 70k request; our 24k-local guess counts
        // characters, so the server's own count is what the next fit is measured with.
        let overflow = || {
            let body = json!({"error": {"message": "request (69944 tokens) exceeds the available context size (65536 tokens), try increasing it"}});
            Err(crate::http::status_error("Ollama (local)", 400, &body.to_string()))
        };
        let answer = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        for (turns, fits) in [(vec![overflow(), answer()], true), (vec![overflow(), overflow(), answer()], false)] {
            let dir = tempfile::tempdir().unwrap();
            let transcript = dir.path().join("transcript.json");
            let mut history = vec![
                Msg::user_text("Build it"),
                Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] },
                Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(8000), is_error: false }] },
            ];
            for _ in 0..context::KEEP_RECENT / 2 {
                history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
                history.push(Msg::user_text("continue"));
            }
            context::save(&transcript, &history, true).unwrap();
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let model = Scripted { turns: VecDeque::from(turns), seen: seen.clone() };
            let chain = vec![ModelSlot {
                tools: Default::default(),
                name: "Ollama (local)".into(),
                model: Box::new(model),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 0,
                compact: None,
                stall: None,
            }];
            let mut conversation =
                ApiConversation::start(host.clone(), chain, LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
            conversation.send("continue");
            let events = drain_until_done(&mut conversation, |_, _| {});
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2, "asked once more, never again (fits={fits})");
            let old = |h: &[Msg]| {
                h.iter()
                    .flat_map(|m| &m.blocks)
                    .find_map(|b| match b {
                        Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "old" => Some(content.len()),
                        _ => None,
                    })
                    .unwrap()
            };
            assert_eq!(old(&seen[0]), 8000);
            assert!(old(&seen[1]) < 8000, "room was made before asking again");
            assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("65536"))), "{events:?}");
            let journal = host.journal.lock().unwrap();
            assert!(journal.iter().any(|(kind, entry)| kind == "context" && entry["budget"] == 65536 - 65536 / 4 && entry["tokens_before"] == 69944));
            let error = events.iter().find_map(|e| match e {
                AgentEvent::Error { remediation, .. } => Some(remediation.clone().unwrap_or_default()),
                _ => None,
            });
            if fits {
                assert!(error.is_none(), "{events:?}");
                assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
            } else {
                assert!(error.is_some_and(|r| r.contains("OLLAMA_CONTEXT_LENGTH")), "{events:?}");
            }
        }
    }

    /// A conversation kept in `dir` whose old tool result (8000 characters) can be trimmed, or
    /// just one message when `long` is false.
    fn refit_conversation(dir: &std::path::Path, long: bool, chain: Vec<ModelSlot>) -> (ApiConversation, Arc<FakeHost>) {
        let transcript = dir.join("transcript.json");
        let mut history = vec![Msg::user_text("Build it")];
        if long {
            history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] });
            history
                .push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(8000), is_error: false }] });
            for _ in 0..context::KEEP_RECENT / 2 {
                history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
                history.push(Msg::user_text("continue"));
            }
        }
        context::save(&transcript, &history, true).unwrap();
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let conversation = ApiConversation::start(host.clone(), chain, LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
        (conversation, host)
    }

    fn old_result_len(history: &[Msg]) -> Option<usize> {
        history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
            Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "old" => Some(content.len()),
            _ => None,
        })
    }

    #[test]
    fn a_refit_makes_room_first_and_each_backend_gets_its_own() {
        let refused = |message: &str| Err(crate::http::status_error("Server", 400, &json!({"error": {"message": message}}).to_string()));
        let window_only = "This model's maximum context length is 2048 tokens.";
        let answer = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        let slot = |name: &str, model: Scripted| ModelSlot {
            tools: Default::default(),
            name: name.into(),
            model: Box::new(model),
            local: true,
            effort: None,
            max_turns: 5,
            context_tokens: 0,
            compact: None,
            stall: None,
        };

        // No count of the refused request: it was larger than the window, so room is made all the same.
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let model = Scripted { turns: VecDeque::from([refused(window_only), answer()]), seen: seen.clone() };
        let (mut conversation, _) = refit_conversation(dir.path(), true, vec![slot("A", model)]);
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |_, _| {});
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(old_result_len(&seen[1]).unwrap() < 8000, "trimmed before asking again");

        // Nothing to trim: the same request isn't sent again.
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let model = Scripted { turns: VecDeque::from([refused(window_only), answer()]), seen: seen.clone() };
        let (mut conversation, _) = refit_conversation(dir.path(), false, vec![slot("A", model)]);
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |_, _| {});
        assert_eq!(seen.lock().unwrap().len(), 1, "an unchanged request isn't asked again");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");

        // A fallback refused for its own window is fitted and asked once more too.
        let dir = tempfile::tempdir().unwrap();
        let (first_seen, second_seen) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let ollama = "request (69944 tokens) exceeds the available context size (65536 tokens)";
        let first = Scripted { turns: VecDeque::from([refused(ollama), refused(ollama)]), seen: first_seen.clone() };
        // B's 2048-token window is small enough that it summarises before asking again.
        let second = Scripted { turns: VecDeque::from([refused(window_only), answer(), answer()]), seen: second_seen.clone() };
        let (mut conversation, _) = refit_conversation(dir.path(), true, vec![slot("A", first), slot("B", second)]);
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |_, _| {});
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        assert_eq!((first_seen.lock().unwrap().len(), second_seen.lock().unwrap().len()), (2, 3), "A asked twice; B refused, summarised, answered");
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");
    }

    #[test]
    fn fallback_chain_and_refusal() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let failing = Scripted { turns: VecDeque::from([Err(ToolError::new(ErrorCode::EngineMissing, "down"))]), seen: Arc::default() };
        let refusing = Scripted {
            turns: VecDeque::from([turn(vec![], StopReason::Refusal), turn(vec![Block::Text { text: "ok".into() }], StopReason::EndTurn)]),
            seen: Arc::default(),
        };
        let chain = vec![
            ModelSlot {
                tools: Default::default(),
                name: "A".into(),
                model: Box::new(failing),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 0,
                compact: None,
                stall: None,
            },
            ModelSlot {
                tools: Default::default(),
                name: "B".into(),
                model: Box::new(refusing),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 0,
                compact: None,
                stall: None,
            },
        ];
        let mut c = ApiConversation::start(host, chain, LoopConfig::default()).unwrap();
        c.send("q");
        let ev = drain_until_done(&mut c, |_, _| {});
        assert!(ev.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("Trying B"))));
        assert!(ev.iter().any(|e| matches!(e, AgentEvent::Error { message, .. } if message.contains("declined"))));
        assert!(matches!(ev.last(), Some(AgentEvent::TurnDone { backend, .. }) if backend == "B"));
        c.send("again");
        let ev = drain_until_done(&mut c, |_, _| {});
        assert!(ev.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "ok")));
        assert!(!c.is_busy() || c.poll().is_empty());
    }

    /// A fallback is sent the effort it was set to, not the failed backend's (#1813: Claude's
    /// `max` would reach an OpenAI-style API that refuses it).
    #[test]
    fn a_fallback_is_sent_its_own_effort() {
        struct Efforts {
            reply: Result<TurnResult, ToolError>,
            seen: Arc<Mutex<Vec<Effort>>>,
        }
        impl ChatModel for Efforts {
            fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
                self.seen.lock().unwrap().push(req.effort);
                self.reply.clone()
            }
            fn model(&self) -> String {
                "efforts".into()
            }
        }
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let (first, second) = (Arc::default(), Arc::default());
        let failing = Efforts { reply: Err(ToolError::new(ErrorCode::EngineMissing, "down")), seen: Arc::clone(&first) };
        let answering = Efforts { reply: turn(vec![Block::Text { text: "ok".into() }], StopReason::EndTurn), seen: Arc::clone(&second) };
        let chain = vec![
            ModelSlot {
                stall: None,
                compact: None,
                name: "A".into(),
                model: Box::new(failing),
                local: false,
                effort: Some(Effort::Max),
                max_turns: 5,
                context_tokens: 0,
                tools: Default::default(),
            },
            ModelSlot {
                stall: None,
                compact: None,
                name: "B".into(),
                model: Box::new(answering),
                local: false,
                effort: Some(Effort::Minimal),
                max_turns: 5,
                context_tokens: 0,
                tools: Default::default(),
            },
        ];
        let mut c = ApiConversation::start(host, chain, LoopConfig::default()).unwrap();
        c.send("q");
        let ev = drain_until_done(&mut c, |_, _| {});
        assert!(matches!(ev.last(), Some(AgentEvent::TurnDone { backend, .. }) if backend == "B"));
        assert_eq!(*first.lock().unwrap(), [Effort::Max]);
        assert_eq!(*second.lock().unwrap(), [Effort::Minimal]);
    }

    #[test]
    fn compaction_keeps_small_results_and_previews_large_ones() {
        use craft_anything_evidence::{Environment, EvidenceBuilder, Subject};
        let small = EvidenceBuilder::new("op", Subject::default(), Environment::builtin(true)).result(json!({"a": 1})).summary("small").build().unwrap();
        let (text, summary, id) = compact(&ToolOutput::evidence(small.clone()));
        assert!(text.contains("\"result\":{\"a\":1}"));
        assert_eq!(summary, "small");
        assert_eq!(id, Some(small.id));
        let big = EvidenceBuilder::new("op", Subject::default(), Environment::builtin(true)).result(json!({"s": "x".repeat(100_000)})).build().unwrap();
        let (text, _, _) = compact(&ToolOutput::evidence(big));
        assert!(text.len() < RESULT_BUDGET + 2048);
        assert!(text.contains("result_preview"));
        let (text, _, id) = compact(&ToolOutput::Value(json!({"k": "v"})));
        assert!(text.contains("\"k\""));
        assert!(id.is_none());
        assert!(truncate_json(&json!("é".repeat(50_000)), 1000).len() < 1100);
    }

    /// A read bigger than a result can show comes as a page that ends at a line, says there's
    /// more and where it starts, and reading on from there covers the file without a gap.
    #[test]
    fn a_read_too_big_for_one_result_comes_as_a_page_that_says_where_the_rest_starts() {
        let file: String = (0..4000).map(|i| format!("line {i} \"quoted\" \\\\ text\n")).collect();
        let total = file.lines().count() as u64;
        let read = |offset: u64| {
            let text: String = file.split_inclusive('\n').skip(offset as usize).collect();
            let lines = text.lines().count();
            ToolOutput::Value(json!({"path": "a.c", "offset": offset, "lines": lines, "total_lines": total, "more": false, "text": text}))
        };
        let (mut offset, mut seen, mut pages) = (0u64, String::new(), 0);
        while offset < total && pages < 100 {
            let (shown, _, _) = compact_within(&read(offset), 8 * 1024);
            assert!(shown.len() <= 8 * 1024, "{} bytes", shown.len());
            let page: Value = serde_json::from_str(&shown).expect("a page is whole JSON");
            let r = &page["result"];
            let text = r["text"].as_str().unwrap();
            assert!(text.ends_with('\n'));
            seen.push_str(text);
            let next = r["next_offset"].as_u64().unwrap_or(total);
            assert_eq!(r["more"].as_bool(), Some(next < total));
            assert!(next > offset);
            offset = next;
            pages += 1;
        }
        assert!(pages > 1);
        assert_eq!(seen, file);
        // One that fits is shown as it is.
        let small = ToolOutput::Value(json!({"path": "b.c", "offset": 0, "lines": 1, "more": false, "text": "x\n"}));
        assert_eq!(compact_within(&small, 8 * 1024).0, small.to_json().to_string());
    }

    /// A line longer than the page shows its start, and the next read moves on past it.
    #[test]
    fn a_line_longer_than_a_page_shows_its_start_and_reading_moves_on() {
        let out = ToolOutput::Value(json!({"path": "a.min.js", "offset": 3, "lines": 1, "more": false, "text": format!("{}\n", "x".repeat(50_000))}));
        let (shown, _, _) = compact_within(&out, 4 * 1024);
        assert!(shown.len() <= 4 * 1024);
        let r = &serde_json::from_str::<Value>(&shown).unwrap()["result"];
        assert!(r["text"].as_str().is_some_and(|t| !t.is_empty()));
        assert_eq!(r["next_offset"].as_u64(), Some(4));
    }

    /// Results are as large as usual while there's room, smaller as the conversation fills, shared
    /// among a round's calls, and never too small to read.
    #[test]
    fn results_shrink_as_the_conversation_nears_its_budget() {
        let roomy = result_budget(200_000, 10_000, 1);
        let late = result_budget(200_000, 195_000, 1);
        let full = result_budget(200_000, 210_000, 1);
        assert_eq!(roomy, RESULT_BUDGET);
        assert!(late < roomy && full <= late && full > 0);
        assert!(result_budget(200_000, 190_000, 4) < result_budget(200_000, 190_000, 1));
    }
}

#[cfg(test)]
mod reread_tests {
    use super::*;

    /// A decompile that gives the same pseudo-C under a new evidence id is a repeat; other
    /// pseudo-C, or another result that differs at all, isn't.
    #[test]
    fn a_decompile_repeats_by_its_pseudo_c_not_its_evidence_id() {
        let ev = |id: &str, code: &str| json!({"evidence_id": id, "result": {"entry": "0x10", "pseudo_code": code}}).to_string();
        assert!(same_answer(&ev("ev_1", "int f(void) {}"), &ev("ev_2", "int f(void) {}")));
        assert!(!same_answer(&ev("ev_1", "int f(void) {}"), &ev("ev_2", "int f(void) { return 1; }")));
        assert!(!same_answer(r#"{"result":{"text":"a"}}"#, r#"{"result":{"text":"b"}}"#));
    }

    /// A request that only adds to the last one isn't read afresh; one whose system prompt, tools,
    /// thinking level or an earlier message changed is, and says which.
    #[test]
    fn a_request_says_where_it_stops_starting_like_the_last() {
        let tool = |d: &str| ToolDef { name: "t".into(), description: d.into(), schema: json!({}) };
        let msgs = |n: usize| (0..n).map(|i| Msg::user_text(format!("m{i}"))).collect::<Vec<_>>();
        let last = Opening::of("sys", &[tool("a")], None, &msgs(5));
        assert_eq!(last.reread(&Opening::of("sys", &[tool("a")], None, &msgs(8))), None, "only added to");
        assert!(last.reread(&Opening::of("sys2", &[tool("a")], None, &msgs(8))).is_some_and(|w| w.contains("system prompt")));
        assert!(last.reread(&Opening::of("sys", &[tool("b")], None, &msgs(8))).is_some_and(|w| w.contains("tools")));
        assert!(last.reread(&Opening::of("sys", &[tool("a")], Some(Effort::Low), &msgs(8))).is_some_and(|w| w.contains("thinking level")));
        let mut changed = msgs(8);
        changed[1] = Msg::user_text("other");
        assert!(last.reread(&Opening::of("sys", &[tool("a")], None, &changed)).is_some_and(|w| w.starts_with("message 2 ")));
        let mut last_changed = msgs(5);
        last_changed[4] = Msg::user_text("results and a note");
        assert_eq!(last.reread(&Opening::of("sys", &[tool("a")], None, &last_changed)), None, "the message replied to may grow");
    }

    /// A call through call_tool that left out its input is shown its own last call with one.
    #[test]
    fn a_bare_call_is_shown_its_last_call_with_input() {
        let call = |id: &str, input: Value| Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.into(), name: "call_tool".into(), input }] };
        let h = vec![
            call("a", json!({"tool": "native_reasm_hybrid", "arguments": {"folder": "rebuild/match/D3DDrv.dll"}})),
            call("b", json!({"tool": "native_match_next", "arguments": {"folder": "x"}})),
            call("c", json!({"tool": "native_reasm_hybrid"})),
        ];
        assert_eq!(last_input_of(&h, "native_reasm_hybrid"), Some(json!({"folder": "rebuild/match/D3DDrv.dll"})));
        assert_eq!(last_input_of(&h, "native_roadmap"), None);
    }

    /// A tool's input refused through call_tool is answered with the call's shape and the schema.
    #[test]
    fn a_call_through_call_tool_with_wrong_input_is_shown_its_schema() {
        let schema = json!({"type": "object", "required": ["folder"], "properties": {"folder": {"type": "string"}}});
        let note = call_shape_note("native_match_next", Some(&schema));
        assert!(note.contains("\"arguments\"") && note.contains("native_match_next") && note.contains("\"folder\""), "{note}");
        assert!(call_shape_note("x", None).contains(tool_selection::SEARCH_TOOL));
    }

    /// A call made three times among the last few, answered the same, with others between, is
    /// a circle; one whose answer changed isn't, and neither is one made only twice.
    #[test]
    fn the_same_call_round_a_circle_is_seen() {
        let mut h: Vec<Msg> = Vec::new();
        let mut n = 0;
        let mut add = |h: &mut Vec<Msg>, name: &str, input: Value, answer: &str| {
            n += 1;
            let id = format!("c{n}");
            h.push(Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.clone(), name: name.into(), input }] });
            h.push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id, content: answer.into(), is_error: false }] });
        };
        let find = json!({"command": "findstr /n 0x100234f0 context.json"});
        let read = json!({"path": "context.json", "offset": 5380});
        for _ in 0..2 {
            add(&mut h, "build_command_run", find.clone(), r#"{"stdout":"5384: x"}"#);
            add(&mut h, "build_file_read", read.clone(), r#"{"text":"y"}"#);
        }
        assert!(!same_call_lately(&h, "build_command_run", &find), "twice");
        add(&mut h, "build_command_run", find.clone(), r#"{"stdout":"5384: x"}"#);
        assert!(same_call_lately(&h, "build_command_run", &find), "three times, the same");
        add(&mut h, "build_command_run", find.clone(), r#"{"stdout":"5384: changed"}"#);
        assert!(!same_call_lately(&h, "build_command_run", &find), "its answer changed");
        assert!(!same_call_lately(&h, "native_reasm_hybrid", &json!({})), "a build isn't held to it");
        // A failed build isn't run again until something that may change the code has run.
        let folder = json!({"folder": "m"});
        let mut b = Vec::new();
        assert!(!build_unchanged(&b, "native_reasm_hybrid", &folder), "never built");
        add(&mut b, "native_reasm_hybrid", folder.clone(), r#"{"result":{"built":false}}"#);
        add(&mut b, "native_function_pseudocode", json!({"function": "0x1"}), "pseudo-C");
        assert!(build_unchanged(&b, "native_reasm_hybrid", &folder), "only a read since");
        assert!(!build_unchanged(&b, "native_reasm_hybrid", &json!({"folder": "other"})), "another build");
        add(&mut b, "build_files_edit", json!({"path": "a.h"}), r#"{"result":{"edited":["a.h"]}}"#);
        assert!(!build_unchanged(&b, "native_reasm_hybrid", &folder), "an edit since");
        add(&mut b, "native_reasm_hybrid", folder.clone(), r#"{"result":{"built":true}}"#);
        assert!(!build_unchanged(&b, "native_reasm_hybrid", &folder), "the last build worked");
        // An edit made, undone and made again.
        let add_fn = json!({"path": "hybrid.json", "edits": [{"old_text": "[]", "new_text": "[f]"}]});
        let take_out = json!({"path": "hybrid.json", "edits": [{"old_text": "[f]", "new_text": "[]"}]});
        let edited = r#"{"result":{"edited":["hybrid.json"]}}"#;
        add(&mut h, "build_files_edit", add_fn.clone(), edited);
        assert!(!edit_undone_lately(&h, "build_files_edit", &add_fn), "once");
        add(&mut h, "build_files_edit", take_out.clone(), edited);
        add(&mut h, "build_files_edit", add_fn.clone(), edited);
        assert!(edit_undone_lately(&h, "build_files_edit", &add_fn), "made twice, undone between");
        assert!(!edit_undone_lately(&h, "build_file_read", &add_fn));
    }

    /// A refused reread of one page of a longer file says where the next page starts, and still
    /// counts as a reread; a whole file's doesn't add it.
    #[test]
    fn a_refused_reread_of_a_page_says_where_the_next_starts() {
        let page = json!({"result": {"lines": 470, "more": true, "next_offset": 470, "total_lines": 2366}}).to_string();
        let note = reread_note(&page);
        assert!(note.contains("offset 470") && is_reread(&note), "{note}");
        let whole = json!({"result": {"lines": 40, "more": false, "total_lines": 40}}).to_string();
        assert_eq!(reread_note(&whole), REREAD_NOTE);
    }

    /// Refused rereads are counted in a row; anything else answered between starts again.
    #[test]
    fn refused_rereads_are_counted_in_a_row() {
        let pair = |id: &str, answer: &str| {
            [
                Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.into(), name: "build_file_read".into(), input: json!({"path": id}) }] },
                Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: answer.into(), is_error: true }] },
            ]
        };
        let mut h: Vec<Msg> = pair("a", REREAD_NOTE).into_iter().collect();
        for i in 0..REREADS_REFUSED_END_TURN {
            h.extend(pair(&format!("r{i}"), REREADS_STOP_NOTE));
        }
        assert_eq!(rereads_refused(&h), REREADS_REFUSED_END_TURN);
        h.extend(pair("w", "written"));
        assert_eq!(rereads_refused(&h), 0);
    }

    /// After four rereads in a row a read is stopped but a write isn't: the 3:06 AM build refused
    /// FDNY's builder the write the stop's note asked for, seventeen times.
    #[test]
    fn the_reread_stop_lets_a_write_through() {
        let h: Vec<Msg> = (0..4)
            .flat_map(|i| {
                let id = format!("r{i}");
                [
                    Msg {
                        role: Speaker::Assistant,
                        blocks: vec![Block::ToolUse { id: id.clone(), name: "build_file_read".into(), input: json!({"path": id}) }],
                    },
                    Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id, content: REREAD_NOTE.into(), is_error: false }] },
                ]
            })
            .collect();
        assert!(rereading_in_a_row(&h));
        let stops = |name: &str| SAME_CALLS_READS.contains(&name) && name != "build_file_write" && rereading_in_a_row(&h);
        assert!(stops("build_file_read"));
        assert!(!stops("build_file_write"));
    }

    /// Reads answered "still above" four times in a row stop further reads, whatever files they
    /// name; a result of anything else between starts the count again.
    #[test]
    fn reads_of_unchanged_files_in_a_row_stop() {
        let mut h = Vec::new();
        let add = |h: &mut Vec<Msg>, id: &str, answer: &str| {
            h.push(Msg {
                role: Speaker::Assistant,
                blocks: vec![Block::ToolUse { id: id.into(), name: "build_file_read".into(), input: json!({"path": id}) }],
            });
            h.push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: answer.into(), is_error: false }] });
        };
        for i in 0..3 {
            add(&mut h, &format!("f{i}"), REREAD_NOTE);
        }
        assert!(!rereading_in_a_row(&h));
        add(&mut h, "f3", REREAD_NOTE);
        assert!(rereading_in_a_row(&h));
        add(&mut h, "w", "written");
        assert!(!rereading_in_a_row(&h), "something else done starts the count again");
    }

    /// The same call answered the same three times in a row isn't run a fourth; a call whose
    /// answer changes (a status being polled), or another call between, is.
    #[test]
    fn a_call_repeated_with_the_same_answer_is_not_run_again() {
        let input = json!({"path": "a.c"});
        let mut h = Vec::new();
        let add = |h: &mut Vec<Msg>, id: &str, answer: &str| {
            h.push(Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.into(), name: "build_file_read".into(), input: input.clone() }] });
            h.push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: answer.into(), is_error: false }] });
        };
        add(&mut h, "1", "text");
        add(&mut h, "2", REREAD_NOTE);
        assert!(!same_call_again(&h, "build_file_read", &input));
        add(&mut h, "3", "text");
        assert!(same_call_again(&h, "build_file_read", &input));
        // Refused, then asked again at once: it runs, rather than refusing every few seconds.
        add(&mut h, "4", SAME_CALLS_NOTE);
        assert!(!same_call_again(&h, "build_file_read", &input));
        let mut polled = Vec::new();
        for (i, a) in ["running 1", "running 2", "running 3"].iter().enumerate() {
            add(&mut polled, &i.to_string(), a);
        }
        assert!(!same_call_again(&polled, "build_file_read", &input));
    }

    /// A read answered with the note last time is answered with the file the next.
    #[test]
    fn a_read_asked_again_after_the_note_gets_the_file() {
        let input = json!({"path": "a.c"});
        let call =
            |id: &str| Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.into(), name: "build_file_read".into(), input: input.clone() }] };
        let answer =
            |id: &str, c: &str| Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: c.into(), is_error: false }] };
        let mut h = vec![call("1"), answer("1", "text")];
        assert!(!noted_last_time(&h, "build_file_read", &input));
        h.extend([call("2"), answer("2", REREAD_NOTE)]);
        assert!(noted_last_time(&h, "build_file_read", &input));
    }

    /// Writes of a split's C files since the last hybrid build are counted; a build resets them.
    #[test]
    fn writing_split_c_files_without_building_is_noted() {
        let call = |name: &str, path: &str| Msg {
            role: Speaker::Assistant,
            blocks: vec![Block::ToolUse { id: "x".into(), name: name.into(), input: json!({"path": path}) }],
        };
        let mut h: Vec<Msg> = ["a", "b"].iter().map(|f| call("build_file_write", &format!("rebuild/match/M/src/{f}.c"))).collect();
        assert!(unbuilt_note(&h).is_none());
        h.push(call("build_file_write", "rebuild/match/M/src/c.c"));
        assert!(unbuilt_note(&h).is_some());
        h.push(call("native_reasm_hybrid", ""));
        h.push(call("build_file_write", "rebuild/match/M/src/d.c"));
        assert!(unbuilt_note(&h).is_none());
        // A build through call_tool resets them too.
        h.extend(["e", "f"].iter().map(|f| call("build_file_write", &format!("rebuild/match/M/src/{f}.c"))));
        assert!(unbuilt_note(&h).is_some());
        h.push(Msg {
            role: Speaker::Assistant,
            blocks: vec![Block::ToolUse { id: "y".into(), name: "call_tool".into(), input: json!({"tool": "native_reasm_hybrid"}) }],
        });
        h.push(call("build_file_write", "rebuild/match/M/src/g.c"));
        assert!(unbuilt_note(&h).is_none(), "{:?}", unbuilt_note(&h));
    }
}

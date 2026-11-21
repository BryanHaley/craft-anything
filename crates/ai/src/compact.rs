//! Auto-compaction (`auto_compact` on a backend): when a conversation grows past its limit
//! (`context_tokens`, or the window its server reported), separate requests to the same backend,
//! with no tools and none of the conversation besides the part they're given, read the oldest part
//! in chunks of `compact_chunk_tokens`, each overlapping the one before, and keep running notes of
//! what the work needs: the goal, the person's requests, decisions, what's done and left, and the
//! exact path, URL or id of everything, so the agent can look it up again. The notes replace that
//! part.
//!
//! The first `compact_keep` messages from the person and from the agent, and the last as many of
//! each, stay word for word. The result must fit in a quarter of the limit; when one pass leaves
//! it larger, a second pass shortens the notes, and when the messages kept word for word are
//! already a quarter or more, compaction refuses and says to lower `compact_keep`.
//!
//! Every result keeps the shape providers require: the first message is the person's, each tool
//! call keeps its result, and two messages from the same side are joined.

use crate::config::BackendOptions;
use crate::context::estimate_tokens;
use crate::model::{Block, Effort, Msg, Speaker};
use craft_anything_evidence::ToolError;

/// Tokens of conversation each compaction request reads, unless set.
pub const DEFAULT_CHUNK_TOKENS: u64 = 16_000;
/// Messages from each side kept word for word at each end, unless set.
pub const DEFAULT_KEEP: usize = 2;
/// The smallest chunk: smaller ones would spend most of each request on the notes.
const MIN_CHUNK_TOKENS: u64 = 1_000;
/// A compacted conversation must fit in this fraction of the limit (one quarter).
pub const TARGET_DIVISOR: u64 = 4;
/// Each chunk starts with this fraction of the one before (a tenth), so nothing at a boundary is
/// read without what led up to it.
const OVERLAP_DIVISOR: usize = 10;
/// Characters of a tool call's input shown to the summariser: enough for its paths and options;
/// a file's whole new content is on disk, under the path that's kept.
const MAX_INPUT_CHARS: usize = 2_000;
/// Characters of one text inside a tool call's input (a file's new content, say).
const MAX_INPUT_TEXT: usize = 300;
/// How deep a tool call's input is shortened; deeper values are shown as they are, then cut.
const MAX_INPUT_DEPTH: usize = 8;
/// Characters of the person's kept requests shown with each compaction request.
const MAX_ASKED_CHARS: usize = 8_000;
/// Characters of one tool result shown to the summariser.
const MAX_RESULT_CHARS: usize = 8_000;
/// The fewest tokens the notes may take; below this they can't hold the work.
const MIN_NOTES_TOKENS: u64 = 200;
/// Every message that replaced earlier ones starts with this (and older summaries did too).
const NOTES_PREFIX: &str = "(Earlier messages were ";
const NOTES_OPEN: &str = "<<<notes>>>";
const NOTES_CLOSE: &str = "<<<end of notes>>>";
const PROMPT_OPEN: &str = "<<<request>>>";
const PROMPT_CLOSE: &str = "<<<end of request>>>";
const CHECKLIST_OPEN: &str = "<<<checklist>>>";
const CHECKLIST_CLOSE: &str = "<<<end of checklist>>>";
/// The tools a builder sets its checklist with (the plan the person watches): ours for API
/// builders, and Claude Code's, which has the same shape (`{todos: [{content, activeForm, status}]}`).
pub const CHECKLIST_TOOLS: &[&str] = &["build_checklist", "TodoWrite"];
/// Where a builder writes what it learns about the original (addresses, offsets, layouts), kept
/// word for word through every compaction: notes round and reword such values.
pub const FACTS_FILE: &str = "scratch/FACTS.md";
/// The most of the facts file a compaction carries; past it, the builder is told to read the rest.
pub const MAX_FACTS_CHARS: usize = 12_000;
const FACTS_OPEN: &str = "<<<facts>>>";
const FACTS_CLOSE: &str = "<<<end of facts>>>";

/// The facts file as a compaction's notes carry it: word for word, cut to [`MAX_FACTS_CHARS`] with
/// a note saying where the rest is.
pub fn facts_block(text: &str) -> String {
    let (shown, more) = match text.char_indices().nth(MAX_FACTS_CHARS) {
        Some((i, _)) => (text.get(..i).unwrap_or(text), true),
        None => (text, false),
    };
    let rest = if more { format!("\n(It goes on: read the rest of {FACTS_FILE} with build_file_read.)") } else { String::new() };
    format!("Your facts about the original as you wrote them in {FACTS_FILE}, word for word:\n{FACTS_OPEN}\n{}\n{FACTS_CLOSE}{rest}", shown.trim())
}
/// The record of hypotheses a builder tested while debugging, kept word for word like the facts.
pub const HYPOTHESES_FILE: &str = craft_anything_engine::tools::build_edits::HYPOTHESES_FILE;
/// The most of the record a compaction carries.
pub const MAX_HYPOTHESES_CHARS: usize = 8_000;

/// The record of hypotheses as a compaction's notes carry it: word for word, cut to
/// [`MAX_HYPOTHESES_CHARS`] with a note saying where the rest is.
pub fn hypotheses_block(text: &str) -> String {
    let (shown, more) = match text.char_indices().nth(MAX_HYPOTHESES_CHARS) {
        Some((i, _)) => (text.get(..i).unwrap_or(text), true),
        None => (text, false),
    };
    let rest = if more { format!("\n(It goes on: read the rest of {HYPOTHESES_FILE} with build_file_read.)") } else { String::new() };
    format!(
        "The hypotheses you tested while debugging, as {HYPOTHESES_FILE} has them, word for word (working notes: reopen an entry when something contradicts it):\n<<<hypotheses>>>\n{}\n<<<end of hypotheses>>>{rest}",
        shown.trim()
    )
}
/// Characters of a kept checklist (a plan of a few dozen steps fits easily).
const MAX_CHECKLIST_CHARS: usize = 8_000;

/// A backend's compaction settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compaction {
    pub chunk_tokens: u64,
    pub keep: usize,
    /// How hard the model thinks while writing the notes (`compact_effort`); low unless set.
    pub effort: Option<Effort>,
}

impl Compaction {
    /// The settings when `auto_compact` is on.
    pub fn from_options(o: &BackendOptions) -> Option<Compaction> {
        (o.auto_compact == Some(true)).then(|| Compaction {
            chunk_tokens: o.compact_chunk_tokens.filter(|n| *n > 0).map_or(DEFAULT_CHUNK_TOKENS, u64::from).max(MIN_CHUNK_TOKENS),
            keep: o.compact_keep.map_or(DEFAULT_KEEP, |n| usize::try_from(n).unwrap_or(usize::MAX)),
            effort: o.compact_effort,
        })
    }
}

/// Why a conversation couldn't be compacted.
#[derive(Debug, Clone, PartialEq)]
pub enum CompactError {
    /// The messages kept word for word take `kept` tokens, at least the `target`.
    Preserved { kept: u64, target: u64, keep: usize },
    /// Two passes left `size` tokens, more than the `target`.
    StillTooLarge { size: u64, target: u64 },
    /// A request failed or answered nothing.
    Model(ToolError),
}

impl CompactError {
    /// The error the person sees, naming `backend`'s settings.
    pub fn to_tool_error(&self, backend: &str, limit: u64) -> ToolError {
        match self {
            CompactError::Preserved { kept, target, keep } => ToolError::invalid(format!(
                "The conversation can't be compacted to a quarter of its {limit}-token limit ({target} tokens): the messages kept word for word (compact_keep = {keep}) already take about {kept}."
            ))
            .with_remediation(format!("Lower compact_keep for {backend} in config.toml, or set it to 0, then try again.")),
            CompactError::StillTooLarge { size, target } => ToolError::invalid(format!(
                "Compacting twice left the conversation at about {size} tokens, more than a quarter of its {limit}-token limit ({target})."
            ))
            .with_remediation(format!("Raise context_tokens for {backend} in config.toml if its server has room, or lower compact_keep.")),
            CompactError::Model(e) => ToolError::internal(format!("Couldn't compact the conversation: {}", e.message))
                .with_remediation(e.remediation.clone().unwrap_or_else(|| "Try again; if it keeps failing, turn auto_compact off for this backend.".into())),
        }
    }
}

/// A compacted conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct Compacted {
    pub history: Vec<Msg>,
    /// Estimated tokens before and after.
    pub before: u64,
    pub after: u64,
    pub passes: usize,
    pub chunks: usize,
    /// The messages the notes replaced, word for word, for the conversation's archive.
    pub replaced: Vec<Msg>,
}

/// What a compaction request asks: the instructions, the text, and the most it may answer.
pub struct Ask<'a> {
    pub system: &'a str,
    pub prompt: &'a str,
    pub max_tokens: u32,
}

/// Where compaction is: pass 1 or 2, chunk `index` (from 1) of `count`.
pub struct Progress {
    pub pass: usize,
    pub index: usize,
    pub count: usize,
}

/// Compact `history` to a quarter of `limit` tokens, asking a model through `ask`.
pub fn compact(
    history: &[Msg],
    cfg: Compaction,
    limit: u64,
    ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Compacted, CompactError> {
    compact_with(history, cfg, limit, None, ask, progress)
}

/// [`compact`], with `recall` (how to look up the replaced messages, when they are kept) told to
/// the agent in the notes message.
///
/// When what's kept word for word doesn't fit (the brief, the newest results, the facts), it
/// tries again with every long tool result cut to [`SHORT_RESULT_CHARS`], then keeping fewer
/// messages word for word, before giving up: a revision of the xv6 build stopped at its second
/// tool call, as the brief, the standards file it had just read and a page of lint findings came
/// to more than a quarter of the limit, and an unattended run has nobody to change its settings.
pub fn compact_with(
    history: &[Msg],
    cfg: Compaction,
    limit: u64,
    recall: Option<&str>,
    ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Compacted, CompactError> {
    let too_large = |r: &Result<Compacted, CompactError>| matches!(r, Err(CompactError::Preserved { .. } | CompactError::StillTooLarge { .. }));
    let first = compact_once(history, cfg, limit, recall, ask, progress);
    if !too_large(&first) {
        return first;
    }
    let shortened = shorten_results(history, SHORT_RESULT_CHARS);
    let mut last = first;
    for keep in [cfg.keep, 1, 0] {
        if keep > cfg.keep || (keep == cfg.keep && shortened == history) {
            continue;
        }
        last = compact_once(&shortened, Compaction { keep, ..cfg }, limit, recall, ask, progress);
        if !too_large(&last) {
            return last.map(|done| Compacted { before: estimate_tokens(history), ..done });
        }
    }
    last
}

/// What a long tool result keeps when compaction must cut results to fit.
pub const SHORT_RESULT_CHARS: usize = 2_000;

/// `history` with every tool result longer than `max` characters cut to its start, saying how
/// long it was and how to get the rest (the tool or file is still there).
pub fn shorten_results(history: &[Msg], max: usize) -> Vec<Msg> {
    history
        .iter()
        .map(|m| {
            let mut m = m.clone();
            for b in &mut m.blocks {
                if let Block::ToolResult { content, .. } = b {
                    let total = content.chars().count();
                    if total > max {
                        let kept: String = content.chars().take(max).collect();
                        *content = format!(
                            "{kept}\n… (cut from {total} characters when the conversation was compacted: run the tool again, or read the file, for the rest)"
                        );
                    }
                }
            }
            m
        })
        .collect()
}

/// One attempt at [`compact_with`], keeping `cfg.keep` messages word for word at each end.
fn compact_once(
    history: &[Msg],
    cfg: Compaction,
    limit: u64,
    recall: Option<&str>,
    ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Compacted, CompactError> {
    let before = estimate_tokens(history);
    let target = limit / TARGET_DIVISOR;
    let (clean, earlier) = take_notes(history);
    let plan = plan(&clean, cfg.keep).ok_or(CompactError::Preserved { kept: estimate_tokens(&clean), target, keep: cfg.keep })?;
    let (head, rest) = clean.split_at(plan.head);
    let (middle, tail) = rest.split_at(plan.tail - plan.head);
    // The person's first and last requests stay word for word: those in the head and the tail
    // already do; the rest come from the part being replaced (and from the notes that replaced
    // earlier parts), in order.
    let in_head = head.iter().filter(|m| is_prompt(m)).count();
    let in_tail = tail.iter().filter(|m| is_prompt(m)).count();
    let mut requests = earlier.requests.clone();
    requests.extend(middle.iter().filter(|m| is_prompt(m)).map(Msg::text));
    let first = cfg.keep.saturating_sub(in_head).min(requests.len());
    let last_from = requests.len().saturating_sub(cfg.keep.saturating_sub(in_tail)).max(first);
    let kept_requests: Vec<String> = requests.iter().take(first).chain(requests.iter().skip(last_from)).cloned().collect();
    // The builder's checklist (the plan the person watches) stays word for word too: notes would
    // lose its steps and their status, and the builder would carry on without its plan. When the
    // tail has a newer one, that one is still in the conversation.
    let checklist = if latest_checklist(tail).is_some() { None } else { latest_checklist(middle).or(earlier.checklist) };
    let verbatim = Verbatim { requests: kept_requests, checklist, recall: recall.map(str::to_string) };
    let kept =
        estimate_tokens(head).saturating_add(estimate_tokens(tail)).saturating_add(text_tokens(&notes_text("", &verbatim))).saturating_add(MIN_NOTES_TOKENS);
    if kept >= target {
        return Err(CompactError::Preserved { kept, target, keep: cfg.keep });
    }
    let notes_tokens = (target - kept).saturating_add(MIN_NOTES_TOKENS).min(cfg.chunk_tokens / 4).max(MIN_NOTES_TOKENS);
    let text: String = middle.iter().map(render).collect();
    let chunk_chars = usize::try_from(cfg.chunk_tokens.saturating_mul(4)).unwrap_or(usize::MAX);
    let parts = chunks(&text, chunk_chars);
    // What the person asked stays in the conversation, so the notes needn't repeat it, but each
    // request sees it: without it a live run's notes said the requirements were unknown.
    let asked: Vec<String> = head.iter().filter(|m| is_prompt(m)).map(Msg::text).chain(verbatim.requests.iter().cloned()).collect();
    let asked = cut(&asked.join("\n\n"), MAX_ASKED_CHARS);
    let mut notes = earlier.notes;
    for (i, part) in parts.iter().enumerate() {
        progress(Progress { pass: 1, index: i + 1, count: parts.len() });
        let prompt = chunk_prompt(&asked, &notes, i + 1, parts.len(), part);
        notes = answer(ask, &system_prompt(words(notes_tokens)), &prompt, notes_tokens)?;
    }
    let mut out = rebuilt(head, &notes, &verbatim, tail);
    let mut passes = 1;
    if estimate_tokens(&out) > target {
        // A second pass: the notes alone, shortened to what's left after the kept messages.
        let room = (target - kept).saturating_add(MIN_NOTES_TOKENS);
        progress(Progress { pass: 2, index: 1, count: 1 });
        let prompt = format!(
            "These are the working notes of a long conversation, and they're too long. Rewrite them in at most {} words, under the same rules: keep every path, URL, id and command exactly, and the goal, requests, decisions, what's done and what's left. Shorten everything else before the findings about the original, and keep each finding's values exactly.\n\n{NOTES_OPEN}\n{}\n{NOTES_CLOSE}",
            words(room),
            notes.trim()
        );
        notes = answer(ask, &system_prompt(words(room)), &prompt, room)?;
        out = rebuilt(head, &notes, &verbatim, tail);
        passes = 2;
    }
    let after = estimate_tokens(&out);
    if after > target {
        return Err(CompactError::StillTooLarge { size: after, target });
    }
    Ok(Compacted { history: out, before, after, passes, chunks: parts.len(), replaced: middle.to_vec() })
}

/// One request's answer, refused when empty.
fn answer(ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>, system: &str, prompt: &str, notes_tokens: u64) -> Result<String, CompactError> {
    // Room for the notes, and for a model that thinks before it writes.
    let max_tokens = u32::try_from(notes_tokens.saturating_mul(2).max(4_096)).unwrap_or(u32::MAX);
    let notes = ask(Ask { system, prompt, max_tokens }).map_err(CompactError::Model)?;
    let notes = strip_markers(&notes);
    if notes.trim().is_empty() {
        return Err(CompactError::Model(ToolError::internal("The model answered a compaction request with no notes.")));
    }
    Ok(notes)
}

/// About `tokens` tokens in words (three words to four tokens).
fn words(tokens: u64) -> u64 {
    tokens.saturating_mul(3) / 4
}

fn text_tokens(text: &str) -> u64 {
    u64::try_from(text.len()).unwrap_or(u64::MAX) / 4
}

/// What the summariser is told.
fn system_prompt(words: u64) -> String {
    format!(
        "You keep the working notes of a long conversation between a person, a coding agent and the agent's tools, so the agent can carry on once the original messages are gone. You get the notes so far and the next part of the conversation; answer with the complete updated notes and nothing else.\n\nKeep what the work needs: the goal and everything the person asked for or prefers; decisions and their reasons; facts learned about the project and anything it studies; what has been done; errors met and whether they were fixed; what is left to do. For every file, folder, URL, command, tool, evidence id or other id, write its exact path or name so the agent can look it up again with its tools; don't copy a file's contents, say what is in it and where. Leave out chit-chat, repeated attempts that led nowhere, and anything later replaced. Use short headed lists in plain text, at most {words} words. Don't call tools.\n\n{RE_NOTES}\n\n{TOOL_LESSONS}"
    )
}

/// What the agent learned about its tools and this computer, kept like the findings: the xv6
/// builder lost "the batch decompiler can't read RISC-V" and "this xv6 names it kfork" to
/// compactions and paid for each again.
const TOOL_LESSONS: &str = "Keep a \"Lessons about the tools and this computer\" section too, and never drop an entry from it unless it stopped being true: a tool that didn't work for something and what worked instead; parameters the agent got wrong and the right ones; names in the original that differ from what it expected; shell and quoting traps on this computer; where programs are (their paths); commands that hang, never exit or need a time limit. One line each, with the exact tool, parameter, path or command.";

/// The part of the summariser's instructions for what was learned about the software studied:
/// this is reverse-engineering work, and a finding paraphrased is a finding lost.
const RE_NOTES: &str = "The work studies existing software (reverse engineering) to rebuild it, so what was learned about the original is the most valuable part of the notes: keep a \"Findings about the original\" section and never drop an entry from it unless it was proved wrong (then say so). Copy each detail character for character, never rounded, reworded or converted: addresses, offsets, sizes and constants (hex as written); function, symbol, class, method, export and import names; file formats and their layouts (magic bytes, header and record fields with offsets, types, sizes and byte order); data and save structures; strings and messages the original shows; protocols, endpoints, IPC channels and their messages; keys in config and registry; asset names, archive paths and their formats; engine, framework, compiler and library names with versions; screen sizes, timings, colours, speeds and other values the rebuild must match; evidence ids, finding ids and their confidence; hypotheses and whether each was confirmed; open unknowns. For each, say where it came from (the tool, the file and offset, or the address).";

fn chunk_prompt(asked: &str, notes: &str, index: usize, count: usize, part: &str) -> String {
    let notes = if notes.trim().is_empty() { "(none yet)" } else { notes.trim() };
    let asked = if asked.trim().is_empty() {
        String::new()
    } else {
        format!(
            "What the person asked, which stays in the conversation word for word (for context; the notes needn't repeat it):\n<<<asked>>>\n{}\n<<<end of asked>>>\n\n",
            asked.trim()
        )
    };
    format!(
        "{asked}Notes so far:\n{NOTES_OPEN}\n{notes}\n{NOTES_CLOSE}\n\nPart {index} of {count} of the conversation (its first lines may repeat the end of the part before):\n<<<part>>>\n{part}\n<<<end of part>>>\n\nAnswer with the complete updated notes."
    )
}

/// The model's notes without the markers it may have copied.
fn strip_markers(notes: &str) -> String {
    notes.replace(NOTES_OPEN, "").replace(NOTES_CLOSE, "").trim().to_string()
}

/// Which messages stay as they are: `..head` and `tail..`; those between are replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub head: usize,
    pub tail: usize,
}

/// A message with the person's words. Their words after tool results join that message (two
/// messages from one side aren't allowed), so results may come with them; its words are
/// [`Msg::text`]. Notes are taken out before this is asked.
fn is_prompt(m: &Msg) -> bool {
    m.role == Speaker::User && m.blocks.iter().any(|b| matches!(b, Block::Text { text } if !text.trim().is_empty()))
}

fn has_calls(m: &Msg) -> bool {
    m.blocks.iter().any(|b| matches!(b, Block::ToolUse { .. }))
}

fn has_results(m: &Msg) -> bool {
    m.blocks.iter().any(|b| matches!(b, Block::ToolResult { .. }))
}

/// Keep the person's first message, the agent's first `keep` messages, everything from the
/// agent's `keep`-th last message on, and each tool call with its results. `None` when nothing is
/// left between them. (The person's other first and last requests are kept word for word in the
/// notes, wherever they are: in a build the second can come half-way through.)
pub fn plan(history: &[Msg], keep: usize) -> Option<Plan> {
    let len = history.len();
    let prompts: Vec<usize> = (0..len).filter(|&i| history.get(i).is_some_and(is_prompt)).collect();
    let replies: Vec<usize> = (0..len).filter(|&i| history.get(i).is_some_and(|m| m.role == Speaker::Assistant)).collect();
    let mut head = 0;
    let mut tail = len;
    if keep > 0 {
        if let Some(&i) = prompts.first() {
            head = i.saturating_add(1);
        }
        if let Some(&i) = replies.get(keep - 1).or(replies.last()) {
            head = head.max(i.saturating_add(1));
        }
        if let Some(&i) = replies.iter().rev().nth(keep - 1).or(replies.first()) {
            tail = i;
        }
    }
    if head > 0 && head < len && history.get(head - 1).is_some_and(has_calls) {
        head += 1;
    }
    while tail > head && tail < len && history.get(tail).is_some_and(has_results) {
        tail -= 1;
    }
    (tail > head).then_some(Plan { head, tail })
}

/// Notes, requests and the checklist carried by messages that replaced earlier ones.
#[derive(Debug, Clone, Default, PartialEq)]
struct Earlier {
    notes: String,
    requests: Vec<String>,
    checklist: Option<String>,
}

/// What a notes message keeps word for word.
#[derive(Debug, Clone, Default, PartialEq)]
struct Verbatim {
    requests: Vec<String>,
    /// The latest checklist's input as JSON (`{"todos": [...]}`), ready to send again.
    checklist: Option<String>,
    /// How to look up the replaced messages (set again by each compaction, never read back).
    recall: Option<String>,
}

/// The input of the newest checklist call in `messages`, as JSON text.
/// The builder's latest checklist in a kept conversation, as (step, status): from its last
/// checklist call (direct or through call_tool), else from a compaction's notes, which keep it word
/// for word. Empty when there's none. A resumed builder's reminders count from it at once, rather
/// than after its next checklist update.
pub fn checklist_of(messages: &[Msg]) -> Vec<(String, String)> {
    let parse = |todos: &serde_json::Value| -> Vec<(String, String)> {
        todos
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|t| {
                        (
                            t.get("content").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                            t.get("status").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let found = messages.iter().rev().flat_map(|m| m.blocks.iter().rev()).find_map(|b| match b {
        Block::ToolUse { name, input, .. } if CHECKLIST_TOOLS.contains(&name.as_str()) => input.get("todos").cloned(),
        Block::ToolUse { name, input, .. }
            if name == craft_anything_engine::tool_selection::CALL_TOOL
                && input.get("tool").and_then(serde_json::Value::as_str).is_some_and(|t| CHECKLIST_TOOLS.contains(&t)) =>
        {
            input.get("arguments").and_then(|a| a.get("todos")).cloned()
        }
        Block::Text { text } => {
            let start = text.find(CHECKLIST_OPEN)? + CHECKLIST_OPEN.len();
            let end = start + text.get(start..)?.find(CHECKLIST_CLOSE)?;
            serde_json::from_str::<serde_json::Value>(text.get(start..end)?.trim()).ok()?.get("todos").cloned()
        }
        _ => None,
    });
    found.map(|t| parse(&t)).unwrap_or_default()
}

fn latest_checklist(messages: &[Msg]) -> Option<String> {
    messages.iter().rev().flat_map(|m| m.blocks.iter().rev()).find_map(|b| match b {
        Block::ToolUse { name, input, .. } if CHECKLIST_TOOLS.contains(&name.as_str()) => {
            let todos = input.get("todos").filter(|t| t.is_array())?;
            Some(cut(&serde_json::json!({ "todos": todos }).to_string(), MAX_CHECKLIST_CHARS))
        }
        _ => None,
    })
}

/// The conversation without earlier notes, and what they held: their text blocks are taken out
/// (a message left empty goes), so they're read again rather than kept twice.
fn take_notes(history: &[Msg]) -> (Vec<Msg>, Earlier) {
    let mut earlier = Earlier::default();
    let mut out = Vec::with_capacity(history.len());
    for m in history {
        let mut m = m.clone();
        if m.role == Speaker::User {
            m.blocks.retain(|b| match b {
                Block::Text { text } if text.starts_with(NOTES_PREFIX) => {
                    let (notes, kept) = read_notes(text);
                    if !earlier.notes.is_empty() {
                        earlier.notes.push_str("\n\n");
                    }
                    earlier.notes.push_str(&notes);
                    earlier.requests.extend(kept.requests);
                    earlier.checklist = kept.checklist.or(earlier.checklist.take());
                    false
                }
                _ => true,
            });
        }
        if !m.blocks.is_empty() {
            out.push(m);
        }
    }
    (joined(out), earlier)
}

/// A notes message's notes and what it kept word for word; an older summary is all notes.
fn read_notes(text: &str) -> (String, Verbatim) {
    let between = |s: &str, open: &str, close: &str| -> Vec<String> {
        let mut found = Vec::new();
        let mut rest = s;
        while let Some((_, after)) = rest.split_once(open) {
            let Some((inside, next)) = after.split_once(close) else { break };
            found.push(inside.trim().to_string());
            rest = next;
        }
        found
    };
    let notes = between(text, NOTES_OPEN, NOTES_CLOSE);
    let kept = Verbatim { requests: between(text, PROMPT_OPEN, PROMPT_CLOSE), checklist: between(text, CHECKLIST_OPEN, CHECKLIST_CLOSE).pop(), recall: None };
    match notes.into_iter().next() {
        Some(notes) => (notes, kept),
        None => (text.trim().to_string(), kept),
    }
}

/// The message that replaces the middle.
fn notes_text(notes: &str, kept: &Verbatim) -> String {
    let requests = &kept.requests;
    let mut text = format!(
        "{NOTES_PREFIX}compacted into these notes to save room. Every path, URL and id in them can be looked up again with your tools.)\n\n{NOTES_OPEN}\n{}\n{NOTES_CLOSE}",
        notes.trim()
    );
    if !requests.is_empty() {
        text.push_str("\n\nThe person's first and latest requests, word for word:");
        for r in requests {
            text.push_str(&format!("\n{PROMPT_OPEN}\n{}\n{PROMPT_CLOSE}", r.trim()));
        }
    }
    if let Some(checklist) = &kept.checklist {
        text.push_str(&format!(
            "\n\nYour checklist as you last set it, word for word (the person watches it; carry on with its open steps, and call build_checklist again with the whole list as their status changes):\n{CHECKLIST_OPEN}\n{}\n{CHECKLIST_CLOSE}",
            checklist.trim()
        ));
    }
    if let Some(recall) = &kept.recall {
        text.push_str("\n\n");
        text.push_str(recall.trim());
    }
    text.push_str("\n\nContinue the task from here.");
    text
}

fn rebuilt(head: &[Msg], notes: &str, kept: &Verbatim, tail: &[Msg]) -> Vec<Msg> {
    let mut out = head.to_vec();
    out.push(Msg::user_text(notes_text(notes, kept)));
    out.extend(tail.iter().cloned());
    joined(out)
}

/// Join neighbouring messages from the same side, as providers require.
fn joined(history: Vec<Msg>) -> Vec<Msg> {
    let mut out: Vec<Msg> = Vec::with_capacity(history.len());
    for m in history {
        match out.last_mut() {
            Some(last) if last.role == m.role => last.blocks.extend(m.blocks),
            _ => out.push(m),
        }
    }
    out
}

/// One message as the summariser reads it.
fn render(m: &Msg) -> String {
    let who = if m.role == Speaker::User { "USER" } else { "AGENT" };
    let mut out = String::new();
    for b in &m.blocks {
        match b {
            Block::Text { text } if !text.trim().is_empty() => out.push_str(&format!("{who}: {}\n", text.trim())),
            Block::ToolUse { name, input, .. } => out.push_str(&format!("AGENT CALLED {name} {}\n", cut(&shortened(input, 0).to_string(), MAX_INPUT_CHARS))),
            Block::ToolResult { content, is_error, .. } => {
                let label = if *is_error { "TOOL FAILED" } else { "TOOL RESULT" };
                out.push_str(&format!("{label}: {}\n", cut(content, MAX_RESULT_CHARS)));
            }
            Block::Image { path, .. } => out.push_str(&format!("{who} SHOWED THE PICTURE {path}\n")),
            _ => {}
        }
    }
    out
}

/// `value` with every text longer than [`MAX_INPUT_TEXT`] cut short: a file's content goes, its
/// path stays, whatever order the keys come in.
fn shortened(value: &serde_json::Value, depth: usize) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(s) if s.len() > MAX_INPUT_TEXT => Value::String(format!("{} ({} characters)", cut(s, MAX_INPUT_TEXT), s.len())),
        Value::Array(items) if depth < MAX_INPUT_DEPTH => Value::Array(items.iter().map(|v| shortened(v, depth + 1)).collect()),
        Value::Object(map) if depth < MAX_INPUT_DEPTH => Value::Object(map.iter().map(|(k, v)| (k.clone(), shortened(v, depth + 1))).collect()),
        other => other.clone(),
    }
}

fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… (cut)", text.get(..end).unwrap_or_default())
}

/// `text` in pieces of about `size` bytes, each starting with the last tenth of the one before,
/// and ending at a line break when one is near.
pub fn chunks(text: &str, size: usize) -> Vec<&str> {
    let size = size.max(1);
    let overlap = size / OVERLAP_DIVISOR;
    let floor = |mut i: usize| {
        while i > 0 && !text.is_char_boundary(i) {
            i -= 1;
        }
        i
    };
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = floor(start.saturating_add(size).min(text.len()));
        if end < text.len()
            && let Some(nl) = text.get(start..end).and_then(|s| s.rfind('\n'))
            && nl >= size.saturating_mul(4) / 5
        {
            end = start + nl + 1;
        }
        if end <= start {
            // A single character wider than the piece.
            end = (start + 1..=text.len()).find(|&i| text.is_char_boundary(i)).unwrap_or(text.len());
        }
        if let Some(piece) = text.get(start..end) {
            out.push(piece);
        }
        if end >= text.len() {
            break;
        }
        let next = floor(end.saturating_sub(overlap));
        start = if next > start { next } else { end };
    }
    out
}

#[cfg(test)]
#[path = "compact_tests.rs"]
mod tests;

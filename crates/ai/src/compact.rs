//! Auto-compaction (`auto_compact` on a backend): when a conversation grows past its limit
//! (`context_tokens`, or the window its server reported), separate requests to the same backend,
//! with no tools and none of the conversation besides the part they're given, read the oldest part
//! in chunks of `compact_chunk_tokens`, each overlapping the one before, and keep running notes of
//! what the work needs: the goal, the person's requests, decisions, what's done and left, and the
//! exact path, URL or id of everything, so the agent can look it up again. The notes replace that
//! part. Each later compaction writes notes on the part it replaces only and adds them after the
//! earlier notes, which stay as they are; after [`MERGE_AFTER`] such additions (or past
//! [`MAX_NOTES_CHARS`]) they're merged into one shorter set. What comes back word for word (the checklist, the facts and hypotheses files) is shown to
//! the summariser so the notes don't copy it, and the files the agent worked on are listed with
//! their outlines as they are on disk.
//!
//! The first `compact_keep` messages from the person and from the agent, and the last as many of
//! each, stay word for word. The result must fit in a third of the limit; when one pass leaves
//! it larger, a second pass shortens the notes, and when the messages kept word for word are
//! already a third or more, compaction refuses and says to lower `compact_keep`.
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
/// A compacted conversation must fit in this fraction of the limit (one third). A quarter left
/// the System 6 builder's notes no room beside what's kept word for word (the facts, hypotheses
/// and checklist): a local model's notes run to 12,000-20,000 tokens whatever it's asked, so every
/// compaction merged them, 4-13 minutes each.
pub const TARGET_DIVISOR: u64 = 3;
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
/// The limit the sizes below were measured at (the System 6 builder's 120,000 tokens). A larger
/// limit scales them in proportion ([`for_limit`]): a compaction of a 256,000- or 1,000,000-token
/// conversation replaces two or eight times as much, and has room to keep more of it. A smaller
/// limit keeps them as they are; below them notes can't hold the work.
pub const REFERENCE_LIMIT: u64 = 120_000;

/// `size`, given for [`REFERENCE_LIMIT`], for a conversation limited to `limit` tokens.
pub fn for_limit(size: usize, limit: u64) -> usize {
    let scaled = u128::from(limit.max(REFERENCE_LIMIT)) * size as u128 / u128::from(REFERENCE_LIMIT);
    usize::try_from(scaled).unwrap_or(usize::MAX)
}

/// [`for_limit`] in tokens.
fn tokens_for_limit(tokens: u64, limit: u64) -> u64 {
    u64::try_from(for_limit(usize::try_from(tokens).unwrap_or(usize::MAX), limit)).unwrap_or(u64::MAX)
}

/// The fewest tokens the notes may take; below this they can't hold the work.
const MIN_NOTES_TOKENS: u64 = 200;
/// The most a compaction's own notes (on the part it replaces) may take: they're added to the
/// earlier ones, not a rewrite of them.
pub const MAX_NEW_NOTES_TOKENS: u64 = 3_000;
/// The notes are merged into one set once this many compactions have added to them since the
/// last merge. Counted, not measured: the System 6 builder's merge came back at 34,500
/// characters when asked for 22,000, so a size cap alone would have merged at every compaction.
pub const MERGE_AFTER: usize = 4;
/// Past this many characters the notes are merged sooner.
pub const MAX_NOTES_CHARS: usize = 64_000;
/// The most a merged set of notes may take.
pub const MERGED_NOTES_TOKENS: u64 = 5_000;
/// What the notes say when sections of them were moved out (after a merge that couldn't shorten
/// them): later compactions move sections out at once rather than merge again.
const MOVED_OUT: &str = "older section(s) of these notes were moved out of the conversation";
/// The line that starts each compaction's notes after the first.
const LATER_NOTES: &str = "### Later notes (newer than everything above them: where they disagree, these are right)";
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

/// How many of the facts file's latest `## ` parts a cut facts block lists with where they start.
pub const MAX_FACTS_INDEX: usize = 24;
/// Characters of one listed heading.
const MAX_FACTS_HEADING: usize = 140;

/// `text` cut to its first `n` characters, and whether anything was cut.
fn first_chars(text: &str, n: usize) -> (&str, bool) {
    match text.char_indices().nth(n) {
        Some((i, _)) => (text.get(..i).unwrap_or(text), true),
        None => (text, false),
    }
}

/// The facts file as a compaction's notes carry it, word for word, up to [`MAX_FACTS_CHARS`] (for
/// a conversation limited to `limit` tokens, [`for_limit`]). `start` is the file from its first
/// line (a read returns one page of it); `end` is its last lines with the offset of the first,
/// when a read got them (`(start, 0)` when the first page was all of it).
///
/// A longer file is cut. When `end` has `## ` parts, half of the room goes to the file's start and
/// half to its newest part, followed by where its latest parts start: builders add what they learn
/// at the end, and the System 6 builder's 3.4 MB file had its newest part 46,000 lines down, far
/// past the start that was all a compaction brought back.
pub fn facts_block(start: &str, end: Option<(&str, usize)>, limit: u64) -> String {
    let size = for_limit(MAX_FACTS_CHARS, limit);
    let intro = format!("Your facts about the original as you wrote them in {FACTS_FILE}, word for word");
    let parts: Vec<(usize, &str)> =
        end.map_or_else(Vec::new, |(text, at)| text.lines().enumerate().filter(|(_, l)| l.starts_with("## ")).map(|(i, l)| (at + i, l.trim())).collect());
    let (Some((end_text, end_at)), Some(&(newest_at, _))) = (end, parts.last()) else {
        let (shown, more) = first_chars(start, size);
        let rest = if more { format!("\n(It goes on: read the rest of {FACTS_FILE} with build_file_read.)") } else { String::new() };
        return format!("{intro}:\n{FACTS_OPEN}\n{}\n{FACTS_CLOSE}{rest}", shown.trim());
    };
    let whole = end_at == 0 && start.chars().count() <= size;
    if whole {
        return format!("{intro}:\n{FACTS_OPEN}\n{}\n{FACTS_CLOSE}", start.trim());
    }
    let (head, _) = first_chars(start, size / 2);
    let newest: String = end_text.lines().skip(newest_at - end_at).collect::<Vec<_>>().join("\n");
    let (newest_shown, newest_more) = first_chars(&newest, size / 2);
    let newest_rest = if newest_more { format!("\n(This part goes on: read it from offset {newest_at}.)") } else { String::new() };
    let index: Vec<String> = parts
        .iter()
        .skip(parts.len().saturating_sub(MAX_FACTS_INDEX))
        .map(|(at, heading)| {
            let (h, cut) = first_chars(heading, MAX_FACTS_HEADING);
            format!("- offset {at}: {h}{}", if cut { "…" } else { "" })
        })
        .collect();
    format!(
        "{intro}: its start, then its newest part. The rest is in the file: read a part with build_file_read and the offset listed below.\n{FACTS_OPEN}\n{}\n{FACTS_CLOSE}\n\nIts newest part, from offset {newest_at}:\n<<<newest facts>>>\n{}\n<<<end of newest facts>>>{newest_rest}\n\nWhere its latest parts start:\n{}",
        head.trim(),
        newest_shown.trim(),
        index.join("\n")
    )
}

/// The most commands a state block lists.
pub const MAX_STATE_COMMANDS: usize = 10;
/// Characters of one listed command or check note.
const MAX_STATE_LINE: usize = 160;

/// The last outcome of each command the builder ran (`build_command_run`) that the conversation
/// still holds, newest first, as `(command, outcome)`: read from the tool results Craft Anything
/// returned, not from anything the builder wrote.
pub fn commands_seen(history: &[Msg]) -> Vec<(String, String)> {
    let mut asked: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    for b in history.iter().flat_map(|m| m.blocks.iter()) {
        let Block::ToolUse { id, name, input } = b else { continue };
        let (tool, args) = if name == craft_anything_engine::tool_selection::CALL_TOOL {
            (input.get("tool").and_then(serde_json::Value::as_str).unwrap_or(""), input.get("arguments").unwrap_or(&serde_json::Value::Null))
        } else {
            (name.as_str(), input)
        };
        let Some(program) = args.get("program").and_then(serde_json::Value::as_str).filter(|_| tool == "build_command_run") else { continue };
        let words: Vec<String> = std::iter::once(program.to_string())
            .chain(
                args.get("args")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .map(|a| if a.is_empty() || a.contains(char::is_whitespace) { format!("\"{a}\"") } else { a.to_string() }),
            )
            .collect();
        let line = words.join(" ");
        let (shown, cut) = first_chars(&line, MAX_STATE_LINE);
        asked.insert(id.as_str(), format!("{shown}{}", if cut { "…" } else { "" }));
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        let Block::ToolResult { tool_use_id, content, is_error } = b else { continue };
        let Some(command) = asked.get(tool_use_id.as_str()) else { continue };
        if out.iter().any(|(c, _)| c == command) {
            continue;
        }
        let outcome = if *is_error {
            "didn't run (the tool returned an error)".to_string()
        } else {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else { continue };
            let v = v.get("result").unwrap_or(&v);
            match (v.get("timed_out").and_then(serde_json::Value::as_bool), v.get("exit_code").and_then(serde_json::Value::as_i64)) {
                (Some(true), _) => "timed out".to_string(),
                (_, Some(code)) => format!("exited {code}"),
                _ if v.get("succeeded").is_some() => "ended without an exit code".to_string(),
                _ => continue,
            }
        };
        out.push((command.clone(), outcome));
        if out.len() >= MAX_STATE_COMMANDS {
            break;
        }
    }
    out
}

/// The latest check round in a project's `craft.json`, one line per check; `None` without one.
pub fn last_check_round(craft_json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(craft_json).ok()?;
    let checks = v.get("checks")?.as_array()?;
    let round = checks.iter().filter_map(|c| c.get("round")?.as_u64()).max()?;
    let lines: Vec<String> = checks
        .iter()
        .filter(|c| c.get("round").and_then(serde_json::Value::as_u64) == Some(round))
        .map(|c| {
            let name = c.get("check").and_then(serde_json::Value::as_str).unwrap_or("a check");
            let passed = c.get("passed").and_then(serde_json::Value::as_bool) == Some(true);
            let unsure = c.get("inconclusive").and_then(serde_json::Value::as_bool) == Some(true);
            let verdict = match (passed, unsure) {
                (_, true) => "couldn't tell",
                (true, false) => "passed",
                (false, false) => "failed",
            };
            let note = c.get("note").and_then(serde_json::Value::as_str).and_then(|n| n.lines().next()).filter(|n| !passed && !n.trim().is_empty());
            match note {
                Some(n) => {
                    let (shown, cut) = first_chars(n.trim(), MAX_STATE_LINE);
                    format!("  - {name} {verdict}: {shown}{}", if cut { "…" } else { "" })
                }
                None => format!("  - {name} {verdict}"),
            }
        })
        .collect();
    Some(format!("- The latest check round (round {round}):\n{}", lines.join("\n")))
}

/// What Craft Anything itself recorded about where the work stands, carried with a compaction's
/// notes: the latest check round and the last outcome of each command run. Notes and the facts
/// file are the builder's own words and may say more than happened ("the gates pass"); this
/// doesn't. `None` with nothing to say.
pub fn state_block(round: Option<&str>, commands: &[(String, String)]) -> Option<String> {
    if round.is_none() && commands.is_empty() {
        return None;
    }
    let mut out = String::from(
        "Where the work stands, as Craft Anything recorded it (not from any notes: where your notes or the facts file say otherwise, this is what happened):",
    );
    if let Some(r) = round {
        out.push('\n');
        out.push_str(r);
    }
    if !commands.is_empty() {
        out.push_str("\n- The last outcome of each command you ran, newest first, as far back as the conversation still holds:");
        for (command, outcome) in commands {
            out.push_str(&format!("\n  - `{command}` {outcome}"));
        }
    }
    Some(out)
}
/// The record of hypotheses a builder tested while debugging, kept word for word like the facts.
pub const HYPOTHESES_FILE: &str = craft_anything_engine::tools::build_edits::HYPOTHESES_FILE;
/// The most of the record a compaction carries.
pub const MAX_HYPOTHESES_CHARS: usize = 8_000;

/// The record of hypotheses as a compaction's notes carry it: word for word, cut to
/// [`MAX_HYPOTHESES_CHARS`] (scaled to `limit`, [`for_limit`]) with a note saying where the rest is.
pub fn hypotheses_block(text: &str, limit: u64) -> String {
    let (shown, more) = match text.char_indices().nth(for_limit(MAX_HYPOTHESES_CHARS, limit)) {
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
                "The conversation can't be compacted to a third of its {limit}-token limit ({target} tokens): the messages kept word for word (compact_keep = {keep}) already take about {kept}."
            ))
            .with_remediation(format!("Lower compact_keep for {backend} in config.toml, or set it to 0, then try again.")),
            CompactError::StillTooLarge { size, target } => ToolError::invalid(format!(
                "Compacting twice left the conversation at about {size} tokens, more than a third of its {limit}-token limit ({target})."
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

/// A request for the new notes asked at the end of the conversation itself: `messages` are the
/// conversation as the agent sent it, up to the part the notes replace, and `instructions` go
/// after them as the last message. Sent with the agent's own instructions and tools, a server that
/// keeps its cache reads only the instructions: the System 6 builder's summariser read 75,000-84,000
/// tokens afresh at each compaction (about 2,600 of them cached), over three minutes before it
/// wrote a word, while the builder's own requests read 95,000 from the cache.
pub struct InPlace<'a> {
    pub messages: &'a [Msg],
    pub instructions: &'a str,
    pub max_tokens: u32,
}

/// Asks an [`InPlace`] request: `Ok(None)` when it can't be asked (it wouldn't fit, or the model
/// called a tool), and the notes are then written from the rendered conversation as before.
pub type InPlaceAsk<'a> = dyn FnMut(InPlace<'_>) -> Result<Option<String>, ToolError> + 'a;

/// Where compaction is: pass 1 or 2, chunk `index` (from 1) of `count`.
pub struct Progress {
    pub pass: usize,
    pub index: usize,
    pub count: usize,
}

/// Compact `history` to a third of `limit` tokens, asking a model through `ask`.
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
/// to more than a quarter of the limit (then the target), and an unattended run has nobody to change its settings.
pub fn compact_with(
    history: &[Msg],
    cfg: Compaction,
    limit: u64,
    recall: Option<&str>,
    ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Compacted, CompactError> {
    compact_in_place(history, cfg, limit, recall, ask, None, progress)
}

/// [`compact_with`], asking for the new notes at the end of the conversation itself through
/// `in_place` first (see [`InPlace`]); the rendered conversation is read in chunks through `ask`
/// only when that can't be asked or fails. Merging and shortening the notes always go through `ask`.
pub fn compact_in_place(
    history: &[Msg],
    cfg: Compaction,
    limit: u64,
    recall: Option<&str>,
    ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>,
    mut in_place: Option<&mut InPlaceAsk<'_>>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Compacted, CompactError> {
    let too_large = |r: &Result<Compacted, CompactError>| matches!(r, Err(CompactError::Preserved { .. } | CompactError::StillTooLarge { .. }));
    let shortened = shorten_results(history, SHORT_RESULT_CHARS);
    // When the earlier notes and a new part's can't fit beside what's kept word for word, long
    // results are cut first, before asking the model anything: the System 6 builder's compaction
    // otherwise wrote its notes, then two shortened sets of 17,000 tokens each that came back no
    // shorter, and only then cut the results and started again, 8 minutes in all.
    let cut_first = shortened.as_slice() != history && room_for_new_notes(history, cfg, limit, recall) == Some(false);
    let first = if cut_first {
        compact_once(&shortened, cfg, limit, recall, ask, in_place.as_deref_mut(), progress).map(|done| Compacted { before: estimate_tokens(history), ..done })
    } else {
        compact_once(history, cfg, limit, recall, ask, in_place.as_deref_mut(), progress)
    };
    if !too_large(&first) {
        return first;
    }
    let mut last = first;
    let mut tried: Vec<usize> = Vec::new();
    for keep in [cfg.keep, 1, 0] {
        // Each once: with compact_keep = 1 the list names 1 twice.
        if keep > cfg.keep || tried.contains(&keep) || (keep == cfg.keep && (shortened == history || cut_first)) {
            continue;
        }
        tried.push(keep);
        last = compact_once(&shortened, Compaction { keep, ..cfg }, limit, recall, ask, in_place.as_deref_mut(), progress);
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
    // The newest answer's calls are the work in hand: cut, the System 6 builder took its probe's
    // shortened text for a write that had gone wrong and wrote the file again from scratch.
    let newest = history.iter().rposition(|m| m.role == Speaker::Assistant);
    history
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let mut m = m.clone();
            let keep_calls = Some(i) == newest;
            for b in &mut m.blocks {
                match b {
                    Block::ToolResult { content, .. } => {
                        let total = content.chars().count();
                        if total > max {
                            let kept: String = content.chars().take(max).collect();
                            *content = format!(
                                "{kept}\n… (cut from {total} characters when the conversation was compacted: run the tool again, or read the file, for the rest)"
                            );
                        }
                    }
                    // A call's long text (a file written whole): it's on disk. The System 6
                    // builder's rewrite of its 330 KB facts file sat in the kept messages, and
                    // the conversation fitted only once none were kept.
                    Block::ToolUse { input, .. } if !keep_calls => *input = cut_strings(input, max, 0),
                    _ => {}
                }
            }
            m
        })
        .collect()
}

/// What a compaction keeps as it is: the conversation without its notes, the earlier notes, which
/// messages stay at each end, what goes word for word beside the notes, the tokens all of that
/// takes, and the most the result may take.
struct Layout {
    clean: Vec<Msg>,
    earlier_notes: String,
    plan: Plan,
    verbatim: Verbatim,
    kept: u64,
    target: u64,
}

fn layout(history: &[Msg], cfg: Compaction, limit: u64, recall: Option<&str>) -> Result<Layout, CompactError> {
    let target = limit / TARGET_DIVISOR;
    let (clean, earlier) = take_notes(history);
    let plan = plan(&clean, cfg.keep).ok_or(CompactError::Preserved { kept: estimate_tokens(&clean), target, keep: cfg.keep })?;
    let (head, rest) = clean.split_at(plan.head);
    let (middle, tail) = rest.split_at(plan.tail - plan.head);
    // The person's first and last requests stay word for word: those in the head and the tail
    // already do; the rest come from the part being replaced (and from the notes that replaced
    // earlier parts), in order.
    let in_head = head.iter().filter_map(person_words).count();
    let in_tail = tail.iter().filter_map(person_words).count();
    // Earlier notes may hold the loop's reminders as requests, from before they were told apart.
    let mut requests: Vec<String> =
        earlier.requests.iter().filter(|r| !crate::agent::is_loop_text(r) && !crate::context::is_picture_line(r)).cloned().collect();
    requests.extend(middle.iter().filter_map(person_words));
    // The same words twice take one place, the latest: every restart sends the same "carry on",
    // and two copies of it pushed the person's own request out of the System 6 notes. Words the
    // head or tail keep already needn't come back either.
    let mut seen: std::collections::HashSet<String> = head.iter().chain(tail).filter_map(person_words).collect();
    let mut requests: Vec<String> = requests.into_iter().map(once).rev().filter(|r| seen.insert(r.clone())).collect();
    requests.reverse();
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
    Ok(Layout { clean, earlier_notes: earlier.notes, plan, verbatim, kept, target })
}

/// Whether the earlier notes and a new part's (at their most) fit beside what's kept word for
/// word; `None` when nothing can be compacted.
fn room_for_new_notes(history: &[Msg], cfg: Compaction, limit: u64, recall: Option<&str>) -> Option<bool> {
    let l = layout(history, cfg, limit, recall).ok()?;
    Some(l.kept.saturating_add(text_tokens(&l.earlier_notes)).saturating_add(tokens_for_limit(MAX_NEW_NOTES_TOKENS, limit)) <= l.target)
}

/// `value` with every text longer than `max` characters cut to its start, saying how long it was.
fn cut_strings(value: &serde_json::Value, max: usize, depth: usize) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(s) if s.chars().count() > max => {
            let kept: String = s.chars().take(max).collect();
            Value::String(format!(
                "{kept}\n… (only this copy in the conversation was shortened, from {} characters, when it was compacted: the call ran with the whole text, and a file it wrote is on disk complete)",
                s.chars().count()
            ))
        }
        Value::Array(items) if depth < MAX_INPUT_DEPTH => Value::Array(items.iter().map(|v| cut_strings(v, max, depth + 1)).collect()),
        Value::Object(map) if depth < MAX_INPUT_DEPTH => Value::Object(map.iter().map(|(k, v)| (k.clone(), cut_strings(v, max, depth + 1))).collect()),
        other => other.clone(),
    }
}

/// One attempt at [`compact_with`], keeping `cfg.keep` messages word for word at each end.
fn compact_once(
    history: &[Msg],
    cfg: Compaction,
    limit: u64,
    recall: Option<&str>,
    ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>,
    in_place: Option<&mut InPlaceAsk<'_>>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Compacted, CompactError> {
    let before = estimate_tokens(history);
    let Layout { clean, earlier_notes, plan, verbatim, kept, target } = layout(history, cfg, limit, recall)?;
    let (head, rest) = clean.split_at(plan.head);
    let (middle, tail) = rest.split_at(plan.tail - plan.head);
    // The earlier notes stay as they are and the new part's notes are added after them: rewriting
    // them every time had the System 6 builder's local model write 22,000-25,000 tokens a
    // compaction (6-10 minutes each, 4.4 of 45 hours), most of it notes it already had.
    let room = (target - kept).saturating_sub(text_tokens(&earlier_notes)).saturating_add(MIN_NOTES_TOKENS);
    let notes_tokens = room.min(cfg.chunk_tokens / 4).clamp(MIN_NOTES_TOKENS, tokens_for_limit(MAX_NEW_NOTES_TOKENS, limit));
    // What comes back word for word beside the notes (the checklist, the facts and hypotheses
    // files): the notes copied it too, a third of their length.
    let aside = aside_text(&verbatim);
    // Asked at the end of the conversation first, where the server has read it already.
    let mut new_notes = None;
    let mut count = 1;
    if let Some(in_place) = in_place {
        let end = sent_end(history, &clean, plan.tail);
        let instructions = in_place_prompt(!earlier_notes.trim().is_empty(), cfg.keep, words(notes_tokens));
        progress(Progress { pass: 1, index: 1, count: 1 });
        let asked =
            in_place(InPlace { messages: history.get(..end).unwrap_or(history), instructions: &instructions, max_tokens: notes_max_tokens(notes_tokens) });
        match asked {
            Ok(Some(notes)) if !strip_markers(&notes).is_empty() => new_notes = Some(strip_markers(&notes)),
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(CompactError::Model(e)),
            // Not asked, answered nothing, or failed: the rendered conversation is read instead.
            _ => {}
        }
    }
    let new_notes = match new_notes {
        Some(notes) => notes,
        None => {
            let text = render_all(middle);
            let chunk_chars = usize::try_from(cfg.chunk_tokens.saturating_mul(4)).unwrap_or(usize::MAX);
            let parts = chunks(&text, chunk_chars);
            count = parts.len();
            // What the person asked stays in the conversation, so the notes needn't repeat it, but
            // each request sees it: without it a live run's notes said the requirements were unknown.
            let asked: Vec<String> = head.iter().filter_map(person_words).chain(verbatim.requests.iter().cloned()).collect();
            let asked = cut(&asked.join("\n\n"), MAX_ASKED_CHARS);
            let mut new_notes = String::new();
            for (i, part) in parts.iter().enumerate() {
                progress(Progress { pass: 1, index: i + 1, count: parts.len() });
                let prompt = chunk_prompt(&asked, &earlier_notes, &aside, &new_notes, i + 1, parts.len(), part);
                new_notes = answer(ask, &new_notes_system_prompt(words(notes_tokens)), &prompt, notes_tokens)?;
            }
            new_notes
        }
    };
    let mut notes = appended(&earlier_notes, &new_notes);
    let mut passes = 1;
    let merged_from = notes.len();
    let unmerged = notes.clone();
    let mut tail = tail.to_vec();
    let due = notes.matches(LATER_NOTES).count() >= MERGE_AFTER || notes.len() > for_limit(MAX_NOTES_CHARS, limit);
    // New notes longer than asked (4,479 tokens for 3,000) can leave them just over: cutting the
    // long results kept at the end costs nothing, where a merge cost the System 6 builder 2.5
    // minutes and came back longer.
    if !due && estimate_tokens(&rebuilt(head, &notes, &verbatim, &tail)) > target {
        let cut_tail = shorten_results(&tail, SHORT_RESULT_CHARS);
        if estimate_tokens(&rebuilt(head, &notes, &verbatim, &cut_tail)) <= target {
            tail = cut_tail;
        }
    }
    let full = |notes: &str| rebuilt(head, notes, &verbatim, &tail);
    let mut replaced = middle.to_vec();
    if due || estimate_tokens(&full(&notes)) > target {
        // Notes that say sections were moved out had a merge that couldn't shorten them: this
        // model doesn't, so the oldest sections move out at once. The System 6 builder paid 2.75
        // minutes a compaction for merges that came back longer, every half hour.
        let fits = |n: &str| n.len() <= for_limit(MAX_NOTES_CHARS, limit) && estimate_tokens(&full(n)) <= target;
        match earlier_notes.contains(MOVED_OUT).then(|| without_oldest_sections(&unmerged, fits)).flatten() {
            Some((trimmed, moved)) => {
                notes = trimmed;
                replaced.push(Msg::user_text(format!("Sections of the working notes moved out of the conversation to make room:\n\n{moved}")));
            }
            None => {
                // Merged into one set once they've grown past the cap (or don't fit).
                let room = (target - kept).saturating_add(MIN_NOTES_TOKENS).clamp(MIN_NOTES_TOKENS, tokens_for_limit(MERGED_NOTES_TOKENS, limit));
                progress(Progress { pass: 2, index: 1, count: 1 });
                notes = answer(ask, &system_prompt(words(room)), &shorten_prompt(&notes, &aside, room), room)?;
                passes += 1;
            }
        }
    }
    let mut out = full(&notes);
    // A merge that came back about as long as it went in says the model writes notes this long
    // whatever it's asked (the System 6 builder's came back longer, 15,000-19,000 tokens): another
    // pass would cost as much and end the same. The notes stay as they were, and their oldest
    // later sections move to the archive, oldest first, until the rest fits; without that, notes
    // that only grow would one day stop the build.
    if passes > 1 && estimate_tokens(&out) > target && notes.len() >= merged_from.saturating_mul(9) / 10 {
        let Some((trimmed, moved)) = without_oldest_sections(&unmerged, |n| estimate_tokens(&full(n)) <= target) else {
            return Err(CompactError::StillTooLarge { size: estimate_tokens(&out), target });
        };
        notes = trimmed;
        out = full(&notes);
        replaced.push(Msg::user_text(format!("Sections of the working notes moved out of the conversation to make room:\n\n{moved}")));
    }
    if estimate_tokens(&out) > target {
        // A last pass: the notes alone, shortened to what's left after the kept messages.
        let room = (target - kept).saturating_add(MIN_NOTES_TOKENS);
        progress(Progress { pass: 2, index: 1, count: 1 });
        notes = answer(ask, &system_prompt(words(room)), &shorten_prompt(&notes, &aside, room), room)?;
        out = full(&notes);
        passes += 1;
    }
    let after = estimate_tokens(&out);
    if after > target {
        return Err(CompactError::StillTooLarge { size: after, target });
    }
    Ok(Compacted { history: out, before, after, passes, chunks: count, replaced })
}

/// `notes` without their oldest later sections, as few as `fits` needs, and the sections taken
/// out; the first set (the goal, the findings, the lessons) and the newest section always stay.
/// `None` when even those two don't fit, or there's nothing to take out.
fn without_oldest_sections(notes: &str, fits: impl Fn(&str) -> bool) -> Option<(String, String)> {
    let separator = format!("\n\n{LATER_NOTES}\n");
    let mut parts = notes.split(separator.as_str());
    let first = parts.next()?;
    let later: Vec<&str> = parts.collect();
    for drop in 1..later.len() {
        let (moved, kept) = later.split_at(drop);
        let note = format!("({drop} {MOVED_OUT} to make room; where kept, the conversation's archive has them: search it with rebuild_conversation_search.)");
        let candidate = format!("{first}{separator}{note}\n{}", kept.join(separator.as_str()));
        if fits(&candidate) {
            return Some((candidate, moved.iter().map(|s| format!("{LATER_NOTES}\n{s}")).collect::<Vec<_>>().join("\n\n")));
        }
    }
    None
}

/// One request's answer, refused when empty.
fn answer(ask: &mut dyn FnMut(Ask<'_>) -> Result<String, ToolError>, system: &str, prompt: &str, notes_tokens: u64) -> Result<String, CompactError> {
    let notes = ask(Ask { system, prompt, max_tokens: notes_max_tokens(notes_tokens) }).map_err(CompactError::Model)?;
    let notes = strip_markers(&notes);
    if notes.trim().is_empty() {
        return Err(CompactError::Model(ToolError::internal("The model answered a compaction request with no notes.")));
    }
    Ok(notes)
}

/// The most a request for `notes_tokens` of notes may answer: room for the notes, and for a model
/// that thinks before it writes.
fn notes_max_tokens(notes_tokens: u64) -> u32 {
    u32::try_from(notes_tokens.saturating_mul(2).max(4_096)).unwrap_or(u32::MAX)
}

/// Where the part a compaction replaces ends in `history` as the agent sent it: the index of its
/// first kept reply, found by counting replies from the end. Taking out the earlier notes (in
/// `clean`) can join two replies at the head, where the notes were, but never in the kept tail.
fn sent_end(history: &[Msg], clean: &[Msg], tail: usize) -> usize {
    let replies = clean.get(tail..).unwrap_or_default().iter().filter(|m| m.role == Speaker::Assistant).count();
    if replies == 0 {
        return history.len();
    }
    history.iter().enumerate().rev().filter(|(_, m)| m.role == Speaker::Assistant).nth(replies - 1).map_or(history.len(), |(i, _)| i)
}

/// What an [`InPlace`] request takes beyond the conversation it repeats, for a conversation limited
/// to `limit` tokens: its instructions and the most its answer may take, in our estimate's tokens.
/// A loop that compacts starts this much before the limit, or the request wouldn't fit: the System
/// 6 builder's first one at 256,000 tokens would have been 257,791, so the chunked requests ran
/// instead, 7 minutes with nothing read from the cache.
pub fn in_place_room(limit: u64) -> u64 {
    let notes = tokens_for_limit(MAX_NEW_NOTES_TOKENS, limit);
    let instructions = text_tokens(&in_place_prompt(true, DEFAULT_KEEP, words(notes)));
    u64::from(notes_max_tokens(notes)).saturating_add(instructions)
}

/// About `tokens` tokens in words (three words to four tokens).
fn words(tokens: u64) -> u64 {
    tokens.saturating_mul(3) / 4
}

fn text_tokens(text: &str) -> u64 {
    u64::try_from(text.len()).unwrap_or(u64::MAX) / 4
}

/// What the summariser is told when it rewrites the whole notes (merging or shortening them).
fn system_prompt(words: u64) -> String {
    format!(
        "You keep the working notes of a long conversation between a person, a coding agent and the agent's tools, so the agent can carry on once the original messages are gone. Answer with the complete notes and nothing else.\n\n{KEEP_RULES} Use short headed lists in plain text, at most {words} words. Don't call tools.\n\n{RE_NOTES}\n\n{TOOL_LESSONS}"
    )
}

/// What the summariser is told when it writes notes on the next part only, to go after the
/// earlier notes, which stay as they are.
fn new_notes_system_prompt(words: u64) -> String {
    format!(
        "You keep the working notes of a long conversation between a person, a coding agent and the agent's tools, so the agent can carry on once the original messages are gone. The notes so far stay exactly as they are; you write the notes on the next part of the conversation only, which are added after them. {NEW_NOTES_RULES}\n\n{KEEP_RULES} Use short headed lists in plain text, at most {words} words. Don't call tools.\n\n{RE_NOTES}\n\n{TOOL_LESSONS}"
    )
}

/// What new notes hold, however they're asked for.
const NEW_NOTES_RULES: &str = "Answer with those new notes and nothing else: don't repeat what the notes so far already say, only what this part adds or changes (when it shows an earlier note was wrong, say so). Start with a \"Where things stand\" section (what is done, what is being done, what is next), which replaces the one in the earlier notes.";

/// The message after the conversation in an [`InPlace`] request: the agent itself writes the notes
/// on the part that's replaced, with the same rules. What's kept word for word isn't shown again
/// (the conversation has the checklist and the files' earlier copies), only named.
fn in_place_prompt(earlier_notes: bool, keep: usize, words: u64) -> String {
    let part = match (earlier_notes, keep) {
        (true, _) => "everything after the message that starts \"(Earlier messages were\" (the notes so far, which stay exactly as they are)".to_string(),
        (false, 0) => "the whole conversation above".to_string(),
        (false, keep) => format!("everything after the person's first message and your first {keep} replies, which stay word for word"),
    };
    format!(
        "(From Craft Anything, not the person.) This conversation is being compacted to make room: {part}, up to here, is about to be replaced by notes, and you'll carry on from them. Write those notes now. Don't call any tools and don't carry on with the task: this answer is only the notes, added after the notes so far. {NEW_NOTES_RULES}\n\n{KEEP_RULES} Your checklist, {FACTS_FILE} and {HYPOTHESES_FILE} come back word for word as they are when the notes are written. Use short headed lists in plain text, at most {words} words.\n\n{RE_NOTES}\n\n{TOOL_LESSONS}"
    )
}

/// What the notes keep and leave out, in either kind of request.
const KEEP_RULES: &str = "Keep what the work needs: the goal and everything the person asked for or prefers; decisions and their reasons; facts learned about the project and anything it studies; what has been done; errors met and whether they were fixed; what is left to do. For every file, folder, URL, command, tool, evidence id or other id, write its exact path or name so the agent can look it up again with its tools; don't copy a file's contents, say what is in it and where. Leave out chit-chat, repeated attempts that led nowhere, anything later replaced, and anything in what is kept word for word beside the notes (the checklist, the facts and hypotheses files): the agent gets that as it is.";

/// The request to rewrite `notes` in at most `room` tokens' worth of words.
fn shorten_prompt(notes: &str, aside: &str, room: u64) -> String {
    format!(
        "{aside}These are the working notes of a long conversation, and they're too long. Rewrite them as one set in at most {} words, under the same rules: keep every path, URL, id and command exactly, and the goal, requests, decisions, what's done and what's left. Where a later section disagrees with an earlier one, keep the later. Shorten everything else before the findings about the original, and keep each finding's values exactly.\n\n{NOTES_OPEN}\n{}\n{NOTES_CLOSE}",
        words(room),
        notes.trim()
    )
}

/// The earlier notes with a compaction's own added after them.
fn appended(earlier: &str, new: &str) -> String {
    match (earlier.trim(), new.trim()) {
        ("", new) => new.to_string(),
        (earlier, "") => earlier.to_string(),
        (earlier, new) => format!("{earlier}\n\n{LATER_NOTES}\n{new}"),
    }
}

/// What is kept word for word beside the notes, shown to the summariser so the notes don't copy it.
fn aside_text(kept: &Verbatim) -> String {
    let parts: Vec<&str> = kept.checklist.iter().chain(kept.recall.iter()).map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    format!(
        "Kept word for word beside the notes (the agent gets this as it is: don't repeat any of it in the notes):\n<<<kept>>>\n{}\n<<<end of kept>>>\n\n",
        parts.join("\n\n")
    )
}

/// What the agent learned about its tools and this computer, kept like the findings: the xv6
/// builder lost "the batch decompiler can't read RISC-V" and "this xv6 names it kfork" to
/// compactions and paid for each again.
const TOOL_LESSONS: &str = "Keep a \"Lessons about the tools and this computer\" section too, and never drop an entry from it unless it stopped being true: a tool that didn't work for something and what worked instead; parameters the agent got wrong and the right ones; names in the original that differ from what it expected; shell and quoting traps on this computer; where programs are (their paths); commands that hang, never exit or need a time limit. One line each, with the exact tool, parameter, path or command.";

/// The part of the summariser's instructions for what was learned about the software studied:
/// this is reverse-engineering work, and a finding paraphrased is a finding lost.
const RE_NOTES: &str = "The work studies existing software (reverse engineering) to rebuild it, so what was learned about the original is the most valuable part of the notes: keep a \"Findings about the original\" section and never drop an entry from it unless it was proved wrong (then say so). Copy each detail character for character, never rounded, reworded or converted: addresses, offsets, sizes and constants (hex as written); function, symbol, class, method, export and import names; file formats and their layouts (magic bytes, header and record fields with offsets, types, sizes and byte order); data and save structures; strings and messages the original shows; protocols, endpoints, IPC channels and their messages; keys in config and registry; asset names, archive paths and their formats; engine, framework, compiler and library names with versions; screen sizes, timings, colours, speeds and other values the rebuild must match; evidence ids, finding ids and their confidence; hypotheses and whether each was confirmed; open unknowns. For each, say where it came from (the tool, the file and offset, or the address).";

fn chunk_prompt(asked: &str, earlier: &str, aside: &str, new: &str, index: usize, count: usize, part: &str) -> String {
    let earlier = if earlier.trim().is_empty() { "(none yet)" } else { earlier.trim() };
    // A part after the first of one compaction: the new notes so far are rewritten with it (they
    // are short); the earlier ones never are.
    let so_far = if new.trim().is_empty() {
        "Answer with your notes on this part.".to_string()
    } else {
        format!(
            "Your notes on the parts before this one, in this compaction:\n<<<new notes>>>\n{}\n<<<end of new notes>>>\n\nAnswer with those notes updated with this part.",
            new.trim()
        )
    };
    let asked = if asked.trim().is_empty() {
        String::new()
    } else {
        format!(
            "What the person asked, which stays in the conversation word for word (for context; the notes needn't repeat it):\n<<<asked>>>\n{}\n<<<end of asked>>>\n\n",
            asked.trim()
        )
    };
    format!(
        "{asked}{aside}Notes so far (they stay as they are; don't repeat them):\n{NOTES_OPEN}\n{earlier}\n{NOTES_CLOSE}\n\nPart {index} of {count} of the conversation (its first lines may repeat the end of the part before):\n<<<part>>>\n{part}\n<<<end of part>>>\n\n{so_far}"
    )
}

/// How many of the files the agent worked on are listed after a compaction.
pub const MAX_WORKING_FILES: usize = 10;
/// Outline lines shown for one file.
const MAX_OUTLINE_LINES: usize = 30;
/// Characters of one outline line.
const MAX_OUTLINE_LINE: usize = 100;
/// Characters of the whole list of files worked on.
pub const MAX_WORKING_SET_CHARS: usize = 6_000;
/// The tools whose calls name a file the agent read or changed.
const FILE_TOOLS: &[&str] = &["build_file_read", "build_file_write", "build_files_edit", "build_file_edit"];

/// The files the agent read, wrote or edited in `history`, newest first, each once, at most
/// [`MAX_WORKING_FILES`]; the facts and hypotheses files, which come back whole, are left out.
/// After each compaction the System 6 builder read the same five files again (11-14 times each in
/// 45 hours), whole, to find where it was.
pub fn files_worked_on(history: &[Msg]) -> Vec<String> {
    fn paths(v: &serde_json::Value, out: &mut Vec<String>, depth: usize) {
        match v {
            serde_json::Value::Object(map) if depth < 4 => {
                if let Some(p) = map.get("path").and_then(serde_json::Value::as_str) {
                    out.push(p.to_string());
                }
                for (k, inner) in map {
                    if k != "path" && (inner.is_array() || inner.is_object()) {
                        paths(inner, out, depth + 1);
                    }
                }
            }
            serde_json::Value::Array(items) if depth < 4 => items.iter().for_each(|i| paths(i, out, depth + 1)),
            _ => {}
        }
    }
    let mut out: Vec<String> = Vec::new();
    for b in history.iter().rev().flat_map(|m| m.blocks.iter().rev()) {
        let Block::ToolUse { name, input, .. } = b else { continue };
        let (tool, args) = if name == craft_anything_engine::tool_selection::CALL_TOOL {
            (input.get("tool").and_then(serde_json::Value::as_str).unwrap_or(""), input.get("arguments").unwrap_or(&serde_json::Value::Null))
        } else {
            (name.as_str(), input)
        };
        if !FILE_TOOLS.contains(&tool) {
            continue;
        }
        let mut found = Vec::new();
        paths(args, &mut found, 0);
        for p in found {
            let p = p.trim().replace('\\', "/");
            if p.is_empty() || p == FACTS_FILE || p == HYPOTHESES_FILE || out.contains(&p) {
                continue;
            }
            out.push(p);
        }
        if out.len() >= MAX_WORKING_FILES {
            out.truncate(MAX_WORKING_FILES);
            break;
        }
    }
    out
}

/// The lines of `text` that say where things are in it (functions, types, headings, labels, a
/// JSON object's keys), as `L<n>: <line>`, at most [`MAX_OUTLINE_LINES`].
pub fn outline(path: &str, text: &str) -> Vec<String> {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    if ext == "json" {
        return match serde_json::from_str::<serde_json::Value>(text) {
            Ok(serde_json::Value::Object(map)) => map
                .iter()
                .take(MAX_OUTLINE_LINES)
                .map(|(k, v)| match v {
                    serde_json::Value::Array(a) => format!("\"{k}\": {} entries", a.len()),
                    serde_json::Value::Object(o) => format!("\"{k}\": {} keys", o.len()),
                    other => cut(&format!("\"{k}\": {other}"), MAX_OUTLINE_LINE),
                })
                .collect(),
            _ => Vec::new(),
        };
    }
    let wanted = |line: &str| -> bool {
        let t = line.trim_start();
        let indent = line.len() - t.len();
        match ext.as_str() {
            "rs" => {
                let t = t.trim_start_matches("pub(crate) ").trim_start_matches("pub(super) ").trim_start_matches("pub ");
                let t = t.trim_start_matches("unsafe ").trim_start_matches("extern \"C\" ").trim_start_matches("async ");
                ["fn ", "struct ", "enum ", "trait ", "impl ", "impl<", "mod ", "macro_rules!"].iter().any(|k| t.starts_with(k))
            }
            "py" => ["def ", "class ", "async def "].iter().any(|k| t.starts_with(k)),
            "md" => t.starts_with('#'),
            "sh" | "bash" => t.contains("() {") || t.starts_with("function "),
            "s" | "asm" | "a68" => {
                indent == 0
                    && t.split_once(':').is_some_and(|(label, _)| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || "_.$".contains(c)))
            }
            "c" | "h" | "cc" | "cpp" | "hpp" => {
                indent == 0
                    && t.contains('(')
                    && !t.ends_with(';')
                    && !["#", "//", "/*", "*", "}", "return", "if", "else", "for", "while"].iter().any(|k| t.starts_with(k))
            }
            _ => false,
        }
    };
    text.lines()
        .enumerate()
        .filter(|(_, l)| wanted(l))
        .take(MAX_OUTLINE_LINES)
        .map(|(i, l)| format!("L{}: {}", i + 1, cut(l.trim(), MAX_OUTLINE_LINE)))
        .collect()
}

/// The files the agent worked on, as a compaction's notes list them: each with its length and
/// outline as it is now, newest first, at most [`MAX_WORKING_SET_CHARS`]. `files` holds each path
/// with its text and line count (`None` when it can't be read: it's listed without an outline).
pub fn working_set_block(files: &[(String, Option<(String, usize)>)]) -> Option<String> {
    if files.is_empty() {
        return None;
    }
    let mut out = String::from(
        "The files you worked on before this point, newest first, as they are on disk now (read only the lines you need, with offset and limit, rather than a whole file again):",
    );
    for (path, read) in files {
        let entry = match read {
            Some((text, lines)) => {
                let mut e = format!("\n- {path} ({lines} lines)");
                for l in outline(path, text) {
                    e.push_str(&format!("\n  {l}"));
                }
                e
            }
            None => format!("\n- {path} (couldn't be read now)"),
        };
        if out.len() + entry.len() > MAX_WORKING_SET_CHARS {
            // The rest by name only, while there's room.
            let short = entry.lines().nth(1).map(|l| format!("\n{l}")).unwrap_or_default();
            if out.len() + short.len() > MAX_WORKING_SET_CHARS {
                break;
            }
            out.push_str(&short);
            continue;
        }
        out.push_str(&entry);
    }
    Some(out)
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

/// A request that is one text said more than once in a row, said once: a restart added its
/// message to the same words a stopped run had left (as the System 6 notes still hold).
fn once(text: String) -> String {
    let len = text.len();
    let period = (1..=len / 2).find(|&p| len.is_multiple_of(p) && text.get(..p).is_some_and(|part| part.repeat(len / p) == text));
    match period.and_then(|p| text.get(..p)) {
        Some(part) => part.to_string(),
        None => text,
    }
}

/// A message with the person's words. Their words after tool results join that message (two
/// messages from one side aren't allowed), so results may come with them; its words are
/// [`Msg::text`]. Notes are taken out before this is asked.
/// What the person said in `m`, if anything: its text, without the loop's own (its reminders
/// beside a step's results, its asks to carry on, a picture's name before it and the line an
/// older picture became). Kept as "the person's requests", those had pushed the System 6
/// person's own requests out of the notes.
fn person_words(m: &Msg) -> Option<String> {
    if m.role != Speaker::User {
        return None;
    }
    let said: Vec<&str> = m
        .blocks
        .iter()
        .enumerate()
        .filter(|(i, b)| !crate::context::is_picture(b) && !m.blocks.get(i + 1).is_some_and(crate::context::is_picture))
        .filter_map(|(_, b)| match b {
            Block::Text { text } if !text.trim().is_empty() && !crate::agent::is_loop_text(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    (!said.is_empty()).then(|| said.join(""))
}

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

/// The messages as the summariser reads them, each tool result cut to what its tool's needs
/// ([`result_cap`]).
fn render_all(messages: &[Msg]) -> String {
    let mut tools: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    let mut out = String::new();
    for m in messages {
        let who = if m.role == Speaker::User { "USER" } else { "AGENT" };
        for b in &m.blocks {
            match b {
                Block::Text { text } if !text.trim().is_empty() => out.push_str(&format!("{who}: {}\n", text.trim())),
                Block::ToolUse { id, name, input } => {
                    let tool = if name == craft_anything_engine::tool_selection::CALL_TOOL {
                        input.get("tool").and_then(serde_json::Value::as_str).unwrap_or(name)
                    } else {
                        name
                    };
                    tools.insert(id, tool);
                    out.push_str(&format!("AGENT CALLED {name} {}\n", cut(&shortened(input, 0).to_string(), MAX_INPUT_CHARS)));
                }
                Block::ToolResult { tool_use_id, content, is_error } => {
                    let label = if *is_error { "TOOL FAILED" } else { "TOOL RESULT" };
                    let (head, tail) = result_cap(tools.get(tool_use_id.as_str()).copied().unwrap_or(""), *is_error);
                    out.push_str(&format!("{label}: {}\n", ends(content, head, tail)));
                }
                Block::Image { name: path, .. } => out.push_str(&format!("{who} SHOWED THE PICTURE {path}\n")),
                _ => {}
            }
        }
    }
    out
}

/// How much of a tool's result the summariser reads: characters from its start and from its end.
/// What a file read shows is still on disk (the System 6 builder's reads of its own source were a
/// third of everything its summariser read), and a hypothesis note answers with the whole record,
/// which comes back word for word; a command's output ends with what it found as often as it
/// starts with it. A failure is read whole, up to the usual cap: why it failed is the lesson.
fn result_cap(tool: &str, is_error: bool) -> (usize, usize) {
    if is_error {
        return (MAX_RESULT_CHARS, 0);
    }
    RESULT_CAPS.iter().find(|(name, ..)| *name == tool).map_or((RESULT_HEAD, RESULT_TAIL), |&(_, head, tail)| (head, tail))
}

/// Tools whose results the summariser reads less of: (tool, characters from the start, from the end).
const RESULT_CAPS: &[(&str, usize, usize)] = &[("build_file_read", 1_000, 0), (craft_anything_engine::tools::build_edits::HYPOTHESIS_TOOL, 300, 0)];
/// Characters of any other result read from its start, and from its end.
const RESULT_HEAD: usize = 3_000;
const RESULT_TAIL: usize = 1_000;

/// `text` cut to its first `head` and last `tail` characters, saying how much was left out.
fn ends(text: &str, head: usize, tail: usize) -> String {
    let total = text.chars().count();
    if total <= head.saturating_add(tail) {
        return text.to_string();
    }
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(total - tail).collect();
    let left = total - head - tail;
    if tail == 0 {
        format!("{start}… ({left} more characters not shown here)")
    } else {
        format!("{start}\n… ({left} characters not shown here) …\n{end}")
    }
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

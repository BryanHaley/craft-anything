//! Context management for long agent conversations (R2.1): old tool results are trimmed, then the
//! oldest part is replaced by a summary when the conversation still doesn't fit, and the whole
//! conversation can be kept on disk (`transcript.json`) so a later message resumes it.
//!
//! Every edit keeps the shape providers require: the first message is the person's, each tool call
//! keeps its result, and the most recent messages are never touched.

use crate::model::{Block, Msg, Speaker};
use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Messages at the end that trimming leaves alone (the current step and a few before it).
pub const KEEP_RECENT: usize = 12;
/// A trimmed tool result keeps this many characters.
const TRIMMED_KEEP: usize = 400;
/// What a cloud model's conversation may grow to (input tokens) before it is trimmed.
pub const CLOUD_CONTEXT_TOKENS: u64 = 150_000;
/// The same for a local model, whose context is usually small.
pub const LOCAL_CONTEXT_TOKENS: u64 = 24_000;
/// The version of `transcript.json`.
pub const TRANSCRIPT_VERSION: u32 = 2;

/// What the model is asked when the oldest part of a conversation is replaced.
pub const SUMMARY_REQUEST: &str = "The conversation is getting too long to continue. Write a summary of the work so far that you can carry on from without the earlier messages: the task, what has been done (files made or changed, commands that worked), decisions and the reasons for them, what is left to do, and anything the person asked for. Be specific and complete; leave out pleasantries. Don't call any tools.";

/// About how many tokens a conversation takes (4 characters a token), for when no turn has
/// reported its real size yet.
pub fn estimate_tokens(history: &[Msg]) -> u64 {
    let chars: usize = history
        .iter()
        .flat_map(|m| &m.blocks)
        .map(|b| match b {
            Block::Text { text } => text.len(),
            Block::Thinking { thinking, .. } => thinking.len(),
            Block::RedactedThinking { data } => data.len(),
            Block::ToolUse { input, name, .. } => name.len() + input.to_string().len(),
            Block::ToolExtra { extra, .. } => extra.to_string().len(),
            Block::ToolResult { content, .. } => content.len(),
            // A picture's size in a model's context doesn't follow its bytes.
            Block::Image { name, data, .. } if data.is_empty() => Block::image_note(name).len(),
            Block::Image { .. } => (crate::model::IMAGE_TOKENS * 4) as usize,
        })
        .sum();
    (chars / 4) as u64
}

/// Pictures kept in a conversation; older ones become a line saying where they were.
pub const MAX_PICTURES_KEPT: usize = 4;

/// Keep only the latest [`MAX_PICTURES_KEPT`] pictures in `history`: each is sent with every
/// request, so an older one is replaced with a line naming it, which the model can open again.
pub fn keep_recent_pictures(history: &mut [Msg]) -> usize {
    let mut seen = 0usize;
    let mut dropped = 0usize;
    for m in history.iter_mut().rev() {
        for b in m.blocks.iter_mut().rev() {
            if let Block::Image { name: path, .. } = b {
                seen += 1;
                if seen > MAX_PICTURES_KEPT {
                    *b = Block::Text { text: format!("{PICTURE_GONE_START}{path}{PICTURE_GONE_END}") };
                    dropped += 1;
                }
            }
        }
    }
    dropped
}

const PICTURE_GONE_START: &str = "[The picture ";
const PICTURE_GONE_END: &str = " was shown here; read it again to look at it.]";

/// Whether `text`, read back from earlier notes, is only a picture's name before it (`bin/x.png:`)
/// and the line it became: the text the loop puts around a picture, not anything said.
pub fn is_picture_line(text: &str) -> bool {
    let text = text.trim();
    let name = match text.split_once(PICTURE_GONE_START) {
        Some((name, rest)) if rest.ends_with(PICTURE_GONE_END) => name,
        Some(_) => return false,
        None => text,
    };
    name.is_empty() || (name.ends_with(':') && !name.contains(char::is_whitespace) && name.contains(['/', '.', '\\']))
}

/// Whether `block` is a picture, or the line an older one became ([`keep_recent_pictures`]).
pub fn is_picture(block: &Block) -> bool {
    match block {
        Block::Image { .. } => true,
        Block::Text { text } => text.starts_with(PICTURE_GONE_START) && text.ends_with(PICTURE_GONE_END),
        _ => false,
    }
}

/// About how many tokens go with every turn besides the conversation: the system prompt, and each
/// tool's name, description and schema (4 characters a token, as [`estimate_tokens`]). A server that
/// reports no usage leaves these out of its count, so they are counted from their text (#731).
pub fn estimate_overhead(system: &str, tools: &[crate::model::ToolDef]) -> u64 {
    let tool_chars: usize = tools.iter().map(|t| t.name.len() + t.description.len() + t.schema.to_string().len()).sum();
    ((system.len() + tool_chars) / 4) as u64
}

/// Shorten tool results, drop reasoning and replace pictures by their note in all but the last
/// [`KEEP_RECENT`] messages. Returns how many blocks changed.
pub fn trim_old(history: &mut [Msg]) -> usize {
    let end = history.len().saturating_sub(KEEP_RECENT);
    let mut changed = 0;
    for m in history.iter_mut().take(end) {
        let before = m.blocks.len();
        // Earlier turns' reasoning isn't needed again (providers ignore it outside the current step).
        m.blocks.retain(|b| !matches!(b, Block::Thinking { .. } | Block::RedactedThinking { .. }));
        changed += before - m.blocks.len();
        for b in &mut m.blocks {
            if let Block::Image { name, data, .. } = b
                && !data.is_empty()
            {
                *b = Block::Text { text: Block::image_note(name) };
                changed += 1;
                continue;
            }
            if let Block::ToolResult { content, .. } = b
                && content.len() > TRIMMED_KEEP + 100
                && !content.ends_with(TRIMMED_NOTE)
            {
                let mut cut = TRIMMED_KEEP;
                while !content.is_char_boundary(cut) {
                    cut -= 1;
                }
                content.truncate(cut);
                content.push_str(TRIMMED_NOTE);
                changed += 1;
            }
        }
    }
    changed
}

const TRIMMED_NOTE: &str = "… (trimmed to save room; run the tool again if you need the rest)";

/// Where to split a conversation so the part before it can be summarised: an assistant message
/// with about the last third after it. `None` when fewer than three messages would be summarised
/// (one is usually the previous summary, so there's nothing to gain).
pub fn cut_point(history: &[Msg]) -> Option<usize> {
    let start = history.len().saturating_sub(history.len() / 3).max(1);
    (MIN_SUMMARISED..=start.min(history.len().saturating_sub(2))).rev().find(|&i| history[i].role == Speaker::Assistant)
}

/// Fewest messages worth replacing by a summary.
const MIN_SUMMARISED: usize = 3;

/// The conversation with everything before `cut` replaced by `summary`.
pub fn summarised(history: &[Msg], cut: usize, summary: &str) -> Vec<Msg> {
    let mut out =
        vec![Msg::user_text(format!("(Earlier messages were replaced by this summary to save room.)\n\n{}\n\nContinue the task from here.", summary.trim()))];
    out.extend(history.iter().skip(cut).cloned());
    out
}

/// The conversation plus the summary request, appended to the last message when that is the
/// person's (two in a row aren't allowed everywhere).
pub fn with_summary_request(history: &[Msg]) -> Vec<Msg> {
    let mut v = history.to_vec();
    match v.last_mut() {
        Some(m) if m.role == Speaker::User => m.blocks.push(Block::Text { text: SUMMARY_REQUEST.into() }),
        _ => v.push(Msg::user_text(SUMMARY_REQUEST)),
    }
    v
}

/// Add the person's text: appended to the last message when that is already theirs (a resumed
/// conversation can end with tool results). A run stopped before its first answer leaves its
/// message last, and the next run's is often the same words: those aren't added twice.
pub fn push_user_text(history: &mut Vec<Msg>, text: &str) {
    match history.last_mut() {
        Some(m) if m.role == Speaker::User => {
            if !m.blocks.iter().any(|b| matches!(b, Block::Text { text: t } if t == text)) {
                m.blocks.push(Block::Text { text: text.into() });
            }
        }
        _ => history.push(Msg::user_text(text)),
    }
}

#[derive(Serialize, Deserialize)]
struct Transcript {
    version: u32,
    /// The mode the conversation ran in (`true`: Deep). A transcript saved before this field was
    /// kept counts as Deep: resuming it in Clean room could carry what it read there.
    #[serde(default = "deep_by_default")]
    deep: bool,
    history: Vec<Msg>,
    /// The system prompt the conversation was sent with, and whether it was written for the lean
    /// tool list, so a resumed conversation is sent with the same one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system: Option<KeptSystem>,
}

/// A conversation's system prompt, as [`save_with`] keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeptSystem {
    pub text: String,
    pub lean: bool,
}

/// A transcript saved before the mode was kept may have read the original, so it counts as Deep.
fn deep_by_default() -> bool {
    true
}

/// Write the conversation to `path`, recording the mode it ran in.
pub fn save(path: &Path, history: &[Msg], deep: bool) -> Result<(), ToolError> {
    save_with(path, history, deep, None)
}

/// [`save`], keeping the system prompt the conversation is sent with too.
pub fn save_with(path: &Path, history: &[Msg], deep: bool, system: Option<KeptSystem>) -> Result<(), ToolError> {
    let text = serde_json::to_vec(&Transcript { version: TRANSCRIPT_VERSION, deep, history: history.to_vec(), system })
        .map_err(|e| ToolError::internal(format!("couldn't write the transcript: {e}")))?;
    craft_anything_engine::project::write_atomic(path, &text)
}

/// The version of a line in a conversation's archive.
pub const ARCHIVE_VERSION: u32 = 1;
/// An archive stops growing at this size (a long build archives tens of megabytes at most).
const MAX_ARCHIVE_BYTES: u64 = 512 << 20;
/// What a builder is told when the earlier messages are kept in the archive.
pub const RECALL_HINT: &str = "The earlier messages are kept word for word: to find an exact detail the notes left out (an address, a command's output, a file's layout, what the person said), search them with rebuild_conversation_search (reach it with call_tool if it isn't in your list).";

/// Where the messages that compaction or a summary replaced are kept, next to `transcript`
/// (`transcript.json` → `transcript-archive.jsonl`).
pub fn archive_path(transcript: &Path) -> std::path::PathBuf {
    let stem = transcript.file_stem().and_then(|s| s.to_str()).unwrap_or("transcript");
    transcript.with_file_name(format!("{stem}-archive.jsonl"))
}

/// One archived message: a line of the archive.
#[derive(Serialize, Deserialize)]
pub struct ArchivedMsg {
    pub version: u32,
    /// The mode the conversation ran in (`true`: Deep).
    pub deep: bool,
    pub msg: Msg,
}

/// Append `messages` to the archive of `transcript`, word for word, so a builder can look up what
/// compaction replaced. Reasoning isn't kept (it isn't sent again either).
pub fn archive(transcript: &Path, messages: &[Msg], deep: bool) -> Result<(), ToolError> {
    use std::io::Write;
    let path = archive_path(transcript);
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if size >= MAX_ARCHIVE_BYTES {
        return Err(ToolError::invalid(format!("{} is full ({size} bytes); the replaced messages weren't kept.", path.display())));
    }
    let mut text = Vec::new();
    for m in messages {
        let mut msg = m.clone();
        msg.blocks.retain(|b| !matches!(b, Block::Thinking { .. } | Block::RedactedThinking { .. }));
        if msg.blocks.is_empty() {
            continue;
        }
        let line = serde_json::to_vec(&ArchivedMsg { version: ARCHIVE_VERSION, deep, msg })
            .map_err(|e| ToolError::internal(format!("couldn't write the archive: {e}")))?;
        text.extend(line);
        text.push(b'\n');
    }
    if text.is_empty() {
        return Ok(());
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&path).map_err(|e| ToolError::io(path.display(), e))?;
    file.write_all(&text).map_err(|e| ToolError::io(path.display(), e))
}

/// Remove a kept conversation and its archive (a fresh build starts a new one).
pub fn forget(transcript: &Path) {
    let _ = std::fs::remove_file(transcript);
    let _ = std::fs::remove_file(archive_path(transcript));
}

/// A kept conversation as it is on disk, whichever mode it ran in: `(deep, history)`.
pub fn read_kept(path: &Path) -> Option<(bool, Vec<Msg>)> {
    let t: Transcript = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (t.version <= TRANSCRIPT_VERSION).then_some((t.deep, t.history))
}

/// The system prompt a saved conversation in `deep` mode was sent with, when it kept one. The
/// prompt holds the investigation as it was when the conversation started; writing it afresh on
/// a resume changes the start of every request, and a server that reuses what it read for a
/// prompt that starts the same reads the whole conversation again (18 minutes for the FDNY
/// builder on Qwen4). The builder's own messages hold what it found since.
pub fn kept_system(path: &Path, deep: bool) -> Option<KeptSystem> {
    let t: Transcript = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (t.version <= TRANSCRIPT_VERSION && t.deep == deep).then_some(t.system).flatten()
}

/// A saved conversation, ready to continue in `deep` mode: `None` when there is none, it's
/// unreadable, from a newer version, or from the other mode. An unfinished step at the end (tool
/// calls without results) is dropped.
pub fn load(path: &Path, deep: bool) -> Option<Vec<Msg>> {
    let t: Transcript = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if t.version > TRANSCRIPT_VERSION || t.deep != deep {
        return None;
    }
    let mut h = t.history;
    while h.last().is_some_and(|m| m.role == Speaker::Assistant && !m.tool_uses().is_empty()) {
        h.pop();
    }
    if h.first().is_none_or(|m| m.role != Speaker::User) {
        return None;
    }
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn step(i: usize, result: &str) -> [Msg; 2] {
        let id = format!("t{i}");
        [
            Msg {
                role: Speaker::Assistant,
                blocks: vec![
                    Block::Thinking { thinking: "hmm".into(), signature: "s".into() },
                    Block::ToolUse { id: id.clone(), name: "build_file_read".into(), input: json!({"path": "a"}) },
                ],
            },
            Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id, content: result.into(), is_error: false }] },
        ]
    }

    fn convo(steps: usize) -> Vec<Msg> {
        let mut h = vec![Msg::user_text("Build it")];
        for i in 0..steps {
            h.extend(step(i, &"x".repeat(5000)));
        }
        h
    }

    /// Every tool call has its result right after it, and the first message is the person's.
    fn well_formed(h: &[Msg]) -> bool {
        h.first().is_some_and(|m| m.role == Speaker::User)
            && h.iter().enumerate().all(|(i, m)| {
                m.tool_uses().iter().all(|(id, _, _)| {
                    h.get(i + 1).is_some_and(|n| n.blocks.iter().any(|b| matches!(b, Block::ToolResult { tool_use_id, .. } if tool_use_id == id)))
                })
            })
    }

    #[test]
    fn trimming_keeps_recent_messages_and_every_pair() {
        let mut h = convo(20);
        let before = estimate_tokens(&h);
        assert!(trim_old(&mut h) > 0);
        assert!(estimate_tokens(&h) < before / 2, "much smaller");
        assert!(well_formed(&h));
        let recent = &h[h.len() - KEEP_RECENT..];
        assert!(recent.iter().any(|m| m.blocks.iter().any(|b| matches!(b, Block::Thinking { .. }))), "recent reasoning stays");
        assert!(recent.iter().all(|m| m.blocks.iter().all(|b| !matches!(b, Block::ToolResult { content, .. } if content.len() < 5000))));
        assert_eq!(trim_old(&mut h), 0, "trimming twice changes nothing");
    }

    #[test]
    fn a_summary_replaces_the_oldest_part() {
        let h = convo(9);
        let cut = cut_point(&h).unwrap();
        assert_eq!(h[cut].role, Speaker::Assistant);
        let s = summarised(&h, cut, "Made index.html.");
        assert!(s.len() < h.len() && s[0].text().contains("Made index.html.") && well_formed(&s));
        assert!(cut_point(&[Msg::user_text("hi")]).is_none());
        assert!(cut_point(&convo(1)).is_none(), "too little to summarise");
        assert!(cut_point(&s).is_none_or(|c| c >= 3), "a summary isn't summarised again on its own");
        // The request joins the last message when that is the person's.
        let r = with_summary_request(&h);
        assert_eq!(r.len(), h.len());
        assert!(r.last().unwrap().text().contains("summary"));
    }

    /// A conversation continues with its unfinished last step dropped; a newer or unreadable
    /// file is left alone.
    #[test]
    fn transcripts_resume_without_an_unfinished_step() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("transcript.json");
        assert!(load(&p, true).is_none());
        let mut h = convo(2);
        h.push(step(9, "")[0].clone());
        save(&p, &h, true).unwrap();
        let back = load(&p, true).unwrap();
        assert_eq!(back.len(), h.len() - 1, "the call without a result is dropped");
        assert!(well_formed(&back));
        let mut back = back;
        push_user_text(&mut back, "Make it blue");
        assert_eq!(back.len(), h.len() - 1, "joined to the last tool results");
        // A restart's message after a run that stopped before answering the same one.
        let blocks = back.last().map(|m| m.blocks.len());
        push_user_text(&mut back, "Make it blue");
        assert_eq!(back.last().map(|m| m.blocks.len()), blocks, "the same words aren't added twice");
        std::fs::write(&p, b"not a transcript").unwrap();
        assert!(load(&p, true).is_none(), "an unreadable transcript is left alone");
        std::fs::write(&p, r#"{"version":99,"deep":true,"history":[]}"#).unwrap();
        assert!(load(&p, true).is_none(), "a newer version is left alone");
    }

    /// R2.9: a transcript carries the mode it ran in, so Clean room can't continue a Deep one.
    #[test]
    fn a_transcript_is_resumed_only_in_the_mode_that_saved_it() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("transcript.json");
        let h = convo(1);
        save(&p, &h, true).unwrap();
        assert!(load(&p, true).is_some(), "the mode that saved it continues it");
        assert!(load(&p, false).is_none(), "a Deep transcript isn't resumed in Clean room");
        save(&p, &h, false).unwrap();
        assert!(load(&p, false).is_some(), "a Clean room transcript continues there");
        assert!(load(&p, true).is_none(), "and isn't resumed in Deep");
    }

    /// A version-1 transcript was saved before the mode was kept: it counts as Deep, so only a
    /// Deep run resumes it.
    #[test]
    fn a_transcript_saved_before_the_mode_was_kept_is_only_resumed_in_deep() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("transcript.json");
        let text = serde_json::to_vec(&json!({"version": 1, "history": convo(1)})).unwrap();
        std::fs::write(&p, text).unwrap();
        assert!(load(&p, true).is_some());
        assert!(load(&p, false).is_none(), "an old transcript may have read the original");
    }

    #[test]
    fn pictures_count_toward_the_budget_and_old_ones_are_trimmed_to_a_note() {
        let png = b"\x89PNG\r\n\x1a\n".repeat(10_000);
        let picture = || Block::image("now.png", &png).unwrap();
        let shown = |text: &str| Msg { role: Speaker::User, blocks: vec![Block::Text { text: text.into() }, picture()] };
        // A picture is counted as a picture, not by its 80 kB of base64.
        assert_eq!(estimate_tokens(&[shown("")]), crate::model::IMAGE_TOKENS);
        let mut h = vec![shown("Like this")];
        h.extend(convo(KEEP_RECENT));
        h.push(shown("Now like this"));
        let changed = trim_old(&mut h);
        assert!(changed > 0);
        assert_eq!(h[0].blocks[1], Block::Text { text: Block::image_note("now.png") }, "an old picture becomes its note");
        assert!(matches!(&h.last().unwrap().blocks[1], Block::Image { data, .. } if !data.is_empty()), "a recent one is kept");
        assert!(well_formed(&h));
        assert_eq!(trim_old(&mut h), 0, "nothing more to trim the second time");

        // A resumed conversation still has a recent picture's bytes, and counts it as a picture.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("transcript.json");
        save(&p, &[shown("Like this")], true).unwrap();
        let back = load(&p, true).unwrap();
        assert!(matches!(&back[0].blocks[1], Block::Image { name, data, .. } if name == "now.png" && !data.is_empty()));
        assert_eq!(estimate_tokens(&back), ("Like this".len() / 4) as u64 + crate::model::IMAGE_TOKENS);
    }
}

//! Looking back through a builder's whole conversation (`rebuild_conversation_search`): the
//! messages compaction replaced, kept word for word in `transcript-archive.jsonl`, then the
//! conversation as it is now (`transcript.json`), or the build's activity log. Notes keep what the
//! work needs; this finds the exact detail they left out (an address, a command's output, what the
//! person said).

use crate::context::{self, ArchivedMsg};
use crate::model::{Block, Msg, Speaker};
use craft_anything_engine::workspace::{ACTIVITY_LOG, ACTIVITY_LOG_OLD};
use craft_anything_evidence::ToolError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;

/// Results on a page, unless asked.
pub const DEFAULT_LIMIT: usize = 20;
/// The most results on a page.
pub const MAX_LIMIT: usize = 100;
/// Characters of an entry shown in a list.
const PREVIEW_CHARS: usize = 1_200;
/// Characters shown before the first match in a long entry.
const BEFORE_MATCH: usize = 300;
/// Characters of one entry read whole (`entry`).
const MAX_ENTRY_CHARS: usize = 100_000;
/// Characters of one activity line.
const MAX_LINE_CHARS: usize = 2_000;
/// The most of a file read (its end, when it's larger).
const MAX_READ: u64 = 128 << 20;
/// The start of a message that replaced earlier ones (compaction's notes or a summary).
const NOTES_START: &str = "(Earlier messages were ";
/// The most characters of a query.
const MAX_QUERY_CHARS: usize = 500;

/// Which record is searched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The builder's messages, including those compaction replaced.
    #[default]
    Conversation,
    /// The build's activity log (`build-activity.log` and the one before it).
    Activity,
}

/// What to look for and which page.
#[derive(Debug, Clone, Default)]
pub struct Search {
    pub query: Option<String>,
    pub source: Source,
    pub entry: Option<usize>,
    pub offset: usize,
    pub limit: usize,
    pub oldest_first: bool,
    /// The run is in Clean room: what a Deep conversation read stays out.
    pub clean_room: bool,
}

/// One block of the conversation, as the tool shows it.
#[derive(Debug, Clone, PartialEq)]
struct Entry {
    n: usize,
    /// Replaced by compaction (in the archive) or still in the conversation.
    compacted: bool,
    from: &'static str,
    kind: &'static str,
    tool: Option<String>,
    text: String,
}

impl Entry {
    fn haystack(&self) -> String {
        match &self.tool {
            Some(t) => format!("{t} {}", self.text).to_lowercase(),
            None => self.text.to_lowercase(),
        }
    }
}

/// Search or page through `root`'s record (the project folder).
pub fn search(root: &Path, s: &Search) -> Result<Value, ToolError> {
    let words = words(s.query.as_deref())?;
    let limit = if s.limit == 0 { DEFAULT_LIMIT } else { s.limit.min(MAX_LIMIT) };
    match s.source {
        Source::Conversation => conversation(root, s, &words, limit),
        Source::Activity => activity(root, s, &words, limit),
    }
}

fn words(query: Option<&str>) -> Result<Vec<String>, ToolError> {
    let q = query.unwrap_or_default().trim();
    if q.chars().count() > MAX_QUERY_CHARS {
        return Err(ToolError::invalid(format!("query is longer than {MAX_QUERY_CHARS} characters.")).with_remediation("Search for a few distinctive words."));
    }
    Ok(q.split_whitespace().map(str::to_lowercase).collect())
}

fn conversation(root: &Path, s: &Search, words: &[String], limit: usize) -> Result<Value, ToolError> {
    let transcript = craft_anything_engine::workspace::records_in(root).join("transcript.json");
    let archive = context::archive_path(&transcript);
    let mut hidden = 0usize;
    let mut messages: Vec<(bool, Msg)> = Vec::new();
    for line in read_tail(&archive)?.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(a) = serde_json::from_str::<ArchivedMsg>(line) else { continue };
        if a.version > context::ARCHIVE_VERSION {
            continue;
        }
        if s.clean_room && a.deep {
            hidden += 1;
            continue;
        }
        messages.push((true, a.msg));
    }
    match context::read_kept(&transcript) {
        Some((deep, _)) if s.clean_room && deep => hidden += 1,
        Some((_, history)) => messages.extend(history.into_iter().map(|m| (false, m))),
        None => {}
    }
    let entries = entries(&messages);
    let mut out = json!({
        "source": "conversation",
        "files": [archive.display().to_string(), transcript.display().to_string()],
        "entries_in_conversation": entries.len(),
    });
    if hidden > 0 {
        out["hidden"] = json!(format!(
            "{hidden} message(s) or conversation(s) from a Deep-mode run are left out: this run is in Clean room, which never reads what Deep mode read."
        ));
    }
    if entries.is_empty() {
        out["note"] = json!("No conversation is kept for this project: only an AI with an API key builds with a kept conversation.");
        return Ok(out);
    }
    if let Some(n) = s.entry {
        let e = entries.iter().find(|e| e.n == n).ok_or_else(|| {
            ToolError::invalid(format!("There's no entry {n}; the conversation has entries 0 to {}.", entries.len().saturating_sub(1)))
                .with_remediation("Use an `n` from a search; numbers in the current part change when the conversation is compacted again.")
        })?;
        let mut shown = shown(e, &e.text, MAX_ENTRY_CHARS);
        shown["characters"] = json!(e.text.chars().count());
        out["entry"] = shown;
        return Ok(out);
    }
    let matched: Vec<&Entry> = entries.iter().filter(|e| matches(&e.haystack(), words)).collect();
    let total = matched.len();
    let ordered: Box<dyn Iterator<Item = &&Entry>> = if s.oldest_first { Box::new(matched.iter()) } else { Box::new(matched.iter().rev()) };
    let page: Vec<Value> = ordered.skip(s.offset).take(limit).map(|e| shown(e, &preview(&e.text, words), PREVIEW_CHARS)).collect();
    out["query"] = json!(words.join(" "));
    out["total"] = json!(total);
    out["offset"] = json!(s.offset);
    out["order"] = json!(if s.oldest_first { "oldest first" } else { "newest first" });
    if s.offset.saturating_add(page.len()) < total {
        out["next_offset"] = json!(s.offset.saturating_add(page.len()));
    }
    out["entries"] = json!(page);
    out["how_to"] = json!("Read an entry whole with `entry`: its `n`. Numbers in the current part change when the conversation is compacted again.");
    Ok(out)
}

/// One entry for the tool's answer, its text cut to `most` characters.
fn shown(e: &Entry, text: &str, most: usize) -> Value {
    let mut v = json!({
        "n": e.n,
        "part": if e.compacted { "compacted" } else { "current" },
        "from": e.from,
        "kind": e.kind,
        "text": cut(text, most),
    });
    if let Some(t) = &e.tool {
        v["tool"] = json!(t);
    }
    v
}

/// The conversation's blocks in order, numbered; reasoning is left out.
fn entries(messages: &[(bool, Msg)]) -> Vec<Entry> {
    let mut names: HashMap<String, String> = HashMap::new();
    let mut out = Vec::new();
    for (compacted, m) in messages {
        for b in &m.blocks {
            let (from, kind, tool, text) = match b {
                Block::Text { text } if text.trim().is_empty() => continue,
                Block::Text { text } if m.role == Speaker::User && text.starts_with(NOTES_START) => ("notes", "notes", None, text.clone()),
                Block::Text { text } if m.role == Speaker::User => ("person", "said", None, text.clone()),
                Block::Text { text } => ("agent", "said", None, text.clone()),
                Block::ToolUse { id, name, input } => {
                    names.insert(id.clone(), name.clone());
                    ("agent", "call", Some(name.clone()), input.to_string())
                }
                Block::ToolResult { tool_use_id, content, is_error } => {
                    ("tool", if *is_error { "error" } else { "result" }, names.get(tool_use_id).cloned(), content.clone())
                }
                _ => continue,
            };
            out.push(Entry { n: out.len(), compacted: *compacted, from, kind, tool, text });
        }
    }
    out
}

fn activity(root: &Path, s: &Search, words: &[String], limit: usize) -> Result<Value, ToolError> {
    if s.entry.is_some() {
        return Err(ToolError::invalid("`entry` reads a conversation entry; the activity log's lines are shown whole.")
            .with_remediation("Leave out `entry`, or search the conversation (source: conversation)."));
    }
    let mut lines: Vec<String> = Vec::new();
    for name in [ACTIVITY_LOG_OLD, ACTIVITY_LOG] {
        lines.extend(read_tail(&craft_anything_engine::workspace::records_in(root).join(name))?.lines().map(str::to_string));
    }
    let matched: Vec<(usize, &String)> = lines.iter().enumerate().filter(|(_, l)| !l.trim().is_empty() && matches(&l.to_lowercase(), words)).collect();
    let total = matched.len();
    let ordered: Box<dyn Iterator<Item = &(usize, &String)>> = if s.oldest_first { Box::new(matched.iter()) } else { Box::new(matched.iter().rev()) };
    let page: Vec<Value> = ordered.skip(s.offset).take(limit).map(|(n, l)| json!({"n": n, "line": cut(l, MAX_LINE_CHARS)})).collect();
    let mut out = json!({
        "source": "activity",
        "files": [craft_anything_engine::workspace::records_in(root).join(ACTIVITY_LOG_OLD).display().to_string(), craft_anything_engine::workspace::records_in(root).join(ACTIVITY_LOG).display().to_string()],
        "query": words.join(" "),
        "total": total,
        "offset": s.offset,
        "order": if s.oldest_first { "oldest first" } else { "newest first" },
        "lines": page,
    });
    if s.offset.saturating_add(limit) < total {
        out["next_offset"] = json!(s.offset.saturating_add(limit));
    }
    Ok(out)
}

/// Every word appears (no words: everything matches).
fn matches(haystack: &str, words: &[String]) -> bool {
    words.iter().all(|w| haystack.contains(w.as_str()))
}

/// A long entry from a little before its first match, so the match is in what's shown.
fn preview(text: &str, words: &[String]) -> String {
    // Lower-casing can change a text's length, so each lower-case byte remembers which of the
    // text's characters it came from.
    let mut lower = String::with_capacity(text.len());
    let mut from_char: Vec<usize> = Vec::with_capacity(text.len());
    for (i, c) in text.chars().enumerate() {
        for l in c.to_lowercase() {
            lower.push(l);
            from_char.resize(lower.len(), i);
        }
    }
    let at = words.iter().filter_map(|w| lower.find(w.as_str())).min().and_then(|b| from_char.get(b).copied());
    match at {
        Some(i) if i > BEFORE_MATCH => format!("…{}", text.chars().skip(i - BEFORE_MATCH).collect::<String>()),
        _ => text.to_string(),
    }
}

fn cut(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        Some((end, _)) => format!("{}… (cut; {} characters)", text.get(..end).unwrap_or_default(), text.chars().count()),
        None => text.to_string(),
    }
}

/// A file's text, or its last [`MAX_READ`] bytes from a line's start; none when it isn't there.
fn read_tail(path: &Path) -> Result<String, ToolError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(ToolError::io(path.display(), e)),
    };
    let len = file.metadata().map_err(|e| ToolError::io(path.display(), e))?.len();
    let start = len.saturating_sub(MAX_READ);
    file.seek(SeekFrom::Start(start)).map_err(|e| ToolError::io(path.display(), e))?;
    let mut bytes = Vec::new();
    file.take(MAX_READ).read_to_end(&mut bytes).map_err(|e| ToolError::io(path.display(), e))?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(match (start > 0, text.find('\n')) {
        (true, Some(i)) => text.get(i + 1..).unwrap_or_default().to_string(),
        _ => text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(id: &str, name: &str, input: Value) -> Msg {
        Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.into(), name: name.into(), input }] }
    }

    fn result(id: &str, content: &str) -> Msg {
        Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: content.into(), is_error: false }] }
    }

    fn find(root: &Path, query: &str, clean_room: bool) -> Value {
        search(root, &Search { query: Some(query.into()), clean_room, ..Search::default() }).unwrap()
    }

    #[test]
    fn a_compacted_detail_is_found_and_read_whole() {
        let d = tempfile::tempdir().unwrap();
        let t = d.path().join("transcript.json");
        let header = format!("magic 52 49 46 46 at 0x0, chunk table at 0x1C{}", " filler".repeat(400));
        let replaced = vec![Msg::user_text("Rebuild the game"), call("t1", "formats_file_inspect", json!({"path": "data/level1.pak"})), result("t1", &header)];
        context::archive(&t, &replaced, true).unwrap();
        let said = Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "Writing the loader.".into() }] };
        let now = vec![Msg::user_text("(Earlier messages were compacted into these notes…)"), said];
        context::save(&t, &now, true).unwrap();

        let found = find(d.path(), "chunk 0x1c", false);
        assert_eq!(found["total"], 1, "{found}");
        let e = &found["entries"][0];
        assert_eq!((e["part"].as_str(), e["kind"].as_str(), e["tool"].as_str()), (Some("compacted"), Some("result"), Some("formats_file_inspect")), "{e}");
        // The call's input is searchable too, by the tool's name or its path.
        assert_eq!(find(d.path(), "level1.pak", false)["total"], 1);
        assert_eq!(find(d.path(), "formats_file_inspect", false)["total"], 2, "the call and its result");
        // No query reads it all, newest first; the notes and the current part come after the archive.
        let all = search(d.path(), &Search::default()).unwrap();
        assert_eq!(all["total"], 5, "{all}");
        assert_eq!(all["entries"][0]["text"], "Writing the loader.");
        assert_eq!(all["entries"][1]["kind"], "notes");
        let oldest = search(d.path(), &Search { oldest_first: true, limit: 1, ..Search::default() }).unwrap();
        assert_eq!((oldest["entries"][0]["from"].as_str(), oldest["next_offset"].as_u64()), (Some("person"), Some(1)), "{oldest}");
        // An entry read whole has every character.
        let n = e["n"].as_u64().unwrap() as usize;
        let whole = search(d.path(), &Search { entry: Some(n), ..Search::default() }).unwrap();
        assert_eq!(whole["entry"]["text"].as_str().unwrap(), header);
        assert!(search(d.path(), &Search { entry: Some(99), ..Search::default() }).is_err());
    }

    #[test]
    fn a_clean_room_run_never_reads_a_deep_conversation() {
        let d = tempfile::tempdir().unwrap();
        let t = d.path().join("transcript.json");
        context::archive(&t, &[Msg::user_text("secret offset 0xDEAD")], true).unwrap();
        context::archive(&t, &[Msg::user_text("public offset 0xBEEF")], false).unwrap();
        context::save(&t, &[Msg::user_text("deep now 0xDEAD")], true).unwrap();
        let clean = find(d.path(), "offset", true);
        assert_eq!(clean["total"], 1, "{clean}");
        assert!(clean["hidden"].is_string(), "{clean}");
        assert_eq!(find(d.path(), "0xdead", true)["total"], 0);
        assert_eq!(find(d.path(), "0xdead", false)["total"], 2, "Deep reads both");
    }

    #[test]
    fn the_activity_log_is_searched_across_both_files() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(ACTIVITY_LOG_OLD), "09:00 done  build command run: cargo build failed E0425\n").unwrap();
        std::fs::write(d.path().join(ACTIVITY_LOG), "10:00 said  Fixed E0425\n10:01 said  Done\n").unwrap();
        let s = Search { query: Some("e0425".into()), source: Source::Activity, ..Search::default() };
        let found = search(d.path(), &s).unwrap();
        assert_eq!(found["total"], 2, "{found}");
        assert!(found["lines"][0]["line"].as_str().unwrap().contains("Fixed"), "newest first: {found}");
        assert!(search(d.path(), &Search { source: Source::Activity, entry: Some(0), ..Search::default() }).is_err());
    }

    #[test]
    fn nothing_kept_is_said_not_an_error_and_a_long_query_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let none = search(d.path(), &Search::default()).unwrap();
        assert!(none["note"].is_string(), "{none}");
        assert!(search(d.path(), &Search { query: Some("x".repeat(MAX_QUERY_CHARS + 1)), ..Search::default() }).is_err());
    }

    #[test]
    fn a_long_entry_is_shown_from_near_its_match() {
        let text = format!("{}TARGET{}", "a".repeat(2_000), "b".repeat(2_000));
        let p = preview(&text, &["target".into()]);
        assert!(p.starts_with('…') && cut(&p, PREVIEW_CHARS).contains("TARGET"), "{}", &p[..50]);
        // Text whose lower case is a different length doesn't break it.
        let odd = format!("{} TARGET{}", "İ".repeat(2_000), "b".repeat(2_000));
        let p = preview(&odd, &["target".into()]);
        assert!(p.starts_with('…') && cut(&p, PREVIEW_CHARS).contains("TARGET"), "{}", p.chars().take(50).collect::<String>());
    }
}

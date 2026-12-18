//! The tools an agent is offered, when its model takes only so many.
//!
//! Some agents refuse more tools than a fixed number (GitHub Copilot's models take 128), and a Deep
//! build lists every tool. The build writes the ones it offers here, once (the build's own, then
//! the most used); our MCP server reads the file each time it lists its tools, and says the list changed when
//! the file does. One writer (the picker in the AI crate), one reader (the MCP server).
//!
//! The list can miss a tool the agent turns out to need, so every limited list also offers
//! [`SEARCH_TOOL`] (search all the tools, the left-out ones too) and [`CALL_TOOL`] (run any of them
//! by id). The MCP server and the API loop both offer them, from the definitions here.

use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

/// The file's current version.
pub const TOOL_SELECTION_VERSION: u32 = 1;
/// Most tool ids read from one file: well above any model's limit, so a damaged file can't make
/// the server hold an unbounded list.
pub const MAX_SELECTED_TOOLS: usize = 4096;
/// Largest file read (a list of 4096 ids fits easily).
const MAX_FILE_BYTES: u64 = 512 * 1024;

/// `<file>`: `{version, tools}`. The ids are tool ids (`web_page_capture`), never MCP names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSelection {
    pub version: u32,
    pub tools: Vec<String>,
}

impl ToolSelection {
    pub fn new(tools: Vec<String>) -> Self {
        ToolSelection { version: TOOL_SELECTION_VERSION, tools }
    }

    /// Save it atomically (the server may read it at any moment).
    pub fn save(&self, path: &Path) -> Result<(), ToolError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| ToolError::internal(format!("Couldn't write the tool selection: {e}")))?;
        craft_anything_platform::fs::write_atomic(path, &bytes)
    }

    /// Read it. A missing file is `Ok(None)` (nothing picked yet); a file that can't be read, isn't
    /// a selection, or is from a newer version is an error, which the reader treats as "no
    /// selection" rather than as an empty list (an empty list would hide every tool).
    pub fn load(path: &Path) -> Result<Option<ToolSelection>, ToolError> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ToolError::internal(format!("Couldn't read the tool selection {}: {e}", path.display()))),
        };
        if meta.len() > MAX_FILE_BYTES {
            return Err(ToolError::invalid(format!("The tool selection {} is too large ({} bytes).", path.display(), meta.len())));
        }
        let bytes = std::fs::read(path).map_err(|e| ToolError::internal(format!("Couldn't read the tool selection {}: {e}", path.display())))?;
        Self::parse(&bytes).map(Some)
    }

    /// Parse the file's bytes (see [`ToolSelection::load`]).
    pub fn parse(bytes: &[u8]) -> Result<ToolSelection, ToolError> {
        let mut sel: ToolSelection = serde_json::from_slice(bytes).map_err(|e| ToolError::invalid(format!("The tool selection isn't readable: {e}")))?;
        if sel.version > TOOL_SELECTION_VERSION {
            return Err(ToolError::invalid(format!("The tool selection is version {}, newer than this build reads ({TOOL_SELECTION_VERSION}).", sel.version))
                .with_remediation("Update Craft Anything."));
        }
        if sel.version == 0 {
            return Err(ToolError::invalid("The tool selection has no version."));
        }
        sel.tools.truncate(MAX_SELECTED_TOOLS);
        Ok(sel)
    }
}

/// Searches every tool the agent may use, the ones left out of the pick too. With the next tool,
/// it is how an agent with a picked list reaches the rest: both are offered beside every pick.
pub const SEARCH_TOOL: &str = "search_tools";
/// Runs any tool the agent may use by id, whether or not this step's pick offers it.
pub const CALL_TOOL: &str = "call_tool";
/// Places of an agent's tool limit that [`SEARCH_TOOL`] and [`CALL_TOOL`] take, so a pick
/// leaves room for them.
pub const RESERVED_SLOTS: usize = 2;
/// Results on one page unless the agent asks for more, and the most it may ask for.
const PAGE: usize = 40;
const MAX_PAGE: usize = 200;
/// The best matches of a search that come with their input schema, so they can be called.
const SCHEMA_HITS: usize = 5;
/// The most of a query read, in characters.
const MAX_QUERY_CHARS: usize = 500;
/// The most of a tool's summary a search result shows.
const LINE_CHARS: usize = 120;

/// One tool as [`search`] sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolEntry {
    pub id: String,
    pub summary: String,
    pub toolset: String,
    pub schema: Value,
}

/// The search tool's description beside a pick that left out `more` tools: the count first, so a
/// builder knows its list isn't all there is (FDNY's Qwen builder never searched for the decompiler
/// it wasn't offered).
pub fn search_description_with(more: usize) -> String {
    format!("{more} more tools are available than the ones in your list: search for them here. {}", search_description())
}

pub fn search_description() -> String {
    format!(
        "Search every tool you may use, including the many not in your list this step (your list holds only those picked for it). \
         Give words for what you need (\"extract pak archive\", \"page screenshot\") or a tool id; an empty query lists them all, \
         a page at a time. Results are ids with one line each: search for a tool's exact id (or set schema: true) to get its input \
         schema, then run it with {CALL_TOOL}."
    )
}

pub fn search_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Words for what you need, or a tool id. Empty lists every tool."},
            "schema": {"type": "boolean", "description": "Include the input schema of the best few matches (a search for an exact id always does)."},
            "offset": {"type": "integer", "minimum": 0, "description": "Skip this many results (for the next page)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PAGE, "description": "Results per page (40 unless set)."}
        }
    })
}

/// The first line of a summary, at most [`LINE_CHARS`] characters, for a compact result.
fn one_line(summary: &str) -> String {
    let line = summary.lines().next().unwrap_or_default().trim();
    match line.char_indices().nth(LINE_CHARS) {
        Some((i, _)) => format!("{}…", line.get(..i).unwrap_or(line)),
        None => line.to_string(),
    }
}

pub fn call_description() -> String {
    format!(
        "Run any tool by id, including one not in your list this step: find it and its input with {SEARCH_TOOL}, then pass its \
         id as `tool` and its input as `arguments`. A tool in your list can be called directly."
    )
}

pub fn call_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "tool": {"type": "string", "description": "The tool's id, as search_tools shows it."},
            "arguments": {"type": "object", "description": "The tool's input, as its input schema describes."}
        },
        "required": ["tool"]
    })
}

fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| w.chars().count() >= 2).map(str::to_lowercase).collect()
}

/// How people ask for the tools they reach for most when reading a program, as phrases a query
/// contains: these tools existed, and a builder wrote scripts for them because a search by their
/// names didn't find them.
const ASKED_AS: &[(&str, &[&str])] = &[
    ("native_function_callers_list", &["who calls", "callers of", "calls to this", "called from"]),
    ("native_xrefs_list", &["references to", "who uses", "who reads", "who writes", "writes to", "reads from", "uses of", "xrefs"]),
    ("native_function_find", &["function containing", "which function", "function at an address", "inside which function"]),
    ("native_function_pseudocode", &["decompile", "pseudo-c", "pseudocode", "c code"]),
    ("native_function_disassemble", &["disassemble", "assembly", "instructions of"]),
    ("native_strings_find", &["find a string", "find strings", "where is the string", "text in the program"]),
    ("native_bytes_find", &["find bytes", "byte pattern", "search the bytes"]),
    ("native_data_show", &["read a value", "constant at", "float at", "data at"]),
    // A .NET method's IL listing is managed_members_list's include_il: a C# matching builder that
    // asked for "managed IL instructions disassemble method body bytes" got the native
    // disassembler first and read the IL as raw bytes.
    ("managed_members_list", &["managed il", ".net il", "il listing", "il instructions", "method body", "method bodies"]),
];

/// The bonus a phrase from [`ASKED_AS`] adds: more than any word match.
const ASKED_AS_SCORE: usize = 50;

/// Words that say nothing about which tool is meant ("who calls this").
const FILLER: [&str; 22] =
    ["a", "an", "the", "to", "of", "in", "on", "at", "for", "with", "this", "that", "it", "its", "is", "are", "what", "which", "who", "me", "my", "and"];

/// The searched words, without filler.
fn wanted_words(text: &str) -> Vec<String> {
    words(text).into_iter().filter(|w| !FILLER.contains(&w.as_str())).collect()
}

/// A word's stem for matching: "calls" and "callers" share "call", "references" and "refs" share "ref".
fn stem(w: &str) -> &str {
    let w = w.strip_suffix("ences").or_else(|| w.strip_suffix("ers")).or_else(|| w.strip_suffix("es")).or_else(|| w.strip_suffix('s')).unwrap_or(w);
    if w.chars().count() >= 3 { w } else { w.get(..w.len().min(3)).unwrap_or(w) }
}

/// One of `words` has the stem of `w` (or is a short form of it: "ref" for "reference").
fn has_stem(words: &[String], w: &str) -> bool {
    let s = stem(w);
    words.iter().any(|x| {
        let t = stem(x);
        t == s || (t.len() >= 3 && s.starts_with(t)) || (s.len() >= 4 && t.starts_with(s))
    })
}

/// [`SEARCH_TOOL`]'s answer: the tools matching `input.query` (all of them when it's empty), best
/// first, a page at a time, each saying whether this step's list offers it (`offered`).
pub fn search(entries: &[ToolEntry], offered: &BTreeSet<String>, input: &Value) -> Value {
    let query: String = input.get("query").and_then(Value::as_str).unwrap_or_default().trim().chars().take(MAX_QUERY_CHARS).collect();
    let as_count = |key: &str| input.get(key).and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok());
    let offset = as_count("offset").unwrap_or(0);
    let limit = as_count("limit").unwrap_or(PAGE).clamp(1, MAX_PAGE);
    // A word of the query that is a tool's exact id wins outright: in the lz4 run
    // "core_evidence_browse page evidence record" answered "Found 152 tools".
    let named: Vec<&ToolEntry> = query
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '`'))
        .filter(|w| !w.is_empty())
        .filter_map(|w| entries.iter().find(|e| e.id.eq_ignore_ascii_case(w)))
        .fold(Vec::new(), |mut v, e| {
            if !v.iter().any(|x: &&ToolEntry| x.id == e.id) {
                v.push(e);
            }
            v
        });
    let matches: Vec<&ToolEntry> = if !named.is_empty() {
        named.clone()
    } else if query.is_empty() {
        entries.iter().collect()
    } else {
        let id_like = query.to_lowercase().replace([' ', '-'], "_");
        let wanted = wanted_words(&query);
        let mut scored: Vec<(usize, usize, &ToolEntry)> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let id = e.id.to_lowercase();
                let id_words = words(&id.replace('_', " "));
                let summary_words = words(&e.summary);
                let toolset_words = words(&e.toolset);
                let mut score: usize = 0;
                if id == id_like {
                    score = score.saturating_add(1000);
                } else if id.contains(&id_like) {
                    score = score.saturating_add(20);
                }
                let asked = query.to_lowercase();
                if ASKED_AS.iter().any(|(id, phrases)| *id == e.id && phrases.iter().any(|ph| asked.contains(ph))) {
                    score = score.saturating_add(ASKED_AS_SCORE);
                }
                for w in &wanted {
                    if id_words.contains(w) {
                        score = score.saturating_add(3);
                    } else if id.contains(w.as_str()) || has_stem(&id_words, w) {
                        score = score.saturating_add(2);
                    }
                    if summary_words.contains(w) || has_stem(&summary_words, w) {
                        score = score.saturating_add(1);
                    }
                    if toolset_words.contains(w) {
                        score = score.saturating_add(1);
                    }
                }
                (score, i, e)
            })
            .filter(|(score, ..)| *score > 0)
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, _, e)| e).collect()
    };
    let total = matches.len();
    // Schemas only when asked: for an exact id, or with `schema: true` for the best few matches.
    let asked = input.get("schema").and_then(Value::as_bool).unwrap_or(false);
    let exact = query.to_lowercase().replace([' ', '-'], "_");
    let tools: Vec<Value> = matches
        .iter()
        .enumerate()
        .skip(offset)
        .take(limit)
        .map(|(rank, e)| {
            let mut v = json!({"id": e.id, "summary": one_line(&e.summary), "toolset": e.toolset, "offered": offered.contains(&e.id)});
            let wanted = e.id.to_lowercase() == exact || named.iter().any(|n| n.id == e.id) || (asked && !query.is_empty() && rank < SCHEMA_HITS);
            if wanted && let Some(o) = v.as_object_mut() {
                o.insert("input_schema".into(), e.schema.clone());
            }
            v
        })
        .collect();
    let mut out = json!({"query": query, "total": total, "offset": offset, "tools": tools});
    if let Some(o) = out.as_object_mut() {
        let next = offset.saturating_add(limit);
        if next < total {
            o.insert("next_offset".into(), json!(next));
        }
        // A tool already offered is called by its name like any other: FDNY's Qwen builder, told
        // only to use call_tool, called native_match_next (offered) that way with no arguments.
        let direct: Vec<&str> = matches.iter().skip(offset).take(limit).filter(|e| offered.contains(&e.id)).map(|e| e.id.as_str()).collect();
        let note = if total == 0 {
            format!("No tool matches {query:?}. Try other words, or an empty query to list them all.")
        } else if !direct.is_empty() {
            format!(
                "{} {} in your own tool list (offered: true): call {} directly by name, with its input as the call's input, not through {CALL_TOOL}. For one not offered: search for its exact id to see its input schema, then run it with {CALL_TOOL} {{\"tool\": <id>, \"arguments\": {{…}}}}.",
                direct.join(", "),
                if direct.len() == 1 { "is" } else { "are" },
                if direct.len() == 1 { "it" } else { "each" }
            )
        } else {
            format!("Search for a tool's exact id to see its input schema, then run it with {CALL_TOOL} {{\"tool\": <id>, \"arguments\": {{…}}}}.")
        };
        o.insert("note".into(), json!(note));
    }
    out
}

/// The tool and input a [`CALL_TOOL`] call names. Its `arguments` may come as an object or as
/// JSON text (some models send it that way), text with a Windows path's backslashes left single
/// (`"D:\Projects\…"`, which isn't JSON), or as the tool's own fields beside `tool`: FDNY's Qwen
/// builder's calls of native_reasm_hybrid arrived with no `arguments` at all eleven times in a
/// row, its folder a Windows path. Missing is no input.
pub fn unwrap_call(input: &Value) -> Result<(String, Value), ToolError> {
    let tool = input.get("tool").and_then(Value::as_str).map(str::trim).unwrap_or_default();
    if tool.is_empty() {
        return Err(
            ToolError::invalid(format!("{CALL_TOOL} needs the id of the tool to run, as `tool`.")).with_remediation(format!("Find the id with {SEARCH_TOOL}."))
        );
    }
    if tool == CALL_TOOL || tool == SEARCH_TOOL {
        return Err(ToolError::invalid(format!("Call {tool} directly, not through {CALL_TOOL}.")));
    }
    let beside: serde_json::Map<String, Value> =
        input.as_object().into_iter().flatten().filter(|(k, _)| !matches!(k.as_str(), "tool" | "arguments")).map(|(k, v)| (k.clone(), v.clone())).collect();
    let arguments = match input.get("arguments") {
        None | Some(Value::Null) if !beside.is_empty() => Value::Object(beside),
        None | Some(Value::Null) => json!({}),
        Some(Value::String(text))
            if serde_json::from_str::<Value>(text).is_err() && serde_json::from_str::<Value>(&single_backslashes_doubled(text)).is_ok() =>
        {
            serde_json::from_str::<Value>(&single_backslashes_doubled(text)).unwrap_or_default()
        }
        Some(Value::String(text)) if text.trim().is_empty() => json!({}),
        Some(Value::String(text)) => serde_json::from_str::<Value>(text).map_err(|e| {
            ToolError::invalid(format!("{CALL_TOOL}'s `arguments` for {tool} isn't valid JSON: {e}"))
                .with_remediation("Pass the tool's input as a JSON object.")
        })?,
        Some(v) => v.clone(),
    };
    if !arguments.is_object() {
        return Err(ToolError::invalid(format!("{CALL_TOOL}'s `arguments` for {tool} must be an object."))
            .with_remediation(format!("Pass the tool's input as a JSON object; {SEARCH_TOOL} shows its input schema.")));
    }
    Ok((tool.to_string(), arguments))
}

/// `text` with each backslash doubled that isn't `\\`, `\"`, `\/` or `\u` and four hex digits:
/// `"D:\Projects\fdny"` as a model writes a Windows path inside JSON text, where `\f` would
/// otherwise be read as a form feed. Only for text that isn't JSON as it came.
fn single_backslashes_doubled(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let hex4 = chars.clone().skip(1).take(4).filter(char::is_ascii_hexdigit).count() == 4;
        match chars.peek() {
            Some('\\') => {
                out.push_str("\\\\");
                chars.next();
            }
            Some('"' | '/') => out.push('\\'),
            Some('u') if hex4 => out.push('\\'),
            _ => out.push_str("\\\\"),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_loads_the_same_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tools.json");
        assert_eq!(ToolSelection::load(&path).unwrap(), None, "no file yet: nothing picked");
        let sel = ToolSelection::new(vec!["core_session_show".into(), "build_file_write".into()]);
        sel.save(&path).unwrap();
        assert_eq!(ToolSelection::load(&path).unwrap(), Some(sel));
    }

    #[test]
    fn refuses_newer_unversioned_and_broken_files_instead_of_hiding_every_tool() {
        assert!(ToolSelection::parse(br#"{"version": 2, "tools": []}"#).is_err());
        assert!(ToolSelection::parse(br#"{"version": 0, "tools": ["a"]}"#).is_err());
        assert!(ToolSelection::parse(br#"{"tools": ["a"]}"#).is_err());
        assert!(ToolSelection::parse(b"not json").is_err());
        assert!(ToolSelection::parse(br#"{"version": 1, "tools": "a"}"#).is_err());
    }

    fn entry(id: &str, summary: &str, toolset: &str) -> ToolEntry {
        ToolEntry { id: id.into(), summary: summary.into(), toolset: toolset.into(), schema: json!({"type": "object", "properties": {id: {}}}) }
    }

    fn entries() -> Vec<ToolEntry> {
        vec![
            entry("build_file_write", "Write a file in the project", "build"),
            entry("game_pak_extract", "Extract the files of a game's pak archive", "formats"),
            entry("web_page_capture", "Take a screenshot of a page", "web"),
            entry("game_pak_list", "List what a pak archive holds", "formats"),
        ]
    }

    fn ids(v: &Value) -> Vec<String> {
        v["tools"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap().to_string()).collect()
    }

    /// The lz4 run: "core_evidence_browse page evidence record" answered "Found 152 tools". A word
    /// of the query that is a tool's exact id wins outright, with its schema; two ids, both.
    #[test]
    fn an_exact_id_in_a_query_wins_outright() {
        let all = entries();
        let offered = BTreeSet::new();
        let v = search(&all, &offered, &json!({"query": "game_pak_list page archive files"}));
        assert_eq!(ids(&v), ["game_pak_list"]);
        assert_eq!(v["total"], 1);
        assert!(v["tools"][0]["input_schema"].is_object(), "its schema comes with it");
        let v = search(&all, &offered, &json!({"query": "`GAME_PAK_EXTRACT`, build_file_write"}));
        assert_eq!(ids(&v), ["game_pak_extract", "build_file_write"]);
        let v = search(&all, &offered, &json!({"query": "pak archive"}));
        assert!(ids(&v).len() >= 2, "words alone still rank: {v}");
    }

    #[test]
    fn a_search_finds_tools_left_out_of_the_pick_best_first_with_their_input() {
        let offered = BTreeSet::from(["build_file_write".to_string()]);
        let found = search(&entries(), &offered, &json!({"query": "extract pak archive"}));
        assert_eq!(ids(&found), ["game_pak_extract", "game_pak_list"]);
        assert_eq!(found["tools"][0]["offered"], false);
        assert!(found["tools"][0].get("input_schema").is_none(), "words give ids and one line each");
        let asked = search(&entries(), &offered, &json!({"query": "extract pak archive", "schema": true}));
        assert_eq!(asked["tools"][0]["input_schema"], json!({"type": "object", "properties": {"game_pak_extract": {}}}));
        // An id finds that tool first with its input schema, and says whether it's already offered.
        let by_id = search(&entries(), &offered, &json!({"query": "build_file_write"}));
        assert_eq!(ids(&by_id)[0], "build_file_write");
        assert_eq!(by_id["tools"][0]["offered"], true);
        assert!(by_id["tools"][0].get("input_schema").is_some());
        let direct = by_id["note"].as_str().unwrap_or_default();
        assert!(direct.starts_with("build_file_write is in your own tool list") && direct.contains("directly"), "an offered tool is called by name: {direct}");
        assert!(!found["note"].as_str().unwrap_or_default().contains("directly"), "none offered: call_tool");
        assert!(by_id["tools"].as_array().unwrap().iter().skip(1).all(|t| t.get("input_schema").is_none()));
        // A long summary is cut to one short line.
        let long = vec![entry("x_tool", &format!("{}\nsecond line", "word ".repeat(60)), "x")];
        let line = search(&long, &offered, &json!({"query": "word"}))["tools"][0]["summary"].as_str().unwrap().to_string();
        assert!(line.chars().count() <= LINE_CHARS + 1 && !line.contains("second"), "{line}");
        let none = search(&entries(), &offered, &json!({"query": "zzz"}));
        assert_eq!(none["total"], 0);
        assert!(none["note"].as_str().unwrap().contains("empty query"));
    }

    #[test]
    fn an_empty_search_lists_every_tool_a_page_at_a_time_without_schemas() {
        let page = search(&entries(), &BTreeSet::new(), &json!({"limit": 3}));
        assert_eq!(ids(&page), ["build_file_write", "game_pak_extract", "web_page_capture"]);
        assert_eq!(page["total"], 4);
        assert_eq!(page["next_offset"], 3);
        assert!(page["tools"][0].get("input_schema").is_none(), "a full listing stays short");
        let rest = search(&entries(), &BTreeSet::new(), &json!({"offset": 3, "limit": 3}));
        assert_eq!(ids(&rest), ["game_pak_list"]);
        assert!(rest.get("next_offset").is_none());
        // Nonsense paging is clamped, not refused.
        assert_eq!(ids(&search(&entries(), &BTreeSet::new(), &json!({"offset": 99, "limit": 0}))).len(), 0);
    }

    #[test]
    fn a_call_names_its_tool_and_input_in_any_shape_models_send() {
        assert_eq!(unwrap_call(&json!({"tool": "web_page_capture", "arguments": {"url": "x"}})).unwrap(), ("web_page_capture".into(), json!({"url": "x"})));
        assert_eq!(unwrap_call(&json!({"tool": " web_page_capture ", "arguments": "{\"url\": \"x\"}"})).unwrap().1, json!({"url": "x"}));
        assert_eq!(unwrap_call(&json!({"tool": "core_session_show"})).unwrap().1, json!({}));
        assert!(unwrap_call(&json!({})).is_err());
        assert!(unwrap_call(&json!({"tool": CALL_TOOL})).is_err(), "no calls through itself");
        assert!(unwrap_call(&json!({"tool": "x", "arguments": "{broken"})).is_err());
        assert!(unwrap_call(&json!({"tool": "x", "arguments": [1]})).is_err());
        // The tool's fields beside `tool`, and a Windows path left with single backslashes.
        assert_eq!(unwrap_call(&json!({"tool": "native_reasm_hybrid", "folder": "D:\\p"})).unwrap().1, json!({"folder": "D:\\p"}));
        assert_eq!(unwrap_call(&json!({"tool": "x", "arguments": "{\"folder\": \"D:\\Projects\\fdny\"}"})).unwrap().1, json!({"folder": "D:\\Projects\\fdny"}));
    }

    /// A builder wrote scripts for callers, references and "which function is this in" because a
    /// search didn't find those tools. Asked the way people ask, each comes first; filler and word
    /// forms ("calls" for "callers") don't keep a tool from matching.
    #[test]
    fn tools_are_found_the_way_people_ask_for_them() {
        let all = crate::tools::all();
        let entries: Vec<ToolEntry> = all
            .iter()
            .map(|s| ToolEntry { id: s.id.into(), summary: format!("{}. {}", s.title, s.summary), toolset: s.toolset.id().into(), schema: Value::Null })
            .collect();
        for (id, _) in ASKED_AS {
            assert!(all.iter().any(|s| s.id == *id), "{id} in ASKED_AS is a real tool");
        }
        for (query, first) in [
            ("who calls this", "native_function_callers_list"),
            ("references to an address", "native_xrefs_list"),
            ("who writes this global", "native_xrefs_list"),
            ("function containing an address", "native_function_find"),
            ("decompile a function", "native_function_pseudocode"),
            ("managed IL instructions disassemble method body bytes", "managed_members_list"),
            ("the IL listing of a .NET method", "managed_members_list"),
        ] {
            let found = search(&entries, &BTreeSet::new(), &json!({"query": query}));
            assert_eq!(ids(&found)[0], first, "{query}: {:?}", &ids(&found)[..3.min(ids(&found).len())]);
        }
        assert!(has_stem(&words("native function callers list"), "calls"));
        assert!(wanted_words("who calls this").iter().all(|w| w == "calls"));
    }

    #[test]
    fn a_huge_list_is_capped() {
        let many: Vec<String> = (0..MAX_SELECTED_TOOLS + 10).map(|i| format!("t{i}")).collect();
        let bytes = serde_json::to_vec(&ToolSelection::new(many)).unwrap();
        assert_eq!(ToolSelection::parse(&bytes).unwrap().tools.len(), MAX_SELECTED_TOOLS);
    }
}

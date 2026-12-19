//! Two tools for a builder that debugs for hours: several edits applied together (so it never
//! writes a script to patch its source, which broke files in the xv6 build three times), and a
//! record of the hypotheses it tested, kept through compaction (so it doesn't go back to an idea it
//! already ruled out, and can still reopen one that was ruled out wrongly).

use super::build_tools::{accuracy_gate, shown, workspace, writable, write_checked};
use crate::history;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Where the record of hypotheses is shown to the builder, and kept through compaction.
pub const HYPOTHESES_FILE: &str = "scratch/HYPOTHESES.md";
/// The tool that keeps the record; its answer is the whole record.
pub const HYPOTHESIS_TOOL: &str = "build_hypothesis_note";
/// The record's data, versioned.
const HYPOTHESES_DATA: &str = "scratch/hypotheses.json";
const HYPOTHESES_VERSION: u32 = 1;
/// The most edits one call takes, and hypotheses one record keeps.
const MAX_EDITS: usize = 200;
const MAX_HYPOTHESES: usize = 500;
/// The longest text kept for one hypothesis or one piece of evidence.
const MAX_TEXT: usize = 2_000;

pub fn specs() -> Vec<ToolSpec> {
    let spec = |id, title, summary, beginner, effects, input_schema, run| ToolSpec {
        id,
        title,
        summary,
        beginner,
        toolset: Toolset::Build,
        effects,
        requires: Requires::Nothing,
        input_schema,
        run,
    };
    vec![
        spec(
            "build_files_edit",
            "Edit several places",
            "Make several edits, in one or more files, in one call: each replaces exact text (or, with regex, a pattern; $1 in new_text is its first group). All of them apply or none does, and the result names each that didn't. dry_run says what each would change without writing. Use it instead of a script that rewrites files.",
            "Changes several places in the project's files at once.",
            Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS),
            schema_of::<EditsParams>,
            build_files_edit,
        ),
        spec(
            HYPOTHESIS_TOOL,
            "Note a hypothesis",
            "Keep a record of the ideas you test while debugging (scratch/HYPOTHESES.md, kept word for word through compaction): open one, rule it out or confirm it with the evidence (the probe and what it showed), or reopen one. Returns the whole record. The record is working notes, not facts: an idea ruled out by a probe that measured the wrong thing was ruled out wrongly, so reopen one when something contradicts it.",
            "Keeps track of what the builder has tried while debugging.",
            Effects::WRITES_FILESYSTEM,
            schema_of::<HypothesisParams>,
            build_hypothesis_note,
        ),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OneEdit {
    /// A file relative to the project, e.g. `app/src/main.rs`; the call's `path` when left out.
    #[serde(default)]
    pub path: Option<String>,
    /// The exact text to replace (with regex: a regular expression).
    pub old_text: String,
    /// What replaces it.
    pub new_text: String,
    /// Replace every match instead of exactly one.
    #[serde(default)]
    pub replace_all: bool,
    /// old_text is a regular expression.
    #[serde(default)]
    pub regex: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditsParams {
    /// The file every edit without its own `path` changes (the xv6 builder named the file once,
    /// not in each edit, and was refused twice).
    #[serde(default)]
    pub path: Option<String>,
    /// The edits, applied in order (a later edit sees an earlier one's result in the same file).
    pub edits: Vec<OneEdit>,
    /// Say what each edit would change, and write nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// A regex edit's new text with only its references to the pattern's own groups kept (`$1`,
/// `${1}`, `$name`, `${name}` for a group that exists); every other `$` is written as it is. The
/// regex crate reads any `$word` as a group, empty when there's none, so the System 6 builder's
/// edit of build.sh lost `$OBJDIR` and `$ROOT`; and it reads `$1abc` as a group named `1abc`,
/// which is written here as `${1}abc`, the group followed by the text.
fn groups_only(re: &regex::Regex, new: &str) -> String {
    let named = |n: &str| re.capture_names().flatten().any(|g| g == n);
    let numbered = |n: &str| n.parse::<usize>().is_ok_and(|i| i < re.captures_len());
    let mut out = String::with_capacity(new.len());
    let mut rest = new;
    while let Some(at) = rest.find('$') {
        out.push_str(rest.get(..at).unwrap_or_default());
        let after = rest.get(at + 1..).unwrap_or_default();
        if let Some(tail) = after.strip_prefix('$') {
            out.push_str("$$");
            rest = tail;
            continue;
        }
        if let Some(inner) = after.strip_prefix('{')
            && let Some(close) = inner.find('}')
        {
            let name = inner.get(..close).unwrap_or_default();
            out.push_str(if named(name) || numbered(name) { "$" } else { "$$" });
            out.push('{');
            rest = inner;
            continue;
        }
        let word_len = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len());
        let word = after.get(..word_len).unwrap_or_default();
        let digits = word.find(|c: char| !c.is_ascii_digit()).unwrap_or(word.len());
        if named(word) || numbered(word) {
            out.push('$');
        } else if digits > 0 && numbered(word.get(..digits).unwrap_or_default()) {
            out.push_str("${");
            out.push_str(word.get(..digits).unwrap_or_default());
            out.push('}');
            rest = after.get(digits..).unwrap_or_default();
            continue;
        } else {
            out.push_str("$$");
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// One edit applied to `text`: the new text and how many places changed, or why it can't apply.
fn apply(text: &str, e: &OneEdit) -> Result<(String, usize), String> {
    if e.old_text.is_empty() {
        return Err("old_text is empty".into());
    }
    if e.regex {
        // `^` and `$` at each line, as in an editor: the System 6 builder's `^ +"%a2@…` matched
        // nothing when they meant only the file's ends.
        let re = regex::RegexBuilder::new(&e.old_text).multi_line(true).size_limit(1 << 20).build().map_err(|err| format!("the pattern isn't valid: {err}"))?;
        let count = re.find_iter(text).count();
        return match (count, e.replace_all) {
            (0, _) => Err("the pattern matches nothing".into()),
            (1, _) | (_, true) => Ok((re.replace_all(text, groups_only(&re, &e.new_text).as_str()).into_owned(), count)),
            (n, false) => Err(format!("the pattern matches {n} places; set replace_all, or make it match one")),
        };
    }
    let (old, new) = as_meant(text, &e.old_text, &e.new_text);
    let old = at_end(text, old);
    let count = text.matches(old.as_ref()).count();
    match (count, e.replace_all) {
        // The change is there already: FDNY's builder added the same function to hybrid.json over and
        // over, each time told only that what it meant to replace wasn't there.
        // Not when new_text is much shorter than old_text: a block cut down to a line or two leaves
        // text that may well be elsewhere already (FDNY's builder, cutting a 10 KB copy of a struct
        // to a 20-character declaration, was told the cut was made).
        (0, _) if new.trim().len() >= 20 && new.trim().len() * 2 >= old.trim().len() && text.contains(new.trim()) => {
            Err("old_text isn't there, and new_text already is: this change is already made, so there's nothing to do (read the file to see it as it is)"
                .into())
        }
        (0, _) => Err(match closest(text, &e.old_text) {
            Some(near) => format!("old_text isn't there (copy the text from the file exactly); {near}"),
            None => "old_text isn't there (read the file again and copy it exactly)".into(),
        }),
        (1, _) | (_, true) => Ok((text.replace(old.as_ref(), &new), count)),
        (n, false) => Err(format!("old_text appears {n} times; include more around it, or set replace_all")),
    }
}

/// An edit's old and new text as the model meant them. A file read comes back inside JSON, where each
/// backslash in the file shows as two and each quote as `\"`, and a model that copies from it asks for
/// them so: the System 6 builder's edits of a comment naming `tools\Retro68\multiversal\…` failed three
/// times in a row on `\\`, and its edits of a line ending `(7680)", "` five times on `\"`. When
/// old_text isn't in the file as written but is with that escaping taken off, that's what was meant,
/// and new_text was copied the same way.
pub fn as_meant<'a>(text: &str, old: &'a str, new: &'a str) -> (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>) {
    use std::borrow::Cow;
    if !old.contains('\\') || text.contains(old) {
        return (Cow::Borrowed(old), Cow::Borrowed(new));
    }
    let single = |s: &str| s.replace("\\\\", "\\");
    let unquote = |s: &str| s.replace("\\\"", "\"");
    let both = |s: &str| unquote(&single(s));
    let ways: [&dyn Fn(&str) -> String; 3] = [&single, &unquote, &both];
    for way in ways {
        let meant = way(old);
        if meant != old && text.contains(&meant) {
            return (Cow::Owned(meant), Cow::Owned(way(new)));
        }
    }
    (Cow::Borrowed(old), Cow::Borrowed(new))
}

/// `old` without the line break it ends with, when the file ends without one: old_text copied
/// through a file's last line ends `}\n` whether or not the file does, and FDNY's builder's edit of
/// a C file with no line break at its end failed three times on that one character.
pub fn at_end<'a>(text: &str, old: std::borrow::Cow<'a, str>) -> std::borrow::Cow<'a, str> {
    let bare = old.trim_end_matches(['\r', '\n']);
    if bare.len() < old.len() && !bare.is_empty() && !text.contains(old.as_ref()) && text.ends_with(bare) {
        std::borrow::Cow::Owned(bare.to_string())
    } else {
        old
    }
}

/// What to say of the file's line most like `wanted`: its number, then the line itself, whole and
/// unescaped after a line break. Shown quoted, a line's quotes reached the System 6 builder as `\\\"`
/// inside the tool result's JSON, with its indentation trimmed, so what it copied never matched.
pub fn closest(text: &str, wanted: &str) -> Option<String> {
    if let Some(said) = parts_ways(text, wanted) {
        return Some(said);
    }
    nearest(text, wanted).map(|(n, line)| format!("the closest line is {n}, exactly as the file has it:\n{line}"))
}

/// For an old_text of several lines whose start is in the file: where it stops matching, with the
/// file's line there and old_text's. FDNY's builder sent a 4.5 KB struct copied from before its own
/// last edit, and "the closest line is 1046" (the struct's first line, which did match) didn't say
/// that the third line was the one it had removed.
fn parts_ways(text: &str, wanted: &str) -> Option<String> {
    let want: Vec<&str> = wanted.lines().map(str::trim_end).collect();
    if want.len() < 2 || want[0].trim().is_empty() {
        return None;
    }
    let file: Vec<&str> = text.lines().map(str::trim_end).collect();
    let (at, same) = (0..file.len())
        .filter(|&i| file[i] == want[0])
        .map(|i| (i, file[i..].iter().zip(&want).take_while(|(f, w)| f == w).count()))
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))?;
    let differs = at + same;
    let theirs = file.get(differs).map_or_else(|| "(the file ends there)".to_string(), |l| l.chars().take(200).collect());
    let ours: String = want.get(same)?.chars().take(200).collect();
    Some(format!(
        "old_text matches the file from line {} through line {differs}, then parts from it: line {}, exactly as the file has it, is\n{theirs}\nwhere old_text has\n{ours}",
        at + 1,
        differs + 1
    ))
}

/// The file's line most like the first line of `wanted` that has words in it, with its number: so
/// a builder whose text doesn't match (the xv6 builder misremembered a comment five times in a row)
/// can correct it without reading the file again. `None` when no line shares a word with it.
pub(super) fn nearest(text: &str, wanted: &str) -> Option<(usize, String)> {
    let first = wanted.lines().map(str::trim).find(|l| l.chars().any(char::is_alphanumeric))?;
    let words = |l: &str| -> std::collections::BTreeSet<String> {
        l.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| w.len() >= 2).map(str::to_lowercase).collect()
    };
    let want = words(first);
    if want.is_empty() {
        return None;
    }
    let (score, number, line) = text
        .lines()
        .enumerate()
        .take(200_000)
        .map(|(i, l)| (words(l).intersection(&want).count(), i + 1, l))
        .max_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)))?;
    (score > 0 && score * 2 >= want.len().min(4)).then(|| (number, line.trim_end().chars().take(200).collect()))
}

fn build_files_edit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EditsParams = parse_params(params)?;
    if p.edits.is_empty() || p.edits.len() > MAX_EDITS {
        return Err(ToolError::invalid(format!("Give 1 to {MAX_EDITS} edits.")));
    }
    let ws = workspace(ctx)?;
    // Every file read once, every edit tried in memory, before anything is written.
    let mut files: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut done = Vec::new();
    let mut problems = Vec::new();
    for (i, e) in p.edits.iter().enumerate() {
        let Some(given) = e.path.as_deref().or(p.path.as_deref()) else {
            return Err(ToolError::invalid(format!("Edit {} names no file.", i + 1)).with_remediation("Give path in the edit, or once for the whole call."));
        };
        let path = writable(ctx, &ws, given)?;
        accuracy_gate(ctx.session.accurate(), &ws, &path)?;
        if !files.contains_key(&path) {
            if path.is_dir() {
                return Err(ToolError::invalid(format!("{given} is a folder; each edit names one file in it."))
                    .with_remediation("Give the file's path, e.g. app/src/main.rs."));
            }
            let text = super::build_tools::read_text_for_edit(&path, given)?;
            files.insert(path.clone(), text);
        }
        let Some(text) = files.get_mut(&path) else { continue };
        if e.new_text.contains(super::build_tools::SPLIT_FOLD_MARK) {
            problems.push(json!({"edit": i + 1, "path": given, "problem": super::build_tools::SPLIT_FOLD_REFUSED}));
            continue;
        }
        match apply(text, e) {
            Ok((new, count)) => {
                *text = new;
                done.push(json!({"edit": i + 1, "path": given, "changed": count}));
            }
            Err(why) => problems.push(json!({"edit": i + 1, "path": given, "problem": why})),
        }
    }
    if !problems.is_empty() {
        return Err(ToolError::invalid(format!("{} of {} edits can't apply, so none was made.", problems.len(), p.edits.len()))
            .with_remediation("Fix those edits (read the files again for their exact text) and send them all again.")
            .with_details(json!({"problems": problems, "would_apply": done})));
    }
    if p.dry_run {
        return Ok(ToolOutput::Value(json!({"dry_run": true, "edits": done, "files": files.keys().map(|f| shown(&ws, f)).collect::<Vec<_>>()})));
    }
    // A change to many places is kept in the project's history first, so it can be undone.
    for (path, text) in &files {
        super::build_tools::assembly_refused(&ws, path, std::fs::read_to_string(path).ok().as_deref(), text)?;
    }
    let _ = history::snapshot(&ws, ctx.session.settings.build.history, &format!("Before {} edits in {} file(s)", p.edits.len(), files.len()));
    let mut kept = None;
    for (path, text) in &files {
        kept = kept.or(super::build_tools::keep_facts_version(&ws, path, text));
        write_checked(ctx, path, text)?;
    }
    let mut out = json!({"edited": files.keys().map(|f| shown(&ws, f)).collect::<Vec<_>>(), "edits": done});
    let syntax: serde_json::Map<String, Value> = files.keys().filter_map(|f| super::build_tools::syntax_said(&ws, f).map(|s| (shown(&ws, f), s))).collect();
    if !syntax.is_empty() {
        out["syntax"] = Value::Object(syntax);
    }
    if let Some(kept) = kept {
        out["kept_earlier"] = json!(kept);
    }
    Ok(ToolOutput::Value(out))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisAction {
    /// A new idea to test.
    Open,
    /// Tested, and it isn't the cause.
    RuleOut,
    /// Tested, and it is.
    Confirm,
    /// Ruled out or confirmed before, but something now says otherwise.
    Reopen,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HypothesisParams {
    /// What to do: open, rule_out, confirm or reopen.
    pub action: HypothesisAction,
    /// The idea, in one line: for a new one (rule_out or confirm without id records it and its
    /// result at once). `content` and `text` are read as this too: the System 6 builder wrote
    /// `content`, and the note was refused.
    #[serde(default, alias = "content", alias = "text")]
    pub hypothesis: Option<String>,
    /// Its number in the record (H3 is 3), to rule out, confirm or reopen an idea already there.
    #[serde(default)]
    pub id: Option<u32>,
    /// What showed it: the probe and its output, an evidence id. Needed to rule out, confirm or
    /// reopen.
    #[serde(default)]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Hypothesis {
    id: u32,
    text: String,
    status: HypothesisAction,
    /// Each change: what it became and the evidence, oldest first.
    history: Vec<(HypothesisAction, String)>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Record {
    version: u32,
    items: Vec<Hypothesis>,
}

/// The entry was just checked to be there; a missing one is a plain error rather than a panic.
fn unreachable_entry() -> Result<std::convert::Infallible, ToolError> {
    Err(ToolError::internal("the hypothesis record changed while it was read"))
}

fn word(a: HypothesisAction) -> &'static str {
    match a {
        HypothesisAction::Open => "open",
        HypothesisAction::RuleOut => "ruled out",
        HypothesisAction::Confirm => "confirmed",
        HypothesisAction::Reopen => "reopened",
    }
}

fn cut(s: &str) -> String {
    s.trim().chars().take(MAX_TEXT).collect()
}

/// The record as the builder reads it (and compaction keeps it).
fn render(r: &Record) -> String {
    let mut out = String::from(
        "# Hypotheses\n\nWorking notes, not facts: each entry is only as good as the probe behind it. Reopen one when something contradicts it.\n",
    );
    for h in &r.items {
        out.push_str(&format!("\n- H{} [{}] {}", h.id, word(h.status), h.text));
        for (status, evidence) in &h.history {
            if !evidence.is_empty() {
                out.push_str(&format!("\n  - {}: {}", word(*status), evidence));
            }
        }
    }
    out.push('\n');
    out
}

fn build_hypothesis_note(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: HypothesisParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let data = writable(ctx, &ws, HYPOTHESES_DATA)?;
    let shown_file = writable(ctx, &ws, HYPOTHESES_FILE)?;
    let mut record = match std::fs::read(&data) {
        Ok(bytes) => serde_json::from_slice::<Record>(&bytes).map_err(|e| {
            ToolError::invalid(format!("{HYPOTHESES_DATA} can't be read ({e}); it wasn't changed.")).with_remediation("Fix or remove the file, then try again.")
        })?,
        Err(_) => Record { version: HYPOTHESES_VERSION, items: Vec::new() },
    };
    let evidence = p.evidence.as_deref().map(cut).unwrap_or_default();
    if p.action != HypothesisAction::Open && evidence.is_empty() {
        return Err(ToolError::invalid("Say what showed it in evidence: the probe and what it printed, or an evidence id.")
            .with_remediation("An entry without its evidence can't be checked again later."));
    }
    // A new idea close to one already in the record (the xv6 builder ruled out "readi's offset
    // handling shifts the bytes", then confirmed the same cause as a new entry, leaving the first
    // marked ruled out).
    let mut close: Vec<(u32, String, HypothesisAction)> = Vec::new();
    // A new idea with a number of its own: the record numbers entries. The System 6 builder opened
    // "step 10's extra pixels are rows the window can't show" as H194, the record's H194 was
    // another idea, it was told to reopen that, and its finding was never written down.
    let fresh = p.action == HypothesisAction::Open && p.hypothesis.as_deref().is_some_and(|t| !t.trim().is_empty());
    let asked_for = p.id.filter(|_| fresh);
    let id = match p.id.filter(|_| !fresh) {
        Some(id) => {
            if !record.items.iter().any(|h| h.id == id) {
                // After a compaction the builder's own notes may number ideas the record never had
                // (the xv6 builder asked for H20 and H21): say what the record holds.
                let held: Vec<String> = record
                    .items
                    .iter()
                    .rev()
                    .take(12)
                    .map(|h| format!("H{} [{}] {}", h.id, word(h.status), h.text.chars().take(80).collect::<String>()))
                    .collect();
                let range = match (record.items.first(), record.items.last()) {
                    (Some(a), Some(b)) => format!("H{} to H{}", a.id, b.id),
                    _ => "no entries yet".into(),
                };
                return Err(ToolError::invalid(format!("There's no H{id} in the record (it holds {range})."))
                    .with_remediation(
                        "Use a number the record shows (its latest are in details), or give hypothesis without id to add the idea as a new entry.",
                    )
                    .with_details(json!({"latest": held})));
            }
            let Some(h) = record.items.iter_mut().find(|h| h.id == id) else { match unreachable_entry()? {} };
            if p.action == HypothesisAction::Open {
                return Err(ToolError::invalid(format!("H{id} is already there; reopen it instead.")));
            }
            h.status = p.action;
            h.history.push((p.action, evidence));
            id
        }
        None => {
            let text = p
                .hypothesis
                .as_deref()
                .map(cut)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| ToolError::invalid("Give the hypothesis (one line), or the id of one in the record."))?;
            if p.action == HypothesisAction::Reopen {
                return Err(ToolError::invalid("Reopen takes the id of an entry in the record."));
            }
            if record.items.len() >= MAX_HYPOTHESES {
                return Err(ToolError::invalid(format!("The record holds {MAX_HYPOTHESES} entries; settle or reopen one already there.")));
            }
            close = similar(&record.items, &text);
            let id = record.items.iter().map(|h| h.id).max().unwrap_or(0).saturating_add(1);
            record.items.push(Hypothesis { id, text, status: p.action, history: vec![(p.action, evidence)] });
            id
        }
    };
    record.version = HYPOTHESES_VERSION;
    let bytes = serde_json::to_vec_pretty(&record).map_err(|e| ToolError::internal(e.to_string()))?;
    if let Some(dir) = data.parent() {
        std::fs::create_dir_all(dir).map_err(|e| ToolError::io(dir.display(), e))?;
    }
    craft_anything_platform::fs::write_atomic(&data, &bytes)?;
    let text = render(&record);
    write_checked(ctx, &shown_file, &text)?;
    let undecided = record.items.iter().filter(|h| matches!(h.status, HypothesisAction::Open | HypothesisAction::Reopen)).count();
    let confirmed = record.items.iter().any(|h| h.status == HypothesisAction::Confirm);
    let mut note = String::from(
        "These are working notes, not facts: an entry ruled out by a probe that measured the wrong thing is wrong. Check the record before your next guess, and reopen an entry when something contradicts it.",
    );
    if undecided == 0 && !confirmed && record.items.len() >= 3 {
        note.push_str(
            " Every idea in the record is ruled out: before a new one, look again at the evidence for each, as one of them may have been ruled out wrongly.",
        );
    }
    for (other, other_text, status) in &close {
        note.push_str(&match (status, p.action) {
            (HypothesisAction::RuleOut, HypothesisAction::Confirm) => format!(
                " H{id} looks close to H{other}, which is marked ruled out (\"{other_text}\"). If they're the same cause, H{other} was ruled out wrongly: reopen it with what showed it, so the record doesn't say both."
            ),
            (HypothesisAction::RuleOut, _) => format!(
                " H{id} looks close to H{other}, which is marked ruled out (\"{other_text}\"). If it's the same idea, look at H{other}'s evidence first: reopen H{other} if that evidence doesn't really exclude it, rather than testing it again as a new idea."
            ),
            _ => format!(" H{id} looks close to H{other} (\"{other_text}\", {}). If they're the same idea, keep one entry.", word(*status)),
        });
    }
    if let Some(asked) = asked_for.filter(|asked| *asked != id) {
        note.push_str(&format!(" A new idea gets the record's next number: this one is H{id}, not H{asked} (the record numbers its entries)."));
    }
    let close: Vec<String> = close.iter().map(|(other, _, _)| format!("H{other}")).collect();
    Ok(ToolOutput::Value(json!({"noted": format!("H{id}"), "record": text, "note": note, "close_to": close})))
}

/// Words too common to say two ideas are about the same thing.
const COMMON: &[&str] = &[
    "the", "and", "for", "with", "from", "that", "this", "its", "it's", "are", "was", "not", "but", "into", "than", "then", "when", "which", "each", "instead",
    "because", "only", "all", "any", "one", "has", "have", "does", "doesn't", "isn't", "can't", "wrong", "right", "bug", "my", "mine",
];
/// The most entries named as close to a new one.
const MAX_CLOSE: usize = 2;

/// The words of an idea that name things: lower-case, 3 or more characters, not [`COMMON`].
fn words(text: &str) -> std::collections::BTreeSet<String> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\''))
        .map(|w| w.trim_matches('\'').to_lowercase())
        .map(|w| w.strip_suffix("'s").map(str::to_string).unwrap_or(w))
        .filter(|w| w.chars().count() >= 3 && !COMMON.contains(&w.as_str()))
        .collect()
}

/// Entries already in the record that a new idea is close to: at least three naming words in
/// common, and at least a fifth of the shorter one's. Closest first, at most [`MAX_CLOSE`].
fn similar(items: &[Hypothesis], text: &str) -> Vec<(u32, String, HypothesisAction)> {
    let new = words(text);
    let mut found: Vec<(usize, u32, String, HypothesisAction)> = items
        .iter()
        .filter_map(|h| {
            let old = words(&h.text);
            let shared = new.intersection(&old).count();
            let smaller = new.len().min(old.len()).max(1);
            (shared >= 3 && shared * 5 >= smaller).then(|| (shared, h.id, h.text.clone(), h.status))
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    found.into_iter().take(MAX_CLOSE).map(|(_, id, text, status)| (id, text, status)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbox::InboxDir;
    use crate::workspace::{TargetRef, Workspace};
    use crate::{CallOptions, Caller, Consent, Engine};
    use std::sync::Arc;

    fn building() -> (Workspace, Engine) {
        let mut s = crate::testing::session();
        let dir = s.config_dir();
        let ws = Workspace::create(&dir, "Kernel", "A kernel", TargetRef::None).unwrap();
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        (ws, Engine::new(s))
    }

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, ToolError> {
        e.call(id, p, CallOptions::new(Caller::Mcp).with_consent(Consent::Granted)).map(|o| o.to_json()["result"].clone())
    }

    /// The System 6 builder's regex edit of build.sh wrote `cc -o $OBJDIR/x.o $ROOT/x.c` and got
    /// `cc -o /x.o /x.c`: the regex crate read each `$word` as a group. Only the pattern's own groups
    /// are filled in; every other `$` stays as written.
    #[test]
    fn a_regex_edit_keeps_dollars_that_name_no_group() {
        let (ws, e) = building();
        let sh = ws.app_dir().join("build.sh");
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        std::fs::write(&sh, "\tcc -o old.o old.c\n").unwrap();
        let edit = |old: &str, new: &str| {
            call(&e, "build_files_edit", json!({"edits": [{"path": "app/build.sh", "old_text": old, "new_text": new, "regex": true}]})).unwrap();
            std::fs::read_to_string(&sh).unwrap()
        };
        assert_eq!(edit(r"\tcc -o (\w+)\.o (\w+)\.c", "\tcc -o $OBJDIR/$1.o ${ROOT}/$2.c $$HOME $"), "\tcc -o $OBJDIR/old.o ${ROOT}/old.c $HOME $\n");
        // A group by number or name, and `$1abc` (to the crate, a group named `1abc`) as group 1 then text.
        assert_eq!(edit(r"\$OBJDIR/(?P<stem>\w+)\.o", "${stem}_$1abc.o"), "\tcc -o old_oldabc.o ${ROOT}/old.c $HOME $\n");
        let re = regex::Regex::new("(a)(?P<b>b)").unwrap();
        assert_eq!(groups_only(&re, "$1 $2 $b ${b} $3 $c ${c} $10x $$ $"), "$1 $2 $b ${b} $$3 $$c $${c} $$10x $$ $$");
    }

    /// The System 6 builder failed six edits in a row of a Python line ending `(7680)", "`: the
    /// closest line came back quoted inside JSON, so it copied `\"` for each quote, and its regex
    /// fallback `^ +"…` matched nothing, `^` meaning only the file's start. The line is shown whole
    /// and as it is, a copy with `\"` is taken as meant, and `^` matches at each line.
    #[test]
    fn an_edit_copied_from_an_escaped_line_applies() {
        let (ws, e) = building();
        let py = ws.app_dir().join("gen.py");
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        let line = "                \"`moveb %d2,%a2@(7680)\", \"";
        std::fs::write(&py, format!("CASES = [\n{line}\n]\n")).unwrap();
        let err = call(&e, "build_file_edit", json!({"path": "app/gen.py", "old_text": "`moveb %d2,%a2@(7681)`", "new_text": "x"})).unwrap_err();
        assert!(err.message.ends_with(&format!(":\n{line}")), "{}", err.message);
        // Copied with the quotes escaped, as the builder did.
        call(&e, "build_file_edit", json!({"path": "app/gen.py", "old_text": "(7680)\\\", \\\"", "new_text": "(7680)`\", \\\""})).unwrap();
        assert_eq!(std::fs::read_to_string(&py).unwrap(), "CASES = [\n                \"`moveb %d2,%a2@(7680)`\", \"\n]\n");
        call(&e, "build_files_edit", json!({"edits": [{"path": "app/gen.py", "old_text": "^ +\"`moveb.*$", "new_text": "    \"moved\",", "regex": true}]}))
            .unwrap();
        assert_eq!(std::fs::read_to_string(&py).unwrap(), "CASES = [\n    \"moved\",\n]\n");
    }

    /// An edit through the last line of a file that ends without a line break applies.
    #[test]
    fn an_edit_through_the_last_line_applies_when_the_file_ends_without_a_line_break() {
        let (ws, e) = building();
        let a = ws.app_dir().join("a.c");
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        std::fs::write(&a, "int f(void)\n{\n    return 0;\n}").unwrap();
        call(&e, "build_file_edit", json!({"path": "app/a.c", "old_text": "    return 0;\n}\n", "new_text": "    return 1;\n}\n"})).unwrap();
        assert!(std::fs::read_to_string(&a).unwrap().contains("return 1;"));
    }

    /// An edit already made is said to be made, not that its old text is missing.
    #[test]
    fn an_edit_already_made_is_said_to_be() {
        let edit = |old: &str, new: &str| OneEdit { path: None, old_text: old.into(), new_text: new.into(), replace_all: false, regex: false };
        let text = "  \"functions\": [\n    {\"entry\": \"0x47a38d\"}\n  ]\n}";
        let made = apply(text, &edit("  \"functions\": []\n}", "  \"functions\": [\n    {\"entry\": \"0x47a38d\"}\n  ]\n}")).unwrap_err();
        assert!(made.contains("already made"), "{made}");
        let missing = apply(text, &edit("  \"symbols\": {}", "  \"symbols\": {\"a\": 1, \"b\": 2, \"c\": 3}")).unwrap_err();
        assert!(!missing.contains("already made"), "{missing}");
        let block: String = (0..40).map(|i| format!("    int field_{i};\n")).collect();
        let cut = apply(text, &edit(&format!("struct T {{\n{block}}};"), "    {\"entry\": \"0x47a38d\"}")).unwrap_err();
        assert!(!cut.contains("already made"), "a long block cut to a line already elsewhere: {cut}");
    }

    /// The xv6 builder patched its source with scripts that turned `(` into `*`, deleted probes
    /// with a "balanced-paren deletor", or were written and never run: several edits in one call
    /// apply together or not at all.
    #[test]
    fn several_edits_apply_together_or_not_at_all() {
        let (ws, e) = building();
        let a = ws.app_dir().join("a.rs");
        let b = ws.app_dir().join("b.rs");
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        std::fs::write(&a, "fn a() { probe!(\"A1\"); work(); probe!(\"A2\"); }\n").unwrap();
        std::fs::write(&b, "const MODE: u64 = 63 << 60;\n").unwrap();
        let edits = json!([
            {"path": "app/a.rs", "old_text": r#"probe!\("[A-Z0-9]+"\); "#, "new_text": "", "regex": true, "replace_all": true},
            {"path": "app/b.rs", "old_text": "63 << 60", "new_text": "8 << 60"},
        ]);
        let dry = call(&e, "build_files_edit", json!({"edits": edits, "dry_run": true})).unwrap();
        assert_eq!(dry["edits"][0]["changed"], 2);
        assert!(std::fs::read_to_string(&a).unwrap().contains("probe!"), "a dry run writes nothing");
        call(&e, "build_files_edit", json!({"edits": edits})).unwrap();
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "fn a() { work(); }\n");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "const MODE: u64 = 8 << 60;\n");
        // One edit that can't apply: nothing is written, and each problem is named.
        let err = e
            .call(
                "build_files_edit",
                json!({"edits": [
                    {"path": "app/b.rs", "old_text": "8 << 60", "new_text": "9 << 60"},
                    {"path": "app/a.rs", "old_text": "not there", "new_text": "x"},
                    {"path": "app/a.rs", "old_text": "(", "new_text": "*"},
                ]}),
                CallOptions::new(Caller::Mcp).with_consent(Consent::Granted),
            )
            .unwrap_err();
        assert!(err.message.contains("2 of 3 edits"), "{err:?}");
        let problems = &err.details.as_ref().unwrap()["problems"];
        assert_eq!((problems[0]["edit"].as_u64(), problems[1]["edit"].as_u64()), (Some(2), Some(3)), "{problems}");
        assert!(problems[1]["problem"].as_str().unwrap().contains("appears 2 times"));
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "const MODE: u64 = 8 << 60;\n", "the edit that could apply wasn't made either");
        assert!(
            call(&e, "build_files_edit", json!({"edits": [{"path": "app/a.rs", "old_text": "(", "new_text": "", "regex": true}]})).is_err(),
            "a bad pattern"
        );
        assert!(call(&e, "build_files_edit", json!({"edits": []})).is_err());
        // The file named once for the whole call, as the xv6 builder wrote it.
        call(&e, "build_files_edit", json!({"path": "app/b.rs", "edits": [{"old_text": "8 << 60", "new_text": "9 << 60"}]})).unwrap();
        assert_eq!(
            std::fs::read_to_string(&b).unwrap(),
            "const MODE: u64 = 9 << 60;
"
        );
        let err = call(&e, "build_files_edit", json!({"edits": [{"old_text": "9", "new_text": "8"}]})).unwrap_err();
        assert!(err.message.contains("names no file"), "{err:?}");
        // A misremembered line is answered with the file's closest one, and a folder is said to be one.
        let err = e
            .call(
                "build_files_edit",
                json!({"path": "app/b.rs", "edits": [{"old_text": "const MODE: usize = 9 << 60;", "new_text": "x"}]}),
                CallOptions::new(Caller::Mcp).with_consent(Consent::Granted),
            )
            .unwrap_err();
        let problem = err.details.as_ref().unwrap()["problems"][0]["problem"].as_str().unwrap().to_string();
        assert!(problem.ends_with("closest line is 1, exactly as the file has it:\nconst MODE: u64 = 9 << 60;"), "{problem}");
        // An old_text of several lines that starts as the file does is told where it parts from it.
        std::fs::write(&b, "struct T {\n    int a;\n    int c;\n};\n").unwrap();
        let err = call(
            &e,
            "build_files_edit",
            json!({"path": "app/b.rs", "edits": [{"old_text": "struct T {\n    int a;\n    int b;\n    int c;\n};", "new_text": "x"}]}),
        )
        .unwrap_err();
        let problem = err.details.as_ref().unwrap()["problems"][0]["problem"].as_str().unwrap().to_string();
        assert!(problem.contains("line 3") && problem.contains("int c;") && problem.contains("int b;"), "{problem}");
        let err = call(&e, "build_files_edit", json!({"path": "app", "edits": [{"old_text": "a", "new_text": "b"}]})).unwrap_err();
        assert!(err.message.contains("is a folder"), "{err:?}");
    }

    /// The xv6 builder ruled out H3 ("readi's offset handling shifts them"), then confirmed the same
    /// cause as H5, leaving H3 marked ruled out. A new idea close to an entry says so.
    #[test]
    fn a_new_idea_close_to_a_ruled_out_one_says_to_reopen_it() {
        let (_ws, e) = building();
        let h3 = "loadseg puts /init's bytes at the wrong physical address (or readi's offset handling shifts them), so the entry executes bytes shifted from the file";
        let h5 = "loadseg copies each segment page from file offset + 0x800 instead of from ph.off, so vaddr 0 receives vaddr 0x800's code";
        call(&e, "build_hypothesis_note", json!({"action": "rule_out", "hypothesis": h3, "evidence": "readi(off=0x1000) returned the file's bytes"})).unwrap();
        call(
            &e,
            "build_hypothesis_note",
            json!({"action": "rule_out", "hypothesis": "the trap vector stvec is never set", "evidence": "csrr stvec = 0x80001000"}),
        )
        .unwrap();
        let confirmed =
            call(&e, "build_hypothesis_note", json!({"action": "confirm", "hypothesis": h5, "evidence": "readi's kernel copy used dst, not dst + tot"}))
                .unwrap();
        let note = confirmed["note"].as_str().unwrap();
        assert_eq!(confirmed["close_to"], json!(["H1"]), "{confirmed}");
        assert!(note.contains("H3 looks close to H1, which is marked ruled out") && note.contains("ruled out wrongly: reopen it"), "{note}");
        // Opened (not confirmed), it says to look at the old evidence before testing it again.
        let opened = call(
            &e,
            "build_hypothesis_note",
            json!({"action": "open", "hypothesis": "readi mishandles the offset of each block, so loadseg's bytes land shifted in the file's page"}),
        )
        .unwrap();
        assert!(opened["note"].as_str().unwrap().contains("look at H1's evidence first"), "{opened}");
        // An unrelated idea names nothing.
        let other =
            call(&e, "build_hypothesis_note", json!({"action": "open", "hypothesis": "the UART transmit interrupt is never enabled in uartinit"})).unwrap();
        assert_eq!(other["close_to"], json!([]), "{other}");
    }

    /// The System 6 builder opened a new idea as H194, the record's H194 was another, and it was
    /// told to reopen that one; it moved on and the idea was never written down. A new idea with
    /// its own text is added with the record's next number, which the result says.
    #[test]
    fn a_new_idea_given_a_number_of_its_own_is_added_under_the_records_next() {
        let (_ws, e) = building();
        call(&e, "build_hypothesis_note", json!({"action": "open", "hypothesis": "our startup code can live inside Easy Access"})).unwrap();
        let taken =
            call(&e, "build_hypothesis_note", json!({"action": "open", "id": 1, "hypothesis": "step 10's extra pixels are rows drawn below the window"}))
                .unwrap();
        assert_eq!(taken["noted"], "H2", "{taken}");
        assert!(taken["note"].as_str().unwrap().contains("this one is H2, not H1"), "{taken}");
        let text = taken["record"].as_str().unwrap();
        assert!(text.contains("H1 [open] our startup code") && text.contains("H2 [open] step 10's extra pixels"), "{text}");
        // A number the record hasn't reached yet is the record's to give too.
        let ahead = call(&e, "build_hypothesis_note", json!({"action": "open", "id": 9, "hypothesis": "the scroll bar clips the third row"})).unwrap();
        assert_eq!(ahead["noted"], "H3", "{ahead}");
        // Its own number, when the record would give it that anyway: no note about numbers.
        let same = call(&e, "build_hypothesis_note", json!({"action": "open", "id": 4, "hypothesis": "the grid pitch is 64 points"})).unwrap();
        assert!(!same["note"].as_str().unwrap().contains("next number"), "{same}");
        // `open` with only a number still means an entry already there.
        assert!(call(&e, "build_hypothesis_note", json!({"action": "open", "id": 1})).is_err());
    }

    /// The xv6 builder went back to a cause it had ruled out 11 minutes before. The record keeps
    /// each idea with its evidence, and stays open to correction.
    #[test]
    fn hypotheses_keep_their_evidence_and_can_be_reopened() {
        let (ws, e) = building();
        let first = call(&e, "build_hypothesis_note", json!({"action": "rule_out", "hypothesis": "exec hands init a wrong stack pointer", "evidence": "probe in exec printed sp=0x3fe0, as kexec computes"})).unwrap();
        assert_eq!(first["noted"], "H1");
        // `content`, as the System 6 builder named it, is the hypothesis.
        call(&e, "build_hypothesis_note", json!({"action": "open", "content": "user page-table entries lack PTE_U"})).unwrap();
        let record = call(&e, "build_hypothesis_note", json!({"action": "rule_out", "id": 2, "evidence": "walk() dump: PTE flags 0x1f at 0x3000"})).unwrap();
        let text = record["record"].as_str().unwrap();
        assert!(text.contains("H1 [ruled out] exec hands init a wrong stack pointer") && text.contains("sp=0x3fe0"), "{text}");
        assert!(text.contains("Working notes, not facts"), "never shown as settled");
        assert_eq!(std::fs::read_to_string(ws.root.join(HYPOTHESES_FILE)).unwrap(), text);
        // Three ruled out and nothing left open: look again at the evidence.
        let all_out = call(
            &e,
            "build_hypothesis_note",
            json!({"action": "rule_out", "hypothesis": "the loader copies the wrong bytes", "evidence": "entry bytes 41 11 06 e4 as on disk"}),
        )
        .unwrap();
        assert!(all_out["note"].as_str().unwrap().contains("look again at the evidence"), "{all_out}");
        // A contradiction reopens one, and its history stays.
        let reopened = call(
            &e,
            "build_hypothesis_note",
            json!({"action": "reopen", "id": 1, "evidence": "the exec probe's script never wrote its file: sp was never printed"}),
        )
        .unwrap();
        let text = reopened["record"].as_str().unwrap();
        assert!(text.contains("H1 [reopened]") && text.contains("ruled out: probe in exec") && text.contains("reopened: the exec probe's script"), "{text}");
        assert!(!reopened["note"].as_str().unwrap().contains("look again at the evidence"), "one is open again");
        // What can't be recorded: no evidence, an unknown id, reopening a new idea.
        assert!(call(&e, "build_hypothesis_note", json!({"action": "rule_out", "hypothesis": "x"})).is_err());
        let missing = e
            .call("build_hypothesis_note", json!({"action": "confirm", "id": 9, "evidence": "y"}), CallOptions::new(Caller::Mcp).with_consent(Consent::Granted))
            .unwrap_err();
        assert!(missing.message.contains("it holds H1 to H"), "{missing:?}");
        assert!(missing.details.unwrap()["latest"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().starts_with("H1 [")));
        assert!(call(&e, "build_hypothesis_note", json!({"action": "reopen", "hypothesis": "z", "evidence": "w"})).is_err());
        // A record it can't read is left as it is.
        std::fs::write(ws.root.join(HYPOTHESES_DATA), "{not json").unwrap();
        assert!(call(&e, "build_hypothesis_note", json!({"action": "open", "hypothesis": "q"})).is_err());
        assert_eq!(std::fs::read_to_string(ws.root.join(HYPOTHESES_DATA)).unwrap(), "{not json");
    }
}

//! The matching build's roadmap: one function at a time. `native_match_next` gives the builder
//! the function to work on now (its disassembly, its score, the person's own source for it if
//! they gave some) and the cycle to follow, and writes `ROADMAP.md` in the split's folder with
//! every function of the program's own and where it stands. The hybrid build keeps each
//! function's latest score in `scores.json` and refreshes the roadmap after each run.
//!
//! FDNY's builder read the same twenty disassembly files over and over (four times for one)
//! without writing C between them: the cycle is read one function, write its C, build, compare,
//! adjust until it matches, and read anything else only to finish that function.

use super::hybrid::{load_manifest, load_record};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
pub use craft_anything_analysis::insn_match::SCORING;
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const NEXT_TOOL: &str = "native_match_next";
/// Each function's latest score, in the split's folder.
pub const SCORES: &str = "scores.json";
/// The roadmap, in the split's folder.
pub const ROADMAP: &str = "ROADMAP.md";
/// Hybrid runs a function's score may stay where it is before it waits for the others.
const TRIES: u32 = 5;
/// The most functions the roadmap lists one per line.
const LISTED: usize = 2000;
pub const NOTE_TOOL: &str = "native_match_note";
/// What's been learned about the compiler, shared by every split beside it (in app/match).
pub const NOTES: &str = "COMPILER_NOTES.md";
/// Every change to [`NOTES`], a line each, beside it: a note replaced can be had back, and notes
/// wiped out some other way than by [`NOTE_TOOL`] are made again from it.
pub const NOTES_HISTORY: &str = "compiler-notes-history.jsonl";
/// The least of a note's text that says which one is replaced.
const REPLACES_AT_LEAST: usize = 20;
/// The most notes kept (the oldest go first), the longest one, and the most shown at once.
const MAX_NOTES: usize = 80;
const MAX_NOTE: usize = 600;
const NOTES_SHOWN: usize = 6000;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: NEXT_TOOL,
            title: "Next function to match",
            summary: "In instruction matching, the function to work on now, from a split's folder (native_reasm_split): the one in progress if a function from C isn't matched yet, else the next of the program's own not yet in C, in chunks a function at a time can finish: those of up to 200 instructions biggest first, then the bigger ones smallest first (library code excluded; one whose score hasn't risen in 5 hybrid builds waits until the rest are done; one that runs on into the function after it stays in assembly). Gives its address, name, disassembly file, instruction count, score and first difference, the person's own source that defines a function of that name (outside match/), and the cycle to follow. Writes ROADMAP.md in the folder: every function of the program's own with its state, matched first. Reads the split's records only.",
            beginner: "Says which function to make match next, and lists them all with how far each has got.",
            toolset: Toolset::Native,
            effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<NextParams>,
            run: native_match_next,
        },
        ToolSpec {
            id: NOTE_TOOL,
            title: "Note something about the compiler",
            summary: "In instruction matching, add a note to COMPILER_NOTES.md beside the program's splits (the folder holding the split's folder): something learned about how the original's compiler turns C into instructions, for every function after it (which source shape gave which instructions, what fixed a kind of difference). One line each, at most 600 characters; say how it was found out (read in the compiler, foretold and tried, or only seen). One already there isn't added again, and the oldest go once there are 80. replaces takes out a note that turned out wrong and puts this one in its place. native_match_next shows them. Writes that file only.",
            beginner: "Writes down something learned about the compiler, so later functions can use it.",
            toolset: Toolset::Native,
            effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<NoteParams>,
            run: native_match_note,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoteParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// What was learned, in a line, with how it was found out: read in the compiler (where), foretold
    /// and tried on how many sources, or only seen.
    pub note: String,
    /// A note already there that this one corrects, its text as shown (or a beginning no other note
    /// has): it is taken out.
    #[serde(default)]
    pub replaces: Option<String>,
}

/// COMPILER_NOTES.md for the split at `folder`: beside it, shared by the program's splits.
pub fn notes_path(folder: &Path) -> PathBuf {
    folder.parent().unwrap_or(folder).join(NOTES)
}

/// Said wherever the notes are shown: builders write them, and a builder can be wrong.
pub const NOTES_CAUTION: &str = "Earlier builders found these, and any of them can be wrong or hold only for the sources it was found with. Use them as a place to start: when one doesn't fit what the compiler does here, believe the compiler.";

/// Add `note` (one line) to the compiler notes beside the split at `folder`, unless it's there;
/// keeps the newest [`MAX_NOTES`]. Whether it was added.
pub fn add_note(folder: &Path, note: &str) -> Result<bool, ToolError> {
    put_note(folder, note, None)
}

/// A change to the notes, in [`NOTES_HISTORY`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct NoteChange {
    added: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaced: Option<String>,
}

/// A file's text, empty when there is none; one that can't be read isn't taken for an empty one.
fn text_or_none(path: &Path) -> Result<String, ToolError> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(ToolError::io(path.display(), e)),
    }
}

/// The notes beside the split at `folder`, oldest first: the file's, or its history's when the
/// file is gone or has none left.
fn read_notes(folder: &Path) -> Result<Vec<String>, ToolError> {
    let path = notes_path(folder);
    let notes: Vec<String> = text_or_none(&path)?.lines().filter_map(|l| l.strip_prefix("- ")).map(str::to_string).collect();
    if !notes.is_empty() {
        return Ok(notes);
    }
    let mut again: Vec<String> = Vec::new();
    for c in text_or_none(&path.with_file_name(NOTES_HISTORY))?.lines().filter_map(|l| serde_json::from_str::<NoteChange>(l).ok()) {
        again.retain(|n| Some(n) != c.replaced.as_ref() && *n != c.added);
        again.push(c.added);
    }
    Ok(again)
}

/// [`add_note`], in place of the one note that starts with `replaces`.
fn put_note(folder: &Path, note: &str, replaces: Option<&str>) -> Result<bool, ToolError> {
    use std::io::Write as _;
    let line: String = note.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.is_empty() {
        return Err(ToolError::invalid("The note is empty"));
    }
    let line: String = line.chars().take(MAX_NOTE).collect();
    let mut notes = read_notes(folder)?;
    let mut replaced = None;
    if let Some(wrong) = replaces {
        let wrong = wrong.trim().trim_start_matches("- ").to_lowercase();
        let of: Vec<usize> = notes.iter().enumerate().filter(|(_, n)| n.to_lowercase().starts_with(&wrong)).map(|(i, _)| i).collect();
        let long_enough = wrong.chars().count() >= REPLACES_AT_LEAST || of.iter().any(|i| notes[*i].to_lowercase() == wrong);
        let one = match of[..] {
            [one] if long_enough => one,
            _ => {
                return Err(ToolError::invalid(format!(
                    "replaces takes out one note, and what it gives is the start of {}{}. Nothing was changed.",
                    of.len(),
                    if long_enough { "" } else { " (and too short to be sure)" }
                ))
                .with_remediation("Give the wrong note's whole text, as native_match_next shows it in compiler_notes."));
            }
        };
        replaced = Some(notes.remove(one));
    } else if notes.iter().any(|n| n.eq_ignore_ascii_case(&line)) {
        return Ok(false);
    }
    let path = notes_path(folder);
    let history = path.with_file_name(NOTES_HISTORY);
    let mut changes: Vec<NoteChange> = Vec::new();
    if !history.is_file() {
        // Notes from before there was a history start it.
        changes.extend(notes.iter().chain(&replaced).map(|n| NoteChange { added: n.clone(), replaced: None }));
    }
    changes.push(NoteChange { added: line.clone(), replaced });
    notes.retain(|n| !n.eq_ignore_ascii_case(&line));
    notes.push(line);
    let drop = notes.len().saturating_sub(MAX_NOTES);
    notes.drain(..drop);
    let mut out = format!(
        "# What's been learned about the original's compiler\n\nShared by every function's work in these splits (native_match_note adds to it and corrects it; native_match_next shows it). {NOTES_CAUTION}\n\n",
    );
    for n in &notes {
        out.push_str(&format!("- {n}\n"));
    }
    // The history first: what the file loses is then always there.
    let lines: String = changes.iter().filter_map(|c| serde_json::to_string(c).ok()).map(|l| l + "\n").collect();
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&history)
        .and_then(|mut f| f.write_all(lines.as_bytes()))
        .map_err(|e| ToolError::io(history.display(), e))?;
    craft_anything_platform::fs::write_atomic(&path, out.as_bytes())?;
    Ok(true)
}

/// Whether `path` is the notes or their history, which only [`NOTE_TOOL`] changes: a builder that
/// writes a file whole leaves out what it didn't think of.
pub fn is_notes(path: &Path) -> bool {
    let named = path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(NOTES) || n.eq_ignore_ascii_case(NOTES_HISTORY));
    named && path.parent().and_then(Path::file_name).is_some_and(|n| n.eq_ignore_ascii_case(crate::accuracy::MATCH_DIR))
}

/// The compiler notes beside the split at `folder`, newest last, at most [`NOTES_SHOWN`] bytes
/// (the newest kept). None when there are none.
pub fn notes_for(folder: &Path) -> Option<String> {
    let notes: Vec<String> = read_notes(folder).ok()?.into_iter().map(|n| format!("- {n}")).collect();
    let mut shown: Vec<&str> = Vec::new();
    let mut size = 0;
    for n in notes.iter().rev() {
        if size + n.len() + 1 > NOTES_SHOWN {
            break;
        }
        size += n.len() + 1;
        shown.push(n);
    }
    shown.reverse();
    (!shown.is_empty()).then(|| shown.join("\n"))
}

fn native_match_note(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NoteParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() || !folder.join(super::MANIFEST).is_file() {
        return Err(ToolError::invalid("folder must be the absolute path of a split's folder (with its reasm.json)"));
    }
    let added = put_note(&folder, &p.note, p.replaces.as_deref())?;
    Ok(ToolOutput::Value(json!({
        "summary": if added { format!("Added to {}.", notes_path(&folder).display()) } else { "That note is already there.".to_string() },
        "added": added,
        "notes": notes_path(&folder).display().to_string(),
    })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NextParams {
    /// Absolute path of a split's folder (native_reasm_split's, with its hybrid build).
    pub folder: String,
}

/// A function's latest score from the hybrid build, and how many builds it has gone without rising.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Score {
    pub matched: u64,
    pub out_of: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<Value>,
    /// Hybrid builds since its best score last rose.
    #[serde(default)]
    pub flat: u32,
    #[serde(default)]
    pub best: u64,
}

impl Score {
    pub(super) fn matches(&self) -> bool {
        self.out_of > 0 && self.matched == self.out_of
    }
}

/// Where one function stands.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum State {
    Matched,
    InProgress,
    Waiting,
    NotStarted,
    /// It runs on into the function after it, so it stays in assembly.
    RunsOn,
}

pub(super) struct Row {
    pub(super) entry: u64,
    pub(super) name: String,
    pub(super) file: String,
    pub(super) insns: u32,
    pub(super) state: State,
    pub(super) score: Option<Score>,
    pub(super) source: Option<String>,
    /// The name of the function it runs on into.
    pub(super) runs_into: Option<String>,
}

/// The functions that run on into the next, for a split made before the split itself said so.
const RUNS_ON: &str = "runs-on.json";

/// Each function of the split that runs on into the next, and the next one's entry: what the
/// split's record says, or, for a split made before it was looked for, its assembly's last
/// instructions read now and kept in [`RUNS_ON`]. There a call at a function's end is left alone,
/// as whether it comes back isn't recorded, and so are ARM splits, whose record doesn't say which
/// functions are Thumb.
pub(super) fn runs_into(folder: &Path, m: &super::Manifest) -> BTreeMap<u64, u64> {
    if m.runs_on_read {
        return m.functions.iter().filter_map(|f| Some((f.entry, f.runs_into?))).collect();
    }
    let kept = folder.join(RUNS_ON);
    if let Some(found) = std::fs::read(&kept).ok().and_then(|b| serde_json::from_slice::<BTreeMap<u64, u64>>(&b).ok()) {
        return found;
    }
    use craft_anything_disasm::Mode;
    let Some(mode) = Mode::ALL.iter().copied().find(|x| x.name() == m.processor && !matches!(x, Mode::A32 | Mode::T32)) else { return BTreeMap::new() };
    let Ok(original) = std::fs::read(folder.join(super::ORIGINAL)) else { return BTreeMap::new() };
    let entries: BTreeSet<u64> = m.functions.iter().map(|f| f.entry).collect();
    let mut found = BTreeMap::new();
    for f in m.functions.iter().filter(|f| entries.contains(&f.end)) {
        let Ok(asm) = std::fs::read_to_string(folder.join(&f.file)) else { continue };
        let places: Vec<u64> = asm
            .lines()
            .filter_map(|l| l.strip_prefix("/* ")?.split_once(" */"))
            .filter(|(_, insn)| !insn.trim_start().starts_with(".incbin"))
            .filter_map(|(a, _)| u64::from_str_radix(a, 16).ok())
            .collect();
        let read = |a: u64, n: usize| {
            let at = usize::try_from(f.file_offset.checked_add(a.checked_sub(f.entry)?)?).ok()?;
            original.get(at..at.checked_add(n)?)
        };
        // An address in the assembly is an instruction's or a run of bytes': one that decodes to
        // where the next starts is an instruction.
        let ends: Vec<u64> = places.iter().skip(1).copied().chain([f.end]).collect();
        let insns: Vec<(u64, u8)> = places
            .iter()
            .zip(ends)
            .filter_map(|(&a, end)| {
                let bytes = read(a, usize::try_from(end.checked_sub(a)?).ok()?.min(mode.max_insn_len()))?;
                craft_anything_disasm::decode(mode, bytes, a, false).filter(|i| i.end() == end).map(|i| (a, i.len))
            })
            .collect();
        if craft_anything_analysis::reasm::runs_on(mode, &insns, f.end, &read, &|_| None) {
            found.insert(f.entry, f.end);
        }
    }
    if let Ok(text) = serde_json::to_vec_pretty(&found) {
        let _ = craft_anything_platform::fs::write_atomic(&kept, &text);
    }
    found
}

/// A line for each function of the split at `folder` that runs on into the next, saying so.
pub fn run_on_lines(folder: &Path) -> Vec<String> {
    let rows = rows(folder).unwrap_or_default();
    rows.iter().filter(|r| r.state == State::RunsOn).map(|r| format!("{} at {:#x} {}", r.name, r.entry, state_words(r))).collect()
}

pub(super) fn read_scores(folder: &Path) -> BTreeMap<String, Score> {
    std::fs::read(folder.join(SCORES)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub(super) fn write_scores(folder: &Path, scores: &BTreeMap<String, Score>) {
    if let Ok(text) = serde_json::to_vec_pretty(scores) {
        let _ = craft_anything_platform::fs::write_atomic(&folder.join(SCORES), &text);
    }
}

/// A first difference kept in scores.json, with as many of those after it as a result shows.
pub(super) fn shown_difference(mut d: Value) -> Value {
    if let Some(later) = d.get_mut("later").and_then(Value::as_array_mut) {
        later.truncate(craft_anything_analysis::insn_match::LATER_SHOWN);
    }
    d
}

/// Keep the hybrid build's `scored` functions (its `functions` result) in scores.json: each one's
/// score, and how many builds its best hasn't risen in. A function no longer from C is dropped.
pub(crate) fn record_scores(folder: &Path, scored: &[Value]) {
    let old = read_scores(folder);
    let mut new = BTreeMap::new();
    for s in scored {
        let (Some(entry), Some(matched), Some(out_of)) = (s["entry"].as_str(), s["matched"].as_u64(), s["out_of"].as_u64()) else { continue };
        let before = old.get(entry);
        let best = before.map_or(0, |b| b.best);
        let (best, flat) = if matched > best || before.is_none() { (matched, 0) } else { (best, before.map_or(0, |b| b.flat).saturating_add(1)) };
        let first_difference = s.get("first_difference").filter(|d| !d.is_null()).cloned();
        new.insert(entry.to_string(), Score { matched, out_of, first_difference, flat, best });
    }
    write_scores(folder, &new);
}

/// The project folder above a split's folder (`<project>/rebuild/match/<module>`), and where the
/// person's own source may be: the rebuild folder outside Craft Anything's folders in it, and the
/// project's supporting/ folder. FDNY's Genesis3D source started in rebuild/ and moved to
/// supporting/genesis3d, as source to adapt from rather than the rebuild itself.
pub(super) fn persons_trees(folder: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let rebuild = folder.ancestors().find(|a| a.file_name().is_some_and(|n| n == "match")).and_then(Path::parent)?;
    let project = rebuild.parent()?;
    let trees = [rebuild.to_path_buf(), project.join("supporting")].into_iter().filter(|t| t.is_dir()).collect();
    Some((project.to_path_buf(), trees))
}

/// Where the person's source (outside Craft Anything's folders) defines each of `names`: the first
/// file and line with `name(` at the start of a definition, relative to `project`.
fn persons_definitions(project: &Path, trees: &[PathBuf], names: &BTreeSet<String>) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    if names.is_empty() {
        return found;
    }
    let Ok(word) = regex::Regex::new(r"([A-Za-z_]\w*)\s*\(") else { return found };
    let mut dirs: Vec<PathBuf> = trees.to_vec();
    let mut seen = 0usize;
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
            let ext = path.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
            // Only folders and source count: supporting/ may hold thousands of frames or logs.
            if is_dir || ["c", "cc", "cpp", "cxx"].contains(&ext.as_str()) {
                seen += 1;
                if seen > 20_000 {
                    return found;
                }
            }
            if is_dir {
                let crafts = dir.file_name().is_some_and(|n| n == "rebuild") && ["match", "accuracy"].contains(&name.as_str());
                if !name.starts_with('.') && !crafts {
                    dirs.push(path);
                }
                continue;
            }
            if !["c", "cc", "cpp", "cxx"].contains(&ext.as_str()) || e.metadata().map_or(true, |m| m.len() > 4 << 20) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else { continue };
            let text = String::from_utf8_lossy(&bytes);
            for (n, line) in text.lines().enumerate() {
                // A definition starts its line (return type first) and doesn't end in `;`.
                if line.starts_with([' ', '\t']) || line.trim_end().ends_with(';') {
                    continue;
                }
                for c in word.captures_iter(line) {
                    let w = &c[1];
                    if names.contains(w) && !found.contains_key(w) {
                        let rel = path.strip_prefix(project).unwrap_or(&path).display().to_string().replace('\\', "/");
                        found.insert(w.to_string(), format!("{rel}:{}", n + 1));
                    }
                }
            }
        }
    }
    found
}

/// The names the builder gave the split's functions in hybrid.json, by entry: each C function's
/// own name, and names given to addresses in its `symbols`. FDNY's roadmap listed THandle_GetInfo
/// as `sub_10008380`, so the person's THandle.cpp, which defines it, was never found or shown.
fn given_names(record: &super::hybrid::Record) -> BTreeMap<u64, String> {
    // One as an object has it (`?sub_10002040@@YAXH@Z`, `@f@8`) is a compiler's.
    let made_up =
        |n: &str| n.is_empty() || n.starts_with("sub_") || super::hybrid::shared_name(n) != n || n.contains(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    for (name, at) in &record.symbols {
        let name = name.trim_start_matches('_');
        if !made_up(name) && !name.ends_with(&format!("_{at:08x}")) {
            names.entry(*at).or_insert_with(|| name.to_string());
        }
    }
    for f in record.functions.iter().filter(|f| f.from == "c" && !made_up(&f.symbol)) {
        names.insert(f.entry, f.symbol.clone());
    }
    names
}

/// Every function of the program's own in the split at `folder`, with where it stands, matched
/// first, then the one in progress, the rest not started in [`chunk_order`], and those waiting last.
pub(super) fn rows(folder: &Path) -> Result<Vec<Row>, ToolError> {
    let m = load_manifest(folder)?;
    let library = super::library::library_entries(folder);
    let record = load_record(folder)?;
    // A function is from C when its C is there: an entry naming a file that doesn't exist has
    // nothing to finish (FDNY's builder added sub_47a38d from a file it never wrote).
    let written = |source: &str| {
        let p = Path::new(source);
        if p.is_absolute() { p.is_file() } else { folder.join(p).is_file() }
    };
    let from_c: BTreeSet<u64> =
        record.as_ref().map(|r| r.functions.iter().filter(|f| f.from == "c" && written(&f.source)).map(|f| f.entry).collect()).unwrap_or_default();
    let given = record.as_ref().map(given_names).unwrap_or_default();
    let scores = read_scores(folder);
    let on = runs_into(folder, &m);
    let own: Vec<_> = m.functions.iter().filter(|f| !library.contains(&f.entry)).collect();
    let name_of = |entry: u64, split: &str| given.get(&entry).cloned().unwrap_or_else(|| split.to_string());
    // Names the split didn't make up (`sub_…`) may be the person's own function names.
    let named: BTreeSet<String> = own.iter().map(|f| name_of(f.entry, &f.name)).filter(|n| !n.starts_with("sub_")).collect();
    let sources = persons_trees(folder).map(|(p, t)| persons_definitions(&p, &t, &named)).unwrap_or_default();
    let mut out: Vec<Row> = own
        .iter()
        .map(|f| {
            let score = scores.get(&format!("{:#x}", f.entry)).cloned();
            let state = match (&score, from_c.contains(&f.entry)) {
                (Some(s), true) if s.matches() => State::Matched,
                _ if on.contains_key(&f.entry) => State::RunsOn,
                (Some(s), true) if s.flat >= TRIES => State::Waiting,
                (_, true) => State::InProgress,
                _ => State::NotStarted,
            };
            let name = name_of(f.entry, &f.name);
            let source = sources.get(&name).cloned();
            let runs_into = on.get(&f.entry).map(|e| m.functions.iter().find(|x| x.entry == *e).map_or_else(|| format!("{e:#x}"), |x| name_of(*e, &x.name)));
            Row { entry: f.entry, name, file: f.file.clone(), insns: f.insns, state, score, source, runs_into }
        })
        .collect();
    out.sort_by(|a, b| a.state.cmp(&b.state).then(chunk_order(a.insns, b.insns)).then(a.entry.cmp(&b.entry)));
    Ok(out)
}

/// Most instructions in a function given while smaller ones are left: one function, start to
/// finish, is a chunk a small model can hold (FDNY's builder was given a 2,584-instruction
/// function first, the program's biggest).
const CHUNK: u32 = 200;

/// The order functions not started are given in: those of up to [`CHUNK`] instructions biggest
/// first (each a whole piece of the share), then the bigger ones smallest first.
fn chunk_order(a: u32, b: u32) -> std::cmp::Ordering {
    match (a <= CHUNK, b <= CHUNK) {
        (true, true) => b.cmp(&a),
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.cmp(&b),
    }
}

/// Said with a function that has been built from C and doesn't match: the next try starts from why
/// the compiler chose otherwise, not from another guess.
const LOOK_INSIDE: &str = "This function has been tried and doesn't match yet, so before another version of its C, find out why the compiler chose otherwise. native_compiler_explore looks anywhere in the compiler itself with Ghidra (find a word such as register, inline or spill in its messages; read a function as pseudo-C; follow what calls it and what it calls). native_compiler_compare takes two small sources alike but for one thing and reports where in the compiler they part and the values that decided it. native_compiler_watch gives the values it has at an instruction of its own. Foretell what the rule you find does with a source you haven't tried, compile that, and when it holds add it to the compiler notes with native_match_note and change this function's C by it. Stop there: once you can say what to change, the rest of how the compiler works can wait. compiler_notes has what earlier builders found: start there, but they can be wrong, so correct one that doesn't hold (native_match_note with replaces).";
/// The same after a build, where it is said each time.
const LOOK_INSIDE_BRIEFLY: &str = "It has been tried and doesn't match yet: before another version, find out why the compiler chose otherwise with native_compiler_compare (two small sources alike but for the one thing) and native_compiler_explore (the compiler's own code, with Ghidra).";

/// Whether the function has been tried and its compiler can be asked why it came out otherwise.
fn tried(folder: &Path, r: &Row) -> bool {
    r.state != State::Matched && r.score.is_some() && super::inside::can_look(folder)
}

/// What a hybrid build says of the function being worked on, when it still doesn't match.
pub(super) fn look_inside(folder: &Path) -> Option<String> {
    let rows = rows(folder).ok()?;
    let next = next_of(&rows).filter(|r| tried(folder, r))?;
    Some(format!("{} at {:#x}: {LOOK_INSIDE_BRIEFLY}", next.name, next.entry))
}

fn state_words(r: &Row) -> String {
    let score = r.score.as_ref().map(|s| format!(" {}/{}", s.matched, s.out_of)).unwrap_or_default();
    match r.state {
        State::Matched => "matched".into(),
        State::InProgress => format!("in C{score}"),
        State::Waiting => format!("waiting{score} (no better in {TRIES} builds)"),
        State::NotStarted => "not started".into(),
        State::RunsOn => format!(
            "stays in assembly: it runs on into {} (its last instruction isn't a return, a jump or a call that doesn't come back), so no source builds it alone",
            r.runs_into.as_deref().unwrap_or("the next function")
        ),
    }
}

/// ROADMAP.md for the split at `folder`, written there; the rows it was made from.
fn rows_written(folder: &Path) -> Result<Vec<Row>, ToolError> {
    let rows = rows(folder)?;
    let matched = rows.iter().filter(|r| r.state == State::Matched).count();
    let mut text = format!(
        "# Roadmap: one function at a time\n\nCraft Anything writes this file from the split's records ({}); it's refreshed after each hybrid build and each native_match_next. {matched} of {} functions of the program's own match.\n\nThe cycle, for the function native_match_next gives:\n\n{}\n\n| | Address | Function | Instructions | State | Person's source |\n|---|---|---|---|---|---|\n",
        folder.display(),
        rows.len(),
        CYCLE.iter().enumerate().map(|(i, s)| format!("{}. {s}", i + 1)).collect::<Vec<_>>().join("\n"),
    );
    for r in rows.iter().take(LISTED) {
        let mark = if r.state == State::Matched { "x" } else { " " };
        text.push_str(&format!("| [{mark}] | {:#x} | {} | {} | {} | {} |\n", r.entry, r.name, r.insns, state_words(r), r.source.as_deref().unwrap_or("")));
    }
    if rows.len() > LISTED {
        text.push_str(&format!("\n…and {} more.\n", rows.len() - LISTED));
    }
    craft_anything_platform::fs::write_atomic(&folder.join(ROADMAP), text.as_bytes())?;
    Ok(rows)
}

/// Write ROADMAP.md for the split at `folder` (after a hybrid build).
pub(crate) fn write_roadmap(folder: &Path) -> Result<(), ToolError> {
    rows_written(folder).map(|_| ())
}

/// What native_match_next's `calls` and `data` are for.
const CALLS_NOTE: &str = "calls: the original's direct calls in order (address, the name it goes by); data: the addresses it reads or writes directly; imported_functions: those of them that are pointers to another library's function, called by its own name (declared as its header has it). Pair them with the functions and globals the person's source calls and uses, in the same order, and give each name its address in native_reasm_hybrid's symbols: functions the binary doesn't name (sub_…) aren't in reasm.json under the source's names.";

/// The direct call targets in a function's disassembly (AT&T, as the split writes it), in order,
/// each once, with the name the roadmap gives it. FDNY's builder, adapting geEngine_EndFrame from
/// Genesis3D, searched reasm.json for SubLarge and Engine_Tick, names the binary never had, when
/// the addresses were in the function's own call instructions.
pub(super) fn calls_in_order(asm: &str, rows: &[Row]) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in asm.lines() {
        let Some((_, insn)) = line.trim_start().strip_prefix("/*").and_then(|r| r.split_once("*/")) else { continue };
        let mut parts = insn.split_whitespace();
        let (Some(op), Some(target)) = (parts.next(), parts.next()) else { continue };
        if !super::lookup::calls_directly(op) || target.starts_with('*') {
            continue;
        }
        let Some(addr) = label_address(target.trim_matches(['(', ')'])) else { continue };
        if seen.insert(addr) {
            let name = rows.iter().find(|r| r.entry == addr).map_or_else(|| target.to_string(), |r| r.name.clone());
            out.push(json!({"address": format!("{addr:#x}"), "name": name}));
        }
    }
    out
}

/// The data addresses a function's disassembly names directly (`A_…` and `DAT_…` labels), each once.
pub(super) fn data_used(asm: &str) -> Vec<String> {
    let Ok(re) = regex::Regex::new(r"\b(?:A|DAT)_([0-9a-fA-F]{6,16})\b") else { return Vec::new() };
    let mut seen = BTreeSet::new();
    re.captures_iter(asm).filter_map(|c| u64::from_str_radix(&c[1], 16).ok()).filter(|a| seen.insert(*a)).map(|a| format!("{a:#x}")).take(64).collect()
}

/// The imported functions among the data a function's disassembly names: `0x10015124: SetRect
/// (USER32.dll)`.
fn imported(folder: &Path, asm: &str) -> Vec<String> {
    let slots = super::hybrid::imports_of(folder);
    data_used(asm)
        .into_iter()
        .filter_map(|a| {
            let (name, library) = slots.get(&u64::from_str_radix(a.trim_start_matches("0x"), 16).ok()?)?;
            Some(format!("{a}: {name}{}", library.as_ref().map(|l| format!(" ({l})")).unwrap_or_default()))
        })
        .collect()
}

/// The address in a code label the split writes (`L_1002c240`, `sub_1002c240`).
fn label_address(label: &str) -> Option<u64> {
    let hex = label.strip_prefix("L_").or_else(|| label.strip_prefix("sub_"))?;
    u64::from_str_radix(hex, 16).ok()
}

/// The steps for one function, said by native_match_next and in the roadmap.
pub const CYCLE: &[&str] = &[
    "Read this function's disassembly once (its file below), and the person's source for it when it has one.",
    "Write its C: adapt the person's source, or start from the decompiled C (native_function_pseudocode with its address), with real names, types and structures.",
    "Add it with native_reasm_hybrid and read its score and first difference.",
    "Change the C where the difference is and build again, until it matches. Read anything else only to finish this function.",
    "From the second try on, ask the compiler rather than guess: native_compiler_compare and native_compiler_explore show why it chose the instructions it did.",
    "Then call native_match_next for the next one. One that won't improve after a few builds waits; native_match_next moves on by itself.",
];

/// The next function, and the rows after it, for the result.
fn next_of(rows: &[Row]) -> Option<&Row> {
    rows.iter()
        .find(|r| r.state == State::InProgress)
        .or_else(|| rows.iter().find(|r| r.state == State::NotStarted))
        .or_else(|| rows.iter().find(|r| r.state == State::Waiting))
}

/// The split's file in `src/` (as a path under the folder) whose `INCLUDE_ASM` line names the
/// disassembly file `asm`.
pub(super) fn split_file_of(folder: &Path, asm: &str) -> Option<String> {
    let line = format!("{}(\"{asm}\")", super::hybrid::SPLIT_ASM_MACRO);
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder.join("src")).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    files.sort();
    files
        .iter()
        .find(|p| std::fs::read_to_string(p).is_ok_and(|t| t.contains(&line)))
        .and_then(|p| p.file_name().map(|n| format!("src/{}", n.to_string_lossy())))
}

/// The file under src/ that has each function's line for its assembly, by the assembly's file.
pub(super) fn split_files(folder: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let open = format!("{}(\"", super::hybrid::SPLIT_ASM_MACRO);
    for p in std::fs::read_dir(folder.join("src")).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()) {
        let name = format!("src/{}", p.file_name().unwrap_or_default().to_string_lossy());
        for asm in std::fs::read_to_string(&p).unwrap_or_default().lines().filter_map(|l| l.trim().strip_prefix(&open)?.split('"').next().map(str::to_string)) {
            out.insert(asm, name.clone());
        }
    }
    out
}

fn native_match_next(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NextParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let rows = rows_written(&folder)?;
    let matched = rows.iter().filter(|r| r.state == State::Matched).count();
    let roadmap = folder.join(ROADMAP).display().to_string();
    let Some(next) = next_of(&rows) else {
        return Ok(ToolOutput::Value(json!({
            "summary": match rows.len() - matched {
                0 => format!("All {} functions of the program's own match.", rows.len()),
                on => format!("{matched} of {} functions of the program's own match; the other {on} run on into the next one, so they stay in assembly.", rows.len()),
            },
            "matched": matched,
            "total": rows.len(),
            "roadmap": roadmap,
        })));
    };
    // Where its C goes: the split's file in src/ whose INCLUDE_ASM line names it, named as the
    // program's author named the file (FDNY's builder made up unit_43d330.cpp for a function of
    // SArray.h).
    let file_of = (next.state != State::Matched).then(|| split_file_of(&folder, &next.file)).flatten();
    let why = match next.state {
        State::InProgress => "It's from C and doesn't match yet: finish it before starting another.",
        State::NotStarted => "The next function of the program's own not yet in C: the biggest of those small enough to finish in one go.",
        _ => "Every other function is matched or waiting; this one waited longest.",
    };
    let record = super::hybrid::load_record(&folder).ok().flatten();
    let slots = super::hybrid::imports_of(&folder);
    let headers = super::headers::headers_of(&folder, record.as_ref(), slots.values().filter_map(|(_, l)| l.as_deref()));
    Ok(ToolOutput::Value(json!({
        "summary": format!(
            "Next: {} at {:#x} ({} instructions, {}). {why}{}",
            next.name,
            next.entry,
            next.insns,
            state_words(next),
            file_of.as_ref().map(|f| format!(" Its INCLUDE_ASM line is in {f}: write its C there in place of that line (the file's other functions stay assembly until their turn), and give hybrid.json that file as its source.")).unwrap_or_default()
        ),
        "function": {
            "entry": format!("{:#x}", next.entry),
            "name": next.name,
            "disassembly": folder.join(&next.file).display().to_string(),
            "instructions": next.insns,
            "state": state_words(next),
            "matched": next.score.as_ref().map(|s| s.matched),
            "out_of": next.score.as_ref().map(|s| s.out_of),
            "first_difference": next.score.as_ref().and_then(|s| s.first_difference.clone()).map(shown_difference),
            "source_file": file_of,
            // What the matching decompiler wrote for it, when it ran.
            "first_pass": (next.state != State::Matched).then(|| super::first_pass::draft_of(&folder, next.entry)).flatten(),
            "calling_convention": super::hybrid::calling_convention_of(&folder.join(&next.file)),
            "calls": std::fs::read_to_string(folder.join(&next.file)).map(|t| calls_in_order(&t, &rows)).unwrap_or_default(),
            "data": std::fs::read_to_string(folder.join(&next.file)).map(|t| data_used(&t)).unwrap_or_default(),
            // The data that is a pointer to another library's function, by that function's name.
            "imported_functions": std::fs::read_to_string(folder.join(&next.file)).map(|t| imported(&folder, &t)).unwrap_or_default(),
            // The system's headers it can use, and its calls through an object's table by them.
            "system_headers": {"in_place": headers.in_place, "also_there": headers.more},
            "calls_through_objects": std::fs::read_to_string(folder.join(&next.file))
                .map(|t| headers.table_calls(&t).iter().map(|c| format!("*{:#x}(table) with {} arguments: {}", c.offset, c.arguments, c.methods.join(" or "))).collect::<Vec<_>>())
                .unwrap_or_default(),
            "calls_note": CALLS_NOTE,
            // Already-matching functions most like it, with their source and assembly: how this
            // program's author wrote code the compiler turned into instructions like these.
            "similar_matched": super::small_model::similar_matched(&folder, next.entry, &next.file, "")
                .into_iter()
                .take(super::small_model::REFERENCES)
                .collect::<Vec<_>>(),
            // What's been learned about this compiler so far, for every function (native_match_note).
            "compiler_notes": notes_for(&folder).map(|n| format!("{NOTES_CAUTION}\n{n}")),
            "persons_source": next.source,
        },
        "look_inside_the_compiler": tried(&folder, next).then_some(LOOK_INSIDE),
        "cycle": CYCLE,
        "matched": matched,
        "total": rows.len(),
        "roadmap": roadmap,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A score that rises resets the count; one that stays where it is counts up until the
    /// function waits.
    #[test]
    fn a_function_whose_score_stays_put_waits_and_one_that_rises_doesnt() {
        let d = tempfile::tempdir().unwrap();
        let run = |matched: u64| record_scores(d.path(), &[json!({"entry": "0x10", "matched": matched, "out_of": 40})]);
        run(10);
        for _ in 0..TRIES {
            run(10);
        }
        assert!(read_scores(d.path())["0x10"].flat >= TRIES);
        run(12);
        let s = &read_scores(d.path())["0x10"];
        assert_eq!((s.flat, s.best), (0, 12));
        // A function no longer from C leaves the record.
        record_scores(d.path(), &[]);
        assert!(read_scores(d.path()).is_empty());
    }

    /// From its second try a function comes with how to look in the compiler, when the compiler is
    /// one that can be looked in: not its first, and not once it matches.
    #[test]
    fn a_function_tried_before_is_sent_to_the_compiler() {
        let d = tempfile::tempdir().unwrap();
        let compiler = |runs_in: &str| {
            let r =
                json!({"version": 1, "compiler": {"family": "msvc", "program": "cl.exe", "runs_in": runs_in}, "flags": [], "flags_from": "", "functions": []});
            std::fs::write(d.path().join("hybrid.json"), r.to_string()).unwrap();
        };
        let row = |state: State, score: Option<Score>| Row {
            entry: 16,
            name: "f".into(),
            file: String::new(),
            insns: 9,
            state,
            score,
            source: None,
            runs_into: None,
        };
        record_scores(d.path(), &[json!({"entry": "0x10", "matched": 3, "out_of": 9})]);
        let score = || read_scores(d.path()).remove("0x10");
        compiler("host");
        assert!(tried(d.path(), &row(State::InProgress, score())));
        assert!(!tried(d.path(), &row(State::NotStarted, None)) && !tried(d.path(), &row(State::Matched, score())));
        compiler("wsl:Ubuntu");
        assert!(!tried(d.path(), &row(State::InProgress, score())), "it can't be looked in there");
    }

    /// A note is added once, beside the split for every split there, and the newest are kept.
    #[test]
    fn compiler_notes_are_shared_beside_the_splits_and_kept_once() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("A.dll"), d.path().join("B.exe"));
        assert!(add_note(&a, "Locals declared   later get lower registers.").unwrap());
        assert!(!add_note(&a, "locals declared later get lower registers.").unwrap(), "the same note again");
        // One found wrong gives way to its correction; one that isn't there corrects nothing.
        add_note(&a, "It expands calls under 80.").unwrap();
        assert!(put_note(&b, "It expands calls costing under 74.", Some("it expands calls under")).unwrap());
        assert!(put_note(&b, "Anything.", Some("Something else")).is_err());
        // Nor does one that could be several, or too little to be sure.
        add_note(&a, "Visual C++ 13.00 puts a loop's counter in esi.").unwrap();
        add_note(&a, "Visual C++ 13.00 puts a loop's limit in edi.").unwrap();
        for unsure in ["Visual C++ 13.00 puts a loop's", "Visual C++ 13.00 puts a loop's counter in esi, then", "A switch", ""] {
            assert!(put_note(&b, "Anything.", Some(unsure)).is_err(), "{unsure}");
        }
        let now = notes_for(&a).unwrap();
        assert_eq!(now.lines().count(), 4, "{now}");
        // Emptied or deleted by something else, they are made again, but for the one replaced.
        std::fs::write(notes_path(&a), "").unwrap();
        assert_eq!(notes_for(&a).as_deref(), Some(now.as_str()));
        std::fs::remove_file(notes_path(&a)).unwrap();
        assert!(add_note(&b, "Another.").unwrap());
        assert_eq!(notes_for(&a), Some(format!("{now}\n- Another.")));
        assert!(now.contains("under 74") && !now.contains("under 80") && !now.contains("Anything"), "{now}");
        assert!(add_note(&b, "A switch of 4 cases or fewer is compares.").unwrap());
        let shown = notes_for(&b).unwrap();
        assert!(shown.contains("Locals declared later") && shown.contains("switch"), "{shown}");
        for i in 0..MAX_NOTES {
            add_note(&a, &format!("note {i}")).unwrap();
        }
        let all = std::fs::read_to_string(notes_path(&a)).unwrap();
        assert!(!all.contains("Locals declared") && all.contains(&format!("note {}", MAX_NOTES - 1)), "the oldest go first");
        assert!(add_note(&a, "  ").is_err());
    }

    /// A function's file is the split's one whose INCLUDE_ASM line names its disassembly.
    #[test]
    fn a_functions_file_is_the_one_naming_its_assembly() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/Other.cpp"), "INCLUDE_ASM(\"asm/0_text/00401000_f.s\");\n").unwrap();
        std::fs::write(d.path().join("src/SArray.h"), "INCLUDE_ASM(\"asm/0_text/0043d330_sub_43d330.s\");\n").unwrap();
        assert_eq!(split_file_of(d.path(), "asm/0_text/0043d330_sub_43d330.s").as_deref(), Some("src/SArray.h"));
        assert_eq!(split_file_of(d.path(), "asm/0_text/00500000_g.s"), None);
    }

    /// A function that runs on into the next stays in assembly, said so, and is never the next one
    /// to work on: from the split's record, or from its assembly when the record is older than that.
    #[test]
    fn a_function_that_runs_on_is_never_given() {
        let d = tempfile::tempdir().unwrap();
        // f (xor eax,eax) runs on into g (xor eax,eax; ret).
        std::fs::write(d.path().join("original.bin"), [0x31, 0xC0, 0x31, 0xC0, 0xC3]).unwrap();
        std::fs::write(d.path().join("f.s"), "f:\n/* 1000 */\txor %eax,%eax\n").unwrap();
        std::fs::write(d.path().join("g.s"), "g:\n/* 1002 */\txor %eax,%eax\n/* 1004 */\tret\n").unwrap();
        let f = |name: &str, entry: u64, end: u64| json!({"name": name, "entry": entry, "file_offset": entry - 0x1000, "end": end, "file": format!("{name}.s"), "insns": end - entry, "as_bytes": 0, "data_bytes": 0});
        let write = |change: &dyn Fn(&mut Value)| {
            let mut m = json!({"version": 1, "program": "p", "original_sha256": "", "processor": "x86", "file_len": 5,
                "assembler": {"kind": "clang", "program": "clang", "runs_in": "host", "args": []}, "linker": "l", "objcopy": "o",
                "units": [], "moved_units": ["m"], "functions": [f("f", 0x1000, 0x1002), f("g", 0x1002, 0x1005)], "as_bytes": []});
            change(&mut m);
            std::fs::write(d.path().join("reasm.json"), m.to_string()).unwrap();
        };
        let given = || next_of(&rows(d.path()).unwrap()).map(|r| r.name.clone());
        write(&|_| {});
        assert_eq!(given().as_deref(), Some("g"));
        let lines = run_on_lines(d.path());
        assert!(lines.len() == 1 && lines[0].contains("0x1000") && lines[0].contains("runs on into g"), "{lines:?}");
        // The split's own word stands over a kept reading.
        write(&|m| m["runs_on_read"] = true.into());
        assert!(run_on_lines(d.path()).is_empty());
        write(&|m| {
            m["runs_on_read"] = true.into();
            m["functions"][1]["runs_into"] = 0x2000.into();
        });
        assert_eq!(given().as_deref(), Some("f"));
    }

    /// The function in progress comes before any not started, and an unfinished one before
    /// one that waits.
    #[test]
    fn the_next_function_is_the_one_in_progress_then_the_biggest_not_started() {
        // Not started: those small enough to finish in one go first, biggest first, then the
        // big ones smallest first.
        let mut sizes = vec![2584, 8, CHUNK, 300, 150, CHUNK + 1];
        sizes.sort_by(|a, b| chunk_order(*a, *b));
        assert_eq!(sizes, [CHUNK, 150, 8, CHUNK + 1, 300, 2584]);
        let row = |entry: u64, insns: u32, state: State| Row {
            entry,
            name: format!("f{entry}"),
            file: String::new(),
            insns,
            state,
            score: None,
            source: None,
            runs_into: None,
        };
        let mut rows = vec![row(1, 500, State::NotStarted), row(2, 20, State::InProgress), row(3, 900, State::Waiting), row(4, 50, State::Matched)];
        rows.sort_by(|a, b| a.state.cmp(&b.state).then(chunk_order(a.insns, b.insns)));
        assert_eq!(next_of(&rows).map(|r| r.entry), Some(2));
        rows.retain(|r| r.state != State::InProgress);
        assert_eq!(next_of(&rows).map(|r| r.entry), Some(1));
        rows.retain(|r| r.state != State::NotStarted);
        assert_eq!(next_of(&rows).map(|r| r.entry), Some(3));
    }

    /// A function the builder named in hybrid.json goes by that name, from its C or its symbols;
    /// the split's made-up names don't replace the split's own.
    #[test]
    fn functions_go_by_the_names_given_in_hybrid_json() {
        let f = |entry: u64, symbol: &str, from: &str| super::super::hybrid::Function {
            entry,
            name: format!("sub_{entry:x}"),
            source: String::new(),
            symbol: symbol.into(),
            from: from.into(),
            alone: false,
            end: None,
            copies: BTreeMap::new(),
        };
        let record = super::super::hybrid::Record {
            version: 1,
            compiler: super::super::hybrid::Compiler { family: "msvc".into(), program: String::new(), runs_in: String::new(), version: None },
            flags: Vec::new(),
            flags_from: String::new(),
            best_effort: None,
            extra_flags: Vec::new(),
            env: BTreeMap::new(),
            symbols: [
                ("D3DCache_TypeCreate".to_string(), 0x5b70u64),
                ("sub_5480".to_string(), 0x5480u64),
                // The matching decompiler's, as its objects have them.
                ("?sub_2040@@YAXH@Z".to_string(), 0x2040u64),
                ("DAT_00002050".to_string(), 0x2050u64),
            ]
            .into(),
            functions: vec![f(0x8380, "THandle_GetInfo", "c"), f(0x8990, "sub_8990", "c"), f(0x9000, "Kept", "assembly")],
        };
        let names = given_names(&record);
        assert_eq!(names.get(&0x8380).map(String::as_str), Some("THandle_GetInfo"));
        assert_eq!(names.get(&0x5b70).map(String::as_str), Some("D3DCache_TypeCreate"));
        assert!([0x8990, 0x5480, 0x2040, 0x2050].iter().all(|e| !names.contains_key(e)), "made-up names: {names:?}");
        assert!(!names.contains_key(&0x9000), "only C functions' own names");
    }

    /// Direct calls come in order, each once, under the roadmap's names; indirect calls don't, and
    /// data labels are listed once.
    #[test]
    fn a_functions_calls_and_data_are_listed_in_order() {
        let asm = "/* 1 */\tcall L_1002c240\n/* 2 */\tcall L_100234f0\n/* 3 */\tcalll *0x60(%eax)\n/* 4 */\tcall L_1002c240\n/* 5 */\tcalll *A_10051094\n/* 6 */\tmov A_10051094,%eax\n/* 7 */\tmov %eax,DAT_10060000\n";
        let rows = vec![Row {
            entry: 0x100234f0,
            name: "Engine_Tick".into(),
            file: String::new(),
            insns: 1,
            state: State::NotStarted,
            score: None,
            source: None,
            runs_into: None,
        }];
        let calls = calls_in_order(asm, &rows);
        assert_eq!(calls, vec![json!({"address": "0x1002c240", "name": "L_1002c240"}), json!({"address": "0x100234f0", "name": "Engine_Tick"})]);
        // Other processors' calls.
        let others = "/* 1 */\tjal L_100234f0\n/* 2 */\tbl L_1002c240\n/* 3 */\tjsr (L_10000000)\n/* 4 */\tb L_10000010\n";
        assert_eq!(calls_in_order(others, &rows).len(), 3);
        assert_eq!(data_used(asm), vec!["0x10051094".to_string(), "0x10060000".to_string()]);
    }

    /// A pointer the system fills in goes by its function's name, not as data to guess at.
    #[test]
    fn an_imported_function_is_named() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("original.bin"), craft_anything_testkit::pe64()).unwrap();
        let slots = super::super::hybrid::imports_of(d.path());
        let (at, (name, library)) = slots.first_key_value().unwrap();
        assert_eq!((name.as_str(), library.as_deref()), ("puts", Some("msvcrt.dll")));
        let asm = format!("/* 1 */\tcalll *A_{at:x}\n/* 2 */\tmov %eax,A_{:x}\n", at + 0x100);
        assert_eq!(imported(d.path(), &asm), vec![format!("{at:#x}: puts (msvcrt.dll)")]);
        // The function that calls it is one that calls another library, and one that doesn't isn't.
        std::fs::write(d.path().join("f.s"), &asm).unwrap();
        std::fs::write(d.path().join("g.s"), "/* 1 */\tcall L_1000\n").unwrap();
        let f = |name: &str, entry: u64| json!({"name": name, "entry": entry, "file_offset": 0, "end": entry + 1, "file": format!("{name}.s"), "insns": 1, "as_bytes": 0, "data_bytes": 0});
        let m = json!({"version": 1, "program": "p", "original_sha256": "", "processor": "x86", "file_len": 5,
            "assembler": {"kind": "clang", "program": "clang", "runs_in": "host", "args": []}, "linker": "l", "objcopy": "o",
            "units": [], "moved_units": ["m"], "functions": [f("f", 0x1000), f("g", 0x2000)], "as_bytes": []});
        std::fs::write(d.path().join("reasm.json"), m.to_string()).unwrap();
        assert_eq!(super::super::small_model::call_other_libraries(d.path(), &[0x1000, 0x2000]), BTreeSet::from([0x1000]));
    }

    /// The person's own definition of a named function is found; a call or a declaration isn't one.
    #[test]
    fn the_persons_definition_of_a_function_is_found() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("supporting/genesis3d/Engine");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(d.path().join("rebuild/match/D.dll")).unwrap();
        std::fs::write(
            src.join("drv.c"),
            "BOOL DriverHook(DRV_Driver **d);\nvoid f(void)\n{\n    DriverHook(0);\n}\nBOOL DriverHook(DRV_Driver **d)\n{\n    return 1;\n}\n",
        )
        .unwrap();
        let names: BTreeSet<String> = ["DriverHook".to_string()].into();
        let (project, trees) = persons_trees(&d.path().join("rebuild/match/D.dll")).unwrap_or_default();
        assert_eq!(persons_definitions(&project, &trees, &names).get("DriverHook").map(String::as_str), Some("supporting/genesis3d/Engine/drv.c:6"));
    }
}

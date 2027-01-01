//! From one file for each function, with names made from addresses, to a codebase to read.
//!
//! [`share`] gives the functions one of each declaration they had a copy of, [`rename`] gives names
//! for what things are, the same everywhere, and [`group`] puts functions that belong together in
//! one file, with what they share in a header beside it. None of them changes what the compiler
//! makes of a function; the build after each says whether that held, and [`Snapshot`] undoes one.
//!
//! Renaming goes by words, comments and text in quotes left as they are, in any language
//! [`lookup`] knows. Sharing and grouping take source apart, so they are for the languages that can
//! be (`taken_apart`).

use super::first_pass::{FOLDER as DRAFTS, is_draft};
use super::hybrid::RECORD;
use super::hybrid::{Function, Record, address_in_name, function_name_ok, load_manifest, load_record, symbol_ok};
use super::lookup::{self, Language};
use super::shared::{Shared, guard_of};
use super::small_model::{HEADER, Item, Kind, items};
use super::write;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const SHARE_TOOL: &str = "native_match_share";
pub const RENAME_TOOL: &str = "native_match_rename";
pub const GROUP_TOOL: &str = "native_match_group";
/// The header [`share`] writes.
const TYPES: &str = "include/types.h";
/// The drafts as they were before they shared anything.
pub(super) const OWN: &str = "first_pass_own";
/// What the shared types' own functions do, after everything they use is declared.
const INLINE: &str = "include/inline.h";
pub const INCLUDE_LINE: &str = "#include \"../include/matched.h\"";
const MAX_NAMES: usize = 20_000;

pub fn specs() -> Vec<ToolSpec> {
    let spec = |id, title, summary, beginner, input_schema, run| ToolSpec {
        id,
        title,
        summary,
        beginner,
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema,
        run,
    };
    vec![
        spec(
            SHARE_TOOL,
            "Share the drafts' declarations",
            "In instruction matching, give the first drafts (native_match_first_pass) one of each type, variable and prototype, in include/types.h, in place of a copy in each file. Types are put together from what each draft knows of them. A function named in `leave` keeps its own copies: name those that come out worse in the next build (native_reasm_hybrid) and call it again. Do this before native_match_rename and native_match_group.",
            "Puts what the functions have in common in one place.",
            schema_of::<ShareParams>,
            native_match_share,
        ),
        spec(
            RENAME_TOOL,
            "Rename across the whole program",
            "In instruction matching, rename functions, types, data, members and variables everywhere they are used, in every source file, header and the build's record: `names` {old: new} for names the whole program shares, `members` {type: {old: new}} for a type's members, `locals` {function address: {old: new}} for one function's parameters and variables. A thing has one name: a new name that is already another's is refused and listed, and the rest are done. Build after it (native_reasm_hybrid): no score may fall.",
            "Gives things real names, the same everywhere.",
            schema_of::<RenameParams>,
            native_match_rename,
        ),
        spec(
            GROUP_TOOL,
            "Group functions into files",
            "In instruction matching, move functions into source files by what they do: `files` {\"src/Fire.cpp\": [\"0x401000\", …]}. Each function goes from the file it is in (its own draft, or another of the split's) to the one named, in the program's order, and the types, data and prototypes a file's functions use most go into a header beside it (include/Fire.h). Build after it (native_reasm_hybrid): no score may fall.",
            "Puts functions that belong together in the same file.",
            schema_of::<GroupParams>,
            native_match_group,
        ),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShareParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// Functions (0x…) that keep their own copies.
    #[serde(default)]
    pub leave: Vec<String>,
    /// Entry addresses (0x…) of functions left out before, to have use what is shared already where
    /// they can. Nothing else is done then.
    #[serde(default)]
    pub join: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// Functions, types and data: old name to new.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    /// Members, by the type that has them (its name before this call).
    #[serde(default)]
    pub members: BTreeMap<String, BTreeMap<String, String>>,
    /// Parameters and variables, by the function's address (0x…).
    #[serde(default)]
    pub locals: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// Each file under src/ and its functions' addresses (0x…).
    pub files: BTreeMap<String, Vec<String>>,
    /// What each file is about, in a few words: a new file starts with it.
    #[serde(default)]
    pub about: BTreeMap<String, String>,
}

pub(super) fn folder_of(s: &str) -> Result<PathBuf, ToolError> {
    let p = PathBuf::from(s);
    if p.is_absolute() { Ok(p) } else { Err(ToolError::invalid("folder must be an absolute path (a split's folder)")) }
}

fn address(s: &str) -> Result<u64, ToolError> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).map_err(|_| ToolError::invalid(format!("{s:?} isn't an address (0x-hex).")))
}

fn record(folder: &Path) -> Result<Record, ToolError> {
    load_record(folder)?.ok_or_else(|| ToolError::invalid("There's no hybrid build yet (native_reasm_hybrid)."))
}

fn read(p: &Path) -> Result<String, ToolError> {
    std::fs::read_to_string(p).map_err(|e| ToolError::io(p.display(), e))
}

fn put(p: &Path, text: &str) -> Result<(), ToolError> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| ToolError::io(d.display(), e))?;
    }
    write(p, text.as_bytes())
}

pub(super) fn source_of(folder: &Path, f: &Function) -> PathBuf {
    let p = PathBuf::from(&f.source);
    if p.is_absolute() { p } else { folder.join(p) }
}

/// Where `symbol` (or a class's member of that name) is defined in `text`.
pub fn definition(text: &str, symbol: &str) -> Option<Item> {
    items(text).into_iter().find(|i| i.kind == Kind::Definition && is_of(&i.key, symbol))
}

/// Whether what's defined as `key` is the function whose symbol is `symbol`: a class's constructor
/// and destructor are known only by a compiler's name for them.
pub(super) fn is_of(key: &str, symbol: &str) -> bool {
    match symbol.starts_with('?').then(|| super::hybrid::msvc_qualified(symbol)).flatten() {
        Some(q) => key == q,
        None => key.rsplit("::").next() == Some(symbol),
    }
}

/// The same with the comment right above it.
pub fn commented(text: &str, symbol: &str) -> Option<std::ops::Range<usize>> {
    let own = definition(text, symbol)?;
    let mut from = own.start;
    while let Some(line) = text[..from].strip_suffix('\n').map(|t| t.rfind('\n').map_or(0, |i| i + 1)) {
        let said = text[line..from].trim();
        if said.starts_with("//") {
            from = line;
        } else if said.ends_with("*/") {
            match text[..from].rfind("/*") {
                Some(open) if text[..open].rsplit('\n').next().is_some_and(|b| b.trim().is_empty()) => from = text[..open].rfind('\n').map_or(0, |i| i + 1),
                _ => break,
            }
        } else {
            break;
        }
    }
    Some(from..own.end)
}

/// Whether a source file's name was made up from an address, or says only that it's the program's.
pub fn is_made_up_file(name: &str) -> bool {
    let stem = name.rsplit('/').next().and_then(|n| n.split('.').next()).unwrap_or_default();
    stem == "Program" || stem.strip_prefix("unit_").is_some_and(|h| h.len() >= 4 && h.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Give a source file another name, and its header too. False when there is no such file, or one of
/// that name already.
pub fn rename_file(folder: &Path, old: &str, new: &str) -> Result<bool, ToolError> {
    let ok = |n: &str| n.strip_prefix("src/").is_some_and(|n| !n.is_empty() && n.chars().all(|c| is_word(c) || ".-".contains(c)));
    let (from, to) = (folder.join(old), folder.join(new));
    let stem = |p: &Path| p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let header = |p: &Path| folder.join("include").join(format!("{}.h", stem(p)));
    if !ok(old) || !ok(new) || from.extension() != to.extension() || !from.is_file() || to.exists() || header(&to).exists() {
        return Ok(false);
    }
    let mut rec = record(folder)?;
    std::fs::rename(&from, &to).map_err(|e| ToolError::io(from.display(), e))?;
    for f in rec.functions.iter_mut() {
        if source_of(folder, f) == from {
            f.source = to.display().to_string();
        }
    }
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    if header(&from).is_file() {
        let (was, is) = (stem(&from), stem(&to));
        std::fs::rename(header(&from), header(&to)).map_err(|e| ToolError::io(header(&from).display(), e))?;
        let line = |n: &str| format!("#include \"{n}.h\"");
        for p in files_in(&folder.join("include")) {
            let text = read(&p)?;
            let guards = (guard_of(&format!("{was}.h")), guard_of(&format!("{is}.h")));
            let now = text.replace(&line(&was), &line(&is));
            let now = if p == header(&to) { now.replace(&guards.0, &guards.1) } else { now };
            if now != text {
                put(&p, &now)?;
            }
        }
    }
    Ok(true)
}

/// Everything a tidying step may change, as it was.
pub struct Snapshot(Vec<(PathBuf, Vec<u8>)>, Vec<PathBuf>);

impl Snapshot {
    pub fn take(folder: &Path) -> Result<Snapshot, ToolError> {
        let dirs = [DRAFTS, "src", "include"].map(|d| folder.join(d)).to_vec();
        let mut files = Vec::new();
        for d in &dirs {
            for p in files_in(d) {
                files.push((p.clone(), std::fs::read(&p).map_err(|e| ToolError::io(p.display(), e))?));
            }
        }
        for n in [RECORD, super::roadmap::SCORES] {
            let p = folder.join(n);
            if let Ok(b) = std::fs::read(&p) {
                files.push((p, b));
            }
        }
        Ok(Snapshot(files, dirs))
    }

    /// What a file held.
    pub fn text_of(&self, path: &Path) -> Option<String> {
        self.0.iter().find(|f| f.0 == path).map(|f| String::from_utf8_lossy(&f.1).into_owned())
    }

    pub fn put_back(&self) -> Result<(), ToolError> {
        let kept: BTreeSet<&PathBuf> = self.0.iter().map(|(p, _)| p).collect();
        for p in self.1.iter().flat_map(|d| files_in(d)).filter(|p| !kept.contains(p)) {
            std::fs::remove_file(&p).map_err(|e| ToolError::io(p.display(), e))?;
        }
        for (p, b) in &self.0 {
            if std::fs::read(p).is_ok_and(|now| now == *b) {
                continue;
            }
            write(p, b)?;
        }
        Ok(())
    }
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    out.sort();
    out
}

// ---- Sharing ----

/// One member of a type a draft declares.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Member {
    /// Data at an offset its name gives: its text and size.
    Data { at: u32, size: u32, text: String },
    /// A function's declaration.
    Method(String),
}

/// `text` split at the `;`s outside its brackets.
fn statements(text: &str) -> Vec<String> {
    let (mut depth, mut from, mut out) = (0i32, 0, Vec::new());
    for (i, c) in text.char_indices() {
        match c {
            '{' | '(' | '[' => depth += 1,
            '}' | ')' | ']' => {
                depth -= 1;
                // A function with a body ends with it.
                if c == '}' && depth == 0 && text[from..i].contains('(') {
                    out.push(text[from..=i].trim().to_string());
                    from = i + 1;
                }
            }
            ';' if depth == 0 => {
                out.push(text[from..i].trim().to_string());
                from = i + 1;
            }
            _ => {}
        }
    }
    out.retain(|s| !s.is_empty());
    out
}

/// The offset a decompiler's member name gives (`field_2c`, `unknown_10`).
fn offset_in(name: &str) -> Option<(bool, u32)> {
    let (named, hex) = name.strip_prefix("field_").map(|h| (true, h)).or_else(|| name.strip_prefix("unknown_").map(|h| (false, h)))?;
    Some((named, u32::from_str_radix(hex, 16).ok()?))
}

/// How big a member's type is; None when it isn't known here.
fn size_of(kind: &str, sizes: &BTreeMap<String, u32>) -> Option<u32> {
    if kind.contains('*') {
        return Some(4);
    }
    let words: Vec<&str> = kind.split_whitespace().filter(|w| !["unsigned", "signed", "const", "volatile", "struct"].contains(w)).collect();
    match words.as_slice() {
        ["char" | "bool"] => Some(1),
        ["short"] => Some(2),
        [] | ["int" | "long" | "float"] => Some(4),
        ["double" | "__int64"] => Some(8),
        [one] => sizes.get(*one).copied(),
        _ => None,
    }
}

/// A type as a draft has it: what comes before its `{`, and its members, when all of its data says
/// where it is.
fn members(text: &str, sizes: &BTreeMap<String, u32>) -> Option<(String, Vec<Member>)> {
    let open = text.find('{')?;
    let head = text[..open].trim().to_string();
    let body = text[open + 1..].trim_end().trim_end_matches(';').trim_end().strip_suffix('}')?;
    let mut out = Vec::new();
    for s in statements(body) {
        if s.contains('(') {
            out.push(Member::Method(s));
            continue;
        }
        let (decl, count) = match s.split_once('[') {
            Some((d, n)) => (d.trim(), n.trim_end_matches(']').trim().parse::<u32>().ok()?),
            None => (s.as_str(), 1),
        };
        let name = decl.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
        let (named, at) = offset_in(name)?;
        let size = size_of(decl[..decl.len() - name.len()].trim(), sizes)?.checked_mul(count)?;
        // What isn't known is written again between what is.
        if named || size == 0 {
            out.push(Member::Data { at, size, text: s.clone() });
        } else {
            out.push(Member::Data { at, size, text: String::new() });
        }
    }
    Some((head, out))
}

/// A parameter without its name: `Class* a1` is `Class*`, `unsigned int` as it is.
fn unnamed_parameter(p: &str) -> &str {
    const TYPES: [&str; 11] = ["int", "char", "short", "long", "float", "double", "bool", "void", "unsigned", "signed", "__int64"];
    let p = p.trim();
    let from = p.rfind(|c: char| !is_word(c)).map_or(0, |i| i + 1);
    if from == 0 || from == p.len() || TYPES.contains(&&p[from..]) || p.contains('(') { p } else { p[..from].trim_end() }
}

/// A member function's declaration taken apart: what it gives back, and its name with the types of
/// what it takes.
fn signature(method: &str) -> (String, String) {
    let plain = |s: &str| {
        let mut out = s.split_whitespace().collect::<Vec<_>>().join(" ");
        for c in ["*", "(", ")", ","] {
            out = out.replace(&format!(" {c}"), c).replace(&format!("{c} "), c);
        }
        out
    };
    // What a compiler is told about it is no part of what it gives back.
    let mut method = method.trim_start();
    while let Some(rest) = method.strip_prefix("__declspec(").and_then(|r| r.split_once(')')) {
        method = rest.1.trim_start();
    }
    let open = method.find('(').unwrap_or(method.len());
    let from = method[..open].trim_end().rfind(|c: char| !(is_word(c) || c == '~')).map_or(0, |i| i + 1);
    let takes = match (method.find('('), method.rfind(')')) {
        (Some(a), Some(b)) if a < b => {
            let types: Vec<&str> = method[a + 1..b].split(',').map(unnamed_parameter).collect();
            format!("{}({}){}", &method[from..a], types.join(","), method[b + 1..].split('{').next().unwrap_or_default())
        }
        _ => method[from..].to_string(),
    };
    (plain(&method[..from]), plain(&takes))
}

/// One type from every draft's: all the data any of them has at its place, and every function. Each
/// comes with how many drafts have it so. Where they disagree on what a function gives back,
/// `defined` has it by name as its own draft defines it; else most have it right.
fn together(all: &[(String, Vec<Member>)], counts: &[usize], defined: &BTreeMap<String, String>) -> Option<(String, u32)> {
    let head = &all.first()?.0;
    if all.iter().any(|(h, _)| h != head) {
        return None;
    }
    let (mut data, mut end): (BTreeMap<u32, (u32, String)>, u32) = (BTreeMap::new(), 0);
    let mut order: Vec<String> = Vec::new();
    let mut ways: BTreeMap<String, BTreeMap<String, (usize, String)>> = BTreeMap::new();
    for (m, n) in all.iter().zip(counts).flat_map(|((_, m), n)| m.iter().map(move |m| (m, *n))) {
        match m {
            Member::Method(s) => {
                let (gives, takes) = signature(s);
                if !ways.contains_key(&takes) {
                    order.push(takes.clone());
                }
                ways.entry(takes).or_default().entry(gives).or_insert((0, s.clone())).0 += n;
            }
            Member::Data { at, size, text } => {
                end = end.max(at.checked_add(*size)?);
                if text.is_empty() {
                    continue;
                }
                match data.get(at) {
                    Some((_, was)) if was == text => {}
                    Some(_) => return None,
                    None => {
                        data.insert(*at, (*size, text.clone()));
                    }
                }
            }
        }
    }
    let mut out = format!("{head} {{\n");
    let mut at = 0;
    for (from, (size, text)) in data {
        if from < at {
            return None;
        }
        if from > at {
            out.push_str(&format!("    char unknown_{at:x}[{}];\n", from - at));
        }
        out.push_str(&format!("    {text};\n"));
        at = from + size;
    }
    if end > at {
        out.push_str(&format!("    char unknown_{at:x}[{}];\n", end - at));
    }
    let one = |takes: &String| -> Option<String> {
        let ways = ways.get(takes)?;
        let name = takes.split('(').next().unwrap_or_default().trim();
        // Its own definition is right, whatever the others take it for.
        match defined.get(takes).filter(|g| !g.is_empty() && !ways.contains_key(*g) && !ways.values().any(|w| w.1.contains(['{', '<']))) {
            Some(g) => Some(format!("{g} {takes}")),
            _ => defined.get(name).and_then(|g| ways.get(g)).or_else(|| ways.values().max_by_key(|w| w.0)).map(|w| w.1.clone()),
        }
    };
    for m in order.iter().filter_map(one) {
        out.push_str(&format!("    {m}{}\n", if m.ends_with('}') { "" } else { ";" }));
    }
    out.push_str("};");
    Some((out, end))
}

/// A function's declarations as the drafts have them, with one for each way it is called: what it
/// gives back is as `defined` says, or as most have it. None for anything else, or when a C name
/// would be declared two ways.
fn declared_once(texts: &BTreeMap<String, usize>, defined: Option<&BTreeMap<String, String>>) -> Option<String> {
    if texts.keys().any(|t| t.starts_with("typedef")) {
        return None;
    }
    if texts.keys().all(|t| t.starts_with("extern ") && !t.contains('(') && !t.contains('{')) {
        // A piece of data is one thing: what most take it for. The others keep what they had.
        let (most, n) = texts.iter().max_by_key(|t| t.1)?;
        return (n * 2 > texts.values().sum::<usize>()).then(|| most.clone());
    }
    if texts.keys().any(|t| !t.contains('(')) {
        return None;
    }
    let mut ways: BTreeMap<String, Vec<(String, usize, &String)>> = BTreeMap::new();
    for (t, n) in texts {
        let (gives, takes) = signature(t.trim_end_matches(';'));
        ways.entry(takes).or_default().push((gives, *n, t));
    }
    if ways.len() > 1 && texts.keys().any(|t| t.contains("extern \"C\"")) {
        // A C name is one function's: as most have it.
        let (most, n) = texts.iter().max_by_key(|t| t.1)?;
        return (n * 2 > texts.values().sum::<usize>()).then(|| most.clone());
    }
    let pick = |(takes, all): (&String, &Vec<(String, usize, &String)>)| {
        let own = defined.and_then(|d| d.get(takes.split('(').next()?.trim()));
        if let Some(g) = defined
            .and_then(|d| d.get(takes))
            .filter(|g| !g.is_empty() && !all.iter().any(|w| w.0.trim_start_matches("extern \"C\" ") == *g || w.0.contains('"')))
        {
            return Some(format!("{g} {takes};"));
        }
        let own = own.and_then(|g| all.iter().find(|(gives, _, _)| gives.trim_start_matches("extern \"C\" ") == g));
        own.or_else(|| all.iter().max_by_key(|w| w.1)).map(|w| w.2.clone())
    };
    ways.iter().map(pick).collect::<Option<Vec<_>>>().map(|v| v.join("\n"))
}

/// The types `text` has whole ones of, among `names`.
fn wholes<'a>(text: &str, names: &'a BTreeSet<String>) -> Vec<&'a String> {
    let body = text.split_once('{').map_or("", |b| b.1);
    let plain = |s: &str| !s.contains('(') && !s.contains('*') && !s.contains('&');
    let base = text.split('{').next().and_then(|h| h.split_once(':')).map(|b| b.1).unwrap_or_default();
    let used: Vec<String> =
        statements(body.trim_end().trim_end_matches(';').trim_end_matches('}')).into_iter().filter(|s| plain(s)).chain([base.to_string()]).collect();
    names.iter().filter(|n| used.iter().any(|s| s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| w == n.as_str()))).collect()
}

/// What [`share`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SharedOnes {
    pub functions: usize,
    pub declarations: usize,
    /// Names the drafts don't agree on, which each keeps its own of.
    pub own: Vec<String>,
    /// The drafts that keep all their own.
    pub left: BTreeSet<u64>,
}

fn type_name(key: &str) -> Option<&str> {
    ["struct ", "class ", "union "].iter().find_map(|w| key.strip_prefix(w))
}

/// A helper's text with the variables of its own code numbered in the order they come, so two
/// drafts' that say the same are the same.
fn renumbered(text: &str, cpp: &Language) -> String {
    let own = |w: &str| w.len() >= 2 && w.starts_with(|c: char| "acdfiosu".contains(c)) && w[1..].chars().all(|c| c.is_ascii_digit());
    let mut names: BTreeMap<&str, String> = BTreeMap::new();
    let words: Vec<(usize, &str)> = words_in(text, cpp).into_iter().filter(|(_, w)| own(w)).collect();
    for (_, w) in &words {
        let n = names.len() + 1;
        names.entry(w).or_insert_with(|| format!("{}{n}", &w[..1]));
    }
    let at = words.iter().map(|(i, w)| (*i, (w.len(), names[w].as_str()))).collect();
    replaced(text, &at)
}

/// A type whose name says no address (`T0`) is each draft's own, and two drafts' are different things
/// under one name, or one thing under two. Each gets a name by what it says, with the address of the
/// first draft that says it: in the record too, where a compiler's name for a function has its
/// parameters' types.
fn own_to_each(texts: &mut [(u64, &PathBuf, String)], leave: &BTreeSet<u64>, rec: &mut Record) {
    let plain = |n: &str| {
        n.len() <= 5
            && n.starts_with(|c: char| c.is_ascii_uppercase())
            && n[1..].chars().all(|c| c.is_ascii_digit())
            && n.len() > 1
            && !n.starts_with(['S', 'K'])
    };
    let Some(cpp) = lookup::language("C++") else { return };
    let mut called: BTreeMap<String, String> = BTreeMap::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    // Those left out count too: what the others' are called doesn't hang on who takes part.
    for (entry, _, text) in texts.iter_mut() {
        let mut new: BTreeMap<String, String> = BTreeMap::new();
        let renamed = |t: &str, new: &BTreeMap<String, String>| {
            let at = words_in(t, cpp).into_iter().filter_map(|(i, w)| Some((i, (w.len(), new.get(w)?.as_str())))).collect();
            replaced(t, &at)
        };
        let mut parts: Vec<(usize, usize, String)> = Vec::new();
        for i in items(text).iter().filter(|i| i.kind == Kind::Declaration) {
            let Some(n) = type_name(&i.key).filter(|n| plain(n)) else { continue };
            let said = renumbered(&renamed(&text[i.start..i.end], &new), cpp);
            // Its own name says nothing of what it is.
            let own = words_in(&said, cpp).into_iter().filter(|(_, w)| *w == n).map(|(at, w)| (at, (w.len(), "@"))).collect();
            let key = replaced(&said, &own);
            let name = called.entry(format!("{}{key}", &n[..1])).or_insert_with(|| {
                let first = format!("{}_{entry:08x}", &n[..1]);
                (0..).map(|k| if k == 0 { first.clone() } else { format!("{first}_{k}") }).find(|x| !taken.contains(x)).unwrap_or(first)
            });
            taken.insert(name.clone());
            new.insert(n.to_string(), name.clone());
            parts.push((i.start, i.end, said));
        }
        if new.is_empty() || leave.contains(entry) {
            continue;
        }
        for (from, to, said) in parts.into_iter().rev() {
            text.replace_range(from..to, &said);
        }
        let at: BTreeMap<usize, (usize, &str)> = words_in(text, cpp).into_iter().filter_map(|(i, w)| Some((i, (w.len(), new.get(w)?.as_str())))).collect();
        let now = replaced(text, &at);
        *text = now;
        let more: Vec<(String, u64)> = rec.symbols.iter().filter(|(n, _)| n.starts_with('?')).map(|(n, a)| (in_record(n, &new), *a)).collect();
        for (n, a) in more {
            rec.symbols.entry(n).or_insert(a);
        }
    }
}

/// The drafts at `folder` with one of each declaration, in [`TYPES`], but for those in `leave`.
pub fn share(folder: &Path, leave: &BTreeSet<u64>) -> Result<SharedOnes, ToolError> {
    let mut leave = leave.clone();
    leave.extend(disagreeing(folder, &leave)?);
    share_but(folder, leave)
}

/// Give the drafts of `entries` their own declarations back, as before they were shared; which
/// there were any of.
pub fn own_again(folder: &Path, entries: &BTreeSet<u64>) -> Result<BTreeSet<u64>, ToolError> {
    let rec = record(folder)?;
    let mut out = BTreeSet::new();
    let mut back: BTreeMap<u64, String> = BTreeMap::new();
    for f in rec.functions.iter().filter(|f| entries.contains(&f.entry)) {
        let p = source_of(folder, f);
        let kept = folder.join(OWN).join(p.file_name().unwrap_or_default());
        if is_draft(folder, &p) && kept.is_file() {
            let text = read(&kept)?;
            // There it has the name it was made up with.
            if definition(&text, &f.symbol).is_none()
                && let Some(i) = items(&text).iter().find(|i| i.kind == Kind::Definition && address_in_name(&i.key) == Some(f.entry))
            {
                back.insert(f.entry, i.key.rsplit("::").next().unwrap_or(&i.key).to_string());
            }
            put(&p, &text)?;
            out.insert(f.entry);
        }
    }
    if !back.is_empty() {
        let mut rec = record(folder)?;
        for f in &mut rec.functions {
            if let Some(n) = back.remove(&f.entry) {
                // Everyone else calls it by the name it has been given since.
                let given = std::mem::replace(&mut f.symbol, n);
                rec.symbols.insert(given, f.entry);
            }
        }
        write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    }
    Ok(out)
}

/// Have the drafts of `entries`, which were left out of the sharing, use what's shared too, and keep
/// only what nothing shared says. What a shared type lacks of theirs is added where it moves
/// nothing: its functions, and what one gives back where it was taken for nothing. Which were
/// changed; `own_again` undoes it for one.
pub fn join(folder: &Path, entries: &BTreeSet<u64>) -> Result<BTreeSet<u64>, ToolError> {
    let rec = record(folder)?;
    let mut shared = read(&folder.join(TYPES))?;
    let inline = std::fs::read_to_string(folder.join(INLINE)).unwrap_or_default();
    let placed: BTreeSet<String> = items(&inline).iter().filter(|i| i.kind == Kind::Definition).map(|i| head_of(&inline, i)).collect();
    let mut out = BTreeSet::new();
    // What to add to each type, by the function's name and what it takes; types only named.
    let mut more: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut gives: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut named: BTreeSet<String> = BTreeSet::new();
    let parts = items(&shared);
    let given: BTreeSet<&str> = parts.iter().filter(|i| i.kind == Kind::Declaration).map(|i| i.key.as_str()).collect();
    let methods = |text: &str| -> Vec<String> {
        let body = text.split_once('{').map_or("", |b| b.1).trim_end().trim_end_matches(';').trim_end();
        statements(body.strip_suffix('}').unwrap_or(body)).into_iter().filter(|s| s.contains('(')).collect()
    };
    let mut has: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for i in parts.iter().filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd ")) {
        if let Some(n) = type_name(&i.key) {
            has.insert(n, methods(&shared[i.start..i.end]).iter().map(|m| signature(m).1).collect());
        }
    }
    let mut new: Vec<(PathBuf, String)> = Vec::new();
    for f in rec.functions.iter().filter(|f| f.from == "c" && entries.contains(&f.entry)) {
        let p = source_of(folder, f);
        if !is_draft(folder, &p) {
            continue;
        }
        let text = read(&p)?;
        let mut gone = Vec::new();
        let own_types: BTreeSet<String> = items(&text)
            .iter()
            .filter(|i| i.kind == Kind::Declaration && !given.contains(i.key.as_str()))
            .filter_map(|i| type_name(&i.key).map(str::to_string))
            .collect();
        for i in items(&text) {
            let said = &text[i.start..i.end];
            match i.kind {
                Kind::Declaration => {
                    if let Some(n) = i.key.strip_prefix("fwd ").and_then(type_name) {
                        if given.contains(i.key.as_str()) || given.contains(format!("struct {n}").as_str()) {
                            gone.push(i);
                        } else {
                            named.insert(n.to_string());
                        }
                        continue;
                    }
                    if !given.contains(i.key.as_str()) {
                        continue;
                    }
                    if let Some(n) = type_name(&i.key) {
                        for m in methods(said) {
                            let (_, takes) = signature(&m);
                            let name = takes.split('(').next().unwrap_or_default().to_string();
                            let Some(there) = has.get(n) else { continue };
                            let same = there.iter().any(|h| h.split('(').next() == Some(name.as_str()));
                            // A type that's made some way can be made another, and one that isn't stays
                            // plain. Two functions of one name make a call that fits both a mistake.
                            // One that takes something only this draft has fits no other's call.
                            let own = own_types.iter().any(|t| words_in_plain(&takes).any(|w| w == t));
                            let fits = if name == n { same } else { !same || own || is_of(&format!("{n}::{name}"), &f.symbol) };
                            if fits && !name.starts_with('~') && !m.starts_with("virtual ") && !m.contains('{') && !there.contains(&takes) {
                                more.entry(n.to_string()).or_default().entry(takes).or_insert(m);
                            }
                        }
                    }
                    gone.push(i);
                }
                Kind::Definition if in_place(&text, &i) && placed.contains(&head_of(&text, &i)) => gone.push(i),
                Kind::Definition if is_of(&i.key, &f.symbol) => {
                    let (back, takes) = signature(said.split('{').next().unwrap_or_default());
                    let back = back.rsplit_once(' ').filter(|b| b.1.ends_with("::")).map_or(back.clone(), |b| b.0.to_string());
                    let of = i.key.rsplit_once("::").map_or("", |k| k.0).to_string();
                    gives.insert((of, takes), back);
                }
                _ => {}
            }
        }
        new.push((p, format!("{INCLUDE_LINE}\n{}", without(&text, &gone))));
        out.insert(f.entry);
    }
    // What another draft's own copy of it says gives nothing back stays that way.
    for f in rec.functions.iter().filter(|f| f.from == "c" && !entries.contains(&f.entry)) {
        let text = read(&source_of(folder, f))?;
        for i in items(&text).iter().filter(|i| i.kind == Kind::Definition) {
            let (of, takes) = (i.key.rsplit_once("::").map_or("", |k| k.0), signature(text[i.start..i.end].split('{').next().unwrap_or_default()).1);
            gives.remove(&(of.to_string(), takes));
        }
    }
    // From the last on, so the places before stay where they are.
    for i in parts.iter().rev().filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd ")) {
        let said = shared[i.start..i.end].to_string();
        let mut text = said.clone();
        let of = type_name(&i.key).unwrap_or_default();
        let functions = if of.is_empty() { vec![said.trim_end().trim_end_matches(';').to_string()] } else { methods(&said) };
        for m in functions {
            let (back, takes) = signature(&m);
            if back.trim_start_matches("static ") == "void"
                && let Some(b) = gives.get(&(of.to_string(), takes)).filter(|b| !b.is_empty() && *b != "void")
            {
                text = text.replacen(&m, &m.replacen("void", b, 1), 1);
                // One that takes anything and hands it on gives back the same.
                let name = signature(&m).1.split('(').next().unwrap_or_default().to_string();
                let handed = format!("{{ {name}(");
                for t in methods(&said).iter().filter(|t| t.starts_with("template") && t.contains(&handed) && t.contains(&format!("void {name}("))) {
                    let new = t.replacen(&format!("void {name}("), &format!("{b} {name}("), 1).replacen(&handed, &format!("{{ return {name}("), 1);
                    text = text.replacen(t, &new, 1);
                }
            }
        }
        if let Some(all) = more.get(of)
            && let Some(end) = text.rfind('}')
        {
            let lines: String = all.values().map(|m| format!("    {m};\n")).collect();
            let gap = if text[..end].ends_with('\n') { "" } else { "\n" };
            text = format!("{}{gap}{lines}{}", &text[..end], &text[end..]);
        }
        if text != said {
            shared.replace_range(i.start..i.end, &text);
        }
    }
    let at = items(&shared).iter().find(|i| i.kind == Kind::Declaration).map_or(shared.len(), |i| i.start);
    let lines: String = named.iter().map(|n| format!("struct {n};\n")).collect();
    shared.insert_str(at, &lines);
    put(&folder.join(TYPES), &shared)?;
    for (p, text) in new {
        put(&p, &text)?;
    }
    Ok(out)
}

/// Drafts that take a piece of data for something else than most do: what they make of it can't
/// stand beside the others'.
fn disagreeing(folder: &Path, leave: &BTreeSet<u64>) -> Result<BTreeSet<u64>, ToolError> {
    let rec = record(folder)?;
    let mut says: BTreeMap<String, BTreeMap<String, Vec<u64>>> = BTreeMap::new();
    for f in rec.functions.iter().filter(|f| f.from == "c" && !leave.contains(&f.entry)) {
        let p = source_of(folder, f);
        if !is_draft(folder, &p) {
            continue;
        }
        let kept = folder.join(OWN).join(p.file_name().unwrap_or_default());
        let text = read(if kept.is_file() { &kept } else { &p })?;
        for i in items(&text).iter().filter(|i| i.kind == Kind::Declaration) {
            let said = text[i.start..i.end].trim();
            if said.starts_with("extern ") && !said.contains(['(', '{']) {
                says.entry(i.key.clone()).or_default().entry(said.to_string()).or_default().push(f.entry);
            }
        }
    }
    let mut out = BTreeSet::new();
    for ways in says.values().filter(|w| w.len() > 1) {
        let most = ways.values().map(Vec::len).max().unwrap_or(0);
        out.extend(ways.values().filter(|e| e.len() < most).flatten());
    }
    Ok(out)
}

fn share_but(folder: &Path, leave: BTreeSet<u64>) -> Result<SharedOnes, ToolError> {
    let leave = &leave;
    let rec = record(folder)?;
    let drafts: Vec<(u64, PathBuf)> =
        rec.functions.iter().filter(|f| f.from == "c").map(|f| (f.entry, source_of(folder, f))).filter(|(_, p)| is_draft(folder, p)).collect();
    let own = folder.join(OWN);
    let mut texts = Vec::new();
    for (entry, p) in &drafts {
        let kept = own.join(p.file_name().unwrap_or_default());
        if !kept.is_file() {
            put(&kept, &read(p)?)?;
        }
        texts.push((*entry, p, read(&kept)?));
    }
    let mut rec = rec;
    own_to_each(&mut texts, leave, &mut rec);
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    // Every declaration, by its key, with the drafts that have it.
    // What each member function gives back where it is defined, by its type and name.
    let mut defined: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    // Types a draft defines functions of beside its own: helpers it made up.
    let mut helpers: BTreeSet<String> = BTreeSet::new();
    let own_names_of: BTreeMap<u64, String> = rec
        .functions
        .iter()
        .map(|f| (f.entry, super::hybrid::msvc_qualified(&f.symbol).unwrap_or_else(|| f.symbol.clone()).rsplit("::").next().unwrap_or_default().to_string()))
        .collect();
    let mut found: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    // How often each thing is said, by those left out too: what most say doesn't hang on who takes part.
    let mut heard: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (_, _, text) in texts.iter().filter(|t| leave.contains(&t.0)) {
        for i in items(text).iter().filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd ")) {
            *heard.entry((i.key.clone(), text[i.start..i.end].trim().to_string())).or_default() += 1;
        }
    }
    for (entry, _, text) in texts.iter().filter(|t| !leave.contains(&t.0)) {
        let parts = items(text);
        for (of, name) in parts.iter().filter(|i| i.kind == Kind::Definition).filter_map(|i| i.key.rsplit_once("::")) {
            if own_names_of.get(entry).is_none_or(|n| n != name) {
                helpers.insert(of.to_string());
            }
        }
        for i in parts.iter().filter(|i| i.kind == Kind::Definition) {
            // One of no type is under no name.
            let (of, name) = i.key.rsplit_once("::").unwrap_or(("", &i.key));
            let head = text[i.start..i.end].split(&i.key).next().unwrap_or_default().replace("__declspec(noinline)", "").replace("static ", "");
            let gives = signature(&format!("{head} x(")).0;
            let here = defined.entry(of.to_string()).or_default();
            // By what it takes too: it can be called another way, for what it gives back to be put
            // somewhere.
            here.insert(signature(text[i.start..i.end].split('{').next().unwrap_or_default()).1.trim_end().to_string(), gives.clone());
            here.insert(name.to_string(), gives);
        }
        for i in parts.iter().filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd ")) {
            let said = text[i.start..i.end].trim().to_string();
            if !found.contains_key(&i.key) {
                order.push(i.key.clone());
            }
            *found.entry(i.key.clone()).or_default().entry(said).or_default() += 1;
        }
    }
    for (key, ways) in &mut found {
        for (said, n) in ways.iter_mut() {
            *n += heard.get(&(key.clone(), said.clone())).copied().unwrap_or(0);
        }
    }
    // Types: those whose drafts agree or can be put together, the ones they hold whole first.
    let mut sizes: BTreeMap<String, u32> = BTreeMap::new();
    let mut types: Vec<(String, String)> = Vec::new();
    let mut own_names: BTreeSet<String> = BTreeSet::new();
    let mut left: Vec<String> = order.iter().filter(|k| type_name(k).is_some()).cloned().collect();
    let all_types: BTreeSet<String> = left.iter().filter_map(|k| type_name(k)).map(str::to_string).collect();
    loop {
        let before = left.len();
        let mut later = Vec::new();
        for key in left {
            let name = type_name(&key).unwrap_or_default().to_string();
            let texts = &found[&key];
            let needs: BTreeSet<&String> = texts.keys().flat_map(|t| wholes(t, &all_types)).filter(|n| **n != name).collect();
            // A helper with code of its own that one draft made up for itself is that draft's.
            let helper = helpers.contains(&name) && texts.values().sum::<usize>() == 1
                || texts.len() == 1 && texts.values().all(|n| *n == 1) && texts.keys().all(|t| t.split_once('{').is_some_and(|(_, b)| b.contains('{')));
            if helper || needs.iter().any(|n| own_names.contains(*n)) {
                own_names.insert(name);
                continue;
            }
            if needs.iter().any(|n| !types.iter().any(|(k, _)| type_name(k) == Some(n.as_str()))) {
                later.push(key);
                continue;
            }
            let parts: Option<Vec<_>> = texts.keys().map(|t| members(t, &sizes)).collect();
            let counts: Vec<usize> = texts.values().copied().collect();
            let none = BTreeMap::new();
            match (parts.as_deref().and_then(|p| together(p, &counts, defined.get(&name).unwrap_or(&none))), texts.len()) {
                (Some((text, size)), n) => {
                    sizes.insert(name, size);
                    // One every draft says the same way is as they say it.
                    types.push((key, texts.keys().next().filter(|_| n == 1).cloned().unwrap_or(text)));
                }
                (None, 1) => types.push((key, texts.keys().next().cloned().unwrap_or_default())),
                (None, _) => {
                    own_names.insert(name);
                }
            }
        }
        left = later;
        if left.is_empty() || left.len() == before {
            break;
        }
    }
    own_names.extend(left.iter().filter_map(|k| type_name(k)).map(str::to_string));
    // The rest: what every draft that has it says the same way, and that holds no type left out.
    let mut others: Vec<(String, String)> = Vec::new();
    for key in order.iter().filter(|k| type_name(k).is_none()) {
        let texts = &found[key];
        if texts.len() > 1
            && let Some(one) = declared_once(texts, defined.get(""))
        {
            others.push((key.clone(), one));
            continue;
        }
        let text = texts.keys().next().cloned().unwrap_or_default();
        let whole = !text.contains('*') && !text.contains('(') && own_names.iter().any(|n| text.contains(n.as_str()));
        if texts.len() == 1 && !whole {
            others.push((key.clone(), text));
        } else {
            own_names.insert(key.rsplit(' ').next().unwrap_or(key).to_string());
        }
    }
    let Some(cpp) = lookup::language("C++") else { return Ok(SharedOnes::default()) };
    let given: BTreeSet<&str> = types.iter().chain(&others).map(|(k, _)| k.as_str()).collect();
    let guard = guard_of("types.h");
    let mut header = format!("#ifndef {guard}\n#define {guard}\n\n");
    // Those no draft knows the inside of are only named.
    let mut named = all_types.clone();
    for (_, _, text) in texts.iter().filter(|t| !leave.contains(&t.0)) {
        named.extend(items(text).iter().filter_map(|i| type_name(i.key.strip_prefix("fwd ")?).map(str::to_string)));
    }
    for n in &named {
        header.push_str(&format!("struct {n};\n"));
    }
    // A type's own code uses data and functions, which need a type only by name, but for a list of
    // whole ones.
    let whole_list = |t: &str| t.contains('[') && !t.contains('*') && all_types.iter().any(|n| words_of(t, cpp).contains(n));
    let (after, before): (Vec<_>, Vec<_>) = others.iter().partition(|(_, t)| whole_list(t));
    for (_, t) in before.into_iter().chain(&types).chain(after) {
        header.push_str(&format!("\n{t}\n"));
    }
    // What the types' own functions do, which every draft that uses one has a copy of: the one most have.
    let names: BTreeSet<&str> = own_names_of.values().map(String::as_str).collect();
    let mut bodies: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut in_order: Vec<String> = Vec::new();
    for (_, _, text) in texts.iter().filter(|t| !leave.contains(&t.0)) {
        for i in items(text).iter().filter(|i| in_place(text, i) && !names.contains(i.key.rsplit("::").next().unwrap_or_default())) {
            let (head, said) = (head_of(text, i), text[i.start..i.end].trim().to_string());
            if !bodies.contains_key(&head) {
                in_order.push(head.clone());
            }
            *bodies.entry(head).or_default().entry(said).or_default() += 1;
        }
    }
    let known = words_of(&header, cpp);
    let mut placed: BTreeSet<String> = BTreeSet::new();
    let guard = guard_of("inline.h");
    let mut inline = format!("#ifndef {guard}\n#define {guard}\n\n#include \"types.h\"\n");
    for head in in_order {
        let of = head.split("::").next().and_then(|h| h.rsplit(|c: char| !is_word(c)).next()).unwrap_or_default();
        let most = bodies[&head].iter().max_by_key(|w| w.1).map(|w| w.0.clone()).unwrap_or_default();
        let declared = |w: &String| known.contains(w) || is_variable(w) || !(made_up(w, cpp).len() == 1);
        if types.iter().any(|(k, _)| type_name(k) == Some(of)) && words_of(&most, cpp).iter().all(declared) {
            inline.push_str(&format!("\n{most}\n"));
            placed.insert(head);
        }
    }
    header.push_str("\n#endif\n");
    inline.push_str("\n#endif\n");
    put(&folder.join(TYPES), &header)?;
    put(&folder.join(INLINE), &inline)?;
    let first = folder.join(HEADER);
    let matched = std::fs::read_to_string(&first).unwrap_or_default();
    if !matched.contains("\"types.h\"") {
        put(&first, &format!("#include \"types.h\"\n{}\n#include \"inline.h\"\n", matched.trim_end()))?;
    } else if !matched.contains("\"inline.h\"") {
        put(&first, &format!("{}\n#include \"inline.h\"\n", matched.trim_end()))?;
    }
    let mut done = SharedOnes { declarations: given.len(), own: own_names.into_iter().collect(), left: leave.clone(), ..SharedOnes::default() };
    for (entry, p, text) in &texts {
        if leave.contains(entry) {
            put(p, text)?;
            continue;
        }
        let gone: Vec<Item> = items(text)
            .into_iter()
            .filter(|i| match i.kind {
                Kind::Declaration => given.contains(i.key.as_str()) || i.key.starts_with("fwd "),
                _ => in_place(text, i) && placed.contains(&head_of(text, i)),
            })
            .collect();
        put(p, &format!("{INCLUDE_LINE}\n{}", without(text, &gone)))?;
        done.functions += 1;
    }
    Ok(done)
}

fn words_in_plain(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !is_word(c)).filter(|w| !w.is_empty())
}

/// Whether a piece of `text` is a member function to be put in place of its calls.
fn in_place(text: &str, i: &Item) -> bool {
    i.kind == Kind::Definition && i.key.contains("::") && ["inline ", "__forceinline ", "__inline "].iter().any(|p| text[i.start..i.end].starts_with(p))
}

/// What says which function a definition is, among those of the same name: all before its body.
fn head_of(text: &str, i: &Item) -> String {
    if i.kind != Kind::Definition {
        return i.key.clone();
    }
    let head = text[i.start..i.end].split('{').next().unwrap_or_default();
    head.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `text` without `gone`, nor the empty lines they leave.
fn without(text: &str, gone: &[Item]) -> String {
    let (mut out, mut pos) = (String::new(), 0);
    for i in gone {
        out.push_str(&text[pos..i.start]);
        pos = i.end;
    }
    out.push_str(&text[pos..]);
    let mut lines: Vec<&str> = Vec::new();
    for l in out.lines() {
        if !(l.trim().is_empty() && lines.last().is_none_or(|p| p.trim().is_empty())) {
            lines.push(l.trim_end());
        }
    }
    lines.join("\n") + "\n"
}

fn native_match_share(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ShareParams = parse_params(params)?;
    let folder = folder_of(&p.folder)?;
    if !p.join.is_empty() {
        let done = join(&folder, &p.join.iter().map(|s| address(s)).collect::<Result<_, _>>()?)?;
        return Ok(ToolOutput::Value(json!({
            "summary": format!("{} functions use what is shared, beside what only they have. Build it (native_reasm_hybrid) to see that no score fell.", done.len()),
        })));
    }
    let leave = p.leave.iter().map(|s| address(s)).collect::<Result<BTreeSet<_>, _>>()?;
    let done = share(&folder, &leave)?;
    Ok(ToolOutput::Value(json!({
        "summary": format!("{} functions share {} declarations in {TYPES}; {} keep their own copies. Build it (native_reasm_hybrid): name a function that comes out worse in leave and call this again.", done.functions, done.declarations, done.left.len()),
        "functions": done.functions,
        "declarations": done.declarations,
        "each_has_its_own": done.own,
    })))
}

// ---- Renaming ----

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The words of `text` in `language`, with where each starts: not those in comments and quotes.
fn words_in<'a>(text: &'a str, language: &Language) -> Vec<(usize, &'a str)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = text[i..].chars().next() {
        let rest = &text[i..];
        if language.line_comments.iter().any(|m| rest.starts_with(m)) {
            i += rest.find('\n').unwrap_or(rest.len());
        } else if let Some((open, close)) = language.block_comments.iter().find(|(o, _)| rest.starts_with(o)) {
            i += rest[open.len()..].find(close).map_or(rest.len(), |n| open.len() + n + close.len());
        } else if language.quotes.contains(&c) {
            let mut escaped = false;
            let end = rest[1..].char_indices().find(|(_, x)| {
                let ends = !escaped && (*x == c || *x == '\n');
                escaped = language.escapes && *x == '\\' && !escaped;
                ends
            });
            i += end.map_or(rest.len(), |(n, x)| 1 + n + x.len_utf8());
        } else if is_word(c) {
            let len = rest.find(|x: char| !is_word(x)).unwrap_or(rest.len());
            out.push((i, &rest[..len]));
            i += len;
        } else {
            i += c.len_utf8();
        }
    }
    out
}

/// The words of `text` in `language`, once each.
pub fn words_of(text: &str, language: &Language) -> BTreeSet<String> {
    words_in(text, language).into_iter().map(|w| w.1.to_string()).collect()
}

/// The names in `text` that were made up from an address, an offset or a number: a function's,
/// data's, a type's, a member's or a variable's.
pub fn made_up(text: &str, language: &Language) -> Vec<String> {
    let hex = |s: &str, least: usize| s.len() >= least && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
    let from_number = |w: &str| {
        let after = |p: &str| w.strip_prefix(p);
        ["sub_", "DAT_", "FUN_"].iter().any(|p| after(p).is_some_and(|r| hex(r, 4)))
            || ["Class_", "Data_", "Made_", "MadeData_", "C_", "R_"].iter().any(|p| after(p).is_some_and(|r| hex(r.split('_').next().unwrap_or_default(), 8)))
            || (w.len() > 9 && w.as_bytes()[1] == b'_' && w.starts_with(|c: char| "EHKNPSTVW".contains(c)) && hex(w[2..].split('_').next().unwrap_or_default(), 8))
            || w.strip_prefix("Local_").is_some_and(|r| hex(r.split('_').next().unwrap_or_default(), 8))
            || after("field_").is_some_and(|r| hex(r, 1))
            // What stands in for a piece of code or a type nobody has named: `T0`, `P1_0`, `S12`.
            || (w.len() >= 2 && w.starts_with(|c: char| "EHKPTVW".contains(c)) && w[1..].split('_').all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())))
            || after("unknown_").is_some_and(|r| hex(r, 1))
            || ["Way", "then_", "slot_"].iter().any(|p| after(p).is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())))
            || is_variable(w)
            || (w.len() >= 2 && w.starts_with('S') && w[1..].chars().all(|c| c.is_ascii_digit()))
    };
    words_of(text, language).into_iter().filter(|w| from_number(w)).collect()
}

/// Whether a word is a decompiler's name for a parameter or a variable: `a1`, `i2`.
pub fn is_variable(w: &str) -> bool {
    w.len() >= 2 && w.starts_with(|c: char| "acdfiosu".contains(c)) && w[1..].chars().all(|c| c.is_ascii_digit())
}

/// One function's text with its own names changed, in C or C++; a new one that's there already, or
/// that names two things, is told apart by a number.
pub fn with_names(text: &str, language: &Language, names: &BTreeMap<String, String>) -> String {
    let words = words_in(text, language);
    let mut there: BTreeSet<String> = words.iter().map(|w| w.1.to_string()).collect();
    let mut given: BTreeMap<&str, String> = BTreeMap::new();
    for (old, new) in names {
        if !there.contains(old) || new.is_empty() || !new.chars().all(is_word) || new.starts_with(|c: char| c.is_ascii_digit()) || reserved(new) {
            continue;
        }
        let taken = |n: &str| there.contains(n);
        let Some(name) = (if taken(new) { settled(new, None, &taken) } else { Some(new.clone()) }) else { continue };
        there.insert(name.clone());
        given.insert(old, name);
    }
    let own = |at: usize| {
        let before = text[..at].trim_end();
        !(before.ends_with("->") || before.ends_with('.') || before.ends_with("::"))
    };
    let at = words.iter().filter(|(at, _)| own(*at)).filter_map(|(at, w)| Some((*at, (w.len(), given.get(w)?.as_str())))).collect();
    replaced(text, &at)
}

/// `text` without the comments in which its writer thinks aloud about the work, or about a name
/// made up from a number: a run of them goes as a whole.
pub fn without_thoughts(text: &str, language: &Language) -> String {
    const TELLS: [&str; 9] = ["decompil", "the prompt", "let's ", "but wait", "wait,", "actually,", "hmm", "looking at ", "i think "];
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let comment = |l: &str| l.trim_start().strip_prefix("//").map(|c| c.trim().to_string());
    let thinks = |c: &str| {
        let low = c.to_lowercase();
        TELLS.iter().any(|t| low.contains(t)) || !made_up(c, language).is_empty()
    };
    let (mut out, mut k) = (String::with_capacity(text.len()), 0);
    while k < lines.len() {
        let run: Vec<String> = lines[k..].iter().map_while(|l| comment(l)).collect();
        if !run.iter().any(|c| thinks(c)) {
            out.extend(lines[k..k + run.len().max(1)].iter().copied());
        }
        k += run.len().max(1);
    }
    out
}

/// `text` with what its language had before words that `why`, a compiler's message, says it doesn't
/// know. None when it has none of those.
pub fn in_older_words(text: &str, language: &Language, why: &str) -> Option<String> {
    let old: BTreeMap<&str, &str> = language.before_words.iter().filter(|(w, _)| why.contains(&format!("'{w}'"))).copied().collect();
    let at: BTreeMap<usize, (usize, &str)> = words_in(text, language).iter().filter_map(|(at, w)| Some((*at, (w.len(), *old.get(w)?)))).collect();
    (!at.is_empty()).then(|| replaced(text, &at))
}

/// `text` with the words at `at` replaced.
fn replaced(text: &str, at: &BTreeMap<usize, (usize, &str)>) -> String {
    let (mut out, mut pos) = (String::with_capacity(text.len()), 0);
    for (from, (len, new)) in at {
        out.push_str(&text[pos..*from]);
        out.push_str(new);
        pos = from + len;
    }
    out.push_str(&text[pos..]);
    out
}

/// A name in the build's record with its words renamed: a C++ compiler's (`?Get@Fire@@QAEXPAVFire@@@Z`)
/// has a type's name after a letter or two for what it is.
fn in_record(name: &str, names: &BTreeMap<String, String>) -> String {
    if !name.starts_with('?') {
        let bare = name.trim_start_matches('_');
        return names
            .get(name)
            .cloned()
            .or_else(|| Some(format!("{}{}", &name[..name.len() - bare.len()], names.get(bare)?)))
            .unwrap_or_else(|| name.to_string());
    }
    name.split_inclusive('@')
        .map(|part| {
            let word = part.trim_end_matches('@');
            let old = (0..word.len()).filter(|i| word.is_char_boundary(*i)).find_map(|i| Some((i, names.get(&word[i..])?)));
            old.map_or_else(|| part.to_string(), |(i, new)| format!("{}{new}{}", &word[..i], &part[word.len()..]))
        })
        .collect()
}

/// Whether the word at `at` in a type's declaration is a member it declares: straight inside its
/// braces, not in a function's parameters or code.
fn declares(code: &str, at: usize) -> bool {
    let (mut braces, mut others) = (0i32, 0i32);
    for c in code[..at].chars() {
        match c {
            '{' => braces += 1,
            '}' => braces -= 1,
            '(' | '[' => others += 1,
            ')' | ']' => others -= 1,
            _ => {}
        }
    }
    braces == 1 && others == 0
}

/// `text` with spaces for what C's strings and characters hold, everything at its place: a bracket
/// in one closes nothing.
pub(super) fn quiet(text: &str) -> String {
    let mut out = text.as_bytes().to_vec();
    let mut i = 0;
    while i < out.len() {
        let q = out[i];
        i += 1;
        if q != b'"' && q != b'\'' {
            continue;
        }
        while i < out.len() && out[i] != q && out[i] != b'\n' {
            let step = if out[i] == b'\\' { 2 } else { 1 };
            let end = (i + step).min(out.len());
            out[i..end].fill(b' ');
            i = end;
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// The type of each parameter and variable `text` declares, and of `this`.
fn variables<'a>(text: &str, words: &[(usize, &'a str)], known: View<'_>, within: Option<&'a str>) -> BTreeMap<&'a str, &'a str> {
    let after = |i: usize| text[i..].trim_start();
    let mut vars: BTreeMap<&str, &str> = within.map(|w| ("this", w)).into_iter().collect();
    for (k, (at, w)) in words.iter().enumerate() {
        if known.has(w).is_none() {
            continue;
        }
        let end = at + w.len();
        let Some((next, name)) = words.get(k + 1) else { continue };
        if after(end).starts_with("::") {
            // Its function's definition, at the start of a line's worth of text before a body.
            let line = text[..*at].rfind('\n').map_or(0, |n| n + 1);
            if !text[line..*at].starts_with([' ', '\t']) {
                vars.insert("this", w);
            }
        } else if text[end..*next].chars().all(|c| c.is_whitespace() || c == '*' || c == '&') && end < *next {
            vars.insert(name, w);
        }
    }
    vars
}

/// The type of the expression that ends before byte `end`.
fn ends(text: &str, end: usize, words: &[(usize, &str)], vars: &BTreeMap<&str, &str>, known: View<'_>, found: &BTreeMap<usize, String>) -> Option<String> {
    let t = text[..end].trim_end();
    let last = t.chars().last()?;
    if last == ')' || last == ']' {
        let (open, close) = if last == ')' { ('(', ')') } else { ('[', ']') };
        let mut depth = 0;
        let from = t.char_indices().rev().find(|(_, c)| {
            depth += i32::from(*c == close) - i32::from(*c == open);
            depth == 0
        })?;
        if last == ']' {
            return ends(text, from.0, words, vars, known, found);
        }
        let before = t[..from.0].trim_end();
        let word = before.rsplit(|c: char| !is_word(c)).next().unwrap_or_default();
        if !["", "return", "case", "else", "do", "throw"].contains(&word) {
            // `f(x)` is what f gives back, and `T(x)` a T.
            if known.has(word).is_some() {
                return Some(word.to_string());
            }
            return named(before.len(), words, vars, known, found);
        }
        let inner = t[from.0 + 1..t.len() - 1].trim();
        if let Some(cast) = inner.strip_prefix('(').and_then(|c| c.split_once(')')) {
            let name = cast.0.trim_end_matches(|c: char| c == '*' || c.is_whitespace()).trim();
            if name.chars().all(is_word) && cast.0.ends_with('*') {
                return known.has(name).is_some().then(|| name.to_string());
            }
        }
        return ends(text, t.len() - 1, words, vars, known, found);
    }
    named(t.len(), words, vars, known, found)
}
/// The same for a name that ends there: a member, a variable or something of the program's.
fn named(end: usize, words: &[(usize, &str)], vars: &BTreeMap<&str, &str>, known: View<'_>, found: &BTreeMap<usize, String>) -> Option<String> {
    let k = words.partition_point(|(a, _)| *a < end).checked_sub(1)?;
    let (at, w) = words[k];
    if at + w.len() != end {
        return None;
    }
    match found.get(&at) {
        Some(of) => known.has(of)?.get(w).filter(|k| known.has(k).is_some()).cloned(),
        None => vars.get(w).map(|s| (*s).to_string()).or_else(|| known.stands_for(w).cloned()),
    }
}

/// Which type each member access in a C or C++ `text` is into: the member's place among `words`,
/// and the type, where that can be told (`this`, a variable, a cast, another type's member).
/// `within`: the type whose own code `text` is, when it is one's declaration.
fn accesses(text: &str, words: &[(usize, &str)], known: View<'_>, within: Option<&str>) -> BTreeMap<usize, String> {
    let text = quiet(text);
    let text = text.as_str();
    let vars = variables(text, words, known, within);
    let mut found: BTreeMap<usize, String> = BTreeMap::new();
    for (at, w) in words {
        let before = text[..*at].trim_end();
        // `Fire::Spread(` where it's defined.
        if let Some(of) = before.strip_suffix("::").and_then(|b| b.rsplit(|c: char| !is_word(c)).next()).filter(|t| known.has(t).is_some()) {
            found.insert(*at, known.owner(of, w));
            continue;
        }
        let end = match (before.ends_with("->"), before.ends_with('.')) {
            (true, _) => before.len() - 2,
            // `o0.x` is a member, and `1.0f` a number.
            (_, true) if !before[..before.len() - 1].rsplit(|c: char| !is_word(c)).next().is_some_and(|w| w.starts_with(|c: char| c.is_ascii_digit())) => {
                before.len() - 1
            }
            _ => {
                // A member of its own type, said without `this`.
                if let Some(this) = vars.get("this").filter(|_| !vars.contains_key(w) && !before.ends_with("::")) {
                    let of = known.owner(this, w);
                    if known.has(&of).is_some_and(|m| m.contains_key(*w)) {
                        found.insert(*at, of);
                    }
                }
                continue;
            }
        };
        if let Some(of) = ends(text, end, words, &vars, known, &found) {
            found.insert(*at, known.owner(&of, w));
        }
    }
    found
}

/// What the program's declarations say of its names.
#[derive(Debug, Default)]
struct Known {
    /// Each type's members and what type each is.
    types: BTreeMap<String, BTreeMap<String, String>>,
    /// The type each is built on.
    bases: BTreeMap<String, String>,
    /// The types of data, and of what functions give back.
    others: BTreeMap<String, String>,
}

/// What's known in one file: what it declares itself comes before what the program does.
#[derive(Clone, Copy)]
struct View<'a> {
    own: &'a Known,
    all: &'a Known,
}

impl<'a> View<'a> {
    /// A type's members.
    fn has(self, name: &str) -> Option<&'a BTreeMap<String, String>> {
        self.own.types.get(name).filter(|m| !m.is_empty()).or_else(|| self.all.types.get(name))
    }

    fn stands_for(self, name: &str) -> Option<&'a String> {
        self.own.others.get(name).or_else(|| self.all.others.get(name))
    }

    /// The type that has a member of `of`: itself, or one it's built on.
    fn owner(self, of: &str, member: &str) -> String {
        let mut at = of;
        for _ in 0..16 {
            if self.has(at).is_some_and(|m| m.contains_key(member)) {
                return at.to_string();
            }
            match self.own.bases.get(at).or_else(|| self.all.bases.get(at)) {
                Some(b) => at = b,
                None => break,
            }
        }
        of.to_string()
    }
}

/// What a program's headers say of its types, to ask what a function's values are.
#[derive(Debug)]
pub struct Typing(Known, BTreeMap<String, Vec<Part>>);

/// Something a type has at a place its name gives, and which type it is when that's a whole one.
#[derive(Debug)]
struct Part {
    at: u32,
    name: String,
    whole: Option<String>,
}

/// The same for one function's text.
pub struct Typed<'a> {
    text: &'a str,
    words: Vec<(usize, &'a str)>,
    vars: BTreeMap<&'a str, &'a str>,
    found: BTreeMap<usize, String>,
    own: Known,
    all: &'a Known,
}

impl std::fmt::Debug for Typed<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Typed({} names)", self.vars.len())
    }
}

impl Typing {
    pub fn new(headers: &[&str]) -> Self {
        let known = member_types(headers);
        let mut parts: BTreeMap<String, Vec<Part>> = BTreeMap::new();
        for text in headers {
            for i in items(text) {
                let Some(name) = type_name(&i.key).filter(|_| i.kind == Kind::Declaration) else { continue };
                let Some((_, body)) = text[i.start..i.end].split_once('{') else { continue };
                let has = parts.entry(name.to_string()).or_default();
                for s in statements(body.trim_end().trim_end_matches(';').trim_end_matches('}')) {
                    let (member, of) = of_type(&s);
                    let Some((true, at)) = offset_in(member).filter(|_| !s.contains('(')) else { continue };
                    let whole = (!s.contains(['*', '['])).then(|| of.to_string()).filter(|t| known.types.contains_key(t));
                    has.push(Part { at, name: member.to_string(), whole });
                }
            }
        }
        parts.values_mut().for_each(|p| p.sort_by_key(|p| p.at));
        Self(known, parts)
    }

    /// What a type has at a distance, through the whole types in it, the nearest first:
    /// `field_28.field_4`, each with which type that is when it's a whole one.
    pub fn at(&self, of: &str, by: u32) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();
        let (mut of, mut by, mut path) = (of.to_string(), by, String::new());
        for _ in 0..12 {
            // What it's built on comes first in it.
            let mut home = of.as_str();
            let part = loop {
                if let Some(p) = self.1.get(home).and_then(|p| p.iter().rev().find(|p| p.at <= by)) {
                    break p;
                }
                match self.0.bases.get(home) {
                    Some(b) => home = b,
                    None => return out,
                }
            };
            path = if path.is_empty() { part.name.clone() } else { format!("{path}.{}", part.name) };
            by -= part.at;
            if by == 0 {
                out.push((path.clone(), part.whole.clone()));
            }
            match &part.whole {
                Some(w) => of = w.clone(),
                None => break,
            }
        }
        out
    }

    /// Whether a type, or one it's built on, has a member.
    pub fn has(&self, of: &str, member: &str) -> bool {
        let none = Known::default();
        let of = View { own: &none, all: &self.0 }.owner(of, member);
        self.0.types.get(&of).is_some_and(|m| m.contains_key(member))
    }

    /// `text` is one function's, with nothing in its strings ([`quiet`]).
    pub fn of<'a>(&'a self, text: &'a str) -> Typed<'a> {
        let words = lookup::language("C++").map(|l| words_in(text, l)).unwrap_or_default();
        let own = Known::default();
        let (vars, found) = {
            let view = View { own: &own, all: &self.0 };
            (variables(text, &words, view, None), accesses(text, &words, view, None))
        };
        Typed { text, words, vars, found, own, all: &self.0 }
    }
}

impl Typed<'_> {
    /// Its words, each with where it is.
    pub fn words(&self) -> impl Iterator<Item = (usize, &str)> {
        self.words.iter().copied()
    }

    /// The type whose member the word at `at` is.
    pub fn owner_at(&self, at: usize) -> Option<&str> {
        self.found.get(&at).map(String::as_str)
    }

    /// The type of the value that ends before `end`, or the one it points at.
    pub fn type_at(&self, end: usize) -> Option<String> {
        ends(self.text, end, &self.words, &self.vars, View { own: &self.own, all: self.all }, &self.found)
    }
}

/// What a text's declaration names, and the type before it.
fn of_type(decl: &str) -> (&str, &str) {
    let decl = decl.split(['[', '(', '=', ';']).next().unwrap_or_default().trim();
    let name = decl.rsplit(|c: char| !is_word(c)).next().unwrap_or_default();
    let of = decl[..decl.len() - name.len()].trim_end_matches(|c: char| c == '*' || c == '&' || c.is_whitespace());
    (name, of.rsplit(|c: char| !is_word(c)).next().unwrap_or_default())
}

/// Each type's members and what type each is, and what other names stand for, from everything
/// declared and defined in `texts`.
fn member_types(texts: &[&str]) -> Known {
    let mut out = Known::default();
    for text in texts {
        for i in items(text) {
            let whole = &text[i.start..i.end];
            let Some(name) = type_name(i.key.trim_start_matches("fwd ")).filter(|_| i.kind == Kind::Declaration) else {
                let (name, of) = of_type(whole);
                if matches!(i.kind, Kind::Declaration | Kind::Definition) && !name.is_empty() && !of.is_empty() && !i.key.contains("::") {
                    out.others.insert(name.to_string(), of.to_string());
                }
                continue;
            };
            let has = out.types.entry(name.to_string()).or_default();
            let Some((head, body)) = whole.split_once('{') else { continue };
            if let Some(base) = head.split_once(':').and_then(|(_, b)| b.split(',').next()?.split_whitespace().last()) {
                out.bases.insert(name.to_string(), base.to_string());
            }
            for s in statements(body.trim_end().trim_end_matches(';').trim_end_matches('}')) {
                let (member, of) = of_type(&s);
                // What makes one or ends one has the type's own name.
                if member == name {
                    continue;
                }
                has.insert(member.to_string(), of.to_string());
            }
        }
    }
    out
}

/// What the program's own headers say, and of the rest what only a source file does.
fn known_of(headers: &[&str], sources: &[&str]) -> Known {
    let (mut out, more) = (member_types(headers), member_types(sources));
    for (name, has) in more.types {
        let is = out.types.entry(name.clone()).or_default();
        if is.is_empty() {
            *is = has;
            if let Some(b) = more.bases.get(&name) {
                out.bases.entry(name).or_insert_with(|| b.clone());
            }
        }
    }
    for (name, of) in more.others {
        out.others.entry(name).or_insert(of);
    }
    out
}

/// What [`rename`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Renamed {
    pub names: usize,
    /// Those that couldn't be, each with why.
    pub refused: Vec<(String, String)>,
}

/// Names to give, as [`RenameParams`] has them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    pub names: BTreeMap<String, String>,
    pub members: BTreeMap<String, BTreeMap<String, String>>,
    pub locals: BTreeMap<u64, BTreeMap<String, String>>,
    /// A name that something else has already is told apart by its class or a number, not refused.
    pub settle: bool,
}

/// The members with made-up names that `texts` reach, each with the type that has it, as far as
/// that can be told from `shared` and what's declared in them.
pub fn members_used(texts: &[&str], shared: &str, language: &Language) -> BTreeSet<(String, String)> {
    let all = known_of(&[shared], texts);
    let mut out = BTreeSet::new();
    for text in texts {
        let words = words_in(text, language);
        let own = member_types(&[*text]);
        let known = View { own: &own, all: &all };
        for i in items(text) {
            let own: Vec<(usize, &str)> = words.iter().filter(|(k, _)| (i.start..i.end).contains(k)).map(|(k, w)| (k - i.start, *w)).collect();
            let within = type_name(&i.key).filter(|_| i.kind == Kind::Declaration);
            for (k, of) in accesses(&text[i.start..i.end], &own, known, within) {
                let Some((_, w)) = own.iter().find(|(a, _)| *a == k) else { continue };
                if known.has(&of).is_some_and(|m| m.contains_key(*w)) && !made_up(w, language).is_empty() && !w.starts_with("sub_") {
                    out.insert((of, (*w).to_string()));
                }
            }
        }
    }
    out
}

/// Whether C or C++ has a word for itself, which nothing can be called there.
pub fn reserved(name: &str) -> bool {
    const WORDS: &str = "asm auto bool break case catch char class const const_cast continue default delete do double dynamic_cast else enum explicit export extern false float for friend goto if inline int long mutable namespace new operator private protected public register reinterpret_cast restrict return short signed sizeof static static_cast struct switch template this throw true try typedef typeid typename union unsigned using virtual void volatile wchar_t while";
    WORDS.split_whitespace().any(|w| w == name)
}

/// `name` told apart from what `taken` says is there: by the class it's of, else by a number.
fn settled(name: &str, class: Option<&str>, taken: &dyn Fn(&str) -> bool) -> Option<String> {
    let of = class.filter(|c| !name.contains(c)).map(|c| format!("{name}{c}"));
    of.into_iter().chain((2..100).map(|n| format!("{name}{n}"))).find(|n| !taken(n))
}

/// Rename in every source file, header and the record of the split at `folder`.
pub fn rename(folder: &Path, new: &Names) -> Result<Renamed, ToolError> {
    let mut rec = record(folder)?;
    let cpp = super::hybrid::split_is_cpp(folder);
    let mut files: Vec<(PathBuf, String, &'static Language)> = Vec::new();
    for p in [DRAFTS, "src", "include"].iter().flat_map(|d| files_in(&folder.join(d))).filter(|p| !p.ends_with("context.h")) {
        if let Some(l) = lookup::language_of(&p.to_string_lossy(), cpp) {
            files.push((p.clone(), read(&p)?, l));
        }
    }
    let mut out = Renamed::default();
    // One name for a thing, and one thing for a name.
    let present: BTreeSet<&str> = files.iter().flat_map(|(_, t, l)| words_in(t, l)).map(|w| w.1).collect();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    // The class each function is of, where that has a name of its own by now or gets one here.
    let mut classes: BTreeMap<&str, &str> = BTreeMap::new();
    if new.settle {
        for (_, t, l) in &files {
            let words = words_in(t, l);
            for (k, w) in words.iter().enumerate().skip(1) {
                let (at, class) = words[k - 1];
                if new.names.contains_key(w.1) && t.get(at + class.len()..w.0) == Some("::") {
                    let class = new.names.get(class).map_or(class, String::as_str);
                    if made_up(class, l).is_empty() {
                        classes.insert(w.1, class);
                    }
                }
            }
        }
    }
    for (old, name) in &new.names {
        let why = if old == name {
            continue;
        } else if !function_name_ok(name) || !symbol_ok(name) || reserved(name) {
            "it isn't a name"
        } else if !present.contains(old.as_str()) {
            "nothing is called that"
        } else if present.contains(name.as_str()) || taken.contains(name) {
            let there = |n: &str| present.contains(n) || taken.contains(n);
            if let Some(n) = settled(name, classes.get(old.as_str()).copied(), &there).filter(|_| new.settle) {
                taken.insert(n.clone());
                names.insert(old.clone(), n);
                continue;
            }
            "something else is already called that"
        } else {
            taken.insert(name.clone());
            names.insert(old.clone(), name.clone());
            continue;
        };
        out.refused.push((format!("{old} -> {name}"), why.to_string()));
    }
    let source_of_entry: BTreeMap<PathBuf, Vec<u64>> = rec.functions.iter().fold(BTreeMap::new(), |mut m, f| {
        m.entry(source_of(folder, f)).or_insert_with(Vec::new).push(f.entry);
        m
    });
    let symbols: BTreeMap<u64, String> = rec.functions.iter().map(|f| (f.entry, f.symbol.clone())).collect();
    let of_headers = |headers: bool| -> Vec<&str> {
        files.iter().filter(|f| f.2.taken_apart && f.0.starts_with(folder.join("include")) == headers).map(|f| f.1.as_str()).collect()
    };
    let known = if new.members.is_empty() && new.locals.is_empty() { Known::default() } else { known_of(&of_headers(true), &of_headers(false)) };
    let types = &known.types;
    let mut members: BTreeMap<&str, BTreeMap<&str, String>> = BTreeMap::new();
    for (of, given) in &new.members {
        let Some(has) = types.get(of) else {
            out.refused.push((of.clone(), "no type is called that".into()));
            continue;
        };
        let mut used: BTreeSet<String> = has.keys().cloned().collect();
        for (old, name) in given.iter().filter(|(o, n)| o != n) {
            let why = if !symbol_ok(name) || !name.chars().all(is_word) || reserved(name) {
                "it isn't a name"
            } else if !has.contains_key(old) {
                "the type has no such member"
            } else if let Some(name) = if used.contains(name) { settled(name, None, &|n| used.contains(n)).filter(|_| new.settle) } else { Some(name.clone()) }
            {
                used.insert(name.clone());
                members.entry(of).or_default().insert(old, name);
                continue;
            } else {
                "the type already has that member"
            };
            out.refused.push((format!("{of}.{old} -> {name}"), why.into()));
        }
    }
    out.names = names.len() + members.values().map(BTreeMap::len).sum::<usize>();
    for (path, text, language) in &files {
        let words = words_in(text, language);
        let mut at: BTreeMap<usize, (usize, &str)> = BTreeMap::new();
        for (i, w) in &words {
            if let Some(n) = names.get(*w) {
                at.insert(*i, (w.len(), n));
            }
        }
        let parts = if language.taken_apart { items(text) } else { Vec::new() };
        if !members.is_empty() && language.taken_apart {
            let own = if path.starts_with(folder.join("include")) { Known::default() } else { member_types(&[text]) };
            let known = View { own: &own, all: &known };
            for i in &parts {
                let (code, of) = (&text[i.start..i.end], type_name(&i.key));
                // One function at a time: a variable is its function's.
                let own: Vec<(usize, &str)> = words.iter().filter(|(k, _)| (i.start..i.end).contains(k)).map(|(k, w)| (k - i.start, *w)).collect();
                let within = of.filter(|_| i.kind == Kind::Declaration);
                if let Some(given) = within.and_then(|n| members.get(n)) {
                    for (k, w) in own.iter().filter(|(k, w)| given.contains_key(w) && declares(code, *k)) {
                        at.insert(i.start + k, (w.len(), &given[w]));
                    }
                }
                for (k, of) in accesses(code, &own, known, within) {
                    let Some((_, w)) = own.iter().find(|(a, _)| *a == k) else { continue };
                    if let Some(n) = members.get(of.as_str()).and_then(|m| m.get(w)) {
                        at.insert(i.start + k, (w.len(), n));
                    }
                }
            }
        }
        for entry in source_of_entry.get(path).into_iter().flatten() {
            let Some(given) = new.locals.get(entry) else { continue };
            let alone = is_draft(folder, path);
            let symbol = symbols.get(entry).map(String::as_str).unwrap_or_default();
            let ours = |k: usize| {
                alone || parts.iter().any(|i| i.kind == Kind::Definition && (i.start..i.end).contains(&k) && i.key.rsplit("::").next() == Some(symbol))
            };
            let used: BTreeSet<&str> = words.iter().map(|w| w.1).collect();
            for (old, name) in given.iter().filter(|(o, n)| o != n) {
                if !name.chars().all(is_word)
                    || !symbol_ok(name)
                    || reserved(name)
                    || used.contains(name.as_str())
                    || names.contains_key(old)
                    || taken.contains(name)
                    || types.contains_key(old)
                {
                    out.refused.push((
                        format!("{old} -> {name} in {entry:#x}"),
                        "it isn't a name, something there is already called that, or it's no variable".into(),
                    ));
                    continue;
                }
                for (i, w) in words.iter().filter(|(i, w)| *w == old.as_str() && ours(*i)) {
                    // Another thing's member can have a variable's name.
                    if !text[..*i].trim_end().ends_with("->") && !text[..*i].trim_end().ends_with('.') {
                        at.insert(*i, (w.len(), name));
                    }
                }
                out.names += 1;
            }
        }
        if !at.is_empty() {
            put(path, &replaced(text, &at))?;
        }
    }
    // The build finds a thing under the name it now has.
    for f in &mut rec.functions {
        f.symbol = in_record(&f.symbol, &names);
        f.copies = f.copies.iter().map(|(n, a)| (in_record(n, &names), *a)).collect();
    }
    rec.symbols = rec.symbols.iter().map(|(n, a)| (in_record(n, &names), *a)).collect();
    for (old, name) in &names {
        if let Some(a) = address_in_name(old).filter(|_| ["sub_", "DAT_", "FUN_"].iter().any(|p| old.starts_with(p))) {
            rec.symbols.entry(name.clone()).or_insert(a);
        }
    }
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    Ok(out)
}

/// Give members their new names where [`rename`] couldn't tell whose they were and the compiler
/// did: `wrong` has what it said of each function. How many lines changed.
pub fn mend(folder: &Path, new: &Names, wrong: &BTreeMap<u64, String>) -> Result<usize, ToolError> {
    let rec = record(folder)?;
    let mut changed = 0;
    for f in rec.functions.iter().filter(|f| wrong.contains_key(&f.entry)) {
        let path = source_of(folder, f);
        let mut lines: Vec<String> = read(&path)?.split('\n').map(str::to_string).collect();
        let mut any = false;
        for said in wrong[&f.entry].lines() {
            // `line 70: C2039: 'field_4' : is not a member of 'Fire'`
            let Some((at, rest)) = said.strip_prefix("line ").and_then(|s| s.split_once(": C2039: '")) else { continue };
            let Some((old, of)) = rest.split_once("' : is not a member of '").map(|(m, t)| (m, t.trim_end_matches('\''))) else { continue };
            let named = |t: &str| new.members.get(new.names.iter().find(|(_, n)| *n == t).map_or(t, |(o, _)| o.as_str())).and_then(|m| m.get(old));
            // One of a type built on that one, else the only one it can be.
            let mut all = new.members.values().filter_map(|m| m.get(old));
            let only = all.next().filter(|n| all.all(|x| x == *n));
            let (Some(name), Some(line)) = (named(of).or(only), at.parse::<usize>().ok().and_then(|n| lines.get_mut(n.wrapping_sub(1)))) else { continue };
            let found = [".", "->"].iter().find_map(|p| {
                line.match_indices(&format!("{p}{old}")).map(|(i, m)| (i + p.len(), i + m.len())).find(|(_, end)| !line[*end..].starts_with(is_word))
            });
            if let Some((from, end)) = found {
                line.replace_range(from..end, name);
                changed += 1;
                any = true;
            }
        }
        if any {
            put(&path, &lines.join("\n"))?;
        }
    }
    Ok(changed)
}

fn native_match_rename(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RenameParams = parse_params(params)?;
    let folder = folder_of(&p.folder)?;
    if p.names.len() > MAX_NAMES {
        return Err(ToolError::invalid(format!("Give at most {MAX_NAMES} names at once.")));
    }
    let locals = p.locals.into_iter().map(|(e, n)| Ok((address(&e)?, n))).collect::<Result<_, ToolError>>()?;
    let done = rename(&folder, &Names { names: p.names, members: p.members, locals, settle: false })?;
    let refused: Vec<Value> = done.refused.iter().map(|(n, why)| json!({"name": n, "why": why})).collect();
    Ok(ToolOutput::Value(json!({
        "summary": format!("Renamed {} things everywhere{}. Build it (native_reasm_hybrid) to see that no score fell.", done.names, if refused.is_empty() { String::new() } else { format!("; {} names were refused", refused.len()) }),
        "renamed": done.names,
        "refused": refused,
    })))
}

// ---- Grouping ----

/// What [`group`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Grouped {
    pub moved: Vec<u64>,
    /// Functions that stay where they were, each with why.
    pub left: Vec<(u64, String)>,
    pub headers: usize,
}

/// Move functions into the files named, with what each file's functions use most in its header.
pub fn group(folder: &Path, files: &BTreeMap<String, Vec<u64>>, about: &BTreeMap<String, String>) -> Result<Grouped, ToolError> {
    let mut rec = record(folder)?;
    let manifest = load_manifest(folder)?;
    let cpp = super::hybrid::split_is_cpp(folder);
    for f in files.keys() {
        let ok = f.strip_prefix("src/").is_some_and(|n| !n.is_empty() && n.chars().all(|c| is_word(c) || ".-".contains(c)));
        if !ok || !lookup::language_of(f, cpp).is_some_and(|l| l.taken_apart) {
            return Err(ToolError::invalid(format!(
                "{f:?} can't be a group: name a file straight under src/, in a language whose source can be moved (C or C++)."
            )));
        }
    }
    let mut done = Grouped::default();
    let shared = super::shared::text(folder);
    let shares: BTreeSet<String> = items(&shared).into_iter().filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd ")).map(|i| i.key).collect();
    let jumped_into = super::hybrid::jumped_into(folder, &manifest, &rec)?;
    let asm: BTreeMap<u64, &str> = manifest.functions.iter().map(|f| (f.entry, f.file.as_str())).collect();
    for (file, entries) in files {
        let target = folder.join(file);
        let mut text = match std::fs::read_to_string(&target) {
            Ok(t) => t,
            Err(_) => {
                let mark = lookup::language_of(file, cpp).and_then(|l| l.line_comments.first());
                let head =
                    about.get(file).zip(mark).map(|(a, m)| format!("{m} {}.\n\n", a.split_whitespace().collect::<Vec<_>>().join(" ").trim_end_matches('.')));
                head.unwrap_or_default() + "#include \"../include/context.h\"\n"
            }
        };
        if !text.contains(INCLUDE_LINE) {
            let after = text.find("include/context.h\"").and_then(|i| text[i..].find('\n').map(|n| i + n + 1)).unwrap_or(0);
            text.insert_str(after, &format!("{INCLUDE_LINE}\n"));
        }
        let mut entries = entries.clone();
        entries.sort_unstable();
        entries.dedup();
        for entry in entries {
            let Some(k) = rec.functions.iter().position(|f| f.entry == entry && f.from == "c") else {
                done.left.push((entry, "it isn't built from source".into()));
                continue;
            };
            let from = source_of(folder, &rec.functions[k]);
            if from == target {
                continue;
            }
            let draft = is_draft(folder, &from);
            // The compiler saw its callees in front of it, and one file can't have those twice.
            if draft && !rec.functions[k].copies.is_empty() {
                done.left.push((entry, "it is compiled with copies of the functions it calls in front of it".into()));
                continue;
            }
            // As a draft it is only set aside; anywhere else it would stop the build (FDNY's sub_401fb1).
            if draft && jumped_into.contains(&entry) {
                done.left.push((entry, "code built from assembly jumps into it, so it can't be built from source".into()));
                continue;
            }
            let source = read(&from)?;
            let source = if draft { super::first_pass::as_written(&source) } else { source };
            let symbol = rec.functions[k].symbol.clone();
            let parts = items(&source);
            let is_own = |i: &Item| i.kind == Kind::Definition && is_of(&i.key, &symbol);
            // A draft moves with all it has; from a file of many, only the function goes.
            let moves: Vec<&Item> = parts.iter().filter(|i| if draft { !source[i.start..i.end].contains("matched.h\"") } else { is_own(i) }).collect();
            if !moves.iter().any(|i| is_own(i)) {
                done.left.push((entry, format!("{} has no definition of {symbol}", from.display())));
                continue;
            }
            // Its own would stand beside the program's in the file.
            if let Some(i) = moves.iter().find(|i| i.kind == Kind::Declaration && shares.contains(&i.key)) {
                done.left.push((entry, format!("it has its own copy of {}, which the program shares", i.key)));
                continue;
            }
            let has = items(&text);
            let clash = moves.iter().find(|i| {
                i.kind != Kind::Directive
                    && has
                        .iter()
                        .any(|h| h.key == i.key && head_of(&text, h) == head_of(&source, i) && text[h.start..h.end].trim() != source[i.start..i.end].trim())
            });
            if let Some(c) = clash {
                done.left.push((entry, format!("{file} has another {}", c.key)));
                continue;
            }
            // One the formatter was kept off stays so where it goes.
            let as_it_is = |i: &Item| {
                let text = source[i.start..i.end].trim();
                if super::format::left_alone(&source, i.start) { super::format::guarded(text) } else { text.to_string() }
            };
            let new: Vec<String> =
                moves.iter().filter(|i| !has.iter().any(|h| h.key == i.key && head_of(&text, h) == head_of(&source, i))).map(|i| as_it_is(i)).collect();
            // In place of its line for the assembly, or after the rest.
            let stub = asm.get(&entry).and_then(|a| has.iter().find(|h| h.kind == Kind::AsmStub && h.key == *a).cloned());
            let body = new.join("\n\n");
            match stub {
                Some(s) => text.replace_range(s.start..s.end, &body),
                None => text = format!("{}\n\n{body}\n", text.trim_end()),
            }
            if !draft {
                let gone: Vec<Item> = moves.into_iter().cloned().collect();
                put(&from, &without(&source, &gone))?;
            }
            if let Some(a) = asm.get(&entry) {
                drop_stub(folder, a, &target)?;
            }
            rec.functions[k].source = target.display().to_string();
            // Its file's other functions make no difference to it.
            rec.functions[k].alone = true;
            done.moved.push(entry);
        }
        put(&target, &text)?;
    }
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    done.headers = headers(folder, &rec)?;
    Ok(done)
}

/// Take a function's line for its assembly out of the split's other files.
fn drop_stub(folder: &Path, asm: &str, but: &Path) -> Result<(), ToolError> {
    let line = format!("{}(\"{asm}\")", super::hybrid::SPLIT_ASM_MACRO);
    for p in files_in(&folder.join("src")).into_iter().filter(|p| p != but) {
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        if text.contains(&line) {
            let gone: Vec<Item> = items(&text).into_iter().filter(|i| i.kind == Kind::AsmStub && i.key == asm).collect();
            put(&p, &without(&text, &gone))?;
        }
    }
    Ok(())
}

/// Take [`TYPES`] apart: each declaration goes to the header of the file that uses it most, and
/// stays when none does or when headers would each need the other first. How many were written.
fn headers(folder: &Path, rec: &Record) -> Result<usize, ToolError> {
    let base = folder.join(TYPES);
    let Ok(text) = std::fs::read_to_string(&base) else { return Ok(0) };
    let cpp = super::hybrid::split_is_cpp(folder);
    let mut uses: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let sources: BTreeSet<PathBuf> = rec.functions.iter().map(|f| source_of(folder, f)).filter(|p| p.starts_with(folder.join("src"))).collect();
    for p in &sources {
        let Some(l) = lookup::language_of(&p.to_string_lossy(), cpp) else { continue };
        let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        for (_, w) in words_in(&read(p)?, l) {
            *uses.entry(w.to_string()).or_default().entry(stem.clone()).or_default() += 1;
        }
    }
    let parts: Vec<(String, String)> = items(&text)
        .into_iter()
        .filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd "))
        .map(|i| (i.key.clone(), text[i.start..i.end].trim().to_string()))
        .collect();
    let names: BTreeSet<String> = parts.iter().filter_map(|(k, _)| type_name(k)).map(str::to_string).collect();
    // Those named there and nowhere defined stay named.
    let mut named = names.clone();
    named.extend(items(&text).iter().filter_map(|i| type_name(i.key.strip_prefix("fwd ")?).map(str::to_string)));
    let reserved = ["matched", "context", "types", "inline"];
    let mut home: Vec<Option<String>> = parts
        .iter()
        .map(|(k, _)| {
            let name = k.rsplit(' ').next().unwrap_or(k);
            uses.get(name).and_then(|u| u.iter().max_by_key(|(_, n)| **n)).map(|(s, _)| s.clone()).filter(|s| !reserved.contains(&s.as_str()))
        })
        .collect();
    let called = |k: &str| k.rsplit(' ').next().unwrap_or(k).to_string();
    let mut at: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, (k, _)) in parts.iter().enumerate() {
        at.entry(called(k)).or_default().push(i);
    }
    let cpp_words = lookup::language("C++").map(|l| parts.iter().map(|(_, t)| words_of(t, l)).collect::<Vec<_>>()).unwrap_or_default();
    // What each needs before it: the types it holds whole, and with code of its own all that uses.
    let needs: Vec<Vec<usize>> = parts
        .iter()
        .enumerate()
        .map(|(i, (_, t))| {
            let code = t.split_once('{').is_some_and(|(_, b)| b.contains('{'));
            let used: Vec<&String> = if code { cpp_words.get(i).into_iter().flatten().collect() } else { wholes(t, &names) };
            used.into_iter().filter_map(|n| at.get(n)).flatten().copied().filter(|j| *j != i).collect()
        })
        .collect();
    // What types.h keeps, it needs whole; and a header that would need itself gives up what does.
    loop {
        let mut moved = false;
        for i in 0..parts.len() {
            if home[i].is_none() {
                for j in &needs[i] {
                    moved |= home[*j].take().is_some();
                }
            }
        }
        let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for i in 0..parts.len() {
            for j in &needs[i] {
                if let (Some(a), Some(b)) = (&home[i], &home[*j])
                    && a != b
                {
                    edges.entry(a.clone()).or_default().insert(b.clone());
                }
            }
        }
        let reaches = |from: &str, to: &str| {
            let (mut seen, mut todo) = (BTreeSet::new(), vec![from.to_string()]);
            while let Some(n) = todo.pop() {
                for m in edges.get(&n).into_iter().flatten() {
                    if m == to {
                        return true;
                    }
                    if seen.insert(m.clone()) {
                        todo.push(m.clone());
                    }
                }
            }
            false
        };
        if let Some((_, j)) = (0..parts.len())
            .flat_map(|i| needs[i].iter().map(move |j| (i, *j)))
            .find(|(i, j)| matches!((&home[*i], &home[*j]), (Some(a), Some(b)) if a != b && reaches(b, a)))
        {
            home[j] = None;
            moved = true;
        }
        if !moved {
            break;
        }
    }
    let order: BTreeSet<&String> = home.iter().flatten().collect();
    let write_one = |name: &str, own: &[usize], needed: &BTreeSet<&String>, first: bool| -> Result<(), ToolError> {
        let guard = guard_of(&format!("{name}.h"));
        let mut out = format!("#ifndef {guard}\n#define {guard}\n\n");
        if first {
            for n in &named {
                out.push_str(&format!("struct {n};\n"));
            }
        } else {
            out.push_str("#include \"types.h\"\n");
        }
        for n in needed {
            out.push_str(&format!("#include \"{n}.h\"\n"));
        }
        for i in own {
            out.push_str(&format!("\n{}\n", parts[*i].1));
        }
        out.push_str("\n#endif\n");
        put(&folder.join("include").join(format!("{name}.h")), &out)
    };
    // A header a run before wrote is added to, not written over.
    if order.iter().any(|n| folder.join("include").join(format!("{n}.h")).exists()) {
        let mut shared = Shared::open(folder);
        for n in &order {
            let own: Vec<(String, String)> = parts.iter().zip(&home).filter(|(_, h)| h.as_ref() == Some(*n)).map(|(p, _)| p.clone()).collect();
            shared.merge(&own);
        }
        shared.write(folder).map_err(ToolError::invalid)?;
        return Ok(0);
    }
    let base_own: Vec<usize> = (0..parts.len()).filter(|i| home[*i].is_none()).collect();
    write_one("types", &base_own, &BTreeSet::new(), true)?;
    for n in &order {
        let own: Vec<usize> = (0..parts.len()).filter(|i| home[*i].as_ref() == Some(*n)).collect();
        let needed: BTreeSet<&String> = own.iter().flat_map(|i| &needs[*i]).filter_map(|j| home[*j].as_ref()).filter(|h| h != n).collect();
        write_one(n, &own, &needed, false)?;
    }
    let first = folder.join(HEADER);
    let matched = std::fs::read_to_string(&first).unwrap_or_default();
    let lines: String = order.iter().map(|n| format!("#include \"{n}.h\"\n")).filter(|l| !matched.contains(l.as_str())).collect();
    let after = matched.find("\"types.h\"\n").map_or(0, |i| i + 10);
    put(&first, &format!("{}{lines}{}", &matched[..after], &matched[after..]))?;
    Ok(order.len())
}

fn native_match_group(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: GroupParams = parse_params(params)?;
    let folder = folder_of(&p.folder)?;
    let files = p.files.iter().map(|(f, e)| Ok((f.clone(), e.iter().map(|a| address(a)).collect::<Result<Vec<_>, _>>()?))).collect::<Result<_, ToolError>>()?;
    let done = group(&folder, &files, &p.about)?;
    let left: Vec<Value> = done.left.iter().map(|(e, why)| json!({"entry": format!("{e:#x}"), "why": why})).collect();
    Ok(ToolOutput::Value(json!({
        "summary": format!("Moved {} functions into {} files, with {} headers; {} stay where they were. Build it (native_reasm_hybrid) to see that no score fell.", done.moved.len(), files.len(), done.headers, left.len()),
        "moved": done.moved.len(),
        "left": left,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "struct Class_10;\nstruct Class_20;\nstruct Class_10 { int field_0; int unknown_4[2]; Class_20* field_c; void sub_00001000(int); };\nstruct Class_20 { float field_0; };\nextern int DAT_00004000;\n\nvoid Class_10::sub_00001000(int a1)\n{\n    Class_20* i2;\n    i2 = this->field_c;\n    i2->field_0 = 1.0f;\n    Class_20 o3;\n    o3.field_0 = 2.0f;\n    this->field_0 = a1 + DAT_00004000;\n}\n";
    const SECOND: &str = "struct Class_10;\nstruct Class_10 { int unknown_0[1]; char field_4; char unknown_5[3]; int unknown_8[2]; void sub_00001000(int); };\n\nint sub_00002000(Class_10* a1)\n{\n    /* field_4 */\n    a1->sub_00001000(3);\n    return ((Class_10*)((int)a1))->field_4 == 4;\n}\n";

    /// A split with two drafts from the first pass, and its lines for their assembly.
    fn split() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("match");
        for dir in ["first_pass", "src", "include"] {
            std::fs::create_dir_all(f.join(dir)).unwrap();
        }
        let function = |e: u64, n: &str| json!({"entry": e, "name": format!("sub_{e:x}"), "source": f.join("first_pass").join(format!("{e:08x}.cpp")), "symbol": n, "from": "c"});
        let rec = json!({"version": 1, "compiler": {"family": "msvc", "program": "cl", "runs_in": "host"}, "flags": [], "flags_from": "",
            "symbols": {"?sub_00001000@Class_10@@QAEXPAVClass_20@@@Z": 0x1000}, "functions": [function(0x1000, "sub_00001000"), function(0x2000, "sub_00002000")]});
        std::fs::write(f.join("hybrid.json"), rec.to_string()).unwrap();
        let own = |e: u64| json!({"name": format!("sub_{e:x}"), "entry": e, "file_offset": 0, "end": e + 16, "file": format!("asm/{e:x}.s"), "insns": 4, "as_bytes": 0, "data_bytes": 0});
        let m = json!({"version": super::super::MANIFEST_VERSION, "program": "game.exe", "original_sha256": "", "processor": "x86", "file_len": 0,
            "assembler": {"kind": "clang", "program": "clang", "runs_in": "host", "args": []}, "linker": "", "objcopy": "", "units": [], "moved_units": ["build-moved/all.o"], "as_bytes": [], "functions": [own(0x1000), own(0x2000)]});
        std::fs::create_dir_all(f.join("asm")).unwrap();
        for e in [0x1000, 0x2000] {
            std::fs::write(f.join(format!("asm/{e:x}.s")), format!("\t.globl L_{e:x}\nL_{e:x}:\n/* {e:x} */\tret\n")).unwrap();
        }
        std::fs::write(f.join("reasm.json"), m.to_string()).unwrap();
        std::fs::write(f.join("first_pass/00001000.cpp"), FIRST).unwrap();
        std::fs::write(f.join("first_pass/00002000.cpp"), SECOND).unwrap();
        std::fs::write(f.join("src/all.cpp"), "#include \"../include/context.h\"\n\nINCLUDE_ASM(\"asm/1000.s\");\n\nINCLUDE_ASM(\"asm/2000.s\");\n").unwrap();
        (d, f)
    }

    fn text(f: &Path, n: &str) -> String {
        std::fs::read_to_string(f.join(n)).unwrap()
    }

    #[test]
    fn a_function_goes_with_the_comment_above_it() {
        let text = "int g;\n\n// Not about it.\n\n// Counts up,\n/* and\n   on. */\nint f(int a)\n{\n    return a + 1;\n}\n";
        let r = commented(text, "f").unwrap();
        assert!(text[r.clone()].starts_with("// Counts up,\n/* and") && text[r].ends_with('}'));
    }

    #[test]
    fn drafts_come_to_share_one_whole_type() {
        let (_d, f) = split();
        let done = share(&f, &BTreeSet::new()).unwrap();
        assert_eq!((done.functions, done.own.len()), (2, 0), "{done:?}");
        let types = text(&f, TYPES);
        // What each draft knew, at its place, and the same size as before.
        assert!(types.contains("int field_0;\n    char field_4;\n    char unknown_5[7];\n    Class_20* field_c;\n"), "{types}");
        assert_eq!(types.matches("struct Class_10 {").count(), 1);
        let first = text(&f, "first_pass/00001000.cpp");
        assert!(first.starts_with(INCLUDE_LINE) && !first.contains("struct ") && first.contains("i2->field_0 = 1.0f;"), "{first}");
        // One that needs its own copies gets them back.
        share(&f, &[0x2000].into()).unwrap();
        assert_eq!(text(&f, "first_pass/00002000.cpp"), SECOND);
    }

    /// Each tidying step on a real split, one a run, for the compiler to be tried on what it leaves.
    /// CRAFT_ANYTHING_TIDY_STEP: share (with the functions in `leave.txt` left out), rename (every
    /// made-up name another of the same length and kind), format or group (as the split has them).
    #[test]
    #[ignore = "live: needs a split with drafts from a first pass; set CRAFT_ANYTHING_TIDY_SPLIT to a copy's folder and CRAFT_ANYTHING_TIDY_STEP"]
    fn live_a_real_split_is_tidied() {
        let folder = PathBuf::from(std::env::var("CRAFT_ANYTHING_TIDY_SPLIT").unwrap());
        let cpp = lookup::language("C++").unwrap();
        match std::env::var("CRAFT_ANYTHING_TIDY_STEP").unwrap().as_str() {
            "share" => {
                let list = std::fs::read_to_string(folder.join("leave.txt")).unwrap_or_default();
                let done = share(&folder, &list.split_whitespace().map(|e| address(e).unwrap()).collect()).unwrap();
                println!("{} functions, {} declarations, {} names their own", done.functions, done.declarations, done.own.len());
            }
            "rename" => {
                let mut new = Names::default();
                let texts: Vec<String> = [DRAFTS, "src", "include"]
                    .iter()
                    .flat_map(|d| files_in(&folder.join(d)))
                    .filter(|p| !p.ends_with("context.h"))
                    .map(|p| read(&p).unwrap())
                    .collect();
                let kinds = [("sub_", "Do_"), ("DAT_", "g_"), ("Class_", "Type_"), ("Data_", "Rec_")];
                for n in texts.iter().flat_map(|t| made_up(t, cpp)) {
                    if let Some((p, q)) = kinds.iter().find(|(p, _)| n.starts_with(p)) {
                        new.names.insert(n.clone(), format!("{q}{}", &n[p.len()..]));
                    }
                }
                for (of, has) in member_types(&texts.iter().map(String::as_str).collect::<Vec<_>>()).types {
                    let given: BTreeMap<String, String> = has.keys().filter_map(|m| Some((m.clone(), format!("m_{}", m.strip_prefix("field_")?)))).collect();
                    new.members.insert(of, given);
                }
                for f in record(&folder).unwrap().functions {
                    let t = read(&source_of(&folder, &f)).unwrap();
                    let own = made_up(&t, cpp).into_iter().filter(|n| n.len() < 5).map(|n| (n.clone(), format!("v_{n}")));
                    new.locals.insert(f.entry, own.collect());
                }
                let done = rename(&folder, &new).unwrap();
                println!("{} renamed, {} refused: {:?}", done.names, done.refused.len(), done.refused.iter().take(6).collect::<Vec<_>>());
            }
            "format" => {
                println!("{:?}", super::super::format::format(&folder, &(std::sync::Arc::new(|| false) as craft_anything_platform::process::Cancel)).unwrap())
            }
            "group" => {
                let mut files: BTreeMap<String, Vec<u64>> = BTreeMap::new();
                let list = std::fs::read_to_string(folder.join("leave.txt")).unwrap_or_default();
                let own: BTreeSet<u64> = list.split_whitespace().map(|e| address(e).unwrap()).collect();
                for (e, _, _, place) in super::super::stages::listed(&folder).into_iter().filter(|l| !own.contains(&l.0)) {
                    files.entry(if place.is_empty() || !place.ends_with(".cpp") { "src/Program.cpp".into() } else { place }).or_default().push(e);
                }
                let done = group(&folder, &files, &BTreeMap::new()).unwrap();
                println!(
                    "{} moved into {} files, {} headers, {} left: {:?}",
                    done.moved.len(),
                    files.len(),
                    done.headers,
                    done.left.len(),
                    done.left.iter().take(6).collect::<Vec<_>>()
                );
            }
            other => panic!("no step {other}"),
        }
    }

    /// Members were left with their old names where they're reached through a base, a global, what a
    /// function gives back or a cast, and one name for two classes' members gave both the same.
    #[test]
    fn a_member_is_renamed_whatever_it_is_reached_through() {
        let (_d, f) = split();
        std::fs::write(f.join("include/types.h"), "struct Base { int field_0; int then_1(int); };\nstruct Made : Base { int more[2]; };\nstruct Other { int field_0; int then_1(int); };\nextern Made g_made;\nOther* Find(int);\n").unwrap();
        let body = "int Base::then_1(int a)\n{\n    return this->field_0;\n}\n\nint sub_00001000(int a)\n{\n    Made m;\n    m.field_0 = g_made.field_0 + Find(3)->field_0 + ((Base*)a)->field_0 + Find(strlen(\") (\"))->field_0;\n    return m.then_1(1) + Find(4)->then_1(2);\n}\n";
        std::fs::write(f.join("first_pass/00001000.cpp"), body).unwrap();
        let of = |o: &str, n: &str, m: &str| (o.to_string(), [("field_0".to_string(), n.to_string()), ("then_1".to_string(), m.to_string())].into());
        rename(&f, &Names { members: [of("Base", "heat", "Spread"), of("Other", "depth", "Sink")].into(), ..Names::default() }).unwrap();
        let now = text(&f, "first_pass/00001000.cpp");
        assert!(now.contains("m.heat = g_made.heat + Find(3)->depth + ((Base*)a)->heat + Find(strlen(\") (\"))->depth;"), "{now}");
        assert!(now.contains("int Base::Spread(int a)") && now.contains("m.Spread(1) + Find(4)->Sink(2)"), "{now}");
        assert!(text(&f, "include/types.h").contains("struct Other { int depth; int Sink(int); };"));
    }

    #[test]
    fn a_name_that_is_taken_is_told_apart_and_a_word_of_the_language_is_none() {
        let (_d, f) = split();
        let names = [("Class_10", "Fire"), ("sub_00001000", "Update"), ("sub_00002000", "Update"), ("DAT_00004000", "short")];
        let all = Names { names: names.map(|(o, n)| (o.to_string(), n.to_string())).into(), settle: true, ..Names::default() };
        let done = rename(&f, &all).unwrap();
        assert_eq!((done.names, done.refused.len()), (3, 1), "{done:?}");
        let (one, two) = (text(&f, "first_pass/00001000.cpp"), text(&f, "first_pass/00002000.cpp"));
        assert!(one.contains("void Fire::Update(int a1)") && two.contains("int Update2(Fire* a1)") && two.contains("a1->Update(3)"), "{one}{two}");
        // Without being asked to, it's refused.
        let again = Names { names: [("Class_20".to_string(), "Fire".to_string())].into(), ..Names::default() };
        assert_eq!(rename(&f, &again).unwrap().refused.len(), 1);
    }

    #[test]
    fn what_the_compiler_says_of_a_member_is_put_right() {
        let (_d, f) = split();
        let new = Names { members: [("Class_10".to_string(), [("field_4".to_string(), "heat".to_string())].into())].into(), ..Names::default() };
        let line = SECOND.lines().position(|l| l.contains("->field_4 == 4")).unwrap() + 1;
        let wrong = [(0x2000, format!("line {line}: C2039: 'field_4' : is not a member of 'Class_10'"))].into();
        assert_eq!(mend(&f, &new, &wrong).unwrap(), 1);
        assert!(text(&f, "first_pass/00002000.cpp").contains("->heat == 4"));
    }

    /// Each draft had a copy of what a type's own inline functions do, and two in one file clashed.
    #[test]
    fn inline_functions_of_a_shared_type_are_shared_too() {
        let (_d, f) = split();
        let inline =
            "struct Made_10 { int w; __forceinline Made_10(int); __forceinline Made_10(char*); };\n__forceinline Made_10::Made_10(int a)\n{\n    w = a;\n}\n";
        std::fs::write(f.join("first_pass/00001000.cpp"), format!("{inline}{FIRST}")).unwrap();
        std::fs::write(f.join("first_pass/00002000.cpp"), format!("{inline}{SECOND}")).unwrap();
        share(&f, &BTreeSet::new()).unwrap();
        assert_eq!(text(&f, INLINE).matches("Made_10::Made_10(int a)").count(), 1);
        assert!(!text(&f, "first_pass/00002000.cpp").contains("Made_10::Made_10"));
        let (types, inline) = (text(&f, HEADER).find("types.h").unwrap(), text(&f, HEADER).find("inline.h").unwrap());
        assert!(types < inline, "after all it uses");
        // They're still there when each file has a header of its own.
        group(&f, &[("src/Fire.cpp".to_string(), vec![0x1000, 0x2000])].into(), &BTreeMap::new()).unwrap();
        assert!(text(&f, INLINE).contains("Made_10::Made_10(int a)"));
    }

    /// A draft left out of the sharing kept a copy of everything, though only one of its types was
    /// another than the others'.
    #[test]
    fn a_draft_left_out_shares_what_it_can() {
        let (_d, f) = split();
        let second = SECOND
            .replace("void sub_00001000(int); };", "void sub_00001000(int); int sub_00003000(Class_30*); };\nstruct Class_30;\nstruct Helper { int w; };")
            .replace("int sub_00002000", "char sub_00002000");
        std::fs::write(f.join("first_pass/00001000.cpp"), format!("void sub_00002000(Class_10*);\n{FIRST}")).unwrap();
        std::fs::write(f.join("first_pass/00002000.cpp"), &second).unwrap();
        share(&f, &[0x2000].into()).unwrap();
        assert_eq!(join(&f, &[0x2000].into()).unwrap(), [0x2000].into());
        let (types, now) = (text(&f, TYPES), text(&f, "first_pass/00002000.cpp"));
        assert!(types.contains("int sub_00003000(Class_30*);") && types.contains("struct Class_30;"), "{types}");
        assert!(types.contains("char sub_00002000(Class_10*);"), "what it gives back is as it's defined: {types}");
        assert!(now.starts_with(INCLUDE_LINE) && !now.contains("struct Class_10") && now.contains("struct Helper { int w; };"), "{now}");
        own_again(&f, &[0x2000].into()).unwrap();
        assert_eq!(text(&f, "first_pass/00002000.cpp"), second);
    }

    /// A helper whose code is outside it went into the header without that code, and FDNY's 60 such
    /// functions didn't link.
    #[test]
    fn a_helper_stays_with_the_function_that_made_it_up() {
        let (_d, f) = split();
        let helped = format!("struct R_2 {{ int w; R_2(int); }};\nR_2::R_2(int a)\n{{\n    w = a;\n}}\n{SECOND}");
        std::fs::write(f.join("first_pass/00002000.cpp"), helped).unwrap();
        share(&f, &BTreeSet::new()).unwrap();
        assert!(!text(&f, TYPES).contains("R_2(int)") && text(&f, "first_pass/00002000.cpp").contains("struct R_2 { int w; R_2(int); };"));
        assert!(text(&f, TYPES).contains("void sub_00001000(int);"), "a type is no helper for having its own function defined");
    }

    /// FDNY's drafts disagreed on what 200 member functions give back, and no file with their
    /// shared type compiled.
    #[test]
    fn a_member_function_is_declared_as_it_is_defined() {
        let (_d, f) = split();
        std::fs::write(f.join("first_pass/00002000.cpp"), SECOND.replace("void sub_00001000(int);", "int sub_00001000( int );")).unwrap();
        share(&f, &BTreeSet::new()).unwrap();
        let types = text(&f, TYPES);
        assert!(types.contains("void sub_00001000(int);") && types.matches("sub_00001000").count() == 1, "{types}");
    }

    #[test]
    fn drafts_that_disagree_keep_their_own() {
        let (_d, f) = split();
        std::fs::write(f.join("first_pass/00002000.cpp"), SECOND.replace("int unknown_0[1]", "float field_0")).unwrap();
        let done = share(&f, &BTreeSet::new()).unwrap();
        assert_eq!(done.own, ["Class_10"]);
        assert!(text(&f, "first_pass/00002000.cpp").contains("float field_0"));
    }

    #[test]
    fn a_thing_has_one_name_everywhere() {
        let (_d, f) = split();
        share(&f, &BTreeSet::new()).unwrap();
        let pairs = |v: &[(&str, &str)]| v.iter().map(|(a, b)| ((*a).to_string(), (*b).to_string())).collect::<BTreeMap<_, _>>();
        let names = Names {
            names: pairs(&[("Class_10", "Fire"), ("Class_20", "Smoke"), ("sub_00001000", "Heat"), ("DAT_00004000", "Smoke"), ("sub_00002000", "2x")]),
            members: [("Class_10".to_string(), pairs(&[("field_0", "heat"), ("field_4", "lit"), ("field_c", "smoke")]))].into(),
            locals: [(0x1000, pairs(&[("i2", "above"), ("a1", "by")]))].into(),
            settle: false,
        };
        let done = rename(&f, &names).unwrap();
        assert_eq!(done.refused.len(), 2, "a name twice and one that is none: {done:?}");
        let (first, second, types) = (text(&f, "first_pass/00001000.cpp"), text(&f, "first_pass/00002000.cpp"), text(&f, TYPES));
        // The other type's field_0 isn't this one's.
        assert!(
            first.contains("void Fire::Heat(int by)")
                && first.contains("above = this->smoke;\n    above->field_0 = 1.0f;\n    Smoke o3;\n    o3.field_0 = 2.0f;\n    this->heat = by"),
            "{first}"
        );
        assert!(second.contains("a1->Heat(3)") && second.contains("((Fire*)((int)a1))->lit == 4") && second.contains("/* field_4 */"), "{second}");
        assert!(types.contains("Smoke* smoke;") && types.contains("float field_0;"), "{types}");
        let rec = record(&f).unwrap();
        assert_eq!(rec.functions[0].symbol, "Heat");
        assert_eq!(rec.symbols["?Heat@Fire@@QAEXPAVSmoke@@@Z"], 0x1000, "the compiler's name for it too");
        assert_eq!(rec.symbols["Heat"], 0x1000, "its address no longer in its name");
    }

    #[test]
    fn a_comment_about_the_work_goes_and_one_about_the_code_stays() {
        let cpp = lookup::language_of("a.cpp", true).unwrap();
        let text =
            "// Turns it.\nvoid f()\n{\n    // Let's look at `sub_496d00`:\n    // it takes two\n    a = 1; // one\n    // Twice as fast.\n    b();\n}\n";
        assert_eq!(without_thoughts(text, cpp), "// Turns it.\nvoid f()\n{\n    a = 1; // one\n    // Twice as fast.\n    b();\n}\n");
    }

    #[test]
    fn names_made_up_from_numbers_are_told_from_real_ones() {
        let cpp = lookup::language("C++").unwrap();
        let text = "Data_00000000_585 *o2; void Fire::sub_0045fb90(int a1) { this->field_2f0 = DAT_00502b04; log2(a1, \"i9\"); Class_Room r; i++; }";
        assert_eq!(made_up(text, cpp), ["DAT_00502b04", "Data_00000000_585", "a1", "field_2f0", "o2", "sub_0045fb90"]);
    }

    /// FDNY's shared types have code of their own, whose members were left as they were.
    #[test]
    fn a_types_own_code_has_its_members_new_names() {
        let (_d, f) = split();
        std::fs::write(f.join(TYPES), "struct Class_20 { int field_0; };\nstruct Class_10 { Class_20* field_0; int field_4; int Get(int field_4) { return this->field_0->field_0 + this->field_4; } };\n").unwrap();
        let one = |a: &str, b: &str| BTreeMap::from([(a.to_string(), b.to_string())]);
        rename(
            &f,
            &Names {
                members: [("Class_10".to_string(), one("field_0", "smoke")), ("Class_20".to_string(), one("field_0", "heat"))].into(),
                locals: [(0x1000, one("Class_20", "x"))].into(),
                ..Names::default()
            },
        )
        .unwrap();
        let (types, first) = (text(&f, TYPES), text(&f, "first_pass/00001000.cpp"));
        assert!(first.contains("Class_20 o3;\n    o3.heat = 2.0f;"), "a variable's name can end in a number, and a type is no variable: {first}");
        assert!(
            types.contains("struct Class_20 { int heat; }")
                && types.contains("{ Class_20* smoke; int field_4; int Get(int field_4) { return this->smoke->heat + this->field_4; }"),
            "{types}"
        );
    }

    /// FDNY's shared types with code of their own came before what that code uses, and nothing built.
    #[test]
    fn a_type_with_code_has_what_it_uses_before_it() {
        let (_d, f) = split();
        share(&f, &BTreeSet::new()).unwrap();
        let types = text(&f, TYPES)
            .replace("struct Class_20 {", "struct Helper { void Set(Unknown*) { DAT_00004000 = 1; } };\nstruct Class_20 {")
            .replace("struct Class_10;", "struct Unknown;\nstruct Class_10;");
        std::fs::write(f.join(TYPES), types).unwrap();
        group(&f, &[("src/Fire.cpp".to_string(), vec![0x1000, 0x2000])].into(), &BTreeMap::new()).unwrap();
        // Nothing uses the helper, so it stays, and what it uses with it.
        assert!(
            text(&f, TYPES).contains("struct Unknown;")
                && text(&f, TYPES).contains("extern int DAT_00004000;")
                && !text(&f, "include/Fire.h").contains("DAT_00004000"),
            "{}",
            text(&f, TYPES)
        );
    }

    #[test]
    fn functions_that_belong_together_go_in_one_file_with_a_header() {
        let (_d, f) = split();
        share(&f, &BTreeSet::new()).unwrap();
        let before = Snapshot::take(&f).unwrap();
        let done = group(&f, &[("src/Fire.cpp".to_string(), vec![0x2000, 0x1000])].into(), &BTreeMap::new()).unwrap();
        assert_eq!((done.moved.len(), done.left.len(), done.headers), (2, 0, 1), "{done:?}");
        let fire = text(&f, "src/Fire.cpp");
        assert!(fire.find("Class_10::sub_00001000").unwrap() < fire.find("int sub_00002000").unwrap(), "the program's order: {fire}");
        assert!(!text(&f, "src/all.cpp").contains("INCLUDE_ASM"), "each function is in one place");
        assert!(text(&f, "include/Fire.h").contains("struct Class_10 {") && text(&f, HEADER).contains("#include \"Fire.h\""));
        assert!(record(&f).unwrap().functions.iter().all(|x| x.alone && x.source.ends_with("Fire.cpp")));
        assert!(Shared::open(&f).text().contains("extern int DAT_00004000;"), "read with the rest");
        before.put_back().unwrap();
        assert!(!f.join("src/Fire.cpp").exists() && text(&f, "src/all.cpp").contains("INCLUDE_ASM"));
    }
}

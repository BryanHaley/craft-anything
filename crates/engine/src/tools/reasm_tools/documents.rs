//! `native_match_document`: what someone who opens the rebuilt source needs beside it, written from
//! the split's own record: a README (what it is, how it's built and checked, which file has what, how
//! to read it), names.csv (every name and the address it stands for) and MATCHING.md (how near each
//! function is, and why those that aren't there differ).
//!
//! Each is written again whenever it is asked for, so none goes out of date; a file by one of these
//! names that a person wrote is left alone.

use super::hybrid::{Function, RECORD, load_manifest, load_record};
use super::roadmap::read_scores;
use super::write;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const DOCUMENT_TOOL: &str = "native_match_document";
/// What says a file is one of these.
const OURS: &str = "Written by Craft Anything from the project's record; it is written again as the project goes on.";
/// What each source file is about, kept for the README.
pub const ABOUT: &str = "about.json";

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: DOCUMENT_TOOL,
        title: "Write the source's documents",
        summary: "In instruction matching, write what goes beside a split's rebuilt source, from its own record: README.md (what it is, how to build and check it, which file has what, how to read it), names.csv (every function and global with its address, file and score) and MATCHING.md (how near the functions are and what is left in the others). `about` {\"src/Fire.cpp\": \"How fire spreads\"} says what files are about, for the README. Run it after functions were renamed or moved. A file of these names that a person wrote is left alone.",
        beginner: "Writes a guide to the rebuilt source code.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<DocumentParams>,
        run: native_match_document,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// What each source file is about, in a line; those given before are kept.
    #[serde(default)]
    pub about: BTreeMap<String, String>,
}

/// What each source file is about, by its path in the split's folder.
pub fn about(folder: &Path) -> BTreeMap<String, String> {
    std::fs::read(folder.join(ABOUT)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn cell(s: &str) -> String {
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

fn within(folder: &Path, source: &str) -> String {
    let p = PathBuf::from(source);
    p.strip_prefix(folder).unwrap_or(&p).display().to_string().replace('\\', "/")
}

/// The kinds of difference [`craft_anything_analysis::insn_match::wall`] tells, as a person reads them.
const KINDS: &[(&str, &str)] = &[
    ("registers", "The same instructions with other registers. The order of the variables, or one more or fewer, decides it"),
    ("stack", "The same instructions with the variables elsewhere on the stack"),
    ("order", "The same instructions in another order"),
    ("operands", "Another number, member or global in places"),
    ("width", "A type of another size or sign"),
    ("calls", "Other calls, or a function the compiler put inline"),
    ("branches", "Another shape of its conditions and loops"),
    ("instructions", "Something written another way: a value worked out again, or kept"),
];

/// Write them. The files written.
pub fn write_all(folder: &Path, new: &BTreeMap<String, String>) -> Result<Vec<String>, ToolError> {
    let rec = load_record(folder)?.ok_or_else(|| ToolError::invalid(format!("There's no {RECORD} yet (native_reasm_hybrid).")))?;
    let m = load_manifest(folder)?;
    let scores = read_scores(folder);
    let mut subjects = about(folder);
    if !new.is_empty() {
        subjects.extend(new.iter().map(|(f, a)| (f.clone(), a.split_whitespace().collect::<Vec<_>>().join(" "))));
        write(&folder.join(ABOUT), &serde_json::to_vec_pretty(&subjects).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    }
    let sizes: BTreeMap<u64, u64> = m.functions.iter().map(|f| (f.entry, f.end.saturating_sub(f.entry))).collect();
    let mut functions: Vec<&Function> = rec.functions.iter().filter(|f| f.from == "c").collect();
    functions.sort_by_key(|f| f.entry);
    let program = Path::new(&m.program).file_name().map_or_else(|| m.program.clone(), |n| n.to_string_lossy().into_owned());

    let mut names = String::from("kind,name,address,size,file,instructions matching,out of\n");
    let mut files: BTreeMap<String, usize> = BTreeMap::new();
    let (mut bands, mut kinds) = ([0usize; 11], BTreeMap::<&str, usize>::new());
    let (mut matched, mut out_of) = (0u64, 0u64);
    for f in &functions {
        let file = within(folder, &f.source);
        let s = scores.get(&format!("{:#x}", f.entry));
        let (a, b) = s.map_or((0, 0), |s| (s.matched, s.out_of));
        names.push_str(&format!("function,{},{:#x},{},{},{a},{b}\n", cell(&f.symbol), f.entry, sizes.get(&f.entry).copied().unwrap_or(0), cell(&file)));
        *files.entry(file).or_default() += 1;
        if let Some(tenth) = (10 * a).checked_div(b) {
            bands[usize::try_from(tenth).unwrap_or(0).min(10)] += 1;
            (matched, out_of) = (matched + a, out_of + b);
        }
        if a < b {
            let wall = s.and_then(|s| s.first_difference.as_ref()).and_then(|d| d["wall"].as_str()).unwrap_or_default();
            if let Some(k) = KINDS.iter().find(|k| wall.starts_with(k.0)) {
                *kinds.entry(k.0).or_default() += 1;
            }
        }
    }
    let entries: BTreeSet<u64> = rec.functions.iter().map(|f| f.entry).collect();
    for (n, a) in rec.symbols.iter().filter(|s| !entries.contains(s.1)) {
        names.push_str(&format!("global,{},{a:#x},,,,\n", cell(n)));
    }

    let total: usize = bands.iter().sum();
    let mut table = String::from("| Match | Functions |\n|---|---|\n");
    for (k, n) in bands.iter().enumerate().rev().filter(|b| *b.1 > 0) {
        table.push_str(&if k == 10 { format!("| exact | {n} |\n") } else { format!("| {}% to {}% | {n} |\n", 10 * k, 10 * k + 10) });
    }
    let mut left: Vec<(&&str, &usize)> = kinds.iter().collect();
    left.sort_by_key(|k| std::cmp::Reverse(k.1));
    let why: String = left.iter().filter_map(|(k, n)| Some(format!("| {} | {n} |\n", KINDS.iter().find(|x| x.0 == **k)?.1))).collect();
    let compiler = rec
        .compiler
        .version
        .clone()
        .unwrap_or_else(|| Path::new(&rec.compiler.program).file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()));
    let flags: Vec<&str> = rec.flags.iter().chain(&rec.extra_flags).map(String::as_str).collect();
    let share =
        if out_of > 0 { format!("{:.1}% of their {out_of} instructions match", 100.0 * matched as f64 / out_of as f64) } else { "none is scored yet".into() };
    let matching = format!(
        "<!-- {OURS} -->\n# How well the code matches\n\nA function matches when the original's compiler ({compiler}) turns its source into the same instructions as in {program}. Of {total} functions written here, {} do, and {share}.\n\n{table}\n## What is left in the others\n\nA function that doesn't match can still do the same: `tests/` has the inputs each was run with beside the original. What differs first in each:\n\n| | Functions |\n|---|---|\n{why}\nnames.csv has the figure for each function.\n",
        bands[10]
    );

    let mut list = String::from("| File | Functions | |\n|---|---|---|\n");
    let own = files.iter().filter(|f| f.0.starts_with(super::first_pass::FOLDER)).count();
    for (f, n) in files.iter().filter(|f| !f.0.starts_with(super::first_pass::FOLDER)) {
        list.push_str(&format!("| `{f}` | {n} | {} |\n", subjects.get(f).map_or("", String::as_str)));
    }
    if own > 0 {
        list.push_str(&format!("| `{}/` | {own} | Those that keep a file of their own |\n", super::first_pass::FOLDER));
    }
    let rest = m.functions.len().saturating_sub(functions.len());
    let readme = format!(
        "<!-- {OURS} -->\n# {program}\n\nThe source of {program}, rebuilt from the program itself. The names are ours unless the program had them: each is a guess from what the code does.\n\n{} functions are source here. The other {rest} are built from the original's own code: libraries, and what couldn't be written yet.\n\n## Building\n\nCraft Anything builds it with the compiler the original was made with ({compiler}, `{}`): `native_reasm_hybrid` on this folder makes `build-hybrid/{program}` and compares every function with the original's.\n\n## Changing the code\n\nThe compiler is touchy: the order of two variables, or a member written as an array instead of one by one, can change a function's instructions. Build after each change. If you only rename or tidy, every score stays as it is. If you change what a function does, its score changes, and that's fine.\n\n`.clang-format`, where there is one, is the layout the source is kept in. A function between `clang-format off` and `on` keeps its own, because the compiler makes other code of it in another layout.\n\n## What's where\n\n{list}\n| | |\n|---|---|\n| `include/` | The types, globals and functions they share |\n| `names.csv` | Every name, with its address in the original |\n| `MATCHING.md` | How near each function is, and what is left |\n| `tests/` | Inputs that each function that doesn't match was run with, beside the original |\n\n## Reading the code\n\n- `field_1c` and `unknown_1c` are members nobody could tell a meaning for, by how far into their type they are (in hexadecimal).\n- `sub_00401000` and `DAT_00502000` are functions and data still named by their address.\n- A call through a table (`object->table->method(object)`) is a virtual call whose class isn't known.\n",
        functions.len(),
        flags.join(" "),
    );
    let mut done = Vec::new();
    for (name, text) in [("README.md", readme), ("MATCHING.md", matching), ("names.csv", names)] {
        let at = folder.join(name);
        let theirs = std::fs::read_to_string(&at).is_ok_and(|t| !t.contains(OURS) && !t.starts_with("kind,name,address,"));
        if !theirs {
            write(&at, text.as_bytes())?;
            done.push(name.to_string());
        }
    }
    Ok(done)
}

fn native_match_document(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DocumentParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let done = write_all(&folder, &p.about)?;
    let summary = if done.is_empty() {
        "Every one of these files was written by a person, so none was changed.".to_string()
    } else {
        format!("Wrote {}.", done.join(", "))
    };
    Ok(ToolOutput::Value(json!({"summary": summary, "written": done})))
}

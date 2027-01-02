//! How instruction matching starts, step by step, and how far a split has come: a whole program
//! from first drafts, which passes the project's check, then does what the original does function
//! by function, then reads as a person would write it, and only then is made to match exactly.
//!
//! The record (stages.json in the split's folder) is Craft Anything's: it moves on when a step's
//! own gate holds, not when a model says so.

use super::function_tests;
use super::hybrid::{RECORD, load_manifest, load_record};
use super::tidy;
use super::{first_pass, write};
use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const STAGES: &str = "stages.json";
const VERSION: u32 = 1;

/// A step, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// 1. Every draft that builds is in the program.
    #[default]
    Whole,
    /// 2. The program passes the project's check.
    Check,
    /// 3 and 4. Every function that doesn't match passes its unit tests, and the check still does.
    Same,
    /// 5. Real names, and files by what they do.
    Tidy,
    /// 6. Each function to an exact match, to the project's goal.
    Match,
}

impl Stage {
    /// The step as a person reads it.
    pub fn said(self) -> &'static str {
        match self {
            Stage::Whole => "Step 1 of 6: the whole program rebuilt from first drafts",
            Stage::Check => "Step 2 of 6: the rebuilt program passes the check",
            Stage::Same => "Steps 3 and 4 of 6: each function that doesn't match does what the original does",
            Stage::Tidy => "Step 5 of 6: real names, and files by what they do",
            Stage::Match => "Step 6 of 6: each function matches exactly, to the goal",
        }
    }
}

/// How far a split has come.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stages {
    pub version: u32,
    pub stage: Stage,
    /// Functions built from the original's assembly for now, each with why: the check failed with
    /// their source, or it didn't link.
    #[serde(default)]
    pub held: BTreeMap<String, String>,
    /// How many drafts, in the program's order, the check is known to pass with.
    #[serde(default)]
    pub passed_with: usize,
    /// Functions whose tests couldn't be written, each with why.
    #[serde(default)]
    pub untested: BTreeMap<String, String>,
    /// Sessions each function has had in this step.
    #[serde(default)]
    pub sessions: BTreeMap<String, u32>,
    /// How often each function was found to break the check: past [`BREAKS`] it stays the
    /// original's assembly until step 6, so the steps come to an end.
    #[serde(default)]
    pub broke: BTreeMap<String, u32>,
    /// Functions that keep their own copies of the shared declarations.
    #[serde(default)]
    pub own_copies: BTreeSet<String>,
    /// Which part of the tidying is done: shared, named, readable, grouped.
    #[serde(default)]
    pub shared: bool,
    /// The functions to work on (0x…), when that isn't all of them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub only: BTreeSet<String>,
    /// Functions kept though they match less than their draft, each with why.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lower: BTreeMap<String, String>,
    /// Things are declared as what the program uses them as.
    #[serde(default)]
    pub agreed: bool,
    /// What only the compiler has to be asked about is said plainly: casts, members, types.
    #[serde(default)]
    pub plain: bool,
    #[serde(default)]
    pub named: bool,
    /// What had no name was asked about again once the code around it read well.
    #[serde(default)]
    pub named_again: bool,
    #[serde(default)]
    pub readable: bool,
    #[serde(default)]
    pub grouped: bool,
    /// What the check said when it last failed.
    #[serde(default)]
    pub check_said: String,
}

/// Times a function may break the check before it's left for step 6.
pub const BREAKS: u32 = 3;

impl Stages {
    /// Build a function that breaks the check from the original's assembly, for `why`. Its tests
    /// passed, or it had none: they miss what differs, so they are dropped for new ones.
    pub fn breaks(&mut self, folder: &Path, entry: u64, why: &str) -> Result<(), ToolError> {
        let k = key(entry);
        *self.broke.entry(k.clone()).or_default() += 1;
        self.sessions.remove(&k);
        self.held.insert(k, why.to_string());
        function_tests::forget(folder, entry)
    }

    /// Whether a function broke the check too often to go on with in these steps.
    pub fn left(&self, entry: u64) -> bool {
        self.broke.get(&key(entry)).is_some_and(|n| *n >= BREAKS)
    }

    /// Whether a function is one to work on.
    pub fn works_on(&self, entry: u64) -> bool {
        self.only.is_empty() || self.only.contains(&key(entry))
    }

    pub fn next(&mut self, stage: Stage) {
        self.stage = stage;
        self.sessions.clear();
    }
}

pub fn key(entry: u64) -> String {
    format!("{entry:#x}")
}

pub fn read(folder: &Path) -> Option<Stages> {
    serde_json::from_slice(&std::fs::read(folder.join(STAGES)).ok()?).ok()
}

pub fn keep(folder: &Path, s: &Stages) -> Result<(), ToolError> {
    write(&folder.join(STAGES), &serde_json::to_vec_pretty(s).map_err(|e| ToolError::invalid(e.to_string()))?)
}

/// Where a split is in these steps: as recorded, or at the first when a first pass has just written
/// its drafts. `worked_on`: its functions had sessions already, so it was begun before there were
/// steps and goes on matching. So does a program no first pass is written for.
pub fn of(folder: &Path, worked_on: bool) -> Stages {
    if let Some(s) = read(folder) {
        return s;
    }
    let stage = if worked_on || drafts(folder).is_empty() { Stage::Match } else { Stage::Whole };
    Stages { version: VERSION, stage, ..Stages::default() }
}

/// A function built from source that doesn't match yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub entry: u64,
    pub symbol: String,
    pub source: PathBuf,
    /// Its disassembly, under the split's folder.
    pub asm_file: String,
    /// Built from its source now, not from the original's assembly.
    pub in_place: bool,
    pub score: Option<(u64, u64)>,
}

/// The functions written that don't match, in the program's order.
pub fn drafts(folder: &Path) -> Vec<Draft> {
    let (Ok(Some(rec)), Ok(m)) = (load_record(folder), load_manifest(folder)) else { return Vec::new() };
    let scores = super::roadmap::read_scores(folder);
    let files: BTreeMap<u64, &str> = m.functions.iter().map(|f| (f.entry, f.file.as_str())).collect();
    let mut out: Vec<Draft> = rec
        .functions
        .iter()
        .filter_map(|f| {
            let score = scores.get(&key(f.entry));
            if score.is_some_and(super::roadmap::Score::matches) {
                return None;
            }
            let p = PathBuf::from(&f.source);
            Some(Draft {
                entry: f.entry,
                symbol: f.symbol.clone(),
                source: if p.is_absolute() { p } else { folder.join(p) },
                asm_file: (*files.get(&f.entry)?).to_string(),
                in_place: f.from == "c",
                score: score.map(|s| (s.matched, s.out_of)),
            })
        })
        .collect();
    out.sort_by_key(|d| d.entry);
    out
}

/// Whether the split's functions still have a file each from the first pass.
pub fn has_drafts_files(folder: &Path) -> bool {
    load_record(folder).ok().flatten().is_some_and(|r| r.functions.iter().any(|f| f.from == "c" && first_pass::is_draft(folder, Path::new(&f.source))))
}

/// Build the functions in `assembly` from the original's assembly and the other written ones from
/// source, from the next build on.
pub fn build_from(folder: &Path, assembly: &BTreeSet<u64>) -> Result<(), ToolError> {
    let Some(mut rec) = load_record(folder)? else { return Ok(()) };
    for f in &mut rec.functions {
        f.from = if assembly.contains(&f.entry) { "assembly" } else { "c" }.to_string();
    }
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)
}

/// The functions step 3 still has to do: those that don't match and haven't passed their tests,
/// but for the ones whose tests couldn't be written or whose sessions are had.
pub fn untested(folder: &Path, s: &Stages, sessions: u32) -> Vec<Draft> {
    let results = function_tests::results(folder);
    drafts(folder)
        .into_iter()
        .filter(|d| {
            let k = key(d.entry);
            !results.get(&k).is_some_and(|r| r.passed)
                && !s.left(d.entry)
                && !s.untested.contains_key(&k)
                && s.sessions.get(&k).copied().unwrap_or(0) < sessions
        })
        .collect()
}

/// What a build made of a function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Made {
    pub matched: u64,
    pub out_of: u64,
    /// A print of its instructions and of what they refer to.
    pub print: String,
}

/// What a build ([`super::hybrid`]'s result) made of each function, by address (0x…).
pub fn made(built: &serde_json::Value) -> BTreeMap<String, Made> {
    let one = |f: &serde_json::Value| {
        let made = Made { matched: f["matched"].as_u64()?, out_of: f["out_of"].as_u64()?, print: f["print"].as_str().unwrap_or_default().to_string() };
        Some((f["entry"].as_str()?.to_string(), made))
    };
    built["functions"].as_array().into_iter().flatten().filter_map(one).collect()
}

/// The same of functions compiled by themselves, and those that didn't compile.
pub fn graded(all: &BTreeMap<u64, Result<super::light::Graded, String>>) -> (BTreeMap<String, Made>, Vec<u64>) {
    let one = |(e, g): (&u64, &Result<super::light::Graded, String>)| {
        let g = g.as_ref().ok()?;
        Some((key(*e), Made { matched: g.matched, out_of: g.out_of, print: g.print.clone() }))
    };
    (all.iter().filter_map(one).collect(), all.iter().filter(|g| g.1.is_err()).map(|g| *g.0).collect())
}

/// How a step that should change nothing the compiler makes changed something.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changed {
    /// Functions that match less than before, or are gone.
    pub fell: Vec<u64>,
    /// Those that match no less and are other code now, or refer to other things: what was known of
    /// what they do no longer holds. One that came to match in full is what it should be.
    pub other: Vec<u64>,
}

pub fn changed(before: &BTreeMap<String, Made>, after: &BTreeMap<String, Made>) -> Changed {
    let mut out = Changed::default();
    for (k, was) in before {
        let Ok(entry) = u64::from_str_radix(k.trim_start_matches("0x"), 16) else { continue };
        match after.get(k) {
            Some(now) if now.matched >= was.matched => {
                if now.print != was.print && now.matched < now.out_of {
                    out.other.push(entry);
                }
            }
            _ => out.fell.push(entry),
        }
    }
    out
}

/// The drafts whose source makes a check fail. `passes(n)`: whether it passes with the first `n` of
/// `count` from source, those already found left out; `from` of them are known to pass. The next
/// one found is given as its place, or None when all `count` pass.
pub fn next_breaker(from: usize, count: usize, passes: &mut dyn FnMut(usize) -> Result<bool, ToolError>) -> Result<Option<usize>, ToolError> {
    if from >= count || passes(count)? {
        return Ok(None);
    }
    let (mut good, mut bad) = (from, count);
    while bad - good > 1 {
        let mid = good + (bad - good) / 2;
        if passes(mid)? {
            good = mid;
        } else {
            bad = mid;
        }
    }
    Ok(Some(bad - 1))
}

/// A function as the naming step shows it, and the names in it still made from addresses.
pub struct Unnamed {
    pub entry: u64,
    pub symbol: String,
    pub source: String,
    /// The file it's in, under the split's folder.
    pub file: String,
    pub left: Vec<String>,
}

/// The functions with names left to give, the most-used first left to the caller.
pub fn unnamed(folder: &Path) -> Vec<Unnamed> {
    let Ok(Some(rec)) = load_record(folder) else { return Vec::new() };
    let cpp = super::hybrid::split_is_cpp(folder);
    let mut out: Vec<Unnamed> = rec
        .functions
        .iter()
        .filter_map(|f| {
            let p = PathBuf::from(&f.source);
            let p = if p.is_absolute() { p } else { folder.join(p) };
            let language = super::lookup::language_of(&p.to_string_lossy(), cpp)?;
            let mut source = std::fs::read_to_string(&p).ok()?;
            // In a file of many, only what's its own.
            if !first_pass::is_draft(folder, &p)
                && let Some(own) = tidy::commented(&source, &f.symbol)
            {
                source = source[own].to_string();
            }
            let left = tidy::made_up(&source, language);
            let file = p.strip_prefix(folder).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            (!left.is_empty()).then(|| Unnamed { entry: f.entry, symbol: f.symbol.clone(), source, file, left })
        })
        .collect();
    out.sort_by_key(|u| u.entry);
    out
}

/// A function whose source still reads as a decompiler wrote it.
pub struct Rough {
    pub entry: u64,
    pub symbol: String,
    pub source: PathBuf,
    /// Its definition alone.
    pub text: String,
}

impl Rough {
    /// How many lines its file has before it: what a compiler says of a line counts from there.
    pub fn lines_before(&self) -> usize {
        let file = std::fs::read_to_string(&self.source).unwrap_or_default();
        // How it starts stays, whatever is done to what's in it.
        let start = self.text.lines().find(|l| !l.trim().is_empty()).unwrap_or_default();
        file.find(&self.text).or_else(|| file.find(start)).map_or(0, |at| file[..at].matches('\n').count())
    }
}

/// Lines of a function from which it should say what it does.
const LONG: usize = 30;

/// Whether a definition reads as a decompiler's: jumps, memory reached through a number made a
/// pointer, or much code with no word on what it is for.
pub fn is_rough(text: &str) -> bool {
    let code = super::hybrid::strip_comments(text);
    let jumps = code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w == "goto");
    let squeezed: String = code.split_whitespace().collect();
    let through_number = squeezed.contains("*)(int)") || squeezed.contains("*)((int)") || squeezed.contains("*)(*(");
    jumps || through_number || (text.lines().count() >= LONG && code.trim() == text.trim())
}

/// The functions built from source that don't read as a person would write them yet.
pub fn rough(folder: &Path) -> Vec<Rough> {
    let mut out: Vec<Rough> = written(folder).into_iter().filter(|r| is_rough(&r.text)).collect();
    out.sort_by_key(|r| r.entry);
    out
}

/// Every function built from source, with the comment above it, file by file.
pub fn written(folder: &Path) -> Vec<Rough> {
    let Ok(Some(rec)) = load_record(folder) else { return Vec::new() };
    let cpp = super::hybrid::split_is_cpp(folder);
    let mut out: Vec<Rough> = rec
        .functions
        .iter()
        .filter(|f| f.from == "c")
        .filter_map(|f| {
            let source = tidy::source_of(folder, f);
            super::lookup::language_of(&source.to_string_lossy(), cpp).filter(|l| l.taken_apart)?;
            let text = std::fs::read_to_string(&source).ok()?;
            let own = tidy::commented(&text, &f.symbol)?;
            Some(Rough { entry: f.entry, symbol: f.symbol.clone(), source, text: text[own].to_string() })
        })
        .collect();
    out.sort_by(|a, b| (&a.source, a.entry).cmp(&(&b.source, b.entry)));
    out
}

/// Which file each function goes in, by what the program itself says: the split has them by the
/// source files its texts name and by what lies between those, else by where they are in the
/// program. One with no such place goes with the one before it.
pub fn by_place(folder: &Path) -> BTreeMap<String, Vec<u64>> {
    let mut out: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut nowhere: Vec<(u64, Vec<u64>)> = Vec::new();
    let mut last = String::new();
    let all = listed(folder);
    let at: BTreeMap<&str, u64> = all.iter().map(|f| (f.1.as_str(), f.0)).collect();
    for (entry, _, uses, place) in &all {
        if !place.is_empty() {
            last.clone_from(place);
        }
        if last.is_empty() {
            nowhere.push((*entry, uses.iter().filter_map(|u| at.get(u.as_str()).copied()).collect()));
        } else {
            out.entry(last.clone()).or_default().push(*entry);
        }
    }
    for part in parts(&nowhere) {
        if let Some(first) = part.first() {
            out.insert(format!("src/Program_{first:08x}.cpp"), part);
        }
    }
    out
}

/// The most functions in a file that nothing in the program says the name of.
const IN_A_FILE: usize = 60;

/// Functions in the order they are in the program, with what each calls, cut into files: each time
/// where the fewest calls cross, away from the ends.
fn parts(all: &[(u64, Vec<u64>)]) -> Vec<Vec<u64>> {
    if all.len() <= IN_A_FILE {
        return vec![all.iter().map(|f| f.0).collect()];
    }
    let place: BTreeMap<u64, usize> = all.iter().enumerate().map(|(k, f)| (f.0, k)).collect();
    // How many more calls cross each place than the one before it.
    let mut change = vec![0i64; all.len() + 1];
    for (k, f) in all.iter().enumerate() {
        for to in f.1.iter().filter_map(|u| place.get(u)) {
            change[k.min(*to) + 1] += 1;
            change[k.max(*to) + 1] -= 1;
        }
    }
    let crossing: Vec<i64> = change
        .iter()
        .scan(0, |n, c| {
            Some({
                *n += c;
                *n
            })
        })
        .collect();
    let (half, quarter) = (all.len() / 2, all.len() / 4);
    let cut = (quarter..=all.len() - quarter).min_by_key(|k| (crossing[*k], k.abs_diff(half))).unwrap_or(half);
    let mut out = parts(&all[..cut]);
    out.extend(parts(&all[cut..]));
    out
}

/// Each function for the grouping step: its address, name, the names it uses, and the file its
/// place in the original is in.
pub fn listed(folder: &Path) -> Vec<(u64, String, Vec<String>, String)> {
    let (Ok(Some(rec)), Ok(m)) = (load_record(folder), load_manifest(folder)) else { return Vec::new() };
    let cpp = super::hybrid::split_is_cpp(folder);
    let symbols: BTreeMap<&str, u64> = rec.functions.iter().map(|f| (f.symbol.as_str(), f.entry)).collect();
    let files: BTreeMap<u64, &str> = m.functions.iter().map(|f| (f.entry, f.file.as_str())).collect();
    let places = super::roadmap::split_files(folder);
    let mut out: Vec<_> = rec
        .functions
        .iter()
        .filter(|f| f.from == "c")
        .map(|f| {
            let p = PathBuf::from(&f.source);
            let p = if p.is_absolute() { p } else { folder.join(p) };
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            let calls: BTreeSet<String> = super::lookup::language_of(&p.to_string_lossy(), cpp)
                .map(|l| tidy::words_of(&text, l))
                .unwrap_or_default()
                .into_iter()
                .filter(|w| symbols.get(w.as_str()).is_some_and(|e| *e != f.entry))
                .collect();
            let place = files.get(&f.entry).and_then(|a| places.get(*a)).cloned().unwrap_or_default();
            (f.entry, f.symbol.clone(), calls.into_iter().take(12).collect(), place)
        })
        .collect();
    out.sort_by_key(|f| f.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_code_with_the_same_score_is_a_change() {
        let made = |matched, print: &str| Made { matched, out_of: 10, print: print.into() };
        let before: BTreeMap<String, Made> =
            [("0x10", made(8, "a")), ("0x20", made(8, "b")), ("0x30", made(8, "c")), ("0x40", made(8, "d")), ("0x50", made(9, "e"))]
                .map(|(k, m)| (k.to_string(), m))
                .into();
        let after: BTreeMap<String, Made> =
            [("0x10", made(8, "a")), ("0x20", made(8, "x")), ("0x30", made(7, "y")), ("0x40", made(10, "z"))].map(|(k, m)| (k.to_string(), m)).into();
        assert_eq!(changed(&before, &after), Changed { fell: vec![0x30, 0x50], other: vec![0x20] }, "one that came to match in full is what it should be");
    }

    #[test]
    fn a_program_that_names_no_files_is_cut_where_few_calls_cross() {
        // Two halves of their own, the second a bit longer, and one call between them.
        let all: Vec<(u64, Vec<u64>)> = (0..130u64)
            .map(|k| {
                (
                    k,
                    if k == 20 {
                        vec![100]
                    } else if k == 54 || k == 129 {
                        vec![]
                    } else {
                        vec![k + 1]
                    },
                )
            })
            .collect();
        let files = parts(&all);
        assert!(files.iter().all(|f| f.len() <= IN_A_FILE) && files.concat() == (0..130).collect::<Vec<_>>(), "all of them, in order");
        assert!(files.iter().any(|f| f.last() == Some(&54)), "cut between the halves");
    }

    #[test]
    fn a_decompilers_function_is_told_from_a_persons() {
        assert!(is_rough("int f(int a)\n{\n    if (a) goto L1;\n    return 0;\nL1:;\n    return 1;\n}"));
        assert!(is_rough("int f(Fire *a)\n{\n    return *(int *)((int)a + 268);\n}"));
        assert!(!is_rough("int f(Fire *a)\n{\n    // goto the next: *(int *)((int)a) is its heat\n    return a->heat;\n}"));
        let long = format!("int f(int a)\n{{\n{}    return a;\n}}", "    a = a + 1;\n".repeat(LONG));
        assert!(is_rough(&long) && !is_rough(&long.replacen("    a =", "    // Counts up.\n    a =", 1)), "much code says what it is for");
    }

    #[test]
    fn each_function_that_breaks_the_check_is_found() {
        let breaks: BTreeSet<usize> = [3, 4, 700].into();
        let (mut held, mut from, mut runs) = (BTreeSet::new(), 0, 0);
        while let Some(at) = next_breaker(from, 1000, &mut |n| {
            runs += 1;
            Ok((0..n).all(|i| !breaks.contains(&i) || held.contains(&i)))
        })
        .unwrap()
        {
            assert!(held.insert(at), "found once");
            from = at;
        }
        assert_eq!(held, breaks);
        assert!(runs < 50, "halving, not trying each: {runs}");
    }

    /// A function whose tests pass and which breaks the check all the same can't keep the steps going.
    #[test]
    fn a_function_that_goes_on_breaking_the_check_is_left() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Stages::default();
        for n in 1..=BREAKS {
            s.breaks(d.path(), 0x1000, "the check fails").unwrap();
            assert_eq!(s.left(0x1000), n == BREAKS);
        }
        assert!(s.held.contains_key("0x1000"));
    }

    #[test]
    fn a_split_worked_on_before_there_were_steps_goes_on_matching() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(of(d.path(), false).stage, Stage::Match, "no drafts to start from");
        let s = Stages { version: VERSION, stage: Stage::Same, ..Stages::default() };
        keep(d.path(), &s).unwrap();
        assert_eq!(of(d.path(), true), s, "what is recorded stands");
    }
}

//! The first pass over a program: every function of its own decompiled, compiled, scored and
//! written out, with what a linker needs to put the exact ones in their places.

use crate::compiler::Unit;
use crate::search::{Limits, search};
use crate::split::Split;
use crate::{facts, score};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

/// What it writes beside the sources.
pub const REPORT: &str = "first_pass.json";
pub const REPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Every instruction is the original's.
    Exact,
    Near,
    /// It has instructions the compiler never makes, in an assembly block; never counted as exact.
    Assembly,
    /// Nothing written for it compiled.
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    pub entry: u32,
    /// Its source file, in the folder written to.
    pub source: String,
    /// The name it has in what's compiled; none for one that isn't built.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub symbol: String,
    pub kind: Kind,
    /// Where its code ends in the original. The split can have more under its name.
    #[serde(default)]
    pub end: u32,
    /// Functions its source has a copy of, by the name each has in what's compiled, and where the
    /// original has them ([`Split::copies`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub copies: BTreeMap<String, u32>,
    /// Instructions that are the original's in order, registers and offsets included.
    pub matched: u32,
    /// The same, with addresses left out of the comparison.
    pub alike: u32,
    /// The longer of the two: the original's instructions, or the source's.
    pub out_of: u32,
    /// The original's.
    pub instructions: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub version: u32,
    pub functions: Vec<Function>,
    /// Where each name the exact ones use is in the original.
    pub symbols: BTreeMap<String, u32>,
    /// Flags the compiler was given besides the split's own, found by trying.
    pub flags: Vec<String>,
    pub seconds: u64,
    pub totals: Totals,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Totals {
    pub functions: usize,
    pub exact: usize,
    pub assembly: usize,
    pub failed: usize,
    /// Functions with at least 80% of their instructions alike.
    pub mostly: usize,
    pub instructions: usize,
    /// Instructions in exact functions.
    pub exact_instructions: usize,
}

impl Totals {
    pub fn of(list: &[Function]) -> Self {
        let mut t = Self { functions: list.len(), ..Self::default() };
        for f in list {
            t.instructions += f.instructions as usize;
            t.mostly += usize::from(f.out_of > 0 && f.alike * 10 >= f.out_of * 8);
            match f.kind {
                Kind::Exact => {
                    t.exact += 1;
                    t.exact_instructions += f.instructions as usize;
                }
                Kind::Assembly => t.assembly += 1,
                Kind::Failed => t.failed += 1,
                Kind::Near => {}
            }
        }
        t
    }
}

/// The name as a linker takes it: `sub_x` of `?sub_x@...`, `X` of `??0X@...`. A destructor's has a
/// character no linker takes, so it goes by the compiler's name.
pub fn spelled(name: &str) -> &str {
    if name.starts_with("??1") {
        return name;
    }
    let rest = name.strip_prefix("??0").unwrap_or_else(|| name.trim_start_matches(['?', '_', '@']));
    rest.split('@').next().unwrap_or(rest)
}

/// Flags that change what the compiler makes and that a split's record may not have: each of a
/// table of them is kept when more functions of a sample come out exact with it.
pub fn probe(s: &mut Split) -> Vec<String> {
    let own = s.own();
    // Small functions compile to the same with almost any flags, so the sample is of all sizes.
    let sample: Vec<u32> = own.iter().copied().filter(|e| (6..200).contains(&s.target(*e).len())).collect();
    let sample: Vec<u32> = sample.iter().copied().step_by(sample.len().div_ceil(400).max(1)).collect();
    let drafts = crate::decompile(s, &sample);
    let units: Vec<Unit> = drafts.iter().map(|d| Unit { text: d.1.clone(), cpp: true }).collect();
    let count = |s: &Split| -> (usize, u32) {
        let all = s.compiler.compile_each(&units, &|k, r| r.ok().and_then(|o| s.score(drafts[k].0, &o)).map_or((0, 0), |n| (usize::from(n.exact), n.strict)));
        all.iter().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    };
    let mut best = count(s);
    let mut found: Vec<String> = Vec::new();
    for group in facts::FLAGS {
        // A flag the record has already is somebody's answer.
        if group.iter().any(|f| s.compiler.flags.iter().any(|have| have == f)) {
            continue;
        }
        let before = s.compiler.flags.clone();
        let mut keep = before.clone();
        let mut chosen = None;
        for f in *group {
            s.compiler.flags = before.iter().cloned().chain([(*f).to_string()]).collect();
            let n = count(s);
            if n > best {
                (best, chosen) = (n, Some(*f));
                keep.clone_from(&s.compiler.flags);
            }
        }
        s.compiler.flags = keep;
        found.extend(chosen.map(str::to_string));
    }
    found
}

/// Decompile each of `entries` (all of the program's own functions when empty) into `out`, looking
/// for better ways to write them for `time`. `tell` hears how many are exact, how many are still
/// being worked on and how many files were compiled, and says whether to go on. With `keep_flags`
/// the split's flags stay as they are: source others wrote is already built with them.
pub fn first_pass(
    s: &mut Split,
    entries: &[u32],
    out: &Path,
    time: Duration,
    keep_flags: bool,
    tell: &dyn Fn(usize, usize, usize) -> bool,
) -> Result<Report, String> {
    s.studied.know_objects();
    let start = Instant::now();
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let flags = if keep_flags { Vec::new() } else { probe(s) };
    let want = if entries.is_empty() { s.own() } else { entries.to_vec() };
    let limits = Limits { time: if time.is_zero() { time } else { time.saturating_sub(start.elapsed()).max(Duration::from_secs(1)) }, ..Limits::default() };
    let found = search(s, &want, limits, tell);
    let mut functions = Vec::new();
    for f in &found {
        let source = format!("{:08x}.cpp", f.entry);
        std::fs::write(out.join(&source), &f.text).map_err(|e| format!("{source}: {e}"))?;
        let instructions = s.target(f.entry).len() as u32;
        let kind = match &f.score {
            None => Kind::Failed,
            Some(_) if f.text.contains("__asm {") => Kind::Assembly,
            Some(n) if n.exact => Kind::Exact,
            Some(_) => Kind::Near,
        };
        let (matched, alike, out_of) = f.score.as_ref().map_or((0, 0, instructions), |n| (n.strict, n.matched, n.out_of));
        functions.push(Function {
            entry: f.entry,
            source,
            symbol: String::new(),
            kind,
            end: s.program.functions.get(&f.entry).map_or(0, |x| x.end),
            copies: BTreeMap::new(),
            matched,
            alike,
            out_of,
            instructions,
            error: if f.score.is_none() { f.error.clone() } else { String::new() },
        });
    }
    // The name of each that can be built into the program, and where everything it names is.
    let built: Vec<usize> = functions.iter().enumerate().filter(|(_, f)| matches!(f.kind, Kind::Exact | Kind::Near)).map(|(k, _)| k).collect();
    let units: Vec<Unit> = built.iter().map(|k| Unit { text: found[*k].text.clone(), cpp: true }).collect();
    let named = s.compiler.compile_each(&units, &|k, r| {
        let e = found[built[k]].entry;
        let o = r.ok()?;
        let name = o.functions().find(|n| score::address_in(n) == Some(e)).or_else(|| o.functions().next())?;
        // Where one thing it names is may be anyone's guess: it still has a name of its own.
        let known = || s.named(e, &o).unwrap_or_default();
        let sure = if functions[built[k]].kind == Kind::Exact { s.places(e, &o) } else { None };
        let (places, copies) = sure.map(|p| (p, s.copies(e, &o))).unwrap_or_else(known);
        Some((spelled(name).to_string(), places, copies))
    });
    let mut symbols = BTreeMap::new();
    for (k, n) in built.into_iter().zip(named) {
        if let Some((name, places, copies)) = n {
            functions[k].symbol = name;
            // What an exact one's bytes say stands.
            let exact = functions[k].kind == Kind::Exact;
            for (name, at) in places.into_iter().filter(|p| !copies.contains_key(&p.0)) {
                if exact {
                    symbols.insert(name, at);
                } else {
                    symbols.entry(name).or_insert(at);
                }
            }
            functions[k].copies = copies;
        }
    }
    let totals = Totals::of(&functions);
    let r = Report { version: REPORT_VERSION, functions, symbols, flags, seconds: start.elapsed().as_secs(), totals };
    let text = serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?;
    std::fs::write(out.join(REPORT), text).map_err(|e| format!("{REPORT}: {e}"))?;
    Ok(r)
}

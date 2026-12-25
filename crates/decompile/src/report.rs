//! What can be told of a program without writing any source for it: its processor and kind, which
//! compiler made it with which flags and how sure that is, and what no compiler made. Nothing but
//! the report is given back.

use crate::any::{Any, lifter, mode};
use crate::laid::{self, Laid};
use crate::language::{Language, PLAIN};
use crate::linked;
use crate::maker::Maker;
use crate::signs;
use crate::style::{self, Known};
use crate::which::{Setting, Trial, Tried};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

/// How many compilers go on from how the code looks to being tried.
const TRIED: usize = 12;
/// How many functions are looked at one by one for a person's hand in them.
const LOOKED_AT: usize = 4000;

/// A function no compiler made as it is.
#[derive(Debug, Clone, Serialize)]
pub struct Odd {
    pub at: String,
    pub name: String,
    pub why: Vec<String>,
}

/// A compiler with flags whose code looks like this.
#[derive(Debug, Clone, Serialize)]
pub struct Like {
    pub compiler: String,
    pub flags: String,
    /// How far it is from the nearest one; none for that one.
    pub behind: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub processor: String,
    /// `object`, `static library`, `shared library` or `program`.
    pub kind: String,
    pub functions: usize,
    /// The likeliest by how the code is written, the nearest first.
    pub like: Vec<Like>,
    /// What came of trying those, the best first: the first `ties` can't be told apart.
    pub tried: Vec<Tried>,
    pub ties: usize,
    /// From 0 to 1, for the first of them.
    pub confidence: f64,
    /// Signs that the program is packed.
    pub packed: Vec<String>,
    pub by_hand: Vec<Odd>,
    pub protected: Vec<Odd>,
    pub evidence: Vec<String>,
}

/// A file's code, and what kind of file it is.
pub fn read(bytes: &[u8]) -> Result<(Vec<Laid>, &'static str), String> {
    if linked::is_linked(bytes) {
        let l = linked::read(bytes, false)?;
        let x = lifter(mode(&l.laid)).ok_or_else(|| format!("no definition of {}", l.laid.processor))?;
        let kind = if l.shared { "shared library" } else { "program" };
        return Ok((vec![l.functions(&x)], kind));
    }
    let list = laid::read(bytes)?;
    let kind = if bytes.starts_with(b"!<arch>") { "static library" } else { "object" };
    Ok((list, kind))
}

/// The compilers a report can name, and those it can try.
#[derive(Debug, Clone, Default)]
pub struct Compilers {
    /// How each writes.
    pub known: Vec<Known>,
    /// Those that are here, each with the settings its family has.
    pub makers: Vec<(Maker, Vec<Setting>)>,
}

impl Compilers {
    /// Read a folder with `styles` (what [`Known`] was written to), `manifest` (the compilers) and
    /// `settings.json` (for each start of a compiler's name, its settings: lists of choices, each
    /// a list of flags). One that must not be started is left out.
    pub fn read(folder: &Path) -> Result<Self, String> {
        let texts = |sub: &str| -> Vec<String> {
            let list = std::fs::read_dir(folder.join(sub)).into_iter().flatten().flatten().map(|f| f.path());
            let mut list: Vec<_> = list.filter(|p| p.extension().is_some_and(|e| e == "json")).collect();
            list.sort();
            list.iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect()
        };
        let settings: BTreeMap<String, Vec<Setting>> = match std::fs::read_to_string(folder.join("settings.json")) {
            Ok(t) => serde_json::from_str(&t).map_err(|e| format!("settings.json: {e}"))?,
            Err(_) => BTreeMap::new(),
        };
        let known: Vec<Known> = texts("styles").iter().filter_map(|t| serde_json::from_str(t).ok()).collect();
        if known.is_empty() {
            return Err(format!("{} has no compiler's style in its styles folder", folder.display()));
        }
        // The settings for a compiler are those of the longest name its own starts with.
        let own = |m: &Maker| settings.iter().filter(|s| m.id.starts_with(s.0.as_str())).max_by_key(|s| s.0.len()).map(|s| s.1.clone()).unwrap_or_default();
        let makers = texts("manifest").into_iter().filter_map(|t| serde_json::from_str::<Maker>(&t).ok()).filter(|m| m.held.is_none());
        Ok(Self { known, makers: makers.map(|m| (own(&m), m)).map(|(s, m)| (m, s)).collect() })
    }
}

/// Where compilers are tried, and whether to stop.
pub struct Trying<'a> {
    pub work: &'a Path,
    pub stop: &'a dyn Fn() -> bool,
}

/// Say what's known of a file; without `trying`, no compiler is started.
pub fn report(bytes: &[u8], compilers: &Compilers, trying: Option<&Trying<'_>>) -> Result<Report, String> {
    let (known, makers) = (&compilers.known, &compilers.makers);
    let (list, kind) = read(bytes)?;
    // The file with the most code says the most.
    let Some(main) = list.iter().max_by_key(|l| l.functions.len()).cloned() else { return Err("no code in it".into()) };
    let main = main.stripped();
    let x = lifter(mode(&main)).ok_or_else(|| format!("no definition of {}", main.processor))?;
    let mut out = Report { processor: mode(&main).into(), kind: kind.into(), functions: list.iter().map(|l| l.functions.len()).sum(), ..Report::default() };
    out.packed = signs::packed(&main.image);
    let mut left = LOOKED_AT;
    for l in &list {
        let names: Vec<(u32, String)> = l.functions.iter().take(left).map(|f| (f.at, f.name.clone())).collect();
        left -= names.len();
        let (Some(y), Some(any)) = (lifter(mode(l)), lifter(mode(l)).and_then(|y| Any::new(l.clone().stripped(), None, PLAIN, &y))) else { continue };
        for (at, name) in names {
            let s = any.signs(at, &y);
            let odd = |why: Vec<String>| Odd { at: format!("{at:x}"), name: name.clone(), why };
            if !s.shield.is_empty() {
                out.protected.push(odd(s.shield));
            } else if !s.hand.is_empty() {
                out.by_hand.push(odd(s.hand));
            }
        }
    }
    let near = style::tell(known, &main, &x);
    let first = near.first().map_or(0.0, |n| n.1);
    out.like = near.iter().take(20).map(|(k, d)| Like { compiler: k.compiler.clone(), flags: k.flags.clone(), behind: d - first }).collect();
    if let Some(l) = out.like.first() {
        out.evidence.push(format!(
            "of {} compilers and flags known for {}, its instructions, and how its functions start and end, are most like {} {}",
            near.len(),
            out.processor,
            l.compiler,
            l.flags
        ));
    }
    // Every compiler that there is to try, by the flags that look the most like it.
    let mut starts: Vec<(usize, Vec<Vec<String>>)> = Vec::new();
    for (k, _) in &near {
        let Some(i) = makers.iter().position(|m| m.0.id == k.compiler) else { continue };
        let flags: Vec<String> = k.flags.split_whitespace().map(str::to_string).collect();
        match starts.iter().position(|s| s.0 == i) {
            Some(n) if starts[n].1.len() < 2 => starts[n].1.push(flags),
            None if starts.len() < TRIED => starts.push((i, vec![flags])),
            _ => {}
        }
    }
    let Some(t) = trying.filter(|_| !starts.is_empty() && out.packed.is_empty()) else { return Ok(out) };
    let language = |m: &Maker, f: &[String]| -> Language { m.language(main.processor, f) };
    let found = Trial { laid: &main, lifter: &x, work: t.work, language: &language, stop: t.stop }.find_from(makers, &starts);
    if let Some(b) = found.best.first() {
        out.evidence.push(format!(
            "{} runs of {} compilers: {} {} gives back {} of {} functions to the byte, and {:.0}% of the instructions",
            found.tried,
            starts.len(),
            b.compiler,
            b.flags.join(" "),
            b.exact,
            b.functions,
            100.0 * b.alike
        ));
    }
    (out.ties, out.confidence) = (found.ties, found.confidence);
    out.tried = found.best;
    Ok(out)
}

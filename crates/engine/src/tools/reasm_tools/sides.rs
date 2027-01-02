//! What each kind of program and compiler has its own way of doing for [`super::light::Light`]:
//! compiling, saying how near an object is to the original, running the two beside each other, and
//! linking. One for 32-bit Visual C++, and one for every other that has a description
//! ([`craft_anything_decompile::maker::Maker`]).

use super::beside::{self, Verdict};
use super::hybrid::address_in_name;
use super::light::{Checked, Graded};
use craft_anything_decompile::bench::Bench;
use craft_anything_decompile::compiler::{Failure, Header, Unit};
use craft_anything_decompile::image::Image;
use craft_anything_decompile::laid::Laid;
use craft_anything_decompile::maker;
use craft_anything_decompile::object::{Compiled, Object, Refers};
use craft_anything_decompile::split::Split;
use craft_anything_decompile::{drafts, fractions, join, placed, running, score, things, whole};
use craft_anything_evidence::{ToolError, sha256_hex};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// A function's object, with the original's address in each name that stands for something of the
/// original's.
#[derive(Debug)]
pub(super) enum Made {
    Visual(Object),
    Other(Box<Laid>),
}

/// What a function's source came to: its object, or what the compiler said.
pub(super) type Came = Result<Arc<Made>, String>;

/// Where a name is in the original, by what a person or a model has called things.
pub(super) type Find<'a> = &'a (dyn Fn(&str) -> Option<u32> + Sync);

pub(super) trait Side: Send + Sync {
    /// What the whole program shares, read by the compiler once; None for one that can't.
    fn header(&self, text: &str) -> Option<Result<Header, Failure>>;
    /// What the compiler finds wrong in `text`.
    fn mistakes(&self, text: &str) -> Vec<String>;
    /// What goes before a function's own text, so that the compiler counts its lines from there.
    fn own_starts(&self) -> String {
        String::new()
    }
    fn compile(&self, first: Option<&Header>, units: &[(u32, Unit)], find: Find<'_>) -> Vec<Came>;
    fn graded(&self, entry: u32, made: &Made) -> Option<Graded>;
    fn print(&self, entry: u32, made: &Made) -> Option<String>;
    /// The sums worked out in another order than the original, its and the source's.
    fn sums(&self, entry: u32, made: &Made) -> Option<(Vec<fractions::Made>, Vec<fractions::Made>)>;
    /// Whether each does what the original does when both are run.
    fn beside(&self, all: &[(u32, Arc<Made>)]) -> Result<BTreeMap<u32, (Verdict, String)>, ToolError>;
    fn check(&self, all: Vec<(u32, Arc<Made>)>) -> Checked;
    fn link(&self, all: &[(u32, Arc<Made>)], out: &Path, watch: bool) -> Result<whole::Linked, ToolError>;
    /// The original with every function of `all` in place of its own.
    fn joined(&self, all: &[(u32, Arc<Made>)], out: &Path) -> Result<(usize, BTreeMap<u32, String>), ToolError>;
}

/// Lines are counted from here on in a function's own text, so that what a compiler says of one is
/// told from what it says of the declarations before. C's oldest standard has 32767 lines at most.
const OWN: u32 = 20_000;

/// 32-bit programs of Visual C++'s.
pub(super) struct Visual(pub Split);

impl Visual {
    fn object(made: &Made) -> Option<&Object> {
        if let Made::Visual(o) = made { Some(o) } else { None }
    }

    fn compiled(&self, e: u32, made: &Made) -> Option<Compiled> {
        self.0.compiled(e, Self::object(made)?)
    }

    fn bytes(all: &[(u32, Arc<Made>)]) -> Vec<(u32, Vec<u8>)> {
        all.iter().filter_map(|(e, o)| Some((*e, Self::object(o)?.bytes().to_vec()))).collect()
    }
}

impl Side for Visual {
    fn header(&self, text: &str) -> Option<Result<Header, Failure>> {
        Some(self.0.compiler.header(text))
    }

    fn mistakes(&self, _: &str) -> Vec<String> {
        Vec::new()
    }

    fn compile(&self, first: Option<&Header>, units: &[(u32, Unit)], find: Find<'_>) -> Vec<Came> {
        let units: Vec<Unit> = units.iter().map(|u| u.1.clone()).collect();
        let read = |o: Result<Object, Failure>| match o {
            Ok(o) => {
                let bytes = whole::by_place(o.bytes(), &|n| find(n)).unwrap_or_else(|| o.bytes().to_vec());
                Object::read(bytes).map(|o| Arc::new(Made::Visual(o))).ok_or_else(|| "its object can't be read".to_string())
            }
            Err(f) => Err(f.errors.iter().take(6).map(|(l, m)| format!("line {l}: {m}")).collect::<Vec<_>>().join("\n")),
        };
        self.0.compiler.compile_after(first, &units, &|_, o| read(o))
    }

    fn graded(&self, e: u32, made: &Made) -> Option<Graded> {
        let (c, s) = (self.compiled(e, made)?, self.0.score(e, Self::object(made)?)?);
        Some(Graded { matched: u64::from(s.matched), out_of: u64::from(s.out_of), exact: s.exact, strict: u64::from(s.strict), print: print_of(&c) })
    }

    fn print(&self, e: u32, made: &Made) -> Option<String> {
        Some(print_of(&self.compiled(e, made)?))
    }

    fn sums(&self, e: u32, made: &Made) -> Option<(Vec<fractions::Made>, Vec<fractions::Made>)> {
        let (a, b) = fractions::both(&self.0, e, &self.compiled(e, made)?)?;
        Some(fractions::unlike(&a, &b))
    }

    fn beside(&self, all: &[(u32, Arc<Made>)]) -> Result<BTreeMap<u32, (Verdict, String)>, ToolError> {
        let s = &self.0;
        let joined = join::join(s, &s.program.image.data, &Self::bytes(all))
            .ok_or_else(|| ToolError::invalid("There's no room in the program for functions beside its own."))?;
        let read = Image::pe(joined.program).ok_or_else(|| ToolError::internal("the program with functions beside its own can't be read"))?;
        let Some(own) = read.sections.last() else { return Ok(BTreeMap::new()) };
        let bytes = read.data.get(own.offset as usize..(own.offset + own.raw) as usize).unwrap_or_default().to_vec();
        let known = Arc::new(beside::Known::new(s, (own.va, bytes), joined.doors));
        let mut out: BTreeMap<u32, (Verdict, String)> = joined
            .places
            .into_par_iter()
            .map(|(entry, (at, object))| {
                let (v, _, why) = beside::compare(s, &known, &beside::Made { entry, at, object });
                (entry, (v, why))
            })
            .collect();
        for (e, why) in joined.left {
            out.entry(e).or_insert((Verdict::Unknown, why));
        }
        Ok(out)
    }

    fn check(&self, objects: Vec<(u32, Arc<Made>)>) -> Checked {
        let s = &self.0;
        let (mut all, mut exact, mut made) = (BTreeMap::new(), BTreeSet::new(), BTreeMap::new());
        for (e, o) in objects {
            let (Some(c), Some(o)) = (self.compiled(e, &o), Self::object(&o)) else { continue };
            if s.score(e, o).is_some_and(|n| n.exact) {
                exact.insert(e);
            }
            all.insert(e, things::uses(&s.target(e), &c));
            made.insert(e, c);
        }
        let (settled, clashes) = things::settle(&all, &exact);
        let mut out = Checked { names: settled.len(), clashes, ..Checked::default() };
        for (e, c) in made.iter().filter(|m| !exact.contains(m.0)) {
            let Some(f) = s.program.functions.get(e) else { continue };
            let o = things::other(&s.program, f, &s.target(*e), c, &settled);
            if !o.is_none() {
                out.other.insert(*e, o);
            }
            if let Some((a, b)) = fractions::both(s, *e, c) {
                let (mut a, mut b) = fractions::unlike(&a, &b);
                if a.is_empty() && b.is_empty() {
                    let known = |n: &str| settled.get(n).copied().or_else(|| score::address_in(n));
                    if let Some((x, y)) = fractions::both_from(s, *e, c, &known) {
                        (a, b) = fractions::unlike(&x, &y);
                    }
                }
                if !a.is_empty() || !b.is_empty() {
                    out.sums.insert(*e, (a, b));
                }
            }
        }
        out
    }

    fn link(&self, all: &[(u32, Arc<Made>)], out: &Path, watch: bool) -> Result<whole::Linked, ToolError> {
        let made = Self::bytes(all);
        let done = whole::link(&self.0, &made, out, watch).map_err(ToolError::invalid)?;
        let places = whole::places(&self.0, &done, &made, out);
        craft_anything_platform::fs::write_atomic(&out.with_extension("places"), places.as_bytes())?;
        Ok(done)
    }

    fn joined(&self, all: &[(u32, Arc<Made>)], out: &Path) -> Result<(usize, BTreeMap<u32, String>), ToolError> {
        let s = &self.0;
        let done = join::join(s, &s.program.image.data, &Self::bytes(all))
            .ok_or_else(|| ToolError::invalid("There's no room in the program for functions beside its own."))?;
        craft_anything_platform::fs::write_atomic(out, &done.program)?;
        Ok((done.places.len(), done.left))
    }
}

/// The same for the same instructions about the same things, whatever those are called.
fn print_of(c: &Compiled) -> String {
    let mut code = c.code.clone();
    let mut said = String::new();
    for (at, (r, relative)) in &c.refs {
        if let Some(b) = code.get_mut(*at as usize..*at as usize + 4) {
            b.fill(0);
        }
        said.push_str(&match r {
            Refers::Inside(k) => format!("{at} in {k} {relative}\n"),
            Refers::Symbol { content: Some(b), add, .. } => format!("{at} holds {b:x?}+{add}\n"),
            Refers::Symbol { name, add, .. } => {
                let to = score::address_in(name).map(u64::from).or_else(|| address_in_name(name));
                format!("{at} {}+{add}\n", to.map_or_else(|| "?".to_string(), |a| format!("{a:x}")))
            }
        });
    }
    sha256_hex([code, said.into_bytes()].concat().as_slice())
}

/// Programs of every other processor and compiler.
pub(super) struct Described(pub Bench);

impl Described {
    fn object(made: &Made) -> Option<&Laid> {
        if let Made::Other(l) = made { Some(l) } else { None }
    }

    /// The lines that say what's wrong, of all a compiler says.
    fn said(text: &str) -> String {
        let wrong = |l: &&str| l.to_ascii_lowercase().contains("error") && !l.contains(" 0 errors");
        // `line 12: ` and the rest, however a compiler puts where it is.
        let placed = |l: &str| -> String {
            let after = l.find(".c").map_or("", |at| &l[at..]);
            let Some(from) = after.find(|c: char| c.is_ascii_digit()) else { return l.to_string() };
            let line: String = after[from..].chars().take_while(char::is_ascii_digit).collect();
            let rest = after[from + line.len()..].trim_start_matches(|c: char| !c.is_alphabetic());
            match line.parse::<u32>() {
                Ok(n) if n > OWN => format!("line {}: {rest}", n - OWN),
                _ => l.to_string(),
            }
        };
        let all: Vec<String> = text.lines().filter(wrong).filter(|l| !l.contains(" errors, ")).take(12).map(placed).collect();
        if all.is_empty() { text.chars().take(400).collect() } else { all.join("\n") }
    }
}

impl Side for Described {
    fn header(&self, _: &str) -> Option<Result<Header, Failure>> {
        None
    }

    fn own_starts(&self) -> String {
        format!("#line {}\n", OWN + 1)
    }

    fn mistakes(&self, text: &str) -> Vec<String> {
        let unit = maker::Unit { text: format!("{text}\nint craft_nothing;\n"), cpp: true };
        match self.0.compile(&[unit]).pop() {
            Some(Err(why)) => Self::said(&why).lines().map(str::to_string).collect(),
            _ => Vec::new(),
        }
    }

    fn compile(&self, _: Option<&Header>, units: &[(u32, Unit)], find: Find<'_>) -> Vec<Came> {
        let texts: Vec<maker::Unit> = units.iter().map(|u| maker::Unit { text: u.1.text.clone(), cpp: u.1.cpp }).collect();
        let made: Vec<(u32, Result<Laid, String>)> = units.iter().map(|u| u.0).zip(self.0.compile(&texts)).collect();
        made.into_par_iter().map(|(e, m)| m.map(|l| Arc::new(Made::Other(Box::new(self.0.placed(e, l, &|n| find(n)))))).map_err(|w| Self::said(&w))).collect()
    }

    fn graded(&self, e: u32, made: &Made) -> Option<Graded> {
        let l = Self::object(made)?;
        let n = self.0.near(e, l)?;
        let out_of = (n.instructions as u32).max(1);
        let matched = u64::from(drafts::matched(n.share, n.exact, out_of));
        Some(Graded { matched, out_of: u64::from(out_of), exact: n.exact, strict: matched, print: self.print(e, made)? })
    }

    fn print(&self, e: u32, made: &Made) -> Option<String> {
        Some(sha256_hex(&self.0.print(e, Self::object(made)?)?))
    }

    fn sums(&self, _: u32, _: &Made) -> Option<(Vec<fractions::Made>, Vec<fractions::Made>)> {
        None
    }

    fn beside(&self, all: &[(u32, Arc<Made>)]) -> Result<BTreeMap<u32, (Verdict, String)>, ToolError> {
        let one = |(e, o): &(u32, Arc<Made>)| {
            let l = Self::object(o)?;
            let Some(at) = self.0.made_of(*e, l) else { return Some((*e, (Verdict::Unknown, "its object doesn't have it".to_string()))) };
            let (v, why) = match running::compare(&self.0.any, *e, l, at) {
                running::Verdict::Same => (Verdict::Same, String::new()),
                running::Verdict::Different(why) => (Verdict::Different, why),
                running::Verdict::Overlap(why) => (Verdict::Doubt, why),
                running::Verdict::Unknown => (Verdict::Unknown, String::new()),
            };
            Some((*e, (v, why)))
        };
        Ok(all.par_iter().filter_map(one).collect())
    }

    fn check(&self, objects: Vec<(u32, Arc<Made>)>) -> Checked {
        let mut out = Checked::default();
        let all: Vec<(u32, BTreeMap<u32, i32>)> = objects
            .par_iter()
            .filter_map(|(e, o)| {
                let l = Self::object(o)?;
                (!self.0.near(*e, l)?.exact).then(|| Some((*e, self.0.calls_apart(*e, l)?)))?
            })
            .collect();
        for (e, calls) in all.into_iter().filter(|a| !a.1.is_empty()) {
            out.other.insert(e, things::Other { calls, ..things::Other::default() });
        }
        out
    }

    fn link(&self, all: &[(u32, Arc<Made>)], out: &Path, watch: bool) -> Result<whole::Linked, ToolError> {
        if watch {
            return Err(ToolError::invalid(format!("A program of {} can't note what runs yet.", self.0.maker.id)));
        }
        let p = self.put(all, out, true)?;
        let mut done = whole::Linked { done: true, ..whole::Linked::default() };
        // What nobody wrote isn't there at all: calling it does nothing good.
        let ours: BTreeSet<u32> = all.iter().map(|a| a.0).collect();
        let missing = self.0.any.program.functions.keys().filter(|e| !ours.contains(e));
        done.kit.unnamed = missing.copied().collect();
        done.said = format!("{} functions, {} of them behind the program; from the library besides: {}", p.functions, p.moved.len(), p.supplied.join(" "));
        done.kit.left = p.left;
        Ok(done)
    }

    fn joined(&self, all: &[(u32, Arc<Made>)], out: &Path) -> Result<(usize, BTreeMap<u32, String>), ToolError> {
        let p = self.put(all, out, false)?;
        Ok((p.functions, p.left))
    }
}

impl Described {
    fn put(&self, all: &[(u32, Arc<Made>)], out: &Path, bare: bool) -> Result<placed::Placed, ToolError> {
        let objects: Vec<(u32, &Laid)> = all.iter().filter_map(|(e, o)| Some((*e, Self::object(o)?))).collect();
        let p = placed::put(&self.0, &objects, bare).map_err(ToolError::invalid)?;
        craft_anything_platform::fs::write_atomic(out, &p.program)?;
        Ok(p)
    }
}

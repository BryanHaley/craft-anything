//! What a toolchain's own libraries brought to a linked program: each of their files' code is looked
//! for in it, whatever the processor, with what a linker fills in left out of the comparison.

use crate::field::{Form, Order, Part};
use crate::laid::{self, Laid, Named};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// A piece of a library's code in a program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Brought {
    pub at: u32,
    pub size: u32,
    pub archive: PathBuf,
    pub member: String,
    /// The functions others can call, where they are in the program.
    pub functions: Vec<Named>,
    /// Where the kind of ARM code changes.
    pub thumb: Vec<(u32, bool)>,
    /// Where each thing it names is, by what the linker wrote there.
    #[serde(default)]
    pub uses: BTreeMap<String, u32>,
    /// It's one of the pieces any file may hold a copy of: that it's there doesn't say it came from
    /// this library.
    #[serde(default)]
    pub copied: bool,
}

/// The fewest places with four bytes known that say what a piece is.
const SURE: usize = 6;

struct Piece {
    code: Vec<u8>,
    known: Vec<u8>,
    copied: bool,
    functions: Vec<Named>,
    thumb: Vec<(u32, bool)>,
    /// The names in it: where each is used, and how.
    uses: Vec<(u32, Form, String, i64)>,
}

/// The bytes a linker doesn't change, as ones.
fn known(l: &Laid, at: u32, size: u32) -> Vec<u8> {
    let order = Order { big: l.image.big };
    let mut out = vec![0xff; size as usize];
    for (a, x) in l.fixes.range(at..at + size) {
        let (k, n) = ((a - at) as usize, x.form.bytes());
        let halves = matches!(x.form, Form::ThumbCall | Form::Move(true, _));
        if let (false, Some(old)) = (halves, order.get(&out, k, n)) {
            order.put(&mut out, k, n, old & !x.form.mask());
        } else {
            out.iter_mut().skip(k).take(usize::from(n)).for_each(|b| *b = 0);
        }
    }
    // A byte only part of which is known isn't.
    out.iter_mut().filter(|b| **b != 0xff).for_each(|b| *b = 0);
    out
}

fn pieces(l: &Laid) -> Vec<Piece> {
    let own = |s: &&crate::image::Section| s.code && s.raw >= 8;
    l.image
        .sections
        .iter()
        .filter(own)
        .filter_map(|s| {
            let range = s.va..s.va + s.raw;
            let mut functions: Vec<Named> = l.functions.iter().filter(|f| range.contains(&f.at) && !f.local).cloned().collect();
            functions.iter_mut().for_each(|f| f.at -= s.va);
            // Each has what's behind it: its constants.
            for k in 0..functions.len() {
                let end = functions.get(k + 1).map_or(s.raw, |n| n.at);
                functions[k].size = end - functions[k].at;
            }
            let uses = l
                .fixes
                .range(range.clone())
                .filter_map(|(a, x)| Some((a - s.va, x.form, x.name.clone().or_else(|| l.missing.get(&x.symbol).cloned())?, x.add)));
            Some(Piece {
                uses: uses.collect(),
                code: l.image.data.get(s.offset as usize..(s.offset + s.raw) as usize)?.to_vec(),
                known: known(l, s.va, s.raw),
                functions,
                copied: l.copies.contains(&s.va),
                thumb: l.thumb.range(range).map(|(a, t)| (a - s.va, *t)).collect(),
            })
        })
        .collect()
}

/// Every piece of these archives' code that's in `l`, in order and none over another: the longer
/// first where two start together.
pub fn find(l: &Laid, archives: &[PathBuf]) -> Vec<Brought> {
    let all = all(l, archives);
    chosen(if l.coff { borne_out(all, l) } else { all })
}

/// Every place in `l` that holds the bytes of a piece of these archives, whatever else fits there.
pub fn all(l: &Laid, archives: &[PathBuf]) -> Vec<Brought> {
    // A linker lines up what it takes from a file, so the end of a longer function isn't one.
    let lined = l.coff && l.processor == "x64";
    let step = if l.processor.starts_with('x') { 1 } else { 2 };
    let mut out: Vec<Brought> = Vec::new();
    let code: Vec<(u32, &[u8])> =
        l.image.sections.iter().filter(|s| s.code).filter_map(|s| Some((s.va, l.image.data.get(s.offset as usize..(s.offset + s.raw) as usize)?))).collect();
    let mut places: HashMap<[u8; 4], Vec<(usize, usize)>> = HashMap::new();
    for (k, (_, b)) in code.iter().enumerate() {
        for at in (0..b.len().saturating_sub(3)).step_by(step) {
            if let Ok(w) = <[u8; 4]>::try_from(&b[at..at + 4]) {
                places.entry(w).or_default().push((k, at));
            }
        }
    }
    let one = |p: &Piece| -> Vec<u32> {
        let solid: Vec<usize> = (0..p.code.len().saturating_sub(3)).step_by(step).filter(|k| p.known[*k..k + 4] == [0xff; 4]).collect();
        if solid.len() < SURE {
            return Vec::new();
        }
        let of = |k: usize| <[u8; 4]>::try_from(&p.code[k..k + 4]).ok().and_then(|w| places.get(&w));
        let Some(rare) = solid.iter().copied().min_by_key(|k| of(*k).map_or(0, Vec::len)) else { return Vec::new() };
        let fits = |(k, at): &(usize, usize)| {
            let from = at.checked_sub(rare)?;
            let there = code[*k].1.get(from..from + p.code.len())?;
            let same = there.iter().zip(&p.code).zip(&p.known).all(|((a, b), m)| *m == 0 || a == b);
            (same && (!lined || from.is_multiple_of(16))).then(|| code[*k].0 + from as u32)
        };
        of(rare).into_iter().flatten().filter_map(fits).collect()
    };
    for a in archives {
        let Some(members) = std::fs::read(a).ok().and_then(|b| laid::read(&b).ok()) else { continue };
        let found = members.par_iter().filter(|m| m.processor == l.processor).flat_map_iter(|m| {
            let mut own = Vec::new();
            for p in pieces(m) {
                for at in one(&p) {
                    let end = at + p.code.len() as u32;
                    let functions = p.functions.iter().map(|f| Named { at: at + f.at, ..f.clone() }).collect();
                    let thumb = p.thumb.iter().map(|(k, t)| (at + k, *t)).chain([(end, l.is_thumb(at))]).collect();
                    let order = Order { big: l.image.big };
                    let told = |(k, form, name, add): &(u32, Form, String, i64)| {
                        let part = form.read(order, l.image.from(at + k)?, 0, at + k, l.gp)?;
                        if let Part::Whole(to) = part { Some((name.clone(), to.wrapping_sub(*add as u32))) } else { None }
                    };
                    let uses = p.uses.iter().filter_map(told).collect();
                    own.push(Brought { copied: p.copied, uses, at, size: p.code.len() as u32, archive: a.clone(), member: m.member.clone(), functions, thumb });
                }
            }
            own
        });
        out.extend(found.collect::<Vec<_>>());
    }
    out
}

/// Visual C++'s libraries come in a dozen kinds that share most of their source, and much of it is as
/// short in all of them. What a program took came from as few of them as explain it, and each
/// piece names things that are where the others, and the program's own table of what it takes from
/// DLLs, say they are.
fn borne_out(all: Vec<Brought>, l: &Laid) -> Vec<Brought> {
    let bare = |n: &str| n.strip_prefix("__imp_").unwrap_or(n).to_string();
    // What's where, and where a thing is: as sure as what it's from.
    let (mut at, mut of): (HashMap<u32, String>, HashMap<String, u32>) = (l.missing.iter().map(|(a, n)| (*a, bare(n))).collect(), HashMap::new());
    let weigh = |b: &Brought, at: &HashMap<u32, String>, of: &HashMap<String, u32>| {
        let (mut yes, mut no) = (0, 0);
        // A file's own names say nothing outside it.
        let own = |n: &String| n.starts_with(['$', '.']);
        for (n, a) in b.uses.iter().map(|(n, a)| (bare(n), *a)).chain(b.functions.iter().map(|f| (f.name.clone(), f.at))).filter(|x| !own(&x.0)) {
            match (at.get(&a), of.get(&n)) {
                (Some(x), _) if *x == n => yes += 1,
                // Code that's the same is kept once, whatever its names.
                (Some(_), _) if l.image.is_code(a) && !l.missing.contains_key(&a) => {}
                (None, None) => {}
                _ => no += 1,
            }
        }
        (yes, no)
    };
    let (mut left, mut out): (Vec<Brought>, Vec<Brought>) = (all, Vec::new());
    // A compiler keeps the same library in several folders, for different versions of Windows.
    left.sort_by_key(|b| b.archive.as_os_str().len());
    let mut had = std::collections::HashSet::new();
    left.retain(|b| {
        let names: Vec<String> = b.functions.iter().map(|f| f.name.clone()).collect();
        had.insert((b.at, b.size, b.archive.file_name().map(ToOwned::to_owned), b.member.clone(), names)) && weigh(b, &at, &of).1 == 0
    });
    while !left.is_empty() {
        // The library that explains most of what's left, by pieces only it would bring.
        let mut each: BTreeMap<(usize, PathBuf), BTreeMap<u32, u32>> = BTreeMap::new();
        // One that as much of the library would fit as well says nothing for it.
        let mut same: HashMap<(&Path, u32), std::collections::BTreeSet<&str>> = HashMap::new();
        let mut spots: HashMap<(&Path, &str), std::collections::BTreeSet<u32>> = HashMap::new();
        for (b, f) in left.iter().filter_map(|b| Some((b, b.functions.first()?))) {
            same.entry((&b.archive, b.at)).or_default().insert(&f.name);
            spots.entry((&b.archive, &f.name)).or_default().insert(b.at);
        }
        let only = |b: &Brought| {
            b.functions.first().is_some_and(|f| same[&(b.archive.as_path(), b.at)].len() == 1 && spots[&(b.archive.as_path(), f.name.as_str())].len() == 1)
        };
        for b in left.iter().filter(|b| !b.copied && only(b) && weigh(b, &at, &of).0 > 0) {
            each.entry((b.archive.as_os_str().len(), b.archive.clone())).or_default().insert(b.at, b.size);
        }
        // One short piece may be anybody's.
        each.retain(|_, x| x.len() > 1 || x.values().sum::<u32>() >= 128);
        let Some((_, from)) = each.iter().rev().max_by_key(|x| x.1.values().sum::<u32>()).map(|x| x.0.clone()) else { break };
        let (mut own, rest): (Vec<Brought>, Vec<Brought>) = left.into_iter().partition(|b| b.archive == from);
        let first = out.len();
        while let Some(k) = (0..own.len()).max_by_key(|k| (weigh(&own[*k], &at, &of).0, own[*k].size, std::cmp::Reverse(*k))) {
            let b = own.swap_remove(k);
            if b.copied && weigh(&b, &at, &of).0 == 0 {
                continue;
            }
            for (n, a) in b.uses.iter().map(|(n, a)| (bare(n), *a)).chain(b.functions.iter().map(|f| (f.name.clone(), f.at))) {
                at.entry(a).or_insert_with(|| n.clone());
                of.entry(n).or_insert(a);
            }
            let end = b.at + b.size;
            out.push(b);
            let b = &out[out.len() - 1];
            own.retain(|o| (o.at + o.size <= b.at || o.at >= end) && weigh(o, &at, &of).1 == 0);
        }
        let free = |o: &Brought| out.iter().all(|b| o.at + o.size <= b.at || o.at >= b.at + b.size);
        left = rest.into_iter().filter(|o| free(o) && weigh(o, &at, &of).1 == 0).collect();
        log::debug!("{}: {} pieces", from.display(), out.len() - first);
    }
    out
}

fn chosen(mut out: Vec<Brought>) -> Vec<Brought> {
    out.sort_by_key(|b| (b.at, std::cmp::Reverse(b.size)));
    let mut end = 0;
    out.retain(|b| {
        let free = b.at >= end;
        if free {
            end = b.at + b.size;
        }
        free
    });
    out
}

/// The libraries under a folder, in order.
pub fn archives(folder: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut open = vec![folder.to_path_buf()];
    while let Some(d) = open.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            let library = p.extension().is_some_and(|x| ["l", "lib", "a"].iter().any(|n| x.eq_ignore_ascii_case(n)));
            if p.is_dir() {
                open.push(p);
            } else if library {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

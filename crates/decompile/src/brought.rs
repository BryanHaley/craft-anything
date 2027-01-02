//! What a toolchain's own libraries brought to a linked program: each of their files' code is looked
//! for in it, whatever the processor, with what a linker fills in left out of the comparison.

use crate::field::{Form, Order};
use crate::laid::{self, Laid, Named};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
}

/// The fewest places with four bytes known that say what a piece is.
const SURE: usize = 6;

struct Piece {
    code: Vec<u8>,
    known: Vec<u8>,
    functions: Vec<Named>,
    thumb: Vec<(u32, bool)>,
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
            Some(Piece {
                code: l.image.data.get(s.offset as usize..(s.offset + s.raw) as usize)?.to_vec(),
                known: known(l, s.va, s.raw),
                functions,
                thumb: l.thumb.range(range).map(|(a, t)| (a - s.va, *t)).collect(),
            })
        })
        .collect()
}

/// Every piece of these archives' code that's in `l`, in order and none over another: the longer
/// first where two start together.
pub fn find(l: &Laid, archives: &[PathBuf]) -> Vec<Brought> {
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
            same.then(|| code[*k].0 + from as u32)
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
                    own.push(Brought { at, size: p.code.len() as u32, archive: a.clone(), member: m.member.clone(), functions, thumb });
                }
            }
            own
        });
        out.extend(found.collect::<Vec<_>>());
    }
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

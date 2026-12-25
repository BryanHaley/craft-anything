//! Working out which compiler made some code, and with which flags, by trying them: what each
//! makes of the decompiled functions is compared with the original. Nothing but the code is
//! needed, so it works where every other tell was taken away.

use crate::any::{Any, Written};
use crate::arrays;
use crate::laid::{self, Laid};
use crate::language::Language;
use crate::maker::{Maker, Unit};
use crate::pcode::Lifter;
use crate::score::address_in;
use serde::Serialize;
use std::path::Path;

/// One compiler with one set of flags, and how it did.
#[derive(Debug, Clone, Serialize)]
pub struct Tried {
    pub compiler: String,
    pub flags: Vec<String>,
    /// Functions tried, those that compiled, and those that came out as the original's bytes.
    pub functions: usize,
    pub compiled: usize,
    pub exact: usize,
    /// How alike they are on average, from 0 to 1.
    pub alike: f64,
}

/// A setting and its choices: each is the flags it adds, none for leaving it as it is.
pub type Setting = Vec<Vec<String>>;

#[derive(Debug, Clone, Serialize)]
pub struct Found {
    /// The best first; those that can't be told from the best are in `ties`.
    pub best: Vec<Tried>,
    /// How many of the best did just as well.
    pub ties: usize,
    /// From 0 to 1: how far the best is ahead, and how much of it matched outright.
    pub confidence: f64,
    pub tried: usize,
}

/// A program read by one convention and written in one language.
type Read = ((Option<String>, Language), Any, Vec<Written>);

/// A program being asked about, and how to try a compiler on it.
pub struct Trial<'a> {
    pub laid: &'a Laid,
    pub lifter: &'a Lifter,
    pub work: &'a Path,
    /// How a compiler takes its source.
    pub language: &'a dyn Fn(&Maker, &[String]) -> Language,
    /// Whether to try no more: what's known by then is the answer.
    pub stop: &'a dyn Fn() -> bool,
}

impl Trial<'_> {
    /// Functions worth trying: neither so small that every compiler does the same, nor so big that
    /// none is likely to come out right.
    fn chosen(any: &Any, count: usize) -> Vec<u32> {
        let mut all: Vec<(u32, u32)> = any.program.functions.values().map(|f| (f.end - f.entry, f.entry)).filter(|f| f.0 >= 24).collect();
        all.sort_unstable();
        let middle = &all[..all.len() - all.len() / 5];
        let step = (middle.len() / count.max(1)).max(1);
        middle.iter().step_by(step).take(count).map(|f| f.1).collect()
    }

    /// How a compiler does on the first `count` functions chosen.
    pub fn one(&self, maker: &Maker, flags: &[String], any: &Any, written: &[Written], count: usize) -> Tried {
        let chosen = Self::chosen(any, count);
        let list: Vec<(u32, &String)> = written.iter().filter(|w| chosen.contains(&w.entry)).filter_map(|w| Some((w.entry, w.text.as_ref().ok()?))).collect();
        let units: Vec<Unit> = list.iter().map(|w| Unit { text: w.1.clone(), cpp: false }).collect();
        let made = maker.compile(&units, flags, self.work);
        let mut out = Tried { compiler: maker.id.clone(), flags: flags.to_vec(), functions: chosen.len(), compiled: 0, exact: 0, alike: 0.0 };
        for ((entry, _), o) in list.iter().zip(made) {
            let Some(m) = o.ok().and_then(|b| laid::read(&b).ok()).and_then(|l| l.into_iter().next()) else { continue };
            let Some(at) = m.functions.iter().find(|f| address_in(&f.name) == Some(*entry)).map(|f| f.at) else { continue };
            let Some(n) = any.compare(*entry, &m, at, self.lifter) else { continue };
            out.compiled += 1;
            out.exact += usize::from(n.exact);
            out.alike += n.share;
        }
        out.alike /= out.functions.max(1) as f64;
        out
    }

    /// The same, with what's written for a compiler with these flags: once for all that speak and
    /// do alike.
    fn with(&self, m: &Maker, flags: &[String], read: &mut Vec<Read>, count: usize) -> Option<Tried> {
        if (self.stop)() {
            return None;
        }
        let k = (m.abi.clone(), (self.language)(m, flags));
        let at = match read.iter().position(|r| r.0 == k) {
            Some(i) => i,
            None => {
                let any = Any::new(self.laid.clone(), k.0.as_deref(), k.1, self.lifter)?;
                let written = any.decompile(self.lifter);
                read.push((k, any, written));
                read.len() - 1
            }
        };
        Some(self.one(m, flags, &read[at].1, &read[at].2, count))
    }

    /// Try each compiler at each level of optimization on a few functions, and go on with the better ones
    /// on more; then the flags of those left, by orthogonal arrays.
    pub fn find(&self, makers: &[(Maker, Vec<Setting>)]) -> Found {
        // The first setting is how hard it optimizes: judged at the wrong one, the right compiler
        // looks no better than any other.
        let starts = makers.iter().enumerate().map(|(i, (m, s))| (i, s.first().cloned().unwrap_or_else(|| vec![m.common_flags.clone()])));
        self.find_from(makers, &starts.collect::<Vec<_>>())
    }

    /// The same, from flags that some of the compilers are thought to have had.
    pub fn find_from(&self, makers: &[(Maker, Vec<Setting>)], starts: &[(usize, Vec<Vec<String>>)]) -> Found {
        let mut tried = 0;
        let mut read: Vec<Read> = Vec::new();
        let mut left: Vec<(usize, &[Vec<String>], Tried)> = starts.iter().map(|(i, f)| (*i, &f[..], none(&makers[*i].0, Vec::new()))).collect();
        for (count, keep) in [(5, 16), (12, 8), (30, 4)] {
            for (i, first, t) in &mut left {
                let m = &makers[*i].0;
                let levels: Vec<Vec<String>> = if t.functions == 0 { first.to_vec() } else { vec![t.flags.clone()] };
                tried += levels.len();
                let mut all: Vec<Tried> = levels.iter().filter_map(|f| self.with(m, f, &mut read, count)).collect();
                all.sort_by(better);
                if let Some(b) = all.into_iter().next() {
                    *t = b;
                }
            }
            left.sort_by(|a, b| better(&a.2, &b.2));
            // Those that can't be told apart from the last one kept stay too.
            let edge = left.get(keep - 1).map(|l| l.2.clone());
            left.retain(|l| edge.as_ref().is_none_or(|e| better(&l.2, e).is_le()));
        }
        let mut best: Vec<Tried> = left.iter().map(|l| l.2.clone()).collect();
        for (i, ..) in &left {
            let (m, settings) = &makers[*i];
            tried += self.flags(m, settings, &mut read, &mut best);
        }
        best.sort_by(better);
        let ties = best.iter().filter(|t| better(t, &best[0]).is_eq()).count();
        let next = best.get(ties).map_or(0.0, |t| t.alike);
        let confidence = best.first().map_or(0.0, |b| {
            let right = b.exact as f64 / b.functions.max(1) as f64;
            ((b.alike - next) * 4.0).clamp(0.0, 0.5) + right / 2.0
        });
        Found { best, ties, confidence, tried }
    }

    /// Try a compiler's settings together, take the best choice of each, and check that against
    /// changing one setting at a time.
    fn flags(&self, m: &Maker, settings: &[Setting], read: &mut Vec<Read>, best: &mut Vec<Tried>) -> usize {
        if settings.is_empty() {
            return 0;
        }
        let join = |r: &[usize]| settings.iter().zip(r).flat_map(|(s, c)| s[*c].clone()).collect::<Vec<String>>();
        let choices: Vec<usize> = settings.iter().map(Vec::len).collect();
        let runs = arrays::runs(&choices);
        let results: Vec<Tried> = runs.iter().map(|r| self.with(m, &join(r), read, 12).unwrap_or_else(|| none(m, join(r)))).collect();
        let scores: Vec<f64> = results.iter().map(|t| t.alike + t.exact as f64 / t.functions.max(1) as f64).collect();
        let top = |e: &Vec<f64>| (0..e.len()).max_by(|a, b| e[*a].total_cmp(&e[*b])).unwrap_or(0);
        let mut at: Vec<usize> = arrays::effects(&choices, &runs, &scores).iter().map(top).collect();
        let mut count = runs.len() + 1;
        let mut now = self.with(m, &join(&at), read, 30).unwrap_or_else(|| none(m, join(&at)));
        // Settings that work on each other show only here.
        for k in 0..choices.len() {
            for c in 0..choices[k] {
                if c == at[k] {
                    continue;
                }
                let mut other = at.clone();
                other[k] = c;
                let Some(t) = self.with(m, &join(&other), read, 30) else { continue };
                count += 1;
                match better(&t, &now) {
                    std::cmp::Ordering::Less => (at, now) = (other, t),
                    std::cmp::Ordering::Equal => best.push(t),
                    std::cmp::Ordering::Greater => {}
                }
            }
        }
        best.push(now);
        count
    }
}

/// Nothing came of trying it.
fn none(m: &Maker, flags: Vec<String>) -> Tried {
    Tried { compiler: m.id.clone(), flags, functions: 0, compiled: 0, exact: 0, alike: 0.0 }
}

/// The better first; equal when nothing tells them apart.
fn better(a: &Tried, b: &Tried) -> std::cmp::Ordering {
    b.exact.cmp(&a.exact).then(((b.alike * 1e4) as i64).cmp(&((a.alike * 1e4) as i64)))
}

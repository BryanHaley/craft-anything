//! The search over the rewrites of one function's text. It proposes versions; whoever has it
//! compiles them and says what each came to.

use super::{Kind, Rng, Types, rewrite};
use std::collections::{BTreeSet, VecDeque};

/// Tries at finding a rewrite that changes something, for one version. Most kinds find nothing in a
/// short function: with 24, FDNY's sub_4173b0 was given up on after 12 of its 1,000 versions.
const TRIES: usize = 200;
/// Kinds picked for a rewrite added to another, until one finds something to do.
const PICKS: usize = 12;
/// The most rewrites added at once to a version whose single ones have all been tried.
const DEEPEST: usize = 4;
/// Versions with nothing better before the search goes back to the best.
const ASTRAY: u32 = 60;

/// How near a version comes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Near {
    /// The share that matches: what a version is kept for.
    pub share: f64,
    /// Which of two with the same share is nearer.
    pub alike: f64,
    /// The instructions themselves: two versions with the same are the same to the compiler.
    pub code: u64,
}

/// A version made: its last rewrite's kind, every step from the best to it, and its code.
#[derive(Debug, Clone)]
pub struct Version {
    pub kind: Kind,
    pub said: Vec<String>,
    pub code: String,
}

/// What a version came to beside where the search stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Better than the best: [`Walk::keep`] takes it.
    Better,
    /// The compiler made the same of it.
    Same,
    NoBetter,
    Less,
}

pub struct Walk {
    names: Vec<String>,
    types: Types,
    rng: Rng,
    seen: BTreeSet<String>,
    best: (String, Option<Near>),
    /// Where it stands, and the steps from the best to there: some are no better, as two changes
    /// are often needed at once.
    now: (String, Option<Near>, Vec<String>),
    /// Versions to try before any other: the locals in other orders, or a statement at each place it
    /// can go, and what each is said to be.
    first: VecDeque<(Kind, String, String)>,
    astray: u32,
}

impl Walk {
    /// From `code`, the definition of one of `names`; `near` says how near it is, when versions
    /// can be compiled by themselves.
    pub fn new(code: &str, near: Option<Near>, names: &[String], declarations: &str, rng: Rng) -> Self {
        Self {
            names: names.to_vec(),
            types: Types::of(declarations, code),
            rng,
            seen: BTreeSet::from([code.to_string()]),
            best: (code.to_string(), near),
            now: (code.to_string(), near, Vec::new()),
            first: VecDeque::new(),
            astray: 0,
        }
    }

    #[must_use]
    pub fn with_first(mut self, first: impl IntoIterator<Item = (Kind, String, String)>) -> Self {
        self.first = first.into_iter().collect();
        self
    }

    pub fn best(&self) -> &str {
        &self.best.0
    }

    /// The random source as the search leaves it, for the next one.
    pub fn rng(&self) -> Rng {
        self.rng.clone()
    }

    fn version(&mut self) -> Option<Version> {
        if let Some((kind, said, code)) = self.first.pop_front() {
            return Some(Version { kind, said: vec![said], code });
        }
        let quick = self.best.1.is_some();
        for n in 0..TRIES * if quick { DEEPEST } else { 1 } {
            let kind = Kind::any(&mut self.rng);
            let Some((said, code)) = rewritten(&self.now.0, &self.names, kind, &self.types, &mut self.rng) else { continue };
            let mut v = Version { kind, said: self.now.2.iter().cloned().chain([said]).collect(), code };
            // Two at once now and then, where one alone may do nothing, and more once the single
            // ones are used up: most of a function's leave its code as it was, and FDNY's
            // sub_42b4e0, one instruction off, was given up on after 27.
            let more = n / TRIES + usize::from(quick && self.rng.below(4) == 0);
            for _ in 0..more {
                let another = (0..PICKS).find_map(|_| {
                    let kind = Kind::any(&mut self.rng);
                    rewritten(&v.code, &self.names, kind, &self.types, &mut self.rng)
                });
                if let Some((said, code)) = another {
                    v.said.push(said);
                    v.code = code;
                }
            }
            if !self.seen.contains(&v.code) {
                return Some(v);
            }
        }
        None
    }

    /// Up to `n` versions not tried before; none when there is nothing left to try.
    pub fn propose(&mut self, n: usize) -> Vec<Version> {
        if self.astray >= ASTRAY {
            self.back();
        }
        let mut out = Vec::new();
        while out.len() < n {
            let Some(v) = self.version() else {
                // Nothing new to do here: from the best again, or there is nothing left at all.
                if !out.is_empty() || self.now.2.is_empty() {
                    break;
                }
                self.back();
                continue;
            };
            self.seen.insert(v.code.clone());
            out.push(v);
        }
        self.astray += u32::try_from(out.len()).unwrap_or(u32::MAX);
        out
    }

    fn back(&mut self) {
        self.astray = 0;
        self.now = (self.best.0.clone(), self.best.1, Vec::new());
    }

    /// Hear what a version came to, and perhaps go on from it.
    pub fn judge(&mut self, v: &Version, n: Near) -> Step {
        let (Some(top), Some(at)) = (self.best.1, self.now.1) else { return Step::Better };
        if n.share > top.share {
            return Step::Better;
        }
        let rank = |n: Near| (n.share, n.alike);
        let same = n.code == at.code;
        // A step that is no worse is sometimes where the next one starts.
        let less = n.share < at.share;
        if !same && rank(n) >= rank(at) && (rank(n) > rank(at) || self.rng.below(3) == 0) {
            self.now = (v.code.clone(), Some(n), v.said.clone());
        }
        if same {
            Step::Same
        } else if less {
            Step::Less
        } else {
            Step::NoBetter
        }
    }

    /// Take a version as the best.
    pub fn keep(&mut self, v: Version, near: Option<Near>) {
        self.best = (v.code, near);
        self.back();
    }
}

/// [`rewrite`], with C it fails on left as it is: a crash took FDNY's lane with it, and forty
/// minutes and its function's best answer too.
fn rewritten(code: &str, names: &[String], kind: Kind, types: &Types, rng: &mut Rng) -> Option<(String, String)> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rewrite(code, names, kind, types, rng))).unwrap_or_else(|_| {
        log::warn!("a rewrite failed on {} ({}); the search goes on without it", names.first().map_or("a function", String::as_str), kind.name());
        None
    })
}

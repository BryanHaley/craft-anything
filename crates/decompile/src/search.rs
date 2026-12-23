//! Finding the way of writing a function that its compiler turns back into the original.
//!
//! Each round changes a few places in what's best so far, compiles every change with the
//! original's compiler, and keeps the best. Nothing kept ever scores lower than the first draft.

use crate::compiler::Unit;
use crate::moves::{self, Done, Move};
use crate::program::Program;
use crate::raise::Choices;
use crate::score::Score;
use crate::split::Split;
use crate::tree::Source;
use crate::{CHOICES, Destructors, in_parallel, print};
use rayon::prelude::*;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

/// How hard to look.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub time: Duration,
    /// Changes tried for each function in a round.
    pub each: usize,
    /// Rounds with nothing better before a function is left.
    pub patience: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { time: Duration::from_secs(3600), each: 48, patience: 10 }
    }
}

/// What came of a function.
#[derive(Debug, Clone)]
pub struct Found {
    pub entry: u32,
    pub text: String,
    /// None when nothing compiled.
    pub score: Option<Score>,
    pub error: String,
    /// The first draft's.
    pub first: Option<Score>,
    pub tries: usize,
    /// The moves that made it better.
    pub moves: Vec<Move>,
}

impl Found {
    fn exact(&self) -> bool {
        self.score.as_ref().is_some_and(|s| s.exact)
    }

    fn worth(&self) -> Worth {
        worth(self.score.as_ref())
    }
}

struct Job {
    found: Found,
    /// Where the search stands: as good as the best, perhaps written another way.
    here: Source,
    seen: HashSet<u64>,
    idle: u32,
    random: u64,
    /// Changes that each did some good in the last round.
    good: Vec<Vec<Move>>,
    size: usize,
}

struct Try {
    job: usize,
    text: String,
    moves: Vec<Move>,
}

fn hash(t: &str) -> u64 {
    let mut h = DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

/// Higher is better.
type Worth = (bool, f64, f64, u32);

fn worth(s: Option<&Score>) -> Worth {
    s.map_or((false, -1.0, -1.0, 0), |s| (s.exact, s.share(), s.strict_share(), s.first))
}

fn changed(s: &Source, m: &[Move]) -> Source {
    let mut now = s.clone();
    for m in m {
        if let Done::Yes(x) = moves::apply(&now, *m) {
            now = *x;
        }
    }
    now
}

impl Job {
    /// Numbers that are the same each time the search is run.
    fn next(&mut self) -> usize {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random >> 8) as usize
    }

    fn open(&self, limits: Limits) -> bool {
        !self.found.exact() && self.idle < limits.patience
    }

    /// Changes to try, those near the first instruction that differs before others.
    fn tries(&mut self, p: &Program, job: usize, each: usize) -> Vec<Try> {
        let mut out = Vec::new();
        let here = self.here.clone();
        // What did some good on its own, together.
        let good = std::mem::take(&mut self.good);
        for n in 2..=good.len() {
            let moves = good[..n].concat();
            let text = print::print(p, &changed(&here, &moves));
            if self.seen.insert(hash(&text)) {
                out.push(Try { job, text, moves });
            }
        }
        let first = self.found.score.as_ref().map_or(0.0, |s| s.first as f32 / self.size.max(1) as f32);
        let spread = 0.3 + 0.3 * self.idle as f32;
        let mut places: Vec<(f32, Move)> = moves::places(&here).into_iter().map(|(m, far)| ((far - first).abs() + (self.next() % 1000) as f32 / 1000.0 * spread, m)).collect();
        places.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (_, m) in &places {
            let mut m = *m;
            while out.len() < each {
                match moves::apply(&here, m) {
                    Done::Yes(x) => {
                        let text = print::print(p, &x);
                        if self.seen.insert(hash(&text)) {
                            out.push(Try { job, text, moves: vec![m] });
                        }
                    }
                    Done::Not => {}
                    Done::Over => break,
                }
                m = m.next();
            }
        }
        // One change isn't enough: several at once.
        let mut spare = 3 * each;
        while out.len() < each && spare > 0 {
            spare -= 1;
            let n = 2 + self.next() % (1 + self.idle as usize).min(3);
            let mut now = here.clone();
            let mut done = Vec::new();
            for _ in 0..n {
                let at = moves::places(&now);
                for _ in 0..30 {
                    let (mut m, _) = at[self.next() % at.len()];
                    for _ in 0..self.next() % 3 {
                        m = m.next();
                    }
                    if let Done::Yes(x) = moves::apply(&now, m) {
                        now = *x;
                        done.push(m);
                        break;
                    }
                }
            }
            let text = print::print(p, &now);
            if done.len() > 1 && self.seen.insert(hash(&text)) {
                out.push(Try { job, text, moves: done });
            }
        }
        out
    }

    /// Take the best of what a round found.
    fn settle(&mut self, mut better: Vec<(Score, Vec<Move>, String)>) {
        let was = self.found.worth();
        better.sort_by(|a, b| worth(Some(&b.0)).partial_cmp(&worth(Some(&a.0))).unwrap_or(std::cmp::Ordering::Equal).then(a.1.len().cmp(&b.1.len())));
        let improved = better.first().is_some_and(|b| worth(Some(&b.0)) > was);
        if improved {
            self.idle = 0;
            let (n, m, text) = better.remove(0);
            self.here = changed(&self.here, &m);
            // They were made from where it stood before, so most still apply.
            self.good = std::iter::once(Vec::new()).chain(better.into_iter().filter(|b| worth(Some(&b.0)) > was).take(3).map(|b| b.1)).collect();
            (self.found.score, self.found.text) = (Some(n), text);
            self.found.moves.extend(m);
            return;
        }
        self.idle += 1;
        if !better.is_empty() {
            // As good but written another way is somewhere new to look from.
            let k = self.next() % better.len();
            self.here = changed(&self.here, &better[k].1);
        }
    }
}

/// The ways of reading a whole function, the likeliest first.
fn readings() -> Vec<(Choices, bool)> {
    let mut out = vec![(CHOICES, true), (CHOICES, false)];
    for objects in [true, false] {
        for n in 1..16 {
            let on = |k: u32| n >> k & 1 == 0;
            out.push((Choices { repeat: !on(0), pointers: on(1), structures: on(2), object: on(3), ..CHOICES }, objects));
        }
        for gives in [true, false] {
            out.push((Choices { gives: Some(gives), ..CHOICES }, objects));
        }
    }
    out
}

/// Look for the best source of each function. `tell` hears how it's going: how many are exact,
/// how many are still being worked on, and how many sources were compiled.
pub fn search(s: &Split, entries: &[u32], limits: Limits, tell: &dyn Fn(usize, usize, usize)) -> Vec<Found> {
    let start = Instant::now();
    let destructors = Destructors::of(s);
    let drafts = in_parallel(entries, |e, l| {
        let mut seen = HashSet::new();
        let mut all = Vec::new();
        for (c, objects) in readings() {
            if let Some(x) = crate::source(s, e, l, &destructors, c, objects) {
                let text = print::print(&s.program, &x);
                if seen.insert(hash(&text)) {
                    all.push((text, x));
                }
            }
        }
        Some((e, all, seen))
    });
    let (mut jobs, mut tries, mut sources) = (Vec::new(), Vec::new(), Vec::new());
    for (e, all, seen) in drafts {
        let Some((text, here)) = all.first().cloned() else { continue };
        let found = Found { entry: e, text, score: None, error: String::new(), first: None, tries: 0, moves: Vec::new() };
        for (text, x) in all {
            tries.push(Try { job: jobs.len(), text, moves: Vec::new() });
            sources.push(x);
        }
        jobs.push(Job { found, here, seen, idle: 0, random: 0x9e37_79b9_7f4a_7c15 ^ (u64::from(e) << 8), good: Vec::new(), size: s.target(e).len() });
    }
    let mut compiled = tries.len();
    let results = measure(s, &jobs, &tries);
    for ((t, r), x) in tries.into_iter().zip(results).zip(sources) {
        let j = &mut jobs[t.job];
        j.found.tries += 1;
        match r {
            Ok(n) => {
                if j.found.tries == 1 {
                    j.found.first = Some(n.clone());
                }
                if worth(Some(&n)) > j.found.worth() {
                    (j.found.score, j.found.text, j.here) = (Some(n), t.text, x);
                }
            }
            Err(m) if j.found.tries == 1 => j.found.error = m,
            Err(_) => {}
        }
    }
    loop {
        let left = jobs.iter().filter(|j| j.open(limits)).count();
        tell(jobs.iter().filter(|j| j.found.exact()).count(), left, compiled);
        if left == 0 || start.elapsed() > limits.time {
            break;
        }
        let tries: Vec<Try> = jobs.par_iter_mut().enumerate().with_max_len(1).filter(|(_, j)| j.open(limits)).flat_map_iter(|(k, j)| j.tries(&s.program, k, limits.each)).collect();
        let mut better: Vec<Vec<(Score, Vec<Move>, String)>> = jobs.iter().map(|_| Vec::new()).collect();
        for part in tries.chunks(4800) {
            // Time may be up in the middle of a long round.
            if start.elapsed() > limits.time {
                break;
            }
            compiled += part.len();
            for (t, r) in part.iter().zip(measure(s, &jobs, part)) {
                let j = &mut jobs[t.job];
                j.found.tries += 1;
                if let Ok(n) = r
                    && worth(Some(&n)) >= j.found.worth()
                {
                    better[t.job].push((n, t.moves.clone(), t.text.clone()));
                }
            }
        }
        jobs.par_iter_mut().zip(better).filter(|(j, _)| j.open(limits)).for_each(|(j, b)| j.settle(b));
    }
    jobs.into_iter().map(|j| j.found).collect()
}

fn measure(s: &Split, jobs: &[Job], tries: &[Try]) -> Vec<Result<Score, String>> {
    let units: Vec<Unit> = tries.iter().map(|t| Unit { text: t.text.clone(), cpp: true }).collect();
    s.compiler.compile_each(&units, &|i, r| match r {
        Ok(o) => s.score(jobs[tries[i].job].found.entry, &o).ok_or_else(|| "no function for it".to_string()),
        Err(f) => Err(f.errors.first().map(|x| format!("{}: {}", x.0, x.1)).unwrap_or_default()),
    })
}

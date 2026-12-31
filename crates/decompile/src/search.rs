//! Finding the way of writing a function that its compiler turns back into the original.
//!
//! Each round changes a few places in what's best so far, compiles every change with the
//! original's compiler, and keeps the best. Nothing kept ever scores lower than the first draft.
//!
//! Changes come from two places: moves on the source tree ([`moves`]), and rewrites of the printed
//! text ([`crate::rewrite`]). The tree doesn't know what a rewrite did, so the best of each is kept,
//! and the better of the two is what's found. The rewrites go on from that; the moves from the tree.

use crate::compiler::Unit;
use crate::moves::{self, Done, Move};
use crate::program::Program;
use crate::raise::{ACCESSORS, Choices, FORMS, REPEATED, SAME};
use crate::rewrite::{Near, Rng, Step, Version, Walk};
use crate::score::Score;
use crate::seen::with_callees;
use crate::split::Split;
use crate::tree::Source;
use crate::types::Types;
use crate::{CHOICES, Destructors, in_parallel, print};
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashSet};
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

/// One in this many of the changes tried is a rewrite of the text. (Fewer until the moves are
/// stuck and half from then on came out no better.)
const REWRITES: usize = 4;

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
    /// The rewrites of its text that made it better still, in words.
    pub rewrites: Vec<String>,
    /// Callees whose source goes in front of it.
    pub after: Vec<u32>,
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
    /// The source of the best, and of the first draft, to start again from.
    best: Source,
    draft: Source,
    /// What the best source scores. A rewrite of the text may have done better.
    stands: Option<Score>,
    /// The best the text has been without rewrites, and the callees in front of it.
    plain: (String, Vec<u32>),
    /// The instructions of what's found.
    code: u64,
    /// The rewriting of the text, once it began.
    walk: Option<Walk>,
    seen: HashSet<u64>,
    idle: u32,
    random: u64,
    /// The callees in front where the search stands, and the moves that led to the best source.
    stood: Vec<u32>,
    made: Vec<Move>,
    /// Changes that each did some good in the last round.
    good: Vec<Vec<Move>>,
    size: usize,
    /// Callees that could go in front.
    callees: Vec<u32>,
    /// Those, and what they call in turn: only small ones, and all.
    deep: [Vec<u32>; 2],
}

struct Try {
    job: usize,
    text: String,
    moves: Vec<Move>,
    after: Vec<u32>,
    /// The rewrite of the text it is, when it's one.
    version: Option<Version>,
}

/// A score, and which instructions got it.
type Measured = (Score, u64);

type Better = Vec<(Measured, Vec<Move>, String, Vec<u32>)>;

/// Sources good enough to stand in front of a caller.
type Known = BTreeMap<u32, String>;

/// What each function calls.
type Calls = BTreeMap<u32, Vec<u32>>;

/// Each function's first draft with every callee's source in front, compiled: what it scores, or
/// why it can't be. A search only drops what doesn't compile, so this is how to see that the
/// sources put together are good ones.
pub fn fronted(s: &Split, entries: &[u32]) -> Vec<(u32, Result<Score, String>)> {
    let destructors = Destructors::of(s);
    let types = crate::whole_types(s, &destructors);
    let (inner, _, known) = callees(s, entries, &destructors, &types);
    let callers: Vec<u32> = entries.iter().copied().filter(|e| inner.get(e).is_some_and(|l| !l.is_empty())).collect();
    let made = in_parallel(&callers, |e, l| {
        let mut x = crate::source(s, e, l, &destructors, CHOICES, true)?;
        crate::handed::apply(&mut x, &types.handed);
        Some((e, dressed(print::print(&s.program, &types, &x), inner.get(&e)?, &known)))
    });
    let mut out = Vec::new();
    let (mut of, mut units) = (Vec::new(), Vec::new());
    for (e, text) in made {
        match text {
            Some(text) => {
                of.push(e);
                units.push(Unit { text, cpp: true });
            }
            None => out.push((e, Err("a callee's source can't go in front".to_string()))),
        }
    }
    let results = s.compiler.compile_each(&units, &|k, r| match r {
        Ok(o) => s.score(of[k], &o).ok_or_else(|| "the function isn't in what was compiled".to_string()),
        Err(f) => Err(f
            .errors
            .first()
            .map(|(l, m)| format!("{l}: {m} | {}", units[k].text.lines().nth((*l as usize).saturating_sub(1)).unwrap_or("")))
            .unwrap_or_default()),
    });
    out.extend(of.iter().copied().zip(results));
    out
}

/// The source with those callees' in front.
fn dressed(text: String, after: &[u32], known: &Known) -> Option<String> {
    if after.is_empty() {
        return Some(text);
    }
    let list: Vec<(u32, &str)> = after.iter().filter_map(|e| Some((*e, known.get(e)?.as_str()))).collect();
    with_callees(&text, &list)
}

/// Another choice of callees in front: none, all, or one more or fewer.
fn other(now: &[u32], callees: &[u32], random: usize) -> Vec<u32> {
    match random % 4 {
        0 if !now.is_empty() => Vec::new(),
        1 if now.len() < callees.len() => callees.to_vec(),
        _ => {
            let c = callees[random / 4 % callees.len()];
            let mut v: Vec<u32> = now.iter().copied().filter(|x| *x != c).collect();
            if v.len() == now.len() {
                v.push(c);
                v.sort_unstable();
            }
            v
        }
    }
}

fn hash(t: &str) -> u64 {
    let mut h = DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

/// How near, as the search over rewrites reads it: all of it only when it's exact.
fn nearness((s, code): &Measured) -> Near {
    Near { share: if s.exact { 2.0 } else { s.share() }, alike: s.strict_share() + f64::from(s.first) * 1e-6, code: *code }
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

    /// Rewrites of the text to try.
    fn rewrites(&mut self, job: usize, each: usize) -> Vec<Try> {
        let seed = self.next() as u64;
        let e = self.found.entry;
        let Some(score) = self.found.score.clone() else { return Vec::new() };
        if self.walk.as_ref().is_none_or(|w| w.best() != self.found.text) {
            let near = nearness(&(score, self.code));
            self.walk = Some(Walk::new(&self.found.text, Some(near), &[format!("sub_{e:08x}"), format!("C_{e:08x}")], "", Rng::new(seed)));
        }
        let Some(w) = &mut self.walk else { return Vec::new() };
        let made = w.propose(each);
        made.into_iter().map(|v| Try { job, text: v.code.clone(), moves: Vec::new(), after: self.found.after.clone(), version: Some(v) }).collect()
    }

    /// Hear what the rewrites came to.
    fn rewritten(&mut self, all: Vec<(Version, Measured)>) {
        let mut better: Option<(Version, Measured)> = None;
        let Some(w) = &mut self.walk else { return };
        for (v, m) in all {
            if w.judge(&v, nearness(&m)) == Step::Better && better.as_ref().is_none_or(|b| worth(Some(&m.0)) > worth(Some(&b.1.0))) {
                better = Some((v, m));
            }
        }
        // The moves may have done better still in the same round.
        let Some((v, m)) = better.filter(|b| worth(Some(&b.1.0)) > self.found.worth()) else { return };
        self.idle = 0;
        self.found.rewrites.extend(v.said.iter().map(|s| format!("{}: {s}", v.kind.name())));
        self.found.text.clone_from(&v.code);
        w.keep(v, Some(nearness(&m)));
        (self.found.score, self.code) = (Some(m.0), m.1);
    }

    /// Changes to try, those near the first instruction that differs before others.
    fn tries(&mut self, p: &Program, types: &Types, job: usize, each: usize, known: &Known) -> Vec<Try> {
        let mut out = self.rewrites(job, each / REWRITES);
        let after = self.stood.clone();
        if !self.callees.is_empty() {
            let text = print::print(p, types, &self.here);
            let mut sets = vec![Vec::new(), self.callees.clone(), self.deep[0].clone(), self.deep[1].clone()];
            let near = if self.callees.len() <= 6 { self.callees.len() } else { 3 };
            for _ in 0..near {
                let n = self.next();
                sets.push(other(&after, &self.callees, 4 * (n / 4) + 2));
            }
            for after in sets {
                if let Some(text) = dressed(text.clone(), &after, known)
                    && self.seen.insert(hash(&text))
                {
                    out.push(Try { job, text, moves: Vec::new(), after, version: None });
                }
            }
        }
        let here = self.here.clone();
        // What did some good on its own, together.
        let good = std::mem::take(&mut self.good);
        for n in 2..=good.len() {
            let moves = good[..n].concat();
            if let Some(text) = dressed(print::print(p, types, &changed(&here, &moves)), &after, known)
                && self.seen.insert(hash(&text))
            {
                out.push(Try { job, text, moves, after: after.clone(), version: None });
            }
        }
        let first = self.found.score.as_ref().map_or(0.0, |s| s.first as f32 / self.size.max(1) as f32);
        let spread = 0.3 + 0.3 * self.idle as f32;
        let mut places: Vec<(f32, Move)> =
            moves::places(&here).into_iter().map(|(m, far)| ((far - first).abs() + (self.next() % 1000) as f32 / 1000.0 * spread, m)).collect();
        places.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (_, m) in &places {
            let mut m = *m;
            while out.len() < each {
                match moves::apply(&here, m) {
                    Done::Yes(x) => {
                        if let Some(text) = dressed(print::print(p, types, &x), &after, known)
                            && self.seen.insert(hash(&text))
                        {
                            out.push(Try { job, text, moves: vec![m], after: after.clone(), version: None });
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
            let after = if !self.callees.is_empty() && spare.is_multiple_of(4) {
                let n = self.next();
                other(&after, &self.callees, n)
            } else {
                after.clone()
            };
            if done.len() > 1
                && let Some(text) = dressed(print::print(p, types, &now), &after, known)
                && self.seen.insert(hash(&text))
            {
                out.push(Try { job, text, moves: done, after, version: None });
            }
        }
        out
    }

    /// Look again from the best there is, or from the first draft: ways as good as each other lead
    /// away from both, and not always to anything.
    fn again(&mut self, turn: usize) {
        self.idle = 0;
        self.stood = Vec::new();
        self.here = if turn.is_multiple_of(2) { self.best.clone() } else { self.draft.clone() };
    }

    /// Take the best of what a round found.
    fn settle(&mut self, mut better: Better) {
        let was = worth(self.stands.as_ref());
        better.sort_by(|a, b| worth(Some(&b.0.0)).partial_cmp(&worth(Some(&a.0.0))).unwrap_or(std::cmp::Ordering::Equal).then(a.1.len().cmp(&b.1.len())));
        let improved = better.first().is_some_and(|b| worth(Some(&b.0.0)) > was);
        if improved {
            self.idle = 0;
            let ((n, code), m, text, after) = better.remove(0);
            self.stood.clone_from(&after);
            self.here = changed(&self.here, &m);
            self.best = self.here.clone();
            // They were made from where it stood before, so most still apply.
            self.good = std::iter::once(Vec::new()).chain(better.into_iter().filter(|b| worth(Some(&b.0.0)) > was).take(3).map(|b| b.1)).collect();
            self.stands = Some(n.clone());
            self.plain = (text.clone(), after.clone());
            self.made.extend(m);
            if worth(Some(&n)) > self.found.worth() {
                (self.found.score, self.found.text, self.found.after, self.code) = (Some(n), text, after, code);
                self.found.moves.clone_from(&self.made);
                self.found.rewrites.clear();
            }
            return;
        }
        self.idle += 1;
        if !better.is_empty() {
            // As good but written another way is somewhere new to look from.
            let k = self.next() % better.len();
            self.here = changed(&self.here, &better[k].1);
            self.stood.clone_from(&better[k].3);
        }
    }
}

/// Whether a function copies a register to eax right before it puts back the others and returns.
fn puts_last(code: &[Instruction]) -> bool {
    let puts_back = |i: &&Instruction| match i.mnemonic() {
        Mnemonic::Pop | Mnemonic::Leave => true,
        Mnemonic::Mov => i.memory_segment() == Register::FS || i.op0_register() == Register::ESP,
        Mnemonic::Add => i.op0_register() == Register::ESP,
        _ => false,
    };
    let ends: Vec<usize> = (0..code.len()).filter(|k| code[*k].flow_control() == FlowControl::Return).collect();
    !ends.is_empty()
        && ends.iter().all(|k| {
            let last = code[..*k].iter().rev().find(|i| !puts_back(i));
            last.is_some_and(|i| i.mnemonic() == Mnemonic::Mov && i.op0_register() == Register::EAX && i.op1_kind() == OpKind::Register)
        })
}

/// How often forms are added to, or taken from, the best so far without time to search.
const ROUNDS: u32 = 1;

/// Turns with nothing better anywhere before a search ends early.
const TURNS: u32 = 4;

/// The ways of reading a whole function, the likeliest first.
fn readings() -> Vec<(Choices, bool)> {
    let mut out = vec![(CHOICES, true), (Choices { before: true, ..CHOICES }, true), (CHOICES, false), (Choices { table: false, ..CHOICES }, true)];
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
pub fn search(s: &Split, entries: &[u32], limits: Limits, tell: &dyn Fn(usize, usize, usize) -> bool) -> Vec<Found> {
    let start = Instant::now();
    let destructors = Destructors::of(s);
    let types = crate::whole_types(s, &destructors);
    let drafts = in_parallel(entries, |e, l| {
        let mut seen = HashSet::new();
        let mut all = Vec::new();
        let mut ways = readings();
        // One that puts something in eax last of all gives that back.
        if s.program.functions.get(&e).is_some_and(|f| puts_last(&s.program.instructions(f))) {
            ways.retain(|w| w.0.gives != Some(false));
        }
        if limits.time.is_zero() {
            // With no time, each function is written the two likeliest ways only, and as one that
            // gives back what its last call does, which nothing in it may show.
            ways.truncate(1);
            ways.extend(FORMS.iter().chain([&(ACCESSORS | REPEATED), &(SAME | REPEATED)]).map(|forms| (Choices { forms: *forms, ..CHOICES }, true)));
            ways.push((Choices { gives: Some(true), ..CHOICES }, true));
        }
        for (c, objects) in ways {
            if limits.time.is_zero() && c.gives.is_some() && all.first().is_some_and(|(_, x, _): &(String, Source, Choices)| x.gives.is_some()) {
                break;
            }
            let Some(x) = crate::source(s, e, l, &destructors, c, objects) else { continue };
            let mut given = x.clone();
            let has = crate::handed::apply(&mut given, &types.handed);
            for x in has.then_some(given).into_iter().chain([x]) {
                let text = print::print(&s.program, &types, &x);
                if seen.insert(hash(&text)) {
                    all.push((text, x, c));
                }
            }
        }
        Some((e, all, seen))
    });
    let (inner, deep, known) = callees(s, entries, &destructors, &types);
    let (mut jobs, mut tries, mut sources) = (Vec::new(), Vec::new(), Vec::new());
    // How the best of each was read.
    let mut chosen: Vec<Choices> = Vec::new();
    for (e, all, seen) in drafts {
        let Some((text, here, _)) = all.first().cloned() else { continue };
        let found =
            Found { entry: e, text, score: None, error: String::new(), first: None, tries: 0, moves: Vec::new(), rewrites: Vec::new(), after: Vec::new() };
        chosen.push(CHOICES);
        for (text, x, c) in all {
            tries.push(Try { job: jobs.len(), text, moves: Vec::new(), after: Vec::new(), version: None });
            sources.push((x, c));
        }
        jobs.push(Job {
            found,
            best: here.clone(),
            draft: here.clone(),
            here,
            stands: None,
            plain: (String::new(), Vec::new()),
            code: 0,
            walk: None,
            stood: Vec::new(),
            made: Vec::new(),
            seen,
            idle: 0,
            random: 0x9e37_79b9_7f4a_7c15 ^ (u64::from(e) << 8),
            good: Vec::new(),
            size: s.target(e).len(),
            callees: inner.get(&e).cloned().unwrap_or_default(),
            deep: deep.get(&e).cloned().unwrap_or_default(),
        });
    }
    let mut compiled = 0;
    let mut written: Vec<(usize, String)> = Vec::new();
    for round in 0..=ROUNDS {
        if round > 0 {
            let open: Vec<u32> = (0..jobs.len()).filter(|j| limits.time.is_zero() && !jobs[*j].found.exact()).map(|j| j as u32).collect();
            let more = in_parallel(&open, |j, l| {
                let e = jobs[j as usize].found.entry;
                let made = FORMS.iter().filter_map(|f| {
                    let c = Choices { forms: chosen[j as usize].forms ^ f, ..chosen[j as usize] };
                    let mut x = crate::source(s, e, l, &destructors, c, true)?;
                    crate::handed::apply(&mut x, &types.handed);
                    Some((print::print(&s.program, &types, &x), x, c))
                });
                Some((j as usize, made.collect::<Vec<_>>()))
            });
            (tries, sources) = (Vec::new(), Vec::new());
            for (job, all) in more {
                for (text, x, c) in all {
                    if jobs[job].seen.insert(hash(&text)) {
                        tries.push(Try { job, text, moves: Vec::new(), after: Vec::new(), version: None });
                        sources.push((x, c));
                    }
                }
            }
        }
        if tries.is_empty() {
            break;
        }
        compiled += tries.len();
        if limits.time.is_zero() {
            written.extend(tries.iter().map(|t| (t.job, t.text.clone())));
        }
        let results = measure(s, &jobs, &tries);
        for ((t, r), (x, c)) in std::mem::take(&mut tries).into_iter().zip(results).zip(std::mem::take(&mut sources)) {
            let j = &mut jobs[t.job];
            j.found.tries += 1;
            match r {
                Ok((n, code)) => {
                    if j.found.tries == 1 {
                        j.found.first = Some(n.clone());
                    }
                    if worth(Some(&n)) > j.found.worth() {
                        j.stands = Some(n.clone());
                        j.plain.0.clone_from(&t.text);
                        (j.found.score, j.found.text, j.code) = (Some(n), t.text, code);
                        (j.best, j.draft, j.here) = (x.clone(), x.clone(), x);
                        chosen[t.job] = c;
                    }
                }
                Err(m) if j.found.tries == 1 => j.found.error = m,
                Err(_) => {}
            }
        }
    }
    if limits.time.is_zero() {
        compiled += among(s, &mut jobs, &known, &written);
    }
    // Turns of looking again from the start, and how things stood at the last one.
    let (mut turns, mut stood, mut same) = (0, (0, 0), 0);
    loop {
        if limits.time > Duration::ZERO && start.elapsed() < limits.time && same < TURNS && !jobs.iter().any(|j| j.open(limits)) {
            let now = (
                jobs.iter().filter(|j| j.found.exact()).count(),
                jobs.iter().filter_map(|j| j.found.score.as_ref()).map(|n| u64::from(n.matched)).sum::<u64>(),
            );
            same = if now == stood { same + 1 } else { 0 };
            stood = now;
            jobs.iter_mut().filter(|j| !j.found.exact()).for_each(|j| j.again(turns));
            turns += 1;
        }
        let left = jobs.iter().filter(|j| j.open(limits)).count();
        let go = tell(jobs.iter().filter(|j| j.found.exact()).count(), left, compiled);
        if !go || left == 0 || start.elapsed() > limits.time {
            break;
        }
        let tries: Vec<Try> = jobs
            .par_iter_mut()
            .enumerate()
            .with_max_len(1)
            .filter(|(_, j)| j.open(limits))
            .flat_map_iter(|(k, j)| j.tries(&s.program, &types, k, limits.each, &known))
            .collect();
        let mut better: Vec<Better> = jobs.iter().map(|_| Vec::new()).collect();
        let mut rewritten: Vec<Vec<(Version, Measured)>> = jobs.iter().map(|_| Vec::new()).collect();
        for part in tries.chunks(4800) {
            // Time may be up in the middle of a long round.
            if start.elapsed() > limits.time {
                break;
            }
            compiled += part.len();
            for (t, r) in part.iter().zip(measure(s, &jobs, part)) {
                let j = &mut jobs[t.job];
                j.found.tries += 1;
                let Ok(n) = r else { continue };
                if let Some(v) = &t.version {
                    rewritten[t.job].push((v.clone(), n));
                } else if worth(Some(&n.0)) >= worth(j.stands.as_ref()) {
                    better[t.job].push((n, t.moves.clone(), t.text.clone(), t.after.clone()));
                }
            }
        }
        jobs.par_iter_mut().zip(better).zip(rewritten).filter(|((j, _), _)| j.open(limits)).for_each(|((j, b), w)| {
            j.settle(b);
            j.rewritten(w);
        });
    }
    jobs.into_iter().map(|j| settled(j.found, j.stands, j.plain, j.made)).collect()
}

/// What a search hands over. A rewrite is tried by what the compiler makes of it, not by what it
/// means: only one that gives the original's instructions is known to do what the original does.
fn settled(mut found: Found, score: Option<Score>, (text, after): (String, Vec<u32>), moves: Vec<Move>) -> Found {
    if !found.exact() && !found.rewrites.is_empty() && !text.is_empty() {
        (found.text, found.after, found.score, found.moves) = (text, after, score, moves);
        found.rewrites.clear();
    }
    found
}

/// Without time to look for more: each first draft after its callees, one by one, all of them, and
/// all that those call too. How many sources were compiled.
fn among(s: &Split, jobs: &mut [Job], known: &Known, written: &[(usize, String)]) -> usize {
    let mut sets = Vec::new();
    for (k, (job, _)) in written.iter().enumerate() {
        let Some(j) = jobs.get(*job).filter(|j| !j.found.exact() && !j.callees.is_empty()) else { continue };
        let one = j.callees.iter().map(|c| vec![*c]);
        sets.extend(j.deep.iter().cloned().chain([j.callees.clone()]).chain(one).collect::<BTreeSet<_>>().into_iter().map(|after| (k, after)));
    }
    let mut n = 0;
    // One the others can't be in a file with is left out.
    for _ in 0..8 {
        let mut tries = Vec::new();
        let mut of = Vec::new();
        for (k, after) in sets {
            let (job, text) = &written[k];
            if let Some(text) = dressed(text.clone(), &after, known).filter(|_| !after.is_empty() && !jobs[*job].found.exact()) {
                tries.push(Try { job: *job, text, moves: Vec::new(), after, version: None });
                of.push(k);
            }
        }
        sets = Vec::new();
        n += tries.len();
        let results = measure(s, jobs, &tries);
        for ((t, r), k) in tries.into_iter().zip(results).zip(of) {
            let j = &mut jobs[t.job];
            j.found.tries += 1;
            match r {
                Ok((n, code)) if worth(Some(&n)) > j.found.worth() => {
                    (j.found.score, j.found.text, j.found.after, j.code) = (Some(n), t.text, t.after, code);
                }
                Ok(_) => {}
                Err(why) => sets.extend(without(&t.text, t.after, &why).map(|after| (k, after))),
            }
        }
        if sets.is_empty() {
            break;
        }
    }
    n
}

/// The callees but for the one that an error is in, or is about.
fn without(text: &str, mut after: Vec<u32>, why: &str) -> Option<Vec<u32>> {
    let line = why.split(':').next()?.parse::<usize>().ok()?;
    let names = |t: &str| -> Vec<u32> { t.match_indices("sub_").filter_map(|(k, _)| u32::from_str_radix(t.get(k + 4..k + 12)?, 16).ok()).collect() };
    let lines: Vec<&str> = text.lines().take(line).collect();
    let within = lines.iter().rev().find(|l| l.ends_with(')') && !l.starts_with([' ', '#', '/'])).map(|l| names(l)).unwrap_or_default();
    let about = names(why).into_iter().chain(names(lines.last()?));
    let bad = within
        .into_iter()
        .take(1)
        .filter(|_| !lines.last().is_some_and(|l| l.ends_with(';') && !l.starts_with(' ')))
        .chain(about)
        .find(|e| after.contains(e))?;
    after.retain(|e| *e != bad);
    (!after.is_empty()).then_some(after)
}

/// What's called from a function, and from there, the nearest first; only through those wanted.
fn reached(calls: &Calls, from: u32, wanted: &dyn Fn(u32) -> bool) -> Vec<u32> {
    let mut list = vec![from];
    let mut k = 0;
    while k < list.len() && list.len() <= 40 {
        for c in calls.get(&list[k]).into_iter().flatten() {
            if !list.contains(c) && wanted(*c) {
                list.push(*c);
            }
        }
        k += 1;
    }
    list.truncate(41);
    list.remove(0);
    list
}

/// What each function calls that could have been in front of it, the same with all those call, and
/// their sources: only ones that come out exactly or nearly.
fn callees(s: &Split, entries: &[u32], destructors: &Destructors, types: &Types) -> (Calls, BTreeMap<u32, [Vec<u32>; 2]>, Known) {
    let own: BTreeSet<u32> = s.own().into_iter().collect();
    let called = |e: u32| -> Vec<u32> {
        let Some(f) = s.program.functions.get(&e) else { return Vec::new() };
        let list = s.program.instructions(f);
        let to = list.iter().filter(|i| i.is_call_near() || i.is_jmp_short_or_near()).map(iced_x86::Instruction::near_branch32);
        let all: BTreeSet<u32> = to.filter(|t| *t != e && own.contains(t) && s.program.functions.contains_key(t) && s.target(*t).len() <= 300).collect();
        all.into_iter().collect()
    };
    let mut calls: Calls = BTreeMap::new();
    let mut todo: Vec<u32> = entries.to_vec();
    while let Some(e) = todo.pop() {
        if let std::collections::btree_map::Entry::Vacant(new) = calls.entry(e) {
            todo.extend(new.insert(called(e)).iter());
        }
    }
    let all: Vec<u32> = calls.values().flatten().copied().collect::<BTreeSet<_>>().into_iter().collect();
    let made = in_parallel(&all, |e, l| Some((e, print::print(&s.program, types, &crate::source(s, e, l, destructors, CHOICES, true)?))));
    let units: Vec<Unit> = made.iter().map(|m| Unit { text: m.1.clone(), cpp: true }).collect();
    let good = s.compiler.compile_each(&units, &|i, r| r.ok().and_then(|o| s.score(made[i].0, &o)).is_some_and(|n| n.share() >= 0.25));
    let known: Known = made.into_iter().zip(good).filter(|m| m.1 && with_callees("", &[(m.0.0, &m.0.1)]).is_some()).map(|m| m.0).collect();
    for l in calls.values_mut() {
        l.retain(|e| known.contains_key(e));
    }
    // The compiler would take longer over more of them than over the function.
    let (mut near, mut deep) = (BTreeMap::new(), BTreeMap::new());
    for e in entries {
        let Some(direct) = calls.get(e) else { continue };
        deep.insert(*e, [reached(&calls, *e, &|c| calls.get(&c).is_none_or(|l| l.len() < 8)), reached(&calls, *e, &|_| true)]);
        near.insert(*e, direct.iter().copied().take(12).collect());
    }
    (near, deep, known)
}

fn measure(s: &Split, jobs: &[Job], tries: &[Try]) -> Vec<Result<Measured, String>> {
    let units: Vec<Unit> = tries.iter().map(|t| Unit { text: t.text.clone(), cpp: true }).collect();
    s.compiler.compile_each(&units, &|i, r| match r {
        Ok(o) => {
            let e = jobs[tries[i].job].found.entry;
            let mut h = DefaultHasher::new();
            if let Some(c) = s.compiled(e, &o) {
                c.code.hash(&mut h);
            }
            s.score(e, &o).map(|n| (n, h.finish())).ok_or_else(|| "no function for it".to_string())
        }
        Err(f) => Err(f.errors.first().map(|x| format!("{}: {}", x.0, x.1)).unwrap_or_default()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rewrite can change what the source means, so it only stays where the instructions are the
    /// original's.
    #[test]
    fn a_rewrite_stays_only_when_it_is_exact() {
        let near = Score { matched: 8, strict: 8, out_of: 9, ..Score::default() };
        let found = |exact: bool| Found {
            entry: 1,
            text: "rewritten".into(),
            score: Some(Score { exact, ..near.clone() }),
            error: String::new(),
            first: None,
            tries: 2,
            moves: Vec::new(),
            rewrites: vec!["a cast dropped".into()],
            after: Vec::new(),
        };
        let less = Score { matched: 7, ..near.clone() };
        let plain = || ("moved".to_string(), vec![5]);
        let f = settled(found(false), Some(less.clone()), plain(), Vec::new());
        assert_eq!((f.text.as_str(), f.score, f.after, f.rewrites.len()), ("moved", Some(less.clone()), vec![5], 0));
        assert_eq!(settled(found(true), Some(less), plain(), Vec::new()).text, "rewritten");
    }

    /// Callees that go in front together are only as good as the worst: one that doesn't compile
    /// with the rest is left out, whether the error is in it or in what calls it.
    #[test]
    fn the_callee_an_error_is_about_is_left_out() {
        let text = "void sub_00000001()\n{\n    x = 1;\n}\nvoid sub_00000003()\n{\n    sub_00000002(1);\n}\n";
        assert_eq!(without(text, vec![1, 2], "3: C2065: 'x' : undeclared identifier"), Some(vec![2]));
        assert_eq!(without(text, vec![1, 2], "7: C2664: 'sub_00000002' : cannot convert parameter 1"), Some(vec![1]));
        assert_eq!(without(text, vec![5], "7: C2664: 'sub_00000002' : cannot convert parameter 1"), None);
    }

    /// A search that took such a function for one that gives nothing back got nearer that way, and
    /// then couldn't be exact.
    #[test]
    fn what_goes_to_eax_last_is_given_back() {
        let code = |bytes: &[u8]| crate::program::decode(bytes, 0);
        // mov eax, esi; pop esi; ret
        assert!(puts_last(&code(&[0x8b, 0xc6, 0x5e, 0xc3])));
        // mov eax, [esi]; pop esi; ret
        assert!(!puts_last(&code(&[0x8b, 0x06, 0x5e, 0xc3])));
    }
}

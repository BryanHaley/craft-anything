//! A `switch` done with comparisons. One value looked at again and again, against one number after
//! another or as a search among them, with nothing else done on the way, was one statement.

use crate::pcode::{BoolOp, IntOp, IntSign, OpCode, signed};
use crate::ssa::{End, Id, Kind, Ssa};
use std::collections::{BTreeMap, BTreeSet};

/// The most values one can have.
const MOST: i64 = 256;

/// What a block tests: the value, what's added to it first, and where each kind of number goes.
struct Test {
    value: Id,
    op: IntOp,
    /// What it's compared with.
    with: i64,
    /// The number is the first of the two.
    turned: bool,
    yes: usize,
    no: usize,
}

/// A value without a number added to it, and that number.
fn from(s: &Ssa, id: Id) -> (Id, i64) {
    let n = s.node(id);
    let c = |k: usize| n.ins.get(k).and_then(|i| s.constant(*i)).map(|c| signed(c, n.size));
    match n.kind {
        Kind::Op(OpCode::Int(IntOp::Add)) if let Some(k) = c(1) => {
            let (x, j) = from(s, n.ins[0]);
            (x, j.wrapping_add(k))
        }
        Kind::Op(OpCode::Int(IntOp::Subtract)) if let Some(k) = c(1) => {
            let (x, j) = from(s, n.ins[0]);
            (x, j.wrapping_sub(k))
        }
        _ => (s.resolve(id), 0),
    }
}

fn test(s: &Ssa, b: usize) -> Option<Test> {
    let End::If { mut cond, mut yes, mut no } = s.blocks[b].end else { return None };
    while s.node(cond).kind == Kind::Op(OpCode::Bool(BoolOp::Negate)) {
        cond = s.node(cond).ins[0];
        (yes, no) = (no, yes);
    }
    let n = s.node(cond);
    let Kind::Op(OpCode::Int(op @ (IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_)))) = n.kind else { return None };
    let (x, y) = (*n.ins.first()?, *n.ins.get(1)?);
    let (value, c, turned) = match (s.constant(x), s.constant(y)) {
        (None, Some(c)) => (x, c, false),
        (Some(c), None) => (y, c, true),
        _ => return None,
    };
    let size = s.node(value).size;
    if !matches!(size, 1 | 2 | 4) {
        return None;
    }
    let (own, more) = from(s, value);
    let exact = matches!(op, IntOp::Equal | IntOp::NotEqual);
    // Only the same number comes out whatever is added first.
    let (value, with) = if more != 0 && exact { (own, signed((signed(c, size).wrapping_sub(more)) as u64, size)) } else { (s.resolve(value), signed(c, size)) };
    Some(Test { value, op, with, turned, yes, no })
}

impl Test {
    /// Whether a number goes the way of `yes`.
    fn takes(&self, v: i64, size: u32) -> bool {
        let (a, b) = if self.turned { (self.with, v) } else { (v, self.with) };
        let bits = |x: i64| x as u64 & (u64::MAX >> (64 - 8 * size));
        match self.op {
            IntOp::Equal => a == b,
            IntOp::NotEqual => a != b,
            IntOp::LessThan(IntSign::Signed) => a < b,
            IntOp::LessThan(IntSign::Unsigned) => bits(a) < bits(b),
            IntOp::LessThanOrEqual(IntSign::Signed) => a <= b,
            IntOp::LessThanOrEqual(IntSign::Unsigned) => bits(a) <= bits(b),
            _ => false,
        }
    }
}

/// The values a way from one block to another hands on.
fn handed(s: &Ssa, from: usize, to: usize) -> Vec<Id> {
    let Some(k) = s.blocks[to].preds.iter().position(|p| *p == from) else { return Vec::new() };
    let live = |p: &&Id| s.resolve(**p) == **p;
    let last = |p: &Id| {
        let n = s.node(*p);
        let extra = n.ins.len() - s.blocks[to].preds.len().min(n.ins.len());
        n.ins.get(k + extra).map(|i| s.resolve(*i))
    };
    s.blocks[to].phis.iter().filter(live).filter_map(last).collect()
}

/// Find each and make it one: the value, which numbers go where, and where the rest go.
/// `once`: the value is only read once for it, so two tests are enough to tell.
pub fn find(s: &mut Ssa, once: bool) {
    for b in 0..s.blocks.len() {
        let Some(first) = test(s, b) else { continue };
        let (value, size) = (first.value, s.node(first.value).size);
        // The tests that follow of the same value, and where they leave for.
        let mut tests: BTreeMap<usize, Test> = BTreeMap::from([(b, first)]);
        let mut todo = vec![b];
        while let Some(k) = todo.pop() {
            for t in [tests[&k].yes, tests[&k].no] {
                let x = &s.blocks[t];
                let bare = t != b && !tests.contains_key(&t) && x.preds.iter().all(|p| tests.contains_key(p)) && x.phis.iter().all(|p| s.resolve(*p) != *p);
                let idle = x.effects.iter().all(|e| s.resolve(*e) == s.resolve(value));
                if bare
                    && idle
                    && let Some(more) = test(s, t).filter(|m| m.value == value)
                {
                    tests.insert(t, more);
                    todo.push(t);
                }
            }
        }
        // One that comes back to its own start goes round for ever.
        if tests.values().any(|t| t.yes == b || t.no == b) {
            continue;
        }
        // Numbers next to those that are asked for go every way there is.
        let mut edges: BTreeSet<i64> = BTreeSet::from([i64::MIN >> (64 - 8 * size), i64::MAX >> (64 - 8 * size), 0, -1]);
        for t in tests.values() {
            edges.extend([t.with - 1, t.with, t.with + 1]);
        }
        let (low, high) = (i64::MIN >> (64 - 8 * size), i64::MAX >> (64 - 8 * size));
        let leads = |v: i64| {
            let mut at = b;
            for _ in 0..=tests.len() {
                let Some(t) = tests.get(&at) else { break };
                at = if t.takes(v, size) { t.yes } else { t.no };
            }
            at
        };
        let rest = leads(low);
        if leads(high) != rest {
            continue;
        }
        let edges: Vec<i64> = edges.into_iter().filter(|e| (low..=high).contains(e)).collect();
        let mut cases: BTreeMap<i64, usize> = BTreeMap::new();
        let mut wide = false;
        for w in edges.windows(2) {
            // All between two neighbours go the way of the first or, with nothing between, not at all.
            let to = leads(w[0]);
            if to == rest {
                continue;
            }
            let end = if w[1] == w[0] + 1 || leads(w[0] + 1) != to { w[0] } else { w[1] - 1 };
            wide |= end - w[0] > MOST || cases.len() as i64 > MOST;
            if wide {
                break;
            }
            cases.extend((w[0]..=end).map(|v| (v, to)));
        }
        let places: BTreeSet<usize> = cases.values().copied().collect();
        let stretches = cases.keys().filter(|k| cases.get(&(**k - 1)) != cases.get(k)).count();
        let ordered = tests.values().any(|t| !matches!(t.op, IntOp::Equal | IntOp::NotEqual));
        let enough = if once { tests.len() > 1 && stretches > 1 } else { places.len() > 1 && (tests.len() > 2 && stretches > 2 || ordered && stretches > 1) };
        if wide || !enough || tests.contains_key(&rest) || places.iter().any(|p| tests.contains_key(p)) {
            continue;
        }
        let ends: BTreeSet<usize> = places.iter().copied().chain([rest]).collect();
        let into: Vec<(usize, Vec<usize>)> =
            ends.iter().map(|t| (*t, s.blocks[*t].preds.iter().copied().filter(|p| tests.contains_key(p)).collect())).collect();
        if !into.iter().all(|(t, from)| from.iter().map(|p| handed(s, *p, *t)).collect::<BTreeSet<_>>().len() == 1) {
            continue;
        }
        for (t, from) in &into {
            for p in from.iter().skip(1) {
                crate::reals::cut(s, *p, *t);
            }
            for p in &mut s.blocks[*t].preds {
                if *p == from[0] {
                    *p = b;
                }
            }
        }
        for k in tests.keys().filter(|k| **k != b) {
            let gone = &mut s.blocks[*k];
            gone.preds.clear();
            gone.succs.clear();
            gone.effects.clear();
            gone.end = End::Stop;
        }
        s.blocks[b].succs = ends.into_iter().collect();
        s.blocks[b].end = End::Cases { value, cases: cases.into_iter().collect(), rest };
    }
}

//! Instructions done only under a condition (ARM). Several in a row after one comparison are one
//! `if`, however the compiler mixed them with others: each way through goes past what it doesn't
//! do instead of asking again.

use crate::pcode::{Op, OpCode, Space, Varnode};
use std::collections::{BTreeMap, BTreeSet};

/// Some operations done one after another, and the address of what comes next.
#[derive(Debug, Clone)]
pub struct Step {
    pub at: u32,
    pub ops: Vec<Op>,
    pub next: u32,
}

/// One instruction, and its condition as ARM numbers them.
struct One {
    at: u32,
    n: u32,
    ops: Vec<Op>,
    when: Option<u8>,
}

/// Always, and one that isn't a condition.
const ALWAYS: u8 = 14;

/// Whether a condition holds for flags given as N, Z, C and V from the highest bit.
fn holds(when: u8, flags: u8) -> bool {
    let bit = |k: u8| flags >> k & 1 == 1;
    let (n, z, c, v) = (bit(3), bit(2), bit(1), bit(0));
    let yes = match when >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => true,
    };
    yes != (when & 1 == 1)
}

/// What one condition says of another, when it says anything.
fn told(known: u8, when: u8) -> Option<bool> {
    let mut all = (0..16).filter(|f| holds(known, *f)).map(|f| holds(when, f));
    let first = all.next()?;
    all.all(|x| x == first).then_some(first)
}

/// Each instruction's condition: its own bits in ARM code, an `it` before it in Thumb code.
fn conditions(lifted: &BTreeMap<u32, (Vec<Op>, u32)>, thumb: bool, code: &dyn Fn(u32) -> Option<u32>) -> BTreeMap<u32, u8> {
    let mut out = BTreeMap::new();
    let mut coming: Vec<u8> = Vec::new();
    for at in lifted.keys() {
        let Some(w) = code(*at) else { continue };
        if !thumb {
            out.extend(((w >> 28) < u32::from(ALWAYS)).then_some((*at, (w >> 28) as u8)));
        } else if w & 0xff00 == 0xbf00 && w & 0xf != 0 {
            let (first, mask) = ((w >> 4 & 0xf) as u8, w & 0xf);
            // The lowest bit that's set ends the list; those above it are each one's lowest bit.
            let more = 3 - mask.trailing_zeros();
            coming = (0..more).map(|k| first & !1 | (mask >> (3 - k) & 1) as u8).rev().collect();
            coming.push(first);
        } else if let Some(when) = coming.pop().filter(|w| *w < ALWAYS) {
            out.insert(*at, when);
        }
    }
    out
}

fn touches(a: &Varnode, b: &Varnode) -> bool {
    a.space == Space::Register && b.space == Space::Register && a.offset < b.offset + u64::from(b.size) && b.offset < a.offset + u64::from(a.size)
}

/// Whether two instructions can change places. Each sets those in `own` before it looks at them.
fn apart(a: &[Op], b: &[Op], own: &[Varnode]) -> bool {
    let counts = |w: &Varnode| !own.iter().any(|s| touches(s, w));
    let writes =
        |x: &[Op], y: &[Op]| x.iter().filter_map(|o| o.out).filter(counts).any(|w| y.iter().flat_map(|o| o.ins.iter().chain(&o.out)).any(|v| touches(&w, v)));
    let looks = |x: &[Op]| x.iter().any(|o| o.code == OpCode::Load || o.ins.iter().any(|v| v.space == Space::Ram));
    let stores = |x: &[Op]| x.iter().any(|o| o.code == OpCode::Store || o.out.is_some_and(|v| v.space == Space::Ram));
    let goes = |x: &[Op]| x.iter().any(|o| matches!(o.code, OpCode::Branch | OpCode::BranchIndirect | OpCode::Return | OpCode::Call | OpCode::CallIndirect));
    !writes(a, b) && !writes(b, a) && !goes(a) && !goes(b) && !(stores(a) && (looks(b) || stores(b))) && !(stores(b) && looks(a))
}

/// A function's instructions as steps, those done under a condition as its test and the rest;
/// `flags` are the four registers of the conditions, and after them come those only the processor's
/// description has, for use within one instruction.
pub fn steps(
    lifted: BTreeMap<u32, (Vec<Op>, u32)>,
    tables: &BTreeMap<u32, Vec<u32>>,
    thumb: bool,
    flags: &[Varnode],
    code: &dyn Fn(u32) -> Option<u32>,
) -> Vec<Step> {
    let conditions = conditions(&lifted, thumb, code);
    let after: BTreeSet<u32> = lifted.iter().map(|(at, l)| at + l.1).collect();
    // Places something goes to besides the instruction before.
    let mut targets: BTreeSet<u32> = tables.values().flatten().copied().collect();
    for (at, (ops, n)) in &lifted {
        let to = ops.iter().filter(|o| matches!(o.code, OpCode::Branch | OpCode::BranchConditional)).filter_map(|o| o.ins.first());
        targets.extend(to.filter(|v| v.space != Space::Const && v.offset as u32 != at + n).map(|v| v.offset as u32));
        if !after.contains(at) {
            targets.insert(*at);
        }
    }
    let mut list: Vec<One> = Vec::new();
    for (at, (ops, n)) in lifted {
        // What a definition leaves out has no test to take away.
        let when = conditions.get(&at).copied().filter(|_| ops.iter().any(|o| o.code == OpCode::BranchConditional));
        list.push(One { at, n, ops, when });
    }
    let sets = |ops: &[Op]| ops.iter().filter_map(|o| o.out).any(|o| flags.iter().take(4).any(|f| touches(f, &o)));
    // One that's always done goes before those it was put among.
    for k in 1..list.len() {
        let among = |o: &One| o.when.is_none() && !targets.contains(&o.at) && !sets(&o.ops);
        let (Some(before), true) = (list[k - 1].when, among(&list[k])) else { continue };
        let next = list[k..].iter().find(|o| !among(o)).filter(|o| !targets.contains(&o.at)).and_then(|o| o.when);
        if !next.is_some_and(|w| told(before, w).is_some() || told(before ^ 1, w).is_some()) {
            continue;
        }
        let mut to = k;
        // What changes the flags ends those done together, so right after that will do.
        let open = |o: &One| o.when.is_some() && !sets(&o.ops);
        while to > 0 && open(&list[to - 1]) && !targets.contains(&list[to - 1].at) && apart(&list[to - 1].ops, &list[k].ops, flags.get(4..).unwrap_or(&[])) {
            to -= 1;
        }
        if to == 0 || !open(&list[to - 1]) {
            let one = list.remove(k);
            list.insert(to, one);
        }
    }
    // A branch to another function, taken by what's done under its condition as well: that goes on at
    // a step of its own, as there's nothing here at the other end.
    let inside: BTreeSet<u32> = list.iter().map(|o| o.at).collect();
    let away = |o: &One| -> Option<Varnode> {
        let b = o.ops.last().filter(|o| o.code == OpCode::BranchConditional)?;
        b.ins.first().copied().filter(|v| v.space != Space::Const && !inside.contains(&(v.offset as u32)))
    };
    // Where to go on from the one at `k`, given a condition that holds.
    let onward = |k: usize, known: Option<u8>| -> u32 {
        let mut k = k + 1;
        while let Some(o) = list.get(k) {
            match (o.when, known) {
                (Some(w), Some(known)) => match told(known, w) {
                    // A branch has nothing besides its test.
                    Some(true) if away(o).is_some() => return o.at | 1,
                    Some(true) => return o.ops.last().filter(|o| o.code == OpCode::BranchConditional).map_or(o.at | 1, |b| b.ins[0].offset as u32),
                    Some(false) => k += 1,
                    None => return o.at,
                },
                _ => return o.at,
            }
        }
        // Past the last there is.
        u32::MAX
    };
    let ends: BTreeMap<u32, u32> = list.iter().map(|o| (o.at, o.at + o.n)).collect();
    let mut steps: Vec<Step> = Vec::new();
    for (k, o) in list.iter().enumerate() {
        // The list has gaps where nothing was read.
        let gap = |to: u32| if to == u32::MAX || list.get(k + 1).is_none() { ends[&o.at] } else { to };
        let Some(when) = o.when else {
            steps.push(Step { at: o.at, ops: o.ops.clone(), next: gap(onward(k, None)) });
            continue;
        };
        let test = o.ops.iter().position(|o| o.code == OpCode::BranchConditional).unwrap_or(0);
        let mut ops = o.ops.clone();
        let rest = ops.split_off(test + 1);
        let leaves = rest.iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect));
        // A branch's own test already says where it goes.
        if rest.is_empty() {
            steps.push(Step { at: o.at, ops, next: gap(onward(k, Some(when ^ 1))) });
            if let Some(v) = away(o) {
                let go = Op { addr: u64::from(o.at), code: OpCode::Branch, out: None, ins: vec![v] };
                steps.push(Step { at: o.at | 1, ops: vec![go], next: o.at + o.n });
            }
            continue;
        }
        if let Some(v) = ops[test].ins.first_mut() {
            v.offset = u64::from(gap(onward(k, Some(when ^ 1))));
        }
        steps.push(Step { at: o.at, ops, next: o.at | 1 });
        let known = (!sets(&rest) && !leaves).then_some(when);
        steps.push(Step { at: o.at | 1, ops: rest, next: gap(onward(k, known)) });
    }
    in_order(steps)
}

/// Put what's done under one condition together.
fn in_order(steps: Vec<Step>) -> Vec<Step> {
    let place: BTreeMap<u32, usize> = steps.iter().enumerate().map(|(k, s)| (s.at, k)).collect();
    let mut done = vec![false; steps.len()];
    let mut out: Vec<usize> = Vec::new();
    for k in 0..steps.len() {
        let mut at = Some(k);
        while let Some(j) = at.filter(|j| !done[*j]) {
            done[j] = true;
            out.push(j);
            at = place.get(&steps[j].next).copied().filter(|n| *n > j && steps[*n].at & 1 == 1);
        }
    }
    out.into_iter().map(|k| steps[k].clone()).collect()
}

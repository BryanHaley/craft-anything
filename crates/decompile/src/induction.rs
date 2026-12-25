//! Loops that step through memory with a pointer of the compiler's own: the source had an index.
//!
//! `a[i]` in a loop is worked out by adding to a pointer each time round. The compiler makes that
//! pointer where the loop is entered, past the test that skips it; one of the source's own is set
//! with the source's other variables, in front of that test.

use crate::flow::Code;
use crate::pcode::{IntOp, OpCode, Space, evaluate, signed};
use crate::ssa::{End, Id, Kind, Loc, Ssa};

/// A value that changes by the same number each time round a loop.
#[derive(Debug, Clone, Copy)]
struct Step {
    phi: Id,
    first: Id,
    by: i64,
}

fn steps(s: &Ssa, head: usize, enter: usize, back: usize) -> Vec<Step> {
    let step = |phi: &Id| {
        let phi = s.resolve(*phi);
        let n = s.node(phi);
        if n.kind != Kind::Phi || n.block as usize != head || n.ins.len() != 2 || n.size != 4 {
            return None;
        }
        let next = s.node(n.ins[back]);
        let by = (next.kind == Kind::Op(OpCode::Int(IntOp::Add)) && s.resolve(next.ins[0]) == phi).then(|| s.constant(next.ins[1])).flatten()?;
        Some(Step { phi, first: s.resolve(n.ins[enter]), by: signed(by, 4) })
    };
    s.blocks[head].phis.iter().filter_map(step).collect()
}

/// Where on the stack arrays begin that loops step through from a later element, as their counters
/// say: `for (i = 1; ...) a[i]`.
pub fn arrays(s: &Ssa) -> Vec<i32> {
    let mut out = Vec::new();
    for head in 1..s.blocks.len() {
        let [a, b] = s.blocks[head].preds[..] else { continue };
        let (enter, back) = if a < head && b >= head { (0, 1) } else { (1, 0) };
        let all = steps(s, head, enter, back);
        let counts = |p: &Step| s.constant(p.first).map(|c| signed(c, 4)).filter(|c| *c > 0 && p.by > 0 && c % p.by == 0).map(|c| c / p.by);
        let Some(n) = all.iter().find_map(counts) else { continue };
        out.extend(all.iter().filter_map(|p| match s.node(p.first).kind {
            Kind::Stack(k) => i32::try_from(n.checked_mul(p.by)?).ok().filter(|far| (1..=64).contains(far)).map(|far| k - far),
            _ => None,
        }));
    }
    out
}

/// `first` as `base + start * by`.
fn base(s: &mut Ssa, first: Id, start: Id, by: i64) -> Option<Id> {
    if let Some(c) = s.constant(start) {
        let off = signed(c, 4).wrapping_mul(by);
        if off == 0 {
            return Some(first);
        }
        let k = s.number(off.wrapping_neg() as u64, 4, first);
        return Some(s.derived(OpCode::Int(IntOp::Add), vec![first, k], 4, first));
    }
    let n = s.node(first).clone();
    if n.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
        return None;
    }
    let scaled = |x: Id| {
        let m = s.node(x);
        let k = m.ins.get(1).and_then(|k| s.constant(*k));
        match (&m.kind, k) {
            (Kind::Op(OpCode::Int(IntOp::ShiftLeft)), Some(k)) => s.resolve(m.ins[0]) == start && 1i64.checked_shl(k as u32) == Some(by),
            (Kind::Op(OpCode::Int(IntOp::Multiply)), Some(k)) => s.resolve(m.ins[0]) == start && signed(k, 4) == by,
            _ => by == 1 && s.resolve(x) == start,
        }
    };
    if scaled(n.ins[1]) {
        Some(s.resolve(n.ins[0]))
    } else if scaled(n.ins[0]) {
        Some(s.resolve(n.ins[1]))
    } else {
        None
    }
}

/// Whether `next` is worked out from `j` as `first` is from `i`: what that takes, with `i` a number
/// or not, is the same.
fn alike(s: &Ssa, (next, j): (Id, Id), (first, i): (Id, Id), depth: u32) -> bool {
    let (next, first) = (s.resolve(next), s.resolve(first));
    if next == j {
        return first == i || s.constant(first).is_some() && s.constant(first) == s.constant(i);
    }
    if next == first || s.constant(next).is_some() && s.constant(next) == s.constant(first) {
        return true;
    }
    let (a, b) = (s.node(next), s.node(first));
    if let (Kind::Op(_), true) = (&a.kind, a.kind == b.kind && a.ins.len() == b.ins.len() && a.size == b.size) {
        return depth < 6 && a.ins.iter().zip(&b.ins).all(|(x, y)| alike(s, (*x, j), (*y, i), depth + 1));
    }
    s.constant(first).is_some() && known(s, next, (j, i), depth) == s.constant(first)
}

/// The number something is with `i` for `j`.
fn known(s: &Ssa, x: Id, (j, i): (Id, Id), depth: u32) -> Option<u64> {
    let x = s.resolve(x);
    if x == j {
        return s.constant(i);
    }
    let n = s.node(x);
    match n.kind {
        Kind::Const(c) => Some(c),
        Kind::Op(op) if depth < 6 => {
            let ins = n.ins.iter().map(|v| known(s, *v, (j, i), depth + 1)).collect::<Option<Vec<_>>>()?;
            let sizes: Vec<u32> = n.ins.iter().map(|v| s.node(*v).size).collect();
            evaluate(op, &ins, &sizes, n.size)
        }
        _ => None,
    }
}

/// The same with `i` for `j`, worked out where `like` is.
fn with(s: &mut Ssa, x: Id, (j, i): (Id, Id), like: Id) -> Id {
    let x = s.resolve(x);
    if x == j {
        return i;
    }
    let n = s.node(x).clone();
    match n.kind {
        Kind::Op(op) if needs(s, x, j, 0) => {
            let ins = n.ins.iter().map(|v| with(s, *v, (j, i), like)).collect();
            s.derived(op, ins, n.size, like)
        }
        _ => x,
    }
}

fn needs(s: &Ssa, x: Id, j: Id, depth: u32) -> bool {
    let x = s.resolve(x);
    x == j || depth < 8 && matches!(s.node(x).kind, Kind::Op(_)) && s.node(x).ins.iter().any(|v| needs(s, *v, j, depth + 1))
}

/// What's worked out from a loop's counter before the loop, and again at its end from the next, is
/// worked out inside it: the compiler took it out of the first round, where the counter is known.
fn again(s: &mut Ssa, head: usize, enter: usize, back: usize) {
    for i in steps(s, head, enter, back) {
        let j = s.resolve(s.node(i.phi).ins[back]);
        for x in s.blocks[head].phis.clone() {
            let x = s.resolve(x);
            let n = s.node(x);
            if x == i.phi || n.kind != Kind::Phi || n.block as usize != head || n.ins.len() != 2 {
                continue;
            }
            let (first, next) = (n.ins[enter], n.ins[back]);
            if s.resolve(next) != j && needs(s, next, j, 0) && !needs(s, next, x, 0) && alike(s, (next, j), (first, i.first), 0) {
                let new = with(s, next, (j, i.phi), x);
                s.moved[x as usize] = new;
            }
        }
    }
}

/// A counter that goes up by some number of bytes, from so many times that to so many times that,
/// counted by one: the compiler left out the multiplying.
fn unscaled(s: &mut Ssa, head: usize, enter: usize, back: usize) {
    let times = |s: &Ssa, x: Id| -> Option<(Id, i64)> {
        let n = s.node(x);
        let k = s.constant(*n.ins.get(1)?)?;
        match n.kind {
            Kind::Op(OpCode::Int(IntOp::ShiftLeft)) if k < 31 => Some((s.resolve(n.ins[0]), 1 << k)),
            Kind::Op(OpCode::Int(IntOp::Multiply)) => Some((s.resolve(n.ins[0]), signed(k, 4))),
            _ => None,
        }
    };
    for p in steps(s, head, enter, back) {
        let latch = s.blocks[head].preds[back];
        let next = s.resolve(s.node(p.phi).ins[back]);
        let End::If { cond, .. } = s.blocks[latch].end else { continue };
        let cond = s.resolve(cond);
        let test = s.node(cond).clone();
        let (Kind::Op(OpCode::Int(IntOp::LessThan(_) | IntOp::LessThanOrEqual(_) | IntOp::Equal | IntOp::NotEqual)), [a, b]) = (&test.kind, &test.ins[..])
        else {
            continue;
        };
        let (a, b) = (s.resolve(*a), s.resolve(*b));
        let far = if a == next {
            b
        } else if b == next {
            a
        } else {
            continue;
        };
        let Some((end, m)) = times(s, far) else { continue };
        let first = match times(s, p.first) {
            Some((x, k)) if k == m => x,
            _ => match s.constant(p.first).map(|c| signed(c, 4)) {
                Some(c) if m != 0 && c % m == 0 => s.number((c / m) as u64, 4, p.first),
                _ => continue,
            },
        };
        if m <= 1 || p.by % m != 0 {
            continue;
        }
        let (at, block, addr) = (s.node(p.phi).at, s.node(p.phi).block, s.node(p.phi).addr);
        let i = s.raw(Kind::Phi, Vec::new(), 4, addr, block);
        s.nodes[i as usize].at = at;
        let by = s.number((p.by / m) as u64, 4, next);
        let more = s.derived(OpCode::Int(IntOp::Add), vec![i, by], 4, next);
        s.nodes[i as usize].ins = if enter == 0 { vec![first, more] } else { vec![more, first] };
        s.blocks[head].phis.push(i);
        let many = s.number(m as u64, 4, p.phi);
        let whole = s.derived(OpCode::Int(IntOp::Multiply), vec![i, many], 4, p.phi);
        let ins = if a == next { vec![more, end] } else { vec![end, more] };
        s.nodes[cond as usize].ins = ins;
        let many = s.number(m as u64, 4, next);
        let past = s.derived(OpCode::Int(IntOp::Multiply), vec![more, many], 4, next);
        s.moved[p.phi as usize] = whole;
        if next != more {
            s.moved[next as usize] = past;
        }
    }
}

/// Two variables that are always set to the same are one.
fn doubled(s: &mut Ssa) {
    for b in 0..s.blocks.len() {
        let phis = s.blocks[b].phis.clone();
        for (k, x) in phis.iter().enumerate() {
            for y in &phis[k + 1..] {
                let (x, y) = (s.resolve(*x), s.resolve(*y));
                let (m, n) = (s.node(x), s.node(y));
                let same = x != y && m.kind == Kind::Phi && n.kind == Kind::Phi && m.size == n.size && m.ins.len() == n.ins.len();
                if same && m.ins.iter().zip(&n.ins).all(|(i, j)| s.resolve(*i) == s.resolve(*j)) {
                    s.moved[y as usize] = x;
                }
            }
        }
    }
}

/// Write such pointers as what they are an index into.
pub fn index(s: &mut Ssa, code: &Code) {
    doubled(s);
    for head in 1..code.blocks.len().min(s.blocks.len()) {
        let [a, b] = s.blocks[head].preds[..] else { continue };
        let (enter, back) = if a < head && b >= head {
            (0, 1)
        } else if b < head && a >= head {
            (1, 0)
        } else {
            continue;
        };
        again(s, head, enter, back);
        unscaled(s, head, enter, back);
        let before = s.blocks[head].preds[enter];
        // Only entered past a test.
        let guarded = matches!(s.blocks[before].end, End::To(_)) && matches!(s.blocks[before].preds[..], [g] if matches!(s.blocks[g].end, End::If { .. }));
        if !guarded {
            continue;
        }
        let all = steps(s, head, enter, back);
        let latch = s.blocks[head].preds[back];
        let place = |p: &Step| {
            let next = s.resolve(s.node(p.phi).ins[back]);
            s.at_end[latch].iter().find(|(l, v)| matches!(l, Loc::Reg(_)) && s.resolve(**v) == next).map(|l| *l.0)
        };
        let made = |p: &Step| {
            let Some(Loc::Reg(r)) = place(p) else { return false };
            code.ops[code.blocks[before].0.clone()].iter().any(|o| o.out.is_some_and(|v| v.space == Space::Register && v.offset as u32 == r))
        };
        let (theirs, own): (Vec<Step>, Vec<Step>) = all.into_iter().partition(made);
        let Some(i) = own.iter().filter(|p| p.by != 0).min_by_key(|p| p.by.abs()).copied() else { continue };
        for p in theirs {
            if p.by % i.by != 0 || p.by.abs() < i.by.abs() {
                continue;
            }
            let k = p.by / i.by;
            let Some(from) = base(s, p.first, i.first, k) else { continue };
            let next = s.resolve(s.node(p.phi).ins[back]);
            for (u, live) in s.live().into_iter().enumerate() {
                if !live || u as Id == next || u as Id == p.phi || s.resolve(u as Id) != u as Id {
                    continue;
                }
                for j in 0..s.nodes[u].ins.len() {
                    if s.resolve(s.nodes[u].ins[j]) != p.phi {
                        continue;
                    }
                    let like = u as Id;
                    let many = s.number(k as u64, 4, like);
                    let far = if k == 1 { i.phi } else { s.derived(OpCode::Int(IntOp::Multiply), vec![i.phi, many], 4, like) };
                    let new = s.derived(OpCode::Int(IntOp::Add), vec![from, far], 4, like);
                    s.nodes[u].ins[j] = new;
                }
            }
        }
    }
    s.settle();
}

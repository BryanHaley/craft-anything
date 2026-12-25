//! Loops that step through memory with a pointer of the compiler's own: the source had an index.
//!
//! `a[i]` in a loop is worked out by adding to a pointer each time round. The compiler makes that
//! pointer where the loop is entered, past the test that skips it; one of the source's own is set
//! with the source's other variables, in front of that test.

use crate::flow::Code;
use crate::pcode::{IntOp, OpCode, Space, signed};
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

/// Write such pointers as what they are an index into.
pub fn index(s: &mut Ssa, code: &Code) {
    for head in 1..code.blocks.len().min(s.blocks.len()) {
        let [a, b] = s.blocks[head].preds[..] else { continue };
        let (enter, back) = if a < head && b >= head {
            (0, 1)
        } else if b < head && a >= head {
            (1, 0)
        } else {
            continue;
        };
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

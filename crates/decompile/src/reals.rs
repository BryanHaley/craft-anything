//! Numbers of the floating-point kind in registers wider than they are: a sign changed with a mask
//! from memory, and tests of two numbers that a jump each is made for.

use crate::image::Image;
use crate::pcode::{BoolOp, FloatOp, IntOp, OpCode};
use crate::ssa::{End, Id, Kind, Ssa};

/// The number a value is, if it's a constant or read from memory nothing writes.
fn fixed(s: &Ssa, id: Id, image: &Image) -> Option<u64> {
    let n = s.node(id);
    let read = |load: Id, k: u64, size: u32| {
        let at = u32::try_from(s.constant(s.node(load).ins[0])?).ok()?.wrapping_add(k as u32);
        image.section(at).filter(|x| !x.writable && !x.code)?;
        crate::field::Order { big: image.big }.get(image.read(at, size as usize)?, 0, size as u8)
    };
    match n.kind {
        Kind::Load if n.size <= 8 => read(id, 0, n.size),
        Kind::Op(OpCode::Subpiece) if s.node(n.ins[0]).kind == Kind::Load && n.size <= 8 => read(n.ins[0], s.constant(n.ins[1])?, n.size),
        _ => None,
    }
}

/// `xorps` with only the signs set, and `andps` with all but them.
pub fn signs(s: &mut Ssa, image: &Image) {
    let live = s.live();
    for id in 0..live.len() as Id {
        if !live[id as usize] || s.resolve(id) != id {
            continue;
        }
        let n = s.node(id).clone();
        let Kind::Op(OpCode::Int(IntOp::Bitwise(o @ (BoolOp::Xor | BoolOp::And)))) = n.kind else { continue };
        if !matches!(n.size, 4 | 8) {
            continue;
        }
        let sign = 1u64 << (8 * n.size - 1);
        for (x, m) in [(n.ins[0], n.ins[1]), (n.ins[1], n.ins[0])] {
            let to = match (o, fixed(s, m, image)) {
                (BoolOp::Xor, Some(m)) if m == sign => FloatOp::Negate,
                (BoolOp::And, Some(m)) if m == sign - 1 => FloatOp::AbsoluteValue,
                _ => continue,
            };
            let made = s.derived(OpCode::Float(to), vec![x], n.size, id);
            s.moved[id as usize] = made;
            break;
        }
    }
}

/// The values a block passes on to another, for each of its phis.
fn passed(s: &Ssa, from: usize, to: usize) -> Vec<Id> {
    let Some(k) = s.blocks[to].preds.iter().position(|p| *p == from) else { return Vec::new() };
    let last = |p: &Id| {
        let n = s.node(*p);
        let extra = n.ins.len() - s.blocks[to].preds.len().min(n.ins.len());
        n.ins.get(k + extra).map(|i| s.resolve(*i))
    };
    s.blocks[to].phis.iter().filter(|p| s.resolve(**p) == **p).filter_map(last).collect()
}

/// A way from one block to another is no more.
pub fn cut(s: &mut Ssa, from: usize, to: usize) {
    let Some(k) = s.blocks[to].preds.iter().position(|p| *p == from) else { return };
    let n = s.blocks[to].preds.len();
    for p in s.blocks[to].phis.clone() {
        let ins = &mut s.nodes[p as usize].ins;
        if ins.len() >= n {
            let extra = ins.len() - n;
            ins.remove(k + extra);
        }
    }
    s.blocks[to].preds.remove(k);
    s.blocks[from].succs.retain(|t| *t != to);
}

fn bare(s: &Ssa, x: Id) -> (Id, bool) {
    let n = s.node(x);
    if n.kind == Kind::Op(OpCode::Bool(BoolOp::Negate)) {
        let (y, no) = bare(s, n.ins[0]);
        return (y, !no);
    }
    (s.resolve(x), false)
}

/// `a != b` is a jump for numbers that can't be put in order and one for those that differ: both
/// go to the same place, so the first one is no test of the source's.
pub fn unordered(s: &mut Ssa) {
    let test = |s: &Ssa, b: usize| match s.blocks[b].end {
        End::If { cond, yes, no } if yes != no => {
            let (c, turned) = bare(s, cond);
            Some(if turned { (c, no, yes) } else { (c, yes, no) })
        }
        _ => None,
    };
    for a in 0..s.blocks.len() {
        // Where each goes when what's asked holds, and when not.
        let Some((x, yes, no)) = test(s, a) else { continue };
        for (b, out) in [(no, yes), (yes, no)] {
            if b == a || s.blocks[b].preds != [a] || !s.blocks[b].effects.is_empty() || !s.blocks[b].phis.is_empty() {
                continue;
            }
            let Some((y, yes2, no2)) = test(s, b) else { continue };
                        // First whether they can be put in order, then whether they're the same.
            let first = s.unordered(x).filter(|p| out == yes && s.maybe_equal(y) == Some(*p) && no2 == out);
            // Or the other way round.
            let second = s.maybe_equal(x).filter(|p| out == no && s.unordered(y) == Some(*p) && yes2 == out);
            let Some((p, q)) = first.or(second) else { continue };
            if passed(s, a, out) != passed(s, b, out) {
                continue;
            }
            let End::If { cond: like, .. } = s.blocks[if first.is_some() { b } else { a }].end else { continue };
            let same = s.derived(OpCode::Float(FloatOp::Equal), vec![p, q], 1, like);
            if first.is_some() {
                cut(s, a, out);
                s.blocks[a].end = End::To(b);
                s.blocks[b].end = End::If { cond: same, yes: yes2, no: no2 };
            } else {
                let on = no2;
                cut(s, b, out);
                s.blocks[b].end = End::To(on);
                s.blocks[a].end = End::If { cond: same, yes: b, no: out };
            }
            break;
        }
    }
    // What's left takes numbers that can't be ordered as the same: that's how it was asked for.
    let live = s.live();
    for id in 0..live.len() as Id {
        if live[id as usize]
            && s.resolve(id) == id
            && let Some((p, q)) = s.maybe_equal(id)
        {
            let r = s.derived(OpCode::Float(FloatOp::Equal), vec![p, q], 1, id);
            s.moved[id as usize] = r;
        }
    }
    s.settle();
}

/// A value wider than any number of the language's that's still there.
pub fn wide(s: &Ssa) -> Option<u32> {
    let live = s.live();
    let odd = |n: &crate::ssa::Node| n.size > 8 && n.size != 10 && !matches!(n.kind, Kind::Undef);
    s.nodes.iter().enumerate().find(|(k, n)| live[*k] && odd(n)).map(|(_, n)| n.addr)
}

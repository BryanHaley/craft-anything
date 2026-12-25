//! Division by a number the compiler knew, done with a multiplication or shifts: found by its
//! arithmetic alone, and put back.

use crate::pcode::{BoolOp, IntOp, IntSign, OpCode};
use crate::ssa::{End, Id, Kind, Ssa};
use IntSign::{Signed, Unsigned};

/// Put every such division and remainder back.
pub fn find(s: &mut Ssa) {
    let mut some = false;
    for id in 0..s.nodes.len() as Id {
        if s.resolve(id) != id {
            continue;
        }
        if let Some((x, d, sign, o)) = quotient(s, id).or_else(|| remainder(s, id)) {
            let d = s.number(d, 4, id);
            let v = s.derived(OpCode::Int(if o { IntOp::Remainder(sign) } else { IntOp::Divide(sign) }), vec![x, d], 4, id);
            s.moved[id as usize] = v;
            some = true;
        }
    }
    some |= branched(s);
    if some {
        s.settle();
    }
}

/// An operation's two inputs.
fn of(s: &Ssa, id: Id, o: IntOp) -> Option<(Id, Id)> {
    let n = s.node(id);
    (n.kind == Kind::Op(OpCode::Int(o)) && n.ins.len() == 2).then(|| (s.resolve(n.ins[0]), s.resolve(n.ins[1])))
}

/// An operation with a number.
fn by(s: &Ssa, id: Id, o: IntOp) -> Option<(Id, u64)> {
    let (a, b) = of(s, id, o)?;
    Some((a, s.constant(b)?))
}

/// The value this is all sign bits of.
pub fn sign_of(s: &Ssa, id: Id) -> Option<Id> {
    if let Some((x, 31)) = by(s, id, IntOp::ShiftRight(Signed)) {
        return Some(x);
    }
    let n = s.node(id);
    if n.kind != Kind::Op(OpCode::Subpiece) || n.size != 4 || s.constant(n.ins[1]) != Some(4) {
        return None;
    }
    let w = s.node(n.ins[0]);
    (w.kind == Kind::Op(OpCode::Int(IntOp::Extension(Signed))) && s.node(w.ins[0]).size == 4).then(|| s.resolve(w.ins[0]))
}

/// The upper half of a product with a number, and whether it's of numbers with signs.
fn upper(s: &Ssa, id: Id) -> Option<(Id, u32, IntSign)> {
    let n = s.node(id);
    if n.kind != Kind::Op(OpCode::Subpiece) || n.size != 4 || s.constant(n.ins[1]) != Some(4) {
        return None;
    }
    let (a, b) = of(s, n.ins[0], IntOp::Multiply)?;
    let (c, x) = if let Some(c) = s.constant(b) { (c, a) } else { (s.constant(a)?, b) };
    let Kind::Op(OpCode::Int(IntOp::Extension(sign))) = s.node(x).kind else { return None };
    let x = s.resolve(s.node(x).ins[0]);
    (s.node(x).size == 4).then_some((x, c as u32, sign))
}

/// The number whose division a multiplier and a shift of 32 and so many bits do, tried on enough
/// numbers to be sure.
fn divisor(multiplier: u64, shift: u32, sign: IntSign) -> Option<u64> {
    let whole = 1u128 << (32 + shift);
    let d = (whole + u128::from(multiplier) / 2) / u128::from(multiplier.max(1));
    if !(3..1 << 31).contains(&d) {
        return None;
    }
    let near = [0i64, 1, 2, 3, 5, 100, 0x7fff, 0x1_0000, 0x1234_5678, 0x7fff_fffe, 0x7fff_ffff];
    let times = |k: i64| (d as i64).wrapping_mul(k);
    let more = [1i64, 2, 7, 1000].into_iter().chain([0x7fff_ffff / d as i64]).flat_map(|k| [times(k) - 1, times(k), times(k) + 1]);
    let fits = |x: i64| match sign {
        Signed => i32::try_from(x).is_err() || {
            let q = (i128::from(x) * i128::from(multiplier)) >> (32 + shift);
            q + i128::from(x < 0) == i128::from(x) / d as i128
        },
        Unsigned => u32::try_from(x).is_err() || (x as u128 * u128::from(multiplier)) >> (32 + shift) == x as u128 / d,
    };
    let all = near.into_iter().chain(more).flat_map(|x| [x, -x, 0xffff_ffff - x]);
    all.into_iter().all(fits).then_some(d as u64)
}

/// `x / d`: the value divided, the number, its sign, and that it isn't a remainder.
fn quotient(s: &Ssa, id: Id) -> Option<(Id, u64, IntSign, bool)> {
    if s.node(id).size != 4 {
        return None;
    }
    // A power of two: the sign's bits put right what rounds the wrong way.
    if let Some((sum, k)) = by(s, id, IntOp::ShiftRight(Signed)).filter(|k| (1..31).contains(&k.1)) {
        if k == 1
            && let Some((x, g)) = of(s, sum, IntOp::Subtract)
            && sign_of(s, g) == Some(x)
        {
            return Some((x, 2, Signed, false));
        }
        let (a, b) = of(s, sum, IntOp::Add)?;
        for (x, fix) in [(a, b), (b, a)] {
            let masked = by(s, fix, IntOp::Bitwise(BoolOp::And)).filter(|m| m.1 == (1 << k) - 1).map(|m| m.0);
            if masked.and_then(|g| sign_of(s, g)) == Some(x) {
                return Some((x, 1 << k, Signed, false));
            }
        }
        return None;
    }
    // The quotient and one more when it's below zero.
    if let Some((a, b)) = of(s, id, IntOp::Add) {
        for (q, one) in [(a, b), (b, a)] {
            if by(s, one, IntOp::ShiftRight(Unsigned)) == Some((q, 31)) {
                let (h, shift) = by(s, q, IntOp::ShiftRight(Signed)).unwrap_or((q, 0));
                if let Some((x, m, Signed)) = upper(s, h).filter(|u| u.1 >> 31 == 0) {
                    return Some((x, divisor(u64::from(m), shift as u32, Signed)?, Signed, false));
                }
                let (a, b) = of(s, h, IntOp::Add)?;
                for (h, y) in [(a, b), (b, a)] {
                    // The multiplier didn't fit with its sign.
                    if let Some((x, m, Signed)) = upper(s, h).filter(|u| u.0 == y && u.1 >> 31 == 1) {
                        return Some((x, divisor(u64::from(m), shift as u32, Signed)?, Signed, false));
                    }
                }
            }
        }
        return None;
    }
    let (h, shift) = by(s, id, IntOp::ShiftRight(Unsigned))?;
    if let Some((x, m, Unsigned)) = upper(s, h) {
        return Some((x, divisor(u64::from(m), shift as u32, Unsigned)?, Unsigned, false));
    }
    // One bit more than fits: `((x - h) / 2 + h) >> n`.
    let (a, b) = of(s, h, IntOp::Add)?;
    for (half, h) in [(a, b), (b, a)] {
        if let Some((x, m, Unsigned)) = upper(s, h)
            && let Some((rest, 1)) = by(s, half, IntOp::ShiftRight(Unsigned))
            && of(s, rest, IntOp::Subtract) == Some((x, h))
        {
            return Some((x, divisor(u64::from(m) + (1 << 32), shift as u32 + 1, Unsigned)?, Unsigned, false));
        }
    }
    None
}

/// `x % 2^k` without a jump: the bits of the number without its sign, and the sign back on.
fn remainder(s: &Ssa, id: Id) -> Option<(Id, u64, IntSign, bool)> {
    let flip = |id: Id| -> Option<(Id, Id)> {
        let (a, g) = of(s, id, IntOp::Subtract)?;
        let (y, h) = of(s, a, IntOp::Bitwise(BoolOp::Xor))?;
        (g == h && sign_of(s, g).is_some()).then_some((y, g))
    };
    let (kept, g) = flip(id)?;
    let (y, m) = by(s, kept, IntOp::Bitwise(BoolOp::And))?;
    let (x, h) = flip(y)?;
    (g == h && sign_of(s, g) == Some(x) && (m + 1).is_power_of_two() && m > 0).then_some((x, m + 1, Signed, true))
}

/// `x % 2^k` with one: the bits and the sign kept, and what's below zero filled up.
fn branched(s: &mut Ssa) -> bool {
    let mut some = false;
    for j in 0..s.blocks.len() {
        for p in s.blocks[j].phis.clone() {
            let p = s.resolve(p);
            let ([a, b], [pa, pb]) = (&s.node(p).ins[..], &s.blocks[j].preds[..]) else { continue };
            let (a, b, pa, pb) = (s.resolve(*a), s.resolve(*b), *pa, *pb);
            for (v, w, from, fix) in [(a, b, pa, pb), (b, a, pb, pa)] {
                let Some((x, m)) = by(s, v, IntOp::Bitwise(BoolOp::And)) else { continue };
                let low = m & 0x7fff_ffff;
                let filled = by(s, w, IntOp::Add).filter(|n| n.1 == 1).and_then(|n| by(s, n.0, IntOp::Bitwise(BoolOp::Or)));
                let Some((less, high)) = filled else { continue };
                let one = by(s, less, IntOp::Subtract) == Some((v, 1)) || by(s, less, IntOp::Add) == Some((v, 0xffff_ffff));
                let alone = s.blocks[fix].preds == [from] && s.blocks[fix].effects.is_empty() && s.blocks[fix].phis.is_empty();
                let all = m >> 31 == 1 && (low + 1).is_power_of_two() && high == u64::from(!(low as u32));
                if !one || !alone || !all || !matches!(s.blocks[from].end, End::If { .. }) || s.blocks[j].phis.len() != 1 {
                    continue;
                }
                let d = s.number(low + 1, 4, v);
                let r = s.derived(OpCode::Int(IntOp::Remainder(Signed)), vec![x, d], 4, v);
                s.moved[p as usize] = r;
                s.blocks[from].end = End::To(j);
                s.blocks[from].succs = vec![j];
                s.blocks[j].preds = vec![from];
                s.blocks[j].phis.clear();
                (s.blocks[fix].preds, s.blocks[fix].succs, s.blocks[fix].end) = (Vec::new(), Vec::new(), End::Stop);
                some = true;
                break;
            }
        }
    }
    some
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Multipliers compilers use, and one that does no division.
    #[test]
    fn a_multiplier_tells_the_number() {
        assert_eq!(divisor(0x6666_6667, 2, Signed), Some(10));
        assert_eq!(divisor(0x5555_5556, 0, Signed), Some(3));
        assert_eq!(divisor(0x9249_2493, 2, Signed), Some(7), "with the value added");
        assert_eq!(divisor(0xcccc_cccd, 3, Unsigned), Some(10));
        assert_eq!(divisor(0x2492_4925 + (1 << 32), 3, Unsigned), Some(7), "of 33 bits");
        assert_eq!(divisor(0x1234_5678, 3, Unsigned), None);
    }
}

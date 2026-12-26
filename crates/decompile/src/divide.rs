//! Divisions by a number the compiler knew, which it did with a multiplication or a shift.

use crate::pcode::{BoolOp, IntOp, IntSign, OpCode, signed};
use crate::ssa::{End, Id, Kind, Ssa};

struct Divide<'a> {
    s: &'a mut Ssa,
}

/// Write them as divisions.
pub fn undo(s: &mut Ssa) {
    let live = s.live();
    let d = Divide { s };
    for id in (0..live.len()).filter(|k| live[*k]).map(|k| k as Id) {
        if d.s.resolve(id) != id || d.s.node(id).size != 4 {
            continue;
        }
        let found = d
            .by_product(id)
            .or_else(|| d.by_shift(id))
            .or_else(|| by_sign(d.s, id))
            .or_else(|| d.by_carry(id))
            .map(|(x, by, sign)| (x, by, IntOp::Divide(sign)));
        let found = found.or_else(|| remainder(d.s, id).map(|(x, by)| (x, by, IntOp::Remainder(IntSign::Signed))));
        if let Some((x, by, o)) = found {
            let by = d.s.number(by, 4, id);
            let new = d.s.derived(OpCode::Int(o), vec![x, by], 4, id);
            d.s.moved[id as usize] = new;
        }
    }
    branched(s);
    s.settle();
}

impl Divide<'_> {
    /// A whole-number operation, what goes into it, and the second of those when it's a number.
    fn op(&self, id: Id) -> Option<(IntOp, Vec<Id>, Option<u64>)> {
        let n = self.s.node(id);
        let Kind::Op(OpCode::Int(o)) = n.kind else { return None };
        let ins: Vec<Id> = n.ins.iter().map(|i| self.s.resolve(*i)).collect();
        let c = ins.get(1).and_then(|i| self.s.constant(*i));
        Some((o, ins, c))
    }

    /// The upper half of a product with a number: what's multiplied, the number, and its sign.
    fn high(&self, id: Id) -> Option<(Id, u64, IntSign)> {
        let n = self.s.node(id);
        if n.kind != Kind::Op(OpCode::Subpiece) || n.size != 4 {
            return None;
        }
        let (mut from, mut k) = (self.s.resolve(n.ins[0]), 8 * self.s.constant(n.ins[1])?);
        if let Some((IntOp::ShiftRight(_), i, Some(c))) = self.op(from) {
            (from, k) = (i[0], k + c);
        }
        let (IntOp::Multiply, mut i, m) = self.op(from)? else { return None };
        // Either side may be the number.
        let m = m.or_else(|| {
            i.swap(0, 1);
            self.s.constant(i[1])
        })?;
        let (IntOp::Extension(sign), x, _) = self.op(i[0])? else { return None };
        (k == 32 && self.s.node(from).size == 8 && self.s.node(x[0]).size == 4).then_some((x[0], m, sign))
    }

    /// A value shifted right by a number, which may be none.
    fn shifted(&self, id: Id, sign: IntSign) -> (Id, u64) {
        match self.op(id) {
            Some((IntOp::ShiftRight(t), i, Some(c))) if t == sign => (i[0], c),
            _ => (id, 0),
        }
    }

    /// The number that dividing by is multiplying by `m` and taking what's above so many bits.
    fn divisor(m: u128, bits: u64, spare: u64) -> Option<u64> {
        let whole = 1u128 << bits;
        let d = whole.div_ceil(m);
        let over = (m * d).checked_sub(whole)?;
        (d > 1 && over <= 1u128 << spare && d < 1 << 32).then_some(d as u64)
    }

    fn by_product(&self, id: Id) -> Option<(Id, u64, IntSign)> {
        let (o, i, _) = self.op(id)?;
        // The quotient is rounded toward zero by adding one below it: by the sign of what's divided,
        // or its own.
        let below = |y: Id, sign: IntSign| match self.op(y) {
            Some((IntOp::ShiftRight(t), j, Some(31))) if t == sign => Some(j[0]),
            _ => None,
        };
        let halves = match o {
            IntOp::Subtract => below(i[1], IntSign::Signed).map(|g| (i[0], g)),
            IntOp::Add => below(i[1], IntSign::Unsigned).map(|g| (i[0], g)).or_else(|| below(i[0], IntSign::Unsigned).map(|g| (i[1], g))),
            _ => None,
        };
        if let Some((q, g)) = halves {
            let (h, k) = self.shifted(q, IntSign::Signed);
            // A number too big for its sign bit has what's multiplied added on.
            let more = |a: Id, b: Id| self.high(b).filter(|r| r.0 == a).map(|r| (r, true));
            let ((y, m, sign), more) = match self.op(h) {
                Some((IntOp::Add, j, None)) => more(j[0], j[1]).or_else(|| more(j[1], j[0]))?,
                _ => (self.high(h)?, false),
            };
            let own = o == IntOp::Add && (g == q || g == h);
            let m = i128::from(signed(m, 8)) + if more { 1 << 32 } else { 0 };
            let is = sign == IntSign::Signed && m > 0 && (g == y || own);
            return is.then(|| Self::divisor(m as u128, 32 + k, k + 1)).flatten().map(|d| (y, d, IntSign::Signed));
        }
        // `hi >> k`, or `((x - hi) >> 1) + hi >> k` for a number of 33 bits.
        let (h, k) = self.shifted(id, IntSign::Unsigned);
        if let Some((IntOp::Add, j, None)) = self.op(h) {
            for (a, b) in [(j[0], j[1]), (j[1], j[0])] {
                let (d, 1) = self.shifted(a, IntSign::Unsigned) else { continue };
                let Some((IntOp::Subtract, e, _)) = self.op(d) else { continue };
                let Some((x, m, IntSign::Unsigned)) = self.high(b) else { continue };
                if e[0] == x && e[1] == b {
                    return Self::divisor(u128::from(m) + (1 << 32), 33 + k, k + 1).map(|d| (x, d, IntSign::Unsigned));
                }
            }
        }
        let (x, m, IntSign::Unsigned) = self.high(h)? else { return None };
        // The numerator may have been halved first.
        let (y, j) = self.shifted(x, IntSign::Unsigned);
        Self::divisor(u128::from(m), 32 + k, k + j).map(|d| (y, d << j, IntSign::Unsigned)).filter(|r| r.1 < 1 << 32)
    }

    /// `(x >> 3) + (x < 0 && (x & 7) != 0)`: a processor whose shift says whether it lost anything of
    /// a number below zero has only to add that.
    fn by_carry(&self, id: Id) -> Option<(Id, u64, IntSign)> {
        let (IntOp::Add, i, None) = self.op(id)? else { return None };
        [(i[0], i[1]), (i[1], i[0])].into_iter().find_map(|(q, more)| {
            let (IntOp::ShiftRight(IntSign::Signed), x, Some(k @ 1..=30)) = self.op(q)? else { return None };
            let (IntOp::Extension(IntSign::Unsigned), c, _) = self.op(more)? else { return None };
            let both = self.s.node(c[0]);
            if both.kind != Kind::Op(OpCode::Bool(BoolOp::And)) {
                return None;
            }
            let below = |c: Id| matches!(self.op(c), Some((IntOp::LessThan(IntSign::Signed), i, Some(0))) if i[0] == x[0]);
            let lost = |c: Id| match self.op(c) {
                Some((IntOp::NotEqual, i, Some(0))) => {
                    matches!(self.op(i[0]), Some((IntOp::Bitwise(BoolOp::And), j, Some(m))) if j[0] == x[0] && m == (1 << k) - 1)
                }
                _ => false,
            };
            let (a, b) = (self.s.resolve(both.ins[0]), self.s.resolve(both.ins[1]));
            (below(a) && lost(b) || below(b) && lost(a)).then_some((x[0], 1 << k, IntSign::Signed))
        })
    }

    /// `x < 0 ? x + 7 : x`, whichever way it's put together, and `>> 3`.
    fn by_shift(&self, id: Id) -> Option<(Id, u64, IntSign)> {
        let sides = |p: Id| -> Option<(Id, Id)> {
            let n = self.s.node(p);
            (n.kind == Kind::Phi && n.ins.len() == 2).then(|| (self.s.resolve(n.ins[0]), self.s.resolve(n.ins[1])))
        };
        let down = |v: Id| match self.op(v) {
            Some((IntOp::ShiftRight(IntSign::Signed), i, Some(k))) if k < 31 => Some((i[0], k)),
            _ => None,
        };
        let more = |x: Id, y: Id, k: u64| matches!(self.op(y), Some((IntOp::Add, i, Some(c))) if i[0] == x && c == (1 << k) - 1);
        let (x, k) = if let Some((p, k)) = down(id) {
            let (a, b) = sides(p)?;
            (
                if more(a, b, k) {
                    a
                } else if more(b, a, k) {
                    b
                } else {
                    return None;
                },
                k,
            )
        } else {
            let (a, b) = sides(id)?;
            let ((a, k), (b, j)) = (down(a)?, down(b)?);
            if k != j {
                return None;
            }
            (
                if more(a, b, k) {
                    a
                } else if more(b, a, k) {
                    b
                } else {
                    return None;
                },
                k,
            )
        };
        // Which is taken is up to the sign.
        let sign = |c: Id| matches!(self.op(c), Some((IntOp::LessThan(IntSign::Signed) | IntOp::LessThanOrEqual(IntSign::Signed), i, _)) if i.contains(&x) && i.iter().any(|i| self.s.constant(*i) == Some(0)));
        let tested = |c: Id| {
            let n = self.s.node(c);
            sign(c) || matches!(n.kind, Kind::Op(OpCode::Bool(_))) && n.ins.iter().any(|i| sign(self.s.resolve(*i)))
        };
        let any = self.s.blocks.iter().any(|b| matches!(b.end, End::If { cond, .. } if tested(self.s.resolve(cond))));
        any.then_some((x, 1 << k, IntSign::Signed))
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
    if let Some((x, 31)) = by(s, id, IntOp::ShiftRight(IntSign::Signed)) {
        return Some(x);
    }
    let n = s.node(id);
    if n.kind != Kind::Op(OpCode::Subpiece) || n.size != 4 || s.constant(n.ins[1]) != Some(4) {
        return None;
    }
    let w = s.node(n.ins[0]);
    (w.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) && s.node(w.ins[0]).size == 4).then(|| s.resolve(w.ins[0]))
}

/// `x / 2^k` without a jump: the sign's bits put right what a shift rounds the wrong way.
fn by_sign(s: &Ssa, id: Id) -> Option<(Id, u64, IntSign)> {
    let (sum, k) = by(s, id, IntOp::ShiftRight(IntSign::Signed)).filter(|k| (1..31).contains(&k.1))?;
    if k == 1
        && let Some((x, g)) = of(s, sum, IntOp::Subtract)
        && sign_of(s, g) == Some(x)
    {
        return Some((x, 2, IntSign::Signed));
    }
    let (a, b) = of(s, sum, IntOp::Add)?;
    let masked = |fix: Id| by(s, fix, IntOp::Bitwise(BoolOp::And)).filter(|m| m.1 == (1 << k) - 1).and_then(|m| sign_of(s, m.0));
    [(a, b), (b, a)].into_iter().find(|(x, fix)| masked(*fix) == Some(*x)).map(|(x, _)| (x, 1 << k, IntSign::Signed))
}

/// `x % 2^k` without a jump: the bits of the number without its sign, and the sign back on.
fn remainder(s: &Ssa, id: Id) -> Option<(Id, u64)> {
    let flip = |id: Id| -> Option<(Id, Id)> {
        let (a, g) = of(s, id, IntOp::Subtract)?;
        let (y, h) = of(s, a, IntOp::Bitwise(BoolOp::Xor))?;
        (g == h && sign_of(s, g).is_some()).then_some((y, g))
    };
    let (kept, g) = flip(id)?;
    let (y, m) = by(s, kept, IntOp::Bitwise(BoolOp::And))?;
    let (x, h) = flip(y)?;
    (g == h && sign_of(s, g) == Some(x) && (m + 1).is_power_of_two() && m > 0).then_some((x, m + 1))
}

/// `x % 2^k` with one: the bits and the sign kept, and what's below zero filled up.
fn branched(s: &mut Ssa) {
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
                let r = s.derived(OpCode::Int(IntOp::Remainder(IntSign::Signed)), vec![x, d], 4, v);
                s.moved[p as usize] = r;
                s.blocks[from].end = End::To(j);
                s.blocks[from].succs = vec![j];
                s.blocks[j].preds = vec![from];
                s.blocks[j].phis.clear();
                (s.blocks[fix].preds, s.blocks[fix].succs, s.blocks[fix].end) = (Vec::new(), Vec::new(), End::Stop);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Multipliers compilers use, and one that does no division.
    #[test]
    fn a_multiplier_tells_the_number() {
        assert_eq!(Divide::divisor(0x6666_6667, 34, 3), Some(10));
        assert_eq!(Divide::divisor(0x5555_5556, 32, 1), Some(3));
        assert_eq!(Divide::divisor(0x2492_4925 + (1 << 32), 35, 3), Some(7), "of 33 bits");
        assert_eq!(Divide::divisor(0x1234_5678, 35, 4), None);
    }
}

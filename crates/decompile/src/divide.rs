//! Divisions by a number the compiler knew, which it did with a multiplication or a shift.

use crate::pcode::{IntOp, IntSign, OpCode, signed};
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
        let found = d.by_product(id).or_else(|| d.by_shift(id));
        if let Some((x, by, sign)) = found {
            let by = d.s.number(by, 4, id);
            let new = d.s.derived(OpCode::Int(IntOp::Divide(sign)), vec![x, by], 4, id);
            d.s.moved[id as usize] = new;
        }
    }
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
        let (IntOp::Multiply, i, Some(m)) = self.op(from)? else { return None };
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
        // The quotient is rounded toward zero by adding one below it.
        let below = |y: Id, sign: IntSign| match self.op(y) {
            Some((IntOp::ShiftRight(t), j, Some(31))) if t == sign => Some(j[0]),
            _ => None,
        };
        let halves = match o {
            IntOp::Subtract => below(i[1], IntSign::Signed).map(|x| (i[0], x)),
            IntOp::Add => below(i[1], IntSign::Unsigned).map(|x| (i[0], x)).or_else(|| below(i[0], IntSign::Unsigned).map(|x| (i[1], x))),
            _ => None,
        };
        if let Some((q, x)) = halves {
            let (h, k) = self.shifted(q, IntSign::Signed);
            // A number too big for its sign bit has what's multiplied added on.
            let (h, more) = match self.op(h) {
                Some((IntOp::Add, j, None)) if j[0] == x => (j[1], true),
                Some((IntOp::Add, j, None)) if j[1] == x => (j[0], true),
                _ => (h, false),
            };
            let (y, m, IntSign::Signed) = self.high(h)? else { return None };
            let m = i128::from(signed(m, 8)) + if more { 1 << 32 } else { 0 };
            return (x == y && m > 0).then(|| Self::divisor(m as u128, 32 + k, k + 1)).flatten().map(|d| (x, d, IntSign::Signed));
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

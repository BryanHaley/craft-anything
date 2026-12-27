//! What single bits of a value are: conditions put into a register's bits and taken out again,
//! rotates with a mask, and comparisons told from a carry. For processors that need it
//! ([`crate::abi::Abi::flags`]): x86's flags have a register each, and MIPS has none.

use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode, signed};
use crate::ssa::{Id, Kind, Ssa};
use IntSign::{Signed, Unsigned};
use std::collections::{HashMap, HashSet};

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }
}

/// The name [`Kind::Math`] has for a whole number without its sign.
pub const ABSOLUTE: &str = "absolute";

/// The same for a fraction made a whole number without a sign, and the other way.
pub const TO_UNSIGNED: &str = "to unsigned";
pub const FROM_UNSIGNED: &str = "from unsigned";

/// Whether either of two fractions isn't a number, by the name GCC has for it.
pub const UNORDERED: &str = "__builtin_isunordered";

/// And for how two whole numbers compare: less than nothing, nothing or more.
pub const ORDER: &str = "order";
pub const ORDER_UNSIGNED: &str = "order unsigned";

fn an_op(k: &Kind) -> Option<OpCode> {
    if let Kind::Op(o) = k { Some(*o) } else { None }
}

/// Which of two numbers' relations hold: the first is less, both are the same, it's greater.
const LESS: u8 = 1;
const SAME: u8 = 2;
const MORE: u8 = 4;
const LESS_OR_SAME: u8 = LESS | SAME;
const MORE_OR_SAME: u8 = MORE | SAME;
const LESS_OR_MORE: u8 = LESS | MORE;
const ANY: u8 = 7;

/// A comparison: its numbers, the relations it's true for, and the sign it goes by if that matters.
#[derive(Clone, Copy)]
struct Compared {
    x: Id,
    y: Id,
    holds: u8,
    sign: Option<IntSign>,
}

impl Compared {
    fn turned(self) -> Self {
        Self { x: self.y, y: self.x, holds: self.holds & SAME | (self.holds & LESS) << 2 | (self.holds & MORE) >> 2, ..self }
    }
}

impl Ssa {
    /// The bits of a value that may be set.
    fn may(&self, id: Id, depth: u32) -> u64 {
        let id = self.resolve(id);
        if self.is_bool(id) {
            return 1;
        }
        let n = self.node(id);
        let all = mask(n.size);
        let of = |k: usize| self.may(n.ins[k], depth + 1);
        let by = || self.constant(n.ins[1]).filter(|c| *c < 64);
        let known = match &n.kind {
            Kind::Const(c) => *c,
            Kind::Undef => 0,
            Kind::Op(op) if depth < 9 => match op {
                OpCode::Int(IntOp::ShiftLeft) => by().map_or(all, |c| of(0) << c),
                OpCode::Int(IntOp::ShiftRight(Unsigned)) => by().map_or(all, |c| of(0) >> c),
                OpCode::Int(IntOp::Extension(Unsigned)) | OpCode::Copy => of(0),
                OpCode::Int(IntOp::Bitwise(BoolOp::And)) => of(0) & of(1),
                OpCode::Int(IntOp::Bitwise(BoolOp::Or | BoolOp::Xor)) => of(0) | of(1),
                OpCode::Subpiece => by().filter(|c| *c < 8).map_or(all, |c| of(0) >> (8 * c)),
                _ => all,
            },
            _ => all,
        };
        known & all
    }

    /// A step for a value made of bits: another to use instead.
    pub fn by_bits(&mut self, id: Id) -> Option<Id> {
        let n = self.node(id).clone();
        let Kind::Op(op) = n.kind else { return None };
        let a = self.resolve(*n.ins.first()?);
        let b = self.resolve(*n.ins.get(1)?);
        if let Some(x) = self.across(op, a, b, n.size, id) {
            return Some(x);
        }
        if let Some(x) = self.told(op, a, b, id) {
            return Some(x);
        }
        if let Some(x) = self.as_condition(op, id) {
            return Some(x);
        }
        // A processor only looks at as much of a count as there are places to go.
        if let OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(_)) = op {
            let wide = self.node(b);
            let inner = if matches!(wide.kind, Kind::Op(OpCode::Int(IntOp::Extension(_)))) { self.resolve(wide.ins[0]) } else { b };
            let count = self.node(inner);
            let most = if count.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) { self.constant(count.ins[1]) } else { None };
            if most.is_some_and(|m| m & m.wrapping_add(1) == 0 && m.wrapping_add(1) >= 8 * u64::from(n.size)) {
                let by = self.resolve(count.ins[0]);
                self.nodes[id as usize].ins[1] = by;
                return Some(id);
            }
        }
        let c = self.constant(b)?;
        let (an, size) = (self.node(a).clone(), n.size);
        let and = OpCode::Int(IntOp::Bitwise(BoolOp::And));
        let or = OpCode::Int(IntOp::Bitwise(BoolOp::Or));
        match op {
            OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(Unsigned)) if c >= 8 * u64::from(size) => Some(self.number(0, size, id)),
            // Of one that was multiplied already.
            OpCode::Int(IntOp::ShiftLeft) => {
                let d = if an.kind == Kind::Op(OpCode::Int(IntOp::Multiply)) { self.constant(an.ins[1])? } else { return None };
                let by = self.number(d.wrapping_shl(c as u32), size, id);
                Some(self.derived(OpCode::Int(IntOp::Multiply), vec![an.ins[0], by], size, id))
            }
            OpCode::Int(IntOp::ShiftRight(Unsigned)) => {
                if self.may(a, 0) >> c == 0 {
                    return Some(self.number(0, size, id));
                }
                match an.kind {
                    // Bits put in a wider register before they're moved.
                    Kind::Op(OpCode::Int(IntOp::Extension(Unsigned))) if an_op(&self.node(an.ins[0]).kind) == Some(or) => {
                        let small = self.node(an.ins[0]).size;
                        let moved = self.derived(op, vec![an.ins[0], b], small, id);
                        Some(self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![moved], size, id))
                    }
                    Kind::Op(o)
                        if o == and
                            && let Some(m) = self.constant(an.ins[1]) =>
                    {
                        let moved = self.derived(op, vec![an.ins[0], b], size, id);
                        let m = self.number(m >> c, size, id);
                        Some(self.derived(and, vec![moved, m], size, id))
                    }
                    Kind::Op(o) if o == or => {
                        let side = (0..2).find(|s| self.may(an.ins[*s], 0) >> c == 0)?;
                        Some(self.derived(op, vec![an.ins[1 - side], b], size, id))
                    }
                    Kind::Op(OpCode::Int(IntOp::ShiftLeft)) => {
                        let j = self.constant(an.ins[1]).filter(|j| *j <= c)?;
                        let x = an.ins[0];
                        // Nothing was shifted out at the top.
                        if self.may(x, 0) > mask(size) >> j {
                            return None;
                        }
                        let by = self.number(c - j, 4, id);
                        Some(self.derived(op, vec![x, by], size, id))
                    }
                    _ => None,
                }
            }
            _ if op == and => {
                let may = self.may(a, 0);
                if may & c == 0 {
                    return Some(self.number(0, size, id));
                }
                if may & !c == 0 {
                    return Some(a);
                }
                match an.kind {
                    Kind::Op(OpCode::Int(IntOp::Bitwise(o @ (BoolOp::Or | BoolOp::Xor)))) => {
                        let can = [self.may(an.ins[0], 0), self.may(an.ins[1], 0)];
                        if let Some(side) = (0..2).find(|s| can[*s] & c == 0) {
                            return Some(self.derived(op, vec![an.ins[1 - side], b], size, id));
                        }
                        // A condition that's kept whole, and others.
                        let side = (0..2).find(|s| can[*s] & !c == 0 && self.is_bit(an.ins[*s]))?;
                        let rest = self.derived(op, vec![an.ins[1 - side], b], size, id);
                        Some(self.derived(OpCode::Int(IntOp::Bitwise(o)), vec![rest, an.ins[side]], size, id))
                    }
                    // Up and down again, and no bit left that went out at the top.
                    Kind::Op(OpCode::Int(IntOp::ShiftRight(Unsigned)))
                        if let (Some((x, j)), Some(k)) = (self.moved_up(an.ins[0]), self.constant(an.ins[1]))
                            && j <= k
                            && k < 8 * u64::from(size)
                            && c <= mask(size) >> k =>
                    {
                        let by = self.number(k - j, 4, id);
                        let rest = if j == k { x } else { self.derived(OpCode::Int(IntOp::ShiftRight(Unsigned)), vec![x, by], size, id) };
                        Some(self.derived(op, vec![rest, b], size, id))
                    }
                    // A bit of several put together, moved to the bottom.
                    Kind::Op(OpCode::Int(IntOp::ShiftRight(Unsigned))) => {
                        let (x, k) = (self.node(an.ins[0]).clone(), self.constant(an.ins[1]).filter(|k| *k < 64)?);
                        if x.kind != Kind::Op(or) {
                            return None;
                        }
                        let side = (0..2).find(|s| (self.may(x.ins[*s], 0) >> k) & c == 0)?;
                        let rest = self.derived(an_op(&an.kind)?, vec![x.ins[1 - side], an.ins[1]], size, id);
                        Some(self.derived(op, vec![rest, b], size, id))
                    }
                    Kind::Op(o) if o == and => {
                        let d = self.constant(an.ins[1])?;
                        let both = self.number(c & d, size, id);
                        Some(self.derived(op, vec![an.ins[0], both], size, id))
                    }
                    _ => None,
                }
            }
            OpCode::Int(IntOp::Equal | IntOp::NotEqual) => {
                // `x + 1 == 5` asks what `x` is.
                if an.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
                    return None;
                }
                let d = self.constant(an.ins[1])?;
                let rest = self.number(c.wrapping_sub(d), an.size, id);
                Some(self.derived(op, vec![an.ins[0], rest], 1, id))
            }
            // An addition of a number carries when taking off its opposite doesn't borrow.
            OpCode::Int(IntOp::Carry(Unsigned)) => {
                if c == 0 {
                    return Some(self.number(0, 1, id));
                }
                let c = self.number(c.wrapping_neg(), an.size, id);
                let less = self.derived(OpCode::Int(IntOp::LessThan(Unsigned)), vec![a, c], 1, id);
                Some(self.derived(OpCode::Bool(BoolOp::Negate), vec![less], 1, id))
            }
            _ => None,
        }
    }

    /// A condition worked out as a number with no jump: what's left when a value is taken from
    /// itself, less one, less whether that borrowed; or the sign of a value and its opposite together.
    fn as_condition(&mut self, op: OpCode, id: Id) -> Option<Id> {
        let size = self.node(id).size;
        if size < 4 {
            return None;
        }
        // All of its bits are zeros in front of the first one: it's zero.
        if op == OpCode::Int(IntOp::ShiftRight(Unsigned))
            && let Some(by) = self.constant(self.node(id).ins[1])
            && let mut x = self.node(self.node(id).ins[0]).clone()
            && (0..3).any(|_| {
                let part = matches!(x.kind, Kind::Op(OpCode::Int(IntOp::Extension(Unsigned)) | OpCode::Subpiece));
                if part && x.ins.get(1).is_none_or(|k| self.constant(*k) == Some(0)) {
                    x = self.node(x.ins[0]).clone();
                }
                x.kind == Kind::Op(OpCode::LzCount)
            })
            && by < 8
            && 1 << by == 8 * u64::from(self.node(x.ins[0]).size)
        {
            let zero = self.number(0, self.node(x.ins[0]).size, id);
            let none = self.derived(OpCode::Int(IntOp::Equal), vec![x.ins[0], zero], 1, id);
            return Some(self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![none], size, id));
        }
        if op == OpCode::Int(IntOp::ShiftRight(Unsigned)) && self.constant(self.node(id).ins[1]) == Some(8 * u64::from(size) - 1) {
            let x = self.resolve(self.node(id).ins[0]);
            let ins = |s: &Self, v: Id, o: IntOp| {
                (s.node(v).kind == Kind::Op(OpCode::Int(o))).then(|| s.node(v).ins.iter().map(|i| s.resolve(*i)).collect::<Vec<Id>>())
            };
            let sides = ins(self, x, IntOp::Bitwise(BoolOp::Or))?;
            let less = |s: &Self, v: Id, of: Id| {
                let zero = ins(s, v, IntOp::Subtract).is_some_and(|i| s.constant(i[0]) == Some(0) && i[1] == of);
                zero || ins(s, v, IntOp::Negate).is_some_and(|i| i[0] == of)
            };
            let v = [(0, 1), (1, 0)].into_iter().find(|(a, b)| less(self, sides[*a], sides[*b])).map(|(_, b)| sides[b])?;
            let zero = self.number(0, size, id);
            let some = self.derived(OpCode::Int(IntOp::NotEqual), vec![v, zero], 1, id);
            return Some(self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![some], size, id));
        }
        if !matches!(op, OpCode::Int(IntOp::Add | IntOp::Subtract)) {
            return None;
        }
        let (mut rest, mut truths, mut more) = (Vec::new(), Vec::new(), 0i64);
        self.terms(id, 1, 0, &mut rest, &mut truths, &mut more);
        rest.retain(|t: &(Id, i64)| t.1 != 0);
        let [(cond, times)] = truths[..] else { return None };
        // Something has to have gone away, or it's only a sum.
        if !rest.is_empty() || matches!((times, more), (1, 0)) {
            return None;
        }
        match (times, more) {
            (-1, 1) => {
                let not = self.derived(OpCode::Bool(BoolOp::Negate), vec![cond], 1, id);
                Some(self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![not], size, id))
            }
            _ => None,
        }
    }

    /// What a value is moved up by a number, and how far.
    fn moved_up(&self, id: Id) -> Option<(Id, u64)> {
        let n = self.node(id);
        let up = n.kind == Kind::Op(OpCode::Int(IntOp::ShiftLeft));
        up.then(|| Some((self.resolve(n.ins[0]), self.constant(n.ins[1])?))).flatten()
    }

    /// A sum's parts: values with how many times each is in it, conditions, and the number.
    fn terms(&self, id: Id, times: i64, depth: u32, rest: &mut Vec<(Id, i64)>, truths: &mut Vec<(Id, i64)>, more: &mut i64) {
        let id = self.resolve(id);
        let n = self.node(id);
        match n.kind {
            Kind::Const(c) => *more += times * signed(c, n.size),
            Kind::Op(OpCode::Int(IntOp::Extension(Unsigned))) if self.is_bool(n.ins[0]) => truths.push((self.resolve(n.ins[0]), times)),
            Kind::Op(OpCode::Int(o @ (IntOp::Add | IntOp::Subtract))) if depth < 5 => {
                self.terms(n.ins[0], times, depth + 1, rest, truths, more);
                self.terms(n.ins[1], if o == IntOp::Add { times } else { -times }, depth + 1, rest, truths, more);
            }
            Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Negate))) if depth < 5 => {
                *more -= times;
                self.terms(n.ins[0], -times, depth + 1, rest, truths, more);
            }
            _ => match rest.iter_mut().find(|t| t.0 == id) {
                Some(t) => t.1 += times,
                None => rest.push((id, times)),
            },
        }
    }

    /// What a value is so many times of, and whether that says anything.
    fn times(&self, id: Id) -> (Id, u64, bool) {
        let id = self.resolve(id);
        let n = self.node(id);
        let by = || self.constant(n.ins[1]);
        match n.kind {
            Kind::Op(OpCode::Int(IntOp::Multiply)) if let Some(c) = by() => (self.resolve(n.ins[0]), c, true),
            Kind::Op(OpCode::Int(IntOp::ShiftLeft)) if let Some(c) = by().filter(|c| *c < 64) => (self.resolve(n.ins[0]), 1 << c, true),
            _ => (id, 1, false),
        }
    }

    /// Two registers' values that make one number of eight bytes: a sign above what it's the sign
    /// of, and a shift from one half into the other.
    fn across(&mut self, op: OpCode, a: Id, b: Id, size: u32, id: Id) -> Option<Id> {
        let by = |s: &Self, x: Id, o: IntOp| {
            let n = s.node(x);
            if n.kind == Kind::Op(OpCode::Int(o)) { Some((s.resolve(n.ins[0]), s.constant(n.ins[1])?)) } else { None }
        };
        if op == OpCode::Piece && size == 8 {
            let half = |s: &Self, v: Id| {
                let n = s.node(v);
                if n.kind == Kind::Op(OpCode::Subpiece) { Some((s.resolve(n.ins[0]), s.constant(n.ins[1])?)) } else { None }
            };
            let changed = [(BoolOp::And, 0x7fff_ffff, FloatOp::AbsoluteValue), (BoolOp::Xor, 0x8000_0000, FloatOp::Negate)];
            for (o, c, real) in changed {
                if let (Some((x, d)), Some((q, 0))) = (by(self, a, IntOp::Bitwise(o)), half(self, b))
                    && c == d
                    && half(self, x) == Some((q, 4))
                {
                    return Some(self.derived(OpCode::Float(real), vec![q], 8, id));
                }
            }
            let sign = by(self, a, IntOp::ShiftRight(Signed)).is_some_and(|(x, k)| k == 31 && x == b);
            return sign.then(|| self.derived(OpCode::Int(IntOp::Extension(Signed)), vec![b], 8, id));
        }
        // Its bits turned over by its sign, less the sign.
        if op == OpCode::Int(IntOp::Subtract) {
            let (x, k) = by(self, b, IntOp::ShiftRight(Signed)).filter(|(_, k)| *k == 8 * u64::from(size) - 1)?;
            let n = self.node(a);
            let ins: Vec<Id> = n.ins.iter().map(|i| self.resolve(*i)).collect();
            let sign = |i: Id| i == b || by(self, i, IntOp::ShiftRight(Signed)) == Some((x, k));
            let turned = n.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor))) && (ins[0] == x && sign(ins[1]) || ins[1] == x && sign(ins[0]));
            return turned.then(|| {
                let (addr, block, at) = (self.node(id).addr, self.node(id).block, self.node(id).at);
                let new = self.raw(Kind::Math(ABSOLUTE), vec![x], size, addr, block);
                self.nodes[new as usize].at = at;
                new
            });
        }
        if let OpCode::Int(o @ (IntOp::Add | IntOp::Subtract)) = op
            && let ((x, j, some), (y, k, more)) = (self.times(a), self.times(b))
            && x == y
            && (some || more)
            && !matches!(self.node(x).kind, Kind::Const(_) | Kind::Stack(_))
        {
            let by = if o == IntOp::Add { j.wrapping_add(k) } else { j.wrapping_sub(k) };
            let by = self.number(by, size, id);
            return Some(self.derived(OpCode::Int(IntOp::Multiply), vec![x, by], size, id));
        }
        if op == OpCode::Float(FloatOp::Subtract) && size == 8 {
            return self.whole_made_fraction(a, b, id);
        }
        if op != OpCode::Int(IntOp::Bitwise(BoolOp::Or)) || size != 4 {
            return None;
        }
        for (x, y) in [(a, b), (b, a)] {
            let (Some((lo, k)), Some((hi, j))) = (by(self, x, IntOp::ShiftRight(Unsigned)), by(self, y, IntOp::ShiftLeft)) else { continue };
            let half = |v: Id| {
                let n = self.node(v);
                (n.kind == Kind::Op(OpCode::Subpiece)).then(|| (self.resolve(n.ins[0]), self.constant(n.ins[1])))
            };
            if let (Some((p, Some(0))), Some((q, Some(4)))) = (half(lo), half(hi))
                && p == q
                && k + j == 32
                && self.node(p).size == 8
            {
                let by = self.number(k, 4, id);
                let moved = self.derived(OpCode::Int(IntOp::ShiftRight(Signed)), vec![p, by], 8, id);
                return Some(self.piece_of(moved, 0, 4, id));
            }
        }
        None
    }

    /// A whole number made a fraction by putting it in the lower half of 2 to the 52nd, and taking
    /// that off again: PowerPC has no instruction for it. One with a sign has 2 to the 31st added.
    fn whole_made_fraction(&mut self, a: Id, b: Id, id: Id) -> Option<Id> {
        let n = self.node(b);
        let taken = match (&n.kind, n.size) {
            (Kind::Const(c), 8) => f64::from_bits(*c),
            (Kind::Op(OpCode::Float(FloatOp::FloatToFloat)), 8) => f64::from(f32::from_bits(self.constant(n.ins[0])? as u32)),
            _ => return None,
        };
        let n = self.node(a).clone();
        if n.kind != Kind::Op(OpCode::Piece) || self.constant(n.ins[0]) != Some(0x4330_0000) || self.node(n.ins[1]).size != 4 {
            return None;
        }
        let low = self.resolve(n.ins[1]);
        let whole = if taken == 4_503_601_774_854_144.0 {
            let x = self.node(low).clone();
            match x.kind {
                Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor)) | OpCode::Int(IntOp::Add)) if self.constant(x.ins[1]) == Some(0x8000_0000) => {
                    self.resolve(x.ins[0])
                }
                Kind::Const(c) => self.number(c ^ 0x8000_0000, 4, id),
                _ => return None,
            }
        } else if taken == 4_503_599_627_370_496.0 {
            self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![low], 8, id)
        } else {
            return None;
        };
        Some(self.derived(OpCode::Float(FloatOp::IntToFloat), vec![whole], 8, id))
    }

    /// Whether a value is one condition put at some bit.
    fn is_bit(&self, id: Id) -> bool {
        let n = self.node(id);
        match n.kind {
            Kind::Op(OpCode::Int(IntOp::ShiftLeft)) => self.is_bool(n.ins[0]),
            _ => self.is_bool(id),
        }
    }

    /// A comparison of two numbers as what it's true for.
    fn compared(&self, id: Id) -> Option<Compared> {
        let n = self.node(id);
        let two = |holds: u8, sign| Some(Compared { x: self.resolve(n.ins[0]), y: self.resolve(n.ins[1]), holds, sign });
        match n.kind {
            Kind::Op(OpCode::Bool(BoolOp::Negate)) => self.compared(n.ins[0]).map(|c| Compared { holds: ANY ^ c.holds, ..c }),
            Kind::Op(OpCode::Int(o)) => match o {
                IntOp::Equal => two(SAME, None),
                IntOp::NotEqual => two(LESS | MORE, None),
                IntOp::LessThan(s) => two(LESS, Some(s)),
                IntOp::LessThanOrEqual(s) => two(LESS | SAME, Some(s)),
                _ => None,
            },
            _ => None,
        }
    }

    fn same_number(&self, x: Id, y: Id) -> bool {
        x == y || self.constant(x).is_some() && self.constant(x) == self.constant(y) && self.node(x).size == self.node(y).size
    }

    /// Two conditions about the same two numbers as one.
    pub fn both_compared(&mut self, o: BoolOp, a: Id, b: Id, id: Id) -> Option<Id> {
        let (mut p, mut q) = (self.compared(a)?, self.compared(b)?);
        // The one that tells whether they're the same has them in the instruction's order.
        if p.sign.is_some() && q.sign.is_none() {
            (p, q) = (q, p);
        }
        // Whether a sum is some number may have been asked of what's added to.
        if let (None, Some(c), Some(e)) = (p.sign, self.constant(p.y), self.constant(q.y)) {
            let sum = self.node(q.x);
            let by = if sum.ins.first().is_some_and(|x| self.resolve(*x) == p.x) { sum.ins.get(1).and_then(|c| self.constant(*c)) } else { None };
            let added = match sum.kind {
                Kind::Op(OpCode::Int(IntOp::Add)) => by,
                Kind::Op(OpCode::Int(IntOp::Subtract)) => by.map(u64::wrapping_neg),
                _ => None,
            };
            if added.is_some_and(|d| c.wrapping_add(d) & mask(sum.size) == e) {
                (p.x, p.y) = (q.x, q.y);
            }
        }
        let same = |q: &Compared| self.same_number(p.x, q.x) && self.same_number(p.y, q.y);
        if !same(&q) {
            q = q.turned();
        }
        if !same(&q) || matches!((p.sign, q.sign), (Some(s), Some(t)) if s != t) {
            return None;
        }
        let holds = if o == BoolOp::And { p.holds & q.holds } else { p.holds | q.holds };
        Some(self.related(Compared { holds, sign: p.sign.or(q.sign), ..p }, id))
    }

    /// The comparison that's true for these relations.
    fn related(&mut self, mut c: Compared, id: Id) -> Id {
        if self.constant(c.x).is_some() && self.constant(c.y).is_none() {
            c = c.turned();
        }
        let sign = c.sign.unwrap_or(Signed);
        let (op, not) = match c.holds {
            0 => return self.number(0, 1, id),
            LESS => (IntOp::LessThan(sign), false),
            SAME => (IntOp::Equal, false),
            MORE => (IntOp::LessThanOrEqual(sign), true),
            LESS_OR_SAME => (IntOp::LessThanOrEqual(sign), false),
            MORE_OR_SAME => (IntOp::LessThan(sign), true),
            LESS_OR_MORE => (IntOp::NotEqual, false),
            _ => return self.number(1, 1, id),
        };
        let r = self.derived(OpCode::Int(op), vec![c.x, c.y], 1, id);
        if not { self.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r }
    }

    /// A comparison with a number of what a helper says two whole numbers compare as: the numbers'
    /// own. It's one less than for two that are the same, or one more.
    fn told(&mut self, op: OpCode, a: Id, b: Id, id: Id) -> Option<Id> {
        let OpCode::Int(o @ (IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))) = op else { return None };
        let order = |s: &Self, v: Id| {
            let (n, same) = match (&s.node(v).kind, s.node(v).ins.get(1).and_then(|c| s.constant(*c))) {
                (Kind::Op(OpCode::Int(IntOp::Add)), Some(c)) => (s.node(s.node(v).ins[0]), signed(c, 4)),
                _ => (s.node(v), 0),
            };
            let sign = match n.kind {
                Kind::Math(ORDER) => Signed,
                Kind::Math(ORDER_UNSIGNED) => Unsigned,
                _ => return None,
            };
            Some((s.resolve(n.ins[0]), s.resolve(n.ins[1]), sign, same))
        };
        let ((x, y, sign, same), c, left) = match (order(self, a), order(self, b)) {
            (Some(l), None) => (l, self.constant(b)?, true),
            (None, Some(r)) => (r, self.constant(a)?, false),
            _ => return None,
        };
        let lets = |r: i64| {
            let (v, c) = (r + same, signed(c, 4));
            let (p, q) = if left { (v, c) } else { (c, v) };
            let (up, uq) = (p as u32, q as u32);
            match o {
                IntOp::Equal => p == q,
                IntOp::NotEqual => p != q,
                IntOp::LessThan(Signed) => p < q,
                IntOp::LessThan(Unsigned) => up < uq,
                IntOp::LessThanOrEqual(Signed) => p <= q,
                _ => up <= uq,
            }
        };
        let holds = [(-1, LESS), (0, SAME), (1, MORE)].into_iter().filter(|(r, _)| lets(*r)).fold(0, |a, (_, h)| a | h);
        Some(self.related(Compared { x, y, holds, sign: Some(sign) }, id))
    }

    /// A sum's sign and whether it went over, together: the number was less than this.
    pub fn less_by_sum(&mut self, over: Id, sign: Id, id: Id) -> Option<Id> {
        let (o, s) = (self.node(over).clone(), self.node(sign).clone());
        if o.kind != Kind::Op(OpCode::Int(IntOp::Carry(Signed)))
            || s.kind != Kind::Op(OpCode::Int(IntOp::LessThan(Signed)))
            || self.constant(s.ins[1]) != Some(0)
        {
            return None;
        }
        let (x, sum, size) = (self.resolve(o.ins[0]), self.node(s.ins[0]), self.node(o.ins[1]).size);
        let ours = sum.kind == Kind::Op(OpCode::Int(IntOp::Add)) && self.resolve(sum.ins[0]) == x;
        let c = signed(self.constant(o.ins[1])?, size);
        // The lowest number is its own opposite.
        if !ours || c == signed(1 << (8 * size - 1), size) {
            return None;
        }
        let c = self.number(c.wrapping_neg() as u64, size, id);
        Some(self.derived(OpCode::Int(IntOp::LessThan(Signed)), vec![x, c], 1, id))
    }
}

/// Conversions of numbers without a sign, where a processor or its library only has those with one:
/// half of it twice, or less by what a sign's bit counts for and that put back.
pub fn converted(s: &mut Ssa) {
    let live = s.live();
    let mut some = false;
    for id in (0..live.len()).filter(|k| live[*k]).map(|k| k as Id) {
        let n = s.node(id).clone();
        if s.resolve(id) != id || n.kind != Kind::Phi || n.ins.len() != 2 {
            continue;
        }
        let (a, b) = (s.resolve(n.ins[0]), s.resolve(n.ins[1]));
        let Some((x, whole)) = s.unsigned_ways(a, b).or_else(|| s.unsigned_ways(b, a)) else { continue };
        let new = if whole {
            let new = s.raw(Kind::Math(TO_UNSIGNED), vec![x], n.size, n.addr, n.block);
            s.nodes[new as usize].at = n.at;
            new
        } else {
            let wide = s.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![x], 8, id);
            s.derived(OpCode::Float(FloatOp::IntToFloat), vec![wide], n.size, id)
        };
        s.moved[id as usize] = new;
        some = true;
    }
    if some {
        s.settle();
    }
}

/// Look at one bit of what a register of comparisons' results holds on each way on its own: a
/// processor that keeps them for later has the comparison itself in the source.
pub fn through_phis(s: &mut Ssa) {
    let live = s.live();
    let (mut made, mut found) = (HashMap::new(), Vec::new());
    for id in (0..live.len()).filter(|k| live[*k]).map(|k| k as Id) {
        if s.resolve(id) == id
            && let Some((phi, k)) = s.bit_of_phi(id)
            && s.packed(phi, &mut HashSet::new())
        {
            let new = s.one_bit(phi, k, &mut made);
            s.moved[id as usize] = new;
            found.push(new);
        }
    }
    if found.is_empty() {
        return;
    }
    s.settle();
    for id in found {
        if let Some(new) = s.compared_after(s.resolve(id)) {
            let old = s.resolve(id);
            s.moved[old as usize] = new;
        }
    }
    s.settle();
}

impl Ssa {
    /// What's converted when `a` is the plain way and `b` the one for what has the sign's bit set, and
    /// whether to a whole number.
    fn unsigned_ways(&self, a: Id, b: Id) -> Option<(Id, bool)> {
        let ins = |x: Id, o: OpCode| (self.node(x).kind == Kind::Op(o)).then(|| self.node(x).ins.iter().map(|i| self.resolve(*i)).collect::<Vec<Id>>());
        let bare = |x: Id| ins(x, OpCode::Float(FloatOp::FloatToFloat)).map_or(x, |i| i[0]);
        if let Some(x) = ins(a, OpCode::Float(FloatOp::Truncate)) {
            let up = ins(b, OpCode::Int(IntOp::Add)).or_else(|| ins(b, OpCode::Int(IntOp::Bitwise(BoolOp::Xor))))?;
            if self.constant(up[1]) != Some(1 << (8 * self.node(a).size - 1)) {
                return None;
            }
            let less = ins(ins(up[0], OpCode::Float(FloatOp::Truncate))?[0], OpCode::Float(FloatOp::Subtract))?;
            return (bare(less[0]) == bare(x[0])).then_some((x[0], true));
        }
        let x = ins(a, OpCode::Float(FloatOp::IntToFloat))?[0];
        let twice = ins(b, OpCode::Float(FloatOp::Add)).filter(|i| i[0] == i[1])?;
        let half = ins(ins(twice[0], OpCode::Float(FloatOp::IntToFloat))?[0], OpCode::Int(IntOp::Bitwise(BoolOp::Or)))?;
        let one = |v: Id, o: IntOp| ins(v, OpCode::Int(o)).is_some_and(|i| i[0] == x && self.constant(i[1]) == Some(1));
        let (low, up) = (IntOp::Bitwise(BoolOp::And), IntOp::ShiftRight(Unsigned));
        (one(half[0], low) && one(half[1], up) || one(half[1], low) && one(half[0], up)).then_some((x, false))
    }

    /// The phi of one byte that a value is one bit of, and which bit.
    fn bit_of_phi(&self, id: Id) -> Option<(Id, u64)> {
        let n = self.node(id);
        if n.kind != Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) || n.size != 1 || self.constant(n.ins[1]) != Some(1) {
            return None;
        }
        let x = self.resolve(n.ins[0]);
        let m = self.node(x);
        let (phi, k) = if m.kind == Kind::Op(OpCode::Int(IntOp::ShiftRight(Unsigned))) { (self.resolve(m.ins[0]), self.constant(m.ins[1])?) } else { (x, 0) };
        (self.node(phi).kind == Kind::Phi && self.node(phi).size == 1).then_some((phi, k))
    }

    /// Whether every way puts several conditions there, a bit each.
    fn packed(&self, id: Id, seen: &mut HashSet<Id>) -> bool {
        let id = self.resolve(id);
        let n = self.node(id);
        match n.kind {
            Kind::Phi => !seen.insert(id) || n.ins.iter().all(|i| self.packed(*i, seen)),
            Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Or))) => n.ins.iter().all(|i| self.packed(*i, seen)),
            Kind::Const(_) | Kind::Undef => true,
            // Whether anything went over so far, which nobody knows.
            Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) if self.node(n.ins[0]).kind == Kind::Undef => true,
            _ => self.is_bit(id),
        }
    }

    fn one_bit(&mut self, id: Id, k: u64, made: &mut HashMap<(Id, u64), Id>) -> Id {
        let id = self.resolve(id);
        if let Some(new) = made.get(&(id, k)) {
            return *new;
        }
        let n = self.node(id).clone();
        if n.kind != Kind::Phi {
            let (by, one) = (self.number(k, 4, id), self.number(1, 1, id));
            let moved = self.derived(OpCode::Int(IntOp::ShiftRight(Unsigned)), vec![id, by], 1, id);
            return self.derived(OpCode::Int(IntOp::Bitwise(BoolOp::And)), vec![moved, one], 1, id);
        }
        let new = self.raw(Kind::Phi, Vec::new(), 1, n.addr, n.block);
        self.nodes[new as usize].at = n.at;
        self.blocks[n.block as usize].phis.push(new);
        made.insert((id, k), new);
        let ins = n.ins.iter().map(|i| self.one_bit(*i, k, made)).collect();
        self.nodes[new as usize].ins = ins;
        new
    }

    /// The same comparison made on every way as one where they meet.
    fn compared_after(&mut self, phi: Id) -> Option<Id> {
        let n = self.node(phi).clone();
        let ins: Vec<Id> = n.ins.iter().map(|i| self.resolve(*i)).collect();
        let first = self.node(*ins.first()?).kind.clone();
        let Kind::Op(op @ OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))) = first else { return None };
        if n.kind != Kind::Phi || ins.iter().any(|i| self.node(*i).kind != first) {
            return None;
        }
        let side = |s: &Self, j: usize| {
            let each: Vec<Id> = ins.iter().map(|i| s.resolve(s.node(*i).ins[j])).collect();
            if each.iter().all(|x| s.same_number(*x, each[0])) {
                return Some(each[0]);
            }
            let joins = |p: &&Id| s.node(**p).ins.iter().map(|i| s.resolve(*i)).eq(each.iter().copied());
            s.blocks[n.block as usize].phis.iter().find(joins).map(|p| s.resolve(*p))
        };
        let (a, b) = (side(self, 0)?, side(self, 1)?);
        Some(self.derived(op, vec![a, b], 1, phi))
    }
}

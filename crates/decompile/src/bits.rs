//! What single bits of a value are: conditions put into a register's bits and taken out again,
//! rotates with a mask, and comparisons told from a carry. x86's flags have a register each, and
//! the code it was measured on goes without this.

use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode, signed};
use crate::ssa::{Id, Kind, Ssa};
use IntSign::{Signed, Unsigned};

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }
}

/// Which of two numbers' relations hold: the first is less, both are the same, it's greater.
const LESS: u8 = 1;
const SAME: u8 = 2;
const MORE: u8 = 4;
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
        Self { x: self.y, y: self.x, holds: self.holds & SAME | (self.holds & LESS) << 2 | (self.holds & MORE) >> 2, sign: self.sign }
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
        let c = self.constant(b)?;
        let (an, size) = (self.node(a).clone(), n.size);
        let and = OpCode::Int(IntOp::Bitwise(BoolOp::And));
        let or = OpCode::Int(IntOp::Bitwise(BoolOp::Or));
        if let (Kind::Math(name), 0) = (&an.kind, c) {
            return self.ordered(name, op, &an.ins, id);
        }
        match op {
            OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(Unsigned)) if c >= 8 * u64::from(size) => Some(self.number(0, size, id)),
            OpCode::Int(IntOp::ShiftRight(Unsigned)) => {
                if self.may(a, 0) >> c == 0 {
                    return Some(self.number(0, size, id));
                }
                match an.kind {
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

    /// A comparison with zero of what a helper says two fractions' order is: the comparison of the
    /// fractions that the helper is for.
    fn ordered(&mut self, name: &str, op: OpCode, ins: &[Id], id: Id) -> Option<Id> {
        let OpCode::Int(op) = op else { return None };
        let holds = match op {
            IntOp::LessThan(Signed) => LESS,
            IntOp::LessThanOrEqual(Signed) => LESS | SAME,
            IntOp::Equal => SAME,
            IntOp::NotEqual => LESS | MORE,
            _ => return None,
        };
        let (o, turned, whole) = match name.strip_prefix("order ")? {
            "eq" | "ne" => (FloatOp::Equal, false, SAME),
            "lt" => (FloatOp::LessThan, false, LESS),
            "le" => (FloatOp::LessThanOrEqual, false, LESS | SAME),
            "gt" => (FloatOp::LessThan, true, MORE),
            _ => (FloatOp::LessThanOrEqual, true, MORE | SAME),
        };
        let not = if holds == whole { false } else { (holds == ANY ^ whole).then_some(true)? };
        let mut ins = ins.to_vec();
        if turned {
            ins.reverse();
        }
        let r = self.derived(OpCode::Float(o), ins, 1, id);
        Some(if not { self.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r })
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

    /// Two conditions about the same two numbers as one.
    pub fn both_compared(&mut self, o: BoolOp, a: Id, b: Id, id: Id) -> Option<Id> {
        let (mut p, mut q) = (self.compared(a)?, self.compared(b)?);
        // The one that tells whether they're the same has them in the instruction's order.
        if p.sign.is_some() && q.sign.is_none() {
            (p, q) = (q, p);
        }
        let same = |x: Id, y: Id| x == y || self.constant(x).is_some() && self.constant(x) == self.constant(y) && self.node(x).size == self.node(y).size;
        if !(same(p.x, q.x) && same(p.y, q.y)) {
            q = q.turned();
            if !(same(p.x, q.x) && same(p.y, q.y)) {
                return None;
            }
        }
        if matches!((p.sign, q.sign), (Some(s), Some(t)) if s != t) {
            return None;
        }
        let holds = if o == BoolOp::And { p.holds & q.holds } else { p.holds | q.holds };
        let mut c = Compared { holds, sign: p.sign.or(q.sign), ..p };
        if self.constant(c.x).is_some() && self.constant(c.y).is_none() {
            c = c.turned();
        }
        let sign = c.sign.unwrap_or(Signed);
        let (op, not) = match c.holds {
            0 => return Some(self.number(0, 1, id)),
            LESS => (IntOp::LessThan(sign), false),
            SAME => (IntOp::Equal, false),
            MORE => (IntOp::LessThanOrEqual(sign), true),
            3 => (IntOp::LessThanOrEqual(sign), false),
            5 => (IntOp::NotEqual, false),
            6 => (IntOp::LessThan(sign), true),
            _ => return Some(self.number(1, 1, id)),
        };
        let r = self.derived(OpCode::Int(op), vec![c.x, c.y], 1, id);
        Some(if not { self.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r })
    }

    /// A sum's sign and whether it went over, together: the number was less than this.
    pub fn less_by_sum(&mut self, over: Id, sign: Id, id: Id) -> Option<Id> {
        let (o, s) = (self.node(over).clone(), self.node(sign).clone());
        if o.kind != Kind::Op(OpCode::Int(IntOp::Carry(Signed))) || s.kind != Kind::Op(OpCode::Int(IntOp::LessThan(Signed))) || self.constant(s.ins[1]) != Some(0) {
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

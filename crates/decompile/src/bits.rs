//! What single bits of a value are: conditions put into a register's bits and taken out again,
//! rotates with a mask, and comparisons told from a carry. x86's flags have a register each, and
//! the code it was measured on goes without this.

use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode, signed};
use crate::ssa::{Id, Kind, Ssa};
use IntSign::{Signed, Unsigned};

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }
}

/// The name [`Kind::Math`] has for a whole number without its sign.
pub const ABSOLUTE: &str = "absolute";

fn an_op(k: &Kind) -> Option<OpCode> {
    if let Kind::Op(o) = k { Some(*o) } else { None }
}

/// Which of two numbers' relations hold: the first is less, both are the same, it's greater.
const LESS: u8 = 1;
const SAME: u8 = 2;
const MORE: u8 = 4;
/// One of them isn't a number at all.
const NEITHER: u8 = 8;
const LESS_OR_SAME: u8 = LESS | SAME;
const MORE_OR_SAME: u8 = MORE | SAME;
const ANY: u8 = 7;
const ANY_REAL: u8 = 15;

/// A comparison: its numbers, the relations it's true for, and the sign it goes by if that matters.
#[derive(Clone, Copy)]
struct Compared {
    x: Id,
    y: Id,
    holds: u8,
    sign: Option<IntSign>,
    /// They're fractions.
    float: bool,
}

impl Compared {
    fn turned(self) -> Self {
        Self { x: self.y, y: self.x, holds: self.holds & (SAME | NEITHER) | (self.holds & LESS) << 2 | (self.holds & MORE) >> 2, ..self }
    }

    fn any(&self) -> u8 {
        if self.float { ANY_REAL } else { ANY }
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
        if op == OpCode::Float(FloatOp::IsNaN) {
            let sure = match self.node(a).kind {
                Kind::Const(c) => if self.node(a).size == 4 { !f32::from_bits(c as u32).is_nan() } else { !f64::from_bits(c).is_nan() },
                Kind::Op(OpCode::Float(FloatOp::IntToFloat)) => true,
                Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) => matches!(self.node(self.node(a).ins[0]).kind, Kind::Const(c) if !f32::from_bits(c as u32).is_nan()),
                _ => false,
            };
            return sure.then(|| self.number(0, 1, id));
        }
        let b = self.resolve(*n.ins.get(1)?);
        if matches!(op, OpCode::Int(IntOp::Equal | IntOp::NotEqual)) && self.is_bool(a) && self.is_bool(b) {
            return self.agree(id);
        }
        if let Some(x) = self.across(op, a, b, n.size, id) {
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
        if let (Kind::Math(name), 0) = (&an.kind, c) {
            return self.ordered(name, op, &an.ins, id);
        }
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
            return self.from_whole(a, b, id);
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
    fn from_whole(&mut self, a: Id, b: Id, id: Id) -> Option<Id> {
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
                Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor)) | OpCode::Int(IntOp::Add)) if self.constant(x.ins[1]) == Some(0x8000_0000) => self.resolve(x.ins[0]),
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

    /// A comparison of two numbers, or several of the same two, as what it's true for.
    fn compared(&self, id: Id) -> Option<Compared> {
        self.compared_in(id, 0)
    }

    fn compared_in(&self, id: Id, depth: u32) -> Option<Compared> {
        let n = self.node(id);
        let ins = |k: usize| self.resolve(n.ins[k]);
        let two = |holds: u8, sign| Some(Compared { x: ins(0), y: ins(1), holds, sign, float: false });
        let real = |holds: u8| Some(Compared { x: ins(0), y: ins(1), holds, sign: None, float: true });
        if depth > 6 {
            return None;
        }
        match n.kind {
            Kind::Op(OpCode::Bool(BoolOp::Negate)) => self.compared_in(n.ins[0], depth + 1).map(|c| Compared { holds: c.any() ^ c.holds, ..c }),
            Kind::Op(OpCode::Int(o)) => match o {
                IntOp::Equal | IntOp::NotEqual if self.is_bool(ins(0)) && self.is_bool(ins(1)) => {
                    let (p, q) = self.about_the_same(self.compared_in(n.ins[0], depth + 1)?, self.compared_in(n.ins[1], depth + 1)?)?;
                    let differ = p.holds ^ q.holds;
                    p.float.then_some(Compared { holds: if o == IntOp::Equal { ANY_REAL ^ differ } else { differ }, ..p })
                }
                IntOp::Equal => two(SAME, None),
                IntOp::NotEqual => two(LESS | MORE, None),
                IntOp::LessThan(s) => two(LESS, Some(s)),
                IntOp::LessThanOrEqual(s) => two(LESS | SAME, Some(s)),
                IntOp::Bitwise(o @ (BoolOp::And | BoolOp::Or)) if n.size == 1 => self.compared_both(o, ins(0), ins(1), depth),
                _ => None,
            },
            Kind::Op(OpCode::Bool(o @ (BoolOp::And | BoolOp::Or))) => self.compared_both(o, ins(0), ins(1), depth),
            Kind::Op(OpCode::Float(o)) => match o {
                FloatOp::Equal => real(SAME),
                FloatOp::NotEqual => real(LESS | MORE | NEITHER),
                FloatOp::LessThan => real(LESS),
                FloatOp::LessThanOrEqual => real(LESS | SAME),
                FloatOp::IsNaN => Some(Compared { x: ins(0), y: ins(0), holds: NEITHER, sign: None, float: true }),
                _ => None,
            },
            _ => None,
        }
    }

    /// Two conditions about fractions, joined.
    fn compared_both(&self, o: BoolOp, a: Id, b: Id, depth: u32) -> Option<Compared> {
        let (p, q) = (self.compared_in(a, depth + 1)?, self.compared_in(b, depth + 1)?);
        let alone = |c: &Compared| c.x == c.y && c.holds == NEITHER;
        if !p.float || !q.float {
            return None;
        }
        // Either isn't a number.
        if alone(&p) && alone(&q) && o == BoolOp::Or {
            return Some(Compared { y: q.x, ..p });
        }
        let (p, q) = self.about_the_same(p, q)?;
        Some(Compared { holds: if o == BoolOp::And { p.holds & q.holds } else { p.holds | q.holds }, ..p })
    }

    fn same_number(&self, x: Id, y: Id) -> bool {
        x == y || self.constant(x).is_some() && self.constant(x) == self.constant(y) && self.node(x).size == self.node(y).size
    }

    /// Two comparisons of the same two numbers, with those in the same places.
    fn about_the_same(&self, mut p: Compared, mut q: Compared) -> Option<(Compared, Compared)> {
        if p.float != q.float {
            return None;
        }
        // The one that tells whether they're the same has them in the instruction's order.
        if p.sign.is_some() && q.sign.is_none() {
            (p, q) = (q, p);
        }
        if p.float {
            // One that isn't a number is known by itself; the other then always is one.
            if p.x == p.y {
                (p, q) = (q, p);
            }
            if q.x == q.y && (self.same_number(q.x, p.x) || self.same_number(q.x, p.y)) {
                (q.x, q.y) = (p.x, p.y);
            }
        }
        // Whether a sum is some number may have been asked of what's added to.
        if let (None, false, Some(c), Some(e)) = (p.sign, p.float, self.constant(p.y), self.constant(q.y)) {
            let sum = self.node(q.x);
            let added = (sum.kind == Kind::Op(OpCode::Int(IntOp::Add)) && self.resolve(sum.ins[0]) == p.x).then(|| self.constant(sum.ins[1])).flatten();
            if added.is_some_and(|d| c.wrapping_add(d) & mask(sum.size) == e) {
                (p.x, p.y) = (q.x, q.y);
            }
        }
        let same = |q: &Compared| self.same_number(p.x, q.x) && self.same_number(p.y, q.y);
        if !same(&q) {
            q = q.turned();
        }
        (same(&q) && !matches!((p.sign, q.sign), (Some(s), Some(t)) if s != t)).then_some((p, q))
    }

    /// Two conditions about the same two numbers as one.
    pub fn both_compared(&mut self, o: BoolOp, a: Id, b: Id, id: Id) -> Option<Id> {
        if self.is_bool(a) && self.is_bool(b) && self.compared(a)?.float {
            let c = self.compared_both(o, a, b, 0)?;
            return self.compare(c, id);
        }
        let (p, q) = self.about_the_same(self.compared(a)?, self.compared(b)?)?;
        let holds = if o == BoolOp::And { p.holds & q.holds } else { p.holds | q.holds };
        self.compare(Compared { holds, sign: p.sign.or(q.sign), ..p }, id)
    }

    /// Whether two conditions about fractions agree, as one.
    fn agree(&mut self, id: Id) -> Option<Id> {
        let c = self.compared(id).filter(|c| c.float)?;
        self.compare(c, id)
    }

    /// The operation that's true for just this.
    fn compare(&mut self, mut c: Compared, id: Id) -> Option<Id> {
        if c.holds == 0 || c.holds == c.any() {
            return Some(self.number(u64::from(c.holds != 0), 1, id));
        }
        if c.float {
            let real = |o, turned, not| Some((OpCode::Float(o), turned, not));
            let one = |holds: u8, not: bool| match holds {
                LESS => real(FloatOp::LessThan, false, not),
                SAME => real(FloatOp::Equal, false, not),
                MORE => real(FloatOp::LessThan, true, not),
                LESS_OR_SAME => real(FloatOp::LessThanOrEqual, false, not),
                MORE_OR_SAME => real(FloatOp::LessThanOrEqual, true, not),
                _ => None,
            };
            let (op, turned, not) = one(c.holds, false).or_else(|| one(ANY_REAL ^ c.holds, true))?;
            let ins = if turned { vec![c.y, c.x] } else { vec![c.x, c.y] };
            if op == OpCode::Float(FloatOp::Equal) && not {
                return Some(self.derived(OpCode::Float(FloatOp::NotEqual), ins, 1, id));
            }
            let r = self.derived(op, ins, 1, id);
            return Some(if not { self.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r });
        }
        if self.constant(c.x).is_some() && self.constant(c.y).is_none() {
            c = c.turned();
        }
        let sign = c.sign.unwrap_or(Signed);
        let (op, not) = match c.holds {
            LESS => (IntOp::LessThan(sign), false),
            SAME => (IntOp::Equal, false),
            MORE => (IntOp::LessThanOrEqual(sign), true),
            LESS_OR_SAME => (IntOp::LessThanOrEqual(sign), false),
            MORE_OR_SAME => (IntOp::LessThan(sign), true),
            _ => (IntOp::NotEqual, false),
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

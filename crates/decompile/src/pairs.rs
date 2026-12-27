//! Numbers of eight bytes kept in two registers of four: the two halves are brought together, so
//! that they're one value with one variable.

use crate::copies::{From, apart};
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode};
use crate::shape::{Gives, Param, Target};
use crate::ssa::{End, Id, Kind, Loc, Node, Ssa};
use std::collections::{HashMap, HashSet};

/// Two halves, the upper first.
type Halves = (Id, Id);

struct Pairs<'a> {
    s: &'a mut Ssa,
    big: bool,
    /// Fractions have their upper half first, whatever the order of bytes.
    upper_first: bool,
    /// Which register each argument's register is followed by, for one of two words.
    next: &'a [(u32, u32, bool)],
    made: HashMap<Halves, Id>,
    zero: Id,
}

/// Bring them together everywhere. `next` pairs up the registers of arguments, and says which are
/// surely one; `upper_first` when a fraction's upper half comes first in them all the same.
pub fn join(s: &mut Ssa, big: bool, upper_first: bool, next: &[(u32, u32, bool)]) {
    let live = s.live();
    let zero = s.number(0, 4, 0);
    let mut p = Pairs { s, big, upper_first, next, made: HashMap::new(), zero };
    for id in (0..live.len()).filter(|k| live[*k]).map(|k| k as Id) {
        let n = p.s.node(id).clone();
        if p.s.resolve(id) == id && n.kind == Kind::Op(OpCode::Piece) && n.size == 8 {
            let pair = (n.ins[0], n.ins[1]);
            if p.can(pair, &mut HashSet::new()).is_some() {
                let whole = p.whole(pair, id);
                p.s.moved[id as usize] = whole;
            }
        }
    }
    p.compared(&live);
    p.lower_shifted(&live);
    p.stores();
    if p.s.step == 1 {
        p.passed();
    }
    p.ends();
    if p.s.step > 1 {
        // What's known of a place once shows it everywhere.
        p.stores();
    }
    p.s.settle();
}

/// The second register of a call's result, where only the ways that meet later take it, holds what the callee left in it:
/// nothing the source has.
pub fn left_over(s: &mut Ssa) {
    let live = s.live();
    let second = Kind::Gave(Loc::Reg(s.regs.edx));
    let mut found: HashSet<Id> = (0..live.len() as Id).filter(|k| live[*k as usize] && s.resolve(*k) == *k && s.node(*k).kind == second).collect();
    for n in s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.kind != Kind::Phi).map(|(_, n)| n) {
        n.ins.iter().for_each(|i| {
            found.remove(&s.resolve(*i));
        });
    }
    for b in &s.blocks {
        match b.end {
            End::Return { eax, edx, st0 } => [eax, edx, st0].iter().for_each(|i| {
                found.remove(&s.resolve(*i));
            }),
            End::If { cond: v, .. } | End::Switch { value: v, .. } => {
                found.remove(&s.resolve(v));
            }
            _ => {}
        }
    }
    for id in found {
        s.nodes[id as usize].kind = Kind::Undef;
        s.nodes[id as usize].ins.clear();
    }
}

/// Whether two words can be the halves of one number, the upper first.
pub fn fit(s: &mut Ssa, hi: Id, lo: Id) -> bool {
    let zero = s.number(0, 4, lo);
    Pairs { s, big: false, upper_first: false, next: &[], made: HashMap::new(), zero }.can((hi, lo), &mut HashSet::new()).is_some()
}

/// The one value of eight bytes that two are the halves of, the upper first, where they can be.
pub fn one(s: &mut Ssa, hi: Id, lo: Id) -> Option<Id> {
    let zero = s.number(0, 4, lo);
    let mut p = Pairs { s, big: false, upper_first: false, next: &[], made: HashMap::new(), zero };
    p.can((hi, lo), &mut HashSet::new())?;
    Some(p.whole((hi, lo), lo))
}

/// Whether a value is worked on, or was worked out, as a fraction.
pub fn is_fraction(s: &Ssa, id: Id) -> bool {
    let made = |k: &Kind| {
        *k == Kind::Math(crate::bits::FROM_UNSIGNED)
            || matches!(k, Kind::Op(OpCode::Float(o)) if !matches!(o, FloatOp::Truncate | FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::IsNaN))
    };
    let looks = |k: &Kind| {
        matches!(k, Kind::Math(crate::bits::TO_UNSIGNED | crate::bits::UNORDERED)) || matches!(k, Kind::Op(OpCode::Float(o)) if *o != FloatOp::IntToFloat)
    };
    let (mut todo, mut seen) = (vec![s.resolve(id)], HashSet::new());
    while let Some(v) = todo.pop() {
        if !seen.insert(v) || seen.len() > 32 {
            continue;
        }
        let n = s.node(v);
        let gave = matches!(&n.kind, Kind::Gave(_) if matches!(&s.node(n.ins[0]).kind, Kind::Call(c) if matches!(c.proto.gives, Gives::Real(_))));
        if made(&n.kind) || gave {
            return true;
        }
        if n.kind == Kind::Phi {
            todo.extend(n.ins.iter().map(|i| s.resolve(*i)));
        }
        let uses = |(k, u): (usize, &crate::ssa::Node)| s.moved[k] == k as Id && u.ins.iter().any(|i| s.resolve(*i) == v);
        for (k, u) in s.nodes.iter().enumerate().filter(|x| uses(*x)) {
            if looks(&u.kind) {
                return true;
            }
            if u.kind == Kind::Phi {
                todo.push(k as Id);
            }
        }
    }
    false
}

impl Pairs<'_> {
    /// How far apart in memory two halves are: the stack has more room ([`Ssa::step`]).
    fn gap(&self, from: From) -> i64 {
        if self.s.step > 1 && from != From::Stack { 2 } else { 4 }
    }

    fn op(&self, id: Id) -> Option<(OpCode, Vec<Id>)> {
        let n = self.s.node(id);
        if let Kind::Op(o) = n.kind { Some((o, n.ins.iter().map(|i| self.s.resolve(*i)).collect())) } else { None }
    }

    /// The operation two halves are the result of, when it's done to each half by itself or with a
    /// carry from the lower one, and the halves that go into it.
    fn split(&self, (hi, lo): Halves) -> Option<(OpCode, Halves, Halves)> {
        let (h, l) = (self.op(hi)?, self.op(lo)?);
        if let Some(x) = self.negated(&h, &l) {
            return Some((OpCode::Int(IntOp::Negate), x, x));
        }
        let int = |o: &OpCode| if let OpCode::Int(i) = o { Some(*i) } else { None };
        let (oh, ol) = (int(&h.0)?, int(&l.0)?);
        // Bits set in one half alone.
        if self.s.step > 1 {
            let sets = |o: IntOp| matches!(o, IntOp::Bitwise(BoolOp::Or | BoolOp::Xor));
            if sets(oh) && self.s.constant(h.1[1]).is_some() && !sets(ol) {
                return Some((h.0, (h.1[0], lo), (h.1[1], self.zero)));
            }
            if sets(ol) && self.s.constant(l.1[1]).is_some() && !sets(oh) {
                return Some((l.0, (hi, l.1[0]), (self.zero, l.1[1])));
            }
        }
        if let (IntOp::Bitwise(a), IntOp::Bitwise(b)) = (oh, ol) {
            return (a == b && a != BoolOp::Negate).then(|| (l.0, (h.1[0], l.1[0]), (h.1[1], l.1[1])));
        }
        if oh != ol || !matches!(ol, IntOp::Add | IntOp::Subtract) {
            return None;
        }
        // A number in an instruction is there each time it's looked at.
        let same = |a: &[Id], b: &[Id]| {
            a.len() == b.len()
                && a.iter().zip(b).all(|(x, y)| x == y || self.s.step > 1 && self.s.constant(*x).is_some() && self.s.constant(*x) == self.s.constant(*y))
        };
        // The carry is a comparison of the lower halves, widened.
        let carry = |id: Id| -> bool {
            let less = match self.op(id) {
                Some((OpCode::Int(IntOp::Extension(_)), i)) => i[0],
                _ => id,
            };
            if let (IntOp::Add, Some((OpCode::Int(IntOp::Carry(IntSign::Unsigned)), i))) = (ol, self.op(less)) {
                return same(&i, &l.1);
            }
            let Some((OpCode::Int(IntOp::LessThan(IntSign::Unsigned)), i)) = self.op(less) else { return false };
            if ol == IntOp::Add { i[0] == lo && l.1.contains(&i[1]) } else { same(&i, &l.1) }
        };
        let within = |rest: Id| self.op(rest).filter(|r| r.0 == h.0).map(|r| r.1);
        let (x, y) = (h.1[0], h.1[1]);
        // With nothing but the carry for the upper half, there's a zero.
        let alone = |x: Id| (self.s.step > 1).then(|| vec![x, self.zero]);
        let upper = if carry(y) {
            within(x).or_else(|| alone(x))
        } else if ol == IntOp::Add && carry(x) {
            within(y).or_else(|| alone(y))
        } else if ol == IntOp::Add {
            // `a + (b + carry)`
            [(x, y), (y, x)].into_iter().find_map(|(a, r)| {
                let i = within(r)?;
                if carry(i[1]) {
                    Some(vec![a, i[0]])
                } else if carry(i[0]) {
                    Some(vec![a, i[1]])
                } else {
                    None
                }
            })
        } else {
            None
        }?;
        // Either may come first in each half of a sum.
        let kin = |h: Id, l: Id| self.of_one(h, l);
        let across = ol == IntOp::Add && !kin(upper[0], l.1[0]) && !kin(upper[1], l.1[1]) && (kin(upper[0], l.1[1]) || kin(upper[1], l.1[0]));
        let (first, second) = if across { (upper[1], upper[0]) } else { (upper[0], upper[1]) };
        Some((l.0, (first, l.1[0]), (second, l.1[1])))
    }

    /// The halves and the distance that half of a shifted number was made of: what's left of its own half,
    /// and what came over from the other.
    fn crossed(&self, id: Id, right: bool) -> Option<(Halves, u64)> {
        let (OpCode::Int(IntOp::Bitwise(BoolOp::Or)), i) = self.op(id)? else { return None };
        let one = |id: Id| {
            let (o, i) = self.op(id)?;
            Some((o, i[0], self.s.constant(*i.get(1)?)?))
        };
        let (x, y) = (one(i[0])?, one(i[1])?);
        let shift = |k| OpCode::Int(k);
        let (down, up) = if x.0 == shift(IntOp::ShiftLeft) { (y, x) } else { (x, y) };
        let fits = down.0 == shift(IntOp::ShiftRight(IntSign::Unsigned)) && up.0 == shift(IntOp::ShiftLeft) && down.2 + up.2 == 32 && down.2 != 0 && up.2 != 0;
        // The upper half goes up, the lower one down.
        fits.then_some(((up.1, down.1), if right { down.2 } else { up.2 }))
    }

    /// The shift two halves are the result of, what was shifted, and how far.
    fn shifted(&self, (hi, lo): Halves) -> Option<(IntOp, Halves, u64)> {
        let by = |id: Id| self.op(id).and_then(|(o, i)| Some((o, i[0], self.s.constant(*i.get(1)?)?)));
        if let Some((x, n)) = self.crossed(lo, true) {
            // A sign stays what it is however far it's shifted.
            if hi == x.0 && self.signs(x.0, x.1) {
                return Some((IntOp::ShiftRight(IntSign::Signed), x, n));
            }
            let (OpCode::Int(o @ IntOp::ShiftRight(_)), h, m) = by(hi)? else { return None };
            return (h == x.0 && m == n).then_some((o, x, n));
        }
        let (x, n) = self.crossed(hi, false)?;
        let (OpCode::Int(o @ IntOp::ShiftLeft), l, m) = by(lo)? else { return None };
        (l == x.1 && m == n).then_some((o, x, n))
    }

    /// Whether two words plainly are halves of one number: shifted alike, one the other's sign, or read together.
    fn of_one(&self, hi: Id, lo: Id) -> bool {
        let loads = self.s.node(hi).kind == Kind::Load && self.s.node(lo).kind == Kind::Load;
        self.shifted((hi, lo)).is_some() || self.signs(hi, lo) || loads && self.beside((hi, lo)) || self.upper(hi).is_some_and(|w| self.lower(w, lo, 0))
    }

    /// `subs lo; sbcs hi` and a look at the sign and the overflow: one number is less than another.
    fn compared(&mut self, live: &[bool]) {
        for id in (0..live.len()).filter(|k| live[*k]).map(|k| k as Id) {
            if self.s.resolve(id) != id {
                continue;
            }
            let Some((less, x, y)) = self.less(id) else { continue };
            if self.can(x, &mut HashSet::new()).is_none() || self.can(y, &mut HashSet::new()).is_none() {
                continue;
            }
            let (a, b) = (self.whole(x, id), self.whole(y, id));
            let new = self.s.derived(OpCode::Int(IntOp::LessThan(IntSign::Signed)), vec![a, b], 1, id);
            self.lower_of_made(id);
            let new = if less { new } else { self.s.derived(OpCode::Bool(BoolOp::Negate), vec![new], 1, id) };
            self.s.moved[id as usize] = new;
        }
    }

    /// Lower halves used by themselves too are parts of the numbers they were found to belong to.
    fn lower_of_made(&mut self, like: Id) {
        let own = |p: &Self, (hi, lo): Halves| !p.signs(hi, lo) && (p.shifted((hi, lo)).is_some() || p.split((hi, lo)).is_some());
        let mut found: Vec<(Halves, Id)> = self.made.iter().map(|(p, w)| (*p, *w)).filter(|(p, _)| own(self, *p)).collect();
        found.sort_unstable();
        for ((_, lo), whole) in found {
            if self.s.resolve(lo) == lo {
                let low = self.s.piece_of(whole, 0, 4, like);
                self.s.moved[lo as usize] = low;
            }
        }
    }

    /// The halves of what such a condition compares, and whether it's that the first is less.
    fn less(&self, id: Id) -> Option<(bool, Halves, Halves)> {
        let differ = |id: Id| match self.op(id)? {
            (OpCode::Int(IntOp::NotEqual) | OpCode::Bool(BoolOp::Xor), i) => Some((true, i)),
            (OpCode::Int(IntOp::Equal), i) => Some((false, i)),
            _ => None,
        };
        let borrow = |id: Id| self.op(id).filter(|o| o.0 == OpCode::Int(IntOp::Borrow)).map(|o| (o.1[0], o.1[1]));
        let (less, i) = differ(id)?;
        let either = |i: &[Id]| [(i[0], i[1]), (i[1], i[0])];
        either(&i).into_iter().find_map(|(sign, over)| {
            let (of, s) = self.op(sign)?;
            let (true, o) = differ(over)? else { return None };
            if of != OpCode::Int(IntOp::LessThan(IntSign::Signed)) || o.len() != 2 || self.s.constant(s[1]) != Some(0) {
                return None;
            }
            either(&o).into_iter().find_map(|(first, then)| {
                let ((h, k), (rest, carry)) = (borrow(first)?, borrow(then)?);
                let less_by = self.op(rest).filter(|r| r.0 == OpCode::Int(IntOp::Subtract) && r.1[..] == [h, k]);
                let bare = if let Some((OpCode::Int(IntOp::Extension(_)), i)) = self.op(carry) { i[0] } else { carry };
                let (OpCode::Int(IntOp::LessThan(IntSign::Unsigned)), low) = self.op(bare)? else { return None };
                less_by.map(|_| (less, (h, low[0]), (k, low[1])))
            })
        })
    }

    /// The lower half of a number that was shifted, where nothing uses the upper one.
    fn lower_shifted(&mut self, live: &[bool]) {
        // The last first: what it was made of is put together along with it.
        for id in (0..live.len()).rev().filter(|k| live[*k]).map(|k| k as Id) {
            if self.s.resolve(id) != id || self.s.node(id).size != 4 || self.made.keys().any(|p| p.1 == id && !self.signs(p.0, p.1)) {
                continue;
            }
            let Some((x, n)) = self.crossed(id, true) else { continue };
            if self.can(x, &mut HashSet::new()) != Some(true) {
                continue;
            }
            // The upper one may still be there to say whether there was a sign. What's shifted out on the way is
            // looked at without one either way.
            let bare =
                |k: &Node, s| k.kind == Kind::Op(OpCode::Int(IntOp::ShiftRight(s))) && self.s.resolve(k.ins[0]) == x.0 && self.s.constant(k.ins[1]) == Some(n);
            let any = |s| self.s.nodes.iter().any(|k| bare(k, s));
            let sign = if any(IntSign::Unsigned) && !any(IntSign::Signed) { IntSign::Unsigned } else { IntSign::Signed };
            let whole = self.whole(x, id);
            let far = self.s.number(n, 4, id);
            let new = self.s.derived(OpCode::Int(IntOp::ShiftRight(sign)), vec![whole, far], 8, id);
            let low = self.s.piece_of(new, 0, 4, id);
            self.s.moved[id as usize] = low;
        }
    }

    /// The halves that `neg hi; neg lo; sbb hi, 0` makes one number of.
    fn negated(&self, h: &(OpCode, Vec<Id>), l: &(OpCode, Vec<Id>)) -> Option<Halves> {
        let of = |x: &(OpCode, Vec<Id>)| (x.0 == OpCode::Int(IntOp::Negate)).then(|| x.1[0]);
        let low = of(l)?;
        // Or `neg lo; adc hi, 0; neg hi`.
        let (high, carry) = match of(h) {
            Some(x) => self.op(x).filter(|x| x.0 == OpCode::Int(IntOp::Add)).map(|x| (x.1[0], x.1[1]))?,
            None => (of(&self.op(h.1[0])?).filter(|_| h.0 == OpCode::Int(IntOp::Subtract))?, *h.1.get(1)?),
        };
        let less = self.op(carry).filter(|x| matches!(x.0, OpCode::Int(IntOp::Extension(_))))?.1[0];
        let (o, i) = self.op(less)?;
        (o == OpCode::Int(IntOp::NotEqual) && i[0] == low && self.s.constant(i[1]) == Some(0)).then_some((high, low))
    }

    /// Whether the upper half comes first, by where each is; `None` when they don't lie as one
    /// number does.
    fn first(&self, upper: i64, lower: i64, step: i64) -> Option<bool> {
        let first = upper + step == lower;
        (first && (self.big || self.upper_first) || !self.big && lower + step == upper).then_some(first)
    }

    /// The same for the registers of arguments, or of a result.
    fn first_register(&self, upper: u32, lower: u32) -> Option<(bool, bool)> {
        let found = |a: u32, b: u32| self.next.iter().find(|n| (n.0, n.1) == (a, b)).map(|n| n.2);
        let upward = found(upper, lower).filter(|_| self.big || self.upper_first).map(|s| (true, s));
        upward.or_else(|| found(lower, upper).filter(|_| !self.big).map(|s| (false, s)))
    }

    fn upper_is_first(&self, h: &Node, l: &Node) -> bool {
        let found = match (&h.kind, &l.kind) {
            (Kind::Load, Kind::Load) => self.first(apart(self.s, h.ins[0]).1, apart(self.s, l.ins[0]).1, 4),
            (Kind::Entry(Loc::Reg(a)), Kind::Entry(Loc::Reg(b))) => self.first_register(*a, *b).map(|f| f.0),
            (Kind::Entry(Loc::Slot(a)), Kind::Entry(Loc::Slot(b))) => self.first(i64::from(*a), i64::from(*b), 4),
            (Kind::Gave(a), _) => Some(*a == Loc::Reg(self.s.regs.eax)),
            _ => None,
        };
        found.unwrap_or(self.big)
    }

    fn beside(&self, (hi, lo): Halves) -> bool {
        let (h, l) = (self.s.node(hi), self.s.node(lo));
        if h.block != l.block {
            return false;
        }
        let ((a, j), (b, k)) = (apart(self.s, h.ins[0]), apart(self.s, l.ins[0]));
        let (from, to) = (h.at.min(l.at), h.at.max(l.at));
        // The lower half may be put back before the upper is looked at.
        let back = |e: &Id| self.s.step > 1 && self.s.node(*e).kind == Kind::Store && apart(self.s, self.s.node(*e).ins[0]) == (a, j.min(k));
        let quiet = |e: &Id| matches!(self.s.node(*e).kind, Kind::Load) || !(from..=to).contains(&self.s.node(*e).at) || back(e);
        a == b && self.first(j, k, self.gap(a)).is_some() && self.s.blocks[h.block as usize].effects.iter().all(quiet)
    }

    /// Whether two halves can be one value, and whether something shows that they are.
    fn can(&self, (hi, lo): Halves, seen: &mut HashSet<Halves>) -> Option<bool> {
        let pair = (self.s.resolve(hi), self.s.resolve(lo));
        let (hi, lo) = pair;
        if self.made.contains_key(&pair) {
            return Some(true);
        }
        if !seen.insert(pair) {
            return Some(false);
        }
        if seen.len() > 200 {
            return None;
        }
        let (h, l) = (self.s.node(hi), self.s.node(lo));
        if h.size != 4 || l.size != 4 {
            return None;
        }
        match (&h.kind, &l.kind) {
            (Kind::Const(_), Kind::Const(_)) | (Kind::Undef, Kind::Undef) => Some(false),
            (Kind::Op(OpCode::Subpiece), Kind::Op(OpCode::Subpiece)) => {
                let same = self.s.resolve(h.ins[0]) == self.s.resolve(l.ins[0]) && self.s.node(h.ins[0]).size == 8;
                (same && self.s.constant(h.ins[1]) == Some(4) && self.s.constant(l.ins[1]) == Some(0)).then_some(true)
            }
            (Kind::Phi, Kind::Phi) if h.block == l.block && h.ins.len() == l.ins.len() => {
                let each: Vec<Halves> = h.ins.iter().copied().zip(l.ins.iter().copied()).collect();
                let mut strong = false;
                for p in each {
                    strong |= self.can(p, seen)?;
                }
                Some(strong)
            }
            (Kind::Load, Kind::Load) => self.beside(pair).then_some(false),
            (Kind::Entry(Loc::Reg(a)), Kind::Entry(Loc::Reg(b))) => self.first_register(*a, *b).map(|f| f.1),
            (Kind::Entry(Loc::Slot(a)), Kind::Entry(Loc::Slot(b))) => {
                let first = *a.min(b);
                self.first(i64::from(*a), i64::from(*b), 4).filter(|_| !self.s.apart || first % 8 == 4).map(|_| false)
            }
            (Kind::Gave(a), Kind::Gave(b)) => {
                let (one, two) = (Loc::Reg(self.s.regs.eax), Loc::Reg(self.s.regs.edx));
                let upper = (*a, *b) == (one, two) && (self.big || self.upper_first);
                (h.ins == l.ins && (upper || (*a, *b) == (two, one) && !self.big)).then_some(false)
            }
            _ if self.signs(hi, lo) => Some(false),
            _ if self.upper(hi).is_some_and(|w| self.lower(w, lo, 0)) => Some(true),
            _ if let Some((_, x, _)) = self.shifted(pair) => self.can(x, seen).map(|_| true),
            _ => {
                let (_, x, y) = self.split(pair)?;
                let simple = matches!(self.op(lo), Some((OpCode::Int(IntOp::Bitwise(_)), _)));
                let (a, b) = (self.can(x, seen)?, self.can(y, seen)?);
                Some(!simple || a || b)
            }
        }
    }

    /// The number of eight bytes this is the upper half of.
    fn upper(&self, hi: Id) -> Option<Id> {
        let (o, i) = self.op(hi)?;
        (o == OpCode::Subpiece && self.s.constant(i[1]) == Some(4) && self.s.node(i[0]).size == 8).then(|| i[0])
    }

    /// Whether `lo` is what's in the lower half of `whole`, worked out on lower halves alone.
    fn lower(&self, whole: Id, lo: Id, depth: u32) -> bool {
        let lo = self.s.resolve(lo);
        if let (Some(a), Some(b)) = (self.s.constant(whole), self.s.constant(lo)) {
            return a & 0xffff_ffff == b & 0xffff_ffff;
        }
        if matches!(self.op(lo), Some((OpCode::Subpiece, i)) if i[0] == whole && self.s.constant(i[1]) == Some(0)) {
            return true;
        }
        if self.made.iter().any(|(p, w)| p.1 == lo && self.s.resolve(*w) == whole) {
            return true;
        }
        match (self.op(whole), self.op(lo)) {
            (Some((OpCode::Int(IntOp::Extension(k)), i)), low) => {
                i[0] == lo || matches!(low, Some((OpCode::Int(IntOp::Extension(j)), x)) if (j == k || j == IntSign::Unsigned) && x[0] == i[0])
            }
            (Some((OpCode::Piece, i)), _) => i[1] == lo,
            (Some((OpCode::Int(a), i)), Some((OpCode::Int(b), j))) => {
                let simple = matches!(a, IntOp::Add | IntOp::Subtract | IntOp::Multiply | IntOp::Negate | IntOp::Bitwise(_));
                simple && a == b && depth < 6 && i.len() == j.len() && i.iter().zip(&j).all(|(x, y)| self.lower(*x, *y, depth + 1))
            }
            _ => false,
        }
    }

    /// Whether the upper half is only the lower one's sign.
    fn signs(&self, hi: Id, lo: Id) -> bool {
        matches!(self.op(hi), Some((OpCode::Int(IntOp::ShiftRight(IntSign::Signed)), i)) if i[0] == lo && self.s.constant(i[1]) == Some(31))
    }

    /// One value for two halves that [`Self::can`] be one.
    fn whole(&mut self, (hi, lo): Halves, like: Id) -> Id {
        let pair = (self.s.resolve(hi), self.s.resolve(lo));
        let (hi, lo) = pair;
        if let Some(w) = self.made.get(&pair) {
            return self.s.resolve(*w);
        }
        let (h, l) = (self.s.node(hi).clone(), self.s.node(lo).clone());
        let first = if self.upper_is_first(&h, &l) { &h } else { &l };
        let new = match (&h.kind, &l.kind) {
            (Kind::Const(a), Kind::Const(b)) => self.s.number(a << 32 | b & 0xffff_ffff, 8, lo),
            (Kind::Op(OpCode::Subpiece), Kind::Op(OpCode::Subpiece)) => self.s.resolve(h.ins[0]),
            (Kind::Phi, Kind::Phi) => {
                let new = self.s.raw(Kind::Phi, Vec::new(), 8, l.addr, l.block);
                self.s.nodes[new as usize].at = l.at;
                self.made.insert(pair, new);
                let ins = h.ins.iter().zip(&l.ins).map(|(a, b)| self.whole((*a, *b), new)).collect();
                self.s.nodes[new as usize].ins = ins;
                self.s.blocks[l.block as usize].phis.push(new);
                new
            }
            (Kind::Load, Kind::Load) => {
                let new = self.s.raw(Kind::Load, first.ins.clone(), 8, h.addr.min(l.addr), l.block);
                self.s.nodes[new as usize].at = h.at.min(l.at);
                let early = if h.at < l.at { hi } else { lo };
                let effects = &mut self.s.blocks[l.block as usize].effects;
                if let Some(k) = effects.iter().position(|e| *e == early) {
                    effects.insert(k, new);
                }
                new
            }
            (Kind::Entry(_), Kind::Entry(_)) | (Kind::Undef, Kind::Undef) | (Kind::Gave(_), Kind::Gave(_)) => {
                let (kind, ins) = match first.kind {
                    Kind::Gave(_) => (Kind::Gave(Loc::Reg(self.s.regs.eax)), first.ins.clone()),
                    ref k => (k.clone(), Vec::new()),
                };
                if let Some(c) = ins.first()
                    && let Kind::Call(c) = &mut self.s.nodes[*c as usize].kind
                {
                    c.proto.gives = if matches!(c.proto.gives, Gives::Real(_)) { c.proto.gives } else { Gives::Long };
                }
                let new = self.s.raw(kind, ins, 8, first.addr, first.block);
                self.s.nodes[new as usize].at = h.at.max(l.at);
                new
            }
            _ if !self.signs(hi, lo) && self.upper(hi).is_some_and(|w| self.lower(w, lo, 0)) => self.upper(hi).unwrap_or(like),
            _ if self.signs(hi, lo) => self.s.derived(OpCode::Int(IntOp::Extension(IntSign::Signed)), vec![lo], 8, hi),
            _ if let Some((op, x, n)) = self.shifted(pair) => {
                let (a, far) = (self.whole(x, like), self.s.number(n, 4, lo));
                self.s.derived(OpCode::Int(op), vec![a, far], 8, if h.at > l.at { hi } else { lo })
            }
            _ => {
                let Some((op, x, y)) = self.split(pair) else { return like };
                if op == OpCode::Int(IntOp::Negate) {
                    let a = self.whole(x, like);
                    let new = self.s.derived(op, vec![a], 8, if h.at > l.at { hi } else { lo });
                    self.made.insert(pair, new);
                    return new;
                }
                let (a, b) = (self.whole(x, like), self.whole(y, like));
                self.s.derived(op, vec![a, b], 8, if h.at > l.at { hi } else { lo })
            }
        };
        self.made.insert(pair, new);
        // What an argument's halves are used for alone is a part of it.
        if matches!(h.kind, Kind::Entry(_)) {
            let (low, high) = (self.s.piece_of(new, 0, 4, new), self.s.piece_of(new, 4, 4, new));
            (self.s.moved[lo as usize], self.s.moved[hi as usize]) = (low, high);
        }
        new
    }

    /// Two halves stored next to each other are one value stored.
    fn stores(&mut self) {
        let mut known: HashSet<(From, i64)> = HashSet::new();
        for n in self.s.nodes.iter().filter(|n| self.s.step > 1 && n.size == 8 && matches!(n.kind, Kind::Load | Kind::Store)) {
            known.insert(apart(self.s, n.ins[0]));
        }
        for b in 0..self.s.blocks.len() {
            let mut k = 0;
            while k + 1 < self.s.blocks[b].effects.len() {
                // What's loaded between them is the upper half's own.
                let loads = |j: &usize| self.s.step > 1 && self.s.node(self.s.blocks[b].effects[*j]).kind == Kind::Load;
                let next = (k + 1..self.s.blocks[b].effects.len()).find(|j| !loads(j)).unwrap_or(k + 1);
                if next >= self.s.blocks[b].effects.len() {
                    break;
                }
                let (x, y) = (self.s.blocks[b].effects[k], self.s.blocks[b].effects[next]);
                k += 1;
                let (m, n) = (self.s.node(x).clone(), self.s.node(y).clone());
                if m.kind != Kind::Store || n.kind != Kind::Store || self.s.node(m.ins[1]).size != 4 || self.s.node(n.ins[1]).size != 4 {
                    continue;
                }
                let ((p, i), (q, j)) = (apart(self.s, m.ins[0]), apart(self.s, n.ins[0]));
                if p != q || (i - j).abs() != self.gap(p) {
                    continue;
                }
                let (first, second) = if i < j { (&m, &n) } else { (&n, &m) };
                let pair = self.sure(first.ins[1], second.ins[1]).or_else(|| {
                    let pair = (second.ins[1], first.ins[1]);
                    let split = matches!(self.s.node(pair.0).kind, Kind::Const(_)) && self.s.put_from.contains(&self.s.node(y).addr);
                    let shown = self.s.step > 1 && !split && (known.contains(&(p, i.min(j))) || self.at_once((x, y), pair, i > j));
                    (shown && self.can(pair, &mut HashSet::new()).is_some()).then_some(pair)
                });
                let Some(pair) = pair else { continue };
                let v = self.whole(pair, y);
                let to = first.ins[0];
                self.s.nodes[y as usize].ins = vec![to, v];
                self.s.nodes[y as usize].size = 8;
                // Loads made whole may have moved it.
                self.s.blocks[b].effects.retain(|e| *e != x);
            }
        }
    }

    /// Whether two words stored one after the other were one number to 16-bit code: both loaded
    /// first, or a number written upper half first.
    fn at_once(&self, (x, y): (Id, Id), (hi, lo): Halves, down: bool) -> bool {
        let (h, l) = (self.s.node(hi), self.s.node(lo));
        let first = self.s.node(x).at;
        self.s.step > 1
            && match (&h.kind, &l.kind) {
                (Kind::Load, Kind::Load) => h.at < first && l.at < first,
                // Two variables beside each other are cleared the same way.
                (Kind::Const(_), Kind::Const(_)) if [x, y].iter().any(|i| self.s.put_from.contains(&self.s.node(*i).addr)) => {
                    // One number put in two places from a register: a long one is put there straight.
                    false
                }
                (Kind::Const(_), Kind::Const(_)) => down && self.s.node(y).at > first && apart(self.s, self.s.node(x).ins[0]).0 != From::Stack,
                (Kind::Gave(_), Kind::Gave(_)) => true,
                _ => false,
            }
    }

    /// The halves of the one number that two values next to each other surely are.
    fn sure(&self, first: Id, second: Id) -> Option<Halves> {
        let ways = [((first, second), self.big), ((second, first), !self.big), ((first, second), self.upper_first)];
        ways.into_iter().filter(|w| w.1).map(|w| w.0).find(|p| self.can(*p, &mut HashSet::new()) == Some(true))
    }

    /// What's passed in two registers to a function nobody said anything about.
    fn passed(&mut self) {
        for id in 0..self.s.nodes.len() {
            let Kind::Call(c) = &self.s.nodes[id].kind else { continue };
            if !c.proto.open && c.target != Target::Pointer || c.proto.name.is_some() {
                continue;
            }
            let (mut c, mut ins) = (c.clone(), self.s.nodes[id].ins.clone());
            let mut k = 0;
            while k + 1 < c.proto.params.len() && k + 2 < ins.len() {
                let (x, y) = (ins[k + 1], ins[k + 2]);
                let call = |i: Id| if let Kind::Gave(_) = self.s.node(i).kind { Some(self.s.node(i).ins[0]) } else { None };
                let gave = call(x).is_some() && call(x) == call(y);
                let pair = self.sure(x, y).or_else(|| gave.then_some(if self.big { (x, y) } else { (y, x) }));
                if let Some(pair) = pair.filter(|p| self.can(*p, &mut HashSet::new()).is_some()) {
                    ins[k + 1] = self.whole(pair, y);
                    ins.remove(k + 2);
                    c.proto.params[k] = Param { size: 8, ..c.proto.params[k] };
                    c.proto.params.remove(k + 1);
                }
                k += 1;
            }
            if ins.len() < self.s.nodes[id].ins.len() {
                self.s.nodes[id].ins = ins;
                self.s.nodes[id].kind = Kind::Call(c);
            }
        }
    }

    /// The same for what's given back.
    fn ends(&mut self) {
        let ends: Vec<(usize, Id, Id)> =
            self.s.blocks.iter().enumerate().filter_map(|(k, b)| if let End::Return { eax, edx, .. } = b.end { Some((k, eax, edx)) } else { None }).collect();
        for (upper, may) in [(self.big, true), (true, self.upper_first && !self.big)] {
            let halves = |(k, x, y): &(usize, Id, Id)| (*k, if upper { (*x, *y) } else { (*y, *x) });
            let each: Vec<Option<bool>> = ends.iter().map(|e| self.can(halves(e).1, &mut HashSet::new())).collect();
            if !may || each.contains(&None) || !each.contains(&Some(true)) {
                continue;
            }
            for (k, pair) in ends.iter().map(halves) {
                let whole = self.whole(pair, pair.1);
                let (low, high) = (self.s.piece_of(whole, 0, 4, whole), self.s.piece_of(whole, 4, 4, whole));
                if let End::Return { eax, edx, .. } = &mut self.s.blocks[k].end {
                    (*eax, *edx) = if upper { (high, low) } else { (low, high) };
                }
            }
            return;
        }
    }
}

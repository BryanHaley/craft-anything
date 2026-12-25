//! Numbers of eight bytes kept in two registers of four: the halves are loaded, stored, passed and
//! given back each on its own, and the source has one number.

use crate::copies::apart;
use crate::pcode::{FloatOp, OpCode};
use crate::shape::{Param, Target};
use crate::ssa::{End, Id, Kind, Loc, Ssa};
use std::collections::{BTreeMap, HashMap};

/// How two halves lie next to each other.
#[derive(Debug, Clone, Copy)]
pub struct Halves {
    /// The upper one is first, as the bytes of every number are.
    pub big: bool,
    /// The upper one of a fraction is first, whatever the order of bytes.
    pub upper_first: bool,
    /// How far apart the places of two registers' arguments are, and where those places start.
    pub step: i32,
    pub registers: i32,
}

type Known = HashMap<(Id, Id), Option<Id>>;

struct Join<'a> {
    s: &'a mut Ssa,
    h: Halves,
    /// Each load's place among its block's effects.
    place: HashMap<Id, usize>,
}

impl Join<'_> {
    fn half(&self, x: Id) -> Option<(Id, u64)> {
        let n = self.s.node(x);
        let whole = (n.kind == Kind::Op(OpCode::Subpiece) && n.size == 4).then(|| self.s.resolve(n.ins[0]))?;
        (self.s.node(whole).size == 8).then_some((whole, self.s.constant(n.ins[1])?))
    }

    /// Whether the upper half goes first, if these two places are next to each other at all.
    fn next(&self, hi: i64, lo: i64, step: i64) -> Option<bool> {
        let upper = hi.wrapping_add(step) == lo;
        (upper && (self.h.big || self.h.upper_first) || !self.h.big && lo.wrapping_add(step) == hi).then_some(upper)
    }

    /// The loads of two halves, one after the other with nothing between that could change them.
    fn loads(&self, hi: Id, lo: Id) -> Option<Id> {
        let (a, b) = (self.s.node(hi), self.s.node(lo));
        let ((f, j), (g, k)) = (apart(self.s, a.ins[0]), apart(self.s, b.ins[0]));
        let upper = self.next(j, k, 4).filter(|_| f == g)?;
        let (x, y) = (*self.place.get(&hi)?, *self.place.get(&lo)?);
        let between = &self.s.blocks[a.block as usize].effects[x.min(y)..x.max(y)];
        (a.block == b.block && between.iter().all(|e| self.s.node(*e).kind == Kind::Load)).then_some(if upper { hi } else { lo })
    }

    /// Whether two halves are one number, going through what joins where ways meet.
    fn can(&self, hi: Id, lo: Id, seen: &mut BTreeMap<(Id, Id), bool>) -> bool {
        let (hi, lo) = (self.s.resolve(hi), self.s.resolve(lo));
        if let Some(k) = seen.get(&(hi, lo)) {
            return *k;
        }
        let (a, b) = (self.s.node(hi), self.s.node(lo));
        if a.size != 4 || b.size != 4 {
            return false;
        }
        if let (Some((x, 4)), Some((y, 0))) = (self.half(hi), self.half(lo)) {
            return x == y;
        }
        match (&a.kind, &b.kind) {
            (Kind::Const(_), Kind::Const(_)) => true,
            (Kind::Load, Kind::Load) => self.loads(hi, lo).is_some(),
            (Kind::Entry(Loc::Slot(j)), Kind::Entry(Loc::Slot(k))) => {
                let step = if *j.min(k) >= self.h.registers { self.h.step } else { 4 };
                self.next(i64::from(*j), i64::from(*k), i64::from(step)).is_some()
            }
            (Kind::Gave(x), Kind::Gave(y)) => {
                let first = Loc::Reg(self.s.regs.eax);
                a.ins == b.ins && x != y && (*y == first && !self.h.big || *x == first && (self.h.big || self.h.upper_first))
            }
            (Kind::Phi, Kind::Phi) => {
                seen.insert((hi, lo), true);
                let all = a.block == b.block && a.ins.len() == b.ins.len() && a.ins.iter().zip(&b.ins).all(|(x, y)| self.can(*x, *y, seen));
                seen.insert((hi, lo), all);
                all
            }
            _ => false,
        }
    }

    /// The one number.
    fn join(&mut self, hi: Id, lo: Id, known: &mut Known) -> Option<Id> {
        let (hi, lo) = (self.s.resolve(hi), self.s.resolve(lo));
        if let Some(k) = known.get(&(hi, lo)) {
            return *k;
        }
        if let (Some((x, 4)), Some((y, 0))) = (self.half(hi), self.half(lo)) {
            return (x == y).then_some(x);
        }
        let (a, b) = (self.s.node(hi).clone(), self.s.node(lo).clone());
        let new = match (&a.kind, &b.kind) {
            (Kind::Const(x), Kind::Const(y)) => self.s.number(x << 32 | y & 0xffff_ffff, 8, lo),
            (Kind::Load, Kind::Load) => {
                let first = self.loads(hi, lo)?;
                let n = self.s.node(first).clone();
                let id = self.s.raw(Kind::Load, n.ins, 8, n.addr, n.block);
                let at = self.place[&hi].min(self.place[&lo]);
                let block = a.block as usize;
                let early = self.s.blocks[block].effects[at];
                self.s.nodes[id as usize].at = self.s.node(early).at;
                self.s.blocks[block].effects[at] = id;
                self.place.insert(id, at);
                id
            }
            (Kind::Entry(Loc::Slot(j)), Kind::Entry(Loc::Slot(k))) => {
                let id = self.s.raw(Kind::Entry(Loc::Slot(*j.min(k))), Vec::new(), 8, a.addr, a.block);
                self.s.nodes[id as usize].at = 0;
                id
            }
            (Kind::Gave(_), Kind::Gave(_)) => {
                let first = Loc::Reg(self.s.regs.eax);
                let id = self.s.raw(Kind::Gave(first), a.ins.clone(), 8, a.addr, a.block);
                self.s.nodes[id as usize].at = a.at.min(b.at);
                id
            }
            (Kind::Phi, Kind::Phi) => {
                let id = self.s.raw(Kind::Phi, Vec::new(), 8, a.addr, a.block);
                self.s.nodes[id as usize].at = a.at;
                self.s.blocks[a.block as usize].phis.push(id);
                known.insert((hi, lo), Some(id));
                let ins: Option<Vec<Id>> = a.ins.iter().zip(&b.ins).map(|(x, y)| self.join(*x, *y, known)).collect();
                self.s.nodes[id as usize].ins = ins?;
                id
            }
            _ => return None,
        };
        known.insert((hi, lo), Some(new));
        Some(new)
    }

    /// Let everything that used a half use that half of the whole.
    fn replace(&mut self, known: &Known) {
        for ((hi, lo), new) in known {
            let Some(new) = new else { continue };
            for (old, k) in [(*hi, 4), (*lo, 0)] {
                if self.s.resolve(old) == old && !matches!(self.s.node(old).kind, Kind::Const(_)) && old != *new {
                    let part = self.s.number(k, 4, old);
                    let (addr, block, at) = (self.s.node(old).addr, self.s.node(old).block, self.s.node(old).at);
                    let id = self.s.raw(Kind::Op(OpCode::Subpiece), vec![*new, part], 4, addr, block);
                    self.s.nodes[id as usize].at = at;
                    self.s.moved[old as usize] = id;
                }
            }
        }
    }

    /// Two stores of a number's halves next to each other are one of the number.
    fn stores(&mut self) {
        for b in 0..self.s.blocks.len() {
            let mut k = 0;
            while k < self.s.blocks[b].effects.len() {
                let effects = &self.s.blocks[b].effects;
                let one = |e: Id| {
                    let n = self.s.node(e);
                    if n.kind != Kind::Store || n.size != 4 {
                        return None;
                    }
                    Some((apart(self.s, n.ins[0]), self.half(n.ins[1])?))
                };
                let found = one(effects[k]).and_then(|((f, i), (x, p))| {
                    let rest = effects[k + 1..].iter().take_while(|e| matches!(self.s.node(**e).kind, Kind::Load | Kind::Store));
                    let j = rest.enumerate().find(|(_, e)| {
                        one(**e).is_some_and(|((g, j), (y, q))| {
                            let (hi, lo) = if p == 4 { (i, j) } else { (j, i) };
                            f == g && x == y && p != q && self.next(hi, lo, 4).is_some()
                        })
                    })?;
                    let clear = effects[k + 1..k + 1 + j.0].iter().all(|e| self.s.node(*e).kind == Kind::Load);
                    let (g, i2) = apart(self.s, self.s.node(*j.1).ins[0]);
                    let low = if i2 < i && g == f { *j.1 } else { effects[k] };
                    clear.then_some((k + 1 + j.0, self.s.node(low).ins[0], x))
                });
                if let Some((j, to, x)) = found {
                    let last = self.s.resolve(self.s.blocks[b].effects[j]);
                    let n = &mut self.s.nodes[last as usize];
                    n.ins = vec![to, x];
                    n.size = 8;
                    self.s.blocks[b].effects.remove(k);
                }
                k += 1;
            }
        }
    }

    /// Whether two halves that can be one number surely are: something made both at once.
    fn sure(&self, hi: Id, lo: Id, depth: u32) -> bool {
        let (hi, lo) = (self.s.resolve(hi), self.s.resolve(lo));
        let (a, b) = (self.s.node(hi), self.s.node(lo));
        match (&a.kind, &b.kind) {
            (Kind::Gave(_), Kind::Gave(_)) => a.ins == b.ins,
            (Kind::Phi, Kind::Phi) => depth < 6 && a.ins.iter().zip(&b.ins).any(|(x, y)| self.sure(*x, *y, depth + 1)),
            _ => matches!((self.half(hi), self.half(lo)), (Some((x, 4)), Some((y, 0))) if x == y),
        }
    }

    /// What's passed in two registers to a function nobody said anything about.
    fn passed(&mut self) {
        let mut known = Known::new();
        for id in 0..self.s.nodes.len() {
            let Kind::Call(c) = &self.s.nodes[id].kind else { continue };
            if !c.proto.open && c.target != Target::Pointer {
                continue;
            }
            let mut c = c.clone();
            let mut ins = self.s.nodes[id].ins.clone();
            let mut k = 0;
            while k + 1 < c.proto.params.len() && k + 2 < ins.len() {
                let (x, y) = (ins[k + 1], ins[k + 2]);
                let upper = self.h.big || self.h.upper_first && matches!(self.half(x), Some((_, 4)));
                let ways = [(x, y, upper), (y, x, !self.h.big), (x, y, self.h.upper_first)];
                let fits = |j: &Self, (hi, lo, may): &(Id, Id, bool)| *may && j.can(*hi, *lo, &mut BTreeMap::new()) && j.sure(*hi, *lo, 0);
                if let Some((hi, lo, _)) = ways.into_iter().find(|w| fits(self, w))
                    && let Some(whole) = self.join(hi, lo, &mut known)
                {
                    ins[k + 1] = whole;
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
        self.replace(&known);
    }

    /// A result in two registers, when each way out gives a whole number and one surely does.
    fn results(&mut self) {
        let ends: Vec<(usize, Id, Id)> = self
            .s
            .blocks
            .iter()
            .enumerate()
            .filter_map(|(k, b)| {
                let End::Return { eax, edx, .. } = b.end else { return None };
                let turned = self.h.big || self.h.upper_first && self.half(eax).is_some_and(|h| h.1 == 4);
                Some(if turned { (k, eax, edx) } else { (k, edx, eax) })
            })
            .collect();
        let sure = ends.iter().any(|(_, hi, lo)| self.half(*hi).is_some() && self.half(*lo).is_some());
        if !sure || !ends.iter().all(|(_, hi, lo)| self.can(*hi, *lo, &mut BTreeMap::new())) {
            return;
        }
        let mut known = Known::new();
        let all: Vec<(usize, Id)> = ends.iter().filter_map(|(k, hi, lo)| Some((*k, self.join(*hi, *lo, &mut known)?))).collect();
        let fraction = all.iter().any(|(_, x)| is_fraction(self.s, *x));
        for (k, x) in all {
            if let End::Return { eax, edx, st0 } = &mut self.s.blocks[k].end {
                (*eax, *edx) = (x, x);
                if fraction {
                    *st0 = x;
                }
            }
        }
        self.replace(&known);
    }
}

/// Whether a value is a fraction.
pub fn is_fraction(s: &Ssa, id: Id) -> bool {
    let float = |i: Id| matches!(s.node(i).kind, Kind::Op(OpCode::Float(o)) if o != FloatOp::Truncate);
    let id = s.resolve(id);
    float(id) || s.nodes.iter().enumerate().any(|(k, n)| {
        let looks = matches!(n.kind, Kind::Op(OpCode::Float(o)) if o != FloatOp::IntToFloat) || matches!(n.kind, Kind::Math(_));
        s.moved[k] == k as Id && (looks || n.kind == Kind::Phi && float(k as Id)) && n.ins.iter().any(|i| s.resolve(*i) == id)
    })
}

/// Join them.
pub fn join(s: &mut Ssa, h: Halves) {
    for _ in 0..3 {
        let place = s.blocks.iter().flat_map(|b| b.effects.iter().enumerate().map(|(k, e)| (s.resolve(*e), k))).collect();
        let live = s.live();
        let mut j = Join { s, h, place };
        let mut known = Known::new();
        let mut some = false;
        for id in 0..live.len() {
            let n = &j.s.nodes[id];
            if !live[id] || j.s.moved[id] != id as Id || n.kind != Kind::Op(OpCode::Piece) || n.size != 8 {
                continue;
            }
            let (hi, lo) = (n.ins[0], n.ins[1]);
            if j.can(hi, lo, &mut BTreeMap::new())
                && let Some(x) = j.join(hi, lo, &mut known)
                && x != id as Id
            {
                j.s.moved[id] = x;
                some = true;
            }
        }
        j.replace(&known);
        j.s.settle();
        j.stores();
        j.passed();
        j.results();
        j.s.settle();
        if !some {
            break;
        }
    }
}

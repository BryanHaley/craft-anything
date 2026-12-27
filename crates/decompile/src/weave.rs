//! Linking values across blocks, whatever processor they're from: what a place holds where it is
//! asked for is found by looking back, with a phi made where paths meet.

use crate::pcode::OpCode;
use crate::ssa::{Id, Kind, Loc, Regs, Ssa};
use std::collections::BTreeSet;

pub struct Weave {
    pub s: Ssa,
    /// The home of a variable of the source that a place is, where only those are in some.
    pub home: fn(Loc) -> Option<u32>,
    /// The block being read.
    pub here: usize,
    pub sealed: Vec<bool>,
    pub filled: Vec<bool>,
    waiting: Vec<Vec<(Loc, Id)>>,
    /// Slots that hold eight bytes.
    pub wide: BTreeSet<i32>,
    /// A place on the stack nothing was put in is a variable's all the same.
    pub empties: bool,
    /// How many bytes a register has.
    width: Width,
    /// The stack pointer's value at the entry.
    pub base: i32,
    /// Take an address on the stack to be the same each time round a loop, but for these, which
    /// were found not to be; `None` never takes it so.
    pub moving: Option<BTreeSet<(usize, Loc)>>,
    /// The stack pointer, where it's always taken so: ways that come together with it at different
    /// places are noted in `clash`.
    pub sp: Option<Loc>,
    /// Other registers it's still taken for, when there were too many that weren't so.
    pub only: Option<Vec<Loc>>,
    pub clash: Vec<usize>,
    /// Each block's place in the order they're read.
    rank: Vec<usize>,
    /// What was taken so, to be checked once the loop is read.
    taken: Vec<(usize, Loc, i32)>,
}

type Width = Box<dyn Fn(&Regs, u32) -> u32>;

impl Weave {
    pub fn new(s: Ssa, wide: BTreeSet<i32>, width: Width) -> Self {
        let n = s.blocks.len();
        Self {
            s,
            here: 0,
            sealed: vec![false; n],
            filled: vec![false; n],
            waiting: vec![Vec::new(); n],
            wide,
            width,
            base: 0,
            home: |_| None,
            moving: None,
            sp: None,
            only: None,
            clash: Vec::new(),
            empties: false,
            rank: Vec::new(),
            taken: Vec::new(),
        }
    }

    /// The blocks in reverse postorder, so that most values are known before they're asked for.
    pub fn order(&self) -> Vec<usize> {
        let n = self.s.blocks.len();
        let (mut order, mut seen) = (Vec::new(), vec![false; n]);
        let mut stack = vec![(0usize, 0usize)];
        seen[0] = true;
        while let Some((b, k)) = stack.pop() {
            match self.s.blocks[b].succs.get(k).copied() {
                Some(t) => {
                    stack.push((b, k + 1));
                    if !seen[t] {
                        seen[t] = true;
                        stack.push((t, 0));
                    }
                }
                None => order.push(b),
            }
        }
        order.reverse();
        order
    }

    pub fn try_seal(&mut self) {
        for b in 0..self.sealed.len() {
            if !self.sealed[b] && self.s.blocks[b].preds.iter().all(|p| self.filled[*p]) && (b == 0 || !self.s.blocks[b].preds.is_empty()) {
                self.sealed[b] = true;
                for (l, phi) in std::mem::take(&mut self.waiting[b]) {
                    self.finish(b, l, phi);
                }
            }
        }
    }

    /// The place a phi that has nothing going into it yet was made for.
    pub fn waits(&self, phi: Id) -> Option<Loc> {
        self.waiting.iter().flatten().find(|w| w.1 == phi).map(|w| w.0)
    }

    pub fn size_of(&self, l: Loc) -> u32 {
        match l {
            Loc::Reg(r) => (self.width)(&self.s.regs, r),
            Loc::Slot(k) if self.wide.contains(&k) => 8,
            Loc::Slot(_) => 4,
        }
    }

    pub fn write(&mut self, b: usize, l: Loc, v: Id) {
        self.s.at_end[b].insert(l, v);
    }

    /// What a place holds at this point in the block being read.
    pub fn now(&mut self, l: Loc) -> Id {
        self.read(self.here, l)
    }

    /// Put a value in a place at this point.
    pub fn keep(&mut self, l: Loc, v: Id) {
        self.write(self.here, l, v);
    }
    /// Where ways meet: what each of them left in one place.
    fn meeting(&mut self, l: Loc, size: u32, addr: u32, b: usize) -> Id {
        let phi = self.s.raw(Kind::Phi, Vec::new(), size, addr, b as u32);
        if let Some(h) = (self.home)(l) {
            self.s.held.insert(phi, h);
        }
        phi
    }

    pub fn read(&mut self, b: usize, l: Loc) -> Id {
        if let Some(v) = self.s.at_end[b].get(&l) {
            return self.s.resolve(*v);
        }
        let (size, addr) = (self.size_of(l), self.s.blocks[b].start);
        let v = if let Some(v) = self.steady(b, l) {
            v
        } else if !self.sealed[b] {
            let phi = self.meeting(l, size, addr, b);
            self.waiting[b].push((l, phi));
            self.s.blocks[b].phis.push(phi);
            phi
        } else if b == 0 && self.s.blocks[0].preds.is_empty() {
            self.entry_value(l, size)
        } else if b != 0 && self.s.blocks[b].preds.len() == 1 {
            let p = self.s.blocks[b].preds[0];
            self.read(p, l)
        } else {
            let phi = self.meeting(l, size, addr, b);
            self.s.blocks[b].phis.push(phi);
            self.write(b, l, phi);
            self.finish(b, l, phi);
            self.one_place(phi, b, l)
        };
        self.write(b, l, v);
        v
    }

    /// Where every way in has one stack address, that address.
    fn one_place(&mut self, phi: Id, b: usize, l: Loc) -> Id {
        let ins: Vec<Id> = self.s.nodes[phi as usize].ins.iter().map(|i| self.s.resolve(*i)).filter(|i| *i != phi).collect();
        let Some(first) = ins.first().copied().filter(|_| self.moving.is_some()) else { return phi };
        // One value on every way in is that value, whatever it comes to.
        if ins.iter().all(|i| *i == first) {
            self.s.moved[phi as usize] = first;
            return first;
        }
        let Kind::Stack(k) = self.s.node(first).kind else { return phi };
        if ins.iter().any(|i| self.s.node(*i).kind != Kind::Stack(k)) {
            if self.sp != Some(l) || !ins.iter().all(|i| matches!(self.s.node(*i).kind, Kind::Stack(_))) {
                return phi;
            }
            self.clash.push(b);
        }
        self.s.moved[phi as usize] = first;
        first
    }

    /// A stack address at a loop's start, as the way in has it.
    fn steady(&mut self, b: usize, l: Loc) -> Option<Id> {
        if self.sp != Some(l) && self.only.as_ref().is_some_and(|o| !o.contains(&l)) {
            return None;
        }
        // Along one way there's nothing to choose.
        if self.sealed[b] && self.s.blocks[b].preds.len() < 2 && b != 0 || self.moving.as_ref().is_none_or(|m| self.sp != Some(l) && m.contains(&(b, l))) {
            return None;
        }
        let v = if b == 0 {
            let size = self.size_of(l);
            self.entry_value(l, size)
        } else {
            // The way read first never leads back here.
            if self.rank.is_empty() {
                self.rank = vec![usize::MAX; self.s.blocks.len()];
                for (k, x) in self.order().into_iter().enumerate() {
                    self.rank[x] = k;
                }
            }
            let p = self.s.blocks[b].preds.iter().copied().filter(|p| self.filled[*p] && self.rank[*p] < self.rank[b]).min_by_key(|p| self.rank[*p])?;
            self.read(p, l)
        };
        let Kind::Stack(k) = self.s.node(v).kind else { return None };
        self.taken.push((b, l, k));
        Some(v)
    }

    /// The places taken to stay the same that don't, once every block is read.
    pub fn moved(&mut self) -> BTreeSet<(usize, Loc)> {
        let mut out = BTreeSet::new();
        for (b, l, k) in std::mem::take(&mut self.taken) {
            for p in self.s.blocks[b].preds.clone() {
                let v = self.read(p, l);
                if self.s.node(v).kind != Kind::Stack(k) {
                    if self.sp == Some(l) {
                        self.clash.push(b);
                    } else {
                        out.insert((b, l));
                    }
                }
            }
        }
        out
    }

    pub fn entry_value(&mut self, l: Loc, size: u32) -> Id {
        let addr = self.s.entry;
        let kind = match l {
            Loc::Reg(r) if r == self.s.regs.esp => Kind::Stack(self.base),
            Loc::Slot(k) if self.empties && k < self.base => Kind::Unset,
            Loc::Slot(k) if k < 0 => Kind::Undef,
            _ => Kind::Entry(l),
        };
        let id = self.s.raw(kind, Vec::new(), size, addr, 0);
        self.s.nodes[id as usize].at = 0;
        id
    }

    pub fn finish(&mut self, b: usize, l: Loc, phi: Id) -> Id {
        let preds = self.s.blocks[b].preds.clone();
        let mut ins = Vec::new();
        if b == 0 {
            // The entry is also jumped back to.
            let size = self.size_of(l);
            ins.push(self.entry_value(l, size));
        }
        for p in preds {
            ins.push(self.read(p, l));
        }
        self.s.nodes[phi as usize].ins = ins;
        phi
    }

    pub fn put(&mut self, kind: Kind, ins: Vec<Id>, size: u32, addr: u32) -> Id {
        let id = self.s.raw(kind, ins, size, addr, self.here as u32);
        self.s.simplify(id)
    }

    pub fn effect(&mut self, kind: Kind, ins: Vec<Id>, size: u32, addr: u32) -> Id {
        let id = self.s.raw(kind, ins, size, addr, self.here as u32);
        self.s.blocks[self.here].effects.push(id);
        id
    }

    pub fn object_at(&self, k: i32) -> bool {
        self.s.objects.iter().any(|(a, b)| k >= *a && k < *b)
    }

    /// The slot a stack address is in, and how far into it.
    pub fn slot(&self, k: i32) -> (Loc, u32) {
        if self.wide.contains(&k) {
            return (Loc::Slot(k), 0);
        }
        let w = k.div_euclid(4) * 4;
        if self.wide.contains(&(w - 4)) && !self.wide.contains(&w) {
            return (Loc::Slot(w - 4), ((k - w) / self.s.step + 4) as u32);
        }
        (Loc::Slot(w), ((k - w) / self.s.step) as u32)
    }

    pub fn part(&mut self, v: Id, k: u32, size: u32, addr: u32) -> Id {
        if k == 0 && self.s.nodes[v as usize].size == size {
            return v;
        }
        let c = self.put(Kind::Const(u64::from(k)), Vec::new(), 4, addr);
        self.put(Kind::Op(OpCode::Subpiece), vec![v, c], size, addr)
    }

    pub fn get(&mut self, l: Loc, k: u32, size: u32, addr: u32) -> Id {
        let whole = self.read(self.here, l);
        let full = self.s.nodes[whole as usize].size;
        if k + size > full {
            return self.put(Kind::Undef, Vec::new(), size, addr);
        }
        self.part(whole, k, size, addr)
    }

    pub fn set(&mut self, l: Loc, k: u32, v: Id, addr: u32) {
        let full = self.size_of(l);
        let size = self.s.nodes[v as usize].size;
        if k == 0 && size == full {
            return self.write(self.here, l, v);
        }
        if k + size > full {
            return;
        }
        let old = self.read(self.here, l);
        let mut out = v;
        if k > 0 {
            let low = self.part(old, 0, k, addr);
            out = self.put(Kind::Op(OpCode::Piece), vec![out, low], k + size, addr);
        }
        if k + size < full {
            let high = self.part(old, k + size, full - k - size, addr);
            out = self.put(Kind::Op(OpCode::Piece), vec![high, out], full, addr);
        }
        self.write(self.here, l, out);
    }
}

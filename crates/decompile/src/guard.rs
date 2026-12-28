//! Exception frames: what each of a function's states cleans up, and where the program itself
//! does the same clean-up on its normal way, called or inlined.
//!
//! The compiler numbers the objects with destructors as they come to life, stores the number of
//! the newest in the frame, and keeps a small routine for each that destroys it. That tells
//! which objects a function has and which destructor each one's class has.

use crate::pcode::{IntOp, OpCode, signed};
use crate::program::{Function, Program, decode};
use crate::shape::{Shape, Target};
use crate::ssa::{End, Id, Kind, Loc, Ssa};
use iced_x86::{FlowControl, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Where an object a state looks after is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Place {
    /// On the stack, by its distance from the return address: an argument from four up.
    Stack(i32),
    /// So far from the pointer kept in a stack slot.
    Held(i32, i32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Call the destructor on the object.
    Destroy(Place, u32),
    /// Give back the memory of an object whose constructor didn't finish; the slot its address
    /// is kept in.
    Free(i32),
    /// The same of one made in memory there was already: nothing is done, but it's called.
    Placed,
    /// Destroy the object being handed back if it's there already: the slot that says so.
    Flag(i32),
    Other,
}

#[derive(Debug, Clone, Default)]
pub struct Guard {
    /// The slot the state is kept in.
    pub state: i32,
    /// For each state: the one outside it, and what it cleans up.
    pub states: Vec<(i32, Option<Act>)>,
    pub tries: usize,
    /// For each state, the first one that looks after the same object ([`Self::merge`]).
    pub same: Vec<usize>,
    /// The states that look after an array, whose clean-up calls a helper with these after the
    /// place: how big one is, how many there are, and the destructor of one.
    pub arrays: BTreeMap<usize, [u32; 3]>,
}

impl Guard {
    pub fn read(p: &Program, f: &Function, shape: &Shape) -> Option<Self> {
        let code = p.instructions(f);
        let first = code.iter().take(14);
        let handler = first
            .clone()
            .find(|i| i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Immediate32 && p.exceptions.contains_key(&i.immediate32()))?
            .immediate32();
        let outside = first
            .clone()
            .find(|i| i.mnemonic() == Mnemonic::Push && i.op0_kind() != OpKind::Register && i.op_count() > 0 && i.immediate(0) as u32 == u32::MAX)?;
        let state = shape.depth.get(&outside.ip32())? - 4;
        let table = p.exceptions.get(&handler)?;
        let states = table.unwind.iter().map(|(to, at)| (*to, if *at == 0 { None } else { Some(act(p, *at, state + 4)) })).collect();
        let states: Vec<(i32, Option<Act>)> = states;
        let same = (0..states.len()).collect();
        let mut out = Self { state, states, tries: table.tries.len(), same, arrays: BTreeMap::new() };
        for (k, (_, at)) in table.unwind.iter().enumerate().filter(|(_, u)| u.1 != 0 && p.visual && !p.object) {
            if let Some((a, rest)) = array(p, *at, state + 4) {
                out.states[k].1 = Some(a);
                out.arrays.insert(k, rest);
            }
        }
        Some(out)
    }

    /// The states from `s` outwards whose objects are looked at.
    fn known(&self, s: i32, skip: &BTreeSet<usize>) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        for k in self.chain(s) {
            let k = self.same.get(k as usize).copied().unwrap_or(k as usize);
            if !skip.contains(&k) && !out.contains(&k) {
                out.push(k);
            }
        }
        out
    }

    /// Whether what a state looks after is passed by value: the function that takes it ends it.
    fn handed(&self, s: &Ssa, k: usize) -> bool {
        matches!(self.states.get(k), Some((_, Some(Act::Destroy(place @ Place::Held(..), _)))) if part_of_this(s, *place).is_none())
    }

    /// Once a call has taken one of its arguments that were made before an object, what's left is
    /// other states, with the object in them again. Find which are the same, by the states that
    /// follow each other. Where the compiler notes such arguments' addresses for them is of no use.
    pub fn merge(&mut self, s: &mut Ssa) {
        let into = states(s, self, &BTreeSet::new());
        let mut steps = BTreeSet::new();
        for (b, start) in into.iter().enumerate().take(s.blocks.len()) {
            let mut now = *start;
            for e in &s.blocks[b].effects {
                if let Kind::State(to) = s.node(*e).kind {
                    steps.insert((now, to));
                    now = to;
                }
            }
        }
        for (from, to) in steps {
            let (a, b) = (self.chain(from), self.chain(to));
            if !a.iter().any(|k| !b.contains(k) && self.handed(s, *k as usize)) {
                continue;
            }
            for x in &a {
                for y in &b {
                    let (x, y) = (*x as usize, *y as usize);
                    if x != y && !self.handed(s, x) && self.states[x].1.is_some() && self.states[x].1 == self.states[y].1 {
                        let (x, y) = (self.same[x], self.same[y]);
                        let k = x.min(y);
                        self.same.iter_mut().filter(|j| **j == x || **j == y).for_each(|j| *j = k);
                    }
                }
            }
        }
        let notes: BTreeSet<i32> = self
            .states
            .iter()
            .enumerate()
            .filter(|(k, _)| self.handed(s, *k))
            .filter_map(|(_, x)| if let Some(Act::Destroy(Place::Held(at, _), _)) = x.1 { Some(at) } else { None })
            .collect();
        let gone: BTreeSet<Id> = (0..s.nodes.len() as Id)
            .filter(|i| {
                let n = s.node(*i);
                n.kind == Kind::Store
                    && matches!(s.node(n.ins[0]).kind, Kind::Stack(k) if notes.contains(&k))
                    && matches!(s.node(n.ins[1]).kind, Kind::Stack(_))
            })
            .collect();
        for b in &mut s.blocks {
            b.effects.retain(|e| !gone.contains(e));
        }
    }

    /// The compiler notes no state for an object while nothing can be thrown. Find those that calls
    /// hand back, by the code of a destructor on one further down: each gets a state of its own.
    pub fn unnoted(&mut self, s: &mut Ssa, destructors: &BTreeMap<u32, Ssa>) {
        let mut found = Vec::new();
        // One that calls nothing is hard to tell from what else a function does.
        let calls = |d: &Ssa| d.blocks.iter().flat_map(|b| &b.effects).any(|e| matches!(d.node(*e).kind, Kind::Call(_)));
        let known: Vec<u32> = destructors.iter().filter(|d| calls(d.1)).map(|d| *d.0).collect();
        for b in 0..s.blocks.len() {
            let effects = &s.blocks[b].effects;
            let handed = |e: &Id| {
                let n = s.node(*e);
                let Kind::Call(c) = &n.kind else { return None };
                let place = n.ins.get(1 + usize::from(c.slot.is_some() || c.proto.ecx))?;
                if let Kind::Stack(k) = s.node(*place).kind { Some(k).filter(|k| *k < 0) } else { None }
            };
            let Some((i, k)) = effects.iter().enumerate().rev().find_map(|(i, e)| handed(e).map(|k| (i, k))) else { continue };
            if effects[i + 1..].iter().any(|e| matches!(s.node(*e).kind, Kind::State(_) | Kind::Mark(..))) {
                continue;
            }
            let ends = |by: &u32| (i + 1..=effects.len()).rev().find(|at| destroyed(&mut s.clone(), b, *at, Place::Stack(k), *by, destructors) == Ok(false));
            if let Some((by, at)) = known.iter().find_map(|by| ends(by).map(|at| (*by, at))) {
                found.push((b, i, at, k, by));
            }
        }
        for (b, i, at, k, by) in found {
            let state = self.states.len();
            self.states.push((-1, Some(Act::Destroy(Place::Stack(k), by))));
            self.same.push(state);
            let call = s.blocks[b].effects[i];
            let (when, addr) = (s.node(call).at, s.node(call).addr);
            // The rest of the block is the destructor's test: all else there was worked out before.
            let own = |e: &Id| s.node(*e).kind == Kind::Load && matches!(s.node(s.node(*e).ins[0]).kind, Kind::Stack(j) if j == k);
            let (own, mut rest): (Vec<Id>, Vec<Id>) = s.blocks[b].effects[at..].iter().copied().partition(own);
            let from = at;
            let at = from + rest.len();
            rest.extend(own);
            let end = s.nodes.iter().filter(|n| n.block as usize == b).map(|n| n.at).max().unwrap_or(when) + 1;
            s.blocks[b].effects.splice(from.., rest);
            for (at, up, when) in [(at, false, end), (i + 1, true, when)] {
                let id = s.raw(Kind::Mark(state, up), Vec::new(), 0, addr, b as u32);
                s.nodes[id as usize].at = when;
                s.blocks[b].effects.insert(at, id);
            }
        }
    }

    /// The state with exactly these looked after.
    fn having(&self, want: &BTreeSet<usize>, skip: &BTreeSet<usize>) -> Option<i32> {
        (-1..self.states.len() as i32).find(|k| self.known(*k, skip).into_iter().collect::<BTreeSet<_>>() == *want)
    }

    /// The states from `s` outwards.
    pub fn chain(&self, s: i32) -> Vec<i32> {
        let mut out = Vec::new();
        let mut at = s;
        while (0..self.states.len() as i32).contains(&at) && out.len() <= self.states.len() {
            out.push(at);
            at = self.states.get(at as usize).map_or(-1, |s| s.0);
        }
        out
    }
}

/// A clean-up that destroys an array: `push destructor; push count; push size; push place; call helper`.
fn array(p: &Program, at: u32, ebp: i32) -> Option<(Act, [u32; 3])> {
    let bytes = p.image.from(at)?;
    let code: Vec<_> = decode(bytes.get(..bytes.len().min(32)).unwrap_or(bytes), at).into_iter().take(8).collect();
    let number = |i: &iced_x86::Instruction| {
        (i.mnemonic() == Mnemonic::Push && i.op0_kind() != OpKind::Register && i.op0_kind() != OpKind::Memory).then(|| i.immediate(0) as u32)
    };
    let [a, b, c, place, rest @ ..] = &code[..] else { return None };
    let given = [number(c)?, number(b)?, number(a)?];
    if place.op0_register() != Register::EAX || place.memory_base() != Register::EBP {
        return None;
    }
    let slot = ebp + place.memory_displacement32() as i32;
    let (more, rest) = match rest {
        [i, rest @ ..] if i.mnemonic() == Mnemonic::Add && i.op0_register() == Register::EAX => (i.immediate(1) as i32, rest),
        rest => (0, rest),
    };
    let [push, call, ..] = rest else { return None };
    let place = match place.mnemonic() {
        Mnemonic::Lea if more == 0 => Place::Stack(slot),
        Mnemonic::Mov => Place::Held(slot, more),
        _ => return None,
    };
    let whole = push.mnemonic() == Mnemonic::Push && push.op0_register() == Register::EAX && call.is_call_near();
    whole.then(|| (Act::Destroy(place, call.near_branch32()), given))
}

/// What a clean-up routine does; `ebp` is where the frame register points in it.
fn act(p: &Program, at: u32, ebp: i32) -> Act {
    let Some(bytes) = p.image.from(at) else { return Act::Other };
    let mut code = Vec::new();
    for i in decode(bytes.get(..bytes.len().min(48)).unwrap_or(bytes), at) {
        code.push(i);
        if matches!(i.flow_control(), FlowControl::Return | FlowControl::UnconditionalBranch) {
            break;
        }
    }
    let slot =
        |i: &iced_x86::Instruction| (i.memory_base() == Register::EBP && i.memory_index() == Register::None).then(|| ebp + i.memory_displacement32() as i32);
    let Some(first) = code.first() else { return Act::Other };
    let Some(place) = slot(first) else { return Act::Other };
    let jump = |k: usize| code.get(k).filter(|i| i.is_jmp_short_or_near()).map(|i| i.near_branch32());
    match (first.mnemonic(), first.op0_register()) {
        (Mnemonic::Lea, Register::ECX) => jump(1).map_or(Act::Other, |d| Act::Destroy(Place::Stack(place), d)),
        (Mnemonic::Mov, Register::ECX) => {
            if let Some(d) = jump(1) {
                return Act::Destroy(Place::Held(place, 0), d);
            }
            let Some(i) = code.get(1).filter(|i| i.op0_register() == Register::ECX && i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory)
            else {
                return Act::Other;
            };
            let n = i.immediate(1) as i32;
            match (i.mnemonic(), jump(2)) {
                (Mnemonic::Add, Some(d)) => Act::Destroy(Place::Held(place, n), d),
                (Mnemonic::Sub, Some(d)) => Act::Destroy(Place::Held(place, n.wrapping_neg()), d),
                _ => Act::Other,
            }
        }
        (Mnemonic::Mov, Register::EAX) if code.get(1).is_some_and(|i| i.mnemonic() == Mnemonic::And && i.op0_register() == Register::EAX) => Act::Flag(place),
        (Mnemonic::Mov, Register::EAX) if code.len() == 5 && code[2].is_call_near() => Act::Free(place),
        // `operator delete(object, place)`
        (Mnemonic::Mov, Register::EAX)
            if code.len() == 7
                && code[1].mnemonic() == Mnemonic::Push
                && slot(&code[2]).is_some()
                && code[3].mnemonic() == Mnemonic::Push
                && code[4].is_call_near() =>
        {
            Act::Placed
        }
        _ => Act::Other,
    }
}

/// Where the object being destroyed is, as a value in the function.
#[derive(Debug, Clone, Copy)]
enum Base {
    Stack(i32),
    At(Id, i32),
}

struct Matcher<'a> {
    d: &'a Ssa,
    s: &'a Ssa,
    base: Base,
    first: usize,
    /// Where it went on to a block that others go on to as well: from which, and which.
    shared: std::cell::RefCell<Vec<(usize, usize)>>,
}

/// What's been found so far of one destructor in the function.
#[derive(Clone, Default)]
struct Found {
    same: HashMap<Id, Id>,
    blocks: HashMap<usize, usize>,
    gone: Vec<(usize, Id)>,
    /// What it stored so far and where, as values of the function.
    wrote: Vec<(Id, Id)>,
    /// Whether it uses a value it had where the destructor by itself looks again.
    kept: bool,
    join: Option<usize>,
    /// The blocks that go on to `join`.
    from: BTreeSet<usize>,
    /// Other places it goes on to that, like `join`, only return.
    others: BTreeSet<usize>,
    /// A block of it that returns itself.
    own: Option<usize>,
}

fn distance(s: &Ssa, id: Id, from: impl Fn(Id) -> bool) -> Option<i32> {
    let id = s.resolve(id);
    if from(id) {
        return Some(0);
    }
    let mut n = s.node(id);
    let mut far = 0i32;
    // A few steps, where the function keeps an address on the way in a register.
    for _ in 0..4 {
        if n.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
            break;
        }
        let Some(c) = s.constant(n.ins[1]) else { break };
        far = far.wrapping_add(signed(c, 4) as i32);
        let on = s.resolve(n.ins[0]);
        if from(on) {
            return Some(far);
        }
        n = s.node(on);
    }
    None
}

/// How far into the object an address is.
fn reaches(s: &Ssa, base: Base, id: Id) -> Option<i32> {
    match base {
        Base::Stack(k) => match s.node(id).kind {
            Kind::Stack(j) => Some(j - k),
            // The same place by every way here.
            Kind::Phi => {
                let mut ways = s.node(id).ins.iter().map(|i| if let Kind::Stack(j) = s.node(*i).kind { Some(j - k) } else { None });
                let one = ways.next().flatten()?;
                ways.all(|w| w == Some(one)).then_some(one)
            }
            _ => None,
        },
        Base::At(p, k) => distance(s, id, |i| i == s.resolve(p)).map(|d| d - k),
    }
}

impl Matcher<'_> {
    /// How far into the destroyed object an address of the destructor is.
    fn theirs(&self, id: Id) -> Option<i32> {
        distance(self.d, id, |i| self.d.node(i).kind == Kind::Entry(Loc::Reg(self.d.regs.ecx)))
    }

    fn ours(&self, id: Id) -> Option<i32> {
        reaches(self.s, self.base, id)
    }

    fn same(&self, f: &mut Found, d: Id, c: Id, depth: u32) -> bool {
        let (d, c) = (self.d.resolve(d), self.s.resolve(c));
        if let Some(k) = f.same.get(&d) {
            return *k == c;
        }
        if depth > 40 {
            return false;
        }
        if let Some(k) = self.theirs(d) {
            return self.ours(c) == Some(k);
        }
        let (x, y) = (self.d.node(d), self.s.node(c));
        let all = |f: &mut Found| x.ins.len() == y.ins.len() && x.ins.iter().zip(&y.ins).all(|(a, b)| self.same(f, *a, *b, depth + 1));
        let ok = match (&x.kind, &y.kind) {
            (Kind::Load, _) if self.theirs(x.ins[0]).is_some() && !(y.kind == Kind::Load && self.ours(y.ins[0]) == self.theirs(x.ins[0])) => {
                // The function may still have in a register what it knows to be there.
                x.size == y.size && !matches!(y.kind, Kind::Undef)
            }
            // Or what the destructor itself just put there.
            (Kind::Load, _) if y.kind != Kind::Load && f.wrote.iter().any(|w| w.1 == c) => {
                let at: Vec<Id> = f.wrote.iter().filter(|w| w.1 == c).map(|w| w.0).collect();
                f.kept = true;
                x.size == y.size && at.iter().any(|a| self.same(f, x.ins[0], *a, depth + 1))
            }
            (Kind::Const(a), Kind::Const(b)) => a == b,
            (Kind::Call(a), Kind::Call(b)) => {
                a.target == b.target
                    && a.slot == b.slot
                    && (all(f)
                        || a.target != Target::Pointer
                            && x.ins
                                .get(1..)
                                .is_some_and(|i| i.len() + 1 == y.ins.len() && i.iter().zip(&y.ins[1..]).all(|(a, b)| self.same(f, *a, *b, depth + 1))))
            }
            (Kind::Op(a), Kind::Op(b)) if a == b && x.size == y.size => {
                let before = f.same.clone();
                all(f) || {
                    f.same = before;
                    let turns = matches!(a, OpCode::Int(IntOp::Add | IntOp::Multiply | IntOp::Equal | IntOp::NotEqual | IntOp::Bitwise(_)));
                    turns && x.ins.len() == 2 && y.ins.len() == 2 && self.same(f, x.ins[0], y.ins[1], depth + 1) && self.same(f, x.ins[1], y.ins[0], depth + 1)
                }
            }
            (Kind::Phi | Kind::Undef | Kind::Entry(_), _) => false,
            (a, b) => a == b && x.size == y.size && all(f),
        };
        if ok {
            f.same.insert(d, c);
        }
        ok
    }

    /// Whether a store is one the compiler can leave out: into the object, about to be gone.
    fn spare(&self, id: Id) -> bool {
        let n = self.d.node(id);
        n.kind == Kind::Store && self.theirs(n.ins[0]).is_some()
    }

    fn matters<'s>(s: &'s Ssa, b: usize, from: usize) -> impl Iterator<Item = Id> + 's {
        s.blocks[b].effects.iter().copied().skip(from).filter(|e| !matches!(s.node(*e).kind, Kind::Load))
    }

    fn block(&self, f: &mut Found, db: usize, cb: usize, from: usize) -> bool {
        f.blocks.insert(db, cb);
        let start = cb == self.first;
        let theirs: Vec<Id> = Self::matters(self.d, db, 0).collect();
        let ours: Vec<Id> = Self::matters(self.s, cb, from).collect();
        let mut k = 0;
        for e in theirs {
            let mut hit = None;
            for (j, c) in ours.iter().enumerate().skip(k) {
                if matches!(self.s.node(*c).kind, Kind::State(_) | Kind::Mark(..)) {
                    break;
                }
                let mut trial = f.clone();
                if self.same(&mut trial, e, *c, 0) {
                    *f = trial;
                    hit = Some(j);
                    break;
                }
                // Only where it starts can something else be in between.
                if !start {
                    break;
                }
            }
            match hit {
                Some(j) => {
                    let n = self.s.node(ours[j]);
                    if n.kind == Kind::Store {
                        f.wrote.push((self.s.resolve(n.ins[0]), self.s.resolve(n.ins[1])));
                    }
                    f.gone.push((cb, ours[j]));
                    k = j + 1;
                }
                None if self.spare(e) => {}
                None => {
                    self.goes_on(cb);
                    return false;
                }
            }
        }
        let end = |f: &mut Found| {
            // A destructor all in one block leaves the function's blocks alone.
            if start {
                return true;
            }
            k == ours.len()
                && match self.s.blocks[cb].end {
                    End::To(j) => self.leaf(f, cb, j),
                    End::Return { .. } => {
                        f.own.get_or_insert(cb);
                        true
                    }
                    _ => false,
                }
        };
        match (&self.d.blocks[db].end, &self.s.blocks[cb].end) {
            (End::Return { .. } | End::Tail(_), _) => end(f),
            (End::If { cond, yes, no }, End::If { cond: c, yes: y, no: n }) => {
                let mut trial = f.clone();
                if self.same(&mut trial, *cond, *c, 0) && self.both(&mut trial, cb, (*yes, *y), (*no, *n)) {
                    *f = trial;
                    return true;
                }
                self.opposite(f, *cond, *c) && self.both(f, cb, (*yes, *n), (*no, *y))
            }
            (End::To(t), End::To(u)) => self.edge(f, *t, cb, *u),
            (End::To(t), End::Return { .. }) => self.idle(*t) && end(f),
            (End::Stop, End::Stop) => true,
            _ => {
                self.goes_on(cb);
                false
            }
        }
    }

    fn goes_on(&self, b: usize) {
        if let End::To(t) = self.s.blocks[b].end
            && self.s.blocks[t].preds.len() > 1
        {
            self.shared.borrow_mut().push((b, t));
        }
    }

    /// Both ways out of a test. Where one goes on to the other, that one is to be known first.
    fn both(&self, f: &mut Found, from: usize, a: (usize, usize), b: (usize, usize)) -> bool {
        let mut trial = f.clone();
        if self.edge(&mut trial, a.0, from, a.1) && self.edge(&mut trial, b.0, from, b.1) {
            *f = trial;
            return true;
        }
        self.edge(f, b.0, from, b.1) && self.edge(f, a.0, from, a.1)
    }

    fn opposite(&self, f: &mut Found, d: Id, c: Id) -> bool {
        let (x, y) = (self.d.node(d), self.s.node(c));
        let turned = matches!(
            (&x.kind, &y.kind),
            (Kind::Op(OpCode::Int(IntOp::Equal)), Kind::Op(OpCode::Int(IntOp::NotEqual)))
                | (Kind::Op(OpCode::Int(IntOp::NotEqual)), Kind::Op(OpCode::Int(IntOp::Equal)))
        );
        if turned {
            return x.ins.iter().zip(&y.ins).all(|(a, b)| self.same(f, *a, *b, 0));
        }
        let not = Kind::Op(OpCode::Bool(crate::pcode::BoolOp::Negate));
        if x.kind == not {
            return self.same(f, x.ins[0], c, 0);
        }
        y.kind == not && self.same(f, d, y.ins[0], 0)
    }

    fn leaf(&self, f: &mut Found, from: usize, join: usize) -> bool {
        f.from.insert(from);
        if *f.join.get_or_insert(join) == join {
            return true;
        }
        let more = self.only_returns(join) && f.join.is_some_and(|j| self.only_returns(j));
        if more {
            f.others.insert(join);
        }
        more
    }

    fn only_returns(&self, b: usize) -> bool {
        matches!(self.s.blocks[b].end, End::Return { .. }) && Self::matters(self.s, b, 0).next().is_none()
    }

    /// Whether the destructor only does what can be left out from a block on.
    fn idle(&self, mut b: usize) -> bool {
        for _ in 0..self.d.blocks.len() {
            if !Self::matters(self.d, b, 0).all(|e| self.spare(e)) {
                return false;
            }
            match self.d.blocks[b].end {
                End::Return { .. } => return true,
                End::To(t) => b = t,
                _ => return false,
            }
        }
        false
    }

    fn edge(&self, f: &mut Found, dt: usize, from: usize, ct: usize) -> bool {
        if let Some(c) = f.blocks.get(&dt) {
            return *c == ct;
        }
        let known = |f: &Found, b: usize| b == self.first || f.blocks.values().any(|v| *v == b);
        if f.join != Some(ct) && self.s.blocks[ct].preds.iter().all(|p| known(f, *p)) {
            let mut trial = f.clone();
            if self.block(&mut trial, dt, ct, 0) {
                *f = trial;
                return true;
            }
        }
        // Nothing left to do on this way.
        if self.idle(dt) && self.leaf(f, from, ct) {
            return true;
        }
        self.shared.borrow_mut().push((from, ct));
        false
    }
}

/// Turn the states a function stores into the comings and goings of its objects, and take out
/// the code of the destructors that end them. Those in `skip` stay as they are; the ones found
/// not to be understood are returned.
pub fn resolve(s: &mut Ssa, g: &Guard, destructors: &BTreeMap<u32, Ssa>, skip: &BTreeSet<usize>, kept: &mut BTreeSet<usize>) -> BTreeMap<usize, &'static str> {
    let mut bad = BTreeMap::new();
    let mut noted = g.clone();
    // Of those found by what they do ([`Guard::unnoted`]), too.
    let left = |s: &Ssa, e: Id| !matches!(s.node(e).kind, Kind::Mark(k, _) if skip.contains(&k));
    for b in 0..s.blocks.len() {
        let effects = std::mem::take(&mut s.blocks[b].effects);
        s.blocks[b].effects = effects.into_iter().filter(|e| left(s, *e)).collect();
    }
    if s.visual && !s.object {
        own_calls(s, g);
        in_turn(s, &mut noted, skip, destructors);
    }
    let g = &noted;
    match mend(s, g, skip, destructors) {
        Ok(into) => marks(s, g, skip, &into),
        Err(k) => return BTreeMap::from([(k, "its end is not found")]),
    }
    // Ends put elsewhere from here on are looked at as they're put there.
    let known = s.nodes.len() as Id;
    // Later ones first: what's taken out of a block doesn't move what's before it.
    for b in 0..s.blocks.len() {
        let mut i = s.blocks[b].effects.len();
        while i > 0 {
            i -= 1;
            let Some(e) = s.blocks[b].effects.get(i).copied() else { continue };
            let Kind::Mark(k, false) = s.node(e).kind else { continue };
            let Some((_, Some(Act::Destroy(place, by)))) = g.states.get(k).filter(|_| e < known) else { continue };
            let own = s.visual && !s.object;
            let found = destroyed(s, b, i + 1, *place, *by, destructors).or_else(|why| {
                if !own {
                    return Err(why);
                }
                let before = s.clone();
                let mut left = 24;
                let found = unshared(s, b, e, (*place, *by), destructors, &mut left).or_else(|| {
                    *s = before.clone();
                    sunk(s, b, e, (*place, *by), destructors, 3)
                });
                found.ok_or_else(|| {
                    *s = before;
                    why
                })
            });
            match found {
                Ok(true) => {
                    kept.insert(k);
                }
                Ok(false) => {}
                Err(why) => {
                    bad.insert(k, why);
                }
            }
        }
    }
    bad
}

/// Once calls have taken arguments made between a statement's temporaries, the compiler counts those
/// that are left in another order than it destroys them in. The one that ends is the one whose
/// destructor is there.
fn in_turn(s: &mut Ssa, g: &mut Guard, skip: &BTreeSet<usize>, destructors: &BTreeMap<u32, Ssa>) {
    if g.same.iter().enumerate().all(|(k, j)| k == *j) {
        return;
    }
    for _ in 0..4 * g.states.len() {
        let into = states(s, g, skip);
        let Some((e, want)) = (0..s.blocks.len()).find_map(|b| out_of_turn(s, g, (b, into[b]), skip, destructors)) else { return };
        let to = g.having(&want.iter().copied().collect(), skip).unwrap_or_else(|| {
            let mut outer = -1;
            for k in want {
                g.states.push((outer, g.states[k].1));
                g.same.push(k);
                outer = g.states.len() as i32 - 1;
            }
            outer
        });
        s.nodes[e as usize].kind = Kind::State(to);
    }
}

/// The first state stored in a block, come to in state `now`, that says the wrong object has ended;
/// and those that are still there, the outermost first.
fn out_of_turn(s: &Ssa, g: &Guard, (b, mut now): (usize, i32), skip: &BTreeSet<usize>, destructors: &BTreeMap<u32, Ssa>) -> Option<(Id, Vec<usize>)> {
    let there = |at: usize, k: usize| {
        let Some((_, Some(Act::Destroy(place, by)))) = g.states.get(k) else { return false };
        destroyed(&mut s.clone(), b, at, *place, *by, destructors).is_ok()
    };
    // Called before the next state is stored.
    let called = |at: usize, k: usize| {
        let Some((_, Some(Act::Destroy(place, by)))) = g.states.get(k) else { return false };
        let Some(base) = base(s, *place) else { return false };
        let next = s.blocks[b].effects.iter().skip(at).map(|e| s.node(*e)).take_while(|n| !matches!(n.kind, Kind::State(_)));
        next.into_iter()
            .any(|n| matches!(&n.kind, Kind::Call(c) if c.target == Target::Direct(*by)) && n.ins.get(1).is_some_and(|o| reaches(s, base, *o) == Some(0)))
    };
    for (i, e) in s.blocks[b].effects.iter().enumerate() {
        let Kind::State(to) = s.node(*e).kind else { continue };
        let (from, inner) = (g.known(now, skip), g.known(to, skip));
        now = to;
        let mut gone = from.iter().filter(|k| !inner.contains(k));
        let (Some(k), None) = (gone.next(), gone.next()) else { continue };
        if inner.is_empty() || inner.iter().any(|k| !from.contains(k)) || g.handed(s, *k) || called(i + 1, *k) {
            continue;
        }
        let mut others = inner.iter().filter(|k| !g.handed(s, **k));
        if let Some(ends) = others.clone().find(|k| called(i + 1, **k)).or_else(|| if there(i + 1, *k) { None } else { others.find(|k| there(i + 1, **k)) }) {
            return Some((*e, from.iter().rev().copied().filter(|k| k != ends).collect()));
        }
    }
    None
}

/// Ways that end with a destructor each may share the call, which gets another object from each.
/// Give each way a call of its own.
fn own_calls(s: &mut Ssa, g: &Guard) {
    let by: BTreeSet<u32> = g.states.iter().filter_map(|x| if let Some(Act::Destroy(Place::Stack(_), by)) = x.1 { Some(by) } else { None }).collect();
    for b in 0..s.blocks.len() {
        let differs = s.blocks[b].effects.iter().any(|e| {
            let n = s.node(*e);
            let Kind::Call(c) = &n.kind else { return false };
            let Target::Direct(at) = c.target else { return false };
            let Some(on) = n.ins.get(1).map(|i| s.node(s.resolve(*i))).filter(|n| by.contains(&at) && n.kind == Kind::Phi && n.block as usize == b) else {
                return false;
            };
            on.ins.iter().all(|i| matches!(s.node(s.resolve(*i)).kind, Kind::Stack(_)))
        });
        while differs && s.blocks[b].preds.len() > 1 {
            let before = s.clone();
            let from = s.blocks[b].preds[0];
            if !own_end(s, from, b, true) {
                *s = before;
                break;
            }
        }
    }
}

/// The compiler has ways that end alike share that end. Look for a destructor with ends of their
/// own for the ways it goes.
fn unshared(s: &mut Ssa, b: usize, mark: Id, d: (Place, u32), destructors: &BTreeMap<u32, Ssa>, left: &mut u32) -> Option<bool> {
    let from = s.blocks[b].effects.iter().position(|e| *e == mark)? + 1;
    let ways = shared(s, b, from, d, destructors);
    for (p, to) in ways {
        *left = left.checked_sub(1)?;
        let mut trial = s.clone();
        if !own_end(&mut trial, p, to, false) {
            continue;
        }
        if let Ok(kept) = destroyed(&mut trial, b, from, d.0, d.1, destructors) {
            *s = trial;
            return Some(kept);
        }
        if let Some(kept) = unshared(&mut trial, b, mark, d, destructors, left) {
            *s = trial;
            return Some(kept);
        }
    }
    None
}

/// The blocks a destructor's code goes on to with code from elsewhere: from which, and which.
fn shared(s: &Ssa, b: usize, from: usize, d: (Place, u32), destructors: &BTreeMap<u32, Ssa>) -> Vec<(usize, usize)> {
    let (Some(base), Some(d)) = (base(s, d.0), destructors.get(&d.1)) else { return Vec::new() };
    let m = Matcher { d, s, base, first: b, shared: std::cell::RefCell::default() };
    m.block(&mut Found::default(), 0, b, from);
    let mut all = m.shared.into_inner();
    let mut seen = BTreeSet::new();
    all.retain(|w| seen.insert(*w));
    all.truncate(4);
    all
}

/// Give one way into a block the block's code for itself; `states` when what's noted there may be
/// noted twice.
fn own_end(s: &mut Ssa, from: usize, to: usize, states: bool) -> bool {
    let old = s.blocks[to].clone();
    let ways = s.blocks[from].succs.iter().filter(|t| **t == to).count();
    let few = old.effects.len() <= 6
        && !old.effects.iter().any(|e| matches!(s.node(*e).kind, Kind::Mark(..)) || !states && matches!(s.node(*e).kind, Kind::State(_)));
    let Some(at) = old.preds.iter().position(|p| *p == from).filter(|_| ways == 1 && old.preds.len() > 1 && from != to && few) else { return false };
    if old.succs.contains(&to) || matches!(old.end, End::Switch { .. }) {
        return false;
    }
    // What it works out is only for itself and for what joins right after.
    let live = s.live();
    let inside = |s: &Ssa, i: Id| {
        let n = s.node(s.resolve(i));
        n.block as usize == to && !matches!(n.kind, Kind::Const(_) | Kind::Stack(_) | Kind::Entry(_) | Kind::Undef)
    };
    let leaks = s.nodes.iter().enumerate().any(|(k, n)| {
        let b = n.block as usize;
        live.get(k) == Some(&true) && b != to && !(n.kind == Kind::Phi && old.succs.contains(&b)) && n.ins.iter().any(|i| inside(s, *i))
    });
    let looked_at = |b: &crate::ssa::Block| match &b.end {
        End::If { cond, .. } => inside(s, *cond),
        End::Switch { value, .. } => inside(s, *value),
        End::Return { eax, edx, st0 } => [eax, edx, st0].into_iter().any(|i| inside(s, *i)),
        _ => false,
    };
    if leaks || s.blocks.iter().enumerate().any(|(k, b)| k != to && looked_at(b)) {
        return false;
    }
    let new = s.blocks.len();
    let mut same: HashMap<Id, Id> = HashMap::new();
    for phi in &old.phis {
        let n = s.node(*phi);
        let extra = n.ins.len() - old.preds.len().min(n.ins.len());
        let Some(v) = n.ins.get(at + extra).copied() else { return false };
        same.insert(*phi, v);
    }
    let mut copies: Vec<Id> =
        (0..s.nodes.len() as Id).filter(|i| s.nodes[*i as usize].block as usize == to && !same.contains_key(i) && inside(s, *i)).collect();
    copies.sort_by_key(|i| s.nodes[*i as usize].at);
    let first = s.nodes.len();
    // Each comes after all there is, in the order they had.
    for i in &copies {
        let n = s.nodes[*i as usize].clone();
        let id = s.raw(n.kind, n.ins, n.size, n.addr, new as u32);
        same.insert(*i, id);
    }
    let of = |s: &Ssa, i: Id| same.get(&s.resolve(i)).copied().unwrap_or(i);
    for k in first..s.nodes.len() {
        s.nodes[k].ins = s.nodes[k].ins.clone().into_iter().map(|i| of(s, i)).collect();
    }
    // A test of what differed by where it came from is simpler here.
    for k in first..s.nodes.len() {
        if matches!(s.nodes[k].kind, Kind::Op(_)) {
            s.simplify(k as Id);
        }
    }
    let mut own = old.clone();
    own.preds = vec![from];
    own.phis.clear();
    own.effects = old.effects.iter().map(|e| of(s, *e)).collect();
    match &mut own.end {
        End::If { cond, .. } => *cond = of(s, *cond),
        End::Return { eax, edx, st0 } => [eax, edx, st0].into_iter().for_each(|i| *i = of(s, *i)),
        _ => {}
    }
    for t in &old.succs {
        let n = s.blocks[*t].preds.iter().position(|p| *p == to);
        for phi in s.blocks[*t].phis.clone() {
            let extra = s.nodes[phi as usize].ins.len().saturating_sub(s.blocks[*t].preds.len());
            if let Some(v) = n.and_then(|n| s.nodes[phi as usize].ins.get(n + extra).copied()) {
                let v = of(s, v);
                s.nodes[phi as usize].ins.push(v);
            }
        }
        s.blocks[*t].preds.push(new);
    }
    let ends = s.at_end.get(to).map(|m| m.iter().map(|(l, i)| (*l, of(s, *i))).collect()).unwrap_or_default();
    s.at_end.push(ends);
    s.blocks.push(own);
    without(s, to, &[at]);
    let turn = |t: &mut usize| {
        if *t == to {
            *t = new;
        }
    };
    s.blocks[from].succs.iter_mut().for_each(turn);
    match &mut s.blocks[from].end {
        End::To(t) => turn(t),
        End::If { yes, no, .. } => {
            turn(yes);
            turn(no);
        }
        _ => return false,
    }
    if matches!(s.blocks[from].end, End::To(_)) {
        joined(s, from, new);
    }
    true
}

/// Make one block of two that only follow each other.
fn joined(s: &mut Ssa, a: usize, b: usize) {
    let gone = std::mem::replace(&mut s.blocks[b].end, End::Stop);
    let effects = std::mem::take(&mut s.blocks[b].effects);
    let succs = std::mem::take(&mut s.blocks[b].succs);
    s.blocks[b].preds.clear();
    for t in &succs {
        s.blocks[*t].preds.iter_mut().filter(|p| **p == b).for_each(|p| *p = a);
    }
    s.nodes.iter_mut().filter(|n| n.block as usize == b).for_each(|n| n.block = a as u32);
    s.blocks[a].effects.extend(effects);
    s.blocks[a].succs = succs;
    s.blocks[a].end = gone;
    if a < s.at_end.len() && b < s.at_end.len() {
        s.at_end[a] = std::mem::take(&mut s.at_end[b]);
    }
}

/// An object's end that the compiler noted before a test, where every way on from there begins
/// with the destructor: the end is on each of those.
fn sunk(s: &mut Ssa, b: usize, mark: Id, d: (Place, u32), destructors: &BTreeMap<u32, Ssa>, depth: u32) -> Option<bool> {
    let last = |s: &Ssa, b: usize| {
        let i = s.blocks[b].effects.iter().position(|e| s.node(*e).kind == s.node(mark).kind)?;
        Matcher::matters(s, b, i + 1).next().is_none().then_some(i)
    };
    last(s, b)?;
    if depth == 0 || s.blocks[b].succs.is_empty() {
        return None;
    }
    let (mut from, mut to) = (BTreeSet::from([b]), BTreeSet::new());
    // Others may go on to the same places, with the same end noted.
    loop {
        let before = (from.len(), to.len());
        for f in &from {
            to.extend(s.blocks[*f].succs.iter().copied());
        }
        for t in &to {
            from.extend(s.blocks[*t].preds.iter().copied());
        }
        if (from.len(), to.len()) == before {
            break;
        }
        if from.len() > 8 {
            return None;
        }
    }
    if from.iter().any(|f| to.contains(f)) {
        return None;
    }
    for f in &from {
        let i = last(s, *f)?;
        s.blocks[*f].effects.remove(i);
    }
    let mut kept = false;
    for t in to {
        let n = s.node(mark).clone();
        let at = s.blocks[t].effects.first().map_or(n.at, |e| s.node(*e).at);
        let new = s.raw(n.kind, n.ins, n.size, s.blocks[t].start, t as u32);
        s.nodes[new as usize].at = at;
        s.blocks[t].effects.insert(0, new);
        kept |= match destroyed(s, t, 1, d.0, d.1, destructors) {
            Ok(k) => k,
            Err(_) => {
                let before = s.clone();
                let mut left = 24;
                match unshared(s, t, new, d, destructors, &mut left) {
                    Some(k) => k,
                    None => {
                        *s = before;
                        sunk(s, t, new, d, destructors, depth - 1)?
                    }
                }
            }
        };
    }
    Some(kept)
}

fn base(s: &Ssa, place: Place) -> Option<Base> {
    match place {
        Place::Stack(k) => Some(Base::Stack(k)),
        Place::Held(slot, k) => {
            let all: BTreeSet<Id> = s.kept.get(&slot)?.iter().map(|i| s.resolve(*i)).collect();
            (all.len() == 1).then(|| all.first().map(|i| Base::At(*i, k)))?
        }
    }
}

/// Whether what a state looks after is part of `this`: how far into it.
pub fn part_of_this(s: &Ssa, place: Place) -> Option<i32> {
    match base(s, place)? {
        Base::At(i, k) => {
            let this = |i: Id| s.node(i).kind == Kind::Entry(Loc::Reg(s.regs.ecx));
            distance(s, i, this).map(|d| d + k)
        }
        Base::Stack(_) => None,
    }
}

fn destroyed(s: &mut Ssa, b: usize, from: usize, place: Place, by: u32, destructors: &BTreeMap<u32, Ssa>) -> Result<bool, &'static str> {
    let Some(base) = base(s, place) else { return Err("its address is not known") };
    // Called.
    for (k, e) in s.blocks[b].effects.iter().enumerate().skip(from) {
        match &s.node(*e).kind {
            Kind::State(_) | Kind::Mark(..) => break,
            Kind::Call(c) if c.target == Target::Direct(by) => {
                let on = s.node(*e).ins.get(1).copied();
                if on.is_some_and(|o| reaches(s, base, o) == Some(0)) {
                    s.blocks[b].effects.remove(k);
                    return Ok(false);
                }
            }
            _ => {}
        }
    }
    let Some(d) = destructors.get(&by) else { return Err("its destructor is not called and cannot be inlined") };
    let mut f = Found::default();
    let m = Matcher { d, s, base, first: b, shared: std::cell::RefCell::default() };
    if !m.block(&mut f, 0, b, from) || f.own.is_some() && f.join.is_some_and(|j| !m.only_returns(j)) {
        return Err("its destructor is not where it ends");
    }
    let before = s.clone();
    let kept = collapse(s, b, &f);
    if !kept {
        *s = before;
        return Err("something in its destructor is used later");
    }
    Ok(f.kept)
}

/// Take a found destructor out: its first block goes straight on to where it ended.
fn collapse(s: &mut Ssa, first: usize, f: &Found) -> bool {
    for (b, e) in &f.gone {
        s.blocks[*b].effects.retain(|x| x != e);
    }
    for o in &f.others {
        let gone: Vec<usize> = (0..s.blocks[*o].preds.len()).filter(|k| f.from.contains(&s.blocks[*o].preds[*k])).collect();
        without(s, *o, &gone);
    }
    let join = match (f.join, f.own) {
        (Some(j), _) => j,
        // It returns on every way out.
        (None, Some(own)) if own != first => {
            s.blocks[own].effects.clear();
            own
        }
        _ => return !used(s, &BTreeSet::new(), &f.gone),
    };
    let own = f.join.is_none();
    let region: BTreeSet<usize> = f.blocks.values().copied().filter(|b| *b != first && *b != join).collect();
    let live = s.live();
    let preds = s.blocks[join].preds.clone();
    let ours: Vec<usize> = (0..preds.len()).filter(|k| f.from.contains(&preds[*k])).collect();
    let ours = if own { (0..preds.len()).collect() } else { ours };
    let Some(keep) = ours.first().copied() else { return false };
    for phi in s.blocks[join].phis.clone() {
        let n = &s.nodes[phi as usize];
        let extra = n.ins.len() - preds.len().min(n.ins.len());
        let values: BTreeSet<Id> = ours.iter().filter_map(|k| n.ins.get(k + extra)).map(|i| s.resolve(*i)).collect();
        if values.len() > 1 && live[phi as usize] {
            return false;
        }
        for k in ours[1..].iter().rev() {
            if k + extra < s.nodes[phi as usize].ins.len() {
                s.nodes[phi as usize].ins.remove(k + extra);
            }
        }
    }
    s.blocks[join].preds[keep] = first;
    for k in ours[1..].iter().rev() {
        s.blocks[join].preds.remove(*k);
    }
    s.blocks[first].end = End::To(join);
    s.blocks[first].succs = vec![join];
    for b in &region {
        let b = &mut s.blocks[*b];
        b.effects.clear();
        b.phis.clear();
        b.preds.clear();
        b.succs.clear();
        b.end = End::Stop;
    }
    !used(s, &region, &f.gone)
}

/// Take some of the ways into a block away.
fn without(s: &mut Ssa, b: usize, gone: &[usize]) {
    let n = s.blocks[b].preds.len();
    for phi in s.blocks[b].phis.clone() {
        let extra = s.nodes[phi as usize].ins.len().saturating_sub(n);
        for k in gone.iter().rev() {
            if k + extra < s.nodes[phi as usize].ins.len() {
                s.nodes[phi as usize].ins.remove(k + extra);
            }
        }
    }
    for k in gone.iter().rev() {
        s.blocks[b].preds.remove(*k);
    }
    if s.blocks[b].preds.is_empty() {
        s.blocks[b].effects.clear();
        s.blocks[b].phis.clear();
        s.blocks[b].end = End::Stop;
    }
}

/// Whether something that's left needs a value from what was taken out.
fn used(s: &Ssa, region: &BTreeSet<usize>, gone: &[(usize, Id)]) -> bool {
    let live = s.live();
    s.nodes.iter().enumerate().any(|(k, n)| {
        live[k]
            && (region.contains(&(n.block as usize)) && !matches!(n.kind, Kind::Const(_) | Kind::Stack(_) | Kind::Entry(_))
                || gone.iter().any(|g| g.1 as usize == k))
    })
}

/// Replace each stored state by what it says ended and what it says began.
fn marks(s: &mut Ssa, g: &Guard, skip: &BTreeSet<usize>, into: &[i32]) {
    for (b, start) in into.iter().enumerate().take(s.blocks.len()) {
        let mut now = *start;
        let mut effects = Vec::new();
        for e in s.blocks[b].effects.clone() {
            let Kind::State(to) = s.node(e).kind else {
                effects.push(e);
                continue;
            };
            let (from, inner) = (g.known(now, skip), g.known(to, skip));
            let (at, addr) = (s.node(e).at, s.node(e).addr);
            let mut mark = |s: &mut Ssa, k: usize, up: bool| {
                let id = s.raw(Kind::Mark(k, up), Vec::new(), 0, addr, b as u32);
                s.nodes[id as usize].at = at;
                effects.push(id);
            };
            for k in from.iter().filter(|k| !inner.contains(k)) {
                mark(s, *k, false);
            }
            for k in inner.iter().rev().filter(|k| !from.contains(k)) {
                mark(s, *k, true);
            }
            now = to;
        }
        s.blocks[b].effects = effects;
    }
}

/// The state each block is come to in: where ways in disagree, what they have in common.
fn states(s: &Ssa, g: &Guard, skip: &BTreeSet<usize>) -> Vec<i32> {
    let mut into: Vec<Option<i32>> = vec![None; s.blocks.len()];
    let Some(first) = into.first_mut() else { return Vec::new() };
    *first = Some(-1);
    let mut todo = vec![0usize];
    while let Some(b) = todo.pop() {
        let now = after(s, b, into[b].unwrap_or(-1));
        for t in &s.blocks[b].succs {
            let new = match into[*t] {
                None => now,
                Some(x) => {
                    let (x, now) = (g.known(x, skip), g.known(now, skip));
                    let both: BTreeSet<usize> = x.iter().copied().filter(|k| now.contains(k)).collect();
                    g.having(&both, skip).unwrap_or_else(|| x.iter().find(|k| now.contains(k)).map_or(-1, |k| *k as i32))
                }
            };
            if into[*t].is_none_or(|x| g.known(x, skip) != g.known(new, skip)) {
                into[*t] = Some(new);
                todo.push(*t);
            }
        }
    }
    into.into_iter().map(|x| x.unwrap_or(-1)).collect()
}

/// The state a block leaves in.
fn after(s: &Ssa, b: usize, into: i32) -> i32 {
    s.blocks[b].effects.iter().rev().find_map(|e| if let Kind::State(n) = s.node(*e).kind { Some(n) } else { None }).unwrap_or(into)
}

/// The compiler doesn't store a state when nothing can be thrown until the next one. Put such
/// stores back where the destructor of the object starts. The state each block is come to in, or
/// the object whose end wasn't found.
fn mend(s: &mut Ssa, g: &Guard, skip: &BTreeSet<usize>, destructors: &BTreeMap<u32, Ssa>) -> Result<Vec<i32>, usize> {
    'again: for _ in 0..4 * g.states.len() + 8 {
        let into = states(s, g, skip);
        let part = |s: &Ssa, k: usize| matches!(g.states[k].1, Some(Act::Destroy(place, _)) if part_of_this(s, place).is_some());
        // One that ends some of its parts is a destructor, which ends them all.
        let destroys = s.visual
            && !s.object
            && into.iter().enumerate().take(s.blocks.len()).any(|(b, start)| {
                let mut now = *start;
                s.blocks[b].effects.iter().any(|e| {
                    let Kind::State(to) = s.node(*e).kind else { return false };
                    let (from, inner) = (g.known(now, skip), g.known(to, skip));
                    now = to;
                    from.iter().any(|k| !inner.contains(k) && part(s, *k))
                })
            });
        for b in 0..s.blocks.len() {
            if b > 0 && s.blocks[b].preds.is_empty() {
                continue;
            }
            let mut now = into[b];
            for (i, e) in s.blocks[b].effects.clone().into_iter().enumerate() {
                let Kind::State(to) = s.node(e).kind else { continue };
                let (from, inner) = (g.known(now, skip), g.known(to, skip));
                let ends: Vec<usize> = from.iter().copied().filter(|k| !inner.contains(k)).collect();
                if let Some(k) = ends.first()
                    && (ends.len() > 1 || inner.iter().any(|k| !from.contains(k)))
                {
                    if ending(s, g, *k, b, Some(i), &into, skip, destructors) {
                        continue 'again;
                    }
                    if ends.len() > 1 {
                        return Err(*k);
                    }
                }
                now = to;
            }
            let left = g.known(now, skip);
            let Some(k) = left.first().copied() else { continue };
            let lost = match s.blocks[b].end {
                // A constructor leaves its parts there.
                End::Return { .. } | End::Tail(_) if part(s, k) => {
                    if destroys && ending(s, g, k, b, None, &into, skip, destructors) {
                        continue 'again;
                    }
                    false
                }
                End::Return { .. } | End::Tail(_) => true,
                _ => s.blocks[b].succs.iter().any(|t| !g.known(into[*t], skip).contains(&k)),
            };
            if lost {
                if !ending(s, g, k, b, None, &into, skip, destructors) {
                    return Err(k);
                }
                continue 'again;
            }
        }
        return Ok(into);
    }
    Err((0..g.states.len()).find(|k| !skip.contains(k)).unwrap_or(0))
}

/// Find where an object ends, going back from a place it's gone, and store the state there.
#[allow(clippy::too_many_arguments)]
fn ending(s: &mut Ssa, g: &Guard, k: usize, b: usize, before: Option<usize>, into: &[i32], skip: &BTreeSet<usize>, destructors: &BTreeMap<u32, Ssa>) -> bool {
    let Some((out, Some(Act::Destroy(place, by)))) = g.states.get(k).copied() else { return false };
    let Some(base) = base(s, place) else { return false };
    let mut seen = vec![b];
    let mut n = 0;
    while let Some(c) = seen.get(n).copied() {
        n += 1;
        let end = if c == b { before.unwrap_or(s.blocks[c].effects.len()) } else { s.blocks[c].effects.len() };
        let from = s.blocks[c].effects[..end].iter().rposition(|e| matches!(s.node(*e).kind, Kind::State(_))).map_or(0, |i| i + 1);
        let now = s.blocks[c].effects[..end].iter().rev().find_map(|e| if let Kind::State(n) = s.node(*e).kind { Some(n) } else { None }).unwrap_or(into[c]);
        let there = g.known(now, skip);
        if !there.contains(&k) {
            continue;
        }
        let out = g.having(&there.into_iter().filter(|x| *x != k).collect(), skip).unwrap_or(out);
        let called = (from..end).rev().find(|i| {
            let n = s.node(s.blocks[c].effects[*i]);
            matches!(&n.kind, Kind::Call(f) if f.target == Target::Direct(by)) && n.ins.get(1).is_some_and(|o| reaches(s, base, *o) == Some(0))
        });
        let place = called.or_else(|| {
            let d = destructors.get(&by)?;
            if c == b && before.is_some() {
                return None;
            }
            let mut f = Found::default();
            if !(Matcher { d, s, base, first: c, shared: std::cell::RefCell::default() }).block(&mut f, 0, c, from)
                || !f.join.is_none_or(|j| seen.contains(&j) || s.blocks[c].succs.contains(&j))
            {
                return None;
            }
            // One that does nothing that can be seen would be anywhere.
            if f.gone.is_empty() {
                return None;
            }
            let first = f.gone.iter().filter(|g| g.0 == c).filter_map(|g| s.blocks[c].effects.iter().position(|e| *e == g.1)).min();
            Some(first.unwrap_or(end))
        });
        if let Some(i) = place {
            let addr = s.blocks[c].effects.get(i).map_or(s.blocks[c].start, |e| s.node(*e).addr);
            let at = s.blocks[c].effects.get(i).map(|e| s.node(*e).at);
            let id = s.raw(Kind::State(out), Vec::new(), 0, addr, c as u32);
            if let Some(at) = at {
                s.nodes[id as usize].at = at;
            }
            s.blocks[c].effects.insert(i, id);
            return true;
        }
        if seen.len() < 24 {
            let more: Vec<usize> = s.blocks[c].preds.iter().copied().filter(|p| !seen.contains(p)).collect();
            seen.extend(more);
        }
    }
    false
}

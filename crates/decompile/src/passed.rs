//! Objects passed by value. Visual C++ makes one right where the call takes its argument from:
//! room on the stack, then the constructor with the stack pointer as `this`. What fills the room
//! becomes that argument's constructor ([`Stmt::Pass`]).

use crate::raise::add;
use crate::scope::inside;
use crate::shape::{Shape, by_number};
use crate::ssa::Block;
use crate::tree::{Call, Expr, Role, Source, Stmt, Ty, Var, Who, each_body_mut, each_expr, each_stmt};
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet};

/// The marks of where such room is made count from here, by how far down the stack it is; those
/// below are states' ([`Stmt::Mark`]).
pub const ROOM: usize = 1 << 24;
/// Added when the constructor was written where its class is, and only calls something else.
const INSIDE: usize = 1 << 23;

/// The mark of a room.
fn mark(at: i32, inside: bool) -> usize {
    ROOM + at.unsigned_abs() as usize + if inside { INSIDE } else { 0 }
}

/// How much room an instruction makes, for what isn't known yet.
pub fn makes(i: &Instruction) -> Option<i32> {
    match i.mnemonic() {
        Mnemonic::Push if i.op0_register() == Register::ECX => Some(4),
        Mnemonic::Sub => by_number(i).filter(|n| *n > 0),
        _ => None,
    }
}

/// The instructions that make room whose address is then taken from the stack pointer itself: where
/// the room starts, and whether the address is noted down before it's `this`, by the instruction's
/// address.
pub fn rooms(code: &[Instruction], shape: &Shape) -> BTreeMap<u32, (i32, bool)> {
    let mut out = BTreeMap::new();
    for (k, i) in code.iter().enumerate() {
        let of = |i: &Instruction| i.mnemonic() == Mnemonic::Mov && i.op_count() == 2 && i.op1_register() == Register::ESP;
        let takes = of(i) && i.op0_kind() == OpKind::Register && i.op0_register() != Register::EBP;
        let Some(depth) = shape.depth.get(&i.ip32()).filter(|_| takes) else { continue };
        // A call can leave what it was given as the room.
        let leaves = |j: &Instruction| j.is_call_near() && shape.left.contains_key(&j.ip32());
        if let Some(j) =
            code[..k].iter().rev().take(12).take_while(|j| shape.depth.get(&j.ip32()) == Some(depth)).find(|j| j.flow_control() != FlowControl::Next)
            && leaves(j)
        {
            out.insert(j.ip32(), (*depth, false));
            continue;
        }
        let before = code[..k].iter().rev().take(12).take_while(|j| j.flow_control() == FlowControl::Next);
        // Nothing else is put on the stack in between.
        let mut noted = false;
        let mut before = before.skip_while(|j| {
            noted |= of(j);
            shape.depth.get(&j.ip32()) == Some(depth)
        });
        if let Some(j) = before.next()
            && let (Some(n), Some(d)) = (makes(j).or_else(|| shape.left.get(&j.ip32()).and(by_number(j)).map(|n| -n)), shape.depth.get(&j.ip32()))
            && d - n == *depth
        {
            let j = j.ip32();
            out.insert(j, (*depth, noted));
        }
    }
    out
}

/// Room for an object passed by value: which instruction makes it, where on the stack, and how much.
#[derive(Debug, Clone, PartialEq)]
struct Room {
    made: u32,
    start: i32,
    size: i32,
    /// Where the object is taken to be instead, away from everything else: the stack there is used
    /// again for other arguments.
    place: i32,
    inside: bool,
}

/// The rooms of a function, and which are there at each instruction.
#[derive(Debug, Clone, Default)]
pub struct Rooms {
    list: Vec<Room>,
    live: BTreeMap<u32, Vec<usize>>,
}

/// Where the rooms' own places start: far below any stack a function has.
const APART: i32 = -(1 << 22);

impl Rooms {
    pub fn of(code: &[Instruction], shape: &Shape, blocks: &[Block]) -> Self {
        let mut out = Self::default();
        let mut place = APART;
        for (made, (start, inside)) in rooms(code, shape) {
            let k = code.partition_point(|i| i.ip32() < made);
            let Some(size) = code.get(k).and_then(|i| makes(i).or_else(|| shape.left.get(&made).copied())) else { continue };
            out.list.push(Room { made, start, size, place, inside });
            place += size + 64;
        }
        if out.list.is_empty() {
            return out;
        }
        let mut entered: BTreeMap<usize, Vec<usize>> = BTreeMap::from([(0, Vec::new())]);
        let mut todo = vec![0];
        while let Some(b) = todo.pop() {
            let mut now = entered.get(&b).cloned().unwrap_or_default();
            for i in &code[blocks[b].code.clone()] {
                let at = i.ip32();
                if let Some(d) = shape.depth.get(&at) {
                    now.retain(|r| *d <= out.list[*r].start);
                }
                out.live.insert(at, now.clone());
                now.extend(out.list.iter().position(|r| r.made == at));
            }
            for s in &blocks[b].succs {
                if let std::collections::btree_map::Entry::Vacant(e) = entered.entry(*s) {
                    e.insert(now.clone());
                    todo.push(*s);
                }
            }
        }
        out
    }

    /// Where an address on the stack is, as an instruction sees it: in a room that's there then, or
    /// where it says.
    pub fn at(&self, k: i32, addr: u32) -> i32 {
        let live = self.live.get(&addr).map_or(&[][..], Vec::as_slice);
        let room = live.iter().map(|r| &self.list[*r]).find(|r| (r.start..r.start + r.size).contains(&k));
        room.map_or(k, |r| r.place + k - r.start)
    }

    /// The mark for the room an instruction makes.
    pub fn mark(&self, addr: u32) -> Option<usize> {
        self.list.iter().find(|r| r.made == addr).map(|r| mark(r.place, r.inside))
    }

    /// Where each object is taken to be, and where it ends.
    pub fn places(&self) -> impl Iterator<Item = (i32, i32)> + '_ {
        self.list.iter().map(|r| (r.place, r.place + r.size))
    }
}

/// Whether what makes an object is a call that hands it back.
pub fn handed_back(make: &[Stmt]) -> Option<&Call> {
    if let [Stmt::Do(Expr::Call(c))] = make { Some(&**c).filter(|c| matches!(c.gives, Ty::Class(..))) } else { None }
}

/// A call that's given where to put what it hands back, as the source has it: without that.
fn hands_back(make: &mut [Stmt], words: u32) {
    let [Stmt::Do(Expr::Call(c))] = make else { return };
    let first = match c.who {
        Who::At { member, .. } => usize::from(member),
        Who::Virtual(_) => 1,
        Who::Pointer { .. } => 0,
        _ => return,
    };
    let mut again = 0;
    each_expr(std::slice::from_ref(&Stmt::Do(Expr::Call(c.clone()))), &mut |e| again += usize::from(*e == Expr::This));
    if !c.varargs && again == 1 && c.args.get(first) == Some(&Expr::This) {
        c.args.remove(first);
        c.gives = Ty::Class(words, 0);
    }
}

/// Group what fills each room into the constructor of the argument it is. With `into`, that may be
/// passed by a call in the scope of an object made later: those scopes are given back.
pub fn group(s: &mut Source, into: bool) -> BTreeSet<usize> {
    let mut crossed = BTreeSet::new();
    let mut body = std::mem::take(&mut s.body);
    let mut sets: BTreeMap<Var, usize> = BTreeMap::new();
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    count(&body, &mut sets, &mut reads);
    let places = s.places.clone();
    let rooms = |slot: i32| places.iter().find(|p| *p.1 == slot).map(|p| *p.0);
    let words = |v: Var| if let Some(Role::Object(n)) = s.vars.get(v).map(|x| &x.role) { n / 4 } else { 0 };
    let of = |k: usize| rooms(-((k & (INSIDE - 1)) as i32));
    if into {
        enter(&mut body, &of);
    }
    each_body_mut(&mut body, &mut |list| {
        while let Some(at) = list.iter().rposition(|x| matches!(x, Stmt::Mark(k, true) if *k >= ROOM)) {
            let Stmt::Mark(k, _) = list.remove(at) else { continue };
            if let Some(v) = of(k).filter(|v| (1..=8).contains(&words(*v))) {
                one(list, at, (v, words(v), k & INSIDE != 0), (&sets, &reads), into.then_some(&mut crossed));
            }
        }
    });
    s.body = body;
    crossed
}

/// Room made just before another object is there, for what's made and passed while it is, is made
/// then.
fn enter(list: &mut Vec<Stmt>, of: &dyn Fn(usize) -> Option<Var>) {
    // So is what's read for only that, once it's known where it goes.
    let mut at = list.len();
    while at > 1 {
        at -= 1;
        let Stmt::Set(v, _) = list[at - 1] else { continue };
        let reads = |b: &[Stmt]| crate::scope::uses(b, v);
        if matches!(list[at], Stmt::Mark(k, true) if k >= ROOM) {
            // For what makes the first thing in the room.
            let mut used = (0..list.len()).filter(|i| *i != at - 1 && reads(&list[*i..=*i]));
            let object = matches!(list.get(at + 1), Some(Stmt::Do(call)) if object_of(call, v));
            if object && (used.next(), used.next()) == (Some(at + 1), None) {
                list.swap(at - 1, at);
            }
            continue;
        }
        let rest = list[..at - 1].iter().chain(&list[at + 1..]).any(|x| reads(std::slice::from_ref(x)));
        let Stmt::Scope(_, make, body) = &mut list[at] else { continue };
        let passes = body.iter().any(|x| matches!(x, Stmt::Mark(k, true) if *k >= ROOM));
        if !rest && make.is_empty() && passes && reads(body) && !crate::scope::assigned(body).contains(&v) {
            let set = list.remove(at - 1);
            if let Stmt::Scope(_, _, body) = &mut list[at - 1] {
                body.insert(0, set);
            }
        }
    }
    let mut at = list.len();
    while at > 0 {
        at -= 1;
        let Stmt::Mark(k, true) = list[at] else { continue };
        let Some(v) = of(k).filter(|_| k >= ROOM) else { continue };
        let has = |x: &Stmt| {
            let mut found = false;
            each_expr(std::slice::from_ref(x), &mut |e| found |= matches!(e, Expr::Local(w, _) if *w == v));
            found
        };
        let mut all = (at + 1..list.len()).filter(|i| has(&list[*i]));
        let (Some(i), None) = (all.next(), all.next()) else { continue };
        if let Stmt::Scope(_, make, body) = &mut list[i]
            && !make.iter().any(has)
        {
            body.insert(0, Stmt::Mark(k, true));
            list.remove(at);
        }
    }
    for x in list {
        for b in x.bodies_mut() {
            enter(b, of);
        }
    }
}

type Counts<'a> = (&'a BTreeMap<Var, usize>, &'a BTreeMap<Var, usize>);

fn count(list: &[Stmt], sets: &mut BTreeMap<Var, usize>, reads: &mut BTreeMap<Var, usize>) {
    each_stmt(list, &mut |x| {
        if let Stmt::Set(v, _) = x {
            *sets.entry(*v).or_default() += 1;
        }
    });
    each_expr(list, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *reads.entry(*v).or_default() += 1;
        }
    });
}

/// How often a call in the statement itself takes the object, and how often it's used at all.
fn taken(x: &Stmt, v: Var, words: u32) -> (usize, usize) {
    let (mut whole, mut all) = (0, 0);
    for e in x.exprs() {
        e.each(&mut |e| {
            all += usize::from(matches!(e, Expr::Local(w, _) if *w == v));
            if let Expr::Call(c) = e {
                whole += (0..c.args.len()).filter(|k| takes(&c.args[*k..], v, words)).count();
            }
        });
    }
    (whole, all)
}

/// The same, also in the scopes of objects.
fn within(x: &Stmt, v: Var, words: u32) -> (usize, usize) {
    let Stmt::Scope(_, make, b) = x else { return taken(x, v, words) };
    make.iter().map(|x| (0, taken(x, v, words).1)).chain(b.iter().map(|x| within(x, v, words))).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
}

/// Whether a call's arguments from one on are all of the object's words.
fn takes(args: &[Expr], v: Var, words: u32) -> bool {
    let word = |k: usize, e: &Expr| matches!(e, Expr::At(t, a) if t.size() == 4 && **a == Expr::Local(v, 4 * k as i32));
    args.get(..words as usize).is_some_and(|a| a.iter().enumerate().all(|(k, e)| word(k, e)))
}

/// Statements that go somewhere else, or that something else goes to.
fn leaves(list: &[Stmt]) -> bool {
    let mut found = false;
    each_stmt(list, &mut |x| {
        found |=
            matches!(x, Stmt::Goto(_) | Stmt::Label(_) | Stmt::Return(_) | Stmt::Break | Stmt::Continue | Stmt::Give(_) | Stmt::Mark(..) | Stmt::Scope(..));
    });
    found
}

fn one(list: &mut Vec<Stmt>, at: usize, (v, words, written): (Var, u32, bool), (sets, reads): Counts<'_>, crossed: Option<&mut BTreeSet<usize>>) {
    let deep = crossed.is_some();
    let own = |x: &Stmt| if deep { within(x, v, words) } else { taken(x, v, words) };
    let Some(call) = (at..list.len()).find(|k| own(&list[*k]).0 > 0) else { return };
    if own(&list[call]) != (1, words as usize) || matches!(list[call], Stmt::Loop(..)) {
        return;
    }
    let touches = |x: &Stmt| {
        let mut found = false;
        each_expr(std::slice::from_ref(x), &mut |e| found |= matches!(e, Expr::Local(w, _) if *w == v));
        found
    };
    let Some(last) = (at..call).rposition(|k| touches(&list[k])).map(|k| at + k + 1) else { return };
    let mut from = at;
    // Another object's life that starts meanwhile has nothing to do with it.
    for k in at..last {
        let starts = |x: &Stmt| matches!(x, Stmt::Mark(m, true) if *m < ROOM);
        if starts(&list[k]) && list[at..k].iter().all(|x| starts(x) || !matches!(x, Stmt::Mark(..))) {
            let mark = list.remove(k);
            list.insert(from, mark);
            from += 1;
        }
    }
    // Nor has what's put in the function's other objects first.
    let elsewhere = |x: &Stmt| matches!(x, Stmt::Store(_, to, _, _) if matches!(crate::raise::apart(to).0, Expr::Local(w, _) if w != v));
    let clear = |x: &Stmt| matches!(x, Stmt::Set(..) | Stmt::Store(..)) && !touches(x);
    let first = (from..last).find(|k| !clear(&list[*k])).unwrap_or(last);
    from = (from..first).rposition(|k| elsewhere(&list[k])).map_or(from, |k| from + k + 1);
    // Whether all there is of a variable is among the statements that make it.
    let own = |from: usize| {
        let (mut mine, mut used) = (BTreeMap::new(), BTreeMap::new());
        count(&list[from..last], &mut mine, &mut used);
        mine.iter().all(|(w, n)| sets.get(w) == Some(n) && reads.get(w).copied().unwrap_or(0) == used.get(w).copied().unwrap_or(0))
    };
    // What the rest of the function wants too was read before.
    while from < last && !own(from) {
        if !matches!(list[from], Stmt::Set(..)) || touches(&list[from]) {
            return;
        }
        from += 1;
    }
    // Others made since are handed on by the same call.
    let since = deep && list[last..call].iter().all(|x| matches!(x, Stmt::Pass(..)));
    if from == last || last < call && !since || leaves(&list[from..last]) {
        return;
    }
    let mut make: Vec<Stmt> = list.drain(from..last).collect();
    inside(&mut make, |e| if let Expr::Local(w, k) = e { (*w == v).then(|| add(Expr::This, i64::from(*k))) } else { None });
    if deep {
        unnoted(&mut make);
        // What's read for only the call that makes it is read there.
        if let [Stmt::Set(v, read), Stmt::Do(call)] = &make[..] {
            let (v, read, mut call) = (*v, read.clone(), call.clone());
            if object_of(&call, v) {
                call.each_mut(&mut |e| {
                    if *e == Expr::Var(v) {
                        *e = read.clone();
                    }
                });
                make = vec![Stmt::Do(call)];
            }
        }
    }
    // With nothing else to do, the constructor is the one that's called.
    let mut by = 0;
    if let [Stmt::Do(Expr::Call(c))] = &make[..]
        && let Who::At { at, member: true, .. } = c.who
        && c.args.first() == Some(&Expr::This)
        && !c.varargs
        && !written
    {
        let mut again = 0;
        each_expr(&make, &mut |e| again += usize::from(*e == Expr::This));
        by = if again == 1 { at } else { 0 };
    }
    if by == 0 {
        hands_back(&mut make, words);
    }
    let mut to = &mut list[call - (last - from)];
    let mut crossed = crossed;
    while let Stmt::Scope(k, _, b) = to {
        let Some(x) = b.iter_mut().find(|x| within(x, v, words).0 > 0) else { return };
        if let Some(c) = crossed.as_deref_mut() {
            c.insert(*k);
        }
        to = x;
    }
    for e in to.exprs_mut() {
        e.each_mut(&mut |e| {
            if let Expr::Call(c) = e
                && let Some(k) = (0..c.args.len()).find(|k| takes(&c.args[*k..], v, words))
            {
                c.args.splice(k..k + words as usize, [Expr::Passed(v, words, by)]);
            }
        });
    }
    list.insert(from, Stmt::Pass(v, make));
}

/// Whether all a variable is for is to be the object of a virtual call.
fn object_of(e: &Expr, v: Var) -> bool {
    let (mut all, mut objects) = (0, 0);
    e.each(&mut |e| {
        all += usize::from(*e == Expr::Var(v));
        objects += usize::from(matches!(e, Expr::Call(c) if matches!(c.who, Who::Virtual(_)) && c.args.first() == Some(&Expr::Var(v))));
    });
    (all, objects) == (1, 1)
}

/// The compiler notes where such an object is on the stack, for what cleans up: it does again.
fn unnoted(make: &mut Vec<Stmt>) {
    let noted = |x: &Stmt| match x {
        Stmt::Store(_, to, Expr::This, _) if matches!(crate::raise::apart(to).0, Expr::Local(..)) => Some(to.clone()),
        _ => None,
    };
    let Some(place) = make.iter().find_map(noted) else { return };
    let mut read = false;
    each_expr(make, &mut |e| read |= matches!(e, Expr::At(_, a) if **a == place));
    if !read && make.len() > 1 {
        make.retain(|x| noted(x).as_ref() != Some(&place));
    }
}

/// The objects passed in a function, each with the statements that make it.
pub fn all<'s>(list: &'s [Stmt], out: &mut Vec<&'s Stmt>) {
    for x in list {
        if matches!(x, Stmt::Pass(..)) {
            out.push(x);
        }
        for b in x.bodies() {
            all(b, out);
        }
    }
}

/// The classes a function's calls pass by value.
pub fn classes(list: &[Stmt]) -> BTreeSet<Ty> {
    let mut out = BTreeSet::new();
    each_expr(list, &mut |e| {
        if let Expr::Passed(_, n, by) = e {
            out.insert(Ty::Class(*n, *by));
        }
    });
    out
}

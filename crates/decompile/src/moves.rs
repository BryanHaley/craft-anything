//! Other ways to write the same thing.
//!
//! Each move changes one place in a source tree and leaves what the function does alone. The
//! compiler's choices depend on how something is written: which branch comes first, what's kept
//! in a variable, the order of statements. The search tries these until the instructions agree.

use crate::tree::{Bin, Expr, INT, Loop, Role, Slot, Source, Stmt, Ty, Var, Whole};
use std::collections::BTreeSet;

/// What a move does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// `if (c) A else B` to `if (!c) B else A`.
    Invert,
    /// What's after a branch that leaves goes into its `else`.
    IntoElse,
    /// An `else` after a branch that leaves comes out of it.
    OutOfElse,
    /// `if (c) { A; leave } B` to `if (!c) { B; leave } A`.
    InvertTail,
    /// The last `if (c) A` to `if (!c) leave; A`.
    LeaveEarly,
    /// Two returns to one, of a variable.
    OneReturn,
    /// A return of a variable set on each side to a return on each.
    TwoReturns,
    /// `if (a) if (b)` and `if (a && b)`.
    Both,
    /// `if` with an assignment on each side, and `?:`.
    Choose,
    /// The assignment of one side before the `if`.
    First,
    /// Two statements that don't touch each other's things trade places.
    Swap,
    /// A variable used once becomes the expression.
    Inline,
    /// A variable that's only ever one simple value becomes it, everywhere.
    Repeat,
    /// Part of a statement gets a variable.
    Pull,
    /// An address in a branch is worked out before it.
    PullOut,
    /// Another address a fixed distance from one in a variable uses the variable.
    Rebase,
    /// Loops tested before, after and in the middle.
    Turn,
    /// A structure copied whole or by its fields.
    Fields,
    /// `a + b` and `b + a`.
    Commute,
    /// `(a + b) + c` and `a + (b + c)`.
    Regroup,
    /// `x > 0` and `x >= 1`.
    Edge,
    /// `c ? a : b` and `!c ? b : a`.
    Flip,
    /// A condition's variable holds the opposite.
    Negate,
    /// A variable that's only used changed is changed first.
    Reuse,
    /// What was just stored is read back from memory, not from a variable.
    Reload,
    /// A variable with or without a sign.
    Sign,
    /// A variable of the full width.
    Widen,
    /// Two variables declared the other way round.
    Declare,
    /// One variable for what two hold, one after the other.
    Merge,
    /// What it gives back is of another type.
    Gives,
}

use Kind::{
    Both, Choose, Commute, Declare, Edge, Fields, First, Flip, Gives, Inline, IntoElse, Invert, InvertTail, LeaveEarly, Merge, Negate, OneReturn, OutOfElse,
    Pull, PullOut, Rebase, Regroup, Reload, Repeat, Reuse, Sign, Swap, Turn, TwoReturns, Widen,
};

/// Moves on a statement.
const STATEMENT: &[Kind] = &[
    Invert, IntoElse, OutOfElse, InvertTail, LeaveEarly, OneReturn, TwoReturns, Both, Choose, First, Swap, Inline, Repeat, Pull, PullOut, Rebase, Turn, Fields,
    Reuse, Reload,
];
/// Moves on an expression.
const EXPRESSION: &[Kind] = &[Commute, Regroup, Edge, Flip];
/// Moves on a variable.
const VARIABLE: &[Kind] = &[Sign, Widen, Declare, Merge, Negate];

/// A move and where: a list of statements and a place in it, an expression, or a variable; and
/// which of several ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Move {
    pub kind: Kind,
    list: u32,
    at: u32,
    way: u32,
}

impl Move {
    /// The next way to do the same at the same place.
    #[must_use]
    pub fn next(self) -> Self {
        Self { way: self.way + 1, ..self }
    }
}

/// Every place a move could be, with how far into the function it is (0 to 1).
pub fn places(s: &Source) -> Vec<(Move, f32)> {
    let mut out = Vec::new();
    let mut lists: Vec<usize> = Vec::new();
    count_lists(&s.body, &mut lists);
    let all: usize = lists.iter().sum::<usize>().max(1);
    let mut before = 0;
    for (l, n) in lists.iter().enumerate() {
        for i in 0..*n {
            // Lists are in the order they start: near enough for choosing where to look.
            let far = (before + i) as f32 / all as f32;
            out.extend(STATEMENT.iter().map(|k| (Move { kind: *k, list: l as u32, at: i as u32, way: 0 }, far)));
        }
        before += n;
    }
    let mut n = 0u32;
    crate::tree::each_expr(&s.body, &mut |e| n += u32::from(matches!(e, Expr::Bin(..) | Expr::Choose(..))));
    for i in 0..n {
        out.extend(EXPRESSION.iter().map(|k| (Move { kind: *k, list: 0, at: i, way: 0 }, i as f32 / n as f32)));
    }
    for v in 0..s.vars.len() {
        out.extend(VARIABLE.iter().map(|k| (Move { kind: *k, list: 0, at: v as u32, way: 0 }, 0.5)));
    }
    out.push((Move { kind: Gives, list: 0, at: 0, way: 0 }, 1.0));
    out
}

fn count_lists(b: &[Stmt], out: &mut Vec<usize>) {
    out.push(b.len());
    for x in b.iter().flat_map(Stmt::bodies) {
        count_lists(x, out);
    }
}

/// What came of a move.
#[derive(Debug)]
pub enum Done {
    /// The changed source.
    Yes(Box<Source>),
    /// This way doesn't apply here; a later one may.
    Not,
    /// There are no more ways.
    Over,
}

/// Do a move on a copy.
pub fn apply(s: &Source, m: Move) -> Done {
    let mut c = s.clone();
    let way = m.way as usize;
    let done = match m.kind {
        Commute | Regroup | Edge | Flip => expression(&mut c, m.kind, m.at, way),
        Sign | Widen | Declare | Merge | Negate => variable(&mut c, m.kind, m.at as usize, way),
        Gives => gives(&mut c, way),
        k => {
            let facts = Facts::of(s);
            let mut body = std::mem::take(&mut c.body);
            let mut n = m.list;
            let r = in_list(&mut body, &mut n, true, &mut |b, last| statement(k, b, m.at as usize, way, last, &mut c, &facts)).flatten();
            c.body = body;
            r
        }
    };
    match done {
        Some(true) if c != *s => Done::Yes(Box::new(c)),
        Some(_) => Done::Not,
        None => Done::Over,
    }
}

/// Run `f` on the list of that number, telling it whether the function ends where the list does.
fn in_list<T>(b: &mut Vec<Stmt>, n: &mut u32, last: bool, f: &mut dyn FnMut(&mut Vec<Stmt>, bool) -> T) -> Option<T> {
    if *n == 0 {
        return Some(f(b, last));
    }
    *n -= 1;
    let len = b.len();
    for (i, s) in b.iter_mut().enumerate() {
        let ends = last && i + 1 == len && matches!(s, Stmt::If(..));
        for x in s.bodies_mut() {
            // The count goes on into every list, in the order `count_lists` has them.
            let r = in_list(x, n, ends, f);
            if r.is_some() {
                return r;
            }
        }
    }
    None
}

/// How often each variable is used and set.
struct Facts {
    uses: Vec<u32>,
    sets: Vec<u32>,
}

impl Facts {
    fn of(s: &Source) -> Self {
        let mut f = Self { uses: vec![0; s.vars.len()], sets: vec![0; s.vars.len()] };
        let mut lists: Vec<&Vec<Stmt>> = vec![&s.body];
        if let Whole::Constructor(p) = &s.whole {
            lists.extend(p.iter().map(|x| &x.1));
        }
        for l in lists {
            crate::tree::each_stmt(l, &mut |s| {
                if let Stmt::Set(v, _) = s
                    && let Some(n) = f.sets.get_mut(*v)
                {
                    *n += 1;
                }
                for e in s.exprs() {
                    e.each(&mut |e| {
                        if let Expr::Var(v) | Expr::Local(v, _) = e
                            && let Some(n) = f.uses.get_mut(*v)
                        {
                            *n += 1;
                        }
                    });
                }
            });
        }
        f
    }

    fn sets(&self, v: Var) -> u32 {
        self.sets.get(v).copied().unwrap_or(9)
    }

    fn uses(&self, v: Var) -> u32 {
        self.uses.get(v).copied().unwrap_or(9)
    }

    /// Whether what it's worked out from is the same all through.
    fn steady(&self, e: &Expr) -> bool {
        Effects::of_expr(e).reads.iter().all(|w| self.sets(*w) == 0)
    }
}

/// Memory something touches: what it's measured from, how far, and how much.
type Reach = (Expr, i64, u32);

/// What doing something reads and changes.
#[derive(Default)]
struct Effects {
    reads: BTreeSet<Var>,
    writes: BTreeSet<Var>,
    loads: Vec<Reach>,
    stores: Vec<Reach>,
    calls: bool,
    /// Goes somewhere else, or is where something else goes.
    leaves: bool,
}

fn reach(e: &Expr, size: u32) -> Reach {
    let (mut e, mut off) = (e, 0i64);
    loop {
        match e {
            Expr::Cast(t, x) if t.size() == 4 && !t.is_float() => e = x,
            Expr::Bin(Bin::Add, a, b) => match (&**a, &**b) {
                (x, Expr::Num(n, _)) | (Expr::Num(n, _), x) => {
                    off = off.wrapping_add(*n);
                    e = x;
                }
                _ => break,
            },
            Expr::Bin(Bin::Sub, a, b) => {
                let Expr::Num(n, _) = &**b else { break };
                off = off.wrapping_sub(*n);
                e = a;
            }
            _ => break,
        }
    }
    match e {
        Expr::Global(a) => (Expr::num(0), off + i64::from(*a), size),
        Expr::Local(v, o) => (Expr::Local(*v, 0), off + i64::from(*o), size),
        e => (e.clone(), off, size),
    }
}

fn apart((x, p, n): &Reach, (y, q, m): &Reach) -> bool {
    x == y && (p + i64::from(*n) <= *q || q + i64::from(*m) <= *p)
}

impl Effects {
    fn expr(&mut self, e: &Expr) {
        e.each(&mut |e| match e {
            Expr::Var(v) => {
                self.reads.insert(*v);
            }
            Expr::At(t, a) => self.loads.push(reach(a, t.size())),
            Expr::Call(_) | Expr::Made(..) => self.calls = true,
            _ => {}
        });
    }

    fn stmt(&mut self, s: &Stmt) {
        for e in s.exprs() {
            self.expr(e);
        }
        match s {
            Stmt::Set(v, _) => {
                self.writes.insert(*v);
            }
            Stmt::Store(t, a, ..) => self.stores.push(reach(a, t.size())),
            Stmt::CopyAll(n, a, b) => {
                self.stores.push(reach(a, *n));
                self.loads.push(reach(b, *n));
            }
            Stmt::Do(_) => {}
            Stmt::If(_, a, b) => a.iter().chain(b).for_each(|s| self.stmt(s)),
            _ => self.leaves = true,
        }
    }

    fn of(s: &Stmt) -> Self {
        let mut e = Self::default();
        e.stmt(s);
        e
    }

    fn of_expr(x: &Expr) -> Self {
        let mut e = Self::default();
        e.expr(x);
        e
    }

    /// Whether the two may be done in either order.
    fn free_of(&self, o: &Self) -> bool {
        let vars = |a: &Self, b: &Self| a.writes.iter().all(|v| !b.reads.contains(v) && !b.writes.contains(v));
        let memory = |a: &Self, b: &Self| a.stores.iter().all(|x| b.loads.iter().chain(&b.stores).all(|y| apart(x, y)));
        let touches = |a: &Self| a.calls || !a.loads.is_empty() || !a.stores.is_empty();
        !self.leaves
            && !o.leaves
            && vars(self, o)
            && vars(o, self)
            && memory(self, o)
            && memory(o, self)
            && !(self.calls && touches(o))
            && !(o.calls && touches(self))
    }

    /// Whether it only works something out from variables.
    fn pure(&self) -> bool {
        !self.calls && self.loads.is_empty()
    }
}

fn pure(e: &Expr) -> bool {
    Effects::of_expr(e).pure()
}

/// Whether control never comes out of the end.
fn leaves(b: &[Stmt]) -> bool {
    match b.last() {
        Some(Stmt::Return(_) | Stmt::Goto(_) | Stmt::Break | Stmt::Continue) => true,
        Some(Stmt::If(_, a, b)) => leaves(a) && leaves(b),
        _ => false,
    }
}

/// Whether something jumps into it, or it holds what must stay where it is.
fn fixed(b: &[Stmt]) -> bool {
    let mut x = false;
    crate::tree::each_stmt(b, &mut |s| x |= matches!(s, Stmt::Label(_) | Stmt::Mark(..)));
    x
}

/// What leaving is where the function ends.
fn end(s: &Source, last: bool) -> Option<Stmt> {
    (last && matches!(s.gives, None | Some(Ty::Void)) && matches!(s.whole, Whole::Plain)).then_some(Stmt::Return(None))
}

fn new_var(s: &mut Source, ty: Ty) -> Var {
    s.vars.push(Slot { role: Role::Local, ty });
    s.vars.len() - 1
}

fn is_local(s: &Source, v: Var) -> bool {
    matches!(s.vars.get(v), Some(Slot { role: Role::Local, .. }))
}

fn uses(e: &Expr, v: Var) -> bool {
    let mut x = false;
    e.each(&mut |e| x |= matches!(e, Expr::Var(w) | Expr::Local(w, _) if *w == v));
    x
}

fn calls(e: &Expr) -> usize {
    let mut n = 0;
    e.each(&mut |e| n += usize::from(matches!(e, Expr::Call(_) | Expr::Made(..))));
    n
}

/// Every part that's worked out whatever happens.
fn always(e: &Expr, f: &mut dyn FnMut(&Expr)) {
    f(e);
    match e {
        Expr::Bin(Bin::Both | Bin::Either, a, _) | Expr::Choose(a, ..) => always(a, f),
        e => e.parts().into_iter().for_each(|p| always(p, f)),
    }
}

/// Whether nothing the statement does could come before it works out the variable.
fn first_there(s: &Stmt, v: Var) -> bool {
    let (mut there, mut with, mut all) = (false, 0, 0);
    for e in s.exprs() {
        always(e, &mut |x| there |= *x == Expr::Var(v));
        e.each(&mut |x| {
            if matches!(x, Expr::Call(_) | Expr::Made(..)) {
                all += 1;
                with += usize::from(uses(x, v));
            }
        });
    }
    there && all == with
}

/// Whether a `continue` in it belongs to it.
fn goes_on(b: &[Stmt]) -> bool {
    b.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::Loop(..) => false,
        s => s.bodies().into_iter().any(|b| goes_on(b)),
    })
}

fn replace(b: &mut Vec<Stmt>, from: &Expr, to: &Expr) {
    crate::tree::each_expr_mut(b, &mut |x| {
        if x == from {
            *x = to.clone();
        }
    });
}

/// `Some(true)` when done, `Some(false)` when this way doesn't apply, `None` when no way is left.
fn statement(k: Kind, b: &mut Vec<Stmt>, i: usize, way: usize, last: bool, s: &mut Source, f: &Facts) -> Option<bool> {
    if i >= b.len() {
        return None;
    }
    match k {
        Swap => swap(b, i, way),
        Pull => pull(b, i, way, s),
        PullOut => pull_out(b, i, way, s, f),
        Both => both(b, i, way),
        Choose => choose(b, i, way),
        Turn => turn(b, i, way),
        Fields => fields(b, i, way, s),
        Reuse => reuse(b, i, way, s, f),
        _ if way > 0 => None,
        First => first(b, i),
        Inline => inline(b, i, s, f),
        Repeat => repeat(b, i, s, f),
        Reload => reload(b, i, f),
        Rebase => rebase(b, i, f),
        _ => branch(k, b, i, last, s),
    }
}

/// Moves that change which side of a branch comes first and where it goes.
fn branch(k: Kind, b: &mut Vec<Stmt>, i: usize, last: bool, s: &mut Source) -> Option<bool> {
    let Stmt::If(c, x, y) = b.get_mut(i)? else { return None };
    let (yes, no) = (leaves(x), leaves(y));
    match k {
        Invert => {
            if x.is_empty() || y.is_empty() {
                return None;
            }
            std::mem::swap(x, y);
            *c = std::mem::replace(c, Expr::num(0)).opposite();
        }
        IntoElse => {
            if !yes || !y.is_empty() || i + 1 >= b.len() || fixed(&b[i + 1..]) {
                return None;
            }
            let rest = b.split_off(i + 1);
            if let Some(Stmt::If(_, _, y)) = b.last_mut() {
                *y = rest;
            }
        }
        OutOfElse => {
            if y.is_empty() || !(yes || no) {
                return None;
            }
            let Stmt::If(c, x, y) = b.remove(i) else { return None };
            let (c, x, y) = if yes { (c, x, y) } else { (c.opposite(), y, x) };
            b.insert(i, Stmt::If(c, x, Vec::new()));
            b.splice(i + 1..=i, y);
        }
        InvertTail => {
            if !yes || !y.is_empty() || i + 1 >= b.len() || fixed(&b[i + 1..]) {
                return None;
            }
            let mut rest = b.split_off(i + 1);
            if !leaves(&rest) {
                rest.push(end(s, last)?);
            }
            let Some(Stmt::If(c, x, _)) = b.pop() else { return None };
            b.push(Stmt::If(c.opposite(), rest, Vec::new()));
            b.extend(x);
        }
        LeaveEarly => {
            if !y.is_empty() {
                return None;
            }
            let out = match b.get(i + 1) {
                Some(Stmt::Return(r)) if r.iter().all(|e| calls(e) == 0) => Stmt::Return(r.clone()),
                Some(s @ (Stmt::Break | Stmt::Continue)) => s.clone(),
                None => end(s, last)?,
                _ => return None,
            };
            let Stmt::If(c, x, _) = b.remove(i) else { return None };
            b.insert(i, Stmt::If(c.opposite(), vec![out], Vec::new()));
            b.splice(i + 1..=i, x);
        }
        OneReturn => {
            if !y.is_empty() || !matches!(x.last(), Some(Stmt::Return(Some(_)))) || !matches!(b.get(i + 1), Some(Stmt::Return(Some(_)))) {
                return None;
            }
            let v = new_var(s, s.gives.filter(|t| *t != Ty::Void)?);
            let Stmt::Return(Some(r)) = b.remove(i + 1) else { return None };
            if let Stmt::If(_, x, y) = &mut b[i] {
                if let Some(Stmt::Return(Some(e))) = x.pop() {
                    x.push(Stmt::Set(v, e));
                }
                y.push(Stmt::Set(v, r));
            }
            b.insert(i + 1, Stmt::Return(Some(Expr::Var(v))));
        }
        TwoReturns => {
            let other = !y.is_empty();
            let set = if let Some(Stmt::Set(w, _)) = x.last() { *w } else { return None };
            if !matches!(b.get(i + 1), Some(Stmt::Return(Some(Expr::Var(v)))) if *v == set) {
                return None;
            }
            if let Stmt::If(_, x, y) = &mut b[i] {
                if let Some(Stmt::Set(_, e)) = x.pop() {
                    x.push(Stmt::Return(Some(e)));
                }
                if other {
                    y.push(Stmt::Return(Some(Expr::Var(set))));
                }
            }
            if other {
                b.truncate(i + 1);
            }
        }
        _ => return None,
    }
    Some(true)
}

fn both(b: &mut Vec<Stmt>, i: usize, way: usize) -> Option<bool> {
    match (way, &b[i]) {
        (0, Stmt::If(_, x, y)) if y.is_empty() && matches!(&x[..], [Stmt::If(_, _, z)] if z.is_empty()) => {
            let Stmt::If(a, mut x, _) = b.remove(i) else { return None };
            let Some(Stmt::If(c, z, _)) = x.pop() else { return None };
            b.insert(i, Stmt::If(Expr::bin(Bin::Both, a, c), z, Vec::new()));
        }
        (1, Stmt::If(Expr::Bin(Bin::Both, ..), _, y)) if y.is_empty() => {
            let Stmt::If(Expr::Bin(_, a, c), x, _) = b.remove(i) else { return None };
            b.insert(i, Stmt::If(*a, vec![Stmt::If(*c, x, Vec::new())], Vec::new()));
        }
        // `if (a) leave; if (b) leave;`
        (2, Stmt::If(Expr::Bin(Bin::Either, ..), x, y)) if y.is_empty() && leaves(x) && x.len() == 1 => {
            let Stmt::If(Expr::Bin(_, a, c), x, _) = b.remove(i) else { return None };
            b.insert(i, Stmt::If(*c, x.clone(), Vec::new()));
            b.insert(i, Stmt::If(*a, x, Vec::new()));
        }
        (3, Stmt::If(_, x, y)) if y.is_empty() && leaves(x) && matches!(b.get(i + 1), Some(Stmt::If(_, z, w)) if w.is_empty() && z == x) => {
            let (Stmt::If(a, x, _), Stmt::If(c, ..)) = (b.remove(i), b.remove(i)) else { return None };
            b.insert(i, Stmt::If(Expr::bin(Bin::Either, a, c), x, Vec::new()));
        }
        (0..=3, Stmt::If(..)) => return Some(false),
        _ => return None,
    }
    Some(true)
}

fn choose(b: &mut Vec<Stmt>, i: usize, way: usize) -> Option<bool> {
    let pick = |c: Expr, p: Expr, q: Expr| Expr::Choose(Box::new(c), Box::new(p), Box::new(q));
    match (way, &b[i]) {
        (0, Stmt::If(_, x, y)) if matches!((&x[..], &y[..]), ([Stmt::Set(v, _)], [Stmt::Set(w, _)]) if v == w) => {
            let Stmt::If(c, mut x, mut y) = b.remove(i) else { return None };
            let (Some(Stmt::Set(v, p)), Some(Stmt::Set(_, q))) = (x.pop(), y.pop()) else { return None };
            b.insert(i, Stmt::Set(v, pick(c, p, q)));
        }
        (1, Stmt::Set(_, Expr::Choose(..))) => {
            let Stmt::Set(v, Expr::Choose(c, p, q)) = b.remove(i) else { return None };
            b.insert(i, Stmt::If(*c, vec![Stmt::Set(v, *p)], vec![Stmt::Set(v, *q)]));
        }
        (2, Stmt::Return(Some(Expr::Choose(..)))) => {
            let Stmt::Return(Some(Expr::Choose(c, p, q))) = b.remove(i) else { return None };
            b.insert(i, Stmt::Return(Some(*q)));
            b.insert(i, Stmt::If(*c, vec![Stmt::Return(Some(*p))], Vec::new()));
        }
        (3, Stmt::If(_, x, y)) if y.is_empty() && matches!(&x[..], [Stmt::Return(Some(_))]) && matches!(b.get(i + 1), Some(Stmt::Return(Some(_)))) => {
            let (Stmt::If(c, mut x, _), Stmt::Return(Some(q))) = (b.remove(i), b.remove(i)) else { return None };
            let Some(Stmt::Return(Some(p))) = x.pop() else { return None };
            b.insert(i, Stmt::Return(Some(pick(c, p, q))));
        }
        // The same place in memory on both sides.
        (4, Stmt::If(_, x, y)) if matches!((&x[..], &y[..]), ([Stmt::Store(t, p, ..)], [Stmt::Store(u, q, ..)]) if t == u && p == q && pure(p)) => {
            let Stmt::If(c, mut x, mut y) = b.remove(i) else { return None };
            let (Some(Stmt::Store(t, p, v, n)), Some(Stmt::Store(_, _, w, _))) = (x.pop(), y.pop()) else { return None };
            b.insert(i, Stmt::Store(t, p, pick(c, v, w), n));
        }
        (0..=4, Stmt::If(..) | Stmt::Set(..) | Stmt::Return(_)) => return Some(false),
        _ => return None,
    }
    Some(true)
}

fn first(b: &mut Vec<Stmt>, i: usize) -> Option<bool> {
    // The other way: into the `else`.
    if let (Stmt::Set(v, _), Some(Stmt::If(c, x, y))) = (&b[i], b.get(i + 1)) {
        let test = Effects::of_expr(c);
        if !y.is_empty() || uses(c, *v) || !matches!(&x[..], [Stmt::Set(w, e)] if w == v && !uses(e, *v)) || !Effects::of(&b[i]).free_of(&test) {
            return None;
        }
        let set = b.remove(i);
        if let Stmt::If(_, _, y) = &mut b[i] {
            y.push(set);
        }
        return Some(true);
    }
    let Stmt::If(c, x, y) = &b[i] else { return None };
    let [Stmt::Set(v, e)] = &y[..] else { return None };
    if !pure(e)
        || uses(c, *v)
        || !matches!(x.last(), Some(Stmt::Set(w, _)) if w == v)
        || x.iter().any(|s| !s.bodies().is_empty() || s.exprs().iter().any(|e| uses(e, *v)))
    {
        return None;
    }
    let set = Stmt::Set(*v, e.clone());
    if let Stmt::If(_, _, y) = &mut b[i] {
        y.clear();
    }
    b.insert(i, set);
    Some(true)
}

fn swap(b: &mut Vec<Stmt>, i: usize, way: usize) -> Option<bool> {
    // Further away with each way.
    let j = i + 1 + way;
    if way > 3 || j >= b.len() {
        return None;
    }
    let moved = Effects::of(&b[i]);
    if !b[i + 1..=j].iter().all(|s| moved.free_of(&Effects::of(s))) {
        return None;
    }
    let x = b.remove(i);
    b.insert(j, x);
    Some(true)
}

fn inline(b: &mut Vec<Stmt>, i: usize, s: &Source, f: &Facts) -> Option<bool> {
    let Stmt::Set(v, e) = &b[i] else { return None };
    let (v, e) = (*v, e.clone());
    if f.uses(v) != 1 || f.sets(v) != 1 || !is_local(s, v) {
        return None;
    }
    let does = Effects::of_expr(&e);
    let mut j = i + 1;
    while !b.get(j)?.exprs().iter().any(|e| uses(e, v)) {
        if !does.free_of(&Effects::of(&b[j])) {
            return None;
        }
        j += 1;
    }
    // A loop's test is done again each time.
    if matches!(b[j], Stmt::Loop(..)) || (!does.pure() && !first_there(&b[j], v)) {
        return None;
    }
    // What kept it to its type stays.
    let ty = s.vars.get(v)?.ty;
    let e = if e.ty(&s.vars) == ty || (ty.size() == 4 && !ty.is_float()) { e } else { Expr::cast(ty, e) };
    for x in b[j].exprs_mut() {
        x.each_mut(&mut |x| {
            if *x == Expr::Var(v) {
                *x = e.clone();
            }
        });
    }
    b.remove(i);
    Some(true)
}

fn repeat(b: &mut Vec<Stmt>, i: usize, s: &Source, f: &Facts) -> Option<bool> {
    let Stmt::Set(v, e) = &b[i] else { return None };
    let (v, e) = (*v, e.clone());
    if f.sets(v) != 1 || f.uses(v) < 2 || !is_local(s, v) || !pure(&e) || !f.steady(&e) || s.vars.get(v)?.ty.size() != 4 {
        return None;
    }
    // Only when every use is after it here or inside what's after it.
    let mut n = 0;
    crate::tree::each_expr(&b[i + 1..], &mut |x| n += u32::from(*x == Expr::Var(v)));
    if n != f.uses(v) {
        return None;
    }
    b.remove(i);
    replace(b, &Expr::Var(v), &e);
    Some(true)
}

fn pull(b: &mut Vec<Stmt>, i: usize, way: usize, s: &mut Source) -> Option<bool> {
    if matches!(b[i], Stmt::Loop(..)) {
        return None;
    }
    let mut found: Vec<Expr> = Vec::new();
    let many: usize = b[i].exprs().iter().map(|e| calls(e)).sum();
    for e in b[i].exprs() {
        always(e, &mut |x| {
            let ok = match x {
                Expr::At(..) | Expr::Bin(..) | Expr::Un(..) => pure(x) || many == calls(x),
                Expr::Call(c) => c.gives != Ty::Void && many == calls(x),
                Expr::Global(_) | Expr::Local(..) | Expr::Func(_) => true,
                _ => false,
            };
            if ok && !found.contains(x) {
                found.push(x.clone());
            }
        });
    }
    let e = found.get(way)?.clone();
    if matches!(&b[i], Stmt::Set(_, x) | Stmt::Do(x) if *x == e) {
        return Some(false);
    }
    let v = new_var(s, Some(e.ty(&s.vars)).filter(|t| *t != Ty::Void)?);
    for x in b[i].exprs_mut() {
        x.each_mut(&mut |x| {
            if *x == e {
                *x = Expr::Var(v);
            }
        });
    }
    b.insert(i, Stmt::Set(v, e));
    Some(true)
}

fn pull_out(b: &mut Vec<Stmt>, i: usize, way: usize, s: &mut Source, f: &Facts) -> Option<bool> {
    if !matches!(b[i], Stmt::If(..) | Stmt::Loop(..)) {
        return None;
    }
    let mut found: Vec<Expr> = Vec::new();
    let mut inside = BTreeSet::new();
    for l in b[i].bodies() {
        crate::tree::each_expr(l, &mut |x| {
            if matches!(x, Expr::Bin(Bin::Add | Bin::Sub, ..) | Expr::Global(_) | Expr::Local(..)) && pure(x) && !found.contains(x) {
                found.push(x.clone());
            }
        });
        crate::tree::each_stmt(l, &mut |s| {
            if let Stmt::Set(v, _) = s {
                inside.insert(*v);
            }
        });
    }
    let e = found.get(way)?.clone();
    // What it's worked out from has to be known by now.
    if Effects::of_expr(&e).reads.iter().any(|v| inside.contains(v) || f.sets(*v) > 1) {
        return Some(false);
    }
    let v = new_var(s, INT);
    let mut whole = vec![b.remove(i)];
    replace(&mut whole, &e, &Expr::Var(v));
    b.splice(i..i, whole);
    b.insert(i, Stmt::Set(v, e));
    Some(true)
}

fn rebase(b: &mut Vec<Stmt>, i: usize, f: &Facts) -> Option<bool> {
    let Stmt::Set(v, e) = &b[i] else { return None };
    let v = *v;
    let (base, off, _) = reach(e, 0);
    if f.sets(v) != 1 || matches!(base, Expr::Num(..)) || !pure(&base) || !f.steady(&base) {
        return None;
    }
    let mut rest = b.split_off(i + 1);
    let near = |a: &mut Expr| {
        let (o, far, _) = reach(a, 0);
        if o == base {
            *a = if far == off { Expr::Var(v) } else { Expr::bin(Bin::Add, Expr::Var(v), Expr::num(far - off)) };
        }
    };
    crate::tree::each_expr_mut(&mut rest, &mut |x| {
        if let Expr::At(_, a) = x {
            near(a);
        }
    });
    crate::tree::each_body_mut(&mut rest, &mut |l| {
        for s in l {
            if let Stmt::Store(_, a, ..) = s {
                near(a);
            }
        }
    });
    b.extend(rest);
    Some(true)
}

fn turn(b: &mut Vec<Stmt>, i: usize, way: usize) -> Option<bool> {
    match (way, &b[i]) {
        (0, Stmt::Loop(Loop::While, c, x)) if !goes_on(x) => {
            let (c, x) = (c.clone(), x.clone());
            b[i] = Stmt::If(c.clone(), vec![Stmt::Loop(Loop::Do, c, x)], Vec::new());
        }
        (1, Stmt::If(c, x, y)) if y.is_empty() && matches!(&x[..], [Stmt::Loop(Loop::Do, d, _)] if d == c) => {
            let Stmt::If(_, mut x, _) = b.remove(i) else { return None };
            let Some(Stmt::Loop(_, c, x)) = x.pop() else { return None };
            b.insert(i, Stmt::Loop(Loop::While, c, x));
        }
        (2, Stmt::Loop(Loop::Forever, _, x)) if matches!(x.first(), Some(Stmt::If(_, y, z)) if z.is_empty() && matches!(&y[..], [Stmt::Break])) => {
            let Stmt::Loop(_, _, mut x) = b.remove(i) else { return None };
            let Stmt::If(c, ..) = x.remove(0) else { return None };
            b.insert(i, Stmt::Loop(Loop::While, c.opposite(), x));
        }
        (3, Stmt::Loop(Loop::While, ..)) => {
            let Stmt::Loop(_, c, mut x) = b.remove(i) else { return None };
            x.insert(0, Stmt::If(c.opposite(), vec![Stmt::Break], Vec::new()));
            b.insert(i, Stmt::Loop(Loop::Forever, Expr::num(1), x));
        }
        // The last test of a loop skips the rest of it.
        (4, Stmt::Loop(_, _, x)) if matches!(x.last(), Some(Stmt::If(_, _, z)) if z.is_empty()) => {
            let Stmt::Loop(_, _, x) = &mut b[i] else { return None };
            let Some(Stmt::If(c, y, _)) = x.pop() else { return None };
            x.push(Stmt::If(c.opposite(), vec![Stmt::Continue], Vec::new()));
            x.extend(y);
        }
        // `if (0 < n) { i = 0; do … while (i < n) }`: a `for` whose first test was worked out.
        (5, Stmt::If(c, x, y)) if y.is_empty() && matches!(x.last(), Some(Stmt::Loop(Loop::Do, d, _)) if starts(&x[..x.len() - 1], c, d)) => {
            let Stmt::If(_, mut x, _) = b.remove(i) else { return None };
            let Some(Stmt::Loop(_, c, body)) = x.pop() else { return None };
            x.push(Stmt::Loop(Loop::While, c, body));
            b.splice(i..i, x);
        }
        // The same with the counter set before.
        (6, Stmt::If(c, x, y)) if y.is_empty() && matches!(&x[..], [Stmt::Loop(Loop::Do, d, _)] if starts(&b[..i], c, d)) => {
            let Stmt::If(_, mut x, _) = b.remove(i) else { return None };
            let Some(Stmt::Loop(_, c, body)) = x.pop() else { return None };
            b.insert(i, Stmt::Loop(Loop::While, c, body));
        }
        (0..=6, Stmt::Loop(..) | Stmt::If(..)) => return Some(false),
        _ => return None,
    }
    Some(true)
}

/// Whether a loop's test comes to `c` with the variables as the statements before set them.
fn starts(before: &[Stmt], c: &Expr, test: &Expr) -> bool {
    let mut t = test.clone();
    let mut any = false;
    for s in before.iter().rev().take(4) {
        let Stmt::Set(v, e) = s else { break };
        if matches!(e, Expr::Num(..)) && uses(&t, *v) {
            any = true;
            t.each_mut(&mut |x| {
                if *x == Expr::Var(*v) {
                    *x = e.clone();
                }
            });
        }
    }
    let turned = if let Expr::Bin(o, a, b) = &t { Expr::Bin(o.swapped(), b.clone(), a.clone()) } else { t.clone() };
    any && (t == *c || turned == *c)
}

fn reuse(b: &mut Vec<Stmt>, i: usize, way: usize, s: &Source, f: &Facts) -> Option<bool> {
    if matches!(b[i], Stmt::Loop(..)) {
        return None;
    }
    let mut found: Vec<(Var, Expr)> = Vec::new();
    for e in b[i].exprs() {
        always(e, &mut |x| {
            if !matches!(x, Expr::Bin(..) | Expr::Un(..) | Expr::At(..)) || calls(x) > 0 {
                return;
            }
            x.each(&mut |v| {
                if let Expr::Var(v) = v
                    && *x != Expr::Var(*v)
                    && !found.iter().any(|y| y.0 == *v && y.1 == *x)
                {
                    found.push((*v, x.clone()));
                }
            });
        });
    }
    let (v, e) = found.get(way)?.clone();
    let slot = s.vars.get(v)?;
    // Set once, before here in the same list, and after here only ever used in this expression.
    let mine = slot.role == Role::Local && f.sets(v) == 1 && b[..i].iter().any(|s| matches!(s, Stmt::Set(w, _) if *w == v));
    if !mine || e.ty(&s.vars).size() != slot.ty.size() || e.ty(&s.vars).is_float() != slot.ty.is_float() {
        return Some(false);
    }
    let (mut all, mut inside) = (0, 0);
    let per = {
        let mut n = 0;
        e.each(&mut |x| n += usize::from(*x == Expr::Var(v)));
        n
    };
    crate::tree::each_expr(&b[i..], &mut |x| {
        all += usize::from(*x == Expr::Var(v));
        inside += per * usize::from(*x == e);
    });
    let before: usize = b[..i]
        .iter()
        .map(|s| {
            let mut n = 0;
            crate::tree::each_expr(std::slice::from_ref(s), &mut |x| n += usize::from(*x == Expr::Var(v)));
            n
        })
        .sum();
    if all != inside || all + before != f.uses(v) as usize || (!pure(&e) && all > per) {
        return Some(false);
    }
    let mut rest = b.split_off(i);
    replace(&mut rest, &e, &Expr::Var(v));
    b.push(Stmt::Set(v, e));
    b.extend(rest);
    Some(true)
}

fn reload(b: &mut Vec<Stmt>, i: usize, f: &Facts) -> Option<bool> {
    let (Stmt::Set(v, e), Some(Stmt::Store(t, a, Expr::Var(w), n)), Some(next)) = (&b[i], b.get(i + 1), b.get(i + 2)) else { return None };
    let (v, e, t, a, n) = (*v, e.clone(), *t, a.clone(), *n);
    let mut there = 0;
    next.exprs().iter().for_each(|x| x.each(&mut |x| there += u32::from(*x == Expr::Var(v))));
    if *w != v || f.sets(v) != 1 || there == 0 || there + 1 != f.uses(v) || uses(&a, v) || matches!(next, Stmt::Loop(..)) {
        return None;
    }
    b[i + 1] = Stmt::Store(t, a.clone(), e, n);
    for x in b[i + 2].exprs_mut() {
        x.each_mut(&mut |x| {
            if *x == Expr::Var(v) {
                *x = Expr::At(t, Box::new(a.clone()));
            }
        });
    }
    b.remove(i);
    Some(true)
}

fn fields(b: &mut Vec<Stmt>, i: usize, way: usize, s: &mut Source) -> Option<bool> {
    let Stmt::CopyAll(n, p, q) = &b[i] else { return None };
    let (n, mut p, mut q) = (*n, p.clone(), q.clone());
    if way > 2 || n % 4 != 0 || n > 64 || !pure(&p) || !pure(&q) {
        return None;
    }
    let mut new = Vec::new();
    if way != 1 {
        let v = new_var(s, INT);
        new.push(Stmt::Set(v, q));
        q = Expr::Var(v);
    }
    if way == 0 {
        let v = new_var(s, INT);
        new.push(Stmt::Set(v, p));
        p = Expr::Var(v);
    }
    let at = |e: &Expr, k: u32| if k == 0 { e.clone() } else { Expr::bin(Bin::Add, e.clone(), Expr::num(i64::from(k))) };
    for k in (0..n).step_by(4) {
        new.push(Stmt::Store(INT, at(&p, k), Expr::At(INT, Box::new(at(&q, k))), 0));
    }
    b.splice(i..=i, new);
    Some(true)
}

fn expression(s: &mut Source, k: Kind, n: u32, way: usize) -> Option<bool> {
    let (mut at, mut done) = (0, None);
    let vars = std::mem::take(&mut s.vars);
    crate::tree::each_expr_mut(&mut s.body, &mut |e| {
        if matches!(e, Expr::Bin(..) | Expr::Choose(..)) {
            at += 1;
            if at == n + 1 {
                done = operate(e, k, way, &vars);
            }
        }
    });
    s.vars = vars;
    done
}

fn operate(e: &mut Expr, k: Kind, way: usize, vars: &[Slot]) -> Option<bool> {
    if let Expr::Choose(c, a, b) = e {
        if k != Flip || way > 1 {
            return None;
        }
        if way == 1 {
            // `c ? 1 : 0` is the condition itself.
            if !matches!((&**a, &**b), (Expr::Num(1, _), Expr::Num(0, _))) {
                return None;
            }
            *e = Expr::Cast(INT, c.clone());
            return Some(true);
        }
        std::mem::swap(a, b);
        **c = std::mem::replace(&mut **c, Expr::num(0)).opposite();
        return Some(true);
    }
    let float = e.parts().iter().any(|p| p.ty(vars).is_float());
    let Expr::Bin(o, a, b) = e else { return None };
    match k {
        Commute if way == 0 => {
            // The two sides may be worked out in either order, unless both do something.
            let constant = matches!(**b, Expr::Num(..)) && !o.compares();
            if constant || !(crate::print::commutes(*o) || o.compares()) || (calls(a) > 0 && calls(b) > 0) {
                return None;
            }
            std::mem::swap(a, b);
            *o = o.swapped();
        }
        Regroup if way < 3 && !float && matches!(o, Bin::Add | Bin::Mul | Bin::And | Bin::Or | Bin::Xor) => {
            let o = *o;
            let inner = |e: &Expr| matches!(e, Expr::Bin(p, ..) if *p == o);
            let take = |e: &mut Expr| std::mem::replace(e, Expr::num(0));
            if !inner(if way < 2 { a } else { b }) {
                return Some(false);
            }
            let (a, b) = (take(a), take(b));
            *e = match (way, a, b) {
                (0, Expr::Bin(_, x, y), c) => Expr::bin(o, *x, Expr::bin(o, *y, c)),
                (1, Expr::Bin(_, x, y), c) => Expr::bin(o, Expr::bin(o, *x, c), *y),
                (_, c, Expr::Bin(_, x, y)) => Expr::bin(o, Expr::bin(o, c, *x), *y),
                (_, a, b) => Expr::bin(o, a, b),
            };
        }
        Edge if way == 0 && !float => {
            let signed = matches!(a.ty(vars), Ty::Int(_, true));
            let Expr::Num(n, _) = &mut **b else { return None };
            let (to, by) = match o {
                Bin::Lt => (Bin::Le, -1),
                Bin::Ge => (Bin::Gt, -1),
                Bin::Le => (Bin::Lt, 1),
                Bin::Gt => (Bin::Ge, 1),
                _ => return None,
            };
            let m = *n + by;
            if *n < i64::from(i32::MIN) || *n > i64::from(i32::MAX) || m < i64::from(i32::MIN) || m > i64::from(i32::MAX) || (!signed && (*n < 0 || m < 0)) {
                return None;
            }
            (*o, *n) = (to, m);
        }
        _ => return None,
    }
    Some(true)
}

fn renamed(s: &mut Source, f: &dyn Fn(Var) -> Var) {
    let go = |b: &mut Vec<Stmt>| {
        crate::tree::each_body_mut(b, &mut |l| {
            for s in l {
                if let Stmt::Set(v, _) = s {
                    *v = f(*v);
                }
                for e in s.exprs_mut() {
                    e.each_mut(&mut |e| {
                        if let Expr::Var(v) | Expr::Local(v, _) = e {
                            *v = f(*v);
                        }
                    });
                }
            }
        });
    };
    go(&mut s.body);
    if let Whole::Constructor(p) = &mut s.whole {
        p.iter_mut().for_each(|x| go(&mut x.1));
    }
}

fn variable(s: &mut Source, k: Kind, v: Var, way: usize) -> Option<bool> {
    let slot = s.vars.get(v)?.clone();
    match (k, slot.ty) {
        (Sign, Ty::Int(4, signed)) if way == 0 && !matches!(slot.role, Role::Object(_)) => {
            // Only where its sign says nothing.
            let mut matters = false;
            crate::tree::each_expr(&s.body, &mut |e| match e {
                Expr::Bin(Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge | Bin::Div | Bin::Rem, a, b) => matters |= uses(a, v) || uses(b, v),
                Expr::Bin(Bin::Shr, a, _) => matters |= uses(a, v),
                Expr::Cast(t, a) => matters |= (t.is_float() || t.size() > 4) && uses(a, v),
                _ => {}
            });
            if matters {
                return None;
            }
            s.vars[v].ty = Ty::Int(4, !signed);
        }
        (Widen, ty @ Ty::Int(1 | 2, _)) if way == 0 && slot.role == Role::Local => {
            s.vars[v].ty = INT;
            crate::tree::each_body_mut(&mut s.body, &mut |l| {
                for x in l {
                    if let Stmt::Set(w, e) = x
                        && *w == v
                    {
                        *e = Expr::Cast(ty, Box::new(std::mem::replace(e, Expr::num(0))));
                    }
                }
            });
        }
        (Negate, Ty::Bool) if way == 0 && slot.role == Role::Local => {
            crate::tree::each_expr_mut(&mut s.body, &mut |e| {
                if *e == Expr::Var(v) {
                    *e = Expr::Var(v).opposite();
                } else if matches!(e, Expr::Un(crate::tree::Un::No, x) if matches!(&**x, Expr::Un(crate::tree::Un::No, _))) {
                    *e = std::mem::replace(e, Expr::num(0)).opposite().opposite();
                }
            });
            crate::tree::each_body_mut(&mut s.body, &mut |l| {
                for x in l {
                    if let Stmt::Set(w, e) = x
                        && *w == v
                    {
                        *e = std::mem::replace(e, Expr::num(0)).opposite();
                    }
                }
            });
        }
        (Declare, _) => {
            // With each of the next few.
            let w = v + 1 + way;
            if way > 3 || w >= s.vars.len() {
                return None;
            }
            let held = |x: Var| s.things.values().any(|t| matches!(t.at, crate::tree::Where::Local(y) | crate::tree::Where::Param(y) if y == x));
            if [v, w].iter().any(|x| matches!(s.vars[*x].role, Role::Param(_)) || held(*x)) {
                return Some(false);
            }
            s.vars.swap(v, w);
            renamed(s, &|x| {
                if x == v {
                    w
                } else if x == w {
                    v
                } else {
                    x
                }
            });
        }
        (Merge, _) => {
            let w = way;
            if w >= s.vars.len() || way > 40 || matches!(slot.role, Role::Object(_)) {
                return None;
            }
            if w == v || !is_local(s, w) || s.vars[w].ty != slot.ty || !done_before(&s.body, v, w) {
                return Some(false);
            }
            renamed(s, &|x| if x == w { v } else { x });
        }
        _ => return None,
    }
    Some(true)
}

/// Whether `v` is done with before `w` starts, and neither is in a loop.
fn done_before(b: &[Stmt], v: Var, w: Var) -> bool {
    let (mut n, mut end, mut start, mut loops) = (0, 0, usize::MAX, false);
    look(b, false, &mut |x, inside| {
        n += 2;
        let reads = |v| x.exprs().iter().any(|e| uses(e, v));
        let sets = |v| matches!(x, Stmt::Set(t, _) if *t == v);
        // In one statement, what's read is read before what's set: `w = v + 1`.
        for (t, set) in [(reads(v), false), (sets(v), true)] {
            if t {
                end = n + usize::from(set);
                loops |= inside;
            }
        }
        for (t, set) in [(sets(w), true), (reads(w), false)] {
            if t {
                start = start.min(n + usize::from(set));
                loops |= inside;
            }
        }
        loops |= matches!(x, Stmt::Goto(_) | Stmt::Label(_));
    });
    !loops && end > 0 && start != usize::MAX && start > end
}

fn look(b: &[Stmt], inside: bool, f: &mut dyn FnMut(&Stmt, bool)) {
    for s in b {
        let inside = inside || matches!(s, Stmt::Loop(..));
        f(s, inside);
        for x in s.bodies() {
            look(x, inside, f);
        }
    }
}

fn gives(s: &mut Source, way: usize) -> Option<bool> {
    let others: &[Ty] = match s.gives? {
        Ty::Int(1, _) => &[Ty::Bool, Ty::Int(1, false)],
        Ty::Bool => &[Ty::Int(1, true)],
        Ty::Int(4, true) => &[Ty::Int(4, false)],
        _ => &[],
    };
    s.gives = Some(*others.get(way)?);
    Some(true)
}

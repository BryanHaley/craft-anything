//! Structures that functions give back.
//!
//! One bigger than two registers comes back in room its caller made: the address of that is the
//! first argument, and what's in eax at the end. Written with a variable for the room, a caller has
//! those in other places on its stack than when each is what the call gives.

use crate::tree::{Expr, PLAIN, Role, Source, Stmt, Ty, Var, Where, Who, Whole, each_body_mut, each_expr, each_stmt};
use std::collections::BTreeMap;

fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Cast(t, x) if t.size() == 4 && !t.is_float() => bare(x),
        e => e,
    }
}

/// How far from what a variable points to an address is.
fn from(e: &Expr, v: Var) -> Option<u32> {
    match bare(e) {
        Expr::Var(w) if *w == v => Some(0),
        Expr::Bin(crate::tree::Bin::Add, a, n) if *bare(a) == Expr::Var(v) => match **n {
            Expr::Num(n, _) => u32::try_from(n).ok(),
            _ => None,
        },
        _ => None,
    }
}

/// How many bytes of a structure the function gives back in room its caller made, if it does.
fn gives(s: &Source) -> Option<u32> {
    let Some((_, Some(p))) = s.params.first() else { return None };
    let (p, mut returns, mut written, mut starts) = (*p, 0, 0, false);
    let mut all = !s.object && s.whole == Whole::Plain;
    each_stmt(&s.body, &mut |x| match x {
        Stmt::Set(v, _) => all &= *v != p,
        Stmt::Return(e) => {
            returns += 1;
            all &= e.as_ref().is_some_and(|e| *bare(e) == Expr::Var(p));
        }
        Stmt::CopyAll(n, to, _) => {
            if let Some(o) = from(to, p) {
                (written, starts) = (written.max(o + n), starts | (o == 0));
            }
        }
        Stmt::Store(t, to, ..) => {
            if let Some(o) = from(to, p) {
                (written, starts) = (written.max(o + t.size()), starts | (o == 0));
            }
        }
        _ => {}
    });
    // What it had before isn't looked at: it's room, and nothing yet.
    each_expr(&s.body, &mut |e| {
        if let Expr::At(_, a) = e {
            all &= from(a, p).is_none();
        }
    });
    (all && returns > 0 && starts && written > 8).then_some(written)
}

/// The functions that give back a structure, and its size.
pub fn all(sources: &[Source]) -> BTreeMap<u32, u32> {
    sources.iter().filter_map(|s| Some((s.entry, gives(s)?))).collect()
}

fn count(b: &[Stmt], f: impl Fn(&Expr) -> bool) -> usize {
    let mut n = 0;
    each_expr(b, &mut |e| n += usize::from(f(e)));
    n
}

/// Which argument is the room `v` for what the call gives.
fn room(e: &Expr, v: Var, size: u32, known: &BTreeMap<u32, u32>) -> Option<usize> {
    let Expr::Call(c) = e else { return None };
    let Who::At { at, member, .. } = c.who else { return None };
    let k = usize::from(member);
    (known.get(&at) == Some(&size) && c.args.get(k).map(bare) == Some(&Expr::Local(v, 0))).then_some(k)
}

/// Whether what's worked out is the same before a call and after.
fn steady(e: &Expr) -> bool {
    let mut x = true;
    e.each(&mut |e| {
        x &= !matches!(e, Expr::At(..) | Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..) | Expr::Passed(..))
    });
    x
}

/// Whether nothing happens before the variable is looked at: arguments are worked out from the last
/// to the first.
fn reached(e: &Expr, t: Var) -> bool {
    let has = |e: &Expr| count(&[Stmt::Do(e.clone())], |e| matches!(e, Expr::Var(w) if *w == t)) > 0;
    match e {
        Expr::Var(w) => *w == t,
        Expr::Call(c) | Expr::Made(_, c) => {
            let who = matches!(c.who, Who::Pointer { .. });
            let Some(k) = c.args.iter().rposition(has) else { return false };
            !who && c.args[k + 1..].iter().all(steady) && reached(&c.args[k], t)
        }
        Expr::Choose(..) | Expr::Bin(crate::tree::Bin::Both | crate::tree::Bin::Either, ..) => false,
        e => {
            let parts = e.parts();
            parts.iter().all(|p| has(p) || steady(p)) && parts.iter().find(|p| has(p)).is_some_and(|p| reached(p, t))
        }
    }
}

/// How often each variable is read and set.
#[derive(Default)]
struct Uses {
    reads: BTreeMap<Var, usize>,
    sets: BTreeMap<Var, usize>,
}

/// How many statements what a call gives is looked at in, at most.
const LONG: usize = 10;

/// Have what a call gives where it's used, for the calls that have `v` for room.
fn inline(b: &mut Vec<Stmt>, v: Var, size: u32, known: &BTreeMap<u32, u32>, uses: &Uses) {
    let mut k = 0;
    while k + 1 < b.len() {
        let t = match &b[k] {
            Stmt::Set(t, e) if room(bare(e), v, size, known).is_some() && uses.sets.get(t) == Some(&1) => *t,
            _ => {
                k += 1;
                continue;
            }
        };
        let there = |e: &Expr| matches!(e, Expr::Var(w) if *w == t);
        let has = |e: &Expr| count(&[Stmt::Do(e.clone())], there) > 0;
        let next = &b[k + 1];
        let plain = matches!(next, Stmt::Set(..) | Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::Do(_) | Stmt::Return(_));
        let exprs = next.exprs();
        let first = exprs.iter().all(|e| has(e) || steady(e)) && exprs.iter().filter(|e| has(e)).count() == 1 && exprs.iter().any(|e| reached(e, t));
        // It's looked at while it's there: what's read from it is, an address of it isn't.
        let reads = uses.reads.get(&t).copied().unwrap_or(0);
        if plain && first && reads == 1 && count(std::slice::from_ref(next), there) == 1 {
            let Stmt::Set(_, e) = b.remove(k) else { return };
            for x in b[k].exprs_mut() {
                x.each_mut(&mut |x| {
                    if matches!(x, Expr::Var(w) if *w == t) {
                        *x = bare(&e).clone();
                    }
                });
            }
            k = k.saturating_sub(1);
            continue;
        }
        // It's read more than once: all of that is one expression.
        let simple = |s: &Stmt| matches!(s, Stmt::Set(..) | Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::Do(_));
        let mut n = 0;
        let end = (k + 1..b.len().min(k + LONG)).take_while(|j| simple(&b[*j])).find(|j| {
            n += count(std::slice::from_ref(&b[*j]), there);
            n == reads
        });
        if let Some(end) = end.filter(|_| reads > 0) {
            let all: Vec<Stmt> = b.drain(k..=end).collect();
            b.insert(k, Stmt::Together(all));
        }
        k += 1;
    }
}

/// The calls that have one variable for room.
struct Rooms<'a> {
    v: Var,
    size: u32,
    known: &'a BTreeMap<u32, u32>,
    /// Whether to write them; otherwise it's only looked at.
    write: bool,
    any: bool,
}

impl Rooms<'_> {
    /// Write what's given where the room isn't looked at later. Whether what the room has before is.
    fn list(&mut self, b: &mut [Stmt], after: bool) -> bool {
        b.iter_mut().rev().fold(after, |live, s| self.stmt(s, live))
    }

    fn stmt(&mut self, s: &mut Stmt, after: bool) -> bool {
        if !matches!(s, Stmt::Return(_)) && count(std::slice::from_ref(s), |e| matches!(e, Expr::Local(w, _) if *w == self.v)) == 0 {
            let (mut ends, mut leaves) = (false, false);
            each_stmt(std::slice::from_ref(s), &mut |s| match s {
                Stmt::Return(_) | Stmt::Give(_) => ends = true,
                Stmt::Break | Stmt::Continue | Stmt::Goto(_) | Stmt::Label(_) => leaves = true,
                _ => {}
            });
            return after || leaves && !ends;
        }
        match s {
            Stmt::If(c, yes, no) => {
                let live = self.list(yes, after) | self.list(no, after);
                live || self.has(c)
            }
            Stmt::Loop(_, c, body) => {
                let write = std::mem::replace(&mut self.write, false);
                let again = self.list(body, after) || after || self.has(c);
                self.write = write;
                self.list(body, again) || again
            }
            Stmt::Return(_) => self.one(s, false),
            Stmt::Together(_) => self.one(s, after),
            _ if s.bodies().is_empty() => self.one(s, after),
            // Where else it goes isn't known.
            _ => {
                let write = std::mem::replace(&mut self.write, false);
                s.bodies_mut().into_iter().for_each(|b| {
                    self.list(b, true);
                });
                self.write = write;
                true
            }
        }
    }

    fn has(&self, e: &Expr) -> bool {
        count(&[Stmt::Do(e.clone())], |e| matches!(e, Expr::Local(w, _) if *w == self.v)) > 0
    }

    fn one(&mut self, s: &mut Stmt, after: bool) -> bool {
        let one = std::slice::from_ref(&*s);
        let all = count(one, |e| matches!(e, Expr::Local(w, _) if *w == self.v));
        let calls = count(one, |e| room(e, self.v, self.size, self.known).is_some());
        if all == 0 {
            return after;
        }
        if all != 1 || calls != 1 {
            return true;
        }
        // One whose address stays in a variable is there for longer than a statement.
        let kept = match &*s {
            Stmt::Set(_, e) | Stmt::Do(e) | Stmt::Return(Some(e)) | Stmt::Store(_, _, e, _) => room(bare(e), self.v, self.size, self.known).is_some(),
            _ => false,
        };
        if !kept && !after && self.write {
            let mut inner = match s {
                Stmt::Together(b) => b.iter_mut().collect(),
                s => vec![s],
            };
            for e in inner.iter_mut().flat_map(|s| s.exprs_mut()) {
                e.each_mut(&mut |e| {
                    if let Some(k) = room(e, self.v, self.size, self.known)
                        && let Expr::Call(c) = e
                    {
                        let mut c = c.clone();
                        c.args.remove(k);
                        c.gives = Ty::Int(4, true);
                        *e = Expr::Made(PLAIN + self.size as usize, c);
                    }
                });
            }
            self.any = true;
        }
        false
    }
}

/// Write each room that a call gets, and nothing after looks at, as what the call gives. Whether
/// there was any.
pub fn apply(s: &mut Source, known: &BTreeMap<u32, u32>) -> bool {
    if known.is_empty() || !matches!(s.whole, Whole::Plain) {
        return false;
    }
    let mut jumps = false;
    each_stmt(&s.body, &mut |x| jumps |= matches!(x, Stmt::Goto(_) | Stmt::Label(_) | Stmt::Continue | Stmt::Break));
    let rooms: Vec<(Var, u32)> = s
        .vars
        .iter()
        .enumerate()
        .filter_map(|(v, x)| if let Role::Object(n) = x.role { Some((v, n)) } else { None })
        .filter(|(v, _)| !s.things.values().any(|t| t.at == Where::Local(*v)))
        .collect();
    let mut any = false;
    for (v, size) in rooms {
        let all = count(&s.body, |e| matches!(e, Expr::Local(w, _) if *w == v));
        let calls = count(&s.body, |e| room(e, v, size, known).is_some());
        // Where it goes isn't followed through jumps.
        if calls == 0 || jumps && all != calls {
            continue;
        }
        let mut uses = Uses::default();
        each_expr(&s.body, &mut |e| {
            if let Expr::Var(w) | Expr::Local(w, _) | Expr::Stepped(w, _) = e {
                *uses.reads.entry(*w).or_default() += 1;
            }
        });
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Set(w, _) = x {
                *uses.sets.entry(*w).or_default() += 1;
            }
        });
        let mut body = s.body.clone();
        each_body_mut(&mut body, &mut |b| inline(b, v, size, known, &uses));
        let mut r = Rooms { v, size, known, write: true, any: false };
        r.list(&mut body, false);
        if r.any {
            s.body = body;
            any = true;
        }
    }
    any
}

//! Source as people write it, for the compilers that turn it into the same code: what's said twice
//! on the way to one place, and what's left empty.

use crate::raise::{Out, Piece, Raised};
use crate::tree::{Bin, Expr, INT, Loop, Stmt, Ty, Var, each_body_mut};
use std::collections::BTreeSet;

/// Every way to a block that only gives back what was put in a variable gives it back itself: a
/// compiler sends each `return` to one place. `copied` are the blocks that take the value from
/// another register, where it was a variable's.
pub fn returns(r: &mut Raised, copied: &BTreeSet<usize>) {
    for at in 0..r.blocks.len() {
        let Out::Return(Some(Expr::Var(v))) = r.blocks[at].out else { continue };
        if !r.blocks[at].body.is_empty() || r.blocks[at].preds.len() < 2 || copied.contains(&at) {
            continue;
        }
        for p in r.blocks[at].preds.clone() {
            let set = |body: &mut Vec<Stmt>| match body.last() {
                Some(Stmt::Set(x, _)) if *x == v => match body.pop() {
                    Some(Stmt::Set(_, e)) => Some(e),
                    _ => None,
                },
                _ => None,
            };
            match r.blocks[p].out.clone() {
                Out::To(_) => {
                    let e = set(&mut r.blocks[p].body).unwrap_or(Expr::Var(v));
                    r.blocks[p].out = Out::Return(Some(e));
                }
                Out::If(c, yes, no) if yes != no => {
                    let Some(mut body) = r.edges.remove(&(p, at)) else { continue };
                    let e = set(&mut body).unwrap_or(Expr::Var(v));
                    let new = r.blocks.len();
                    let start = r.blocks[at].start;
                    r.blocks.push(Piece { start, body, out: Out::Return(Some(e)), preds: vec![p] });
                    r.blocks[p].out = if yes == at { Out::If(c, new, no) } else { Out::If(c, yes, new) };
                }
                _ => continue,
            }
            r.blocks[at].preds.retain(|x| *x != p);
        }
    }
}

/// What's to be done on the way to a `switch`'s case gets a block of its own there.
pub fn cases(r: &mut Raised) {
    let mut ways: Vec<(usize, usize)> = r.edges.keys().copied().filter(|(a, _)| matches!(r.blocks[*a].out, Out::Switch(..))).collect();
    ways.sort_unstable();
    for (a, t) in ways {
        let Some(body) = r.edges.remove(&(a, t)) else { continue };
        let new = r.blocks.len();
        r.blocks.push(Piece { start: r.blocks[t].start, body, out: Out::To(t), preds: vec![a] });
        if let Out::Switch(_, to) = &mut r.blocks[a].out {
            to.iter_mut().filter(|x| **x == t).for_each(|x| *x = new);
        }
        for p in &mut r.blocks[t].preds {
            if *p == a {
                *p = new;
            }
        }
    }
}

/// Take out branches with nothing in them.
pub fn empties(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        for s in b.iter_mut() {
            if let Stmt::If(c, yes, no) = s
                && yes.is_empty()
            {
                let c = std::mem::replace(c, Expr::num(0));
                *s = if no.is_empty() { Stmt::Do(c) } else { Stmt::If(c.opposite(), std::mem::take(no), Vec::new()) };
            }
        }
    });
}

fn uses(e: &Expr, v: Var) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::Var(y) | Expr::Local(y, _) if *y == v));
    found
}

fn with(e: &Expr, v: Var, to: &Expr) -> Expr {
    let mut e = e.clone();
    e.each_mut(&mut |x| {
        if *x == Expr::Var(v) {
            *x = to.clone();
        }
    });
    e
}

/// A condition in one form of the several that mean the same.
fn canon(e: &Expr) -> Expr {
    let mut e = e.clone();
    e.each_mut(&mut |x| {
        *x = match std::mem::replace(x, Expr::num(0)) {
            Expr::Num(v, Ty::Int(4, false)) => Expr::Num(v, INT),
            Expr::Bin(o @ (Bin::Gt | Bin::Ge), a, b) => Expr::Bin(o.swapped(), b, a),
            Expr::Bin(o @ (Bin::Eq | Bin::Ne), a, b) if matches!(*a, Expr::Num(..)) => Expr::Bin(o, b, a),
            x => x,
        };
    });
    e
}

/// The test a loop has at its start, when the one before it asks the same of the first time round:
/// a compiler puts a loop's test at its end, and once more before it.
fn first_test(guard: &Expr, again: &Expr, sets: &[(Var, Expr)], body: &[Stmt]) -> Option<Expr> {
    let mut calls = false;
    again.each(&mut |x| calls |= matches!(x, Expr::Call(_)));
    if calls {
        return None;
    }
    let guard = canon(guard);
    let mut entry = canon(again);
    let mut asked = guard.clone();
    if entry == asked {
        return Some(again.clone());
    }
    for (v, e) in sets.iter().rev() {
        entry = canon(&with(&entry, *v, e));
        asked = canon(&with(&asked, *v, e));
        if entry == asked || entry == guard {
            return Some(again.clone());
        }
    }
    // Counted up to a number: "not there yet" is "less" when it starts below it.
    let Expr::Bin(Bin::Ne, a, n) = again else { return None };
    let (v, n) = match (&**a, &**n) {
        (Expr::Var(v), n) => (*v, n),
        (n, Expr::Var(v)) => (*v, n),
        _ => return None,
    };
    let steps = body.iter().any(|s| matches!(s, Stmt::Set(x, Expr::Bin(Bin::Add, y, k)) if *x == v && **y == Expr::Var(v) && matches!(**k, Expr::Num(1.., _))));
    let start = canon(&sets.iter().rev().find(|s| s.0 == v)?.1);
    if !steps || !matches!(start, Expr::Num(..)) {
        return None;
    }
    let bare = |e: &Expr| match e {
        Expr::Cast(Ty::Int(4, _), x) => canon(x),
        e => canon(e),
    };
    match &guard {
        Expr::Bin(Bin::Lt, x, y) if **x == start && bare(y) == bare(n) => Some(Expr::Bin(Bin::Lt, Box::new(Expr::Var(v)), y.clone())),
        Expr::Bin(Bin::Ne, x, y) if **y == start && start == Expr::num(0) && bare(x) == bare(n) => {
            let whole = |e: Expr| Box::new(Expr::cast(Ty::Int(4, false), e));
            Some(Expr::Bin(Bin::Lt, whole(Expr::Var(v)), whole(n.clone())))
        }
        _ => None,
    }
}

/// Whether something goes on with the loop whose body this is.
fn continues(body: &[Stmt]) -> bool {
    body.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::Loop(..) => false,
        s => s.bodies().iter().any(|b| continues(b)),
    })
}

/// Loops tested before each time round.
pub fn loops(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            let found = match &b[k] {
                Stmt::If(g, yes, no) if no.is_empty() => match yes.split_last() {
                    Some((Stmt::Loop(Loop::Do, c, inner), first)) if first.iter().all(|s| matches!(s, Stmt::Set(..))) => {
                        let set = |s: &Stmt| if let Stmt::Set(v, e) = s { Some((*v, e.clone())) } else { None };
                        let mut sets: Vec<(Var, Expr)> = b[..k].iter().rev().map_while(set).collect();
                        sets.reverse();
                        sets.extend(first.iter().filter_map(set));
                        // What's set on the way in must matter only inside.
                        let after = |v: Var| {
                            b[k + 1..].iter().any(|s| {
                                let mut found = false;
                                crate::tree::each_expr(std::slice::from_ref(s), &mut |e| found |= uses(e, v));
                                found
                            })
                        };
                        let own = first.iter().all(|s| matches!(s, Stmt::Set(v, _) if !after(*v)));
                        first_test(g, c, &sets, inner).filter(|_| own).map(|c| (c, first.to_vec(), inner.clone()))
                    }
                    _ => None,
                },
                _ => None,
            };
            if let Some((c, first, inner)) = found {
                let n = first.len();
                b.splice(k..=k, first.into_iter().chain([Stmt::Loop(Loop::While, c, inner)]));
                k += n;
            }
            k += 1;
        }
        for s in b.iter_mut() {
            let Stmt::Loop(kind @ Loop::While, c, inner) = s else { continue };
            // The step of what the test looks at, last or before others' steps.
            let step = |s: &Stmt| matches!(s, Stmt::Set(v, e) if uses(e, *v));
            let from = inner.len() - inner.iter().rev().take_while(|s| step(s)).count();
            if continues(inner) {
                continue;
            }
            let Some(at) = (from..inner.len()).rev().find(|k| matches!(&inner[*k], Stmt::Set(v, _) if uses(c, *v))) else { continue };
            let Stmt::Set(v, _) = &inner[at] else { continue };
            if inner[at + 1..].iter().all(|s| matches!(s, Stmt::Set(x, e) if x != v && !uses(e, *v)))
                && !matches!(&inner[at], Stmt::Set(_, e) if inner[at + 1..].iter().any(|s| matches!(s, Stmt::Set(x, _) if uses(e, *x))))
            {
                let last = inner.remove(at);
                inner.push(last);
                *kind = Loop::For(1);
            }
        }
    });
}

//! Calls whose results are arguments of a later call, with others in between.
//!
//! Visual C++ works out a call's arguments from the last to the first, and the object after them.
//! A result that's made before another part of the same expression is, and is only wanted there, was
//! never a variable: `at()->turn(&o, 0, random(-80, -10), 0)`.

use std::collections::BTreeMap;

use crate::tree::{Bin, Expr, Source, Stmt, Var, Who, each_body_mut, each_expr, each_stmt};

/// Put every such result where it's used.
pub fn arguments(s: &mut Source) {
    let mut body = std::mem::take(&mut s.body);
    let mut sets: BTreeMap<Var, usize> = BTreeMap::new();
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    each_stmt(&body, &mut |x| {
        if let Stmt::Set(v, _) | Stmt::Here(v) = x {
            *sets.entry(*v).or_default() += 1;
        }
    });
    each_expr(&body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *reads.entry(*v).or_default() += 1;
        }
    });
    let vars = &s.vars;
    let once = |v: Var| sets.get(&v) == Some(&1) && reads.get(&v) == Some(&1) && vars.get(v).is_some_and(|x| x.role == crate::tree::Role::Local);
    each_body_mut(&mut body, &mut |b| {
        let mut k = b.len();
        while k > 1 {
            k -= 1;
            let (mut at, mut x, mut from) = (k, b[k].clone(), k);
            while at > 0
                && let Stmt::Set(v, e) = &b[at - 1]
                && once(*v)
                && e.ty(vars).size() == 4
                && let Some(into) = whole(&x)
                && among(into, *v)
                && first(into, *v, e) == Found::Here
            {
                at -= 1;
                if calls(e) > 0 {
                    from = at;
                }
                put(&mut x, *v, e);
            }
            // What's only read isn't moved for itself.
            if from == k {
                continue;
            }
            let mut x = b[k].clone();
            for s in b.drain(from..k).rev() {
                if let Stmt::Set(v, e) = s {
                    put(&mut x, v, &e);
                }
            }
            k = from;
            b[k] = x;
        }
    });
    s.body = body;
}

fn put(s: &mut Stmt, v: Var, e: &Expr) {
    for x in s.exprs_mut() {
        x.each_mut(&mut |x| {
            turn(x, v);
            if *x == Expr::Var(v) {
                *x = e.clone();
            }
        });
    }
}

/// The one expression a statement works out once.
fn whole(s: &Stmt) -> Option<&Expr> {
    match s {
        Stmt::Set(_, e) | Stmt::Do(e) | Stmt::If(e, ..) | Stmt::Switch(e, _) | Stmt::Return(Some(e)) => Some(e),
        Stmt::Store(_, at, e, _) if calls(at) == 0 => Some(e),
        _ => None,
    }
}

fn calls(e: &Expr) -> usize {
    let mut n = 0;
    e.each(&mut |e| n += usize::from(matches!(e, Expr::Call(_) | Expr::Made(..))));
    n
}

/// Whether the variable is for a call that something else is called for too.
fn among(e: &Expr, v: Var) -> bool {
    let mut found = false;
    e.each(&mut |e| {
        if let Expr::Call(c) = e {
            let another = |a: &Expr| {
                let mut own = false;
                a.each(&mut |x| own |= matches!(x, Expr::Call(c) if !matches!(c.who, Who::Named(_))) || matches!(x, Expr::Made(..)));
                own
            };
            found |= c.args.iter().any(|a| uses(a, v)) && c.args.iter().any(another);
        }
    });
    found
}

fn uses(e: &Expr, v: Var) -> bool {
    let mut found = false;
    e.each(&mut |e| found |= *e == Expr::Var(v));
    found
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// Nothing so far that matters.
    Not,
    Here,
    /// Something is done first that has to be done after, or it's not known when it's done.
    Late,
}

/// Which side of a sum is worked out first may be turned round.
fn turns(op: Bin, x: &Expr, y: &Expr, v: Var) -> bool {
    matches!(op, Bin::Add | Bin::Mul) && uses(y, v) && !uses(x, v) && calls(x) > 0
}

fn turn(e: &mut Expr, v: Var) {
    if let Expr::Bin(op, x, y) = e
        && turns(*op, x, y, v)
    {
        std::mem::swap(x, y);
    }
}

/// Whether the variable is looked at before anything that what's in it could change, or that
/// could change that.
fn first(e: &Expr, v: Var, made: &Expr) -> Found {
    let list = |all: &mut dyn Iterator<Item = &Expr>| {
        for x in all {
            // As an argument it's as wide as it was; elsewhere it may have more digits.
            if *x == Expr::Var(v) {
                return Found::Here;
            }
            let f = first(x, v, made);
            if f != Found::Not {
                return f;
            }
        }
        Found::Not
    };
    let done = |f: Found| if f == Found::Not { Found::Late } else { f };
    match e {
        Expr::Var(w) if *w == v => {
            if matches!(made, Expr::Call(_) | Expr::At(..)) {
                Found::Here
            } else {
                Found::Late
            }
        }
        Expr::Call(c) => {
            let object = matches!(c.who, Who::At { member: true, .. } | Who::Virtual(_));
            let (this, args) = c.args.split_at(usize::from(object).min(c.args.len()));
            let through = if let Who::Pointer { at, .. } = &c.who { Some(&**at) } else { None };
            done(list(&mut args.iter().rev().chain(this).chain(through)))
        }
        Expr::Bin(Bin::Both | Bin::Either, x, _) | Expr::Choose(x, ..) => done(first(x, v, made)),
        Expr::Bin(op, x, y) if turns(*op, x, y, v) => first(y, v, made),
        Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..) | Expr::Passed(..) => Found::Late,
        Expr::At(_, p) => {
            let f = first(p, v, made);
            if f == Found::Not && calls(made) > 0 { Found::Late } else { f }
        }
        e => {
            for x in e.parts() {
                let f = first(x, v, made);
                if f != Found::Not {
                    return f;
                }
            }
            Found::Not
        }
    }
}

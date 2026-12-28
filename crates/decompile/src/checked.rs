//! Reads through a function that checks first: `a[i]`, where `operator[]` has `if (i < 0 || i >= n)
//! complain();` in it. Written in place, the compiler takes what the check read for what the
//! function around it had read already; put in place by the compiler, it reads it again.

use crate::raise;
use crate::structure::ends;
use crate::tree::{Bin, Call, Expr, INT, Role, Slot, Source, Stmt, Ty, Var, Who, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeSet, HashMap};

/// Write each check and the read after it as one call ([`Stmt::Then`]).
pub fn reads(s: &mut Source) {
    let mut next = 0;
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Then(k, _) = x {
            next = next.max(k + 1);
        }
    });
    // What each variable always is.
    let mut sets: HashMap<Var, Vec<Expr>> = HashMap::new();
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, e) = x {
            sets.entry(*v).or_default().push(e.clone());
        }
    });
    let mut uses: HashMap<Var, u32> = HashMap::new();
    each_expr(&s.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let mut body = std::mem::take(&mut s.body);
    let vars = &mut s.vars;
    each_body_mut(&mut body, &mut |list| {
        let mut k = 0;
        while k + 1 < list.len() {
            if let Some((at, make, from)) = one(list, k, &sets, vars) {
                let call = Call { who: Who::Then(next), args: vec![from], gives: INT, varargs: false, returns: true, addr: 0 };
                put(&mut list[at.0], &at.1, &Expr::Call(Box::new(call)));
                list[k] = Stmt::Then(next, make);
                // What's worked out in between is after the check, so it's in the same statement.
                if at.0 == k + 2
                    && let Stmt::Set(v, e) = list[k + 1].clone()
                    && uses.get(&v) == Some(&1)
                    && first(&list[at.0]).iter().any(|x| has(x, &Expr::Var(v)))
                {
                    put(&mut list[at.0], &Expr::Var(v), &e);
                    list.remove(k + 1);
                }
                next += 1;
            }
            k += 1;
        }
    });
    s.body = body;
}

/// The expressions a statement works out before anything in it is done.
fn first(s: &Stmt) -> Vec<&Expr> {
    match s {
        Stmt::Set(..) | Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::Do(_) | Stmt::If(..) | Stmt::Return(_) | Stmt::Switch(..) => s.exprs(),
        _ => Vec::new(),
    }
}

fn put(s: &mut Stmt, old: &Expr, new: &Expr) {
    for e in s.exprs_mut() {
        e.each_mut(&mut |x| {
            if x == old {
                *x = new.clone();
            }
        });
    }
}

/// An address as an object's and how far into it. All there is at addresses of its own is one object.
fn apart(e: &Expr) -> (Expr, i64) {
    match raise::apart(e) {
        (Expr::Global(g), k) => (Expr::Global(0), i64::from(g) + k),
        at => at,
    }
}

fn add(e: Expr, k: i64) -> Expr {
    if e == Expr::Global(0) { Expr::Global(k as u32) } else { raise::add(e, k) }
}

type Found = ((usize, Expr), Vec<Stmt>, Expr);

/// The check at `k`: which later statement reads, and what; the function's body; and the object.
fn one(list: &[Stmt], k: usize, sets: &HashMap<Var, Vec<Expr>>, vars: &mut Vec<Slot>) -> Option<Found> {
    let Stmt::If(test, complain, other) = &list[k] else { return None };
    if !other.is_empty() || !complains(complain) {
        return None;
    }
    let mut test = test.clone();
    // A number read from there that's kept in a variable is read again.
    test.each_mut(&mut |e| {
        if let Expr::Var(v) = e
            && let Some([one, rest @ ..]) = sets.get(v).map(Vec::as_slice)
            && matches!(one, Expr::At(..))
            && rest.iter().all(|x| x == one)
        {
            *e = one.clone();
        }
    });
    let mut counts = Vec::new();
    test.each(&mut |e| {
        if let Expr::At(Ty::Int(4, _), a) = e {
            counts.push(apart(a));
        }
    });
    let [(object, count)] = &counts[..] else { return None };
    // A number for an index is checked in the function itself.
    let mut index = false;
    test.each(&mut |e| index |= matches!(e, Expr::Var(_) | Expr::Local(..)));
    if !index {
        return None;
    }
    let at = (k + 1..list.len().min(k + 3)).find_map(|j| {
        let skipped = list[k + 1..j].iter().all(|s| matches!(s, Stmt::Set(_, e) if quiet(e)));
        if skipped { start(&list[j], object).map(|a| (j, a)) } else { None }
    })?;
    let mut data = 0;
    at.1.each(&mut |e| {
        if let Expr::At(_, a) = e
            && apart(a).0 == *object
        {
            data = apart(a).1;
        }
    });
    let low = data.min(*count);
    if data.max(*count) - low > 64 {
        return None;
    }
    let from = add(object.clone(), low);
    // Only the object itself is `this` there: a number stands for it until all else is looked at.
    let (mut wrong, mut given) = (false, at.1.clone());
    for e in [&mut test, &mut given] {
        e.each_mut(&mut |x| {
            if let Expr::At(_, a) = x
                && apart(a).0 == *object
            {
                **a = Expr::num(apart(a).1 - low);
            }
        });
        e.each(&mut |x| wrong |= matches!(x, Expr::This | Expr::Outer | Expr::Local(..)) || x == object || matches!(x, Expr::Global(_)));
        e.each_mut(&mut |x| {
            if let Expr::At(_, a) = x
                && let Expr::Num(n, _) = **a
            {
                **a = add(Expr::This, n);
            }
        });
    }
    if wrong {
        return None;
    }
    let mut complain = complain.clone();
    fresh(&mut complain, vars);
    Some((at, vec![Stmt::If(test, complain, Vec::new()), Stmt::Return(Some(given))], from))
}

fn has(e: &Expr, what: &Expr) -> bool {
    let mut any = false;
    e.each(&mut |x| any |= x == what);
    any
}

fn quiet(e: &Expr) -> bool {
    let mut any = false;
    e.each(&mut |x| any |= matches!(x, Expr::Call(_) | Expr::Made(..) | Expr::Passed(..)));
    !any
}

/// Fills an object of its own and calls something with it, and goes on.
fn complains(list: &[Stmt]) -> bool {
    let (mut calls, mut fills, mut other) = (0, false, ends(list));
    each_stmt(list, &mut |s| match s {
        Stmt::Do(Expr::Call(c)) => {
            calls += 1;
            fills |= matches!(c.args.first(), Some(Expr::Local(..)));
        }
        Stmt::Store(_, to, ..) => other |= !matches!(apart(to).0, Expr::Local(..)),
        _ => other = true,
    });
    each_expr(list, &mut |e| other |= matches!(e, Expr::This | Expr::Var(_) | Expr::Outer | Expr::At(..)));
    calls > 0 && fills && !other
}

/// Where in a statement something is taken from the object's memory: the one address it's at.
fn start(s: &Stmt, object: &Expr) -> Option<Expr> {
    let mut found: Vec<Expr> = Vec::new();
    let from = |e: &Expr| matches!(e, Expr::At(Ty::Int(4, _), a) if apart(a).0 == *object);
    for e in first(s) {
        e.each(&mut |e| {
            if let Expr::Bin(Bin::Add, a, b) = e
                && from(a)
                && matches!(**b, Expr::Num(..) | Expr::Var(_) | Expr::Bin(Bin::Mul, ..))
            {
                found.push(e.clone());
            }
        });
    }
    if found.is_empty() {
        // The first one there.
        for e in first(s) {
            e.each(&mut |e| {
                if let Expr::At(_, a) = e
                    && from(a)
                {
                    found.push((**a).clone());
                }
            });
        }
    }
    if let [one] = &found[..] { Some(one.clone()) } else { None }
}

/// Give what's in it objects of its own.
fn fresh(list: &mut Vec<Stmt>, vars: &mut Vec<Slot>) {
    let mut used = BTreeSet::new();
    each_expr(list, &mut |e| {
        if let Expr::Local(v, _) = e {
            used.insert(*v);
        }
    });
    for v in used {
        if !matches!(vars.get(v).map(|s| &s.role), Some(Role::Object(_))) {
            continue;
        }
        let new = vars.len();
        vars.push(vars[v].clone());
        each_expr_mut(list, &mut |e| {
            if let Expr::Local(x, _) = e
                && *x == v
            {
                *x = new;
            }
        });
    }
}

/// The objects a [`Stmt::Then`] that gives back something of its own has to itself.
pub fn objects(make: &[Stmt]) -> BTreeSet<Var> {
    let mut out = BTreeSet::new();
    if matches!(make.last(), Some(Stmt::Return(Some(_)))) {
        each_expr(make, &mut |e| {
            if let Expr::Local(v, _) = e {
                out.insert(*v);
            }
        });
    }
    out
}

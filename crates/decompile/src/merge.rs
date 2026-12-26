//! Variables that are one: what a compiler that keeps to the source has in one place, and copies
//! only to look at it once more.

use crate::tree::{self, Expr, Role, Source, Stmt, Var};
use std::collections::BTreeSet;
use std::ops::RangeInclusive;

/// `x = f(); y = x; ...x...` with nothing done to either where the other still matters is all `y`,
/// and so is `x = y; ...x...`.
///
/// `result` is the register a call's result comes in: what stays there only for a moment is no
/// variable, and what's kept anywhere else is one.
pub fn copies(s: &mut Source, result: u32) {
    // Each round leaves one copy fewer.
    for _ in 0..200 {
        let mut to = BTreeSet::new();
        tree::each_stmt(&s.body, &mut |x| {
            if let Stmt::Goto(l) = x {
                to.insert(*l);
            }
        });
        let mut body = std::mem::take(&mut s.body);
        let whole = body.clone();
        let mut done = false;
        tree::each_body_mut(&mut body, &mut |b| {
            if !done && let Some((x, y, w)) = pair(s, &whole, b, &to, result) {
                let mut part: Vec<Stmt> = b[w.clone()].to_vec();
                change(&mut part, x, y);
                b.splice(w, part);
                done = true;
            }
        });
        s.body = body;
        if !done {
            return;
        }
    }
}

/// The first copy here that can go: the variable it's of, the one that's left, and from where to where.
fn pair(s: &Source, whole: &[Stmt], b: &[Stmt], to: &BTreeSet<u32>, result: u32) -> Option<(Var, Var, RangeInclusive<usize>)> {
    let has = |z: &Stmt, v: Var| occurs(std::slice::from_ref(z), v) > 0;
    let leaves = |b: &[Stmt]| {
        let mut found = false;
        tree::each_stmt(b, &mut |z| found |= matches!(z, Stmt::Break | Stmt::Continue | Stmt::Goto(_)));
        found
    };
    let enters = |b: &[Stmt]| {
        let mut found = false;
        tree::each_stmt(b, &mut |z| found |= matches!(z, Stmt::Label(l) if to.contains(l)));
        found
    };
    let fresh = |z: &Stmt, v: Var| matches!(z, Stmt::Set(w, e) if *w == v && occurs(&[Stmt::Do(e.clone())], v) == 0);
    // Where a variable that's set at `from` is last looked at, when that's all there is of that value.
    let last = |v: Var, from: usize, i: usize| -> Option<usize> {
        let again = (i + 1..b.len()).find(|j| fresh(&b[*j], v));
        let end = b[..again.unwrap_or(b.len())].iter().rposition(|z| has(z, v))?;
        let all = occurs(&b[from..=end], v) == occurs(whole, v);
        (all || again.is_some_and(|j| !leaves(&b[from..j]) && !enters(&b[from + 1..=j]))).then_some(end)
    };
    b.iter().enumerate().find_map(|(i, c)| {
        let Stmt::Set(y, Expr::Var(x)) = c else { return None };
        let (x, y) = (*x, *y);
        let kept = |v: Var| {
            // One that's only looked at once in a register for blocks was the compiler's own.
            let passing = s.homes.get(&v).is_some_and(|r| (crate::short::BLOCKS..crate::short::PLACES).contains(r)) && occurs(whole, v) < 3;
            s.places.contains_key(&v)
                || !passing && s.homes.get(&v).is_some_and(|r| if s.steady { crate::short::is_home(*r) } else { *r != result })
                || s.vars[v].role != Role::Local
        };
        if s.vars[x].ty != s.vars[y].ty || taken(whole, x) || taken(whole, y) {
            return None;
        }
        // What was there only until it was put in its place.
        let first = || {
            let from = b[..i].iter().rposition(|z| has(z, x)).and_then(|_| (0..i).rev().find(|d| fresh(&b[*d], x)))?;
            let end = last(x, from, i)?;
            // Until the copy the other one's old value has to be done with.
            if leaves(&b[from..i]) || occurs(&b[from + 1..i], y) > 0 || enters(&b[from + 1..=end]) {
                return None;
            }
            // After it both are the same for as long as the first is looked at, or until the last time.
            let rest = if end > i && matches!(&b[end], Stmt::Set(v, _) if *v == y) { &b[i + 1..end] } else { &b[i + 1..=end] };
            (!sets(rest, x) && !sets(rest, y)).then_some((x, y, from..=end))
        };
        // What was brought from there to be looked at.
        let second = || {
            let end = last(y, i, i).filter(|e| *e > i)?;
            let rest = if matches!(&b[end], Stmt::Set(v, _) if *v == x) { &b[i + 1..end] } else { &b[i + 1..=end] };
            (!enters(&b[i + 1..=end]) && !sets(rest, x) && !sets(&b[i + 1..=end], y)).then_some((y, x, i..=end))
        };
        let one = if !kept(x) && alike(s, x, y) { first() } else { None };
        one.or_else(|| if !kept(y) && s.homes.contains_key(&y) && alike(s, y, x) { second() } else { None })
    })
}

fn taken(b: &[Stmt], v: Var) -> bool {
    let mut found = false;
    tree::each_expr(b, &mut |e| found |= matches!(e, Expr::Local(x, _) if *x == v));
    found
}

pub fn sets(b: &[Stmt], v: Var) -> bool {
    let mut found = false;
    tree::each_stmt(b, &mut |x| found |= matches!(x, Stmt::Set(y, _) if *y == v));
    tree::each_expr(b, &mut |e| found |= matches!(e, Expr::Stepped(y, _) if *y == v));
    found
}

pub fn occurs(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    tree::each_expr(b, &mut |e| n += usize::from(matches!(e, Expr::Var(x) | Expr::Local(x, _) | Expr::Stepped(x, _) if *x == v)));
    tree::each_stmt(b, &mut |x| n += usize::from(matches!(x, Stmt::Set(y, _) if *y == v)));
    n
}

/// Write one variable for another everywhere.
pub fn rename(s: &mut Source, from: Var, to: Var) {
    change(&mut s.body, from, to);
    if s.far.remove(&from) {
        s.far.insert(to);
    }
}

fn change(body: &mut Vec<Stmt>, from: Var, to: Var) {
    tree::each_expr_mut(body, &mut |e| {
        if let Expr::Var(x) | Expr::Local(x, _) | Expr::Stepped(x, _) = e
            && *x == from
        {
            *x = to;
        }
    });
    tree::each_body_mut(body, &mut |b| {
        for x in b.iter_mut() {
            if let Stmt::Set(y, _) = x
                && *y == from
            {
                *y = to;
            }
        }
        b.retain(|x| !matches!(x, Stmt::Set(y, Expr::Var(z)) if y == z));
    });
}

/// Whether two variables could be one, going by their types.
pub fn alike(s: &Source, v: Var, p: Var) -> bool {
    let (a, b) = (&s.vars[v], &s.vars[p]);
    let whole = |r: &Role| matches!(r, Role::Local | Role::Param(_));
    v != p && a.role == Role::Local && whole(&b.role) && a.ty.size() == b.ty.size() && a.ty.is_float() == b.ty.is_float()
}

//! Variables that are one: what a compiler that keeps to the source has in one place, and copies
//! only to look at it once more.

use crate::tree::{self, Expr, Role, Source, Stmt, Var};
use std::collections::BTreeSet;

/// `x = f(); y = x; ...x...` with nothing done to either where the other still matters is all `y`.
pub fn copies(s: &mut Source) {
    // Each round leaves one variable fewer.
    for _ in 0..s.vars.len() {
        let mut to = BTreeSet::new();
        tree::each_stmt(&s.body, &mut |x| {
            if let Stmt::Goto(l) = x {
                to.insert(*l);
            }
        });
        let mut found = None;
        for_each(&s.body, &mut |b| {
            if found.is_none() {
                found = pair(s, b, &to);
            }
        });
        let Some((x, y)) = found else { return };
        rename(s, x, y);
    }
}

fn for_each(b: &[Stmt], f: &mut impl FnMut(&[Stmt])) {
    f(b);
    for x in b {
        for inner in x.bodies() {
            for_each(inner, f);
        }
    }
}

/// The first copy here that can go, and what's copied to what.
fn pair(s: &Source, b: &[Stmt], to: &BTreeSet<u32>) -> Option<(Var, Var)> {
    b.iter().enumerate().find_map(|(i, c)| {
        let Stmt::Set(y, Expr::Var(x)) = c else { return None };
        let (x, y) = (*x, *y);
        if !alike(s, x, y) || s.vars[x].ty != s.vars[y].ty || taken(&s.body, x) || taken(&s.body, y) {
            return None;
        }
        // All there is of the one that goes is from where it's set to where it's last looked at.
        let from = b.iter().position(|z| occurs(std::slice::from_ref(z), x) > 0).filter(|d| *d < i)?;
        let last = b.iter().rposition(|z| occurs(std::slice::from_ref(z), x) > 0)?;
        let begins = matches!(&b[from], Stmt::Set(v, e) if *v == x && occurs(&[Stmt::Do(e.clone())], x) == 0);
        if !begins || occurs(&b[from..=last], x) != occurs(&s.body, x) {
            return None;
        }
        let enters = |b: &[Stmt]| {
            let mut found = false;
            tree::each_stmt(b, &mut |z| found |= matches!(z, Stmt::Label(l) if to.contains(l)));
            found
        };
        // Until the copy the other one's old value has to be done with.
        let mut leaves = false;
        tree::each_stmt(&b[from..i], &mut |z| leaves |= matches!(z, Stmt::Break | Stmt::Continue | Stmt::Goto(_)));
        if leaves || occurs(&b[from + 1..i], y) > 0 || enters(&b[from + 1..=last]) {
            return None;
        }
        // After it both are the same for as long as the first is looked at, or until the last time.
        let rest = if last > i && matches!(&b[last], Stmt::Set(v, _) if *v == y) { &b[i + 1..last] } else { &b[i + 1..=last] };
        (!sets(rest, x) && !sets(rest, y)).then_some((x, y))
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
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::Var(x) | Expr::Local(x, _) | Expr::Stepped(x, _) = e
            && *x == from
        {
            *x = to;
        }
    });
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b.iter_mut() {
            if let Stmt::Set(y, _) = x
                && *y == from
            {
                *y = to;
            }
        }
        b.retain(|x| !matches!(x, Stmt::Set(y, Expr::Var(z)) if y == z));
    });
    if s.far.remove(&from) {
        s.far.insert(to);
    }
}

/// Whether two variables could be one, going by their types.
pub fn alike(s: &Source, v: Var, p: Var) -> bool {
    let (a, b) = (&s.vars[v], &s.vars[p]);
    let whole = |r: &Role| matches!(r, Role::Local | Role::Param(_));
    v != p && a.role == Role::Local && whole(&b.role) && a.ty.size() == b.ty.size() && a.ty.is_float() == b.ty.is_float()
}

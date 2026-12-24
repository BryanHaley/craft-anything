//! Functions nothing was optimised in: each place in the frame that's always looked at whole is a
//! variable, and what's written is as many statements as the source had.

use crate::tree::{Expr, Role, Source, Stmt, Ty, Var, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet};

/// What's done with one place.
#[derive(Default)]
struct Use {
    /// Each type it's looked at as, and how often.
    types: BTreeMap<Ty, u32>,
    /// Something looks inside it.
    parts: bool,
}

/// The variable whose whole place an address is.
fn whole(e: &Expr) -> Option<Var> {
    if let Expr::Local(v, 0) = e { Some(*v) } else { None }
}

/// Make variables of the places that are ones.
pub fn settle(s: &mut Source) {
    let mut uses: BTreeMap<Var, Use> = BTreeMap::new();
    each_expr(&s.body, &mut |e| match e {
        Expr::At(t, a) => {
            if let Some(v) = whole(a) {
                *uses.entry(v).or_default().types.entry(*t).or_default() += 1;
            }
        }
        Expr::Local(v, k) if *k != 0 => uses.entry(*v).or_default().parts = true,
        _ => {}
    });
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, a, ..) = x
            && let Some(v) = whole(a)
        {
            *uses.entry(v).or_default().types.entry(*t).or_default() += 1;
        }
    });
    let mut settled: BTreeSet<Var> = BTreeSet::new();
    for (v, u) in &uses {
        let size = match s.vars.get(*v).map(|x| &x.role) {
            Some(Role::Object(n)) => *n,
            Some(Role::Param(_)) if s.places.iter().any(|p| p.0 == *v) => u.types.keys().map(|t| t.size()).max().unwrap_or(4),
            _ => continue,
        };
        if u.parts || !matches!(size, 1 | 2 | 4 | 8) || u.types.is_empty() || u.types.keys().any(|t| t.size() != size) {
            continue;
        }
        let float = u.types.keys().find(|t| t.is_float()).copied();
        // A use that needs one kind of whole number says so more surely than any number that don't.
        let unsigned = u.types.keys().any(|t| matches!(t, Ty::Int(_, false)));
        let ty = float.unwrap_or(Ty::Int(size, !unsigned));
        s.vars[*v].ty = ty;
        if let Role::Object(_) = s.vars[*v].role {
            s.vars[*v].role = Role::Local;
        }
        settled.insert(*v);
    }
    for (t, v) in &mut s.params {
        if let Some(v) = v.filter(|v| settled.contains(v)) {
            *t = s.vars[v].ty;
        }
    }
    let vars = s.vars.clone();
    let is = |v: Var, t: Ty| settled.contains(&v) && (vars[v].ty.is_float() || !t.is_float());
    each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::At(t, a) = e
            && let Some(v) = whole(a).filter(|v| is(*v, *t))
        {
            let (own, t) = (vars[v].ty, *t);
            *e = if own == t {
                Expr::Var(v)
            } else if own.is_float() {
                Expr::At(t, Box::new(Expr::Local(v, 0)))
            } else {
                Expr::Cast(t, Box::new(Expr::Var(v)))
            };
        }
    });
    each_body_mut(&mut s.body, &mut |b| {
        for x in b.iter_mut() {
            if let Stmt::Store(t, a, e, _) = x
                && let Some(v) = whole(a).filter(|v| settled.contains(v) && vars[*v].ty.is_float() == t.is_float())
            {
                *x = Stmt::Set(v, std::mem::replace(e, Expr::num(0)));
            }
        }
    });
    this(s);
}

/// A member function puts `this` in the frame first: the compiler's own variable.
fn this(s: &mut Source) {
    let Some(Stmt::Set(v, Expr::This)) = s.body.first() else { return };
    let v = *v;
    let mut sets = 0;
    each_stmt(&s.body, &mut |x| sets += u32::from(matches!(x, Stmt::Set(w, _) if *w == v)));
    let mut taken = false;
    each_expr(&s.body, &mut |e| taken |= matches!(e, Expr::Local(w, _) if *w == v));
    if !s.member || sets != 1 || taken {
        return;
    }
    s.body.remove(0);
    each_expr_mut(&mut s.body, &mut |e| {
        if *e == Expr::Var(v) {
            *e = Expr::This;
        }
    });
}

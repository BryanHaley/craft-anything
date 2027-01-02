//! Variables that have a place on the stack: one that's always looked at whole is a number or an
//! address of its own, whether its address is taken or not. Without optimization every variable is
//! one of these, and what's left in registers is only on its way to somewhere.

use crate::tree::{Expr, Role, Source, Stmt, Ty, Var, each_expr, each_expr_mut, each_stmt};
use std::collections::BTreeMap;

/// How a place on the stack is looked at.
#[derive(Debug, Default)]
struct Looks {
    /// Each type it's read or written as, all at its start.
    whole: BTreeMap<Ty, u32>,
    /// Something is read or written further in, or what's done with it isn't plain.
    parts: bool,
    /// Its address is used.
    address: u32,
}

fn looks(s: &Source) -> BTreeMap<Var, Looks> {
    let mut out: BTreeMap<Var, Looks> = BTreeMap::new();
    let mut inside = |t: Ty, a: &Expr| {
        if let Expr::Local(v, k) = a {
            let l = out.entry(*v).or_default();
            if *k == 0 {
                *l.whole.entry(t).or_default() += 1;
            } else {
                l.parts = true;
            }
            // Counted again below, with every other mention of it.
            l.address = l.address.wrapping_sub(1);
        }
    };
    each_expr(&s.body, &mut |e| {
        if let Expr::At(t, a) = e {
            inside(*t, a);
        }
    });
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, a, ..) = x {
            inside(*t, a);
        }
    });
    each_expr(&s.body, &mut |e| {
        if let Expr::Local(v, k) = e {
            let l = out.entry(*v).or_default();
            l.address = l.address.wrapping_add(1);
            l.parts |= *k != 0;
        }
    });
    out
}

/// Give those that are one number or address that type, and write them by their names.
pub fn scalars(s: &mut Source) {
    // An address to write to is no number there.
    crate::tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(_, a, ..) = x
                && let Expr::Cast(_, y) = a
                && let Expr::Local(v, k) = **y
            {
                *a = Expr::Local(v, k);
            }
        }
    });
    let mut to: BTreeMap<Var, Ty> = BTreeMap::new();
    for (v, l) in looks(s) {
        let room = match s.vars[v].role {
            Role::Object(n) => n,
            // A parameter whose address is taken, or that's kept in memory.
            Role::Param(k) if s.params.get(k as usize).is_some_and(|p| p.1 == Some(v)) => 8,
            _ => continue,
        };
        let sizes: Vec<u32> = l.whole.keys().map(|t| t.size()).collect();
        let Some(size) = sizes.first().copied().filter(|n| sizes.iter().all(|m| m == n)) else { continue };
        // One that's larger than what's looked at, with its address given away, has more in it.
        if l.parts || !matches!(size, 1 | 2 | 4 | 8) || l.address > 0 && room > 8 {
            continue;
        }
        // Part of a fraction isn't all of it.
        if s.vars[v].ty.is_float() && s.vars[v].ty.size() > size {
            continue;
        }
        let most = l.whole.iter().max_by_key(|(t, n)| (t.is_float(), **n, matches!(t, Ty::Int(_, true)))).map(|(t, _)| *t);
        // An argument that came as a fraction is one, whatever's done with its bits.
        let given = matches!(s.vars[v].role, Role::Param(_)) && s.vars[v].ty.is_float();
        if let Some(t) = most.map(|t| if given && !t.is_float() { s.vars[v].ty } else { t }) {
            to.insert(v, t);
        }
    }
    for (v, t) in &to {
        let slot = &mut s.vars[*v];
        slot.ty = *t;
        if let Role::Param(k) = slot.role {
            s.params[k as usize].0 = *t;
        } else {
            slot.role = Role::Local;
        }
    }
    let read = |t: Ty, v: Var, own: Ty| {
        if t == own {
            Expr::Var(v)
        } else if t.is_float() != own.is_float() {
            Expr::At(t, Box::new(Expr::Local(v, 0)))
        } else {
            Expr::cast(t, Expr::Var(v))
        }
    };
    each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::At(t, a) = e
            && let Expr::Local(v, 0) = **a
            && let Some(own) = to.get(&v)
        {
            *e = read(*t, v, *own);
        }
    });
    crate::tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(t, Expr::Local(v, 0), e, _) = x
                && let Some(own) = to.get(v)
                && t.is_float() == own.is_float()
            {
                *x = Stmt::Set(*v, e.clone());
            }
        }
    });
    // What's put somewhere as it is has the type of what it was.
    let vars = s.vars.clone();
    crate::tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(t, _, e, _) = x
                && let Ty::Int(n @ (1 | 2), _) = *t
                && matches!(e, Expr::Var(_) | Expr::At(..))
                && let own @ Ty::Int(m, _) = e.ty(&vars)
                && m == n
            {
                *t = own;
            }
        }
    });
}

fn reads(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    each_expr(b, &mut |e| n += usize::from(matches!(e, Expr::Var(w) | Expr::Local(w, _) if *w == v)));
    n
}

/// `v = e; return v;` is `return e;`, and without optimization so it is at the end of each way
/// there; what one of two ways puts in a register for what's next is one value with a test in it.
pub fn joined(s: &mut Source, temporary: &dyn Fn(Var) -> bool) {
    let mut body = std::mem::take(&mut s.body);
    let mut all: BTreeMap<Var, usize> = BTreeMap::new();
    each_expr(&body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *all.entry(*v).or_default() += 1;
        }
    });
    let once = |v: Var| temporary(v) && all.get(&v) == Some(&1);
    crate::tree::each_body_mut(&mut body, &mut |b| {
        let mut k = 0;
        while k + 1 < b.len() {
            if let Stmt::Return(Some(Expr::Var(v))) = &b[k + 1]
                && let v = *v
                && once(v)
                && gives(&mut b[k], v)
            {
                b.remove(k + 1);
                continue;
            }
            if let Some((v, e)) = chosen(&b[k]).filter(|(v, _)| once(*v)) {
                // Straight into what's next.
                let next = &b[k + 1];
                let here = next.exprs().iter().map(|e| reads(&[Stmt::Do((*e).clone())], v)).sum::<usize>();
                if here == 1 && !matches!(next, Stmt::Loop(..)) {
                    for x in b[k + 1].exprs_mut() {
                        x.each_mut(&mut |y| {
                            if *y == Expr::Var(v) {
                                *y = e.clone();
                            }
                        });
                    }
                    b.remove(k);
                    k = k.saturating_sub(1);
                    continue;
                }
            }
            k += 1;
        }
    });
    s.body = body;
}

/// Turn the last thing a statement does, setting `v`, into giving it back.
fn gives(s: &mut Stmt, v: Var) -> bool {
    fn could(s: &Stmt, v: Var) -> bool {
        let list = |l: &[Stmt]| l.last().is_some_and(|s| could(s, v));
        match s {
            Stmt::Set(w, e) => *w == v && reads(&[Stmt::Do(e.clone())], v) == 0,
            Stmt::Return(_) | Stmt::Goto(_) | Stmt::Break | Stmt::Continue => true,
            Stmt::If(_, a, b) => list(a) && list(b),
            _ => false,
        }
    }
    fn make(s: &mut Stmt, v: Var) {
        match s {
            Stmt::Set(w, e) if *w == v => *s = Stmt::Return(Some(e.clone())),
            Stmt::If(_, a, b) => [a, b].into_iter().filter_map(|l| l.last_mut()).for_each(|s| make(s, v)),
            _ => {}
        }
    }
    let ok = could(s, v);
    if ok {
        make(s, v);
    }
    ok
}

/// `if (c) v = a; else v = b;` as a value.
fn chosen(s: &Stmt) -> Option<(Var, Expr)> {
    let Stmt::If(c, a, b) = s else { return None };
    let one = |l: &[Stmt]| match l {
        [Stmt::Set(v, e)] => Some((*v, e.clone())),
        [s] => chosen(s),
        _ => None,
    };
    let ((v, x), (w, y)) = (one(a)?, one(b)?);
    if v != w {
        return None;
    }
    let bit = |e: &Expr, n: i64| matches!(e, Expr::Num(m, _) if *m == n);
    Some((
        v,
        if bit(&x, 1) && bit(&y, 0) {
            c.clone()
        } else if bit(&x, 0) && bit(&y, 1) {
            c.clone().opposite()
        } else {
            Expr::Choose(Box::new(c.clone()), Box::new(x), Box::new(y))
        },
    ))
}

/// Which variables only stood for a register.
pub fn temporaries(s: &Source) -> Vec<bool> {
    let mut own: Vec<bool> = s.vars.iter().map(|v| v.role == Role::Local && v.ty != Ty::Void).collect();
    each_expr(&s.body, &mut |e| {
        if let Expr::Local(v, _) = e {
            own[*v] = false;
        }
    });
    own
}

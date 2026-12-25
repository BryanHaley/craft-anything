//! Loops as the source has them. A compiler tests a loop's condition once before it and then at its
//! end, and what it does with a source written that way isn't the same: the test before the loop
//! is the loop's own.

use crate::tree::{Bin, Expr, Loop, Stmt, Ty, Un, Var};

/// The signed or unsigned comparison in one form: less, or less or the same, the constant on the
/// right when it's a whole number and as low as it can be.
fn plain(e: &Expr) -> Expr {
    let (e, not) = match e {
        Expr::Un(Un::No, x) => (&**x, true),
        e => (e, false),
    };
    let Expr::Bin(o, a, b) = e else { return if not { e.clone().opposite() } else { e.clone() } };
    if !o.compares() {
        return if not { e.clone().opposite() } else { e.clone() };
    }
    let o = if not { o.opposite().unwrap_or(*o) } else { *o };
    let (mut o, mut a, mut b) = (o, (**a).clone(), (**b).clone());
    if matches!(a, Expr::Num(..)) {
        (o, a, b) = (o.swapped(), b, a);
    }
    if let Expr::Num(n, t) = &b {
        // Whole numbers: more than five is six or more.
        (o, b) = match o {
            Bin::Gt if *n != i64::MAX => (Bin::Ge, Expr::Num(n + 1, *t)),
            Bin::Le if *n != i64::MAX => (Bin::Lt, Expr::Num(n + 1, *t)),
            o => (o, Expr::Num(*n, *t)),
        };
        if let Expr::Num(n, _) = b {
            b = Expr::Num(n, Ty::Int(4, true));
        }
    } else if matches!(o, Bin::Gt | Bin::Ge) {
        (o, a, b) = (o.swapped(), b, a);
    }
    Expr::Bin(o, Box::new(a), Box::new(b))
}

fn floats(e: &Expr) -> bool {
    let mut some = false;
    e.each(&mut |x| some |= matches!(x, Expr::Real(..) | Expr::At(Ty::Float(_), _) | Expr::Cast(Ty::Float(_), _)));
    some
}

/// Whether the test before a loop is the loop's own, given what was just put in variables.
fn same(before: &Expr, own: &Expr, set: &[(Var, Expr)]) -> bool {
    if floats(before) || floats(own) {
        return before == own;
    }
    let mut first = own.clone();
    for (v, e) in set.iter().rev() {
        first.each_mut(&mut |x| {
            if *x == Expr::Var(*v) {
                *x = e.clone();
            }
        });
    }
    plain(before) == plain(own) || plain(before) == plain(&first)
}

/// A test of a number that the loop's variable is so many bits of, as one of the variable.
fn of_shifted(own: &Expr, inside: &[Stmt]) -> Option<Expr> {
    let Expr::Bin(Bin::Ge, t, c) = plain(own) else { return None };
    let Expr::Num(c, _) = *c else { return None };
    let bare = |e: &Expr| if let Expr::Cast(Ty::Int(4, _), x) = e { (**x).clone() } else { e.clone() };
    let t = bare(&t);
    inside.iter().rev().find_map(|s| {
        let Stmt::Set(v, Expr::Bin(Bin::Shr, x, k)) = s else { return None };
        let Expr::Num(k @ 1..=31, _) = **k else { return None };
        (bare(x) == t && c & ((1 << k) - 1) == 0).then(|| Expr::Bin(Bin::Ge, Box::new(Expr::Var(*v)), Box::new(Expr::Num(c >> k, Ty::Int(4, true)))))
    })
}

/// Take the tests before loops that are the loops' own into them.
pub fn own_tests(list: &mut Vec<Stmt>) {
    let mut set: Vec<(Var, Expr)> = Vec::new();
    for s in list.iter_mut() {
        // The variable was tested, and the compiler tests what it was worked out from.
        if let Stmt::If(c, body, other) = s
            && other.is_empty()
            && let [Stmt::Loop(Loop::Do, own, inside)] = body.as_mut_slice()
            && let Some(Expr::Bin(_, v, n)) = of_shifted(own, inside)
            && let Expr::Bin(o, x, m) = plain(c)
            && o == Bin::Ge
            && m == n
            && (x == v || matches!(&*x, Expr::Cast(_, x) if *x == v))
        {
            *own = c.clone();
        }
        let own = match s {
            Stmt::If(c, body, other) if other.is_empty() => {
                matches!(body.as_slice(), [Stmt::Loop(Loop::Do, own, _)] if !calls(own) && same(c, own, &set))
            }
            _ => false,
        };
        if own && let Stmt::If(_, body, _) = s && let Some(Stmt::Loop(_, c, inside)) = body.pop() {
            *s = Stmt::Loop(Loop::While, c, inside);
        }
        match s {
            Stmt::Set(v, e) => {
                // A number, or another variable, stays what it is until one of them changes.
                set.retain(|(w, x)| w != v && *x != Expr::Var(*v));
                if matches!(e, Expr::Num(..) | Expr::Var(_)) && *e != Expr::Var(*v) {
                    set.push((*v, e.clone()));
                }
            }
            Stmt::Store(..) | Stmt::Do(_) => {}
            _ => set.clear(),
        }
    }
}

fn calls(e: &Expr) -> bool {
    let mut some = false;
    e.each(&mut |x| some |= matches!(x, Expr::Call(_)));
    some
}

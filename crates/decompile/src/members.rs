//! Numbers that are members of an object of the function's own: `v.x = ..; v.y = ..; v.z = ..;` and
//! then `v.x += ..`. A compiler keeps the last in a register all the while, where it looks like a
//! variable of its own. With one of the members apart, the others are rounded otherwise.

use crate::tree::{Expr, Stmt, Ty, Var, each_body_mut, each_expr};
use std::collections::HashMap;

const FLOAT: Ty = Ty::Float(4);

/// The object and place a statement stores a fraction at.
fn member(s: &Stmt) -> Option<(Var, i32, &Expr)> {
    match s {
        Stmt::Store(t, Expr::Local(o, k), v, _) if t.size() == 4 => Some((*o, *k, v)),
        _ => None,
    }
}

fn reads(e: &Expr, o: Var, k: i32) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::At(_, p) if **p == Expr::Local(o, k)));
    found
}

/// Whether a statement leaves a place in an object alone: it only sets a variable or another place,
/// and works out what goes there with no call, from other places.
fn apart(s: &Stmt, o: Var, k: i32) -> bool {
    let value = match s {
        Stmt::Set(_, v) => v,
        Stmt::Store(t, Expr::Local(p, at), v, _) if *p != o || k + 4 <= *at || at + t.size() as i32 <= k => v,
        _ => return false,
    };
    let (mut whole, mut there) = (0, 0);
    let mut calls = false;
    value.each(&mut |x| match x {
        Expr::Local(p, _) if *p == o => whole += 1,
        Expr::At(t, p) if matches!(&**p, Expr::Local(q, at) if *q == o && (k + 4 <= *at || at + t.size() as i32 <= k)) => there += 1,
        Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..) => calls = true,
        _ => {}
    });
    !calls && whole == there
}

/// Put such a number back in its object.
pub fn put_back(body: &mut Vec<Stmt>, floats: &dyn Fn(Var) -> bool) {
    let mut uses: HashMap<Var, u32> = HashMap::new();
    each_expr(body, &mut |e| match e {
        Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) => *uses.entry(*v).or_default() += 1,
        _ => {}
    });
    let mut sets: HashMap<Var, u32> = HashMap::new();
    crate::tree::each_stmt(body, &mut |s| {
        if let Stmt::Set(v, _) = s {
            *sets.entry(*v).or_default() += 1;
        }
    });
    each_body_mut(body, &mut |list| {
        for j in 0..list.len() {
            let Some((o, k, value)) = member(&list[j]) else { continue };
            let Some((i, v)) = (0..j).rev().find_map(|i| match &list[i] {
                Stmt::Set(v, _) if floats(*v) && uses.get(v) == Some(&1) && sets.get(v) == Some(&1) && holds(value, *v) => Some((i, *v)),
                _ => None,
            }) else {
                continue;
            };
            // The one before it is a member too, and is worked on where it is.
            let beside = |s: &Stmt| member(s).is_some_and(|(p, at, x)| p == o && at == k - 4 && reads(x, o, at));
            let first = |s: &Stmt| member(s).is_some_and(|(p, at, x)| p == o && at == k - 4 && !reads(x, o, at));
            if !list[i + 1..j].iter().any(beside) || !list[..i].iter().any(first) || !list[i + 1..j].iter().all(|s| apart(s, o, k)) {
                continue;
            }
            let Stmt::Set(_, made) = std::mem::replace(&mut list[i], Stmt::Break) else { continue };
            let addr = if let Stmt::Store(_, _, x, a) = &mut list[j] {
                x.each_mut(&mut |x| {
                    if *x == Expr::Var(v) {
                        *x = Expr::At(FLOAT, Box::new(Expr::Local(o, k)));
                    }
                });
                *a
            } else {
                0
            };
            list[i] = Stmt::Store(FLOAT, Expr::Local(o, k), made, addr);
        }
    });
}

fn holds(e: &Expr, v: Var) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= *x == Expr::Var(v));
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Bin;

    #[test]
    fn a_third_member_kept_in_a_register_is_one() {
        let at = |k| Expr::At(FLOAT, Box::new(Expr::Local(0, k)));
        let set = |k, e| Stmt::Store(FLOAT, Expr::Local(0, k), e, 0);
        let more = |e| Expr::bin(Bin::Add, e, Expr::Real(1.5, 4));
        let made = || Expr::Real(3.0, 4);
        let mut body = vec![set(0, made()), Stmt::Set(1, made()), set(0, more(at(0))), set(4, more(Expr::Var(1)))];
        put_back(&mut body, &|_| true);
        assert_eq!(body, [set(0, made()), set(4, made()), set(0, more(at(0))), set(4, more(at(4)))]);
        // Something looks at the whole object in between.
        let all = Stmt::Do(Expr::Local(0, 0));
        let mut body = vec![set(0, made()), Stmt::Set(1, made()), all, set(0, more(at(0))), set(4, more(Expr::Var(1)))];
        let before = body.clone();
        put_back(&mut body, &|_| true);
        assert_eq!(body, before);
    }
}

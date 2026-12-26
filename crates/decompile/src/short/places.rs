//! What instructions show of how a place in memory was written to.

use crate::copies::apart;
use crate::image::Image;
use crate::merge::occurs;
use crate::pcode::{IntOp, OpCode};
use crate::ssa::{Id, Kind, Ssa};
use crate::tree::{self, Bin, Expr, Role, Source, Stmt, Ty};
use std::collections::{BTreeMap, BTreeSet};

/// `m = m - k` loads, works it out and stores; `m -= k` is one instruction. And a number that's put
/// in several places from a register was written once. See [`Source::anew`] and [`Source::kept`].
pub fn stores(s: &Ssa, image: &Image) -> (BTreeSet<u32>, BTreeMap<u32, u32>) {
    let (mut anew, mut kept) = (BTreeSet::new(), BTreeMap::new());
    if s.step == 1 {
        return (anew, kept);
    }
    let mut last: Option<(u32, u64, u32)> = None;
    let bare = |mut id: Id| {
        for _ in 0..4 {
            let n = s.node(id);
            match n.kind {
                Kind::Op(OpCode::Subpiece | OpCode::Copy | OpCode::Int(IntOp::Extension(_))) => id = s.resolve(n.ins[0]),
                _ => break,
            }
        }
        s.node(id)
    };
    for n in s.blocks.iter().flat_map(|b| &b.effects).map(|e| s.node(*e)).filter(|n| n.kind == Kind::Store && n.size <= 4) {
        let v = bare(s.resolve(n.ins[1]));
        let own = |i: &Id| {
            let x = bare(s.resolve(*i));
            x.kind == Kind::Load && x.addr != n.addr && apart(s, x.ins[0]) == apart(s, n.ins[0])
        };
        match v.kind {
            Kind::Op(OpCode::Int(_)) if v.ins.iter().any(own) => _ = anew.insert(n.addr),
            // The same number as what the store before had, with nothing put in a register since.
            Kind::Const(c) if s.put_from.contains(&n.addr) => {
                let same = last.filter(|l: &(u32, u64, u32)| l.1 == c && l.0 < n.addr && !cleared(image, l.0, n.addr)).map_or(n.addr, |l| l.2);
                last = Some((n.addr, c, same));
                kept.insert(n.addr, same);
            }
            _ => {}
        }
    }
    (anew, kept)
}

/// Stores that add a number below nothing, which `m += -11` and one step of a pointer down are.
pub fn adds(s: &Ssa, image: &Image) -> BTreeSet<u32> {
    let below = |b: &[u8]| {
        let [op @ (0x81 | 0x83), m, rest @ ..] = b else { return false };
        let skip = match m >> 6 {
            0 if m & 7 == 6 => 2,
            0 => 0,
            n => usize::from(n),
        };
        let last = if *op == 0x81 { skip + 1 } else { skip };
        m >> 3 & 7 == 0 && rest.get(last).is_some_and(|x| *x > 0x7f)
    };
    let stores = s.blocks.iter().flat_map(|b| &b.effects).map(|e| s.node(*e)).filter(|n| s.step > 1 && n.kind == Kind::Store);
    stores.filter(|n| image.read(n.addr, 6).is_some_and(below)).map(|n| n.addr).collect()
}

/// Whether AX is made zero, or given a number, between two addresses.
fn cleared(image: &Image, from: u32, to: u32) -> bool {
    let Some(b) = to.checked_sub(from).and_then(|n| image.read(from, n as usize)) else { return true };
    b.windows(2).any(|w| matches!(w, [0x33 | 0x31 | 0x2b | 0x29, 0xc0])) || b.len() > 3 && b[..b.len() - 2].contains(&0xb8)
}

/// `a = b = 0`, and `a = b = f()`.
pub fn chained(s: &mut Source) {
    let whole = s.body.clone();
    let (kept, anew) = (&s.kept, &s.anew);
    let same = |n: &u32, m: &u32| kept.get(n).is_some_and(|k| kept.get(m) == Some(k));
    // Where one goes doesn't depend on the other's having been written.
    let free = |a: &Expr, first: &Expr| {
        let mut found = true;
        a.each(&mut |e| found &= !matches!(e, Expr::At(_, x) if **x == *first) && !matches!(e, Expr::Call(_)));
        found
    };
    // Only ever in a register no variable is in.
    let steps: BTreeSet<usize> =
        (0..s.vars.len()).filter(|v| s.vars[*v].role == Role::Local && (!s.steady || s.homes.get(v).is_some_and(|r| !super::is_home(*r)))).collect();
    let put = |t: Ty, a: &Expr, v: Expr| Expr::Assign(Box::new(Expr::At(t, Box::new(a.clone()))), Box::new(v));
    tree::each_body_mut(&mut s.body, &mut |b| {
        let mut k = 0;
        while k + 1 < b.len() {
            let new = match &b[k..] {
                [Stmt::Store(t, a, v, n), Stmt::Store(u, c, w, m), ..] if t.size() == u.size() && t.size() <= 4 && same(n, m) && free(c, a) => {
                    // The first of them may have others in it already.
                    let number = |e: &Expr| matches!(e, Expr::Num(..) | Expr::Assign(..));
                    (number(v) && number(w)).then(|| (1, Stmt::Store(*u, c.clone(), put(*t, a, v.clone()), *m)))
                }
                [
                    Stmt::Set(x, e @ (Expr::Call(_) | Expr::Bin(..) | Expr::At(..))),
                    Stmt::Store(t, a, Expr::Var(v), _),
                    Stmt::Store(u, c, Expr::Var(w), m),
                    ..,
                ] if x == v && x == w && t.size() == 4 && u.size() == 4 && occurs(&whole, *x) == 3 && free(c, a) && (quiet(e) || still(a) && still(c)) => {
                    Some((2, Stmt::Store(*u, c.clone(), put(*t, a, e.clone()), *m)))
                }
                // Worked out for a place that's changed: written once, whatever the tree says.
                [Stmt::Set(x, e), Stmt::Store(t, a, Expr::Bin(o, m, by), n), ..]
                    if matches!(&**m, Expr::At(u, c) if u.size() == t.size() && **c == *a)
                        && !anew.contains(n)
                        && !o.compares()
                        && occurs(&whole, *x) == 3
                        && occurs(&[Stmt::Do(a.clone())], *x) == 1
                        && steps.contains(x) =>
                {
                    let mut to = vec![Stmt::Do(a.clone())];
                    tree::each_expr_mut(&mut to, &mut |y| {
                        if *y == Expr::Var(*x) {
                            *y = e.clone();
                        }
                    });
                    match to.remove(0) {
                        Stmt::Do(to) => Some((1, Stmt::Store(*t, to.clone(), Expr::Bin(*o, Box::new(Expr::At(*t, Box::new(to))), by.clone()), *n))),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((n, new)) = new {
                b.splice(k..=k + n, [new]);
            } else {
                k += 1;
            }
        }
    });
}

/// Whether nothing's called.
fn quiet(e: &Expr) -> bool {
    let mut found = true;
    e.each(&mut |e| found &= !matches!(e, Expr::Call(_)));
    found
}

/// Whether an address takes no look at memory.
fn still(a: &Expr) -> bool {
    let mut found = true;
    a.each(&mut |e| found &= !matches!(e, Expr::At(..) | Expr::Call(_)));
    found
}

/// A small number passed in the lower half of a register, with what was left in the upper one.
pub fn characters(s: &mut Source) {
    fn left(e: &Expr) -> bool {
        match e {
            Expr::Cast(_, x) => left(x),
            Expr::Bin(Bin::Shr, x, n) => matches!((&**x, &**n), (Expr::Var(_), Expr::Num(8, _))),
            _ => false,
        }
    }
    tree::each_expr_mut(&mut s.body, &mut |e| {
        let Expr::Call(c) = e else { return };
        for a in &mut c.args {
            if let Expr::Bin(Bin::Or, high, low) = a
                && let Expr::Bin(Bin::Shl, x, n) = &**high
                && left(x)
                && matches!((&**n, &**low), (Expr::Num(8, _), Expr::Num(0..=255, _)))
            {
                *a = Expr::Cast(Ty::Int(1, true), low.clone());
            }
        }
    });
}

/// `if (c) t = a; else t = b; m = t;` with `t` only where results go is `m = c ? a : b`.
pub fn choices(s: &mut Source, result: u32) {
    let passing: BTreeSet<usize> =
        (0..s.vars.len()).filter(|v| s.homes.get(v) == Some(&result) && !s.places.contains_key(v) && s.vars[*v].role == Role::Local).collect();
    if passing.is_empty() {
        return;
    }
    // The inner ones first, each round.
    for _ in 0..8 {
        let whole = s.body.clone();
        let mut done = false;
        tree::each_body_mut(&mut s.body, &mut |b| {
            let mut k = 0;
            while k < b.len() {
                if let Some((n, new)) = chosen(&whole, &b[k..], &passing) {
                    b.splice(k..k + n, [new]);
                    done = true;
                }
                k += 1;
            }
        });
        if !done {
            return;
        }
    }
}

/// The statement that can stand for the first ones here, and how many.
fn chosen(whole: &[Stmt], b: &[Stmt], passing: &BTreeSet<usize>) -> Option<(usize, Stmt)> {
    let one = |b: &[Stmt]| match b {
        [Stmt::Set(v, e)] => Some((*v, e.clone())),
        _ => None,
    };
    let Stmt::If(c, yes, no) = &b[0] else { return None };
    let ((v, x), (w, y)) = (one(yes)?, one(no)?);
    let new = Expr::Choose(Box::new(c.clone()), Box::new(x), Box::new(y));
    if v != w || !passing.contains(&v) || occurs(&[Stmt::Do(new.clone())], v) > 0 {
        return None;
    }
    // On its way out of another choice.
    if b.len() == 1 {
        return Some((1, Stmt::Set(v, new)));
    }
    let mut next = vec![b[1].clone()];
    let simple = matches!(next[0], Stmt::Set(..) | Stmt::Store(..) | Stmt::Do(_));
    let mut calls = false;
    next[0].exprs().iter().for_each(|e| e.each(&mut |e| calls |= matches!(e, Expr::Call(c) if c.args.iter().all(|a| occurs(&[Stmt::Do(a.clone())], v) == 0))));
    if !simple || calls || occurs(whole, v) != 3 || occurs(&next, v) != 1 {
        return None;
    }
    tree::each_expr_mut(&mut next, &mut |e| {
        if *e == Expr::Var(v) {
            *e = new.clone();
        }
    });
    Some((2, next.remove(0)))
}

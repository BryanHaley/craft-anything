//! What instructions show of how a place in memory was written to.

use crate::copies::apart;
use crate::merge::occurs;
use crate::pcode::{IntOp, OpCode};
use crate::ssa::{Id, Kind, Ssa};
use crate::tree::{self, Bin, Expr, Source, Stmt, Ty};
use std::collections::{BTreeMap, BTreeSet};

/// `m = m - k` loads, works it out and stores; `m -= k` is one instruction. And a number that's put
/// in several places from a register was written once. See [`Source::anew`] and [`Source::kept`].
pub fn stores(s: &Ssa) -> (BTreeSet<u32>, BTreeMap<u32, u32>) {
    let (mut anew, mut kept) = (BTreeSet::new(), BTreeMap::new());
    if s.step == 1 {
        return (anew, kept);
    }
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
            Kind::Const(_) if v.addr != n.addr => _ = kept.insert(n.addr, v.addr),
            _ => {}
        }
    }
    (anew, kept)
}

/// `a = b = 0`, and `a = b = f()`.
pub fn chained(s: &mut Source) {
    let whole = s.body.clone();
    let kept = &s.kept;
    let same = |n: &u32, m: &u32| kept.get(n).is_some_and(|k| kept.get(m) == Some(k));
    // Where one goes doesn't depend on the other's having been written.
    let free = |a: &Expr, first: &Expr| {
        let mut found = true;
        a.each(&mut |e| found &= !matches!(e, Expr::At(_, x) if **x == *first) && !matches!(e, Expr::Call(_)));
        found
    };
    let put = |t: Ty, a: &Expr, v: Expr| Expr::Put(t, Box::new(a.clone()), Box::new(v));
    tree::each_body_mut(&mut s.body, &mut |b| {
        let mut k = 0;
        while k + 1 < b.len() {
            let new = match &b[k..] {
                [Stmt::Store(t, a, v, n), Stmt::Store(u, c, w, m), ..] if t.size() == u.size() && t.size() <= 4 && same(n, m) && free(c, a) => {
                    // The first of them may have others in it already.
                    let number = |e: &Expr| matches!(e, Expr::Num(..) | Expr::Put(..));
                    (number(v) && number(w)).then(|| (1, Stmt::Store(*u, c.clone(), put(*t, a, v.clone()), *m)))
                }
                [Stmt::Set(x, e @ (Expr::Call(_) | Expr::Bin(..))), Stmt::Store(t, a, Expr::Var(v), _), Stmt::Store(u, c, Expr::Var(w), m), ..]
                    if x == v && x == w && t.size() == 4 && u.size() == 4 && occurs(&whole, *x) == 3 && free(c, a) && still(a) && still(c) =>
                {
                    Some((2, Stmt::Store(*u, c.clone(), put(*t, a, e.clone()), *m)))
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

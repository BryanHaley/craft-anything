//! Source as people write it, for the compilers that turn it into the same code: what's said twice
//! on the way to one place, and what's left empty.

use crate::raise::{Out, Piece, Raised};
use crate::tree::{Expr, Stmt, each_body_mut};
use std::collections::BTreeSet;

/// Every way to a block that only gives back what was put in a variable gives it back itself: a
/// compiler sends each `return` to one place. `copied` are the blocks that take the value from
/// another register, where it was a variable's.
pub fn returns(r: &mut Raised, copied: &BTreeSet<usize>) {
    for at in 0..r.blocks.len() {
        let Out::Return(Some(Expr::Var(v))) = r.blocks[at].out else { continue };
        if !r.blocks[at].body.is_empty() || r.blocks[at].preds.len() < 2 || copied.contains(&at) {
            continue;
        }
        for p in r.blocks[at].preds.clone() {
            let set = |body: &mut Vec<Stmt>| match body.last() {
                Some(Stmt::Set(x, _)) if *x == v => match body.pop() {
                    Some(Stmt::Set(_, e)) => Some(e),
                    _ => None,
                },
                _ => None,
            };
            match r.blocks[p].out.clone() {
                Out::To(_) => {
                    let e = set(&mut r.blocks[p].body).unwrap_or(Expr::Var(v));
                    r.blocks[p].out = Out::Return(Some(e));
                }
                Out::If(c, yes, no) if yes != no => {
                    let Some(mut body) = r.edges.remove(&(p, at)) else { continue };
                    let e = set(&mut body).unwrap_or(Expr::Var(v));
                    let new = r.blocks.len();
                    let start = r.blocks[at].start;
                    r.blocks.push(Piece { start, body, out: Out::Return(Some(e)), preds: vec![p] });
                    r.blocks[p].out = if yes == at { Out::If(c, new, no) } else { Out::If(c, yes, new) };
                }
                _ => continue,
            }
            r.blocks[at].preds.retain(|x| *x != p);
        }
    }
}

/// What's to be done on the way to a `switch`'s case gets a block of its own there.
pub fn cases(r: &mut Raised) {
    let mut ways: Vec<(usize, usize)> = r.edges.keys().copied().filter(|(a, _)| matches!(r.blocks[*a].out, Out::Switch(..))).collect();
    ways.sort_unstable();
    for (a, t) in ways {
        let Some(body) = r.edges.remove(&(a, t)) else { continue };
        let new = r.blocks.len();
        r.blocks.push(Piece { start: r.blocks[t].start, body, out: Out::To(t), preds: vec![a] });
        if let Out::Switch(_, to) = &mut r.blocks[a].out {
            to.iter_mut().filter(|x| **x == t).for_each(|x| *x = new);
        }
        for p in &mut r.blocks[t].preds {
            if *p == a {
                *p = new;
            }
        }
    }
}

/// Take out branches with nothing in them.
pub fn empties(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        for s in b.iter_mut() {
            if let Stmt::If(c, yes, no) = s
                && yes.is_empty()
            {
                let c = std::mem::replace(c, Expr::num(0));
                *s = if no.is_empty() { Stmt::Do(c) } else { Stmt::If(c.opposite(), std::mem::take(no), Vec::new()) };
            }
        }
    });
}

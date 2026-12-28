//! `try` and `catch (...)`: a branch on whether something was thrown, until it's printed.

use crate::raise::CAUGHT;
use crate::tree::{Expr, Stmt, Un, Who};

/// Whether a condition asks if something was thrown, and whether it holds when it was.
pub fn caught(c: &Expr) -> Option<bool> {
    match c {
        Expr::Call(c) => (c.who == Who::Named(CAUGHT)).then_some(true),
        Expr::Un(Un::No, c) => caught(c).map(|x| !x),
        _ => None,
    }
}

/// What a label starts, where that ends by going somewhere else itself.
fn from_label(b: &[Stmt], label: u32) -> Option<Vec<Stmt>> {
    if let Some(k) = b.iter().position(|s| *s == Stmt::Label(label)) {
        let rest = &b[k + 1..];
        let leaves = matches!(rest.last(), Some(Stmt::Goto(_) | Stmt::Return(_)));
        let plain = rest.iter().all(|s| matches!(s, Stmt::Set(..) | Stmt::Store(..) | Stmt::Do(_) | Stmt::Goto(_) | Stmt::Return(_)));
        return (leaves && plain && rest.len() < 6).then(|| rest.to_vec());
    }
    b.iter().flat_map(Stmt::bodies).find_map(|x| from_label(x, label))
}

/// A `catch` can't jump into its `try`: what both go on with comes after the two of them, or is
/// there twice.
pub fn part(b: &mut Vec<Stmt>) {
    let mut k = 0;
    while k < b.len() {
        for x in b[k].bodies_mut() {
            part(x);
        }
        let (mut after, mut rest) = (Vec::new(), false);
        if let Stmt::If(c, yes, no) = &mut b[k]
            && let Some(holds) = caught(c)
        {
            let (body, catch) = if holds { (no, yes) } else { (yes, no) };
            // What's after one that leaves is the other way.
            if body.is_empty() && crate::moves::leaves(catch) {
                rest = true;
            }
            if let Some(Stmt::Goto(label)) = catch.last().cloned() {
                if let Some(at) = body.iter().position(|s| *s == Stmt::Label(label)) {
                    after = body.split_off(at);
                    catch.pop();
                } else if let Some(copy) = from_label(body, label) {
                    catch.pop();
                    catch.extend(copy);
                }
            }
        }
        if rest {
            let mut then = b.split_off(k + 1);
            part(&mut then);
            if let Stmt::If(c, yes, no) = &mut b[k] {
                *(if caught(c) == Some(true) { no } else { yes }) = then;
            }
            return;
        }
        let n = after.len();
        b.splice(k + 1..k + 1, after);
        k += 1 + n;
    }
}

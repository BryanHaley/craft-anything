//! The blocks of 16-bit code that isn't optimised: short jumps don't reach far, so a condition goes
//! round a jump that does.

use crate::raise::{Out, Raised};
use crate::structure::succs;

/// Go straight to where a block that only jumps goes, and ask each condition for the way that
/// isn't the next block's.
pub fn thread(r: &mut Raised) {
    let n = r.blocks.len();
    for j in 1..n {
        let Out::To(t) = r.blocks[j].out else { continue };
        let set = |r: &Raised, a: usize, b: usize| r.edges.get(&(a, b)).is_some_and(|e| !e.is_empty());
        let preds = r.blocks[j].preds.clone();
        let plain = r.blocks[j].body.is_empty() && t != j && !set(r, j, t) && !preds.is_empty();
        // Only round a jump: a condition's own way.
        let fits = |p: &usize| {
            matches!(r.blocks[*p].out, Out::If(..)) && *p != j && !set(r, *p, j) && !succs(&r.blocks[*p].out).contains(&t) && !r.early.contains_key(p)
        };
        if !plain || !preds.iter().all(fits) {
            continue;
        }
        for p in &preds {
            if let Out::If(_, yes, no) = &mut r.blocks[*p].out {
                for x in [yes, no] {
                    if *x == j {
                        *x = t;
                    }
                }
            }
            r.blocks[t].preds.push(*p);
        }
        r.blocks[t].preds.retain(|p| *p != j);
        r.blocks[j].preds.clear();
        r.blocks[j].out = Out::Stop;
        for p in preds {
            let here = r.blocks[p].start;
            let starts: Vec<u32> = r.blocks.iter().map(|b| b.start).collect();
            if let Out::If(c, yes, no) = &mut r.blocks[p].out
                && starts[*yes] > here
                && (starts[*no] < here || starts[*yes] < starts[*no])
            {
                *c = std::mem::replace(c, crate::tree::Expr::num(0)).opposite();
                std::mem::swap(yes, no);
            }
        }
    }
}

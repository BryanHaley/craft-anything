//! A `switch` made of comparisons: one value tested against numbers, block after block, with nothing
//! else done on the way.

use crate::raise::{Out, Piece};
use crate::tree::{Bin, Expr, Ty, Un, Var, each_expr};
use std::collections::{BTreeMap, BTreeSet};

/// Which numbers go to which block, and where any other goes.
#[derive(Debug, Clone, PartialEq)]
pub struct Cases {
    pub to: BTreeMap<usize, Vec<i64>>,
    pub other: usize,
    /// The blocks that only test.
    pub tests: Vec<usize>,
}

/// What an expression comes to when `held` is `n`.
fn value(e: &Expr, held: &Expr, n: i64) -> Option<i64> {
    if e == held {
        return Some(n);
    }
    let fit = |v: i64, t: Ty| match t {
        Ty::Int(1, true) => i64::from(v as i8),
        Ty::Int(1, false) => i64::from(v as u8),
        Ty::Int(2, true) => i64::from(v as i16),
        Ty::Int(2, false) => i64::from(v as u16),
        Ty::Int(4, true) => i64::from(v as i32),
        Ty::Int(4, false) => i64::from(v as u32),
        _ => v,
    };
    Some(match e {
        Expr::Num(v, t) => fit(*v, *t),
        Expr::At(t, a) if matches!(held, Expr::At(u, b) if b == a && u.size() == t.size()) => fit(n, *t),
        Expr::Cast(t @ Ty::Int(..), a) => fit(value(a, held, n)?, *t),
        Expr::Un(Un::No, a) => i64::from(value(a, held, n)? == 0),
        Expr::Bin(o, a, b) => {
            let (x, y) = (value(a, held, n)?, value(b, held, n)?);
            match o {
                Bin::Add => i64::from(x.wrapping_add(y) as i32),
                Bin::Sub => i64::from(x.wrapping_sub(y) as i32),
                Bin::Lt => i64::from(x < y),
                Bin::Le => i64::from(x <= y),
                Bin::Gt => i64::from(x > y),
                Bin::Ge => i64::from(x >= y),
                Bin::Eq => i64::from(x == y),
                Bin::Ne => i64::from(x != y),
                Bin::Both => i64::from(x != 0 && y != 0),
                Bin::Either => i64::from(x != 0 || y != 0),
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// The value a condition compares with a number, and whether the number was taken off it first.
pub fn held(c: &Expr) -> Option<(Expr, bool)> {
    let (o, mut e) = match c {
        Expr::Bin(o, a, b) if o.compares() && matches!(**b, Expr::Num(..)) => (*o, &**a),
        Expr::Un(Un::No, a) => return held(a),
        _ => return None,
    };
    let mut counted = false;
    while let Expr::Bin(Bin::Add | Bin::Sub, a, n) = e
        && matches!(**n, Expr::Num(..))
    {
        e = a;
        counted = matches!(o, Bin::Eq | Bin::Ne);
    }
    (!matches!(e, Expr::Num(..))).then(|| (e.clone(), counted))
}

/// The numbers in a condition: those the value may be, or be next to.
fn numbers(e: &Expr, out: &mut BTreeSet<i64>) {
    e.each(&mut |x| {
        if let Expr::Num(v, _) = x {
            out.extend([*v - 1, *v, *v + 1]);
        }
    });
}

/// The `switch` that starts with the test at the end of a block, on a value something holds.
pub fn find(b: &[Piece], first: usize, held: &Expr) -> Option<Cases> {
    let mut tests = vec![first];
    let mut near = BTreeSet::new();
    let mut k = 0;
    while let Some(&at) = tests.get(k) {
        k += 1;
        let Out::If(c, yes, no) = &b[at].out else { continue };
        numbers(c, &mut near);
        for t in [*yes, *no] {
            let only = b[t].body.is_empty() && b[t].preds.iter().all(|p| tests.contains(p)) && !tests.contains(&t);
            let again = matches!(&b[t].out, Out::If(c, ..) if value(c, held, 0).is_some());
            if only && again {
                tests.push(t);
            }
        }
    }
    let goes = |n: i64| -> Option<usize> {
        let mut at = first;
        for _ in 0..=tests.len() {
            let Out::If(c, yes, no) = &b[at].out else { return Some(at) };
            if !tests.contains(&at) {
                return Some(at);
            }
            at = if value(c, held, n)? != 0 { *yes } else { *no };
        }
        None
    };
    // Far from every number, both ways, it's none of the cases.
    let other = goes(i64::from(i32::MAX) - 7)?;
    if goes(i64::from(i32::MIN) + 7)? != other {
        return None;
    }
    let mut to: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
    let list: Vec<i64> = near.into_iter().collect();
    for n in &list {
        let t = goes(*n)?;
        if t != other {
            to.entry(t).or_default().push(*n);
        }
    }
    // A stretch of numbers is no list of cases, but for its ends.
    for w in list.windows(2) {
        if w[1] - w[0] > 1 && goes(w[0] + 1)? != other {
            return None;
        }
    }
    Some(Cases { to, other, tests })
}

/// How many times a place in the frame is looked at or written in some blocks.
pub fn seen<'p>(b: impl Iterator<Item = &'p Piece>, v: Var) -> u32 {
    let mut n = 0;
    let mut one = |e: &Expr| n += u32::from(matches!(e, Expr::Local(w, _) if *w == v));
    for p in b {
        each_expr(&p.body, &mut one);
        match &p.out {
            Out::If(e, ..) | Out::Switch(e, _) | Out::Return(Some(e)) => e.each(&mut one),
            _ => {}
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `x > 5` first, then each number: a tree of tests is the same `switch` as a chain.
    #[test]
    fn a_tree_of_tests_is_a_list_of_cases() {
        let x = Expr::Var(0);
        let piece = |out, preds: &[usize]| Piece { start: 0, body: Vec::new(), out, preds: preds.to_vec() };
        let test = |o, n, yes, no, preds: &[usize]| piece(Out::If(Expr::bin(o, x.clone(), Expr::num(n)), yes, no), preds);
        let b = [
            test(Bin::Gt, 5, 2, 1, &[]),
            test(Bin::Eq, 5, 4, 3, &[0]),
            test(Bin::Eq, 9, 5, 6, &[0]),
            test(Bin::Eq, 1, 5, 6, &[1]),
            piece(Out::Return(None), &[1]),
            piece(Out::Return(None), &[2, 3]),
            piece(Out::Return(None), &[2, 3]),
        ];
        let c = find(&b, 0, &x).expect("cases");
        assert_eq!(c.other, 6);
        assert_eq!(c.to, BTreeMap::from([(4, vec![5]), (5, vec![1, 9])]));
    }
}

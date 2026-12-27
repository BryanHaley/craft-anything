//! A `switch` with few cases, or far apart: the compiler tests for them one after another, or
//! halves what's left each time, before any case's own code.

use crate::raise::{Out, Piece};
use crate::structure::succs;
use crate::tree::{Bin, Expr, Stmt, Ty, Un, Var};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The most numbers one case is written for.
const MOST: i64 = 64;
/// Past every number tested for.
const FAR: i64 = 0x7fff_fff0;

/// What a test is about: the one side that isn't a number, without what's done to it.
fn subject(c: &Expr) -> Option<&Expr> {
    fn inner(e: &Expr) -> &Expr {
        match e {
            Expr::Cast(Ty::Int(4, _), x) => inner(x),
            Expr::Bin(Bin::Add | Bin::Sub, x, n) if matches!(**n, Expr::Num(..)) => inner(x),
            e => e,
        }
    }
    match c {
        Expr::Un(Un::No, x) => subject(x),
        Expr::Bin(o, a, b) if o.compares() => match (&**a, &**b) {
            (Expr::Num(..), x) | (x, Expr::Num(..)) => Some(inner(x)),
            _ => None,
        },
        _ => None,
    }
}

/// An expression's value when `x` is `v`, and whether it's without a sign.
fn value(e: &Expr, x: &Expr, v: i64) -> Option<(i64, bool)> {
    if e == x {
        return Some((v, matches!(x, Expr::At(Ty::Int(_, false), _))));
    }
    let cut = |v: i64, bare: bool| (if bare { i64::from(v as u32) } else { i64::from(v as i32) }, bare);
    match e {
        Expr::Num(n, t) => Some(cut(*n, matches!(t, Ty::Int(_, false)))),
        Expr::Cast(Ty::Int(4, sign), a) => Some(cut(value(a, x, v)?.0, !sign)),
        Expr::Un(Un::No, a) => Some((i64::from(value(a, x, v)?.0 == 0), false)),
        Expr::Bin(o, a, b) => {
            let ((a, i), (b, j)) = (value(a, x, v)?, value(b, x, v)?);
            let bare = i || j;
            let ((a, _), (b, _)) = (cut(a, bare), cut(b, bare));
            let r = match o {
                Bin::Add => return Some(cut(a + b, bare)),
                Bin::Sub => return Some(cut(a - b, bare)),
                Bin::Eq => a == b,
                Bin::Ne => a != b,
                Bin::Lt => a < b,
                Bin::Le => a <= b,
                Bin::Gt => a > b,
                Bin::Ge => a >= b,
                _ => return None,
            };
            Some((i64::from(r), false))
        }
        _ => None,
    }
}

fn numbers(e: &Expr, out: &mut BTreeSet<i64>) {
    e.each(&mut |x| {
        if let Expr::Num(n, _) = x {
            out.insert(*n);
        }
    });
}

/// Whether a number is taken off, or put on, what a test is about.
fn less(c: &Expr) -> bool {
    let mut found = false;
    c.each(&mut |x| found |= matches!(x, Expr::Bin(Bin::Add | Bin::Sub, _, n) if matches!(**n, Expr::Num(..))));
    found
}

/// Turn each such run of tests into one choice.
///
/// `each` when its compiler asks for each number by itself, so that a range is no `switch`; `asked`
/// is [`crate::raise::Raised::asked`]; `takes` as in [`crate::language::Habits::takes`].
pub fn find(
    b: &mut Vec<Piece>,
    edges: &mut HashMap<(usize, usize), Vec<Stmt>>,
    early: &HashMap<usize, Vec<(usize, Var)>>,
    (each, takes): (bool, bool),
    asked: Option<&BTreeSet<u32>>,
) {
    for h in 0..b.len() {
        one(b, edges, early, h, (each, takes, asked));
    }
}

fn one(
    b: &mut Vec<Piece>,
    edges: &mut HashMap<(usize, usize), Vec<Stmt>>,
    early: &HashMap<usize, Vec<(usize, Var)>>,
    h: usize,
    (each, takes, asked): (bool, bool, Option<&BTreeSet<u32>>),
) -> Option<()> {
    let Out::If(c, ..) = &b[h].out else { return None };
    let x = subject(c).filter(|x| !matches!(x, Expr::Num(..))).cloned()?;
    let mut calls = false;
    x.each(&mut |e| calls |= matches!(e, Expr::Call(_)));
    if calls {
        return None;
    }
    // A variable's copy is what a `switch` looks at, and the variable itself what an `if` does.
    let told = asked.filter(|_| matches!(x, Expr::Var(_))).map(|a| a.contains(&b[h].start));
    if told == Some(false) {
        return None;
    }
    let sure = told == Some(true);
    let sets = |k: usize| early.get(&k).map_or(&[][..], |l| l);
    // Only what's set for one of the ways on is done in a test after the first.
    let only = |k: usize, from: usize| {
        b[k].body[from..]
            .iter()
            .all(|s| matches!(s, Stmt::Set(v, e) if sets(k).iter().any(|x| x.1 == *v) && matches!(e, Expr::Num(..) | Expr::Var(_)) && Expr::Var(*v) != x))
    };
    let (mut tests, mut todo) = (BTreeSet::from([h]), succs(&b[h].out));
    while let Some(k) = todo.pop() {
        if tests.contains(&k) || b[k].preds.iter().any(|p| !tests.contains(p)) || k == 0 || !only(k, 0) {
            continue;
        }
        let same = match &b[k].out {
            Out::If(c, ..) => subject(c) == Some(&x),
            // A bare jump, close by.
            Out::To(t) => b[k].body.is_empty() && *t > k && tests.contains(&(k - 1)),
            _ => false,
        };
        if same {
            tests.insert(k);
            todo.extend(succs(&b[k].out));
        }
    }
    let ifs = tests.iter().filter(|k| matches!(b[**k].out, Out::If(..))).count();
    // All of them come before what they choose from.
    if ifs < 2 && !sure || tests.last().is_some_and(|l| l - h + 1 != tests.len()) {
        return None;
    }
    if takes && !tests.iter().any(|k| matches!(&b[*k].out, Out::If(c, ..) if less(c))) {
        return None;
    }
    let equal = tests.iter().filter(|k| matches!(&b[**k].out, Out::If(Expr::Bin(Bin::Eq | Bin::Ne, ..), ..))).count();
    let mut marks = BTreeSet::new();
    for k in &tests {
        if let Out::If(c, ..) = &b[*k].out {
            numbers(c, &mut marks);
        }
    }
    // Follow one number to where it goes, and what's set on the way.
    let go = |v: i64| -> Option<(usize, Vec<Stmt>)> {
        let (mut at, mut done) = (h, Vec::new());
        for _ in 0..200 {
            let next = match &b[at].out {
                Out::If(c, yes, no) => {
                    if value(c, &x, v)?.0 != 0 {
                        *yes
                    } else {
                        *no
                    }
                }
                Out::To(t) => *t,
                _ => return None,
            };
            for s in &b[at].body {
                if let Stmt::Set(v, _) = s
                    && sets(at).contains(&(next, *v))
                {
                    done.push(s.clone());
                }
            }
            done.extend(edges.get(&(at, next)).into_iter().flatten().cloned());
            if !tests.contains(&next) {
                return Some((next, done));
            }
            at = next;
        }
        None
    };
    let rest = go(FAR)?;
    if go(-FAR)? != rest {
        return None;
    }
    // Without a sign, the numbers from nothing up are far from those below.
    let mut look: BTreeSet<i64> = BTreeSet::from([-1, 0]);
    let list: Vec<i64> = marks.iter().copied().filter(|n| n.abs() < FAR / 4).collect();
    for n in &list {
        look.extend(n - 1..=n + 1);
        for m in &list {
            look.extend(n + m - 1..=n + m + 1);
        }
    }
    let mut cases: BTreeMap<i64, (usize, Vec<Stmt>)> = BTreeMap::new();
    let look: Vec<i64> = look.into_iter().collect();
    for (k, n) in look.iter().enumerate() {
        let next = look.get(k + 1).copied().unwrap_or(*n);
        // Between two of these all go the same way.
        let between = if next > n + 1 { go(n + 1)? } else { rest.clone() };
        if between != rest {
            if next - n > MOST {
                return None;
            }
            for v in n + 1..next {
                cases.insert(v, go(v)?);
            }
        }
        let to = go(*n)?;
        if to != rest {
            cases.insert(*n, to);
        }
    }
    // Nor is a test whether to go round again.
    if each && (equal < cases.len() || rest.0 <= h) {
        return None;
    }
    let kinds: BTreeSet<usize> = cases.values().map(|c| c.0).collect();
    // One way for all of them is a condition with several parts, and so is a long run of numbers
    // that few tests tell from the rest.
    if !sure && (cases.len() < 2 || kinds.len() < 2 && cases.len() < 4 || kinds.len() < 3 && cases.len() > 4 * ifs) || cases.is_empty() {
        return None;
    }
    let mut made: Vec<((usize, Vec<Stmt>), usize)> = Vec::new();
    let mut place = |b: &mut Vec<Piece>, to: &(usize, Vec<Stmt>)| -> usize {
        if let Some(m) = made.iter().find(|m| m.0 == *to) {
            return m.1;
        }
        let k = if to.1.is_empty() {
            b[to.0].preds.push(h);
            to.0
        } else {
            let start = b[h].start + 1 + made.len() as u32;
            b.push(Piece { start: start.wrapping_add(0x4000_0000), body: to.1.clone(), out: Out::To(to.0), preds: vec![h] });
            let k = b.len() - 1;
            b[to.0].preds.push(k);
            k
        };
        made.push((to.clone(), k));
        k
    };
    let to: Vec<(i64, usize)> = cases.iter().map(|(n, t)| (*n, place(b, t))).collect();
    let default = place(b, &rest);
    let gone: Vec<usize> = tests.iter().copied().filter(|k| *k != h).collect();
    let own: BTreeSet<Var> = sets(h).iter().map(|s| s.1).collect();
    b[h].body.retain(|s| !matches!(s, Stmt::Set(v, Expr::Num(..) | Expr::Var(_)) if own.contains(v)));
    // Numbers tested for as ones without a sign are of such a type.
    let bare = Expr::Cast(Ty::Int(4, false), Box::new(x.clone()));
    let mut unsigned = false;
    for k in &tests {
        if let Out::If(c, ..) = &b[*k].out {
            c.each(&mut |e| unsigned |= matches!(e, Expr::Bin(Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge, a, b) if **a == bare || **b == bare));
        }
    }
    // Three or more from nothing up, and no test for less: a type that has nothing below has no need of one.
    let mut less = false;
    for k in &tests {
        if let Out::If(c, ..) = &b[*k].out {
            c.each(&mut |e| less |= matches!(e, Expr::Bin(Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge, ..)));
        }
    }
    unsigned |= !less && tests.len() > 2 && cases.keys().min() == Some(&0);
    b[h].out = Out::Pick(if unsigned { bare } else { x }, to, default);
    for p in b.iter_mut() {
        p.preds.retain(|x| !gone.contains(x));
    }
    for k in &tests {
        for t in [k + 1].into_iter().chain(gone.iter().copied()) {
            edges.remove(&(*k, t));
        }
        edges.retain(|e, _| e.0 != *k);
    }
    // The tests' own ways out are the choice's now.
    let kept: BTreeSet<usize> = succs(&b[h].out).into_iter().collect();
    for (k, p) in b.iter_mut().enumerate() {
        if !kept.contains(&k) {
            p.preds.retain(|x| *x != h);
        }
        let mut seen = BTreeSet::new();
        p.preds.retain(|x| seen.insert(*x));
    }
    for k in gone {
        b[k].preds.clear();
        b[k].body.clear();
        b[k].out = Out::Stop;
    }
    Some(())
}

//! Source as people write it, for the compilers that turn it into the same code: what's said twice
//! on the way to one place, and what's left empty.

use crate::raise::{Out, Piece, Raised};
use crate::tree::{Bin, Expr, INT, Loop, Stmt, Ty, Var, each_body_mut};
use crate::structure::ends;
use std::collections::{BTreeMap, BTreeSet};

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

fn uses(e: &Expr, v: Var) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::Var(y) | Expr::Local(y, _) if *y == v));
    found
}

fn with(e: &Expr, v: Var, to: &Expr) -> Expr {
    let mut e = e.clone();
    e.each_mut(&mut |x| {
        if *x == Expr::Var(v) {
            *x = to.clone();
        }
    });
    e
}

/// A condition in one form of the several that mean the same.
fn canon(e: &Expr) -> Expr {
    let mut e = e.clone();
    e.each_mut(&mut |x| {
        *x = match std::mem::replace(x, Expr::num(0)) {
            Expr::Num(v, Ty::Int(4, false)) => Expr::Num(v, INT),
            Expr::Bin(o @ (Bin::Gt | Bin::Ge), a, b) => Expr::Bin(o.swapped(), b, a),
            Expr::Bin(o @ (Bin::Eq | Bin::Ne), a, b) if matches!(*a, Expr::Num(..)) => Expr::Bin(o, b, a),
            x => x,
        };
    });
    e
}

/// The test a loop has at its start, when the one before it asks the same of the first time round:
/// a compiler puts a loop's test at its end, and once more before it.
fn first_test(guard: &Expr, again: &Expr, sets: &[(Var, Expr)], body: &[Stmt]) -> Option<Expr> {
    let mut calls = false;
    again.each(&mut |x| calls |= matches!(x, Expr::Call(_)));
    if calls {
        return None;
    }
    let guard = canon(guard);
    let mut entry = canon(again);
    let mut asked = guard.clone();
    if entry == asked {
        return Some(again.clone());
    }
    for (v, e) in sets.iter().rev() {
        entry = canon(&with(&entry, *v, e));
        asked = canon(&with(&asked, *v, e));
        if entry == asked || entry == guard {
            return Some(again.clone());
        }
    }
    // Counted up to a number: "not there yet" is "less" when it starts below it.
    let Expr::Bin(Bin::Ne, a, n) = again else { return None };
    let (v, n) = match (&**a, &**n) {
        (Expr::Var(v), n) => (*v, n),
        (n, Expr::Var(v)) => (*v, n),
        _ => return None,
    };
    let steps = body.iter().any(|s| matches!(s, Stmt::Set(x, Expr::Bin(Bin::Add, y, k)) if *x == v && **y == Expr::Var(v) && matches!(**k, Expr::Num(1.., _))));
    let start = canon(&sets.iter().rev().find(|s| s.0 == v)?.1);
    if !steps || !matches!(start, Expr::Num(..)) {
        return None;
    }
    let bare = |e: &Expr| match e {
        Expr::Cast(Ty::Int(4, _), x) => canon(x),
        e => canon(e),
    };
    match &guard {
        Expr::Bin(Bin::Lt, x, y) if **x == start && bare(y) == bare(n) => Some(Expr::Bin(Bin::Lt, Box::new(Expr::Var(v)), y.clone())),
        Expr::Bin(Bin::Ne, x, y) if **y == start && start == Expr::num(0) && bare(x) == bare(n) => {
            let whole = |e: Expr| Box::new(Expr::cast(Ty::Int(4, false), e));
            Some(Expr::Bin(Bin::Lt, whole(Expr::Var(v)), whole(n.clone())))
        }
        _ => None,
    }
}

/// Whether something goes on with the loop whose body this is.
fn continues(body: &[Stmt]) -> bool {
    body.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::Loop(..) => false,
        s => s.bodies().iter().any(|b| continues(b)),
    })
}

/// Loops tested before each time round.
pub fn loops(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            let found = match &b[k] {
                Stmt::If(g, yes, no) if no.is_empty() => match yes.split_last() {
                    Some((Stmt::Loop(Loop::Do, c, inner), first)) if first.iter().all(|s| matches!(s, Stmt::Set(..))) => {
                        let set = |s: &Stmt| if let Stmt::Set(v, e) = s { Some((*v, e.clone())) } else { None };
                        let mut sets: Vec<(Var, Expr)> = b[..k].iter().rev().map_while(set).collect();
                        sets.reverse();
                        sets.extend(first.iter().filter_map(set));
                        // What's set on the way in must matter only inside.
                        let after = |v: Var| {
                            b[k + 1..].iter().any(|s| {
                                let mut found = false;
                                crate::tree::each_expr(std::slice::from_ref(s), &mut |e| found |= uses(e, v));
                                found
                            })
                        };
                        let own = first.iter().all(|s| matches!(s, Stmt::Set(v, _) if !after(*v)));
                        first_test(g, c, &sets, inner).filter(|_| own).map(|c| (c, first.to_vec(), inner.clone()))
                    }
                    _ => None,
                },
                _ => None,
            };
            if let Some((c, first, inner)) = found {
                let n = first.len();
                b.splice(k..=k, first.into_iter().chain([Stmt::Loop(Loop::While, c, inner)]));
                k += n;
            }
            k += 1;
        }
        for s in b.iter_mut() {
            let Stmt::Loop(kind @ Loop::While, c, inner) = s else { continue };
            // The step of what the test looks at, last or before others' steps.
            let step = |s: &Stmt| matches!(s, Stmt::Set(v, e) if uses(e, *v));
            let from = inner.len() - inner.iter().rev().take_while(|s| step(s)).count();
            if continues(inner) {
                continue;
            }
            let Some(at) = (from..inner.len()).rev().find(|k| matches!(&inner[*k], Stmt::Set(v, _) if uses(c, *v))) else { continue };
            let Stmt::Set(v, _) = &inner[at] else { continue };
            if inner[at + 1..].iter().all(|s| matches!(s, Stmt::Set(x, e) if x != v && !uses(e, *v)))
                && !matches!(&inner[at], Stmt::Set(_, e) if inner[at + 1..].iter().any(|s| matches!(s, Stmt::Set(x, _) if uses(e, *x))))
            {
                let last = inner.remove(at);
                inner.push(last);
                *kind = Loop::For(1);
            }
        }
    });
}

/// Values that go up in step with a loop's counter are places in an array: `v[i]`, which a compiler
/// turns into a pointer of its own.
pub fn arrays(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            while let Some((at, v, e)) = in_step(b, k) {
                let Stmt::Loop(_, c, inner) = &mut b[k] else { break };
                let last = inner.iter().rposition(|s| matches!(s, Stmt::Set(x, _) if *x == v));
                if let Some(j) = last {
                    inner.remove(j);
                }
                let mut swap = |x: &mut Expr| {
                    if *x == Expr::Var(v) {
                        *x = e.clone();
                    }
                };
                c.each_mut(&mut swap);
                crate::tree::each_expr_mut(inner, &mut swap);
                b.remove(at);
                k -= 1;
            }
            k += 1;
        }
    });
}

/// A variable set before the loop at `k` that goes up with its counter: where it's set, which it
/// is, and what it is at each time round.
fn in_step(b: &[Stmt], k: usize) -> Option<(usize, Var, Expr)> {
    let Stmt::Loop(_, c, inner) = &b[k] else { return None };
    if continues(inner) {
        return None;
    }
    let sets = |body: &[Stmt], v: Var| {
        let mut n = 0;
        crate::tree::each_stmt(body, &mut |s| n += u32::from(matches!(s, Stmt::Set(x, _) if *x == v)));
        n
    };
    let step = |v: Var| -> Option<(usize, i64)> {
        if sets(inner, v) != 1 {
            return None;
        }
        inner.iter().enumerate().find_map(|(j, s)| match s {
            Stmt::Set(x, Expr::Bin(o @ (Bin::Add | Bin::Sub), a, n)) if *x == v && **a == Expr::Var(v) => match **n {
                Expr::Num(n, _) if n != 0 => Some((j, if *o == Bin::Add { n } else { -n })),
                _ => None,
            },
            _ => None,
        })
    };
    let from = k - b[..k].iter().rev().take_while(|s| matches!(s, Stmt::Set(..))).count();
    let start = |j: usize| if let Stmt::Set(v, e) = &b[j] { Some((*v, e)) } else { None };
    // The counter: from a number, by one, up or down.
    let (i, at, first, way) = (from..k).find_map(|j| {
        let (v, e) = start(j)?;
        let (at, by) = step(v)?;
        match e {
            Expr::Num(n, _) if by.abs() == 1 && (*n == 0 || by == -1) && uses(c, v) => Some((v, at, *n, by)),
            _ => None,
        }
    })?;
    let mut changes = false;
    crate::tree::each_stmt(inner, &mut |s| changes |= matches!(s, Stmt::Store(..) | Stmt::CopyAll(..)));
    crate::tree::each_expr(inner, &mut |e| changes |= matches!(e, Expr::Call(_)));
    for j in from..k {
        let Some((v, e)) = start(j).filter(|s| s.0 != i) else { continue };
        let Some((own, by)) = step(v) else { continue };
        // Nothing between the two steps looks at either.
        let (low, high) = (own.min(at), own.max(at));
        let mut looked = false;
        crate::tree::each_expr(&inner[low + 1..high], &mut |x| looked |= uses(x, v) || uses(x, i));
        let (mut loads, mut calls, mut moves) = (false, false, false);
        e.each(&mut |x| match x {
            Expr::At(..) => loads = true,
            Expr::Call(_) => calls = true,
            Expr::Var(x) => moves |= sets(inner, *x) > 0,
            _ => {}
        });
        let mut later = false;
        crate::tree::each_expr(&b[j + 1..k], &mut |x| later |= uses(x, v));
        crate::tree::each_expr(&b[k + 1..], &mut |x| later |= uses(x, v));
        let again = b[j + 1..k].iter().any(|s| matches!(s, Stmt::Set(x, _) if *x == v || uses(e, *x)));
        if looked || calls || moves || later || again || loads && changes {
            continue;
        }
        // `e + (i - first) * by`, as far as `by` goes with the counter.
        let by = by * way;
        let far = if by == 1 { Expr::Var(i) } else { Expr::bin(Bin::Mul, Expr::Var(i), Expr::num(by)) };
        let from = crate::raise::add(e.clone(), -first * by);
        return Some((j, v, if from == Expr::num(0) { far } else { Expr::bin(Bin::Add, from, far) }));
    }
    None
}

/// Values a variable already has aren't put there again: a compiler gives a constant's register
/// its value once, before the ways part that need it.
pub fn repeats(body: &mut Vec<Stmt>) {
    fn walk(b: &mut Vec<Stmt>, known: &mut BTreeMap<Var, i64>) {
        let mut k = 0;
        while k < b.len() {
            if let Stmt::Set(v, Expr::Num(n, _)) = &b[k] {
                if known.insert(*v, *n) == Some(*n) {
                    b.remove(k);
                    continue;
                }
                k += 1;
                continue;
            }
            // What's set anywhere inside, or looked at by its address, isn't known after.
            let mut lost: BTreeSet<Var> = BTreeSet::new();
            crate::tree::each_stmt(std::slice::from_ref(&b[k]), &mut |s| {
                if let Stmt::Set(v, _) = s {
                    lost.insert(*v);
                }
            });
            match &mut b[k] {
                Stmt::If(_, yes, no) => {
                    for x in [yes, no] {
                        walk(x, &mut known.clone());
                    }
                }
                Stmt::Loop(_, _, inner) => walk(inner, &mut known.iter().filter(|(v, _)| !lost.contains(v)).map(|(v, n)| (*v, *n)).collect()),
                Stmt::Switch(_, cases) => {
                    for c in cases {
                        walk(&mut c.body, &mut known.iter().filter(|(v, _)| !lost.contains(v)).map(|(v, n)| (*v, *n)).collect());
                    }
                }
                Stmt::Label(_) => known.clear(),
                _ => {}
            }
            known.retain(|v, _| !lost.contains(v));
            k += 1;
        }
    }
    walk(body, &mut BTreeMap::new());
}

/// A short `return` in one of the two places GCC tells apart: `if (c) return x;` puts it out of the
/// way, and `if (!c) { ... } return x;` in it, so what's in the way was the second. `one` when only
/// a single comparison does so.
pub fn late(body: &mut Vec<Stmt>, one: bool) {
    let short = |b: &[Stmt]| matches!(b, [Stmt::Return(Some(Expr::Num(..) | Expr::Var(_)))]);
    let mut k = 0;
    while k < body.len() {
        let last = k + 2 == body.len();
        let turn = match &body[k] {
            Stmt::If(c, yes, no) if no.is_empty() && !(one && matches!(c, Expr::Bin(Bin::Both | Bin::Either, ..))) => {
                let rest = &body[k + 1..];
                if short(yes) && rest.len() > 1 && ends(rest) {
                    Some(false)
                } else if last && short(rest) && yes.len() > 1 && ends(yes) {
                    Some(true)
                } else {
                    None
                }
            }
            _ => None,
        };
        let Some(out) = turn else {
            k += 1;
            continue;
        };
        let rest = body.split_off(k + 1);
        let Some(Stmt::If(c, yes, _)) = body.pop() else { return };
        body.push(Stmt::If(c.opposite(), rest, Vec::new()));
        body.extend(yes);
        // What came out of the branch goes on being looked at; what went into it too.
        if out {
            k += 1;
        } else {
            if let Some(Stmt::If(_, inner, _)) = body.get_mut(k) {
                late(inner, one);
            }
            return;
        }
    }
}

/// A loop that counts down to nothing without the count mattering was written counting up: GCC
/// before 4 turned such loops round.
pub fn turned(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        for k in 1..b.len() {
            let Some((v, n, step)) = counts_down(b, k) else { continue };
            b[k - 1] = Stmt::Set(v, Expr::num(0));
            let Stmt::Loop(kind, c, inner) = &mut b[k] else { continue };
            inner.remove(step);
            inner.push(Stmt::Set(v, Expr::bin(Bin::Add, Expr::Var(v), Expr::num(1))));
            *c = Expr::bin(Bin::Lt, Expr::Var(v), Expr::num(n));
            *kind = Loop::For(1);
        }
    });
}

/// The counter of such a loop, how many times it goes round, and where in it the step is.
fn counts_down(b: &[Stmt], k: usize) -> Option<(Var, i64, usize)> {
    let (Stmt::Set(v, Expr::Num(first, _)), Stmt::Loop(Loop::Do, c, inner)) = (&b[k - 1], &b[k]) else { return None };
    let down = matches!(c, Expr::Bin(Bin::Ge, x, z) if **x == Expr::Var(*v) && matches!(**z, Expr::Num(0, _)));
    if !down || *first < 1 || continues(inner) {
        return None;
    }
    let step = inner.iter().position(|s| {
        matches!(s, Stmt::Set(x, Expr::Bin(Bin::Sub, a, n)) if x == v && **a == Expr::Var(*v) && matches!(**n, Expr::Num(1, _)))
    })?;
    let mut others = 0;
    crate::tree::each_stmt(inner, &mut |s| others += u32::from(matches!(s, Stmt::Set(x, _) if x == v)));
    // Each time round has to do as well in any order: it only stores, each at its own place.
    let (mut used, mut reads, mut stores) = (false, false, true);
    for (j, s) in inner.iter().enumerate().filter(|(j, _)| *j != step) {
        let _ = j;
        stores &= matches!(s, Stmt::Store(_, a, _, _) if uses(a, *v));
        for e in s.exprs() {
            used |= uses(e, *v);
            e.each(&mut |x| reads |= matches!(x, Expr::At(..) | Expr::Call(_)));
        }
        s.bodies().into_iter().for_each(|b| crate::tree::each_expr(b, &mut |x| used |= uses(x, *v)));
    }
    let mut later = false;
    crate::tree::each_expr(&b[k + 1..], &mut |x| later |= uses(x, *v));
    (others == 1 && !later && (!used || stores && !reads)).then_some((*v, first + 1, step))
}

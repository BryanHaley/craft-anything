//! Source as people write it, for the compilers that turn it into the same code: what's said twice
//! on the way to one place, and what's left empty.

use crate::raise::{Out, Piece, Raised};
use crate::structure::ends;
use crate::tree::{Bin, Expr, INT, Loop, Stmt, Ty, Un, Var, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet};

/// A name for a new block made from another: jumps go by them.
fn own_start(r: &Raised, like: usize) -> u32 {
    let mut start = r.blocks[like].start;
    while r.blocks.iter().any(|b| b.start == start) {
        start = start.wrapping_add(0x1000_0000);
    }
    start
}

/// What's to be done on the way to a `switch`'s case gets a block of its own there.
pub fn cases(r: &mut Raised) {
    let mut ways: Vec<(usize, usize)> = r.edges.keys().copied().filter(|(a, _)| matches!(r.blocks[*a].out, Out::Switch(..))).collect();
    ways.sort_unstable();
    for (a, t) in ways {
        let Some(body) = r.edges.remove(&(a, t)) else { continue };
        let new = r.blocks.len();
        let start = own_start(r, t);
        r.blocks.push(Piece { start, body, out: Out::To(t), preds: vec![a] });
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

/// `v = 0; if (c) return d; return v;` is `return c && d;`, and with 1 `return !c || d;`.
pub fn answers(body: &mut Vec<Stmt>, vars: &[crate::tree::Slot]) {
    each_body_mut(body, &mut |b| {
        let n = b.len();
        if n < 2 {
            return;
        }
        let (Stmt::If(c, yes, no), Stmt::Return(Some(last))) = (&b[n - 2], &b[n - 1]) else { return };
        let ([Stmt::Return(Some(d))], true) = (&yes[..], no.is_empty()) else { return };
        let (known, from) = match (last, b.len().checked_sub(3).map(|k| &b[k])) {
            (Expr::Num(v, _), _) => (*v, n - 2),
            (Expr::Var(v), Some(Stmt::Set(x, Expr::Num(k, _)))) if v == x && !uses(c, *v) && !uses(d, *v) => (*k, n - 3),
            _ => return,
        };
        if d.ty(vars) != Ty::Bool || !matches!(known, 0 | 1) {
            return;
        }
        let both = if known == 0 { Expr::bin(Bin::Both, c.clone(), d.clone()) } else { Expr::bin(Bin::Either, c.clone().opposite(), d.clone()) };
        b.truncate(from);
        b.push(Stmt::Return(Some(both)));
    });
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
            Expr::Bin(Bin::Add, a, b) if matches!(*b, Expr::Num(0, _)) => *a,
            Expr::Bin(Bin::Add, a, b) if matches!(*a, Expr::Num(0, _)) => *b,
            Expr::Bin(Bin::Mul, a, _) if matches!(*a, Expr::Num(0, _)) => *a,
            x => x,
        };
        // More than none, without a sign, is any at all.
        let none = |e: &Expr| matches!(e, Expr::Num(0, _)) || matches!(e, Expr::Cast(_, z) if matches!(**z, Expr::Num(0, _)));
        if let Expr::Bin(Bin::Lt, a, b) = x
            && let Expr::Cast(Ty::Int(4, false), n) = &**b
            && none(a)
        {
            *x = Expr::bin(Bin::Ne, (**n).clone(), Expr::num(0));
        }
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
    if entry == asked || shifted(&guard, &entry, body) {
        return Some(if entry == asked { again.clone() } else { guard });
    }
    // One that asks for less, and is left before anything's done, had two tests: Visual C++ makes other
    // code of `for (; a;) { if (b) break;`.
    let left = matches!(again, Expr::Bin(Bin::Lt | Bin::Gt, ..)) && matches!(body.first(), Some(Stmt::If(_, out, _)) if matches!(out[..], [Stmt::Break]));
    for (v, e) in sets.iter().rev() {
        entry = canon(&with(&entry, *v, e));
        asked = canon(&with(&asked, *v, e));
        if entry == asked || entry == guard {
            return (!left || !matches!(entry, Expr::Bin(Bin::Ne, ..))).then(|| again.clone());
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

/// Whether `again` asks of a number, before it's shifted into the variable `guard` asks of, the same
/// as that: `x >> 1 > 15` is `x > 31`.
fn shifted(guard: &Expr, again: &Expr, body: &[Stmt]) -> bool {
    let more = |e: &Expr| match e {
        Expr::Bin(Bin::Lt, n, x) => match (&**n, &**x) {
            (Expr::Num(n, _), Expr::Var(v)) => Some((*n, *v)),
            (Expr::Num(n, _), Expr::Cast(Ty::Int(4, false), x)) if matches!(**x, Expr::Var(_)) => {
                if let Expr::Var(v) = **x {
                    Some((*n, v))
                } else {
                    None
                }
            }
            _ => None,
        },
        _ => None,
    };
    let (Some((n, v)), Some((m, w))) = (more(guard), more(again)) else { return false };
    let mut found = false;
    crate::tree::each_stmt(body, &mut |s| {
        if let Stmt::Set(x, Expr::Bin(Bin::Shr, a, k)) = s
            && let (Expr::Var(from), Expr::Num(k @ 1..32, _)) = (&**a, &**k)
        {
            found |= *x == v && *from == w && n >= 0 && m == ((n + 1) << k) - 1;
        }
    });
    found
}

/// Whether something goes on with the loop whose body this is.
fn continues(body: &[Stmt]) -> bool {
    body.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::Loop(..) => false,
        s => s.bodies().iter().any(|b| continues(b)),
    })
}

/// Loops tested before each time round; `steps` when it doesn't show which of them were a `for`.
pub fn loops(body: &mut Vec<Stmt>, steps: bool) {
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
        for s in b.iter_mut().filter(|_| steps) {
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
///
/// `any` when a counter may start anywhere, as compilers for DOS leave it.
pub fn arrays(body: &mut Vec<Stmt>, any: bool) {
    each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            if in_step(b, k, any).is_none()
                && let Some(later) = counted_last(&b[k])
            {
                let before = std::mem::replace(&mut b[k], later);
                if in_step(b, k, any).is_none() {
                    b[k] = before;
                }
            }
            while let Some((at, v, e)) = in_step(b, k, any) {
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

/// A loop with its counter's step after everything else, where nothing in between looks at it.
fn counted_last(s: &Stmt) -> Option<Stmt> {
    let Stmt::Loop(kind, c, inner) = s else { return None };
    if continues(inner) {
        return None;
    }
    let at = inner.iter().position(
        |s| matches!(s, Stmt::Set(v, Expr::Bin(Bin::Add | Bin::Sub, a, n)) if **a == Expr::Var(*v) && matches!(**n, Expr::Num(1, _)) && uses(c, *v)),
    )?;
    let Stmt::Set(v, _) = &inner[at] else { return None };
    let mut looked = false;
    crate::tree::each_expr(&inner[at + 1..], &mut |x| looked |= uses(x, *v));
    crate::tree::each_stmt(&inner[at + 1..], &mut |s| {
        looked |= matches!(s, Stmt::Set(x, _) if x == v) || matches!(s, Stmt::Break | Stmt::Return(_) | Stmt::Goto(_))
    });
    if looked || at + 1 == inner.len() {
        return None;
    }
    let mut inner = inner.clone();
    let step = inner.remove(at);
    inner.push(step);
    Some(Stmt::Loop(kind.clone(), c.clone(), inner))
}

/// How much an expression grows when a variable does by one, if that's always the same.
fn slope(e: &Expr, v: Var) -> Option<i64> {
    match e {
        Expr::Var(x) if *x == v => Some(1),
        e if !uses(e, v) => Some(0),
        Expr::Cast(Ty::Int(4, _), x) => slope(x, v),
        Expr::Bin(Bin::Add, a, b) => Some(slope(a, v)? + slope(b, v)?),
        Expr::Bin(Bin::Sub, a, b) => Some(slope(a, v)? - slope(b, v)?),
        Expr::Bin(Bin::Mul, a, b) => match (&**a, &**b) {
            (x, Expr::Num(n, _)) | (Expr::Num(n, _), x) => Some(slope(x, v)? * n),
            _ => None,
        },
        _ => None,
    }
}

/// A variable set before the loop at `k` that goes up with its counter: where it's set, which it
/// is, and what it is at each time round.
fn in_step(b: &[Stmt], k: usize, any: bool) -> Option<(usize, Var, Expr)> {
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
    // The counter: by one, up or down, and what it starts at where that's a number.
    let counter = |known: bool| {
        (from..k).find_map(|j| {
            let (v, e) = start(j)?;
            let (at, by) = step(v).filter(|s| s.1.abs() == 1 && uses(c, v))?;
            match e {
                Expr::Num(n, _) => (known && (*n == 0 || by == -1 || any)).then_some((v, at, Some(*n), by)),
                _ => (!known).then_some((v, at, None, by)),
            }
        })
    };
    // One that's set further up may still be what others are worked out from.
    let above = || {
        inner
            .iter()
            .find_map(|s| if let Stmt::Set(v, _) = s { step(*v).filter(|s| s.1.abs() == 1 && uses(c, *v)).map(|(at, by)| (*v, at, None, by)) } else { None })
    };
    let (i, at, first, way) = counter(true).or_else(|| counter(false)).or_else(above)?;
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
            Expr::Var(x) => moves |= *x != i && sets(inner, *x) > 0,
            _ => {}
        });
        // One that starts where the counter says stays there.
        let along = uses(e, i);
        moves |= if along { slope(e, i) != Some(by * way) } else { first.is_none() };
        let mut later = false;
        crate::tree::each_expr(&b[j + 1..k], &mut |x| later |= uses(x, v));
        crate::tree::each_expr(&b[k + 1..], &mut |x| later |= uses(x, v));
        let again = b[j + 1..k].iter().any(|s| matches!(s, Stmt::Set(x, _) if *x == v || uses(e, *x)));
        if looked || calls || moves || later || again || loads && changes {
            continue;
        }
        let Some(first) = first.filter(|_| !along) else { return Some((j, v, e.clone())) };
        // `e + (i - first) * by`, as far as `by` goes with the counter.
        let by = by * way;
        // One that goes up while the counter goes down was the compiler's doing, or a pointer.
        if way < 0 && by < 0 {
            continue;
        }
        let far = if by == 1 { Expr::Var(i) } else { Expr::bin(Bin::Mul, Expr::Var(i), Expr::num(by)) };
        let from = crate::raise::add(e.clone(), -first * by);
        return Some((j, v, if from == Expr::num(0) { far } else { Expr::bin(Bin::Add, from, far) }));
    }
    None
}

/// What comes after a `switch` that some cases leave the function from, when it goes by what each of the
/// others set, was at the end of each of those: the compiler makes one of endings that are alike.
pub fn own_tails(b: &mut Vec<Stmt>) {
    let Some(k) = b.iter().rposition(|s| matches!(s, Stmt::Switch(..))) else { return };
    let tail: Vec<Stmt> = b[k + 1..].to_vec();
    let simple = |s: &Stmt| matches!(s, Stmt::Store(..) | Stmt::Set(..) | Stmt::Return(_));
    if tail.is_empty() || tail.len() > 4 || !tail.iter().all(simple) {
        return;
    }
    let mut looked = BTreeSet::new();
    each_expr(&tail, &mut |x| {
        if let Expr::Var(v) = x {
            looked.insert(*v);
        }
    });
    let Stmt::Switch(_, cases) = &mut b[k] else { return };
    let last = cases.len().saturating_sub(1);
    // Each case that goes on to it, and whether any goes anywhere else.
    let (mut on, mut away) = (Vec::new(), false);
    for (n, c) in cases.iter().enumerate() {
        let inner = c.body.iter().take(c.body.len().saturating_sub(1)).chain(c.body.last().filter(|s| !matches!(s, Stmt::Break)));
        let mut breaks = false;
        for s in inner {
            each_stmt(std::slice::from_ref(s), &mut |s| breaks |= matches!(s, Stmt::Break));
        }
        if breaks {
            return;
        }
        match c.body.last() {
            Some(Stmt::Break) => on.push(n),
            Some(Stmt::Return(_)) => away = true,
            _ if n == last && !ends(&c.body) => on.push(n),
            _ => {}
        }
    }
    let sets = |n: &usize| cases[*n].body.iter().any(|s| matches!(s, Stmt::Set(v, _) if looked.contains(v)));
    if !away || on.len() < 2 || !on.iter().all(sets) {
        return;
    }
    let returns = matches!(tail.last(), Some(Stmt::Return(_)));
    for n in on {
        let body = &mut cases[n].body;
        if matches!(body.last(), Some(Stmt::Break)) {
            body.pop();
        }
        body.extend(tail.iter().cloned());
        if !returns {
            body.push(Stmt::Break);
        }
    }
    if !returns {
        // Nothing comes after it now.
        for c in cases.iter_mut() {
            if let Some(s @ Stmt::Return(None)) = c.body.last_mut() {
                *s = Stmt::Break;
            }
        }
    }
    b.truncate(k + 1);
}

/// A variable that's always set just before the one statement that takes it stands for what it's set
/// to. With `late`, a store may have been moved behind others that have nothing to do with it.
pub fn own_values(body: &mut Vec<Stmt>, late: bool) {
    let mut total: BTreeMap<Var, usize> = BTreeMap::new();
    each_expr(body, &mut |x| {
        if let Expr::Var(v) | Expr::Local(v, _) = x {
            *total.entry(*v).or_default() += 1;
        }
    });
    // How often each is taken so, and whether it's ever past a store.
    let mut near: BTreeMap<Var, (usize, bool)> = BTreeMap::new();
    each_body_mut(body, &mut |b| {
        for k in 0..b.len() {
            if let Some((v, j)) = taken_after(b, k, late) {
                let n = near.entry(v).or_default();
                *n = (n.0 + 1, n.1 || b[k..j].iter().any(|s| matches!(s, Stmt::Store(..))));
            }
        }
    });
    let mine = |v: &Var| near.get(v).is_some_and(|n| (n.0 > 1 || n.1) && total.get(v) == Some(&n.0));
    each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            let Some((v, j)) = taken_after(b, k, late).filter(|t| mine(&t.0)) else {
                k += 1;
                continue;
            };
            let Stmt::Set(_, e) = b.remove(k) else { return };
            for x in b[j - 1].exprs_mut() {
                *x = with(x, v, &e);
            }
            if b[k..j - 1].iter().any(|s| matches!(s, Stmt::Store(..))) {
                let s = b.remove(j - 1);
                b.insert(k, s);
            }
        }
    });
}

/// The variable set at `k`, and the statement after it that takes it once.
fn taken_after(b: &[Stmt], k: usize, late: bool) -> Option<(Var, usize)> {
    let Stmt::Set(v, e) = &b[k] else { return None };
    let calm = plain(e);
    let used = |s: &Stmt| {
        let mut n = 0;
        s.exprs().iter().for_each(|x| x.each(&mut |x| n += usize::from(uses_itself(x, *v))));
        n
    };
    let mut stores: Vec<&Expr> = Vec::new();
    for (j, s) in b.iter().enumerate().skip(k + 1) {
        match (used(s), s) {
            (1, Stmt::Store(_, to, x, _)) if !stores.is_empty() => {
                let own = *x == Expr::Var(*v) && stores.iter().all(|o| beside(o, to));
                return own.then_some((*v, j));
            }
            (1, Stmt::Store(..) | Stmt::Do(_) | Stmt::Return(_)) => return Some((*v, j)),
            (0, Stmt::Set(w, x)) if *w != *v && stores.is_empty() && !uses(e, *w) && still(x) && (calm || matches!(x, Expr::Num(..) | Expr::Var(_))) => {}
            (0, Stmt::Store(_, to, Expr::Num(..), _)) if late => stores.push(to),
            _ => return None,
        }
    }
    None
}

/// Working it out reads no memory and calls nothing.
fn still(e: &Expr) -> bool {
    let mut found = !plain(e);
    e.each(&mut |x| found |= matches!(x, Expr::At(..)));
    !found
}

/// Whether two places are different members of one thing.
fn beside(a: &Expr, b: &Expr) -> bool {
    let apart = |e: &Expr| match e {
        Expr::Bin(Bin::Add, x, n) if matches!(**n, Expr::Num(..)) => ((**x).clone(), if let Expr::Num(n, _) = **n { n } else { 0 }),
        e => (e.clone(), 0),
    };
    let ((x, n), (y, m)) = (apart(a), apart(b));
    x == y && (n - m).abs() >= 4
}

/// A variable that every way sets and only one store takes is the store of a choice: SGI's compilers
/// keep a variable in a register of its own, and a choice where the store finds it.
pub fn chosen(body: &mut Vec<Stmt>) {
    fn value(b: &[Stmt], v: Var) -> Option<Expr> {
        match b {
            [Stmt::Set(x, e)] if *x == v => Some(e.clone()),
            [Stmt::If(c, yes, no)] => Some(Expr::Choose(Box::new(c.clone()), Box::new(value(yes, v)?), Box::new(value(no, v)?))),
            _ => None,
        }
    }
    let mut total: BTreeMap<Var, usize> = BTreeMap::new();
    each_expr(body, &mut |x| {
        if let Expr::Var(v) | Expr::Local(v, _) = x {
            *total.entry(*v).or_default() += 1;
        }
    });
    each_body_mut(body, &mut |b| {
        for k in (1..b.len()).rev() {
            let Stmt::Store(_, _, Expr::Var(v), _) = &b[k] else { continue };
            let Some(e) = value(&b[k - 1..k], *v).filter(|e| matches!(e, Expr::Choose(..)) && total.get(v) == Some(&1)) else { continue };
            if let Stmt::Store(_, _, x, _) = &mut b[k] {
                *x = e;
            }
            b.remove(k - 1);
            return;
        }
    });
}

/// See [`crate::language::Habits::regroups`]: the number goes with the other one of the two.
pub fn regrouped(e: &mut Expr) {
    // One with a number added, or its bits put in, and that number.
    let apart = |x: &Expr, o: Bin| match x {
        Expr::Bin(p, a, n) if matches!(**n, Expr::Num(..)) && !fixed(a) && (*p == o || (o, *p) == (Bin::Add, Bin::Sub)) => {
            Some((*p, (**a).clone(), (**n).clone()))
        }
        _ => None,
    };
    let Expr::Bin(o @ (Bin::Add | Bin::Or | Bin::Xor), x, y) = &*e else { return };
    if fixed(x) || fixed(y) {
        return;
    }
    let new = match (apart(x, *o), apart(y, *o)) {
        (Some((p, a, n)), None) => Expr::bin(*o, a, Expr::bin(p, (**y).clone(), n)),
        (None, Some((p, b, n))) => Expr::bin(*o, Expr::bin(p, (**x).clone(), n), b),
        _ => return,
    };
    *e = new;
}

/// Whether it's a number, or an address that is one.
fn fixed(e: &Expr) -> bool {
    match e {
        Expr::Num(..) | Expr::Real(..) | Expr::Local(..) => true,
        Expr::Cast(_, x) => fixed(x),
        e => e.is_address(),
    }
}

/// Where a function says whether two fractions are the same, there's another for whether they differ:
/// the one asked is what the source had, and with it which way comes first. Such comparisons come as
/// casts, so that their opposites can be told from them.
pub fn asked(body: &mut Vec<Stmt>) {
    let mine = |e: &Expr| matches!(e, Expr::Un(Un::No, x) if matches!(&**x, Expr::Cast(t, c) if *t == INT && matches!(**c, Expr::Bin(Bin::Eq | Bin::Ne, ..))));
    first_asked(body, None, &mine);
    each_expr_mut(body, &mut |e| match e {
        Expr::Cast(t, c) if *t == INT && matches!(**c, Expr::Bin(Bin::Eq | Bin::Ne, ..)) => *e = std::mem::replace(&mut **c, Expr::num(0)),
        Expr::Un(Un::No, c) if matches!(**c, Expr::Bin(Bin::Eq | Bin::Ne, ..)) => *e = std::mem::replace(&mut **c, Expr::num(0)).opposite(),
        _ => {}
    });
}

/// The same for one list of statements, which `then` comes after.
fn first_asked(b: &mut Vec<Stmt>, then: Option<Stmt>, mine: &dyn Fn(&Expr) -> bool) {
    let mut k = 0;
    while k < b.len() {
        let after = match &b[k + 1..] {
            [] => then.clone(),
            [s @ Stmt::Return(_)] => Some(s.clone()),
            _ => None,
        };
        let inner = if matches!(b[k], Stmt::If(..)) { after.clone() } else { None };
        for l in b[k].bodies_mut() {
            first_asked(l, inner.clone(), mine);
        }
        let rest = k + 1 < b.len() && ends(&b[k + 1..]) && !b[k + 1..].iter().any(|s| matches!(s, Stmt::Label(_)));
        let last = k + 1 == b.len();
        k += 1;
        let Stmt::If(c, yes, no) = &mut b[k - 1] else { continue };
        if !mine(c) || no.is_empty() && !(ends(yes) && (rest || last && after.is_some())) {
            continue;
        }
        let Expr::Un(_, x) = std::mem::replace(c, Expr::num(0)) else { continue };
        *c = *x;
        if !no.is_empty() {
            std::mem::swap(yes, no);
            continue;
        }
        let own = std::mem::take(yes);
        let away = if last { after.into_iter().collect() } else { b.split_off(k) };
        if let Stmt::If(_, yes, _) = &mut b[k - 1] {
            *yes = away;
        }
        b.extend(own);
    }
}

/// `if (a) goto l; v = e; if (b) { l: return x; }` is `if (a || b) return x;`, where what's worked out
/// between the tests can be part of the second.
pub fn either(body: &mut Vec<Stmt>) {
    let mut more = true;
    while more {
        more = false;
        let mut total: BTreeMap<Var, usize> = BTreeMap::new();
        each_expr(body, &mut |x| {
            if let Expr::Var(v) | Expr::Local(v, _) = x {
                *total.entry(*v).or_default() += 1;
            }
        });
        each_body_mut(body, &mut |b| {
            if more {
                return;
            }
            let Some((k, j, sets)) = (0..b.len()).rev().find_map(|k| joined(b, k, &total)) else { return };
            let mut rest = b.split_off(j);
            for (v, e) in sets.iter().rev() {
                each_expr_mut(&mut rest, &mut |x| {
                    if *x == Expr::Var(*v) {
                        *x = e.clone();
                    }
                });
            }
            if let (Some(Stmt::If(second, ..)), Some(Stmt::If(first, ..))) = (rest.first_mut(), b.get(k)) {
                *second = Expr::bin(Bin::Either, first.clone(), second.clone());
            }
            b.truncate(k);
            b.append(&mut rest);
            more = true;
        });
    }
}

/// `if (a) { if (b) x; } else x;` is `if (!a || b) x;`: only one test for both has one place to go to.
pub fn two_ways(body: &mut Vec<Stmt>) {
    let bare = |b: &[Stmt]| b.iter().filter(|s| !matches!(s, Stmt::Label(_))).cloned().collect::<Vec<_>>();
    let labels = |b: &[Stmt]| {
        let mut any = false;
        each_stmt(b, &mut |s| any |= matches!(s, Stmt::Label(_)));
        any
    };
    each_body_mut(body, &mut |b| {
        for s in b {
            let Stmt::If(a, yes, no) = s else { continue };
            let inner = |x: &[Stmt], other: &[Stmt]| match x {
                [Stmt::If(c, y, n)] if n.is_empty() && !y.is_empty() && bare(y) == bare(other) => Some((c.clone(), y.clone())),
                _ => None,
            };
            // The one with a place in it that's jumped to is kept.
            let (first, second, one) = if let Some((c, y)) = inner(yes, no) {
                (a.clone().opposite(), c, if labels(no) { std::mem::take(no) } else { y })
            } else if let Some((c, y)) = inner(no, yes) {
                (a.clone(), c, if labels(yes) { std::mem::take(yes) } else { y })
            } else {
                continue;
            };
            *s = Stmt::If(Expr::bin(Bin::Either, first, second), one, Vec::new());
        }
    });
}

/// A statement made of two or more values that both ways to it set, each only for it, was at the end
/// of both: the compiler makes one of endings that are alike.
pub fn own_endings(body: &mut Vec<Stmt>) {
    let mut total: BTreeMap<Var, usize> = BTreeMap::new();
    each_expr(body, &mut |x| {
        if let Expr::Var(v) | Expr::Local(v, _) = x {
            *total.entry(*v).or_default() += 1;
        }
    });
    each_body_mut(body, &mut |b| {
        for k in (1..b.len()).rev() {
            let Stmt::Store(_, to, from, _) = &b[k] else { continue };
            let Stmt::If(_, yes, no) = &b[k - 1] else { continue };
            let mut parts = BTreeSet::new();
            for e in [to, from] {
                e.each(&mut |x| {
                    if let Expr::Var(v) = x {
                        parts.insert(*v);
                    }
                });
            }
            // What each way sets last.
            let last = |way: &[Stmt]| -> BTreeSet<Var> {
                let sets = way.iter().rev().map_while(|s| if let Stmt::Set(v, e) = s { plain(e).then_some(*v) } else { None });
                sets.take_while(|v| parts.contains(v)).collect()
            };
            let (x, y) = (last(yes), last(no));
            if x.len() < 2 || x != y || !x.iter().all(|v| total.get(v) == Some(&1)) {
                continue;
            }
            let end = b.remove(k);
            for way in b[k - 1].bodies_mut() {
                let sets = way.split_off(way.len() - x.len());
                let mut end = end.clone();
                for s in &sets {
                    if let Stmt::Set(v, e) = s {
                        end.exprs_mut().into_iter().for_each(|x| *x = with(x, *v, e));
                    }
                }
                way.push(end);
            }
        }
    });
}

/// Where two tests for one way out are, and what's set between them.
type Joined = (usize, usize, Vec<(Var, Expr)>);

/// The second of two tests for one way out, and what's set between them, when each of those can be
/// worked out where it's used instead.
fn joined(b: &[Stmt], k: usize, total: &BTreeMap<Var, usize>) -> Option<Joined> {
    let Stmt::If(_, to, no) = &b[k] else { return None };
    let ([Stmt::Goto(l)], []) = (to.as_slice(), no.as_slice()) else { return None };
    let mut sets = Vec::new();
    for (j, s) in b.iter().enumerate().skip(k + 1) {
        match s {
            Stmt::Label(_) => {}
            Stmt::Set(v, e) if plain(e) => sets.push((*v, e.clone())),
            Stmt::If(_, to, no) if no.is_empty() => {
                let here = match to.as_slice() {
                    [Stmt::Goto(m)] => m == l,
                    [Stmt::Label(m), between @ .., Stmt::Return(_)] => m == l && between.iter().all(|s| matches!(s, Stmt::Label(_))),
                    _ => false,
                };
                // Something else comes in between.
                let labels = b[k + 1..j].iter().any(|s| matches!(s, Stmt::Label(_)));
                return (here && !labels && sets.iter().all(|(v, e)| stays(&b[k + 1..], *v, e, total.get(v)))).then_some((k, j, sets));
            }
            _ => return None,
        }
    }
    None
}

/// Working it out takes no jump and does nothing else.
fn plain(e: &Expr) -> bool {
    let mut found = parts(e);
    e.each(&mut |x| found |= matches!(x, Expr::Call(_) | Expr::Made(..) | Expr::Choose(..)));
    !found
}

/// Whether a value can be worked out again at each use of the variable, which are so many and all
/// here: nothing changes what it's made of before the last.
fn stays(rest: &[Stmt], v: Var, e: &Expr, total: Option<&usize>) -> bool {
    let (mut sets, mut count, mut changed) = (0, 0, false);
    for s in rest {
        let one = std::slice::from_ref(s);
        let (mut found, mut quiet) = (0, true);
        each_expr(one, &mut |x| {
            found += usize::from(uses_itself(x, v));
            quiet &= !matches!(x, Expr::Call(_) | Expr::Made(..));
        });
        each_stmt(one, &mut |s| match s {
            Stmt::Set(x, _) if *x == v => sets += 1,
            Stmt::Set(x, _) => quiet &= !uses(e, *x),
            Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::CopySteps(..) | Stmt::Scope(..) | Stmt::Give(_) | Stmt::Pass(..) | Stmt::Then(..) => quiet = false,
            _ => {}
        });
        // What a plain statement changes comes after it used the value.
        if found > 0 && (changed || !quiet && !matches!(s, Stmt::Set(_, x) if plain(x))) {
            return false;
        }
        count += found;
        changed |= !quiet;
    }
    sets == 1 && total == Some(&count)
}

fn uses_itself(x: &Expr, v: Var) -> bool {
    matches!(x, Expr::Var(y) | Expr::Local(y, _) if *y == v)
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

/// Whether working an expression out takes a jump.
fn parts(e: &Expr) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::Bin(Bin::Both | Bin::Either, ..)));
    found
}

/// A short `return` in one of the two places GCC tells apart: `if (c) return x;` puts it out of the
/// way, and `if (!c) { ... } return x;` in it, so what's in the way was the second. `run` when that's
/// only so where the other way is one straight run of statements.
pub fn late(body: &mut Vec<Stmt>, run: bool) {
    let plain =
        |s: &Stmt| matches!(s, Stmt::Set(..) | Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::Do(_) | Stmt::Return(_)) && !s.exprs().into_iter().any(parts);
    let fits = |b: &[Stmt]| !run || b.iter().all(plain);
    let short = |b: &[Stmt]| matches!(b, [Stmt::Return(Some(Expr::Num(..) | Expr::Var(_)))]);
    let mut k = 0;
    while k < body.len() {
        let last = k + 2 == body.len();
        let turn = match &body[k] {
            Stmt::If(c, yes, no) if no.is_empty() && !(run && matches!(c, Expr::Bin(Bin::Both | Bin::Either, ..))) => {
                let rest = &body[k + 1..];
                if short(yes) && rest.len() > 1 && ends(rest) && fits(rest) {
                    Some(false)
                } else if last && short(rest) && yes.len() > 1 && ends(yes) && fits(yes) {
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
                late(inner, run);
            }
            return;
        }
    }
}

/// A loop that counts down to nothing without the count mattering was written counting up: GCC
/// before 4 and Clang turn such loops round.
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
    // Down to nothing with the last time round there, or without.
    let last = match c {
        Expr::Bin(o @ (Bin::Ge | Bin::Ne), x, z) if **x == Expr::Var(*v) && matches!(**z, Expr::Num(0, _)) => i64::from(*o == Bin::Ge),
        _ => return None,
    };
    if *first < 1 || continues(inner) {
        return None;
    }
    let step =
        inner.iter().position(|s| matches!(s, Stmt::Set(x, Expr::Bin(Bin::Sub, a, n)) if x == v && **a == Expr::Var(*v) && matches!(**n, Expr::Num(1, _))))?;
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
    (others == 1 && !later && (!used || stores && !reads)).then_some((*v, first + last, step))
}

/// A branch that ends giving back just what's given back after it says so once.
pub fn once(body: &mut Vec<Stmt>) {
    fn drop_last(b: &mut Vec<Stmt>, last: &Stmt) {
        if b.len() > 1 && b.last() == Some(last) {
            b.pop();
            settle(b, last);
        }
    }
    fn settle(b: &mut [Stmt], last: &Stmt) {
        if let Some(Stmt::If(_, yes, no)) = b.last_mut() {
            drop_last(yes, last);
            drop_last(no, last);
        }
    }
    each_body_mut(body, &mut |b| {
        if let Some((last @ Stmt::Return(Some(Expr::Num(..) | Expr::Var(_))), rest)) = b.split_last_mut() {
            let last = last.clone();
            settle(rest, &last);
        }
    });
}

/// `v = 0; if (c) { ...; return v; } return 0;` gives back the variable both times: a compiler
/// knows what's in it on the way past the branch.
pub fn known_result(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        let [before @ .., Stmt::If(_, yes, no), Stmt::Return(Some(last @ Expr::Num(..)))] = &mut b[..] else { return };
        let (true, Some(Stmt::Return(Some(Expr::Var(v))))) = (no.is_empty() && yes.len() > 1, yes.last()) else { return };
        let v = *v;
        let set = before.iter().rev().map_while(|s| if let Stmt::Set(x, e) = s { Some((*x, e)) } else { None }).find(|s| s.0 == v);
        if set.is_some_and(|(_, e)| e == last) {
            yes.pop();
            *last = Expr::Var(v);
        }
    });
}

/// Two parts of one structure copied one after the other go in the order they lie: which goes
/// first in the instructions is the scheduler's choice.
pub fn in_order(body: &mut Vec<Stmt>) {
    let place = |e: &Expr| match e {
        Expr::Cast(Ty::Int(..), x) => crate::raise::apart(x),
        e => crate::raise::apart(e),
    };
    let part = |s: &Stmt| match s {
        Stmt::Store(t, to, Expr::At(_, from), _) => Some((place(to), place(from), i64::from(t.size()))),
        _ => None,
    };
    each_body_mut(body, &mut |b| {
        for k in 1..b.len() {
            let (Some((to, from, _)), Some((to2, from2, n))) = (part(&b[k - 1]), part(&b[k])) else { continue };
            if to.0 == to2.0 && from.0 == from2.0 && to.1 == to2.1 + n && from.1 == from2.1 + n {
                b.swap(k - 1, k);
            }
        }
    });
}

/// A call whose result is used gives one, whatever its own code seemed to say.
pub fn used_results(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        for s in b {
            let alone = matches!(s, Stmt::Do(Expr::Call(_)));
            for e in s.exprs_mut() {
                let parts = if alone { e.parts_mut() } else { vec![e] };
                for p in parts {
                    p.each_mut(&mut |x| {
                        if let Expr::Call(c) = x
                            && c.gives == Ty::Void
                            && !matches!(c.who, crate::tree::Who::Named(_))
                        {
                            c.gives = INT;
                        }
                    });
                }
            }
        }
    });
}

/// What's in a source that no compiler takes: the reason, if there is one.
pub fn unfit(body: &[Stmt], vars: &[crate::tree::Slot]) -> Option<&'static str> {
    let (mut labels, mut jumps, mut twice) = (BTreeSet::new(), BTreeSet::new(), false);
    crate::tree::each_stmt(body, &mut |s| match s {
        Stmt::Label(l) => twice |= !labels.insert(*l),
        Stmt::Goto(l) => _ = jumps.insert(*l),
        _ => {}
    });
    if twice {
        return Some("a place with one name in two");
    }
    if !jumps.is_subset(&labels) {
        return Some("a jump to code that has no place in it");
    }
    let (mut bits, mut unset) = (false, false);
    crate::tree::each_expr(body, &mut |e| {
        unset |= matches!(e, Expr::Call(c) if c.who == crate::tree::Who::Named(crate::raise::UNSET));
        if let Expr::Bin(Bin::And | Bin::Or | Bin::Xor | Bin::Shl | Bin::Shr | Bin::Rem, a, b) = e {
            bits |= a.ty(vars).is_float() || b.ty(vars).is_float();
        }
    });
    if unset {
        return Some("a value that isn't there when it's needed");
    }
    bits.then_some("a fraction's bits worked on as a number's")
}

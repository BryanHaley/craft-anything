//! The source tree of 16-bit code: places on the stack become variables, and what these compilers
//! and their users have ways of their own for is written so.

use crate::merge::{alike, occurs, rename, sets};
use crate::tree::{self, Bin, Expr, Loop, Role, Source, Stmt, Ty, Un, Var};
use std::collections::{BTreeMap, BTreeSet};

/// How one place on the stack is used: how wide, how often with a sign and without one, and whether
/// as anything but one number.
#[derive(Default)]
struct Used {
    sizes: BTreeSet<(u32, bool)>,
    signed: u32,
    unsigned: u32,
    stored: u32,
    met: u32,
    other: bool,
}

/// Every place on the stack that's always read and written whole is a variable, with the sign that
/// what's done with it goes by.
///
/// Microsoft's compilers give a fraction back at an address, `fac`.
pub fn settle(s: &mut Source, fac: Option<u32>) {
    unite(s);
    if let Some(at) = fac {
        given_back(s, at);
    }
    far(s);
    shared(s);
    bytes(s);
    let mut used: BTreeMap<Var, Used> = BTreeMap::new();
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::At(t, a) if let Expr::Local(v, 0) = **a => {
            let u = used.entry(v).or_default();
            u.sizes.insert((t.size(), t.is_float()));
            *if matches!(t, Ty::Int(_, false)) { &mut u.unsigned } else { &mut u.signed } += 1;
        }
        // Each place is also met by itself, inside what reads it.
        Expr::Local(v, k) => {
            let u = used.entry(*v).or_default();
            u.met += 1;
            u.other |= *k != 0;
        }
        _ => {}
    });
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, Expr::Local(v, 0), ..) = x {
            let u = used.entry(*v).or_default();
            u.stored += 1;
            u.sizes.insert((t.size(), t.is_float()));
        }
    });
    let mut own: BTreeMap<Var, Ty> = BTreeMap::new();
    for (v, u) in &used {
        let [(size, float)] = u.sizes.iter().copied().collect::<Vec<_>>()[..] else { continue };
        let Some(slot) = s.vars.get_mut(*v).filter(|_| !u.other && u.met == u.signed + u.unsigned + u.stored) else { continue };
        match slot.role {
            Role::Object(_) => slot.role = Role::Local,
            Role::Param(_) => {}
            _ => continue,
        }
        slot.ty = match (float, size) {
            (true, n) => Ty::Float(n),
            // A small number's sign shows each time it's widened, a word's only sometimes.
            (_, 1) => Ty::Int(1, u.signed >= u.unsigned),
            (_, n) => Ty::Int(n, u.unsigned == 0),
        };
        own.insert(*v, slot.ty);
    }
    for (t, v) in &mut s.params {
        if let Some(own) = v.and_then(|v| own.get(&v)) {
            *t = *own;
        }
    }
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::At(t, a) = e
            && let Expr::Local(v, 0) = **a
            && let Some(ty) = own.get(&v)
        {
            *e = if t == ty { Expr::Var(v) } else { Expr::Cast(*t, Box::new(Expr::Var(v))) };
        }
    });
    // A word's sign only matters to some operators.
    let vars = s.vars.clone();
    let bare = |x: &mut Expr| {
        if let Expr::Cast(Ty::Int(4, _), y) = x
            && let Expr::Var(v) = **y
            && matches!(vars[v].ty, Ty::Int(4, _))
        {
            *x = Expr::Var(v);
        }
    };
    tree::each_expr_mut(&mut s.body, &mut |e| match e {
        Expr::Bin(Bin::Add | Bin::Sub | Bin::Mul | Bin::And | Bin::Or | Bin::Xor | Bin::Eq | Bin::Ne, a, b) => {
            bare(a);
            bare(b);
        }
        Expr::At(_, a) => bare(a),
        Expr::Call(c) => c.args.iter_mut().for_each(bare),
        _ => {}
    });
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(_, Expr::Local(v, 0), e, _) = x
                && own.contains_key(v)
            {
                *x = Stmt::Set(*v, e.clone());
            }
            if let Stmt::Set(_, e) | Stmt::Store(_, _, e, _) | Stmt::Return(Some(e)) = x {
                bare(e);
            }
        }
    });
    // Where a loop's variables are one with their places, it shows what it goes over.
    borrowed(s);
    if !s.steady {
        homes(s);
    }
}

/// `x = p->n; p->n = p->n - 1; if (x)` is `if (p->n--)`.
fn afterwards(s: &mut Source) {
    let whole = s.body.clone();
    tree::each_body_mut(&mut s.body, &mut |b| {
        let mut k = 0;
        while k + 2 < b.len() {
            if let Some((x, new)) = after(&whole, b, k) {
                let mut next = vec![b[k + 2].clone()];
                tree::each_expr_mut(&mut next, &mut |e| {
                    if *e == Expr::Var(x) {
                        *e = new.clone();
                    }
                });
                b.splice(k..=k + 2, next);
            } else {
                k += 1;
            }
        }
    });
}

fn after(whole: &[Stmt], b: &[Stmt], k: usize) -> Option<(Var, Expr)> {
    let (Stmt::Set(x, Expr::At(t @ Ty::Int(1 | 4, _), a)), Stmt::Store(u, to, Expr::Bin(o @ (Bin::Add | Bin::Sub), old, by), _)) = (&b[k], &b[k + 1]) else {
        return None;
    };
    let itself = matches!(&**old, Expr::At(w, c) if w.size() == t.size() && c == a) || **old == Expr::Var(*x);
    let Expr::Num(n @ 1.., _) = **by else { return None };
    let next = &b[k + 2];
    let here = usize::from(**old == Expr::Var(*x));
    let once = occurs(whole, *x) == 2 + here && occurs(&b[k..k + 2], *x) == 1 + here;
    if !itself || !once || to != &**a || u.size() != t.size() || t.size() == 1 && n != 1 || matches!(next, Stmt::Loop(..)) {
        return None;
    }
    // Looked at in the next statement whatever happens, before anything's called and apart from the place.
    let exprs = next.exprs();
    let at = exprs.iter().find(|e| surely(e, *x))?;
    let (mut calls, mut others) = (0, false);
    for e in &exprs {
        e.each(&mut |e| {
            calls += usize::from(matches!(e, Expr::Call(_)));
            others |= matches!(e, Expr::At(_, c) if c == a);
        });
    }
    let mut inside = false;
    at.each(&mut |e| {
        if let Expr::Call(_) = e {
            inside |= surely(e, *x);
        }
    });
    (!others && (calls == 0 || calls == 1 && inside)).then(|| (*x, Expr::Step(Box::new(Expr::At(*t, a.clone())), if *o == Bin::Add { n } else { -n })))
}

/// Whether an expression always looks at a variable.
fn surely(e: &Expr, x: Var) -> bool {
    match e {
        Expr::Var(v) => *v == x,
        Expr::Bin(Bin::Both | Bin::Either, a, _) | Expr::Choose(a, ..) => surely(a, x),
        e => e.parts().into_iter().any(|p| surely(p, x)),
    }
}

/// What both sides of an `if` set first is set before it.
fn shared(s: &mut Source) {
    tree::each_body_mut(&mut s.body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            let mut out = Vec::new();
            if let Stmt::If(c, yes, no) = &mut b[k] {
                let sets = |l: &[Stmt]| l.iter().take_while(|x| matches!(x, Stmt::Set(..))).count();
                let first: Vec<Stmt> = yes[..sets(yes)].to_vec();
                for x in first {
                    let Stmt::Set(v, e) = &x else { continue };
                    let n = sets(no);
                    let mut asked = false;
                    c.each(&mut |y| asked |= matches!(y, Expr::Var(w) | Expr::Local(w, _) | Expr::Stepped(w, _) if w == v));
                    // Nothing set before it on either side says what it is.
                    let mut from = BTreeSet::new();
                    e.each(&mut |y| {
                        if let Expr::Var(w) = y {
                            from.insert(*w);
                        }
                    });
                    let clean = |l: &[Stmt]| l.iter().take_while(|y| **y != x).all(|y| !matches!(y, Stmt::Set(w, _) if from.contains(w) || w == v));
                    let pure = matches!(e, Expr::Var(_) | Expr::Num(..) | Expr::Global(_) | Expr::Text(..));
                    if pure && !asked && no[..n].contains(&x) && clean(yes) && clean(no) {
                        yes.remove(yes.iter().position(|y| *y == x).unwrap_or(0));
                        no.remove(no.iter().position(|y| *y == x).unwrap_or(0));
                        out.push(x);
                    }
                }
            }
            let n = out.len();
            b.splice(k..k, out);
            k += n + 1;
        }
    });
}

/// Whether bits are asked for that a word doesn't have: they're what widening it put there.
pub fn beyond(s: &Source) -> bool {
    let mut found = false;
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::Bin(Bin::Shr | Bin::Shl, x, n) = e
            && let Expr::Num(n, _) = **n
        {
            found |= n > 15 && matches!(x.ty(&s.vars), Ty::Int(1 | 2 | 4, _));
        }
    });
    found
}

/// One byte of a word that's only looked at there is part of what the word is.
fn bytes(s: &mut Source) {
    let mut seen: BTreeMap<Var, (bool, bool)> = BTreeMap::new();
    let mut note = |v: Var, word: bool, fine: bool| {
        let e = seen.entry(v).or_insert((false, true));
        e.0 |= word;
        e.1 &= fine;
    };
    let mut met: BTreeMap<Var, i32> = BTreeMap::new();
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::At(t, a) if let Expr::Local(v, k) = **a => {
            *met.entry(v).or_default() -= 1;
            // The upper byte alone says there's a word.
            note(v, t.size() == 4 || k == 1, matches!((t, k), (Ty::Int(4, _), 0) | (Ty::Int(1, _), 0 | 1)));
        }
        Expr::Local(v, _) => *met.entry(*v).or_default() += 1,
        _ => {}
    });
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, Expr::Local(v, k), ..) = x {
            *met.entry(*v).or_default() -= 1;
            note(*v, true, matches!((t, k), (Ty::Int(4, _), 0)));
        }
    });
    let own: BTreeSet<Var> = seen.iter().filter(|(v, u)| u.0 && u.1 && met.get(v) == Some(&0)).map(|x| *x.0).collect();
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::At(Ty::Int(1, sign), a) = e
            && let Expr::Local(v, k) = **a
            && own.contains(&v)
        {
            let whole = |sign| Expr::At(Ty::Int(4, sign), Box::new(Expr::Local(v, 0)));
            let part = if k == 0 { whole(true) } else { Expr::bin(Bin::Shr, whole(true), Expr::num(8)) };
            *e = Expr::Cast(Ty::Int(1, *sign), Box::new(part));
        }
    });
    // Bits of the lower byte are the word's.
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::Bin(Bin::And, x, n) = e
            && matches!(**n, Expr::Num(0..=127, _))
            && let Expr::Cast(Ty::Int(1, _), y) = &**x
        {
            **x = (**y).clone();
        }
    });
}

/// Where an address starts: what isn't added to it.
fn start(a: &Expr) -> &Expr {
    match a {
        Expr::Bin(Bin::Add | Bin::Sub, x, _) if !matches!(**x, Expr::Cast(Ty::Int(..), _) | Expr::Num(..)) => start(x),
        Expr::Cast(Ty::Far, x) => start(x),
        a => a,
    }
}

/// Places on the stack that hold a far address: something is reached through them, or only the
/// place in the segment goes up.
fn far(s: &mut Source) {
    let place = |e: &Expr| match e {
        Expr::At(Ty::Int(n, _), a) if let Expr::Local(v, 0) = **a => Some((v, *n)),
        _ => None,
    };
    let steps = |x: &Stmt| match x {
        Stmt::Store(Ty::Int(4, _), Expr::Local(v, 0), Expr::Bin(o @ (Bin::Add | Bin::Sub), y, by), _) if place(y) == Some((*v, 4)) => {
            Some((*v, *o, (**by).clone()))
        }
        _ => None,
    };
    // How often each is met at all, and how often as an address.
    let (mut met, mut fine, mut known): (BTreeMap<Var, u32>, BTreeMap<Var, u32>, BTreeSet<Var>) = Default::default();
    let mut through = |a: &Expr| known.extend(place(start(a)).filter(|p| p.1 == 8).map(|p| p.0));
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::Local(v, _) => *met.entry(*v).or_default() += 1,
        Expr::At(_, a) => {
            if let Some((v, 8)) = place(e) {
                *fine.entry(v).or_default() += 1;
            }
            through(a);
        }
        Expr::Cast(Ty::Far, a) => through(a),
        _ => {}
    });
    let mut stepped = BTreeSet::new();
    tree::each_stmt(&s.body, &mut |x| {
        if let Some((v, ..)) = steps(x) {
            *fine.entry(v).or_default() += 2;
            stepped.insert(v);
        } else if let Stmt::Store(t, a, ..) = x {
            through(a);
            if let (Expr::Local(v, 0), Ty::Int(8, _)) = (a, t) {
                *fine.entry(*v).or_default() += 1;
            }
        }
    });
    known.extend(stepped);
    known.retain(|v| met.get(v) == fine.get(v));
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Some((v, o, by)) = steps(x).filter(|p| known.contains(&p.0)) {
                let whole = Expr::At(Ty::Int(8, true), Box::new(Expr::Local(v, 0)));
                *x = Stmt::Store(Ty::Int(8, true), Expr::Local(v, 0), Expr::bin(o, whole, by), 0);
            }
        }
    });
    // Its upper word was an argument of its own until now.
    for v in &known {
        if let Some(k) = s.params.iter().position(|p| p.1 == Some(*v) && p.0.size() == 4)
            && matches!(s.params.get(k + 1), Some((_, None)))
        {
            s.params.remove(k + 1);
            for (n, p) in s.params.iter().enumerate().skip(k + 1) {
                if let Some(v) = p.1 {
                    s.vars[v].role = Role::Param(n as u32);
                }
            }
        }
    }
    s.far = known;
}

/// A fraction put where Microsoft's compilers give them back, and its address returned, is returned.
fn given_back(s: &mut Source, at: u32) {
    let mut size = None;
    tree::each_body_mut(&mut s.body, &mut |b| {
        for k in 1..b.len() {
            if let (Stmt::Store(Ty::Float(n), Expr::Global(a), e, _), Stmt::Return(Some(Expr::Global(c)))) = (&b[k - 1], &b[k])
                && (*a, *c) == (at, at)
            {
                size = size.max(Some(*n));
                b[k] = Stmt::Return(Some(e.clone()));
                b[k - 1] = Stmt::Label(0);
            }
        }
        b.retain(|x| *x != Stmt::Label(0));
    });
    if let Some(n) = size {
        s.gives = Some(Ty::Float(n));
    }
}

/// Loops as they were before the compiler counted down for them, and stepped its pointers first.
pub fn upward(body: &mut Vec<Stmt>) {
    tree::each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            if let Some(new) = times(b, k) {
                b.splice(k..k + new.len(), new);
                k += 1;
            } else if let Some(new) = round(b, k) {
                let n = new.len();
                b.splice(k..=k, new);
                k += n;
            } else {
                k += 1;
            }
        }
        for s in b.iter_mut() {
            if let Stmt::Loop(_, c, inner) = s {
                step_last(c, inner);
            }
        }
    });
}

/// `k = 9; ... do { ... k = k - 1; } while (k != 0);` with nothing else looking at `k` goes round nine times.
fn times(b: &[Stmt], at: usize) -> Option<Vec<Stmt>> {
    let Stmt::Set(v, Expr::Num(n @ 2.., _)) = &b[at] else { return None };
    let len = b[at + 1..].iter().take_while(|s| matches!(s, Stmt::Set(..))).count();
    let Some(Stmt::Loop(Loop::Do, Expr::Bin(Bin::Ne, w, zero), inner)) = b.get(at + 1 + len) else { return None };
    let step = inner.iter().position(|s| matches!(s, Stmt::Set(w, Expr::Bin(Bin::Sub, x, one)) if w == v && **x == Expr::Var(*v) && **one == Expr::num(1)))?;
    let mut goes = false;
    tree::each_stmt(inner, &mut |s| goes |= matches!(s, Stmt::Continue | Stmt::Goto(_)));
    let alone = occurs(inner, *v) == 2 && occurs(&b[at + 1..=at + len], *v) == 0 && occurs(&b[at + 2 + len..], *v) == 0;
    if **w != Expr::Var(*v) || **zero != Expr::num(0) || goes || !alone {
        return None;
    }
    let mut out = b[at..=at + 1 + len].to_vec();
    out[0] = Stmt::Set(*v, Expr::num(0));
    let mut inner = inner.clone();
    inner.remove(step);
    inner.push(Stmt::Set(*v, Expr::bin(Bin::Add, Expr::Var(*v), Expr::num(1))));
    out[1 + len] = Stmt::Loop(Loop::For(1), Expr::bin(Bin::Lt, Expr::Var(*v), Expr::num(*n)), inner);
    Some(out)
}

/// `x = f(); if (x != 0) { ... x = 1; } return x;` where a register that's known to be nothing is
/// given back: `if (f() == 0) return 0; ... return 1;`.
fn nothing_back(s: &mut Source) {
    let whole = s.body.clone();
    let b = &mut s.body;
    let Some(k) = b.len().checked_sub(3) else { return };
    let [Stmt::Set(x, e), Stmt::If(c, yes, no), Stmt::Return(Some(Expr::Var(y)))] = &b[k..] else { return };
    let asks = matches!(c, Expr::Bin(Bin::Ne, a, z) if **a == Expr::Var(*x) && **z == Expr::num(0)) || *c == Expr::Var(*x);
    let Some((Stmt::Set(w, last), rest)) = yes.split_last() else { return };
    let plain = matches!(last, Expr::Num(..) | Expr::Var(_)) && *last != Expr::Var(*x);
    if x != y || x != w || !asks || !no.is_empty() || !plain || s.vars[*x].role != Role::Local {
        return;
    }
    let used = occurs(rest, *x) > 0;
    // Set, asked, set again and given back, and nowhere else but in between.
    if occurs(&whole, *x) != 4 + occurs(rest, *x) || sets(rest, *x) {
        return;
    }
    let (x, e, rest, last) = (*x, e.clone(), rest.to_vec(), last.clone());
    let what = if used { Expr::Var(x) } else { e.clone() };
    b.truncate(k);
    if used {
        b.push(Stmt::Set(x, e));
    }
    b.push(Stmt::If(Expr::bin(Bin::Eq, what, Expr::num(0)), vec![Stmt::Return(Some(Expr::num(0)))], Vec::new()));
    b.extend(rest);
    b.push(Stmt::Return(Some(last)));
}

/// `if (n > 0) { k = n; do { ... k = k - 1; } while (k != 0); }` with nothing else looking at `k`
/// goes round as often as one that counts up to `n`.
fn round(b: &[Stmt], at: usize) -> Option<Vec<Stmt>> {
    let Stmt::If(Expr::Bin(o, x, y), yes, no) = &b[at] else { return None };
    let n = match (o, &**x, &**y) {
        (Bin::Lt, Expr::Num(0, _), n) | (Bin::Gt, n, Expr::Num(0, _)) => n,
        _ => return None,
    };
    let (Stmt::Loop(Loop::Do, Expr::Bin(Bin::Ne, v, zero), inner), first) = yes.split_last()? else { return None };
    let (Expr::Var(v), Expr::Num(0, _), true) = (&**v, &**zero, no.is_empty()) else { return None };
    let start = first.iter().position(|s| matches!(s, Stmt::Set(w, e) if w == v && e == n))?;
    let step = inner.iter().position(|s| matches!(s, Stmt::Set(w, Expr::Bin(Bin::Sub, x, one)) if w == v && **x == Expr::Var(*v) && **one == Expr::num(1)))?;
    let steady = |e: &Expr| match e {
        Expr::Var(w) => occurs(inner, *w) == 0 || !sets(inner, *w),
        Expr::Num(..) => true,
        _ => false,
    };
    let all = first.iter().all(|s| matches!(s, Stmt::Set(..)));
    if !all || !steady(n) || occurs(inner, *v) != 2 || occurs(first, *v) != 1 || occurs(&b[at + 1..], *v) != 0 {
        return None;
    }
    let mut goes = false;
    tree::each_stmt(inner, &mut |s| goes |= matches!(s, Stmt::Continue | Stmt::Goto(_)));
    if goes {
        return None;
    }
    let mut out = first.to_vec();
    out[start] = Stmt::Set(*v, Expr::num(0));
    let mut inner = inner.clone();
    inner.remove(step);
    inner.push(Stmt::Set(*v, Expr::bin(Bin::Add, Expr::Var(*v), Expr::num(1))));
    out.push(Stmt::Loop(Loop::For(1), Expr::bin(Bin::Lt, Expr::Var(*v), n.clone()), inner));
    Some(out)
}

/// A pointer stepped before anything's reached through it is stepped at the end instead.
fn step_last(c: &Expr, inner: &mut Vec<Stmt>) {
    let Some(Stmt::Set(v, Expr::Bin(o @ (Bin::Add | Bin::Sub), x, by))) = inner.first() else { return };
    let (v, Expr::Num(n, _), true) = (*v, &**by, **x == Expr::Var(*v)) else { return };
    let n = if *o == Bin::Add { *n } else { -n };
    let mut goes = occurs(&[Stmt::Do(c.clone())], v) > 0 || sets(&inner[1..], v);
    tree::each_stmt(inner, &mut |s| goes |= matches!(s, Stmt::Continue | Stmt::Goto(_) | Stmt::Break));
    // Only where it's what an address is counted from, back by as much.
    let (mut all, mut back) = (0, 0);
    tree::each_expr(&inner[1..], &mut |e| match e {
        Expr::Var(w) if *w == v => all += 1,
        Expr::Bin(Bin::Sub, x, k) if **x == Expr::Var(v) && matches!(**k, Expr::Num(..)) => back += 1,
        _ => {}
    });
    if goes || all == 0 || all != back {
        return;
    }
    let step = inner.remove(0);
    tree::each_expr_mut(inner, &mut |e| {
        if let Expr::Bin(Bin::Sub, x, k) = e
            && **x == Expr::Var(v)
            && let Expr::Num(k, _) = **k
        {
            *e = crate::raise::add(Expr::Var(v), n - k);
        }
    });
    // The loop's own counter may go up after it, when that has nothing to do with it.
    let apart = inner.last().is_some_and(|x| matches!(x, Stmt::Set(..)) && occurs(std::slice::from_ref(x), v) == 0);
    let last = inner.len() - usize::from(apart);
    inner.insert(last, step);
}

/// `if (a < b) v = a; return v;` where nothing else is done with `v` gives back the less of two.
fn less_or_more(s: &mut Source) {
    let whole = s.body.clone();
    tree::each_body_mut(&mut s.body, &mut |b| {
        let Some(k) = b.len().checked_sub(2) else { return };
        let (Stmt::If(c, yes, no), Stmt::Return(Some(Expr::Var(v)))) = (&b[k], &b[k + 1]) else { return };
        let ([Stmt::Set(w, e)], true) = (yes.as_slice(), no.is_empty()) else { return };
        let pure = |e: &Expr| matches!(e, Expr::Var(_) | Expr::Num(..));
        let mut n = 0;
        tree::each_stmt(&whole, &mut |x| n += usize::from(matches!(x, Stmt::Set(y, _) if y == v)));
        let before = match b[..k].last() {
            Some(Stmt::Set(y, a)) if y == v && pure(a) && n == 2 => Some(a.clone()),
            _ if n == 1 && matches!(s.vars[*v].role, Role::Param(_)) => None,
            _ => return,
        };
        if w != v || !pure(e) {
            return;
        }
        let (from, other) = before.map_or((k, Expr::Var(*v)), |a| (k - 1, a));
        let new = Expr::Choose(Box::new(c.clone()), Box::new(e.clone()), Box::new(other));
        b.truncate(from);
        b.push(Stmt::Return(Some(new)));
    });
}

/// What's left to say as these compilers' users did, once everything has its place.
///
/// `alone` as [`crate::language::Habits::alone`].
pub fn tidy(s: &mut Source, alone: bool, result: u32) {
    passing(s);
    super::places::chained(s);
    super::places::characters(s);
    afterwards(s);
    super::places::choices(s, result);
    stepped(s);
    order(s);
    borrowed(s);
    if !s.steady {
        homes(s);
    }
    loops(s);
    adopt(s);
    same_all_along(s);
    signs(s);
    chosen(s);
    if alone {
        less_or_more(s);
        nothing_back(s);
    }
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Some(x) = distance(e) {
            *e = x;
        }
    });
    // One place at a time is how the compiler does a few.
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::Bin(o @ (Bin::Shr | Bin::Shl), x, n) = e
            && let Expr::Num(n, _) = **n
            && let Expr::Bin(p, y, m) = &**x
            && let Expr::Num(m, _) = **m
            && p == o
            && n + m < 16
        {
            *e = Expr::bin(*o, (**y).clone(), Expr::num(n + m));
        }
    });
    tests(&mut s.body);
    scopes(s);
}

/// What a number's sign is in every bit: the upper half of it as two words.
fn sign_of(e: &Expr) -> Option<&Expr> {
    let Expr::Cast(Ty::Int(4, _), up) = e else { return None };
    let Expr::Bin(Bin::Shr, y, by) = &**up else { return None };
    let Expr::Cast(Ty::Int(8, true), y) = &**y else { return None };
    (**by == Expr::num(32)).then_some(&**y)
}

/// The number that `(n ^ s) - s` is made from, and the one whose sign `s` is.
fn turned(e: &Expr) -> Option<(&Expr, &Expr)> {
    let Expr::Bin(Bin::Sub, a, s) = e else { return None };
    let Expr::Bin(Bin::Xor, n, t) = &**a else { return None };
    (s == t).then_some(())?;
    Some((n, sign_of(s)?))
}

/// Work with a number's sign apart from the rest of it: how far it is from nothing, and dividing by
/// a power of two that way.
fn distance(e: &Expr) -> Option<Expr> {
    if let Expr::Bin(Bin::Shr, a, one) = e
        && **one == Expr::num(1)
        && let Expr::Bin(Bin::Sub, x, s) = &**a
        && sign_of(s) == Some(x)
    {
        return Some(Expr::bin(Bin::Div, (**x).clone(), Expr::num(2)));
    }
    let (n, x) = turned(e)?;
    if n == x {
        let less = Expr::bin(Bin::Lt, x.clone(), Expr::num(0));
        return Some(Expr::Choose(Box::new(less), Box::new(Expr::Un(Un::Neg, Box::new(x.clone()))), Box::new(x.clone())));
    }
    let far = |a: &Expr| turned(a).is_some_and(|(y, z)| y == x && z == x) || matches!(a, Expr::Choose(_, _, y) if **y == *x);
    match n {
        Expr::Bin(Bin::Shr, a, by) if far(a) => match **by {
            Expr::Num(k @ 1..15, _) => Some(Expr::bin(Bin::Div, x.clone(), Expr::num(1 << k))),
            _ => None,
        },
        Expr::Bin(Bin::And, a, by) if far(a) => match **by {
            Expr::Num(k, _) if k > 0 && (k + 1) & k == 0 => Some(Expr::bin(Bin::Rem, x.clone(), Expr::num(k + 1))),
            _ => None,
        },
        _ => None,
    }
}

/// Two ways that only bring a number to one `return` are one expression there.
fn chosen(s: &mut Source) {
    let mut uses: BTreeMap<Var, usize> = BTreeMap::new();
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    tree::each_body_mut(&mut s.body, &mut |b| {
        let Some(k) = b.len().checked_sub(2) else { return };
        let (Stmt::If(c, yes, no), Stmt::Return(Some(Expr::Var(v)))) = (&b[k], &b[k + 1]) else { return };
        let ([Stmt::Set(x, a)], [Stmt::Set(y, z)]) = (yes.as_slice(), no.as_slice()) else { return };
        if x != v || y != v || uses.get(v) != Some(&1) {
            return;
        }
        let e = match (a, z) {
            // Asking for zero alone has instructions of its own.
            (Expr::Num(1, _), Expr::Num(0, _)) if !matches!(c, Expr::Bin(Bin::Eq | Bin::Ne, _, z) if matches!(**z, Expr::Num(0, _))) => c.clone(),
            _ => Expr::Choose(Box::new(c.clone()), Box::new(a.clone()), Box::new(z.clone())),
        };
        b.truncate(k);
        b.push(Stmt::Return(Some(e)));
    });
}

/// `for (;;) { if (c) break; ... }` is a `while`, and a `switch` on what something is past a number
/// is one on the thing.
fn loops(s: &mut Source) {
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Loop(kind @ Loop::Forever, test, inner) = x
                && let Some(Stmt::If(c, yes, no)) = inner.first()
                && matches!(yes.as_slice(), [Stmt::Break])
                && no.is_empty()
            {
                (*kind, *test) = (Loop::While, c.clone().opposite());
                inner.remove(0);
            }
            if let Stmt::Switch(v, cases) = x
                && let Expr::Bin(o @ (Bin::Add | Bin::Sub), y, by) = v
                && let Expr::Num(n, _) = **by
            {
                let far = if *o == Bin::Add { -n } else { n };
                cases.iter_mut().flat_map(|c| &mut c.values).for_each(|k| *k += far);
                *v = (**y).clone();
            }
        }
    });
    // Beside a number of its own kind, a sum that ends with the variable changes it.
    let vars = s.vars.clone();
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            let own = match x {
                Stmt::Set(v, _) => Expr::Var(*v),
                Stmt::Store(t, a, ..) => Expr::At(*t, Box::new(a.clone())),
                _ => continue,
            };
            if let Stmt::Set(_, e) | Stmt::Store(_, _, e, _) = x
                && let Expr::Bin(Bin::Add | Bin::Mul, l, r) = e
                && **r == own
                && **l != own
                && r.ty(&vars).is_float()
            {
                std::mem::swap(l, r);
            }
        }
    });
}

/// The places of an expression that are looked at first and once each time: not in what may be left
/// out.
fn first_use(e: &mut Expr, v: Var, new: &Expr) -> bool {
    if *e == Expr::Var(v) {
        *e = new.clone();
        return true;
    }
    match e {
        Expr::Bin(Bin::Both | Bin::Either, a, _) => first_use(a, v, new),
        Expr::Choose(c, ..) => first_use(c, v, new),
        e => e.parts_mut().into_iter().any(|p| first_use(p, v, new)),
    }
}

/// `t = v; v = v + 1;` and then something with `t` is `v++` there.
fn stepped(s: &mut Source) {
    let whole = s.body.clone();
    tree::each_body_mut(&mut s.body, &mut |b| {
        let mut k = 0;
        while k + 2 < b.len() {
            let step = match (&b[k], &b[k + 1]) {
                (Stmt::Set(t, Expr::Var(v)), Stmt::Set(w, Expr::Bin(o @ (Bin::Add | Bin::Sub), x, by))) if v == w && **x == Expr::Var(*v) => match **by {
                    Expr::Num(n, _) => Some((*t, *v, if *o == Bin::Add { n } else { -n })),
                    _ => None,
                },
                _ => None,
            };
            if let Some((t, v, by)) = step
                && occurs(&whole, t) == 2
                && matches!(b[k + 2], Stmt::If(..) | Stmt::Set(..) | Stmt::Store(..) | Stmt::Return(_) | Stmt::Do(_) | Stmt::Switch(..))
            {
                let new = Expr::Stepped(v, by);
                let other = b[k + 2]
                    .exprs()
                    .iter()
                    .map(|e| {
                        let mut n = 0;
                        e.each(&mut |x| n += usize::from(matches!(x, Expr::Var(y) | Expr::Local(y, _) if *y == v)));
                        n
                    })
                    .sum::<usize>();
                if other == 0 && b[k + 2].exprs_mut().into_iter().any(|e| first_use(e, t, &new)) {
                    b.drain(k..k + 2);
                    continue;
                }
            }
            k += 1;
        }
    });
}

/// A number only put on the stack for the unit for fractions to take it from there.
fn passing(s: &mut Source) {
    let whole = s.body.clone();
    let vars = s.vars.clone();
    tree::each_body_mut(&mut s.body, &mut |b| {
        let mut k = 0;
        while k + 1 < b.len() {
            let made = if let Stmt::Set(t, e) = &b[k] { Some((*t, e.clone())) } else { None };
            if let Some((t, e)) = made
                && occurs(&whole, t) == 2
                && vars[t].role == Role::Local
            {
                let (from, to) = (Expr::Cast(Ty::Float(8), Box::new(Expr::Var(t))), Expr::Cast(Ty::Float(8), Box::new(e)));
                let mut done = false;
                if matches!(b[k + 1], Stmt::Set(..) | Stmt::Store(..) | Stmt::Return(_) | Stmt::Do(_) | Stmt::If(..)) {
                    for x in b[k + 1].exprs_mut() {
                        x.each_mut(&mut |y| {
                            if *y == from {
                                *y = to.clone();
                                done = true;
                            }
                        });
                    }
                }
                if done {
                    b.remove(k);
                    continue;
                }
            }
            k += 1;
        }
    });
}

/// Of two variables that make an address, the one that counts goes last.
fn order(s: &mut Source) {
    let mut counts: BTreeSet<Var> = BTreeSet::new();
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, Expr::Num(..)) = x {
            counts.insert(*v);
        }
    });
    let turn = |a: &mut Expr| {
        if let Expr::Bin(Bin::Add, x, y) = a
            && let (Expr::Var(v), Expr::Var(w)) = (&**x, &**y)
            && counts.contains(v)
            && !counts.contains(w)
        {
            std::mem::swap(x, y);
        }
    };
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::At(_, a) = e {
            turn(a);
        }
    });
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(_, a, ..) = x {
                turn(a);
            }
        }
    });
}

/// A register that a variable on the stack is in for a while: `r = v; ...r...; v = r;` with
/// neither looked at but there.
fn borrowed(s: &mut Source) {
    for _ in 0..s.vars.len() {
        let mut found = None;
        let whole = s.body.clone();
        tree::each_body_mut(&mut s.body, &mut |b| {
            for (i, x) in b.iter().enumerate() {
                let Stmt::Set(v, Expr::Var(p)) = x else { continue };
                let back = b.iter().rposition(|y| matches!(y, Stmt::Set(q, Expr::Var(w)) if q == p && w == v));
                if let Some(j) = back.filter(|j| *j > i)
                    && occurs(&b[i..=j], *v) == occurs(&whole, *v)
                    && occurs(&b[i + 1..j], *p) == 0
                {
                    found = found.or(Some((*v, *p)));
                }
            }
        });
        let Some((v, p)) = found.filter(|(v, p)| alike(s, *v, *p)) else { return };
        rename(s, v, p);
    }
}

/// A variable's place on the stack and the register it's in are one variable: Microsoft's compilers
/// put it back after a loop, whether anything looks at it there or not.
fn homes(s: &mut Source) {
    // Each round leaves one variable fewer, or nothing changes.
    for _ in 0..=s.vars.len() {
        let mut sets: BTreeMap<Var, Vec<Expr>> = BTreeMap::new();
        // In the order they're written, each variable's first place.
        let (mut first, mut other, mut n): (BTreeMap<Var, usize>, BTreeMap<Var, usize>, usize) = Default::default();
        let mut opens: BTreeMap<Var, Var> = BTreeMap::new();
        tree::each_stmt(&s.body, &mut |x| {
            n += 1;
            for e in x.exprs() {
                e.each(&mut |e| {
                    if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
                        first.entry(*v).or_insert(n);
                    }
                });
            }
            if let Stmt::Set(v, e) = x {
                sets.entry(*v).or_default().push(e.clone());
                if let (false, Expr::Var(p)) = (first.contains_key(v), e) {
                    opens.insert(*v, *p);
                }
                first.entry(*v).or_insert(n);
                if !matches!(e, Expr::Var(_)) {
                    other.insert(*v, n);
                }
            }
        });
        let reads = |p: Var| occurs(&s.body, p) - sets.get(&p).map_or(0, Vec::len);
        let from = |p: Var, v: Var| sets.get(&p).map_or(0, |l| l.iter().filter(|e| **e == Expr::Var(v)).count());
        let mut pair = None;
        for (p, l) in sets.iter().filter(|x| s.places.contains_key(x.0)) {
            if reads(*p) == 0 && l.iter().all(|e| matches!(e, Expr::Var(v) if s.homes.contains_key(v))) {
                pair = Some((*p, None));
            }
            let vars: BTreeSet<Var> = l.iter().filter_map(|e| if let Expr::Var(v) = e { Some(*v) } else { None }).collect();
            for v in vars.into_iter().filter(|v| alike(s, *v, *p)) {
                // Everything put there comes from the register once it's been taken from there.
                let back = opens.get(&v) == Some(p) && reads(*p) == from(v, *p) && l.iter().all(|e| *e == Expr::Var(v) || !matches!(e, Expr::Var(_)));
                let early = other.get(p).is_none_or(|k| first.get(&v).is_some_and(|f| k < f));
                // Or a value that went straight there.
                let once = l.len() == 1 && sets.get(&v).is_some_and(|x| x.len() == 1 && !matches!(x[0], Expr::Var(_))) && adjacent(&s.body, v, *p);
                if back && early || once {
                    pair = Some((*p, Some(v)));
                }
            }
        }
        match pair {
            Some((p, Some(v))) => rename(s, v, p),
            Some((p, None)) => tree::each_body_mut(&mut s.body, &mut |b| b.retain(|x| !matches!(x, Stmt::Set(v, _) if *v == p))),
            None => return,
        }
    }
}

/// Whether one variable is set, and then another at once to that.
fn adjacent(b: &[Stmt], v: Var, p: Var) -> bool {
    b.windows(2).any(|w| matches!(w, [Stmt::Set(x, _), Stmt::Set(y, Expr::Var(z))] if *x == v && *y == p && *z == v))
        || b.iter().any(|x| x.bodies().iter().any(|b| adjacent(b, v, p)))
}

/// A copy of a variable that never changes, itself never changed, is that variable.
fn same_all_along(s: &mut Source) {
    // One with a home of its own is no copy, but a parameter's own register is filled before
    // anything else is done.
    let params = |x: &&Stmt| matches!(x, Stmt::Set(_, Expr::Var(p)) if matches!(s.vars[*p].role, Role::Param(_)));
    let first: BTreeSet<Var> = s.body.iter().take_while(params).filter_map(|x| if let Stmt::Set(v, _) = x { Some(*v) } else { None }).collect();
    let own = |s: &Source, v: Var| {
        s.steady && !first.contains(&v) && s.homes.get(&v).is_some_and(|r| super::is_home(*r) && (*r >= super::PLACES || occurs(&s.body, v) > 2))
    };
    for v in (0..s.vars.len()).filter(|v| !own(s, *v)).collect::<Vec<_>>() {
        let (mut sets, mut from) = (0, None);
        tree::each_stmt(&s.body, &mut |x| {
            if let Stmt::Set(y, e) = x
                && *y == v
            {
                sets += 1;
                from = if let Expr::Var(p) = e { Some(*p) } else { None };
            }
        });
        let Some(p) = from.filter(|p| sets == 1 && matches!(s.vars[*p].role, Role::Param(_)) && alike(s, v, *p)) else { continue };
        let mut changed = false;
        tree::each_stmt(&s.body, &mut |x| changed |= matches!(x, Stmt::Set(y, _) if *y == p));
        tree::each_expr(&s.body, &mut |e| changed |= matches!(e, Expr::Local(x, _) | Expr::Stepped(x, _) if *x == p || *x == v));
        if !changed {
            rename(s, v, p);
        }
    }
}

/// A parameter that's only put in a variable at once is that variable.
fn adopt(s: &mut Source) {
    let params: Vec<Var> = s.params.iter().filter_map(|p| p.1).collect();
    for p in params {
        let Some(k) = s.body.iter().position(|x| matches!(x, Stmt::Set(_, Expr::Var(q)) if *q == p)) else { continue };
        let Stmt::Set(v, _) = s.body[k] else { continue };
        let same = s.vars[v].role == Role::Local && s.vars[v].ty.size() == s.vars[p].ty.size() && s.vars[v].ty.is_float() == s.vars[p].ty.is_float();
        if !same || occurs(&s.body, p) != 1 || occurs(&s.body[..k], v) != 0 {
            continue;
        }
        rename(s, v, p);
    }
}

/// A word that's only looked at without its sign, where that matters, has none.
fn signs(s: &mut Source) {
    let word = |v: &Var| matches!(s.vars[*v].ty, Ty::Int(4, _)) && matches!(s.vars[*v].role, Role::Local | Role::Param(_));
    let (mut bare, mut signed) = (BTreeSet::new(), BTreeSet::new());
    let note = |e: &Expr, out: &mut BTreeSet<Var>| {
        if let Expr::Var(v) = e
            && word(v)
        {
            out.insert(*v);
        }
    };
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::Cast(Ty::Int(4, false), x) => note(x, &mut bare),
        Expr::Cast(Ty::Int(4, true), x) => note(x, &mut signed),
        Expr::Bin(o, a, b) if o.compares() && !matches!(o, Bin::Eq | Bin::Ne) || matches!(o, Bin::Div | Bin::Rem) => {
            // Beside one with no sign, neither has any.
            if [a, b].iter().all(|x| !matches!(x.ty(&s.vars), Ty::Int(_, false)) || matches!(&***x, Expr::Num(..))) {
                note(a, &mut signed);
                note(b, &mut signed);
            }
        }
        Expr::Bin(Bin::Shr, a, _) | Expr::Cast(Ty::Int(8, _) | Ty::Float(_), a) => note(a, &mut signed),
        _ => {}
    });
    let own: BTreeSet<Var> = bare.difference(&signed).copied().collect();
    for v in &own {
        s.vars[*v].ty = Ty::Int(4, false);
        for p in s.params.iter_mut().filter(|p| p.1 == Some(*v)) {
            p.0 = Ty::Int(4, false);
        }
    }
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::Cast(Ty::Int(4, false), x) = e
            && let Expr::Var(v) = **x
            && own.contains(&v)
        {
            *e = Expr::Var(v);
        }
    });
}

/// Put what a loop's test starts with in the test, for those [`crate::structure::TEST`] marks.
fn tests(body: &mut Vec<Stmt>) {
    use crate::structure::TEST;
    tree::each_body_mut(body, &mut |b| {
        for s in b {
            let Stmt::Loop(kind @ (Loop::While | Loop::Forever), c, inner) = s else { continue };
            let [Stmt::Set(v, e), Stmt::If(t, yes, no), ..] = &inner[..] else { continue };
            if !no.is_empty() || !matches!(yes[..], [Stmt::Break, Stmt::Label(TEST)]) {
                continue;
            }
            let mut new = t.clone().opposite();
            if let_first(&mut new, *v, e) {
                *c = if *kind == Loop::Forever { new } else { Expr::bin(Bin::Both, c.clone(), new) };
                *kind = Loop::While;
                inner.drain(..2);
            }
        }
    });
    tree::each_body_mut(body, &mut |b| b.retain(|s| *s != Stmt::Label(TEST)));
}

/// Give a variable its value where a condition first looks at it, when that's certain to come first.
fn let_first(e: &mut Expr, v: Var, value: &Expr) -> bool {
    let uses = |e: &Expr| {
        let mut n = 0;
        e.each(&mut |x| n += usize::from(matches!(x, Expr::Var(w) | Expr::Local(w, _) | Expr::Stepped(w, _) if *w == v)));
        n
    };
    match e {
        Expr::Var(w) if *w == v => {
            *e = Expr::Assign(Box::new(Expr::Var(v)), Box::new(value.clone()));
            true
        }
        Expr::Bin(Bin::Both | Bin::Either, a, _) => let_first(a, v, value),
        // Nothing says which side of any other comes first.
        e => {
            let all = uses(e);
            let mut parts = e.parts_mut();
            let mut other = false;
            parts.iter().filter(|p| uses(p) == 0).for_each(|p| p.each(&mut |x| other |= matches!(x, Expr::Call(_))));
            let Some(p) = parts.iter_mut().find(|p| uses(p) > 0) else { return false };
            !other && uses(p) == all && let_first(p, v, value)
        }
    }
}

/// The innermost block all of a variable is in, by the statement and the part of it at each step.
fn within(b: &[Stmt], v: Var) -> Vec<(usize, usize)> {
    let has = |x: &Stmt| occurs(std::slice::from_ref(x), v) > 0;
    let mut at = b.iter().enumerate().filter(|x| has(x.1));
    let (Some((k, x)), None) = (at.next(), at.next()) else { return Vec::new() };
    if x.exprs().iter().any(|e| occurs(&[Stmt::Do((*e).clone())], v) > 0) {
        return Vec::new();
    }
    let parts = x.bodies();
    let mut inside = parts.iter().enumerate().filter(|p| occurs(p.1, v) > 0);
    let (Some((j, p)), None) = (inside.next(), inside.next()) else { return Vec::new() };
    let mut out = vec![(k, j)];
    out.extend(within(p, v));
    out
}

/// Variables that share a place are one, set again, unless each is in a block of its own.
fn unite(s: &mut Source) {
    let mut groups: BTreeMap<Var, Vec<Var>> = BTreeMap::new();
    for (a, b) in std::mem::take(&mut s.one_home) {
        groups.entry(a).or_insert_with(|| vec![a]).push(b);
    }
    for all in groups.into_values() {
        let mut left: Vec<(Var, Vec<(usize, usize)>)> = Vec::new();
        for v in all {
            let own = within(&s.body, v);
            // Neither block is in the other.
            let apart = |x: &[(usize, usize)], y: &[(usize, usize)]| x.iter().zip(y).any(|(a, b)| a != b);
            match left.iter().find(|x| !apart(&x.1, &own)).map(|x| x.0) {
                Some(first) => {
                    let (from, to) = if matches!(s.vars[v].role, Role::Param(_)) { (first, v) } else { (v, first) };
                    rename(s, from, to);
                    left.retain(|x| x.0 != first);
                    left.push((to, within(&s.body, to)));
                }
                None => left.push((v, own)),
            }
        }
        if left.len() > 1 {
            s.scoped.extend(left.into_iter().map(|x| x.0));
        }
    }
}

/// Declare variables in their own blocks where that shows: several share a place, or one is in a
/// register that only a variable of a block with no calls gets.
fn scopes(s: &mut Source) {
    if !s.steady {
        return;
    }
    let free = |r: &u32| matches!(r, 4 | 8) || (super::BLOCKS..super::PLACES).contains(r);
    let own: Vec<Var> = (0..s.vars.len())
        .filter(|v| s.vars[*v].role == Role::Local && (s.scoped.contains(v) || s.homes.get(v).is_some_and(free) && !s.places.contains_key(v)))
        .collect();
    for v in own.into_iter().rev() {
        let path = within(&s.body, v);
        if path.is_empty() {
            continue;
        }
        let mut b = &mut s.body;
        for (k, j) in path {
            let Some(p) = b.get_mut(k).and_then(|x| x.bodies_mut().into_iter().nth(j)) else { return };
            b = p;
        }
        b.insert(0, Stmt::Here(v));
    }
}

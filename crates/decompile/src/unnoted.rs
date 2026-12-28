//! Parts of an object that a constructor makes without noting it.
//!
//! Visual C++ notes each part that's there, for the clean-ups, until it finds that nothing called
//! after it throws. The parts and their constructors are still what the statements were written
//! in, and what order they come in shows it: nothing moves from one part's to the next.

use crate::tree::{Bin, Expr, Inner, Source, Stmt, Var, each_expr, each_stmt};
use std::collections::{BTreeMap, BTreeSet};

/// Where in the object something is, when it's an address in it.
fn place(e: &Expr, held: &BTreeMap<Var, i64>) -> Option<i64> {
    match e {
        Expr::This => Some(0),
        Expr::Var(v) => held.get(v).copied(),
        Expr::Cast(_, x) => place(x, held),
        Expr::Bin(Bin::Add, x, n) => match **n {
            Expr::Num(n, _) => Some(place(x, held)? + n),
            _ => None,
        },
        _ => None,
    }
}

/// Every place in the object an expression has the address of, as far as it goes.
fn places(e: &Expr, held: &BTreeMap<Var, i64>, out: &mut Vec<i64>) {
    if let Some(n) = place(e, held) {
        out.push(n);
        return;
    }
    for p in e.parts() {
        places(p, held, out);
    }
}

/// Whether it calls a function of the object at `off`, or of the part there: its constructor.
fn makes(s: &Stmt, off: i64, held: &BTreeMap<Var, i64>) -> bool {
    let (Stmt::Do(Expr::Call(c)) | Stmt::Set(_, Expr::Call(c))) = s else { return false };
    matches!(c.who, crate::tree::Who::At { member: true, .. }) && c.args.first().and_then(|a| place(a, held)) == Some(off)
}

/// Where what fills a stretch of the object ends: a constructor gives what's further in a value
/// first, and the rest then, and no code of the function's own would leave a hole and fill it.
/// Also where the stretch is.
fn filled(body: &[Stmt], at: usize, held: &BTreeMap<Var, i64>, from: i64, to: i64, like: i64) -> Option<(usize, i64, i64)> {
    let mut all: BTreeSet<i64> = BTreeSet::new();
    let mut found: Option<(usize, i64, i64)> = None;
    let mut rising = true;
    for (i, x) in body.iter().enumerate().skip(at) {
        // The object gets its own table of virtual functions before any part is made.
        if all.is_empty() && matches!(x, Stmt::Store(_, Expr::This, Expr::Global(_), _)) {
            continue;
        }
        let (off, size) = match x {
            Stmt::Set(..) if count_calls(x) == 0 => continue,
            Stmt::Store(t, a, _, _) if count_calls(x) == 0 => (place(a, held), i64::from(t.size())),
            // One after the other up to a call: whose the call is shows where that ends.
            _ if rising && found.is_none() && all.first() == Some(&from) => return Some((i, from, *all.last()? + 1)),
            _ => break,
        };
        let Some(off) = off.filter(|o| *o >= from && *o < to) else { break };
        // Another of the same class is as large.
        let more = found.is_some_and(|f| f.2 == off && off + size - f.1 <= like);
        if found.is_some_and(|f| off >= f.2) && !more {
            break;
        }
        let later = all.last().is_some_and(|l| *l > off);
        rising &= !later && all.last().is_none_or(|l| (*l + 1..*l + 5).contains(&off));
        all.extend(off..off + size);
        let (low, high) = (*all.first()?, *all.last()? + 1);
        if (later || more) && all.len() as i64 == high - low {
            found = Some((i + 1, low, high));
        }
    }
    found
}

/// Where what makes a part ends, when that fills it from its start.
pub fn whole(make: &[Stmt]) -> Option<usize> {
    filled(make, 0, &BTreeMap::new(), 0, i64::MAX, 0).filter(|f| f.1 == 0 && !matches!(make[0], Stmt::Store(_, _, Expr::Global(_), _))).map(|f| f.0)
}

/// A part of a part that's made first in the part's constructor: taken out of it.
pub fn inner(make: &mut Vec<Stmt>, slots: impl Fn(u32) -> bool) -> Option<Inner> {
    let table = matches!(make.first(), Some(Stmt::Store(_, Expr::This, Expr::Global(t), _)) if slots(*t));
    let at = usize::from(table);
    let (end, off, high) = filled(make, at, &BTreeMap::new(), 4 * at as i64, i64::MAX, 0)?;
    if off % 4 != 0 || high % 4 != 0 || end == make.len() || !make[at..end].iter().all(|s| matches!(s, Stmt::Store(..))) {
        return None;
    }
    let mut own: Vec<Stmt> = make.drain(at..end).collect();
    if table {
        make.remove(0);
    }
    for s in &mut own {
        if let Stmt::Store(_, a, ..) = s {
            let n = place(a, &BTreeMap::new())? - off;
            *a = if n == 0 { Expr::This } else { Expr::bin(Bin::Add, Expr::This, Expr::num(n)) };
        }
    }
    Some(Inner { off, size: high - off, make: own, table })
}

fn count_calls(s: &Stmt) -> usize {
    let mut n = 0;
    each_expr(std::slice::from_ref(s), &mut |e| n += usize::from(matches!(e, Expr::Call(_) | Expr::Made(..))));
    n
}

/// Note where each part is there: `parts` has the state, the offset and the size of each, in the
/// order they're made, and `new` is the first state for any more. The offsets of those, or nothing
/// when they aren't made in that order.
pub fn note(s: &mut Source, parts: &[(usize, i64, i64)], new: usize) -> Option<Vec<i64>> {
    if parts.windows(2).any(|p| p[0].1 + p[0].2 > p[1].1) {
        return None;
    }
    let mut held = BTreeMap::new();
    let mut sets: BTreeMap<Var, usize> = BTreeMap::new();
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, _) = x {
            *sets.entry(*v).or_default() += 1;
        }
    });
    for x in &s.body {
        if let Stmt::Set(v, e) = x
            && sets.get(v) == Some(&1)
            && let Some(n) = place(e, &held)
        {
            held.insert(*v, n);
        }
    }
    let mut at = 0;
    let mut like = 0;
    for (n, (k, off, size)) in parts.iter().enumerate() {
        let mut end = at;
        let next = parts.get(n + 1).map_or(i64::MAX, |p| p.1);
        if let Some((e, low, high)) = filled(&s.body, at, &held, *off, next, like)
            && low == *off
        {
            like = like.max(high - low);
            s.body.insert(e, Stmt::Mark(*k, true));
            at = e + 1;
            continue;
        }
        for (i, x) in s.body.iter().enumerate().skip(at) {
            if matches!(x, Stmt::Set(v, _) if held.contains_key(v)) {
                continue;
            }
            // After what it's built on, the object gets its own table of virtual functions.
            if i == at && at > 0 && matches!(x, Stmt::Store(_, Expr::This, Expr::Global(_), _)) {
                continue;
            }
            if makes(x, *off, &held) {
                end = i + 1;
                break;
            }
            let mut all = Vec::new();
            let mut plain = true;
            each_stmt(std::slice::from_ref(x), &mut |x| {
                x.exprs().into_iter().for_each(|e| places(e, &held, &mut all));
                plain &= !matches!(x, Stmt::Return(_) | Stmt::Goto(_) | Stmt::Label(_));
            });
            each_expr(std::slice::from_ref(x), &mut |e| plain &= !matches!(e, Expr::Made(..)));
            // What's done with no part of the object is only for one that comes after.
            if !plain || all.iter().any(|n| !(*off..off + size).contains(n)) {
                break;
            }
            if !all.is_empty() {
                end = i + 1;
            }
        }
        s.body.insert(end, Stmt::Mark(*k, true));
        at = end + 1;
    }
    // The last one has no clean-up, as nothing is done once it's there.
    let mut last = parts.last().map_or(0, |p| p.1 + 1);
    let mut more = Vec::new();
    while let Some((e, low, high)) = filled(&s.body, at, &held, last, i64::MAX, like) {
        s.body.insert(e, Stmt::Mark(new + more.len(), true));
        more.push(low);
        (at, last) = (e + 1, high);
    }
    Some(more)
}

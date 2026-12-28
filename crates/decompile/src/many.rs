//! Arrays of objects that are part of what a constructor makes: Visual C++ makes one with a call
//! that is given the place, how big one is, how many there are, and the constructor and destructor
//! of one. Written as members, the compiler makes that call itself.

use crate::guard::Guard;
use crate::tree::{Bin, Call, Expr, Many, Source, Stmt, Thing, Where, Who};
use iced_x86::Instruction;
use std::collections::BTreeSet;

/// The functions that make arrays, as one with a state for an array calls them: with the
/// destructor its clean-up has too.
pub fn makers(guard: &Guard, code: &[Instruction], out: &mut BTreeSet<u32>) {
    for [_, _, one] in guard.arrays.values() {
        for (k, _) in code.iter().enumerate().filter(|(_, i)| pushes(i, *one)) {
            let next = code[k..].iter().take(12).find(|i| i.is_call_near()).map(Instruction::near_branch32);
            out.extend(next.filter(|at| !guard.states.iter().any(|s| matches!(s.1, Some(crate::guard::Act::Destroy(_, by)) if by == *at))));
        }
    }
}

fn pushes(i: &Instruction, value: u32) -> bool {
    i.mnemonic() == iced_x86::Mnemonic::Push && matches!(i.op0_kind(), iced_x86::OpKind::Immediate32) && i.immediate32() == value
}

/// The array a statement makes, and how far in it is.
fn array(s: &Stmt, body: &[Stmt], makers: &BTreeSet<u32>) -> Option<(i32, Many)> {
    let Stmt::Do(Expr::Call(c)) = s else { return None };
    let Call { who: Who::At { at, member: false, .. }, args, .. } = &**c else { return None };
    let [place, Expr::Num(size, _), Expr::Num(count, _), Expr::Func(make), Expr::Func(end)] = &args[..] else { return None };
    let many = Many { size: u32::try_from(*size).ok()?, count: u32::try_from(*count).ok()?, make: *make, end: *end };
    let whole = many.size > 0 && many.size.is_multiple_of(4) && many.count > 0;
    (makers.contains(at) && whole).then_some(())?;
    Some((offset(place, body)?, many))
}

fn offset(e: &Expr, body: &[Stmt]) -> Option<i32> {
    match e {
        Expr::This => Some(0),
        Expr::Bin(Bin::Add, a, k) if **a == Expr::This => match **k {
            Expr::Num(k, _) => i32::try_from(k).ok().filter(|k| k % 4 == 0),
            _ => None,
        },
        Expr::Var(v) => {
            let mut sets = body.iter().filter_map(|s| if let Stmt::Set(x, e) = s { (x == v).then_some(e) } else { None });
            let (e, None) = (sets.next()?, sets.next()) else { return None };
            if matches!(e, Expr::Var(_)) { None } else { offset(e, body) }
        }
        _ => None,
    }
}

/// Gives the object its table of virtual functions.
fn tables(s: &Stmt) -> Option<u32> {
    if let Stmt::Store(_, Expr::This, Expr::Global(t), _) = s { Some(*t) } else { None }
}

/// Only works something out.
fn quiet(s: &Stmt) -> bool {
    matches!(s, Stmt::Set(_, e) if { let mut any = false; e.each(&mut |x| any |= matches!(x, Expr::Call(_) | Expr::At(..) | Expr::Made(..))); !any })
}

/// Say which statements of a constructor make arrays: each is a part of the object. One nothing
/// was thrown after has no state of its own, and gets a number after the states'. `is` tells which
/// tables of virtual functions the compiler will be left to give the object.
pub fn parts(out: &mut Source, guard: &Guard, makers: &BTreeSet<u32>, skip: &BTreeSet<usize>, is: impl Fn(u32) -> bool) {
    if !out.member || out.object {
        return;
    }
    let ends = |k: usize| out.body.contains(&Stmt::Mark(k, false));
    if out.things.keys().any(|k| ends(*k)) {
        return;
    }
    let mut next = guard.states.len();
    let mut i = 0;
    while i < out.body.len() {
        let Some((off, many)) = array(&out.body[i], &out.body, makers) else {
            i += 1;
            continue;
        };
        let known = out.things.iter().find(|(_, t)| t.at == Where::Member(off)).map(|t| *t.0);
        let k = known.unwrap_or(next);
        next += usize::from(known.is_none());
        let mark = out.body.iter().position(|s| *s == Stmt::Mark(k, true));
        // Every state between belongs to another part.
        let clear = mark.is_none_or(|m| m > i && !out.body[i..m].iter().any(|s| matches!(s, Stmt::Mark(..))));
        // Without a state, it's a part only right after the others and before anything else is done.
        let start = out.body[..i].iter().rposition(|s| matches!(s, Stmt::Mark(_, true))).map_or(0, |m| m + 1);
        let first = out.body[start..i].iter().all(quiet);
        // One a later part starts before is inside that part.
        let within = known.is_none()
            && out.body[i..].iter().any(|s| matches!(s, Stmt::Mark(j, true) if matches!(out.things.get(j).map(|t| t.at), Some(Where::Member(o)) if o < off)));
        if within || skip.contains(&k) || known.is_some() != mark.is_some() || !clear || known.is_none() && !first {
            i += 1;
            continue;
        }
        if let Some(m) = mark {
            out.body.remove(m);
        }
        out.body.insert(i + 1, Stmt::Mark(k, true));
        out.things.insert(k, Thing { at: Where::Member(off), by: 0, code: None, inline: false, many: Some(many) });
        // What's made before it with no destructor is a part too: what the class is built on, up to
        // where the object is given its own table.
        let table = (start..i).find(|j| tables(&out.body[*j]).is_some());
        let front = table.unwrap_or(i);
        let at_start = out.things.iter().find(|(_, t)| t.at == Where::Member(0)).map(|t| *t.0);
        if start == 0 && off > 0 && at_start.is_none() && !out.body[..front].iter().all(quiet) {
            out.body.insert(front, Stmt::Mark(next, true));
            out.things.insert(next, Thing { at: Where::Member(0), by: 0, code: None, inline: false, many: None });
            next += 1;
            i += 1;
        } else if let Some(j) = table {
            // Right after what it's built on the compiler does it itself.
            let below = start > 0 && at_start.is_some_and(|k| out.body[start - 1] == Stmt::Mark(k, true));
            if !(below && tables(&out.body[j]).is_some_and(&is)) {
                let store = out.body.remove(j);
                let last = out.body.iter().rposition(|s| matches!(s, Stmt::Mark(_, true))).map_or(i, |m| m + 1);
                out.body.insert(last, store);
                i -= 1;
            }
        }
        i += 2;
    }
}

/// The same where no state is ever noted, as nothing after it throws.
pub fn idle(out: &mut Source, guard: &Guard, makers: &BTreeSet<u32>) -> bool {
    for k in guard.arrays.keys() {
        let Some(t) = out.things.get(k) else { return false };
        let Some(i) = out.body.iter().position(|s| !quiet(s)) else { return false };
        let Some((off, many)) = array(&out.body[i], &out.body, makers).filter(|a| t.at == Where::Member(a.0)) else { return false };
        out.body.remove(i);
        out.things.insert(*k, Thing { at: Where::Member(off), by: 0, code: None, inline: false, many: Some(many) });
    }
    true
}

/// A part that's an array is made by nothing but that call, perhaps after the object got its table.
pub fn alone(s: &Source, made: &[(usize, Vec<Stmt>)]) -> Option<usize> {
    let many = |k: &usize| s.things.get(k).is_some_and(|t| t.many.is_some());
    let table = |x: &Stmt| matches!(x, Stmt::Store(_, _, Expr::Global(_), _));
    made.iter().find(|(k, m)| many(k) && m.iter().filter(|x| !quiet(x) && !table(x)).count() != 1).map(|m| m.0)
}

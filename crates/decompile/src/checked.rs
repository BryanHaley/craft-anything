//! Reads through a function that checks first: `a[i]`, where `operator[]` has `if (i < 0 || i >= n)
//! complain();` in it. Written in place, the compiler takes what the check read for what the
//! function around it had read already; put in place by the compiler, it reads it again.

use crate::raise;
use crate::structure::ends;
use crate::tree::{Bin, Call, Expr, INT, Role, Slot, Source, Stmt, Ty, Var, Who, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A variable that's only ever `this` is the register the compiler put it back in.
pub fn only_this(s: &mut Source) {
    let mut sets: HashMap<Var, (u32, bool)> = HashMap::new();
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, e) = x {
            let at = sets.entry(*v).or_insert((0, true));
            at.0 += 1;
            at.1 &= *e == Expr::This;
        }
    });
    let mut again: BTreeSet<Var> = sets.into_iter().filter(|(_, (n, this))| *n > 1 && *this).map(|(v, _)| v).collect();
    each_expr(&s.body, &mut |e| {
        if let Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            again.remove(v);
        }
    });
    if again.is_empty() {
        return;
    }
    each_body_mut(&mut s.body, &mut |b| b.retain(|x| !matches!(x, Stmt::Set(v, _) if again.contains(v))));
    each_expr_mut(&mut s.body, &mut |e| {
        if matches!(e, Expr::Var(v) if again.contains(v)) {
            *e = Expr::This;
        }
    });
}

/// Write each check and the read after it as one call ([`Stmt::Then`]).
///
/// `more` also does so where the compiler knew the index, or what's read is used further on.
pub fn reads(s: &mut Source, more: bool) {
    let mut next = 0;
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Then(k, _) = x {
            next = next.max(k + 1);
        }
    });
    if more {
        stepped(&mut s.body);
    }
    // What each variable always is.
    let mut sets: HashMap<Var, Vec<Expr>> = HashMap::new();
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, e) = x {
            sets.entry(*v).or_default().push(e.clone());
        }
    });
    let mut uses: HashMap<Var, u32> = HashMap::new();
    each_expr(&s.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let mut body = std::mem::take(&mut s.body);
    let vars = &mut s.vars;
    let mut seen_again: Vec<(Var, Expr)> = Vec::new();
    each_body_mut(&mut body, &mut |list| {
        let mut k = 0;
        while k + 1 < list.len() {
            if more {
                if let Some((v, e)) = shared(list, k, &sets, vars, next) {
                    seen_again.extend(v.map(|v| (v, e)));
                    next += 1;
                    k += 1;
                    continue;
                }
                place(list, k, &sets, &uses, vars);
            }
            if let Some((at, make, from)) = one(list, k, &sets, vars, more) {
                let call = Call { who: Who::Then(next), args: vec![from], gives: INT, varargs: false, returns: true, addr: 0 };
                put_last(&mut list[at.0], &at.1, &Expr::Call(Box::new(call)), !more);
                list[k] = Stmt::Then(next, make);
                // What's worked out in between is after the check, so it's in the same statement.
                if at.0 == k + 2
                    && let Stmt::Set(v, e) = list[k + 1].clone()
                    && uses.get(&v) == Some(&1)
                    && first(&list[at.0]).iter().any(|x| has(x, &Expr::Var(v)))
                {
                    put(&mut list[at.0], &Expr::Var(v), &e);
                    list.remove(k + 1);
                }
                next += 1;
            }
            k += 1;
        }
    });
    for (v, new) in seen_again {
        each_expr_mut(&mut body, &mut |e| {
            if *e == Expr::Var(v) {
                *e = new.clone();
            }
        });
    }
    s.body = body;
    if more {
        as_one(&mut s.body);
    }
}

/// What such a function is given an array at an address of its own for is that array's everywhere.
fn as_one(body: &mut Vec<Stmt>) {
    let mut arrays = BTreeSet::new();
    each_expr(body, &mut |e| {
        if let Expr::Call(c) = e
            && let (Who::Then(_), Some(Expr::Global(g))) = (&c.who, c.args.first())
        {
            arrays.insert(*g);
        }
    });
    each_expr_mut(body, &mut |e| {
        if let Expr::At(_, a) = e
            && let Expr::Global(g) = **a
            && g >= 4
            && arrays.contains(&(g - 4))
        {
            **a = Expr::Bin(Bin::Add, Box::new(Expr::Global(g - 4)), Box::new(Expr::num(4)));
        }
    });
}

/// Where a loop steps an offset along with its index, and the index is checked by that offset,
/// it's the index times the size again.
fn stepped(body: &mut Vec<Stmt>) {
    let mut sets: HashMap<Var, Vec<Expr>> = HashMap::new();
    each_stmt(body, &mut |x| {
        if let Stmt::Set(v, e) = x {
            sets.entry(*v).or_default().push(e.clone());
        }
    });
    let by = |v: Var| match sets.get(&v).map(Vec::as_slice) {
        Some([Expr::Num(from, _), Expr::Bin(Bin::Add, x, n)]) if **x == Expr::Var(v) => {
            if let Expr::Num(n, _) = **n {
                Some((*from, n))
            } else {
                None
            }
        }
        _ => None,
    };
    let mut found = BTreeMap::new();
    each_stmt(body, &mut |s| {
        if let Stmt::If(Expr::Bin(Bin::Either, low, high), complain, _) = s
            && complains(complain)
            && let (Expr::Bin(Bin::Lt, j, c), Expr::Bin(Bin::Ge, i, _)) = (&**low, &**high)
            && let (Expr::Var(j), Expr::Num(c, _), Expr::Var(i)) = (&**j, &**c, &**i)
            && let (Some((from, size)), Some((0, 1))) = (by(*j), by(*i))
            && from == *c
            && i != j
        {
            found.insert(*j, (*i, from, size));
        }
    });
    for (j, (i, from, size)) in found {
        // Both step right after each other.
        let mut along = false;
        each_body_mut(body, &mut |b| {
            along |= b.windows(2).any(|w| matches!(w, [Stmt::Set(a, Expr::Bin(..)), Stmt::Set(b, Expr::Bin(..))] if (*a, *b) == (i, j) || (*a, *b) == (j, i)));
        });
        if !along {
            continue;
        }
        each_body_mut(body, &mut |b| b.retain(|s| !matches!(s, Stmt::Set(v, _) if *v == j)));
        each_stmt_test(body, j, i, from);
        let far = Expr::Bin(Bin::Mul, Box::new(Expr::Var(i)), Box::new(Expr::num(size)));
        each_expr_mut(body, &mut |e| {
            if *e == Expr::Var(j) {
                *e = raise::add(far.clone(), from);
            }
        });
    }
}

/// `j < from`, where `j` is `from` and so many of `i`, is `i < 0`.
fn each_stmt_test(body: &mut Vec<Stmt>, j: Var, i: Var, from: i64) {
    each_expr_mut(body, &mut |e| {
        if let Expr::Bin(Bin::Lt, a, n) = e
            && **a == Expr::Var(j)
            && matches!(**n, Expr::Num(x, _) if x == from)
        {
            (**a, **n) = (Expr::Var(i), Expr::num(0));
        }
    });
}

/// A check of an index into what the object points to, which says how many there are, and what
/// makes that the object's own if others have it too; then the place for that index, which is
/// given back. Gives a variable for the pointer, if there's one that's only used after that.
type Again = (Option<Var>, Expr);
fn shared(list: &mut Vec<Stmt>, k: usize, sets: &HashMap<Var, Vec<Expr>>, vars: &mut Vec<Slot>, n: usize) -> Option<Again> {
    let Stmt::If(test, complain, other) = &list[k] else { return None };
    if !other.is_empty() || !complains(complain) {
        return None;
    }
    let count = |e: &Expr| {
        let Expr::At(Ty::Int(4, _), a) = e else { return None };
        match apart(a) {
            (Expr::At(Ty::Int(4, _), object), 4) => Some(*object),
            _ => None,
        }
    };
    let (object, index) = match test {
        Expr::Bin(Bin::Either, low, high) => match (&**low, &**high) {
            (Expr::Bin(Bin::Lt, a, z), Expr::Bin(Bin::Ge, b, c)) if a == b && matches!(**z, Expr::Num(0, _)) => (count(c)?, (**a).clone()),
            _ => return None,
        },
        _ => return None,
    };
    if !matches!(index, Expr::Var(_)) {
        return None;
    }
    let rep = Expr::At(INT, Box::new(object.clone()));
    let is_rep = |e: &Expr| matches!(e, Expr::At(Ty::Int(4, _), a) if **a == object);
    // What makes it its own.
    let own = |s: &Stmt| {
        let Stmt::If(Expr::Bin(Bin::Gt, a, one), body, other) = s else { return None };
        let from = match &**a {
            Expr::At(Ty::Int(4, _), a) => match &**a {
                Expr::At(Ty::Int(4, _), object) => (**object).clone(),
                _ => return None,
            },
            _ => return None,
        };
        let [Stmt::Do(Expr::Call(c))] = &body[..] else { return None };
        (other.is_empty() && matches!(**one, Expr::Num(1, _)) && c.args.len() == 1 && c.args[0] == from).then_some(from)
    };
    let mine = list.get(k + 1).is_some_and(|s| own(s).as_ref() == Some(&object));
    let next = k + 1 + usize::from(mine);
    let passes = |s: &Stmt| match s {
        Stmt::Set(_, e) => quiet(e),
        Stmt::Then(..) => true,
        Stmt::If(_, c, o) => o.is_empty() && complains(c) || own(s).is_some(),
        _ => false,
    };
    // A variable for the pointer, read right here.
    let mut again = None;
    let mut found = None;
    for j in next..list.len().min(next + 6) {
        if let Stmt::Set(v, e) = &list[j]
            && is_rep(e)
            && sets.get(v).map(Vec::len) == Some(1)
        {
            let mut changes = false;
            each_stmt(&list[j + 1..], &mut |s| changes |= matches!(s, Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::Do(_)));
            each_expr(&list[j + 1..], &mut |e| changes |= matches!(e, Expr::Call(_)));
            if !changes {
                again = Some((*v, j));
                continue;
            }
        }
        let place = |e: &Expr| {
            let (mut pointer, mut by, mut wrong) = (0, 0, false);
            sum(e, &mut |x| match x {
                x if is_rep(x) || again.is_some_and(|(v, _)| *x == Expr::Var(v)) => pointer += 1,
                x if *x == index => by += 1,
                Expr::Num(..) => {}
                _ => wrong = true,
            });
            !wrong && pointer == 1 && by == 1
        };
        for e in first(&list[j]) {
            e.each(&mut |e| {
                if let Expr::At(_, a) = e
                    && place(a)
                {
                    found = Some((j, (**a).clone()));
                }
            });
        }
        if found.is_none()
            && let Stmt::Store(_, to, ..) = &list[j]
            && place(to)
        {
            found = Some((j, to.clone()));
        }
        if found.is_some() || !passes(&list[j]) {
            break;
        }
    }
    let (j, place) = found?;
    let mut make = vec![Stmt::If(test.clone(), complain.clone(), Vec::new())];
    if mine {
        make.push(list[k + 1].clone());
    }
    make.push(Stmt::Return(Some(place.clone())));
    each_expr_mut(&mut make, &mut |e| {
        if again.is_some_and(|(v, _)| *e == Expr::Var(v)) {
            *e = rep.clone();
        }
    });
    each_expr_mut(&mut make, &mut |e| {
        if *e == object {
            *e = Expr::Outer;
        }
    });
    let mut wrong = false;
    each_expr(&make, &mut |e| wrong |= *e == Expr::This);
    if wrong {
        return None;
    }
    each_expr_mut(&mut make, &mut |e| {
        if *e == Expr::Outer {
            *e = Expr::This;
        }
    });
    if let Some(Stmt::If(_, complain, _)) = make.first_mut() {
        fresh(complain, vars);
    }
    let call = Call { who: Who::Then(n), args: vec![object], gives: INT, varargs: false, returns: true, addr: 0 };
    put_last(&mut list[j], &place, &Expr::Call(Box::new(call)), false);
    list[k] = Stmt::Then(n, make);
    if let Some((_, j)) = again {
        list.remove(j);
    }
    if mine {
        list.remove(k + 1);
    }
    Some((again.map(|a| a.0), rep))
}

/// Each thing in a sum, where some may be multiplied by a number.
fn sum(e: &Expr, f: &mut dyn FnMut(&Expr)) {
    match e {
        Expr::Bin(Bin::Add, a, b) => {
            sum(a, f);
            sum(b, f);
        }
        Expr::Bin(Bin::Mul, a, n) if matches!(**n, Expr::Num(..)) => sum(a, f),
        e => f(e),
    }
}

/// Two checks, and then a call that takes what both were for: each is done right before its own.
fn together(list: &mut Vec<Stmt>, k: usize) -> bool {
    let Some(Stmt::If(_, again, rest)) = list.get(k + 1) else { return false };
    if !rest.is_empty() || !complains(again) {
        return false;
    }
    // Where what's read is in a variable, it's read for each.
    if let (Some(Stmt::Set(v, data @ Expr::At(..))), Some(user)) = (list.get(k + 2).cloned(), list.get(k + 3)) {
        let mut elsewhere = false;
        each_expr(&list[k + 4..], &mut |e| elsewhere |= *e == Expr::Var(v));
        if !elsewhere && first(user).iter().any(|e| has(e, &Expr::Var(v))) {
            put(&mut list[k + 3], &Expr::Var(v), &data);
            list.remove(k + 2);
        }
    }
    true
}

/// Give a check of an index the compiler knew a variable for it: `n <= 4` is one of 4.
fn known(list: &mut Vec<Stmt>, k: usize, sets: &HashMap<Var, Vec<Expr>>, vars: &mut Vec<Slot>) {
    let Stmt::If(Expr::Bin(Bin::Le, count, at), ..) = &list[k] else { return };
    // Read before, for another check of the same.
    let count = match &**count {
        Expr::Var(v) => match sets.get(v).map(Vec::as_slice) {
            Some([one, rest @ ..]) if rest.iter().all(|x| x == one) => one,
            _ => return,
        },
        e => e,
    };
    let (Expr::At(Ty::Int(4, _), a), Expr::Num(n, _)) = (count, &**at) else { return };
    let (n, object, count, at) = (*n, apart(a).0, count.clone(), (**at).clone());
    let Some(next) = list.get(k + 1) else { return };
    let mut size = None;
    for e in first(next) {
        e.each(&mut |e| {
            if let Expr::At(_, a) = e
                && let (Expr::At(Ty::Int(4, _), from), off) = apart(a)
                && size.is_none()
                && apart(&from).0 == object
            {
                size = match n {
                    0 if off == 0 => Some((4, (**a).clone(), *from)),
                    1.. if off > 0 && off % n == 0 => Some((off / n, (**a).clone(), *from)),
                    _ => None,
                };
            }
        });
    }
    let Some((size, whole, from)) = size else { return };
    let v = vars.len();
    vars.push(Slot { role: Role::Local, ty: INT });
    let read = Expr::At(INT, Box::new(from));
    let new = Expr::Bin(Bin::Add, Box::new(read), Box::new(Expr::Bin(Bin::Mul, Box::new(Expr::Var(v)), Box::new(Expr::num(size)))));
    put(&mut list[k + 1], &whole, &new);
    if let Stmt::If(test, ..) = &mut list[k] {
        let low = Expr::Bin(Bin::Lt, Box::new(Expr::Var(v)), Box::new(Expr::num(0)));
        let high = Expr::Bin(Bin::Ge, Box::new(Expr::Var(v)), Box::new(count));
        *test = Expr::Bin(Bin::Either, Box::new(low), Box::new(high));
    }
    list.insert(k, Stmt::Set(v, at));
}

/// Have the check at `k` and what's read after it look like the usual ones: an index the compiler
/// knew is a variable's again, and what's `data + index * size` wherever it's used is one address.
fn place(list: &mut Vec<Stmt>, k: usize, sets: &HashMap<Var, Vec<Expr>>, uses: &HashMap<Var, u32>, vars: &mut Vec<Slot>) {
    let Stmt::If(_, complain, other) = &list[k] else { return };
    if !other.is_empty() || !complains(complain) {
        return;
    }
    if together(list, k) {
        return;
    }
    known(list, k, sets, vars);
    let Stmt::If(test, ..) = &list[k] else { return };
    let Some(Stmt::Set(v, data)) = list.get(k + 1) else { return };
    let (v, data) = (*v, data.clone());
    let Expr::At(Ty::Int(4, _), from) = &data else { return };
    let object = apart(from).0;
    let mut same = false;
    test.each(&mut |e| {
        if let Expr::At(_, a) = e {
            same |= apart(a).0 == object;
        }
    });
    let mut index = None;
    test.each(&mut |e| {
        if let Expr::Bin(_, a, b) = e
            && matches!(**b, Expr::Num(0, _))
            && matches!(**a, Expr::Var(_) | Expr::Local(..))
        {
            index = Some((**a).clone());
        }
    });
    let Some(index) = index else { return };
    if !same || sets.get(&v).map(Vec::len) != Some(1) {
        return;
    }
    // Everywhere it's used, it's that far into it.
    let mut far: Option<Expr> = None;
    let (mut count, mut fits) = (0, true);
    each_expr(&list[k + 2..], &mut |e| {
        if let Expr::Bin(Bin::Add, a, b) = e
            && **a == Expr::Var(v)
        {
            let scaled = match &**b {
                Expr::Bin(Bin::Mul, i, n) => **i == index && matches!(**n, Expr::Num(..)),
                b => *b == index,
            };
            fits &= scaled && far.as_ref().is_none_or(|f| *f == **b);
            far = Some((**b).clone());
            count += 1;
        }
    });
    let Some(far) = far.filter(|_| fits && count > 1 && uses.get(&v) == Some(&count)) else { return };
    // The index is still what it was at each of them.
    let used = |s: &Stmt| {
        let mut any = false;
        each_expr(std::slice::from_ref(s), &mut |e| any |= *e == Expr::Var(v));
        any
    };
    let Some(last) = (k + 2..list.len()).rev().find(|j| used(&list[*j])) else { return };
    let mut moved = false;
    each_stmt(&list[k + 2..=last], &mut |s| moved |= matches!(s, Stmt::Set(i, _) if Expr::Var(*i) == index));
    if moved {
        return;
    }
    let place = Expr::Bin(Bin::Add, Box::new(Expr::Var(v)), Box::new(far.clone()));
    let mut rest = list.split_off(k + 2);
    each_expr_mut(&mut rest, &mut |e| {
        if *e == place {
            *e = Expr::Var(v);
        }
    });
    list.append(&mut rest);
    list[k + 1] = Stmt::Set(v, Expr::Bin(Bin::Add, Box::new(data), Box::new(far)));
}

/// The expressions a statement works out before anything in it is done.
fn first(s: &Stmt) -> Vec<&Expr> {
    match s {
        Stmt::Set(..) | Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::Do(_) | Stmt::If(..) | Stmt::Return(_) | Stmt::Switch(..) => s.exprs(),
        _ => Vec::new(),
    }
}

fn put(s: &mut Stmt, old: &Expr, new: &Expr) {
    for e in s.exprs_mut() {
        e.each_mut(&mut |x| {
            if x == old {
                *x = new.clone();
            }
        });
    }
}

/// The last of them only, unless `all` are.
fn put_last(s: &mut Stmt, old: &Expr, new: &Expr, all: bool) {
    if all {
        return put(s, old, new);
    }
    let mut left = 0;
    s.exprs().iter().for_each(|e| e.each(&mut |x| left += u32::from(x == old)));
    for e in s.exprs_mut() {
        e.each_mut(&mut |x| {
            if x == old {
                left -= 1;
                if left == 0 {
                    *x = new.clone();
                }
            }
        });
    }
}

/// An address as an object's and how far into it. All there is at addresses of its own is one object.
fn apart(e: &Expr) -> (Expr, i64) {
    match raise::apart(e) {
        (Expr::Global(g), k) => (Expr::Global(0), i64::from(g) + k),
        at => at,
    }
}

fn add(e: Expr, k: i64) -> Expr {
    if e == Expr::Global(0) { Expr::Global(k as u32) } else { raise::add(e, k) }
}

type Found = ((usize, Expr), Vec<Stmt>, Expr);

/// The check at `k`: which later statement reads, and what; the function's body; and the object.
fn one(list: &[Stmt], k: usize, sets: &HashMap<Var, Vec<Expr>>, vars: &mut Vec<Slot>, more: bool) -> Option<Found> {
    let Stmt::If(test, complain, other) = &list[k] else { return None };
    if !other.is_empty() || !complains(complain) {
        return None;
    }
    let mut test = test.clone();
    // A number read from there that's kept in a variable is read again.
    test.each_mut(&mut |e| {
        if let Expr::Var(v) = e
            && let Some([one, rest @ ..]) = sets.get(v).map(Vec::as_slice)
            && matches!(one, Expr::At(..))
            && rest.iter().all(|x| x == one)
        {
            *e = one.clone();
        }
    });
    let mut counts = Vec::new();
    test.each(&mut |e| {
        if let Expr::At(Ty::Int(4, _), a) = e {
            counts.push(apart(a));
        }
    });
    let [(object, count)] = &counts[..] else { return None };
    // A number for an index is checked in the function itself.
    let mut index = false;
    test.each(&mut |e| index |= matches!(e, Expr::Var(_) | Expr::Local(..)));
    if !index {
        return None;
    }
    let at = (k + 1..list.len().min(k + 3)).find_map(|j| {
        let another = |s: &Stmt| more && matches!(s, Stmt::If(_, c, o) if o.is_empty() && complains(c));
        let skipped = list[k + 1..j].iter().all(|s| matches!(s, Stmt::Set(_, e) if quiet(e)) || another(s));
        if skipped { start(&list[j], object, list[k + 1..j].iter().any(another)).map(|a| (j, a)) } else { None }
    })?;
    let mut data = 0;
    at.1.each(&mut |e| {
        if let Expr::At(_, a) = e
            && apart(a).0 == *object
        {
            data = apart(a).1;
        }
    });
    let low = data.min(*count);
    if data.max(*count) - low > 64 {
        return None;
    }
    let from = add(object.clone(), low);
    // Only the object itself is `this` there: a number stands for it until all else is looked at.
    let (mut wrong, mut given) = (false, at.1.clone());
    for e in [&mut test, &mut given] {
        e.each_mut(&mut |x| {
            if let Expr::At(_, a) = x
                && apart(a).0 == *object
            {
                **a = Expr::num(apart(a).1 - low);
            }
        });
        e.each(&mut |x| wrong |= matches!(x, Expr::This | Expr::Outer | Expr::Local(..)) || x == object || matches!(x, Expr::Global(_)));
        e.each_mut(&mut |x| {
            if let Expr::At(_, a) = x
                && let Expr::Num(n, _) = **a
            {
                **a = add(Expr::This, n);
            }
        });
    }
    if wrong {
        return None;
    }
    let mut complain = complain.clone();
    fresh(&mut complain, vars);
    Some((at, vec![Stmt::If(test, complain, Vec::new()), Stmt::Return(Some(given))], from))
}

fn has(e: &Expr, what: &Expr) -> bool {
    let mut any = false;
    e.each(&mut |x| any |= x == what);
    any
}

fn quiet(e: &Expr) -> bool {
    let mut any = false;
    e.each(&mut |x| any |= matches!(x, Expr::Call(_) | Expr::Made(..) | Expr::Passed(..)));
    !any
}

/// Fills an object of its own and calls something with it, and goes on.
fn complains(list: &[Stmt]) -> bool {
    let (mut calls, mut fills, mut other) = (0, false, ends(list));
    each_stmt(list, &mut |s| match s {
        Stmt::Do(Expr::Call(c)) => {
            calls += 1;
            fills |= matches!(c.args.first(), Some(Expr::Local(..)));
        }
        Stmt::Store(_, to, ..) => other |= !matches!(apart(to).0, Expr::Local(..)),
        _ => other = true,
    });
    each_expr(list, &mut |e| other |= matches!(e, Expr::This | Expr::Var(_) | Expr::Outer | Expr::At(..)));
    calls > 0 && fills && !other
}

/// Where in a statement something is taken from the object's memory: the one address it's at.
/// Of `two` it's the last, which is worked out first.
fn start(s: &Stmt, object: &Expr, two: bool) -> Option<Expr> {
    let mut found: Vec<Expr> = Vec::new();
    let from = |e: &Expr| matches!(e, Expr::At(Ty::Int(4, _), a) if apart(a).0 == *object);
    for e in first(s) {
        e.each(&mut |e| {
            if let Expr::Bin(Bin::Add, a, b) = e
                && from(a)
                && matches!(**b, Expr::Num(..) | Expr::Var(_) | Expr::Bin(Bin::Mul, ..))
            {
                found.push(e.clone());
            }
        });
    }
    if found.is_empty() {
        // The first one there.
        for e in first(s) {
            e.each(&mut |e| {
                if let Expr::At(_, a) = e
                    && from(a)
                {
                    found.push((**a).clone());
                }
            });
        }
    }
    match &found[..] {
        [one] => Some(one.clone()),
        [_, last] if two => Some(last.clone()),
        _ => None,
    }
}

/// Give what's in it objects of its own.
fn fresh(list: &mut Vec<Stmt>, vars: &mut Vec<Slot>) {
    let mut used = BTreeSet::new();
    each_expr(list, &mut |e| {
        if let Expr::Local(v, _) = e {
            used.insert(*v);
        }
    });
    for v in used {
        if !matches!(vars.get(v).map(|s| &s.role), Some(Role::Object(_))) {
            continue;
        }
        let new = vars.len();
        vars.push(vars[v].clone());
        each_expr_mut(list, &mut |e| {
            if let Expr::Local(x, _) = e
                && *x == v
            {
                *x = new;
            }
        });
    }
}

/// The objects a [`Stmt::Then`] that gives back something of its own has to itself.
pub fn objects(make: &[Stmt]) -> BTreeSet<Var> {
    let mut out = BTreeSet::new();
    if matches!(make.last(), Some(Stmt::Return(Some(_)))) {
        each_expr(make, &mut |e| {
            if let Expr::Local(v, _) = e {
                out.insert(*v);
            }
        });
    }
    out
}

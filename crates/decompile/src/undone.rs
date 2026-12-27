//! What compilers for processors with flags do to conditions and loops, undone in the source.

use crate::tree::{self, Bin, Expr, Loop, Role, Slot, Source, Stmt, Ty, Var};

/// Conditions and what's done by them, as they're written; `mixed` where what else is worked out may
/// come between the parts of one.
pub fn conditions(s: &mut Source, mixed: bool) {
    let vars = s.vars.clone();
    let once: Vec<Var> = (0..vars.len()).filter(|v| count(&s.body, *v) == 1).collect();
    tree::each_body_mut(&mut s.body, &mut |b| {
        ends_it_first(b);
        either_way(b);
        same_ends(b);
        if mixed {
            joined_tests(b, &vars, &once);
        }
        one_condition(b, &vars, &once);
        same_tails(b);
    });
}

/// Two `if`s in a row that ask the same thing, or its opposite, are one: instructions done on a
/// condition with others between them.
pub fn asked_once(s: &mut Source) {
    let shown: Vec<Var> = {
        let mut out = Vec::new();
        tree::each_expr(&s.body, &mut |e| out.extend(if let Expr::Local(v, _) = e { Some(*v) } else { None }));
        out
    };
    tree::each_body_mut(&mut s.body, &mut |b| {
        // What's read between them for the second may as well be read before the first.
        for k in 1..b.len().saturating_sub(1) {
            let (Stmt::If(a, yes, no), Stmt::Set(v, x), Stmt::If(c, ..)) = (&b[k - 1], &b[k], &b[k + 1]) else { continue };
            let own = [yes.as_slice(), no.as_slice()];
            let still = own.iter().all(|b| sets(b, *v) == 0 && count(b, *v) == 0 && b.iter().all(|s| leaves_alone(s, x))) && !shown.contains(v);
            if still && (a == c || a.clone().opposite() == *c) && !uses(a, *v) && quiet(x) {
                b.swap(k - 1, k);
            }
        }
        let mut k = 0;
        while k + 1 < b.len() {
            let (Stmt::If(a, yes, no), Stmt::If(c, ..)) = (&b[k], &b[k + 1]) else {
                k += 1;
                continue;
            };
            let (same, other) = (a == c, a.clone().opposite() == *c);
            let mut kept = true;
            a.each(&mut |e| {
                kept &= match e {
                    Expr::Var(v) => !shown.contains(v) && sets(yes, *v) == 0 && sets(no, *v) == 0,
                    Expr::Num(..) | Expr::Cast(..) | Expr::Bin(..) | Expr::Un(..) => true,
                    _ => false,
                }
            });
            let on = |b: &[Stmt]| !crate::structure::ends(b);
            if !kept || !(same || other) || !on(yes) || !on(no) {
                k += 1;
                continue;
            }
            let Stmt::If(_, mut first, mut second) = b.remove(k + 1) else { continue };
            if other {
                std::mem::swap(&mut first, &mut second);
            }
            if let Stmt::If(_, yes, no) = &mut b[k] {
                yes.extend(first);
                no.extend(second);
            }
        }
    });
}

/// Loops that count to a number, as such.
pub fn loops(s: &mut Source, down: bool) {
    if down {
        counted_up(s);
    }
    to_the_end(s);
}

fn count(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    tree::each_expr(b, &mut |e| n += usize::from(matches!(e, Expr::Var(x) | Expr::Local(x, _) | Expr::Stepped(x, _) if *x == v)));
    n
}

fn sets(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    tree::each_stmt(b, &mut |s| n += usize::from(matches!(s, Stmt::Set(x, _) if *x == v)));
    n
}

/// Whether a statement surely changes nothing that's read for a value: it sets no variable of it, and
/// stores beside what's read, by the same address and other distances from it.
fn leaves_alone(s: &Stmt, x: &Expr) -> bool {
    let place = |a: &Expr| match a {
        Expr::Bin(Bin::Add, b, n) => match (&**b, &**n) {
            (Expr::Var(v), Expr::Num(n, _)) => Some((*v, *n)),
            _ => None,
        },
        Expr::Var(v) => Some((*v, 0)),
        _ => None,
    };
    match s {
        Stmt::Set(v, e) => quiet(e) && !uses(x, *v),
        Stmt::Store(t, to, e, _) => {
            let mut fine = quiet(e);
            x.each(&mut |r| {
                if let Expr::At(u, from) = r {
                    fine &= matches!((place(to), place(from)), (Some((v, m)), Some((w, n))) if v == w && (m + i64::from(t.size()) <= n || n + i64::from(u.size()) <= m));
                }
            });
            fine
        }
        _ => false,
    }
}

/// What both ways end with comes after them.
fn same_ends(b: &mut Vec<Stmt>) {
    for k in (0..b.len()).rev() {
        let Stmt::If(_, yes, no) = &mut b[k] else { continue };
        let same = yes.iter().rev().zip(no.iter().rev()).take_while(|(x, y)| x == y && matches!(x, Stmt::Do(_) | Stmt::Store(..) | Stmt::Set(..))).count();
        // Labels and the like stay where they are.
        if same == 0 || yes.len() == same && no.len() == same {
            continue;
        }
        let end = no.split_off(no.len() - same);
        yes.truncate(yes.len() - same);
        if yes.is_empty()
            && let Stmt::If(c, _, no) = &mut b[k]
        {
            let no = std::mem::take(no);
            b[k] = Stmt::If(c.clone().opposite(), no, Vec::new());
        }
        b.splice(k + 1..k + 1, end);
    }
}

/// `if (c) { f(); return 1; } g(); return 1;` has one `return` in the source.
fn either_way(b: &mut Vec<Stmt>) {
    let n = b.len();
    let Some(k) = b.iter().rposition(|x| matches!(x, Stmt::If(..))) else { return };
    let (Stmt::If(_, yes, no), Some(Stmt::Return(Some(last @ Expr::Num(..))))) = (&b[k], b.last()) else { return };
    let straight = |b: &[Stmt]| b.iter().all(|x| matches!(x, Stmt::Do(_) | Stmt::Set(..) | Stmt::Store(..)));
    let same = matches!(yes.last(), Some(Stmt::Return(Some(e))) if e == last);
    if !same || !no.is_empty() || yes.len() < 2 || k + 2 >= n || !straight(&yes[..yes.len() - 1]) || !straight(&b[k + 1..n - 1]) {
        return;
    }
    let end = b.pop();
    let other = b.split_off(k + 1);
    if let Some(Stmt::If(_, yes, no)) = b.last_mut() {
        yes.pop();
        *no = other;
    }
    b.extend(end);
}

/// `c = 1; if (a) c = b; if (c) ...` is `if (!a || b) ...`, and with 0 `if (a && b) ...`.
fn one_condition(b: &mut Vec<Stmt>, vars: &[Slot], once: &[Var]) {
    let mut k = 0;
    while k + 2 < b.len() {
        let all = match (&b[k], &b[k + 1], &b[k + 2]) {
            (Stmt::Set(v, Expr::Num(first @ (0 | 1), _)), Stmt::If(a, yes, no), Stmt::If(c, ..)) if no.is_empty() => match (&yes[..], c) {
                ([Stmt::Set(w, x)], Expr::Var(u)) if w == v && u == v => Some((*v, *first, a, x, false)),
                ([Stmt::Set(w, x)], Expr::Un(tree::Un::No, u)) if w == v && **u == Expr::Var(*v) => Some((*v, *first, a, x, true)),
                _ => None,
            },
            _ => None,
        };
        let found = all.filter(|(v, _, a, x, _)| x.ty(vars) == Ty::Bool && once.contains(v) && !uses(a, *v) && !uses(x, *v)).map(|(_, first, a, x, not)| {
            let both = if first == 0 { Expr::bin(Bin::Both, a.clone(), x.clone()) } else { Expr::bin(Bin::Either, a.clone().opposite(), x.clone()) };
            if not { both.opposite() } else { both }
        });
        if let (Some(c), Stmt::If(old, ..)) = (found, &mut b[k + 2]) {
            *old = c;
            b.drain(k..k + 2);
        }
        k += 1;
    }
}

/// Whether working something out changes nothing and calls nothing.
fn quiet(e: &Expr) -> bool {
    let mut all = true;
    e.each(&mut |x| all &= !matches!(x, Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..)));
    all
}

/// The first statement after `k` that isn't only working out something else than what `v = e` there
/// does, and could be done before it as well.
fn past_others(b: &[Stmt], k: usize, v: Var, e: &Expr) -> usize {
    let other = |s: &&Stmt| matches!(s, Stmt::Set(w, x) if *w != v && quiet(x) && !uses(x, v) && !uses(e, *w));
    k + 1 + b[k + 1..].iter().take_while(other).count()
}

/// `c = a; if (!a) c = b;` is `c = a || b;` whatever else is worked out between, and a test that has
/// the only use of `c` has that itself.
fn joined_tests(b: &mut Vec<Stmt>, vars: &[Slot], once: &[Var]) {
    let mut k = 0;
    while k < b.len() {
        let Stmt::Set(v, first) = &b[k] else {
            k += 1;
            continue;
        };
        let (v, first) = (*v, first.clone());
        let j = past_others(b, k, v, &first);
        let Some(Stmt::If(a, yes, no)) = b.get(j).filter(|_| once.contains(&v) && quiet(&first)) else {
            k += 1;
            continue;
        };
        let mut yes = yes.clone();
        if no.is_empty() && yes.len() > 1 {
            joined_tests(&mut yes, vars, once);
        }
        let whole = match &yes[..] {
            [Stmt::Set(w, x)] if *w == v && no.is_empty() && quiet(a) && quiet(x) && !uses(a, v) && !uses(x, v) && x.ty(vars) == Ty::Bool => match first {
                Expr::Num(0, _) => Some(Expr::bin(Bin::Both, a.clone(), x.clone())),
                Expr::Num(1, _) => Some(Expr::bin(Bin::Either, a.clone().opposite(), x.clone())),
                _ if first == *a => Some(Expr::bin(Bin::Both, first.clone(), x.clone())),
                _ if first == a.clone().opposite() => Some(Expr::bin(Bin::Either, first.clone(), x.clone())),
                _ => None,
            },
            _ => None,
        };
        if let Some(e) = whole {
            b.remove(j);
            b.remove(k);
            // It's looked at again from here, for more of the kind and for what asks for it.
            k = j - 1;
            b.insert(k, Stmt::Set(v, e));
            continue;
        }
        let asked = matches!(first, Expr::Bin(Bin::Both | Bin::Either, ..)) && uses(a, v) && quiet(a);
        if let (true, Stmt::If(a, ..)) = (asked, &mut b[j]) {
            let not = Expr::Un(tree::Un::No, Box::new(Expr::Var(v)));
            a.each_mut(&mut |x| {
                if *x == not {
                    *x = first.clone().opposite();
                } else if *x == Expr::Var(v) {
                    *x = first.clone();
                }
            });
            b.remove(k);
            continue;
        }
        k += 1;
    }
}

fn uses(e: &Expr, v: Var) -> bool {
    count(&[Stmt::Do(e.clone())], v) > 0
}

/// The end of a loop's body as what's done, and what it goes round again for.
fn round(b: &[Stmt]) -> Option<(&[Stmt], Expr)> {
    let [first @ .., Stmt::If(c, yes, no), last] = b else { return None };
    match (&yes[..], last) {
        ([Stmt::Break], Stmt::Continue) if no.is_empty() => Some((first, c.clone().opposite())),
        ([Stmt::Continue], Stmt::Break) if no.is_empty() => Some((first, c.clone())),
        _ => None,
    }
}

/// `for (;;) { if (a) { if (b) return x; next; } next; }` where both go on the same way is
/// `do { if (a && b) return x; next; } while (c);`.
fn same_tails(b: &mut Vec<Stmt>) {
    for x in b {
        let Stmt::Loop(Loop::Forever, _, body) = x else { continue };
        let Some(k) = body.iter().position(|x| matches!(x, Stmt::If(_, yes, _) if yes.len() > 2)) else { continue };
        let Stmt::If(a, yes, no) = &body[k] else { continue };
        let Stmt::If(c, out, none) = &yes[0] else { continue };
        let (Some(one), Some(two)) = (round(&yes[1..]), round(&body[k + 1..])) else { continue };
        let leaves = matches!(out.last(), Some(Stmt::Return(_)));
        // Nothing before goes round by itself.
        let mut others = false;
        tree::each_stmt(&body[..k], &mut |x| others |= matches!(x, Stmt::Break | Stmt::Continue));
        if one != two || !no.is_empty() || !none.is_empty() || !leaves || others {
            continue;
        }
        let mut new = body[..k].to_vec();
        new.push(Stmt::If(Expr::bin(Bin::Both, a.clone(), c.clone()), out.clone(), Vec::new()));
        new.extend(two.0.iter().cloned());
        *x = Stmt::Loop(Loop::Do, two.1, new);
    }
}

/// Where a body knows that there's more than none of something: from which statement on, and of what.
fn known_some(b: &mut Vec<Stmt>, f: &mut dyn FnMut(&mut Vec<Stmt>, Var)) {
    let more = |c: &Expr, not: bool| -> Option<Var> {
        let Expr::Bin(o, l, r) = c else { return None };
        let (zero, n) = match (o, not) {
            (Bin::Lt, false) | (Bin::Ge, true) => (l, r),
            (Bin::Gt, false) | (Bin::Le, true) => (r, l),
            _ => return None,
        };
        if let (Expr::Num(0, _), Expr::Var(v)) = (&**zero, &**n) { Some(*v) } else { None }
    };
    for x in b.iter_mut() {
        if let Stmt::If(c, yes, _) = x
            && let Some(v) = more(c, false)
        {
            f(yes, v);
        }
    }
    let gone = |x: &Stmt| match x {
        Stmt::If(c, yes, no) if no.is_empty() && matches!(yes.last(), Some(Stmt::Return(_))) => more(c, true),
        _ => None,
    };
    if let Some((k, v)) = b.iter().enumerate().find_map(|(k, x)| Some((k, gone(x)?))) {
        let mut rest = b.split_off(k + 1);
        f(&mut rest, v);
        b.extend(rest);
    }
}

fn bare(e: &Expr) -> Expr {
    if let Expr::Cast(_, x) = e { (**x).clone() } else { e.clone() }
}

fn steps(b: &[Stmt], v: Var) -> Option<i64> {
    match b.last()? {
        Stmt::Set(w, Expr::Bin(o @ (Bin::Add | Bin::Sub), x, by)) if *w == v && bare(x) == Expr::Var(v) => match **by {
            Expr::Num(c, _) => Some(if *o == Bin::Add { c } else { -c }),
            _ => None,
        },
        _ => None,
    }
}

/// Have the loop at `k` count to `n` in a new variable.
fn count_to(b: &mut Vec<Stmt>, k: usize, n: Var, new: Var) {
    if let Stmt::Loop(_, c, body) = &mut b[k] {
        *c = Expr::bin(Bin::Lt, Expr::Var(new), Expr::Var(n));
        body.push(Stmt::Set(new, Expr::bin(Bin::Add, Expr::Var(new), Expr::num(1))));
    }
    b.insert(k, Stmt::Set(new, Expr::num(0)));
}

/// `p = a; do { ... p = p + 16; } while (p != a + (n << 4));` where `n` is more than none counts to
/// `n`: compilers have the pointer's last value say when to stop.
fn to_the_end(s: &mut Source) {
    let vars = s.vars.clone();
    let mut new = vars.len();
    tree::each_body_mut(&mut s.body, &mut |b| {
        known_some(b, &mut |b, n| {
            if vars.get(n).is_none_or(|v| v.ty != Ty::Int(4, true)) || sets(b, n) > 0 {
                return;
            }
            let found = b.iter().position(|x| {
                let Stmt::Loop(Loop::Do, Expr::Bin(Bin::Ne, p, end), body) = x else { return false };
                let (Expr::Var(p), Expr::Bin(Bin::Add, base, far)) = (bare(p), bare(end)) else { return false };
                let (Expr::Var(base), Expr::Bin(o @ (Bin::Shl | Bin::Mul), m, by)) = (bare(&base), bare(&far)) else { return false };
                let Expr::Num(by @ 0..=4096, _) = bare(&by) else { return false };
                let by = if o == Bin::Mul { by } else { 1i64.checked_shl(by as u32).unwrap_or(0) };
                let starts =
                    b.iter().take_while(|y| !std::ptr::eq(*y, x)).filter_map(|x| if let Stmt::Set(w, e) = x { (*w == p).then(|| bare(e)) } else { None });
                bare(&m) == Expr::Var(n) && steps(body, p) == Some(by) && starts.last() == Some(Expr::Var(base)) && sets(body, base) == 0 && sets(body, p) == 1
            });
            if let Some(k) = found {
                count_to(b, k, n, new);
                new += 1;
            }
        });
    });
    s.vars.resize(new, Slot { role: Role::Local, ty: Ty::Int(4, true) });
}

/// `if (0 < n) { ... do { ... n = n - 1; } while (n != 0); }`: PowerPC has a register that counts
/// down, which is used for loops that count up to a number too, and those are what people write.
fn counted_up(s: &mut Source) {
    let reads: Vec<usize> = (0..s.vars.len()).map(|v| count(&s.body, v)).collect();
    let vars = s.vars.clone();
    let mut new = vars.len();
    tree::each_body_mut(&mut s.body, &mut |b| {
        known_some(b, &mut |b, n| {
            // Looked at where it's tested, where it's counted and nowhere else.
            if vars.get(n).is_none_or(|v| v.ty.size() != 4 || matches!(v.role, Role::Object(_))) || reads.get(n) != Some(&3) {
                return;
            }
            let down = |x: &Stmt| {
                matches!(x, Stmt::Loop(Loop::Do, Expr::Bin(Bin::Ne, a, z), body)
                    if **a == Expr::Var(n) && matches!(**z, Expr::Num(0, _)) && steps(body, n) == Some(-1) && sets(body, n) == 1)
            };
            let Some(k) = b.iter().position(down) else { return };
            if let Stmt::Loop(_, _, body) = &mut b[k] {
                body.pop();
            }
            count_to(b, k, n, new);
            new += 1;
        });
    });
    s.vars.resize(new, Slot { role: Role::Local, ty: Ty::Int(4, true) });
}

/// `if (c) return x; stop();` is `if (!c) stop(); return x;`: that `stop` never comes back is
/// nothing the one who wrote it looked at.
fn ends_it_first(b: &mut Vec<Stmt>) {
    let [.., Stmt::If(_, yes, no), Stmt::Do(Expr::Call(last))] = &b[..] else { return };
    if last.returns || !no.is_empty() || !matches!(yes[..], [Stmt::Return(_)]) {
        return;
    }
    let (Some(stop), Some(Stmt::If(c, yes, _))) = (b.pop(), b.pop()) else { return };
    b.push(Stmt::If(c.opposite(), vec![stop], Vec::new()));
    b.extend(yes);
}

/// `if (a) { p = q; if (b) { ...; return 0; } } return -2;` with the last `return` before the rest is
/// a check in a function of its own, which was put in here: `bad = 1; if (a) { p = q; if (b) bad = 0; }
/// if (bad) return -2; ...; return 0;`.
pub fn checked_first(s: &mut Source) {
    let n = s.body.len();
    let [.., Stmt::If(_, yes, no), Stmt::Return(Some(Expr::Num(..)))] = &s.body[..] else { return };
    if !no.is_empty() || !matches!(yes.last(), Some(Stmt::Return(_) | Stmt::If(..))) {
        return;
    }
    let bad = s.vars.len();
    let Some(end) = s.body.pop() else { return };
    let mut at = &mut s.body[n - 2];
    // As deep as there's only another question.
    let rest = loop {
        let Stmt::If(_, yes, _) = at else { return };
        let more =
            yes.split_last().is_some_and(|(l, first)| matches!(l, Stmt::If(_, _, no) if no.is_empty()) && first.iter().all(|x| matches!(x, Stmt::Set(..))));
        if !more {
            break std::mem::replace(yes, vec![Stmt::Set(bad, Expr::num(0))]);
        }
        let k = yes.len() - 1;
        at = &mut yes[k];
    };
    s.vars.push(Slot { role: Role::Local, ty: Ty::Int(4, true) });
    s.body.insert(n - 2, Stmt::Set(bad, Expr::num(1)));
    s.body.push(Stmt::If(Expr::Var(bad), vec![end.clone()], Vec::new()));
    let leaves = matches!(rest.last(), Some(Stmt::Return(_)));
    s.body.extend(rest);
    // What went on past its own end got there too.
    if !leaves {
        s.body.push(end);
    }
}

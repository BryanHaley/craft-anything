//! Loops over arrays as they were written.
//!
//! Visual C++ turns `for (i = 0; i < n; i++) f(&a[i]);` into a test of `n`, an address that goes up
//! by an element's size each time around, and a number that counts down to nothing. What comes
//! after the loop is there twice when that's short: once for a loop that ran, once for one that
//! didn't.

use crate::tree::{Bin, Expr, INT, Loop, Role, Slot, Source, Stmt, Var, each_body_mut, each_expr, each_expr_mut, each_stmt};

/// Reads of a variable.
fn reads(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    each_expr(b, &mut |e| n += usize::from(matches!(e, Expr::Var(w) | Expr::Local(w, _) | Expr::Stepped(w, _) if *w == v)));
    n
}

fn sets(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    each_stmt(b, &mut |s| n += usize::from(matches!(s, Stmt::Set(w, _) | Stmt::Here(w) if *w == v)));
    each_expr(b, &mut |e| n += usize::from(matches!(e, Expr::Stepped(w, _) if *w == v)));
    n
}

/// Whether it's worked out from variables alone.
fn pure(e: &Expr) -> bool {
    let mut x = true;
    e.each(&mut |e| x &= matches!(e, Expr::Var(_) | Expr::This | Expr::Num(..) | Expr::Global(_) | Expr::Local(..) | Expr::Bin(..) | Expr::Cast(..)));
    x
}

/// Whether nothing it's worked out from is set there.
fn stays(e: &Expr, b: &[Stmt]) -> bool {
    let mut x = true;
    e.each(&mut |e| {
        if let Expr::Var(v) = e {
            x &= sets(b, *v) == 0;
        }
    });
    x
}

/// Where a body adds a number to a variable, and what: it's set nowhere else there.
fn grows(body: &[Stmt], v: Var) -> Option<(usize, i64)> {
    let found = body.iter().enumerate().find_map(|(k, s)| {
        let Stmt::Set(w, Expr::Bin(o @ (Bin::Add | Bin::Sub), x, by)) = s else { return None };
        let x = if let Expr::Cast(_, x) = &**x { x } else { x };
        let Expr::Num(n, _) = **by else { return None };
        (*w == v && **x == Expr::Var(v)).then_some((k, if *o == Bin::Add { n } else { -n }))
    })?;
    (sets(body, v) == 1).then_some(found)
}

/// The same statements wherever they came from.
fn placeless(b: &[Stmt]) -> Vec<Stmt> {
    let mut b = b.to_vec();
    each_expr_mut(&mut b, &mut |e| {
        if let Expr::Call(c) | Expr::Made(_, c) = e {
            c.addr = 0;
        }
    });
    each_body_mut(&mut b, &mut |b| {
        for s in b {
            if let Stmt::Store(.., at) = s {
                *at = 0;
            }
        }
    });
    b
}

/// Whether a `continue` in it belongs to it: the variables wouldn't go up.
fn goes_on(b: &[Stmt]) -> bool {
    b.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::Loop(..) => false,
        s => s.bodies().into_iter().any(|b| goes_on(b)),
    })
}

/// What a variable starts as, by the statements before.
fn start(before: &[Stmt], v: Var) -> Option<(usize, &Expr)> {
    let k = before.iter().rposition(|s| sets(std::slice::from_ref(s), v) > 0)?;
    match &before[k] {
        Stmt::Set(_, e) => Some((k, e)),
        _ => None,
    }
}

/// What tells how often the loop at `at` goes around.
struct Counter {
    v: Var,
    /// It counts down to nothing; otherwise it goes up from nothing.
    down: bool,
    /// Where it's set in the loop.
    step: usize,
}

/// The loop's counter, when the test before the loop is for the same number of times.
fn counter(n: &Expr, yes: &[Stmt], at: usize, before: &[Stmt]) -> Option<Counter> {
    let Stmt::Loop(Loop::Do, Expr::Bin(o, x, y), body) = &yes[at] else { return None };
    let x = if let Expr::Cast(_, x) = &**x { x } else { x };
    let Expr::Var(v) = **x else { return None };
    let (step, by) = grows(body, v)?;
    let first = start(&yes[..at], v);
    match (o, &**y, by) {
        (Bin::Ne, Expr::Num(0, _), -1) => {
            let same = first.map_or(*n == Expr::Var(v), |f| f.1 == n);
            (same && reads(body, v) == 1 && pure(n) && (first.is_none() || stays(n, body))).then_some(Counter { v, down: true, step })
        }
        (Bin::Lt, m, 1) => {
            let zero = matches!(first.or_else(|| start(before, v)), Some((_, Expr::Num(0, _))));
            (zero && m == n && body[step + 1..].iter().all(|s| reads(std::slice::from_ref(s), v) == 0)).then_some(Counter { v, down: false, step })
        }
        _ => None,
    }
}

/// How far from another an address is, when that's all it is.
fn beside(e: &Expr, from: &Expr) -> Option<i64> {
    let Expr::Bin(o @ (Bin::Add | Bin::Sub), x, n) = e else { return None };
    let Expr::Num(n, _) = **n else { return None };
    (**x == *from).then_some(if *o == Bin::Add { n } else { -n })
}

/// An address that goes up can be in the middle of an element. Where the element starts, by the
/// first part that's read, and how far into it the address is.
fn lowest(e: &Expr, body: &[Stmt], v: Var) -> (Expr, i64) {
    let mut low = 0;
    each_expr(body, &mut |x| low = beside(x, &Expr::Var(v)).map_or(low, |n| low.min(n)));
    match e {
        Expr::Bin(Bin::Add, x, n) if low < 0 => match **n {
            Expr::Num(n, _) if n == -low => ((**x).clone(), -low),
            Expr::Num(n, _) if n > -low => (Expr::bin(Bin::Add, (**x).clone(), Expr::num(n + low)), -low),
            _ => (e.clone(), 0),
        },
        _ => (e.clone(), 0),
    }
}

/// `a[i]` where an address goes up instead.
pub fn all(source: &mut Source) {
    let total: Vec<usize> = (0..source.vars.len()).map(|v| reads(&source.body, v)).collect();
    let kind = |(v, x): (Var, &Slot)| match x.role {
        Role::Local if !x.ty.is_float() => Kind::Local,
        // It goes up in the one loop, from what was given.
        Role::Param(_) if sets(&source.body, v) == 1 => Kind::Given,
        _ => Kind::Other,
    };
    let local: Vec<Kind> = source.vars.iter().enumerate().map(kind).collect();
    let mut new = source.vars.len();
    let len = source.body.len();
    let last: Option<*const Stmt> = source.body.last().map(std::ptr::from_ref);
    each_body_mut(&mut source.body, &mut |b| {
        let outer = b.len() == len && b.last().map(std::ptr::from_ref) == last;
        let mut i = 0;
        while i < b.len() {
            if let Some(more) = one(b, i, outer, &total, &local, new) {
                new += usize::from(more);
            }
            i += 1;
        }
    });
    source.vars.resize(new, Slot { role: Role::Local, ty: INT });
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Local,
    Given,
    Other,
}

/// Write the loop in the branch at `i`; whether it needed the variable `new`.
fn one(b: &mut Vec<Stmt>, i: usize, outer: bool, total: &[usize], local: &[Kind], new: Var) -> Option<bool> {
    let Stmt::If(Expr::Bin(o, x, y), yes, no) = &b[i] else { return None };
    let n = match (o, &**x, &**y) {
        (Bin::Gt, n, Expr::Num(0, _)) | (Bin::Lt, Expr::Num(0, _), n) => n,
        _ => return None,
    };
    let at = yes.iter().position(|s| matches!(s, Stmt::Loop(..)))?;
    if !no.is_empty() || !yes[..at].iter().all(|s| matches!(s, Stmt::Set(_, e) if pure(e))) {
        return None;
    }
    let c = counter(n, yes, at, &b[..i])?;
    let Stmt::Loop(_, _, body) = &yes[at] else { return None };
    let known = |v: Var| local.get(v) == Some(&Kind::Local);
    let own = c.down && total.get(c.v) != Some(&(reads(body, c.v) + 1)) && *n != Expr::Var(c.v);
    if goes_on(body) || !known(c.v) && c.down || own || c.down && *n == Expr::Var(c.v) && reads(&yes[at + 1..], c.v) + reads(&b[i + 1..], c.v) > 0 {
        return None;
    }
    // The addresses that go up, read only before they do and nowhere else.
    let mut up: Vec<(usize, Var, usize, i64, Expr)> = Vec::new();
    for (k, s) in yes[..at].iter().enumerate() {
        let Stmt::Set(p, e) = s else { continue };
        let Some((step, by)) = grows(body, *p).filter(|_| *p != c.v && known(*p) && sets(&yes[..at], *p) == 1) else { continue };
        // An address the compiler made goes up after the index; one of the source's before it.
        let own = !c.down && step < c.step;
        if !own && reads(&body[step + 1..], *p) == 0 && total.get(*p) == Some(&reads(body, *p)) && stays(e, &yes[k + 1..at]) && stays(e, body) {
            up.push((k, *p, step, by, e.clone()));
        }
    }
    for (step, s) in body.iter().enumerate() {
        let Stmt::Set(p, _) = s else { continue };
        let Some((_, by)) = grows(body, *p).filter(|_| *p != c.v && local.get(*p) == Some(&Kind::Given)) else { continue };
        if (c.down || step > c.step) && reads(&body[step + 1..], *p) == 0 && total.get(*p) == Some(&reads(body, *p)) {
            up.push((at, *p, step, by, Expr::Var(*p)));
        }
    }
    if up.is_empty() {
        return None;
    }
    let count = if c.down { new } else { c.v };
    let n = n.clone();
    let mut yes = yes.clone();
    let after = yes.split_off(at + 1);
    let Some(Stmt::Loop(_, _, mut body)) = yes.pop() else { return None };
    let mut gone: Vec<usize> = up.iter().map(|u| u.2).collect();
    if c.down {
        gone.push(c.step);
    }
    let mut k = 0;
    body.retain(|_| {
        k += 1;
        !gone.contains(&(k - 1))
    });
    for (_, p, _, by, e) in &up {
        let (e, from) = lowest(e, &body, *p);
        let far = if *by == 1 { Expr::Var(count) } else { Expr::bin(Bin::Mul, Expr::Var(count), Expr::num(*by)) };
        let whole = if matches!(e, Expr::Num(0, _)) { far } else { Expr::bin(Bin::Add, e, far) };
        let there = if from == 0 { whole.clone() } else { Expr::bin(Bin::Add, whole.clone(), Expr::num(from)) };
        each_expr_mut(&mut body, &mut |x| {
            if *x == Expr::Var(*p) {
                *x = there.clone();
            } else if let Some(n) = beside(x, &there).filter(|_| from != 0) {
                *x = if n + from == 0 { whole.clone() } else { Expr::bin(Bin::Add, whole.clone(), Expr::num(n + from)) };
            }
        });
    }
    if c.down {
        body.push(Stmt::Set(count, Expr::bin(Bin::Add, Expr::Var(count), Expr::num(1))));
    }
    let mut first = yes;
    let drop = |s: &Stmt| matches!(s, Stmt::Set(v, _) if up.iter().any(|u| u.1 == *v) || c.down && *v == c.v);
    first.retain(|s| !drop(s));
    if c.down {
        first.push(Stmt::Set(count, Expr::num(0)));
    }
    let test = Expr::bin(Bin::Lt, Expr::Var(count), n);
    // What's after it both ways was there once.
    let (one, rest) = (placeless(&after), placeless(&b[i + 1..]));
    let twice = one.is_empty() || one == rest || outer && matches!(one.split_last(), Some((Stmt::Return(None), a)) if a == rest);
    let plain = first.iter().all(|s| matches!(s, Stmt::Set(v, _) if *v == count));
    if twice && plain {
        first.push(Stmt::Loop(Loop::While, test, body));
        b.splice(i..=i, first);
    } else if let Stmt::If(_, yes, _) = &mut b[i] {
        first.push(Stmt::Loop(Loop::Do, test, body));
        first.extend(after);
        *yes = first;
    }
    Some(c.down)
}

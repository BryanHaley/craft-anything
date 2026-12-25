//! Loops as they were written. A compiler that puts a loop's test at its end tests once more before
//! the first time round, or not at all where that's sure to hold: `while (c) { .. }` comes out as
//! `if (c) do { .. } while (c)`, and written so again it's compiled another way.

use crate::structure::ends;
use crate::tree::{Bin, Call, Expr, Loop, Role, Slot, Source, Stmt, Ty, Un, Var, Who, each_expr, each_expr_mut, each_stmt};
use std::collections::BTreeMap;

/// The most times anything here is done over until nothing changes.
const ROUNDS: usize = 32;

/// What variables hold at some point, as far as what was just done says.
type Values = BTreeMap<Var, Expr>;

/// Put the tests back where they were; `rotates` when the compiler leaves out those sure to hold.
pub fn rotate(s: &mut Source, rotates: bool) {
    let mut body = std::mem::take(&mut s.body);
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    count(&body, &mut reads);
    let mut l = Loops { vars: std::mem::take(&mut s.vars), reads, rotates };
    crate::tree::each_body_mut(&mut body, &mut |b| b.iter_mut().for_each(|s| l.stepped(s)));
    l.reads.clear();
    count(&body, &mut l.reads);
    l.list(&mut body);
    s.vars = l.vars;
    unread(&mut body, &s.vars);
    s.body = body;
}

/// Take out what's set for nobody: a counter's stand-ins, once it's back.
fn unread(body: &mut Vec<Stmt>, vars: &[Slot]) {
    // Each round takes out what the last one left nobody to look at.
    for _ in 0..ROUNDS {
        let mut reads = BTreeMap::new();
        count(body, &mut reads);
        let idle = |s: &Stmt| {
            let Stmt::Set(v, e) = s else { return false };
            // Its own next value doesn't count.
            let mut own = 0;
            e.each(&mut |x| own += usize::from(*x == Expr::Var(*v)));
            still(e) && vars[*v].role == Role::Local && reads.get(v).copied().unwrap_or(0) == own && (own == 0 || sets(body, *v) == 1)
        };
        let gone: Vec<Stmt> = {
            let mut out = Vec::new();
            each_stmt(body, &mut |s| {
                if idle(s) {
                    out.push(s.clone());
                }
            });
            out
        };
        if gone.is_empty() {
            return;
        }
        crate::tree::each_body_mut(body, &mut |b| b.retain(|s| !gone.contains(s)));
    }
}

fn count(b: &[Stmt], out: &mut BTreeMap<Var, usize>) {
    each_expr(b, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *out.entry(*v).or_default() += 1;
        }
    });
}

struct Loops {
    vars: Vec<Slot>,
    reads: BTreeMap<Var, usize>,
    rotates: bool,
}

/// A comparison with what's constant on its right, in one of few forms.
#[derive(Debug, Clone, PartialEq)]
pub struct Test {
    pub op: Bin,
    pub a: Expr,
    pub b: Expr,
    pub unsigned: bool,
}

/// Whether working it out changes nothing and depends on no memory.
fn still(e: &Expr) -> bool {
    let mut still = true;
    e.each(&mut |x| still &= !matches!(x, Expr::Call(_) | Expr::Made(..) | Expr::At(..)));
    still
}

/// The number an expression is, when it says.
pub fn number(e: &Expr, vars: &[Slot]) -> Option<i64> {
    let fit = |v: i64, t: Ty| match t {
        Ty::Int(n @ 1..=4, true) => crate::pcode::signed(v as u64, n),
        Ty::Int(n @ 1..=4, false) => v & ((1i64 << (8 * n)) - 1),
        _ => v,
    };
    let t = e.ty(vars);
    Some(match e {
        Expr::Num(v, _) => fit(*v, t),
        Expr::Cast(t @ Ty::Int(..), x) if !x.ty(vars).is_float() => fit(number(x, vars)?, *t),
        Expr::Un(Un::Neg, x) => fit(number(x, vars)?.wrapping_neg(), t),
        Expr::Un(Un::Not, x) => fit(!number(x, vars)?, t),
        Expr::Un(Un::No, x) => i64::from(number(x, vars)? == 0),
        Expr::Bin(o, x, y) => {
            let (tx, ty) = (x.ty(vars), y.ty(vars));
            if tx.is_float() || ty.is_float() {
                return None;
            }
            let (a, b) = (number(x, vars)?, number(y, vars)?);
            let both = crate::tree::together(tx, ty);
            if o.compares() {
                let (a, b) = (fit(a, both), fit(b, both));
                let order = if matches!(both, Ty::Int(8, false)) { (a as u64).cmp(&(b as u64)) } else { a.cmp(&b) };
                return Some(i64::from(match o {
                    Bin::Lt => order.is_lt(),
                    Bin::Le => order.is_le(),
                    Bin::Gt => order.is_gt(),
                    Bin::Ge => order.is_ge(),
                    Bin::Eq => order.is_eq(),
                    _ => order.is_ne(),
                }));
            }
            fit(
                match o {
                    Bin::Add => a.wrapping_add(b),
                    Bin::Sub => a.wrapping_sub(b),
                    Bin::Mul => a.wrapping_mul(b),
                    Bin::And => a & b,
                    Bin::Or => a | b,
                    Bin::Xor => a ^ b,
                    Bin::Shl => a.checked_shl(u32::try_from(b).ok()?)?,
                    _ => return None,
                },
                t,
            )
        }
        _ => return None,
    })
}

/// The same expression with what's known put in and what can be worked out worked out.
pub fn with(e: &Expr, known: &Values, vars: &[Slot]) -> Expr {
    let mut e = e.clone();
    e.each_mut(&mut |x| {
        if let Expr::Var(v) = x
            && let Some(k) = known.get(v)
        {
            *x = k.clone();
        }
        if !matches!(x, Expr::Num(..))
            && let Some(n) = number(x, vars)
        {
            let t = if x.ty(vars) == Ty::Bool { crate::tree::INT } else { x.ty(vars) };
            *x = Expr::Num(n, t);
        }
        // Nothing added changes nothing.
        if let Expr::Bin(Bin::Add | Bin::Sub | Bin::Shl | Bin::Shr | Bin::Or | Bin::Xor, a, b) = x
            && matches!(**b, Expr::Num(0, _))
        {
            *x = (**a).clone();
        } else if let Expr::Bin(Bin::Add, a, b) = x
            && matches!(**a, Expr::Num(0, _))
        {
            *x = (**b).clone();
        }
    });
    e
}

/// A condition as a [`Test`].
pub fn test(c: &Expr, vars: &[Slot]) -> Option<Test> {
    let c = if let Expr::Un(Un::No, x) = c { (**x).clone().opposite() } else { c.clone() };
    let Expr::Bin(op, a, b) = c else { return None };
    if !op.compares() || a.ty(vars).is_float() || b.ty(vars).is_float() {
        return None;
    }
    let unsigned = matches!(crate::tree::together(a.ty(vars), b.ty(vars)), Ty::Int(_, false));
    let plain = |e: Expr| match e {
        Expr::Cast(t @ Ty::Int(n, _), x) if x.ty(vars).size() == n && !x.ty(vars).is_float() && t.size() >= 4 => *x,
        e => e,
    };
    let (mut op, mut a, mut b) = (op, plain(*a), plain(*b));
    if number(&a, vars).is_some() && number(&b, vars).is_none() || number(&b, vars).is_none() && matches!(op, Bin::Gt | Bin::Ge) {
        (op, a, b) = (op.swapped(), b, a);
    }
    if let Some(n) = number(&b, vars) {
        let t = b.ty(vars);
        match op {
            Bin::Gt => (op, b) = (Bin::Ge, Expr::Num(n + 1, t)),
            Bin::Le => (op, b) = (Bin::Lt, Expr::Num(n + 1, t)),
            _ => b = Expr::Num(n, t),
        }
        if unsigned && b == Expr::Num(1, t) && matches!(op, Bin::Ge | Bin::Lt) {
            (op, b) = (if op == Bin::Ge { Bin::Ne } else { Bin::Eq }, Expr::Num(0, t));
        }
    }
    Some(Test { op, a, b, unsigned })
}

/// Whether two say the same, whatever type a number in them has.
fn same(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Num(x, _), Expr::Num(y, _)) => x == y,
        _ => a == b,
    }
}

impl Loops {
    fn list(&mut self, b: &mut Vec<Stmt>) {
        for s in b.iter_mut() {
            for x in s.bodies_mut() {
                self.list(x);
            }
        }
        let mut k = 0;
        while k < b.len() {
            self.guarded(b, k);
            self.sure(b, k);
            self.counted(b, k);
            self.length(b, k);
            k += 1;
        }
    }

    /// `do { n = p + 1; ..; p = n; } while (n != e)`: what's next has no name of its own.
    fn stepped(&self, s: &mut Stmt) {
        let Stmt::Loop(Loop::Do, c, body) = s else { return };
        for _ in 0..ROUNDS {
            let Some((last, first, m, n)) = self.next_name(body, c) else { return };
            let Stmt::Set(_, step) = body.remove(first) else { return };
            let last = last - 1;
            body[last] = Stmt::Set(m, step.clone());
            let mut rest = body.split_off(first);
            let at = last - first;
            for (k, x) in rest.iter_mut().enumerate().filter(|(k, _)| *k != at) {
                // Past where it moves on, it's what it is by then.
                let now = if k < at { step.clone() } else { Expr::Var(m) };
                let mut one = vec![std::mem::replace(x, Stmt::Break)];
                each_expr_mut(&mut one, &mut |e| {
                    if *e == Expr::Var(n) {
                        *e = now.clone();
                    }
                });
                *x = one.pop().unwrap_or(Stmt::Break);
            }
            body.append(&mut rest);
            c.each_mut(&mut |e| {
                if *e == Expr::Var(n) {
                    *e = Expr::Var(m);
                }
            });
        }
    }

    /// The last thing done, `m = n`, and where `n` was worked out from `m`.
    fn next_name(&self, body: &[Stmt], c: &Expr) -> Option<(usize, usize, Var, Var)> {
        let tail = body.iter().rev().take_while(|s| matches!(s, Stmt::Set(..))).count();
        (body.len() - tail..body.len()).find_map(|last| {
            let Stmt::Set(m, Expr::Var(n)) = body[last] else { return None };
            let first = body[..last].iter().position(|s| matches!(s, Stmt::Set(w, _) if *w == n))?;
            let Stmt::Set(_, e) = &body[first] else { return None };
            let (mut parts, mut past) = (Vec::new(), 0);
            summed(e, 1, &self.vars, &mut parts, &mut past);
            let own = parts == [(Expr::Var(m), 1)] && past != 0 && still(e);
            // Neither is touched otherwise, and nothing outside or before looks at the new one.
            let mut inner = BTreeMap::new();
            count(body, &mut inner);
            let mut early = BTreeMap::new();
            count(&body[..first], &mut early);
            let mut place = false;
            each_expr(body, &mut |e| place |= matches!(e, Expr::Local(v, _) if *v == n || *v == m));
            let jumps = {
                let mut found = false;
                each_stmt(body, &mut |s| found |= matches!(s, Stmt::Label(_) | Stmt::Goto(_)));
                found
            };
            let once = sets(body, n) == 1 && sets(body, m) == 1;
            (own && !place && !jumps && once && !early.contains_key(&n) && self.only_here(n, body, c)).then_some((last, first, m, n))
        })
    }

    /// Whether a variable is of no use after a loop: what's read of it is in the loop and its test.
    fn only_here(&self, v: Var, body: &[Stmt], c: &Expr) -> bool {
        let mut inner = BTreeMap::new();
        count(body, &mut inner);
        count(&[Stmt::Do(c.clone())], &mut inner);
        self.reads.get(&v) == inner.get(&v)
    }

    /// `n = -1; do { n++; } while (p[n]);` is a string's length.
    fn length(&self, b: &mut Vec<Stmt>, k: usize) {
        let Some(Stmt::Loop(Loop::Do, Expr::Bin(Bin::Ne, a, zero), body)) = b.get(k) else { return };
        let (Expr::At(Ty::Int(1, _), at), Some(0)) = (&**a, number(zero, &self.vars)) else { return };
        let [Stmt::Set(v, _)] = body[..] else { return };
        let known = self.before(b, k);
        if self.step(body, v) != Some(1) || known.get(&v).and_then(|e| number(e, &self.vars)) != Some(-1) {
            return;
        }
        let (mut parts, mut past) = (Vec::new(), 0);
        summed(at, 1, &self.vars, &mut parts, &mut past);
        parts.retain(|p| p.0 != Expr::Var(v));
        let [(text, 1)] = &parts[..] else { return };
        if past != 0 || !still(text) {
            return;
        }
        let c = Call { who: Who::Named("strlen"), args: vec![text.clone()], gives: self.vars[v].ty, varargs: false, returns: true, addr: 0 };
        b[k] = Stmt::Set(v, Expr::Call(Box::new(c)));
        if let Some(j) = b[..k].iter().rposition(|s| matches!(s, Stmt::Set(w, _) if *w == v)) {
            b.remove(j);
        }
    }

    /// What's known right before a statement of a list.
    fn before(&self, b: &[Stmt], k: usize) -> Values {
        let mut out = Values::new();
        let mut lost: Vec<Var> = Vec::new();
        for s in b[..k].iter().rev() {
            let Stmt::Set(v, e) = s else { break };
            // It holds only while nothing it's made of is set again.
            let mut whole = still(e) && !lost.contains(v);
            e.each(&mut |x| whole &= !matches!(x, Expr::Var(y) if lost.contains(y) || y == v));
            if whole && !out.contains_key(v) {
                out.insert(*v, e.clone());
            }
            lost.push(*v);
        }
        // One that was known by another's value before that was set.
        let known = out.clone();
        for e in out.values_mut() {
            *e = with(e, &known, &self.vars);
        }
        out
    }

    /// `i = 0; do { .. } while (i < 9)`: the first test was sure to hold.
    fn sure(&self, b: &mut [Stmt], k: usize) {
        let Some(Stmt::Loop(Loop::Do, c, _)) = b.get(k) else { return };
        if !self.rotates || !still(c) || number(c, &self.vars).is_some() {
            return;
        }
        let known = self.before(b, k);
        if number(&with(c, &known, &self.vars), &self.vars).is_some_and(|n| n != 0)
            && let Some(Stmt::Loop(kind, ..)) = b.get_mut(k)
        {
            *kind = Loop::While;
        }
    }

    /// The test of a loop that's the one made before it: with what's known at its start they say
    /// the same.
    fn joined(&self, before: &Expr, c: &Expr, known: &Values) -> Option<Expr> {
        let (g, first) = (test(before, &self.vars)?, test(&with(c, known, &self.vars), &self.vars)?);
        if first == g || first.op == g.op && first.unsigned == g.unsigned && same(&first.a, &g.a) && same(&first.b, &g.b) {
            return Some(c.clone());
        }
        // A counter that's compared for being there yet was compared for being below.
        let turned = Test { op: first.op, a: first.b.clone(), b: first.a.clone(), unsigned: first.unsigned };
        for f in [&first, &turned] {
            // One past the last: `i <= n` is `i != n + 1` where it's sure to get there.
            if f.op == Bin::Ne
                && g.op == Bin::Le
                && same(&f.a, &g.a)
                && let Expr::Bin(Bin::Add, n, one) = &f.b
                && **n == g.b
                && number(one, &self.vars) == Some(1)
                && let Expr::Bin(Bin::Ne, a, b) = c
            {
                let low = if with(a, known, &self.vars) == f.a { a } else { b };
                return Some(Expr::bin(Bin::Le, (**low).clone(), g.b.clone()));
            }
            let below = match (g.op, &g.b) {
                (Bin::Lt, b) => same(&f.a, &g.a) && same(&f.b, b),
                // `n >= 1` is `0 < n`.
                (Bin::Ge, Expr::Num(n, _)) => same(&f.b, &g.a) && matches!(f.a, Expr::Num(m, _) if m + 1 == *n),
                _ => false,
            };
            if f.op != Bin::Ne || !below {
                continue;
            }
            let Expr::Bin(Bin::Ne, a, b) = c else { continue };
            // Which side moves is the one that's below.
            let moving = |e: &Expr| with(e, known, &self.vars) != *e;
            let (low, high) = if moving(a) && !moving(b) {
                (a, b)
            } else if moving(b) && !moving(a) {
                (b, a)
            } else {
                continue;
            };
            let side = |e: &Expr| {
                let t = Ty::Int(e.ty(&self.vars).size(), !g.unsigned);
                if g.unsigned && t.size() >= 4 && e.ty(&self.vars) != t && number(e, &self.vars).is_none() { Expr::cast(t, e.clone()) } else { e.clone() }
            };
            return Some(Expr::bin(Bin::Lt, side(low), side(high)));
        }
        None
    }

    fn known(&self, s: &Stmt, known: &Values) -> Stmt {
        let mut one = vec![s.clone()];
        each_expr_mut(&mut one, &mut |e| {
            if let Expr::Var(_) = e {
                *e = with(e, known, &self.vars);
            }
        });
        one.pop().unwrap_or(Stmt::Break)
    }

    /// `if (c) { do { .. } while (c); }`, or `if (!c) return ..; do { .. } while (c); ..`.
    fn guarded(&mut self, b: &mut Vec<Stmt>, k: usize) {
        let Some(Stmt::If(g, yes, no)) = b.get(k) else { return };
        if !still(g) {
            return;
        }
        let sets = |l: &[Stmt]| l.iter().take_while(|s| matches!(s, Stmt::Set(_, e) if still(e))).count();
        let early = no.is_empty() && ends(yes);
        // What's done when the test holds: in the statement, or after it.
        let (inside, outside, holds) = if early && !matches!(yes.get(sets(yes)), Some(Stmt::Loop(Loop::Do, ..))) {
            (b[k + 1..].to_vec(), yes.clone(), g.clone().opposite())
        } else {
            (yes.clone(), no.clone(), g.clone())
        };
        let early = inside.len() + k + 1 == b.len() && early && outside == *yes;
        let n = sets(&inside);
        let Some(Stmt::Loop(Loop::Do, c, body)) = inside.get(n) else { return };
        let mut all = b[..k].to_vec();
        all.extend(inside[..n].iter().cloned());
        let known = self.before(&all, all.len());
        let (mut c, mut body) = (c.clone(), body.clone());
        let mut start = Vec::new();
        let mut first = inside[..n].to_vec();
        if let Some(j) = self.joined(&holds, &c, &known) {
            c = j;
        } else if let Some(x) = self.count_up(Some(&holds), &c, &body, &known) {
            let outside_of = |v: Var| {
                let mut inner = BTreeMap::new();
                count(&[Stmt::Loop(Loop::Do, c.clone(), body.clone())], &mut inner);
                self.reads.get(&v) == inner.get(&v)
            };
            if !x.moved.iter().all(|v| outside_of(*v)) {
                return;
            }
            let i = self.vars.len();
            (start, c, body) = self.with_counter(&x, body, i);
            self.vars.push(start_slot(&c));
        } else if let Some((v, from, off, to)) = self.reaches(&holds, &c, &body, &known) {
            first.retain(|s| !matches!(s, Stmt::Set(w, _) if *w == v));
            first.push(Stmt::Set(v, from));
            if off != 0 {
                let last = body.iter().rposition(|s| matches!(s, Stmt::Set(w, _) if *w == v)).unwrap_or(0);
                for (k, s) in body.iter_mut().enumerate().filter(|(k, _)| *k != last) {
                    let _ = k;
                    let mut one = vec![s.clone()];
                    each_expr_mut(&mut one, &mut |e| {
                        if *e == Expr::Var(v) {
                            *e = Expr::bin(Bin::Add, Expr::Var(v), Expr::Num(off, Ty::Int(8, true)));
                        }
                    });
                    *s = one.pop().unwrap_or(Stmt::Break);
                }
            }
            c = to;
        } else {
            return;
        }
        let after = &inside[n + 1..];
        // Without a time round, what comes after has to be what's done when the test fails.
        let mut idle: Vec<Stmt> = after.iter().map(|s| self.known(s, &known)).collect();
        idle.retain(|s| !matches!(s, Stmt::Set(v, e) if known.get(v) == Some(e)));
        let mut other: Vec<Stmt> = outside.iter().map(|s| self.known(s, &known)).collect();
        other.retain(|s| !matches!(s, Stmt::Set(v, e) if known.get(v) == Some(e)));
        let rest = &b[k + 1..];
        let mut drop_rest = 0;
        if !early && ends(&idle) && !ends(&other) {
            // It leaves here; the other way does a little further on.
            let far = rest.iter().position(|s| ends(std::slice::from_ref(s))).unwrap_or(rest.len());
            let more = &rest[..rest.len().min(far + 1)];
            if more.iter().any(|s| matches!(s, Stmt::Label(_))) {
                return;
            }
            other.extend(more.iter().map(|s| self.known(s, &known)));
            drop_rest = more.len();
        }
        if !alike(&idle, &other) {
            return;
        }
        // What's set for the loop is set whether it's gone round or not, so nothing else may look.
        let mut inner = BTreeMap::new();
        count(&inside, &mut inner);
        let own = |s: &Stmt| match s {
            Stmt::Set(v, _) => self.reads.get(v) == inner.get(v) || b[..k].iter().any(|x| matches!(x, Stmt::Set(w, _) if w == v) && x == s),
            _ => false,
        };
        if !inside[..n].iter().all(own) && drop_rest == 0 && !ends(after) {
            return;
        }
        let mut new = first;
        new.extend(start);
        new.push(Stmt::Loop(Loop::While, c, body));
        new.extend(after.iter().cloned());
        let end = if early { b.len() } else { k + 1 + drop_rest };
        b.splice(k..end, new);
    }
}

/// A loop's counter put back: how often it goes round, what stood for it, and each with where it
/// starts and how far it moves each time.
struct Counter {
    times: Expr,
    signed: bool,
    moved: Vec<Var>,
    starts: Vec<(Var, Expr, i64)>,
}

/// The variable a counter is, by the test of its loop.
fn start_slot(c: &Expr) -> Slot {
    let ty = match c {
        Expr::Bin(_, _, n) => n.ty(&[]),
        _ => Ty::Int(4, true),
    };
    Slot { role: Role::Local, ty: if let Ty::Int(8, s) = ty { Ty::Int(8, s) } else { Ty::Int(4, !matches!(ty, Ty::Int(_, false))) } }
}

/// A sum as what's added up, each so many times, and a number.
fn summed(e: &Expr, times: i64, vars: &[Slot], out: &mut Vec<(Expr, i64)>, past: &mut i64) {
    if let Some(n) = number(e, vars) {
        *past = past.wrapping_add(n.wrapping_mul(times));
        return;
    }
    match e {
        Expr::Bin(Bin::Add, a, b) => {
            summed(a, times, vars, out, past);
            summed(b, times, vars, out, past);
        }
        Expr::Bin(Bin::Sub, a, b) => {
            summed(a, times, vars, out, past);
            summed(b, -times, vars, out, past);
        }
        Expr::Bin(Bin::Mul, a, b) if let Some(k) = number(b, vars) => summed(a, times.wrapping_mul(k), vars, out, past),
        Expr::Bin(Bin::Shl, a, b) if let Some(k @ 0..=62) = number(b, vars) => summed(a, times.wrapping_mul(1 << k), vars, out, past),
        Expr::Cast(Ty::Int(8, _), x) if x.is_address() || x.ty(vars).size() == 8 && !x.ty(vars).is_float() => summed(x, times, vars, out, past),
        // All bits the other way are one less than its opposite.
        Expr::Un(Un::Not, x) => {
            *past = past.wrapping_sub(times);
            summed(x, -times, vars, out, past);
        }
        Expr::Local(v, k) if *k != 0 => {
            *past = past.wrapping_add(i64::from(*k).wrapping_mul(times));
            summed(&Expr::Local(*v, 0), times, vars, out, past);
        }
        e => match out.iter_mut().find(|x| x.0 == *e) {
            Some(x) => x.1 += times,
            None => out.push((e.clone(), times)),
        },
    }
}

impl Loops {
    /// Where a variable goes each time round: set once, last of all, to itself and a number.
    fn step(&self, body: &[Stmt], v: Var) -> Option<i64> {
        let tail = body.iter().rev().take_while(|s| matches!(s, Stmt::Set(..)));
        let e = tail.into_iter().find_map(|s| if let Stmt::Set(w, e) = s { (*w == v).then_some(e) } else { None })?;
        let (mut parts, mut past) = (Vec::new(), 0);
        summed(e, 1, &self.vars, &mut parts, &mut past);
        (sets(body, v) == 1 && parts == [(Expr::Var(v), 1)] && past != 0).then_some(past)
    }

    /// `while (p < e) { ..; p += 16; }` stops at a place worked out before: what moves, where it
    /// starts, how far past that it's kept in a register, and the test.
    fn reaches(&self, guard: &Expr, c: &Expr, body: &[Stmt], known: &Values) -> Option<(Var, Expr, i64, Expr)> {
        let Expr::Bin(Bin::Ne, a, b) = c else { return None };
        let Expr::Bin(o, x, y) = (if let Expr::Un(Un::No, x) = guard { (**x).clone().opposite() } else { guard.clone() }) else { return None };
        let (low, high) = match o {
            Bin::Lt => (*x, *y),
            Bin::Gt => (*y, *x),
            _ => return None,
        };
        let sum = |list: &[(&Expr, i64)]| {
            let (mut parts, mut past) = (Vec::new(), 0);
            for (e, k) in list {
                summed(e, *k, &self.vars, &mut parts, &mut past);
            }
            parts.retain(|p| p.1 != 0);
            (parts, past)
        };
        for (m, end) in [(a, b), (b, a)] {
            let m = if let Expr::Cast(_, x) = &**m { &**x } else { &**m };
            let Expr::Var(m) = m else { continue };
            let Some(step) = self.step(body, *m).filter(|s| *s > 1) else { continue };
            let start = known.get(m).cloned().unwrap_or(Expr::Var(*m));
            let (parts, past) = sum(&[(&with(end, known, &self.vars), 1), (&start, -1)]);
            let [(Expr::Bin(Bin::And, far, by), 1)] = &parts[..] else { continue };
            // Whole steps from the first to before the end, and one more.
            if past != step || number(by, &self.vars) != Some(-step) || sum(&[(far, 1), (&high, -1), (&low, 1)]) != (Vec::new(), -1) {
                continue;
            }
            let (parts, off) = sum(&[(&start, 1), (&low, -1)]);
            let used = sets(body, *m) == 1 && still(&low) && still(&high);
            let mut same = used;
            high.each(&mut |x| same &= !matches!(x, Expr::Var(v) if sets(body, *v) > 0));
            if parts.is_empty() && same {
                let t = high.ty(&self.vars);
                let v = if t.size() == 8 { Expr::cast(t, Expr::Var(*m)) } else { Expr::Var(*m) };
                return Some((*m, low, off, Expr::bin(Bin::Lt, v, high)));
            }
        }
        None
    }

    /// How often a loop goes round, when what it moves by stands for a counter: an address that goes
    /// up to where the last one ends, a number of eight bytes instead of one of four.
    fn count_up(&self, guard: Option<&Expr>, c: &Expr, body: &[Stmt], known: &Values) -> Option<Counter> {
        let Expr::Bin(Bin::Ne, a, b) = c else { return None };
        let bare = |e: &Expr| match e {
            Expr::Cast(_, x) => (**x).clone(),
            e => e.clone(),
        };
        let mut stays = true;
        each_stmt(body, &mut |s| stays &= !matches!(s, Stmt::Continue | Stmt::Goto(_) | Stmt::Label(_)));
        if !stays {
            return None;
        }
        for (m, end) in [(a, b), (b, a)] {
            let Expr::Var(m) = bare(m) else { continue };
            let Some(step) = self.step(body, m) else { continue };
            let start = known.get(&m).cloned().unwrap_or(Expr::Var(m));
            let end = with(end, known, &self.vars);
            let (mut parts, mut past) = (Vec::new(), 0);
            summed(&end, 1, &self.vars, &mut parts, &mut past);
            summed(&start, -1, &self.vars, &mut parts, &mut past);
            parts.retain(|p| p.1 != 0);
            let times = match &parts[..] {
                [] if past % step == 0 && past / step > 0 => Expr::num(past / step),
                [(x, k)] if *k == step => {
                    let x = if let Expr::Cast(Ty::Int(8, _), x) = x { (**x).clone() } else { x.clone() };
                    let x = if let Expr::Cast(Ty::Int(4, _), y) = &x { if y.ty(&self.vars).size() == 4 { (**y).clone() } else { x } } else { x };
                    if past == 0 {
                        x
                    } else if past == step && x.ty(&self.vars).size() == 4 {
                        // One less than how often, and one more.
                        let (mut parts, mut less) = (Vec::new(), 0);
                        summed(&x, 1, &self.vars, &mut parts, &mut less);
                        match &parts[..] {
                            [(x, 1)] if less == -1 => x.clone(),
                            _ => continue,
                        }
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };
            if !still(&times) || !still(&start) {
                continue;
            }
            let plain = matches!(self.vars.get(m), Some(s) if s.ty.size() == times.ty(&self.vars).size()) && start == Expr::num(0) && step == 1;
            if plain {
                continue;
            }
            // Nothing it's made of may change on the way.
            let mut same = true;
            for e in [&times, &start] {
                e.each(&mut |x| same &= !matches!(x, Expr::Var(v) if *v != m && sets(body, *v) > 0));
            }
            times.each(&mut |x| same &= *x != Expr::Var(m) || sets(body, m) == 0);
            if !same {
                continue;
            }
            let signed = match guard {
                None => {
                    if !matches!(times, Expr::Num(..)) {
                        continue;
                    }
                    true
                }
                Some(g) => {
                    let g = test(g, &self.vars)?;
                    let bare = |e: &Expr| if let Expr::Cast(Ty::Int(4 | 8, _), x) = e { if x.ty(&self.vars).size() == e.ty(&self.vars).size() { (**x).clone() } else { e.clone() } } else { e.clone() };
                    if bare(&g.a) != bare(&times) {
                        continue;
                    }
                    match (g.op, number(&g.b, &self.vars)) {
                        (Bin::Ge, Some(1)) => true,
                        (Bin::Ne, Some(0)) => false,
                        _ => continue,
                    }
                }
            };
            let mut starts = vec![(m, start, step)];
            // Counted down, it's only there to count: the others are what the counter was for.
            if step == -1 {
                for s in body.iter().rev().take_while(|s| matches!(s, Stmt::Set(..))) {
                    if let Stmt::Set(v, _) = s
                        && *v != m
                        && self.vars[*v].ty.size() == 8
                        && let Some(k) = self.step(body, *v)
                    {
                        let from = known.get(v).cloned().unwrap_or(Expr::Var(*v));
                        if still(&from) {
                            starts.push((*v, from, k));
                        }
                    }
                }
            }
            let moved = starts.iter().map(|s| s.0).collect();
            return Some(Counter { times, signed, moved, starts });
        }
        None
    }

    /// The loop with its counter back: what's before it, its test and its body.
    fn with_counter(&self, x: &Counter, mut body: Vec<Stmt>, i: Var) -> (Vec<Stmt>, Expr, Vec<Stmt>) {
        let size = if x.times.ty(&self.vars).size() == 8 { 8 } else { 4 };
        let own = Ty::Int(size, x.signed);
        let now = if size == 8 { Expr::Var(i) } else { Expr::Cast(Ty::Int(8, x.signed), Box::new(Expr::Var(i))) };
        body.retain(|s| !matches!(s, Stmt::Set(v, _) if x.moved.contains(v)));
        each_expr_mut(&mut body, &mut |e| {
            if let Expr::Var(v) = e
                && let Some((_, start, step)) = x.starts.iter().find(|s| s.0 == *v)
            {
                let far = if *step == 1 { now.clone() } else { Expr::bin(Bin::Mul, now.clone(), Expr::Num(*step, Ty::Int(8, true))) };
                *e = if number(start, &self.vars) == Some(0) { far } else { Expr::bin(Bin::Add, start.clone(), far) };
            }
        });
        let one = Expr::bin(Bin::Add, Expr::Var(i), Expr::Num(1, own));
        body.push(Stmt::Set(i, one));
        let times = match &x.times {
            Expr::Num(n, _) => Expr::Num(*n, own),
            t if t.ty(&self.vars) == own => t.clone(),
            t => Expr::cast(own, t.clone()),
        };
        (vec![Stmt::Set(i, Expr::Num(0, own))], Expr::bin(Bin::Lt, Expr::Var(i), times), body)
    }

    /// A loop that goes round a fixed number of times, by something that stands for its counter.
    fn counted(&mut self, b: &mut Vec<Stmt>, k: usize) {
        let Some(Stmt::Loop(Loop::Do | Loop::While, c, body)) = b.get(k) else { return };
        if !self.rotates {
            return;
        }
        let known = self.before(b, k);
        let Some(x) = self.count_up(None, c, body, &known) else { return };
        let mut inner = BTreeMap::new();
        count(&b[k..=k], &mut inner);
        if !x.moved.iter().all(|v| self.reads.get(v) == inner.get(v)) {
            return;
        }
        let i = self.vars.len();
        let (start, c, body) = self.with_counter(&x, body.clone(), i);
        self.vars.push(start_slot(&c));
        b[k] = Stmt::Loop(Loop::While, c, body);
        b.splice(k..k, start);
    }
}

/// Whether two lists do the same, whatever types their numbers have.
fn alike(a: &[Stmt], b: &[Stmt]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| match (x, y) {
            (Stmt::Return(Some(p)), Stmt::Return(Some(q))) => same(p, q),
            (Stmt::Set(v, p), Stmt::Set(w, q)) => v == w && same(p, q),
            _ => x == y,
        })
}

/// How often a variable is set anywhere in a list.
pub fn sets(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    each_stmt(b, &mut |s| n += usize::from(matches!(s, Stmt::Set(w, _) if *w == v)));
    n
}

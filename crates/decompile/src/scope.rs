//! From marks of where objects begin and end to objects: a declaration whose scope ends where the
//! original destroys it, an argument with a destructor, or a part of the class whose constructor
//! or destructor this is.

use crate::raise::add;
use crate::tree::{Bin, Expr, Source, Stmt, Var, Where, Whole, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet};

/// Give every marked object its place in the source; the state of one that has none fails.
pub fn scopes(s: &mut Source) -> Result<(), usize> {
    let mut body = std::mem::take(&mut s.body);
    let known: BTreeSet<usize> = s.things.keys().copied().collect();
    each_body_mut(&mut body, &mut |b| b.retain(|x| !matches!(x, Stmt::Mark(k, _) if !known.contains(k))));
    let gotos = gotos(&body);
    let mut parts = Vec::new();
    for (k, t) in &s.things {
        match t.at {
            Where::Local(_) => {}
            Where::Param(_) => whole(&mut body, *k, &gotos)?,
            Where::Member(off) => parts.push((*k, off)),
        }
    }
    if !parts.is_empty() {
        let ends = |k: usize| {
            let mut any = false;
            each_stmt(&body, &mut |x| any |= *x == Stmt::Mark(k, false));
            any
        };
        let offsets: BTreeSet<i32> = parts.iter().map(|p| p.1).collect();
        if offsets.len() < parts.len() || parts.iter().any(|p| p.1 < 0 || p.1 % 4 != 0) {
            return Err(twice(&parts));
        }
        if parts.iter().all(|p| ends(p.0)) {
            if !s.params.is_empty() {
                return Err(parts[0].0);
            }
            for (k, _) in &parts {
                whole(&mut body, *k, &gotos)?;
            }
            s.whole = Whole::Destructor;
            s.gives = None;
            no_result(&mut body);
        } else if let Some(p) = parts.iter().find(|p| ends(p.0)) {
            return Err(p.0);
        } else {
            let first = parts[0].0;
            let mut wrong = false;
            each_stmt(&body, &mut |x| wrong |= matches!(x, Stmt::Return(Some(e)) if *e != Expr::This));
            if wrong || !s.member {
                return Err(first);
            }
            s.whole = Whole::Constructor(made(&mut body, &parts)?);
            s.gives = None;
            no_result(&mut body);
        }
    }
    local(&mut body, s, &gotos)?;
    for (k, t) in &s.things {
        if let Where::Local(v) = t.at
            && astray(&body, v, s)
        {
            return Err(*k);
        }
    }
    s.body = body;
    Ok(())
}

/// The part to leave out: one that shares its place with another, or isn't at a whole word.
fn twice(parts: &[(usize, i32)]) -> usize {
    let mut seen = BTreeSet::new();
    parts.iter().find(|p| !seen.insert(p.1) || p.1 < 0 || p.1 % 4 != 0).map_or(0, |p| p.0)
}

fn no_result(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        for s in b {
            if matches!(s, Stmt::Return(Some(_))) {
                *s = Stmt::Return(None);
            }
        }
    });
    if matches!(body.last(), Some(Stmt::Return(None))) {
        body.pop();
    }
}

fn gotos(body: &[Stmt]) -> BTreeMap<u32, usize> {
    let mut out = BTreeMap::new();
    each_stmt(body, &mut |s| {
        if let Stmt::Goto(l) = s {
            *out.entry(*l).or_default() += 1;
        }
    });
    out
}

/// An object that lives as long as the function runs.
fn whole(body: &mut Vec<Stmt>, k: usize, gotos: &BTreeMap<u32, usize>) -> Result<(), usize> {
    let at = body.iter().position(|s| *s == Stmt::Mark(k, true)).ok_or(k)?;
    if body[..at].iter().any(|s| !matches!(s, Stmt::Mark(..) | Stmt::Store(..) | Stmt::Set(..))) {
        return Err(k);
    }
    let mut r = Run { k, ..Run::default() };
    let end = r.list(&body[at + 1..], true, true)?;
    if end == Some(true) || !r.jumps_stay(&body[at + 1..], gotos) {
        return Err(k);
    }
    forget(body, k);
    Ok(())
}

fn forget(body: &mut Vec<Stmt>, k: usize) {
    each_body_mut(body, &mut |b| b.retain(|s| !matches!(s, Stmt::Mark(j, _) if *j == k)));
}

/// Follows an object through statements: whether it's still there.
#[derive(Default)]
struct Run {
    k: usize,
    /// For each loop and `switch` around: whether it's a loop, and the object's state where
    /// something breaks out.
    around: Vec<(bool, Option<bool>)>,
    jumps: Vec<(u32, bool)>,
    labels: BTreeMap<u32, bool>,
}

impl Run {
    /// `None` when nothing runs on after the list. `last`: nothing may be done after the object
    /// is gone.
    fn list(&mut self, list: &[Stmt], mut alive: bool, last: bool) -> Result<Option<bool>, usize> {
        let mut on = true;
        for s in list {
            if !on {
                if let Stmt::Label(l) = s {
                    alive = self.jumps.iter().find(|j| j.0 == *l).ok_or(self.k)?.1;
                    on = true;
                } else {
                    continue;
                }
            }
            match self.one(s, alive, last)? {
                Some(a) => alive = a,
                None => on = false,
            }
        }
        Ok(on.then_some(alive))
    }

    fn one(&mut self, s: &Stmt, alive: bool, last: bool) -> Result<Option<bool>, usize> {
        let k = self.k;
        if !alive && last {
            // Only what a return does anyway.
            let plain = match s {
                Stmt::Mark(..) | Stmt::Return(_) | Stmt::Break | Stmt::Continue | Stmt::Goto(_) | Stmt::Label(_) => true,
                Stmt::Set(_, e) => {
                    let mut plain = true;
                    e.each(&mut |x| plain &= !matches!(x, Expr::At(..) | Expr::Call(_)));
                    plain
                }
                _ => false,
            };
            if !plain {
                return Err(k);
            }
        }
        match s {
            Stmt::Mark(j, up) if *j == k => {
                if *up || !alive {
                    return Err(k);
                }
                Ok(Some(false))
            }
            Stmt::Return(_) => if alive { Err(k) } else { Ok(None) },
            Stmt::Goto(l) => {
                self.jumps.push((*l, alive));
                Ok(None)
            }
            Stmt::Label(l) => {
                self.labels.insert(*l, alive);
                Ok(Some(alive))
            }
            Stmt::Break => match self.around.last_mut() {
                Some((_, at)) => {
                    if at.is_some_and(|a| a != alive) {
                        return Err(k);
                    }
                    *at = Some(alive);
                    Ok(None)
                }
                None => if alive { Err(k) } else { Ok(None) },
            },
            Stmt::Continue => if self.around.iter().any(|a| a.0) == alive { Ok(None) } else { Err(k) },
            Stmt::If(_, a, b) => {
                let (x, y) = (self.list(a, alive, true)?, self.list(b, alive, true)?);
                match (x, y) {
                    (Some(x), Some(y)) if x != y => Err(k),
                    (x, y) => Ok(x.or(y)),
                }
            }
            Stmt::Loop(_, _, b) => {
                self.around.push((true, None));
                let end = self.list(b, alive, true)?;
                let out = self.around.pop().and_then(|a| a.1);
                if end.is_some_and(|e| e != alive) || out.is_some_and(|o| o != alive) {
                    return Err(k);
                }
                Ok(Some(alive))
            }
            Stmt::Switch(_, cases) => {
                self.around.push((false, None));
                let mut end = None;
                let mut from = None;
                for c in cases {
                    if from.is_some_and(|f| f != alive) {
                        return Err(k);
                    }
                    from = self.list(&c.body, alive, true)?;
                    end = from.or(end);
                }
                let out = self.around.pop().and_then(|a| a.1);
                let rest = (!cases.iter().any(|c| c.default)).then_some(alive);
                let all: BTreeSet<bool> = [from, out, rest].into_iter().flatten().collect();
                let _ = end;
                if all.len() > 1 { Err(k) } else { Ok(all.first().copied()) }
            }
            Stmt::Scope(_, make, body) => {
                let a = self.list(make, alive, true)?.ok_or(k)?;
                self.list(body, a, true)
            }
            _ => Ok(Some(alive)),
        }
    }

    /// Whether each jump finds the object as it left it, and none comes in from outside.
    fn jumps_stay(&self, list: &[Stmt], gotos: &BTreeMap<u32, usize>) -> bool {
        let inside = self::gotos(list);
        self.jumps.iter().all(|(l, a)| match self.labels.get(l) {
            Some(b) => a == b,
            None => !a,
        }) && self.labels.keys().all(|l| gotos.get(l) == inside.get(l))
    }
}

/// Declare each local object where it begins, with the statements that made it as its
/// constructor.
fn local(list: &mut Vec<Stmt>, s: &Source, gotos: &BTreeMap<u32, usize>) -> Result<(), usize> {
    loop {
        let Some((at, k)) = list.iter().enumerate().find_map(|(i, x)| if let Stmt::Mark(k, true) = x { Some((i, *k)) } else { None }) else { break };
        let Some(Where::Local(object)) = s.things.get(&k).map(|t| t.at) else { return Err(k) };
        let mut r = Run { k, ..Run::default() };
        let mut alive = Some(true);
        let mut end = at + 1;
        while end < list.len() && alive != Some(false) {
            alive = match alive {
                Some(a) => r.one(&list[end], a, false)?,
                None => r.list(&list[end..=end], true, false)?,
            };
            end += 1;
        }
        if alive == Some(true) || !r.jumps_stay(&list[at + 1..end], gotos) {
            return Err(k);
        }
        // Leave out what comes after a way out that the object doesn't reach.
        let mut inner: Vec<Stmt> = list.drain(at..end).collect();
        forget(&mut inner, k);
        let mut from = beginning(list, at, object, &inner, &list[at..]);
        let mut make: Vec<Stmt> = list.drain(from..at).collect();
        let kept: Vec<Stmt> = make.iter().filter(|s| matches!(s, Stmt::Set(v, e) if settled(e) && (uses(&inner, *v) || uses(&list[from..], *v)))).cloned().collect();
        for s in kept {
            list.insert(from, s);
            from += 1;
        }
        inside(&mut make, |e| if let Expr::Local(v, c) = e && *v == object { Some(add(Expr::This, i64::from(*c))) } else { None });
        local(&mut inner, s, gotos)?;
        list.insert(from, Stmt::Scope(k, make, inner));
    }
    for x in list {
        if matches!(x, Stmt::Mark(k, false) if s.things.contains_key(k)) {
            let Stmt::Mark(k, _) = x else { continue };
            return Err(*k);
        }
        if matches!(x, Stmt::Scope(..)) {
            continue;
        }
        for b in x.bodies_mut() {
            local(b, s, gotos)?;
        }
    }
    Ok(())
}

/// Rewrite a constructor's statements to be about its own object: `own` gives what a place in
/// the object is from inside, and the function's own object is another there.
fn inside(make: &mut Vec<Stmt>, own: impl Fn(&Expr) -> Option<Expr>) {
    each_expr_mut(make, &mut |e| {
        if *e == Expr::This {
            *e = Expr::Outer;
        } else if let Some(x) = own(e) {
            *e = x;
        }
    });
}

/// Where the statements that make an object start, going back from where it's there.
fn beginning(list: &[Stmt], at: usize, object: Var, inner: &[Stmt], after: &[Stmt]) -> usize {
    let mut from = at;
    let mut k = at;
    while k > 0 {
        k -= 1;
        let s = &list[k];
        if matches!(s, Stmt::Mark(..) | Stmt::Label(_) | Stmt::Scope(..)) || leaves(s) {
            break;
        }
        if touches(s, object) {
            from = k;
        } else if !matches!(s, Stmt::Set(..)) {
            break;
        }
    }
    // What it works out must be for it alone.
    while from < at {
        let set: BTreeSet<Var> = assigned(&list[from..at]).into_iter().filter(|v| !list[from..at].iter().any(|s| matches!(s, Stmt::Set(x, e) if x == v && settled(e)))).collect();
        let elsewhere = |v: &Var| uses(&list[..from], *v) || uses(inner, *v) || uses(after, *v);
        if !set.iter().any(elsewhere) {
            break;
        }
        from += 1;
        while from < at && !touches(&list[from], object) {
            from += 1;
        }
    }
    from
}

/// Whether an object is used where it isn't there.
fn astray(list: &[Stmt], v: Var, s: &Source) -> bool {
    list.iter().any(|x| {
        if let Stmt::Scope(k, make, body) = x {
            let own = s.things.get(k).is_some_and(|t| t.at == Where::Local(v));
            return astray(make, v, s) || !own && astray(body, v, s);
        }
        x.exprs().iter().any(|e| {
            let mut any = false;
            e.each(&mut |y| any |= matches!(y, Expr::Local(x, _) if *x == v));
            any
        }) || x.bodies().iter().any(|b| astray(b, v, s))
    })
}

/// Whether a value is the same whenever it's worked out: an address, not what's there.
fn settled(e: &Expr) -> bool {
    let mut ok = true;
    e.each(&mut |x| ok &= matches!(x, Expr::This | Expr::Num(..) | Expr::Bin(..) | Expr::Local(..) | Expr::Global(_)));
    ok
}

fn leaves(s: &Stmt) -> bool {
    let mut any = false;
    each_stmt(std::slice::from_ref(s), &mut |x| any |= matches!(x, Stmt::Return(_) | Stmt::Goto(_) | Stmt::Break | Stmt::Continue | Stmt::Mark(..) | Stmt::Label(_)));
    any
}

fn touches(s: &Stmt, object: Var) -> bool {
    let mut any = false;
    each_expr(std::slice::from_ref(s), &mut |e| any |= matches!(e, Expr::Local(v, _) if *v == object));
    any
}

pub fn assigned(list: &[Stmt]) -> BTreeSet<Var> {
    let mut out = BTreeSet::new();
    each_stmt(list, &mut |s| {
        if let Stmt::Set(v, _) = s {
            out.insert(*v);
        }
    });
    out
}

pub fn uses(list: &[Stmt], v: Var) -> bool {
    let mut any = assigned(list).contains(&v);
    each_expr(list, &mut |e| any |= *e == Expr::Var(v) || matches!(e, Expr::Local(x, _) if *x == v));
    any
}

/// Take each part's construction off the front of a constructor.
fn made(body: &mut Vec<Stmt>, parts: &[(usize, i32)]) -> Result<Vec<(usize, Vec<Stmt>)>, usize> {
    let mut out = Vec::new();
    while let Some((at, k)) = body.iter().enumerate().find_map(|(i, s)| match s {
        Stmt::Mark(k, true) if parts.iter().any(|p| p.0 == *k) => Some((i, *k)),
        _ => None,
    }) {
        let off = parts.iter().find(|p| p.0 == k).map_or(0, |p| p.1);
        let mut make: Vec<Stmt> = body.drain(..=at).collect();
        make.pop();
        // An address it works out can be worked out again for what comes after.
        let again: Vec<Stmt> = make.iter().filter(|s| matches!(s, Stmt::Set(v, e) if settled(e) && uses(body, *v))).cloned().collect();
        body.splice(0..0, again.iter().cloned());
        let set: BTreeSet<Var> = assigned(&make).difference(&assigned(&again)).copied().collect();
        if set.iter().any(|v| uses(body, *v)) || make.iter().any(leaves) || out.iter().any(|(j, _)| *j == k) {
            return Err(k);
        }
        // `this` in the part's constructor is the part.
        each_expr_mut(&mut make, &mut |e| match e {
            Expr::This => *e = add(Expr::This, -i64::from(off)),
            Expr::Bin(Bin::Add | Bin::Sub, a, _) if matches!(&**a, Expr::Bin(Bin::Sub, x, _) if **x == Expr::This) => {
                let Expr::Bin(o, a, b) = e.clone() else { return };
                if let Expr::Num(c, _) = *b {
                    *e = add(*a, if o == Bin::Add { c } else { -c });
                }
            }
            _ => {}
        });
        out.push((k, make));
    }
    match parts.iter().find(|p| !out.iter().any(|o| o.0 == p.0)) {
        Some(p) => Err(p.0),
        None => Ok(out),
    }
}

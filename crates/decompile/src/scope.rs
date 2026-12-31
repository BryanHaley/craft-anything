//! From marks of where objects begin and end to objects: a declaration whose scope ends where the
//! original destroys it, an argument with a destructor, or a part of the class whose constructor
//! or destructor this is.

use crate::passed::ROOM;
use crate::raise::add;
use crate::tree::{Bin, Call, Expr, INT, RETURNED, Role, Slot, Source, Stmt, Ty, Var, Where, Who, Whole, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet};

/// The state of an object that has no place in the source, and why.
pub type Bad = (usize, &'static str);

/// Give every marked object its place in the source; the state of one that has none fails.
pub fn scopes(s: &mut Source, visual: bool) -> Result<(), Bad> {
    let mut body = std::mem::take(&mut s.body);
    let known: BTreeSet<usize> = s.things.keys().copied().collect();
    each_body_mut(&mut body, &mut |b| b.retain(|x| !matches!(x, Stmt::Mark(k, _) if !known.contains(k) && *k < ROOM)));
    let last = body.last().filter(|x| matches!(x, Stmt::Return(_))).cloned();
    let n = body.len();
    early(&mut body[..n - usize::from(last.is_some())], &last.unwrap_or(Stmt::Return(None)));
    each_body_mut(&mut body, &mut fall);
    if visual {
        each_body_mut(&mut body, &mut arguments_after);
    }
    let gotos = gotos(&body);
    // Arguments that keep the value they came with.
    let set = assigned(&body);
    let fixed: BTreeSet<Var> = s.params.iter().filter_map(|p| p.1).filter(|v| !set.contains(v)).collect();
    let slots: Vec<(usize, Var)> = s.things.iter().filter_map(|(k, t)| if let Where::Param(v) = t.at { Some((*k, v)) } else { None }).collect();
    for (k, v) in slots {
        if !from_start(&body, k) {
            // The compiler put a local where an argument was that nothing needs any more.
            let new = s.vars.len();
            s.vars.push(Slot { role: Role::Object(4), ty: INT });
            each_body_mut(&mut body, &mut |b| apart(b, k, v, new));
            if let Some(t) = s.things.get_mut(&k) {
                t.at = Where::Local(new);
            }
        }
    }
    let mut parts = Vec::new();
    for (k, t) in &s.things {
        match t.at {
            Where::Local(_) | Where::Placed(_) => {}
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
            return Err((twice(&parts), "two parts in one place"));
        }
        if parts.iter().all(|p| ends(p.0)) {
            if !s.params.is_empty() {
                return Err((parts[0].0, "a destructor with arguments"));
            }
            for (k, _) in &parts {
                whole(&mut body, *k, &gotos)?;
            }
            s.whole = Whole::Destructor;
            s.gives = None;
            no_result(&mut body);
        } else if let Some(p) = parts.iter().find(|p| ends(p.0)) {
            return Err((p.0, "some parts end here and some do not"));
        } else {
            let first = parts[0].0;
            let mut wrong = false;
            each_stmt(&body, &mut |x| wrong |= matches!(x, Stmt::Return(Some(e)) if *e != Expr::This));
            if wrong || !s.member {
                return Err((first, "a constructor that returns something else"));
            }
            if visual && !s.idle {
                base_made(&mut body, &parts);
            }
            let mut made = made(&mut body, &parts, &fixed)?;
            if visual {
                made.iter_mut().for_each(|m| unused(&mut m.1));
                unused(&mut body);
            }
            if let Some(k) = crate::many::alone(s, &made) {
                return Err((k, "its constructor is mixed with other work"));
            }
            // Before the function's body there are no locals yet to make a part with.
            for (k, m) in &made {
                let mut local = false;
                each_expr(m, &mut |e| {
                    local |= matches!(e, Expr::Local(v, _) if matches!(s.vars.get(*v).map(|v| &v.role), Some(Role::Object(_) | Role::Local)))
                });
                if local {
                    return Err((*k, "a part made with something local"));
                }
            }
            s.whole = Whole::Constructor(made);
            s.gives = None;
            no_result(&mut body);
        }
    }
    if visual {
        let locals: BTreeMap<usize, Var> = s.things.iter().filter_map(|(k, t)| if let Where::Local(v) = t.at { Some((*k, v)) } else { None }).collect();
        each_body_mut(&mut body, &mut |b| made_first(b, &locals));
        each_body_mut(&mut body, &mut |b| sooner(b, &locals));
        each_body_mut(&mut body, &mut |b| temporaries(b, s));
        // What it gives back is made in place, by a constructor that has another `this`.
        if !s.object {
            through(&mut body, &locals);
        }
        given_back(&mut body, &locals.values().copied().collect());
        if s.gives.is_some() && nothing_back(&mut body, s) {
            s.gives = None;
            no_result(&mut body);
        }
        let mut found = Vec::new();
        each_body_mut(&mut body, &mut |b| in_register(b, &locals, &mut s.vars, &mut found));
        s.mirrored = found;
    }
    each_body_mut(&mut body, &mut |b| temporaries(b, s));
    if visual {
        let whole = body.clone();
        each_body_mut(&mut body, &mut |b| tested(b, &whole, s));
    }
    if s.object
        && !s.things.is_empty()
        && let Some(Some(v)) = s.params.first().map(|p| p.1)
    {
        give(&mut body, v);
    }
    local(&mut body, s, &gotos, &fixed)?;
    for (k, t) in &s.things {
        if let Where::Local(v) = t.at
            && astray(&body, v, s)
        {
            return Err((*k, "used where it is not there"));
        }
    }
    s.body = body;
    Ok(())
}

/// The compiler reads what's in a new object before it notes that the object is there: it's there
/// from what makes it on.
fn sooner(b: &mut Vec<Stmt>, locals: &BTreeMap<usize, Var>) {
    for i in 1..b.len() {
        let Stmt::Mark(k, true) = b[i] else { continue };
        let Some(o) = locals.get(&k) else { continue };
        let reads = |s: &Stmt| matches!(s, Stmt::Set(..)) && count(std::slice::from_ref(s), |e| matches!(e, Expr::Call(_) | Expr::Made(..))) == 0;
        let from = b[..i].iter().rposition(|s| !reads(s)).map_or(0, |j| j + 1);
        // Only what looks into it needs it there.
        let looks = |s: &Stmt| touches(s, *o) && !hands_on(s, *o);
        if from > 0 && b[from..i].iter().any(looks) && b[from..i].iter().all(|s| looks(s) || !touches(s, *o)) && touches(&b[from - 1], *o) {
            let mark = b.remove(i);
            b.insert(from, mark);
        }
    }
}

/// An object that's noted only after an argument was made of it is there from the call that made it.
fn made_first(b: &mut Vec<Stmt>, locals: &BTreeMap<usize, Var>) {
    for i in 1..b.len() {
        let Stmt::Mark(k, true) = b[i] else { continue };
        let Some(o) = locals.get(&k) else { continue };
        let Some(room) = b[..i].iter().rposition(|s| matches!(s, Stmt::Mark(..)) || leaves(s)) else { continue };
        let makes_it = |s: &Stmt| matches!(s, Stmt::Do(Expr::Call(c)) if makes(c, *o));
        if matches!(b[room], Stmt::Mark(r, true) if r >= ROOM) && room > 0 && makes_it(&b[room - 1]) && b[room..i].iter().any(|s| hands_on(s, *o)) {
            let mark = b.remove(i);
            b.insert(room, mark);
        }
    }
}

/// A test of something worked out with an object there only for that: the object is gone before
/// either way goes on, and the test is written where it's worked out.
fn tested(b: &mut Vec<Stmt>, whole: &[Stmt], s: &Source) {
    let made = |e: &Expr| count(&[Stmt::Do(e.clone())], |x| matches!(x, Expr::Made(..))) > 0;
    let mut i = 0;
    while i < b.len() {
        i += 1;
        let Stmt::Set(v, e) = &b[i - 1] else { continue };
        let (v, e) = (*v, e.clone());
        if !made(&e) || count(whole, |x| *x == Expr::Var(v)) != 1 {
            continue;
        }
        // What's read since for nothing.
        let idle = |x: &Stmt| matches!(x, Stmt::Set(w, Expr::At(_, a)) if !uses(whole, *w) && !made(a) && count(&[Stmt::Do((**a).clone())], |x| matches!(x, Expr::Call(_))) == 0);
        let Some(to) = (i..b.len()).find(|j| !idle(&b[*j])) else { continue };
        let Stmt::If(test, ..) = &mut b[to] else { continue };
        let not = Expr::Var(v).opposite();
        if *test == not {
            *test = e.opposite();
        } else if matches!(test, Expr::Bin(Bin::Ne, x, n) if **x == Expr::Var(v) && matches!(**n, Expr::Num(0, _)))
            && matches!(s.vars.get(v), Some(Slot { ty: Ty::Int(1, _), .. }))
        {
            *test = e;
        } else if count(&[Stmt::Do(test.clone())], |x| *x == Expr::Var(v)) == 1 {
            test.each_mut(&mut |x| {
                if *x == Expr::Var(v) {
                    *x = e.clone();
                }
            });
        } else {
            continue;
        }
        b.drain(i - 1..to);
    }
}

/// Where an argument passed by value begins, right after what made an object that's noted later,
/// it begins after the note. The compiler saves where the argument is, which nothing reads.
fn arguments_after(b: &mut Vec<Stmt>) {
    let mut i = 0;
    while i + 1 < b.len() {
        if matches!(b[i], Stmt::Mark(r, true) if r >= ROOM) {
            if matches!(b[i + 1], Stmt::Mark(k, true) if k < ROOM) {
                b.swap(i, i + 1);
            } else if matches!(&b[i + 1], Stmt::Store(INT, Expr::Local(x, _), Expr::Local(y, 0), _) if x != y) {
                b.remove(i + 1);
                continue;
            }
        }
        i += 1;
    }
}

/// Whether what the function gives back is what a destructor gives back somewhere: nothing.
pub fn nothing_back(body: &mut Vec<Stmt>, s: &Source) -> bool {
    let destroys = |e: &Expr| {
        let mut e = e;
        while let Expr::Cast(_, x) = e {
            e = x;
        }
        matches!(e, Expr::Call(c) if matches!((&c.who, &c.args[..]), (Who::At { at, member: true, .. }, [Expr::Local(o, 0)])
            if s.things.values().any(|t| t.by == *at && t.at == Where::Local(*o))))
    };
    let mut found = BTreeSet::new();
    each_stmt(body, &mut |x| {
        if let Stmt::Set(v, e) = x
            && destroys(e)
        {
            found.insert(*v);
        }
    });
    let mut given = BTreeSet::new();
    each_stmt(body, &mut |x| {
        if let Stmt::Return(Some(e)) = x {
            e.each(&mut |e| {
                if let Expr::Var(v) = e {
                    given.insert(*v);
                }
            });
        }
    });
    // Or a byte in a word nothing has set the rest of.
    let (mut all, mut loose) = (0, 0);
    each_stmt(body, &mut |x| {
        if let Stmt::Return(Some(e)) = x {
            all += 1;
            loose += usize::from(matches!(e, Expr::Bin(Bin::Or, hi, _) if matches!(&**hi, Expr::Bin(Bin::Shl, x, _) if **x == Expr::num(0))));
        }
    });
    // Or part of a number that's kept whole.
    let mut whole = BTreeSet::new();
    each_stmt(body, &mut |x| {
        if let Stmt::Store(INT, _, Expr::Var(v), _) = x {
            whole.insert(*v);
        }
    });
    let mut part = false;
    each_stmt(body, &mut |x| part |= matches!(x, Stmt::Return(Some(Expr::Cast(Ty::Int(1, _), v))) if matches!(&**v, Expr::Var(v) if whole.contains(v))));
    let mut direct = false;
    each_stmt(body, &mut |x| direct |= matches!(x, Stmt::Return(Some(e)) if destroys(e)));
    if (found.is_empty() || !found.is_subset(&given)) && (all == 0 || loose < all) && !direct && !part {
        return false;
    }
    each_body_mut(body, &mut |b| {
        let mut i = 0;
        while i < b.len() {
            if matches!(&b[i], Stmt::Return(Some(e)) if destroys(e))
                && let Stmt::Return(Some(e)) = std::mem::replace(&mut b[i], Stmt::Return(None))
            {
                b.insert(i, Stmt::Do(e));
                i += 1;
            }
            i += 1;
        }
        for x in b {
            if matches!(x, Stmt::Set(v, e) if found.contains(v) && destroys(e))
                && let Stmt::Set(_, e) = std::mem::replace(x, Stmt::Break)
            {
                *x = Stmt::Do(e);
            }
        }
    });
    true
}

/// What a variable and a place in memory hold while an object is made: the same number, the same
/// value.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Held(Option<usize>, Option<usize>);

struct Holds<'a> {
    v: Var,
    place: &'a Expr,
    object: Var,
    /// Every value seen that's always the same.
    known: Vec<Expr>,
    /// How many others.
    others: usize,
}

impl Holds<'_> {
    fn new_value(&mut self) -> Option<usize> {
        self.others += 1;
        Some(1000 + self.others)
    }

    fn value(&mut self, e: &Expr, now: Held) -> Option<usize> {
        match e {
            Expr::Var(v) if *v == self.v => now.0,
            Expr::At(INT, p) if **p == *self.place => now.1,
            Expr::Num(..) | Expr::Global(_) => Some(self.known.iter().position(|k| k == e).unwrap_or_else(|| {
                self.known.push(e.clone());
                self.known.len() - 1
            })),
            _ => self.new_value(),
        }
    }

    fn list(&mut self, b: &[Stmt], mut now: Held) -> Option<Held> {
        for s in b {
            let one = std::slice::from_ref(s);
            let calls = count(one, |e| matches!(e, Expr::Call(_) | Expr::Made(..))) > 0;
            match s {
                Stmt::Set(v, e) if *v == self.v => {
                    now.0 = self.value(e, now);
                    if calls && touches(s, self.object) {
                        now.1 = None;
                    }
                }
                Stmt::Store(INT, at, e, _) if at == self.place && !calls => now.1 = self.value(e, now),
                Stmt::If(c, x, y) if count(&[Stmt::Do(c.clone())], |e| matches!(e, Expr::Call(_) | Expr::Made(..))) == 0 => {
                    let (x, y) = (self.list(x, now)?, self.list(y, now)?);
                    now = match (x, y) {
                        (x, y) if x == y => x,
                        (Held(Some(a), Some(b)), Held(Some(c), Some(d))) if a == b && c == d => {
                            let n = self.new_value();
                            Held(n, n)
                        }
                        (x, y) => Held(x.0.filter(|a| y.0 == Some(*a)), x.1.filter(|a| y.1 == Some(*a))),
                    };
                }
                Stmt::Set(..) | Stmt::Store(..) | Stmt::Do(_) => {
                    if calls && touches(s, self.object) || matches!(s, Stmt::Store(_, at, ..) if touches(&Stmt::Do(at.clone()), self.object)) {
                        now.1 = None;
                    }
                }
                _ => return None,
            }
        }
        Some(now)
    }
}

/// The compiler keeps in a register what it put in an object while making it, and goes on with
/// that. What comes after the object is there looks in the object.
fn in_register(b: &mut Vec<Stmt>, locals: &BTreeMap<usize, Var>, vars: &mut Vec<Slot>, found: &mut Vec<Var>) {
    let mut i = 0;
    while i < b.len() {
        let Stmt::Mark(k, true) = b[i] else {
            i += 1;
            continue;
        };
        i += 1;
        let Some(o) = locals.get(&k).copied() else { continue };
        let at = i - 1;
        // What makes the object, as far as it's all here.
        let start = b[..at].iter().rposition(|s| matches!(s, Stmt::Mark(..) | Stmt::Label(_) | Stmt::Scope(..)) || leaves(s)).map_or(0, |n| n + 1);
        let Some(first) = b[start..at].iter().position(|s| touches(s, o)).map(|n| n + start) else { continue };
        let mut stored: BTreeSet<(Var, i32)> = BTreeSet::new();
        each_stmt(&b[first..at], &mut |s| {
            if let Stmt::Store(INT, Expr::Local(x, c), Expr::Var(v), _) = s
                && *x == o
            {
                stored.insert((*v, *c));
            }
        });
        for (v, c) in stored {
            let Some(from) = b[start..at].iter().rposition(|s| matches!(s, Stmt::Set(w, _) if *w == v)).map(|n| n + start) else { continue };
            let after = count(&b[at..], |e| *e == Expr::Var(v)) > 0;
            if !after || vars.get(v).is_none_or(|s| s.role != Role::Local) {
                continue;
            }
            let place = Expr::Local(o, c);
            let mut holds = Holds { v, place: &place, object: o, known: Vec::new(), others: 0 };
            let same = holds.list(&b[first.min(from)..at], Held(None, None));
            if !matches!(same, Some(Held(Some(x), Some(y))) if x == y) {
                continue;
            }
            let new = vars.len();
            vars.push(vars[v].clone());
            let mut make: Vec<Stmt> = b[from..at].to_vec();
            crate::tree::each_body_mut(&mut make, &mut |l| {
                for s in l {
                    if let Stmt::Set(w, _) = s
                        && *w == v
                    {
                        *w = new;
                    }
                }
            });
            each_expr_mut(&mut make, &mut |e| {
                if *e == Expr::Var(v) {
                    *e = Expr::Var(new);
                }
            });
            // What it had last isn't needed any more.
            if let Some(n) = make.iter().rposition(|s| uses(std::slice::from_ref(s), new)) {
                for l in make[n].bodies_mut() {
                    while matches!(l.last(), Some(Stmt::Set(w, Expr::Num(..) | Expr::Global(_))) if *w == new) {
                        l.pop();
                    }
                }
            }
            b.splice(from..at, make);
            b.insert(at + 1, Stmt::Set(v, Expr::At(INT, Box::new(place))));
            found.push(v);
        }
    }
}

/// What's done with a new object through what the call that made it gave back, and never by its
/// own name, is done by a function of the object's, put in place.
fn through(body: &mut Vec<Stmt>, locals: &BTreeMap<usize, Var>) {
    let mut steps = 0;
    let mut used: BTreeMap<Var, usize> = BTreeMap::new();
    each_stmt(body, &mut |s| {
        if let Stmt::Then(k, _) = s {
            steps = steps.max(k + 1);
        }
        if let Stmt::Set(v, _) = s {
            *used.entry(*v).or_default() += 1;
        }
    });
    each_expr(body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *used.entry(*v).or_default() += 1;
        }
    });
    each_body_mut(body, &mut |b| {
        let mut i = 0;
        while i < b.len() {
            i += 1;
            let at = i - 1;
            let Stmt::Set(v, Expr::Call(c)) = &b[at] else { continue };
            let (v, c) = (*v, c.clone());
            let Some((k, o)) = locals.iter().find(|(_, o)| matches!(c.who, Who::At { .. }) && makes(&c, **o)).map(|(k, o)| (*k, *o)) else { continue };
            let Some(up) = b[at..].iter().position(|s| *s == Stmt::Mark(k, true)).map(|n| n + at) else { continue };
            let Some(down) = b[up..].iter().position(|s| *s == Stmt::Mark(k, false)).map(|n| n + up) else { continue };
            if !b[at + 1..up].iter().all(|s| matches!(s, Stmt::Set(..))) || c.args.iter().any(|a| uses(&[Stmt::Do(a.clone())], v)) {
                continue;
            }
            let mut inner: Vec<Stmt> = b[at + 1..down].iter().filter(|s| **s != Stmt::Mark(k, true)).cloned().collect();
            if inner.iter().any(|s| touches(s, o) || leaves(s)) || count(&inner, |e| matches!(e, Expr::Made(..))) > 0 {
                continue;
            }
            // Twice or more: what's used once is part of that expression.
            let times = count(&inner, |e| *e == Expr::Var(v));
            let all = |v: Var, list: &[Stmt]| {
                let mut n = count(list, |e| matches!(e, Expr::Var(w) | Expr::Local(w, _) if *w == v));
                each_stmt(list, &mut |s| n += usize::from(matches!(s, Stmt::Set(w, _) if *w == v)));
                n
            };
            if times < 2 || used.get(&v) != Some(&(times + 1)) || assigned(&inner).iter().any(|w| used.get(w) != Some(&all(*w, &inner))) {
                continue;
            }
            inside(&mut inner, |e| (*e == Expr::Var(v)).then_some(Expr::This));
            let mut c = c;
            if c.args.first() != Some(&Expr::Local(o, 0)) || !matches!(c.who, Who::At { member: true, .. }) {
                c.args.remove(room(&c).unwrap_or(0));
            } else if let Some(a) = c.args.first_mut() {
                *a = NEW;
            }
            let call = Call { who: Who::Then(steps), args: vec![Expr::Made(k, c)], gives: INT, varargs: false, returns: true, addr: 0 };
            b.splice(at..=down, [Stmt::Then(steps, inner), Stmt::Do(Expr::Call(Box::new(call)))]);
            steps += 1;
        }
    });
}

/// What a call gives back that makes an object is where the object is.
fn given_back(body: &mut Vec<Stmt>, locals: &BTreeSet<Var>) {
    let mut sets: BTreeMap<Var, usize> = BTreeMap::new();
    let mut found: BTreeMap<Var, Var> = BTreeMap::new();
    each_body_mut(body, &mut |b| {
        for (i, s) in b.iter().enumerate() {
            let Stmt::Set(v, e) = s else { continue };
            *sets.entry(*v).or_default() += 1;
            let Expr::Call(c) = e else { continue };
            // The room for what it hands back says it, before the object it's a member of.
            let there = room(c).and_then(|k| locals.iter().find(|o| c.args.get(k) == Some(&Expr::Local(**o, 0))));
            let Some(o) = there
                .or_else(|| locals.iter().find(|o| makes(c, **o)))
                .or_else(|| locals.iter().find(|o| (matches!(c.who, Who::Virtual(_)) && c.args.get(1) == Some(&Expr::Local(**o, 0)))))
            else {
                continue;
            };
            // Noted as there right after, but for what's only worked out.
            let noted = b[i + 1..].iter().find(|s| !matches!(s, Stmt::Set(..))).is_some_and(|s| matches!(s, Stmt::Mark(_, true)));
            if noted && !b[..i].iter().any(|s| touches(s, *o)) {
                found.insert(*v, *o);
            }
        }
    });
    found.retain(|v, _| sets.get(v) == Some(&1));
    if found.is_empty() {
        return;
    }
    each_body_mut(body, &mut |b| {
        for s in b {
            if matches!(s, Stmt::Set(v, _) if found.contains_key(v))
                && let Stmt::Set(_, e) = std::mem::replace(s, Stmt::Break)
            {
                *s = Stmt::Do(e);
            }
        }
    });
    crate::tree::each_expr_mut(body, &mut |e| {
        if let Expr::Var(v) = e
            && let Some(o) = found.get(v)
        {
            *e = Expr::Local(*o, 0);
        }
    });
}

/// Have the function be a constructor, if it only gives back its object.
pub fn constructs(s: &mut Source) -> bool {
    let mut wrong = false;
    each_stmt(&s.body, &mut |x| wrong |= matches!(x, Stmt::Return(Some(e)) if *e != Expr::This));
    if !wrong {
        s.gives = None;
        no_result(&mut s.body);
    }
    !wrong
}

/// Where a branch ends an object that was there before it, and nothing more is done, the source
/// returned: each return has the clean-up again.
fn early(list: &mut [Stmt], leave: &Stmt) {
    let Some(x) = list.last_mut() else { return };
    if !matches!(x, Stmt::If(..)) {
        return;
    }
    for b in x.bodies_mut() {
        early(b, leave);
        let tail = b.iter().rposition(|x| !matches!(x, Stmt::Mark(_, false) | Stmt::Set(..))).map_or(0, |i| i + 1);
        let ended = b[tail..].iter().any(|x| matches!(x, Stmt::Mark(k, false) if !b.contains(&Stmt::Mark(*k, true))));
        let plain = b[tail..].iter().all(|x| match x {
            Stmt::Set(_, e) => count(&[Stmt::Do(e.clone())], |e| matches!(e, Expr::At(..) | Expr::Call(_))) == 0,
            _ => true,
        });
        if !ended || !plain {
            continue;
        }
        let mut leave = leave.clone();
        if let (Some(Stmt::Set(v, e)), Stmt::Return(Some(r))) = (b.last(), &mut leave)
            && *r == Expr::Var(*v)
        {
            *r = e.clone();
            b.pop();
        }
        b.push(leave);
    }
}

/// Whether nothing comes after a list, or only what's at a label.
fn passes(list: &[Stmt], to: Option<u32>) -> bool {
    match list.last() {
        Some(Stmt::Return(_) | Stmt::Give(_) | Stmt::Break | Stmt::Continue) => true,
        Some(Stmt::Goto(l)) => Some(*l) == to || to.is_some(),
        Some(Stmt::If(_, a, b)) => passes(a, to) && passes(b, to),
        _ => false,
    }
}

fn drop_goto(list: &mut Vec<Stmt>, to: u32) {
    match list.last_mut() {
        Some(Stmt::Goto(l)) if *l == to => {
            list.pop();
        }
        Some(Stmt::If(_, a, b)) => {
            drop_goto(a, to);
            drop_goto(b, to);
        }
        _ => {}
    }
}

/// A branch that jumps into the start of the other only goes on after it, when the way that
/// doesn't jump leaves.
fn fall(list: &mut Vec<Stmt>) {
    let mut i = 0;
    while i < list.len() {
        if let Stmt::If(c, a, b) = &mut list[i] {
            if let Some(Stmt::Label(l)) = b.first()
                && passes(a, Some(*l))
            {
                drop_goto(a, *l);
                let rest = std::mem::take(b);
                list.splice(i + 1..i + 1, rest);
            } else if let Some(Stmt::Label(l)) = a.first()
                && passes(b, Some(*l))
            {
                drop_goto(b, *l);
                let rest = std::mem::replace(a, std::mem::take(b));
                *c = c.clone().opposite();
                list.splice(i + 1..i + 1, rest);
            }
        }
        i += 1;
    }
}

/// The part to leave out: one that shares its place with another, or isn't at a whole word.
fn twice(parts: &[(usize, i32)]) -> usize {
    let mut seen = BTreeSet::new();
    parts.iter().find(|p| !seen.insert(p.1) || p.1 < 0 || p.1 % 4 != 0).map_or(0, |p| p.0)
}

/// A function that first gives `this` a table of virtual functions is a constructor or destructor
/// of a class that has some: written as one, the compiler gives the object the table.
pub fn table(s: &mut Source, is: impl Fn(u32) -> bool) {
    if !s.member || s.object || s.fast || s.table.is_some() {
        return;
    }
    let clear = |x: &Stmt| {
        let mut ok = true;
        each_expr(std::slice::from_ref(x), &mut |x| ok &= !matches!(x, Expr::Call(..) | Expr::Made(..)));
        ok
    };
    // Built on a class with a destructor, which made its part first.
    let below = s.things.iter().find(|t| t.1.at == Where::Member(0)).map(|t| *t.0);
    if let Some(k) = below {
        return table_over(s, k, is);
    }
    // Its first part is made after it has its table.
    if s.idle
        && let Whole::Constructor(made) = &mut s.whole
        && let Some((k, list)) = made.first_mut()
        && let Some(Where::Member(off)) = s.things.get(k).map(|t| t.at)
        && let Some(Stmt::Store(_, to, Expr::Global(t), _)) = list.first()
        && *to == add(Expr::This, -i64::from(off))
        && is(*t)
    {
        s.table = Some(*t);
        list.remove(0);
        return;
    }
    // The compiler moves what's worked out from other places in front of it.
    let next = |from: usize| s.body.iter().skip(from).position(|x| !(matches!(x, Stmt::Set(..)) && clear(x))).map(|k| from + k);
    let Some(mut at) = next(0) else { return };
    // What a constructor calls on `this` before anything else is the constructor of its base.
    let mut base = None;
    if let Some(Stmt::Do(Expr::Call(c))) = s.body.get(at)
        && matches!(c.who, Who::At { member: true, .. })
        && c.args.first() == Some(&Expr::This)
        && !c.varargs
    {
        let mut known = true;
        for a in &c.args {
            each_expr(&[Stmt::Do(a.clone())], &mut |e| {
                known &= match e {
                    Expr::Var(v) | Expr::Local(v, _) => matches!(s.vars.get(*v).map(|v| &v.role), Some(Role::Param(_))),
                    Expr::Call(_) | Expr::Made(..) => false,
                    _ => true,
                }
            });
        }
        let Some(after) = next(at + 1).filter(|_| known) else { return };
        base = Some((at, (**c).clone()));
        at = after;
    }
    let Some(Stmt::Store(_, Expr::This, Expr::Global(t), _)) = s.body.get(at) else { return };
    let t = *t;
    if !is(t) {
        return;
    }
    if base.is_some() && s.whole == Whole::Destructor {
        return;
    }
    if s.whole == Whole::Plain {
        let (mut this, mut other, mut none) = (false, false, false);
        each_stmt(&s.body, &mut |x| match x {
            Stmt::Return(Some(e)) if *e == Expr::This => this = true,
            Stmt::Return(Some(_)) => other = true,
            Stmt::Return(None) => none = true,
            _ => {}
        });
        s.whole = if this && !other && !none {
            Whole::Constructor(Vec::new())
        } else if base.is_none() && !this && !other && s.params.is_empty() {
            Whole::Destructor
        } else {
            return;
        };
        s.gives = None;
        no_result(&mut s.body);
    }
    s.body.remove(at);
    s.table = Some(t);
    if let Some((at, c)) = base {
        s.body.remove(at);
        s.base = Some(c);
    }
}

/// The same where part `k`, at the start of the object, is of the class it's built on.
fn table_over(s: &mut Source, k: usize, is: impl Fn(u32) -> bool) {
    let given = |list: &[Stmt], off: i64| {
        // The compiler does other plain work sooner where it can.
        let table = |x: &Stmt| matches!(x, Stmt::Store(_, to, Expr::Global(t), _) if *to == add(Expr::This, -off) && is(*t));
        let at = list.iter().position(|x| table(x) || !matches!(x, Stmt::Set(..) | Stmt::Store(..)))?;
        let mut clear = true;
        each_expr(&list[..at], &mut |x| clear &= !matches!(x, Expr::Call(..) | Expr::Made(..)));
        match &list[at] {
            Stmt::Store(_, to, Expr::Global(t), _) if clear && *to == add(Expr::This, -off) && is(*t) => Some((at, *t)),
            _ => None,
        }
    };
    let offset = |k: &usize| if let Some(Where::Member(o)) = s.things.get(k).map(|t| t.at) { i64::from(o) } else { 0 };
    let list = match &s.whole {
        Whole::Plain => return,
        Whole::Destructor => None,
        // It's given right after that part is made.
        Whole::Constructor(made) if made.is_empty() => None,
        Whole::Constructor(made) => {
            if made.first().map(|m| m.0) != Some(k) {
                return;
            }
            made.get(1).map(|m| (offset(&m.0), m.1.clone()))
        }
    };
    let found = match &list {
        Some((off, list)) => given(list, *off),
        None => given(&s.body, 0),
    };
    let Some((at, t)) = found else { return };
    match &mut s.whole {
        Whole::Constructor(made) if list.is_some() => {
            made[1].1.remove(at);
        }
        _ => {
            s.body.remove(at);
        }
    }
    s.table = Some(t);
}

/// Memory asked for, and an object made in it when there is any, is a `new`: only where a state
/// gives the memory back. How many there were.
pub fn allocations(body: &mut Vec<Stmt>, size_of: &dyn Fn(&Expr) -> Option<Var>) -> usize {
    let mut n = 0;
    each_body_mut(body, &mut |b| {
        let mut i = 0;
        while i < b.len() {
            if allocation(b, i, size_of).is_some() {
                n += 1;
                i = 0;
                continue;
            }
            i += 1;
        }
    });
    n
}

fn allocation(b: &mut Vec<Stmt>, i: usize, tested: &dyn Fn(&Expr) -> Option<Var>) -> Option<()> {
    let Stmt::If(c, yes, no) = &b[i] else { return None };
    let (p, some) = match c {
        Expr::Bin(o @ (Bin::Eq | Bin::Ne), a, z) if matches!(**z, Expr::Num(0, _)) => (tested(a)?, *o == Bin::Ne),
        _ => return None,
    };
    let (make, none) = if some { (yes, no) } else { (no, yes) };
    let (last, before) = make.split_last()?;
    let zero = |s: &Stmt, v: Var| matches!(s, Stmt::Set(w, Expr::Num(0, _)) if *w == v);
    let none_back = |s: Option<&Stmt>| matches!(s, Some(Stmt::Return(Some(Expr::Num(0, _)))));
    let (into, call) = match last {
        Stmt::Set(v, e) => (Into::Var(*v), e),
        // The object is where the memory was.
        Stmt::Do(e) if matches!(none.as_slice(), [s] if zero(s, p)) => (Into::Var(p), e),
        Stmt::Do(e) => (Into::Nothing, e),
        Stmt::Return(Some(e)) if none.is_empty() && none_back(b.get(i + 1)) || matches!(none.as_slice(), [s] if none_back(Some(s))) => {
            (Into::Back(none.is_empty()), e)
        }
        Stmt::Store(t, at, e, n) if matches!(none.as_slice(), [Stmt::Store(u, to, Expr::Num(0, _), _)] if t == u && at == to) => {
            (Into::Place(*t, at.clone(), *n), e)
        }
        _ => return None,
    };
    let call = match call {
        Expr::Cast(_, x) => &**x,
        x => x,
    };
    let Expr::Call(call) = call else { return None };
    let Who::At { at, member: true, .. } = call.who else { return None };
    if tested(call.args.first()?)? != p {
        return None;
    }
    // What's worked out for the constructor becomes its arguments.
    let mut args: Vec<Stmt> = call.args.iter().skip(1).map(|a| Stmt::Do(a.clone())).collect();
    let mut passed = Vec::new();
    for s in before.iter().rev() {
        if matches!(s, Stmt::Pass(..)) && !uses(std::slice::from_ref(s), p) {
            passed.insert(0, s.clone());
            continue;
        }
        let Stmt::Set(v, e) = s else { return None };
        if count(&args, |x| *x == Expr::Var(*v)) != 1 || uses(&b[i + 1..], *v) {
            return None;
        }
        each_expr_mut(&mut args, &mut |x| {
            if *x == Expr::Var(*v) {
                *x = e.clone();
            }
        });
    }
    if uses(&args, p) || !matches!(into, Into::Var(v) if v == p) && uses(&b[i + 1..], p) {
        return None;
    }
    // The compiler saves where the memory is for the clean-up, or has it where the object goes.
    let mut gone = Vec::new();
    let mut k = i;
    while k > 0 {
        let saves = match &b[k - 1] {
            Stmt::Store(INT, Expr::Local(..), Expr::Var(v), _) => *v == p,
            Stmt::Set(w, Expr::Var(v)) => *v == p && matches!(into, Into::Var(x) if x == *w) && *w != p,
            _ => false,
        };
        if !saves {
            break;
        }
        k -= 1;
        gone.push(k);
    }
    // The memory, and nothing in place of the object when there's none.
    let k = b[..k].iter().rposition(|s| uses(std::slice::from_ref(s), p))?;
    let Stmt::Set(_, Expr::Call(from)) = &b[k] else { return None };
    let (Who::At { at: by, member: false, .. }, [Expr::Num(size, _)]) = (&from.who, from.args.as_slice()) else { return None };
    gone.push(k);
    match (&into, none.as_slice()) {
        (Into::Nothing, []) | (Into::Place(..), _) => {}
        (Into::Back(after), _) => gone.extend(after.then_some(i + 1)),
        (Into::Var(v), [s]) if zero(s, *v) => {}
        (Into::Var(v), []) if *v == p => {}
        (Into::Var(v), []) => {
            let v = *v;
            let z = b[..i].iter().rposition(|s| uses(std::slice::from_ref(s), v))?;
            if !zero(&b[z], v) {
                return None;
            }
            gone.push(z);
        }
        _ => return None,
    }
    let args: Vec<Expr> = args.into_iter().filter_map(|s| if let Stmt::Do(e) = s { Some(e) } else { None }).collect();
    let who = Who::New { at, size: u32::try_from(*size).ok()?, from: *by };
    let made = Expr::Call(Box::new(Call { who, args, gives: INT, varargs: false, returns: true, addr: from.addr }));
    b[i] = match into {
        Into::Nothing => Stmt::Do(made),
        Into::Var(v) => Stmt::Set(v, made),
        Into::Back(_) => Stmt::Return(Some(made)),
        Into::Place(t, at, n) => Stmt::Store(t, at, made, n),
    };
    let before = gone.iter().filter(|k| **k < i).count();
    gone.sort_unstable();
    for k in gone.into_iter().rev() {
        b.remove(k);
    }
    b.splice(i - before..i - before, passed);
    Some(())
}

/// Where a `new` object goes.
enum Into {
    Nothing,
    Var(Var),
    /// Given back; whether the nothing in its place is after the test.
    Back(bool),
    Place(Ty, Expr, u32),
}

/// What's done with a new object the compiler may do apart for there being none, with nothing in
/// its place; and ways that end with nothing may share that. Each is put back.
pub fn one_way(body: &mut Vec<Stmt>) {
    each_body_mut(body, &mut |b| {
        for s in b {
            own_nothing(s);
        }
    });
    let mut gone = BTreeSet::new();
    let left = gotos(body);
    each_stmt(body, &mut |s| {
        if let Stmt::Label(l) = s
            && !left.contains_key(l)
        {
            gone.insert(*l);
        }
    });
    each_body_mut(body, &mut |b| b.retain(|s| !matches!(s, Stmt::Label(l) if gone.contains(l))));
    twice_done(body, true);
}

/// Ends of a statement's ways that go to where another ends with nothing for a variable.
fn own_nothing(s: &mut Stmt) {
    fn ends<'a>(s: &'a mut Stmt, out: &mut Vec<&'a mut Vec<Stmt>>) {
        let Stmt::If(_, x, y) = s else { return };
        for b in [x, y] {
            if matches!(b.last(), Some(Stmt::If(..))) {
                if let Some(s) = b.last_mut() {
                    ends(s, out);
                }
            } else {
                out.push(b);
            }
        }
    }
    let mut all = Vec::new();
    ends(s, &mut all);
    let shared: Vec<(u32, Stmt)> = all
        .iter()
        .filter_map(|b| match &b[..] {
            [.., Stmt::Label(l), s @ Stmt::Set(_, Expr::Num(0, _))] => Some((*l, s.clone())),
            _ => None,
        })
        .collect();
    for b in all {
        if let Some(Stmt::Goto(l)) = b.last()
            && let Some((_, s)) = shared.iter().find(|x| x.0 == *l)
        {
            b.pop();
            b.push(s.clone());
        }
    }
}

/// `last`: whether the function ends where the list does.
fn twice_done(b: &mut Vec<Stmt>, last: bool) {
    // Nothing looks at what's set last of all.
    while last && matches!(b.last(), Some(Stmt::Set(_, Expr::Num(..) | Expr::Var(_)))) {
        b.pop();
    }
    for i in (0..b.len()).rev() {
        let ends = last && b[i + 1..].iter().all(|s| matches!(s, Stmt::Return(None)));
        if let Stmt::If(Expr::Bin(Bin::Ne, p, z), yes, no) = &b[i]
            && matches!(**z, Expr::Num(0, _))
            && no.is_empty()
            && let Expr::Var(p) = if let Expr::Cast(_, x) = &**p { &**x } else { &**p }
            && let Some(at) = yes.iter().position(
                |s| matches!(s, Stmt::Set(_, Expr::Call(c)) if matches!(c.who, Who::At { member: true, .. }) && c.args.first() == Some(&Expr::Var(*p))),
            )
            && let Stmt::Set(w, _) = &yes[at]
        {
            let w = *w;
            let mut after = yes[at + 1..].to_vec();
            if last && matches!(after.last(), Some(Stmt::Return(None))) {
                after.pop();
            }
            let mut there = b[i + 1..].to_vec();
            if last && matches!(there.last(), Some(Stmt::Return(None))) {
                there.pop();
            }
            let mut none = after.clone();
            each_expr_mut(&mut none, &mut |e| {
                if *e == Expr::Var(w) {
                    *e = Expr::num(0);
                }
            });
            let same = |a: &Stmt, b: &Stmt| match (a, b) {
                (Stmt::Store(t, x, y, _), Stmt::Store(u, p, q, _)) => t == u && x == p && y == q,
                (a, b) => a == b,
            };
            if !after.is_empty() && none.len() == there.len() && none.iter().zip(&there).all(|(a, b)| same(a, b)) {
                b.truncate(i + 1);
                if let Stmt::If(_, yes, no) = &mut b[i] {
                    yes.truncate(at + 1);
                    no.push(Stmt::Set(w, Expr::num(0)));
                }
                b.extend(after);
                return twice_done(b, last);
            }
        }
        if let Stmt::If(_, x, y) = &mut b[i] {
            twice_done(x, ends);
            twice_done(y, ends);
        } else {
            for x in b[i].bodies_mut() {
                twice_done(x, false);
            }
        }
    }
}

/// The work done on an object only where its place isn't nothing, as `new` with a place does: that
/// becomes the object's constructor. The variable with the place.
pub fn placement(body: &mut Vec<Stmt>, k: usize) -> Option<(Var, u32)> {
    let mut found = None;
    each_body_mut(body, &mut |b| {
        for i in 0..b.len() {
            if found.is_some() {
                return;
            }
            let Stmt::If(Expr::Bin(Bin::Ne, p, z), make, none) = &b[i] else { continue };
            let p = if let Expr::Cast(_, x) = &**p { x } else { p };
            let (Expr::Var(v), true, true) = (&**p, matches!(**z, Expr::Num(0, _)), none.is_empty()) else { continue };
            let v = *v;
            let (mut own, mut away) = (false, false);
            each_expr(make, &mut |e| own |= *e == Expr::This || matches!(e, Expr::Local(..)));
            each_stmt(make, &mut |x| away |= leaves(x) || matches!(x, Stmt::Mark(..) | Stmt::Label(_) | Stmt::Scope(..)));
            let set = assigned(make);
            if own || away || set.contains(&v) || set.iter().any(|x| uses(&b[i + 1..], *x) || uses(&b[..i], *x)) || !uses(make, v) {
                continue;
            }
            let mut make = make.clone();
            each_expr_mut(&mut make, &mut |e| {
                if *e == Expr::Var(v) {
                    *e = Expr::This;
                }
            });
            b[i] = Stmt::Scope(k, make, Vec::new());
            found = Some((v, 0));
        }
    });
    found
}

pub fn no_result(body: &mut Vec<Stmt>) {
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

/// Whether an object is there before the function does anything.
fn from_start(body: &[Stmt], k: usize) -> bool {
    let at = body.iter().position(|s| *s == Stmt::Mark(k, true));
    at.is_some_and(|at| body[..at].iter().all(|s| matches!(s, Stmt::Mark(..) | Stmt::Store(..) | Stmt::Set(..))))
}

/// Objects made in the one expression that uses them: those a call takes by value were made before
/// them. What's in each scope becomes one statement; `false` when that can't be.
pub fn chained(s: &mut Source, which: &BTreeSet<usize>) -> bool {
    let mut body = std::mem::take(&mut s.body);
    let mut left = which.clone();
    let mut steps = 0;
    each_stmt(&body, &mut |s| {
        if let Stmt::Then(k, _) = s {
            steps = steps.max(k + 1);
        }
    });
    let mut also = BTreeSet::new();
    each_body_mut(&mut body, &mut |list| {
        let mut i = 0;
        while i < list.len() {
            // One around such a statement, handed back by a call in it.
            if let Stmt::Scope(k, make, inner) = &list[i]
                && !which.contains(k)
                && make.is_empty()
                && inner.iter().any(|x| matches!(x, Stmt::Pass(..)))
                && let Some(Where::Local(object)) = s.things.get(k).map(|t| t.at)
                && let [first @ .., last] = &inner[..]
                && first.iter().all(|x| matches!(x, Stmt::Pass(..) | Stmt::Then(..)))
                && matches!(last, Stmt::Do(_) | Stmt::Scope(..))
                && count(inner, |e| matches!(e, Expr::Local(v, _) if *v == object)) == 1
            {
                let (k, mut inner) = (*k, inner.clone());
                if inner.iter_mut().any(|x| given(x, k, object)) {
                    let n = inner.len();
                    list.splice(i..=i, inner);
                    also.insert(k);
                    i += n;
                    continue;
                }
            }
            if let Stmt::Scope(k, make, inner) = &list[i]
                && which.contains(k)
                && let Some(Where::Local(object)) = s.things.get(k).map(|t| t.at)
                && let Some((mut before, last)) = single(inner, object, &mut steps)
                && let set = assigned(inner)
                && !set.iter().any(|v| uses(&list[i + 1..], *v) && !matches!(&last, Stmt::Set(w, _) if w == v))
            {
                let k = *k;
                let make = make.clone();
                left.remove(&k);
                before.push(last);
                // One that a call hands back is what that call gives.
                if !make.is_empty() || !before.iter_mut().any(|x| given(x, k, object)) {
                    let last = before.pop();
                    before.push(Stmt::Scope(k, make, last.into_iter().collect()));
                }
                let n = before.len();
                list.splice(i..=i, before);
                i += n;
                continue;
            }
            i += 1;
        }
    });
    s.body = body;
    for k in which.iter().chain(&also) {
        if let Some(t) = s.things.get_mut(k) {
            t.inline = true;
        }
    }
    left.is_empty()
}

/// Take the call that makes an object as giving it.
fn given(x: &mut Stmt, k: usize, o: Var) -> bool {
    let mut done = false;
    for e in x.exprs_mut() {
        let whole = e.clone();
        e.each_mut(&mut |x| {
            if let Expr::Call(c) = x
                && makes(c, o)
                && Expr::Call(c.clone()) != whole
                && c.args.first() != Some(&Expr::Local(o, 0))
            {
                let mut c = c.clone();
                c.args.remove(room(&c).unwrap_or(0));
                *x = Expr::Made(k, c);
                done = true;
            }
        });
    }
    done || x.bodies_mut().into_iter().any(|b| b.iter_mut().any(|x| given(x, k, o)))
}

/// What's done while an object is there as one statement that has it once: what goes in front of its
/// scope, and the statement.
fn single(inner: &[Stmt], object: Var, steps: &mut usize) -> Option<(Vec<Stmt>, Stmt)> {
    let (mut before, mut list): (Vec<Stmt>, Vec<Stmt>) = inner.iter().cloned().partition(|x| matches!(x, Stmt::Pass(..) | Stmt::Then(..)));
    let of = |e: &Expr| matches!(e, Expr::Local(v, _) if *v == object);
    let plain = |x: &Stmt| matches!(x, Stmt::Do(_) | Stmt::Set(..) | Stmt::Store(..));
    // Places in a value have it itself.
    while let Some(at) = list
        .iter()
        .position(|x| matches!(x, Stmt::Set(_, e) if count(&[Stmt::Do(e.clone())], |e| matches!(e, Expr::At(..) | Expr::Call(_) | Expr::Made(..))) == 0))
    {
        let Stmt::Set(v, e) = list.remove(at) else { return None };
        if assigned(&list).contains(&v) || uses(&before, v) || count(&[Stmt::Do(e.clone())], |x| *x == Expr::Var(v)) > 0 {
            return None;
        }
        each_expr_mut(&mut list, &mut |x| {
            if *x == Expr::Var(v) {
                *x = e.clone();
            }
        });
    }
    let mut more = Vec::new();
    while list.len() > 1 && plain(&list[0]) && !matches!(list[0], Stmt::Set(..)) && count(&list[..1], of) > 0 && count(&list[1..], of) > 0 {
        more.push(list.remove(0));
    }
    // What's done with it first gives it on.
    if !more.is_empty() {
        inside(&mut more, |e| if let Expr::Local(v, c) = e { (*v == object).then(|| add(Expr::This, i64::from(*c))) } else { None });
        if count(&list, of) != 1 || count(&before, of) > 0 {
            return None;
        }
        let value = then(steps, &mut before, more, Expr::Local(object, 0));
        each_expr_mut(&mut list, &mut |x| {
            if let Expr::Local(v, c) = x
                && *v == object
            {
                *x = add(value.clone(), i64::from(*c));
            }
        });
    }
    while list.len() > 1 {
        let Stmt::Set(v, value @ Expr::Call(_)) = list.remove(0) else { return None };
        let used = |x: &Stmt| count(std::slice::from_ref(x), |e| *e == Expr::Var(v));
        let last = list.iter().rposition(|x| used(x) > 0)?;
        if used(&list[last]) != 1
            || !list[..last].iter().all(|x| used(x) > 0 && matches!(x, Stmt::Do(_) | Stmt::Store(..)))
            || assigned(&list).contains(&v)
            || uses(&before, v)
        {
            return None;
        }
        let mut done: Vec<Stmt> = list.drain(..last).collect();
        let value = if done.is_empty() {
            value
        } else {
            inside(&mut done, |e| (*e == Expr::Var(v)).then_some(Expr::This));
            then(steps, &mut before, done, value)
        };
        each_expr_mut(&mut list, &mut |x| {
            if *x == Expr::Var(v) {
                *x = value.clone();
            }
        });
    }
    let last = list.pop()?;
    let one = matches!(last, Stmt::Do(_) | Stmt::Set(..) | Stmt::Scope(..));
    let all = count(std::slice::from_ref(&last), of) + count(&before, of);
    (one && all == 1).then_some((before, last))
}

/// A value with something done with it first.
fn then(steps: &mut usize, before: &mut Vec<Stmt>, done: Vec<Stmt>, value: Expr) -> Expr {
    before.push(Stmt::Then(*steps, done));
    *steps += 1;
    Expr::Call(Box::new(Call { who: Who::Then(*steps - 1), args: vec![value], gives: INT, varargs: false, returns: true, addr: 0 }))
}

/// Give an object a variable of its own from where it's made.
fn apart(list: &mut [Stmt], k: usize, old: Var, new: Var) {
    let Some(up) = list.iter().position(|s| *s == Stmt::Mark(k, true)) else { return };
    // What made it had its address; what came after may only have read it.
    let made = list[..up].iter().rposition(|s| hands_on(s, old)).map(|last| {
        // Something may have been done with it before the compiler noted that it's there.
        let since = list[..last].iter().rposition(|s| leaves(s) && !matches!(s, Stmt::Mark(r, _) if *r >= ROOM)).map_or(0, |i| i + 1);
        (since..last).find(|i| list[*i].bodies().is_empty() && hands_on(&list[*i], old)).unwrap_or(last)
    });
    let mut from = made.or_else(|| list[..up].iter().rposition(|s| touches(s, old))).unwrap_or(up);
    while from > 0 && touches(&list[from - 1], old) && list[from - 1].bodies().is_empty() {
        from -= 1;
    }
    let to = list.iter().rposition(|s| *s == Stmt::Mark(k, false)).filter(|t| *t > up).unwrap_or(list.len());
    let mut part = list[from..to].to_vec();
    // Until something is put in the object, what's read there is still the argument.
    let mut first = true;
    for s in &mut part {
        let puts = first && (hands_on(s, old) || matches!(s, Stmt::Store(_, Expr::Local(v, _), ..) if *v == old) || !s.bodies().is_empty());
        let keeps = first && s.bodies().is_empty();
        let mut one = vec![std::mem::replace(s, Stmt::Break)];
        each_expr_mut(&mut one, &mut |e| match e {
            Expr::Local(v, _) if *v == old => *v = new,
            Expr::At(_, a) if keeps => {
                if let Expr::Local(v, _) = &mut **a
                    && *v == new
                {
                    *v = old;
                }
            }
            _ => {}
        });
        *s = one.swap_remove(0);
        first &= !puts;
    }
    list[from..to].clone_from_slice(&part);
}

/// An object that lives as long as the function runs.
fn whole(body: &mut Vec<Stmt>, k: usize, gotos: &BTreeMap<u32, usize>) -> Result<(), Bad> {
    let at = body.iter().position(|s| *s == Stmt::Mark(k, true)).ok_or((k, "it never begins"))?;
    if body[..at].iter().any(|s| !matches!(s, Stmt::Mark(..) | Stmt::Store(..) | Stmt::Set(..))) {
        return Err((k, "things are done before it begins"));
    }
    let mut r = Run { k, ..Run::default() };
    let end = r.list(&body[at + 1..], true, true)?;
    if end == Some(true) || !r.jumps_stay(&body[at + 1..], gotos) {
        return Err((k, "a jump goes into or out of its life"));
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
    fn list(&mut self, list: &[Stmt], mut alive: bool, last: bool) -> Result<Option<bool>, Bad> {
        let mut on = true;
        let mut leaving = false;
        for s in list {
            leaving |= matches!(s, Stmt::Give(_) | Stmt::Return(Some(Expr::Made(RETURNED, _))));
            if !on {
                if let Stmt::Label(l) = s {
                    alive = self.jumps.iter().find(|j| j.0 == *l).ok_or((self.k, "a jump leads to where it is not known"))?.1;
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
        if leaving && alive {
            return Err((self.k, "a return without its end"));
        }
        Ok((on && !leaving).then_some(alive))
    }

    fn one(&mut self, s: &Stmt, alive: bool, last: bool) -> Result<Option<bool>, Bad> {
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
                return Err((k, "something is done after its end"));
            }
        }
        match s {
            Stmt::Mark(j, up) if *j == k => {
                if *up || !alive {
                    return Err((k, "it ends twice"));
                }
                Ok(Some(false))
            }
            // What comes after a return on the page is done before it leaves.
            Stmt::Give(_) | Stmt::Return(Some(Expr::Made(RETURNED, _))) => Ok(Some(alive)),
            Stmt::Return(_) => {
                if alive {
                    Err((k, "a return without its end"))
                } else {
                    Ok(None)
                }
            }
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
                        return Err((k, "loops and it do not nest"));
                    }
                    *at = Some(alive);
                    Ok(None)
                }
                None => {
                    if alive {
                        Err((k, "a break without its end"))
                    } else {
                        Ok(None)
                    }
                }
            },
            Stmt::Continue => {
                if self.around.iter().any(|a| a.0) == alive {
                    Ok(None)
                } else {
                    Err((k, "a loop goes round without its end"))
                }
            }
            Stmt::If(_, a, b) => {
                let (x, y) = (self.list(a, alive, true)?, self.list(b, alive, true)?);
                match (x, y) {
                    (Some(x), Some(y)) if x != y => Err((k, "it ends on one way only")),
                    (x, y) => Ok(x.or(y)),
                }
            }
            Stmt::Loop(_, _, b) => {
                self.around.push((true, None));
                let end = self.list(b, alive, true)?;
                let out = self.around.pop().and_then(|a| a.1);
                if end.is_some_and(|e| e != alive) || out.is_some_and(|o| o != alive) {
                    return Err((k, "it ends inside a loop"));
                }
                Ok(Some(alive))
            }
            Stmt::Switch(_, cases) => {
                self.around.push((false, None));
                let mut end = None;
                let mut from = None;
                for c in cases {
                    if from.is_some_and(|f| f != alive) {
                        return Err((k, "it ends in one case only"));
                    }
                    from = self.list(&c.body, alive, true)?;
                    end = from.or(end);
                }
                let out = self.around.pop().and_then(|a| a.1);
                let rest = (!cases.iter().any(|c| c.default)).then_some(alive);
                let all: BTreeSet<bool> = [from, out, rest].into_iter().flatten().collect();
                let _ = end;
                if all.len() > 1 { Err((k, "it ends in one case only")) } else { Ok(all.first().copied()) }
            }
            Stmt::Scope(_, make, body) => {
                let a = self.list(make, alive, true)?.ok_or((k, "its constructor does not end"))?;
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
fn local(list: &mut Vec<Stmt>, s: &Source, gotos: &BTreeMap<u32, usize>, fixed: &BTreeSet<Var>) -> Result<(), Bad> {
    while let Some((at, k)) = list.iter().enumerate().find_map(|(i, x)| if let Stmt::Mark(k, true) = x { Some((i, *k)).filter(|x| x.1 < ROOM) } else { None }) {
        let Some(Where::Local(object)) = s.things.get(&k).map(|t| t.at) else { return Err((k, "not a local")) };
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
            return Err((k, "no end found, or a jump across it"));
        }
        // Leave out what comes after a way out that the object doesn't reach.
        let mut inner: Vec<Stmt> = list.drain(at..end).collect();
        forget(&mut inner, k);
        let mut from = beginning(list, at, object, &inner, &list[at..], fixed);
        // What's done between its making and its beginning, and isn't about it, comes after.
        let last = list[from..at].iter().rposition(|x| touches(x, object)).map_or(from, |i| from + i + 1);
        let mut make: Vec<Stmt> = list.drain(from..at).collect();
        inner.splice(0..0, make.drain(last - from..));
        let kept: Vec<Stmt> =
            make.iter().filter(|s| matches!(s, Stmt::Set(v, e) if settled(e, fixed) && (uses(&inner, *v) || uses(&list[from..], *v)))).cloned().collect();
        for s in kept {
            // A place in the object is there no sooner than the object.
            if let Stmt::Set(v, _) = &s
                && touches(&s, object)
                && !uses(&list[from..], *v)
            {
                if count(&make, |e| *e == Expr::Var(*v)) == 0 {
                    make.retain(|x| *x != s);
                }
                inner.insert(0, s);
                continue;
            }
            list.insert(from, s);
            from += 1;
        }
        inside(&mut make, |e| {
            if let Expr::Local(v, c) = e
                && *v == object
            {
                Some(add(Expr::This, i64::from(*c)))
            } else {
                None
            }
        });
        local(&mut inner, s, gotos, fixed)?;
        list.insert(from, Stmt::Scope(k, make, inner));
    }
    for x in list {
        if matches!(x, Stmt::Mark(k, false) if s.things.contains_key(k)) {
            let Stmt::Mark(k, _) = x else { continue };
            return Err((*k, "an end without a beginning"));
        }
        if matches!(x, Stmt::Scope(..)) {
            continue;
        }
        for b in x.bodies_mut() {
            local(b, s, gotos, fixed)?;
        }
    }
    Ok(())
}

/// The object a constructor in an expression makes.
pub const NEW: Expr = Expr::Num(0, Ty::Void);

/// The place among a call's arguments of the one that says where to put what it hands back.
fn room(c: &Call) -> Option<usize> {
    match c.who {
        Who::At { member, fast: false, .. } => Some(usize::from(member)),
        Who::Virtual(_) => Some(1),
        _ => None,
    }
}

/// Whether a call makes the object in a variable: as what it hands back, or as its constructor.
fn makes(c: &Call, o: Var) -> bool {
    let place = Expr::Local(o, 0);
    room(c).is_some_and(|k| c.args.get(k) == Some(&place)) || matches!(c.who, Who::At { member: true, .. }) && c.args.first() == Some(&place)
}

fn count(list: &[Stmt], f: impl Fn(&Expr) -> bool) -> usize {
    let mut n = 0;
    each_expr(list, &mut |e| n += usize::from(f(e)));
    n
}

/// Objects that are there for one statement only, used through what the call that made them gave:
/// parts of that statement's expression.
fn temporaries(list: &mut Vec<Stmt>, s: &Source) {
    let mut i = 0;
    while i < list.len() {
        let mut ends = Vec::new();
        while let Some(Stmt::Mark(k, false)) = list.get(i + 1 + ends.len()) {
            ends.push(*k);
        }
        if ends.is_empty() || matches!(list[i], Stmt::Mark(..)) {
            i += 1;
            continue;
        }
        for k in ends {
            let Some(Where::Local(o)) = s.things.get(&k).map(|t| t.at) else { continue };
            if !list[..i].contains(&Stmt::Mark(k, true)) {
                continue;
            }
            let Some(down) = list.iter().skip(i).position(|x| *x == Stmt::Mark(k, false)).map(|d| d + i) else { continue };
            // Take in what was worked out just before for this statement.
            let mut trial = list[..=i].to_vec();
            let mut at = i;
            let mut m = i;
            while m > 0 && count(&trial[at..=at], |e| matches!(e, Expr::Local(v, _) if *v == o)) == 0 {
                m -= 1;
                match &trial[m] {
                    Stmt::Mark(_, true) => {}
                    Stmt::Set(v, e) => {
                        let (v, e) = (*v, e.clone());
                        let used = |x: &Expr| *x == Expr::Var(v);
                        if count(&trial[at..=at], used) != 1 || uses(&list[i + 1..], v) || !matches!(e, Expr::Call(_)) {
                            break;
                        }
                        for x in trial[at].exprs_mut() {
                            x.each_mut(&mut |x| {
                                if *x == Expr::Var(v) {
                                    *x = e.clone();
                                }
                            });
                        }
                        trial.remove(m);
                        at -= 1;
                    }
                    _ => break,
                }
            }
            let used = |e: &Expr| matches!(e, Expr::Local(v, _) if *v == o);
            if count(&trial[at..=at], used) != 1 || !trial[at].bodies().is_empty() {
                continue;
            }
            // Something else made it, and this only uses it.
            let since = trial[..at]
                .iter()
                .rposition(|x| matches!(x, Stmt::Mark(j, false) if s.things.get(j).is_some_and(|t| t.at == Where::Local(o))))
                .map_or(0, |i| i + 1);
            if count(&trial[since..at], used) > 0 {
                continue;
            }
            let mut done = false;
            for x in trial[at].exprs_mut() {
                // A statement that only makes the object has nothing to give it to.
                let whole = matches!(x, Expr::Call(_));
                let top = x.clone();
                x.each_mut(&mut |x| {
                    if let Expr::Call(c) = x
                        && makes(c, o)
                        && !(whole && Expr::Call(c.clone()) == top)
                    {
                        let mut c = c.clone();
                        if c.args.first() != Some(&Expr::Local(o, 0)) || !matches!(c.who, Who::At { member: true, .. }) {
                            c.args.remove(room(&c).unwrap_or(0));
                        } else if let Some(a) = c.args.first_mut() {
                            *a = NEW;
                        }
                        *x = Expr::Made(k, c);
                        done = true;
                    }
                });
            }
            if !done {
                continue;
            }
            list.remove(down);
            list.splice(..=i, trial);
            i = at;
            if let Some(up) = list[..i].iter().rposition(|x| *x == Stmt::Mark(k, true)) {
                list.remove(up);
                i -= 1;
            }
        }
        i += 1;
    }
}

/// Returns that make the object they hand back in place, when all of them do.
fn give(body: &mut Vec<Stmt>, v: Var) {
    let mut out = body.clone();
    let place = Expr::Var(v);
    each_body_mut(&mut out, &mut |list| {
        let mut i = 0;
        while i < list.len() {
            if !matches!(&list[i], Stmt::Return(None)) && !matches!(&list[i], Stmt::Return(Some(e)) if *e == place) {
                i += 1;
                continue;
            }
            let mut to = i;
            while to > 0 && matches!(list[to - 1], Stmt::Mark(_, false)) {
                to -= 1;
            }
            let mut from = to;
            let mut k = to;
            while k > 0 {
                k -= 1;
                let x = &list[k];
                if matches!(x, Stmt::Mark(..) | Stmt::Label(_) | Stmt::Return(_) | Stmt::Goto(_)) {
                    break;
                }
                if count(&list[k..=k], |e| *e == place) > 0 {
                    from = k;
                } else if !matches!(x, Stmt::Set(..)) {
                    break;
                }
            }
            while from < to && assigned(&list[from..to]).iter().any(|v| uses(&list[..from], *v) || uses(&list[to..], *v)) {
                from += 1;
            }
            if from == to {
                i += 1;
                continue;
            }
            let mut make: Vec<Stmt> = list.drain(from..to).collect();
            i -= make.len();
            let direct = match make.as_slice() {
                [Stmt::Do(Expr::Call(c))] if room(c).is_some_and(|k| c.args.get(k) == Some(&place)) && count(&make, |e| *e == place) == 1 => {
                    let mut c = c.clone();
                    c.args.remove(room(&c).unwrap_or(0));
                    Some(Stmt::Return(Some(Expr::Made(RETURNED, c))))
                }
                _ => None,
            };
            let new = direct.unwrap_or_else(|| {
                inside(&mut make, |e| (*e == place).then_some(Expr::This));
                Stmt::Give(make)
            });
            // It's made first, and then what the function had goes.
            list.remove(i);
            list.insert(from, new);
            i += 1;
        }
    });
    let mut left = 0;
    each_stmt(&out, &mut |x| {
        left += usize::from(matches!(x, Stmt::Return(Some(e)) if !matches!(e, Expr::Made(RETURNED, _))) || matches!(x, Stmt::Return(None)))
    });
    if left == 0 && count(&out, |e| *e == place) == 0 {
        *body = out;
    }
}

/// A destructor whose compiler knew what it had just stored or loaded: each place is looked at
/// once, and what's put in it is kept.
pub fn kept(d: &Source) -> Source {
    let mut out = d.clone();
    let mut known: Vec<(Expr, Expr)> = Vec::new();
    let mut body = std::mem::take(&mut out.body);
    keep(&mut body, &mut known, &mut out);
    out.body = body;
    out
}

fn keep(list: &mut Vec<Stmt>, known: &mut Vec<(Expr, Expr)>, s: &mut Source) {
    let mut i = 0;
    while i < list.len() {
        let calls = count(&list[i..=i], |e| matches!(e, Expr::Call(_))) > 0 && list[i].bodies().is_empty();
        let mut swap = |e: &mut Expr| {
            e.each_mut(&mut |e| {
                if let Some(k) = known.iter().find(|k| k.0 == *e) {
                    *e = k.1.clone();
                }
            });
        };
        match &mut list[i] {
            Stmt::Store(_, at, v, _) => {
                swap(at);
                swap(v);
            }
            x => x.exprs_mut().into_iter().for_each(&mut swap),
        }
        match list[i].clone() {
            Stmt::Set(v, e @ Expr::At(..)) => known.push((e, Expr::Var(v))),
            Stmt::Store(t, at, v, a) => {
                let place = Expr::At(t, Box::new(at.clone()));
                known.retain(|k| k.0 != place);
                if matches!(v, Expr::Num(..) | Expr::Global(_) | Expr::Var(_)) {
                    known.push((place, v));
                } else {
                    let new = s.vars.len();
                    s.vars.push(Slot { role: Role::Local, ty: t });
                    list[i] = Stmt::Store(t, at, Expr::Var(new), a);
                    list.insert(i, Stmt::Set(new, v));
                    known.push((place, Expr::Var(new)));
                    i += 1;
                }
            }
            _ => {}
        }
        if calls {
            known.clear();
        }
        let before = known.clone();
        for b in list[i].bodies_mut() {
            known.clone_from(&before);
            keep(b, known, s);
        }
        known.clone_from(&before);
        i += 1;
    }
}

/// Rewrite a constructor's statements to be about its own object: `own` gives what a place in
/// the object is from inside, and the function's own object is another there.
pub(crate) fn inside(make: &mut Vec<Stmt>, own: impl Fn(&Expr) -> Option<Expr>) {
    each_expr_mut(make, &mut |e| {
        if *e == Expr::This {
            *e = Expr::Outer;
        } else if let Some(x) = own(e) {
            *e = x;
        }
    });
}

/// Where the statements that make an object start, going back from where it's there.
fn beginning(list: &[Stmt], at: usize, object: Var, inner: &[Stmt], after: &[Stmt], fixed: &BTreeSet<Var>) -> usize {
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
        }
    }
    // What it works out must be for it alone.
    let at = list[from..at].iter().rposition(|x| touches(x, object)).map_or(from, |i| from + i + 1);
    while from < at {
        let set: BTreeSet<Var> = assigned(&list[from..at])
            .into_iter()
            .filter(|v| !list[from..at].iter().any(|s| matches!(s, Stmt::Set(x, e) if x == v && settled(e, fixed))))
            .collect();
        let elsewhere = |v: &Var| uses(&list[..from], *v) || uses(&list[at..], *v) || uses(inner, *v) || uses(after, *v);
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
            let own = s.things.get(k).is_some_and(|t| t.at == Where::Local(v)) || !s.things.contains_key(k);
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
fn settled(e: &Expr, fixed: &BTreeSet<Var>) -> bool {
    let mut ok = true;
    e.each(&mut |x| {
        ok &= matches!(x, Expr::Var(v) if fixed.contains(v)) || matches!(x, Expr::This | Expr::Num(..) | Expr::Bin(..) | Expr::Local(..) | Expr::Global(_))
    });
    ok
}

fn leaves(s: &Stmt) -> bool {
    let mut any = false;
    each_stmt(std::slice::from_ref(s), &mut |x| {
        any |= matches!(x, Stmt::Return(_) | Stmt::Give(_) | Stmt::Goto(_) | Stmt::Break | Stmt::Continue | Stmt::Mark(..) | Stmt::Label(_))
    });
    any
}

/// Whether an object's address is used for more than reading what's there.
fn hands_on(s: &Stmt, object: Var) -> bool {
    let (mut all, mut read) = (0, 0);
    each_expr(std::slice::from_ref(s), &mut |e| {
        all += usize::from(matches!(e, Expr::Local(v, _) if *v == object));
        read += usize::from(matches!(e, Expr::At(_, p) if matches!(**p, Expr::Local(v, _) if v == object)));
    });
    all > read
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
fn made(body: &mut Vec<Stmt>, parts: &[(usize, i32)], fixed: &BTreeSet<Var>) -> Result<Vec<(usize, Vec<Stmt>)>, Bad> {
    let mut out = Vec::new();
    while let Some((at, k)) = body.iter().enumerate().find_map(|(i, s)| match s {
        Stmt::Mark(k, true) if parts.iter().any(|p| p.0 == *k) => Some((i, *k)),
        _ => None,
    }) {
        let off = parts.iter().find(|p| p.0 == k).map_or(0, |p| p.1);
        let mut make: Vec<Stmt> = body.drain(..=at).collect();
        make.pop();
        // An address it works out can be worked out again for what comes after.
        let again: Vec<Stmt> = make.iter().filter(|s| matches!(s, Stmt::Set(v, e) if settled(e, fixed) && uses(body, *v))).cloned().collect();
        body.splice(0..0, again.iter().cloned());
        let set: BTreeSet<Var> = assigned(&make).difference(&assigned(&again)).copied().collect();
        if set.iter().any(|v| uses(body, *v)) || make.iter().any(leaves) || out.iter().any(|(j, _)| *j == k) {
            return Err((k, "its constructor is mixed with other work"));
        }
        in_part(&mut make, off);
        out.push((k, make));
    }
    match parts.iter().find(|p| !out.iter().any(|o| o.0 == p.0)) {
        Some(p) => Err((p.0, "not every part is made")),
        None => Ok(out),
    }
}

/// Leave out an address in the object that's worked out where nothing uses it: each of the
/// constructors got all of them.
fn unused(list: &mut Vec<Stmt>) {
    let mut i = 0;
    while i < list.len() {
        let part = |e: &Expr| *e == Expr::This || matches!(e, Expr::Bin(Bin::Add | Bin::Sub, x, n) if **x == Expr::This && matches!(**n, Expr::Num(..)));
        if matches!(&list[i], Stmt::Set(v, e) if part(e) && !uses(&list[i + 1..], *v) && !uses(&list[..i], *v)) {
            list.remove(i);
        } else {
            i += 1;
        }
    }
}

/// Leave what comes after a whole part to what's made next.
pub fn whole_parts(s: &mut Source) {
    let parts: Vec<(usize, i32)> = s.things.iter().filter_map(|(k, t)| if let Where::Member(o) = t.at { Some((*k, o)) } else { None }).collect();
    if let Whole::Constructor(made) = &mut s.whole {
        derived(made, &parts, &mut s.body);
    }
}

/// Have `this` in a part's constructor be the part.
fn in_part(make: &mut Vec<Stmt>, off: i32) {
    each_expr_mut(make, &mut |e| match e {
        Expr::This => *e = add(Expr::This, -i64::from(off)),
        Expr::Bin(Bin::Add | Bin::Sub, a, _) if matches!(&**a, Expr::Bin(Bin::Sub, x, _) if **x == Expr::This) => {
            let Expr::Bin(o, a, b) = e.clone() else { return };
            if let Expr::Num(c, _) = *b {
                *e = add(*a, if o == Bin::Add { c } else { -c });
            }
        }
        _ => {}
    });
}

/// Where a call makes what the object is built on, all after it is the object's own work, though
/// the compiler did some of it before it noted that the base was there.
fn base_made(body: &mut Vec<Stmt>, parts: &[(usize, i32)]) {
    let Some(mark) = body.iter().position(|s| matches!(s, Stmt::Mark(_, true))) else { return };
    let Some(at) = body.iter().position(|s| !matches!(s, Stmt::Set(..))).filter(|i| *i < mark) else { return };
    let calls = match &body[at] {
        Stmt::Do(Expr::Call(c)) => matches!(c.who, Who::At { member: true, .. }) && c.args.first() == Some(&Expr::This),
        _ => false,
    };
    if calls && matches!(body[mark], Stmt::Mark(k, _) if parts.contains(&(k, 0))) {
        let s = body.remove(mark);
        body.insert(at + 1, s);
    }
}

/// What comes after a part that's whole is for what's made next.
fn derived(made: &mut [(usize, Vec<Stmt>)], parts: &[(usize, i32)], body: &mut Vec<Stmt>) {
    let offset = |k: usize| parts.iter().find(|p| p.0 == k).map_or(0, |p| p.1);
    for i in 0..made.len() {
        let (k, make) = &mut made[i];
        let off = offset(*k);
        let Some(end) = crate::unnoted::whole(make) else { continue };
        let before = assigned(&make[..end]);
        if before.iter().any(|v| uses(&make[end..], *v)) {
            continue;
        }
        let mut rest = make.split_off(end);
        in_part(&mut rest, -off);
        if let Some((k, next)) = made.get_mut(i + 1) {
            in_part(&mut rest, offset(*k));
            next.splice(0..0, rest);
        } else {
            body.splice(0..0, rest);
        }
    }
}

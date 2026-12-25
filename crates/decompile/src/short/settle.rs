//! The source tree of 16-bit code: places on the stack become variables, and what these compilers
//! and their users have ways of their own for is written so.

use crate::tree::{self, Bin, Expr, Role, Source, Stmt, Ty, Un, Var};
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
    if let Some(at) = fac {
        given_back(s, at);
    }
    far(s);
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
}

/// Where an address starts: what isn't added to it.
fn start(a: &Expr) -> &Expr {
    match a {
        Expr::Bin(Bin::Add | Bin::Sub, x, _) if !matches!(**x, Expr::Cast(..) | Expr::Num(..)) => start(x),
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
                *x = Stmt::Store(Ty::Int(8, true), Expr::Local(v, 0), Expr::bin(o, whole, Expr::Cast(Ty::Int(8, true), Box::new(by))), 0);
            }
        }
    });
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

/// What's left to say as these compilers' users did, once everything has its place.
pub fn tidy(s: &mut Source) {
    passing(s);
    stepped(s);
    order(s);
    borrowed(s);
    adopt(s);
    same_all_along(s);
    signs(s);
    chosen(s);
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

fn occurs(b: &[Stmt], v: Var) -> usize {
    let mut n = 0;
    tree::each_expr(b, &mut |e| n += usize::from(matches!(e, Expr::Var(x) | Expr::Local(x, _) | Expr::Stepped(x, _) if *x == v)));
    tree::each_stmt(b, &mut |x| n += usize::from(matches!(x, Stmt::Set(y, _) if *y == v)));
    n
}

/// Write one variable for another everywhere.
fn rename(s: &mut Source, from: Var, to: Var) {
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::Var(x) | Expr::Local(x, _) | Expr::Stepped(x, _) = e
            && *x == from
        {
            *x = to;
        }
    });
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b.iter_mut() {
            if let Stmt::Set(y, _) = x
                && *y == from
            {
                *y = to;
            }
        }
        b.retain(|x| !matches!(x, Stmt::Set(y, Expr::Var(z)) if y == z));
    });
    if s.far.remove(&from) {
        s.far.insert(to);
    }
}

/// Whether two variables could be one, going by their types.
fn alike(s: &Source, v: Var, p: Var) -> bool {
    let (a, b) = (&s.vars[v], &s.vars[p]);
    let whole = |r: &Role| matches!(r, Role::Local | Role::Param(_));
    v != p && a.role == Role::Local && whole(&b.role) && a.ty.size() == b.ty.size() && a.ty.is_float() == b.ty.is_float()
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

/// A copy of a variable that never changes, itself never changed, is that variable.
fn same_all_along(s: &mut Source) {
    for v in 0..s.vars.len() {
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

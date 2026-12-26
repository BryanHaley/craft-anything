//! Places in memory as compilers for DOS want them written. They do what they're told: an address
//! worked out as a number is worked out as one, and an array's place goes in the instruction only
//! where it's written as an array's.

use super::Printer;
use crate::tree::{self, Bin, Expr, Role, Source, Stmt, Ty, Var};
use crate::types::{Layout, Types};
use std::collections::{BTreeMap, BTreeSet};

/// An address as what it's counted from, an index with the size of what it counts, and a distance.
struct Parts<'e> {
    base: Option<&'e Expr>,
    index: Option<(&'e Expr, i64)>,
    more: i64,
    /// What else is added, as an array of arrays has it.
    rest: Vec<(&'e Expr, i64)>,
}

fn parts(a: &Expr) -> Option<Parts<'_>> {
    let mut p = Parts { base: None, index: None, more: 0, rest: Vec::new() };
    let mut todo = vec![(a, 1)];
    while let Some((e, sign)) = todo.pop() {
        match e {
            Expr::Bin(Bin::Add, x, y) => todo.extend([(&**y, sign), (&**x, sign)]),
            Expr::Bin(Bin::Sub, x, y) if matches!(**y, Expr::Num(..)) => todo.extend([(&**y, -sign), (&**x, sign)]),
            Expr::Num(n, _) => p.more += sign * n,
            // What's added to a far address has one word.
            Expr::Cast(Ty::Int(8, true), x) if e != a => todo.push((&**x, sign)),
            Expr::Cast(Ty::Far, x) => todo.push((&**x, sign)),
            Expr::Bin(Bin::Mul, x, n) if p.index.is_none() && matches!(**n, Expr::Num(..)) => {
                let Expr::Num(n, _) = **n else { return None };
                p.index = Some((x, n));
            }
            Expr::Bin(Bin::Mul, x, y) if matches!((&**x, &**y), (Expr::Num(..), _) | (_, Expr::Num(..))) => {
                let (x, n) = if let Expr::Num(n, _) = **y {
                    (x, n)
                } else if let Expr::Num(n, _) = **x {
                    (y, n)
                } else {
                    return None;
                };
                p.rest.push((x, n));
            }
            e if e.is_address() && p.base.is_some_and(|b| !b.is_address()) => {
                p.rest.extend(p.base.replace(e).map(|b| (b, 1)));
            }
            e if p.base.is_none() => p.base = Some(e),
            // Of two plain numbers, the one that isn't known to be an address counts.
            e if p.index.is_none() => p.index = Some((e, 1)),
            e => p.rest.push((e, 1)),
        }
    }
    // The smallest step is within the last array.
    if !p.rest.is_empty() {
        if !p.base?.is_address() {
            return None;
        }
        p.rest.extend(p.index.take());
        p.rest.sort_by_key(|r| -r.1);
        p.index = p.rest.pop();
        return Some(p);
    }
    if let (Some(b), Some((i, 1))) = (p.base, p.index)
        && i.is_address()
        && !b.is_address()
    {
        (p.base, p.index) = (Some(i), Some((b, 1)));
    }
    Some(p)
}

/// What changes a place that's read for it, and how: `x + 1` for `x`.
pub(super) fn own_change<'e>(e: &'e Expr, own: &dyn Fn(&Expr) -> bool) -> Option<(Bin, &'e Expr)> {
    match e {
        Expr::Bin(o, x, by) if !o.compares() && !matches!(o, Bin::Both | Bin::Either) && own(x) => Some((*o, by)),
        // A byte is worked on as one, whatever C says of it.
        Expr::Cast(Ty::Int(1, _), x) => own_change(x, own),
        _ => None,
    }
}

/// The places on the stack that are arrays: numbers of one size at whatever place in them.
pub(super) fn arrays(s: &Source) -> BTreeMap<Var, Ty> {
    let mut found: BTreeMap<Var, Option<Ty>> = BTreeMap::new();
    let mut note = |t: Ty, a: &Expr| {
        let Some(Parts { base: Some(Expr::Local(v, k)), index, more, .. }) = parts(a) else { return };
        let size = i64::from(t.bytes(true).max(1));
        let one = (index.is_none_or(|i| i.1 == size) && (i64::from(*k) + more) % size == 0).then_some(t);
        found.entry(*v).and_modify(|x| *x = x.filter(|x| one.is_some_and(|o| o.size() == x.size()))).or_insert(one);
    };
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::At(t, a) = e {
            note(*t, a);
        }
    });
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, a, ..) = x {
            note(*t, a);
        }
    });
    let many = |v: &Var, t: Ty| matches!(s.vars.get(*v).map(|x| &x.role), Some(Role::Object(b)) if *b > t.bytes(true) && b % t.bytes(true) == 0);
    found.into_iter().filter_map(|(v, t)| Some((v, t?))).filter(|(v, t)| many(v, *t)).collect()
}

/// The variables that things of one size are reached through by an index, and that size's type.
pub(super) fn elements(s: &Source, known: &BTreeMap<u32, (BTreeMap<Var, usize>, Vec<Layout>)>) -> BTreeMap<Var, Ty> {
    let mut found: BTreeMap<Var, Option<Ty>> = BTreeMap::new();
    let mut note = |t: Ty, a: &Expr| {
        let Some(Parts { base: Some(Expr::Var(v)), index: Some((_, n)), .. }) = parts(a) else { return };
        let one = (i64::from(t.bytes(true)) == n).then_some(t);
        found.entry(*v).and_modify(|x| *x = x.filter(|x| one.is_some_and(|o| o.size() == x.size()))).or_insert(one);
    };
    // One that's stepped over what's there.
    let past = |t: Ty, a: &Expr| if let Expr::Stepped(v, by) = a { Some((*v, (by.abs() == i64::from(t.bytes(true))).then_some(t))) } else { None };
    let mut stepped = Vec::new();
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::At(t, a) = e {
            note(*t, a);
            stepped.extend(past(*t, a));
        }
    });
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, a, ..) = x {
            note(*t, a);
            stepped.extend(past(*t, a));
        }
    });
    for (v, t) in stepped {
        found.entry(v).and_modify(|x| *x = x.filter(|x| t.is_some_and(|o| o.size() == x.size()))).or_insert(t);
    }
    let word = |v: &Var| s.vars.get(*v).is_some_and(|x| x.ty.size() == 4 && !x.ty.is_float() && matches!(x.role, Role::Local | Role::Param(_)));
    let mut over = BTreeSet::new();
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::Stepped(v, _) = e {
            over.insert(*v);
        }
    });
    let typed = |v: &Var| known.get(&s.entry).is_some_and(|k| k.0.contains_key(v)) && !over.contains(v);
    found.into_iter().filter(|(v, _)| word(v) && !typed(v)).filter_map(|(v, t)| Some((v, t?))).collect()
}

/// How many bytes a variable is changed by, where that's a number of things of one size.
fn step(v: Var, e: &Expr) -> Option<i64> {
    match own_change(e, &|x| *x == Expr::Var(v))? {
        (Bin::Add | Bin::Sub, Expr::Num(k, _)) => Some(k.abs()),
        (Bin::Add | Bin::Sub, Expr::Bin(Bin::Mul, _, k)) => {
            if let Expr::Num(k, _) = **k {
                Some(k.abs())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// How large the structures are that variables go through one after another, by layout: as far as
/// every one of a layout's steps, when that's no less than what's known to be in it.
pub(super) fn strides(s: &Source, t: &Types, known: &BTreeMap<u32, (BTreeMap<Var, usize>, Vec<Layout>)>) -> BTreeMap<usize, i32> {
    let Some((vars, more)) = known.get(&s.entry) else { return BTreeMap::new() };
    let mut found: BTreeMap<usize, i64> = BTreeMap::new();
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, e) = x
            && let Some(l) = vars.get(v)
            && let Some(by) = step(*v, e)
        {
            // Two that differ leave the smaller only where it goes into the other.
            found
                .entry(*l)
                .and_modify(|n| {
                    *n = if by % *n == 0 {
                        *n
                    } else if *n % by.max(1) == 0 {
                        by
                    } else {
                        1
                    }
                })
                .or_insert(by.max(1));
        }
    });
    let holds = |l: usize, n: i64| t.layout(l, more).is_some_and(|x| x.plain.is_none() && x.size() > 1 && i64::from(x.size()) <= n);
    found.into_iter().filter(|(l, n)| *n < 0x4000 && holds(*l, *n)).map(|(l, n)| (l, n as i32)).collect()
}

impl Printer<'_> {
    /// What a variable points to one after another, when it's plainly that.
    fn element(&self, v: Var) -> Option<Ty> {
        self.elements.get(&v).copied().or_else(|| self.layout(self.declared(v)?)?.plain)
    }

    /// A variable given a value: what's added to a pointer counts what it points to, and a variable
    /// that only changes is changed.
    pub(super) fn set_short(&self, v: Var, e: &Expr) -> Option<String> {
        let n = self.var(v);
        let (o, by) = own_change(e, &|x| *x == Expr::Var(v)).unzip();
        if let Some(t) = self.element(v) {
            let size = i64::from(t.bytes(true).max(1));
            return Some(match (o, by) {
                (Some(o @ (Bin::Add | Bin::Sub)), Some(Expr::Num(k, _))) if k % size == 0 => self.changed(&n, o, &Expr::num(k / size)),
                _ if self.elements.contains_key(&v) => format!("{n} = ({} *){}", self.l.name(t), self.bare(e)),
                _ => return None,
            });
        }
        if let (Some(o), Some(by), Some(size)) = (o, by, self.declared(v).and_then(|l| self.strides.get(&l)).map(|n| i64::from(*n)))
            && step(v, e).is_some_and(|n| n % size == 0)
        {
            let by = match by {
                Expr::Num(k, _) => Expr::num(k / size),
                Expr::Bin(_, x, k) => match **k {
                    Expr::Num(k, _) if k == size => (**x).clone(),
                    Expr::Num(k, _) => Expr::bin(Bin::Mul, (**x).clone(), Expr::num(k / size)),
                    _ => return None,
                },
                _ => return None,
            };
            // How large it is has to be said, whether anything in it's looked at or not.
            self.declared(v).map(|l| self.full(l));
            return Some(self.changed(&n, o, &by));
        }
        match (o, by) {
            (Some(o @ (Bin::Add | Bin::Sub)), Some(by)) if self.declared(v).is_some() => {
                let l = self.star(self.declared(v)?);
                Some(format!("{n} = ({l})((char *){n} {} {})", o.text(), self.e(by, 10)))
            }
            (Some(o), Some(by)) if self.declared(v).is_none() => Some(self.changed(&n, o, by)),
            _ => None,
        }
    }

    /// A variable's value before it's stepped.
    pub(super) fn stepped(&self, v: Var, by: i64, rank: u8) -> String {
        let n = self.var(v);
        let size = if self.s.far.contains(&v) { 1 } else { self.element(v).map_or(1, |t| i64::from(t.bytes(true).max(1))) };
        let cast = if self.s.far.contains(&v) {
            "(long)"
        } else if self.elements.contains_key(&v) || self.declared(v).is_some() {
            "(int)"
        } else {
            ""
        };
        let s = match by {
            b if b == size => format!("{cast}{n}++"),
            b if b == -size => format!("{cast}{n}--"),
            b if b % size == 0 => return format!("({n} += {}, {cast}({n} - {}))", b / size, b / size),
            b => return format!("({n} = {n} + {b}, {cast}({n} - {b}))"),
        };
        if rank > 11 && !cast.is_empty() { format!("({s})") } else { s }
    }

    /// A place in memory that's looked at and then changed.
    pub(super) fn after(&self, t: Ty, a: &Expr, by: i64, rank: u8) -> String {
        let place = self.at(t, a);
        if by.abs() == 1 {
            return self.changed(&place, Bin::Add, &Expr::num(by));
        }
        let s = format!("(int)(*(char (**)[{}])&{place}){}", by.abs(), if by < 0 { "--" } else { "++" });
        if rank > 11 { format!("({s})") } else { s }
    }

    /// A place changed by one thing: up or down by one has a way of its own, which these compilers
    /// do in the place itself for a byte too.
    pub(super) fn changed(&self, place: &str, o: Bin, by: &Expr) -> String {
        let place = if place.starts_with(['*', '(']) { format!("({place})") } else { place.to_string() };
        match (o, by) {
            (Bin::Add, Expr::Num(1, _)) | (Bin::Sub, Expr::Num(-1, _)) => format!("{place}++"),
            (Bin::Sub, Expr::Num(1, _)) | (Bin::Add, Expr::Num(-1, _)) => format!("{place}--"),
            _ => format!("{place} {}= {}", o.text(), self.e(by, 0)),
        }
    }

    /// An address without what makes a number of it.
    fn bare(&self, e: &Expr) -> String {
        match e {
            Expr::Var(v) if self.s.far.contains(v) => return self.var(*v),
            Expr::At(Ty::Int(8, _), a)
                if let Expr::Global(g) = **a
                    && self.scalars.contains_key(&g) =>
            {
                return format!("(*(char far **)&DAT_{g:08x})");
            }
            Expr::At(Ty::Int(8, _), a) => return format!("(*(char far **){})", self.bare(a)),
            Expr::Bin(..) if self.ty(e).size() == 4 => return format!("((char *){})", self.tight(e)),
            _ => {}
        }
        let s = self.tight(e);
        s.strip_prefix("((int)").and_then(|s| s.strip_suffix(')')).or_else(|| s.strip_prefix("(int)")).map_or(s.clone(), str::to_string)
    }

    /// A far address given to a variable that is one.
    pub(super) fn set_far(&self, v: Var, e: &Expr) -> String {
        let n = self.var(v);
        if let Some((o, by)) = own_change(e, &|x| *x == Expr::Var(v) || matches!(x, Expr::Cast(Ty::Far, y) if **y == Expr::Var(v))) {
            return self.changed(&n, o, by);
        }
        let value = match parts(e) {
            Some(Parts { base: Some(b), index: None, more: 0, .. }) => self.far(b),
            Some(Parts { base: Some(b), index, more, rest }) if rest.is_empty() => {
                let mut s = self.far(b);
                if let Some((i, n)) = index {
                    s = if n == 1 { format!("{s} + {}", self.e(i, 9)) } else { format!("{s} + {} * {n}", self.e(i, 10)) };
                }
                if more != 0 {
                    s = format!("{s} {} {}", if more < 0 { '-' } else { '+' }, more.abs());
                }
                s
            }
            _ => self.far(e),
        };
        format!("{n} = {value}")
    }

    /// An address made a far one, from near data's or from two words.
    pub(super) fn made_far(&self, e: &Expr) -> String {
        match e {
            e if e.is_address() || matches!(e, Expr::Var(v) if self.s.far.contains(v)) => format!("(char far *){}", self.bare(e)),
            e if self.ty(e).size() == 8 => format!("(char far *){}", self.tight(e)),
            e => format!("(char far *)(char near *){}", self.tight(e)),
        }
    }

    fn far(&self, e: &Expr) -> String {
        match e {
            Expr::Var(v) if self.s.far.contains(v) => self.var(*v),
            Expr::At(Ty::Int(8, _), _) => self.bare(e),
            e => format!("(char far *){}", self.tight(e)),
        }
    }

    /// What's in memory at an address, in the segment of near data or anywhere.
    pub(super) fn at_short(&self, t: Ty, a: &Expr) -> String {
        let name = self.l.name(t);
        let far = match (self.ty(a).size(), self.l.far) {
            (8, _) => " far",
            (_, true) => " near",
            _ => "",
        };
        let size = i64::from(t.bytes(true).max(1));
        let whole = || format!("*({name}{far} *){}", self.tight(a));
        let Some(Parts { base: Some(base), index, mut more, rest }) = parts(a) else { return whole() };
        let start;
        let base = if let Expr::Local(v, k) = base {
            more += i64::from(*k);
            start = Expr::Local(*v, 0);
            &start
        } else {
            base
        };
        let mut from = self.bare(base);
        for (x, n) in &rest {
            let x = if *n == 1 { self.e(x, 10) } else { format!("{} * {n}", self.e(x, 10)) };
            from = format!("((char{far} *){from} + {x})");
        }
        // Declared as what's there.
        let own = matches!(base, Expr::Var(v) | Expr::Stepped(v, _) if self.element(*v).is_some_and(|x| x == t)) && far != " far"
            || matches!(base, Expr::Local(v, _) if self.arrays.get(v) == Some(&t));
        let own = own && rest.is_empty();
        let cast = if own { from.clone() } else { format!("(({name}{far} *){from})") };
        match index {
            // A field that's an array: where it starts is no part of what goes up.
            Some((i, n)) if n == size && more != 0 && !own && matches!(base, Expr::Var(_) | Expr::At(..)) => {
                format!("(({name}{far} *)((char{far} *){from} {} {}))[{}]", if more < 0 { '-' } else { '+' }, more.abs(), self.e(i, 0))
            }
            Some((i, n)) if n == size && more % size == 0 => {
                let k = more / size;
                let i = if k == 0 { self.e(i, 0) } else { format!("{} {} {}", self.e(i, 9), if k < 0 { '-' } else { '+' }, k.abs()) };
                format!("{cast}[{i}]")
            }
            Some((i, n)) => {
                let i = if n == 1 { self.e(i, 9) } else { format!("{} * {n}", self.e(i, 10)) };
                let more = match more {
                    0 => String::new(),
                    k => format!(" {} {}", if k < 0 { '-' } else { '+' }, k.abs()),
                };
                format!("*({name}{far} *)((char{far} *){from} + {i}{more})")
            }
            None if more == 0 && own => format!("*{from}"),
            None if more == 0 => format!("*({name}{far} *){from}"),
            None if more % size == 0 => format!("{cast}[{}]", more / size),
            None => format!("*({name}{far} *)((char{far} *){from} {} {})", if more < 0 { '-' } else { '+' }, more.abs()),
        }
    }
}

/// The registers variables are kept in, in the order compilers for DOS give them out: SI, DI, and
/// then those that calls don't keep.
const ORDER: [u32; 6] = [0x18, 0x1c, 4, 8, 0xc, 0];

impl Printer<'_> {
    /// The variables in the order they're declared: each kind of place is given out from the first
    /// on, the stack downwards.
    pub(super) fn in_order_short(&self, used: &BTreeSet<Var>) -> Vec<Option<Var>> {
        let key = |v: &Var| match (self.s.places.get(v), self.s.homes.get(v)) {
            (Some(k), _) => (1, -i64::from(*k)),
            (None, Some(r)) if *r >= crate::short::PLACES => (1, i64::from(*r - crate::short::PLACES)),
            (None, Some(r)) => (0, ORDER.iter().position(|x| x == r).unwrap_or(ORDER.len()) as i64),
            _ => (2, 0),
        };
        let mut all: Vec<Var> = used.iter().copied().collect();
        all.sort_by_key(|v| (key(v), *v));
        all.into_iter().map(Some).collect()
    }
}

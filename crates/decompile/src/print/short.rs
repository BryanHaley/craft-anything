//! Places in memory as compilers for DOS want them written. They do what they're told: an address
//! worked out as a number is worked out as one, and an array's place goes in the instruction only
//! where it's written as an array's.

use super::Printer;
use crate::tree::{self, Bin, Expr, Role, Source, Stmt, Ty, Var};
use crate::types::Layout;
use std::collections::{BTreeMap, BTreeSet};

/// An address as what it's counted from, an index with the size of what it counts, and a distance.
struct Parts<'e> {
    base: Option<&'e Expr>,
    index: Option<(&'e Expr, i64)>,
    more: i64,
}

fn parts(a: &Expr) -> Option<Parts<'_>> {
    let mut p = Parts { base: None, index: None, more: 0 };
    let mut todo = vec![(a, 1)];
    while let Some((e, sign)) = todo.pop() {
        match e {
            Expr::Bin(Bin::Add, x, y) => todo.extend([(&**y, sign), (&**x, sign)]),
            Expr::Bin(Bin::Sub, x, y) if matches!(**y, Expr::Num(..)) => todo.extend([(&**y, -sign), (&**x, sign)]),
            Expr::Num(n, _) => p.more += sign * n,
            // What's added to a far address has one word.
            Expr::Cast(Ty::Int(8, true), x) if e != a => todo.push((&**x, sign)),
            Expr::Bin(Bin::Mul, x, n) if p.index.is_none() && matches!(**n, Expr::Num(..)) => {
                let Expr::Num(n, _) = **n else { return None };
                p.index = Some((x, n));
            }
            e if p.base.is_none() => p.base = Some(e),
            // Of two plain numbers, the one that isn't known to be an address counts.
            e if p.index.is_none() => p.index = Some((e, 1)),
            _ => return None,
        }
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

/// The variables that things of one size are reached through by an index, and that size's type.
pub(super) fn elements(s: &Source, known: &BTreeMap<u32, (BTreeMap<Var, usize>, Vec<Layout>)>) -> BTreeMap<Var, Ty> {
    let mut found: BTreeMap<Var, Option<Ty>> = BTreeMap::new();
    let mut note = |t: Ty, a: &Expr| {
        let Some(Parts { base: Some(Expr::Var(v)), index: Some((_, n)), .. }) = parts(a) else { return };
        let one = (i64::from(t.bytes(true)) == n).then_some(t);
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
    let word = |v: &Var| s.vars.get(*v).is_some_and(|x| x.ty.size() == 4 && !x.ty.is_float() && matches!(x.role, Role::Local | Role::Param(_)));
    let typed = |v: &Var| known.get(&s.entry).is_some_and(|k| k.0.contains_key(v));
    found.into_iter().filter(|(v, _)| word(v) && !typed(v)).filter_map(|(v, t)| Some((v, t?))).collect()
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
                (Some(o @ (Bin::Add | Bin::Sub)), Some(Expr::Num(k, _))) if k % size == 0 => format!("{n} {}= {}", o.text(), k / size),
                _ if self.elements.contains_key(&v) => format!("{n} = ({} *){}", self.l.name(t), self.bare(e)),
                _ => return None,
            });
        }
        match (o, by) {
            (Some(o @ (Bin::Add | Bin::Sub)), Some(by)) if self.declared(v).is_some() => {
                let l = self.star(self.declared(v)?);
                Some(format!("{n} = ({l})((char *){n} {} {})", o.text(), self.e(by, 10)))
            }
            (Some(o), Some(by)) if self.declared(v).is_none() => Some(format!("{n} {}= {}", o.text(), self.e(by, 0))),
            _ => None,
        }
    }

    /// An address without what makes a number of it.
    fn bare(&self, e: &Expr) -> String {
        match e {
            Expr::Var(v) if self.s.far.contains(v) => return self.var(*v),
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
        let value = match parts(e) {
            Some(Parts { base: Some(b), index: None, more: 0 }) => self.far(b),
            Some(Parts { base: Some(b), index, more }) => {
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
        let far = if self.ty(a).size() == 8 { " far" } else { "" };
        let size = i64::from(t.bytes(true).max(1));
        let whole = || format!("*({name}{far} *){}", self.tight(a));
        let Some(Parts { base: Some(base), index, more }) = parts(a) else { return whole() };
        let from = self.bare(base);
        // Declared as what's there.
        let own = matches!(base, Expr::Var(v) if self.element(*v).is_some_and(|x| x == t)) && far.is_empty();
        let cast = if own { from.clone() } else { format!("(({name}{far} *){from})") };
        match index {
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
            (None, Some(r)) => (0, ORDER.iter().position(|x| x == r).unwrap_or(ORDER.len()) as i64),
            _ => (2, 0),
        };
        let mut all: Vec<Var> = used.iter().copied().collect();
        all.sort_by_key(|v| (key(v), *v));
        all.into_iter().map(Some).collect()
    }
}

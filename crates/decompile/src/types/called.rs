//! What the functions kept in structures take and give back: a member that's only ever called is
//! declared as the function it is, so the calls through it need no words about its type.

use super::{Field, Graph, Layout, Types, Var, apart};
use crate::tree::{Call, Expr, Source, Stmt, Ty, Who, each_expr, each_stmt};
use std::collections::{BTreeMap, BTreeSet};

/// How a member that's a function is called: each type, and the structure it points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub gives: (Ty, Option<usize>),
    pub takes: Vec<(Ty, Option<usize>)>,
    pub stdcall: bool,
}

/// Places below any a structure has, for what the function kept at one gives back and takes.
const CALLED: i32 = -(1 << 28);
/// The most arguments told apart.
const MOST: usize = 31;

/// Where what's given back by the function at a place is kept among what a structure points to.
fn slot(at: i32) -> i32 {
    CALLED + at * (MOST as i32 + 1)
}

/// The place a call's function is read from.
fn read_from(c: &Call) -> Option<&Expr> {
    match &c.who {
        Who::Pointer { at, .. } => match &**at {
            Expr::At(t, a) if !t.is_float() => Some(a),
            _ => None,
        },
        _ => None,
    }
}

/// The place before the program's first function where what loads it keeps a word for it.
pub(super) fn before(e: &Expr) -> Option<(u32, i32)> {
    match apart(e) {
        (Expr::Func(a), k @ -64..=-1) => Some((*a, k)),
        _ => None,
    }
}

/// What's known of a member from all the calls through it.
#[derive(Default)]
struct Seen {
    calls: u32,
    /// Something is put there, which would have to be said to be such a function.
    put: bool,
    gives: Option<Ty>,
    to: BTreeSet<Option<usize>>,
    takes: Vec<(Ty, BTreeSet<Option<usize>>)>,
    stdcall: bool,
    differ: bool,
}

/// One type for both, where there is one.
fn both(a: Ty, b: Ty) -> Option<Ty> {
    match (a, b) {
        _ if a == b => Some(a),
        (Ty::Int(x @ 1..=4, _), Ty::Int(y @ 1..=4, _)) => Some(if x == y { a } else { Ty::Int(4, true) }),
        _ => None,
    }
}

impl Graph {
    /// What a call through a structure's member gives back, as a thing pointed to.
    pub(super) fn called(&mut self, c: &Call, s: &Source, own: &BTreeSet<u32>) -> Option<usize> {
        let (i, k) = self.of(read_from(c)?, s, own)?;
        (0..0x1_0000).contains(&k).then(|| self.held(i, slot(k)))
    }

    /// The same for each argument.
    pub(super) fn taken(&mut self, c: &Call, s: &Source, own: &BTreeSet<u32>, out: &mut Vec<(usize, usize)>) {
        let Some((i, k @ 0..0x1_0000)) = read_from(c).and_then(|a| self.of(a, s, own)) else { return };
        for (n, a) in c.args.iter().enumerate().take(MOST) {
            if let Some((x, 0)) = self.of(a, s, own) {
                out.push((self.held(i, slot(k) + 1 + n as i32), x));
            }
        }
    }
}

impl Types {
    /// A member by the structure it's in itself.
    fn owner(&self, l: usize, more: &[Layout], at: i32) -> Option<(usize, i32)> {
        let (mut l, mut at) = self.leaf(l, more, at);
        loop {
            let x = self.layouts.get(l)?;
            if x.fields.contains_key(&at) {
                return Some((l, at));
            }
            (l, at) = self.leaf(x.base?, more, at);
        }
    }

    /// How what's called through a pointer is declared, where that's a member that says so.
    pub fn signature<'a>(&'a self, c: &Call, s: &Source, vars: &BTreeMap<Var, usize>, more: &'a [Layout]) -> Option<&'a Signature> {
        let (l, k) = self.within(read_from(c)?, s, vars, more)?;
        self.field(l, more, k)?.call.as_deref().filter(|f| f.takes.len() == c.args.len())
    }

    /// Give each member that's only called the type of function it is.
    pub(super) fn say_called(&mut self, sources: &[Source]) {
        for f in self.layouts.iter_mut().flat_map(|l| l.fields.values_mut()) {
            f.call = None;
        }
        let mut all: BTreeMap<(usize, i32), Seen> = BTreeMap::new();
        for s in sources {
            let (vars, more) = self.locals(s);
            let place = |a: &Expr| self.within(a, s, &vars, &more).and_then(|(l, k)| self.owner(l, &more, k));
            let to = |e: &Expr| self.points(e, s, &vars, &more).filter(|l| *l < self.layouts.len());
            each_expr(&s.body, &mut |e| {
                if let Expr::Call(c) = e {
                    let Some(p) = read_from(c).and_then(place) else { return };
                    let seen = all.entry(p).or_default();
                    let stdcall = matches!(c.who, Who::Pointer { stdcall: true, .. });
                    let types = c.args.iter().map(|a| {
                        let l = to(a);
                        let t = match a.ty(&s.vars) {
                            _ if l.is_some() || a.is_address() || *a == Expr::This => Ty::Int(self.word, true),
                            t @ (Ty::Float(_) | Ty::Int(8, _) | Ty::Far | Ty::Class(..)) => t,
                            t @ Ty::Int(1 | 2, _) if !matches!(a, Expr::Num(..)) => t,
                            _ => Ty::Int(4, true),
                        };
                        // Nothing is an address of anything.
                        (t, (!matches!(a, Expr::Num(0, _))).then_some(l))
                    });
                    if seen.calls == 0 {
                        seen.stdcall = stdcall;
                        seen.takes = types.map(|(t, l)| (t, l.into_iter().collect())).collect();
                    } else if seen.takes.len() != c.args.len() || seen.stdcall != stdcall {
                        seen.differ = true;
                    } else {
                        for ((have, all), (t, l)) in seen.takes.iter_mut().zip(types) {
                            match both(*have, t) {
                                Some(t) => *have = t,
                                None => seen.differ = true,
                            }
                            all.extend(l);
                        }
                    }
                    seen.calls += 1;
                    seen.differ |= c.varargs;
                    if c.gives != Ty::Void {
                        match seen.gives.map_or(Some(c.gives), |g| both(g, c.gives)) {
                            Some(t) => seen.gives = Some(t),
                            None => seen.differ = true,
                        }
                    }
                }
            });
            // What's done with what one gives back says what that is.
            let mut flows = |e: &Expr, l: Option<usize>| {
                if let (Expr::Call(c), Some(l)) = (e, l.filter(|l| *l < self.layouts.len()))
                    && let Some(p) = read_from(c).and_then(place)
                {
                    all.entry(p).or_default().to.insert(Some(l));
                }
            };
            each_stmt(&s.body, &mut |x| match x {
                Stmt::Set(v, e) => flows(e, to(&Expr::Var(*v))),
                Stmt::Store(t, a, e, _) => flows(e, to(&Expr::At(*t, Box::new(a.clone())))),
                Stmt::Return(Some(e)) => flows(e, self.given(s.entry)),
                _ => {}
            });
            each_stmt(&s.body, &mut |x| {
                if let Stmt::Store(_, a, ..) = x
                    && let Some(p) = place(a)
                {
                    all.entry(p).or_default().put = true;
                }
            });
        }
        if !self.layouts.iter().any(|l| l.plain == Some(Ty::Void)) {
            self.layouts.push(Layout { plain: Some(Ty::Void), ..Layout::bytes() });
        }
        for (p, seen) in all {
            if seen.calls == 0 || seen.put || seen.differ {
                continue;
            }
            let word = Ty::Int(self.word, true);
            let pointer = |t: Ty, to: &BTreeSet<Option<usize>>| -> (Ty, Option<usize>) {
                let known: Vec<usize> = to.iter().copied().flatten().collect();
                match &known[..] {
                    _ if t != word => (t, None),
                    [] => (t, None),
                    [l] => (t, Some(*l)),
                    _ => (Ty::Far, None),
                }
            };
            let gives = seen.gives.unwrap_or(Ty::Void);
            let mut to = seen.to;
            to.extend(self.given_by.get(&p).map(|l| Some(*l)));
            let signature = Signature { gives: pointer(gives, &to), takes: seen.takes.iter().map(|(t, to)| pointer(*t, to)).collect(), stdcall: seen.stdcall };
            let Some(l) = self.layouts.get_mut(p.0) else { continue };
            l.plain = None;
            if let Some(f) = l.fields.get_mut(&p.1).filter(|f| f.ty.size() == word.size() && !l.name.is_empty()) {
                *f = Field { ty: word, to: None, call: Some(Box::new(signature)) };
            }
        }
    }

    /// What the functions kept in structures give back, by the structure and the place.
    pub(super) fn given_by(g: &Graph, index: &std::collections::HashMap<usize, usize>) -> BTreeMap<(usize, i32), usize> {
        let mut out = BTreeMap::new();
        for (i, l) in index {
            for (k, x) in g.nodes[*i].holds.range(..CALLED + 0x1_0000 * (MOST as i32 + 1)) {
                let k = k - CALLED;
                if let (0, Some(to)) = (k % (MOST as i32 + 1), index.get(&g.find(*x))) {
                    out.insert((*l, k / (MOST as i32 + 1)), *to);
                }
            }
        }
        out
    }
}

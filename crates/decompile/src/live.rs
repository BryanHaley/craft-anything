//! Which of two variables still matters where, over a source tree with its loops and jumps.

use crate::tree::{Expr, Loop, Stmt, Var};
use std::collections::HashMap;

/// Whether each of the two is read later before it's set again.
type Live = [bool; 2];

fn or(a: Live, b: Live) -> Live {
    [a[0] || b[0], a[1] || b[1]]
}

struct Look {
    of: [Var; 2],
    /// What matters at each label, as far as it's known.
    labels: HashMap<u32, Live>,
    /// One is set while the other still matters.
    clash: bool,
    /// The address of one is taken.
    odd: bool,
}

/// Where `break` and `continue` lead.
#[derive(Clone, Copy, Default)]
struct Ways {
    out: Live,
    on: Live,
}

impl Look {
    fn read(&mut self, e: &Expr) -> Live {
        let mut l = [false; 2];
        e.each(&mut |x| match x {
            Expr::Var(v) => (0..2).for_each(|k| l[k] |= self.of[k] == *v),
            Expr::Local(v, _) if self.of.contains(v) => self.odd = true,
            _ => {}
        });
        l
    }

    fn list(&mut self, b: &[Stmt], after: Live, ways: Ways) -> Live {
        b.iter().rev().fold(after, |l, s| self.stmt(s, l, ways))
    }

    fn stmt(&mut self, s: &Stmt, after: Live, ways: Ways) -> Live {
        match s {
            Stmt::Set(v, e) => {
                let mut l = after;
                for k in 0..2 {
                    if self.of[k] == *v {
                        // A copy of the other leaves both the same.
                        self.clash |= after[1 - k] && *e != Expr::Var(self.of[1 - k]);
                        l[k] = false;
                    }
                }
                or(l, self.read(e))
            }
            Stmt::If(c, x, y) => {
                let l = or(self.list(x, after, ways), self.list(y, after, ways));
                or(l, self.read(c))
            }
            Stmt::Loop(kind, c, x) => {
                let test = self.read(c);
                let leaves = if *kind == Loop::Forever { [false; 2] } else { after };
                let mut top = [false; 2];
                loop {
                    let again = if *kind == Loop::Do { or(or(test, after), top) } else { top };
                    // The step at a `for`'s end is done after a `continue` too.
                    let step = if let Loop::For(n) = kind { x.len().saturating_sub(*n) } else { x.len() };
                    let on = self.list(&x[step..], again, Ways { out: after, on: again });
                    let body = self.list(&x[..step], on, Ways { out: after, on });
                    let now = if *kind == Loop::Do { body } else { or(or(test, leaves), body) };
                    if now == top {
                        break top;
                    }
                    top = or(top, now);
                }
            }
            Stmt::Switch(e, cases) => {
                let mut next = after;
                let mut all = after;
                for c in cases.iter().rev() {
                    next = self.list(&c.body, next, Ways { out: after, ..ways });
                    all = or(all, next);
                }
                or(all, self.read(e))
            }
            Stmt::Return(e) => e.as_ref().map_or([false; 2], |e| self.read(e)),
            Stmt::Goto(n) => self.labels.get(n).copied().unwrap_or_default(),
            Stmt::Label(n) => {
                let e = self.labels.entry(*n).or_default();
                *e = or(*e, after);
                after
            }
            Stmt::Break => ways.out,
            Stmt::Continue => ways.on,
            Stmt::Store(..) | Stmt::CopyAll(..) | Stmt::CopySteps(..) | Stmt::Do(_) => {
                let e = s.exprs();
                e.into_iter().fold(after, |l, e| or(l, self.read(e)))
            }
            Stmt::Here(_) | Stmt::Mark(..) => after,
            Stmt::Scope(_, x, y) => {
                let l = self.list(y, after, ways);
                self.list(x, l, ways)
            }
            Stmt::Give(x) => self.list(x, [false; 2], ways),
            Stmt::Pass(_, x) | Stmt::Then(_, x) | Stmt::Together(x) => self.list(x, after, ways),
        }
    }
}

/// Whether two variables could be one: neither is set while what's in the other still matters.
/// `given` says which are there from the start.
pub fn apart(b: &[Stmt], v: Var, w: Var, given: [bool; 2]) -> bool {
    let mut look = Look { of: [v, w], labels: HashMap::new(), clash: false, odd: false };
    loop {
        let before = look.labels.clone();
        let start = look.list(b, [false; 2], Ways::default());
        if look.clash || look.odd || given[0] && start[1] || given[1] && start[0] {
            return false;
        }
        if look.labels == before {
            return true;
        }
    }
}

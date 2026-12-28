//! A variable that only ever has what's in one place in memory.
//!
//! Visual C++ keeps what it read from memory in a register while nothing can change it, and stores
//! what it changes there at once. The source may have no variable at all.

use crate::tree::{Expr, Loop, Role, Source, Stmt, Ty, Var, each_expr, each_expr_mut, each_stmt};

struct Look<'a> {
    v: Var,
    ty: Ty,
    place: &'a Expr,
    /// Whether they're the same just now.
    same: bool,
    /// Something may have changed the place since the loop's start.
    changed: bool,
    wrong: bool,
}

fn reads(e: &Expr, v: Var) -> bool {
    let mut any = false;
    e.each(&mut |x| any |= matches!(x, Expr::Var(w) | Expr::Local(w, _) if *w == v));
    any
}

fn calls(e: &Expr) -> bool {
    let mut any = false;
    e.each(&mut |x| any |= matches!(x, Expr::Call(_) | Expr::Made(..)));
    any
}

/// The variable a place on the stack is in.
fn room(e: &Expr) -> Option<Var> {
    match e {
        Expr::Local(v, _) => Some(*v),
        Expr::Bin(_, a, _) => room(a),
        _ => None,
    }
}

impl Look<'_> {
    fn off(&mut self) {
        self.same = false;
        self.changed = true;
    }

    fn list(&mut self, b: &[Stmt]) {
        let mut i = 0;
        while i < b.len() {
            i += self.stmt(b, i);
        }
    }

    /// How many statements that was.
    fn stmt(&mut self, b: &[Stmt], i: usize) -> usize {
        let s = &b[i];
        if let Stmt::Set(v, e) = s
            && *v == self.v
        {
            self.wrong |= reads(e, self.v) && !self.same;
            if *e == Expr::At(self.ty, Box::new(self.place.clone())) {
                self.same = true;
                return 1;
            }
            if calls(e) {
                self.off();
            }
            let Some(Stmt::Store(t, a, Expr::Var(w), _)) = b.get(i + 1) else {
                self.wrong = true;
                return 1;
            };
            self.wrong |= *w != self.v || a != self.place || *t != self.ty;
            self.same = true;
            return 2;
        }
        let all = s.exprs();
        self.wrong |= !self.same && all.iter().any(|e| reads(e, self.v));
        if all.iter().any(|e| calls(e)) {
            self.off();
        }
        match s {
            Stmt::Store(_, a, ..) => {
                if room(a).is_none() || room(self.place).is_none() || room(a) == room(self.place) {
                    self.off();
                }
            }
            Stmt::If(_, x, y) => {
                let from = self.same;
                self.list(x);
                let to = std::mem::replace(&mut self.same, from);
                self.list(y);
                self.same &= to;
            }
            Stmt::Loop(kind, c, x) => {
                let before = std::mem::replace(&mut self.changed, false);
                let from = self.same;
                self.list(x);
                self.same &= from;
                self.list(x);
                // The test is looked at after the body too.
                self.wrong |= *kind != Loop::Forever && reads(c, self.v) && !self.same;
                self.same &= !self.changed;
                self.changed |= before;
            }
            Stmt::Set(..) | Stmt::Do(_) | Stmt::Return(_) | Stmt::Break | Stmt::Continue | Stmt::Here(_) => {}
            Stmt::Scope(_, x, y) => {
                self.list(x);
                self.off();
                self.list(y);
                self.off();
            }
            // What the others do is more than what's written there.
            _ => {
                self.wrong |= s.bodies().iter().any(|b| b.iter().any(|s| touches(s, self.v)));
                self.off();
            }
        }
        1
    }
}

fn touches(s: &Stmt, v: Var) -> bool {
    let mut any = false;
    each_stmt(std::slice::from_ref(s), &mut |s| any |= matches!(s, Stmt::Set(w, _) if *w == v));
    each_expr(std::slice::from_ref(s), &mut |e| any |= matches!(e, Expr::Var(w) | Expr::Local(w, _) if *w == v));
    any
}

/// Have the place itself wherever the variable is.
pub fn place(s: &mut Source, v: Var) -> Option<bool> {
    if s.vars.get(v)?.role != Role::Local {
        return None;
    }
    let mut found = None;
    let mut jumps = false;
    each_stmt(&s.body, &mut |x| match x {
        Stmt::Set(w, Expr::At(t, a)) if *w == v && found.is_none() => found = Some((*t, (**a).clone())),
        Stmt::Goto(_) | Stmt::Label(_) | Stmt::Mark(..) => jumps = true,
        _ => {}
    });
    let (ty, a) = found?;
    // Where the place is has to stay the same.
    let mut steady = !jumps && !reads(&a, v);
    a.each(&mut |x| {
        steady &= match x {
            Expr::This | Expr::Num(..) | Expr::Local(..) | Expr::Global(_) | Expr::Bin(..) => true,
            Expr::Var(w) => {
                let mut sets = 0;
                each_stmt(&s.body, &mut |x| sets += u32::from(matches!(x, Stmt::Set(u, _) if u == w)));
                sets == 0
            }
            _ => false,
        }
    });
    if !steady {
        return None;
    }
    let mut look = Look { v, ty, place: &a, same: false, changed: false, wrong: false };
    look.list(&s.body);
    if look.wrong {
        return None;
    }
    let whole = Expr::At(ty, Box::new(a.clone()));
    crate::tree::each_body_mut(&mut s.body, &mut |b| {
        let mut i = 0;
        while i < b.len() {
            if matches!(&b[i], Stmt::Set(w, _) if *w == v) {
                let Stmt::Set(_, e) = b.remove(i) else { continue };
                if e != whole
                    && let Some(Stmt::Store(_, _, x, _)) = b.get_mut(i)
                {
                    *x = e;
                }
                continue;
            }
            i += 1;
        }
    });
    each_expr_mut(&mut s.body, &mut |e| {
        if *e == Expr::Var(v) {
            *e = whole.clone();
        }
    });
    Some(true)
}

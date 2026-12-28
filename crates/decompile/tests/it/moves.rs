//! Changes the search tries leave what a function does alone.

use craft_anything_decompile::live::apart;
use craft_anything_decompile::moves::{Done, Kind, Move, apply, places};
use craft_anything_decompile::tree::{Bin, Expr, INT, Loop, Role, Slot, Source, Stmt};

fn var(v: usize) -> Expr {
    Expr::Var(v)
}

fn load(v: usize) -> Expr {
    Expr::At(INT, Box::new(var(v)))
}

fn set(v: usize, e: Expr) -> Stmt {
    Stmt::Set(v, e)
}

/// A function of one argument, which is the first variable, and some locals.
fn function(locals: usize, body: Vec<Stmt>) -> Source {
    let mut vars = vec![Slot { role: Role::Param(0), ty: INT }];
    vars.extend((0..locals).map(|_| Slot { role: Role::Local, ty: INT }));
    Source { vars, body, gives: Some(INT), params: vec![(INT, Some(0))], ..Source::default() }
}

/// Everything one kind of move makes of a function.
fn all(s: &Source, kind: Kind) -> Vec<Source> {
    let mut out = Vec::new();
    for (mut m, _) in places(s).into_iter().filter(|m| m.0.kind == kind) {
        for _ in 0..12 {
            match apply(s, m) {
                Done::Yes(x) => out.push(*x),
                Done::Not => {}
                Done::Over => break,
            }
            m = Move::next(m);
        }
    }
    out
}

/// `do { old = now; now = *now; } while (now); return old;`: each still matters when the other is set.
#[test]
fn a_loop_that_remembers_the_last_one_keeps_two_variables() {
    let turn = vec![set(1, var(2)), set(2, load(2))];
    let body = vec![set(2, load(0)), Stmt::Loop(Loop::Do, var(2), turn), Stmt::Return(Some(var(1)))];
    assert!(!apart(&body, 1, 2, [false; 2]));
    let s = function(2, body);
    assert!(all(&s, Kind::Merge).iter().all(|x| x.body.iter().any(|y| matches!(y, Stmt::Loop(_, _, b) if b.len() == 2))), "{s:?}");
}

/// `do { next = *now; now = next; } while (now);` needs only one.
#[test]
fn a_loop_that_only_goes_on_needs_one_variable() {
    let turn = vec![set(1, load(2)), set(2, var(1))];
    let body = vec![set(2, load(0)), Stmt::Loop(Loop::Do, var(2), turn), Stmt::Return(Some(Expr::num(0)))];
    let made = all(&function(2, body), Kind::Merge);
    assert!(made.iter().any(|x| matches!(&x.body[1], Stmt::Loop(_, _, b) if b.len() == 1)), "{made:?}");
}

/// What a `break` or a jump leads to counts as well.
#[test]
fn what_is_read_after_leaving_a_loop_still_matters() {
    let leave = Stmt::If(var(1), vec![Stmt::Break], Vec::new());
    let body = vec![Stmt::Loop(Loop::Forever, Expr::num(1), vec![set(1, load(0)), leave, set(2, load(1))]), Stmt::Return(Some(var(2)))];
    assert!(!apart(&body, 1, 2, [false; 2]));
    let back = vec![Stmt::Label(1), set(1, load(0)), Stmt::If(var(1), vec![Stmt::Return(Some(var(2)))], Vec::new()), set(2, load(1)), Stmt::Goto(1)];
    assert!(!apart(&back, 1, 2, [false; 2]));
}

/// What only the next statement looks at goes into it; what's read again later stays.
#[test]
fn a_change_on_one_way_goes_into_the_only_statement_that_reads_it() {
    let change = Stmt::If(load(1), vec![set(0, Expr::bin(Bin::Or, var(0), Expr::num(4)))], Vec::new());
    let use_it = Stmt::Store(INT, var(1), var(0), 0);
    let made = all(&function(1, vec![change.clone(), use_it.clone(), Stmt::Return(Some(Expr::num(0)))]), Kind::Within);
    assert!(made.iter().any(|x| matches!(&x.body[0], Stmt::Store(_, _, Expr::Choose(..), _))), "{made:?}");
    assert!(all(&function(1, vec![change, use_it, Stmt::Return(Some(var(0)))]), Kind::Within).is_empty());
}

/// An argument that's set anew on one way is still the argument after it.
#[test]
fn a_new_variable_only_starts_where_the_old_one_is_done() {
    let once = Stmt::If(load(0), vec![set(0, Expr::num(3))], Vec::new());
    assert!(all(&function(0, vec![once, Stmt::Return(Some(var(0)))]), Kind::Split).is_empty());
    let anew = vec![Stmt::Do(load(0)), set(0, Expr::num(3)), Stmt::Return(Some(var(0)))];
    let made = all(&function(0, anew), Kind::Split);
    assert!(made.iter().any(|x| x.body.last() == Some(&Stmt::Return(Some(var(1))))), "{made:?}");
}

/// A pointer a condition inside another looks at is nothing where the outer one doesn't hold, unless
/// that's looked at later.
#[test]
fn a_test_inside_another_comes_out_only_when_nothing_else_reads_it() {
    let is = |v| Expr::bin(Bin::Ne, var(v), Expr::num(0));
    let inner = Stmt::If(is(1), vec![Stmt::Do(load(1))], Vec::new());
    let mut body = vec![Stmt::If(is(0), vec![set(1, Expr::bin(Bin::Add, var(0), load(0))), inner], Vec::new())];
    let made = all(&function(1, body.clone()), Kind::Join);
    assert!(made.iter().any(|x| matches!(&x.body[0], Stmt::Set(1, Expr::Choose(..)))), "{made:?}");
    body.push(Stmt::Return(Some(var(1))));
    assert!(all(&function(1, body), Kind::Join).is_empty());
}

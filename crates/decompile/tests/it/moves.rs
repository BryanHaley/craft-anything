//! Changes the search tries leave what a function does alone.

use craft_anything_decompile::live::apart;
use craft_anything_decompile::moves::{Done, Kind, Move, apply, places};
use craft_anything_decompile::tree::{Bin, Call, Expr, INT, Loop, PLAIN, Role, Slot, Source, Stmt, Who};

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

/// `if (n > 0) { p = a; k = n; do { *p = 0; p += 4; k--; } while (k); }` is a loop over `a[i]`, unless
/// something looks at the address after it.
#[test]
fn a_loop_that_counts_down_counts_up_from_none() {
    let add = |v: usize, n: i64| set(v, Expr::bin(Bin::Add, var(v), Expr::num(n)));
    let less = set(2, Expr::bin(Bin::Sub, var(2), Expr::num(1)));
    let turn = vec![Stmt::Store(INT, var(1), Expr::num(0), 0), add(1, 4), less];
    let whole = |last: Expr| {
        let inside = vec![set(1, Expr::num(4096)), set(2, var(0)), Stmt::Loop(Loop::Do, Expr::bin(Bin::Ne, var(2), Expr::num(0)), turn.clone())];
        function(2, vec![Stmt::If(Expr::bin(Bin::Gt, var(0), Expr::num(0)), inside, Vec::new()), Stmt::Return(Some(last))])
    };
    let steady = |x: &Source| {
        let mut any = false;
        craft_anything_decompile::tree::each_stmt(&x.body, &mut |s| {
            if let Stmt::Loop(_, Expr::Bin(Bin::Lt, ..), b) = s {
                any |= !b.iter().any(|s| matches!(s, Stmt::Set(1, _)));
            }
        });
        any
    };
    assert!(all(&whole(Expr::num(0)), Kind::Count).iter().any(steady));
    assert!(!all(&whole(var(1)), Kind::Count).iter().any(steady), "it's looked at later");
}

/// The room for what a call gives is its first argument, after the object.
#[test]
fn a_structure_a_call_gives_can_have_a_variable() {
    let who = Who::At { at: 0x0040_1000, member: true, fast: false, stdcall: false };
    let call = Call { who, args: vec![var(0), Expr::num(3)], gives: INT, varargs: false, returns: true, addr: 0 };
    let s = function(1, vec![set(1, Expr::Made(PLAIN + 12, Box::new(call))), Stmt::Return(Some(var(1)))]);
    let made = all(&s, Kind::Room);
    let [x] = &made[..] else { panic!("{made:?}") };
    let Stmt::Set(1, Expr::Call(c)) = &x.body[0] else { panic!("{x:?}") };
    assert!(matches!(x.vars.last(), Some(Slot { role: Role::Object(12), .. })), "{x:?}");
    assert_eq!((c.args.len(), &c.args[1]), (3, &Expr::Local(x.vars.len() - 1, 0)));
}

/// `n = p->n; while (n) { n--; p->n = n; }` has no need of the variable, unless something else may
/// change what's there before it's looked at.
#[test]
fn a_variable_that_has_what_memory_has_can_go() {
    let place = || Expr::bin(Bin::Add, var(0), Expr::num(4));
    let whole = |more: Vec<Stmt>| {
        let mut turn = vec![set(1, Expr::bin(Bin::Sub, var(1), Expr::num(1))), Stmt::Store(INT, place(), var(1), 0)];
        turn.extend(more);
        let body = vec![set(1, Expr::At(INT, Box::new(place()))), Stmt::Loop(Loop::While, var(1), turn), Stmt::Return(Some(Expr::num(0)))];
        function(1, body)
    };
    let made = all(&whole(Vec::new()), Kind::Mirror);
    let mut any = false;
    for x in &made {
        craft_anything_decompile::tree::each_stmt(&x.body, &mut |s| any |= matches!(s, Stmt::Set(1, _)));
    }
    assert!(!made.is_empty() && !any, "{made:?}");
    let who = Who::At { at: 0x0040_1000, member: false, fast: false, stdcall: false };
    let call = Call { who, args: Vec::new(), gives: INT, varargs: false, returns: true, addr: 0 };
    assert!(all(&whole(vec![Stmt::Do(Expr::Call(Box::new(call)))]), Kind::Mirror).is_empty());
}

/// What a variable is used for after them can't stay behind in a function of their own.
#[test]
fn statements_go_in_a_function_with_all_they_need() {
    let store = |e: Expr| Stmt::Store(INT, var(0), e, 0);
    let s = function(1, vec![set(1, load(0)), store(var(1)), store(Expr::num(2)), Stmt::Return(Some(var(1)))]);
    let made = all(&s, Kind::Apart);
    assert!(made.iter().any(|x| x.body.iter().any(|s| matches!(s, Stmt::Then(_, m) if m.len() == 2))), "{made:?}");
    for x in made {
        assert!(x.body.contains(&s.body[0]), "{x:?}");
    }
}

/// `return !(char)(c ? 1 : 0)`: what a function put in place says, turned round.
#[test]
fn an_answer_turned_round_is_the_same_answer() {
    let s = function(0, vec![Stmt::If(var(0), vec![Stmt::Return(Some(Expr::num(1)))], Vec::new()), Stmt::Return(Some(Expr::num(0)))]);
    let made = all(&s, Kind::Choose);
    let turned = made.iter().find_map(|x| match &x.body[..] {
        [Stmt::Return(Some(Expr::Choose(c, yes, no)))] if matches!(**c, Expr::Bin(Bin::Eq, ..)) => Some((c.clone(), yes.clone(), no.clone())),
        _ => None,
    });
    let (c, yes, no) = turned.expect("it's turned round");
    // Where `c` holds, the inner one is 0, which makes the outer one 1.
    assert!(
        matches!(&*c, Expr::Bin(_, said, _) if matches!(&**said, Expr::Cast(_, x) if matches!(&**x, Expr::Choose(_, p, q) if **p == Expr::num(0) && **q == Expr::num(1))))
    );
    assert!(*yes == Expr::num(1) && *no == Expr::num(0));
    let other = function(0, vec![Stmt::If(var(0), vec![Stmt::Return(Some(Expr::num(2)))], Vec::new()), Stmt::Return(Some(Expr::num(0)))]);
    assert!(!format!("{:?}", all(&other, Kind::Choose)).contains("Cast"), "2 is not an answer");
}

/// A part of an object taken as its base is null for null; the object itself, at 0, is not a part.
#[test]
fn a_part_can_be_taken_as_its_base() {
    let part = |n: i64| Expr::bin(Bin::Add, load(0), Expr::num(n));
    let body = |e: Expr| function(0, vec![Stmt::Store(INT, var(0), e, 0), Stmt::Return(None)]);
    let made = all(&body(part(8)), Kind::Based);
    let stored = |s: &Source| s.body.iter().find_map(|s| if let Stmt::Store(_, _, e, _) = s { Some(e.clone()) } else { None });
    assert!(made.iter().filter_map(stored).any(|e| matches!(e, Expr::Choose(_, a, b) if *a == part(8) && *b == Expr::num(0))), "{made:?}");
    assert!(all(&body(part(-8)), Kind::Based).is_empty());
}

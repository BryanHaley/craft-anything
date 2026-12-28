//! What the source of a linked Visual C++ program said, where the optimizer left another way to say it.

use crate::tree::{Bin, Expr, INT, Loop, Role, Slot, Source, Stmt, Ty, Un, Var, Who, each_body_mut, each_expr, each_expr_mut, each_stmt};
use crate::{raise, structure};
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeSet, HashMap};

/// Everything here, in order.
pub fn all(source: &mut Source, code: &[Instruction]) {
    bytes_kept(source);
    started(source);
    linked_by_distance(source);
    parts_asked(source, code);
    again(source, code);
    given_twice(source);
    crate::counted::all(source);
    walked(source);
    merged(source, code);
    each_expr_mut(&mut source.body, &mut one_of_two);
}

/// `n = a->next; if (!n->end) do { a = n; n = n->next; } while (!n->end);` was
/// `while (!a->next->end) a = a->next;`: each turn reads through the one the last ended with.
fn walked(source: &mut Source) {
    let mut uses: HashMap<Var, u32> = HashMap::new();
    each_expr(&source.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let local = |v: Var| source.vars[v].role == Role::Local;
    let put = |e: &Expr, v: Var, to: &Expr| {
        let mut e = e.clone();
        e.each_mut(&mut |x| {
            if *x == Expr::Var(v) {
                *x = to.clone();
            }
        });
        e
    };
    let count = |e: &Expr, v: Var| {
        let mut n = 0;
        e.each(&mut |x| n += u32::from(*x == Expr::Var(v)));
        n
    };
    each_body_mut(&mut source.body, &mut |body| {
        for k in 1..body.len() {
            let (Stmt::Set(n, next), Stmt::If(c, yes, no)) = (&body[k - 1], &body[k]) else { continue };
            let ([Stmt::Loop(Loop::Do, d, turn)], true) = (&yes[..], no.is_empty()) else { continue };
            // What's read next may be in a variable of its own before it's what the loop goes on with.
            let (a, m, then) = match &turn[..] {
                [Stmt::Set(a, x), Stmt::Set(m, then)] if *x == Expr::Var(*n) && m == n => (*a, *m, then),
                [Stmt::Set(a, x), Stmt::Set(m, then), Stmt::Set(y, z)] | [Stmt::Set(m, then), Stmt::Set(a, x), Stmt::Set(y, z)]
                    if *x == Expr::Var(*n) && y == n && *z == Expr::Var(*m) =>
                {
                    (*a, *m, then)
                }
                _ => continue,
            };
            let n = *n;
            let from = Expr::Var(a);
            let read = matches!(next, Expr::At(..)) && count(next, a) == 1 && count(next, n) == 0;
            let own = count(c, n) + count(d, m) + count(then, n) + 1 + u32::from(m != n);
            let all = uses.get(&n).copied().unwrap_or(0) + if m == n { 0 } else { uses.get(&m).copied().unwrap_or(0) };
            let alike = put(then, n, &from) == *next && put(d, m, &Expr::Var(n)) == *c;
            if read && alike && count(c, n) == 1 && a != n && local(n) && local(m) && all == own {
                let next = next.clone();
                let test = put(c, n, &next);
                body.splice(k - 1..=k, [Stmt::Loop(Loop::While, test, vec![Stmt::Set(a, next)])]);
                return;
            }
        }
    });
}

/// `t = a - 1; x = t + (n - t % n)`, where `t` is for nothing else, was all one variable: adding to a
/// number leaves the sum in its register.
fn started(source: &mut Source) {
    let mut uses: HashMap<Var, u32> = HashMap::new();
    let mut sets: HashMap<Var, u32> = HashMap::new();
    each_expr(&source.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    each_stmt(&source.body, &mut |s| {
        if let Stmt::Set(v, _) = s {
            *sets.entry(*v).or_default() += 1;
        }
    });
    let local = |v: Var| source.vars[v].role == Role::Local && sets.get(&v) == Some(&1);
    each_body_mut(&mut source.body, &mut |body| {
        for k in 1..body.len() {
            let Stmt::Set(t, Expr::Bin(Bin::Add | Bin::Sub, a, n)) = &body[k - 1] else { continue };
            let Stmt::Set(x, Expr::Bin(Bin::Add, first, rest)) = &body[k] else { continue };
            let (t, x) = (*t, *x);
            let (mut again, mut own) = (0, false);
            rest.each(&mut |e| {
                again += u32::from(*e == Expr::Var(t));
                own |= matches!(e, Expr::Var(v) | Expr::Local(v, _) if *v == x);
            });
            let plain = matches!((&**a, &**n), (Expr::Var(_), Expr::Num(..))) && **first == Expr::Var(t);
            if plain && t != x && local(t) && again > 0 && !own && uses.get(&t) == Some(&(again + 1)) {
                for s in &mut body[k - 1..=k] {
                    if let Stmt::Set(v, e) = s {
                        *v = x;
                        e.each_mut(&mut |e| {
                            if *e == Expr::Var(t) {
                                *e = Expr::Var(x);
                            }
                        });
                    }
                }
            }
        }
    });
}

/// `if (this->n != 0) part.f(0);`, where the part's address was worked out before the jump: what was
/// asked for is the part's too, as in a function of its own put in place.
fn parts_asked(source: &mut Source, code: &[Instruction]) {
    // Whether what a call works on was made ready before the jump over it.
    let sooner = |at: u32| {
        let k = code.partition_point(|i| i.ip32() < at);
        let (mut jumped, mut wanted) = (false, Register::ECX);
        for i in code[..k].iter().rev().take(16) {
            match i.flow_control() {
                FlowControl::ConditionalBranch if !jumped => jumped = true,
                FlowControl::Next => {}
                _ => return false,
            }
            if i.op_count() > 0
                && i.op0_kind() == OpKind::Register
                && i.op0_register() == wanted
                && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push)
            {
                if i.mnemonic() == Mnemonic::Mov && i.op1_kind() == OpKind::Register {
                    wanted = i.op1_register();
                    continue;
                }
                return jumped && i.mnemonic() == Mnemonic::Lea;
            }
        }
        false
    };
    let vars = &mut source.vars;
    each_body_mut(&mut source.body, &mut |list| {
        let mut k = 0;
        while k < list.len() {
            k += 1;
            // It may have a variable already.
            let made = match (k > 1).then(|| &list[k - 2]) {
                Some(Stmt::Set(v, e)) if raise::apart(e).1 > 0 => Some((*v, raise::apart(e))),
                _ => None,
            };
            let Stmt::If(test, yes, no) = &mut list[k - 1] else { continue };
            let [Stmt::Do(Expr::Call(c)), ..] = &yes[..] else { continue };
            let Who::At { member: true, .. } = c.who else { continue };
            let made = made.filter(|m| c.args.first() == Some(&Expr::Var(m.0)));
            let given = made.as_ref().map(|m| m.1.clone()).or_else(|| c.args.first().map(raise::apart));
            let Some((object, part)) = given.filter(|p| p.1 > 0 && no.is_empty()) else { continue };
            let within = |a: &Expr| {
                let (from, n) = raise::apart(a);
                (from == object && (part..part + 64).contains(&n)).then_some(n - part)
            };
            let mut reads = 0;
            test.each(&mut |e| reads += u32::from(matches!(e, Expr::At(_, a) if within(a).is_some())));
            if reads != 1 || matches!(object, Expr::Local(..)) || !sooner(c.addr) {
                continue;
            }
            let v = made.as_ref().map_or(vars.len(), |m| m.0);
            if made.is_none() {
                vars.push(Slot { role: Role::Local, ty: INT });
            }
            test.each_mut(&mut |e| {
                if let Expr::At(_, a) = e
                    && let Some(n) = within(a)
                {
                    **a = raise::add(Expr::Var(v), n);
                }
            });
            if let Some(Stmt::Do(Expr::Call(c))) = yes.first_mut() {
                c.args[0] = Expr::Var(v);
            }
            if made.is_none() {
                list.insert(k - 1, Stmt::Set(v, raise::add(object, part)));
                k += 1;
            }
        }
    });
}

/// A loop that goes from one to the next by how far away it is, where no distance is none:
/// `if (d == 0) break; p = base + d; } while (p != 0)` was `p = d != 0 ? base + d : 0`, on each way
/// `d` came to be.
fn linked_by_distance(source: &mut Source) {
    let mut uses: HashMap<Var, u32> = HashMap::new();
    each_expr(&source.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let none = |e: &Expr, o: Bin| match e {
        Expr::Bin(b, v, z) if *b == o && matches!(**z, Expr::Num(0, _)) => {
            if let Expr::Var(v) = **v {
                Some(v)
            } else {
                None
            }
        }
        _ => None,
    };
    each_body_mut(&mut source.body, &mut |list| {
        // The first one is found the same way.
        for k in 0..list.len() {
            let Stmt::If(c, yes, no) = &list[k] else { continue };
            let (Some(d), [Stmt::Set(p, sum @ Expr::Bin(Bin::Add, ..)), Stmt::If(there, _, other)], []) = (none(c, Bin::Ne), &yes[..], &no[..]) else {
                continue;
            };
            let mut within = 0;
            sum.each(&mut |e| within += u32::from(*e == Expr::Var(d)));
            if none(there, Bin::Ne) != Some(*p) || !other.is_empty() || within != 1 || d == *p {
                continue;
            }
            let found = Stmt::Set(*p, Expr::Choose(Box::new(c.clone()), Box::new(sum.clone()), Box::new(Expr::num(0))));
            let inner = yes[1].clone();
            list.splice(k..=k, [found, inner]);
        }
        for s in list {
            let Stmt::Loop(Loop::Do, again, body) = s else { continue };
            let Some(p) = none(again, Bin::Ne) else { continue };
            // What's done when it's found leaves, so the rest needn't be in the other half.
            if let [.., Stmt::If(_, on, found), Stmt::Set(..)] = &body[..]
                && structure::ends(found)
                && matches!(on.last(), Some(Stmt::If(c, ..)) if none(c, Bin::Eq).is_some())
            {
                let last = body.pop();
                if let Some(Stmt::If(c, on, found)) = body.pop() {
                    body.push(Stmt::If(c.opposite(), found, Vec::new()));
                    body.extend(on);
                }
                body.extend(last);
            }
            let [.., Stmt::If(gone, out, on), Stmt::Set(to, sum @ Expr::Bin(Bin::Add, ..))] = &body[..] else { continue };
            let (Some(d), [Stmt::Break], []) = (none(gone, Bin::Eq), &out[..], &on[..]) else { continue };
            let mut within = 0;
            sum.each(&mut |e| within += u32::from(*e == Expr::Var(d)));
            if *to != p || d == p || within != 1 || uses.get(&d) != Some(&2) {
                continue;
            }
            let there = |from: &Expr| {
                let mut far = sum.clone();
                far.each_mut(&mut |e| {
                    if *e == Expr::Var(d) {
                        *e = from.clone();
                    }
                });
                Stmt::Set(p, Expr::Choose(Box::new(Expr::bin(Bin::Ne, from.clone(), Expr::num(0))), Box::new(far), Box::new(Expr::num(0))))
            };
            let n = body.len() - 2;
            let plain = |e: &Expr| {
                let mut calls = false;
                e.each(&mut |x| calls |= matches!(x, Expr::Call(_)));
                !calls
            };
            let ways = match body[..n].last() {
                Some(Stmt::If(c, a, b)) => match (&a[..], &b[..]) {
                    ([Stmt::Set(x, l)], [Stmt::Set(y, r)]) if *x == d && *y == d && plain(l) && plain(r) => Stmt::If(c.clone(), vec![there(l)], vec![there(r)]),
                    _ => continue,
                },
                Some(Stmt::Set(x, l)) if *x == d && plain(l) => there(l),
                _ => continue,
            };
            body.truncate(n - 1);
            body.push(ways);
        }
    });
}

/// A variable for what calls give back, of which only a byte is ever looked at, is one byte.
fn bytes_kept(source: &mut Source) {
    let byte = |t: Ty| matches!(t, Ty::Int(1, _));
    let mut uses: HashMap<Var, (u32, u32)> = HashMap::new();
    each_expr(&source.body, &mut |e| match e {
        Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) => uses.entry(*v).or_default().0 += 1,
        Expr::Cast(t, x) if byte(*t) => {
            if let Expr::Var(v) = **x {
                uses.entry(v).or_default().1 += 1;
            }
        }
        _ => {}
    });
    let mut other = BTreeSet::new();
    each_stmt(&source.body, &mut |s| {
        if let Stmt::Set(v, e) = s
            && !matches!(e, Expr::Call(_))
        {
            other.insert(*v);
        }
    });
    let one = |v: &Var| uses.get(v).is_some_and(|u| u.0 > 0 && u.0 == u.1) && !other.contains(v);
    let kept: BTreeSet<Var> = (0..source.vars.len()).filter(|v| source.vars[*v].role == Role::Local && source.vars[*v].ty == INT && one(v)).collect();
    if kept.is_empty() {
        return;
    }
    each_expr_mut(&mut source.body, &mut |e| {
        if let Expr::Cast(t, x) = e
            && byte(*t)
            && matches!(**x, Expr::Var(v) if kept.contains(&v))
        {
            *e = (**x).clone();
        }
    });
    kept.iter().for_each(|v| source.vars[*v].ty = Ty::Int(1, true));
}

/// Whether something is one or nothing.
fn yes_or_no(e: &Expr) -> bool {
    matches!(e, Expr::Un(Un::No, _) | Expr::Bin(Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge | Bin::Eq | Bin::Ne | Bin::Both | Bin::Either, ..))
}

/// `c - 1 + c` is `c ? 1 : -1`, and `-(x - 42 != 0)` is `x == 42 ? 0 : -1`.
fn one_of_two(e: &mut Expr) {
    if let Expr::Un(Un::Neg, x) = e
        && let Expr::Bin(Bin::Ne, x, z) = &**x
        && matches!(**z, Expr::Num(0, _))
        && let Expr::Bin(Bin::Sub, x, n) = &**x
        && matches!(**n, Expr::Num(..))
    {
        *e = Expr::Choose(Box::new(Expr::Bin(Bin::Eq, x.clone(), n.clone())), Box::new(Expr::num(0)), Box::new(Expr::num(-1)));
        return;
    }
    let Expr::Bin(Bin::Add, a, b) = e else { return };
    let less = match &**a {
        Expr::Bin(o @ (Bin::Add | Bin::Sub), x, n) if x == b => match (**n).clone() {
            Expr::Num(n, _) => {
                if *o == Bin::Add {
                    n
                } else {
                    -n
                }
            }
            _ => return,
        },
        _ => return,
    };
    if yes_or_no(b) {
        *e = Expr::Choose(b.clone(), Box::new(Expr::num(2 + less)), Box::new(Expr::num(less)));
    }
}

/// A table of functions that's given to an object twice, with nothing said to it in between: the
/// first is a class's that this one is built on.
fn given_twice(source: &mut Source) {
    let mut first = BTreeSet::new();
    each_body_mut(&mut source.body, &mut |list| {
        for k in 0..list.len() {
            let Stmt::Store(t, to, Expr::Global(_), at) = &list[k] else { continue };
            if raise::apart(to).0 != Expr::This || *t != INT {
                continue;
            }
            let plain = |s: &&Stmt| matches!(s, Stmt::Store(_, a, Expr::Num(..) | Expr::Global(_) | Expr::Func(_), _) if raise::apart(a).0 == Expr::This);
            if list[k + 1..].iter().take_while(plain).any(|s| matches!(s, Stmt::Store(u, a, Expr::Global(_), _) if u == t && a == to)) {
                first.insert(*at);
            }
        }
    });
    source.twice = first;
}

/// `n = n - 1; f(n);`, where `n` is in memory: read again after it was changed, it's in one register
/// and then in another.
fn again(source: &mut Source, code: &[Instruction]) {
    let moved = |at: u32| {
        let k = code.partition_point(|i| i.ip32() < at);
        let near = &code[k.saturating_sub(6)..k];
        near.iter().enumerate().any(|(n, i)| {
            i.mnemonic() == Mnemonic::Push
                && i.op0_kind() == OpKind::Register
                && near[..n].iter().rev().take(2).any(|m| {
                    m.mnemonic() == Mnemonic::Mov
                        && m.op0_kind() == OpKind::Register
                        && m.op1_kind() == OpKind::Register
                        && m.op0_register() == i.op0_register()
                })
        })
    };
    let mut uses: HashMap<Var, u32> = HashMap::new();
    each_expr(&source.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let changed = |two: &[Stmt]| match two {
        [Stmt::Set(v, Expr::Bin(Bin::Add | Bin::Sub, x, n)), Stmt::Store(t, a, Expr::Var(w), _)]
            if v == w && matches!(**n, Expr::Num(..)) && **x == Expr::At(*t, Box::new(a.clone())) && uses.get(v) == Some(&2) =>
        {
            Some((*v, (**x).clone()))
        }
        _ => None,
    };
    // The one call there, which takes it.
    let given = |e: &mut Expr, v: Var, there: &Expr| {
        let (mut calls, mut mine) = (0, false);
        e.each(&mut |x| {
            if let Expr::Call(c) = x {
                calls += 1;
                mine |= c.args.contains(&Expr::Var(v)) && moved(c.addr);
            }
        });
        if calls == 1 && mine {
            e.each_mut(&mut |x| {
                if *x == Expr::Var(v) {
                    *x = there.clone();
                }
            });
        }
        calls == 1 && mine
    };
    each_body_mut(&mut source.body, &mut |list| {
        for k in 0..list.len() {
            if let Stmt::Loop(Loop::Do, test, body) = &mut list[k]
                && let Some(n) = body.len().checked_sub(2)
                && let Some((v, there)) = changed(&body[n..])
                && given(test, v, &there)
            {
                once(body, n);
            }
            if k >= 2
                && let Some((v, there)) = changed(&list[k - 2..k])
                && let Some(e) = list[k].exprs_mut().into_iter().next()
                && given(e, v, &there)
            {
                once(list, k - 2);
                return;
            }
        }
    });
}

/// `v = e; to = v;` is `to = e;`.
fn once(list: &mut Vec<Stmt>, k: usize) {
    let Stmt::Set(_, e) = list.remove(k) else { return };
    if let Stmt::Store(_, _, x, _) = &mut list[k] {
        *x = e;
    }
}

/// The linker keeps one of the functions with the same code. A compiler that gives one address to
/// several places puts it in a register for them, so where it didn't they weren't the same.
fn merged(source: &mut Source, code: &[iced_x86::Instruction]) {
    let mut all: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    each_stmt(&source.body, &mut |s| {
        if let Stmt::Store(_, _, e, at) = s {
            let e = if let Expr::Cast(_, e) = e { e } else { e };
            if let Expr::Func(f) = e {
                all.entry(*f).or_default().push(*at);
            }
        }
    });
    for list in all.into_values().filter(|l| l.len() > 1) {
        let own = |at: &u32| code.iter().any(|i| i.ip32() == *at && i.op_count() == 2 && i.op1_kind() == iced_x86::OpKind::Immediate32);
        let (alone, shared): (Vec<u32>, Vec<u32>) = list.into_iter().partition(own);
        let skip = usize::from(shared.is_empty());
        source.apart.extend(alone.into_iter().skip(skip).enumerate().map(|(k, at)| (at, k + 1)));
    }
}

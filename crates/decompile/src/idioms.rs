//! Library functions Visual C++ writes out where they're called, as loops of their own.

use crate::copies::apart;
use crate::image::Image;
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode};
use crate::shape::clears;
use crate::ssa::{End, Id, Kind, Ssa, Text};
use iced_x86::{Instruction, Mnemonic};
use std::collections::BTreeSet;

/// Put the calls back.
pub fn find(s: &mut Ssa) {
    let mut some = false;
    for h in 0..s.blocks.len() {
        some |= length(s, h) || order(s, h);
    }
    if some {
        s.settle();
    }
}

/// Whole numbers without a sign made fractions: they're loaded as if they had one, and where that
/// came out below nothing, two to the power of 32 is added.
pub fn unsigned(s: &mut Ssa, image: &Image) {
    let mut some = false;
    for h in 0..s.blocks.len() {
        some |= from_unsigned(s, h, image);
    }
    if some {
        s.settle();
    }
}

fn from_unsigned(s: &mut Ssa, h: usize, image: &Image) -> bool {
    let End::If { cond, yes, no } = s.blocks[h].end else { return false };
    let adds = |s: &Ssa, c: usize, j: usize| s.blocks[c].preds == [h] && s.blocks[c].phis.is_empty() && matches!(s.blocks[c].end, End::To(t) if t == j);
    let (more, join) = if adds(s, no, yes) {
        (no, yes)
    } else if adds(s, yes, no) {
        (yes, no)
    } else {
        return false;
    };
    let mut c = s.node(cond);
    while c.kind == Kind::Op(OpCode::Bool(BoolOp::Negate)) {
        c = s.node(c.ins[0]);
    }
    if c.kind != Kind::Op(OpCode::Int(IntOp::LessThan(IntSign::Signed))) || s.constant(c.ins[1]) != Some(0) {
        return false;
    }
    let tested = s.resolve(c.ins[0]);
    // The size of the constant that's added, where it's that.
    let far = |i: Id| -> Option<u32> {
        let mut n = s.node(i);
        while n.kind == Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) {
            n = s.node(n.ins[0]);
        }
        let at = s.constant(*n.ins.first().filter(|_| n.kind == Kind::Load)?)? as u32;
        let is = match n.size {
            4 => image.u32(at)? == 0x4f80_0000,
            8 => image.u32(at)? == 0 && image.u32(at + 4)? == 0x41f0_0000,
            _ => false,
        };
        is.then_some(n.size)
    };
    let ways = |b: usize| s.blocks[join].preds.iter().position(|p| *p == b);
    let (Some(plain), Some(added)) = (ways(h), ways(more)) else { return false };
    let mut found = None;
    for p in &s.blocks[join].phis {
        let p = s.resolve(*p);
        let n = s.node(p);
        let (Some(a), Some(b)) = (n.ins.get(plain), n.ins.get(added)) else { return false };
        let (a, b) = (s.resolve(*a), s.resolve(*b));
        if a == b {
            continue;
        }
        let (from, sum) = (s.node(a), s.node(b));
        let ([x], [y, z]) = (&from.ins[..], &sum.ins[..]) else { return false };
        let x = s.resolve(*x);
        let same = |x: Id| {
            let (l, t) = (s.node(x), s.node(tested));
            x == tested || l.kind == Kind::Load && t.kind == Kind::Load && l.size == t.size && apart(s, l.ins[0]) == apart(s, t.ins[0])
        };
        let size = if s.resolve(*y) == a { far(*z) } else { far(*y).filter(|_| s.resolve(*z) == a) };
        let is = from.kind == Kind::Op(OpCode::Float(FloatOp::IntToFloat)) && sum.kind == Kind::Op(OpCode::Float(FloatOp::Add)) && same(x);
        let Some(size) = size.filter(|_| is && found.is_none()) else { return false };
        found = Some((p, a, x, size));
    }
    let Some((phi, whole, x, size)) = found else { return false };
    if !s.blocks[more].effects.iter().all(|e| s.node(*e).kind == Kind::Load) {
        return false;
    }
    let (addr, wide) = (s.node(whole).addr, s.node(whole).size);
    let small = s.raw(Kind::Math(crate::bits::FROM_UNSIGNED), vec![x], size, addr, h as u32);
    let new = s.derived(OpCode::Float(FloatOp::FloatToFloat), vec![small], wide, whole);
    let alone = s.blocks[join].preds.len() == 2;
    for p in s.blocks[join].phis.clone() {
        let p = s.resolve(p);
        s.nodes[p as usize].ins[plain] = if p == phi { new } else { s.nodes[p as usize].ins[plain] };
        s.nodes[p as usize].ins.remove(added);
    }
    if alone {
        s.moved[phi as usize] = new;
        s.blocks[join].phis.retain(|p| *p != phi);
    }
    s.blocks[join].preds.remove(added);
    let b = &mut s.blocks[h];
    b.succs = vec![join];
    b.end = End::To(join);
    let b = &mut s.blocks[more];
    (b.effects, b.preds, b.succs, b.end) = (Vec::new(), Vec::new(), Vec::new(), End::Stop);
    true
}

/// `strcpy` and `strcat`, each a loop over the bytes.
pub fn strings(s: &mut Ssa, image: &Image) {
    let mut some = false;
    for h in 0..s.blocks.len() {
        some |= length(s, h);
    }
    for h in 0..s.blocks.len() {
        some |= copied(s, h) || joined(s, h, image);
    }
    if some {
        s.settle();
    }
}

/// A block that goes round until the byte it loads is zero: the way out, that load and where it's
/// from.
fn until_zero(s: &Ssa, h: usize) -> Option<(usize, Id, Id)> {
    let End::If { cond, yes, no } = s.blocks[h].end else { return None };
    let out = if yes == h { no } else { yes };
    let c = s.node(cond);
    let same = match c.kind {
        Kind::Op(OpCode::Int(IntOp::Equal)) => yes == out,
        Kind::Op(OpCode::Int(IntOp::NotEqual)) => no == out,
        _ => return None,
    };
    let load = s.resolve(*c.ins.first()?);
    let l = s.node(load);
    let is = same && out != h && (yes == h || no == h) && l.kind == Kind::Load && l.size == 1 && l.block as usize == h && s.constant(c.ins[1]) == Some(0);
    is.then(|| (out, load, s.resolve(l.ins[0])))
}

/// The number that goes up by one each time round, where nothing else goes round with it: what it
/// starts with, and the way in.
fn counter(s: &Ssa, h: usize, phi: Id) -> Option<(Id, usize)> {
    let next = (0..s.nodes.len() as Id).find(|k| s.resolve(*k) == *k && past(s, *k, 1) == Some(phi) && start(s, h, phi, *k).is_some())?;
    let live = s.live();
    if s.blocks[h].phis.iter().any(|p| s.resolve(*p) != phi && live[s.resolve(*p) as usize]) {
        return None;
    }
    start(s, h, phi, next)
}

/// Whether something outside a loop's block uses a value.
fn wanted(s: &Ssa, h: usize, value: impl Fn(Id) -> bool) -> bool {
    let live = s.live();
    s.nodes.iter().enumerate().any(|(k, n)| live[k] && s.resolve(k as Id) == k as Id && n.block as usize != h && n.ins.iter().any(|i| value(s.resolve(*i))))
}

/// Leave a loop out: only these effects are left of it.
fn straight(s: &mut Ssa, h: usize, before: usize, out: usize, effects: Vec<Id>) {
    let b = &mut s.blocks[h];
    b.effects = effects;
    b.phis.clear();
    b.preds = vec![before];
    b.succs = vec![out];
    b.end = End::To(out);
}

/// `mov cl, [eax]; mov [edx + eax], cl; inc eax; test cl, cl`, with the distance between the two
/// strings in `edx`.
fn copied(s: &mut Ssa, h: usize) -> bool {
    let Some((out, load, phi)) = until_zero(s, h) else { return false };
    let Some((from, before)) = counter(s, h, phi) else { return false };
    let [first, store] = s.blocks[h].effects[..] else { return false };
    let st = s.node(store);
    if s.resolve(first) != load || st.kind != Kind::Store || s.resolve(st.ins[1]) != load {
        return false;
    }
    let sum = s.node(st.ins[0]);
    if sum.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
        return false;
    }
    let once = |i: Id| {
        let n = s.node(i);
        if n.kind == Kind::Op(OpCode::Int(IntOp::Multiply)) && s.constant(n.ins[1]) == Some(1) { s.resolve(n.ins[0]) } else { s.resolve(i) }
    };
    let ends = [once(sum.ins[0]), once(sum.ins[1])];
    let Some(between) = ends.iter().find(|e| **e != phi).filter(|_| ends.contains(&phi)) else { return false };
    let d = s.node(*between);
    if d.kind != Kind::Op(OpCode::Int(IntOp::Subtract)) || s.resolve(d.ins[1]) != from {
        return false;
    }
    let to = s.resolve(d.ins[0]);
    if wanted(s, h, |i| i == phi || past(s, i, 1) == Some(phi)) {
        return false;
    }
    let (at, addr) = (s.node(store).at, s.node(store).addr);
    let n = s.raw(Kind::Text(Text::Put), vec![to, from], 0, addr, h as u32);
    s.nodes[n as usize].at = at;
    // Where it stopped is left in a register for nobody.
    let nothing = s.raw(Kind::Undef, Vec::new(), 4, addr, h as u32);
    let left: Vec<Id> = (0..n).filter(|i| s.resolve(*i) == *i && (*i == phi || past(s, *i, 1) == Some(phi))).collect();
    for i in left {
        s.moved[i as usize] = nothing;
    }
    // The last one was zero.
    s.moved[load as usize] = s.number(0, 1, n);
    straight(s, h, before, out, vec![n]);
    true
}

/// `dec edi`, a loop with `mov al, [edi + 1]; inc edi` to the zero, and there the other string: its
/// bytes one word after the other, or as many as `strlen` said.
fn joined(s: &mut Ssa, h: usize, image: &Image) -> bool {
    let Some((out, load, place)) = until_zero(s, h) else { return false };
    let Some(phi) = past(s, place, 1) else { return false };
    let Some((one_less, before)) = counter(s, h, phi) else { return false };
    if s.blocks[h].effects.len() != 1 || s.resolve(s.blocks[h].effects[0]) != load || s.blocks[out].preds != [h] {
        return false;
    }
    let below = s.node(one_less);
    let less = |c: Id| s.constant(c).map(|c| c as u32) == Some(u32::MAX);
    let to = match below.kind {
        Kind::Stack(k) => s.stack(k + 1, one_less),
        Kind::Op(OpCode::Int(IntOp::Add)) if less(below.ins[1]) => s.resolve(below.ins[0]),
        Kind::Op(OpCode::Int(IntOp::Subtract)) if s.constant(below.ins[1]) == Some(1) => s.resolve(below.ins[0]),
        _ => return false,
    };
    // How far from the zero a place is.
    let end = |s: &Ssa, i: Id| past(s, i, 1) == Some(phi);
    let far = |s: &Ssa, i: Id| -> Option<u64> {
        let n = s.node(i);
        if end(s, i) {
            return Some(0);
        }
        if n.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
            return None;
        }
        let (of, c) = (s.resolve(n.ins[0]), s.constant(n.ins[1])?);
        if of == phi { c.checked_sub(1) } else { end(s, of).then_some(c) }
    };
    let effects = s.blocks[out].effects.clone();
    let mut gone = Vec::new();
    let mut from = None;
    let copies: Vec<Id> = effects.iter().copied().filter(|e| s.node(*e).kind == Kind::Text(Text::Copy)).take(2).collect();
    if let [a, b] = copies[..]
        && end(s, s.node(a).ins[0])
        && let source = s.resolve(s.node(a).ins[1])
        && let and = s.node(s.node(b).ins[2])
        && and.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And)))
        && s.constant(and.ins[1]) == Some(3)
        && let Some(length) = past(s, and.ins[0], 1)
        && s.node(length).kind == Kind::Text(Text::Length)
        && s.resolve(s.node(length).ins[0]) == source
    {
        gone.extend([a, b]);
        from = Some(source);
        // It's only for this.
        let total = s.resolve(and.ins[0]);
        let live = s.live();
        let used = |x: Id| s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.ins.iter().any(|i| s.resolve(*i) == x)).count();
        if used(length) == 1 && used(total) == 2 {
            for b in &mut s.blocks {
                b.effects.retain(|e| *e != length);
            }
        }
    } else {
        let mut text = None;
        let mut n = 0u32;
        for e in &effects {
            let x = s.node(*e);
            if x.kind != Kind::Store || far(s, x.ins[0]) != Some(u64::from(n)) {
                continue;
            }
            let l = s.node(x.ins[1]);
            let at = if l.kind == Kind::Load { s.constant(l.ins[0]).map(|a| a as u32) } else { None };
            let Some(at) = at else { break };
            let start = *text.get_or_insert(at);
            if at != start + n {
                break;
            }
            n += l.size;
            gone.push(*e);
            gone.push(s.resolve(x.ins[1]));
        }
        if let Some(t) = text
            && image.cstr(t).is_some_and(|c| c.len() as u32 + 1 == n)
        {
            from = Some(s.raw(Kind::Const(u64::from(t)), Vec::new(), 4, s.node(gone[0]).addr, out as u32));
        }
    }
    let Some(from) = from else { return false };
    let first = gone[0];
    let left: Vec<Id> = effects.iter().copied().filter(|e| !gone.contains(&s.resolve(*e)) && !gone.contains(e)).collect();
    // Nothing else is done with where it ended.
    let live = s.live();
    let around = |i: Id| i == phi || past(s, i, 1) == Some(phi) || far(s, i).is_some();
    let other = s.nodes.iter().enumerate().any(|(k, n)| {
        live[k]
            && s.resolve(k as Id) == k as Id
            && n.block as usize != h
            && !gone.contains(&(k as Id))
            && n.ins.iter().any(|i| around(s.resolve(*i)))
            && !around(k as Id)
            && {
                // The place the second copy starts is worked out from the first's.
                !(copies.len() == 2 && gone.contains(&copies[1]) && s.resolve(s.node(copies[1]).ins[0]) == k as Id)
            }
    });
    if other {
        return false;
    }
    let (at, addr) = (s.node(first).at, s.node(first).addr);
    let n = s.raw(Kind::Text(Text::Join), vec![to, from], 0, addr, out as u32);
    s.nodes[n as usize].at = at;
    let place = effects.iter().take_while(|e| **e != first).filter(|e| left.contains(e)).count();
    let mut left = left;
    left.insert(place, n);
    s.blocks[out].effects = left;
    straight(s, h, before, out, Vec::new());
    true
}

/// `strlen` where registers have eight bytes: a number that starts one below zero counts up to the zero.
pub fn counted(s: &mut Ssa) {
    let mut some = false;
    for h in 0..s.blocks.len() {
        some |= count(s, h);
    }
    if some {
        s.settle();
    }
}

fn count(s: &mut Ssa, h: usize) -> bool {
    let End::If { cond, yes, no } = s.blocks[h].end else { return false };
    let (out, goes) = if yes == h { (no, IntOp::NotEqual) } else { (yes, IntOp::Equal) };
    let ([load], [phi]) = (&s.blocks[h].effects[..], &s.blocks[h].phis[..]) else { return false };
    let (load, phi, c) = (s.resolve(*load), s.resolve(*phi), s.node(cond));
    let l = s.node(load);
    let tests = c.kind == Kind::Op(OpCode::Int(goes)) && s.resolve(c.ins[0]) == load && s.constant(c.ins[1]) == Some(0);
    if !tests || out == h || (yes != h && no != h) || l.kind != Kind::Load || l.size != 1 {
        return false;
    }
    let steps = |k: &Id| s.resolve(*k) == *k && past(s, *k, 1) == Some(phi);
    let Some(next) = (0..s.nodes.len() as Id).find(steps) else { return false };
    let Some((first, before)) = start(s, h, phi, next) else { return false };
    let place = s.node(l.ins[0]);
    let [a, b] = place.ins[..] else { return false };
    let (a, b) = (s.resolve(a), s.resolve(b));
    let from = if a == next { b } else { a };
    let sum = place.kind == Kind::Op(OpCode::Int(IntOp::Add)) && (a == next || b == next);
    if !sum || s.constant(first) != Some(u64::MAX) || s.node(from).block as usize == h {
        return false;
    }
    // Nothing else may look at what goes round.
    let live = s.live();
    let sees = |k: usize| s.nodes[k].ins.iter().map(|i| s.resolve(*i)).any(|i| i == phi && k as Id != next || i == load && k as Id != s.resolve(cond));
    if (0..live.len()).any(|k| live[k] && s.moved[k] == k as Id && sees(k)) {
        return false;
    }
    let (at, addr) = (l.at, l.addr);
    let n = s.raw(Kind::Text(Text::Length), vec![from], 8, addr, h as u32);
    s.nodes[n as usize].at = at;
    s.moved[next as usize] = n;
    let b = &mut s.blocks[h];
    b.effects = vec![n];
    b.phis.clear();
    b.preds = vec![before];
    b.succs = vec![out];
    b.end = End::To(out);
    true
}

/// `x + n` for one `x`: the `x`.
fn past(s: &Ssa, id: Id, n: u64) -> Option<Id> {
    let e = s.node(id);
    (e.kind == Kind::Op(OpCode::Int(IntOp::Add)) && s.constant(e.ins[1]) == Some(n)).then(|| s.resolve(e.ins[0]))
}

/// The value a pointer that a loop steps starts with, and the way in it comes by.
fn start(s: &Ssa, h: usize, phi: Id, next: Id) -> Option<(Id, usize)> {
    let n = s.node(phi);
    let ([a, b], [p, q]) = (&n.ins[..], &s.blocks[h].preds[..]) else { return None };
    if n.kind != Kind::Phi || n.block as usize != h {
        return None;
    }
    if s.resolve(*b) == next { Some((s.resolve(*a), *p)) } else { (s.resolve(*a) == next).then(|| (s.resolve(*b), *q)) }
}

/// From 2005 on, `strlen`: a loop to the zero, and then the place after it less the second byte's.
fn length(s: &mut Ssa, h: usize) -> bool {
    let End::If { cond, yes, no } = s.blocks[h].end else { return false };
    let out = if yes == h { no } else { yes };
    let ([load], c) = (&s.blocks[h].effects[..], s.node(cond)) else { return false };
    let load = s.resolve(*load);
    let same = match c.kind {
        Kind::Op(OpCode::Int(IntOp::Equal)) => yes == out,
        Kind::Op(OpCode::Int(IntOp::NotEqual)) => no == out,
        _ => return false,
    };
    let l = s.node(load);
    if !same || out == h || (yes != h && no != h) || l.kind != Kind::Load || l.size != 1 || s.resolve(c.ins[0]) != load || s.constant(c.ins[1]) != Some(0) {
        return false;
    }
    let phi = s.resolve(l.ins[0]);
    let steps = |k: &Id| s.resolve(*k) == *k && past(s, *k, 1) == Some(phi);
    let Some(next) = (0..s.nodes.len() as Id).find(steps) else { return false };
    let Some((from, before)) = start(s, h, phi, next) else { return false };
    // Something else that goes round with it makes it another loop.
    if s.blocks[h].phis.iter().any(|p| s.resolve(*p) != phi && s.live()[s.resolve(*p) as usize]) {
        return false;
    }
    let (at, addr) = (s.node(load).at, s.node(load).addr);
    let n = s.raw(Kind::Text(Text::Length), vec![from], 4, addr, h as u32);
    s.nodes[n as usize].at = at;
    let end = s.derived(OpCode::Int(IntOp::Add), vec![from, n], 4, n);
    let one = s.number(1, 4, n);
    let after = s.derived(OpCode::Int(IntOp::Add), vec![end, one], 4, n);
    for k in 0..n {
        let e = &s.nodes[k as usize];
        if s.moved[k as usize] != k || e.kind != Kind::Op(OpCode::Int(IntOp::Subtract)) || s.resolve(e.ins[0]) != next {
            continue;
        }
        let taken = s.resolve(e.ins[1]);
        if past(s, taken, 1) == Some(from) {
            s.moved[k as usize] = n;
        } else if taken == from {
            s.moved[k as usize] = s.derived(OpCode::Int(IntOp::Add), vec![n, one], 4, n);
        }
    }
    s.moved[next as usize] = after;
    s.moved[phi as usize] = end;
    let b = &mut s.blocks[h];
    b.effects = vec![n];
    b.phis.clear();
    b.preds = vec![before];
    b.succs = vec![out];
    b.end = End::To(out);
    true
}

/// `strcmp`: two bytes each time round, then `sbb eax, eax; sbb eax, -1` for the sign, or zero.
fn order(s: &mut Ssa, h: usize) -> bool {
    let told = |c: &[Instruction]| {
        c.windows(2).any(|w| w[0].mnemonic() == Mnemonic::Sbb && w[1].mnemonic() == Mnemonic::Sbb && w[0].op0_register() == w[1].op0_register())
    };
    let code = |s: &Ssa, b: usize| s.code.get(s.blocks[b].code.clone()).unwrap_or(&[]).to_vec();
    // The first test: to the sign when the bytes differ.
    let End::If { yes, no, .. } = s.blocks[h].end else { return false };
    let Some(sign) = [yes, no].into_iter().find(|b| told(&code(s, *b))) else { return false };
    let second = if sign == yes { no } else { yes };
    let End::If { yes, no, .. } = s.blocks[second].end else { return false };
    // Its preds: the two places that compare.
    let [a, b] = s.blocks[sign].preds[..] else { return false };
    let other = if a == h { b } else { a };
    let Some(zero) = [yes, no].into_iter().find(|k| *k != other) else { return false };
    if (a != h && b != h) || !code(s, zero).first().is_some_and(clears) {
        return false;
    }
    // What's done with it can be there twice, once after each.
    let twice = {
        let (one, two) = (code(s, sign), code(s, zero));
        let after = one.iter().rposition(|i| i.mnemonic() == Mnemonic::Sbb).map_or(one.len(), |k| k + 1);
        let same = one.len() > after && one.len() - after == two.len() - 1 && one[after..].iter().zip(&two[1..]).all(|(a, b)| a.to_string() == b.to_string());
        same.then(|| one[after - 1].ip32())
    };
    let join = match (&s.blocks[sign].end, &s.blocks[zero].end) {
        (End::To(a), End::To(b)) if a == b => *a,
        _ if twice.is_some() => sign,
        _ => return false,
    };
    if s.blocks[h].phis.is_empty() {
        return false;
    }
    // Both texts, by the loads of the first test in the order they're written.
    let loads: Vec<Id> = s.blocks[h].effects.iter().map(|e| s.resolve(*e)).filter(|e| s.node(*e).kind == Kind::Load && s.node(*e).size == 1).collect();
    let [x, y] = loads[..] else { return false };
    let mut from = Vec::new();
    let mut before = None;
    for l in [x, y] {
        let phi = s.resolve(s.node(l).ins[0]);
        let steps = |k: &Id| s.resolve(*k) == *k && past(s, *k, 2) == Some(phi);
        let Some((v, p)) = (0..s.nodes.len() as Id).find(steps).and_then(|n| start(s, h, phi, n)) else { return false };
        from.push(v);
        before = Some(p);
    }
    let Some(before) = before else { return false };
    if let Some(at) = twice.filter(|_| join == sign) {
        return order_twice(s, [h, second, other, sign, zero], from, x, before, at);
    }
    let ways = |b: usize, s: &Ssa| s.blocks[join].preds.iter().position(|p| *p == b);
    let (Some(i), Some(_)) = (ways(sign, s), ways(zero, s)) else { return false };
    let Some(result) = s.blocks[join]
        .phis
        .iter()
        .map(|p| s.resolve(*p))
        .find(|p| s.node(*p).ins.get(ways(zero, s).unwrap_or(0)).is_some_and(|v| s.constant(*v) == Some(0)) && s.node(*p).size == 4)
    else {
        return false;
    };
    let (at, addr) = (s.node(x).at, s.node(x).addr);
    let n = s.raw(Kind::Text(Text::Order), from, 4, addr, h as u32);
    s.nodes[n as usize].at = at;
    // The way the sign came by is the only one left of the two.
    let k = ways(zero, s).unwrap_or(0);
    let phis: Vec<Id> = s.blocks[join].phis.iter().map(|p| s.resolve(*p)).collect();
    for p in phis {
        s.nodes[p as usize].ins.remove(k);
    }
    let i = if k < i { i - 1 } else { i };
    s.blocks[join].preds.remove(k);
    s.blocks[join].preds[i] = h;
    if let Some(v) = s.nodes[result as usize].ins.get_mut(i) {
        *v = n;
    }
    let b = &mut s.blocks[h];
    b.effects = vec![n];
    b.phis.clear();
    b.preds = vec![before];
    b.succs = vec![join];
    b.end = End::To(join);
    for k in [sign, zero, other, second] {
        let b = &mut s.blocks[k];
        (b.effects, b.phis, b.preds, b.succs, b.end) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), End::Stop);
    }
    true
}

/// The same where what follows is there after the sign and after the zero: only the first is left.
/// `made` is the instruction the sign is ready after.
fn order_twice(s: &mut Ssa, [h, second, other, sign, zero]: [usize; 5], from: Vec<Id>, first: Id, before: usize, made: u32) -> bool {
    let live = s.live();
    let mut found: BTreeSet<Id> = BTreeSet::new();
    let mut take = |i: Id| {
        let i = s.resolve(i);
        if s.node(i).addr == made && s.node(i).size == 4 {
            found.insert(i);
        }
    };
    for (k, n) in s.nodes.iter().enumerate() {
        if live[k] && s.resolve(k as Id) == k as Id && n.addr != made {
            n.ins.iter().for_each(|i| take(*i));
        }
    }
    if let End::Return { eax, .. } = s.blocks[sign].end {
        take(eax);
    }
    let [value] = found.into_iter().collect::<Vec<_>>()[..] else { return false };
    let (at, addr) = (s.node(first).at, s.node(first).addr);
    let n = s.raw(Kind::Text(Text::Order), from, 4, addr, h as u32);
    s.nodes[n as usize].at = at;
    s.moved[value as usize] = n;
    for t in s.blocks[zero].succs.clone() {
        let Some(k) = s.blocks[t].preds.iter().position(|p| *p == zero) else { continue };
        s.blocks[t].preds.remove(k);
        for p in s.blocks[t].phis.clone() {
            let p = s.resolve(p) as usize;
            if s.nodes[p].kind == Kind::Phi && k < s.nodes[p].ins.len() {
                s.nodes[p].ins.remove(k);
            }
        }
    }
    s.blocks[sign].preds = vec![h];
    s.blocks[sign].phis.clear();
    let b = &mut s.blocks[h];
    b.effects = vec![n];
    b.phis.clear();
    b.preds = vec![before];
    b.succs = vec![sign];
    b.end = End::To(sign);
    for k in [zero, other, second] {
        let b = &mut s.blocks[k];
        (b.effects, b.phis, b.preds, b.succs, b.end) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), End::Stop);
    }
    true
}

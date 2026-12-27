//! Library functions Visual C++ writes out where they're called, as loops of their own.

use crate::copies::apart;
use crate::image::Image;
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode};
use crate::shape::clears;
use crate::ssa::{End, Id, Kind, Ssa, Text};
use iced_x86::{Instruction, Mnemonic};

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
    let (End::To(join), End::To(to)) = (&s.blocks[sign].end, &s.blocks[zero].end) else { return false };
    let join = *join;
    if *to != join || s.blocks[h].phis.is_empty() {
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

//! Numbers and addresses of two words, put together from the halves 16-bit code works on.

use crate::pcode::{AnalysisOp, BoolOp, IntOp, IntSign, OpCode};
use crate::ssa::{End, Id, Kind, Ssa, Text};
use std::collections::BTreeSet;

/// Put the halves of numbers of two words together, and those of far addresses.
pub fn whole(s: &mut Ssa) {
    comparisons(s);
    crate::pairs::join(s, false, false, &[]);
    // A variable of two words had a place for each before it was known.
    let two: BTreeSet<i32> = s
        .nodes
        .iter()
        .filter(|n| matches!(n.kind, Kind::Load | Kind::Store) && n.size == 8)
        .filter_map(|n| if let Kind::Stack(k) = s.node(n.ins[0]).kind { Some(k) } else { None })
        .collect();
    for k in two {
        let at = |s: &Ssa, k: i32| s.objects.iter().position(|o| o.0 == k && o.1 == k + 4);
        if let (Some(a), Some(b)) = (at(s, k), at(s, k + 4)) {
            s.objects[a].1 = k + 8;
            s.objects.remove(b);
        }
    }
    far_stores(s);
    let live = s.live();
    // The lower half alone goes up with an address, wherever that is.
    let pairs: Vec<usize> = (0..live.len())
        .filter(|k| live[*k] && s.resolve(*k as Id) == *k as Id && s.nodes[*k].size == 8 && s.nodes[*k].kind == Kind::Op(OpCode::Piece))
        .collect();
    for id in pairs {
        if let Some(new) = address(s, id as Id).filter(|n| *n != id as Id) {
            s.moved[id] = new;
        }
    }
    let live = s.live();
    for id in (0..live.len()).filter(|k| live[*k]) {
        let addresses = match s.nodes[id].kind {
            Kind::Text(Text::Copy) => 2,
            Kind::Load | Kind::Store | Kind::Text(_) => 1,
            _ => continue,
        };
        for k in 0..addresses.min(s.nodes[id].ins.len()) {
            let at = s.nodes[id].ins[k];
            if let Some(new) = address(s, at) {
                s.nodes[id].ins[k] = new;
            }
        }
    }
    s.settle();
}

/// Two words stored next to each other that are a far address and something added to it.
fn far_stores(s: &mut Ssa) {
    for b in 0..s.blocks.len() {
        let stores: Vec<Id> = s.blocks[b].effects.iter().copied().filter(|e| s.node(*e).kind == Kind::Store).collect();
        for w in stores.windows(2) {
            let (m, n) = (s.node(w[0]).clone(), s.node(w[1]).clone());
            if m.size != 4 || n.size != 4 || s.node(m.ins[1]).size != 4 || s.node(n.ins[1]).size != 4 {
                continue;
            }
            let ((p, i), (q, j)) = (crate::copies::apart(s, m.ins[0]), crate::copies::apart(s, n.ins[0]));
            let gap = if p == crate::copies::From::Stack { 4 } else { 2 };
            let (low, high) = if i < j { (&m, &n) } else { (&n, &m) };
            // The upper half is only a segment that was loaded with the lower one.
            if p != q || (i - j).abs() != gap || s.node(high.ins[1]).kind != Kind::Load || s.node(low.ins[1]).kind != Kind::Op(OpCode::Int(IntOp::Add)) {
                continue;
            }
            let whole = s.raw(Kind::Op(OpCode::Piece), vec![high.ins[1], low.ins[1]], 8, n.addr, n.block);
            s.nodes[whole as usize].at = n.at;
            if let Some(new) = address(s, whole) {
                let to = low.ins[0];
                (s.nodes[w[1] as usize].ins, s.nodes[w[1] as usize].size) = (vec![to, new], 8);
                s.blocks[b].effects.retain(|e| *e != w[0]);
            }
        }
    }
}

/// A segment and a place in it as one address and how far past it.
fn address(s: &mut Ssa, id: Id) -> Option<Id> {
    let id = s.resolve(id);
    let n = s.node(id).clone();
    if n.kind != Kind::Op(OpCode::Piece) || n.size != 8 {
        return None;
    }
    let (hi, mut lo) = (s.resolve(n.ins[0]), s.resolve(n.ins[1]));
    if let Some(w) = crate::pairs::one(s, hi, lo) {
        return Some(w);
    }
    // What's added to the lower half alone is added to the address.
    let mut more = Vec::new();
    for _ in 0..8 {
        let x = s.node(lo).clone();
        if x.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
            return None;
        }
        let ways = [(x.ins[0], x.ins[1]), (x.ins[1], x.ins[0])];
        if let Some((w, by)) = ways.into_iter().find_map(|(a, b)| Some((crate::pairs::one(s, hi, a)?, b))) {
            more.push(by);
            return Some(more.into_iter().rev().fold(w, |at, by| s.derived(OpCode::Analysis(AnalysisOp::PointerAdd), vec![at, by], 8, id)));
        }
        more.push(s.resolve(x.ins[1]));
        lo = s.resolve(x.ins[0]);
    }
    None
}

/// Whether a word is loaded from where a number of two words is loaded whole.
pub fn half(s: &Ssa, live: &[bool], id: Id) -> bool {
    let place = |i: Id| crate::copies::apart(s, s.node(i).ins[0]);
    if s.node(id).kind != Kind::Load || s.node(id).size != 4 {
        return false;
    }
    let (p, k) = place(id);
    s.nodes.iter().enumerate().any(|(j, n)| {
        live.get(j) == Some(&true) && n.kind == Kind::Load && n.size == 8 && {
            let (q, i) = place(j as Id);
            p == q && (0..=4).contains(&(k - i))
        }
    })
}

/// Whether every way back leaves something in the upper word's register that nothing else is for.
pub fn gives_two(s: &Ssa) -> bool {
    let mut bare = s.clone();
    let zero = bare.number(0, 4, 0);
    for b in &mut bare.blocks {
        if let End::Return { eax, st0, .. } = b.end {
            b.end = End::Return { eax, edx: zero, st0 };
        }
    }
    let live = bare.live();
    let from = |id: Id| {
        let n = s.node(id);
        (n.kind == Kind::Op(OpCode::Subpiece)).then(|| s.resolve(n.ins[0]))
    };
    // Multiplying two words and dividing by one leave something there whether it's wanted or not.
    let left = |id: Id| {
        let widened = |i: &Id| matches!(s.node(*i).kind, Kind::Op(OpCode::Int(IntOp::Extension(_))) | Kind::Const(_));
        let one = |n: &crate::ssa::Node| match n.kind {
            // One that was called for it gives both.
            _ if s.helped.contains(&n.addr) => false,
            Kind::Op(OpCode::Int(IntOp::Multiply)) => n.ins.iter().all(widened),
            Kind::Op(OpCode::Int(IntOp::Divide(_) | IntOp::Remainder(_))) => n.size == 4 || n.ins.get(1).is_some_and(widened),
            _ => false,
        };
        one(s.node(id)) || from(id).is_some_and(|x| one(s.node(x)))
    };
    let mut any = false;
    let all = s.blocks.iter().all(|b| {
        let End::Return { eax, edx, .. } = b.end else { return true };
        any = true;
        if s.resolve(edx) == s.resolve(eax) {
            return false;
        }
        if from(edx).is_some() && from(edx) == from(eax) && !left(s.resolve(edx)) {
            return true;
        }
        let number = |id: Id| matches!(s.node(id).kind, Kind::Const(_));
        if !number(edx) && !number(eax) && !left(s.resolve(edx)) && crate::pairs::fit(&mut s.clone(), edx, eax) {
            return true;
        }
        // Half of a number that's looked at whole was only loaded for that.

        // Whatever way it came.
        let (mut todo, mut seen) = (vec![s.resolve(edx)], BTreeSet::new());
        while let Some(id) = todo.pop() {
            if !seen.insert(id) {
                continue;
            }
            let n = s.node(id);
            match n.kind {
                Kind::Phi => todo.extend(n.ins.iter().map(|i| s.resolve(*i))),
                Kind::Undef | Kind::Entry(_) | Kind::Gave(_) => return false,
                _ if live[id as usize] || left(id) || half(s, &live, id) || from(id).is_some_and(|x| live[x as usize]) => return false,
                _ => {}
            }
        }
        true
    });
    any && all
}

/// Which of two numbers is more, by both halves: less, the same or more, for each.
const WAYS: [i8; 3] = [-1, 0, 1];

/// The two that are compared, whether it goes by the sign, and for which ways it holds.
type Compared = ((Id, Id), Option<IntSign>, [bool; 3]);

/// A comparison of two numbers of one word: the two, whether it goes by the sign, and for which
/// ways it holds.
fn compared(s: &Ssa, id: Id) -> Option<Compared> {
    let n = s.node(id);
    let Kind::Op(o) = n.kind else { return None };
    if o == OpCode::Bool(BoolOp::Negate) {
        let (p, sign, holds) = compared(s, n.ins[0])?;
        return Some((p, sign, holds.map(|h| !h)));
    }
    let (sign, holds) = match o {
        OpCode::Int(IntOp::Equal) => (None, [false, true, false]),
        OpCode::Int(IntOp::NotEqual) => (None, [true, false, true]),
        OpCode::Int(IntOp::LessThan(g)) => (Some(g), [true, false, false]),
        OpCode::Int(IntOp::LessThanOrEqual(g)) => (Some(g), [true, true, false]),
        _ => return None,
    };
    (s.node(n.ins[0]).size == 4).then(|| ((s.resolve(n.ins[0]), s.resolve(n.ins[1])), sign, holds))
}

/// Two words are the same value.
fn same(s: &Ssa, a: Id, b: Id) -> bool {
    let (x, y) = (s.node(a), s.node(b));
    a == b
        || s.constant(a).is_some() && s.constant(a) == s.constant(b)
        // Looked at again with nothing between but this.
        || x.kind == Kind::Load && y.kind == Kind::Load && x.size == y.size && crate::copies::apart(s, x.ins[0]) == crate::copies::apart(s, y.ins[0])
}

/// Blocks that compare two numbers of two words, the upper halves first, are one comparison.
pub fn comparisons(s: &mut Ssa) {
    for a in 0..s.blocks.len() {
        // The lower halves' sides may be found the other way round.
        let sure = |f: &Found| mates(s, f.upper.0, f.lower.0) + mates(s, f.upper.1, f.lower.1);
        // Asked whether they're the same, it can be the lower halves first.
        let other = |f: Found| if f.op == IntOp::Equal { Found { upper: f.lower, lower: f.upper, ..f } } else { f };
        let ways = [false, true].into_iter().filter_map(|turn| comparison(s, a, turn));
        let found = ways.map(|f| if sure(&f) > 0 { f } else { other(f) }).rev().filter(|f| sure(f) > 0).max_by_key(sure);
        if let Some(f) = found {
            join(s, a, &f);
        }
    }
}

/// The number of two words made of a word with its sign, where these are that sign and the word.
fn widened(s: &Ssa, hi: Id, lo: Id) -> Option<Id> {
    let h = s.node(hi);
    let whole = (h.kind == Kind::Op(OpCode::Subpiece) && s.constant(h.ins[1]) == Some(4)).then(|| s.resolve(h.ins[0]))?;
    let n = s.node(whole);
    (n.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) && s.resolve(n.ins[0]) == s.resolve(lo)).then_some(whole)
}

/// How sure it is that two words are the upper and the lower half of one number; less than nothing
/// when they aren't.
fn mates(s: &Ssa, hi: Id, lo: Id) -> i32 {
    if widened(s, hi, lo).is_some() {
        return 3;
    }
    let (h, l) = (s.node(hi), s.node(lo));
    let part = |n: &crate::ssa::Node| (n.kind == Kind::Op(OpCode::Subpiece)).then(|| (s.resolve(n.ins[0]), s.constant(n.ins[1])));
    match (&h.kind, &l.kind) {
        (Kind::Const(_), Kind::Const(_)) => 1,
        (Kind::Const(_), _) | (_, Kind::Const(_)) => 0,
        (Kind::Load, Kind::Load) => {
            let ((a, j), (b, k)) = (crate::copies::apart(s, h.ins[0]), crate::copies::apart(s, l.ins[0]));
            let gap = if a == crate::copies::From::Stack { 4 } else { 2 };
            if a == b && j == k + gap { 3 } else { -3 }
        }
        (Kind::Load, _) | (_, Kind::Load) => -1,
        _ => match (part(h), part(l)) {
            (Some((x, Some(4))), Some((y, Some(0)))) if x == y => 3,
            _ => 1,
        },
    }
}

/// One found: the blocks after the first, the halves (upper, then lower), the operator, whether it's
/// asked for the opposite, and where to go when that holds and when not.
struct Found {
    rest: Vec<usize>,
    upper: (Id, Id),
    lower: (Id, Id),
    op: IntOp,
    not: bool,
    to: (usize, usize),
}

fn comparison(s: &Ssa, a: usize, turn: bool) -> Option<Found> {
    let ends = |b: usize| if let End::If { cond, yes, no } = s.blocks[b].end { Some((compared(s, cond)?, yes, no)) } else { None };
    let (((x, y), _, _), ..) = ends(a)?;
    // Looked at again, both have to be as they were.
    let read = [x, y].iter().filter(|i| s.node(**i).kind == Kind::Load).map(|i| s.node(*i).at).min().unwrap_or(u32::MAX);
    if s.blocks[a].effects.iter().any(|e| s.node(*e).kind != Kind::Load && s.node(*e).at > read) {
        return None;
    }
    // Each block after it, only there for this.
    let quiet = |b: usize, from: &[usize]| {
        s.blocks[b].preds.len() == 1
            && from.contains(&s.blocks[b].preds[0])
            && s.blocks[b].phis.is_empty()
            && s.blocks[b].effects.iter().all(|e| s.node(*e).kind == Kind::Load)
    };
    let mut chain = vec![a];
    let (mut lower, mut upper_sign, mut lower_sign) = (None, None, None);
    // Which way the sides go in each: the same as in the first, or turned round.
    let mut ways: Vec<(usize, bool, bool)> = Vec::new();
    let mut k = 0;
    while k < chain.len() && chain.len() < 5 {
        let b = chain[k];
        let ((p, sign, _), yes, no) = ends(b)?;
        let is = |q: (Id, Id)| if same(s, p.0, q.0) && same(s, p.1, q.1) { Some(false) } else { (same(s, p.0, q.1) && same(s, p.1, q.0)).then_some(true) };
        if let Some(t) = is((x, y)) {
            upper_sign = upper_sign.or(sign);
            ways.push((b, true, t));
        } else {
            let q = *lower.get_or_insert(p);
            ways.push((b, false, is(q)?));
            lower_sign = lower_sign.or(sign);
        }
        for t in [yes, no] {
            if !chain.contains(&t)
                && quiet(t, &chain)
                && ends(t).is_some_and(|((q, ..), ..)| {
                    let one = |r: (Id, Id)| same(s, q.0, r.0) && same(s, q.1, r.1) || same(s, q.0, r.1) && same(s, q.1, r.0);
                    one((x, y)) || lower.is_none_or(one)
                })
            {
                chain.push(t);
            }
        }
        k += 1;
    }
    let (lx, ly) = lower?;
    if lower_sign == Some(IntSign::Signed) {
        return None;
    }
    let go = |high: i8, low: i8| -> Option<usize> {
        let mut b = a;
        for _ in 0..6 {
            let Some((_, upper, turned)) = ways.iter().find(|w| w.0 == b) else { return Some(b) };
            let ((_, _, holds), yes, no) = ends(b)?;
            let way = if *upper { high } else { low } * if *turned != (turn && !upper) { -1 } else { 1 };
            b = if holds[(way + 1) as usize] { yes } else { no };
        }
        None
    };
    let [less, equal, more] = [go(0, -1)?, go(0, 0)?, go(0, 1)?];
    if WAYS.iter().any(|l| go(-1, *l) != Some(less) || go(1, *l) != Some(more)) {
        return None;
    }
    // Whether both halves are nothing is asked of the two put together.
    if less == more && [y, ly].iter().chain([&x, &lx]).filter(|i| s.constant(**i) == Some(0)).count() > 1 {
        return None;
    }
    let sign = upper_sign.unwrap_or(IntSign::Signed);
    let (op, mut to) = match () {
        () if less == more && less != equal => (IntOp::Equal, (equal, less)),
        () if less == equal && more != equal => (IntOp::LessThanOrEqual(sign), (less, more)),
        () if more == equal && less != equal => (IntOp::LessThan(sign), (less, more)),
        () => return None,
    };
    // What comes right after isn't jumped to: it's asked for the way to the other.
    let not = s.blocks[to.0].start < s.blocks[to.1].start;
    if not {
        to = (to.1, to.0);
    }
    Some(Found { rest: chain[1..].to_vec(), upper: (x, y), lower: if turn { (ly, lx) } else { (lx, ly) }, op, not, to })
}

fn join(s: &mut Ssa, a: usize, f: &Found) {
    // What each way brings along has to be the same from every block it's left by.
    let from: Vec<usize> = std::iter::once(a).chain(f.rest.iter().copied()).collect();
    for t in [f.to.0, f.to.1] {
        let ways: Vec<usize> = s.blocks[t].preds.iter().enumerate().filter(|p| from.contains(p.1)).map(|p| p.0).collect();
        for phi in &s.blocks[t].phis {
            let n = s.node(*phi);
            if n.ins.len() != s.blocks[t].preds.len() || ways.iter().any(|k| s.resolve(n.ins[*k]) != s.resolve(n.ins[ways[0]])) {
                return;
            }
        }
    }
    let last = s.nodes.iter().filter(|n| n.block as usize == a).map(|n| n.at).max().unwrap_or(0);
    let mut at = last;
    let mut kept = Vec::new();
    for b in &f.rest {
        for e in std::mem::take(&mut s.blocks[*b].effects) {
            at += 1;
            kept.push(e);
            s.blocks[a].effects.push(e);
        }
        for n in s.nodes.iter_mut().filter(|n| n.block as usize == *b) {
            n.block = a as u32;
            n.at = at;
        }
    }
    let pairs = [(f.upper.0, f.lower.0), (f.upper.1, f.lower.1)];
    let whole =
        pairs.map(|(hi, lo)| widened(s, hi, lo).or_else(|| crate::pairs::one(s, hi, lo)).unwrap_or_else(|| s.derived(OpCode::Piece, vec![hi, lo], 8, lo)));
    let mut cond = s.derived(OpCode::Int(f.op), whole.to_vec(), 1, f.upper.0);
    if f.not {
        s.nodes[cond as usize].at = at + 1;
        cond = s.derived(OpCode::Bool(BoolOp::Negate), vec![cond], 1, cond);
    }
    s.nodes[cond as usize].at = at + 1;
    let (yes, no) = f.to;
    for b in &f.rest {
        (s.blocks[*b].preds, s.blocks[*b].succs, s.blocks[*b].end) = (Vec::new(), Vec::new(), End::Stop);
    }
    for t in [yes, no] {
        let ways: Vec<usize> = s.blocks[t].preds.iter().enumerate().filter(|p| from.contains(p.1)).map(|p| p.0).collect();
        for k in ways.iter().skip(1).rev() {
            s.blocks[t].preds.remove(*k);
            for phi in s.blocks[t].phis.clone() {
                s.nodes[phi as usize].ins.remove(*k);
            }
        }
        if let Some(k) = ways.first() {
            s.blocks[t].preds[*k] = a;
        }
    }
    s.blocks[a].succs = vec![yes, no];
    s.blocks[a].end = End::If { cond, yes, no };
}

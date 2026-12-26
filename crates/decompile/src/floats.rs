//! Comparisons of fractions as the source has them. A processor leaves the outcome in flags, and code
//! looks at them in many ways (`fnstsw` and `test`, `sahf`, `fucomi`, `comisd`), so each condition is
//! worked out for the four outcomes there are, and what comes out says which comparison it is.

use crate::pcode::{BoolOp, FloatOp, OpCode, evaluate};
use crate::ssa::{End, Id, Kind, Ssa};
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Less,
    Same,
    More,
    /// One of them isn't a number.
    Neither,
}

const ALL: [Outcome; 4] = [Outcome::Less, Outcome::Same, Outcome::More, Outcome::Neither];

type Pair = (Id, Id);

/// The first two numbers compared somewhere in a condition.
fn pair(s: &Ssa, id: Id, depth: u32) -> Option<Pair> {
    let n = s.node(id);
    let Kind::Op(op) = n.kind else { return None };
    match op {
        OpCode::Float(FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::Equal | FloatOp::NotEqual) => {
            Some((s.resolve(n.ins[0]), s.resolve(n.ins[1]))).filter(|p| p.0 != p.1)
        }
        OpCode::Float(_) => None,
        _ if depth > 24 => None,
        _ => n.ins.iter().find_map(|i| pair(s, *i, depth + 1)),
    }
}

/// The comparison a condition is made of, where a function does it.
fn asked(s: &Ssa, id: Id, depth: u32) -> Option<FloatOp> {
    let n = s.node(id);
    match n.kind {
        Kind::Op(OpCode::Float(o @ (FloatOp::Equal | FloatOp::NotEqual))) => (s.soft > 0 && s.node(n.ins[0]).size >= s.soft).then_some(o),
        Kind::Op(OpCode::Float(_)) => None,
        Kind::Op(_) if depth < 24 => n.ins.iter().find_map(|i| asked(s, *i, depth + 1)),
        _ => None,
    }
}

/// The two numbers a condition asks of whether either isn't one.
fn both(s: &Ssa, id: Id, depth: u32, out: &mut Vec<Id>) {
    let n = s.node(id);
    match n.kind {
        Kind::Op(OpCode::Float(FloatOp::IsNaN)) => {
            let x = s.resolve(n.ins[0]);
            if !out.contains(&x) {
                out.push(x);
            }
        }
        Kind::Op(OpCode::Bool(_) | OpCode::Int(_) | OpCode::Popcount | OpCode::Subpiece | OpCode::Piece) if depth < 24 => {
            n.ins.iter().for_each(|i| both(s, *i, depth + 1, out));
        }
        _ => {}
    }
}

/// What a condition is after one outcome of comparing two numbers, if it's about nothing else.
fn after(s: &Ssa, id: Id, p: Pair, o: Outcome, seen: &mut HashMap<Id, Option<u64>>) -> Option<u64> {
    let id = s.resolve(id);
    if let Some(v) = seen.get(&id) {
        return *v;
    }
    seen.insert(id, None);
    let n = s.node(id);
    let same = |a: Id, b: Id| s.resolve(a) == b || s.constant(a).is_some() && s.constant(a) == s.constant(b) && s.node(a).size == s.node(b).size;
    let v = match n.kind {
        Kind::Const(c) => Some(c),
        Kind::Op(OpCode::Float(FloatOp::IsNaN)) => (same(n.ins[0], p.0) || same(n.ins[0], p.1)).then_some(u64::from(o == Outcome::Neither)),
        Kind::Op(OpCode::Float(f @ (FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::Equal | FloatOp::NotEqual))) => {
            // A number that isn't the same as itself isn't one.
            let alone = (same(n.ins[0], p.0) || same(n.ins[0], p.1)) && s.resolve(n.ins[0]) == s.resolve(n.ins[1]);
            let o = if alone {
                Some(if o == Outcome::Neither { o } else { Outcome::Same })
            } else if same(n.ins[0], p.0) && same(n.ins[1], p.1) {
                Some(o)
            } else if same(n.ins[0], p.1) && same(n.ins[1], p.0) {
                Some(match o {
                    Outcome::Less => Outcome::More,
                    Outcome::More => Outcome::Less,
                    o => o,
                })
            } else {
                None
            };
            o.map(|o| {
                u64::from(match f {
                    FloatOp::LessThan => o == Outcome::Less,
                    FloatOp::LessThanOrEqual => matches!(o, Outcome::Less | Outcome::Same),
                    FloatOp::Equal => o == Outcome::Same,
                    _ => o != Outcome::Same,
                })
            })
        }
        Kind::Op(op) => {
            let ins: Option<Vec<u64>> = n.ins.iter().map(|i| after(s, *i, p, o, seen)).collect();
            let sizes: Vec<u32> = n.ins.iter().map(|i| s.node(*i).size).collect();
            ins.and_then(|i| evaluate(op, &i, &sizes, n.size))
        }
        _ => None,
    };
    seen.insert(id, v);
    v
}

/// The comparison that's true after just these outcomes.
fn write(s: &mut Ssa, (x, y): Pair, holds: [bool; 4], asked: Option<FloatOp>, like: Id) -> Option<Id> {
    let mut one = |o: FloatOp, a: Id, b: Id| s.derived(OpCode::Float(o), vec![a, b], 1, like);
    use FloatOp::{Equal, LessThan, LessThanOrEqual, NotEqual};
    Some(match holds {
        [true, false, false, false] => one(LessThan, x, y),
        [true, true, false, false] => one(LessThanOrEqual, x, y),
        [false, false, true, false] => one(LessThan, y, x),
        [false, true, true, false] => one(LessThanOrEqual, y, x),
        [false, true, false, false] if asked == Some(NotEqual) => {
            let other = one(NotEqual, x, y);
            s.derived(OpCode::Bool(BoolOp::Negate), vec![other], 1, like)
        }
        [false, true, false, false] => one(Equal, x, y),
        // Which function was asked says which it was in the source.
        [true, false, true, true] if asked == Some(Equal) => {
            let same = one(Equal, x, y);
            s.derived(OpCode::Bool(BoolOp::Negate), vec![same], 1, like)
        }
        [true, false, true, true] => one(NotEqual, x, y),
        [true, false, true, false] => {
            let (a, b) = (one(LessThan, x, y), one(LessThan, y, x));
            s.derived(OpCode::Bool(BoolOp::Or), vec![a, b], 1, like)
        }
        [false, false, false, true] => {
            let a = one(NotEqual, x, x);
            if x == y
                || s.constant(y).is_some()
                || matches!(s.node(y).kind, Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) if s.constant(s.node(y).ins[0]).is_some())
            {
                a
            } else {
                let b = s.derived(OpCode::Float(NotEqual), vec![y, y], 1, like);
                s.derived(OpCode::Bool(BoolOp::Or), vec![a, b], 1, like)
            }
        }
        [false, false, false, false] => s.number(0, 1, like),
        [true, true, true, true] => s.number(1, 1, like),
        _ => {
            let not = write(s, (x, y), holds.map(|h| !h), asked, like)?;
            s.derived(OpCode::Bool(BoolOp::Negate), vec![not], 1, like)
        }
    })
}

/// A fraction with its sign's bit cleared or turned round, as SSE code does it.
fn signs(s: &mut Ssa) {
    use crate::pcode::IntOp;
    for id in 0..s.nodes.len() as Id {
        let n = s.nodes[id as usize].clone();
        let (Kind::Op(OpCode::Int(IntOp::Bitwise(o))), 8) = (&n.kind, n.size) else { continue };
        let op = match (o, s.constant(n.ins.get(1).copied().unwrap_or(id))) {
            (BoolOp::And, Some(0x7fff_ffff_ffff_ffff)) => FloatOp::AbsoluteValue,
            (BoolOp::Xor, Some(0x8000_0000_0000_0000)) => FloatOp::Negate,
            _ => continue,
        };
        s.nodes[id as usize].kind = Kind::Op(OpCode::Float(op));
        s.nodes[id as usize].ins.truncate(1);
    }
}

/// Write each condition about two fractions as one comparison.
pub fn ordered(s: &mut Ssa) {
    signs(s);
    let live = s.live();
    let mut todo: Vec<Id> = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        // Where a condition is used: a wider number is made from it, or it's the whole of something.
        if n.size == 1 && matches!(n.kind, Kind::Op(OpCode::Bool(_) | OpCode::Int(_))) {
            todo.push(k as Id);
        }
    }
    todo.extend(s.blocks.iter().filter_map(|b| if let End::If { cond, .. } = b.end { Some(cond) } else { None }));
    // What's made of others comes first: it may be one comparison where they are none.
    todo.sort_unstable();
    todo.dedup();
    todo.reverse();
    let mut parts = std::collections::HashSet::new();
    for id in todo {
        if s.resolve(id) != id || parts.contains(&id) && !s.live()[id as usize] {
            continue;
        }
        let p = pair(s, id, 0).or_else(|| {
            let mut l = Vec::new();
            both(s, id, 0, &mut l);
            Some((*l.first()?, *l.last()?))
        });
        let Some(p) = p else { continue };
        let holds = ALL.map(|o| after(s, id, p, o, &mut HashMap::new()));
        let [Some(a), Some(b), Some(c), Some(d)] = holds else { continue };
        if [a, b, c, d].iter().any(|v| *v > 1) {
            continue;
        }
        if let Some(new) = write(s, p, [a, b, c, d].map(|v| v == 1), asked(s, id, 0), id)
            && s.resolve(new) != id
        {
            parts.extend(s.node(id).ins.iter().map(|i| s.resolve(*i)));
            s.moved[id as usize] = s.resolve(new);
        }
    }
    s.settle();
}

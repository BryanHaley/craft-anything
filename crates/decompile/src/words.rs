//! Where registers have eight bytes and addresses four (the PlayStation 2's processor), nearly
//! every value is a number of four bytes that's kept widened with its sign. Each is made that wide,
//! apart from those something shows to have all eight.

use crate::pcode::{IntOp, IntSign, OpCode, signed};
use crate::ssa::{End, Id, Kind, Ssa};

fn is_low(v: u64) -> bool {
    signed(v, 8) == signed(v, 4)
}

/// Whether a value has the same width as what goes into it.
fn hands_on(kind: &Kind) -> bool {
    matches!(kind, Kind::Phi | Kind::Op(OpCode::Copy | OpCode::Int(IntOp::Bitwise(_))))
}

/// Arithmetic whose low half needs only low halves.
fn works(op: &OpCode) -> bool {
    matches!(op, OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::Multiply | IntOp::Negate | IntOp::ShiftLeft))
}

fn compares(kind: &Kind) -> bool {
    matches!(kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))))
}

/// Which values of eight bytes really have so many; `whole` when arithmetic is done on whole
/// registers whatever is in them, and numbers without a sign are widened with zeros.
pub fn wide(s: &Ssa, whole: bool) -> Vec<bool> {
    let live = s.live();
    let mut wide = vec![false; s.nodes.len()];
    let mut near: Vec<Vec<Id>> = vec![Vec::new(); s.nodes.len()];
    let mut todo: Vec<Id> = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let id = k as Id;
        let eight = |i: Id| s.node(i).size == 8;
        if n.size == 8 {
            let own = match &n.kind {
                Kind::Load | Kind::Store => true,
                Kind::Const(c) => !is_low(*c) && !(whole && c >> 32 == 0),
                Kind::Op(OpCode::Int(IntOp::Extension(sign))) => !whole && *sign == IntSign::Unsigned && s.node(n.ins[0]).size == 4,
                // Two halves to turn round in one instruction are looked at in part.
                Kind::Op(op) if whole && (works(op) || *op == OpCode::Piece) => false,
                Kind::Op(op) => !matches!(op, OpCode::Copy | OpCode::Int(IntOp::Bitwise(_))),
                _ => false,
            };
            if own {
                todo.push(id);
            }
        }
        for i in &n.ins {
            let i = s.resolve(*i);
            if !eight(i) {
                continue;
            }
            let part = n.kind == Kind::Op(OpCode::Subpiece) && s.constant(n.ins[1]) == Some(0) && n.size <= 4;
            let address = whole && matches!(n.kind, Kind::Load | Kind::Store | Kind::Call(_)) && s.resolve(n.ins[0]) == i;
            if n.size == 8 && (hands_on(&n.kind) || whole && matches!(&n.kind, Kind::Op(o) if works(o))) {
                near[k].push(i);
                near[i as usize].push(id);
            } else if !(part || address || compares(&n.kind) || matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Extension(_))))) {
                todo.push(i);
            }
        }
    }
    while let Some(id) = todo.pop() {
        if !std::mem::replace(&mut wide[id as usize], true) {
            todo.extend(near[id as usize].iter().filter(|i| !matches!(s.node(**i).kind, Kind::Const(_) | Kind::Undef)));
        }
    }
    wide
}

/// Make the others as wide as they are.
pub fn shrink(s: &mut Ssa, whole: bool) {
    let wide = wide(s, whole);
    let live = s.live();
    let old = s.nodes.len();
    let small: Vec<bool> = (0..old).map(|k| live[k] && !wide[k] && s.nodes[k].size == 8).collect();
    // What each is as four bytes.
    let mut low: Vec<Id> = (0..old as Id).collect();
    for k in 0..old {
        if !small[k] {
            continue;
        }
        let (n, id) = (s.nodes[k].clone(), k as Id);
        low[k] = match n.kind {
            Kind::Const(c) => s.number(c, 4, id),
            Kind::Stack(at) => {
                let new = s.raw(Kind::Stack(at), Vec::new(), 4, n.addr, n.block);
                s.nodes[new as usize].at = n.at;
                new
            }
            Kind::Op(OpCode::Piece) if s.node(n.ins[1]).size == 4 => s.resolve(n.ins[1]),
            Kind::Op(op @ OpCode::Int(IntOp::Extension(_))) => {
                let x = s.resolve(n.ins[0]);
                if s.node(x).size == 4 {
                    x
                } else {
                    let new = s.raw(Kind::Op(op), vec![x], 4, n.addr, n.block);
                    s.nodes[new as usize].at = n.at;
                    new
                }
            }
            _ => {
                s.nodes[k].size = 4;
                id
            }
        };
    }
    let is_small = |i: Id| (i as usize) < old && small[i as usize];
    for k in 0..old {
        if !live[k] {
            continue;
        }
        let n = s.nodes[k].clone();
        let ins: Vec<Id> = n.ins.iter().map(|i| s.resolve(*i)).collect();
        if !ins.iter().any(|i| is_small(*i)) {
            continue;
        }
        let low_one = |s: &Ssa, i: Id| is_small(i) || s.constant(i).is_some_and(|c| is_low(c) || whole && c >> 32 == 0) || s.node(i).kind == Kind::Undef;
        let both = compares(&n.kind) && ins.iter().all(|i| low_one(s, *i));
        let works = whole && matches!(&n.kind, Kind::Op(o) if works(o));
        let address = whole && matches!(n.kind, Kind::Load | Kind::Store | Kind::Call(_));
        let same = small[k] && (hands_on(&n.kind) || works) || address || both || n.kind == Kind::Op(OpCode::Subpiece);
        let new = ins
            .iter()
            .map(|i| match (is_small(*i), same) {
                (true, true) => low[*i as usize],
                (true, false) if matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Extension(_)))) => low[*i as usize],
                (true, false) => {
                    let e = s.raw(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))), vec![low[*i as usize]], 8, n.addr, n.block);
                    s.nodes[e as usize].at = s.nodes[*i as usize].at;
                    e
                }
                (false, _) => match s.constant(*i) {
                    Some(c) if both || small[k] => s.number(c, 4, k as Id),
                    _ => *i,
                },
            })
            .collect();
        s.nodes[k].ins = new;
    }
    let same: Vec<Id> = (0..s.nodes.len() as Id).map(|i| s.resolve(i)).collect();
    for b in &mut s.blocks {
        let turn = |i: &mut Id| {
            *i = same[*i as usize];
            if is_small(*i) {
                *i = low[*i as usize];
            }
        };
        match &mut b.end {
            End::Return { eax, edx, st0 } => [eax, edx, st0].into_iter().for_each(turn),
            End::Switch { value, .. } => [value].into_iter().for_each(turn),
            _ => {}
        }
    }
    s.settle();
}

/// One value for what one instruction worked out, where its halves were looked at apart.
pub fn once(s: &mut Ssa) {
    let live = s.live();
    let mut seen: std::collections::HashMap<(u32, u32, String), Id> = std::collections::HashMap::new();
    for id in (0..live.len()).filter(|k| live[*k]).map(|k| k as Id) {
        let n = s.node(id);
        if s.resolve(id) != id || !matches!(n.kind, Kind::Op(OpCode::Int(_) | OpCode::Subpiece)) {
            continue;
        }
        let ins: Vec<String> =
            n.ins.iter().map(|i| s.constant(*i).map_or_else(|| s.resolve(*i).to_string(), |c| format!("#{c}"))).collect();
        let key = (n.addr, n.size, format!("{} {:?} {ins:?}", n.block, n.kind));
        match seen.get(&key) {
            Some(first) => s.moved[id as usize] = *first,
            None => _ = seen.insert(key, id),
        }
    }
    s.settle();
}

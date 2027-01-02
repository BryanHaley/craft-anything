//! Values only as wide as what's done with them. A register of eight bytes often holds a number of
//! four: a loop's counter, an argument, a result. Nothing looks at the rest, so the source's
//! variable had four.

use crate::pcode::{BoolOp, IntOp, IntSign, OpCode};
use crate::ssa::{End, Id, Kind, Ssa};

/// How many of its low bytes matter to anyone, for each value.
fn wanted(s: &Ssa) -> Vec<u32> {
    let live = s.live();
    let mut want = vec![0u32; s.nodes.len()];
    let mut todo: Vec<Id> = Vec::new();
    let ask = |want: &mut Vec<u32>, todo: &mut Vec<Id>, id: Id, n: u32| {
        let id = s.resolve(id);
        let n = n.min(s.node(id).size);
        if want[id as usize] < n {
            want[id as usize] = n;
            todo.push(id);
        }
    };
    for b in &s.blocks {
        for e in &b.effects {
            let n = s.node(*e);
            ask(&mut want, &mut todo, *e, n.size);
            for i in &n.ins {
                ask(&mut want, &mut todo, *i, u32::MAX);
            }
        }
        match b.end {
            End::Return { eax, edx, st0 } => [eax, edx, st0].iter().for_each(|i| ask(&mut want, &mut todo, *i, u32::MAX)),
            End::If { cond, .. } => ask(&mut want, &mut todo, cond, u32::MAX),
            End::Switch { value, .. } => ask(&mut want, &mut todo, value, u32::MAX),
            End::Tail(c) => ask(&mut want, &mut todo, c, u32::MAX),
            End::To(_) | End::Stop => {}
        }
    }
    while let Some(id) = todo.pop() {
        if !live[id as usize] {
            continue;
        }
        let (n, own) = (s.node(id), want[id as usize]);
        let each: Vec<u32> = match &n.kind {
            Kind::Phi => vec![own; n.ins.len()],
            Kind::Op(op) => match op {
                OpCode::Subpiece => vec![s.constant(n.ins[1]).map_or(u32::MAX, |k| k as u32 + own), u32::MAX],
                OpCode::Piece => {
                    let low = s.node(n.ins[1]).size;
                    vec![own.saturating_sub(low), own.min(low)]
                }
                OpCode::Copy | OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::Multiply | IntOp::Negate | IntOp::Extension(_)) => vec![own; n.ins.len()],
                // What's masked away matters to nobody.
                OpCode::Int(IntOp::Bitwise(BoolOp::And)) if n.ins.len() == 2 => {
                    let of = |k: usize| s.constant(n.ins[1 - k]).map_or(own, |c| own.min((64 - c.leading_zeros()).div_ceil(8)));
                    vec![of(0), of(1)]
                }
                OpCode::Int(IntOp::Bitwise(_)) => vec![own; n.ins.len()],
                OpCode::Int(IntOp::ShiftLeft) => vec![own, u32::MAX],
                _ => vec![u32::MAX; n.ins.len()],
            },
            _ => vec![u32::MAX; n.ins.len()],
        };
        for (i, w) in n.ins.iter().zip(each) {
            if w > 0 {
                ask(&mut want, &mut todo, *i, w);
            }
        }
    }
    want
}

/// Make values that hold more than anyone looks at narrower.
pub fn narrow(s: &mut Ssa) {
    let mut want = wanted(s);
    let whole: Vec<Id> = s.whole.iter().map(|w| s.resolve(*w)).collect();
    for w in whole {
        if want[w as usize] > 0 && matches!(s.node(w).kind, Kind::Entry(_) | Kind::Gave(_)) {
            want[w as usize] = s.node(w).size;
        }
    }
    let few: std::collections::BTreeMap<Id, u32> = s.few.iter().map(|(v, n)| (s.resolve(*v), *n)).collect();
    let mut done: Vec<(Id, u32)> = Vec::new();
    for (id, w) in want.iter().enumerate() {
        let id = id as Id;
        if *w == 0 || s.resolve(id) != id {
            continue;
        }
        let n = s.node(id);
        let few = few.get(&id).filter(|f| *w <= **f && matches!(n.kind, Kind::Entry(_)));
        let to = few.copied().unwrap_or(w.max(&4).next_power_of_two());
        if to < n.size && matches!(n.kind, Kind::Phi | Kind::Entry(_) | Kind::Gave(_) | Kind::Undef) {
            done.push((id, n.size));
            s.nodes[id as usize].size = to;
        }
    }
    // What goes into one that's narrower now is a piece of what went in before.
    for (id, _) in &done {
        let n = s.nodes[*id as usize].clone();
        if n.kind != Kind::Phi {
            continue;
        }
        let ins = n
            .ins
            .iter()
            .map(|i| {
                let i = s.resolve(*i);
                if s.node(i).size > n.size { s.piece_of(i, 0, n.size, i) } else { i }
            })
            .collect();
        s.nodes[*id as usize].ins = ins;
    }
    // A piece that's all of what it's from now is that; what works on the low bytes of one that's
    // narrower gets the rest as zeros, which nobody looks at.
    for id in 0..s.nodes.len() as Id {
        if s.resolve(id) != id {
            continue;
        }
        let n = s.nodes[id as usize].clone();
        if !matches!(n.kind, Kind::Op(_)) {
            continue;
        }
        if n.kind == Kind::Op(OpCode::Subpiece) && s.constant(n.ins[1]) == Some(0) && s.node(n.ins[0]).size == n.size {
            s.moved[id as usize] = s.resolve(n.ins[0]);
        }
    }
    s.settle();
}

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1 << (8 * size)) - 1 }
}

/// Which bits of an operation's input matter to the bits of its result that do.
fn asked(s: &Ssa, n: &crate::ssa::Node, k: usize, bits: u64) -> u64 {
    let own = mask(s.node(n.ins[k]).size);
    let Kind::Op(op) = n.kind else { return if n.kind == Kind::Phi { bits & own } else { own } };
    if bits == 0 {
        return 0;
    }
    let other = n.ins.get(1 - k.min(1)).and_then(|i| s.constant(*i));
    let up_to = u64::MAX >> bits.leading_zeros();
    let sign = own ^ (own >> 1);
    let shift = other.filter(|c| k == 0 && *c < 64).map(|c| c as u32);
    own & match op {
        OpCode::Copy | OpCode::Int(IntOp::Bitwise(BoolOp::Xor | BoolOp::Negate)) => bits,
        OpCode::Int(IntOp::Bitwise(BoolOp::And)) => bits & other.unwrap_or(u64::MAX),
        OpCode::Int(IntOp::Bitwise(BoolOp::Or)) => bits & !other.unwrap_or(0),
        OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::Multiply | IntOp::Negate) => up_to,
        OpCode::Int(IntOp::Extension(IntSign::Unsigned)) => bits,
        OpCode::Int(IntOp::Extension(IntSign::Signed)) => bits | if bits & !own != 0 { sign } else { 0 },
        OpCode::Int(IntOp::ShiftLeft) if let Some(c) = shift => bits >> c,
        OpCode::Int(IntOp::ShiftRight(o)) if let Some(c) = shift => {
            (bits << c) | if o == IntSign::Signed && bits << c >> c != bits || (bits << c) & !own != 0 { sign } else { 0 }
        }
        OpCode::Subpiece if k == 0 => bits.checked_shl(8 * other.unwrap_or(0) as u32).unwrap_or(0),
        OpCode::Piece if k == 0 => bits.checked_shr(8 * s.node(n.ins[1]).size).unwrap_or(0),
        OpCode::Piece => bits,
        _ => u64::MAX,
    }
}

/// Take zero for what a register held where every bit of it is written over or masked away before
/// anything looks: bytes put in a register one at a time.
pub fn unasked(s: &mut Ssa) {
    let live = s.live();
    let mut want = vec![0u64; s.nodes.len()];
    let mut todo: Vec<Id> = Vec::new();
    let all = |id: Id, want: &mut Vec<u64>, todo: &mut Vec<Id>, bits: u64| {
        let id = s.resolve(id);
        if want[id as usize] | bits != want[id as usize] {
            want[id as usize] |= bits;
            todo.push(id);
        }
    };
    for b in &s.blocks {
        for e in &b.effects {
            for i in &s.node(*e).ins {
                all(*i, &mut want, &mut todo, u64::MAX);
            }
        }
        let ends = match b.end {
            End::Return { eax, edx, st0 } => vec![eax, edx, st0],
            End::If { cond, .. } => vec![cond],
            End::Switch { value, .. } => vec![value],
            End::Tail(c) => vec![c],
            End::To(_) | End::Stop => Vec::new(),
        };
        ends.into_iter().for_each(|i| all(i, &mut want, &mut todo, u64::MAX));
    }
    while let Some(id) = todo.pop() {
        let (n, bits) = (s.node(id), want[id as usize]);
        for (k, i) in n.ins.iter().enumerate() {
            all(*i, &mut want, &mut todo, asked(s, n, k, bits));
        }
    }
    let mut none = Vec::new();
    for (id, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        if !matches!(n.kind, Kind::Op(_)) || n.size > 8 || want[id] == 0 {
            continue;
        }
        for k in 0..n.ins.len() {
            let x = s.node(n.ins[k]);
            if x.size <= 8 && !matches!(x.kind, Kind::Const(_)) && asked(s, n, k, want[id]) == 0 {
                none.push((id, k, x.size));
            }
        }
    }
    if none.is_empty() {
        return;
    }
    for (id, k, size) in none {
        let zero = s.number(0, size, id as Id);
        s.nodes[id].ins[k] = zero;
    }
    s.settle();
}

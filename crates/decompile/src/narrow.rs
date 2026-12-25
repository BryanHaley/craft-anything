//! Values only as wide as what's done with them. A register of eight bytes often holds a number of
//! four: a loop's counter, an argument, a result. Nothing looks at the rest, so the source's
//! variable had four.

use crate::pcode::{IntOp, OpCode};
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
            End::Switch { value, .. } | End::Cases { value, .. } => ask(&mut want, &mut todo, value, u32::MAX),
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
    let mut done: Vec<(Id, u32)> = Vec::new();
    for (id, w) in want.iter().enumerate() {
        let id = id as Id;
        if *w == 0 || s.resolve(id) != id {
            continue;
        }
        let n = s.node(id);
        let to = w.max(&4).next_power_of_two();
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

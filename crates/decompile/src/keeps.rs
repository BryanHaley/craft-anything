//! Which registers are looked at after a call: where a call leaves the registers it isn't given
//! anything in as they were, one that's looked at afterwards wasn't given to it.

use crate::flow::{Code, Go};
use crate::pcode::{BoolOp, IntOp, OpCode, Space, Varnode};
use std::collections::BTreeSet;

/// The most rounds until nothing changes; there can't be more than blocks times registers.
const ROUNDS: usize = 1000;

/// Each call's address with each of these registers (where it starts, and its bytes) that is read
/// after it before anything is put there.
pub fn read_after_calls(code: &Code, registers: &[(u32, u32)]) -> BTreeSet<(u32, u32)> {
    let touches = |v: &Varnode, r: &(u32, u32)| {
        let at = v.offset as u32;
        v.space == Space::Register && at < r.0 + r.1 && r.0 < at + v.size
    };
    // One bit for each register.
    let which = |v: &Varnode| registers.iter().enumerate().filter(|r| touches(v, r.1)).fold(0u32, |a, (k, _)| a | 1 << k);
    let whole = |v: &Varnode| registers.iter().enumerate().filter(|r| touches(v, r.1) && v.size >= r.1.1).fold(0u32, |a, (k, _)| a | 1 << k);
    let mut found = BTreeSet::new();
    let mut back = |b: usize, mut live: u32, keep: bool| {
        for o in code.ops[code.blocks[b].0.clone()].iter().rev() {
            if matches!(o.code, OpCode::Call | OpCode::CallIndirect) && keep {
                found.extend(registers.iter().enumerate().filter(|(k, _)| live >> k & 1 == 1).map(|(_, r)| (o.addr as u32, r.0)));
            }
            live &= !o.out.as_ref().map_or(0, whole);
            // Taking a register from itself puts nothing there, whatever it had.
            let clears = matches!(o.code, OpCode::Int(IntOp::Subtract | IntOp::Bitwise(BoolOp::Xor))) && o.ins.len() == 2 && o.ins[0] == o.ins[1];
            if !clears {
                live |= o.ins.iter().fold(0, |a, v| a | which(v));
            }
        }
        live
    };
    let mut starts = vec![0u32; code.blocks.len()];
    let ends = |starts: &[u32], b: usize| match &code.blocks[b].1 {
        Go::To(a) => starts[*a],
        Go::If(x, y) => starts[*x] | starts[*y],
        Go::Table(l) => l.iter().fold(0, |a, x| a | starts[*x]),
        _ => 0,
    };
    for _ in 0..ROUNDS {
        let mut more = false;
        for b in (0..starts.len()).rev() {
            let now = back(b, ends(&starts, b), false);
            more |= now != starts[b];
            starts[b] = now;
        }
        if !more {
            break;
        }
    }
    for b in 0..starts.len() {
        back(b, ends(&starts, b), true);
    }
    found
}

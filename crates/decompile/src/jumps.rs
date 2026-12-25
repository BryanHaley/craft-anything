//! Jumps as the compiler had them before its assembler filled the instruction after each: a jump
//! that takes its target's first instruction along goes to that instruction, and the checks around
//! a division are part of the division.

use crate::image::Image;
use crate::pcode::{BoolOp, Lifter, Op, OpCode, Space, Varnode};


/// Whether a word is the trap taken when a number is divided by zero, or too big a quotient:
/// `break` or `teq` with one of the two codes, wherever the assembler puts it.
fn check(w: u32) -> bool {
    let codes = (w >> 16 & 0x3ff, w >> 6 & 0x3ff);
    match w & 0xfc00_003f {
        0x0d => matches!(codes, (6 | 7, 0) | (0, 6 | 7)),
        0x34 => matches!(codes.1, 6 | 7),
        _ => false,
    }
}

fn leaves(o: &Op) -> bool {
    matches!(o.code, OpCode::Branch | OpCode::BranchConditional | OpCode::BranchIndirect | OpCode::Return | OpCode::Call | OpCode::CallIndirect)
}

fn target(o: &Op) -> Option<u32> {
    o.ins.first().filter(|v| v.space == Space::Ram).map(|v| v.offset as u32)
}

/// Whether an instruction done twice in a row does what it does once.
fn twice(ops: &[Op]) -> bool {
    let quiet = |o: &Op| !leaves(o) && o.code != OpCode::Store && !matches!(o.code, OpCode::Pseudo(_));
    let reads = |r: &Varnode| ops.iter().flat_map(|o| &o.ins).any(|v| v.space == Space::Register && v.offset == r.offset);
    ops.iter().all(quiet) && !ops.iter().filter_map(|o| o.out.as_ref()).filter(|v| v.space == Space::Register).any(reads)
}

/// Rewrite the operations of the instruction at `at`, `n` bytes with the one that goes with it.
pub fn straighten(image: &Image, lifter: &Lifter, at: u32, ops: &mut Vec<Op>, n: u32) {
    let Some(delay) = lifter.processor.delay else { return };
    if delay == 4 {
        if image.u32(at).is_some_and(check) {
            ops.clear();
            return;
        }
        // The jump past the trap.
        for (k, o) in ops.iter().enumerate() {
            let Some(to) = target(o).filter(|t| (at + 8..=at + 20).contains(t)) else { continue };
            if !image.u32(to - 4).is_some_and(check) {
                continue;
            }
            if to == at + 8 {
                // The trap is what goes with the jump.
                ops.clear();
            } else if o.code == OpCode::BranchConditional {
                ops.remove(k);
            }
            return;
        }
    }
    // Taken or not, the instruction with it is done; doing it once more changes nothing when it
    // reads nothing it writes. So a jump past its target's first may go to that.
    if n == 2 * delay
        && let Some(k) = ops.len().checked_sub(1)
        && ops[k].code == OpCode::BranchConditional
        && let Some(to) = target(&ops[k])
        && to != at + n
        && let along = |a: u32| image.from(a).and_then(|b| b.get(..delay as usize))
        && to.checked_sub(delay).is_some_and(|t| t != at + delay && along(t) == along(at + delay))
        && let Ok((own, _)) = lifter.lift(image.from(at + delay).unwrap_or_default(), u64::from(at + delay))
        && !own.is_empty()
        && twice(&own)
    {
        if let Some(v) = ops[k].ins.first_mut() {
            v.offset = u64::from(to - delay);
        }
        return;
    }
    if n != 2 * delay || !ops.last().is_some_and(|o| o.code == OpCode::Branch) {
        return;
    }
    let Some(to) = ops.last().and_then(target) else { return };
    let test = ops.iter().position(leaves).unwrap_or(0);
    let last = ops.len() - 1;
    let (from, likely) = match ops[test].code {
        OpCode::BranchConditional if test < last => (test + 1, true),
        OpCode::Branch if test == last => (0, false),
        _ => return,
    };
    // Nothing is done with the jump, or what's in front of its target.
    let along = |a: u32| image.from(a).and_then(|b| b.get(..delay as usize));
    let same = to != at + n && to.checked_sub(delay).is_some_and(|t| t != at + delay && along(t) == along(at + delay));
    if same && from < last {
        ops.drain(from..last);
        if let Some(v) = ops.last_mut().and_then(|o| o.ins.first_mut()) {
            v.offset = u64::from(to - delay);
        }
    }
    if !likely || ops[test].ins.first().is_none_or(|v| v.space != Space::Ram) || ops.len() != test + 2 {
        return;
    }
    // "Not taken unless" with nothing between is a plain conditional jump.
    let (Some(cond), Some(there)) = (ops[test].ins.get(1).copied(), ops[test + 1].ins.first().copied()) else { return };
    let not = ops[..test].iter().rposition(|o| o.out == Some(cond) && o.code == OpCode::Bool(BoolOp::Negate));
    let cond = match not {
        Some(k) => ops[k].ins[0],
        None => {
            let made = Varnode { space: Space::Unique, offset: u64::MAX - 0xff, size: 1 };
            ops.insert(test, Op { addr: ops[test].addr, code: OpCode::Bool(BoolOp::Negate), out: Some(made), ins: vec![cond] });
            made
        }
    };
    ops.pop();
    if let Some(o) = ops.last_mut() {
        o.ins = vec![there, cond];
    }
}

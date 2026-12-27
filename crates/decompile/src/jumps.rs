//! Jumps as the compiler had them before its assembler filled the instruction after each: a jump
//! that takes its target's first instruction along goes to that instruction, and the checks around
//! a division are part of the division.

use crate::image::Image;
use crate::pcode::{BoolOp, IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode};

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

/// ARM code before `blx` calls by a register with a jump, once the address after that is in the link
/// register: `mov lr, pc` right before it, or `add lr, pc, #8` some way before. SLEIGH only takes the
/// jump for a call when it has just read the first, and it isn't asked for what's known already.
pub fn comes_back(image: &Image, at: u32, ops: &mut [Op]) {
    let Some(last) = ops.last_mut().filter(|o| o.code == OpCode::BranchIndirect) else { return };
    let after = |a: u32| {
        let w = image.u32(a)? & 0x0fff_ffff;
        // Reading `pc` gives what's two instructions on.
        let more = if w == 0x01a0_e00f { 0 } else { (w & 0xffff_f000 == 0x028f_e000).then(|| (w & 0xff).rotate_right(w >> 7 & 0x1e))? };
        Some(a.wrapping_add(8).wrapping_add(more))
    };
    // The address says which jump it's for, however far that is.
    if (1..256).filter_map(|k| at.checked_sub(4 * k)).any(|a| after(a) == Some(at + 4)) {
        last.code = OpCode::CallIndirect;
    }
}

/// PowerPC code that can be anywhere calls the next instruction to learn where it is, or jumps past
/// a number kept there that way, or calls the one word in front of the table of addresses, which
/// only comes back: what's left of each is that the link register has the address after it.
pub fn asks_where(image: &Image, at: u32, ops: &mut Vec<Op>) {
    const BACK: u32 = 0x4e80_0021;
    let Some((k, to)) = ops.iter().enumerate().find(|(_, o)| o.code == OpCode::Call).and_then(|(k, o)| Some((k, target(o)?))) else { return };
    if to == at + 4 {
        ops.remove(k);
    } else if (at + 8..=at + 16).contains(&to) && image.u32(to).is_some_and(|w| w & 0xfc1f_ffff == 0x7c08_02a6) {
        ops[k].code = OpCode::Branch;
    } else if image.u32(to) == Some(BACK) {
        // It leaves the address after itself there.
        ops.remove(k);
        let own = u64::from(at + 4);
        for v in ops.iter_mut().flat_map(|o| &mut o.ins).filter(|v| v.space == Space::Const && v.offset == own) {
            v.offset = u64::from(to + 4);
        }
    }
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
    let along = |a: u32| image.from(a).and_then(|b| b.get(..delay as usize));
    // Whether what's in front of a target is the instruction that goes with this jump.
    // Giving the stack back belongs to the way out, whatever else does the same somewhere.
    let leaves_frame = delay == 4 && image.u32(at + delay).is_some_and(|w| w >> 16 == 0x27bd);
    let moved = |to: u32| !leaves_frame && to != at + n && to.checked_sub(delay).is_some_and(|t| t != at + delay && along(t) == along(at + delay));
    if n == 2 * delay
        && let Some(o) = ops.last_mut().filter(|o| o.code == OpCode::BranchConditional)
        && let Some(to) = target(o).filter(|t| moved(*t))
        && let Ok((own, _)) = lifter.lift(image.from(at + delay).unwrap_or_default(), u64::from(at + delay))
        && !own.is_empty()
        && twice(&own)
    {
        if let Some(v) = o.ins.first_mut() {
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
    // Nor is there a reason to compare fractions there but that the test after the target needs it.
    let compares = delay == 4 && image.u32(at + delay).is_some_and(|w| w >> 26 == 0x11 && w & 0x30 == 0x30);
    // A compiler that doesn't share endings has nothing else to put after a jump that comes right after another's.
    let bare = || {
        let before = at.checked_sub(2 * delay).and_then(|b| Some((b, image.from(b)?)));
        before.is_some_and(|(b, bytes)| lifter.lift(bytes, u64::from(b)).is_ok_and(|(o, _)| o.iter().any(leaves)))
    };
    // A test that goes round a jump would have been turned to go there itself, had the jump gone to
    // code others go to: what's with it came first, and then the way out.
    let round = || {
        let before = at.checked_sub(2 * delay).and_then(|b| Some((b, image.from(b)?)));
        let past = |o: &Op| o.code == OpCode::BranchConditional && target(o) == Some(at + n);
        !likely
            && delay == 4
            && lifter.shares.get()
            && to > at
            && before.is_some_and(|(b, bytes)| lifter.lift(bytes, u64::from(b)).is_ok_and(|(o, _)| o.iter().any(past)))
    };
    if moved(to) && !round() && from < last && (likely || lifter.shares.get() || to < at || bare() || compares) {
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

/// Where a jump goes that's right behind another and does nothing else: nothing gets to it, but a
/// compiler that optimises nothing leaves it there.
pub fn left_over(image: &Image, lifter: &Lifter, at: u32) -> Option<u32> {
    if lifter.processor.delay != Some(4) || image.u32(at)? >> 16 != 0x1000 || image.u32(at + 12)? != 0 {
        return None;
    }
    let w = image.u32(at + 8)?;
    (w >> 16 == 0x1000).then(|| (at + 12).wrapping_add_signed(i32::from(w as u16 as i16) * 4))
}

/// A MIPS register by its number.
fn register(lifter: &Lifter, n: u32) -> Option<Varnode> {
    const NAMES: [&str; 32] = [
        "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8",
        "t9", "k0", "k1", "gp", "sp", "s8", "ra",
    ];
    lifter.register(NAMES.get(n as usize)?)
}

const fn unique(k: u64, size: u32) -> Varnode {
    Varnode { space: Space::Unique, offset: u64::MAX - 0xfff + 0x10 * k, size }
}

const fn number(v: u64, size: u32) -> Varnode {
    Varnode { space: Space::Const, offset: v, size }
}

/// What one of a pair of instructions that load or store a number at any address does: the second
/// does all of it, the first nothing. `None` when it's no such instruction, or alone.
pub fn unaligned(image: &Image, lifter: &Lifter, at: u32, (from, to): (u32, u32)) -> Option<Vec<Op>> {
    let w = image.u32(at)?;
    // The other of the two, how many bytes they do together, and whether they store.
    let (other, size, store) = match w >> 26 {
        0x22 => (0x26, 4, false),
        0x26 => (0x22, 4, false),
        0x2a => (0x2e, 4, true),
        0x2e => (0x2a, 4, true),
        0x1a => (0x1b, 8, false),
        0x1b => (0x1a, 8, false),
        0x2c => (0x2d, 8, true),
        0x2d => (0x2c, 8, true),
        _ => return None,
    };
    let low = |w: u32| w as i16 as i32;
    let last = size as i32 - 1;
    let pair = |x: u32| x >> 26 == other && (x ^ w) & 0x03ff_0000 == 0 && (low(x) - low(w)).abs() == last;
    let near = |a: u32| (from..to).contains(&a) && image.u32(a).is_some_and(pair);
    let gap = 24;
    let before = (1..gap).map(|k| at.wrapping_sub(4 * k)).find(|a| near(*a));
    let after = (1..gap).map(|k| at + 4 * k).find(|a| near(*a));
    let second = match (before, after) {
        (Some(b), Some(a)) => at - b <= a - at,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        _ => return None,
    };
    if !second {
        return Some(Vec::new());
    }
    let start = low(w).min(low(image.u32(before?)?));
    let (base, rt) = (register(lifter, w >> 21 & 31)?, register(lifter, w >> 16 & 31)?);
    let addr = u64::from(at);
    let part = |v: Varnode, size: u32| Varnode { offset: if lifter.processor.big_endian { v.offset + u64::from(v.size - size) } else { v.offset }, size, ..v };
    let place = unique(0, 4);
    let mut out = vec![Op { addr, code: OpCode::Int(IntOp::Add), out: Some(place), ins: vec![part(base, 4), number(u64::from(start as u32), 4)] }];
    if store {
        out.push(Op { addr, code: OpCode::Store, out: None, ins: vec![place, part(rt, size)] });
    } else if rt.size > size {
        out.push(Op { addr, code: OpCode::Load, out: Some(unique(1, size)), ins: vec![place] });
        out.push(Op { addr, code: OpCode::Int(IntOp::Extension(IntSign::Signed)), out: Some(rt), ins: vec![unique(1, size)] });
    } else {
        out.push(Op { addr, code: OpCode::Load, out: Some(rt), ins: vec![place] });
    }
    Some(out)
}

/// Whether a word that's loaded at `at` through the assembler's own register is put, as it is, where
/// anything may start: a structure of parts smaller than a word.
pub fn copied_on(image: &Image, at: u32) -> bool {
    let goes = |w: u32| w >> 16 & 31 == 1;
    let word = |k: u32| image.u32(at + 4 * k).unwrap_or(0);
    let next = (1..4).map(word).find(|w| goes(*w) || w >> 26 == 0x23);
    word(0) >> 26 == 0x23 && goes(word(0)) && next.is_some_and(|w| goes(w) && matches!(w >> 26, 0x2a | 0x2e))
}

/// The PSP's instructions for the greater and the less of two numbers. MIPS32, whose definition is
/// used for it, has none with those codes.
pub fn greater(image: &Image, lifter: &Lifter, at: u32) -> Option<Vec<Op>> {
    let w = image.u32(at)?;
    let less = match w & 0xfc00_07ff {
        0x2c => false,
        0x2d => true,
        _ => return None,
    };
    if lifter.processor.word != 4 || lifter.processor.name != "mipsel" {
        return None;
    }
    let get = |n: u32| if n == 0 { Some(number(0, 4)) } else { register(lifter, n) };
    let (a, b, d) = (get(w >> 21 & 31)?, get(w >> 16 & 31)?, register(lifter, w >> 11 & 31)?);
    let addr = u64::from(at);
    let (x, y, no) = (unique(0, 4), unique(1, 4), unique(2, 1));
    let sides = if less { vec![x, y] } else { vec![y, x] };
    // Both are read before the result is written, which may be one of them.
    Some(vec![
        Op { addr, code: OpCode::Copy, out: Some(x), ins: vec![a] },
        Op { addr, code: OpCode::Copy, out: Some(y), ins: vec![b] },
        Op { addr, code: OpCode::Copy, out: Some(d), ins: vec![x] },
        Op { addr, code: OpCode::Int(IntOp::LessThanOrEqual(IntSign::Signed)), out: Some(no), ins: sides },
        Op { addr, code: OpCode::BranchConditional, out: None, ins: vec![number(2, 4), no] },
        Op { addr, code: OpCode::Copy, out: Some(d), ins: vec![y] },
    ])
}

/// Put other operations in place of those of the instruction at `a`, which is the one at `at` or
/// goes along with it.
pub fn instead(image: &Image, lifter: &Lifter, a: u32, at: u32, ops: &mut Vec<Op>, new: &[Op]) {
    if a == at {
        *ops = new.to_vec();
        return;
    }
    let Ok((old, _)) = lifter.lift(image.from(a).unwrap_or_default(), u64::from(a)) else { return };
    let codes = |l: &[Op]| l.iter().map(|o| o.code).collect::<Vec<_>>();
    let Some(k) = (0..=ops.len().saturating_sub(old.len())).find(|k| !old.is_empty() && ops.get(*k..k + old.len()).is_some_and(|o| codes(o) == codes(&old)))
    else {
        return;
    };
    let new = new.iter().cloned().map(|mut o| {
        o.addr = u64::from(at);
        o
    });
    ops.splice(k..k + old.len(), new);
}

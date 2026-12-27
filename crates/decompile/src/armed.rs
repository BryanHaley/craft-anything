//! What ARM instructions do with registers, for questions about the code that values don't answer:
//! which registers were free where the compiler chose one.

use crate::image::Image;
use crate::pcode::{Lifter, Op, Space};
use std::collections::{BTreeMap, BTreeSet};

/// The registers an instruction reads and those it sets, one bit each. A call reads all arguments go in.
fn touches(w: u32) -> (u32, u32) {
    let at = |k: u32| 1u32 << (w >> k & 15);
    let has = |k: u32| w >> k & 1 != 0;
    match w >> 25 & 7 {
        0 if w & 0x0fff_ffd0 == 0x012f_ff10 => (at(0), 0),
        0 if w & 0x0fc0_00f0 == 0x90 => (at(0) | at(8) | if has(21) { at(12) } else { 0 }, at(16)),
        0 if w & 0x90 == 0x90 => {
            let base = at(16) | if has(22) { 0 } else { at(0) };
            let moved = if !has(24) || has(21) { at(16) } else { 0 };
            if has(20) { (base, at(12) | moved) } else { (base | at(12), moved) }
        }
        k @ (0 | 1) => {
            let op = w >> 21 & 15;
            let first = if matches!(op, 13 | 15) { 0 } else { at(16) };
            let second = if k == 1 { 0 } else { at(0) | if has(4) { at(8) } else { 0 } };
            (first | second, if (8..12).contains(&op) { 0 } else { at(12) })
        }
        k @ (2 | 3) => {
            let base = at(16) | if k == 3 { at(0) } else { 0 };
            let moved = if !has(24) || has(21) { at(16) } else { 0 };
            if has(20) { (base, at(12) | moved) } else { (base | at(12), moved) }
        }
        4 => {
            let moved = if has(21) { at(16) } else { 0 };
            if has(20) { (at(16), w & 0xffff | moved) } else { (at(16) | w & 0xffff, moved) }
        }
        5 if has(24) => (0xf, 0),
        5 => (0, 0),
        _ => (0xffff, 0),
    }
}

/// The jumps through a table of branches between two addresses that come right after their test, and
/// where each goes: `cmp r0, #6; addls pc, pc, r0, lsl #2`.
pub fn tables(image: &Image, from: u32, end: u32) -> BTreeMap<u32, Vec<u32>> {
    let test = |a: u32| Some((image.u32(a.checked_sub(4)?)?, image.u32(a)?));
    let ways = |a: u32| {
        let (test, jump) = test(a)?;
        let by = jump & 15;
        let most = test & 0xff;
        (jump & 0xffff_fff0 == 0x908f_f100 && test & 0xffff_ff00 == 0xe350_0000 | by << 16).then(|| (a, (0..=most).map(|k| a + 8 + 4 * k).collect()))
    };
    (from..end).step_by(4).filter_map(ways).collect()
}

/// A number too long for one instruction is compared with in two: `subs ip, r0, #0x100` and then
/// `subges ip, ip, #2` is `cmp r0, #0x102`, and `adds` with `addles` the same below nothing.
pub fn in_two_parts(image: &Image, lifter: &Lifter, at: u32, ops: &mut Vec<Op>) {
    const SHORT: u32 = 0xa5;
    let number = |w: u32| (w & 0xff).rotate_right(w >> 7 & 0x1e);
    let Some(w) = image.u32(at) else { return };
    let first = match w >> 12 {
        0xa25cc | 0x225cc => 0xe250_c000,
        0xd29cc => 0xe290_c000,
        _ => return,
    };
    for k in 1..12 {
        let Some(f) = at.checked_sub(4 * k).and_then(|a| image.u32(a)) else { return };
        if f & 0xfff0_f000 == first {
            let from = f >> 16 & 15;
            let still = (1..k).filter_map(|k| image.u32(at - 4 * k)).all(|w| touches(w).1 >> from & 1 == 0);
            let whole = number(f).wrapping_add(number(w));
            let whole = if first == 0xe290_c000 { whole.wrapping_neg() } else { whole };
            let test = 0xe350_0000 | from << 16 | SHORT;
            let bytes = if image.big { test.to_be_bytes() } else { test.to_le_bytes() };
            let Some((mut new, _)) = lifter.lift(&bytes, u64::from(at)).ok().filter(|_| still && from != 12) else { return };
            for v in new.iter_mut().flat_map(|o| &mut o.ins).filter(|v| v.space == Space::Const && v.offset == u64::from(SHORT)) {
                v.offset = u64::from(whole);
            }
            *ops = new;
            return;
        }
        // Anything else that sets the flags or the register between, or goes elsewhere, and it's no pair.
        if sets_flags(f) || touches(f).1 >> 12 & 1 != 0 || matches!(f >> 25 & 7, 5..) {
            return;
        }
    }
}

/// Whether an instruction changes the flags.
fn sets_flags(w: u32) -> bool {
    w >> 26 & 3 == 0 && w >> 20 & 1 != 0 && w & 0x0e00_0090 != 0x90
}

/// Whether nothing on any way on from here looks at what a register has. Not known is no.
pub fn idle(image: &Image, register: u32, from: u32) -> bool {
    let (mut todo, mut seen) = (vec![from], BTreeSet::new());
    while let Some(mut a) = todo.pop() {
        loop {
            if !seen.insert(a) {
                break;
            }
            let Some(w) = image.u32(a).filter(|_| seen.len() < 200) else { return false };
            // The way out: only the result is looked at after.
            let out = w & 0x0fff_fff0 == 0x012f_ff10;
            let (reads, sets) = touches(w);
            if reads >> register & 1 != 0 || out && register == 0 {
                return false;
            }
            let always = w >> 28 == 14;
            if always && (sets >> register & 1 != 0 || out) {
                break;
            }
            if w >> 24 & 15 == 10 {
                let to = a.wrapping_add(8).wrapping_add(((w << 8) as i32 >> 6) as u32);
                if always {
                    a = to;
                    continue;
                }
                todo.push(to);
            } else if sets >> 15 & 1 != 0 {
                return false;
            }
            a = a.wrapping_add(4);
        }
    }
    true
}

/// Whether a byte is stored through a pointer to one with a sign: only as far as those can be read from
/// is in the instruction then, and the rest is added before it.
pub fn signed_byte(image: &Image, store: u32, offset: u32) -> bool {
    let near = image.u32(store).filter(|w| w & 0x0f70_0000 == 0x0540_0000).map(|w| w & 0xfff);
    near.is_some_and(|n| n < 0x100 && n != offset && offset & 0xf00 != 0)
}

/// Whether a number that's stored was put in the second free register, not the first: the compiler had
/// the place's address for that one, before it made that part of the store.
pub fn stored_by_address(image: &Image, store: u32) -> bool {
    let Some(w) = image.u32(store).filter(|w| w & 0xfff0_0000 == 0xe580_0000 && w & 0xfff != 0) else { return false };
    let (base, number) = (w >> 16 & 15, w >> 12 & 15);
    if !(1..4).contains(&number) || base == 13 || base == number || base + 1 == number {
        return false;
    }
    for a in (1..5).map(|k| store.wrapping_sub(4 * k)) {
        let Some(w) = image.u32(a) else { return false };
        if w & 0xffff_f000 == 0xe3a0_0000 | number << 12 {
            return idle(image, number - 1, a + 4);
        }
        // Nor was it free if something else has it by then.
        let (reads, sets) = touches(w);
        if sets >> number & 1 != 0 || (reads | sets) >> (number - 1) & 1 != 0 || w >> 25 & 7 == 5 {
            return false;
        }
    }
    false
}

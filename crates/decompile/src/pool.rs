//! Text that a compiler keeps in one stretch for a whole file: where in it a function's own text
//! is depends on the functions before it, so a function made alone has it elsewhere.

use crate::field::{Form, Order};
use crate::laid::{Fix, Laid};
use std::collections::BTreeMap;

const ORDER: Order = Order { big: true };

/// The section where GCC keeps the addresses that PowerPC code which can be anywhere needs.
pub const TABLE: &str = ".got2";

/// PowerPC code that finds addresses in that table, whose middle a register holds: where both sides
/// find the same address there, wherever in it that is, `code` is given the original's number.
/// Returns how far into the code each such place is with what's found, or none for something else.
pub fn found(made: Side<'_>, original: Side<'_>, code: &mut [u8], theirs: &[u8], same: &dyn Fn(&Fix, u32) -> Option<u32>) -> Option<Vec<(u32, u32)>> {
    let table = |l: &Laid| l.image.sections.iter().find(|s| s.name == TABLE).map(|s| s.va);
    let (Some(p), Some(q)) = (table(made.file), table(original.file)) else { return Some(Vec::new()) };
    let (mut holds, mut out) = (0u32, Vec::new());
    for k in (0..code.len().min(theirs.len()) / 4).map(|n| 4 * n) {
        let (a, b) = (ORDER.get(code, k, 4)? as u32, ORDER.get(theirs, k, 4)? as u32);
        let base = |s: &Side<'_>, at: u32| s.file.fixes.get(&(s.at + k as u32 + 2)).is_some_and(|f| f.form == Form::FarLow && f.symbol == at);
        if base(&made, p) && base(&original, q) {
            holds |= 1 << (a >> 21 & 31);
        } else if a >> 26 == 32 && a >> 16 == b >> 16 && holds >> (a >> 16 & 31) & 1 == 1 && a >> 16 & 31 != 0 {
            let place = |start: u32, w: u32| start.wrapping_add(0x8000).wrapping_add(w as u16 as i16 as i32 as u32);
            out.push((k as u32 + 2, same(made.file.fixes.get(&place(p, a))?, place(q, b))?));
            code[k + 2..k + 4].copy_from_slice(&theirs[k + 2..k + 4]);
        }
    }
    Some(out)
}

/// A function's code in one of the two files.
#[derive(Clone, Copy)]
pub struct Side<'a> {
    pub file: &'a Laid,
    pub at: u32,
}

impl Side<'_> {
    /// Where the data starts whose address an instruction takes from the table of addresses.
    fn start(&self, k: u32) -> Option<u32> {
        let f: &Fix = self.file.fixes.get(&(self.at + k + 2)).filter(|f| f.slot && f.add == 0)?;
        self.file.image.section(f.to()).filter(|s| !s.code && s.raw > 0 && s.va == f.to()).map(|s| s.va)
    }
}

/// PowerPC code of both sides: where they differ only in how far into such a stretch something is,
/// and the same is there, `code` is given the original's number. False when something else is there.
pub fn settle(made: Side<'_>, original: Side<'_>, code: &mut [u8], theirs: &[u8], alike: &dyn Fn(u32, u32) -> bool) -> bool {
    // Registers with the start of the data, here and there.
    let mut starts: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    for k in (0..code.len().min(theirs.len()) / 4).map(|n| 4 * n) {
        let (Some(a), Some(b)) = (ORDER.get(code, k, 4), ORDER.get(theirs, k, 4)) else { return false };
        let (a, b) = (a as u32, b as u32);
        let (kind, first, second, third) = (a >> 26, a >> 21 & 31, a >> 16 & 31, a >> 11 & 31);
        if let (Some(x), Some(y)) = (made.start(k as u32), original.start(k as u32)) {
            starts.insert(first, (x, y));
            continue;
        }
        let offset = |w: u32| w as u16 as i16 as i32 as u32;
        // `addi`, and loads and stores.
        if matches!(kind, 14 | 32..=55) {
            if let Some((x, y)) = starts.get(&second).copied() {
                if a >> 16 != b >> 16 || !alike(x.wrapping_add(offset(a)), y.wrapping_add(offset(b))) {
                    return false;
                }
                code[k + 2..k + 4].copy_from_slice(&theirs[k + 2..k + 4]);
            }
            // A store reads its first register, the others change it.
            if kind < 36 || matches!(kind, 40..=43 | 46) {
                starts.remove(&first);
            } else if kind < 48 && starts.get(&first).is_some_and(|(x, y)| !alike(*x, *y)) {
                return false;
            }
            continue;
        }
        // `mr`
        if kind == 31 && a >> 1 & 0x3ff == 444 && first == third {
            match starts.get(&first).copied() {
                Some(s) => _ = starts.insert(second, s),
                None => _ = starts.remove(&second),
            }
            continue;
        }
        let branches = matches!(kind, 16 | 18 | 19);
        if branches {
            // What a call is given, and what it leaves.
            if a & 1 == 1 {
                if (3..=10).filter_map(|r| starts.get(&r)).any(|(x, y)| !alike(*x, *y)) {
                    return false;
                }
                starts.retain(|r, _| *r > 12);
            }
        } else {
            starts.remove(&first);
            starts.remove(&second);
        }
    }
    true
}

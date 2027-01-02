//! BREW modules: ARM code and data as they're put in memory, behind a loader that corrects the
//! addresses in them. Nothing in one has a name.

use crate::field::Order;
use crate::image::{Image, Section};
use crate::laid::Laid;

/// Where a module is read as if it were loaded: far from any number a program works with.
pub const BASE: u32 = 0x6010_0000;
const LITTLE: Order = Order { big: false };
/// The loader's places for the numbers that say what's behind it.
const CODE_AT: usize = 0x18;
const CODE: usize = 0x1c;
const DATA: usize = 0x20;
const CLEARED: usize = 0x24;
const LIST: usize = 0x28;
const ROUTINE: usize = 0x2c;

/// A module taken apart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Module {
    /// The loader with its numbers.
    pub loader: Vec<u8>,
    /// Code, then data, as in the file.
    pub body: Vec<u8>,
    pub code: u32,
    pub cleared: u32,
    /// The words that hold addresses, each by how far it is from the code's start.
    pub corrected: Vec<u32>,
    /// What corrects them.
    pub routine: Vec<u8>,
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    LITTLE.get(b, at, 4).and_then(|v| u32::try_from(v).ok())
}

pub fn is(b: &[u8]) -> bool {
    b.get(8..12) == Some(b"BREW") && Module::read(b).is_some()
}

impl Module {
    pub fn read(b: &[u8]) -> Option<Self> {
        if b.get(8..12) != Some(b"BREW") {
            return None;
        }
        let n = |at: usize| word(b, at).map(|v| v as usize);
        let (from, code, data, list, routine) = (n(CODE_AT)?, n(CODE)?, n(DATA)?, n(LIST)?, n(ROUTINE)?);
        let table = from.checked_add(code)?.checked_add(data)?;
        let mut corrected = Vec::new();
        let mut at = table;
        loop {
            let w = word(b, at)? as usize;
            at += 4;
            if w == 0 {
                break;
            }
            // A list of another kind is gone past.
            if w & 0x3f != 0 {
                at = at.checked_add((w >> 8) * if w & 0x20 == 0 { 4 } else { 8 })?;
                continue;
            }
            for _ in 0..w >> 8 {
                corrected.push((if w & 0x80 == 0 { 0 } else { code as u32 }).wrapping_add(word(b, at)?));
                at += 4;
            }
        }
        let routine_at = table.checked_add(list)?;
        Some(Self {
            loader: b.get(..from)?.to_vec(),
            body: b.get(from..table)?.to_vec(),
            code: code as u32,
            cleared: word(b, CLEARED)?,
            corrected,
            routine: b.get(routine_at..routine_at.checked_add(routine)?)?.to_vec(),
        })
    }

    /// The file it is.
    pub fn write(&self) -> Option<Vec<u8>> {
        let mut lists = Vec::new();
        for (flag, from, to) in [(0u32, 0u32, self.code), (0x80, self.code, u32::MAX)] {
            let mut own: Vec<u32> = self.corrected.iter().filter(|a| (from..to).contains(a)).map(|a| a - from).collect();
            own.sort_unstable();
            if !own.is_empty() {
                lists.extend(((own.len() as u32) << 8 | flag).to_le_bytes());
                lists.extend(own.into_iter().flat_map(u32::to_le_bytes));
            }
        }
        lists.extend([0; 4]);
        let mut out = self.loader.clone();
        for (at, v) in [
            (CODE, self.code),
            (DATA, (self.body.len() as u32).saturating_sub(self.code)),
            (CLEARED, self.cleared),
            (LIST, lists.len() as u32),
            (ROUTINE, self.routine.len() as u32),
        ] {
            LITTLE.put(&mut out, at, 4, u64::from(v))?;
        }
        Some([out, self.body.clone(), lists, self.routine.clone()].concat())
    }

    /// As it is in memory, loaded at [`BASE`].
    pub fn laid(&self) -> Laid {
        let mut l = Laid { processor: "arm", ..Laid::default() };
        let mut data = self.body.clone();
        for a in &self.corrected {
            let at = *a as usize;
            let v = word(&data, at).unwrap_or(0).wrapping_add(BASE);
            LITTLE.put(&mut data, at, 4, u64::from(v));
        }
        let (code, held) = (self.code, (self.body.len() as u32).saturating_sub(self.code));
        let section =
            |name: &str, at: u32, size: u32, raw: u32, code: bool| Section { name: name.into(), va: BASE + at, size, offset: at, raw, code, writable: !code };
        let all = [section(".text", 0, code, code, true), section(".data", code, held, held, false), section(".bss", code + held, self.cleared, 0, false)];
        l.image = Image { sections: all.into_iter().filter(|s| s.size > 0).collect(), data, base: BASE, entry: BASE, ..Image::default() };
        l.thumb.insert(BASE, false);
        l
    }
}

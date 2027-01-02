//! A program file as the decompiler reads it: its sections, imports and relocations.

use std::collections::{BTreeMap, BTreeSet};

/// The section a linker puts addresses in for code that finds them there.
pub const SLOTS: &str = "addresses";

/// One mapped section.
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub va: u32,
    pub size: u32,
    pub offset: u32,
    pub raw: u32,
    pub code: bool,
    pub writable: bool,
}

/// A name a program takes from a library file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub library: String,
    pub name: String,
}

/// A program laid out in memory: a 32-bit Windows one, or an object file's sections at addresses
/// made up for them ([`crate::laid`]).
#[derive(Debug, Clone, Default)]
pub struct Image {
    pub data: Vec<u8>,
    pub base: u32,
    pub entry: u32,
    pub sections: Vec<Section>,
    /// Import slots, by address.
    pub imports: BTreeMap<u32, Import>,
    pub exports: BTreeMap<u32, String>,
    /// Places holding an address, where the file still says so.
    pub relocs: BTreeSet<u32>,
    /// Where a 64-bit Windows program has the address of what calls a function by the address in
    /// `rax`, once that's been checked (`/guard:cf`).
    pub guard: Option<u32>,
    /// Where its number for finding arrays that were written past is ([`crate::cookies`]).
    pub cookie: Option<u32>,
    /// Numbers are kept highest byte first.
    pub big: bool,
    /// Its code is for 16-bit x86, and read as [`crate::short`] says.
    pub short: bool,
    /// Whole addresses, by the places that have room only for their lower halves.
    pub near: BTreeMap<u32, u32>,
}

pub(crate) fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

pub(crate) fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

pub(crate) fn text_at(b: &[u8], o: usize) -> String {
    b.get(o..).map(|s| s.iter().take_while(|c| **c != 0).map(|c| *c as char).collect()).unwrap_or_default()
}

impl Image {
    /// Read a 32-bit PE file. `None` when it isn't one.
    pub fn pe(data: Vec<u8>) -> Option<Self> {
        let b = &data;
        let pe = u32_at(b, 0x3c)? as usize;
        if b.get(pe..pe + 4)? != b"PE\0\0" || u16_at(b, pe + 4)? != 0x14c {
            return None;
        }
        let (count, opt) = (u16_at(b, pe + 6)? as usize, pe + 24);
        let base = u32_at(b, opt + 28)?;
        let entry = base.wrapping_add(u32_at(b, opt + 16)?);
        let table = opt + u16_at(b, pe + 20)? as usize;
        let mut sections = Vec::new();
        for i in 0..count {
            let o = table + 40 * i;
            let flags = u32_at(b, o + 36)?;
            let (vs, va, raw, offset) = (u32_at(b, o + 8)?, u32_at(b, o + 12)?, u32_at(b, o + 16)?, u32_at(b, o + 20)?);
            sections.push(Section {
                name: text_at(b.get(o..o + 8)?, 0),
                va: base.wrapping_add(va),
                size: vs.max(raw),
                offset,
                raw,
                code: flags & 0x2000_0020 != 0,
                writable: flags & 0x8000_0000 != 0,
            });
        }
        let dir = |i: usize| Some((u32_at(b, opt + 96 + 8 * i)?, u32_at(b, opt + 100 + 8 * i)?)).filter(|d| d.0 != 0);
        let (exports, imports, relocs) = (dir(0), dir(1), dir(5));
        let mut img = Self { base, entry, sections, ..Self::default() };
        img.data = data;
        if let Some((rva, _)) = imports {
            img.read_imports(base.wrapping_add(rva));
        }
        if let Some((rva, _)) = exports {
            img.read_exports(base.wrapping_add(rva));
        }
        if let Some((rva, size)) = relocs {
            img.read_relocs(base.wrapping_add(rva), size);
        }
        Some(img)
    }

    fn read_imports(&mut self, mut at: u32) {
        while let (Some(names), Some(lib), Some(slots)) = (self.u32(at), self.u32(at + 12), self.u32(at + 16)) {
            if lib == 0 {
                break;
            }
            let library = self.cstr(self.base.wrapping_add(lib)).unwrap_or_default();
            let from = if names == 0 { slots } else { names };
            for i in 0..10_000u32 {
                let Some(v) = self.u32(self.base.wrapping_add(from).wrapping_add(4 * i)).filter(|v| *v != 0) else { break };
                let name =
                    if v & 0x8000_0000 != 0 { format!("#{}", v & 0xffff) } else { self.cstr(self.base.wrapping_add(v).wrapping_add(2)).unwrap_or_default() };
                self.imports.insert(self.base.wrapping_add(slots).wrapping_add(4 * i), Import { library: library.clone(), name });
            }
            at += 20;
        }
    }

    fn read_exports(&mut self, at: u32) {
        let Some(n) = self.u32(at + 24) else { return };
        let get = |o| self.u32(at + o).map(|v| self.base.wrapping_add(v));
        let (Some(funcs), Some(names), Some(ords)) = (get(28), get(32), get(36)) else { return };
        let mut found = Vec::new();
        for i in 0..n.min(20_000) {
            let Some(name) = self.u32(names + 4 * i).and_then(|v| self.cstr(self.base.wrapping_add(v))) else { break };
            let Some(ord) = self.read(ords + 2 * i, 2).and_then(|b| u16_at(b, 0)) else { break };
            if let Some(f) = self.u32(funcs + 4 * u32::from(ord)) {
                found.push((self.base.wrapping_add(f), name));
            }
        }
        self.exports.extend(found);
    }

    fn read_relocs(&mut self, start: u32, size: u32) {
        let mut at = start;
        while at < start.wrapping_add(size) {
            let (Some(page), Some(len)) = (self.u32(at), self.u32(at + 4)) else { break };
            if len < 8 {
                break;
            }
            for q in (at + 8..at + len).step_by(2) {
                if let Some(e) = self.read(q, 2).and_then(|b| u16_at(b, 0))
                    && e >> 12 == 3
                {
                    self.relocs.insert(self.base.wrapping_add(page).wrapping_add(u32::from(e & 0xfff)));
                }
            }
            at += len;
        }
    }

    pub fn section(&self, va: u32) -> Option<&Section> {
        self.sections.iter().find(|s| va >= s.va && va - s.va < s.size)
    }

    /// The file's bytes from `va` to its section's end; none for memory the file doesn't fill.
    pub fn from(&self, va: u32) -> Option<&[u8]> {
        let s = self.section(va)?;
        let at = va - s.va;
        if at >= s.raw {
            return None;
        }
        self.data.get((s.offset + at) as usize..((s.offset + s.raw) as usize).min(self.data.len()))
    }

    pub fn read(&self, va: u32, n: usize) -> Option<&[u8]> {
        self.from(va)?.get(..n)
    }

    pub fn u32(&self, va: u32) -> Option<u32> {
        let v = u32_at(self.read(va, 4)?, 0)?;
        Some(if self.big { v.swap_bytes() } else { v })
    }

    pub fn cstr(&self, va: u32) -> Option<String> {
        let b = self.from(va)?;
        let n = b.iter().position(|c| *c == 0)?;
        Some(b.get(..n)?.iter().map(|c| *c as char).collect())
    }

    pub fn mapped(&self, va: u32) -> bool {
        self.section(va).is_some()
    }

    /// Whether what's there is the same for good: among the code, or put there by a linker.
    pub fn is_fixed(&self, va: u32) -> bool {
        self.section(va).is_some_and(|s| s.code || [SLOTS, ".toc", ".got", crate::pool::TABLE].contains(&s.name.as_str()))
    }

    /// Whether a program can only look at what's there.
    pub fn is_constant(&self, va: u32) -> bool {
        self.section(va).is_some_and(|s| !s.writable && !s.code)
    }

    /// Whether the file has data of its own there. What an object file names and hasn't got is put
    /// where there's nothing.
    pub fn holds(&self, va: u32) -> bool {
        self.section(va).is_some_and(|s| !s.code && va - s.va < s.raw)
    }

    pub fn is_code(&self, va: u32) -> bool {
        self.section(va).is_some_and(|s| s.code)
    }
}

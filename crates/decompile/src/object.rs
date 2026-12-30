//! What the original's compiler made: a COFF object's functions, their code and what each place
//! the linker would fill in refers to.

use crate::image::{text_at, u16_at, u32_at};
use std::collections::{BTreeMap, HashMap};

/// What a place the linker fills in refers to.
#[derive(Debug, Clone, PartialEq)]
pub enum Refers {
    /// A place in the function itself.
    Inside(u32),
    /// A symbol, an offset from it, and its bytes when the object holds them as data.
    Symbol { name: String, add: u32, content: Option<Vec<u8>> },
}

#[derive(Debug, Clone)]
struct Section {
    size: u32,
    raw: u32,
    rel: u32,
    nrel: u32,
    code: bool,
}

#[derive(Debug, Clone)]
struct Symbol {
    name: String,
    value: u32,
    section: i16,
    kind: u16,
}

/// A function's code as compiled.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub code: Vec<u8>,
    /// By offset in `code`: the reference, and whether the field is relative to its own end.
    pub refs: BTreeMap<u32, (Refers, bool)>,
}

#[derive(Debug)]
pub struct Object {
    bytes: Vec<u8>,
    sections: Vec<Section>,
    symbols: HashMap<u32, Symbol>,
    functions: BTreeMap<String, (i16, u32)>,
    /// By a function's section, the section kept with it that destroys its objects.
    cleanups: BTreeMap<i16, i16>,
}

impl Object {
    pub fn read(bytes: Vec<u8>) -> Option<Self> {
        let b = &bytes;
        let (n, symptr, nsym) = (u16_at(b, 2)?, u32_at(b, 8)? as usize, u32_at(b, 12)?);
        let strings = symptr + 18 * nsym as usize;
        let name = |o: usize| -> Option<String> {
            if u32_at(b, o)? == 0 { Some(text_at(b, strings + u32_at(b, o + 4)? as usize)) } else { Some(text_at(b.get(o..o + 8)?, 0)) }
        };
        let mut sections = Vec::new();
        for i in 0..n as usize {
            let o = 20 + 40 * i;
            let flags = u32_at(b, o + 36)?;
            let mut s = Section {
                size: u32_at(b, o + 16)?,
                raw: u32_at(b, o + 20)?,
                rel: u32_at(b, o + 24)?,
                nrel: u32::from(u16_at(b, o + 32)?),
                code: flags & 0x20 != 0,
            };
            // More relocations than the header's field holds.
            if flags & 0x0100_0000 != 0 && s.nrel == 0xffff {
                s.nrel = u32_at(b, s.rel as usize)?;
            }
            sections.push(s);
        }
        let (mut symbols, mut functions, mut i) = (HashMap::new(), BTreeMap::new(), 0u32);
        let mut cleanups = BTreeMap::new();
        while i < nsym {
            let o = symptr + 18 * i as usize;
            let s = Symbol { name: name(o)?, value: u32_at(b, o + 8)?, section: u16_at(b, o + 12)? as i16, kind: u16_at(b, o + 14)? };
            if s.section > 0 && s.kind == 0x20 && sections.get(s.section as usize - 1).is_some_and(|x| x.code) {
                functions.insert(s.name.clone(), (s.section, s.value));
            }
            // A section's own record says which other it goes with.
            if s.name == ".text$x" && b.get(o + 17) == Some(&1) {
                cleanups.insert(u16_at(b, o + 18 + 12)? as i16, s.section);
            }
            symbols.insert(i, s);
            i += 1 + u32::from(*b.get(o + 17)?);
        }
        Some(Self { sections, symbols, functions, cleanups, bytes })
    }

    /// The file as it was.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn functions(&self) -> impl Iterator<Item = &str> {
        self.functions.keys().map(String::as_str)
    }

    /// The names it uses and doesn't have.
    pub fn missing(&self) -> impl Iterator<Item = &str> {
        self.symbols.values().filter(|s| s.section == 0 && s.value == 0).map(|s| s.name.as_str())
    }

    /// The names in the data a name stands for, and how far in each is.
    pub fn held(&self, name: &str) -> Vec<(u32, String)> {
        let Some(y) = self.symbols.values().find(|s| s.name == name && s.section > 0) else { return Vec::new() };
        let Some(s) = self.sections.get(y.section as usize - 1).filter(|s| !s.code) else { return Vec::new() };
        (0..s.nrel)
            .filter_map(|i| {
                let o = (s.rel + 10 * i) as usize;
                let (at, sym) = (u32_at(&self.bytes, o)?, u32_at(&self.bytes, o + 4)?);
                Some((at.checked_sub(y.value)?, self.symbols.get(&sym)?.name.clone()))
            })
            .collect()
    }

    /// The code that destroys a function's objects when something throws, as one piece: it's in a
    /// section of its own.
    pub fn cleanup(&self, name: &str) -> Option<Compiled> {
        let sec = *self.cleanups.get(&self.functions.get(name)?.0)?;
        let s = self.sections.get(sec as usize - 1)?;
        self.piece(sec, 0, s.size)
    }

    pub fn function(&self, name: &str) -> Option<Compiled> {
        let (sec, start) = *self.functions.get(name)?;
        let s = self.sections.get(sec as usize - 1)?;
        let end = self.functions.values().filter(|(q, v)| *q == sec && *v > start).map(|x| x.1).min().unwrap_or(s.size);
        self.piece(sec, start, end)
    }

    fn piece(&self, sec: i16, start: u32, end: u32) -> Option<Compiled> {
        let s = self.sections.get(sec as usize - 1)?;
        let code = self.bytes.get((s.raw + start) as usize..(s.raw + end) as usize)?.to_vec();
        let mut refs = BTreeMap::new();
        for i in 0..s.nrel {
            let o = (s.rel + 10 * i) as usize;
            let (at, sym, kind) = (u32_at(&self.bytes, o)?, u32_at(&self.bytes, o + 4)?, u16_at(&self.bytes, o + 8)?);
            if at < start || at >= end {
                continue;
            }
            let sy = self.symbols.get(&sym)?;
            let add = u32_at(&code, (at - start) as usize)?;
            let to = sy.value.wrapping_add(add);
            let r = if kind == 6 && sy.section == sec && to >= start && to < end {
                Refers::Inside(to - start)
            } else {
                let data = (sy.section > 0).then(|| self.sections.get(sy.section as usize - 1)).flatten().filter(|s| !s.code && s.raw != 0);
                let content = data.and_then(|s| self.bytes.get((s.raw + sy.value) as usize..(s.raw + s.size) as usize)).map(<[u8]>::to_vec);
                Refers::Symbol { name: sy.name.clone(), add, content }
            };
            refs.insert(at - start, (r, kind == 0x14));
        }
        Some(Compiled { code, refs })
    }
}

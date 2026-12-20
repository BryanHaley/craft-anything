//! GameCube and Wii DOL programs: a 0x100-byte header naming up to 7 code and 11 data sections
//! (each a file offset, an address and a size), the zeroed area (bss) and the entry address. All
//! big-endian 32-bit PowerPC.

use crate::FormatError;
use crate::binary::{Arch, Binary, Format, Section, Symbol, SymbolKind};

const TEXTS: usize = 7;
const DATAS: usize = 11;
const HEADER: u64 = 0x100;
/// Where a GameCube or Wii program loads: main memory's cached mirror.
const MEMORY: std::ops::Range<u64> = 0x8000_0000..0x8180_0000;

fn be32(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?])))
}

/// The sections a header names: (code, file offset, address, size), empty ones left out. `None`
/// when one lies outside the file or memory.
fn sections(data: &[u8]) -> Option<Vec<(bool, u64, u64, u64)>> {
    let len = data.len() as u64;
    let mut v = Vec::new();
    for i in 0..TEXTS + DATAS {
        let off = be32(data, i * 4)?;
        let addr = be32(data, 0x48 + i * 4)?;
        let size = be32(data, 0x90 + i * 4)?;
        if size == 0 {
            continue;
        }
        if off < HEADER || off.checked_add(size)? > len || !MEMORY.contains(&addr) || addr.checked_add(size)? > MEMORY.end {
            return None;
        }
        v.push((i < TEXTS, off, addr, size));
    }
    Some(v)
}

/// Whether `data` is a DOL: its header names at least one code section, every section lies in the
/// file and in memory, and the entry is in code.
pub fn is_dol(data: &[u8]) -> bool {
    let Some(s) = sections(data) else { return false };
    let Some(entry) = be32(data, 0xE0) else { return false };
    s.iter().any(|&(code, _, a, n)| code && (a..a + n).contains(&entry))
}

pub fn dol(data: &[u8]) -> Result<Binary, FormatError> {
    if !is_dol(data) {
        return Err(FormatError::Malformed("not a DOL (its header names no code section that holds the entry)".into()));
    }
    let found = sections(data).unwrap_or_default();
    let mut b = Binary::raw(Arch::PowerPc, 0, 0, 0);
    b.format = Format::Dol;
    b.bits = 32;
    b.sections.clear();
    let (mut texts, mut datas) = (0, 0);
    for (code, off, addr, size) in found {
        let name = if code {
            texts += 1;
            format!(".text{}", texts - 1)
        } else {
            datas += 1;
            format!(".data{}", datas - 1)
        };
        b.sections.push(section(name, addr, size, Some(off), code));
    }
    let (bss, bss_size) = (be32(data, 0xD8).unwrap_or(0), be32(data, 0xDC).unwrap_or(0));
    if bss_size > 0 && MEMORY.contains(&bss) {
        b.sections.push(section(".bss".into(), bss, bss_size, None, false));
    }
    b.sections.sort_by_key(|s| s.addr);
    b.image_base = b.sections.first().map_or(0, |s| s.addr);
    b.entry = be32(data, 0xE0);
    if let Some(e) = b.entry {
        b.function_starts.push(e);
        b.symbols.push(Symbol {
            name: "__start".into(),
            demangled: None,
            addr: e,
            size: 0,
            kind: SymbolKind::Function,
            global: true,
            weak: false,
            defined: true,
            dynamic: false,
        });
    }
    Ok(b)
}

fn section(name: String, addr: u64, size: u64, file_offset: Option<u64>, exec: bool) -> Section {
    Section {
        name,
        segment: None,
        addr,
        size,
        file_offset,
        file_size: if file_offset.is_some() { size } else { 0 },
        read: true,
        write: !exec,
        exec,
        kind: if exec {
            "code"
        } else if file_offset.is_none() {
            "bss"
        } else {
            "data"
        },
        entropy: None,
        alloc: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DOL with one code section at 0x80003100 holding the entry, one data section and a bss.
    fn sample() -> Vec<u8> {
        let mut d = vec![0u8; 0x140];
        let put = |d: &mut Vec<u8>, at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_be_bytes());
        put(&mut d, 0x00, 0x100);
        put(&mut d, 0x48, 0x8000_3100);
        put(&mut d, 0x90, 0x20);
        put(&mut d, 0x1C, 0x120);
        put(&mut d, 0x64, 0x8000_4000);
        put(&mut d, 0xAC, 0x20);
        put(&mut d, 0xD8, 0x8000_5000);
        put(&mut d, 0xDC, 0x400);
        put(&mut d, 0xE0, 0x8000_3104);
        d[0x100..0x104].copy_from_slice(&[0x4E, 0x80, 0x00, 0x20]);
        d
    }

    #[test]
    fn a_dols_sections_load_where_its_header_says() {
        let b = crate::binary::parse_binary(&sample()).unwrap();
        assert_eq!((b.format, b.arch, b.entry), (Format::Dol, Arch::PowerPc, Some(0x8000_3104)));
        let text = b.sections.iter().find(|s| s.exec).unwrap();
        assert_eq!((text.addr, text.file_offset), (0x8000_3100, Some(0x100)));
        assert!(b.sections.iter().any(|s| s.kind == "bss" && s.file_offset.is_none()));
    }

    #[test]
    fn a_header_reaching_past_the_file_is_not_a_dol() {
        let mut d = sample();
        d[0x90..0x94].copy_from_slice(&0x1000u32.to_be_bytes());
        assert!(!is_dol(&d));
        let mut e = sample();
        e[0xE0..0xE4].copy_from_slice(&0x8000_4000u32.to_be_bytes());
        assert!(!is_dol(&e), "an entry in data isn't a program's start");
    }
}

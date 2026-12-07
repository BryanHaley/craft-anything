//! Containers of Motorola 68000 code, as [`Binary`]s the engine analyses: a classic Mac
//! application's resource fork (its `CODE` segments), Amiga hunk executables, Atari ST programs
//! (GEMDOS `.PRG`/`.TOS`) and Sega Mega Drive / Genesis ROMs. Each lists its code and data with
//! the addresses the code uses where the container gives them, its entry point, and the symbols
//! it carries. Bounds-checked throughout: a damaged file is an error or less, never a panic.

use crate::binary::{Arch, Binary, Format, Section, Symbol, SymbolKind};
use crate::{FormatError, mac_resources};

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

/// An empty 68k binary of `format`.
fn m68k(format: Format) -> Binary {
    let mut b = Binary::raw(Arch::M68k, 0, 0, 0);
    b.format = format;
    b.sections.clear();
    b.entry = None;
    b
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

fn symbol(name: String, addr: u64, function: bool) -> Symbol {
    Symbol {
        name,
        demangled: None,
        addr,
        size: 0,
        kind: if function { SymbolKind::Function } else { SymbolKind::Data },
        global: true,
        weak: false,
        defined: true,
        dynamic: false,
    }
}

/// Where a Mac application's segment `id` is laid out: segments have no address of their own
/// (the Segment Loader puts each in a heap block), so each starts at `id` × 0x10000.
pub const MAC_SEGMENT_STRIDE: u64 = 0x1_0000;

/// Resource types that hold stand-alone 68k code, entered at their first byte (a driver through
/// its header's offsets, boot blocks after their `LK` id): the System file's patches, drivers and
/// packages, INITs, control panels, and the window, menu, control and list definitions.
pub const MAC_CODE_TYPES: &[&str] = &[
    "ADBS", "CDEF", "DRVR", "FKEY", "INIT", "LDEF", "MBDF", "MDEF", "PACK", "PDEF", "PTCH", "RDEV", "SERD", "WDEF", "XCMD", "XFCN", "boot", "cdev", "dcmp",
    "lmgr", "ltlk", "proc", "ptch", "snth",
];

/// Where stand-alone code resources are laid out from when a fork has no `CODE`: above the
/// system's low-memory globals.
const MAC_RESOURCE_BASE: u64 = 0x1_0000;

/// A name made of letters, digits and `_` only, from a resource's type, id and name.
fn resource_symbol(kind: &str, id: i16, name: Option<&str>) -> String {
    let mut s = format!("{kind}_{}", if id < 0 { format!("m{}", id.unsigned_abs()) } else { id.to_string() });
    if let Some(n) = name {
        let clean: String = n.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        let clean = clean.trim_matches('_');
        if !clean.is_empty() {
            s.push('_');
            s.push_str(clean);
        }
    }
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

/// The routines a code resource is entered at, as offsets into it with a name for each: a driver's
/// open, prime, control, status and close (from its header), boot blocks' entry after their `LK`
/// id, anything else its first byte.
fn resource_entries(kind: &str, d: &[u8]) -> Vec<(u64, &'static str)> {
    if kind == "DRVR" {
        let names = ["open", "prime", "control", "status", "close"];
        let found: Vec<(u64, &'static str)> = names
            .iter()
            .enumerate()
            .filter_map(|(i, n)| be16(d, 8 + 2 * i).map(|o| (u64::from(o), *n)))
            .filter(|(o, _)| *o >= 18 && *o < d.len() as u64 && o.is_multiple_of(2))
            .collect();
        return found;
    }
    if kind == "boot" && d.starts_with(b"LK") && d.len() > 2 {
        return vec![(2, "entry")];
    }
    vec![(0, "entry")]
}

/// A classic Mac resource fork holding code. Each uncompressed `CODE` segment is a section (an
/// application's), with the jump table (`CODE` 0) naming each routine other segments reach
/// (`jt_<n>`) and the first entry as the entry point. Each stand-alone code resource
/// ([`MAC_CODE_TYPES`]: the System file's, an INIT's, a control panel's) is a section too, after
/// the segments, named by its type and id, with the routines it's entered at as functions.
pub fn mac_application(fork: &[u8]) -> Result<Binary, FormatError> {
    let resources = mac_resources::parse(fork)?;
    let segments = mac_resources::code_segments(fork, &resources);
    let compressed = mac_resources::compressed_code(fork, &resources);
    let mut others: Vec<&mac_resources::Resource> = resources.iter().filter(|r| MAC_CODE_TYPES.contains(&r.kind.as_str()) && r.len > 0).collect();
    others.sort_by(|a, b| (a.kind.as_str(), a.id).cmp(&(b.kind.as_str(), b.id)));
    if segments.is_empty() && compressed == 0 && others.is_empty() {
        return Err(FormatError::Unsupported("a resource fork with no code resources".into()));
    }
    let mut b = m68k(Format::MacResources);
    b.kind = "executable";
    for s in &segments {
        let addr = u64::try_from(s.id).unwrap_or(0) * MAC_SEGMENT_STRIDE;
        let name = match &s.name {
            Some(n) => format!("CODE {} ({n})", s.id),
            None => format!("CODE {}", s.id),
        };
        b.sections.push(section(name, addr, s.code_len as u64, Some(s.code_offset as u64), true));
    }
    // The jump table: after a 16-byte header, 8-byte entries; an unloaded entry is the routine's
    // offset in its segment, `move.w #segment,-(sp)` (3F3C) and `_LoadSeg` (A9F0).
    // Code reaches a routine in another segment with `jsr d16(a5)`: the jump table sits at A5 +
    // its offset (CODE 0's fourth long, 32 as a rule), and a call lands on an entry's second word.
    let mut a5_calls: Vec<serde_json::Value> = Vec::new();
    if let Some(jt) = resources.iter().find(|r| r.kind == "CODE" && r.id == 0 && !mac_resources::is_compressed(fork, r)) {
        let d = mac_resources::data(fork, jt);
        let jt_offset = i64::from(be32(d, 12).unwrap_or(32));
        let mut at = 16;
        let mut n = 0usize;
        while let (Some(off), Some(push), Some(seg), Some(trap)) = (be16(d, at), be16(d, at + 2), be16(d, at + 4), be16(d, at + 6)) {
            if push == 0x3f3c && trap & 0xfbff == 0xa9f0 {
                // The offset is from the start of the segment's code, after its 4-byte header.
                let addr = u64::from(seg) * MAC_SEGMENT_STRIDE + u64::from(off);
                if b.sections.iter().any(|s| addr >= s.addr && addr < s.addr + s.size) {
                    b.symbols.push(symbol(format!("jt_{n}"), addr, true));
                    b.function_starts.push(addr);
                    a5_calls.push(serde_json::json!([jt_offset + (n as i64) * 8 + 2, addr]));
                    if b.entry.is_none() {
                        b.entry = Some(addr);
                    }
                }
            }
            at += 8;
            n += 1;
            if n > 65_536 {
                break;
            }
        }
    }
    // Stand-alone code resources, one after another above the segments (16-byte aligned).
    let mut at =
        b.sections.iter().map(|s| s.addr.saturating_add(s.size)).max().map_or(MAC_RESOURCE_BASE, |end| end.div_ceil(MAC_SEGMENT_STRIDE) * MAC_SEGMENT_STRIDE);
    let mut packed = 0usize;
    for r in others {
        if mac_resources::is_compressed(fork, r) {
            packed += 1;
            continue;
        }
        let d = mac_resources::data(fork, r);
        let name = match &r.name {
            Some(n) => format!("{} {} ({n})", r.kind, r.id),
            None => format!("{} {}", r.kind, r.id),
        };
        b.sections.push(section(name, at, r.len as u64, Some(r.offset as u64), true));
        let base = resource_symbol(&r.kind, r.id, r.name.as_deref());
        for (off, what) in resource_entries(&r.kind, d) {
            let addr = at + off;
            b.symbols.push(symbol(if what == "entry" { base.clone() } else { format!("{base}_{what}") }, addr, true));
            b.function_starts.push(addr);
        }
        at = (at + r.len as u64).div_ceil(16) * 16;
    }
    if packed > 0 {
        b.warnings.push(format!("{packed} code resource(s) other than CODE are compressed and aren't read as code"));
    }
    if b.entry.is_none() {
        // A System file starts at its boot blocks; anything else at its first code.
        let boot = b.symbols.iter().find(|s| s.kind == SymbolKind::Function && s.name.starts_with("boot_")).map(|s| s.addr);
        b.entry = boot.or_else(|| b.function_starts.first().copied()).or_else(|| b.sections.first().map(|s| s.addr));
    }
    if segments.is_empty() {
        b.info.insert(
            "resource_addresses".into(),
            "each code resource is laid out after the last, in type and id order, from 0x10000 (resources have no fixed address)".into(),
        );
    }
    // The system's low-memory globals, which code reads at their fixed addresses (`$910.w`).
    for g in crate::mac_globals::MAC_GLOBALS {
        b.symbols.push(Symbol { size: u64::from(g.size), ..symbol(g.name.into(), u64::from(g.addr), false) });
    }
    // `[displacement from A5, routine]` for each jump-table entry, so `jsr d16(a5)` is a call.
    b.details = serde_json::json!({ "a5_jump_table": a5_calls });
    if !segments.is_empty() {
        b.info.insert("segment_addresses".into(), format!("CODE n is laid out at n x {MAC_SEGMENT_STRIDE:#x} (segments have no fixed address)"));
    }
    if compressed > 0 {
        let ids: Vec<Option<i16>> = resources
            .iter()
            .filter(|r| r.kind == "CODE" && r.id > 0)
            .filter_map(|r| crate::mac_dcmp::header(mac_resources::data(fork, r)))
            .map(|h| h.decompressor)
            .collect();
        let readable = ids.iter().filter(|d| matches!(d, Some(0..=3))).count();
        if readable > 0 {
            b.warnings.push(format!(
                "{readable} CODE segment(s) are compressed (dcmp 0 to 3): the disassembler and decompiler expand them first, so their file offsets are in the expanded fork"
            ));
        }
        let mut others: Vec<String> =
            ids.iter().filter(|d| !matches!(d, Some(0..=3))).map(|d| d.map_or_else(|| "an older header".into(), |n| format!("dcmp {n}"))).collect();
        others.dedup();
        if compressed > readable {
            b.warnings.push(format!("{} CODE segment(s) are compressed with {} and aren't read as code", compressed - readable, others.join(", ")));
        }
    }
    Ok(b)
}

/// A Mac application's resource fork with its compressed resources expanded (System 7.5's Finder
/// keeps nearly all its code compressed), for readers that work by file offset; `None` when
/// `data` isn't one or nothing in it could be expanded.
pub fn expanded_fork(data: &[u8]) -> Option<mac_resources::Expanded> {
    if !is_mac_application(data) {
        return None;
    }
    mac_resources::expand(data).ok().flatten().filter(|x| x.expanded > 0)
}

/// Whether `data` looks like a resource fork holding code: a header whose data and map fit, a map
/// that parses, and at least one CODE resource or stand-alone code resource ([`MAC_CODE_TYPES`]).
pub fn is_mac_application(data: &[u8]) -> bool {
    data.len() >= 256
        && mac_resources::parse(data).is_ok_and(|rs| rs.iter().any(|r| r.kind == "CODE" || (MAC_CODE_TYPES.contains(&r.kind.as_str()) && r.len > 0)))
}

/// Where a classic Mac's ROM sits in memory, from the reset vector in its header: the Mac 128K
/// to the Classic at 0x400000, the Portable at 0x900000, the II family and the SE/30 at 0x40800000.
const MAC_ROM_BASES: [u64; 3] = [0x40_0000, 0x90_0000, 0x4080_0000];

/// A classic Mac ROM image: its size a power of two from 64 KB to 4 MB, a checksum, then a reset
/// vector pointing into the ROM at one of the Macs' ROM addresses, then a nonzero version. The
/// address it's mapped at, or `None`.
pub fn mac_rom_base(data: &[u8]) -> Option<u64> {
    let len = data.len() as u64;
    if !len.is_power_of_two() || !(0x1_0000..=0x40_0000).contains(&len) {
        return None;
    }
    let reset = u64::from(be32(data, 4)?);
    let base = reset & !(len - 1);
    let into = reset - base;
    (MAC_ROM_BASES.contains(&base) && (8..len).contains(&into) && into.is_multiple_of(2) && be16(data, 8)? != 0).then_some(base)
}

/// A classic Mac ROM image, mapped at its own address ([`mac_rom_base`]): entered at its reset
/// vector, with the routines its header's `jmp` table reaches named, and the system's low-memory
/// globals labelled.
pub fn mac_rom(data: &[u8]) -> Result<Binary, FormatError> {
    let base = mac_rom_base(data).ok_or_else(|| FormatError::Malformed("not a classic Mac ROM (no reset vector into it)".into()))?;
    let len = data.len() as u64;
    let mut b = m68k(Format::MacRom);
    b.kind = "firmware";
    b.image_base = base;
    b.sections.push(section("rom".into(), base, len, Some(0), true));
    let reset = u64::from(be32(data, 4).unwrap_or(0));
    b.symbols.push(symbol("reset".into(), reset, true));
    b.function_starts.push(reset);
    b.entry = Some(reset);
    // The header's table of `jmp d16(pc)` (4EFA) after the version word, each to a routine.
    let mut at = 10usize;
    while at < 0x100 && be16(data, at) == Some(0x4efa) {
        let Some(disp) = be16(data, at + 2) else { break };
        let to = (at as i64 + 2 + i64::from(disp as i16)) as u64;
        if to < len {
            let addr = base + to;
            b.symbols.push(symbol(format!("rom_vector_{:x}", at), addr, true));
            b.function_starts.push(addr);
        }
        at += 4;
    }
    for g in crate::mac_globals::MAC_GLOBALS {
        b.symbols.push(Symbol { size: u64::from(g.size), ..symbol(g.name.into(), u64::from(g.addr), false) });
    }
    b.info.insert("version".into(), format!("${:04X}", be16(data, 8).unwrap_or(0)));
    b.info.insert("checksum".into(), format!("${:08X}", be32(data, 0).unwrap_or(0)));
    b.info.insert("rom_address".into(), format!("{base:#x}"));
    Ok(b)
}

const HUNK_HEADER: u32 = 0x3f3;
const HUNK_CODE: u32 = 0x3e9;
const HUNK_DATA: u32 = 0x3ea;
const HUNK_BSS: u32 = 0x3eb;
const HUNK_RELOC32: u32 = 0x3ec;
const HUNK_SYMBOL: u32 = 0x3f0;
const HUNK_DEBUG: u32 = 0x3f1;
const HUNK_END: u32 = 0x3f2;

/// An Amiga hunk executable (starts 0x000003F3): its code, data and BSS hunks laid out one after
/// another from 0 (as the loader would place them, aligned to 4), their symbols, and their 32-bit
/// relocations (listed, not applied: a reference to another hunk reads as an offset into it).
pub fn amiga_hunk(data: &[u8]) -> Result<Binary, FormatError> {
    let bad = |why: &str| FormatError::Malformed(format!("Amiga hunk file: {why}"));
    if be32(data, 0) != Some(HUNK_HEADER) {
        return Err(bad("no HUNK_HEADER"));
    }
    let mut at = 4;
    // Resident library names, until a zero length.
    loop {
        let n = be32(data, at).ok_or_else(|| bad("cut off in its header"))? as usize;
        at += 4;
        if n == 0 {
            break;
        }
        at = n.checked_mul(4).and_then(|l| at.checked_add(l)).ok_or_else(|| bad("library names run past the end"))?;
    }
    let (table, first, last) = (be32(data, at).ok_or_else(|| bad("no hunk table"))?, be32(data, at + 4).unwrap_or(0), be32(data, at + 8).unwrap_or(0));
    at += 12;
    if last < first || last - first + 1 > table || table > 4096 {
        return Err(bad("an impossible hunk table"));
    }
    let count = (last - first + 1) as usize;
    let mut sizes = Vec::with_capacity(count);
    for i in 0..count {
        sizes.push(u64::from(be32(data, at + i * 4).ok_or_else(|| bad("hunk sizes cut off"))? & 0x3fff_ffff) * 4);
    }
    at += count * 4;
    let mut bases = Vec::with_capacity(count);
    let mut next = 0u64;
    for s in &sizes {
        bases.push(next);
        next = (next + s + 3) & !3;
    }
    let mut b = m68k(Format::AmigaHunk);
    let mut hunk = 0usize;
    while hunk < count {
        let Some(id) = be32(data, at) else { break };
        at += 4;
        let base = bases.get(hunk).copied().unwrap_or(0);
        match id & 0x3fff_ffff {
            HUNK_CODE | HUNK_DATA => {
                let longs = be32(data, at).ok_or_else(|| bad("a hunk's length is cut off"))? as usize & 0x3fff_ffff;
                at += 4;
                let len = longs.checked_mul(4).ok_or_else(|| bad("a hunk's length overflows"))?;
                if at.checked_add(len).is_none_or(|e| e > data.len()) {
                    return Err(bad("a hunk runs past the end"));
                }
                let code = id & 0x3fff_ffff == HUNK_CODE;
                let size = sizes.get(hunk).copied().unwrap_or(len as u64).max(len as u64);
                b.sections.push(section(format!("hunk {hunk} ({})", if code { "code" } else { "data" }), base, len as u64, Some(at as u64), code));
                if size > len as u64 {
                    b.sections.push(section(format!("hunk {hunk} (zeroed)"), base + len as u64, size - len as u64, None, false));
                }
                at += len;
            }
            HUNK_BSS => {
                at += 4;
                b.sections.push(section(format!("hunk {hunk} (bss)"), base, sizes.get(hunk).copied().unwrap_or(0), None, false));
            }
            HUNK_RELOC32 => {
                while let Some(n) = be32(data, at) {
                    at += 4;
                    if n == 0 {
                        break;
                    }
                    let target = be32(data, at).unwrap_or(0) as usize;
                    at += 4;
                    for i in 0..n as usize {
                        let Some(off) = be32(data, at + i * 4) else { break };
                        b.relocation_count += 1;
                        if b.relocations.len() < crate::binary::MAX_RELOCATIONS {
                            b.relocations.push(crate::binary::Relocation {
                                addr: base + u64::from(off),
                                kind: format!("hunk {target}"),
                                symbol: None,
                                addend: 0,
                                target: None,
                                target_name: None,
                            });
                        }
                    }
                    at = (n as usize).checked_mul(4).and_then(|l| at.checked_add(l)).ok_or_else(|| bad("relocations overflow"))?;
                }
            }
            HUNK_SYMBOL => {
                while let Some(longs) = be32(data, at) {
                    at += 4;
                    if longs == 0 {
                        break;
                    }
                    let len = (longs as usize).saturating_mul(4);
                    let name: String = data.get(at..at.saturating_add(len)).unwrap_or_default().iter().take_while(|c| **c != 0).map(|&c| c as char).collect();
                    at = at.saturating_add(len);
                    let value = be32(data, at).unwrap_or(0);
                    at += 4;
                    let in_code = b.sections.last().is_some_and(|s| s.exec);
                    b.symbols.push(symbol(name, base + u64::from(value), in_code));
                }
            }
            HUNK_DEBUG => {
                let longs = be32(data, at).unwrap_or(0) as usize;
                at = at.saturating_add(4).saturating_add(longs.saturating_mul(4));
            }
            HUNK_END => hunk += 1,
            other => {
                b.warnings.push(format!("hunk type {other:#x} isn't read; the rest of the file was skipped"));
                break;
            }
        }
        if at > data.len() {
            break;
        }
    }
    b.entry = b.sections.iter().find(|s| s.exec).map(|s| s.addr);
    if b.relocation_count > 0 {
        b.info.insert("relocations".into(), "32-bit relocations are listed, not applied: a reference to another hunk reads as an offset into it".into());
    }
    Ok(b)
}

/// An Atari ST GEMDOS program (`.PRG`, `.TOS`, `.TTP`; starts 0x601A): text, data and BSS
/// from 0, and its DRI symbol table.
pub fn atari_prg(data: &[u8]) -> Result<Binary, FormatError> {
    let bad = |why: &str| FormatError::Malformed(format!("Atari program: {why}"));
    if be16(data, 0) != Some(0x601a) {
        return Err(bad("no 0x601A header"));
    }
    let (text, dat, bss, syms) = (
        be32(data, 2).ok_or_else(|| bad("header cut off"))? as u64,
        be32(data, 6).ok_or_else(|| bad("header cut off"))? as u64,
        be32(data, 10).ok_or_else(|| bad("header cut off"))? as u64,
        be32(data, 14).ok_or_else(|| bad("header cut off"))? as u64,
    );
    let header = 0x1cu64;
    if header.checked_add(text).and_then(|e| e.checked_add(dat)).and_then(|e| e.checked_add(syms)).is_none_or(|e| e > data.len() as u64) {
        return Err(bad("its text, data and symbols run past the end"));
    }
    let mut b = m68k(Format::AtariPrg);
    b.sections.push(section("text".into(), 0, text, Some(header), true));
    if dat > 0 {
        b.sections.push(section("data".into(), text, dat, Some(header + text), false));
    }
    if bss > 0 {
        b.sections.push(section("bss".into(), text + dat, bss, None, false));
    }
    // DRI symbols: 14 bytes each, an 8-character name, a type word, a value.
    let start = (header + text + dat) as usize;
    for i in 0..(syms as usize / 14).min(100_000) {
        let at = start + i * 14;
        let (Some(name), Some(ty), Some(value)) = (data.get(at..at + 8), be16(data, at + 8), be32(data, at + 10)) else { break };
        let name: String = name.iter().take_while(|c| **c != 0).map(|&c| c as char).collect();
        let base = if ty & 0x0200 != 0 {
            0
        } else if ty & 0x0400 != 0 {
            text
        } else if ty & 0x0100 != 0 {
            text + dat
        } else {
            0
        };
        if !name.is_empty() {
            b.symbols.push(symbol(name, base + u64::from(value), ty & 0x0200 != 0));
        }
    }
    b.entry = Some(0);
    Ok(b)
}

/// Whether `data` is a Mega Drive / Genesis ROM: "SEGA" at 0x100 in its header.
pub fn is_mega_drive(data: &[u8]) -> bool {
    data.len() >= 0x200 && data.get(0x100..0x104) == Some(b"SEGA")
}

/// The 68000's exception vectors in a Mega Drive ROM, by number, with the names its manuals use.
const VECTORS: &[(usize, &str)] = &[
    (1, "reset"),
    (2, "bus_error"),
    (3, "address_error"),
    (4, "illegal_instruction"),
    (5, "zero_divide"),
    (6, "chk"),
    (7, "trapv"),
    (8, "privilege_violation"),
    (9, "trace"),
    (10, "line_a"),
    (11, "line_f"),
    (24, "spurious_interrupt"),
    (26, "external_interrupt"),
    (28, "horizontal_blank"),
    (30, "vertical_blank"),
];

/// A Mega Drive / Genesis cartridge ROM: mapped at 0, entered at its reset vector, with each
/// exception and interrupt handler the vector table points into the ROM named.
pub fn mega_drive(data: &[u8]) -> Result<Binary, FormatError> {
    if !is_mega_drive(data) {
        return Err(FormatError::Malformed("not a Mega Drive ROM (no SEGA at 0x100)".into()));
    }
    let mut b = m68k(Format::MegaDriveRom);
    let len = data.len() as u64;
    b.sections.push(section("vectors".into(), 0, 0x100, Some(0), false));
    b.sections.push(section("header".into(), 0x100, 0x100, Some(0x100), false));
    b.sections.push(section("rom".into(), 0x200, len - 0x200, Some(0x200), true));
    for &(n, name) in VECTORS {
        let Some(addr) = be32(data, n * 4).map(u64::from) else { continue };
        if (0x200..len).contains(&addr) {
            b.symbols.push(symbol(name.into(), addr, true));
            b.function_starts.push(addr);
        }
    }
    b.entry = be32(data, 4).map(u64::from).filter(|a| (0x200..len).contains(a));
    let text = |at: usize, n: usize| {
        data.get(at..at + n).map(|s| s.iter().map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { ' ' }).collect::<String>().trim().to_string())
    };
    if let Some(t) = text(0x150, 48).filter(|t| !t.is_empty()) {
        b.info.insert("title".into(), t);
    }
    if let Some(t) = text(0x180, 14).filter(|t| !t.is_empty()) {
        b.info.insert("serial".into(), t);
    }
    Ok(b)
}

#[cfg(test)]
#[path = "m68k_load_tests.rs"]
mod tests;

//! What a program's container says about its addresses, for location-portable re-assembly
//! (instruction matching's partial re-assembly, step 2): the address fields it proves (a PE's base
//! relocations, an ELF's dynamic relocations), the header and table fields that hold a code
//! address (the entry point, exception handlers, exported functions, dynamic symbols), and how a
//! build with the code moved elsewhere tells the loader where it went (a new PE section, or an ELF
//! note segment turned into a loadable one).
//!
//! Everything is read with bounds checks; a damaged table ends its reading. A container this
//! can't describe gets no moved layout, said in [`Facts::notes`]; its addresses still become
//! symbols where they are proven.

use crate::reasm::Field;
use craft_anything_disasm::Image;
use std::collections::{BTreeMap, BTreeSet};

/// Most relocations or table entries read from one table.
const MAX_ENTRIES: usize = 4_000_000;

/// The container's facts about addresses.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Address fields the container proves: the field's address → its width in bytes. The value
    /// there is an address.
    pub sites: BTreeMap<u64, u8>,
    /// Fields by file offset, written as given: header fields, relocation addends, symbol values.
    pub fields: BTreeMap<u64, Field>,
    /// Code addresses the fields name, which need a label.
    pub names: BTreeSet<u64>,
    /// The code that moves in the moved build: address ranges (start, end).
    pub moving: Vec<(u64, u64)>,
    /// Where the moved code goes: its address and file offset. `None`: no moved layout.
    pub moved_at: Option<(u64, u64)>,
    /// What the moved code's file size is a multiple of (a PE's file alignment).
    pub moved_align: u64,
    /// Linker-script assignments the moved build's fields use (`name = expression;`).
    pub script: Vec<String>,
    /// What the moved layout can't do, said plainly.
    pub notes: Vec<String>,
    /// The moved build keeps the code's old place as the original's code rather than filling
    /// it: a program with no base relocations proves no pointer to its code, so a pointer it
    /// keeps (a vtable, a callback, the C runtime's start-up tables) still reaches working code.
    pub keep_old: bool,
}

fn u16_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?)))
}

fn u32_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?)))
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a).saturating_mul(a) }
}

/// The name a field writes for a code address.
pub fn code_label(addr: u64) -> String {
    format!("L_{addr:x}")
}

/// The same bytes as a field's text: `.byte …`.
fn same_bytes(d: &[u8], at: usize, len: usize) -> Option<String> {
    Some(craft_anything_disasm::gas::bytes_line(d.get(at..at.checked_add(len)?)?).trim_start().to_string())
}

/// What `img`'s container says. `in_code` says whether an address is in code the split writes.
pub fn facts(img: &Image, in_code: &dyn Fn(u64) -> bool) -> Facts {
    let d: &[u8] = &img.data;
    match img.bin.format {
        craft_anything_formats::Format::Pe => pe(d, in_code),
        craft_anything_formats::Format::Elf if img.bin.bits == 64 && img.bin.little_endian => elf64(img, d, in_code),
        craft_anything_formats::Format::Raw => raw(img),
        craft_anything_formats::Format::Dol => dol(img),
        _ => Facts {
            notes: vec![format!(
                "A {:?} program gets no moved layout: only PE, 64-bit little-endian ELF, GameCube DOL and headerless programs do",
                img.bin.format
            )],
            ..Facts::default()
        },
    }
}

/// A file with no headers (a cartridge): nothing to rewrite, and its moved code goes right after
/// its end, at the address that follows.
fn raw(img: &Image) -> Facts {
    let mut f = Facts::default();
    let Some(base) = img.bin.sections.iter().map(|s| s.addr).min() else { return f };
    f.moving = img.bin.sections.iter().filter(|s| s.exec).map(|s| (s.addr, s.addr.saturating_add(s.size))).collect();
    let lma = align_up(img.data.len() as u64, 0x100);
    f.moved_at = Some((base.saturating_add(lma), lma));
    f.moved_align = 4;
    f.notes.push(
        "A file with no headers gets its moved code after its end: the moved build runs only where the whole file is mapped at its address (a Game Boy Advance cartridge); where the program copies its code in itself (a Nintendo 64 game), it is for building and comparing"
            .into(),
    );
    f
}

/// A GameCube or Wii DOL: its moved code goes after the last section it loads (its zeroed area
/// included) and after the file's end. The header isn't rewritten, so the moved build is for
/// building and comparing, not for running.
fn dol(img: &Image) -> Facts {
    let mut f = Facts::default();
    let Some(end) = img.bin.sections.iter().map(|s| s.addr.saturating_add(s.size)).max() else { return f };
    f.moving = img.bin.sections.iter().filter(|s| s.exec).map(|s| (s.addr, s.addr.saturating_add(s.size))).collect();
    f.moved_at = Some((align_up(end, 0x100), align_up(img.data.len() as u64, 0x100)));
    f.moved_align = 4;
    f.notes.push(
        "A DOL's moved code goes after everything it loads; its header isn't rewritten, so the moved build is for building and comparing, not for running"
            .into(),
    );
    f
}

/// A PE section: (address, virtual size, file size, file offset, characteristics).
type PeSection = (u64, u64, u64, u64, u64);

fn pe(d: &[u8], in_code: &dyn Fn(u64) -> bool) -> Facts {
    let mut f = Facts::default();
    let Some(lfanew) = u32_at(d, 0x3C).and_then(|v| usize::try_from(v).ok()) else { return f };
    let coff = lfanew + 4;
    let (Some(nsec), Some(opt_size)) = (u16_at(d, coff + 2), u16_at(d, coff + 16)) else { return f };
    let opt = coff + 20;
    let Some(magic) = u16_at(d, opt) else { return f };
    let plus = magic == 0x20B;
    let base = if plus { u64_at(d, opt + 24) } else { u32_at(d, opt + 28) }.unwrap_or(0);
    let dirs = opt + if plus { 112 } else { 96 };
    let ndirs = u32_at(d, opt + if plus { 108 } else { 92 }).unwrap_or(0);
    let (Some(sect_align), Some(file_align), Some(size_of_image), Some(size_of_headers), Some(dll)) =
        (u32_at(d, opt + 32), u32_at(d, opt + 36), u32_at(d, opt + 56), u32_at(d, opt + 60), u16_at(d, opt + 70))
    else {
        return f;
    };
    let table = opt + opt_size as usize;
    let sections: Vec<PeSection> = (0..nsec as usize)
        .filter_map(|i| {
            let s = table + i * 40;
            Some((base + u32_at(d, s + 12)?, u32_at(d, s + 8)?, u32_at(d, s + 16)?, u32_at(d, s + 20)?, u32_at(d, s + 36)?))
        })
        .collect();
    let off_of = |rva: u64| -> Option<usize> {
        let va = base + rva;
        sections.iter().find(|s| va >= s.0 && va < s.0 + s.2.max(1)).and_then(|s| usize::try_from(s.3 + (va - s.0)).ok())
    };
    let dir = |i: u64| -> Option<(u64, u64)> { (i < ndirs).then(|| Some((u32_at(d, dirs + i as usize * 8)?, u32_at(d, dirs + i as usize * 8 + 4)?)))? };
    let rva_field = |f: &mut Facts, off: usize, va: u64| {
        if in_code(va) {
            f.fields.insert(off as u64, Field { width: 4, text: format!(".long {} - {base:#x}", code_label(va)), moved: None });
            f.names.insert(va);
        }
    };
    // The entry point.
    if let Some(entry) = u32_at(d, opt + 16).filter(|&e| e != 0) {
        rva_field(&mut f, opt + 16, base + entry);
    }
    // Base relocations: every absolute address field.
    if let Some((rva, size)) = dir(5).filter(|&(r, s)| r != 0 && s != 0)
        && let Some(mut at) = off_of(rva)
    {
        let end = at.saturating_add(size as usize).min(d.len());
        let mut n = 0usize;
        while at + 8 <= end && n < MAX_ENTRIES {
            let (Some(page), Some(len)) = (u32_at(d, at), u32_at(d, at + 4)) else { break };
            if len < 8 {
                break;
            }
            let block_end = (at + len as usize).min(end);
            let mut e = at + 8;
            while e + 2 <= block_end {
                let Some(v) = u16_at(d, e) else { break };
                let width = match v >> 12 {
                    3 => 4,
                    10 => 8,
                    _ => 0,
                };
                if width > 0 {
                    f.sites.insert(base + page + (v & 0xFFF), width);
                    n += 1;
                }
                e += 2;
            }
            at = block_end;
        }
    }
    // Exported functions: their addresses are RVAs.
    if let Some((rva, _)) = dir(0).filter(|&(r, s)| r != 0 && s != 0)
        && let Some(ed) = off_of(rva)
        && let (Some(count), Some(funcs)) = (u32_at(d, ed + 20), u32_at(d, ed + 28))
        && let Some(fo) = off_of(funcs)
    {
        for i in 0..(count as usize).min(MAX_ENTRIES) {
            if let Some(r) = u32_at(d, fo + i * 4).filter(|&r| r != 0) {
                rva_field(&mut f, fo + i * 4, base + r);
            }
        }
    }
    // Safe exception handlers (32-bit): RVAs in the load configuration's table.
    let mut cfg_functions = 0;
    if let Some((rva, _)) = dir(10).filter(|&(r, s)| r != 0 && s != 0)
        && let Some(lc) = off_of(rva)
    {
        if !plus
            && let (Some(table_va), Some(count)) = (u32_at(d, lc + 64), u32_at(d, lc + 68))
            && table_va != 0
            && let Some(to) = table_va.checked_sub(base).and_then(off_of)
        {
            for i in 0..(count as usize).min(MAX_ENTRIES) {
                if let Some(r) = u32_at(d, to + i * 4) {
                    rva_field(&mut f, to + i * 4, base + r);
                }
            }
        }
        cfg_functions = u32_at(d, lc + if plus { 0x88 } else { 0x54 }).unwrap_or(0);
    }
    // The moved layout: a new section after the last, holding the moved code.
    let code: Vec<(u64, u64)> = sections.iter().filter(|s| s.4 & 0x2000_0000 != 0).map(|s| (s.0, s.0 + s.1.min(s.2.max(s.1)))).collect();
    let slot = table + nsec as usize * 40;
    let first_raw = sections.iter().map(|s| s.3).filter(|&o| o != 0).min().unwrap_or(size_of_headers) as usize;
    let slot_free = slot + 40 <= first_raw.min(size_of_headers as usize) && d.get(slot..slot + 40).is_some_and(|b| b.iter().all(|&x| x == 0));
    if plus && dir(3).is_some_and(|(r, s)| r != 0 && s != 0) {
        f.notes.push("A 64-bit PE's exception tables name its functions by address; rewriting them isn't done yet, so it gets no moved layout".into());
    } else if cfg_functions > 0 {
        f.notes.push("The program's control-flow guard table lists its functions by address; rewriting it isn't done yet, so it gets no moved layout".into());
    } else if !slot_free {
        f.notes.push("The PE header has no room for another section, so it gets no moved layout".into());
    } else if code.is_empty() {
        f.notes.push("The PE has no code section to move".into());
    } else {
        let vma = base + align_up(size_of_image, sect_align.max(1));
        let lma = align_up(d.len() as u64, file_align.max(1));
        f.moving = code;
        f.moved_at = Some((vma, lma));
        f.moved_align = file_align.max(1);
        // FDNY's game has no base relocations: every function pointer in its data kept its old
        // value and ran into the filled old place.
        if dir(5).is_none_or(|(r, s)| r == 0 || s == 0) {
            f.keep_old = true;
            f.notes.push(
                "The program has no base relocations, so nothing proves which numbers in it are addresses of its code: the moved build keeps the original code in its old place, where a pointer it can't name (a vtable, a callback) still leads. Code reached that way is the original's, not the rebuild's.".into(),
            );
        }
        f.script.push(format!("__moved_fsize = ALIGN(__moved_size, {:#x});", file_align.max(1)));
        f.script.push(format!("__moved_image = ALIGN(__moved_vma + __moved_size - {base:#x}, {:#x});", sect_align.max(1)));
        let keep = |at: usize, len: usize, moved: String, f: &mut Facts| {
            if let Some(text) = same_bytes(d, at, len) {
                f.fields.insert(at as u64, Field { width: len as u8, text, moved: Some(moved) });
            }
        };
        keep(coff + 2, 2, format!(".short {}", nsec + 1), &mut f);
        keep(opt + 56, 4, ".long __moved_image".into(), &mut f);
        // Loaded where it was built when it can be (an executable); the base relocations are written again after the link, naming the moved code, for when it can't (a library).
        keep(opt + 70, 2, format!(".short {:#x}", dll & !0x40), &mut f);
        let header = format!(
            ".ascii \".moved\"\n\t.byte 0, 0\n\t.long __moved_size, __moved_vma - {base:#x}, __moved_fsize, __moved_lma, 0, 0\n\t.short 0, 0\n\t.long 0x60000020"
        );
        if let Some(text) = same_bytes(d, slot, 40) {
            f.fields.insert(slot as u64, Field { width: 40, text, moved: Some(header) });
        }
        f.notes.push("The moved build's base relocations are written again after the link (by the tool, not build-moved.cmd), naming the moved code, so a library still works loaded elsewhere".into());
    }
    f
}

fn elf64(img: &Image, d: &[u8], in_code: &dyn Fn(u64) -> bool) -> Facts {
    let mut f = Facts::default();
    let quad = |f: &mut Facts, off: usize, va: u64| {
        if in_code(va) {
            f.fields.insert(off as u64, Field { width: 8, text: format!(".quad {}", code_label(va)), moved: None });
            f.names.insert(va);
        }
    };
    if let Some(entry) = u64_at(d, 0x18).filter(|&e| e != 0) {
        quad(&mut f, 0x18, entry);
    }
    let read_at = |va: u64| -> Option<usize> {
        img.bin
            .sections
            .iter()
            .find(|s| s.alloc && s.file_size > 0 && va >= s.addr && va < s.addr + s.file_size)
            .and_then(|s| usize::try_from(s.file_offset? + (va - s.addr)).ok())
    };
    for s in &img.bin.sections {
        let (Some(off), Ok(len)) = (s.file_offset.and_then(|o| usize::try_from(o).ok()), usize::try_from(s.file_size)) else { continue };
        let end = off.saturating_add(len).min(d.len());
        if s.name.starts_with(".rela") {
            let mut at = off;
            let mut n = 0;
            while at + 24 <= end && n < MAX_ENTRIES {
                let (Some(site), Some(info), Some(addend)) = (u64_at(d, at), u64_at(d, at + 8), u64_at(d, at + 16)) else { break };
                let kind = info & 0xFFFF_FFFF;
                // R_X86_64_RELATIVE: the addend is an address; the field may hold it too.
                if kind == 8 {
                    quad(&mut f, at + 16, addend);
                    if read_at(site).and_then(|o| u64_at(d, o)) == Some(addend) {
                        f.sites.insert(site, 8);
                    }
                }
                // A slot filled at load time (JUMP_SLOT, GLOB_DAT, 64): what it holds before then.
                if matches!(kind, 1 | 6 | 7) && read_at(site).and_then(|o| u64_at(d, o)).is_some_and(in_code) {
                    f.sites.insert(site, 8);
                }
                at += 24;
                n += 1;
            }
        } else if s.name == ".dynsym" {
            let mut at = off;
            while at + 24 <= end {
                if u16_at(d, at + 6).is_some_and(|x| x != 0)
                    && let Some(v) = u64_at(d, at + 8).filter(|&v| v != 0)
                {
                    quad(&mut f, at + 8, v);
                }
                at += 24;
            }
        } else if s.name == ".dynamic" {
            let mut at = off;
            while at + 16 <= end {
                match u64_at(d, at) {
                    Some(0) | None => break,
                    // DT_INIT, DT_FINI.
                    Some(12 | 13) => {
                        if let Some(v) = u64_at(d, at + 8) {
                            quad(&mut f, at + 8, v);
                        }
                    }
                    _ => {}
                }
                at += 16;
            }
        }
    }
    // The moved layout: the .text section, in a segment the first note segment becomes.
    let (Some(phoff), Some(phent), Some(phnum)) = (u64_at(d, 0x20), u16_at(d, 0x36), u16_at(d, 0x38)) else { return f };
    let phoff = usize::try_from(phoff).unwrap_or(usize::MAX);
    let mut top = 0u64;
    let mut note = None;
    for i in 0..phnum as usize {
        let p = phoff.saturating_add(i * phent as usize);
        let Some(kind) = u32_at(d, p) else { break };
        if kind == 1
            && let (Some(va), Some(mem)) = (u64_at(d, p + 16), u64_at(d, p + 40))
        {
            top = top.max(va + mem);
        }
        if kind == 4 && note.is_none() {
            note = Some(p);
        }
    }
    let text: Vec<(u64, u64)> = img.bin.sections.iter().filter(|s| s.name == ".text" && s.exec).map(|s| (s.addr, s.addr + s.size)).collect();
    match note {
        Some(p) if !text.is_empty() && phent == 56 => {
            let vma = align_up(top, 0x1000);
            let lma = align_up(d.len() as u64, 0x1000);
            f.moving = text;
            f.moved_at = Some((vma, lma));
            f.moved_align = 16;
            if let Some(same) = same_bytes(d, p, 56) {
                let moved = ".long 1, 5\n\t.quad __moved_lma, __moved_vma, __moved_vma, __moved_size, __moved_size, 0x1000".to_string();
                f.fields.insert(p as u64, Field { width: 56, text: same, moved: Some(moved) });
            }
            f.notes.push(
                "In the moved build a note segment becomes the moved code's segment, and the unwind tables (.eh_frame) still describe the code where it was"
                    .into(),
            );
        }
        _ => f.notes.push("The ELF has no note segment to turn into the moved code's segment (or no .text), so it gets no moved layout".into()),
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_headerless_image_moves_its_code_after_its_end() {
        let img = Image::raw_as(std::sync::Arc::from(vec![0u8; 0x1234]), craft_anything_disasm::Mode::T32, 0x0800_0000);
        let f = facts(&img, &|_| true);
        assert_eq!(f.moved_at, Some((0x0800_1300, 0x1300)));
        assert!(f.moving.iter().any(|&(s, e)| s <= 0x0800_0000 && 0x0800_1233 < e));
    }
    use std::sync::Arc;

    /// A PE32 with one code section at 0x401000 (file 0x200), one relocation (at 0x401010), and
    /// its entry at 0x401000.
    fn pe32() -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3C] = 0x40;
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        d[coff..coff + 2].copy_from_slice(&0x14Cu16.to_le_bytes());
        d[coff + 2] = 2; // sections
        d[coff + 16] = 0xE0; // optional header size
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        d[opt + 28..opt + 32].copy_from_slice(&0x400000u32.to_le_bytes());
        d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        d[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 70..opt + 72].copy_from_slice(&0x8140u16.to_le_bytes());
        d[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        // Base relocations: directory 5 at 0x2000, 12 bytes.
        let dirs = opt + 96;
        d[dirs + 40..dirs + 44].copy_from_slice(&0x2000u32.to_le_bytes());
        d[dirs + 44..dirs + 48].copy_from_slice(&12u32.to_le_bytes());
        let table = opt + 0xE0;
        let sec = |d: &mut Vec<u8>, i: usize, name: &[u8], va: u32, raw: u32, chars: u32| {
            let s = table + i * 40;
            d[s..s + name.len()].copy_from_slice(name);
            d[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes());
            d[s + 12..s + 16].copy_from_slice(&va.to_le_bytes());
            d[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes());
            d[s + 20..s + 24].copy_from_slice(&raw.to_le_bytes());
            d[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
        };
        sec(&mut d, 0, b".text", 0x1000, 0x200, 0x6000_0020);
        sec(&mut d, 1, b".reloc", 0x2000, 0x400, 0x4000_0040);
        d.resize(0x600, 0);
        // The relocation block: page 0x1000, 12 bytes, one HIGHLOW at 0x10, one pad.
        d[0x400..0x404].copy_from_slice(&0x1000u32.to_le_bytes());
        d[0x404..0x408].copy_from_slice(&12u32.to_le_bytes());
        d[0x408..0x40A].copy_from_slice(&0x3010u16.to_le_bytes());
        d
    }

    fn image(d: Vec<u8>) -> Image {
        let bin = match craft_anything_formats::parse_binary(&d) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        };
        Image::from_binary(Arc::from(d), bin)
    }

    #[test]
    fn a_pe_names_its_relocations_entry_and_a_moved_section() {
        let img = image(pe32());
        let code = |a: u64| (0x401000..0x401200).contains(&a);
        let f = facts(&img, &code);
        assert_eq!(f.sites.get(&0x401010), Some(&4), "{:?}", f.sites);
        let entry = f.fields.get(&(0x44 + 20 + 16)).map(|x| x.text.clone());
        assert_eq!(entry.as_deref(), Some(".long L_401000 - 0x400000"));
        assert_eq!(f.moving, vec![(0x401000, 0x401200)]);
        // The new section goes after the image, its file data after the file, both aligned.
        assert_eq!(f.moved_at, Some((0x403000, 0x600)));
        // The original layout writes the header slot as it was; the moved one names the section.
        let slot = f.fields.get(&(0x44 + 20 + 0xE0 + 80)).cloned();
        assert!(slot.as_ref().is_some_and(|s| s.text.starts_with(".byte 0x00") && s.moved.as_deref().is_some_and(|m| m.contains(".moved"))), "{slot:?}");
    }

    #[test]
    fn damaged_headers_give_no_facts_and_no_panic() {
        let good = pe32();
        let code = |_: u64| true;
        for cut in (0..good.len()).step_by(7) {
            let mut d = good.clone();
            d.truncate(cut);
            let img = Image::raw_as(Arc::from(d.clone()), craft_anything_disasm::Mode::X32, 0x400000);
            let _ = facts(&img, &code);
            if let Ok(bin) = craft_anything_formats::parse_binary(&d) {
                let _ = facts(&Image::from_binary(Arc::from(d), bin), &code);
            }
        }
    }
}

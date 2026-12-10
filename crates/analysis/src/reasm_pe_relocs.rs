//! Base relocations for a 32-bit PE whose code was moved: a library is loaded wherever there's
//! room, so the loader must find every absolute address in its moved code, not where the code was.
//!
//! The linker keeps the relocations it applied (`--emit-relocs`). Every 32-bit absolute one whose
//! field ends up holding an address inside the image is a base relocation; so is every one of the
//! original's outside its code sections (data the split writes as bytes). The new table goes at
//! the end of the last section, and the header names it.

use std::collections::BTreeSet;

/// At most this many relocations are read from either side.
const MAX_ENTRIES: usize = 1 << 20;
/// `IMAGE_REL_BASED_HIGHLOW`: a 32-bit address.
const HIGHLOW: u16 = 3;
/// `R_386_32`: a 32-bit absolute address.
const R_386_32: u32 = 1;

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn put_u32(d: &mut [u8], at: usize, v: u32) -> Option<()> {
    d.get_mut(at..at.checked_add(4)?)?.copy_from_slice(&v.to_le_bytes());
    Some(())
}

/// One section header: (rva, virtual size, raw size, raw offset, characteristics, header offset).
#[derive(Clone, Copy)]
struct Section {
    rva: u32,
    vsize: u32,
    raw_size: u32,
    raw_at: u32,
    flags: u32,
    header: usize,
}

/// A 32-bit PE's layout: offsets of the optional header and data directories, base, sections.
struct Pe {
    opt: usize,
    dirs: usize,
    ndirs: u32,
    base: u32,
    sections: Vec<Section>,
}

fn pe(d: &[u8]) -> Option<Pe> {
    if d.get(..2)? != b"MZ" {
        return None;
    }
    let nt = u32_at(d, 0x3C)? as usize;
    if d.get(nt..nt.checked_add(4)?)? != b"PE\0\0" || u16_at(d, nt + 4)? != 0x14C {
        return None;
    }
    let nsec = u16_at(d, nt + 6)? as usize;
    let opt_size = u16_at(d, nt + 20)? as usize;
    let opt = nt + 24;
    if u16_at(d, opt)? != 0x10B {
        return None;
    }
    let table = opt + opt_size;
    let sections = (0..nsec.min(96))
        .map(|i| {
            let h = table + i * 40;
            Some(Section {
                vsize: u32_at(d, h + 8)?,
                rva: u32_at(d, h + 12)?,
                raw_size: u32_at(d, h + 16)?,
                raw_at: u32_at(d, h + 20)?,
                flags: u32_at(d, h + 36)?,
                header: h,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Pe { opt, dirs: opt + 96, ndirs: u32_at(d, opt + 92)?, base: u32_at(d, opt + 28)?, sections })
}

impl Pe {
    fn dir(&self, d: &[u8], i: u32) -> Option<(u32, u32)> {
        (i < self.ndirs).then(|| Some((u32_at(d, self.dirs + i as usize * 8)?, u32_at(d, self.dirs + i as usize * 8 + 4)?)))?
    }

    /// The file offset of `len` bytes at `rva`, when a section's file data holds them all.
    fn offset(&self, rva: u32, len: u32) -> Option<usize> {
        let end = u64::from(rva) + u64::from(len);
        let s = self.sections.iter().find(|s| rva >= s.rva && end <= u64::from(s.rva) + u64::from(s.vsize.max(s.raw_size)))?;
        let into = rva - s.rva;
        (into.checked_add(len)? <= s.raw_size).then(|| (s.raw_at + into) as usize)
    }
}

/// The RVAs the original's base relocations name.
fn pe_sites(d: &[u8], p: &Pe) -> Result<Vec<u32>, String> {
    let Some((rva, size)) = p.dir(d, 5).filter(|&(r, s)| r != 0 && s != 0) else { return Ok(Vec::new()) };
    let at = p.offset(rva, size).ok_or("the original's base relocation table isn't in its file")?;
    let end = at + size as usize;
    let (mut at, mut v) = (at, Vec::new());
    while at + 8 <= end && v.len() < MAX_ENTRIES {
        let (Some(page), Some(len)) = (u32_at(d, at), u32_at(d, at + 4)) else { break };
        if len < 8 {
            break;
        }
        let block_end = at.saturating_add(len as usize).min(end);
        let mut e = at + 8;
        while e + 2 <= block_end {
            let x = u16_at(d, e).unwrap_or(0);
            match x >> 12 {
                0 => {}
                HIGHLOW => v.push(page.wrapping_add(u32::from(x & 0xFFF))),
                t => return Err(format!("the original has a base relocation of type {t}, which isn't rewritten")),
            }
            e += 2;
        }
        at = block_end;
    }
    Ok(v)
}

/// The addresses of every 32-bit absolute relocation an ELF32 linked with `--emit-relocs` kept.
fn elf_sites(e: &[u8]) -> Result<Vec<u32>, String> {
    if e.get(..6) != Some(b"\x7fELF\x01\x01".as_slice()) {
        return Err("the linked build isn't a 32-bit little-endian ELF".into());
    }
    let bad = || "the linked build's section table is cut short".to_string();
    let shoff = u32_at(e, 0x20).ok_or_else(bad)? as usize;
    let shentsize = u16_at(e, 0x2E).ok_or_else(bad)? as usize;
    let shnum = u16_at(e, 0x30).ok_or_else(bad)? as usize;
    let mut v = Vec::new();
    for i in 0..shnum {
        let h = shoff.checked_add(i.checked_mul(shentsize).ok_or_else(bad)?).ok_or_else(bad)?;
        // SHT_REL; i386 has no RELA.
        if u32_at(e, h + 4).ok_or_else(bad)? != 9 {
            continue;
        }
        let (off, size, ent) =
            (u32_at(e, h + 0x10).ok_or_else(bad)? as usize, u32_at(e, h + 0x14).ok_or_else(bad)? as usize, u32_at(e, h + 0x24).ok_or_else(bad)? as usize);
        if ent < 8 {
            continue;
        }
        for k in 0..size / ent {
            let at = off.checked_add(k * ent).ok_or_else(bad)?;
            let (Some(where_), Some(info)) = (u32_at(e, at), u32_at(e, at + 4)) else { return Err(bad()) };
            if info & 0xFF == R_386_32 {
                v.push(where_);
                if v.len() >= MAX_ENTRIES {
                    return Err("the linked build has too many relocations".into());
                }
            }
        }
    }
    Ok(v)
}

fn align_up(v: u32, a: u32) -> Option<u32> {
    let a = a.max(1);
    v.checked_add(a - 1).map(|x| x / a * a)
}

/// The base relocation table for `sites` (sorted RVAs): one block per 4 KiB page.
fn table(sites: &BTreeSet<u32>) -> Vec<u8> {
    let mut t = Vec::new();
    let mut it = sites.iter().peekable();
    while let Some(&first) = it.peek() {
        let page = first & !0xFFF;
        let mut entries: Vec<u16> = Vec::new();
        while let Some(&&s) = it.peek() {
            if s & !0xFFF != page {
                break;
            }
            entries.push((HIGHLOW << 12) | (s & 0xFFF) as u16);
            it.next();
        }
        if entries.len() % 2 == 1 {
            entries.push(0);
        }
        t.extend(page.to_le_bytes());
        t.extend((8 + 2 * entries.len() as u32).to_le_bytes());
        for x in entries {
            t.extend(x.to_le_bytes());
        }
    }
    t
}

/// Rewrites the base relocations of `out`, a moved or hybrid build of the 32-bit PE `original`,
/// from `elf`, the linker's output kept with `--emit-relocs`. `Ok(None)` when there's nothing to
/// do: not a 32-bit PE, or the original has no base relocations. `Ok(Some(n))`: n relocations.
pub fn rewrite(original: &[u8], elf: &[u8], out: &mut Vec<u8>) -> Result<Option<usize>, String> {
    let Some(orig) = pe(original) else { return Ok(None) };
    let old = pe_sites(original, &orig)?;
    if old.is_empty() {
        return Ok(None);
    }
    let built = pe(out).ok_or("the build isn't a 32-bit PE")?;
    if built.base != orig.base {
        return Err("the build's image base isn't the original's".into());
    }
    let image = u32_at(out, built.opt + 56).ok_or("the build's header is cut short")?;
    let base = built.base;
    let in_code = |rva: u32| orig.sections.iter().any(|s| s.flags & 0x2000_0000 != 0 && rva >= s.rva && rva < s.rva.saturating_add(s.vsize.max(s.raw_size)));
    let mut sites: BTreeSet<u32> = old.into_iter().filter(|&r| !in_code(r) && built.offset(r, 4).is_some()).collect();
    for va in elf_sites(elf)? {
        let Some(rva) = va.checked_sub(base) else { continue };
        let Some(at) = built.offset(rva, 4) else { continue };
        let value = u32_at(out, at).unwrap_or(0);
        if value >= base && value - base < image {
            sites.insert(rva);
        }
    }
    let t = table(&sites);
    // At the end of the last section, in memory and in the file.
    let last = *built.sections.iter().max_by_key(|s| s.rva).ok_or("the build has no sections")?;
    if built.sections.iter().any(|s| s.raw_at > last.raw_at) {
        return Err("the build's last section in memory isn't the last in its file".into());
    }
    let file_align = u32_at(out, built.opt + 36).ok_or("the build's header is cut short")?;
    let sect_align = u32_at(out, built.opt + 32).ok_or("the build's header is cut short")?;
    let too_big = || "the base relocations don't fit in a 32-bit image".to_string();
    let at = align_up(last.vsize, 4).ok_or_else(too_big)?;
    let vsize = at.checked_add(t.len() as u32).ok_or_else(too_big)?;
    let raw_size = align_up(vsize, file_align).ok_or_else(too_big)?;
    let file_end = last.raw_at.checked_add(raw_size).ok_or_else(too_big)? as usize;
    let image = align_up(last.rva.checked_add(vsize).ok_or_else(too_big)?, sect_align).ok_or_else(too_big)?;
    // Never more than the table and an alignment's padding past the file as it is.
    if last.raw_at as usize > out.len() || file_end > out.len() + t.len() + 2 * file_align.min(0x1_0000) as usize {
        return Err("the build's last section doesn't end its file".into());
    }
    out.resize(file_end.max(out.len()), 0);
    let start = (last.raw_at + at) as usize;
    out[start..start + t.len()].copy_from_slice(&t);
    let cut = || "the build's header is cut short".to_string();
    put_u32(out, last.header + 8, vsize).ok_or_else(cut)?;
    put_u32(out, last.header + 16, raw_size).ok_or_else(cut)?;
    put_u32(out, built.opt + 56, image).ok_or_else(cut)?;
    put_u32(out, built.dirs + 5 * 8, last.rva + at).ok_or_else(cut)?;
    put_u32(out, built.dirs + 5 * 8 + 4, t.len() as u32).ok_or_else(cut)?;
    Ok(Some(sites.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u32 = 0x1000_0000;

    /// A 32-bit PE: .text at 0x1000 (file 0x200), .data at 0x2000 (file 0x400), .reloc at 0x3000
    /// (file 0x600) naming 0x1010 (code) and 0x2004 (data); with `moved`, a fourth section at 0x4000
    /// (file 0x800) holding those bytes.
    fn image(moved: Option<&[u8]>) -> Vec<u8> {
        let mut d = vec![0u8; if moved.is_some() { 0xA00 } else { 0x800 }];
        d[..2].copy_from_slice(b"MZ");
        d[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x84..0x86].copy_from_slice(&0x14Cu16.to_le_bytes());
        let nsec: u16 = if moved.is_some() { 4 } else { 3 };
        d[0x86..0x88].copy_from_slice(&nsec.to_le_bytes());
        d[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
        let opt = 0x98;
        d[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        let mut put = |at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(opt + 28, BASE);
        put(opt + 32, 0x1000);
        put(opt + 36, 0x200);
        put(opt + 56, if moved.is_some() { 0x5000 } else { 0x4000 });
        put(opt + 92, 16);
        put(opt + 96 + 5 * 8, 0x3000);
        put(opt + 96 + 5 * 8 + 4, 12);
        let table = opt + 0xE0;
        let mut sec = |i: usize, name: &[u8], rva: u32, raw: u32, flags: u32| {
            let h = table + i * 40;
            d[h..h + name.len()].copy_from_slice(name);
            for (k, v) in [(8, 0x200), (12, rva), (16, 0x200), (20, raw), (36, flags)] {
                d[h + k..h + k + 4].copy_from_slice(&u32::to_le_bytes(v));
            }
        };
        sec(0, b".text", 0x1000, 0x200, 0x6000_0020);
        sec(1, b".data", 0x2000, 0x400, 0xC000_0040);
        sec(2, b".reloc", 0x3000, 0x600, 0x4200_0040);
        if moved.is_some() {
            sec(3, b".moved", 0x4000, 0x800, 0x6000_0020);
        }
        // The code's absolute field and the data's pointer, both to data at 0x2000.
        d[0x210..0x214].copy_from_slice(&(BASE + 0x2000).to_le_bytes());
        d[0x404..0x408].copy_from_slice(&(BASE + 0x2000).to_le_bytes());
        // One block: page 0x1000, 0x10; one block: page 0x2000, 0x4. (Two blocks of 12 would be
        // tidier; one entry per page keeps the test short.)
        d[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
        d[0x604..0x608].copy_from_slice(&12u32.to_le_bytes());
        d[0x608..0x60A].copy_from_slice(&0x3010u16.to_le_bytes());
        if let Some(m) = moved {
            d[0x800..0x800 + m.len()].copy_from_slice(m);
        }
        d
    }

    /// An ELF32 with one SHT_REL section listing `rels` as (address, type).
    fn elf(rels: &[(u32, u32)]) -> Vec<u8> {
        let mut e = vec![0u8; 0x34];
        e[..6].copy_from_slice(b"\x7fELF\x01\x01");
        let data_at = e.len();
        for &(a, t) in rels {
            e.extend(a.to_le_bytes());
            e.extend(t.to_le_bytes());
        }
        let shoff = e.len();
        e.extend(vec![0u8; 80]);
        e[0x20..0x24].copy_from_slice(&(shoff as u32).to_le_bytes());
        e[0x2E..0x30].copy_from_slice(&40u16.to_le_bytes());
        e[0x30..0x32].copy_from_slice(&2u16.to_le_bytes());
        let h = shoff + 40;
        e[h + 4..h + 8].copy_from_slice(&9u32.to_le_bytes());
        e[h + 0x10..h + 0x14].copy_from_slice(&(data_at as u32).to_le_bytes());
        e[h + 0x14..h + 0x18].copy_from_slice(&((rels.len() * 8) as u32).to_le_bytes());
        e[h + 0x24..h + 0x28].copy_from_slice(&8u32.to_le_bytes());
        e
    }

    fn sites_of(d: &[u8]) -> BTreeSet<u32> {
        let p = pe(d).unwrap_or_else(|| panic!("not a PE"));
        pe_sites(d, &p).unwrap_or_default().into_iter().collect()
    }

    #[test]
    fn a_moved_librarys_relocations_name_its_moved_code() {
        let original = image(None);
        // The moved code: the absolute field now at 0x4010, a relative one at 0x4020, and a
        // header-like field holding a size (not an address) at 0x4030.
        let mut moved = vec![0u8; 0x40];
        moved[0x10..0x14].copy_from_slice(&(BASE + 0x2000).to_le_bytes());
        moved[0x20..0x24].copy_from_slice(&0x30u32.to_le_bytes());
        moved[0x30..0x34].copy_from_slice(&0x5000u32.to_le_bytes());
        let mut out = image(Some(&moved));
        // The original's table names only 0x1010; give it the data site too.
        let before = sites_of(&original);
        assert!(before.contains(&0x1010));
        let linked = elf(&[(BASE + 0x4010, 1), (BASE + 0x4020, 2), (BASE + 0x4030, 1), (0x10, 1)]);
        let n = rewrite(&original, &linked, &mut out);
        assert!(matches!(n, Ok(Some(_))), "{n:?}");
        let after = sites_of(&out);
        // The moved field is named; where the code was, a relative field, and a size aren't.
        assert!(after.contains(&0x4010), "{after:?}");
        assert!(!after.contains(&0x1010) && !after.contains(&0x4020) && !after.contains(&0x4030), "{after:?}");
        // The table is inside the image the header now describes, and in the file.
        let p = pe(&out).unwrap_or_else(|| panic!("not a PE"));
        let (rva, size) = p.dir(&out, 5).unwrap_or_default();
        let image_size = u32_at(&out, p.opt + 56).unwrap_or(0);
        assert!(rva >= 0x4040 && rva + size <= image_size && p.offset(rva, size).is_some(), "{rva:#x} {size} {image_size:#x}");
    }

    #[test]
    fn data_relocations_stay_and_other_programs_are_left_alone() {
        let mut original = image(None);
        // A second entry in the first block: data at 0x2004, in a block of its own.
        original[0x60C..0x610].copy_from_slice(&0x2000u32.to_le_bytes());
        original[0x610..0x614].copy_from_slice(&12u32.to_le_bytes());
        original[0x614..0x616].copy_from_slice(&0x3004u16.to_le_bytes());
        let p = pe(&original).unwrap_or_else(|| panic!("not a PE"));
        let mut o = original.clone();
        let _ = put_u32(&mut o, p.dirs + 5 * 8 + 4, 24);
        let mut out = image(Some(&[0u8; 0x10]));
        assert!(matches!(rewrite(&o, &elf(&[]), &mut out), Ok(Some(1))));
        assert!(sites_of(&out).contains(&0x2004));
        // Not a PE, or no relocations: nothing changes.
        let mut same = b"\x7fELF".to_vec();
        assert!(matches!(rewrite(b"\x7fELF", &elf(&[]), &mut same), Ok(None)));
        let mut none = image(None);
        let _ = put_u32(&mut none, p.dirs + 5 * 8, 0);
        let mut out2 = image(Some(&[0u8; 0x10]));
        let copy = out2.clone();
        assert!(matches!(rewrite(&none, &elf(&[]), &mut out2), Ok(None)) && out2 == copy);
    }

    #[test]
    fn cut_short_inputs_are_refused_without_a_panic() {
        let original = image(None);
        for n in [0, 0x40, 0x90, 0x200, 0x601, 0x60B] {
            let mut out = image(Some(&[0u8; 0x10]));
            let _ = rewrite(&original[..n], &elf(&[(BASE + 0x4000, 1)]), &mut out);
        }
        let full = elf(&[(BASE + 0x4000, 1)]);
        for n in [0, 5, 0x30, full.len() - 3] {
            let mut out = image(Some(&[0u8; 0x10]));
            let _ = rewrite(&original, &full[..n], &mut out);
            let mut short = image(Some(&[0u8; 0x10]));
            short.truncate(n.min(short.len()));
            let _ = rewrite(&original, &full, &mut short);
        }
    }
}

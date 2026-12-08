//! An ELF program's `.eh_frame`: the call-frame records unwinding needs, which name every
//! function's address range. A stripped program keeps them (exceptions and backtraces need them at
//! run time), so they say where its functions are when its symbols are gone.
//!
//! Only the address ranges are read: each FDE's initial location and length, in the pointer
//! encoding its CIE's augmentation gives. Everything is bounded; a damaged record ends the reading.

use crate::Binary;

/// Most records read.
const MAX_RECORDS: usize = 1_000_000;

fn u32_at(d: &[u8], at: usize, big: bool) -> Option<u32> {
    let b: [u8; 4] = d.get(at..at + 4)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
}

fn u64_at(d: &[u8], at: usize, big: bool) -> Option<u64> {
    let b: [u8; 8] = d.get(at..at + 8)?.try_into().ok()?;
    Some(if big { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
}

fn uleb(d: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *d.get(*at)?;
        *at += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// A pointer in `encoding` at `at` (whose address is `addr`): its value and length.
fn pointer(d: &[u8], at: usize, addr: u64, encoding: u8, big: bool, bits64: bool) -> Option<(u64, usize)> {
    let (raw, len) = match encoding & 0x0f {
        0x00 if bits64 => (u64_at(d, at, big)?, 8),
        0x00 => (u64::from(u32_at(d, at, big)?), 4),
        0x02 => {
            let b: [u8; 2] = d.get(at..at + 2)?.try_into().ok()?;
            (u64::from(if big { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) }), 2)
        }
        0x03 => (u64::from(u32_at(d, at, big)?), 4),
        0x04 | 0x0c => (u64_at(d, at, big)?, 8),
        0x0a => {
            let b: [u8; 2] = d.get(at..at + 2)?.try_into().ok()?;
            (i64::from(if big { i16::from_be_bytes(b) } else { i16::from_le_bytes(b) }) as u64, 2)
        }
        0x0b => (i64::from(u32_at(d, at, big)? as i32) as u64, 4),
        _ => return None,
    };
    let value = match encoding & 0x70 {
        0x00 => raw,
        0x10 => addr.wrapping_add(raw),
        _ => return None,
    };
    Some((if bits64 { value } else { value & 0xffff_ffff }, len))
}

/// Every FDE's address range in `bin`'s `.eh_frame`: (start, length), in record order. Empty
/// when it has none or it can't be read.
pub fn fde_ranges(bin: &Binary, data: &[u8]) -> Vec<(u64, u64)> {
    let Some(sec) = bin.sections.iter().find(|s| s.name == ".eh_frame") else { return Vec::new() };
    let Some(off) = sec.file_offset.and_then(|o| usize::try_from(o).ok()) else { return Vec::new() };
    let len = usize::try_from(sec.file_size).unwrap_or(0);
    let Some(d) = data.get(off..off.saturating_add(len).min(data.len())) else { return Vec::new() };
    let big = !bin.little_endian;
    let bits64 = bin.bits == 64;
    // CIE offset → its FDE pointer encoding.
    let mut encodings: std::collections::BTreeMap<usize, u8> = std::collections::BTreeMap::new();
    let mut out = Vec::new();
    let mut at = 0usize;
    for _ in 0..MAX_RECORDS {
        let Some(length) = u32_at(d, at, big) else { break };
        if length == 0 {
            break;
        }
        if length == 0xffff_ffff {
            // 64-bit DWARF lengths: not written by the compilers read here.
            break;
        }
        let body = at + 4;
        let Some(end) = body.checked_add(length as usize).filter(|&e| e <= d.len()) else { break };
        let Some(id) = u32_at(d, body, big) else { break };
        if id == 0 {
            // A CIE: version, augmentation, alignments, return register, then the augmentation data.
            let mut p = body + 4;
            let version = d.get(p).copied().unwrap_or(0);
            p += 1;
            let aug_start = p;
            while d.get(p).is_some_and(|&b| b != 0) && p < end {
                p += 1;
            }
            let aug: Vec<u8> = d.get(aug_start..p).unwrap_or(&[]).to_vec();
            p += 1;
            let _code_align = uleb(d, &mut p);
            // data alignment is signed LEB; its bytes are skipped the same way.
            let _data_align = uleb(d, &mut p);
            if version == 1 {
                p += 1;
            } else {
                let _ = uleb(d, &mut p);
            }
            let mut encoding = 0u8;
            if aug.first() == Some(&b'z') {
                let _aug_len = uleb(d, &mut p);
                for &c in &aug[1..] {
                    match c {
                        b'R' => {
                            encoding = d.get(p).copied().unwrap_or(0);
                            p += 1;
                        }
                        b'P' => {
                            let e = d.get(p).copied().unwrap_or(0);
                            p += 1;
                            let addr = sec.addr + p as u64;
                            let Some((_, l)) = pointer(d, p, addr, e & 0x7f, big, bits64) else { break };
                            p += l;
                        }
                        b'L' => p += 1,
                        _ => {}
                    }
                }
            }
            encodings.insert(at, encoding);
        } else {
            // An FDE: its CIE pointer is the distance back from this field.
            let cie = (body).checked_sub(id as usize);
            if let Some(enc) = cie.and_then(|c| encodings.get(&c)).copied() {
                let p = body + 4;
                let addr = sec.addr + p as u64;
                if let Some((start, l)) = pointer(d, p, addr, enc, big, bits64)
                    && let Some((range, _)) = pointer(d, p + l, 0, enc & 0x0f, big, bits64)
                    && range > 0
                {
                    out.push((start, range));
                }
            }
        }
        at = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 64-bit little-endian `.eh_frame` with one CIE (augmentation "zR", pcrel|sdata4) and two
    /// FDEs, at address 0x2000 in the file at offset 0x100.
    fn image() -> (Binary, Vec<u8>) {
        let mut ef: Vec<u8> = Vec::new();
        // CIE: length, id 0, version 1, "zR\0", code align 1, data align -8 (0x78), ra 16, aug len 1, enc 0x1b
        let cie_body = [0u8, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0, 0, 0];
        ef.extend((cie_body.len() as u32).to_le_bytes());
        ef.extend(cie_body);
        for (start, len) in [(0x1000u64, 0x40u32), (0x1040, 0x10)] {
            let at = ef.len();
            let body = at + 4;
            let mut fde = Vec::new();
            fde.extend(((body) as u32).to_le_bytes()); // CIE pointer: back to offset 0
            let field_addr = 0x2000 + (body + 4) as u64;
            fde.extend(((start as i64 - field_addr as i64) as i32).to_le_bytes());
            fde.extend(len.to_le_bytes());
            fde.push(0); // augmentation length
            fde.extend([0, 0, 0]);
            ef.extend((fde.len() as u32).to_le_bytes());
            ef.extend(fde);
        }
        ef.extend(0u32.to_le_bytes());
        let mut data = vec![0u8; 0x100];
        data.extend(&ef);
        let mut bin = Binary::raw(crate::Arch::X86_64, 0, data.len() as u64, 0);
        bin.bits = 64;
        bin.little_endian = true;
        bin.sections.push(crate::Section {
            name: ".eh_frame".into(),
            segment: None,
            addr: 0x2000,
            size: ef.len() as u64,
            file_offset: Some(0x100),
            file_size: ef.len() as u64,
            read: true,
            write: false,
            exec: false,
            kind: "rodata",
            entropy: None,
            alloc: true,
        });
        (bin, data)
    }

    #[test]
    fn every_fde_names_its_function() {
        let (bin, data) = image();
        assert_eq!(fde_ranges(&bin, &data), vec![(0x1000, 0x40), (0x1040, 0x10)]);
    }

    #[test]
    fn damaged_frames_end_the_reading_without_a_panic() {
        let (bin, data) = image();
        for cut in 0..data.len() {
            let _ = fde_ranges(&bin, &data[..cut]);
        }
        let mut bad = data.clone();
        for b in bad.iter_mut().skip(0x100) {
            *b = 0xff;
        }
        assert!(fde_ranges(&bin, &bad).is_empty());
    }
}

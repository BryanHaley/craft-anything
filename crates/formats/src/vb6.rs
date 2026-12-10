//! Visual Basic 5 and 6 programs: the VB header the entry point hands the runtime
//! (`push <header>; call ThunRTMain`), the project it describes, and whether the project was
//! compiled to native code or to P-code.
//!
//! Layout (VB5 and VB6 write the same): the header starts with `VB5!` and holds the project's
//! data at 0x30; the project data holds the object table at 0x04 and, at 0x20, the native code's
//! table, which is zero when the project is P-code.

use crate::pe::PeHeaders;
use serde::Serialize;

/// The VB header of a program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VbHeader {
    /// Its address.
    pub va: u64,
    /// The project data's address.
    pub project: u64,
    /// The object table's address.
    pub objects: u64,
    /// Compiled to native code (else P-code).
    pub native: bool,
    /// The runtime DLL it names (`VB6.DLL` in the header means MSVBVM60).
    pub runtime_build: u16,
}

/// Reads `len` bytes at virtual address `va` of a PE image, through its sections.
pub(crate) fn at_va<'a>(data: &'a [u8], h: &PeHeaders, va: u64, len: usize) -> Option<&'a [u8]> {
    let rva = u32::try_from(va.checked_sub(h.image_base)?).ok()?;
    let off = h.rva_to_offset(rva)?;
    data.get(off..off.checked_add(len)?)
}

pub(crate) fn u32_at(data: &[u8], h: &PeHeaders, va: u64) -> Option<u32> {
    at_va(data, h, va, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn u16_at(data: &[u8], h: &PeHeaders, va: u64) -> Option<u16> {
    at_va(data, h, va, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// The VB header, when the program's entry point hands one to the VB runtime: `push imm32` then
/// `call`, the pushed address holding `VB5!`.
pub fn header(data: &[u8], h: &PeHeaders) -> Option<VbHeader> {
    if h.pe32_plus {
        return None;
    }
    let entry = h.image_base.checked_add(u64::from(h.entry_rva))?;
    let code = at_va(data, h, entry, 10)?;
    if code[0] != 0x68 || code[5] != 0xE8 {
        return None;
    }
    let va = u64::from(u32::from_le_bytes([code[1], code[2], code[3], code[4]]));
    if at_va(data, h, va, 4)? != b"VB5!" {
        return None;
    }
    let runtime_build = u16_at(data, h, va + 4).unwrap_or(0);
    let project = u64::from(u32_at(data, h, va + 0x30)?);
    let objects = u64::from(u32_at(data, h, project + 0x04)?);
    let native = u32_at(data, h, project + 0x20)? != 0;
    Some(VbHeader { va, project, objects, native, runtime_build })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A PE32 image with one section holding everything at RVA 0x1000, file offset 0x200.
    pub(crate) fn image(body: &[u8], entry_rva: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        d[pe..pe + 4].copy_from_slice(b"PE\0\0");
        d[pe + 4..pe + 6].copy_from_slice(&0x14Cu16.to_le_bytes());
        d[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        d[pe + 20..pe + 22].copy_from_slice(&0xE0u16.to_le_bytes());
        let opt = pe + 24;
        d[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
        d[opt + 28..opt + 32].copy_from_slice(&0x400000u32.to_le_bytes());
        d[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 0xE0;
        d[sec..sec + 5].copy_from_slice(b".text");
        let size = u32::try_from(body.len().max(0x200)).unwrap_or(0x200);
        d[sec + 8..sec + 12].copy_from_slice(&size.to_le_bytes());
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        d[sec + 16..sec + 20].copy_from_slice(&size.to_le_bytes());
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let mut b = body.to_vec();
        b.resize(size as usize, 0);
        d.extend_from_slice(&b);
        d
    }

    /// A VB program's image: entry `push header; call`, the header, project data and object table.
    pub(crate) fn vb_image(native: bool) -> Vec<u8> {
        let mut body = vec![0u8; 0x400];
        let base = 0x401000u32;
        body[0] = 0x68;
        body[1..5].copy_from_slice(&(base + 0x10).to_le_bytes());
        body[5] = 0xE8;
        body[0x10..0x14].copy_from_slice(b"VB5!");
        body[0x10 + 0x30..0x10 + 0x34].copy_from_slice(&(base + 0x100).to_le_bytes());
        body[0x104..0x108].copy_from_slice(&(base + 0x200).to_le_bytes());
        body[0x120..0x124].copy_from_slice(&(if native { base + 0x300 } else { 0 }).to_le_bytes());
        image(&body, 0x1000)
    }

    #[test]
    fn a_vb_programs_header_says_native_or_p_code() {
        for native in [true, false] {
            let d = vb_image(native);
            let h = crate::pe::headers(&d).expect("headers");
            let vb = header(&d, &h).expect("a VB header");
            assert_eq!(vb.native, native);
            assert_eq!(vb.objects, 0x401200);
        }
    }

    #[test]
    fn a_program_whose_entry_isnt_the_vb_handoff_has_no_header_and_cut_input_doesnt_panic() {
        let mut d = vb_image(true);
        let h = crate::pe::headers(&d).expect("headers");
        d[0x200] = 0x55;
        assert!(header(&d, &h).is_none());
        let d = vb_image(false);
        for cut in (0..d.len()).step_by(7) {
            if let Ok(h) = crate::pe::headers(&d[..cut]) {
                let _ = header(&d[..cut], &h);
            }
        }
    }
}

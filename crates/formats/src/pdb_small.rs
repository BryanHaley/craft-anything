//! Program databases in the small multi-stream format (version 2.00) that MSVC 2.0 to 6.0 wrote,
//! which the `pdb` crate doesn't read: the functions they name, from each module's procedure
//! records and the public symbols.
//!
//! The file is split into pages. Its header names the pages of a stream table, which lists each
//! stream's size and pages. Stream 1 holds the signature and age the program's `NB10` CodeView
//! record repeats; stream 3 (the debug information) lists the modules, each with its own symbol
//! stream, and names the stream of public symbols. Every read is bounded by the file's length and a
//! budget, so a hostile file can't make it allocate more than a few times its size.

use crate::debuginfo::{MAX_PDB_FUNCTIONS, PdbFunction, PdbIdentity};
use std::collections::BTreeMap;

/// How a small-format PDB starts.
pub const MAGIC: &[u8] = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0";

/// Most bytes read out of streams, over all of them, as a multiple of the file's size.
const BUDGET_FACTOR: usize = 8;
/// Most modules read.
const MAX_MODULES: usize = 100_000;

/// Whether `bytes` is a small-format PDB.
pub fn is_small(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// A length-prefixed name at `at`.
fn pstring(b: &[u8], at: usize) -> Option<(String, usize)> {
    let n = usize::from(*b.get(at)?);
    let s = b.get(at + 1..at + 1 + n)?;
    Some((String::from_utf8_lossy(s).into_owned(), 1 + n))
}

/// A NUL-terminated name at `at`.
fn cstring(b: &[u8], at: usize) -> Option<String> {
    let rest = b.get(at..)?;
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

struct Msf<'a> {
    data: &'a [u8],
    page: usize,
    /// Each stream's size and pages; `None` for an unused stream.
    streams: Vec<Option<(usize, Vec<u16>)>>,
    budget: usize,
}

impl<'a> Msf<'a> {
    fn open(data: &'a [u8]) -> Result<Self, String> {
        if !is_small(data) {
            return Err("not a version 2.00 program database".into());
        }
        let page = u32_at(data, 44).ok_or("its header is cut short")? as usize;
        if !matches!(page, 512 | 1024 | 2048 | 4096) {
            return Err(format!("its page size ({page}) isn't one MSVC used"));
        }
        let table_size = u32_at(data, 52).ok_or("its header is cut short")? as usize;
        if table_size > data.len() {
            return Err("its stream table is larger than the file".into());
        }
        let mut msf = Msf { data, page, streams: Vec::new(), budget: data.len().saturating_mul(BUDGET_FACTOR) };
        let pages: Vec<u16> = (0..table_size.div_ceil(page)).map(|i| u16_at(data, 60 + 2 * i).ok_or("its header is cut short")).collect::<Result<_, _>>()?;
        let table = msf.assemble(table_size, &pages).ok_or("its stream table can't be read")?;
        let count = usize::from(u16_at(&table, 0).ok_or("its stream table is empty")?);
        let mut at = 4 + count * 8;
        for i in 0..count {
            let size = u32_at(&table, 4 + i * 8).ok_or("its stream table is cut short")?;
            if size == u32::MAX {
                msf.streams.push(None);
                continue;
            }
            let size = size as usize;
            let n = size.div_ceil(page);
            let list: Vec<u16> = (0..n).map(|k| u16_at(&table, at + 2 * k).ok_or("its stream table is cut short")).collect::<Result<_, _>>()?;
            at += 2 * n;
            msf.streams.push(Some((size, list)));
        }
        Ok(msf)
    }

    /// The bytes of `size` spread over `pages`, while the budget lasts.
    fn assemble(&mut self, size: usize, pages: &[u16]) -> Option<Vec<u8>> {
        if size > self.budget || size > self.data.len() {
            return None;
        }
        self.budget -= size;
        let mut out = Vec::with_capacity(size);
        for &p in pages {
            let start = usize::from(p).checked_mul(self.page)?;
            let want = (size - out.len()).min(self.page);
            out.extend_from_slice(self.data.get(start..start.checked_add(want)?)?);
            if out.len() == size {
                break;
            }
        }
        (out.len() == size).then_some(out)
    }

    fn stream(&mut self, i: usize) -> Option<Vec<u8>> {
        let (size, pages) = self.streams.get(i)?.clone()?;
        self.assemble(size, &pages)
    }
}

/// Where a segment-relative address lands: `sections[seg - 1]` is the section's RVA and whether it
/// holds code.
fn rva(sections: &[(u32, bool)], seg: u16, off: u32, code_only: bool) -> Option<u32> {
    let (base, code) = *sections.get(usize::from(seg).checked_sub(1)?)?;
    (code || !code_only).then(|| base.checked_add(off)).flatten()
}

/// Walks the symbol records in `b` from `at`, handing each record's kind and bytes (from its length
/// field) to `f`. `hidden_names` is true for the public symbol stream, where references to
/// procedures carry their name after the record.
fn records(b: &[u8], mut at: usize, end: usize, hidden_names: bool, mut f: impl FnMut(u16, &[u8])) {
    let end = end.min(b.len());
    while at + 4 <= end {
        let (Some(len), Some(kind)) = (u16_at(b, at), u16_at(b, at + 2)) else { return };
        let len = usize::from(len);
        if len < 2 {
            return;
        }
        let Some(rec) = b.get(at..at + 2 + len) else { return };
        f(kind, rec);
        at += 2 + len;
        // Procedure and data references (S_PROCREF, S_DATAREF, S_LPROCREF in their pre-VC6 kinds)
        // are followed by their name, padded to four bytes.
        if hidden_names && matches!(kind, 0x0400 | 0x0401 | 0x0403) {
            let Some(&n) = b.get(at) else { return };
            at = (at + 1 + usize::from(n)).next_multiple_of(4);
        }
    }
}

/// The functions a small-format PDB names, with RVAs from the program's `sections` (each one's RVA
/// and whether it holds code, in section-table order), and its identity (its signature as an
/// eight-digit hex "GUID", and its age). The bool is true when the cap or the read budget was
/// reached.
pub fn functions(bytes: &[u8], sections: &[(u32, bool)]) -> Result<(Vec<PdbFunction>, PdbIdentity, bool), String> {
    let mut msf = Msf::open(bytes)?;
    let info = msf.stream(1).ok_or("its header stream can't be read")?;
    let signature = u32_at(&info, 4).ok_or("its header stream is cut short")?;
    let age = u32_at(&info, 8).ok_or("its header stream is cut short")?;
    let identity = PdbIdentity { guid: format!("{signature:08X}"), age };
    let dbi = msf.stream(3).ok_or("its module list can't be read")?;
    // VC4.1 onwards start the module list's header with -1 and a version; earlier ones don't.
    // Each module's entry: 4 bytes, its first section contribution (20 bytes, 28 from VC6 on), flags,
    // its stream and the size of its symbols, then more sizes; 48 bytes in all, 64 from VC6 on.
    let (symrecs, modules_size, modules_at, contribution, modinfo_size): (_, _, usize, usize, usize) = if u32_at(&dbi, 0) == Some(u32::MAX) {
        let vc6 = u32_at(&dbi, 4).unwrap_or(0) >= 19_970_606;
        (u16_at(&dbi, 20), u32_at(&dbi, 24), 64, if vc6 { 28 } else { 20 }, if vc6 { 64 } else { 48 })
    } else {
        (u16_at(&dbi, 4), u32_at(&dbi, 8), 24, 20, 48)
    };
    let mut out: BTreeMap<u32, PdbFunction> = BTreeMap::new();
    let mut capped = false;
    let add = |out: &mut BTreeMap<u32, PdbFunction>, rva: u32, name: String, size: u32, object: &str| {
        if out.len() >= MAX_PDB_FUNCTIONS {
            return false;
        }
        out.entry(rva).or_insert(PdbFunction { name, rva, size, object: object.to_string() });
        true
    };
    // Each module's own procedures, with their sizes (static functions included).
    let modules = dbi.get(modules_at..modules_at.saturating_add(modules_size.unwrap_or(0) as usize)).unwrap_or(&[]);
    let mut at = 0;
    let mut seen = 0;
    while at + modinfo_size <= modules.len() && seen < MAX_MODULES {
        seen += 1;
        let sn = u16_at(modules, at + 4 + contribution + 2).unwrap_or(u16::MAX);
        let syms = u32_at(modules, at + 4 + contribution + 4).unwrap_or(0) as usize;
        // Past the fixed part: the module's name and its object file's, each NUL-terminated.
        let mut end = at + modinfo_size;
        let mut object = String::new();
        for k in 0..2 {
            let len = modules.get(end..).and_then(|r| r.iter().position(|&c| c == 0));
            if k == 1 {
                object = len.and_then(|n| modules.get(end..end + n)).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
            }
            end += len.map_or(modules.len(), |p| p + 1);
        }
        at = end.next_multiple_of(4);
        if sn == u16::MAX || syms == 0 {
            continue;
        }
        let Some(stream) = msf.stream(usize::from(sn)) else {
            capped = true;
            continue;
        };
        records(&stream, 4, syms, false, |kind, r| {
            let found = match kind {
                // S_LPROC32_16t, S_GPROC32_16t
                0x0204 | 0x0205 => (|| Some((u32_at(r, 16)?, u32_at(r, 28)?, u16_at(r, 32)?, pstring(r, 37)?.0)))(),
                // S_LPROC32_ST, S_GPROC32_ST
                0x100A | 0x100B => (|| Some((u32_at(r, 16)?, u32_at(r, 32)?, u16_at(r, 36)?, pstring(r, 39)?.0)))(),
                // S_LPROC32, S_GPROC32
                0x110F | 0x1110 => (|| Some((u32_at(r, 16)?, u32_at(r, 32)?, u16_at(r, 36)?, cstring(r, 39)?)))(),
                _ => None,
            };
            if let Some((len, off, seg, name)) = found
                && let Some(rva) = rva(sections, seg, off, false)
                && !add(&mut out, rva, name, len, &object)
            {
                capped = true;
            }
        });
    }
    // Then the public symbols in code at addresses no procedure covers.
    if let Some(sn) = symrecs
        && let Some(stream) = msf.stream(usize::from(sn))
    {
        let len = stream.len();
        records(&stream, 0, len, true, |kind, r| {
            let found = match kind {
                // S_PUB32_16t
                0x0203 => (|| Some((u32_at(r, 4)?, u16_at(r, 8)?, pstring(r, 12)?.0)))(),
                // S_PUB32_ST
                0x1009 => (|| Some((u32_at(r, 8)?, u16_at(r, 12)?, pstring(r, 14)?.0)))(),
                // S_PUB32
                0x110E => (|| Some((u32_at(r, 8)?, u16_at(r, 12)?, cstring(r, 14)?)))(),
                _ => None,
            };
            if let Some((off, seg, name)) = found
                && let Some(rva) = rva(sections, seg, off, true)
                && !add(&mut out, rva, name, 0, "")
            {
                capped = true;
            }
        });
    }
    Ok((out.into_values().collect(), identity, capped))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pstr(out: &mut Vec<u8>, s: &str) {
        out.push(s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    }

    fn record(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut r = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        r.extend_from_slice(&kind.to_le_bytes());
        r.extend_from_slice(body);
        r
    }

    /// A version 2.00 PDB as MSVC 4 wrote it: one module with one procedure, and public symbols in
    /// code and in data, behind a procedure reference whose name follows the record.
    fn small_pdb() -> Vec<u8> {
        const PAGE: usize = 512;
        let info = [0x1995_0814u32, 0x1234_5678, 2].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        // The module's symbols: the signature, then S_GPROC32_16t "main" at 1:0x10, 0x20 long.
        let mut proc_body = vec![0u8; 33];
        proc_body[12..16].copy_from_slice(&0x20u32.to_le_bytes());
        proc_body[24..28].copy_from_slice(&0x10u32.to_le_bytes());
        proc_body[28..30].copy_from_slice(&1u16.to_le_bytes());
        pstr(&mut proc_body, "main");
        let mut module = 1u32.to_le_bytes().to_vec();
        module.extend(record(0x0205, &proc_body));
        // The DBI: the old header, then the module's entry.
        let mut modinfo = vec![0u8; 48];
        modinfo[26..28].copy_from_slice(&4u16.to_le_bytes());
        modinfo[28..32].copy_from_slice(&(module.len() as u32).to_le_bytes());
        modinfo.extend_from_slice(b"main.obj\0main.obj\0");
        while !modinfo.len().is_multiple_of(4) {
            modinfo.push(0);
        }
        let mut dbi = [6u16, 7, 5, 0].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        dbi.extend((modinfo.len() as u32).to_le_bytes());
        dbi.extend([0u8; 12]);
        dbi.extend(modinfo);
        // The public symbols: S_PROCREF with its name after it, then S_PUB32_16t in code and data.
        let mut symrec = record(0x0400, &[0; 12]);
        pstr(&mut symrec, "main");
        while !symrec.len().is_multiple_of(4) {
            symrec.push(0);
        }
        for (name, off, seg) in [("_helper", 0x40u32, 1u16), ("_table", 0x8, 2)] {
            let mut body = off.to_le_bytes().to_vec();
            body.extend(seg.to_le_bytes());
            body.extend([0, 0]);
            pstr(&mut body, name);
            symrec.extend(record(0x0203, &body));
        }
        let streams: [&[u8]; 6] = [&[], &info, &[], &dbi, &module, &symrec];
        let mut table = (streams.len() as u16).to_le_bytes().to_vec();
        table.extend([0, 0]);
        for s in &streams {
            table.extend((s.len() as u32).to_le_bytes());
            table.extend([0; 4]);
        }
        for (i, s) in streams.iter().enumerate() {
            if !s.is_empty() {
                table.extend(((2 + i) as u16).to_le_bytes());
            }
        }
        let mut out = MAGIC.to_vec();
        out.extend((PAGE as u32).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(((2 + streams.len()) as u16).to_le_bytes());
        out.extend((table.len() as u32).to_le_bytes());
        out.extend([0; 4]);
        out.extend(1u16.to_le_bytes());
        out.resize(PAGE, 0);
        for page in std::iter::once(table.as_slice()).chain(streams.iter().copied()) {
            let mut p = page.to_vec();
            p.resize(PAGE, 0);
            out.extend(p);
        }
        out
    }

    #[test]
    fn a_version_2_pdb_names_its_procedures_and_code_publics() {
        let sections = [(0x1000, true), (0x3000, false)];
        let (functions, identity, capped) = functions(&small_pdb(), &sections).expect("reads");
        assert_eq!((identity.guid.as_str(), identity.age, capped), ("12345678", 2, false));
        let found: Vec<(&str, u32, u32)> = functions.iter().map(|f| (f.name.as_str(), f.rva, f.size)).collect();
        assert_eq!(found, [("main", 0x1010, 0x20), ("_helper", 0x1040, 0)], "data publics aren't functions");
    }

    #[test]
    fn a_cut_short_or_damaged_pdb_is_an_error_or_less_never_a_panic() {
        let whole = small_pdb();
        let sections = [(0x1000, true)];
        for n in 0..whole.len() {
            let _ = functions(&whole[..n], &sections);
        }
        for i in (0..whole.len()).step_by(7) {
            let mut b = whole.clone();
            b[i] ^= 0xA5;
            let _ = functions(&b, &sections);
        }
    }
}

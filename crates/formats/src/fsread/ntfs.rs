//! NTFS (Windows disks): the boot sector's geometry, the Master File Table found through its own
//! record 0, each record's update-sequence fixups checked and applied, and from every record in
//! use its names (`$FILE_NAME`, the Windows name over the DOS one) and its unnamed data
//! (`$DATA`, resident or by data runs, sparse runs reading as zeros). Records that continue
//! another one (an attribute list's extensions) are merged into it, their run lists in VCN order.
//! Paths come from each name's parent record, walked to the root (record 5) at most `max_depth`
//! steps, so a loop ends. The system's own files (records 0–15, and what's in `$Extend`) aren't
//! listed. Compressed and
//! encrypted data isn't decoded: those files are listed with their size and a warning.

use super::{FsEntry, FsImage, Limits, join};
use std::collections::{BTreeMap, HashMap};

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(le32(b, at)?) | (u64::from(le32(b, at + 4)?) << 32))
}

const ROOT: u64 = 5;
const FIRST_USER: u64 = 16;
/// The largest MFT read (a million 1 KB records).
const MAX_MFT: u64 = 1 << 30;
const REF_MASK: u64 = 0xffff_ffff_ffff;

/// Whether `data` starts with an NTFS boot sector.
pub fn is_ntfs(data: &[u8]) -> bool {
    data.get(3..11) == Some(b"NTFS    ")
}

/// A run of clusters: where it starts (`None` for a sparse run) and how many.
type Run = (Option<u64>, u64);

#[derive(Default)]
struct Data {
    resident: Option<Vec<u8>>,
    size: u64,
    initialized: u64,
    /// Non-resident pieces by their first VCN.
    pieces: BTreeMap<u64, Vec<Run>>,
    compressed_or_encrypted: bool,
}

#[derive(Default)]
struct Record {
    dir: bool,
    /// (parent record, namespace, name)
    names: Vec<(u64, u8, String)>,
    data: Data,
}

struct Volume<'a> {
    data: &'a [u8],
    cluster: u64,
    record: usize,
}

fn volume(data: &[u8]) -> Option<(Volume<'_>, u64)> {
    if !is_ntfs(data) {
        return None;
    }
    let bps = u64::from(le16(data, 11)?);
    let spc = u64::from(*data.get(13)?);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let cluster = bps * spc;
    let per_record = *data.get(64)? as i8;
    let record = if per_record < 0 {
        let shift = u32::from(per_record.unsigned_abs());
        (shift <= 16).then(|| 1usize << shift)?
    } else {
        usize::try_from(u64::from(per_record.unsigned_abs()).checked_mul(cluster)?).ok()?
    };
    if !(256..=65536).contains(&record) {
        return None;
    }
    Some((Volume { data, cluster, record }, le64(data, 48)?))
}

/// A run list's runs, as absolute clusters.
fn runs(b: &[u8]) -> Vec<Run> {
    let mut out = Vec::new();
    let (mut at, mut lcn) = (0usize, 0i64);
    while let Some(&h) = b.get(at) {
        if h == 0 || out.len() > 1 << 16 {
            break;
        }
        let (ln, on) = (usize::from(h & 0xf), usize::from(h >> 4));
        if ln == 0 || ln > 8 || on > 8 {
            break;
        }
        let Some(field) = b.get(at + 1..at + 1 + ln + on) else { break };
        let len = field[..ln].iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x));
        if on == 0 {
            out.push((None, len));
        } else {
            let raw = field[ln..].iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x));
            // Sign-extend the offset from its last byte.
            let shift = 64 - 8 * on as u32;
            let delta = ((raw << shift) as i64) >> shift;
            lcn = lcn.saturating_add(delta);
            out.push((u64::try_from(lcn).ok(), len));
        }
        at += 1 + ln + on;
    }
    out
}

impl Volume<'_> {
    /// The bytes runs cover, up to `max`; `None` if a run points outside the image.
    fn read_runs(&self, runs: &[Run], max: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(usize::try_from(max.min(1 << 24)).ok()?);
        for &(lcn, len) in runs {
            let want = len.checked_mul(self.cluster)?.min(max - out.len() as u64);
            let want = usize::try_from(want).ok()?;
            match lcn {
                None => out.resize(out.len() + want, 0),
                Some(l) => {
                    let at = usize::try_from(l.checked_mul(self.cluster)?).ok()?;
                    out.extend_from_slice(self.data.get(at..at.checked_add(want)?)?);
                }
            }
            if out.len() as u64 >= max {
                break;
            }
        }
        Some(out)
    }
}

/// A record with its update-sequence fixups applied, or `None` if it isn't one or was torn.
fn fixed(rec: &[u8]) -> Option<Vec<u8>> {
    if rec.get(..4)? != b"FILE" {
        return None;
    }
    let (usa, count) = (usize::from(le16(rec, 4)?), usize::from(le16(rec, 6)?));
    let mut r = rec.to_vec();
    let seq = le16(rec, usa)?;
    for k in 1..count {
        let end = k.checked_mul(512)?.checked_sub(2)?;
        if end + 2 > r.len() || le16(&r, end)? != seq {
            return None;
        }
        let fix = rec.get(usa + k * 2..usa + k * 2 + 2)?;
        r.get_mut(end..end + 2)?.copy_from_slice(fix);
    }
    Some(r)
}

/// Each attribute of a fixed record: (type, its bytes).
fn attributes(r: &[u8]) -> Vec<(u32, &[u8])> {
    let mut out = Vec::new();
    let mut at = le16(r, 20).map_or(r.len(), usize::from);
    while let (Some(kind), Some(len)) = (le32(r, at), le32(r, at + 4)) {
        if kind == 0xffff_ffff || len < 16 || out.len() > 512 {
            break;
        }
        let Some(a) = r.get(at..at + len as usize) else { break };
        out.push((kind, a));
        at += len as usize;
    }
    out
}

fn utf16(b: &[u8], units: usize, max: usize) -> String {
    let u: Vec<u16> = (0..units).filter_map(|i| le16(b, i * 2)).collect();
    char::decode_utf16(u).map(|c| c.unwrap_or('?')).map(|c| if c == '/' { '?' } else { c }).take(max).collect()
}

fn merge(rec: &mut Record, attrs: &[(u32, &[u8])], limits: &Limits) {
    for &(kind, a) in attrs {
        let non_resident = a.get(8).is_some_and(|n| *n != 0);
        let named = a.get(9).is_some_and(|n| *n != 0);
        match kind {
            0x30 if !non_resident => {
                let (Some(len), Some(off)) = (le32(a, 16), le16(a, 20)) else { continue };
                let Some(v) = a.get(usize::from(off)..usize::from(off) + len as usize) else { continue };
                let (Some(parent), Some(&n), Some(&ns)) = (le64(v, 0), v.get(64), v.get(65)) else { continue };
                let name = utf16(v.get(66..).unwrap_or_default(), usize::from(n), limits.max_name);
                rec.names.push((parent & REF_MASK, ns, name));
            }
            0x80 if !named => {
                let flags = le16(a, 12).unwrap_or(0);
                if flags & 0x4001 != 0 {
                    rec.data.compressed_or_encrypted = true;
                }
                if non_resident {
                    let (Some(vcn), Some(off)) = (le64(a, 16), le16(a, 32)) else { continue };
                    if vcn == 0 {
                        rec.data.size = le64(a, 48).unwrap_or(0);
                        rec.data.initialized = le64(a, 56).unwrap_or(0);
                    }
                    rec.data.pieces.insert(vcn, runs(a.get(usize::from(off)..).unwrap_or_default()));
                } else {
                    let (Some(len), Some(off)) = (le32(a, 16), le16(a, 20)) else { continue };
                    let v = a.get(usize::from(off)..usize::from(off) + len as usize).map(<[u8]>::to_vec);
                    rec.data.size = v.as_ref().map_or(0, |v| v.len() as u64);
                    rec.data.resident = v;
                }
            }
            _ => {}
        }
    }
}

/// Read every directory and file of an NTFS volume.
pub fn read(data: &[u8], limits: &Limits) -> FsImage {
    let mut img = FsImage::new("ntfs");
    let Some((v, mft_lcn)) = volume(data) else {
        img.complete = false;
        img.warn("not an NTFS volume");
        return img;
    };
    // Record 0 is the MFT's own entry: its data runs say where the rest of the table is.
    let mft =
        v.cluster.checked_mul(mft_lcn).and_then(|at| usize::try_from(at).ok()).and_then(|at| data.get(at..at.checked_add(v.record)?)).and_then(fixed).and_then(
            |r| {
                let mut rec = Record::default();
                merge(&mut rec, &attributes(&r), limits);
                let runs: Vec<Run> = rec.data.pieces.into_values().flatten().collect();
                v.read_runs(&runs, rec.data.size.min(MAX_MFT))
            },
        );
    let Some(mft) = mft else {
        img.complete = false;
        img.warn("the Master File Table can't be read");
        return img;
    };
    let mut records: HashMap<u64, Record> = HashMap::new();
    let mut torn = 0usize;
    for (n, raw) in mft.chunks_exact(v.record).enumerate() {
        let n = n as u64;
        if raw.get(..4) != Some(b"FILE") {
            continue;
        }
        let Some(r) = fixed(raw) else {
            torn += 1;
            continue;
        };
        let flags = le16(&r, 22).unwrap_or(0);
        if flags & 1 == 0 {
            continue;
        }
        let base = le64(&r, 32).unwrap_or(0) & REF_MASK;
        let owner = if base == 0 { n } else { base };
        let rec = records.entry(owner).or_default();
        if base == 0 {
            rec.dir = flags & 2 != 0;
        }
        merge(rec, &attributes(&r), limits);
    }
    if torn > 0 {
        img.warn(format!("{torn} MFT records failed their update-sequence check and were skipped"));
    }
    // Each record's own name: the Windows (or POSIX) one, the DOS 8.3 one only if it has no other.
    let named: HashMap<u64, (u64, &str)> = records
        .iter()
        .filter_map(|(&n, r)| {
            let pick = r.names.iter().find(|(_, ns, _)| *ns != 2).or_else(|| r.names.first())?;
            Some((n, (pick.0, pick.2.as_str())))
        })
        .collect();
    // A path, `Some(None)` for one inside the system's own folders ($Extend), `None` if lost.
    let path_of = |mut n: u64| -> Option<Option<String>> {
        let mut parts: Vec<&str> = Vec::new();
        for _ in 0..=limits.max_depth {
            if n == ROOT {
                parts.reverse();
                return Some(Some(parts.iter().fold(String::new(), |p, s| join(&p, s))));
            }
            if n < FIRST_USER {
                return Some(None);
            }
            let (parent, name) = named.get(&n)?;
            parts.push(name);
            n = *parent;
        }
        None
    };
    let mut ids: Vec<u64> = records.keys().copied().filter(|n| *n >= FIRST_USER).collect();
    ids.sort_unstable();
    let mut lost = 0usize;
    for n in ids {
        let Some(rec) = records.get(&n) else { continue };
        if named.get(&n).is_none_or(|(_, name)| name.is_empty()) {
            continue;
        }
        let path = match path_of(n) {
            Some(Some(path)) => path,
            Some(None) => continue,
            None => {
                lost += 1;
                continue;
            }
        };
        if img.entries.len() >= limits.max_entries {
            img.complete = false;
            img.warn("entry limit reached");
            return img;
        }
        if rec.dir {
            img.entries.push(FsEntry::dir(path));
            continue;
        }
        let d = &rec.data;
        let left = limits.max_total_bytes.saturating_sub(img.bytes);
        let bytes = if d.compressed_or_encrypted {
            img.warn(format!("{path}: compressed or encrypted; its bytes aren't decoded"));
            None
        } else if d.size > limits.max_file_bytes || d.size > left {
            img.complete = false;
            img.warn(format!("{path}: {} bytes is over the byte limit; not read", d.size));
            None
        } else if let Some(r) = &d.resident {
            Some(r.clone())
        } else {
            let runs: Vec<Run> = d.pieces.values().flatten().copied().collect();
            let b = v.read_runs(&runs, d.size).filter(|b| b.len() as u64 == d.size).map(|mut b| {
                // Past the initialized size, a file reads as zeros.
                if let Ok(init) = usize::try_from(d.initialized) {
                    b.iter_mut().skip(init).for_each(|x| *x = 0);
                }
                b
            });
            if b.is_none() {
                img.warn(format!("{path}: its {} bytes aren't all in its data runs", d.size));
            }
            b
        };
        img.bytes += bytes.as_ref().map_or(0, |b| b.len() as u64);
        img.entries.push(FsEntry::file(path, d.size, bytes));
    }
    if lost > 0 {
        img.warn(format!("{lost} records whose folders can't be traced to the root weren't listed"));
    }
    img
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_lists_decode_relative_negative_and_sparse_runs() {
        // 0x21: 1-byte length, 2-byte offset: 0x18 clusters at 0x5634; then 0x11: 0x10 at -0x20
        // from it; then 0x01: a sparse run of 4; then the end.
        let r = runs(&[0x21, 0x18, 0x34, 0x56, 0x11, 0x10, 0xe0, 0x01, 0x04, 0x00]);
        assert_eq!(r, [(Some(0x5634), 0x18), (Some(0x5614), 0x10), (None, 4)]);
    }

    #[test]
    fn a_torn_record_is_refused() {
        let mut r = vec![0u8; 1024];
        r[..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&48u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[48..50].copy_from_slice(&7u16.to_le_bytes());
        r[50..52].copy_from_slice(&0xaaaau16.to_le_bytes());
        r[52..54].copy_from_slice(&0xbbbbu16.to_le_bytes());
        r[510..512].copy_from_slice(&7u16.to_le_bytes());
        r[1022..1024].copy_from_slice(&7u16.to_le_bytes());
        let f = fixed(&r).unwrap();
        assert_eq!((le16(&f, 510), le16(&f, 1022)), (Some(0xaaaa), Some(0xbbbb)));
        r[1022] = 8;
        assert!(fixed(&r).is_none());
    }
}

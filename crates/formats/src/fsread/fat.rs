//! FAT12, FAT16 and FAT32 (MS-DOS, Windows, memory cards, firmware images), with VFAT long file
//! names. The type comes from the volume's cluster count, as Microsoft's specification says, not
//! from the label text a formatter writes. Cluster chains are followed at most as many steps as
//! the volume has clusters, so a loop ends.

use super::{FsEntry, FsImage, Limits, join};
use std::collections::HashSet;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Fat12,
    Fat16,
    Fat32,
}

struct Volume<'a> {
    data: &'a [u8],
    kind: Kind,
    cluster: usize,
    fat: usize,
    root_dir: usize,
    root_entries: usize,
    data_start: usize,
    clusters: u32,
    root_cluster: u32,
}

/// The volume a FAT boot sector at the start of `data` describes.
fn volume(data: &[u8]) -> Option<Volume<'_>> {
    if le16(data, 510)? != 0xaa55 {
        return None;
    }
    let bps = usize::from(le16(data, 11)?);
    let spc = usize::from(*data.get(13)?);
    let reserved = usize::from(le16(data, 14)?);
    let fats = usize::from(*data.get(16)?);
    let root_entries = usize::from(le16(data, 17)?);
    let total = match le16(data, 19)? {
        0 => le32(data, 32)? as usize,
        n => usize::from(n),
    };
    let fat_size = match le16(data, 22)? {
        0 => le32(data, 36)? as usize,
        n => usize::from(n),
    };
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || !spc.is_power_of_two() || reserved == 0 || fats == 0 || fat_size == 0 {
        return None;
    }
    let root_sectors = (root_entries * 32).div_ceil(bps);
    let first_data = reserved.checked_add(fats.checked_mul(fat_size)?)?.checked_add(root_sectors)?;
    let clusters = u32::try_from(total.checked_sub(first_data)? / spc).ok()?;
    // Microsoft's rule: the type is decided by the cluster count alone.
    let kind = if clusters < 4085 {
        Kind::Fat12
    } else if clusters < 65525 {
        Kind::Fat16
    } else {
        Kind::Fat32
    };
    Some(Volume {
        data,
        kind,
        cluster: bps.checked_mul(spc)?,
        fat: reserved.checked_mul(bps)?,
        root_dir: first_data.checked_sub(root_sectors)?.checked_mul(bps)?,
        root_entries,
        data_start: first_data.checked_mul(bps)?,
        clusters,
        root_cluster: if kind == Kind::Fat32 { le32(data, 44)? } else { 0 },
    })
}

impl Volume<'_> {
    /// The FAT entry for cluster `n`: the next cluster, or `None` at the chain's end or a bad one.
    fn next(&self, n: u32) -> Option<u32> {
        let (v, end) = match self.kind {
            Kind::Fat12 => {
                let at = self.fat.checked_add((n as usize).checked_mul(3)? / 2)?;
                let w = u32::from(le16(self.data, at)?);
                (if n & 1 == 1 { w >> 4 } else { w & 0xfff }, 0xff7)
            }
            Kind::Fat16 => (u32::from(le16(self.data, self.fat.checked_add((n as usize).checked_mul(2)?)?)?), 0xfff7),
            Kind::Fat32 => (le32(self.data, self.fat.checked_add((n as usize).checked_mul(4)?)?)? & 0x0fff_ffff, 0x0fff_fff7),
        };
        (v >= 2 && v < end && v < self.clusters.saturating_add(2)).then_some(v)
    }

    fn cluster_bytes(&self, n: u32) -> Option<&[u8]> {
        let at = self.data_start.checked_add((n as usize).checked_sub(2)?.checked_mul(self.cluster)?)?;
        self.data.get(at..at.checked_add(self.cluster)?)
    }

    /// A chain's bytes, up to `max` (a file's size, or a directory's whole chain).
    fn chain(&self, first: u32, max: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(max.min(1 << 24));
        let mut n = first;
        let mut steps = 0u32;
        while out.len() < max {
            let c = self.cluster_bytes(n)?;
            out.extend_from_slice(c.get(..c.len().min(max - out.len()))?);
            steps += 1;
            if steps > self.clusters {
                return None;
            }
            match self.next(n) {
                Some(next) => n = next,
                None => break,
            }
        }
        Some(out)
    }
}

/// The checksum a long name's entries carry, of the short (8.3) name they belong to.
fn short_checksum(name: &[u8]) -> u8 {
    name.iter().take(11).fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c))
}

/// The short name as written: base and extension, lower-cased where the entry says to (Windows
/// NT keeps the case of an all-lower-case 8.3 name in byte 12).
fn short_name(e: &[u8]) -> String {
    let lower_base = e.get(12).is_some_and(|f| f & 0x08 != 0);
    let lower_ext = e.get(12).is_some_and(|f| f & 0x10 != 0);
    let part = |b: &[u8], lower: bool| -> String {
        b.iter()
            .map(|&c| if c == 0x05 { 0xe5 } else { c })
            .map(|c| if c.is_ascii() && c >= 0x20 { if lower { (c as char).to_ascii_lowercase() } else { c as char } } else { '?' })
            .collect::<String>()
            .trim_end()
            .to_string()
    };
    let base = part(e.get(..8).unwrap_or_default(), lower_base);
    let ext = part(e.get(8..11).unwrap_or_default(), lower_ext);
    if ext.is_empty() { base } else { format!("{base}.{ext}") }
}

/// Read every directory and file of a FAT volume.
pub fn read(data: &[u8], limits: &Limits) -> FsImage {
    let Some(v) = volume(data) else {
        let mut img = FsImage::new("fat");
        img.complete = false;
        img.warn("not a FAT volume (its boot sector doesn't describe one)");
        return img;
    };
    let mut img = FsImage::new(match v.kind {
        Kind::Fat12 => "fat12",
        Kind::Fat16 => "fat16",
        Kind::Fat32 => "fat32",
    });
    let root = if v.kind == Kind::Fat32 {
        v.chain(v.root_cluster, (v.clusters as usize).saturating_mul(v.cluster).min(1 << 26))
    } else {
        v.data.get(v.root_dir..v.root_dir.saturating_add(v.root_entries * 32)).map(<[u8]>::to_vec)
    };
    let Some(root) = root else {
        img.complete = false;
        img.warn("the root directory can't be read");
        return img;
    };
    let mut seen = HashSet::new();
    let mut stack = vec![(root, String::new(), 0usize)];
    while let Some((dir, path, depth)) = stack.pop() {
        let mut long: Vec<(u8, Vec<u16>)> = Vec::new();
        for e in dir.as_chunks::<32>().0 {
            match e[0] {
                0x00 => break,
                0xe5 => {
                    long.clear();
                    continue;
                }
                _ => {}
            }
            let attr = e[11];
            if attr & 0x3f == 0x0f {
                // A long-name piece: 13 UTF-16 units across three fields, last piece first.
                let mut units = Vec::with_capacity(13);
                for (a, n) in [(1, 5), (14, 6), (28, 2)] {
                    units.extend((0..n).filter_map(|i| le16(e, a + i * 2)));
                }
                long.push((e[13], units));
                continue;
            }
            let short = &e[..11];
            let name = if !long.is_empty() && long.iter().all(|(sum, _)| *sum == short_checksum(short)) {
                let units: Vec<u16> = long.iter().rev().flat_map(|(_, u)| u.iter().copied()).take_while(|u| *u != 0 && *u != 0xffff).collect();
                char::decode_utf16(units).map(|c| c.unwrap_or('?')).map(|c| if c == '/' { '?' } else { c }).take(limits.max_name).collect()
            } else {
                short_name(e)
            };
            long.clear();
            if attr & 0x08 != 0 || name == "." || name == ".." || name.is_empty() {
                continue;
            }
            if img.entries.len() >= limits.max_entries {
                img.complete = false;
                img.warn("entry limit reached");
                return img;
            }
            let first = (u32::from(le16(e, 20).unwrap_or(0)) << 16) | u32::from(le16(e, 26).unwrap_or(0));
            let first = if v.kind == Kind::Fat32 { first } else { first & 0xffff };
            let child = join(&path, &name);
            if attr & 0x10 != 0 {
                img.entries.push(FsEntry::dir(child.clone()));
                if depth >= limits.max_depth {
                    img.complete = false;
                    img.warn(format!("{child}: deeper than {} folders; not walked", limits.max_depth));
                } else if first >= 2 && seen.insert(first) {
                    match v.chain(first, (v.clusters as usize).saturating_mul(v.cluster).min(1 << 24)) {
                        Some(d) => stack.push((d, child, depth + 1)),
                        None => img.warn(format!("{child}: its cluster chain can't be read")),
                    }
                }
                continue;
            }
            let size = le32(e, 28).unwrap_or(0) as usize;
            let left = limits.max_total_bytes.saturating_sub(img.bytes);
            let bytes = if size == 0 {
                Some(Vec::new())
            } else if size as u64 > limits.max_file_bytes || size as u64 > left {
                img.complete = false;
                img.warn(format!("{child}: {size} bytes is over the byte limit; not read"));
                None
            } else {
                let b = v.chain(first, size).filter(|b| b.len() == size);
                if b.is_none() {
                    img.warn(format!("{child}: its {size} bytes aren't all in its cluster chain"));
                }
                b
            };
            img.bytes += bytes.as_ref().map_or(0, |b| b.len() as u64);
            img.entries.push(FsEntry::file(child, size as u64, bytes));
        }
    }
    img
}

#[cfg(test)]
#[path = "fat_tests.rs"]
mod tests;

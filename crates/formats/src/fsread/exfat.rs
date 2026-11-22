//! exFAT (memory cards, USB drives, cameras): the boot sector's geometry, the FAT (skipped for a
//! file whose stream says it's contiguous), and directories of entry sets (a File entry, its
//! Stream Extension, and File Name entries of 15 UTF-16 units each). Chains are followed at most
//! as many steps as the volume has clusters.

use super::{FsEntry, FsImage, Limits, join};
use std::collections::HashSet;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(le32(b, at)?) | (u64::from(le32(b, at + 4)?) << 32))
}

/// Whether `data` starts with an exFAT boot sector.
pub fn is_exfat(data: &[u8]) -> bool {
    data.get(3..11) == Some(b"EXFAT   ")
}

struct Volume<'a> {
    data: &'a [u8],
    fat: usize,
    heap: usize,
    cluster: usize,
    clusters: u32,
    root: u32,
}

fn volume(data: &[u8]) -> Option<Volume<'_>> {
    if !is_exfat(data) {
        return None;
    }
    let (bps_shift, spc_shift) = (u32::from(*data.get(108)?), u32::from(*data.get(109)?));
    if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
        return None;
    }
    let bps = 1usize << bps_shift;
    Some(Volume {
        data,
        fat: (le32(data, 80)? as usize).checked_mul(bps)?,
        heap: (le32(data, 88)? as usize).checked_mul(bps)?,
        cluster: bps << spc_shift,
        clusters: le32(data, 92)?,
        root: le32(data, 96)?,
    })
}

impl Volume<'_> {
    fn cluster_at(&self, n: u32) -> Option<usize> {
        self.heap.checked_add((n as usize).checked_sub(2)?.checked_mul(self.cluster)?)
    }

    /// A chain's bytes up to `max`: contiguous from `first` when `contiguous`, else by the FAT
    /// until it ends (a directory's chain ends before `max`; a file checks the length itself).
    fn chain(&self, first: u32, max: usize, contiguous: bool) -> Option<Vec<u8>> {
        if first < 2 || first >= self.clusters.saturating_add(2) {
            return (max == 0).then(Vec::new);
        }
        if contiguous {
            let at = self.cluster_at(first)?;
            return self.data.get(at..at.checked_add(max)?).map(<[u8]>::to_vec);
        }
        let mut out = Vec::with_capacity(max.min(1 << 24));
        let mut n = first;
        let mut steps = 0u32;
        while out.len() < max {
            let at = self.cluster_at(n)?;
            let take = self.cluster.min(max - out.len());
            out.extend_from_slice(self.data.get(at..at.checked_add(take)?)?);
            steps += 1;
            let next = le32(self.data, self.fat.checked_add((n as usize).checked_mul(4)?)?)?;
            if steps > self.clusters || next < 2 || next >= self.clusters.saturating_add(2) {
                break;
            }
            n = next;
        }
        Some(out)
    }
}

/// Read every directory and file of an exFAT volume.
pub fn read(data: &[u8], limits: &Limits) -> FsImage {
    let mut img = FsImage::new("exfat");
    let Some(v) = volume(data) else {
        img.complete = false;
        img.warn("not an exFAT volume");
        return img;
    };
    let dir_max = (v.clusters as usize).saturating_mul(v.cluster).min(1 << 24);
    let Some(root) = v.chain(v.root, dir_max, false).filter(|r| !r.is_empty()) else {
        img.complete = false;
        img.warn("the root directory can't be read");
        return img;
    };
    let mut seen = HashSet::from([v.root]);
    let mut stack = vec![(root, String::new(), 0usize)];
    while let Some((dir, path, depth)) = stack.pop() {
        let entries = dir.as_chunks::<32>().0;
        let mut i = 0;
        while i < entries.len() {
            let e = &entries[i];
            match e[0] {
                0x00 => break,
                0x85 => {}
                _ => {
                    i += 1;
                    continue;
                }
            }
            // A File entry: how many entries follow it, and whether it's a folder.
            let secondary = usize::from(e[1]);
            let is_dir = le16(e, 4).is_some_and(|a| a & 0x10 != 0);
            let Some(stream) = entries.get(i + 1).filter(|s| s[0] == 0xc0) else {
                i += 1;
                continue;
            };
            let contiguous = stream[1] & 0x02 != 0;
            let name_len = usize::from(stream[3]);
            let first = le32(stream, 20).unwrap_or(0);
            let size = le64(stream, 24).unwrap_or(0);
            let units: Vec<u16> = entries
                .iter()
                .skip(i + 2)
                .take(secondary.saturating_sub(1))
                .filter(|n| n[0] == 0xc1)
                .flat_map(|n| (0..15).filter_map(|k| le16(n, 2 + k * 2)).collect::<Vec<_>>())
                .take(name_len)
                .collect();
            let name: String = char::decode_utf16(units).map(|c| c.unwrap_or('?')).map(|c| if c == '/' { '?' } else { c }).take(limits.max_name).collect();
            i += 1 + secondary;
            if name.is_empty() {
                continue;
            }
            if img.entries.len() >= limits.max_entries {
                img.complete = false;
                img.warn("entry limit reached");
                return img;
            }
            let child = join(&path, &name);
            if is_dir {
                img.entries.push(FsEntry::dir(child.clone()));
                if depth >= limits.max_depth {
                    img.complete = false;
                    img.warn(format!("{child}: deeper than {} folders; not walked", limits.max_depth));
                } else if seen.insert(first) {
                    match v.chain(first, usize::try_from(size).unwrap_or(0).min(dir_max), contiguous) {
                        Some(d) => stack.push((d, child, depth + 1)),
                        None => img.warn(format!("{child}: its clusters can't be read")),
                    }
                }
                continue;
            }
            let left = limits.max_total_bytes.saturating_sub(img.bytes);
            let bytes = if size > limits.max_file_bytes || size > left {
                img.complete = false;
                img.warn(format!("{child}: {size} bytes is over the byte limit; not read"));
                None
            } else {
                let b = v.chain(first, size as usize, contiguous).filter(|b| b.len() as u64 == size);
                if b.is_none() {
                    img.warn(format!("{child}: its {size} bytes aren't all in its clusters"));
                }
                b
            };
            img.bytes += bytes.as_ref().map_or(0, |b| b.len() as u64);
            img.entries.push(FsEntry::file(child, size, bytes));
        }
    }
    img
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An exFAT volume laid out as the specification says: 512-byte sectors, 4 KB clusters, the
    /// FAT at sector 24, the cluster heap at sector 32, the root in cluster 4. It holds a
    /// contiguous file (clusters 5 and 6, no FAT chain), a folder, and in it a file whose clusters the FAT links.
    fn volume_image() -> Vec<u8> {
        let mut v = vec![0u8; 32 * 512 + 16 * 4096];
        v[3..11].copy_from_slice(b"EXFAT   ");
        v[80..84].copy_from_slice(&24u32.to_le_bytes());
        v[84..88].copy_from_slice(&8u32.to_le_bytes());
        v[88..92].copy_from_slice(&32u32.to_le_bytes());
        v[92..96].copy_from_slice(&16u32.to_le_bytes());
        v[96..100].copy_from_slice(&4u32.to_le_bytes());
        v[108] = 9;
        v[109] = 3;
        v[510] = 0x55;
        v[511] = 0xaa;
        let fat = 24 * 512;
        let set_fat = |v: &mut Vec<u8>, n: usize, next: u32| v[fat + n * 4..fat + n * 4 + 4].copy_from_slice(&next.to_le_bytes());
        set_fat(&mut v, 4, 0xffff_ffff);
        set_fat(&mut v, 11, 0xffff_ffff);
        set_fat(&mut v, 7, 9); // the second file: clusters 7, then 9
        set_fat(&mut v, 9, 0xffff_ffff);
        let cl = |n: usize| 32 * 512 + (n - 2) * 4096;
        let entry_set = |v: &mut Vec<u8>, at: usize, name: &str, dir: bool, first: u32, size: u64, contiguous: bool| {
            let units: Vec<u16> = name.encode_utf16().collect();
            let names = units.len().div_ceil(15);
            v[at] = 0x85;
            v[at + 1] = (1 + names) as u8;
            v[at + 4..at + 6].copy_from_slice(&(if dir { 0x10u16 } else { 0x20 }).to_le_bytes());
            let s = at + 32;
            v[s] = 0xc0;
            v[s + 1] = 0x01 | if contiguous { 0x02 } else { 0 };
            v[s + 3] = units.len() as u8;
            v[s + 20..s + 24].copy_from_slice(&first.to_le_bytes());
            v[s + 24..s + 32].copy_from_slice(&size.to_le_bytes());
            for (k, chunk) in units.chunks(15).enumerate() {
                let n = s + 32 + k * 32;
                v[n] = 0xc1;
                for (j, u) in chunk.iter().enumerate() {
                    v[n + 2 + j * 2..n + 4 + j * 2].copy_from_slice(&u.to_le_bytes());
                }
            }
            at + 64 + names * 32
        };
        // Root (cluster 4): a volume label entry, then the contiguous file and the folder.
        let r = cl(4);
        v[r] = 0x83;
        let next = entry_set(&mut v, r + 32, "A rather long contiguous file.bin", false, 5, 5000, true);
        entry_set(&mut v, next, "Folder", true, 11, 4096, false);
        // The folder (cluster 11): a file across clusters 7 and 9.
        entry_set(&mut v, cl(11), "chained.txt", false, 7, 6000, false);
        for i in 0..5000 {
            v[cl(5) + i] = (i % 7) as u8;
        }
        v[cl(7)..cl(7) + 4096].fill(b'a');
        v[cl(9)..cl(9) + 1904].fill(b'b');
        v
    }

    #[test]
    fn an_exfat_volume_gives_contiguous_and_chained_files() {
        let v = volume_image();
        let img = read(&v, &Limits::default());
        assert!(img.complete, "{:?}", img.warnings);
        let mut paths: Vec<&str> = img.entries.iter().map(|e| e.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["A rather long contiguous file.bin", "Folder", "Folder/chained.txt"]);
        let long = img.entries.iter().find(|e| e.path.starts_with("A rather")).and_then(|e| e.data.clone()).unwrap();
        assert_eq!((long.len(), long[4999]), (5000, (4999 % 7) as u8), "past the first cluster, contiguous");
        let chained = img.entries.iter().find(|e| e.path == "Folder/chained.txt").and_then(|e| e.data.clone()).unwrap();
        assert_eq!((chained[4095], chained[4096], chained.len()), (b'a', b'b', 6000), "the FAT's second cluster");
    }

    #[test]
    fn a_damaged_exfat_volume_never_panics() {
        let v = volume_image();
        for cut in (0..v.len()).step_by(1021) {
            let _ = read(&v[..cut], &Limits::default());
        }
        let mut g = v.clone();
        for i in (0..g.len()).step_by(29) {
            g[i] ^= 0x55;
        }
        let _ = read(&g, &Limits::default());
    }
}

//! xv6's file system (the teaching Unix's `fs.img`): a superblock at block 1 (magic 0x10203040),
//! 64-byte inodes with twelve direct block addresses and one indirect block, and directories of
//! 16-byte entries (an inode number and a 14-byte name). Little-endian, 1024-byte blocks. The
//! tree is walked from the root inode (1), each inode at most once, so a directory that loops back
//! can't trap the reader.

use super::{FsEntry, FsImage, FsKind, Limits, is_dot, join};
use std::collections::HashSet;

/// The superblock's magic number.
pub const MAGIC: u32 = 0x1020_3040;
const BLOCK: usize = 1024;
const INODE: usize = 64;
const DIRECT: usize = 12;
const DIRENT: usize = 16;
const NAME: usize = 14;
const ROOT: u32 = 1;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

/// Whether `data` is an xv6 file system: its superblock's magic and a layout that fits.
pub fn is_xv6(data: &[u8]) -> bool {
    superblock(data).is_some()
}

/// The superblock: blocks in the image, inodes, and the first inode block.
fn superblock(data: &[u8]) -> Option<(u32, u32, u32)> {
    if le32(data, BLOCK)? != MAGIC {
        return None;
    }
    let (size, ninodes, inodestart) = (le32(data, BLOCK + 4)?, le32(data, BLOCK + 12)?, le32(data, BLOCK + 24)?);
    (size > 2 && ninodes > 0 && inodestart > 1 && inodestart < size).then_some((size, ninodes, inodestart))
}

struct Inode {
    kind: i16,
    size: u32,
    addrs: [u32; DIRECT + 1],
}

fn inode(data: &[u8], inodestart: u32, n: u32) -> Option<Inode> {
    let at = (inodestart as usize).checked_mul(BLOCK)?.checked_add((n as usize).checked_mul(INODE)?)?;
    let kind = le16(data, at)? as i16;
    let size = le32(data, at + 8)?;
    let mut addrs = [0u32; DIRECT + 1];
    for (i, a) in addrs.iter_mut().enumerate() {
        *a = le32(data, at + 12 + i * 4)?;
    }
    Some(Inode { kind, size, addrs })
}

/// An inode's bytes: its direct blocks, then the blocks its indirect block lists, cut to its size.
fn contents(data: &[u8], ino: &Inode, max: u64) -> Option<Vec<u8>> {
    if u64::from(ino.size) > max {
        return None;
    }
    let size = ino.size as usize;
    let mut blocks: Vec<u32> = ino.addrs.iter().take(DIRECT).copied().collect();
    let indirect = ino.addrs.get(DIRECT).copied().unwrap_or(0);
    if indirect != 0 {
        let base = (indirect as usize).checked_mul(BLOCK)?;
        blocks.extend((0..BLOCK / 4).filter_map(|i| le32(data, base + i * 4)));
    }
    let mut out = Vec::with_capacity(size.min(1 << 24));
    for b in blocks {
        if out.len() >= size {
            break;
        }
        let want = (size - out.len()).min(BLOCK);
        if b == 0 {
            // A hole reads as zeros.
            out.resize(out.len() + want, 0);
            continue;
        }
        let at = (b as usize).checked_mul(BLOCK)?;
        out.extend_from_slice(data.get(at..at + want)?);
    }
    (out.len() == size).then_some(out)
}

/// Read every directory and file of an xv6 `fs.img`.
pub fn read(data: &[u8], limits: &Limits) -> FsImage {
    let mut img = FsImage::new("xv6");
    let Some((_, ninodes, inodestart)) = superblock(data) else {
        img.complete = false;
        img.warn("not an xv6 file system (no superblock magic 0x10203040 at block 1)");
        return img;
    };
    let mut seen: HashSet<u32> = HashSet::new();
    // (inode, path, depth)
    let mut stack = vec![(ROOT, String::new(), 0usize)];
    while let Some((n, path, depth)) = stack.pop() {
        if !seen.insert(n) {
            continue;
        }
        if depth > limits.max_depth {
            img.complete = false;
            img.warn(format!("{path}: deeper than {} folders; not walked", limits.max_depth));
            continue;
        }
        let Some(dir) = inode(data, inodestart, n).filter(|i| i.kind == 1) else {
            img.warn(format!("inode {n} isn't a directory"));
            continue;
        };
        let Some(entries) = contents(data, &dir, limits.max_file_bytes) else {
            img.complete = false;
            img.warn(format!("{}: its directory can't be read", if path.is_empty() { "/" } else { &path }));
            continue;
        };
        for e in entries.as_chunks::<DIRENT>().0 {
            let inum = u32::from(le16(e, 0).unwrap_or(0));
            if inum == 0 || inum >= ninodes {
                continue;
            }
            let raw = e.get(2..2 + NAME).unwrap_or_default();
            let name: String = raw
                .iter()
                .take_while(|c| **c != 0)
                .take(limits.max_name)
                .map(|&c| if c == b'/' || !c.is_ascii() || c < 0x20 { '?' } else { c as char })
                .collect();
            if name.is_empty() || is_dot(&name) {
                continue;
            }
            if img.entries.len() >= limits.max_entries {
                img.complete = false;
                img.warn("entry limit reached");
                return img;
            }
            let child = join(&path, &name);
            let Some(ino) = inode(data, inodestart, inum) else { continue };
            match ino.kind {
                1 => {
                    img.entries.push(FsEntry::dir(child.clone()));
                    stack.push((inum, child, depth + 1));
                }
                2 => {
                    let left = limits.max_total_bytes.saturating_sub(img.bytes);
                    let bytes = contents(data, &ino, limits.max_file_bytes.min(left));
                    match &bytes {
                        Some(b) => img.bytes += b.len() as u64,
                        None => img.warn(format!("{child}: its {} bytes weren't recovered", ino.size)),
                    }
                    img.entries.push(FsEntry::file(child, u64::from(ino.size), bytes));
                }
                _ => img.entries.push(FsEntry { path: child, kind: FsKind::Other, size: 0, symlink_target: None, data: None, mac: None }),
            }
        }
    }
    img
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny xv6 file system laid out as its mkfs does: root (inode 1) holding `README` and a
    /// folder `d` with `f` in it, and a file `big` that spills into its indirect block.
    fn image() -> Vec<u8> {
        let mut v = vec![0u8; 64 * BLOCK];
        let put32 = |v: &mut Vec<u8>, at: usize, x: u32| v[at..at + 4].copy_from_slice(&x.to_le_bytes());
        let put16 = |v: &mut Vec<u8>, at: usize, x: u16| v[at..at + 2].copy_from_slice(&x.to_le_bytes());
        put32(&mut v, BLOCK, MAGIC);
        put32(&mut v, BLOCK + 4, 64); // size
        put32(&mut v, BLOCK + 12, 16); // inodes
        put32(&mut v, BLOCK + 24, 2); // inodes start at block 2
        let ino = |n: usize| 2 * BLOCK + n * INODE;
        let set = |v: &mut Vec<u8>, n: usize, kind: u16, size: u32, blocks: &[u32]| {
            put16(v, ino(n), kind);
            put32(v, ino(n) + 8, size);
            for (i, b) in blocks.iter().enumerate() {
                put32(v, ino(n) + 12 + i * 4, *b);
            }
        };
        let dirent = |v: &mut Vec<u8>, block: usize, slot: usize, inum: u16, name: &str| {
            let at = block * BLOCK + slot * DIRENT;
            put16(v, at, inum);
            v[at + 2..at + 2 + name.len()].copy_from_slice(name.as_bytes());
        };
        set(&mut v, 1, 1, 5 * DIRENT as u32, &[10]);
        dirent(&mut v, 10, 0, 1, ".");
        dirent(&mut v, 10, 1, 1, "..");
        dirent(&mut v, 10, 2, 2, "README");
        dirent(&mut v, 10, 3, 3, "d");
        dirent(&mut v, 10, 4, 5, "big");
        set(&mut v, 2, 2, 6, &[11]);
        v[11 * BLOCK..11 * BLOCK + 6].copy_from_slice(b"hello\n");
        set(&mut v, 3, 1, 3 * DIRENT as u32, &[12]);
        dirent(&mut v, 12, 0, 3, ".");
        dirent(&mut v, 12, 1, 1, "..");
        dirent(&mut v, 12, 2, 4, "f");
        set(&mut v, 4, 2, 2, &[13]);
        v[13 * BLOCK..13 * BLOCK + 2].copy_from_slice(b"hi");
        // big: 13 blocks, the 13th through the indirect block (block 40 lists block 41).
        let mut blocks: Vec<u32> = (20..32).collect();
        blocks.push(40);
        set(&mut v, 5, 2, 13 * BLOCK as u32, &blocks);
        put32(&mut v, 40 * BLOCK, 41);
        for b in (20..32).chain([41]) {
            v[b * BLOCK] = b as u8;
        }
        v
    }

    #[test]
    fn an_xv6_disk_gives_its_folders_and_files() {
        let v = image();
        assert!(is_xv6(&v));
        let img = read(&v, &Limits::default());
        assert!(img.complete, "{:?}", img.warnings);
        let mut paths: Vec<(&str, Option<usize>)> = img.entries.iter().map(|e| (e.path.as_str(), e.data.as_ref().map(Vec::len))).collect();
        paths.sort();
        assert_eq!(paths, [("README", Some(6)), ("big", Some(13 * BLOCK)), ("d", None), ("d/f", Some(2))]);
        let big = img.entries.iter().find(|e| e.path == "big").unwrap().data.clone().unwrap();
        assert_eq!(big[12 * BLOCK], 41, "the block the indirect block lists");
        assert_eq!(img.entries.iter().find(|e| e.path == "d/f").unwrap().data.as_deref(), Some(&b"hi"[..]));
    }

    #[test]
    fn a_damaged_or_looping_xv6_disk_never_panics_or_loops() {
        let v = image();
        assert!(!is_xv6(&v[..1000]));
        for cut in (0..v.len()).step_by(511) {
            let _ = read(&v[..cut], &Limits::default());
        }
        let mut g = v.clone();
        for i in (BLOCK..g.len()).step_by(13) {
            g[i] ^= 0x77;
        }
        let _ = read(&g, &Limits::default());
        // `d` lists the root as a child: the root is walked once.
        let mut l = image();
        let at = 12 * BLOCK + 2 * DIRENT;
        l[at..at + 2].copy_from_slice(&1u16.to_le_bytes());
        let img = read(&l, &Limits::default());
        assert!(img.entries.len() < 10, "{:?}", img.entries.iter().map(|e| &e.path).collect::<Vec<_>>());
    }
}

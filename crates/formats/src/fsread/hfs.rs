//! Classic Mac disks: MFS (400 KB floppies), HFS ("Mac OS Standard", System 7 on 68k Macs) and
//! HFS+ ("Mac OS Extended", Mac OS 8.1 on), in a raw image, a DiskCopy 4.2 image, or a partition
//! of an Apple partition map, and HFS+ inside an HFS wrapper. Each file comes out with both
//! forks, its type and its creator: a 68k application's code is in its resource fork.
//!
//! The catalog is read by walking its B-tree's leaf nodes (each visited at most once); extents
//! past a file's first three (HFS) or eight (HFS+) come from the extents overflow file. Names are
//! Mac Roman (HFS, MFS) or UTF-16 (HFS+); a `/` in a name becomes `:`.

use super::{FsEntry, FsImage, FsKind, Limits, MacFile, join};
use std::collections::{BTreeMap, HashSet};

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some((u64::from(be32(b, at)?) << 32) | u64::from(be32(b, at + 4)?))
}

/// Mac Roman's upper half, as Unicode.
const MAC_ROMAN: [char; 128] = [
    'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è', 'ê', 'ë', 'í', 'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û',
    'ü', '†', '°', '¢', '£', '§', '•', '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø', '∞', '±', '≤', '≥', '¥', 'µ', '∂', '∑', '∏', 'π', '∫', 'ª', 'º', 'Ω',
    'æ', 'ø', '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«', '»', '…', '\u{a0}', 'À', 'Ã', 'Õ', 'Œ', 'œ', '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ', 'Ÿ', '⁄', '€',
    '‹', '›', 'ﬁ', 'ﬂ', '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í', 'Î', 'Ï', 'Ì', 'Ó', 'Ô', '\u{f8ff}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯',
    '˘', '˙', '˚', '¸', '˝', '˛', 'ˇ',
];

/// A name in Mac Roman, as a path component.
fn mac_roman(b: &[u8], max: usize) -> String {
    b.iter()
        .take(max)
        .map(|&c| match c {
            b'/' => ':',
            0..=0x1f => '?',
            0x20..=0x7f => c as char,
            _ => MAC_ROMAN.get(usize::from(c - 0x80)).copied().unwrap_or('?'),
        })
        .collect()
}

fn four_cc(b: &[u8]) -> Option<String> {
    let s: String = b.iter().map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '?' }).collect();
    (s.len() == 4 && s != "\0\0\0\0" && b.iter().any(|c| *c != 0)).then_some(s)
}

/// The volume inside a disk image: its bytes from the start of the volume. A DiskCopy 4.2 image
/// has an 84-byte header; a disk with an Apple partition map holds the volume in its first
/// `Apple_HFS` partition.
pub fn volume(data: &[u8]) -> &[u8] {
    // DiskCopy 4.2: name (64), data size, tag size, checksums, format, 0x0100 at 82.
    if data.len() > 84 && be16(data, 82) == Some(0x0100) && be32(data, 64).is_some_and(|n| n > 0 && n as usize <= data.len() - 84) {
        let n = be32(data, 64).unwrap_or(0) as usize;
        return data.get(84..84 + n).unwrap_or(data);
    }
    // Apple partition map: "ER" at 0, "PM" entries from block 1.
    if be16(data, 0) == Some(0x4552) && be16(data, 512) == Some(0x504d) {
        let count = be32(data, 512 + 4).unwrap_or(0).min(64) as usize;
        for i in 0..count {
            let at = 512 * (i + 1);
            if be16(data, at) != Some(0x504d) {
                break;
            }
            let kind = data.get(at + 48..at + 80).unwrap_or_default();
            if kind.starts_with(b"Apple_HFS") {
                let start = be32(data, at + 8).unwrap_or(0) as usize * 512;
                let len = be32(data, at + 12).unwrap_or(0) as usize * 512;
                if let Some(v) = data.get(start..start.saturating_add(len).min(data.len())) {
                    return v;
                }
            }
        }
    }
    data
}

/// Which Mac file system, if any, a volume holds (its signature at byte 1024).
pub fn kind_of(data: &[u8]) -> Option<&'static str> {
    let v = volume(data);
    match be16(v, 1024)? {
        0xd2d7 => Some("mfs"),
        0x4244 if be16(v, 1024 + 124) == Some(0x482b) => Some("hfsplus"),
        0x4244 => Some("hfs"),
        0x482b | 0x4858 => Some("hfsplus"),
        _ => None,
    }
}

/// Read whichever of MFS, HFS and HFS+ the image holds.
pub fn read(data: &[u8], limits: &Limits) -> FsImage {
    let v = volume(data);
    match kind_of(data) {
        Some("mfs") => read_mfs(v, limits),
        Some("hfs") => read_hfs(v, limits),
        Some("hfsplus") => {
            // An HFS wrapper holds the HFS+ volume in an extent of its own.
            if be16(v, 1024) == Some(0x4244) {
                let al_st = usize::from(be16(v, 1024 + 28).unwrap_or(0)) * 512;
                let al_sz = be32(v, 1024 + 20).unwrap_or(512) as usize;
                let start = usize::from(be16(v, 1024 + 126).unwrap_or(0));
                let count = usize::from(be16(v, 1024 + 128).unwrap_or(0));
                let off = al_st.saturating_add(start.saturating_mul(al_sz));
                let len = count.saturating_mul(al_sz);
                return read_hfsplus(v.get(off..off.saturating_add(len).min(v.len())).unwrap_or_default(), limits);
            }
            read_hfsplus(v, limits)
        }
        _ => {
            let mut img = FsImage::new("hfs");
            img.complete = false;
            img.warn("not an MFS, HFS or HFS+ volume (no signature at byte 1024)");
            img
        }
    }
}

/// Bytes of a fork from its extents (`(first block, block count)` in allocation blocks), cut to
/// its logical length, within the image's byte budget.
/// Where a volume's allocation blocks are: block 0's byte offset, and each block's size.
#[derive(Clone, Copy)]
struct Geometry {
    block0: u64,
    block_size: u64,
}

/// Extents of one file's forks past its first ones: (file id, fork) to (first block, extents).
type Overflow<B> = BTreeMap<(u32, u8), Vec<(B, Vec<(u64, u64)>)>>;

fn fork_bytes(v: &[u8], extents: &[(u64, u64)], g: Geometry, len: u64, img: &mut FsImage, limits: &Limits, path: &str) -> Option<Vec<u8>> {
    let (block0, block_size) = (g.block0, g.block_size);
    if len > limits.max_file_bytes || img.bytes.saturating_add(len) > limits.max_total_bytes {
        img.warn(format!("{path}: {len} bytes is over the byte limit; not read"));
        img.complete = false;
        return None;
    }
    let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0).min(1 << 24));
    for &(start, count) in extents {
        if out.len() as u64 >= len {
            break;
        }
        let off = block0.saturating_add(start.saturating_mul(block_size));
        let want = count.saturating_mul(block_size).min(len - out.len() as u64);
        let (Ok(off), Ok(want)) = (usize::try_from(off), usize::try_from(want)) else { break };
        let Some(bytes) = v.get(off..off.saturating_add(want)) else {
            img.warn(format!("{path}: an extent runs past the end of the image"));
            return None;
        };
        out.extend_from_slice(bytes);
    }
    if (out.len() as u64) < len {
        img.warn(format!("{path}: only {} of its {len} bytes are in its extents", out.len()));
        return None;
    }
    img.bytes += len;
    Some(out)
}

fn push_file(img: &mut FsImage, limits: &Limits, path: String, data: Option<Vec<u8>>, size: u64, mac: MacFile) -> bool {
    if img.entries.len() >= limits.max_entries {
        img.complete = false;
        img.warn("entry limit reached");
        return false;
    }
    let mut e = FsEntry::file(path, size, data);
    e.mac = Some(mac);
    img.entries.push(e);
    true
}

// ---------------------------------------------------------------------------------------------
// MFS

fn read_mfs(v: &[u8], limits: &Limits) -> FsImage {
    let mut img = FsImage::new("mfs");
    let m = 1024;
    let (Some(files), Some(dir_st), Some(dir_len), Some(n_blocks), Some(al_sz), Some(al_st)) =
        (be16(v, m + 12), be16(v, m + 14), be16(v, m + 16), be16(v, m + 18), be32(v, m + 20), be16(v, m + 28))
    else {
        img.complete = false;
        img.warn("MFS volume information is cut off");
        return img;
    };
    let block0 = u64::from(al_st) * 512;
    let al_sz = u64::from(al_sz.max(512));
    // The allocation block map: 12 bits per block from block 2, after the 64-byte MDB.
    let next = |n: u16| -> u16 {
        let i = usize::from(n.saturating_sub(2));
        let bit = i * 12;
        let at = m + 64 + bit / 8;
        let (a, b) = (v.get(at).copied().unwrap_or(0), v.get(at + 1).copied().unwrap_or(0));
        if bit % 8 == 0 { (u16::from(a) << 4) | (u16::from(b) >> 4) } else { (u16::from(a & 0x0f) << 8) | u16::from(b) }
    };
    let chain = |start: u16| -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut b = start;
        let mut seen = 0u32;
        while b >= 2 && b < n_blocks.saturating_add(2) && seen <= u32::from(n_blocks) {
            out.push((u64::from(b - 2), 1));
            seen += 1;
            match next(b) {
                1 | 0 => break,
                n => b = n,
            }
        }
        out
    };
    let dir = usize::from(dir_st) * 512;
    let mut found = 0u16;
    for sector in 0..usize::from(dir_len) {
        let mut at = dir + sector * 512;
        let end = at + 512;
        while at + 51 <= end && found < files {
            let Some(&flags) = v.get(at) else { break };
            if flags & 0x80 == 0 {
                break;
            }
            let (Some(name_len), Some(st), Some(lg), Some(rst), Some(rlg)) =
                (v.get(at + 50).copied(), be16(v, at + 22), be32(v, at + 24), be16(v, at + 32), be32(v, at + 34))
            else {
                break;
            };
            let name = mac_roman(v.get(at + 51..at + 51 + usize::from(name_len)).unwrap_or_default(), limits.max_name);
            let mac = MacFile {
                file_type: four_cc(v.get(at + 2..at + 6).unwrap_or_default()),
                creator: four_cc(v.get(at + 6..at + 10).unwrap_or_default()),
                resource_fork: if rlg > 0 {
                    fork_bytes(v, &chain(rst), Geometry { block0, block_size: al_sz }, u64::from(rlg), &mut img, limits, &name)
                } else {
                    Some(Vec::new())
                },
            };
            let data = if lg > 0 {
                fork_bytes(v, &chain(st), Geometry { block0, block_size: al_sz }, u64::from(lg), &mut img, limits, &name)
            } else {
                Some(Vec::new())
            };
            if !push_file(&mut img, limits, name, data, u64::from(lg), mac) {
                return img;
            }
            found += 1;
            at += (51 + usize::from(name_len) + 1) & !1;
        }
    }
    if found < files {
        img.complete = false;
        img.warn(format!("the directory lists {found} of the volume's {files} files"));
    }
    img
}

// ---------------------------------------------------------------------------------------------
// HFS and HFS+ B-trees

/// A B-tree file's bytes (catalog or extents overflow), from its extents.
fn tree_bytes(v: &[u8], extents: &[(u64, u64)], block0: u64, block_size: u64, len: u64) -> Vec<u8> {
    let mut img = FsImage::new("hfs");
    let limits = Limits { max_file_bytes: 1 << 30, max_total_bytes: 1 << 30, ..Limits::default() };
    fork_bytes(v, extents, Geometry { block0, block_size }, len, &mut img, &limits, "the catalog").unwrap_or_default()
}

/// The records of every leaf node of a B-tree, following the leaf chain from its first leaf;
/// each node is visited at most once.
fn leaf_records(tree: &[u8], plus: bool) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let node_size = usize::from(be16(tree, 14 + 18).unwrap_or(512)).max(512);
    let first = be32(tree, 14 + 10).unwrap_or(0);
    let total = tree.len() / node_size;
    let mut seen = HashSet::new();
    let mut n = first;
    while n != 0 && (n as usize) < total && seen.insert(n) {
        let node = tree.get(n as usize * node_size..(n as usize + 1) * node_size).unwrap_or_default();
        if node.get(8).map(|k| *k as i8) != Some(-1) {
            break;
        }
        let count = usize::from(be16(node, 10).unwrap_or(0));
        for i in 0..count.min(node_size / 2) {
            let Some(start) = be16(node, node_size - 2 * (i + 1)).map(usize::from) else { break };
            let end = be16(node, node_size - 2 * (i + 2)).map_or(node_size, usize::from).min(node_size);
            if let Some(r) = node.get(start..end.max(start)) {
                out.push(r);
            }
        }
        let _ = plus;
        n = be32(node, 0).unwrap_or(0);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// HFS

fn hfs_extents(b: &[u8], at: usize) -> Vec<(u64, u64)> {
    (0..3).filter_map(|i| Some((u64::from(be16(b, at + i * 4)?), u64::from(be16(b, at + i * 4 + 2)?)))).filter(|e| e.1 > 0).collect()
}

fn read_hfs(v: &[u8], limits: &Limits) -> FsImage {
    let mut img = FsImage::new("hfs");
    let m = 1024;
    let al_sz = u64::from(be32(v, m + 20).unwrap_or(512).max(512));
    let block0 = u64::from(be16(v, m + 28).unwrap_or(0)) * 512;
    let xt = tree_bytes(v, &hfs_extents(v, m + 134), block0, al_sz, u64::from(be32(v, m + 130).unwrap_or(0)));
    let ct = tree_bytes(v, &hfs_extents(v, m + 150), block0, al_sz, u64::from(be32(v, m + 146).unwrap_or(0)));
    if ct.is_empty() {
        img.complete = false;
        img.warn("the catalog couldn't be read");
        return img;
    }
    // Overflow extents: (file id, fork 0 data / 0xff resource) → (first block in the fork, extents).
    let mut overflow: Overflow<u16> = BTreeMap::new();
    for r in leaf_records(&xt, false) {
        let (Some(fork), Some(id), Some(start)) = (r.get(1).copied(), be32(r, 2), be16(r, 6)) else { continue };
        overflow.entry((id, fork)).or_default().push((start, hfs_extents(r, 8)));
    }
    let extents = |id: u32, fork: u8, first: Vec<(u64, u64)>| {
        let mut all = first;
        if let Some(more) = overflow.get(&(id, fork)) {
            let mut more = more.clone();
            more.sort_by_key(|m| m.0);
            for (_, e) in more {
                all.extend(e);
            }
        }
        all
    };
    // Folders first, for the paths: folder id → (parent id, name).
    let records = leaf_records(&ct, false);
    let mut folders: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    let key = |r: &[u8]| -> Option<(u32, String, usize)> {
        let kl = usize::from(*r.first()?);
        let parent = be32(r, 2)?;
        let nl = usize::from(*r.get(6)?);
        let name = mac_roman(r.get(7..7 + nl.min(kl.saturating_sub(6)))?, limits.max_name);
        Some((parent, name, (kl + 2) & !1))
    };
    for r in &records {
        let Some((parent, name, data)) = key(r) else { continue };
        if r.get(data) == Some(&1)
            && let Some(id) = be32(r, data + 6)
        {
            folders.insert(id, (parent, name));
        }
    }
    let path_of = |mut id: u32| -> Option<String> {
        let mut parts = Vec::new();
        for _ in 0..limits.max_depth {
            if id == 2 {
                // The root folder itself: the volume's name isn't part of paths.
                parts.reverse();
                return Some(parts.join("/"));
            }
            let (parent, name) = folders.get(&id)?;
            parts.push(name.clone());
            id = *parent;
        }
        None
    };
    for (id, _) in folders.iter().filter(|(id, _)| **id != 2) {
        if let Some(p) = path_of(*id) {
            img.entries.push(FsEntry::dir(p));
        }
    }
    for r in &records {
        let Some((parent, name, d)) = key(r) else { continue };
        if r.get(d) != Some(&2) {
            continue;
        }
        let Some(dir) = path_of(parent) else {
            img.warn(format!("{name}: its folder isn't in the catalog"));
            continue;
        };
        let path = join(&dir, &name);
        let (Some(id), Some(lg), Some(rlg)) = (be32(r, d + 20), be32(r, d + 26), be32(r, d + 36)) else { continue };
        let data = if lg > 0 {
            fork_bytes(v, &extents(id, 0, hfs_extents(r, d + 74)), Geometry { block0, block_size: al_sz }, u64::from(lg), &mut img, limits, &path)
        } else {
            Some(Vec::new())
        };
        let rsrc = if rlg > 0 {
            fork_bytes(v, &extents(id, 0xff, hfs_extents(r, d + 86)), Geometry { block0, block_size: al_sz }, u64::from(rlg), &mut img, limits, &path)
        } else {
            Some(Vec::new())
        };
        let mac = MacFile {
            file_type: four_cc(r.get(d + 4..d + 8).unwrap_or_default()),
            creator: four_cc(r.get(d + 8..d + 12).unwrap_or_default()),
            resource_fork: rsrc,
        };
        if !push_file(&mut img, limits, path, data, u64::from(lg), mac) {
            return img;
        }
    }
    img
}

// ---------------------------------------------------------------------------------------------
// HFS+

fn plus_extents(b: &[u8], at: usize) -> Vec<(u64, u64)> {
    (0..8).filter_map(|i| Some((u64::from(be32(b, at + i * 8)?), u64::from(be32(b, at + i * 8 + 4)?)))).filter(|e| e.1 > 0).collect()
}

fn read_hfsplus(v: &[u8], limits: &Limits) -> FsImage {
    let mut img = FsImage::new("hfsplus");
    let h = 1024;
    if !matches!(be16(v, h), Some(0x482b | 0x4858)) {
        img.complete = false;
        img.warn("no HFS+ volume header");
        return img;
    }
    let bs = u64::from(be32(v, h + 40).unwrap_or(4096).max(512));
    let fork = |at: usize| (be64(v, at).unwrap_or(0), plus_extents(v, at + 16));
    let (xl, xe) = fork(h + 192);
    let (cl, ce) = fork(h + 272);
    let xt = tree_bytes(v, &xe, 0, bs, xl);
    let ct = tree_bytes(v, &ce, 0, bs, cl);
    if ct.is_empty() {
        img.complete = false;
        img.warn("the catalog couldn't be read");
        return img;
    }
    let mut overflow: Overflow<u32> = BTreeMap::new();
    for r in leaf_records(&xt, true) {
        let (Some(fork), Some(id), Some(start)) = (r.get(2).copied(), be32(r, 4), be32(r, 8)) else { continue };
        overflow.entry((id, fork)).or_default().push((start, plus_extents(r, 12)));
    }
    let extents = |id: u32, fork: u8, first: Vec<(u64, u64)>| {
        let mut all = first;
        if let Some(more) = overflow.get(&(id, fork)) {
            let mut more = more.clone();
            more.sort_by_key(|m| m.0);
            for (_, e) in more {
                all.extend(e);
            }
        }
        all
    };
    let key = |r: &[u8]| -> Option<(u32, String, usize)> {
        let kl = usize::from(be16(r, 0)?);
        let parent = be32(r, 2)?;
        let n = usize::from(be16(r, 6)?).min(255);
        let units: Vec<u16> = (0..n).filter_map(|i| be16(r, 8 + i * 2)).collect();
        let name: String = char::decode_utf16(units).map(|c| c.unwrap_or('?')).map(|c| if c == '/' { ':' } else { c }).take(limits.max_name).collect();
        Some((parent, name, kl + 2))
    };
    let records = leaf_records(&ct, true);
    let mut folders: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    for r in &records {
        let Some((parent, name, d)) = key(r) else { continue };
        if be16(r, d) == Some(1)
            && let Some(id) = be32(r, d + 8)
        {
            folders.insert(id, (parent, name));
        }
    }
    let path_of = |mut id: u32| -> Option<String> {
        let mut parts = Vec::new();
        for _ in 0..limits.max_depth {
            if id == 2 {
                parts.reverse();
                return Some(parts.join("/"));
            }
            let (parent, name) = folders.get(&id)?;
            parts.push(name.clone());
            id = *parent;
        }
        None
    };
    for (id, _) in folders.iter().filter(|(id, _)| **id != 2) {
        if let Some(p) = path_of(*id) {
            img.entries.push(FsEntry::dir(p));
        }
    }
    for r in &records {
        let Some((parent, name, d)) = key(r) else { continue };
        if be16(r, d) != Some(2) {
            continue;
        }
        let Some(dir) = path_of(parent) else { continue };
        let path = join(&dir, &name);
        let Some(id) = be32(r, d + 8) else { continue };
        let (dl, de) = (be64(r, d + 88).unwrap_or(0), plus_extents(r, d + 88 + 16));
        let (rl, re) = (be64(r, d + 168).unwrap_or(0), plus_extents(r, d + 168 + 16));
        let data =
            if dl > 0 { fork_bytes(v, &extents(id, 0, de), Geometry { block0: 0, block_size: bs }, dl, &mut img, limits, &path) } else { Some(Vec::new()) };
        let rsrc =
            if rl > 0 { fork_bytes(v, &extents(id, 0xff, re), Geometry { block0: 0, block_size: bs }, rl, &mut img, limits, &path) } else { Some(Vec::new()) };
        let mac = MacFile {
            file_type: four_cc(r.get(d + 48..d + 52).unwrap_or_default()),
            creator: four_cc(r.get(d + 52..d + 56).unwrap_or_default()),
            resource_fork: rsrc,
        };
        if !push_file(&mut img, limits, path, data, dl, mac) {
            return img;
        }
    }
    let _ = FsKind::File;
    img
}

#[cfg(test)]
#[path = "hfs_tests.rs"]
mod tests;

use super::*;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// An MFS floppy as the Mac lays one out: the volume information at 1024 with its 12-bit block
/// map after it, a file directory, and one file whose data fork takes two blocks (a chain) and
/// whose resource fork takes one.
fn mfs() -> Vec<u8> {
    let mut v = vec![0u8; 16 * 1024];
    let m = 1024;
    put16(&mut v, m, 0xd2d7);
    put16(&mut v, m + 12, 1); // files
    put16(&mut v, m + 14, 4); // directory at sector 4
    put16(&mut v, m + 16, 1); // one sector of directory
    put16(&mut v, m + 18, 20); // allocation blocks
    put32(&mut v, m + 20, 1024); // block size
    put16(&mut v, m + 28, 8); // blocks start at sector 8
    // Block map from block 2: 2 → 3, 3 → end (1), 4 → end (1).
    let map = m + 64;
    v[map] = 0x00;
    v[map + 1] = 0x30;
    v[map + 2] = 0x01;
    v[map + 3] = 0x00;
    v[map + 4] = 0x10;
    // The directory entry.
    let d = 4 * 512;
    v[d] = 0x80;
    v[d + 2..d + 6].copy_from_slice(b"TEXT");
    v[d + 6..d + 10].copy_from_slice(b"ttxt");
    put16(&mut v, d + 22, 2); // data starts at block 2
    put32(&mut v, d + 24, 1500); // data length (two blocks)
    put16(&mut v, d + 32, 4); // resource fork at block 4
    put32(&mut v, d + 34, 6);
    v[d + 50] = 7;
    v[d + 51..d + 58].copy_from_slice(b"Read Me");
    let block = |n: usize| 8 * 512 + (n - 2) * 1024;
    for i in 0..1500 {
        v[block(2) + i] = (i % 251) as u8;
    }
    v[block(4)..block(4) + 6].copy_from_slice(b"forked");
    v
}

#[test]
fn an_mfs_floppy_gives_its_file_with_both_forks() {
    let v = mfs();
    assert_eq!(kind_of(&v), Some("mfs"));
    let img = read(&v, &Limits::default());
    assert!(img.complete, "{:?}", img.warnings);
    let f = &img.entries[0];
    assert_eq!((f.path.as_str(), f.size), ("Read Me", 1500));
    let data = f.data.as_ref().unwrap();
    assert_eq!(data.len(), 1500);
    assert_eq!(data[1499], (1499 % 251) as u8, "the chain's second block");
    let mac = f.mac.as_ref().unwrap();
    assert_eq!((mac.file_type.as_deref(), mac.creator.as_deref()), (Some("TEXT"), Some("ttxt")));
    assert_eq!(mac.resource_fork.as_deref(), Some(&b"forked"[..]));
}

/// An HFS+ volume: a volume header at 1024, a catalog of one header node and one leaf node
/// holding a folder and a file in it, and the file's data in one extent.
fn hfs_plus() -> Vec<u8> {
    let bs = 4096usize;
    let mut v = vec![0u8; bs * 8];
    let h = 1024;
    put16(&mut v, h, 0x482b);
    put16(&mut v, h + 2, 4);
    put32(&mut v, h + 40, bs as u32);
    put32(&mut v, h + 44, 8);
    // Catalog file: blocks 2-3 (two 4096-byte nodes).
    let cat = h + 272;
    put32(&mut v, cat + 4, 2 * bs as u32); // logical size (low word)
    put32(&mut v, cat + 16, 2); // first extent: block 2
    put32(&mut v, cat + 20, 2); // two blocks
    let node = |i: usize| 2 * bs + i * bs;
    // Header node: descriptor, then the header record.
    let n0 = node(0);
    v[n0 + 8] = 1;
    put16(&mut v, n0 + 10, 3);
    put32(&mut v, n0 + 14 + 10, 1); // first leaf node
    put16(&mut v, n0 + 14 + 18, bs as u16); // node size
    // Leaf node with two records: a folder "Docs" (id 16) in the root, a file "Notes" in it.
    let n1 = node(1);
    v[n1 + 8] = 0xff;
    put16(&mut v, n1 + 10, 2);
    let mut at = n1 + 14;
    let mut offsets = Vec::new();
    let key = |v: &mut Vec<u8>, at: &mut usize, parent: u32, name: &str| {
        let units: Vec<u16> = name.encode_utf16().collect();
        let kl = 6 + 2 * units.len();
        put16(v, *at, kl as u16);
        put32(v, *at + 2, parent);
        put16(v, *at + 6, units.len() as u16);
        for (i, u) in units.iter().enumerate() {
            put16(v, *at + 8 + 2 * i, *u);
        }
        *at += kl + 2;
    };
    offsets.push(at - n1);
    key(&mut v, &mut at, 2, "Docs");
    put16(&mut v, at, 1);
    put32(&mut v, at + 8, 16);
    at += 88;
    offsets.push(at - n1);
    key(&mut v, &mut at, 16, "Notes");
    put16(&mut v, at, 2);
    put32(&mut v, at + 8, 17);
    v[at + 48..at + 52].copy_from_slice(b"TEXT");
    v[at + 52..at + 56].copy_from_slice(b"R*ch");
    put32(&mut v, at + 88 + 4, 11); // data fork: 11 bytes
    put32(&mut v, at + 88 + 16, 5); // in block 5
    put32(&mut v, at + 88 + 20, 1);
    at += 248;
    offsets.push(at - n1);
    for (i, o) in offsets.iter().enumerate() {
        put16(&mut v, n1 + bs - 2 * (i + 1), *o as u16);
    }
    v[5 * bs..5 * bs + 11].copy_from_slice(b"hello, hfs+");
    v
}

#[test]
fn an_hfs_plus_volume_gives_its_folders_and_files() {
    let v = hfs_plus();
    assert_eq!(kind_of(&v), Some("hfsplus"));
    let img = read(&v, &Limits::default());
    assert!(img.complete, "{:?}", img.warnings);
    let paths: Vec<&str> = img.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["Docs", "Docs/Notes"]);
    let f = &img.entries[1];
    assert_eq!(f.data.as_deref(), Some(&b"hello, hfs+"[..]));
    assert_eq!(f.mac.as_ref().and_then(|m| m.creator.as_deref()), Some("R*ch"));
}

#[test]
fn damaged_mac_volumes_are_read_as_far_as_they_go_without_panicking() {
    for image in [mfs(), hfs_plus()] {
        for cut in (0..image.len()).step_by(997) {
            let _ = read(&image[..cut], &Limits::default());
        }
        let mut g = image.clone();
        for i in (0..g.len()).step_by(37) {
            g[i] ^= 0x5a;
        }
        let _ = read(&g, &Limits::default());
    }
    // A cycle in the leaf chain is walked once.
    let mut v = hfs_plus();
    put32(&mut v, 2 * 4096 + 4096, 1);
    let img = read(&v, &Limits::default());
    assert_eq!(img.entries.len(), 2);
}

/// A disk image named by CRAFT_ANYTHING_MAC_DISK: prints what's on it.
#[test]
#[ignore = "set CRAFT_ANYTHING_MAC_DISK"]
fn live_mac_disk() {
    let data = std::fs::read(std::env::var("CRAFT_ANYTHING_MAC_DISK").expect("disk")).unwrap();
    println!("kind {:?}", kind_of(&data));
    let img = read(&data, &Limits::default());
    for e in &img.entries {
        let mac = e.mac.as_ref();
        println!(
            "{:?} {} {} data {:?} rsrc {:?} {:?}/{:?}",
            e.kind,
            e.path,
            e.size,
            e.data.as_ref().map(Vec::len),
            mac.and_then(|m| m.resource_fork.as_ref().map(Vec::len)),
            mac.and_then(|m| m.file_type.clone()),
            mac.and_then(|m| m.creator.clone())
        );
    }
    println!("{} entries, complete {}, {} bytes; warnings {:?}", img.entries.len(), img.complete, img.bytes, img.warnings);
    // With CRAFT_ANYTHING_MAC_OUT, each application's resource fork is saved there as <name>.rsrc.
    if let Some(out) = std::env::var_os("CRAFT_ANYTHING_MAC_OUT") {
        let out = std::path::PathBuf::from(out);
        std::fs::create_dir_all(&out).unwrap();
        for e in img.entries.iter().filter(|e| e.mac.as_ref().is_some_and(|m| m.file_type.as_deref() == Some("APPL"))) {
            let fork = e.mac.as_ref().and_then(|m| m.resource_fork.clone()).unwrap_or_default();
            std::fs::write(out.join(format!("{}.rsrc", e.path.replace(['/', ':', ' '], "_"))), fork).unwrap();
        }
    }
}

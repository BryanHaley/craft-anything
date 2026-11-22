use super::*;

/// A FAT image named by CRAFT_ANYTHING_FAT_IMAGE: prints what's on it.
#[test]
#[ignore = "set CRAFT_ANYTHING_FAT_IMAGE"]
fn live_fat_image() {
    let data = std::fs::read(std::env::var("CRAFT_ANYTHING_FAT_IMAGE").expect("image")).unwrap();
    let img = read(&data, &Limits::default());
    for e in &img.entries {
        println!("{:?} {} {} {:?}", e.kind, e.path, e.size, e.data.as_ref().map(|d| d.len()));
    }
    println!("{} {} entries, complete {}; {:?}", img.format, img.entries.len(), img.complete, img.warnings);
}

const PATTERN_SHA256: &str = "8f272ca6d96caedf3d860ff34ed21868f04ce18a2f41686f513c3c989146ca79";

fn fixture(gz: &[u8]) -> Vec<u8> {
    crate::firmware::gunzip(gz, 64 << 20).unwrap().0
}

/// Real FAT12, FAT16 and FAT32 images, made with dosfstools' mkfs.fat and filled with mtools
/// (a short name, long names with accents, a nested folder, a 40 KB file across many clusters).
#[test]
fn real_fat12_fat16_and_fat32_images_give_their_files_and_long_names() {
    use sha2::Digest;
    for (gz, kind) in [
        (&include_bytes!("fat_fixtures/fat12.img.gz")[..], "fat12"),
        (&include_bytes!("fat_fixtures/fat16.img.gz")[..], "fat16"),
        (&include_bytes!("fat_fixtures/fat32.img.gz")[..], "fat32"),
    ] {
        let data = fixture(gz);
        let img = read(&data, &Limits::default());
        assert!(img.complete && img.warnings.is_empty(), "{kind}: {:?}", img.warnings);
        assert_eq!(img.format, kind);
        let mut paths: Vec<&str> = img.entries.iter().map(|e| e.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "Long Folder Name",
                "Long Folder Name/A long file name.txt",
                "Long Folder Name/inner",
                "Long Folder Name/inner/pattern.bin",
                "README.TXT",
                "naïve café.txt"
            ],
            "{kind}"
        );
        let big = img.entries.iter().find(|e| e.path.ends_with("pattern.bin")).and_then(|e| e.data.clone()).unwrap();
        let digest: String = sha2::Sha256::digest(&big).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, PATTERN_SHA256, "{kind}");
        let readme = img.entries.iter().find(|e| e.path == "README.TXT").and_then(|e| e.data.clone()).unwrap();
        assert_eq!(readme, b"hello fat\n");
    }
}

/// Behind an MBR partition table, the firmware scan finds the volume at its partition's offset
/// and hands it to this reader.
#[test]
fn a_fat_volume_behind_an_mbr_is_found_and_read() {
    let vol = fixture(include_bytes!("fat_fixtures/fat16.img.gz"));
    let mut disk = vec![0u8; 2048 * 512];
    disk[446 + 4] = 0x06; // FAT16 partition
    disk[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((vol.len() / 512) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk.extend_from_slice(&vol);
    let scan = crate::firmware::scan(&disk, &crate::firmware::ScanOptions::default(), &|| false);
    let region = scan.regions.iter().find(|r| r.kind.starts_with("fat")).expect("the FAT volume");
    assert_eq!(region.offset, 2048 * 512);
    let at = region.offset as usize;
    let img = crate::fsread::read(region.kind, &disk[at..], &Limits::default()).unwrap();
    assert!(img.entries.iter().any(|e| e.path == "naïve café.txt"));
}

#[test]
fn a_damaged_fat_volume_is_read_as_far_as_it_goes_without_panicking() {
    let data = fixture(include_bytes!("fat_fixtures/fat12.img.gz"));
    for cut in (0..data.len()).step_by(4093) {
        let _ = read(&data[..cut], &Limits::default());
    }
    let mut g = data.clone();
    for i in (0..g.len()).step_by(97) {
        g[i] ^= 0x3c;
    }
    let _ = read(&g, &Limits::default());
    // A FAT that loops: a chain is followed at most as many steps as there are clusters.
    let mut l = data;
    for b in &mut l[512 + 3..512 + 3 + 3000] {
        *b = 0x33;
    }
    let _ = read(&l, &Limits::default());
}

/// Real exFAT and NTFS images, made in Linux with exfatprogs' mkfs.exfat and ntfs-3g's mkntfs and
/// filled through their FUSE drivers: the same tree as the FAT images, plus `frag.bin`, appended
/// to between other files so its clusters are split, and three files deleted between its pieces.
#[test]
fn real_exfat_and_ntfs_images_give_their_files() {
    use sha2::Digest;
    for (gz, kind) in [(&include_bytes!("fat_fixtures/exfat.img.gz")[..], "exfat"), (&include_bytes!("fat_fixtures/ntfs.img.gz")[..], "ntfs")] {
        let data = fixture(gz);
        let img = super::super::read(kind, &data, &Limits::default()).unwrap();
        for e in &img.entries {
            println!("{kind} {:?} {} {} {:?}", e.kind, e.path, e.size, e.data.as_ref().map(Vec::len));
        }
        assert!(img.complete && img.warnings.is_empty(), "{kind}: {:?}", img.warnings);
        let mut paths: Vec<&str> = img.entries.iter().map(|e| e.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "Long Folder Name",
                "Long Folder Name/A long file name.txt",
                "Long Folder Name/inner",
                "Long Folder Name/inner/pattern.bin",
                "README.TXT",
                "frag.bin",
                "gap2",
                "gap4",
                "gap6",
                "naïve café.txt",
                "small.txt",
                "tiny-resident-ok.bin",
            ],
            "{kind}"
        );
        let get = |p: &str| img.entries.iter().find(|e| e.path.ends_with(p)).and_then(|e| e.data.clone()).unwrap();
        let digest: String = sha2::Sha256::digest(get("pattern.bin")).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, PATTERN_SHA256, "{kind}");
        let pattern: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        assert_eq!(get("frag.bin"), pattern.repeat(6), "{kind}: the split file, in order");
        assert_eq!(get("README.TXT"), b"hello fat\n");
        assert_eq!(get("small.txt"), b"x", "{kind}: a resident file");
        assert_eq!(get("naïve café.txt"), b"unicode\n");
    }
}

/// The firmware scan names exFAT and NTFS volumes behind a GPT partition table (a protective MBR,
/// the GPT header and one partition entry at 1 MiB), with their length,
/// and the reader it hands them to gives their files; a damaged copy never panics.
#[test]
fn exfat_and_ntfs_volumes_behind_a_gpt_are_found_by_the_scan_and_survive_damage() {
    for (gz, kind) in [(&include_bytes!("fat_fixtures/exfat.img.gz")[..], "exfat"), (&include_bytes!("fat_fixtures/ntfs.img.gz")[..], "ntfs")] {
        let vol = fixture(gz);
        let mut disk = vec![0u8; 2048 * 512];
        disk[446 + 4] = 0xee; // the protective MBR's one partition covers the disk
        disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xaa;
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes()); // entries at LBA 2
        disk[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        // Microsoft basic data, from LBA 2048 to the volume's end.
        disk[1024..1040].copy_from_slice(&[0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7]);
        disk[1024 + 32..1024 + 40].copy_from_slice(&2048u64.to_le_bytes());
        disk[1024 + 40..1024 + 48].copy_from_slice(&(2048 + vol.len() as u64 / 512 - 1).to_le_bytes());
        disk.extend_from_slice(&vol);
        let scan = crate::firmware::scan(&disk, &crate::firmware::ScanOptions::default(), &|| false);
        let region =
            scan.regions.iter().find(|r| r.kind == kind).unwrap_or_else(|| panic!("{kind}: {:?}", scan.regions.iter().map(|r| &r.kind).collect::<Vec<_>>()));
        assert_eq!((region.offset, region.length), (2048 * 512, Some(vol.len() as u64)), "{kind}");
        let img = crate::fsread::read(kind, &disk[region.offset as usize..], &Limits::default()).unwrap();
        assert!(img.entries.iter().any(|e| e.path == "naïve café.txt"), "{kind}");
        for cut in (0..vol.len()).step_by(7919) {
            let _ = crate::fsread::read(kind, &vol[..cut], &Limits::default());
        }
        let mut g = vol.clone();
        for i in (0..g.len()).step_by(89) {
            g[i] ^= 0x5a;
        }
        let _ = crate::fsread::read(kind, &g, &Limits::default());
    }
}

/// FAT32's backup boot sector (sector 6) isn't a second volume.
#[test]
fn a_fat32_backup_boot_sector_is_not_a_second_volume() {
    let vol = fixture(include_bytes!("fat_fixtures/fat32.img.gz"));
    let scan = crate::firmware::scan(&vol, &crate::firmware::ScanOptions::default(), &|| false);
    let fats: Vec<u64> = scan.regions.iter().filter(|r| r.kind.starts_with("fat")).map(|r| r.offset).collect();
    assert_eq!(fats, [0]);
}

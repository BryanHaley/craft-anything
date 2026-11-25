use super::*;
use crate::binary::Arch;

/// `link a6,#0; moveq #1,d0; unlk a6; rts`: a whole 68k function, 10 bytes.
const FUNC: [u8; 10] = [0x4e, 0x56, 0x00, 0x00, 0x70, 0x01, 0x4e, 0x5e, 0x4e, 0x75];

fn be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// An Amiga executable with a code hunk (the function, a relocation and a symbol) and a BSS
/// hunk, laid out as the AmigaDOS loader reads them.
fn amiga() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend(be(HUNK_HEADER));
    f.extend(be(0)); // no resident libraries
    f.extend(be(2)); // table size
    f.extend(be(0)); // first
    f.extend(be(1)); // last
    f.extend(be(3)); // hunk 0: 3 longs (12 bytes)
    f.extend(be(4)); // hunk 1: 4 longs of BSS
    f.extend(be(HUNK_CODE));
    f.extend(be(3));
    f.extend(FUNC);
    f.extend([0x4e, 0x71]); // nop, to fill the last long
    f.extend(be(HUNK_RELOC32));
    f.extend(be(1));
    f.extend(be(1));
    f.extend(be(4));
    f.extend(be(0));
    f.extend(be(HUNK_SYMBOL));
    f.extend(be(1));
    f.extend(*b"main");
    f.extend(be(0));
    f.extend(be(0));
    f.extend(be(HUNK_END));
    f.extend(be(HUNK_BSS));
    f.extend(be(4));
    f.extend(be(HUNK_END));
    f
}

#[test]
fn an_amiga_executable_lists_its_hunks_symbols_and_relocations() {
    let f = amiga();
    let b = crate::parse_binary(&f).unwrap();
    assert_eq!((b.format, b.arch, b.bits, b.little_endian), (Format::AmigaHunk, Arch::M68k, 32, false));
    let code = &b.sections[0];
    assert!(code.exec && code.addr == 0 && code.size == 12, "{code:?}");
    assert_eq!(&f[code.file_offset.unwrap() as usize..][..10], FUNC);
    let bss = b.sections.iter().find(|s| s.kind == "bss").unwrap();
    assert_eq!((bss.addr, bss.size), (12, 16), "BSS follows the code, aligned");
    assert_eq!(b.entry, Some(0));
    assert_eq!(b.symbols.iter().map(|s| (s.name.as_str(), s.addr)).collect::<Vec<_>>(), [("main", 0)]);
    assert_eq!((b.relocations[0].addr, b.relocations[0].kind.as_str()), (4, "hunk 1"));
}

#[test]
fn an_atari_program_lists_text_data_bss_and_symbols() {
    let mut f = vec![0x60, 0x1a];
    f.extend(be(10)); // text
    f.extend(be(4)); // data
    f.extend(be(32)); // bss
    f.extend(be(14)); // one symbol
    f.extend(be(0));
    f.extend(be(0));
    f.extend([0, 0]);
    f.extend(FUNC);
    f.extend(*b"DATA");
    f.extend(*b"_main\0\0\0");
    f.extend([0x02, 0x00]); // text
    f.extend(be(0));
    let b = crate::parse_binary(&f).unwrap();
    assert_eq!(b.format, Format::AtariPrg);
    let names: Vec<(&str, u64, u64)> = b.sections.iter().map(|s| (s.name.as_str(), s.addr, s.size)).collect();
    assert_eq!(names, [("text", 0, 10), ("data", 10, 4), ("bss", 14, 32)]);
    assert_eq!(&f[b.sections[0].file_offset.unwrap() as usize..][..10], FUNC);
    assert_eq!(b.symbols[0].name, "_main");
}

#[test]
fn a_mega_drive_rom_is_entered_at_its_reset_vector_with_its_handlers_named() {
    let mut f = vec![0u8; 0x400];
    f[0..4].copy_from_slice(&be(0x00ff_fe00)); // stack
    f[4..8].copy_from_slice(&be(0x200)); // reset
    f[30 * 4..30 * 4 + 4].copy_from_slice(&be(0x300)); // vertical blank
    f[8..12].copy_from_slice(&be(0xdead_beef)); // outside the ROM: not named
    f[0x100..0x110].copy_from_slice(b"SEGA MEGA DRIVE ");
    f[0x150..0x15a].copy_from_slice(b"TEST  GAME");
    f[0x200..0x20a].copy_from_slice(&FUNC);
    let b = crate::parse_binary(&f).unwrap();
    assert_eq!((b.format, b.entry), (Format::MegaDriveRom, Some(0x200)));
    let named: Vec<(&str, u64)> = b.symbols.iter().map(|s| (s.name.as_str(), s.addr)).collect();
    assert_eq!(named, [("reset", 0x200), ("vertical_blank", 0x300)]);
    assert_eq!(b.info.get("title").map(String::as_str), Some("TEST  GAME"));
    assert!(b.sections.iter().any(|s| s.exec && s.addr == 0x200));
}

#[test]
fn damaged_68k_containers_are_errors_never_panics() {
    let a = amiga();
    for n in 0..a.len() {
        let _ = amiga_hunk(&a[..n]);
        let mut g = a.clone();
        g[n] ^= 0xff;
        let _ = amiga_hunk(&g);
    }
    for n in 0..40 {
        let mut f = vec![0x60, 0x1a];
        f.extend(std::iter::repeat_n(0xffu8, n));
        let _ = atari_prg(&f);
    }
    let _ = mega_drive(&[0; 0x200]);
    let _ = mac_application(&[0; 300]);
}

/// The low-memory globals table: sorted for lookup, one name per address and one address per
/// name, all below $2000, and the rows Inside Macintosh gives as it gives them.
#[test]
fn mac_low_memory_globals_are_a_sorted_table_of_published_names() {
    use crate::mac_globals::{MAC_GLOBALS, global_at};
    assert!(MAC_GLOBALS.windows(2).all(|w| w[0].addr < w[1].addr), "sorted, one per address");
    let mut names: Vec<&str> = MAC_GLOBALS.iter().map(|g| g.name).collect();
    names.sort_unstable();
    assert!(names.windows(2).all(|w| w[0] != w[1]), "one address per name");
    assert!(MAC_GLOBALS.iter().all(|g| g.addr < 0x2000 && g.name.chars().all(|c| c.is_ascii_alphanumeric())));
    for (addr, size, name) in
        [(0x910, 32, "CurApName"), (0x2aa, 4, "ApplZone"), (0x904, 4, "CurrentA5"), (0x192, 32, "Lvl1DT"), (0xab0, 4, "TEScrpLength"), (0x960, 4, "ScrapSize")]
    {
        let g = global_at(addr).unwrap_or_else(|| panic!("{name}"));
        assert_eq!((g.name, g.size, g.published), (name, size, true));
    }
    assert!(global_at(0x911).is_none() && global_at(0x1_0910).is_none());
    // A Mac application names them as data.
    let b = mac_application(&craft_anything_testkit::mac::mac_application()).unwrap();
    assert!(b.symbols.iter().any(|s| s.name == "CurApName" && s.addr == 0x910 && s.size == 32 && s.kind == crate::SymbolKind::Data));
}

/// A System file has no CODE: its boot blocks, patches and drivers are stand-alone code
/// resources, each read as a section with the routines it's entered at (a driver's from its
/// header), one after another above low memory; resources of other types aren't code.
#[test]
fn a_system_files_code_resources_are_read_as_code() {
    let mut boot = b"LK".to_vec();
    boot.extend_from_slice(&[0x60, 0x02, 0, 0]); // bra.s past a word
    boot.extend_from_slice(&FUNC);
    // A driver: flags, delay, mask, menu, then open/prime/control/status/close, then its name.
    let mut drvr = Vec::new();
    for v in [0u16, 0, 0, 0, 0x1a, 0x1a, 0x24, 0x24, 0x1a] {
        drvr.extend_from_slice(&v.to_be_bytes());
    }
    drvr.extend_from_slice(&[5, b'.', b'S', b'o', b'n', b'y', 0, 0]);
    drvr.extend_from_slice(&FUNC);
    drvr.extend_from_slice(&FUNC);
    let fork = craft_anything_testkit::mac::resource_fork(&[(b"boot", 1, &boot), (b"PTCH", 0, &FUNC), (b"DRVR", 4, &drvr), (b"STR ", 0, b"\x05hello")]);
    assert!(is_mac_application(&fork), "code resources count as code");
    let b = crate::parse_binary(&fork).unwrap();
    assert_eq!(b.format, Format::MacResources);
    let names: Vec<&str> = b.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["DRVR 4", "PTCH 0", "boot 1"], "in type and id order, no STR");
    assert!(b.sections.iter().all(|s| s.exec && s.addr >= 0x1_0000 && s.addr % 16 == 0));
    assert!(b.sections.windows(2).all(|w| w[0].addr + w[0].size <= w[1].addr), "no overlaps");
    let drv = b.sections[0].addr;
    let at = |name: &str| b.symbols.iter().find(|s| s.name == name).map(|s| s.addr);
    assert_eq!((at("DRVR_4_open"), at("DRVR_4_control"), at("DRVR_4_close")), (Some(drv + 0x1a), Some(drv + 0x24), Some(drv + 0x1a)));
    let boot_at = b.sections[2].addr;
    assert_eq!(at("boot_1"), Some(boot_at + 2), "boot blocks are entered after LK");
    assert_eq!(b.entry, Some(boot_at + 2), "a System file starts at its boot blocks");
    assert_eq!(at("PTCH_0"), Some(b.sections[1].addr));
    // An application keeps its segments where they were, its other code resources after them.
    let mut parts: Vec<(&[u8; 4], i16, Vec<u8>)> = Vec::new();
    let app = craft_anything_testkit::mac::mac_application();
    let plain = mac_application(&app).unwrap();
    for r in crate::mac_resources::parse(&app).unwrap() {
        parts.push((b"CODE", r.id, crate::mac_resources::data(&app, &r).to_vec()));
    }
    parts.push((b"WDEF", 128, FUNC.to_vec()));
    let refs: Vec<(&[u8; 4], i16, &[u8])> = parts.iter().map(|(k, id, d)| (*k, *id, d.as_slice())).collect();
    let both = mac_application(&craft_anything_testkit::mac::resource_fork(&refs)).unwrap();
    assert_eq!(both.entry, plain.entry);
    assert_eq!(&both.sections[..plain.sections.len()], &plain.sections[..]);
    let wdef = both.sections.last().unwrap();
    assert_eq!((wdef.name.as_str(), wdef.addr), ("WDEF 128", 0x3_0000));
    assert!(mac_application(&craft_anything_testkit::mac::resource_fork(&[(b"STR ", 0, b"\x01x")])).is_err(), "no code at all");
}

/// A classic Mac ROM is mapped at the address its reset vector says, entered there, with the
/// header's jump table followed; a file that only looks like one is not.
#[test]
fn a_mac_rom_is_read_at_its_own_address() {
    let mut rom = vec![0u8; 0x4_0000];
    rom[0..4].copy_from_slice(&be(0x9722_1136));
    rom[4..8].copy_from_slice(&be(0x4080_002a));
    rom[8..10].copy_from_slice(&0x0178u16.to_be_bytes());
    rom[10..14].copy_from_slice(&[0x4e, 0xfa, 0x00, 0x84]); // jmp to 0x90
    rom[0x2a..0x2a + FUNC.len()].copy_from_slice(&FUNC);
    assert_eq!(mac_rom_base(&rom), Some(0x4080_0000));
    let b = crate::parse_binary(&rom).unwrap();
    assert_eq!((b.format, b.entry, b.image_base), (Format::MacRom, Some(0x4080_002a), 0x4080_0000));
    assert_eq!((b.sections[0].addr, b.sections[0].size), (0x4080_0000, 0x4_0000));
    assert!(b.symbols.iter().any(|s| s.name == "rom_vector_a" && s.addr == 0x4080_0090));
    assert!(b.symbols.iter().any(|s| s.name == "CurApName" && s.kind == crate::SymbolKind::Data));
    assert_eq!(b.info.get("version").map(String::as_str), Some("$0178"));
    // Not a power of two, a reset vector outside it, an odd one, or no version: not a Mac ROM.
    assert!(mac_rom_base(&rom[..0x3_0000]).is_none());
    let mut other = rom.clone();
    other[4..8].copy_from_slice(&be(0x0080_002a));
    assert!(mac_rom_base(&other).is_none());
    other[4..8].copy_from_slice(&be(0x4080_002b));
    assert!(mac_rom_base(&other).is_none());
    other[4..10].copy_from_slice(&[0x40, 0x80, 0, 0x2a, 0, 0]);
    assert!(mac_rom_base(&other).is_none());
    let _ = mac_rom(&[0; 16]);
    let _ = mac_rom(&rom[..0x1_0000]);
}

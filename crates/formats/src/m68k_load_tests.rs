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

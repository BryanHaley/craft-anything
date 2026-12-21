//! What Ghidra is given for a target it has no loader for. A classic Mac application is a resource
//! fork, and Ghidra finds "no load spec" for it, so Deep mode never reached Ghidra for one. Our own
//! loader already lays its `CODE` segments out (segment n at n × 0x10000) and resolves its jump
//! table, so Ghidra gets that image as raw bytes at the same addresses, a 68k language of ours that
//! reads each Toolbox trap as a named operation (stock Ghidra stops at every A-line word), and our
//! functions and cross-segment calls as seeds for its analysis. Amiga hunk executables, Atari ST
//! programs and Mega Drive ROMs, which stock Ghidra has no loaders for either, go the same way in
//! Ghidra's own 68000 language: laid out as our loader reads them, with our functions and names.

use craft_anything_disasm::Image;
use craft_anything_disasm::program::{Limits, Program};
use craft_anything_engines::ghidra::{Addon, RawImport};
use craft_anything_formats::Format;
use std::fmt::Write as _;
use std::sync::Arc;

/// The language ours is registered as.
pub const MAC_LANGUAGE: &str = "68000:BE:32:CraftAnythingMac";
/// Changes whenever how we lay a program out changes; the language's own text is part of the key
/// too, so a longer trap table makes a new analysis rather than reusing one made without it.
const INPUT_VERSION: &str = "mac68k-v2";
/// Ghidra's own 68k language (68040, which reads all the earlier chips' code).
pub const STOCK_68K: &str = "68000:BE:32:default";
/// The layout's version for the other 68k containers.
const OTHER_VERSION: &str = "m68k-v1";

/// What Ghidra is given instead of the file itself.
#[derive(Clone)]
pub struct DeepInput {
    pub bytes: Vec<u8>,
    pub language: String,
    pub addons: Vec<Addon>,
    pub raw: RawImport,
    /// Part of the saved analysis's key: the layout's version and a digest of our language.
    pub version: String,
}

/// For a 68k program Ghidra has no loader for (a classic Mac application, an Amiga hunk
/// executable, an Atari ST program, a Mega Drive ROM), what Ghidra needs to read it; `None` for
/// anything Ghidra loads by itself.
pub fn deep_input(bytes: &[u8]) -> Option<DeepInput> {
    use craft_anything_formats::m68k_load as m;
    let other = bytes.starts_with(&[0, 0, 3, 0xf3]) || bytes.starts_with(&[0x60, 0x1a]) || m::is_mega_drive(bytes);
    if !other && !m::is_mac_application(bytes) && m::mac_rom_base(bytes).is_none() {
        return None;
    }
    let img = Image::parse(Arc::from(bytes)).ok()?;
    match img.bin.format {
        Format::MacResources => mac_input(img),
        // The same input as the ROM opened as raw Mac code at its address, so both share one analysis.
        Format::MacRom => {
            let raw = crate::target::RawSpec { architecture: "m68k".into(), entry_point: img.bin.image_base, os: Some("mac".into()) };
            let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).ok()?;
            raw_input(bytes, &raw, &img, &prog)
        }
        Format::AmigaHunk | Format::AtariPrg | Format::MegaDriveRom => {
            let image = laid_out(&img, &img.data)?;
            let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).ok()?;
            let functions = prog.functions.values().map(|f| (f.entry, f.name.clone())).collect();
            Some(DeepInput {
                bytes: image,
                language: STOCK_68K.into(),
                addons: Vec::new(),
                raw: RawImport { base: 0, functions, calls: Vec::new(), labels: data_labels(&img), blocks: Vec::new(), thumb: false, lean: false },
                version: OTHER_VERSION.into(),
            })
        }
        _ => None,
    }
}

fn mac_input(img: Image) -> Option<DeepInput> {
    // The image's own bytes: a fork with compressed code is expanded when it's parsed.
    let image = laid_out(&img, &img.data)?;
    let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).ok()?;
    let functions = prog.functions.values().map(|f| (f.entry, f.name.clone())).collect();
    let language = mac_language();
    let text: String = language.files.iter().map(|(_, t)| t.as_str()).collect();
    let digest = craft_anything_evidence::sha256_hex(text.as_bytes());
    Some(DeepInput {
        bytes: image,
        language: MAC_LANGUAGE.into(),
        addons: vec![language],
        raw: RawImport { base: 0, functions, calls: a5_calls(&img, &prog), labels: data_labels(&img), blocks: Vec::new(), thumb: false, lean: false },
        version: format!("{INPUT_VERSION}-{}", digest.get(..12).unwrap_or(&digest)),
    })
}

/// Where a raw Mac ROM's low memory is: the system's globals below $2000.
const MAC_LOW_MEMORY: u64 = 0x2000;

/// Raw 68k code (a ROM), which Ghidra can't open without a loader and language: its bytes at the
/// address it was opened at, in our Mac language when the person said it's for the classic Mac
/// OS (`os: "mac"`, with an uninitialised low-memory block for the globals' labels, when the code
/// sits above it) or Ghidra's own 68000 otherwise, seeded with our functions. `None` for other
/// architectures, which Ghidra opens with the language the person pins.
pub fn raw_input(bytes: &[u8], raw: &crate::target::RawSpec, img: &Image, prog: &Program) -> Option<DeepInput> {
    if craft_anything_formats::Arch::from_name(&raw.architecture) != Some(craft_anything_formats::Arch::M68k) {
        return other_raw(bytes, raw, prog);
    }
    let mac = raw.os.as_deref() == Some("mac");
    let base = raw.entry_point;
    let end = base.saturating_add(bytes.len() as u64);
    let functions = prog.functions.values().map(|f| (f.entry, f.name.clone())).collect();
    let (language, addons, version) = if mac {
        let language = mac_language();
        let text: String = language.files.iter().map(|(_, t)| t.as_str()).collect();
        let digest = craft_anything_evidence::sha256_hex(text.as_bytes());
        (MAC_LANGUAGE.to_string(), vec![language], format!("raw-mac-v1-{}", digest.get(..12).unwrap_or(&digest)))
    } else {
        (STOCK_68K.to_string(), Vec::new(), "raw-m68k-v1".to_string())
    };
    // Labels only where the ROM isn't: a ROM mapped at 0 has its own bytes there.
    let labels: Vec<_> = data_labels(img).into_iter().filter(|(a, _, _)| *a < base || *a >= end).collect();
    let blocks = if mac && base >= MAC_LOW_MEMORY { vec![("lowmem".to_string(), 0, MAC_LOW_MEMORY)] } else { Vec::new() };
    Some(DeepInput {
        bytes: bytes.to_vec(),
        language,
        addons,
        raw: RawImport { base, functions, calls: Vec::new(), labels, blocks, thumb: false, lean: false },
        version,
    })
}

/// Raw code for another processor (a Nintendo 64 or Game Boy Advance cartridge): Ghidra loads it
/// at the address it was opened at, with our functions. Imported at 0, a MIPS `jal`'s target and
/// every name in the pseudo-C was at the wrong address (SM64's 0x80286088 read as 0x286088).
/// `None` for a processor with no default language here: a language pinned on the target, which
/// wins anyway, then goes to a plain import.
fn other_raw(bytes: &[u8], raw: &crate::target::RawSpec, prog: &Program) -> Option<DeepInput> {
    use craft_anything_formats::Arch;
    let name = raw.architecture.to_ascii_lowercase();
    let thumb = name == "thumb";
    let language = match Arch::from_name(&name)? {
        Arch::Mips => "MIPS:BE:32:default",
        Arch::MipsEl => "MIPS:LE:32:default",
        Arch::Mips64 => "MIPS:BE:64:default",
        Arch::Mips64El => "MIPS:LE:64:default",
        Arch::Arm => "ARM:LE:32:v4t",
        Arch::Aarch64 => "AARCH64:LE:64:v8A",
        Arch::PowerPc => "PowerPC:BE:32:Gekko_Broadway",
        Arch::PowerPc64 => "PowerPC:BE:64:default",
        Arch::X86 => "x86:LE:32:default",
        Arch::X86_64 => "x86:LE:64:default",
        Arch::RiscV32 => "RISCV:LE:32:RV32GC",
        Arch::RiscV64 => "RISCV:LE:64:RV64GC",
        _ => return None,
    };
    let functions = prog.functions.values().map(|f| (f.entry, f.name.clone())).collect();
    Some(DeepInput {
        bytes: bytes.to_vec(),
        language: language.to_string(),
        addons: Vec::new(),
        raw: RawImport { base: raw.entry_point, functions, calls: Vec::new(), labels: Vec::new(), blocks: Vec::new(), thumb, lean: true },
        version: format!("raw-{name}-v2"),
    })
}

/// A cartridge's input with the functions a split of it found added to its own: Ghidra then makes
/// each, in Thumb mode where the cartridge is Thumb. Only for a cartridge (a lean import).
pub fn with_split(mut input: DeepInput, split: Vec<(u64, String)>) -> DeepInput {
    if !input.raw.lean || split.is_empty() {
        return input;
    }
    let mut all: std::collections::BTreeMap<u64, String> = input.raw.functions.drain(..).collect();
    let more = split.len();
    for (entry, name) in split {
        let at = if input.raw.thumb { entry & !1 } else { entry };
        all.entry(at).or_insert(name);
    }
    input.raw.functions = all.into_iter().collect();
    input.version = format!("{}-split{more}", input.version);
    input
}

/// The loader's names for data (a Mac program's low-memory globals), for Ghidra to label.
fn data_labels(img: &Image) -> Vec<(u64, String, u64)> {
    img.bin.symbols.iter().filter(|s| s.kind == craft_anything_formats::SymbolKind::Data && s.defined).map(|s| (s.addr, s.name.clone(), s.size)).collect()
}

/// The sections at their addresses in one image from 0, as our engine reads them; a section with
/// nothing in the file (an Amiga BSS hunk) is zeros, so references into it land in the image.
fn laid_out(img: &Image, bytes: &[u8]) -> Option<Vec<u8>> {
    let end = img.bin.sections.iter().map(|s| s.addr.saturating_add(s.size)).max()?;
    // Mac segments are 64 KB apart: a few MB at most for a real application, as for a ROM.
    let mut out = vec![0u8; usize::try_from(end).ok().filter(|n| *n <= 64 << 20)?];
    for s in &img.bin.sections {
        let (Some(off), Ok(at), Ok(len)) = (s.file_offset, usize::try_from(s.addr), usize::try_from(s.size)) else { continue };
        let from = usize::try_from(off).ok()?;
        let (Some(src), Some(dst)) = (bytes.get(from..from.checked_add(len)?), out.get_mut(at..at.checked_add(len)?)) else { continue };
        dst.copy_from_slice(src);
    }
    Some(out)
}

/// Each `jsr d16(a5)` our engine resolved through the jump table, with the routine it reaches.
fn a5_calls(img: &Image, prog: &Program) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (from, xs) in &prog.xrefs_from {
        let Some(insn) = img.decode(*from, true) else { continue };
        if !insn.mnemonic.starts_with("jsr") || !insn.operands.contains("(a5)") {
            continue;
        }
        if let Some(x) = xs.iter().find(|x| x.kind == craft_anything_disasm::XrefKind::Call) {
            out.push((*from, x.to));
        }
    }
    out
}

/// Our 68k language: Ghidra's own 68000 description (included from its install, not copied),
/// with each A-line word decoded: a named Toolbox or OS trap is an operation of that name, so the
/// decompiler writes `_InitGraf();`; any other is `mac_trap(0xA9xx)`. The names are the built-in
/// decoder's, so both engines call a trap the same thing.
pub fn mac_language() -> Addon {
    let mut ops = String::new();
    let mut rules = String::new();
    let mut named = std::collections::BTreeSet::new();
    for word in 0xa000u16..=0xafff {
        match craft_anything_disasm::m68k::mac_trap_name(word) {
            Some(name) => {
                if named.insert(name) {
                    let _ = writeln!(ops, "define pcodeop _{name};");
                }
                let _ = writeln!(rules, ":_{name} is camacword={word:#06x} {{ _{name}(); }}");
            }
            None => {
                let _ = writeln!(rules, ":_{word:04X} is camacword={word:#06x} {{ mac_trap({word:#06x}:2); }}");
            }
        }
    }
    let slaspec = format!(
        "# Craft Anything: Motorola 68k as a classic Mac OS program runs it, every A-line word a trap.\n\
         @define MC68040 \"\"\n\
         @include \"{{ghidra}}/Ghidra/Processors/68000/data/languages/68000.sinc\"\n\n\
         define token camactrap (16) camacword = (0,15);\n\
         define pcodeop mac_trap;\n{ops}\n{rules}"
    );
    let ldefs = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<language_definitions>\n  \
         <language processor=\"68000\" endian=\"big\" size=\"32\" variant=\"CraftAnythingMac\" version=\"1.1\" slafile=\"camac.sla\" \
         processorspec=\"{{ghidra}}/Ghidra/Processors/68000/data/languages/68000.pspec\" id=\"{MAC_LANGUAGE}\">\n    \
         <description>Motorola 68k, classic Mac OS traps (Craft Anything)</description>\n    \
         <compiler name=\"default\" spec=\"{{ghidra}}/Ghidra/Processors/68000/data/languages/68000.cspec\" id=\"default\"/>\n  \
         </language>\n</language_definitions>\n"
    );
    Addon { name: "CraftAnythingMac68k".into(), files: vec![("data/languages/camac.slaspec".into(), slaspec), ("data/languages/camac.ldefs".into(), ldefs)] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_a_line_word_is_a_trap_and_named_ones_are_operations() {
        let a = mac_language();
        let spec = &a.files[0].1;
        assert_eq!(spec.matches(" is camacword=").count(), 4096, "one rule for each A-line word");
        assert!(spec.contains(":_InitGraf is camacword=0xa86e { _InitGraf(); }"), "a Toolbox trap");
        assert!(spec.contains("define pcodeop _InitGraf;") && spec.matches("define pcodeop _InitGraf;").count() == 1);
        assert!(spec.contains(":_A9F0 is camacword=0xa9f0 { mac_trap(0xa9f0:2); }") || spec.contains("_LoadSeg"), "an unnamed or named _LoadSeg");
        assert!(spec.contains("@include \"{ghidra}/Ghidra/Processors/68000/data/languages/68000.sinc\""), "Ghidra's own 68000 description, not a copy");
        assert!(a.files[1].1.contains(&format!("id=\"{MAC_LANGUAGE}\"")));
    }

    #[test]
    fn a_mac_application_is_laid_out_and_seeded() {
        let fork = craft_anything_testkit::mac::mac_application();
        let input = deep_input(&fork).expect("a Mac application");
        assert_eq!(input.language, MAC_LANGUAGE);
        let img = Image::parse(Arc::from(fork.as_slice())).unwrap();
        for s in img.bin.sections.iter().filter(|s| s.file_offset.is_some()) {
            let off = s.file_offset.unwrap() as usize;
            let (at, len) = (s.addr as usize, s.size as usize);
            assert_eq!(&input.bytes[at..at + len], &fork[off..off + len], "{} at its address", s.name);
        }
        assert!(!input.raw.functions.is_empty());
        assert!(!input.raw.calls.is_empty(), "the jump-table call is seeded: {:?}", input.raw);
        assert!(input.raw.labels.iter().any(|l| *l == (0x904, "CurrentA5".to_string(), 4)), "low-memory globals are labelled");
        assert!(deep_input(b"\x7fELF not a Mac application").is_none());
        // Compressed code is expanded first: Ghidra gets the same image and seeds.
        let packed = deep_input(&craft_anything_testkit::mac::compressed_mac_application()).expect("a compressed Mac application");
        assert_eq!((packed.bytes, packed.raw), (input.bytes, input.raw));
    }

    /// A raw ROM goes to Ghidra at its own address. Said to be for the Mac OS, it's in our trap
    /// language with an uninitialised low-memory block holding the globals' labels; a ROM at 0
    /// has its own bytes there, so it gets no block and no labels over its code; anything else
    /// is in Ghidra's own 68000 language with neither.
    #[test]
    fn a_raw_rom_is_imported_at_its_address_with_low_memory_for_the_mac() {
        let rom: Vec<u8> = [&CODE[..], &[0u8; 0x2000][..]].concat();
        let input = |base: u64, os: Option<&str>| {
            let raw = crate::target::RawSpec { architecture: "m68k".into(), entry_point: base, os: os.map(String::from) };
            let img = super::super::native_common::raw_image(Arc::from(rom.as_slice()), craft_anything_formats::Arch::M68k, &raw);
            let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).unwrap();
            raw_input(&rom, &raw, &img, &prog)
        };
        let mac = input(0x400000, Some("mac")).expect("raw 68k");
        assert_eq!((mac.language.as_str(), mac.addons.len(), mac.raw.base), (MAC_LANGUAGE, 1, 0x400000));
        assert_eq!(mac.raw.blocks, [("lowmem".to_string(), 0, 0x2000)]);
        assert!(mac.raw.labels.iter().any(|l| *l == (0x910, "CurApName".to_string(), 32)));
        assert!(mac.raw.functions.iter().any(|(a, _)| *a == 0x400000), "{:?}", mac.raw.functions);
        assert_eq!(mac.bytes, rom, "the ROM as it is");
        let at0 = input(0, Some("mac")).unwrap();
        assert!(at0.raw.blocks.is_empty() && at0.raw.labels.iter().all(|(a, _, _)| *a >= rom.len() as u64), "{:?}", at0.raw.labels.first());
        let plain = input(0x400000, None).unwrap();
        assert_eq!((plain.language.as_str(), plain.raw.blocks.len(), plain.raw.labels.len()), (STOCK_68K, 0, 0));
    }

    /// Other processors' raw code goes to Ghidra at its address too: imported at 0, a Nintendo
    /// 64 game's calls named the wrong functions. A Game Boy Advance cartridge's is Thumb.
    #[test]
    fn raw_code_for_any_processor_is_imported_at_its_address() {
        let rom = vec![0u8; 0x100];
        let input = |arch: &str, base: u64| {
            let raw = crate::target::RawSpec { architecture: arch.into(), entry_point: base, os: None };
            let a = craft_anything_formats::Arch::from_name(arch).unwrap();
            let img = Image::raw(Arc::from(rom.as_slice()), a, base);
            let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).unwrap();
            raw_input(&rom, &raw, &img, &prog).unwrap()
        };
        let n64 = input("mips", 0x8024_5000);
        assert_eq!((n64.raw.base, n64.language.as_str(), n64.raw.thumb), (0x8024_5000, "MIPS:BE:32:default", false));
        let gba = input("thumb", 0x800_0000);
        assert_eq!((gba.raw.base, gba.raw.thumb), (0x800_0000, true));
        assert!(gba.raw.lean && n64.raw.lean, "a cartridge is analysed only as far as its functions reach");
        assert_ne!(n64.version, gba.version, "each is its own saved analysis");
        // A split's functions are added, a Thumb one at its even address, and a function both
        // know keeps the name it had.
        let had = gba.raw.functions.len();
        let first = gba.raw.functions.first().cloned();
        let split = vec![(0x800_0101, "sub_8000100".to_string()), first.clone().map(|(a, _)| (a, "other".to_string())).unwrap_or((0x800_0000, "x".into()))];
        let with = with_split(gba.clone(), split);
        assert!(with.raw.functions.contains(&(0x800_0100, "sub_8000100".to_string())), "{:?}", with.raw.functions);
        assert!(with.raw.functions.len() > had && first.is_none_or(|f| with.raw.functions.contains(&f)));
        assert_ne!(with.version, gba.version, "a split's functions are another analysis");
        let mac_like = DeepInput { raw: RawImport { lean: false, ..gba.raw.clone() }, ..gba.clone() };
        assert_eq!(with_split(mac_like.clone(), vec![(0x800_0100, "f".into())]).raw.functions, mac_like.raw.functions, "only a cartridge");
    }

    /// A Mac ROM opened as a file goes to Ghidra exactly as it does opened as raw Mac code at its
    /// address, so the study's analysis is the one the builder's tools open either way.
    #[test]
    fn a_mac_rom_file_is_the_same_input_as_the_rom_opened_raw() {
        let mut rom = vec![0u8; 0x1_0000];
        rom[4..8].copy_from_slice(&0x0040_002au32.to_be_bytes());
        rom[8..10].copy_from_slice(&0x0075u16.to_be_bytes());
        rom[0x2a..0x2a + CODE.len()].copy_from_slice(&CODE);
        let from_file = deep_input(&rom).expect("a Mac ROM");
        let raw = crate::target::RawSpec { architecture: "m68k".into(), entry_point: 0x40_0000, os: Some("mac".into()) };
        let img = super::super::native_common::raw_image(Arc::from(rom.as_slice()), craft_anything_formats::Arch::M68k, &raw);
        let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).unwrap();
        let opened_raw = raw_input(&rom, &raw, &img, &prog).unwrap();
        assert_eq!((&from_file.bytes, &from_file.language, &from_file.version), (&opened_raw.bytes, &opened_raw.language, &opened_raw.version));
        assert_eq!((from_file.raw.base, &from_file.raw.blocks), (0x40_0000, &opened_raw.raw.blocks));
        assert!(from_file.raw.functions.iter().any(|(a, n)| *a == 0x40_002a && n == "reset"), "{:?}", from_file.raw.functions);
    }

    /// `link a6,#0; moveq #1,d0; bsr.s +2; unlk a6; rts; rts`: a function that calls another.
    const CODE: [u8; 14] = [0x4e, 0x56, 0x00, 0x00, 0x70, 0x01, 0x61, 0x04, 0x4e, 0x5e, 0x4e, 0x75, 0x4e, 0x75];

    /// A Mega Drive ROM: entered at its reset vector, "SEGA" in its header.
    fn mega_drive() -> Vec<u8> {
        let mut rom = vec![0u8; 0x400];
        rom[4..8].copy_from_slice(&0x200u32.to_be_bytes());
        rom[0x100..0x110].copy_from_slice(b"SEGA MEGA DRIVE ");
        rom[0x200..0x200 + CODE.len()].copy_from_slice(&CODE);
        rom
    }

    /// An Atari ST program: the 0x601A header, then its text and a BSS.
    fn atari() -> Vec<u8> {
        let mut prg = vec![0x60, 0x1a];
        for v in [CODE.len() as u32, 0, 0x100, 0] {
            prg.extend_from_slice(&v.to_be_bytes());
        }
        prg.resize(0x1c, 0);
        prg.extend_from_slice(&CODE);
        prg
    }

    /// Ghidra has no loader for these either: each is laid out as our loader reads it, in Ghidra's
    /// own 68000 language with no language of ours, and seeded with our functions.
    #[test]
    fn amiga_atari_and_mega_drive_programs_are_laid_out_in_the_stock_language() {
        let rom = mega_drive();
        let md = deep_input(&rom).expect("a Mega Drive ROM");
        assert_eq!((md.language.as_str(), md.addons.len(), md.version.as_str()), (STOCK_68K, 0, OTHER_VERSION));
        assert_eq!(md.bytes, rom, "a ROM is already laid out at its addresses");
        assert!(md.raw.functions.iter().any(|(a, n)| *a == 0x200 && n == "reset"), "{:?}", md.raw.functions);
        assert!(md.raw.functions.iter().any(|(a, _)| *a == 0x20c), "the routine reset calls: {:?}", md.raw.functions);
        let prg = deep_input(&atari()).expect("an Atari program");
        assert_eq!(prg.language, STOCK_68K);
        assert_eq!(&prg.bytes[..CODE.len()], &CODE, "text at 0");
        assert_eq!(prg.bytes.len(), CODE.len() + 0x100, "the BSS is zeros after it");
        // An ordinary program still goes to Ghidra as it is.
        assert!(deep_input(&[0x60, 0x1a, 0, 0]).is_none(), "a damaged header isn't laid out");
    }
}

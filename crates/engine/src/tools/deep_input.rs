//! What Ghidra is given for a target it has no loader for: a classic Mac application is a resource
//! fork, and Ghidra finds "no load spec" for it, so Deep mode never reached Ghidra for one. Our own
//! loader already lays its `CODE` segments out (segment n at n × 0x10000) and resolves its jump
//! table, so Ghidra gets that image as raw bytes at the same addresses, a 68k language of ours that
//! reads each Toolbox trap as a named operation (stock Ghidra stops at every A-line word), and our
//! functions and cross-segment calls as seeds for its analysis.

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

/// What Ghidra is given instead of the file itself.
pub struct DeepInput {
    pub bytes: Vec<u8>,
    pub language: String,
    pub addons: Vec<Addon>,
    pub raw: RawImport,
    /// Part of the saved analysis's key: the layout's version and a digest of our language.
    pub version: String,
}

/// For a classic Mac application, what Ghidra needs to read it; `None` for anything Ghidra loads
/// by itself.
pub fn deep_input(bytes: &[u8]) -> Option<DeepInput> {
    if !craft_anything_formats::m68k_load::is_mac_application(bytes) {
        return None;
    }
    let img = Image::parse(Arc::from(bytes)).ok()?;
    if img.bin.format != Format::MacResources {
        return None;
    }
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
        raw: RawImport { base: 0, functions, calls: a5_calls(&img, &prog), labels: data_labels(&img) },
        version: format!("{INPUT_VERSION}-{}", digest.get(..12).unwrap_or(&digest)),
    })
}

/// The loader's names for data (a Mac program's low-memory globals), for Ghidra to label.
fn data_labels(img: &Image) -> Vec<(u64, String, u64)> {
    img.bin.symbols.iter().filter(|s| s.kind == craft_anything_formats::SymbolKind::Data && s.defined).map(|s| (s.addr, s.name.clone(), s.size)).collect()
}

/// The sections at their addresses in one image from 0, as our engine reads them.
fn laid_out(img: &Image, bytes: &[u8]) -> Option<Vec<u8>> {
    let end = img.bin.sections.iter().filter(|s| s.file_offset.is_some()).map(|s| s.addr.saturating_add(s.size)).max()?;
    // Segments are 64 KB apart: a few MB at most for a real application.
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
}

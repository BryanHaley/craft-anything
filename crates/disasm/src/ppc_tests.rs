//! The PowerPC decoder against LLVM, and the engine on PowerPC code.
//!
//! The fixtures in `ppc_fixtures/` are our own assembly, assembled and listed with LLVM 23:
//!
//! ```text
//! llvm-mc -triple powerpc-unknown-linux-gnu -mcpu=750 -filetype=obj all32.s -o all32.o
//! llvm-mc -triple powerpc64-unknown-linux-gnu -mcpu=pwr9 -filetype=obj all64.s -o all64.o
//! llvm-mc -triple powerpc64le-unknown-linux-gnu -mcpu=pwr9 -filetype=obj all64.s -o all64le.o
//! llvm-mc -triple powerpc-unknown-linux-gnu -mcpu=750 -filetype=obj edges32.s -o edges32.o
//! llvm-mc -triple powerpc64le-unknown-linux-gnu -mcpu=pwr9 -filetype=obj edges64.s -o edges64.o
//! llvm-objcopy -O binary --only-section=.text X.o X.bin
//! llvm-objdump -d --no-show-raw-insn X.o | grep -E '^\s+[0-9a-f]+:' > X.lst
//! ```
//!
//! `all*.s` are written by hand; `edges*.s` are raw words from a generator sweeping the fields
//! the extended mnemonics depend on. `prog.c` and its builds are described at [`PROGRAMS`].
//!
//! LLVM's text is matched exactly, including its extended mnemonics (it has no option to turn
//! them off for PowerPC). The paired-single instructions aren't in these: LLVM can't assemble or
//! list them, so their test table below was encoded by hand from the Gekko encodings and isn't
//! checked by an external tool.

use super::*;

/// One line of an `llvm-objdump -d --no-show-raw-insn` listing: its address, mnemonic and
/// operands (a branch target's `<label>` left out). LLVM separates the mnemonic from the
/// operands with a tab or a space, depending on the form.
fn listing(text: &str) -> Vec<(u64, String, String)> {
    text.lines()
        .filter_map(|l| {
            let (addr, rest) = l.trim_start().split_once(':')?;
            let addr = u64::from_str_radix(addr.trim(), 16).ok()?;
            let rest = rest.trim();
            let (m, ops) = rest.split_once(['\t', ' ']).unwrap_or((rest, ""));
            let ops = ops.split(" <").next().unwrap_or("").trim();
            Some((addr, m.trim().to_string(), ops.to_string()))
        })
        .collect()
}

/// Decode `bytes` at each address LLVM listed and compare the mnemonic and operand text.
fn compare(bits: u32, big: bool, bytes: &[u8], lst: &str) -> (usize, Vec<String>) {
    let want = listing(lst);
    let mut wrong = Vec::new();
    for (addr, m, ops) in &want {
        let at = usize::try_from(*addr).unwrap();
        let Some(insn) = decode(bits, big, &bytes[at..], *addr, true) else {
            wrong.push(format!("{addr:#x}: {m} {ops} didn't decode"));
            continue;
        };
        if insn.mnemonic != *m || insn.operands != *ops {
            wrong.push(format!("{addr:#x}: ours {:?} {:?}, LLVM {m:?} {ops:?}", insn.mnemonic, insn.operands));
        }
    }
    (want.len(), wrong)
}

fn check(bits: u32, big: bool, bytes: &[u8], lst: &str) {
    let (n, wrong) = compare(bits, big, bytes, lst);
    assert!(n * 4 == bytes.len(), "the listing covers the fixture: {n} instructions for {} bytes", bytes.len());
    assert!(wrong.is_empty(), "{} of {n} differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn ppc32_decodes_as_llvm_lists_it() {
    check(32, true, include_bytes!("ppc_fixtures/all32.bin"), include_str!("ppc_fixtures/all32.lst"));
}

#[test]
fn ppc64_big_endian_decodes_as_llvm_lists_it() {
    check(64, true, include_bytes!("ppc_fixtures/all64.bin"), include_str!("ppc_fixtures/all64.lst"));
}

#[test]
fn ppc64_little_endian_decodes_as_llvm_lists_it() {
    check(64, false, include_bytes!("ppc_fixtures/all64le.bin"), include_str!("ppc_fixtures/all64le.lst"));
}

/// The generated sweeps (`edges32.s`, `edges64.s`) of the fields the extended mnemonics hang on:
/// branch BO/BI/AA/LK/BH, trap TO, rotate and mask fields, SPR numbers, CR logic, `isel`, the
/// 64-bit rotates and compares.
#[test]
fn extended_mnemonics_follow_llvm_across_their_fields() {
    check(32, true, include_bytes!("ppc_fixtures/edges32.bin"), include_str!("ppc_fixtures/edges32.lst"));
    check(64, false, include_bytes!("ppc_fixtures/edges64.bin"), include_str!("ppc_fixtures/edges64.lst"));
}

/// The Gekko paired-single instructions, encoded by hand from their field layout (LLVM can't
/// check these): `(word, mnemonic, operands)` in 32-bit big-endian mode.
const PAIRED: [(u32, &str, &str); 39] = [
    (0xe0230000, "psq_l", "1, 0(3), 0, 0"),
    (0xe044dff8, "psq_l", "2, -8(4), 1, 5"),
    (0xe7e177ff, "psq_lu", "31, 2047(1), 0, 7"),
    (0xf065a010, "psq_st", "3, 16(5), 1, 2"),
    (0xf4811800, "psq_stu", "4, -2048(1), 0, 1"),
    (0x1023200c, "psq_lx", "1, 3, 4, 0, 0"),
    (0x1043274c, "psq_lux", "2, 3, 4, 1, 6"),
    (0x10a0498e, "psq_stx", "5, 0, 9, 0, 3"),
    (0x10c747ce, "psq_stux", "6, 7, 8, 1, 7"),
    (0x10221914, "ps_sum0", "1, 2, 4, 3"),
    (0x10221917, "ps_sum1.", "1, 2, 4, 3"),
    (0x10a601d8, "ps_muls0", "5, 6, 7"),
    (0x10a601da, "ps_muls1", "5, 6, 7"),
    (0x1022191c, "ps_madds0", "1, 2, 4, 3"),
    (0x1022191e, "ps_madds1", "1, 2, 4, 3"),
    (0x10221824, "ps_div", "1, 2, 3"),
    (0x10221828, "ps_sub", "1, 2, 3"),
    (0x1022182b, "ps_add.", "1, 2, 3"),
    (0x1022192e, "ps_sel", "1, 2, 4, 3"),
    (0x10201830, "ps_res", "1, 3"),
    (0x10220132, "ps_mul", "1, 2, 4"),
    (0x10201834, "ps_rsqrte", "1, 3"),
    (0x10221938, "ps_msub", "1, 2, 4, 3"),
    (0x110952fa, "ps_madd", "8, 9, 11, 10"),
    (0x1022193c, "ps_nmsub", "1, 2, 4, 3"),
    (0x1022193e, "ps_nmadd", "1, 2, 4, 3"),
    (0x10021800, "ps_cmpu0", "0, 2, 3"),
    (0x13821840, "ps_cmpo0", "7, 2, 3"),
    (0x10842880, "ps_cmpu1", "1, 4, 5"),
    (0x130428c0, "ps_cmpo1", "6, 4, 5"),
    (0x10201050, "ps_neg", "1, 2"),
    (0x10201090, "ps_mr", "1, 2"),
    (0x10201111, "ps_nabs.", "1, 2"),
    (0x10201210, "ps_abs", "1, 2"),
    (0x10221c20, "ps_merge00", "1, 2, 3"),
    (0x10221c60, "ps_merge01", "1, 2, 3"),
    (0x10221ca0, "ps_merge10", "1, 2, 3"),
    (0x10221ce1, "ps_merge11.", "1, 2, 3"),
    (0x100327ec, "dcbz_l", "3, 4"),
];

#[test]
fn paired_singles_decode_in_32_bit_mode_only() {
    for (w, m, ops) in PAIRED {
        let insn = decode(32, true, &w.to_be_bytes(), 0x8000_0000, true).unwrap_or_else(|| panic!("{w:#010x} {m} didn't decode"));
        assert_eq!((insn.mnemonic.as_str(), insn.operands.as_str()), (m, ops), "{w:#010x}");
        // The same word in a 64-bit mode is AltiVec or nothing, never a paired single.
        if let Some(other) = decode(64, true, &w.to_be_bytes(), 0, true) {
            assert!(!other.mnemonic.starts_with("ps") && other.mnemonic != "dcbz_l", "{w:#010x} is {} in 64-bit mode", other.mnemonic);
        }
    }
}

#[test]
fn paired_single_updates_and_compares_write_what_they_change() {
    let at = |w: u32| decode(32, true, &w.to_be_bytes(), 0, false).unwrap();
    let lu = at(0xe7e177ff);
    assert_eq!(lu.kind, Kind::Load);
    assert!(lu.writes.iter().any(|r| r == "f31") && lu.writes.iter().any(|r| r == "r1"), "psq_lu writes frD and rA: {:?}", lu.writes);
    let st = at(0xf065a010);
    assert_eq!(st.kind, Kind::Store);
    assert!(st.reads.iter().any(|r| r == "f3") && st.writes.is_empty(), "psq_st reads its source: {:?}", st);
    let cmp = at(0x13821840);
    assert!(cmp.writes.iter().any(|r| r == "cr7"), "ps_cmpo0 7, … writes cr7: {:?}", cmp.writes);
}

fn flow_at(bits: u32, w: u32, addr: u64) -> Insn {
    decode(bits, true, &w.to_be_bytes(), addr, true).unwrap_or_else(|| panic!("{w:#010x} didn't decode"))
}

#[test]
fn branches_have_the_flow_their_bo_and_link_bits_give() {
    let at = |w: u32| flow_at(32, w, 0x1000);
    assert_eq!(at(0x4800_0010).flow, Flow::Jump { target: 0x1010 }, "b");
    assert_eq!(at(0x4800_0011).flow, Flow::Call { target: 0x1010 }, "bl");
    assert_eq!(at(0x4800_0102).flow, Flow::Jump { target: 0x100 }, "ba is absolute");
    assert_eq!(at(0x4bff_fff0).flow, Flow::Jump { target: 0xff0 }, "b backwards");
    assert_eq!(at(0x4e80_0020).flow, Flow::Return, "blr");
    assert_eq!(at(0x4e80_0420).flow, Flow::IndirectJump { slot: None }, "bctr");
    assert_eq!(at(0x4e80_0421).flow, Flow::IndirectCall { slot: None }, "bctrl");
    assert_eq!(at(0x4e80_0021).flow, Flow::IndirectCall { slot: None }, "blrl");
    let beq = at(0x4182_0008);
    assert_eq!((beq.flow, beq.cond), (Flow::Cond { target: 0x1008 }, Some(Cond::Eq)), "beq");
    assert_eq!(at(0x4082_0008).cond, Some(Cond::Ne), "bne");
    assert_eq!(at(0x4180_0008).cond, Some(Cond::Lt), "blt");
    assert_eq!(at(0x4081_0008).cond, Some(Cond::Le), "ble");
    assert_eq!(at(0x4199_0008).cond, Some(Cond::Gt), "bgt cr6");
    let bdnz = at(0x4200_0008);
    assert_eq!((bdnz.flow, bdnz.cond), (Flow::Cond { target: 0x1008 }, Some(Cond::RegNonZero("ctr".into()))), "bdnz");
    assert!(bdnz.writes.iter().any(|r| r == "ctr"), "bdnz decrements ctr");
    assert_eq!(at(0x4240_0008).cond, Some(Cond::RegZero("ctr".into())), "bdz");
    // `bc 20, …` is a branch always.
    assert_eq!(at(0x4280_0008).flow, Flow::Jump { target: 0x1008 }, "bc 20, 0");
    // A conditional return falls through when not taken and says when it leaves.
    let beqlr = at(0x4d82_0020);
    assert_eq!((beqlr.flow, beqlr.cond), (Flow::Next, Some(Cond::Eq)), "beqlr");
    // `bcl 20, 31, .+4` reads the program counter; it isn't a call.
    let pic = at(0x429f_0005);
    assert_eq!((pic.flow, pic.kind), (Flow::Next, Kind::Adr), "bcl 20, 31, .+4");
    assert_eq!(at(0x7fe0_0008).flow, Flow::Stop, "trap");
    assert_eq!(at(0x0c00_0000).flow, Flow::Next, "a conditional trap (twi 0) can fall through");
}

#[test]
fn branch_targets_wrap_in_the_32_bit_address_space() {
    assert_eq!(flow_at(32, 0x4bff_fff0, 0).flow, Flow::Jump { target: 0xffff_fff0 }, "32-bit");
    assert_eq!(flow_at(64, 0x4bff_fff0, 0).flow, Flow::Jump { target: 0xffff_ffff_ffff_fff0 }, "64-bit");
}

/// Every primary opcode with many patterns in the other bits, and random words, in each mode:
/// nothing panics, whatever decodes is four bytes and has text, and a short buffer is `None`.
#[test]
fn hostile_words_decode_or_refuse_without_panicking() {
    let patterns = [
        0,
        0x03ff_ffff,
        0x0155_5555,
        0x02aa_aaaa,
        0x0000_0001,
        0x0000_07fe,
        0x0000_ffff,
        0x03ff_0000,
        0x001f_f800,
        0x0000_f801,
        0x03e0_0000,
        0x0010_0000,
        0x0000_0400,
        0x0000_0002,
    ];
    let mut words: Vec<u32> = Vec::new();
    for op in 0..64u32 {
        for p in patterns {
            words.push(op << 26 | p);
        }
        // Each extended-opcode value of the X-, XO-, A- and VA-forms, other fields mixed.
        for xo in 0..1024u32 {
            words.push(op << 26 | 0x0043_2000 | xo << 1);
            words.push(op << 26 | 0x0043_2001 | xo << 1);
        }
        for xo in 0..64u32 {
            words.push(op << 26 | 0x0043_2140 | xo);
        }
    }
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..200_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        words.push((x >> 16) as u32);
    }
    for (bits, big) in [(32, true), (64, true), (64, false)] {
        for &w in &words {
            let bytes = if big { w.to_be_bytes() } else { w.to_le_bytes() };
            for fmt in [true, false] {
                if let Some(insn) = decode(bits, big, &bytes, 0xffff_fffc, fmt) {
                    assert_eq!(insn.len, 4);
                    assert!(!fmt || !insn.mnemonic.is_empty(), "{w:#010x} has a mnemonic");
                }
            }
            for n in 0..4 {
                assert!(decode(bits, big, &bytes[..n], 0, true).is_none(), "{n} bytes are too few");
            }
        }
    }
}

/// `prog.c`, our own program, built for each PowerPC target (in `ppc_fixtures/`, with LLVM's
/// listing of each):
///
/// ```text
/// clang --target=$T-unknown-linux-gnu $ABI -O2 -ffreestanding -fno-builtin -fno-pic -c prog.c -o $T.o
/// ld.lld -m $M -static -e _start $T.o -o prog-$T.elf
/// llvm-objdump -d --no-show-raw-insn prog-$T.elf > prog-$T.lst
/// ```
///
/// for `T`/`M` = `powerpc`/`elf32ppc`, `powerpc64`/`elf64ppc` with `ABI` = `-mabi=elfv2` (big-endian
/// ELFv2) and `powerpc64le`/`elf64lppc`; and `prog-powerpc64-elfv1.elf`, target `powerpc64` with
/// `-mabi=elfv1`, whose symbols and entry point are `.opd` descriptors. ld.lld doesn't link ELFv1
/// calls (its `bl`s go to the descriptors), so that one is only checked for finding the functions.
const PROGRAMS: [(&str, u32, bool, &[u8], &str); 3] = [
    ("powerpc", 32, true, include_bytes!("ppc_fixtures/prog-powerpc.elf"), include_str!("ppc_fixtures/prog-powerpc.lst")),
    ("powerpc64", 64, true, include_bytes!("ppc_fixtures/prog-powerpc64.elf"), include_str!("ppc_fixtures/prog-powerpc64.lst")),
    ("powerpc64le", 64, false, include_bytes!("ppc_fixtures/prog-powerpc64le.elf"), include_str!("ppc_fixtures/prog-powerpc64le.lst")),
];

const PROGRAM_FUNCTIONS: [&str; 7] = ["length", "classify", "mix", "sum_table", "bits", "apply", "_start"];

fn image(bytes: &[u8]) -> crate::image::Image {
    crate::image::Image::parse(std::sync::Arc::from(bytes)).unwrap()
}

#[test]
fn compiled_programs_decode_as_llvm_lists_them() {
    for (name, bits, big, elf, lst) in PROGRAMS {
        let img = image(elf);
        let mut n = 0;
        let mut wrong = Vec::new();
        for (addr, m, ops) in listing(lst) {
            let Some(bytes) = img.read(addr, 4) else { continue };
            n += 1;
            match decode(bits, big, bytes, addr, true) {
                Some(i) if i.mnemonic == m && i.operands == ops => {}
                Some(i) => wrong.push(format!("{addr:#x}: ours {:?} {:?}, LLVM {m:?} {ops:?}", i.mnemonic, i.operands)),
                None => wrong.push(format!("{addr:#x}: {m} {ops} didn't decode")),
            }
        }
        assert!(n > 80, "{name}: the listing has the program's code ({n} instructions)");
        assert!(wrong.is_empty(), "{name}: {} of {n} differ:\n{}", wrong.len(), wrong.join("\n"));
    }
}

#[test]
fn analysis_finds_each_compiled_function_by_its_symbol() {
    use crate::program::{Limits, Program};
    for (name, _, _, elf, _) in PROGRAMS {
        let img = image(elf);
        let p = Program::analyze(&img, &Limits::default(), &crate::NoControl).unwrap();
        found_by_symbol(name, &img, &p);
        // `_start` calls the others directly, and `apply` through CTR.
        let start = p.function_by_name("_start").unwrap();
        for callee in ["length", "classify", "mix", "sum_table", "bits", "apply"] {
            let entry = p.function_by_name(callee).unwrap().entry;
            assert!(start.calls.iter().any(|c| c.target == Some(entry)), "{name}: _start calls {callee}");
        }
        let apply = p.function_by_name("apply").unwrap();
        assert!(apply.calls.iter().any(|c| c.indirect), "{name}: apply calls through a pointer");
        // The loops are blocks of their own.
        assert!(p.function_by_name("length").unwrap().blocks.len() >= 2, "{name}: length's loop is a block");
    }
}

/// Each of the program's functions is found, named by its symbol, starting in code, and nothing
/// else is: no duplicate at an ELFv2 local entry or inside a prologue.
fn found_by_symbol(name: &str, img: &crate::image::Image, p: &crate::program::Program) {
    for f in PROGRAM_FUNCTIONS {
        let found = p
            .function_by_name(f)
            .unwrap_or_else(|| panic!("{name}: {f} not found among {:?}", p.functions.values().map(|f| (&f.name, f.entry)).collect::<Vec<_>>()));
        assert!(img.is_exec(found.entry), "{name}: {f} starts in code, not in a descriptor");
        assert!(!found.blocks.is_empty() && found.returns, "{name}: {f} has blocks and returns");
        assert!(found.blocks.iter().all(|b| img.is_exec(b.start) && b.end > b.start), "{name}: {f}'s blocks are code");
    }
    // Nothing but the program's own functions: no duplicate at an ELFv2 local entry or
    // inside a prologue.
    let extra: Vec<_> = p.functions.values().filter(|f| !PROGRAM_FUNCTIONS.contains(&f.name.as_str())).map(|f| (&f.name, f.entry)).collect();
    assert!(extra.is_empty(), "{name}: functions beyond the program's: {extra:?}");
}

/// ELFv1 names functions by descriptors in `.opd`: the analysis starts each at the code its
/// descriptor points to.
#[test]
fn elfv1_descriptors_lead_to_the_code() {
    use crate::program::{Limits, Program};
    let img = image(include_bytes!("ppc_fixtures/prog-powerpc64-elfv1.elf"));
    let opd = img.bin.sections.iter().find(|s| s.name == ".opd").expect("an ELFv1 program has .opd");
    let start = img.bin.symbols.iter().find(|s| s.name == "_start").unwrap();
    assert!(start.addr >= opd.addr && start.addr < opd.addr + opd.size, "the symbol is a descriptor");
    let p = Program::analyze(&img, &Limits::default(), &crate::NoControl).unwrap();
    found_by_symbol("powerpc64 ELFv1", &img, &p);
    assert_eq!(p.function_by_name("_start").unwrap().discovered_by, "entry_point", "the entry point is a descriptor too");
}

/// `counter = total` stores through an address built from two halves (`lis`/`stw` in 32-bit
/// code, a TOC-relative `addis`/`stw` in 64-bit): the store refers to `counter`.
#[test]
fn stores_to_globals_refer_to_them() {
    use crate::program::{Limits, Program};
    for (name, _, _, elf, _) in PROGRAMS {
        let img = image(elf);
        let p = Program::analyze(&img, &Limits::default(), &crate::NoControl).unwrap();
        let counter = img.bin.symbols.iter().find(|s| s.name == "counter").unwrap().addr;
        let start = p.function_by_name("_start").unwrap();
        let refs = p.xrefs_to.get(&counter).map(Vec::as_slice).unwrap_or_default();
        assert!(refs.iter().any(|x| start.contains(x.from)), "{name}: _start refers to counter at {counter:#x}");
    }
}

/// `lis` and the instruction that completes it build an address the tracker follows: `addi`,
/// `ori`, a load or store; `mtctr` of a built address makes `bctrl` a direct call; a call
/// forgets the volatile registers.
#[test]
fn built_addresses_are_followed() {
    use crate::decode::{ArmConsts, Mode};
    let run = |mode: Mode, words: &[u32]| {
        let mut c = ArmConsts::for_mode(mode);
        let big = mode.big_endian();
        let bits = if mode == Mode::Ppc32 { 32 } else { 64 };
        words
            .iter()
            .enumerate()
            .map(|(k, w)| {
                let bytes = if big { w.to_be_bytes() } else { w.to_le_bytes() };
                let mut i = decode(bits, big, &bytes, 0x1000 + 4 * k as u64, false).unwrap();
                c.apply(&mut i);
                i
            })
            .collect::<Vec<_>>()
    };
    for mode in [Mode::Ppc32, Mode::Ppc64, Mode::Ppc64El] {
        // lis r9, 0x1002 ; addi r9, r9, -16 ; lwz r3, 8(r9) ; ori r4, r9, 0x4 ; stw r3, 0(r4)
        let got = run(mode, &[0x3d20_1002, 0x3929_fff0, 0x8069_0008, 0x6124_0004, 0x9064_0000]);
        assert_eq!(got[1].refs, [0x1001_fff0], "{mode:?}: addi completes lis (a negative low half borrows)");
        assert_eq!(got[2].refs, [0x1001_fff8], "{mode:?}: lwz through the built address");
        assert_eq!(got[3].refs, [0x1001_fff4], "{mode:?}: ori completes it too");
        assert_eq!(got[4].refs, [0x1001_fff4], "{mode:?}: stw through it");
        // lis r12, 0x1001 ; addi r12, r12, 0x200 ; mtctr r12 ; bctrl ; lwz r3, 0(r12)
        let got = run(mode, &[0x3d80_1001, 0x398c_0200, 0x7d89_03a6, 0x4e80_0421, 0x806c_0000]);
        assert_eq!(got[3].flow, Flow::Call { target: 0x1001_0200 }, "{mode:?}: bctrl to a known CTR");
        assert!(got[4].refs.is_empty(), "{mode:?}: the call changed r12");
    }
    // In 32-bit code an address wraps at 4 GiB: lis r9, 0 ; addi r9, r9, -4 is 0xfffffffc.
    let got = run(Mode::Ppc32, &[0x3d20_0000, 0x3929_fffc, 0x8069_0000]);
    assert_eq!(got[2].refs, [0xffff_fffc]);
}

/// The compiled programs lift to pseudo-C: calls by name (ELFv2's to the global entry), arguments
/// in r3 and up, the stack frame and TOC bookkeeping left out, the store to `counter` by name.
#[test]
fn compiled_programs_lift_to_pseudo_c() {
    use crate::program::{Limits, Program};
    for (name, _, _, elf, _) in PROGRAMS {
        let img = image(elf);
        let p = Program::analyze(&img, &Limits::default(), &crate::NoControl).unwrap();
        for f in p.functions.values() {
            let code = crate::pseudo::lift(&img, &p, f, &|_| None);
            let text = &code.text;
            let frame = |l: &str| ["r1 ", "r2 ", "lr ", "r0 = lr"].iter().any(|p| l.trim_start().starts_with(p));
            assert!(
                !text.lines().any(frame),
                "{name} {}: frame and TOC set-up are hidden:
{text}",
                f.name
            );
            if name != "powerpc64le" {
                // The little-endian build's float code is VSX, which the lifter shows as assembly.
                assert!(
                    code.asm_fallbacks <= 1,
                    "{name} {}: {} instructions left as assembly:
{text}",
                    f.name,
                    code.asm_fallbacks
                );
            }
        }
        let start = crate::pseudo::lift(&img, &p, p.function_by_name("_start").unwrap(), &|_| None).text;
        for want in ["length(\"hello, powerpc\")", "classify(3)", "sum_table(", "apply(", "counter = "] {
            assert!(
                start.contains(want),
                "{name}: _start shows {want}:
{start}"
            );
        }
        assert!(
            !start.contains("sub_"),
            "{name}: every call is by name:
{start}"
        );
        let apply = crate::pseudo::lift(&img, &p, p.function_by_name("apply").unwrap(), &|_| None);
        assert!(apply.signature.contains("r3") && apply.signature.contains("r4"), "{name}: apply takes r3 and r4: {}", apply.signature);
    }
}

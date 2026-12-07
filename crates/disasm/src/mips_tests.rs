//! The fixtures in `mips_fixtures/` are our own assembly, built by `mips_fixtures/build.sh`:
//!
//! ```text
//! llvm-mc -triple <triple> -mcpu=<cpu> -filetype=obj <name>.s -o <out>.o
//! llvm-objcopy -O binary --only-section=.text <out>.o <out>.bin
//! llvm-objdump -d -z --no-show-raw-insn <out>.o > <out>.lst
//! ```
//!
//! with `all32.s` as `mips-unknown-linux-gnu`/`mipsel-unknown-linux-gnu` and `-mcpu=mips32r2`
//! (all32be, all32el), `mips1.s` as `mipsel-unknown-linux-gnu -mcpu=mips1` (mips1el, the
//! PlayStation's R3000), and `all64.s` as `mips64-unknown-linux-gnu`/`mips64el-unknown-linux-gnu`
//! with `-mcpu=mips64r2` (all64be, all64el), from LLVM 23's `C:\msys64\mingw64\bin`.
//! `llvm-objdump` has no `no-aliases` option for MIPS, so the decoder prints LLVM's aliases;
//! LLVM numbers most registers (`$4`), so the comparison names them first (`$a0`, or `$a4` for
//! `$8` in the 64-bit listings). `-z` keeps runs of `nop` (all zero) in the listing.

use super::*;
use crate::decode::{ArmConsts, Mode};

/// One line of `llvm-objdump -d`: its offset, mnemonic and operands (a `<label>` left out).
fn listing(text: &str) -> Vec<(u64, String, String)> {
    text.lines()
        .filter_map(|l| {
            // Instruction lines are indented; the header names the file (which may have a drive letter).
            let (addr, rest) = l.strip_prefix(char::is_whitespace)?.trim_start().split_once(':')?;
            let addr = u64::from_str_radix(addr.trim(), 16).ok()?;
            let rest = rest.trim();
            let rest = rest.split(" <").next().unwrap_or("").trim();
            let (m, ops) = rest.split_once(['\t', ' ']).unwrap_or((rest, ""));
            Some((addr, m.trim().to_string(), ops.trim().to_string()))
        })
        .collect()
}

/// LLVM's operand text with general registers by name. The coprocessor register of a `mfc0`,
/// `cfc1`, `mtc2` and the like, and a COP2 load's register, are numbers in both.
fn named(mnemonic: &str, ops: &str, n64: bool) -> String {
    let cop = match mnemonic {
        "mfc0" | "mtc0" | "dmfc0" | "dmtc0" | "cfc1" | "ctc1" | "mfc2" | "mtc2" | "dmfc2" | "dmtc2" | "cfc2" | "ctc2" | "rdhwr" => Some(1),
        "lwc2" | "swc2" | "ldc2" | "sdc2" => Some(0),
        _ => None,
    };
    let names = if n64 { &N64 } else { &O32 };
    ops.split(", ")
        .enumerate()
        .map(|(k, op)| {
            if cop == Some(k) {
                return op.to_string();
            }
            let mut out = String::new();
            let mut rest = op;
            while let Some(p) = rest.find('$') {
                out.push_str(&rest[..=p]);
                rest = &rest[p + 1..];
                let digits = rest.chars().take_while(char::is_ascii_digit).count();
                match rest[..digits].parse::<usize>().ok().and_then(|n| names.get(n)) {
                    Some(name) => out.push_str(name),
                    None => out.push_str(&rest[..digits]),
                }
                rest = &rest[digits..];
            }
            out.push_str(rest);
            out
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Decode `bytes` at each address LLVM listed and compare the mnemonic and operand text.
fn compare(bits: u32, big: bool, bytes: &[u8], lst: &str) -> (usize, Vec<String>) {
    let want = listing(lst);
    assert!(want.len() > 40, "the listing parsed: {} lines", want.len());
    let mut wrong = Vec::new();
    for (addr, m, ops) in &want {
        let at = usize::try_from(*addr).unwrap();
        let Some(insn) = decode(bits, big, &bytes[at..], *addr, true) else {
            wrong.push(format!("{addr:#x}: {m} {ops} didn't decode"));
            continue;
        };
        let ops = named(m, ops, bits == 64);
        if insn.mnemonic != *m || insn.operands != ops {
            wrong.push(format!("{addr:#x}: ours {:?} {:?}, LLVM {m:?} {ops:?}", insn.mnemonic, insn.operands));
        }
    }
    (want.len(), wrong)
}

fn check(bits: u32, big: bool, bytes: &[u8], lst: &str) {
    let (n, wrong) = compare(bits, big, bytes, lst);
    assert!(wrong.is_empty(), "{} of {n} differ:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(bytes.len(), n * 4, "every word was listed");
}

#[test]
fn mips32_decodes_as_llvm_lists_it_big_endian() {
    check(32, true, include_bytes!("mips_fixtures/all32be.bin"), include_str!("mips_fixtures/all32be.lst"));
}

#[test]
fn mips32_decodes_as_llvm_lists_it_little_endian() {
    check(32, false, include_bytes!("mips_fixtures/all32el.bin"), include_str!("mips_fixtures/all32el.lst"));
}

#[test]
fn r3000_code_decodes_as_llvm_lists_it() {
    check(32, false, include_bytes!("mips_fixtures/mips1el.bin"), include_str!("mips_fixtures/mips1el.lst"));
}

#[test]
fn mips64_decodes_as_llvm_lists_it_big_endian() {
    check(64, true, include_bytes!("mips_fixtures/all64be.bin"), include_str!("mips_fixtures/all64be.lst"));
}

#[test]
fn mips64_decodes_as_llvm_lists_it_little_endian() {
    check(64, false, include_bytes!("mips_fixtures/all64el.bin"), include_str!("mips_fixtures/all64el.lst"));
}

/// Against any listing: CRAFT_ANYTHING_MIPS_BIN names raw code (a `.text` copied out with
/// llvm-objcopy, at address 0), CRAFT_ANYTHING_MIPS_LST its `llvm-objdump -d -z
/// --no-show-raw-insn` listing and CRAFT_ANYTHING_MIPS_MODE `mips`, `mipsel`, `mips64` or
/// `mips64el`. Prints how many words decode the same, where one side refuses a word the other
/// reads, and the differences.
#[test]
#[ignore = "needs MIPS code and LLVM's listing of it; set CRAFT_ANYTHING_MIPS_BIN, _LST and _MODE"]
fn live_mips_listing() {
    let bytes = std::fs::read(std::env::var("CRAFT_ANYTHING_MIPS_BIN").expect("CRAFT_ANYTHING_MIPS_BIN")).unwrap();
    let lst = std::fs::read_to_string(std::env::var("CRAFT_ANYTHING_MIPS_LST").expect("CRAFT_ANYTHING_MIPS_LST")).unwrap();
    let mode = std::env::var("CRAFT_ANYTHING_MIPS_MODE").expect("CRAFT_ANYTHING_MIPS_MODE");
    let (bits, big) = match mode.as_str() {
        "mips" => (32, true),
        "mipsel" => (32, false),
        "mips64" => (64, true),
        _ => (64, false),
    };
    let (mut same, mut only_ours, mut only_llvm, mut wrong) = (0usize, Vec::new(), Vec::new(), Vec::new());
    let want = listing(&lst);
    for (addr, m, ops) in &want {
        let Some(code) = bytes.get(usize::try_from(*addr).unwrap()..) else { continue };
        let ours = decode(bits, big, code, *addr, true);
        let llvm_refused = m == "<unknown>" || m.starts_with('.');
        match (ours, llvm_refused) {
            (None, true) => same += 1,
            (Some(i), true) => only_ours.push(format!("{addr:#x}: ours {} {}", i.mnemonic, i.operands)),
            (None, false) => only_llvm.push(format!("{addr:#x}: LLVM {m} {ops}")),
            (Some(i), false) => {
                let ops = named(m, ops, bits == 64);
                if i.mnemonic == *m && i.operands == ops {
                    same += 1;
                } else {
                    wrong.push(format!("{addr:#x}: ours {:?} {:?}, LLVM {m:?} {ops:?}", i.mnemonic, i.operands));
                }
            }
        }
    }
    for (title, v) in [("decoded differently", &wrong), ("only LLVM decodes", &only_llvm), ("only ours decodes", &only_ours)] {
        println!("{} {title}", v.len());
        for w in v.iter().take(200_000) {
            println!("  {w}");
        }
    }
    println!("{same} of {} words the same as LLVM's listing", want.len());
}

/// Instructions LLVM's assembler won't take (COP2's control moves and branches, MIPS IV's
/// `prefx`, `rdhwr` outside its `.set` block), decoded as the architecture defines them.
#[test]
fn instructions_llvm_cannot_assemble_decode_by_their_encoding() {
    let text = |w: u32| decode(32, true, &w.to_be_bytes(), 0x1000, true).map(|i| i.text());
    assert_eq!(text(0x4842_2800).as_deref(), Some("cfc2 $v0, $5"));
    assert_eq!(text(0x48c2_2800).as_deref(), Some("ctc2 $v0, $5"));
    let bc2t = decode(32, true, &0x4901_ffffu32.to_be_bytes(), 0x1000, true).unwrap();
    assert_eq!(bc2t.flow, Flow::Cond { target: 0x1000 });
    assert_eq!(delay_slot(true, &0x4903_0001u32.to_be_bytes()), Some(true), "bc2tl is likely");
    assert_eq!(text(0x4ca4_180f).as_deref(), Some("prefx 0x3, $a0($a1)"));
    assert_eq!(text(0x7c03_e83b).as_deref(), Some("rdhwr $v1, $29"));
    assert_eq!(text(0x4a12_3456).as_deref(), Some("c2 0x123456"));
}

/// Flow, conditions and registers: the jump region, returns and indirect jumps and calls, a
/// two-register compare, a compare with zero, a call that writes `ra`, a likely branch that
/// always branches, the FPU flag a branch reads, and `$zero` that is never read or written.
#[test]
fn flow_conditions_and_registers() {
    let d = |w: u32, at: u64| decode(32, true, &w.to_be_bytes(), at, false).unwrap();
    // j 0x0123458 from the 0x8000_0000 region stays in it.
    assert_eq!(d(0x0804_8d16, 0x8000_1000).flow, Flow::Jump { target: 0x8012_3458 });
    let jal = d(0x0c04_8d16, 0x8000_1000);
    assert_eq!(jal.flow, Flow::Call { target: 0x8012_3458 });
    assert_eq!(jal.writes, ["ra"]);
    assert_eq!(d(0x03e0_0008, 0).flow, Flow::Return);
    assert_eq!(d(0x0320_0008, 0).flow, Flow::IndirectJump { slot: None });
    let jalr = d(0x0320_f809, 0);
    assert_eq!(jalr.flow, Flow::IndirectCall { slot: None });
    assert_eq!((jalr.reads.as_slice(), jalr.writes.as_slice()), (&["t9".to_string()][..], &["ra".to_string()][..]));
    // beq a0, a1, back to itself; bnez a0; blez a0.
    let beq = d(0x1085_ffff, 0x100);
    assert_eq!((beq.flow, beq.cond), (Flow::Cond { target: 0x100 }, Some(Cond::Eq)));
    assert_eq!(d(0x1480_0001, 0x100).cond, Some(Cond::RegNonZero("a0".into())));
    let blez = d(0x1880_0001, 0x100);
    assert_eq!((blez.cond, blez.reads.as_slice()), (Some(Cond::Le), &["a0".to_string()][..]));
    assert_eq!(d(0x1000_0001, 0x100).flow, Flow::Jump { target: 0x108 }, "b");
    assert_eq!(d(0x5000_0001, 0x100).flow, Flow::Jump { target: 0x108 }, "beql zero, zero");
    assert_eq!(d(0x0411_0001, 0x100).flow, Flow::Call { target: 0x108 }, "bal");
    let bc1t = d(0x4501_0001, 0x100);
    assert_eq!((bc1t.cond, bc1t.reads.as_slice()), (Some(Cond::RegNonZero("fcc0".into())), &["fcc0".to_string()][..]));
    assert_eq!(d(0x4602_0034, 0).writes, ["fcc0"], "c.olt.s sets the flag");
    // break stops; syscall and eret don't continue as calls.
    assert_eq!(d(0x0000_000d, 0).flow, Flow::Stop);
    assert_eq!(d(0x0000_000c, 0).flow, Flow::Next);
    assert_eq!(d(0x4200_0018, 0).flow, Flow::Return);
    // addu zero, a0, a1 writes nothing; or a0, zero, a1 reads only a1.
    assert!(d(0x0085_0021, 0).writes.is_empty());
    assert_eq!(d(0x0005_2025, 0).reads, ["a1"]);
    // mult writes hi and lo, mflo reads lo.
    assert_eq!(d(0x0085_0018, 0).writes, ["hi", "lo"]);
    assert_eq!(d(0x0000_1012, 0).reads, ["lo"]);
    // 64-bit code names $8 a4; 32-bit code names it t0.
    assert_eq!(decode(64, true, &0x0100_0008u32.to_be_bytes(), 0, false).unwrap().reads, ["a4"]);
    assert_eq!(d(0x0100_0008, 0).reads, ["t0"]);
}

/// The delay slots: branches and jumps have one, likely branches a conditional one, `eret`,
/// `syscall` and `break` none.
#[test]
fn which_instructions_have_delay_slots() {
    let s = |w: u32| delay_slot(true, &w.to_be_bytes());
    for w in [0x1085_ffffu32, 0x0804_8d16, 0x0c04_8d16, 0x03e0_0008, 0x0320_f809, 0x0411_0001, 0x4501_0001, 0x0480_0001] {
        assert_eq!(s(w), Some(false), "{w:#010x}");
    }
    for w in [0x5085_ffffu32, 0x5480_0001, 0x5880_0001, 0x5c80_0001, 0x0482_0001, 0x0493_0001, 0x4503_0001] {
        assert_eq!(s(w), Some(true), "{w:#010x}");
    }
    for w in [0x4200_0018u32, 0x0000_000c, 0x0000_000d, 0x0000_0000, 0x8fbf_001c] {
        assert_eq!(s(w), None, "{w:#010x}");
    }
    assert_eq!(delay_slot(true, &[0x10, 0x85]), None, "a cut-off word");
}

fn run(mode: Mode, words: &[u32], base: u64) -> Vec<Insn> {
    let mut c = ArmConsts::for_mode(mode);
    words
        .iter()
        .enumerate()
        .map(|(k, w)| {
            let at = base + 4 * k as u64;
            let bytes = if mode.big_endian() { w.to_be_bytes() } else { w.to_le_bytes() };
            let mut i = crate::decode::decode(mode, &bytes, at, true).unwrap();
            c.apply(&mut i);
            i
        })
        .collect()
}

/// `%hi`/`%lo` pairs: `lui` then `addiu` (even in a call's delay slot, where the string address
/// for `puts` is completed), `ori`, a load's offset, and a call through a register loaded from a
/// slot. The call forgets the argument registers only after its slot ran.
#[test]
fn hi_lo_pairs_resolve_to_addresses() {
    // lui a0, 0x8002; jal 0x80010100; addiu a0, a0, 0x1234 (the slot); lui v0, 0x8003;
    // ori v0, v0, 0x10; lw t9, -0x10(v0); jalr t9; nop
    let v = run(Mode::Mips32El, &[0x3c04_8002, 0x0c00_4040, 0x2484_1234, 0x3c02_8003, 0x3442_0010, 0x8c59_fff0, 0x0320_f809, 0], 0x8001_0000);
    assert_eq!(v[2].refs, [0x8002_1234], "the slot completes a0 before the call changes it");
    assert_eq!(v[4].refs, [0x8003_0010]);
    assert_eq!(v[5].refs, [0x8003_0000]);
    assert_eq!(v[6].flow, Flow::IndirectCall { slot: Some(0x8003_0000) });
    // A negative %lo borrows from %hi: lui at, 0x8002; lw a0, -0x7ff0(at).
    let v = run(Mode::Mips32, &[0x3c01_8002, 0x8c24_8010], 0x1000);
    assert_eq!(v[1].refs, [0x8001_8010]);
    // lui t9, 0x1; addiu t9, t9, 0x200; jalr t9 calls 0x10200.
    let v = run(Mode::Mips64, &[0x3c19_0001, 0x2739_0200, 0x0320_f809], 0);
    assert_eq!(v[2].flow, Flow::Call { target: 0x10200 });
    // After a call and its slot, a0 is no longer known; s0 still is.
    let mut c = ArmConsts::for_mode(Mode::Mips32);
    for w in [0x3c04_0040u32, 0x3c10_0040, 0x0c00_0000, 0] {
        let mut i = crate::decode::decode(Mode::Mips32, &w.to_be_bytes(), 0, false).unwrap();
        c.apply(&mut i);
        if w == 0x0c00_0000 {
            assert_eq!(c.value("a0"), Some(0x0040_0000), "the slot still sees a0");
        }
    }
    assert_eq!(c.value("a0"), None);
    assert_eq!(c.value("s0"), Some(0x0040_0000));
    assert_eq!(c.value("zero"), None);
}

/// Hostile bytes: every high half with a spread of low halves, and a long run of pseudo-random
/// words, in both byte orders and widths, decode or give None without panicking.
#[test]
fn every_encoding_decodes_or_is_refused_without_panicking() {
    let lows = [0x0000u16, 0x0001, 0x003f, 0x07ff, 0x0800, 0x7fff, 0x8000, 0xffc0, 0xffff, 0x5a5a, 0xa5a5, 0x1234];
    for bits in [32u32, 64] {
        for big in [true, false] {
            let mut n = 0usize;
            for hi in 0..=u16::MAX {
                for lo in lows {
                    let w = (u32::from(hi) << 16) | u32::from(lo);
                    let bytes = if big { w.to_be_bytes() } else { w.to_le_bytes() };
                    if let Some(i) = decode(bits, big, &bytes, u64::MAX - 3, true) {
                        assert_eq!(i.len, 4);
                        n += 1;
                    }
                    let _ = delay_slot(big, &bytes);
                }
            }
            assert!(n > 100_000, "most of the space decodes: {n}");
            let mut v: u32 = 0x9e37_79b9;
            for _ in 0..300_000 {
                v ^= v << 13;
                v ^= v >> 17;
                v ^= v << 5;
                let _ = decode(bits, big, &v.to_be_bytes(), 0xffff_fffc, true);
            }
            assert!(decode(bits, big, &[0, 0, 0], 0, true).is_none(), "a cut-off word");
            assert!(decode(bits, big, &[], 0, true).is_none());
        }
    }
}

/// Load a real program from the fixtures and LLVM's listing of it, and check every listed
/// instruction decodes the same. Returns the image and the number of instructions compared.
fn real_program(elf: &'static [u8], lst: &str) -> (crate::Image, usize) {
    let img = crate::Image::parse(std::sync::Arc::from(elf)).unwrap();
    let n64 = matches!(img.mode, Some(Mode::Mips64 | Mode::Mips64El));
    let want = listing(lst);
    let mut wrong = Vec::new();
    for (addr, m, ops) in &want {
        match img.decode(*addr, true) {
            Some(i) if i.mnemonic == *m && i.operands == named(m, ops, n64) => {}
            Some(i) => wrong.push(format!("{addr:#x}: ours {} {}, LLVM {m} {ops}", i.mnemonic, i.operands)),
            None => wrong.push(format!("{addr:#x}: {m} {ops} didn't decode")),
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), want.len(), wrong.join("\n"));
    (img, want.len())
}

/// A real program (`mips_fixtures/prog.c`, our own, compiled and linked by `build.sh` with
/// nothing else) in each byte order and width: every instruction LLVM lists decodes the same;
/// the analysis finds each function the symbol table names; every branch's delay slot is in the
/// branch's block, which ends after it; the switch is read from its table (4- or 8-byte entries,
/// big- or little-endian, its address built over five instructions in 64-bit code); and the
/// lifted `main` passes "hello" to `put_str`, which the call's delay slot sets.
#[test]
fn real_programs_analyse_with_delay_slots_in_their_blocks() {
    for (elf, lst) in [
        (&include_bytes!("mips_fixtures/prog_mips.elf")[..], include_str!("mips_fixtures/prog_mips.lst")),
        (&include_bytes!("mips_fixtures/prog_mipsel.elf")[..], include_str!("mips_fixtures/prog_mipsel.lst")),
        (&include_bytes!("mips_fixtures/prog_mips64.elf")[..], include_str!("mips_fixtures/prog_mips64.lst")),
    ] {
        let (img, n) = real_program(elf, lst);
        assert!(n > 100, "{n} instructions listed");
        let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
        let named: Vec<&str> = ["put_str", "sum_to", "step", "scale", "main", "_start"].into_iter().filter(|f| prog.function_by_name(f).is_some()).collect();
        assert_eq!(named.len(), 6, "found {named:?}");
        assert_eq!(prog.functions.len(), 6, "{:?}", prog.functions.values().map(|f| &f.name).collect::<Vec<_>>());
        let big = img.mode.is_some_and(Mode::big_endian);
        let slotted = |a: u64| img.read(a, 4).and_then(|b| delay_slot(big, b)).is_some();
        let mut branches = 0;
        for f in prog.functions.values() {
            for b in &f.blocks {
                let mut a = b.start;
                while a < b.end {
                    if slotted(a) {
                        branches += 1;
                        assert!(a + 8 <= b.end, "{}: the slot of the branch at {a:#x} is outside its block {:#x}..{:#x}", f.name, b.start, b.end);
                    }
                    a += 4;
                }
                if matches!(b.term, crate::Term::Jump | crate::Term::Cond | crate::Term::Return | crate::Term::Indirect | crate::Term::Tail) {
                    assert!(slotted(b.end - 8), "{}: block {:#x}..{:#x} ends after a branch's slot", f.name, b.start, b.end);
                }
            }
        }
        assert!(branches > 20, "{branches} branches");
        let step = prog.function_by_name("step").unwrap();
        let table = step.jump_tables.first().expect("the switch's table");
        assert_eq!(table.targets.len(), 8);
        assert!(table.targets.iter().all(|t| step.blocks.iter().any(|b| b.start == *t)), "every case starts a block of step");
        let main = prog.function_by_name("main").unwrap();
        let callees: Vec<String> = prog.callees(main).into_iter().filter_map(|c| c.name).collect();
        for want in ["put_str", "step", "sum_to", "scale"] {
            assert!(callees.iter().any(|c| c == want), "main calls {want}: {callees:?}");
        }
        let p = crate::pseudo::lift(&img, &prog, main, &|_| None);
        assert!(p.text.contains("put_str(\"hello\");"), "{}", p.text);
        // The register data flow agrees: the first call's a0 comes from its delay slot, the
        // instruction after it, and the incoming a0 (argc) is a parameter.
        let du = crate::dataflow::def_use(&img, &prog, main, 10_000, 100_000);
        let call = du.nodes.iter().find(|n| n.text.starts_with("jal")).unwrap();
        let call_at = call.addr.unwrap();
        let from_slot = du.edges.iter().any(|e| e.to == call.id && e.register == "a0" && du.nodes.get(e.from).and_then(|n| n.addr) == Some(call_at + 4));
        assert!(from_slot, "{:?}", du.edges.iter().filter(|e| e.to == call.id).collect::<Vec<_>>());
        assert!(du.parameters.iter().any(|r| r == "a0"), "{:?}", du.parameters);
        assert!(!p.text.contains("__asm"), "{}", p.text);
    }
}

/// A likely branch's slot runs only when it branches: its work is lifted under the branch's
/// condition, and the fall-through path doesn't see it.
#[test]
fn a_likely_branch_slot_lifts_under_its_condition() {
    // beql a0, zero, 0x10; addiu v0, zero, 1; jr ra; addiu v0, zero, 2; jr ra; nop
    let words: [u32; 6] = [0x5080_0003, 0x2402_0001, 0x03e0_0008, 0x2402_0002, 0x03e0_0008, 0];
    let data: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    let img = crate::Image::raw(data.into(), craft_anything_formats::Arch::Mips, 0x1000);
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let f = prog.functions.get(&0x1000).unwrap();
    let starts: Vec<u64> = f.blocks.iter().map(|b| b.start).collect();
    assert_eq!(starts, [0x1000, 0x1008, 0x1010], "the slot at 0x1004 stays with the branch");
    let p = crate::pseudo::lift(&img, &prog, f, &|_| None);
    assert!(p.text.contains("if (a0 == 0) { v0 = 1; }"), "{}", p.text);
    assert!(p.text.contains("v0 = 2;"), "{}", p.text);
}

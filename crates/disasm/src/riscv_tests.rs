use super::*;

/// One line of `llvm-objdump -d -M no-aliases --no-show-raw-insn`: its offset, mnemonic and
/// operands (a branch target's `<label>` left out).
fn listing(text: &str) -> Vec<(u64, String, String)> {
    text.lines()
        .filter_map(|l| {
            let (addr, rest) = l.trim_start().split_once(':')?;
            let addr = u64::from_str_radix(addr.trim(), 16).ok()?;
            let rest = rest.trim();
            let (m, ops) = rest.split_once('\t').unwrap_or((rest, ""));
            let ops = ops.split(" <").next().unwrap_or("").trim();
            Some((addr, m.trim().to_string(), ops.to_string()))
        })
        .collect()
}

/// Decode `bytes` at each address LLVM listed and compare: the length, the mnemonic and the
/// operand text. The fixtures are our own assembly (`riscv_fixtures/*.s`) covering every class of
/// instruction the decoder reads, assembled with llvm-mc and listed with llvm-objdump.
fn compare(xlen: u8, bytes: &[u8], lst: &str) -> Vec<String> {
    let want = listing(lst);
    assert!(want.len() > 10, "the listing parsed: {} lines", want.len());
    let mut wrong = Vec::new();
    for (i, (addr, m, ops)) in want.iter().enumerate() {
        let next = want.get(i + 1).map_or(bytes.len() as u64, |n| n.0);
        let at = usize::try_from(*addr).unwrap();
        let Some(insn) = decode(xlen, &bytes[at..], *addr, true) else {
            wrong.push(format!("{addr:#x}: {m} {ops} didn't decode"));
            continue;
        };
        if u64::from(insn.len) != next - addr {
            wrong.push(format!("{addr:#x}: {m}: length {} where LLVM's is {}", insn.len, next - addr));
        }
        if insn.mnemonic != *m || insn.operands != *ops {
            wrong.push(format!("{addr:#x}: ours {:?} {:?}, LLVM {m:?} {ops:?}", insn.mnemonic, insn.operands));
        }
    }
    wrong
}

#[test]
fn rv64gc_decodes_as_llvm_lists_it() {
    let wrong = compare(64, include_bytes!("riscv_fixtures/all64.bin"), include_str!("riscv_fixtures/all64.lst"));
    assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn rv32_only_encodings_decode_as_llvm_lists_them() {
    let wrong = compare(32, include_bytes!("riscv_fixtures/all32.bin"), include_str!("riscv_fixtures/all32.lst"));
    assert!(wrong.is_empty(), "{} differences:\n{}", wrong.len(), wrong.join("\n"));
}

/// Against a real program: CRAFT_ANYTHING_RISCV_ELF names an RV64 ELF and
/// CRAFT_ANYTHING_RISCV_LST its listing by `llvm-objdump -d -M no-aliases --no-show-raw-insn`
/// (addresses as the ELF has them). Every listed instruction is decoded from the file's bytes and
/// compared; the differences are printed and counted.
#[test]
#[ignore = "needs a RISC-V ELF and LLVM's listing of it; set CRAFT_ANYTHING_RISCV_ELF and _LST"]
fn live_riscv_listing() {
    let elf = std::fs::read(std::env::var("CRAFT_ANYTHING_RISCV_ELF").expect("CRAFT_ANYTHING_RISCV_ELF")).unwrap();
    let lst = std::fs::read_to_string(std::env::var("CRAFT_ANYTHING_RISCV_LST").expect("CRAFT_ANYTHING_RISCV_LST")).unwrap();
    let bin = craft_anything_formats::parse_binary(&elf).unwrap();
    let want = listing(&lst);
    let (mut same, mut wrong) = (0usize, Vec::new());
    for (i, (addr, m, ops)) in want.iter().enumerate() {
        let Some(s) = bin.sections.iter().find(|s| s.exec && *addr >= s.addr && *addr < s.addr + s.size) else { continue };
        let off = usize::try_from(s.file_offset.unwrap() + (addr - s.addr)).unwrap();
        let next = want.get(i + 1).map(|n| n.0).filter(|n| *n > *addr && *n < s.addr + s.size);
        let Some(insn) = decode(64, &elf[off..], *addr, true) else {
            wrong.push(format!("{addr:#x}: {m} {ops} didn't decode"));
            continue;
        };
        // LLVM skips runs of zeros ("..."), so a gap wider than one instruction isn't its length.
        let len_ok = next.filter(|n| n - addr <= 4).is_none_or(|n| u64::from(insn.len) == n - addr);
        if len_ok && insn.mnemonic == *m && insn.operands == *ops {
            same += 1;
        } else {
            wrong.push(format!("{addr:#x}: ours {} {:?}, LLVM {m} {ops:?}", insn.mnemonic, insn.operands));
        }
    }
    for w in wrong.iter().take(40) {
        println!("{w}");
    }
    println!("{same} of {} instructions the same as LLVM's listing, {} different", want.len(), wrong.len());
}

/// `auipc` pairs, which is how RISC-V code reaches its strings and calls far functions: the
/// address tracker gives the string's address to the `addi` (so cross-references find it), the
/// slot's to an `ld`, and a direct call to `auipc ra; jalr ra`. A call forgets the registers it
/// may change, and `zero` never holds an address.
#[test]
fn auipc_pairs_resolve_to_addresses_and_calls() {
    use crate::decode::{ArmConsts, Mode};
    let w = |x: u32| x.to_le_bytes();
    let mut c = ArmConsts::for_mode(Mode::Rv64);
    // auipc a0, 0x2 at 0x1000 → a0 = 0x3000; addi a0, a0, 0x10 → 0x3010
    let mut a = decode(64, &w(0x0000_2517), 0x1000, true).unwrap();
    c.apply(&mut a);
    let mut b = decode(64, &w(0x0105_0513), 0x1004, true).unwrap();
    c.apply(&mut b);
    assert_eq!(b.refs, [0x3010], "{b:?}");
    // ld a1, 8(a0) → reads 0x3018
    let mut l = decode(64, &w(0x0085_3583), 0x1008, true).unwrap();
    c.apply(&mut l);
    assert_eq!(l.refs, [0x3018]);
    // auipc ra, 0x1 at 0x100c; jalr ra, -12(ra) → a call to 0x2000
    let mut p = decode(64, &w(0x0000_1097), 0x100c, true).unwrap();
    c.apply(&mut p);
    let mut j = decode(64, &w(0xff40_80e7), 0x1010, true).unwrap();
    assert_eq!(j.flow, Flow::IndirectCall { slot: None });
    c.apply(&mut j);
    assert_eq!(j.flow, Flow::Call { target: 0x2000 }, "{j:?}");
    assert_eq!(c.value("a0"), None, "the call may change a0");
    assert_eq!(c.value("zero"), None);
    // A return and a tail jump.
    assert_eq!(decode(64, &w(0x0000_8067), 0, false).unwrap().flow, Flow::Return);
    assert_eq!(decode(64, &[0x82, 0x80], 0, false).unwrap().flow, Flow::Return, "c.jr ra");
}

/// Hostile bytes: every 16-bit pattern and a sweep of 32-bit ones decode or give None, never a
/// panic, and lengths are 2 or 4.
#[test]
fn every_encoding_decodes_or_is_refused_without_panicking() {
    for xlen in [32u8, 64] {
        for h in 0..=u16::MAX {
            if let Some(i) = decode(xlen, &h.to_le_bytes(), 0x8000_0000, true) {
                assert_eq!(i.len, 2);
            }
        }
        let mut v: u32 = 0x9e37_79b9;
        for _ in 0..400_000 {
            v ^= v << 13;
            v ^= v >> 17;
            v ^= v << 5;
            let w = v | 3;
            if let Some(i) = decode(xlen, &w.to_le_bytes(), u64::MAX - 1, true) {
                assert_eq!(i.len, 4);
            }
        }
        assert!(decode(xlen, &[0x13], 0, true).is_none(), "a cut-off instruction");
        assert!(decode(xlen, &[], 0, true).is_none());
        assert!(decode(xlen, &[0x1f, 0, 0, 0, 0, 0], 0, true).is_none(), "a 48-bit encoding isn't one we read");
    }
}

/// The built-in lifter on a real RISC-V function: CRAFT_ANYTHING_RISCV_ELF names the ELF and
/// CRAFT_ANYTHING_RISCV_FN the function. Prints its pseudo-C.
#[test]
#[ignore = "needs a RISC-V ELF; set CRAFT_ANYTHING_RISCV_ELF and CRAFT_ANYTHING_RISCV_FN"]
fn live_riscv_lift() {
    let data: std::sync::Arc<[u8]> = std::fs::read(std::env::var("CRAFT_ANYTHING_RISCV_ELF").expect("ELF")).unwrap().into();
    let img = crate::image::Image::parse(data).unwrap();
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let name = std::env::var("CRAFT_ANYTHING_RISCV_FN").expect("FN");
    let f = prog.function_by_name(&name).expect("the function");
    let p = crate::pseudo::lift(&img, &prog, f, &|_| None);
    println!("{}\n{}", p.signature, p.text);
    println!("calls: {:?}", p.calls);
}

/// The lifter on RISC-V (`riscv_fixtures/lift.s`): the prologue and epilogue are left out, a
/// `lui` nothing completes is its constant, a branch compares its own registers, `sltu rd, zero,
/// x` is `x != 0`, and a CSR read is one, with no `__asm` left over.
#[test]
fn riscv_lifts_to_readable_c() {
    let data: std::sync::Arc<[u8]> = include_bytes!("riscv_fixtures/lift.bin").to_vec().into();
    let img = crate::Image::raw(data, craft_anything_formats::Arch::RiscV64, 0x1000);
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let f = prog.functions.get(&0x1000).expect("the function at the entry");
    let p = crate::pseudo::lift(&img, &prog, f, &|_| None);
    let text = &p.text;
    for want in ["a1 = 0x1000;", "if (a0 != a1)", "a0 = a0 != 0;", "a2 = csr_read(sstatus);", "return a0;"] {
        assert!(text.contains(want), "{want:?} in:\n{text}");
    }
    for unwanted in ["__asm", "stack_", "ra =", "s0 = sp", "/* page */", "flags"] {
        assert!(!text.contains(unwanted), "{unwanted:?} in:\n{text}");
    }
}

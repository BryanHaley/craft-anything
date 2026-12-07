//! PowerPC decoding (32- and 64-bit, either byte order), our own, into the engine's [`Insn`].
//!
//! What's read: the user-level Power ISA (integer arithmetic with its record `.` and overflow `o`
//! forms, compares, logic, rotates and masks for 32 and 64 bits, every load and store form
//! including update, indexed, byte-reversed, multiple and string, reservations, condition-register
//! logic, every branch with its BO/BI fields, SPR moves, traps and `sc`), the floating-point unit
//! (single and double arithmetic, the fused multiply-add family, conversions, compares and FPSCR
//! moves), cache and ordering instructions, and the supervisor instructions console and kernel
//! code uses (MSR and segment-register moves, `rfi`/`rfid`, TLB and SLB maintenance).
//!
//! Opcode 4 and the quantized loads and stores (opcodes 56, 57, 60 and 61) differ by machine. In
//! 32-bit mode ([`crate::Mode::Ppc32`]) they are the Gekko and Broadway paired-single extension
//! (GameCube and Wii): `ps_*` arithmetic, merges and compares, `psq_l`/`psq_st` with their
//! update and indexed forms, and `dcbz_l`. In the 64-bit modes opcode 4 is AltiVec/VMX (see
//! [`altivec`] for what's covered), opcode 60 the VSX operations compilers emit for scalar and
//! vector floating point (see [`vsx`]), and the VMX and VSX loads and stores are read in opcode
//! 31. The 64-bit-only integer instructions (`ld`, `rldicl`, `mulld` and their kin) are read only
//! in the 64-bit modes, so 32-bit data isn't taken for them.
//!
//! The text follows LLVM's disassembler (`llvm-objdump -d`), extended mnemonics included (`li`,
//! `mr`, `slwi`, `bt 2, …`, `bdnz`, `blr`, `mflr`), with registers as plain numbers. The
//! registers an instruction reads and writes are named `r3`, `f1`, `v2`, `cr0`, `lr`, `ctr` and
//! `xer` (a VSX register below 32 is the FPR of that number, from 32 the vector register). Bytes
//! that aren't a valid instruction give `None`, never a panic.

use crate::decode::{Cond, Flow, Insn, Kind, MemOp, Op};

const R: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
    "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31",
];
const F: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22",
    "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31",
];
const V: [&str; 32] = [
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22",
    "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
];
const CR: [&str; 8] = ["cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7"];

/// The address tracker's index for a register: `r1`..`r31` are themselves, and `ctr` takes the
/// slot `r0` would (r0 reads as zero in an address, so it never holds one the tracker follows).
pub fn reg_number(name: &str) -> Option<usize> {
    if name == "ctr" {
        return Some(0);
    }
    let n: usize = name.strip_prefix('r')?.parse().ok()?;
    (1..32).contains(&n).then_some(n)
}

/// Tracker slots a call may change under the SysV and ELF ABIs: `ctr` (slot 0) and r3–r12.
pub const CALLER_SAVED: [usize; 11] = [0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

/// Integer argument registers, in order (SysV/EABI and both 64-bit ELF ABIs).
pub const ARGS: [&str; 8] = ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"];
/// What a call may change: r0, the argument and scratch registers, the volatile FPRs, CTR, LR,
/// XER and the volatile condition fields.
pub const CLOBBERED: [&str; 31] = [
    "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12",
    "f13", "ctr", "lr", "xer", "cr0", "cr1", "cr5",
];

fn r(n: u32) -> &'static str {
    R.get(n as usize).copied().unwrap_or("?")
}

fn fpr(n: u32) -> &'static str {
    F.get(n as usize).copied().unwrap_or("?")
}

fn vec(n: u32) -> &'static str {
    V.get(n as usize).copied().unwrap_or("?")
}

/// A VSX register: 0–31 overlay the FPRs, 32–63 the vector registers.
fn vsr(n: u32) -> &'static str {
    if n < 32 { fpr(n) } else { vec(n.wrapping_sub(32)) }
}

fn crf(n: u32) -> &'static str {
    CR.get(n as usize).copied().unwrap_or("?")
}

/// `n` bits of `w` from bit `lo` (bit 0 is the least significant; the Power manuals count from the
/// other end, so their bit `b` is our `31 - b`). Callers pass constants with `n <= 26`.
fn field(w: u32, lo: u32, n: u32) -> u32 {
    (w >> lo) & ((1u32 << n) - 1)
}

/// Sign-extend the low `bits` of `v`.
fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(v) << shift) as i64) >> shift
}

/// The 32-bit mask from bit `mb` to bit `me` (Power numbering, wrapping when `mb > me`).
fn mask32(mb: u32, me: u32) -> u32 {
    let from = u32::MAX >> (mb & 31);
    let to = u32::MAX << (31 - (me & 31));
    if mb <= me { from & to } else { from | to }
}

/// What an instruction is, gathered before it becomes an [`Insn`].
struct Built {
    mnemonic: String,
    /// Operand text, in assembler order.
    text: Vec<String>,
    ops: Vec<Op>,
    kind: Kind,
    flow: Flow,
    cond: Option<Cond>,
    reads: Vec<&'static str>,
    writes: Vec<&'static str>,
    sets_flags: bool,
}

impl Built {
    fn new(mnemonic: impl Into<String>, kind: Kind) -> Built {
        Built {
            mnemonic: mnemonic.into(),
            text: Vec::new(),
            ops: Vec::new(),
            kind,
            flow: Flow::Next,
            cond: None,
            reads: Vec::new(),
            writes: Vec::new(),
            sets_flags: false,
        }
    }

    /// A register operand: its number as text, its name as an operand, read or written.
    fn reg(mut self, n: u32, name: &'static str, write: bool) -> Built {
        self.text.push(n.to_string());
        self.ops.push(Op::Reg(name.into()));
        if write {
            self.writes.push(name)
        } else {
            self.reads.push(name)
        }
        self
    }

    fn gw(self, n: u32) -> Built {
        self.reg(n, r(n), true)
    }

    fn gr(self, n: u32) -> Built {
        self.reg(n, r(n), false)
    }

    /// `rA|0`: register 0 reads as the constant zero.
    fn g0(mut self, n: u32) -> Built {
        if n == 0 {
            self.text.push("0".into());
            self.ops.push(Op::Imm(0));
            self
        } else {
            self.gr(n)
        }
    }

    fn fw(self, n: u32) -> Built {
        self.reg(n, fpr(n), true)
    }

    fn fr(self, n: u32) -> Built {
        self.reg(n, fpr(n), false)
    }

    fn vw(self, n: u32) -> Built {
        self.reg(n, vec(n), true)
    }

    fn vr(self, n: u32) -> Built {
        self.reg(n, vec(n), false)
    }

    fn xw(self, n: u32) -> Built {
        self.reg(n, vsr(n), true)
    }

    fn xr(self, n: u32) -> Built {
        self.reg(n, vsr(n), false)
    }

    /// A condition-register field written (a compare's target), shown as its number.
    fn cfw(mut self, n: u32) -> Built {
        self.text.push(n.to_string());
        self.writes.push(crf(n));
        self
    }

    fn cfr(mut self, n: u32) -> Built {
        self.text.push(n.to_string());
        self.reads.push(crf(n));
        self
    }

    /// A condition-register bit written or read, shown as its number.
    fn cbw(mut self, b: u32) -> Built {
        self.text.push(b.to_string());
        self.writes.push(crf(b / 4));
        self
    }

    fn cbr(mut self, b: u32) -> Built {
        self.text.push(b.to_string());
        self.reads.push(crf(b / 4));
        self
    }

    /// A named special register as an operand (not in the text).
    fn spr(mut self, name: &'static str, write: bool) -> Built {
        self.ops.push(Op::Reg(name.into()));
        if write {
            self.writes.push(name)
        } else {
            self.reads.push(name)
        }
        self
    }

    fn imm(mut self, v: i64) -> Built {
        self.text.push(v.to_string());
        self.ops.push(Op::Imm(v));
        self
    }

    /// A number in the text that isn't an operand the engine uses (BO, a mask, a cache hint).
    fn num(mut self, v: u32) -> Built {
        self.text.push(v.to_string());
        self
    }

    /// `d(rA)`, `size` bytes; rA = 0 means an absolute address.
    fn mem(mut self, ra: u32, disp: i64, size: u8) -> Built {
        self.text.push(format!("{disp}({ra})"));
        self.ops.push(Op::Mem(MemOp {
            index_shift: None,
            base: (ra != 0).then(|| r(ra).to_string()),
            index: None,
            scale: 1,
            disp,
            size,
            addr: (ra == 0).then_some(disp as u64),
            seg: None,
            step: 0,
        }));
        if ra != 0 {
            self.reads.push(r(ra));
        }
        self
    }

    /// `rA, rB` addressing `rA|0 + rB`, `size` bytes.
    fn memx(mut self, ra: u32, rb: u32, size: u8) -> Built {
        self.text.push(ra.to_string());
        self.text.push(rb.to_string());
        self.ops.push(Op::Mem(MemOp {
            index_shift: None,
            base: (ra != 0).then(|| r(ra).to_string()),
            index: Some(r(rb).to_string()),
            scale: 1,
            disp: 0,
            size,
            addr: None,
            seg: None,
            step: 0,
        }));
        if ra != 0 {
            self.reads.push(r(ra));
        }
        self.reads.push(r(rb));
        self
    }

    fn target(mut self, t: u64) -> Built {
        self.text.push(format!("{t:#x}"));
        self.ops.push(Op::Addr(t));
        self
    }

    fn flow(mut self, f: Flow) -> Built {
        self.flow = f;
        self
    }

    fn cond(mut self, c: Option<Cond>) -> Built {
        self.cond = c;
        self
    }

    fn reads(mut self, regs: &[&'static str]) -> Built {
        self.reads.extend_from_slice(regs);
        self
    }

    fn writes(mut self, regs: &[&'static str]) -> Built {
        self.writes.extend_from_slice(regs);
        self
    }

    /// The record form (`.`): the result is compared with zero into CR0 (CR1 for floating point,
    /// CR6 for vector compares).
    fn rc(mut self, rc: bool, field: &'static str) -> Built {
        if rc {
            self.mnemonic.push('.');
            self.writes.push(field);
            self.sets_flags = true;
        }
        self
    }

    /// Replace the operands the engine sees (the text stays as LLVM prints it).
    fn ops(mut self, ops: Vec<Op>) -> Built {
        self.ops = ops;
        self
    }

    fn finish(self, addr: u64, wide: bool, fmt: bool) -> Insn {
        let mask = |t: u64| if wide { t } else { t & 0xffff_ffff };
        let flow = match self.flow {
            Flow::Jump { target } => Flow::Jump { target: mask(target) },
            Flow::Cond { target } => Flow::Cond { target: mask(target) },
            Flow::Call { target } => Flow::Call { target: mask(target) },
            f => f,
        };
        let ops: Vec<Op> = self.ops.into_iter().map(|o| if let Op::Addr(a) = o { Op::Addr(mask(a)) } else { o }).collect();
        let mut reads: Vec<String> = Vec::new();
        for r in self.reads {
            if !reads.iter().any(|x| x == r) {
                reads.push(r.into());
            }
        }
        let mut writes: Vec<String> = Vec::new();
        for w in self.writes {
            if !writes.iter().any(|x| x == w) {
                writes.push(w.into());
            }
        }
        let operands = if fmt {
            // A target is printed in the address space it wraps in.
            self.text
                .into_iter()
                .map(|t| match t.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()) {
                    Some(v) => format!("{:#x}", mask(v)),
                    None => t,
                })
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            String::new()
        };
        Insn {
            addr,
            len: 4,
            mnemonic: if fmt { self.mnemonic } else { String::new() },
            operands,
            kind: self.kind,
            flow,
            cond: self.cond,
            refs: Vec::new(),
            ops,
            reads,
            writes,
            sets_flags: self.sets_flags,
        }
    }
}

/// Decode one instruction word at `addr`; `bits` is 32 or 64, `big` the byte order.
pub fn decode(bits: u32, big: bool, bytes: &[u8], addr: u64, fmt: bool) -> Option<Insn> {
    let b = [*bytes.first()?, *bytes.get(1)?, *bytes.get(2)?, *bytes.get(3)?];
    let w = if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) };
    let wide = bits == 64;
    let built = word(wide, w, addr)?;
    Some(built.finish(addr, wide, fmt))
}

/// The operands `rA, rS, imm` of a logical immediate, with the immediate as the engine sees it.
fn logic_imm_ops(ra: u32, rs: u32, v: i64) -> Vec<Op> {
    vec![Op::Reg(r(ra).into()), Op::Reg(r(rs).into()), Op::Imm(v)]
}

/// One instruction word.
fn word(wide: bool, w: u32, addr: u64) -> Option<Built> {
    let op = w >> 26;
    let (rt, ra, rb) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5));
    let simm = sext(w & 0xffff, 16);
    let uimm = i64::from(w & 0xffff);
    let rc = w & 1 == 1;
    Some(match op {
        2 if wide => trap(w, "td", true),
        3 => trap(w, "tw", true),
        4 if wide => altivec(w)?,
        4 => paired(w)?,
        7 => Built::new("mulli", Kind::Mul).gw(rt).gr(ra).imm(simm),
        8 => Built::new("subfic", Kind::Other).gw(rt).gr(ra).imm(simm).writes(&["xer"]),
        10 | 11 => {
            let l = field(w, 21, 1);
            let bf = field(w, 23, 3);
            if (!wide && l == 1) || field(w, 22, 1) != 0 {
                return None;
            }
            let (m, v) = match (op, l) {
                (10, 0) => ("cmplwi", uimm),
                (10, _) => ("cmpldi", uimm),
                (_, 0) => ("cmpwi", simm),
                _ => ("cmpdi", simm),
            };
            let b = Built::new(m, Kind::Cmp);
            let b = if bf == 0 { b.writes(&["cr0"]) } else { b.cfw(bf) };
            b.gr(ra).imm(v)
        }
        12 => Built::new("addic", Kind::Add).gw(rt).gr(ra).imm(simm).writes(&["xer"]),
        13 => Built::new("addic", Kind::Add).gw(rt).gr(ra).imm(simm).writes(&["xer"]).rc(true, "cr0"),
        14 if ra == 0 => Built::new("li", Kind::Mov).gw(rt).imm(simm),
        14 if simm == 0 => Built::new("addi", Kind::Mov).gw(rt).gr(ra).imm(0).ops(vec![Op::Reg(r(rt).into()), Op::Reg(r(ra).into())]),
        14 => Built::new("addi", Kind::Add).gw(rt).gr(ra).imm(simm),
        15 if ra == 0 => {
            // `lis` starts a 32-bit constant or address that the next instruction completes.
            let v = (simm << 16) as u64;
            let v = if wide { v } else { v & 0xffff_ffff };
            Built::new("lis", Kind::Adrp).gw(rt).imm(simm).ops(vec![Op::Reg(r(rt).into()), Op::Addr(v)])
        }
        15 => Built::new("addis", Kind::Add).gw(rt).gr(ra).imm(simm).ops(vec![Op::Reg(r(rt).into()), Op::Reg(r(ra).into()), Op::Imm(simm << 16)]),
        16 => branch_cond(w, addr),
        17 => {
            // sc: the operating system returns to the next instruction.
            if w & 0x03ff_f01f != 2 {
                return None;
            }
            let lev = field(w, 5, 7);
            let b = Built::new("sc", Kind::Other);
            if lev == 0 { b } else { b.num(lev) }
        }
        18 => {
            let off = sext(w & 0x03ff_fffc, 26);
            let aa = w & 2 != 0;
            let t = if aa { off as u64 } else { addr.wrapping_add(off as u64) };
            if w & 1 == 1 {
                link_branch(if aa { "bla" } else { "bl" }, t, addr, None)
            } else {
                Built::new(if aa { "ba" } else { "b" }, Kind::Branch).target(t).flow(Flow::Jump { target: t })
            }
        }
        19 => op19(w)?,
        20 => {
            let (sh, mb, me) = (rb, field(w, 6, 5), field(w, 1, 5));
            Built::new("rlwimi", Kind::Other).gw(ra).gr(rt).num(sh).num(mb).num(me).reads(&[r(ra)]).rc(rc, "cr0")
        }
        21 => rlwinm(w),
        23 => {
            let (mb, me) = (field(w, 6, 5), field(w, 1, 5));
            if mb == 0 && me == 31 {
                Built::new("rotlw", Kind::Other).gw(ra).gr(rt).gr(rb).rc(rc, "cr0")
            } else {
                Built::new("rlwnm", Kind::Other).gw(ra).gr(rt).gr(rb).num(mb).num(me).rc(rc, "cr0")
            }
        }
        24 if w == 0x6000_0000 => Built::new("nop", Kind::Nop),
        24 => Built::new("ori", Kind::Or).gw(ra).gr(rt).imm(uimm),
        25 => Built::new("oris", Kind::Or).gw(ra).gr(rt).imm(uimm).ops(logic_imm_ops(ra, rt, uimm << 16)),
        26 if w == 0x6800_0000 => Built::new("xnop", Kind::Nop),
        26 => Built::new("xori", Kind::Xor).gw(ra).gr(rt).imm(uimm),
        27 => Built::new("xoris", Kind::Xor).gw(ra).gr(rt).imm(uimm).ops(logic_imm_ops(ra, rt, uimm << 16)),
        28 => Built::new("andi", Kind::And).gw(ra).gr(rt).imm(uimm).rc(true, "cr0"),
        29 => Built::new("andis", Kind::And).gw(ra).gr(rt).imm(uimm).ops(logic_imm_ops(ra, rt, uimm << 16)).rc(true, "cr0"),
        30 if wide => rld(w)?,
        31 => op31(wide, w)?,
        32..=55 => load_store(op, rt, ra, simm)?,
        56 | 57 | 60 | 61 if !wide => psq(w),
        58 if wide => {
            let ds = sext(w & 0xfffc, 16);
            match w & 3 {
                0 => Built::new("ld", Kind::Load).gw(rt).mem(ra, ds, 8),
                1 => Built::new("ldu", Kind::Load).gw(rt).mem(ra, ds, 8).writes(&[r(ra)]),
                2 => Built::new("lwa", Kind::Load).gw(rt).mem(ra, ds, 4),
                _ => return None,
            }
        }
        62 if wide => {
            let ds = sext(w & 0xfffc, 16);
            match w & 3 {
                0 => Built::new("std", Kind::Store).gr(rt).mem(ra, ds, 8),
                1 => Built::new("stdu", Kind::Store).gr(rt).mem(ra, ds, 8).writes(&[r(ra)]),
                _ => return None,
            }
        }
        59 => fp_single(wide, w)?,
        60 if wide => vsx(w)?,
        63 => fp_double(wide, w)?,
        _ => return None,
    })
}

/// D-form loads and stores (opcodes 32–55).
fn load_store(op: u32, rt: u32, ra: u32, d: i64) -> Option<Built> {
    let (m, size, load, update, float) = match op {
        32 => ("lwz", 4, true, false, false),
        33 => ("lwzu", 4, true, true, false),
        34 => ("lbz", 1, true, false, false),
        35 => ("lbzu", 1, true, true, false),
        36 => ("stw", 4, false, false, false),
        37 => ("stwu", 4, false, true, false),
        38 => ("stb", 1, false, false, false),
        39 => ("stbu", 1, false, true, false),
        40 => ("lhz", 2, true, false, false),
        41 => ("lhzu", 2, true, true, false),
        42 => ("lha", 2, true, false, false),
        43 => ("lhau", 2, true, true, false),
        44 => ("sth", 2, false, false, false),
        45 => ("sthu", 2, false, true, false),
        46 => {
            // lmw loads rT..r31.
            let mut b = Built::new("lmw", Kind::Load).gw(rt).mem(ra, d, 0);
            b.writes.extend(R.iter().skip(rt as usize + 1).copied());
            return Some(b);
        }
        47 => {
            let mut b = Built::new("stmw", Kind::Store).gr(rt).mem(ra, d, 0);
            b.reads.extend(R.iter().skip(rt as usize + 1).copied());
            return Some(b);
        }
        48 => ("lfs", 4, true, false, true),
        49 => ("lfsu", 4, true, true, true),
        50 => ("lfd", 8, true, false, true),
        51 => ("lfdu", 8, true, true, true),
        52 => ("stfs", 4, false, false, true),
        53 => ("stfsu", 4, false, true, true),
        54 => ("stfd", 8, false, false, true),
        55 => ("stfdu", 8, false, true, true),
        _ => return None,
    };
    let b = Built::new(m, if load { Kind::Load } else { Kind::Store });
    let b = match (load, float) {
        (true, false) => b.gw(rt),
        (true, true) => b.fw(rt),
        (false, false) => b.gr(rt),
        (false, true) => b.fr(rt),
    };
    let b = b.mem(ra, d, size);
    Some(if update { b.writes(&[r(ra)]) } else { b })
}

/// The condition a CR bit tests: lt, gt, eq or so of its field, when true or when false.
fn bit_cond(bi: u32, when: bool) -> Cond {
    match (bi % 4, when) {
        (0, true) => Cond::Lt,
        (0, false) => Cond::Ge,
        (1, true) => Cond::Gt,
        (1, false) => Cond::Le,
        (2, true) => Cond::Eq,
        (2, false) => Cond::Ne,
        (3, true) => Cond::Overflow,
        _ => Cond::NotOverflow,
    }
}

/// What a BO field asks: decrement CTR and branch when it is (true) or isn't zero; test a CR bit
/// and branch when it's set (true) or clear. Neither is a branch always.
struct Bo {
    ctr: Option<bool>,
    crbit: Option<bool>,
}

fn bo(b: u32) -> Bo {
    Bo { ctr: (b & 4 == 0).then_some(b & 2 != 0), crbit: (b & 16 == 0).then_some(b & 8 != 0) }
}

/// The engine's condition for a BO/BI pair: the CR test alone, or CTR's test alone. A branch
/// testing both (`bdnzt`) has no single [`Cond`].
fn bo_cond(b: &Bo, bi: u32) -> Option<Cond> {
    match (b.ctr, b.crbit) {
        (None, Some(t)) => Some(bit_cond(bi, t)),
        (Some(zero), None) => Some(if zero { Cond::RegZero("ctr".into()) } else { Cond::RegNonZero("ctr".into()) }),
        _ => None,
    }
}

/// A `bl` (or a conditional or absolute one) to `t`. A call to the very next instruction is how
/// position-independent code reads its own address (`bl .+4; mflr r30`, `bcl 20, 31, .+4`):
/// it's an address in LR, not a call.
fn link_branch(m: impl Into<String>, t: u64, addr: u64, cond: Option<Cond>) -> Built {
    if t == addr.wrapping_add(4) {
        return Built::new(m, Kind::Adr).target(t).ops(vec![Op::Reg("lr".into()), Op::Addr(t)]).writes(&["lr"]).cond(cond);
    }
    Built::new(m, Kind::Call).target(t).flow(Flow::Call { target: t }).writes(&["lr"]).cond(cond)
}

/// `bc` and its extended forms (opcode 16).
fn branch_cond(w: u32, addr: u64) -> Built {
    let (bo_f, bi) = (field(w, 21, 5), field(w, 16, 5));
    let off = sext(w & 0xfffc, 16);
    let (aa, lk) = (w & 2 != 0, w & 1 != 0);
    let t = if aa { off as u64 } else { addr.wrapping_add(off as u64) };
    let suffix = format!("{}{}", if lk { "l" } else { "" }, if aa { "a" } else { "" });
    // The at-hint bits (`-` not taken, `+` taken), where LLVM shows them.
    let hint = match bo_f {
        6 | 14 | 24 | 26 => "-",
        7 | 15 | 25 | 27 => "+",
        _ => "",
    };
    // LLVM's extended mnemonics, by BO (and BI where it must be 0).
    let (m, show_bi) = match bo_f {
        0 => (format!("bdnzf{suffix}"), true),
        2 => (format!("bdzf{suffix}"), true),
        8 => (format!("bdnzt{suffix}"), true),
        10 => (format!("bdzt{suffix}"), true),
        4 | 6 | 7 => (format!("bf{suffix}{hint}"), true),
        12 | 14 | 15 => (format!("bt{suffix}{hint}"), true),
        16 | 24 | 25 if bi == 0 => (format!("bdnz{suffix}{hint}"), false),
        18 | 26 | 27 if bi == 0 => (format!("bdz{suffix}{hint}"), false),
        _ => (format!("bc{suffix}"), true),
    };
    let generic = m.starts_with("bc");
    let b = bo(bo_f);
    let cond = bo_cond(&b, bi);
    let always = b.ctr.is_none() && b.crbit.is_none();
    let mut out = if lk {
        link_branch(m, t, addr, if always { None } else { cond })
    } else if always {
        Built::new(m, Kind::Branch).target(t).flow(Flow::Jump { target: t })
    } else {
        Built::new(m, Kind::Branch).target(t).flow(Flow::Cond { target: t }).cond(cond)
    };
    // BO and BI come before the target.
    let tgt = out.text.pop();
    if generic {
        out.text.push(bo_f.to_string());
    }
    if show_bi {
        out.text.push(bi.to_string());
    }
    out.text.extend(tgt);
    if b.crbit.is_some() {
        out.reads.push(crf(bi / 4));
    }
    if b.ctr.is_some() {
        out.reads.push("ctr");
        out.writes.push("ctr");
    }
    out
}

/// `bclr`/`bcctr` and their link forms.
fn branch_reg(w: u32, to_ctr: bool) -> Option<Built> {
    let (bo_f, bi, bh) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 2));
    if field(w, 13, 3) != 0 {
        return None;
    }
    let lk = w & 1 != 0;
    let b = bo(bo_f);
    let always = b.ctr.is_none() && b.crbit.is_none();
    let l = if lk { "l" } else { "" };
    let hint = match bo_f {
        24 | 26 => "-",
        25 | 27 => "+",
        _ => "",
    };
    let (m, generic) = match (to_ctr, bo_f, bi, bh) {
        (false, 20, 0, 0) => (format!("blr{l}"), false),
        (true, 20, 0, 0) => (format!("bctr{l}"), false),
        (false, 16 | 24 | 25, 0, 0) => (format!("bdnzlr{l}{hint}"), false),
        (false, 18 | 26 | 27, 0, 0) => (format!("bdzlr{l}{hint}"), false),
        (false, ..) => (format!("bclr{l}"), true),
        (true, ..) => (format!("bcctr{l}"), true),
    };
    let reg = if to_ctr { "ctr" } else { "lr" };
    let cond = if always { None } else { bo_cond(&b, bi) };
    // Through LR without linking is a return; through CTR a jump through a pointer (a switch, a
    // tail call); with the link bit either is a call. A conditional return or jump falls through
    // when not taken, so it continues its block: the engine has no conditional form of either,
    // and the target isn't known statically anyway. Its `cond` says when it leaves.
    let mut out = match (lk, to_ctr, always) {
        (true, ..) => Built::new(m, Kind::Call).spr(reg, false).flow(Flow::IndirectCall { slot: None }).writes(&["lr"]),
        (false, false, true) => Built::new(m, Kind::Ret).spr(reg, false).flow(Flow::Return),
        (false, true, true) => Built::new(m, Kind::Branch).spr(reg, false).flow(Flow::IndirectJump { slot: None }),
        (false, _, false) => Built::new(m, Kind::Other).spr(reg, false),
    };
    out.cond = cond;
    if generic {
        out.text.push(bo_f.to_string());
        out.text.push(bi.to_string());
        if bh != 0 {
            out.text.push(bh.to_string());
        }
    }
    if b.crbit.is_some() {
        out.reads.push(crf(bi / 4));
    }
    if b.ctr.is_some() {
        out.reads.push("ctr");
        out.writes.push("ctr");
    }
    Some(out)
}

/// Opcode 19: CR logic, branches through LR and CTR, `rfi`, `isync`.
fn op19(w: u32) -> Option<Built> {
    let (bt, ba, bb) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5));
    let xo = field(w, 1, 10);
    let bare = |b: Built| if w & 0x03ff_f801 == 0 { Some(b) } else { None };
    Some(match xo {
        0 => {
            if w & 0x0063_f801 != 0 {
                return None;
            }
            Built::new("mcrf", Kind::Other).cfw(field(w, 23, 3)).cfr(field(w, 18, 3))
        }
        16 => branch_reg(w, false)?,
        528 => branch_reg(w, true)?,
        18 => bare(Built::new("rfid", Kind::Ret).flow(Flow::Return))?,
        50 => bare(Built::new("rfi", Kind::Ret).flow(Flow::Return))?,
        150 => bare(Built::new("isync", Kind::Nop))?,
        33 | 129 | 193 | 225 | 257 | 289 | 417 | 449 => {
            if w & 1 != 0 {
                return None;
            }
            let name = match xo {
                33 => "crnor",
                129 => "crandc",
                193 => "crxor",
                225 => "crnand",
                257 => "crand",
                289 => "creqv",
                417 => "crorc",
                _ => "cror",
            };
            match (xo, bt == ba && ba == bb, ba == bb) {
                (193, true, _) => Built::new("crclr", Kind::Other).cbw(bt),
                (289, true, _) => Built::new("crset", Kind::Other).cbw(bt),
                (449, _, true) => Built::new("crmove", Kind::Other).cbw(bt).cbr(ba),
                (33, _, true) => Built::new("crnot", Kind::Other).cbw(bt).cbr(ba),
                _ => Built::new(name, Kind::Other).cbw(bt).cbr(ba).cbr(bb),
            }
        }
        _ => return None,
    })
}

/// `tw`/`td` and `twi`/`tdi` (`imm`): a trap when the comparison TO asks for holds.
fn trap(w: u32, base: &str, imm: bool) -> Built {
    let (to, ra, rb) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5));
    let i = if imm { "i" } else { "" };
    if !imm && base == "tw" && to == 31 && ra == 0 && rb == 0 {
        return Built::new("trap", Kind::Other).flow(Flow::Stop);
    }
    let alias = match to {
        1 => Some("lgt"),
        2 => Some("llt"),
        4 => Some("eq"),
        8 => Some("gt"),
        16 => Some("lt"),
        24 => Some("ne"),
        31 => Some("u"),
        _ => None,
    };
    let b = match alias {
        Some(a) => Built::new(format!("{base}{a}{i}"), Kind::Other),
        None => Built::new(format!("{base}{i}"), Kind::Other).num(to),
    };
    let b = b.gr(ra);
    let mut b = if imm { b.imm(sext(w & 0xffff, 16)) } else { b.gr(rb) };
    // Every comparison (TO = 31) traps whatever the operands: code stops there.
    if to == 31 {
        b.flow = Flow::Stop;
    }
    b
}

/// `rlwinm` with LLVM's extended forms.
fn rlwinm(w: u32) -> Built {
    let (rs, ra, sh, mb, me) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5), field(w, 6, 5), field(w, 1, 5));
    let rc = w & 1 == 1;
    let short = |m: &str, kind: Kind, n: u32, v: i64| Built::new(m, kind).gw(ra).gr(rs).num(n).ops(logic_imm_ops(ra, rs, v)).rc(rc, "cr0");
    let rotl = mb == 0 && me == 31;
    let clrl = sh == 0 && me == 31;
    if !rc && mb == 0 && me == 31 - sh {
        return short("slwi", Kind::Shl, sh, i64::from(sh));
    }
    if rotl {
        return short("rotlwi", Kind::Other, sh, i64::from(sh));
    }
    if !rc && me == 31 && sh != 0 && sh + mb == 32 {
        return short("srwi", Kind::Shr, mb, i64::from(mb));
    }
    if clrl {
        return short("clrlwi", Kind::And, mb, i64::from(u32::MAX >> mb));
    }
    // A plain mask (no rotation) is an `and`; anything else stays a rotate.
    let b = Built::new("rlwinm", if sh == 0 { Kind::And } else { Kind::Other }).gw(ra).gr(rs).num(sh).num(mb).num(me);
    let b = if sh == 0 { b.ops(logic_imm_ops(ra, rs, i64::from(mask32(mb, me)))) } else { b };
    b.rc(rc, "cr0")
}

/// Opcode 30: the 64-bit rotates.
fn rld(w: u32) -> Option<Built> {
    let (rs, ra, rb) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5));
    let sh = field(w, 11, 5) | (field(w, 1, 1) << 5);
    let mb = field(w, 6, 5) | (field(w, 5, 1) << 5);
    let rc = w & 1 == 1;
    Some(match field(w, 2, 3) {
        0 if mb == 0 => Built::new("rotldi", Kind::Other).gw(ra).gr(rs).num(sh).rc(rc, "cr0"),
        0 if sh == 0 => Built::new("clrldi", Kind::And).gw(ra).gr(rs).num(mb).ops(logic_imm_ops(ra, rs, (u64::MAX >> mb) as i64)).rc(rc, "cr0"),
        // A shift right by mb (LLVM shows the rldicl).
        0 if sh + mb == 64 => Built::new("rldicl", Kind::Shr).gw(ra).gr(rs).num(sh).num(mb).ops(logic_imm_ops(ra, rs, i64::from(mb))).rc(rc, "cr0"),
        0 => Built::new("rldicl", Kind::Other).gw(ra).gr(rs).num(sh).num(mb).rc(rc, "cr0"),
        1 if !rc && mb == 63 - sh => Built::new("sldi", Kind::Shl).gw(ra).gr(rs).num(sh).ops(logic_imm_ops(ra, rs, i64::from(sh))),
        1 => Built::new("rldicr", Kind::Other).gw(ra).gr(rs).num(sh).num(mb).rc(rc, "cr0"),
        2 => Built::new("rldic", Kind::Other).gw(ra).gr(rs).num(sh).num(mb).rc(rc, "cr0"),
        3 => Built::new("rldimi", Kind::Other).gw(ra).gr(rs).num(sh).num(mb).reads(&[r(ra)]).rc(rc, "cr0"),
        4 => match field(w, 1, 4) {
            8 if mb == 0 => Built::new("rotld", Kind::Other).gw(ra).gr(rs).gr(rb).rc(rc, "cr0"),
            8 => Built::new("rldcl", Kind::Other).gw(ra).gr(rs).gr(rb).num(mb).rc(rc, "cr0"),
            9 => Built::new("rldcr", Kind::Other).gw(ra).gr(rs).gr(rb).num(mb).rc(rc, "cr0"),
            _ => return None,
        },
        _ => return None,
    })
}

/// The SPR names LLVM prints as `mf<name>`/`mt<name>`.
fn spr_name(n: u32, to: bool) -> Option<&'static str> {
    Some(match n {
        1 => "xer",
        3 => "udscr",
        8 => "lr",
        9 => "ctr",
        13 => "uamr",
        17 => "dscr",
        18 => "dsisr",
        19 => "dar",
        22 => "dec",
        25 => "sdr1",
        26 => "srr0",
        27 => "srr1",
        28 => "cfar",
        29 => "amr",
        280 => "asr",
        512 => "spefscr",
        896 => "ppr",
        980 => "esr",
        981 => "dear",
        986 => "tcr",
        988 => "tbhi",
        989 => "tblo",
        990 => "srr2",
        991 => "srr3",
        1018 => "dccr",
        1019 => "iccr",
        4 if !to => "rtcu",
        5 if !to => "rtcl",
        287 if !to => "pvr",
        284 if to => "tbl",
        285 if to => "tbu",
        _ => return None,
    })
}

/// `mfspr`/`mtspr` (`to`), with LLVM's names for the registers it knows.
fn spr_move(rt: u32, n: u32, to: bool) -> Built {
    // The registers the engine follows are operands by name.
    let tracked = match n {
        1 => Some("xer"),
        8 => Some("lr"),
        9 => Some("ctr"),
        _ => None,
    };
    let kind = if tracked.is_some() { Kind::Mov } else { Kind::Other };
    if (528..544).contains(&n) {
        let (ty, idx) = if n < 536 { ("ibat", (n - 528) / 2) } else { ("dbat", (n - 536) / 2) };
        let half = if n.is_multiple_of(2) { "u" } else { "l" };
        return if to { Built::new(format!("mt{ty}{half}"), kind).num(idx).gr(rt) } else { Built::new(format!("mf{ty}{half}"), kind).gw(rt).num(idx) };
    }
    match (spr_name(n, to), to, tracked) {
        (Some(name), true, Some(t)) => Built::new(format!("mt{name}"), kind).gr(rt).ops(vec![Op::Reg(t.into()), Op::Reg(r(rt).into())]).writes(&[t]),
        (Some(name), true, None) => Built::new(format!("mt{name}"), kind).gr(rt),
        (Some(name), false, Some(t)) => Built::new(format!("mf{name}"), kind).gw(rt).ops(vec![Op::Reg(r(rt).into()), Op::Reg(t.into())]).reads(&[t]),
        (Some(name), false, None) => Built::new(format!("mf{name}"), kind).gw(rt),
        (None, true, _) => Built::new("mtspr", Kind::Other).num(n).gr(rt),
        (None, false, _) => Built::new("mfspr", Kind::Other).gw(rt).num(n),
    }
}

/// XO-form arithmetic in opcode 31 (nine bits of XO with the overflow bit beside them).
fn arith31(wide: bool, w: u32) -> Option<Built> {
    let (rt, ra, rb) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5));
    let rc = w & 1 == 1;
    let oe = w & 0x400 != 0;
    let o = if oe { "o" } else { "" };
    let ov: &[&'static str] = if oe { &["xer"] } else { &[] };
    let arith = |m: &str, kind: Kind| Built::new(format!("{m}{o}"), kind).gw(rt).gr(ra).gr(rb).writes(ov).rc(rc, "cr0");
    let unary = |m: &str, kind: Kind| -> Option<Built> {
        if rb != 0 {
            return None;
        }
        Some(Built::new(format!("{m}{o}"), kind).gw(rt).gr(ra).writes(ov).rc(rc, "cr0"))
    };
    let carry = |b: Built| b.reads(&["xer"]).writes(&["xer"]);
    // subf rD, rA, rB is rB - rA: the operands the engine sees are in that order.
    let sub_ops = vec![Op::Reg(r(rt).into()), Op::Reg(r(rb).into()), Op::Reg(r(ra).into())];
    let x9 = field(w, 1, 9);
    Some(match x9 {
        // LLVM writes subf and subfc without `o` as `sub rD, rB, rA` and `subc`.
        40 if !oe => Built::new("sub", Kind::Sub).gw(rt).gr(rb).gr(ra).rc(rc, "cr0"),
        40 => arith("subf", Kind::Sub).ops(sub_ops),
        8 if !oe => Built::new("subc", Kind::Sub).gw(rt).gr(rb).gr(ra).writes(&["xer"]).rc(rc, "cr0"),
        8 => arith("subfc", Kind::Sub).ops(sub_ops).writes(&["xer"]),
        10 => arith("addc", Kind::Add).writes(&["xer"]),
        136 => carry(arith("subfe", Kind::Other)),
        138 => carry(arith("adde", Kind::Other)),
        200 => carry(unary("subfze", Kind::Other)?),
        202 => carry(unary("addze", Kind::Other)?),
        232 => carry(unary("subfme", Kind::Other)?),
        234 => carry(unary("addme", Kind::Other)?),
        104 => unary("neg", Kind::Neg)?,
        235 => arith("mullw", Kind::Mul),
        266 => arith("add", Kind::Add),
        459 => arith("divwu", Kind::Div),
        491 => arith("divw", Kind::Div),
        395 => arith("divweu", Kind::Div),
        427 => arith("divwe", Kind::Div),
        11 if !oe => arith("mulhwu", Kind::Mul),
        75 if !oe => arith("mulhw", Kind::Mul),
        233 if wide => arith("mulld", Kind::Mul),
        457 if wide => arith("divdu", Kind::Div),
        489 if wide => arith("divd", Kind::Div),
        393 if wide => arith("divdeu", Kind::Div),
        425 if wide => arith("divde", Kind::Div),
        9 if wide && !oe => arith("mulhdu", Kind::Mul),
        73 if wide && !oe => arith("mulhd", Kind::Mul),
        _ => return None,
    })
}

/// Opcode 31: register-register integer, indexed loads and stores, SPRs, caches.
fn op31(wide: bool, w: u32) -> Option<Built> {
    let (rt, ra, rb) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5));
    let xo = field(w, 1, 10);
    let rc = w & 1 == 1;
    // isel (A-form): its XO is the low five bits.
    if field(w, 1, 5) == 15 {
        let bc = field(w, 6, 5);
        let m = match bc {
            0 => "isellt",
            1 => "iselgt",
            2 => "iseleq",
            _ => "isel",
        };
        let b = Built::new(m, Kind::Other).gw(rt).g0(ra).gr(rb).reads(&[crf(bc / 4)]);
        return Some(if bc > 2 { b.num(bc) } else { b });
    }
    if let Some(b) = arith31(wide, w) {
        return Some(b);
    }
    // sradi (XS-form): nine bits of XO, the shift's high bit beside them.
    if wide && field(w, 2, 9) == 413 {
        let sh = rb | (field(w, 1, 1) << 5);
        return Some(Built::new("sradi", Kind::Sar).gw(ra).gr(rt).num(sh).ops(logic_imm_ops(ra, rt, i64::from(sh))).writes(&["xer"]).rc(rc, "cr0"));
    }
    // Logical (rS in the rT field, the result in rA).
    let logic = |m: &str, kind: Kind| Built::new(m, kind).gw(ra).gr(rt).gr(rb).rc(rc, "cr0");
    let unary_logic = |m: &str, kind: Kind| -> Option<Built> {
        if rb != 0 {
            return None;
        }
        Some(Built::new(m, kind).gw(ra).gr(rt).rc(rc, "cr0"))
    };
    // Indexed loads and stores.
    let lx = |m: &str, size: u8| Built::new(m, Kind::Load).gw(rt).memx(ra, rb, size);
    let lux = |m: &str, size: u8| Built::new(m, Kind::Load).gw(rt).memx(ra, rb, size).writes(&[r(ra)]);
    let stx = |m: &str, size: u8| Built::new(m, Kind::Store).gr(rt).memx(ra, rb, size);
    let stux = |m: &str, size: u8| Built::new(m, Kind::Store).gr(rt).memx(ra, rb, size).writes(&[r(ra)]);
    let flx = |m: &str, size: u8| Built::new(m, Kind::Load).fw(rt).memx(ra, rb, size);
    let fstx = |m: &str, size: u8| Built::new(m, Kind::Store).fr(rt).memx(ra, rb, size);
    let vlx = |m: &str, size: u8| Built::new(m, Kind::Load).vw(rt).memx(ra, rb, size);
    let vstx = |m: &str, size: u8| Built::new(m, Kind::Store).vr(rt).memx(ra, rb, size);
    // VSX: the low bit is the register's high bit.
    let xt = rt | (field(w, 0, 1) << 5);
    let xlx = |m: &str, size: u8| Built::new(m, Kind::Load).xw(xt).memx(ra, rb, size);
    let xstx = |m: &str, size: u8| Built::new(m, Kind::Store).xr(xt).memx(ra, rb, size);
    // A cache or ordering operation on `rA|0 + rB`.
    let cache = |m: &str| Built::new(m, Kind::Nop).memx(ra, rb, 0);
    // Most X-forms have no record bit.
    let x = |b: Built| if rc { None } else { Some(b) };
    // A compare: L (64-bit) in bit 21, the field in bits 23–25.
    let cmp = |m32: &str, m64: &str| -> Option<Built> {
        let (l, bf) = (field(w, 21, 1), field(w, 23, 3));
        if (l == 1 && !wide) || rc || field(w, 22, 1) != 0 {
            return None;
        }
        let b = Built::new(if l == 1 { m64 } else { m32 }, Kind::Cmp);
        let b = if bf == 0 { b.writes(&["cr0"]) } else { b.cfw(bf) };
        Some(b.gr(ra).gr(rb))
    };
    let vsx_ok = wide;
    Some(match xo {
        0 => cmp("cmpw", "cmpd")?,
        32 => cmp("cmplw", "cmpld")?,
        4 => x(trap(w, "tw", false))?,
        68 if wide => x(trap(w, "td", false))?,
        // Loads and stores.
        23 => x(lx("lwzx", 4))?,
        55 => x(lux("lwzux", 4))?,
        87 => x(lx("lbzx", 1))?,
        119 => x(lux("lbzux", 1))?,
        279 => x(lx("lhzx", 2))?,
        311 => x(lux("lhzux", 2))?,
        343 => x(lx("lhax", 2))?,
        375 => x(lux("lhaux", 2))?,
        151 => x(stx("stwx", 4))?,
        183 => x(stux("stwux", 4))?,
        215 => x(stx("stbx", 1))?,
        247 => x(stux("stbux", 1))?,
        407 => x(stx("sthx", 2))?,
        439 => x(stux("sthux", 2))?,
        534 => x(lx("lwbrx", 4))?,
        790 => x(lx("lhbrx", 2))?,
        662 => x(stx("stwbrx", 4))?,
        918 => x(stx("sthbrx", 2))?,
        // The reservation loads show their hint bit when it's set.
        20 => {
            let b = lx("lwarx", 4);
            if rc { b.num(1) } else { b }
        }
        150 if rc => stx("stwcx", 4).rc(true, "cr0"),
        535 => x(flx("lfsx", 4))?,
        567 => x(flx("lfsux", 4).writes(&[r(ra)]))?,
        599 => x(flx("lfdx", 8))?,
        631 => x(flx("lfdux", 8).writes(&[r(ra)]))?,
        663 => x(fstx("stfsx", 4))?,
        695 => x(fstx("stfsux", 4).writes(&[r(ra)]))?,
        727 => x(fstx("stfdx", 8))?,
        759 => x(fstx("stfdux", 8).writes(&[r(ra)]))?,
        983 => x(fstx("stfiwx", 4))?,
        855 => x(flx("lfiwax", 4))?,
        887 => x(flx("lfiwzx", 4))?,
        597 => {
            // lswi loads NB bytes (0 is 32) into rT and the registers after it, wrapping to r0.
            let n = if rb == 0 { 32 } else { rb };
            let mut b = Built::new("lswi", Kind::Load).gw(rt).g0(ra).num(rb);
            b.writes.extend((1..n.div_ceil(4)).map(|i| r((rt + i) % 32)));
            x(b)?
        }
        725 => x(Built::new("stswi", Kind::Store).gr(rt).g0(ra).num(rb))?,
        533 => x(Built::new("lswx", Kind::Load).gw(rt).memx(ra, rb, 0).reads(&["xer"]))?,
        661 => x(Built::new("stswx", Kind::Store).gr(rt).memx(ra, rb, 0).reads(&["xer"]))?,
        // 64-bit loads and stores.
        21 if wide => x(lx("ldx", 8))?,
        53 if wide => x(lux("ldux", 8))?,
        149 if wide => x(stx("stdx", 8))?,
        181 if wide => x(stux("stdux", 8))?,
        341 if wide => x(lx("lwax", 4))?,
        373 if wide => x(lux("lwaux", 4))?,
        84 if wide => {
            let b = lx("ldarx", 8);
            if rc { b.num(1) } else { b }
        }
        214 if wide && rc => stx("stdcx", 8).rc(true, "cr0"),
        532 if wide => x(lx("ldbrx", 8))?,
        660 if wide => x(stx("stdbrx", 8))?,
        // Logic and shifts.
        28 => logic("and", Kind::And),
        60 => logic("andc", Kind::Other),
        124 if rt == rb => Built::new("not", Kind::Not).gw(ra).gr(rt).rc(rc, "cr0"),
        124 => logic("nor", Kind::Other),
        284 => logic("eqv", Kind::Other),
        316 => logic("xor", Kind::Xor),
        412 => logic("orc", Kind::Other),
        444 if rt == rb => Built::new("mr", Kind::Mov).gw(ra).gr(rt).rc(rc, "cr0"),
        444 => logic("or", Kind::Or),
        476 => logic("nand", Kind::Other),
        24 => logic("slw", Kind::Shl),
        536 => logic("srw", Kind::Shr),
        792 => logic("sraw", Kind::Sar).writes(&["xer"]),
        824 => Built::new("srawi", Kind::Sar).gw(ra).gr(rt).num(rb).ops(logic_imm_ops(ra, rt, i64::from(rb))).writes(&["xer"]).rc(rc, "cr0"),
        26 => unary_logic("cntlzw", Kind::Other)?,
        538 => unary_logic("cnttzw", Kind::Other)?,
        922 => unary_logic("extsh", Kind::MovSx)?,
        954 => unary_logic("extsb", Kind::MovSx)?,
        122 => x(unary_logic("popcntb", Kind::Other)?)?,
        378 => x(unary_logic("popcntw", Kind::Other)?)?,
        508 => x(logic("cmpb", Kind::Other))?,
        27 if wide => logic("sld", Kind::Shl),
        539 if wide => logic("srd", Kind::Shr),
        794 if wide => logic("srad", Kind::Sar).writes(&["xer"]),
        58 if wide => unary_logic("cntlzd", Kind::Other)?,
        570 if wide => unary_logic("cnttzd", Kind::Other)?,
        986 if wide => unary_logic("extsw", Kind::MovSx)?,
        506 if wide => x(unary_logic("popcntd", Kind::Other)?)?,
        779 => x(Built::new("modsw", Kind::Div).gw(rt).gr(ra).gr(rb))?,
        267 => x(Built::new("moduw", Kind::Div).gw(rt).gr(ra).gr(rb))?,
        777 if wide => x(Built::new("modsd", Kind::Div).gw(rt).gr(ra).gr(rb))?,
        265 if wide => x(Built::new("modud", Kind::Div).gw(rt).gr(ra).gr(rb))?,
        // Special registers.
        339 => x(spr_move(rt, (rb << 5) | ra, false))?,
        467 => x(spr_move(rt, (rb << 5) | ra, true))?,
        371 => {
            let n = (rb << 5) | ra;
            x(if n == 269 { Built::new("mftbu", Kind::Other).gw(rt) } else { Built::new("mftb", Kind::Other).gw(rt).num(n) })?
        }
        19 => {
            let all: &[&'static str] = &CR;
            if field(w, 20, 1) == 1 {
                x(Built::new("mfocrf", Kind::Other).gw(rt).num(field(w, 12, 8)).reads(all))?
            } else {
                x(Built::new("mfcr", Kind::Other).gw(rt).reads(all))?
            }
        }
        144 => {
            let fxm = field(w, 12, 8);
            let mut b = if field(w, 20, 1) == 1 {
                Built::new("mtocrf", Kind::Other).num(fxm).gr(rt)
            } else if fxm == 0xff {
                Built::new("mtcr", Kind::Other).gr(rt)
            } else {
                Built::new("mtcrf", Kind::Other).num(fxm).gr(rt)
            };
            b.writes.extend((0..8u32).filter(|i| fxm & (0x80 >> i) != 0).map(crf));
            x(b)?
        }
        512 => x(Built::new("mcrxr", Kind::Other).cfw(field(w, 23, 3)).reads(&["xer"]).writes(&["xer"]))?,
        83 => x(Built::new("mfmsr", Kind::Other).gw(rt))?,
        146 | 178 => {
            if xo == 178 && !wide {
                return None;
            }
            let b = Built::new(if xo == 146 { "mtmsr" } else { "mtmsrd" }, Kind::Other).gr(rt);
            x(if field(w, 16, 1) == 1 { b.num(1) } else { b })?
        }
        595 => x(Built::new("mfsr", Kind::Other).gw(rt).num(field(w, 16, 4)))?,
        210 => x(Built::new("mtsr", Kind::Other).num(field(w, 16, 4)).gr(rt))?,
        659 => x(Built::new("mfsrin", Kind::Other).gw(rt).gr(rb))?,
        242 => x(Built::new("mtsrin", Kind::Other).gr(rt).gr(rb))?,
        // Ordering, caches and the MMU.
        598 => match field(w, 21, 2) {
            0 => Built::new("sync", Kind::Nop),
            1 => Built::new("lwsync", Kind::Nop),
            2 => Built::new("ptesync", Kind::Nop),
            _ => return None,
        },
        854 => Built::new("eieio", Kind::Nop),
        566 => Built::new("tlbsync", Kind::Nop),
        306 => x(Built::new("tlbie", Kind::Other).gr(rb))?,
        274 if wide => x(Built::new("tlbiel", Kind::Other).gr(rb))?,
        978 => x(Built::new("tlbld", Kind::Other).gr(rb))?,
        1010 => x(Built::new("tlbli", Kind::Other).gr(rb))?,
        434 if wide => x(Built::new("slbie", Kind::Other).gr(rb))?,
        498 if wide => x(Built::new("slbia", Kind::Other))?,
        86 => match rt {
            0 => cache("dcbf"),
            1 => cache("dcbfl"),
            _ => return None,
        },
        54 => cache("dcbst"),
        470 => cache("dcbi"),
        982 => cache("icbi"),
        758 => cache("dcba"),
        1014 => cache("dcbz"),
        278 | 246 => {
            let b = cache(if xo == 278 { "dcbt" } else { "dcbtst" });
            if rt == 0 { b } else { b.num(rt) }
        }
        // VMX loads and stores (64-bit modes).
        6 if vsx_ok => x(vlx("lvsl", 0))?,
        38 if vsx_ok => x(vlx("lvsr", 0))?,
        7 if vsx_ok => x(vlx("lvebx", 1))?,
        39 if vsx_ok => x(vlx("lvehx", 2))?,
        71 if vsx_ok => x(vlx("lvewx", 4))?,
        103 if vsx_ok => x(vlx("lvx", 16))?,
        359 if vsx_ok => x(vlx("lvxl", 16))?,
        135 if vsx_ok => x(vstx("stvebx", 1))?,
        167 if vsx_ok => x(vstx("stvehx", 2))?,
        199 if vsx_ok => x(vstx("stvewx", 4))?,
        231 if vsx_ok => x(vstx("stvx", 16))?,
        487 if vsx_ok => x(vstx("stvxl", 16))?,
        // VSX loads, stores and GPR moves.
        844 if vsx_ok => xlx("lxvd2x", 16),
        972 if vsx_ok => xstx("stxvd2x", 16),
        780 if vsx_ok => xlx("lxvw4x", 16),
        908 if vsx_ok => xstx("stxvw4x", 16),
        332 if vsx_ok => xlx("lxvdsx", 8),
        588 if vsx_ok => xlx("lxsdx", 8),
        716 if vsx_ok => xstx("stxsdx", 8),
        524 if vsx_ok => xlx("lxsspx", 4),
        652 if vsx_ok => xstx("stxsspx", 4),
        12 if vsx_ok => xlx("lxsiwzx", 4),
        76 if vsx_ok => xlx("lxsiwax", 4),
        140 if vsx_ok => xstx("stxsiwx", 4),
        51 | 115 if vsx_ok && rb == 0 => {
            // mfvsrd/mfvsrwz rA, XS (LLVM names the FPR forms mffprd/mffprwz).
            let m = match (xo, xt < 32) {
                (51, true) => "mffprd",
                (51, false) => "mfvsrd",
                (_, true) => "mffprwz",
                _ => "mfvsrwz",
            };
            Built::new(m, Kind::Mov).gw(ra).xr(xt)
        }
        179 | 211 | 243 if vsx_ok && rb == 0 => {
            let m = match (xo, xt < 32) {
                (179, true) => "mtfprd",
                (179, false) => "mtvsrd",
                (211, true) => "mtfprwa",
                (211, false) => "mtvsrwa",
                (_, true) => "mtfprwz",
                _ => "mtvsrwz",
            };
            Built::new(m, Kind::Mov).xw(xt).gr(ra)
        }
        _ => return None,
    })
}

/// Opcode 59: single-precision arithmetic.
fn fp_single(wide: bool, w: u32) -> Option<Built> {
    let (t, a, b, c) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5), field(w, 6, 5));
    let rc = w & 1 == 1;
    let xo = field(w, 1, 5);
    Some(match xo {
        18 | 20 | 21 if c == 0 => {
            let (m, kind) = match xo {
                18 => ("fdivs", Kind::Div),
                20 => ("fsubs", Kind::Sub),
                _ => ("fadds", Kind::Add),
            };
            Built::new(m, kind).fw(t).fr(a).fr(b).rc(rc, "cr1")
        }
        25 if b == 0 => Built::new("fmuls", Kind::Mul).fw(t).fr(a).fr(c).rc(rc, "cr1"),
        22 | 24 | 26 if a == 0 && c == 0 => {
            let m = match xo {
                22 => "fsqrts",
                24 => "fres",
                _ => "frsqrtes",
            };
            Built::new(m, Kind::Other).fw(t).fr(b).rc(rc, "cr1")
        }
        28..=31 => {
            let m = match xo {
                28 => "fmsubs",
                29 => "fmadds",
                30 => "fnmsubs",
                _ => "fnmadds",
            };
            Built::new(m, Kind::Other).fw(t).fr(a).fr(c).fr(b).rc(rc, "cr1")
        }
        _ => match field(w, 1, 10) {
            846 if wide && a == 0 => Built::new("fcfids", Kind::Other).fw(t).fr(b).rc(rc, "cr1"),
            974 if wide && a == 0 => Built::new("fcfidus", Kind::Other).fw(t).fr(b).rc(rc, "cr1"),
            _ => return None,
        },
    })
}

/// Opcode 63: double-precision arithmetic, conversions, compares and the FPSCR.
fn fp_double(wide: bool, w: u32) -> Option<Built> {
    let (t, a, b, c) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5), field(w, 6, 5));
    let rc = w & 1 == 1;
    let xo5 = field(w, 1, 5);
    let a_form = match xo5 {
        18 | 20 | 21 if c == 0 => {
            let (m, kind) = match xo5 {
                18 => ("fdiv", Kind::Div),
                20 => ("fsub", Kind::Sub),
                _ => ("fadd", Kind::Add),
            };
            Some(Built::new(m, kind).fw(t).fr(a).fr(b))
        }
        25 if b == 0 => Some(Built::new("fmul", Kind::Mul).fw(t).fr(a).fr(c)),
        22 | 24 | 26 if a == 0 && c == 0 => {
            let m = match xo5 {
                22 => "fsqrt",
                24 => "fre",
                _ => "frsqrte",
            };
            Some(Built::new(m, Kind::Other).fw(t).fr(b))
        }
        23 => Some(Built::new("fsel", Kind::Other).fw(t).fr(a).fr(c).fr(b)),
        28..=31 => {
            let m = match xo5 {
                28 => "fmsub",
                29 => "fmadd",
                30 => "fnmsub",
                _ => "fnmadd",
            };
            Some(Built::new(m, Kind::Other).fw(t).fr(a).fr(c).fr(b))
        }
        _ => None,
    };
    if let Some(bt) = a_form {
        return Some(bt.rc(rc, "cr1"));
    }
    let xo = field(w, 1, 10);
    // One source: frA must be zero.
    let one = |m: &str, kind: Kind| -> Option<Built> {
        if a != 0 {
            return None;
        }
        Some(Built::new(m, kind).fw(t).fr(b).rc(rc, "cr1"))
    };
    let compare = |m: &str| -> Option<Built> {
        if rc || field(w, 21, 2) != 0 {
            return None;
        }
        Some(Built::new(m, Kind::Cmp).cfw(field(w, 23, 3)).fr(a).fr(b))
    };
    Some(match xo {
        0 => compare("fcmpu")?,
        32 => compare("fcmpo")?,
        12 => one("frsp", Kind::Other)?,
        14 => one("fctiw", Kind::Other)?,
        15 => one("fctiwz", Kind::Other)?,
        40 => one("fneg", Kind::Neg)?,
        72 => one("fmr", Kind::Mov)?,
        136 => one("fnabs", Kind::Other)?,
        264 => one("fabs", Kind::Other)?,
        392 => one("frin", Kind::Other)?,
        424 => one("friz", Kind::Other)?,
        456 => one("frip", Kind::Other)?,
        488 => one("frim", Kind::Other)?,
        142 => one("fctiwu", Kind::Other)?,
        143 => one("fctiwuz", Kind::Other)?,
        8 => Built::new("fcpsgn", Kind::Other).fw(t).fr(a).fr(b).rc(rc, "cr1"),
        814 if wide => one("fctid", Kind::Other)?,
        815 if wide => one("fctidz", Kind::Other)?,
        846 if wide => one("fcfid", Kind::Other)?,
        942 if wide => one("fctidu", Kind::Other)?,
        943 if wide => one("fctiduz", Kind::Other)?,
        974 if wide => one("fcfidu", Kind::Other)?,
        583 if a == 0 && b == 0 => Built::new("mffs", Kind::Other).fw(t).rc(rc, "cr1"),
        38 | 70 if a == 0 && b == 0 => Built::new(if xo == 38 { "mtfsb1" } else { "mtfsb0" }, Kind::Other).num(t).rc(rc, "cr1"),
        64 if !rc && w & 0x0063_f800 == 0 => Built::new("mcrfs", Kind::Other).cfw(field(w, 23, 3)).num(field(w, 18, 3)),
        134 if w & 0x007e_0800 == 0 => Built::new("mtfsfi", Kind::Other).num(field(w, 23, 3)).num(field(w, 12, 4)).rc(rc, "cr1"),
        711 if w & 0x0201_0000 == 0 => Built::new("mtfsf", Kind::Other).num(field(w, 17, 8)).fr(b).rc(rc, "cr1"),
        _ => return None,
    })
}

/// The Gekko/Broadway paired-single instructions (opcode 4 in 32-bit mode). Each FPR holds two
/// singles (ps0 and ps1); the names and operand orders are those of the Gekko manual, written
/// with plain register numbers like the rest of the listing.
fn paired(w: u32) -> Option<Built> {
    let (d, a, b, c) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5), field(w, 6, 5));
    let rc = w & 1 == 1;
    let xo5 = field(w, 1, 5);
    // Quantized indexed loads and stores: W in bit 10, I (the GQR) in bits 7–9, XO in bits 1–6.
    if xo5 == 6 || xo5 == 7 {
        if rc {
            return None;
        }
        let (wb, i) = (field(w, 10, 1), field(w, 7, 3));
        let update = field(w, 6, 1) == 1;
        let load = xo5 == 6;
        let m = match (load, update) {
            (true, false) => "psq_lx",
            (true, true) => "psq_lux",
            (false, false) => "psq_stx",
            (false, true) => "psq_stux",
        };
        // W = 1 moves one value (ps0), else both; the size in memory depends on the GQR.
        let bt = Built::new(m, if load { Kind::Load } else { Kind::Store });
        let bt = if load { bt.fw(d) } else { bt.fr(d) };
        let bt = bt.memx(a, b, 0).num(wb).num(i);
        return Some(if update { bt.writes(&[r(a)]) } else { bt });
    }
    let fused = |m: &str| Built::new(m, Kind::Other).fw(d).fr(a).fr(c).fr(b).rc(rc, "cr1");
    Some(match xo5 {
        10 => fused("ps_sum0"),
        11 => fused("ps_sum1"),
        12 if b == 0 => Built::new("ps_muls0", Kind::Other).fw(d).fr(a).fr(c).rc(rc, "cr1"),
        13 if b == 0 => Built::new("ps_muls1", Kind::Other).fw(d).fr(a).fr(c).rc(rc, "cr1"),
        14 => fused("ps_madds0"),
        15 => fused("ps_madds1"),
        18 if c == 0 => Built::new("ps_div", Kind::Other).fw(d).fr(a).fr(b).rc(rc, "cr1"),
        20 if c == 0 => Built::new("ps_sub", Kind::Other).fw(d).fr(a).fr(b).rc(rc, "cr1"),
        21 if c == 0 => Built::new("ps_add", Kind::Other).fw(d).fr(a).fr(b).rc(rc, "cr1"),
        23 => fused("ps_sel"),
        24 if a == 0 && c == 0 => Built::new("ps_res", Kind::Other).fw(d).fr(b).rc(rc, "cr1"),
        25 if b == 0 => Built::new("ps_mul", Kind::Other).fw(d).fr(a).fr(c).rc(rc, "cr1"),
        26 if a == 0 && c == 0 => Built::new("ps_rsqrte", Kind::Other).fw(d).fr(b).rc(rc, "cr1"),
        28 => fused("ps_msub"),
        29 => fused("ps_madd"),
        30 => fused("ps_nmsub"),
        31 => fused("ps_nmadd"),
        _ => match field(w, 1, 10) {
            xo @ (0 | 32 | 64 | 96) => {
                if rc || field(w, 21, 2) != 0 {
                    return None;
                }
                let m = match xo {
                    0 => "ps_cmpu0",
                    32 => "ps_cmpo0",
                    64 => "ps_cmpu1",
                    _ => "ps_cmpo1",
                };
                Built::new(m, Kind::Cmp).cfw(field(w, 23, 3)).fr(a).fr(b)
            }
            xo @ (40 | 72 | 136 | 264) if a == 0 => {
                let (m, kind) = match xo {
                    40 => ("ps_neg", Kind::Other),
                    72 => ("ps_mr", Kind::Mov),
                    136 => ("ps_nabs", Kind::Other),
                    _ => ("ps_abs", Kind::Other),
                };
                Built::new(m, kind).fw(d).fr(b).rc(rc, "cr1")
            }
            xo @ (528 | 560 | 592 | 624) => {
                let m = match xo {
                    528 => "ps_merge00",
                    560 => "ps_merge01",
                    592 => "ps_merge10",
                    _ => "ps_merge11",
                };
                Built::new(m, Kind::Other).fw(d).fr(a).fr(b).rc(rc, "cr1")
            }
            1014 if d == 0 && !rc => Built::new("dcbz_l", Kind::Nop).memx(a, b, 32),
            _ => return None,
        },
    })
}

/// `psq_l`, `psq_lu`, `psq_st` and `psq_stu` (opcodes 56, 57, 60 and 61 in 32-bit mode):
/// `frD, d(rA), W, I` with a 12-bit displacement.
fn psq(w: u32) -> Built {
    let op = w >> 26;
    let (d, a) = (field(w, 21, 5), field(w, 16, 5));
    let (wb, i) = (field(w, 15, 1), field(w, 12, 3));
    let disp = sext(w & 0xfff, 12);
    let (m, load, update) = match op {
        56 => ("psq_l", true, false),
        57 => ("psq_lu", true, true),
        60 => ("psq_st", false, false),
        _ => ("psq_stu", false, true),
    };
    let b = Built::new(m, if load { Kind::Load } else { Kind::Store });
    let b = if load { b.fw(d) } else { b.fr(d) };
    let b = b.mem(a, disp, 0).num(wb).num(i);
    if update { b.writes(&[r(a)]) } else { b }
}

/// AltiVec/VMX (opcode 4 in the 64-bit modes): integer add, subtract, min, max, average,
/// multiply-even/odd and sums; shifts and rotates; logic; merges, packs and unpacks; splats;
/// `vperm`, `vsel`, `vsldoi`; the float arithmetic, estimates, roundings and conversions; the
/// compares (with their `.` forms) and VSCR moves. Not read: decimal, crypto, and the POWER8–10
/// additions beyond the doubleword add and subtract.
fn altivec(w: u32) -> Option<Built> {
    let (t, a, b, c) = (field(w, 21, 5), field(w, 16, 5), field(w, 11, 5), field(w, 6, 5));
    // VA-form: six bits of XO.
    let va = |m: &str| Built::new(m, Kind::Other).vw(t).vr(a).vr(b).vr(c);
    let va_form = match field(w, 0, 6) {
        32 => Some(va("vmhaddshs")),
        33 => Some(va("vmhraddshs")),
        34 => Some(va("vmladduhm")),
        36 => Some(va("vmsumubm")),
        37 => Some(va("vmsummbm")),
        38 => Some(va("vmsumuhm")),
        39 => Some(va("vmsumuhs")),
        40 => Some(va("vmsumshm")),
        41 => Some(va("vmsumshs")),
        42 => Some(va("vsel")),
        43 => Some(va("vperm")),
        44 if c < 16 => Some(Built::new("vsldoi", Kind::Other).vw(t).vr(a).vr(b).num(c)),
        46 => Some(Built::new("vmaddfp", Kind::Other).vw(t).vr(a).vr(c).vr(b)),
        47 => Some(Built::new("vnmsubfp", Kind::Other).vw(t).vr(a).vr(c).vr(b)),
        _ => None,
    };
    if let Some(x) = va_form {
        return Some(x);
    }
    // VC-form compares: ten bits of XO, the record bit above them.
    let cmp = match field(w, 0, 10) {
        6 => Some("vcmpequb"),
        70 => Some("vcmpequh"),
        134 => Some("vcmpequw"),
        198 => Some("vcmpeqfp"),
        454 => Some("vcmpgefp"),
        518 => Some("vcmpgtub"),
        582 => Some("vcmpgtuh"),
        646 => Some("vcmpgtuw"),
        710 => Some("vcmpgtfp"),
        774 => Some("vcmpgtsb"),
        838 => Some("vcmpgtsh"),
        902 => Some("vcmpgtsw"),
        966 => Some("vcmpbfp"),
        _ => None,
    };
    if let Some(m) = cmp {
        return Some(Built::new(m, Kind::Other).vw(t).vr(a).vr(b).rc(field(w, 10, 1) == 1, "cr6"));
    }
    let two = |m: &str| Built::new(m, Kind::Other).vw(t).vr(a).vr(b);
    // One source (vB): vA must be zero.
    let one = |m: &str| if a == 0 { Some(Built::new(m, Kind::Other).vw(t).vr(b)) } else { None };
    // An immediate in the A field: a splat index or a conversion's scale.
    let uim = |m: &str| Built::new(m, Kind::Other).vw(t).vr(b).num(a);
    Some(match field(w, 0, 11) {
        0 => two("vaddubm"),
        64 => two("vadduhm"),
        128 => two("vadduwm"),
        192 => two("vaddudm"),
        384 => two("vaddcuw"),
        512 => two("vaddubs"),
        576 => two("vadduhs"),
        640 => two("vadduws"),
        768 => two("vaddsbs"),
        832 => two("vaddshs"),
        896 => two("vaddsws"),
        1024 => two("vsububm"),
        1088 => two("vsubuhm"),
        1152 => two("vsubuwm"),
        1216 => two("vsubudm"),
        1408 => two("vsubcuw"),
        1536 => two("vsububs"),
        1600 => two("vsubuhs"),
        1664 => two("vsubuws"),
        1792 => two("vsubsbs"),
        1856 => two("vsubshs"),
        1920 => two("vsubsws"),
        2 => two("vmaxub"),
        66 => two("vmaxuh"),
        130 => two("vmaxuw"),
        258 => two("vmaxsb"),
        322 => two("vmaxsh"),
        386 => two("vmaxsw"),
        514 => two("vminub"),
        578 => two("vminuh"),
        642 => two("vminuw"),
        770 => two("vminsb"),
        834 => two("vminsh"),
        898 => two("vminsw"),
        1026 => two("vavgub"),
        1090 => two("vavguh"),
        1154 => two("vavguw"),
        1282 => two("vavgsb"),
        1346 => two("vavgsh"),
        1410 => two("vavgsw"),
        4 => two("vrlb"),
        68 => two("vrlh"),
        132 => two("vrlw"),
        260 => two("vslb"),
        324 => two("vslh"),
        388 => two("vslw"),
        452 => two("vsl"),
        516 => two("vsrb"),
        580 => two("vsrh"),
        644 => two("vsrw"),
        708 => two("vsr"),
        772 => two("vsrab"),
        836 => two("vsrah"),
        900 => two("vsraw"),
        1036 => two("vslo"),
        1100 => two("vsro"),
        1028 => two("vand"),
        1092 => two("vandc"),
        1156 if a == b => Built::new("vmr", Kind::Mov).vw(t).vr(a),
        1156 => two("vor"),
        1220 => two("vxor"),
        1284 if a == b => Built::new("vnot", Kind::Not).vw(t).vr(a),
        1284 => two("vnor"),
        12 => two("vmrghb"),
        76 => two("vmrghh"),
        140 => two("vmrghw"),
        268 => two("vmrglb"),
        332 => two("vmrglh"),
        396 => two("vmrglw"),
        8 => two("vmuloub"),
        72 => two("vmulouh"),
        264 => two("vmulosb"),
        328 => two("vmulosh"),
        520 => two("vmuleub"),
        584 => two("vmuleuh"),
        776 => two("vmulesb"),
        840 => two("vmulesh"),
        137 => two("vmuluwm"),
        14 => two("vpkuhum"),
        78 => two("vpkuwum"),
        142 => two("vpkuhus"),
        206 => two("vpkuwus"),
        270 => two("vpkshus"),
        334 => two("vpkswus"),
        398 => two("vpkshss"),
        462 => two("vpkswss"),
        782 => two("vpkpx"),
        526 => one("vupkhsb")?,
        590 => one("vupkhsh")?,
        654 => one("vupklsb")?,
        718 => one("vupklsh")?,
        10 => two("vaddfp"),
        74 => two("vsubfp"),
        1034 => two("vmaxfp"),
        1098 => two("vminfp"),
        266 => one("vrefp")?,
        330 => one("vrsqrtefp")?,
        394 => one("vexptefp")?,
        458 => one("vlogefp")?,
        522 => one("vrfin")?,
        586 => one("vrfiz")?,
        650 => one("vrfip")?,
        714 => one("vrfim")?,
        778 => uim("vcfux"),
        842 => uim("vcfsx"),
        906 => uim("vctuxs"),
        970 => uim("vctsxs"),
        524 if a < 16 => uim("vspltb"),
        588 if a < 8 => uim("vsplth"),
        652 if a < 4 => uim("vspltw"),
        780 if b == 0 => Built::new("vspltisb", Kind::Other).vw(t).imm(sext(a, 5)),
        844 if b == 0 => Built::new("vspltish", Kind::Other).vw(t).imm(sext(a, 5)),
        908 if b == 0 => Built::new("vspltisw", Kind::Other).vw(t).imm(sext(a, 5)),
        1540 if a == 0 && b == 0 => Built::new("mfvscr", Kind::Other).vw(t),
        1604 if t == 0 && a == 0 => Built::new("mtvscr", Kind::Other).vr(b),
        1544 => two("vsum4ubs"),
        1800 => two("vsum4sbs"),
        1608 => two("vsum4shs"),
        1672 => two("vsum2sws"),
        1928 => two("vsumsws"),
        _ => return None,
    })
}

/// VSX (opcode 60 in the 64-bit modes): the scalar and vector double and single arithmetic and
/// fused multiply-adds, min/max/copysign, the compares into a CR field, logic, merges, `xxpermdi`
/// (with its `xxswapd`/`xxmrghd`/`xxmrgld` forms), `xxsldwi`, `xxspltw`, `xxsel`, and the
/// conversions, roundings, square roots and sign operations of the XX2 group. Not read: the
/// vector compares, test-data-class, quad precision and the POWER9/10 additions.
fn vsx(w: u32) -> Option<Built> {
    let t = field(w, 21, 5) | (field(w, 0, 1) << 5);
    let a = field(w, 16, 5) | (field(w, 2, 1) << 5);
    let b = field(w, 11, 5) | (field(w, 1, 1) << 5);
    // XX4 (xxsel): two bits of XO at 4–5, the C register's high bit at 3.
    if field(w, 4, 2) == 3 {
        let c = field(w, 6, 5) | (field(w, 3, 1) << 5);
        return Some(Built::new("xxsel", Kind::Other).xw(t).xr(a).xr(b).xr(c));
    }
    let x3 = field(w, 3, 8);
    let three = |m: &str, kind: Kind| Built::new(m, kind).xw(t).xr(a).xr(b);
    // The fused multiply-adds also read their target.
    let fma = |m: &str| Built::new(m, Kind::Other).xw(t).xr(a).xr(b).reads(&[vsr(t)]);
    let xx3 = match x3 {
        32 => Some(three("xsadddp", Kind::Add)),
        40 => Some(three("xssubdp", Kind::Sub)),
        48 => Some(three("xsmuldp", Kind::Mul)),
        56 => Some(three("xsdivdp", Kind::Div)),
        0 => Some(three("xsaddsp", Kind::Add)),
        8 => Some(three("xssubsp", Kind::Sub)),
        16 => Some(three("xsmulsp", Kind::Mul)),
        24 => Some(three("xsdivsp", Kind::Div)),
        33 => Some(fma("xsmaddadp")),
        41 => Some(fma("xsmaddmdp")),
        49 => Some(fma("xsmsubadp")),
        57 => Some(fma("xsmsubmdp")),
        161 => Some(fma("xsnmaddadp")),
        169 => Some(fma("xsnmaddmdp")),
        177 => Some(fma("xsnmsubadp")),
        185 => Some(fma("xsnmsubmdp")),
        1 => Some(fma("xsmaddasp")),
        9 => Some(fma("xsmaddmsp")),
        17 => Some(fma("xsmsubasp")),
        25 => Some(fma("xsmsubmsp")),
        129 => Some(fma("xsnmaddasp")),
        137 => Some(fma("xsnmaddmsp")),
        145 => Some(fma("xsnmsubasp")),
        153 => Some(fma("xsnmsubmsp")),
        160 => Some(three("xsmaxdp", Kind::Other)),
        168 => Some(three("xsmindp", Kind::Other)),
        176 => Some(three("xscpsgndp", Kind::Other)),
        96 => Some(three("xvadddp", Kind::Other)),
        104 => Some(three("xvsubdp", Kind::Other)),
        112 => Some(three("xvmuldp", Kind::Other)),
        120 => Some(three("xvdivdp", Kind::Other)),
        64 => Some(three("xvaddsp", Kind::Other)),
        72 => Some(three("xvsubsp", Kind::Other)),
        80 => Some(three("xvmulsp", Kind::Other)),
        88 => Some(three("xvdivsp", Kind::Other)),
        97 => Some(fma("xvmaddadp")),
        105 => Some(fma("xvmaddmdp")),
        113 => Some(fma("xvmsubadp")),
        121 => Some(fma("xvmsubmdp")),
        65 => Some(fma("xvmaddasp")),
        73 => Some(fma("xvmaddmsp")),
        81 => Some(fma("xvmsubasp")),
        89 => Some(fma("xvmsubmsp")),
        192 => Some(three("xvmaxsp", Kind::Other)),
        200 => Some(three("xvminsp", Kind::Other)),
        224 => Some(three("xvmaxdp", Kind::Other)),
        232 => Some(three("xvmindp", Kind::Other)),
        208 => Some(three("xvcpsgnsp", Kind::Other)),
        240 => Some(three("xvcpsgndp", Kind::Other)),
        130 => Some(three("xxland", Kind::Other)),
        138 => Some(three("xxlandc", Kind::Other)),
        146 => Some(three("xxlor", if a == b { Kind::Mov } else { Kind::Other })),
        154 => Some(three("xxlxor", Kind::Xor)),
        162 => Some(three("xxlnor", Kind::Other)),
        170 => Some(three("xxlorc", Kind::Other)),
        178 => Some(three("xxlnand", Kind::Other)),
        186 => Some(three("xxleqv", Kind::Other)),
        18 => Some(three("xxmrghw", Kind::Other)),
        50 => Some(three("xxmrglw", Kind::Other)),
        _ => None,
    };
    if let Some(mut x) = xx3 {
        if x.kind == Kind::Mov {
            x.ops.truncate(2);
        }
        return Some(x);
    }
    // Scalar compares into a CR field.
    if (x3 == 35 || x3 == 43) && field(w, 21, 2) == 0 && field(w, 0, 1) == 0 {
        let m = if x3 == 35 { "xscmpudp" } else { "xscmpodp" };
        return Some(Built::new(m, Kind::Cmp).cfw(field(w, 23, 3)).xr(a).xr(b));
    }
    // xxpermdi (DM in bits 8–9) and xxsldwi (SHW there).
    if field(w, 3, 5) == 10 && field(w, 10, 1) == 0 {
        let dm = field(w, 8, 2);
        return Some(match (dm, a == b) {
            (0, true) => Built::new("xxspltd", Kind::Other).xw(t).xr(a).num(0),
            (3, true) => Built::new("xxspltd", Kind::Other).xw(t).xr(a).num(1),
            (0, _) => three("xxmrghd", Kind::Other),
            (3, _) => three("xxmrgld", Kind::Other),
            (2, true) => Built::new("xxswapd", Kind::Other).xw(t).xr(a),
            _ => three("xxpermdi", Kind::Other).num(dm),
        });
    }
    if field(w, 3, 5) == 2 && field(w, 10, 1) == 0 {
        return Some(three("xxsldwi", Kind::Other).num(field(w, 8, 2)));
    }
    // XX2: one source, nine bits of XO at 2–10.
    let x2 = field(w, 2, 9);
    if x2 == 164 && field(w, 18, 3) == 0 {
        // xxspltw: the word index sits in the low A bits.
        return Some(Built::new("xxspltw", Kind::Other).xw(t).xr(b).num(field(w, 16, 2)));
    }
    if field(w, 16, 5) != 0 {
        return None;
    }
    let one = |m: &str| Built::new(m, Kind::Other).xw(t).xr(b);
    Some(match x2 {
        72 => one("xscvdpuxws"),
        88 => one("xscvdpsxws"),
        328 => one("xscvdpuxds"),
        344 => one("xscvdpsxds"),
        360 => one("xscvuxddp"),
        376 => one("xscvsxddp"),
        265 => one("xscvdpsp"),
        267 => one("xscvdpspn"),
        329 => one("xscvspdp"),
        331 => one("xscvspdpn"),
        296 => one("xscvuxdsp"),
        312 => one("xscvsxdsp"),
        75 => one("xssqrtdp"),
        11 => one("xssqrtsp"),
        345 => one("xsabsdp"),
        361 => one("xsnabsdp"),
        377 => one("xsnegdp"),
        73 => one("xsrdpi"),
        89 => one("xsrdpiz"),
        105 => one("xsrdpip"),
        121 => one("xsrdpim"),
        107 => one("xsrdpic"),
        90 => one("xsredp"),
        74 => one("xsrsqrtedp"),
        281 => one("xsrsp"),
        488 => one("xvcvuxddp"),
        504 => one("xvcvsxddp"),
        232 => one("xvcvuxwdp"),
        248 => one("xvcvsxwdp"),
        136 => one("xvcvspuxws"),
        152 => one("xvcvspsxws"),
        456 => one("xvcvdpuxds"),
        472 => one("xvcvdpsxds"),
        200 => one("xvcvdpuxws"),
        216 => one("xvcvdpsxws"),
        168 => one("xvcvuxwsp"),
        184 => one("xvcvsxwsp"),
        393 => one("xvcvdpsp"),
        457 => one("xvcvspdp"),
        203 => one("xvsqrtdp"),
        139 => one("xvsqrtsp"),
        473 => one("xvabsdp"),
        505 => one("xvnegdp"),
        409 => one("xvabssp"),
        441 => one("xvnegsp"),
        _ => return None,
    })
}

#[cfg(test)]
#[path = "ppc_tests.rs"]
mod tests;

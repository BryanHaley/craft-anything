//! MIPS decoding (MIPS I to IV, the 64-bit MIPS III additions, COP0, the FPU, COP2 as a generic
//! coprocessor, and the MIPS32/MIPS64 Release 2 additions), our own, into the engine's [`Insn`].
//! Either byte order; 32-bit modes name registers by the o32 convention, 64-bit modes by n64's
//! (`a4`..`a7` are `$8`..`$11`). The text follows LLVM's disassembler, which always prints its
//! aliases (`move`, `nop`, `b`, `beqz`, `negu`, `not`, `bal`, `jalr $25`): a listing reads the
//! same as `llvm-objdump -d`, with registers by name where LLVM numbers them.
//!
//! Branches and jumps on MIPS have a delay slot: the instruction after one runs before control
//! moves (a likely branch's only when it's taken). [`delay_slot`] says which instructions have
//! one; the analysis keeps the slot in its branch's block, the address tracker ([`Consts`]) lets
//! the slot finish before a call changes registers, and [`slots_first`] puts the slot before its
//! branch for the lifter. Bytes that aren't a valid instruction give `None`, never a panic.

use crate::decode::{Cond, Flow, Insn, Kind, MemOp, Op};

/// Integer registers by o32 name.
const O32: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8",
    "t9", "k0", "k1", "gp", "sp", "fp", "ra",
];
/// Integer registers by n32/n64 name.
const N64: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8",
    "t9", "k0", "k1", "gp", "sp", "fp", "ra",
];
const FPR: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22",
    "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31",
];
const FCC: [&str; 8] = ["fcc0", "fcc1", "fcc2", "fcc3", "fcc4", "fcc5", "fcc6", "fcc7"];

/// Registers a call may change: `at`, the results, the arguments, the temporaries, `t8`/`t9`
/// and the return address (the same numbers in o32 and n64).
pub const CALLER_SAVED: [usize; 18] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31];
/// o32's argument registers, in order.
pub const O32_ARGS: [&str; 4] = ["a0", "a1", "a2", "a3"];
/// n32 and n64's argument registers, in order.
pub const N64_ARGS: [&str; 8] = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];
/// What an o32 call may change.
pub const O32_CLOBBERED: [&str; 18] = ["at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "ra"];
/// What an n64 call may change.
pub const N64_CLOBBERED: [&str; 18] = ["at", "v0", "v1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t8", "t9", "ra"];

/// The register number of a name in either convention (`a4` is 8, `s8` is `fp`, 30).
pub fn reg_number(name: &str) -> Option<usize> {
    O32.iter().position(|r| *r == name).or_else(|| N64.iter().position(|r| *r == name)).or_else(|| (name == "s8").then_some(30))
}

fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & (u32::MAX >> 31u32.saturating_sub(hi.saturating_sub(lo)))
}

fn sext16(w: u32) -> i64 {
    i64::from(w as u16 as i16)
}

/// An immediate as LLVM writes it: hex, with its sign.
fn signed_hex(v: i64) -> String {
    if v < 0 { format!("-{:#x}", v.unsigned_abs()) } else { format!("{v:#x}") }
}

/// The instruction word at the start of `bytes`.
pub fn word(big: bool, bytes: &[u8]) -> Option<u32> {
    let b: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
}

/// Whether the instruction at the start of `bytes` has a delay slot: `Some(false)` for a branch
/// or jump whose slot always runs, `Some(true)` for a likely branch (its slot runs only when it's
/// taken), `None` for everything else (including `eret`, which has none).
pub fn delay_slot(big: bool, bytes: &[u8]) -> Option<bool> {
    let w = word(big, bytes)?;
    let (op, rs, rt, funct) = (w >> 26, bits(w, 25, 21), bits(w, 20, 16), w & 0x3f);
    match op {
        0 if funct == 8 || funct == 9 => Some(false),
        1 => match rt {
            0 | 1 | 0x10 | 0x11 => Some(false),
            2 | 3 | 0x12 | 0x13 => Some(true),
            _ => None,
        },
        2..=7 | 0x1d => Some(false),
        0x14..=0x17 => Some(true),
        // bc1f/bc1t and bc2f/bc2t; bit 17 makes them likely.
        0x11 | 0x12 if rs == 8 => Some(bits(w, 17, 17) == 1),
        _ => None,
    }
}

/// What an instruction is, gathered before it becomes an [`Insn`].
struct Built {
    mnemonic: String,
    text: Vec<String>,
    ops: Vec<Op>,
    kind: Kind,
    flow: Flow,
    cond: Option<Cond>,
    reads: Vec<&'static str>,
    writes: Vec<&'static str>,
}

/// Register names for one decode.
#[derive(Clone, Copy)]
struct Regs {
    gpr: &'static [&'static str; 32],
    /// 32-bit registers: addresses wrap at 32 bits.
    narrow: bool,
}

impl Regs {
    fn g(self, n: u32) -> &'static str {
        self.gpr.get(n as usize).copied().unwrap_or("?")
    }
}

fn fpr(n: u32) -> &'static str {
    FPR.get(n as usize).copied().unwrap_or("?")
}

fn fcc(n: u32) -> &'static str {
    FCC.get(n as usize).copied().unwrap_or("?")
}

impl Built {
    fn new(mnemonic: impl Into<String>, kind: Kind) -> Built {
        Built { mnemonic: mnemonic.into(), text: Vec::new(), ops: Vec::new(), kind, flow: Flow::Next, cond: None, reads: Vec::new(), writes: Vec::new() }
    }

    /// A general register written (`$zero` never is).
    fn gw(mut self, r: Regs, n: u32) -> Built {
        let name = r.g(n);
        self.text.push(format!("${name}"));
        self.ops.push(Op::Reg(name.into()));
        if n != 0 {
            self.writes.push(name);
        }
        self
    }

    /// A general register read (`$zero` reads as the constant 0, so it isn't a read).
    fn gr(mut self, r: Regs, n: u32) -> Built {
        let name = r.g(n);
        self.text.push(format!("${name}"));
        self.ops.push(Op::Reg(name.into()));
        if n != 0 {
            self.reads.push(name);
        }
        self
    }

    /// A general register both read and written (`lwl`, `sc`, `movz`, `ins`).
    fn grw(self, r: Regs, n: u32) -> Built {
        let b = self.gw(r, n);
        if n != 0 { b.read(r.g(n)) } else { b }
    }

    fn fw(mut self, n: u32) -> Built {
        self.text.push(format!("${}", fpr(n)));
        self.ops.push(Op::Reg(fpr(n).into()));
        self.writes.push(fpr(n));
        self
    }

    fn fr(mut self, n: u32) -> Built {
        self.text.push(format!("${}", fpr(n)));
        self.ops.push(Op::Reg(fpr(n).into()));
        self.reads.push(fpr(n));
        self
    }

    /// A signed immediate.
    fn simm(mut self, v: i64) -> Built {
        self.text.push(signed_hex(v));
        self.ops.push(Op::Imm(v));
        self
    }

    /// An unsigned immediate (logical operations, shift amounts, codes).
    fn uimm(mut self, v: u64) -> Built {
        self.text.push(format!("{v:#x}"));
        self.ops.push(Op::Imm(v as i64));
        self
    }

    /// `disp($base)`, `size` bytes.
    fn mem(mut self, r: Regs, base: u32, disp: i64, size: u8) -> Built {
        let name = r.g(base);
        self.text.push(format!("{}(${name})", signed_hex(disp)));
        self.ops.push(Op::Mem(MemOp {
            base: (base != 0).then(|| name.to_string()),
            index: None,
            index_shift: None,
            scale: 1,
            disp,
            size,
            addr: (base == 0).then_some(disp as u64),
            seg: None,
            step: 0,
        }));
        if base != 0 {
            self.reads.push(name);
        }
        self
    }

    /// `$index($base)` (the MIPS IV indexed FPU accesses).
    fn xmem(mut self, r: Regs, base: u32, index: u32, size: u8) -> Built {
        self.text.push(format!("${}(${})", r.g(index), r.g(base)));
        self.ops.push(Op::Mem(MemOp {
            base: (base != 0).then(|| r.g(base).to_string()),
            index: (index != 0).then(|| r.g(index).to_string()),
            index_shift: None,
            scale: 1,
            disp: 0,
            size,
            addr: None,
            seg: None,
            step: 0,
        }));
        for n in [base, index] {
            if n != 0 {
                self.reads.push(r.g(n));
            }
        }
        self
    }

    fn target(mut self, t: u64) -> Built {
        self.text.push(format!("{t:#x}"));
        self.ops.push(Op::Addr(t));
        self
    }

    /// Text with no operand behind it.
    fn word(mut self, s: impl Into<String>) -> Built {
        self.text.push(s.into());
        self
    }

    /// An operand with no text (a branch's implied `zero`).
    fn op(mut self, o: Op) -> Built {
        self.ops.push(o);
        self
    }

    fn read(mut self, r: &'static str) -> Built {
        self.reads.push(r);
        self
    }

    fn write(mut self, r: &'static str) -> Built {
        self.writes.push(r);
        self
    }

    fn flow(mut self, f: Flow) -> Built {
        self.flow = f;
        self
    }

    fn cond(mut self, c: Cond) -> Built {
        self.cond = Some(c);
        self
    }

    fn kind(mut self, k: Kind) -> Built {
        self.kind = k;
        self
    }

    fn with_ops(mut self, ops: Vec<Op>) -> Built {
        self.ops = ops;
        self
    }

    fn finish(self, addr: u64, mask32: bool, fmt: bool) -> Insn {
        let mask = |t: u64| if mask32 { t & 0xffff_ffff } else { t };
        let flow = match self.flow {
            Flow::Jump { target } => Flow::Jump { target: mask(target) },
            Flow::Cond { target } => Flow::Cond { target: mask(target) },
            Flow::Call { target } => Flow::Call { target: mask(target) },
            f => f,
        };
        let ops = self.ops.into_iter().map(|o| if let Op::Addr(a) = o { Op::Addr(mask(a)) } else { o }).collect();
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
        Insn {
            addr,
            len: 4,
            mnemonic: if fmt { self.mnemonic } else { String::new() },
            operands: if fmt { self.text.join(", ") } else { String::new() },
            kind: self.kind,
            flow,
            cond: self.cond,
            refs: Vec::new(),
            ops,
            reads,
            writes,
            sets_flags: false,
        }
    }
}

/// Decode one instruction word at `addr`; `bits` is 32 or 64 (which also picks o32 or n64
/// register names), `big` the byte order. Every MIPS III/IV instruction decodes in either width:
/// a 32-bit program for a 64-bit processor (a Nintendo 64 game) uses them.
pub fn decode(bits: u32, big: bool, bytes: &[u8], addr: u64, fmt: bool) -> Option<Insn> {
    let w = word(big, bytes)?;
    let r = Regs { gpr: if bits == 64 { &N64 } else { &O32 }, narrow: bits != 64 };
    let b = insn(r, w, addr)?;
    Some(b.finish(addr, bits != 64, fmt))
}

fn insn(r: Regs, w: u32, addr: u64) -> Option<Built> {
    let (op, rs, rt) = (w >> 26, bits(w, 25, 21), bits(w, 20, 16));
    let imm = sext16(w);
    let uimm = u64::from(w & 0xffff);
    let mask = |t: u64| if r.narrow { t & 0xffff_ffff } else { t };
    let branch = mask(addr.wrapping_add(4).wrapping_add((imm << 2) as u64));
    let zero = || Op::Reg("zero".into());
    Some(match op {
        0 => special(r, w)?,
        1 => regimm(r, w, branch)?,
        2 | 3 | 0x1d => {
            let t = mask((addr.wrapping_add(4) & !0x0fff_ffff) | (u64::from(w & 0x03ff_ffff) << 2));
            if op == 2 {
                Built::new("j", Kind::Branch).target(t).flow(Flow::Jump { target: t })
            } else if op == 0x1d {
                // A call that switches to MIPS16 or microMIPS code.
                Built::new("jalx", Kind::Call).target(t).flow(Flow::Call { target: t }).write("ra")
            } else {
                Built::new("jal", Kind::Call).target(t).flow(Flow::Call { target: t }).write("ra")
            }
        }
        4 | 5 | 0x14 | 0x15 => {
            let likely = op >= 0x14;
            let eq = op & 1 == 0;
            let l = if likely { "l" } else { "" };
            if eq && rs == 0 && rt == 0 && !likely {
                return Some(Built::new("b", Kind::Branch).target(branch).flow(Flow::Jump { target: branch }));
            }
            if eq && rs == 0 && rt == 0 {
                // `beql $zero, $zero` always branches (and so always runs its slot).
                return Some(Built::new("beqzl", Kind::Branch).gr(r, 0).target(branch).flow(Flow::Jump { target: branch }));
            }
            if rt == 0 {
                let m = if eq { format!("beqz{l}") } else { format!("bnez{l}") };
                let c = if eq { Cond::RegZero(r.g(rs).into()) } else { Cond::RegNonZero(r.g(rs).into()) };
                Built::new(m, Kind::Other).gr(r, rs).op(zero()).target(branch).flow(Flow::Cond { target: branch }).cond(c)
            } else {
                let m = if eq { format!("beq{l}") } else { format!("bne{l}") };
                let c = match (eq, rs) {
                    (true, 0) => Cond::RegZero(r.g(rt).into()),
                    (false, 0) => Cond::RegNonZero(r.g(rt).into()),
                    (true, _) => Cond::Eq,
                    (false, _) => Cond::Ne,
                };
                Built::new(m, Kind::Other).gr(r, rs).gr(r, rt).target(branch).flow(Flow::Cond { target: branch }).cond(c)
            }
        }
        6 | 7 | 0x16 | 0x17 if rt == 0 => {
            let (m, c) = match op {
                6 => ("blez", Cond::Le),
                7 => ("bgtz", Cond::Gt),
                0x16 => ("blezl", Cond::Le),
                _ => ("bgtzl", Cond::Gt),
            };
            Built::new(m, Kind::Other).gr(r, rs).op(zero()).target(branch).flow(Flow::Cond { target: branch }).cond(c)
        }
        8 | 9 | 0x18 | 0x19 => {
            let m = match op {
                8 => "addi",
                9 => "addiu",
                0x18 => "daddi",
                _ => "daddiu",
            };
            let b = Built::new(m, Kind::Add).gw(r, rt).gr(r, rs).simm(imm);
            if rs == 0 {
                b.kind(Kind::Mov).with_ops(vec![Op::Reg(r.g(rt).into()), Op::Imm(imm)])
            } else if imm == 0 {
                b.kind(Kind::Mov).with_ops(vec![Op::Reg(r.g(rt).into()), Op::Reg(r.g(rs).into())])
            } else {
                b
            }
        }
        0xa => Built::new("slti", Kind::Other).gw(r, rt).gr(r, rs).simm(imm),
        0xb => Built::new("sltiu", Kind::Other).gw(r, rt).gr(r, rs).simm(imm),
        0xc => Built::new("andi", Kind::And).gw(r, rt).gr(r, rs).uimm(uimm),
        0xd => {
            let b = Built::new("ori", Kind::Or).gw(r, rt).gr(r, rs).uimm(uimm);
            if rs == 0 { b.kind(Kind::Mov).with_ops(vec![Op::Reg(r.g(rt).into()), Op::Imm(uimm as i64)]) } else { b }
        }
        0xe => Built::new("xori", Kind::Xor).gw(r, rt).gr(r, rs).uimm(uimm),
        0xf if rs == 0 => {
            // The register holds the upper half of an address (or constant) a later
            // `addiu`/`ori`/load completes.
            let v = (imm << 16) as u64;
            Built::new("lui", Kind::Adrp).gw(r, rt).uimm(uimm).with_ops(vec![Op::Reg(r.g(rt).into()), Op::Addr(v)])
        }
        0x10 => cop0(r, w)?,
        0x11 => cop1(r, w, branch)?,
        0x12 => cop2(r, w, branch)?,
        0x13 => cop1x(r, w)?,
        0x1a | 0x1b => Built::new(if op == 0x1a { "ldl" } else { "ldr" }, Kind::Other).grw(r, rt).mem(r, rs, imm, 8),
        0x1c => special2(r, w)?,
        0x1f => special3(r, w)?,
        0x20..=0x27 | 0x30 | 0x34 | 0x37 => {
            let (m, size) = match op {
                0x20 => ("lb", 1),
                0x21 => ("lh", 2),
                0x22 => ("lwl", 4),
                0x23 => ("lw", 4),
                0x24 => ("lbu", 1),
                0x25 => ("lhu", 2),
                0x26 => ("lwr", 4),
                0x27 => ("lwu", 4),
                0x30 => ("ll", 4),
                0x34 => ("lld", 8),
                _ => ("ld", 8),
            };
            // lwl and lwr merge into what's already in the register.
            if matches!(op, 0x22 | 0x26) {
                Built::new(m, Kind::Other).grw(r, rt).mem(r, rs, imm, size)
            } else {
                Built::new(m, Kind::Load).gw(r, rt).mem(r, rs, imm, size)
            }
        }
        0x28..=0x2e | 0x3f => {
            let (m, size, plain) = match op {
                0x28 => ("sb", 1, true),
                0x29 => ("sh", 2, true),
                0x2a => ("swl", 4, false),
                0x2b => ("sw", 4, true),
                0x2c => ("sdl", 8, false),
                0x2d => ("sdr", 8, false),
                0x2e => ("swr", 4, false),
                _ => ("sd", 8, true),
            };
            let b = Built::new(m, if plain { Kind::Store } else { Kind::Other }).gr(r, rt).mem(r, rs, imm, size);
            // Storing `$zero` stores 0.
            if rt == 0 && plain {
                let mut ops = b.ops.clone();
                if let Some(o) = ops.first_mut() {
                    *o = Op::Imm(0);
                }
                b.with_ops(ops)
            } else {
                b
            }
        }
        // Stores the register and sets it to whether the store happened.
        0x38 | 0x3c => Built::new(if op == 0x38 { "sc" } else { "scd" }, Kind::Other).grw(r, rt).mem(r, rs, imm, if op == 0x38 { 4 } else { 8 }),
        0x2f => Built::new("cache", Kind::Other).uimm(u64::from(rt)).mem(r, rs, imm, 0),
        0x33 => Built::new("pref", Kind::Nop).uimm(u64::from(rt)).mem(r, rs, imm, 0),
        0x31 | 0x35 => {
            let (m, size) = if op == 0x31 { ("lwc1", 4) } else { ("ldc1", 8) };
            Built::new(m, Kind::Load).fw(rt).mem(r, rs, imm, size)
        }
        0x39 | 0x3d => {
            let (m, size) = if op == 0x39 { ("swc1", 4) } else { ("sdc1", 8) };
            Built::new(m, Kind::Store).fr(rt).mem(r, rs, imm, size)
        }
        0x32 | 0x36 | 0x3a | 0x3e => {
            let (m, size) = match op {
                0x32 => ("lwc2", 4),
                0x36 => ("ldc2", 8),
                0x3a => ("swc2", 4),
                _ => ("sdc2", 8),
            };
            Built::new(m, Kind::Other).word(format!("${rt}")).mem(r, rs, imm, size)
        }
        _ => return None,
    })
}

fn special(r: Regs, w: u32) -> Option<Built> {
    let (rs, rt, rd, sa, funct) = (bits(w, 25, 21), bits(w, 20, 16), bits(w, 15, 11), bits(w, 10, 6), w & 0x3f);
    let three = |m: &str, kind: Kind| Built::new(m, kind).gw(r, rd).gr(r, rs).gr(r, rt);
    // rd = rs op rt where one source is `$zero`: a copy of the other (kind and operands only).
    let copy = |b: Built, src: u32| b.kind(Kind::Mov).with_ops(vec![Op::Reg(r.g(rd).into()), Op::Reg(r.g(src).into())]);
    let shift = |m: &str, kind: Kind, extra: u32| {
        Built::new(m, kind).gw(r, rd).gr(r, rt).uimm(u64::from(sa)).with_ops(vec![
            Op::Reg(r.g(rd).into()),
            Op::Reg(r.g(rt).into()),
            Op::Imm(i64::from(sa + extra)),
        ])
    };
    let vshift = |m: &str, kind: Kind| Built::new(m, kind).gw(r, rd).gr(r, rt).gr(r, rs);
    let trap = |m: &str| {
        let code = bits(w, 15, 6);
        let b = Built::new(m, Kind::Other).gr(r, rs).gr(r, rt);
        if code != 0 { b.uimm(u64::from(code)) } else { b }
    };
    Some(match funct {
        0 if rs == 0 => {
            if rt == 0 && rd == 0 {
                match sa {
                    0 => return Some(Built::new("nop", Kind::Nop)),
                    1 => return Some(Built::new("ssnop", Kind::Nop)),
                    3 => return Some(Built::new("ehb", Kind::Nop)),
                    _ => {}
                }
            }
            shift("sll", Kind::Shl, 0)
        }
        1 if bits(w, 17, 17) == 0 && sa == 0 => {
            let m = if bits(w, 16, 16) == 1 { "movt" } else { "movf" };
            let cc = bits(w, 20, 18);
            Built::new(m, Kind::Other).grw(r, rd).gr(r, rs).word(format!("${}", fcc(cc))).read(fcc(cc))
        }
        2 if rs == 0 => shift("srl", Kind::Shr, 0),
        2 if rs == 1 => shift("rotr", Kind::Other, 0),
        3 if rs == 0 => shift("sra", Kind::Sar, 0),
        4 if sa == 0 => vshift("sllv", Kind::Shl),
        6 if sa == 0 => vshift("srlv", Kind::Shr),
        6 if sa == 1 => vshift("rotrv", Kind::Other),
        7 if sa == 0 => vshift("srav", Kind::Sar),
        8 if rt == 0 && rd == 0 && (sa == 0 || sa == 0x10) => {
            let m = if sa == 0x10 { "jr.hb" } else { "jr" };
            let b = Built::new(m, Kind::Branch).gr(r, rs);
            if rs == 31 { b.kind(Kind::Ret).flow(Flow::Return) } else { b.flow(Flow::IndirectJump { slot: None }) }
        }
        9 if rt == 0 && (sa == 0 || sa == 0x10) => {
            let hb = if sa == 0x10 { ".hb" } else { "" };
            if rd == 0 {
                let b = Built::new(format!("jr{hb}"), Kind::Branch).gr(r, rs);
                if rs == 31 { b.kind(Kind::Ret).flow(Flow::Return) } else { b.flow(Flow::IndirectJump { slot: None }) }
            } else {
                let b = Built::new(format!("jalr{hb}"), Kind::Call);
                let b = if rd == 31 { b.gr(r, rs).write("ra") } else { b.gw(r, rd).gr(r, rs) };
                b.with_ops(vec![Op::Reg(r.g(rs).into())]).flow(Flow::IndirectCall { slot: None })
            }
        }
        0xa | 0xb if sa == 0 => Built::new(if funct == 0xa { "movz" } else { "movn" }, Kind::Other).grw(r, rd).gr(r, rs).gr(r, rt),
        0xc => {
            let code = bits(w, 25, 6);
            let b = Built::new("syscall", Kind::Other);
            if code != 0 { b.uimm(u64::from(code)) } else { b }
        }
        0xd => {
            let (c1, c2) = (bits(w, 25, 16), bits(w, 15, 6));
            let b = Built::new("break", Kind::Other).flow(Flow::Stop);
            match (c1, c2) {
                (0, 0) => b,
                (c, 0) => b.uimm(u64::from(c)),
                (c, d) => b.uimm(u64::from(c)).uimm(u64::from(d)),
            }
        }
        // LLVM reads any `sync`, whatever the unused fields hold.
        0xf => {
            if sa == 0 {
                Built::new("sync", Kind::Nop)
            } else {
                Built::new("sync", Kind::Nop).uimm(u64::from(sa))
            }
        }
        0x10 | 0x12 if rs == 0 && rt == 0 && sa == 0 => {
            let (m, src) = if funct == 0x10 { ("mfhi", "hi") } else { ("mflo", "lo") };
            Built::new(m, Kind::Mov).gw(r, rd).read(src).with_ops(vec![Op::Reg(r.g(rd).into()), Op::Reg(src.into())])
        }
        0x11 | 0x13 if rt == 0 && rd == 0 && sa == 0 => {
            let (m, dst) = if funct == 0x11 { ("mthi", "hi") } else { ("mtlo", "lo") };
            Built::new(m, Kind::Mov).gr(r, rs).write(dst).with_ops(vec![Op::Reg(dst.into()), Op::Reg(r.g(rs).into())])
        }
        0x14 if sa == 0 => vshift("dsllv", Kind::Shl),
        0x16 if sa == 0 => vshift("dsrlv", Kind::Shr),
        0x16 if sa == 1 => vshift("drotrv", Kind::Other),
        0x17 if sa == 0 => vshift("dsrav", Kind::Sar),
        0x18 | 0x19 | 0x1c | 0x1d if rd == 0 && sa == 0 => {
            let m = match funct {
                0x18 => "mult",
                0x19 => "multu",
                0x1c => "dmult",
                _ => "dmultu",
            };
            Built::new(m, Kind::Other).gr(r, rs).gr(r, rt).write("hi").write("lo")
        }
        0x1a | 0x1b | 0x1e | 0x1f if rd == 0 && sa == 0 => {
            let m = match funct {
                0x1a => "div",
                0x1b => "divu",
                0x1e => "ddiv",
                _ => "ddivu",
            };
            Built::new(m, Kind::Other).word("$zero").gr(r, rs).gr(r, rt).write("hi").write("lo")
        }
        0x20..=0x27 | 0x2a..=0x2f if sa == 0 => {
            let (m, kind) = match funct {
                0x20 => ("add", Kind::Add),
                0x21 => ("addu", Kind::Add),
                0x22 => ("sub", Kind::Sub),
                0x23 => ("subu", Kind::Sub),
                0x24 => ("and", Kind::And),
                0x25 => ("or", Kind::Or),
                0x26 => ("xor", Kind::Xor),
                0x27 => ("nor", Kind::Other),
                0x2a => ("slt", Kind::Other),
                0x2b => ("sltu", Kind::Other),
                0x2c => ("dadd", Kind::Add),
                0x2d => ("daddu", Kind::Add),
                0x2e => ("dsub", Kind::Sub),
                _ => ("dsubu", Kind::Sub),
            };
            match funct {
                // LLVM's aliases: `move` (addu, daddu or or with `$zero` second), `negu`, `not`.
                0x21 | 0x2d | 0x25 if rt == 0 => copy(Built::new("move", Kind::Mov).gw(r, rd).gr(r, rs), rs),
                0x21 | 0x2d | 0x25 if rs == 0 => copy(three(m, kind), rt),
                0x22 | 0x23 | 0x2e | 0x2f if rs == 0 => {
                    let m = match funct {
                        0x22 => "neg",
                        0x23 => "negu",
                        0x2e => "dneg",
                        _ => "dnegu",
                    };
                    let b = Built::new(m, Kind::Sub).gw(r, rd).gr(r, rt);
                    if rd == rt { b.kind(Kind::Neg) } else { b.with_ops(vec![Op::Reg(r.g(rd).into()), Op::Imm(0), Op::Reg(r.g(rt).into())]) }
                }
                0x27 if rt == 0 => Built::new("not", Kind::Other).gw(r, rd).gr(r, rs),
                _ => three(m, kind),
            }
        }
        0x30..=0x34 | 0x36 => {
            let m = match funct {
                0x30 => "tge",
                0x31 => "tgeu",
                0x32 => "tlt",
                0x33 => "tltu",
                0x34 => "teq",
                _ => "tne",
            };
            trap(m)
        }
        0x38 if rs == 0 => shift("dsll", Kind::Shl, 0),
        0x3a if rs == 0 => shift("dsrl", Kind::Shr, 0),
        0x3a if rs == 1 => shift("drotr", Kind::Other, 0),
        0x3b if rs == 0 => shift("dsra", Kind::Sar, 0),
        0x3c if rs == 0 => shift("dsll32", Kind::Shl, 32),
        0x3e if rs == 0 => shift("dsrl32", Kind::Shr, 32),
        0x3e if rs == 1 => shift("drotr32", Kind::Other, 32),
        0x3f if rs == 0 => shift("dsra32", Kind::Sar, 32),
        _ => return None,
    })
}

fn regimm(r: Regs, w: u32, branch: u64) -> Option<Built> {
    let (rs, rt) = (bits(w, 25, 21), bits(w, 20, 16));
    let imm = sext16(w);
    let cond_branch =
        |m: &str, c: Cond| Built::new(m, Kind::Other).gr(r, rs).op(Op::Reg("zero".into())).target(branch).flow(Flow::Cond { target: branch }).cond(c);
    Some(match rt {
        0 => cond_branch("bltz", Cond::Lt),
        1 => cond_branch("bgez", Cond::Ge),
        2 => cond_branch("bltzl", Cond::Lt),
        3 => cond_branch("bgezl", Cond::Ge),
        8..=0xc | 0xe => {
            let m = match rt {
                8 => "tgei",
                9 => "tgeiu",
                0xa => "tlti",
                0xb => "tltiu",
                0xc => "teqi",
                _ => "tnei",
            };
            Built::new(m, Kind::Other).gr(r, rs).simm(imm)
        }
        // bgezal with `$zero` always calls (`bal`); bltzal with it never branches but still sets
        // `ra`, which position-independent code reads its own address from.
        0x11 if rs == 0 => Built::new("bal", Kind::Call).target(branch).flow(Flow::Call { target: branch }).write("ra"),
        0x10 if rs == 0 => Built::new("bltzal", Kind::Other).gr(r, rs).target(branch).write("ra"),
        0x10..=0x13 => {
            let (m, c) = match rt {
                0x10 => ("bltzal", Cond::Lt),
                0x11 => ("bgezal", Cond::Ge),
                0x12 => ("bltzall", Cond::Lt),
                _ => ("bgezall", Cond::Ge),
            };
            Built::new(m, Kind::Call).gr(r, rs).op(Op::Reg("zero".into())).target(branch).flow(Flow::Call { target: branch }).cond(c).write("ra")
        }
        0x1f => Built::new("synci", Kind::Other).mem(r, rs, imm, 0),
        _ => return None,
    })
}

fn cop0(r: Regs, w: u32) -> Option<Built> {
    let (rs, rt, rd) = (bits(w, 25, 21), bits(w, 20, 16), bits(w, 15, 11));
    let sel = w & 7;
    let zero_mid = bits(w, 10, 3) == 0;
    Some(match rs {
        0 | 1 if zero_mid => Built::new(if rs == 0 { "mfc0" } else { "dmfc0" }, Kind::Other).gw(r, rt).word(format!("${rd}")).uimm(u64::from(sel)),
        4 | 5 if zero_mid => Built::new(if rs == 4 { "mtc0" } else { "dmtc0" }, Kind::Other).gr(r, rt).word(format!("${rd}")).uimm(u64::from(sel)),
        0xb if rd == 12 && bits(w, 10, 0) & !0x20 == 0 => {
            let m = if bits(w, 5, 5) == 1 { "ei" } else { "di" };
            if rt == 0 { Built::new(m, Kind::Other) } else { Built::new(m, Kind::Other).gw(r, rt) }
        }
        0x10..=0x1f if bits(w, 24, 6) == 0 => match w & 0x3f {
            1 => Built::new("tlbr", Kind::Other),
            2 => Built::new("tlbwi", Kind::Other),
            6 => Built::new("tlbwr", Kind::Other),
            8 => Built::new("tlbp", Kind::Other),
            0x18 => Built::new("eret", Kind::Ret).flow(Flow::Return),
            0x1f => Built::new("deret", Kind::Ret).flow(Flow::Return),
            0x20 => Built::new("wait", Kind::Other),
            _ => return None,
        },
        _ => return None,
    })
}

const FP_COND: [&str; 16] = ["f", "un", "eq", "ueq", "olt", "ult", "ole", "ule", "sf", "ngle", "seq", "ngl", "lt", "nge", "le", "ngt"];

fn cop1(r: Regs, w: u32, branch: u64) -> Option<Built> {
    let (rs, rt) = (bits(w, 25, 21), bits(w, 20, 16));
    let (fs, fd, funct) = (bits(w, 15, 11), bits(w, 10, 6), w & 0x3f);
    let low_zero = w & 0x7ff == 0;
    Some(match rs {
        // Moves between the integer and FPU registers.
        0 | 1 | 3 if low_zero => {
            let m = match rs {
                0 => "mfc1",
                1 => "dmfc1",
                _ => "mfhc1",
            };
            Built::new(m, Kind::Mov).gw(r, rt).fr(fs)
        }
        4 | 5 | 7 if low_zero => {
            let m = match rs {
                4 => "mtc1",
                5 => "dmtc1",
                _ => "mthc1",
            };
            Built::new(m, Kind::Mov).gr(r, rt).fw(fs).with_ops(vec![Op::Reg(fpr(fs).into()), Op::Reg(r.g(rt).into())])
        }
        2 if low_zero => Built::new("cfc1", Kind::Other).gw(r, rt).word(format!("${fs}")),
        6 if low_zero => Built::new("ctc1", Kind::Other).gr(r, rt).word(format!("${fs}")),
        8 => {
            let (cc, nd, tf) = (bits(w, 20, 18), bits(w, 17, 17), bits(w, 16, 16));
            let m = format!("bc1{}{}", if tf == 1 { "t" } else { "f" }, if nd == 1 { "l" } else { "" });
            let flag = fcc(cc);
            let c = if tf == 1 { Cond::RegNonZero(flag.into()) } else { Cond::RegZero(flag.into()) };
            let b = Built::new(m, Kind::Other);
            let b = if cc != 0 { b.word(format!("${flag}")) } else { b };
            b.op(Op::Reg(flag.into())).read(flag).target(branch).flow(Flow::Cond { target: branch }).cond(c)
        }
        0x10 | 0x11 | 0x14 | 0x15 => fp_op(r, w, rs, rt, fs, fd, funct)?,
        _ => return None,
    })
}

fn fp_op(r: Regs, w: u32, fmt: u32, ft: u32, fs: u32, fd: u32, funct: u32) -> Option<Built> {
    let t = match fmt {
        0x10 => "s",
        0x11 => "d",
        0x14 => "w",
        _ => "l",
    };
    let float = fmt == 0x10 || fmt == 0x11;
    let two = |m: &str| Built::new(format!("{m}.{t}"), Kind::Other).fw(fd).fr(fs);
    Some(match funct {
        0..=3 if float => {
            let (m, kind) = match funct {
                0 => ("add", Kind::Add),
                1 => ("sub", Kind::Sub),
                2 => ("mul", Kind::Mul),
                _ => ("div", Kind::Other),
            };
            Built::new(format!("{m}.{t}"), kind).fw(fd).fr(fs).fr(ft)
        }
        4..=0xf if float && ft == 0 => {
            let m = ["sqrt", "abs", "mov", "neg", "round.l", "trunc.l", "ceil.l", "floor.l", "round.w", "trunc.w", "ceil.w", "floor.w"]
                .get((funct - 4) as usize)
                .copied()?;
            match m {
                "mov" => two(m).kind(Kind::Mov),
                _ => two(m),
            }
        }
        0x11 if float && bits(w, 17, 17) == 0 => {
            let cc = bits(w, 20, 18);
            let m = if bits(w, 16, 16) == 1 { "movt" } else { "movf" };
            Built::new(format!("{m}.{t}"), Kind::Other).fw(fd).fr(fs).word(format!("${}", fcc(cc))).read(fcc(cc)).read(fpr(fd))
        }
        0x12 | 0x13 if float => {
            let m = if funct == 0x12 { "movz" } else { "movn" };
            Built::new(format!("{m}.{t}"), Kind::Other).fw(fd).fr(fs).gr(r, ft).read(fpr(fd))
        }
        0x15 | 0x16 if float && ft == 0 => two(if funct == 0x15 { "recip" } else { "rsqrt" }),
        0x20 | 0x21 | 0x24 | 0x25 if ft == 0 => {
            let to = match funct {
                0x20 => "s",
                0x21 => "d",
                0x24 => "w",
                _ => "l",
            };
            // A conversion to its own format, or from an integer to an integer, isn't one.
            if to == t || (!float && matches!(to, "w" | "l")) {
                return None;
            }
            Built::new(format!("cvt.{to}.{t}"), Kind::Other).fw(fd).fr(fs)
        }
        0x30..=0x3f if float && bits(w, 7, 6) == 0 => {
            let cc = bits(w, 10, 8);
            let c = FP_COND.get((funct & 0xf) as usize).copied()?;
            let b = Built::new(format!("c.{c}.{t}"), Kind::Other);
            let b = if cc != 0 { b.word(format!("${}", fcc(cc))) } else { b };
            b.op(Op::Reg(fcc(cc).into())).write(fcc(cc)).fr(fs).fr(ft)
        }
        _ => return None,
    })
}

fn cop1x(r: Regs, w: u32) -> Option<Built> {
    let (base, index, fs, fd, funct) = (bits(w, 25, 21), bits(w, 20, 16), bits(w, 15, 11), bits(w, 10, 6), w & 0x3f);
    Some(match funct {
        0 | 1 | 5 if fs == 0 => {
            let (m, size) = match funct {
                0 => ("lwxc1", 4),
                1 => ("ldxc1", 8),
                _ => ("luxc1", 8),
            };
            Built::new(m, Kind::Load).fw(fd).xmem(r, base, index, size)
        }
        8 | 9 | 0xd if fd == 0 => {
            let (m, size) = match funct {
                8 => ("swxc1", 4),
                9 => ("sdxc1", 8),
                _ => ("suxc1", 8),
            };
            Built::new(m, Kind::Store).fr(fs).xmem(r, base, index, size)
        }
        0xf if fd == 0 => Built::new("prefx", Kind::Nop).uimm(u64::from(fs)).xmem(r, base, index, 0),
        0x20 | 0x21 | 0x28 | 0x29 | 0x30 | 0x31 | 0x38 | 0x39 => {
            let m = match funct >> 3 {
                4 => "madd",
                5 => "msub",
                6 => "nmadd",
                _ => "nmsub",
            };
            let t = if funct & 1 == 0 { "s" } else { "d" };
            Built::new(format!("{m}.{t}"), Kind::Other).fw(fd).fr(base).fr(fs).fr(index)
        }
        _ => return None,
    })
}

fn cop2(r: Regs, w: u32, branch: u64) -> Option<Built> {
    let (rs, rt, rd) = (bits(w, 25, 21), bits(w, 20, 16), bits(w, 15, 11));
    let sel = w & 7;
    let zero_mid = bits(w, 10, 3) == 0;
    let low_zero = w & 0x7ff == 0;
    Some(match rs {
        0 | 1 if zero_mid => Built::new(if rs == 0 { "mfc2" } else { "dmfc2" }, Kind::Other).gw(r, rt).word(format!("${rd}")).uimm(u64::from(sel)),
        4 | 5 if zero_mid => Built::new(if rs == 4 { "mtc2" } else { "dmtc2" }, Kind::Other).gr(r, rt).word(format!("${rd}")).uimm(u64::from(sel)),
        2 if low_zero => Built::new("cfc2", Kind::Other).gw(r, rt).word(format!("${rd}")),
        6 if low_zero => Built::new("ctc2", Kind::Other).gr(r, rt).word(format!("${rd}")),
        8 => {
            let (cc, nd, tf) = (bits(w, 20, 18), bits(w, 17, 17), bits(w, 16, 16));
            let m = format!("bc2{}{}", if tf == 1 { "t" } else { "f" }, if nd == 1 { "l" } else { "" });
            Built::new(m, Kind::Other).word(format!("${cc}")).target(branch).flow(Flow::Cond { target: branch })
        }
        0x10..=0x1f => Built::new("c2", Kind::Other).uimm(u64::from(w & 0x01ff_ffff)),
        _ => return None,
    })
}

fn special2(r: Regs, w: u32) -> Option<Built> {
    let (rs, rt, rd, sa, funct) = (bits(w, 25, 21), bits(w, 20, 16), bits(w, 15, 11), bits(w, 10, 6), w & 0x3f);
    Some(match funct {
        0 | 1 | 4 | 5 if rd == 0 && sa == 0 => {
            let m = match funct {
                0 => "madd",
                1 => "maddu",
                4 => "msub",
                _ => "msubu",
            };
            Built::new(m, Kind::Other).gr(r, rs).gr(r, rt).read("hi").read("lo").write("hi").write("lo")
        }
        2 if sa == 0 => Built::new("mul", Kind::Mul).gw(r, rd).gr(r, rs).gr(r, rt).write("hi").write("lo"),
        // The architecture wants rt to repeat rd (one that does not is undefined).
        0x20 | 0x21 | 0x24 | 0x25 if sa == 0 && rt == rd => {
            let m = match funct {
                0x20 => "clz",
                0x21 => "clo",
                0x24 => "dclz",
                _ => "dclo",
            };
            Built::new(m, Kind::Other).gw(r, rd).gr(r, rs)
        }
        0x3f => {
            let code = bits(w, 25, 6);
            let b = Built::new("sdbbp", Kind::Other).flow(Flow::Stop);
            if code != 0 { b.uimm(u64::from(code)) } else { b }
        }
        _ => return None,
    })
}

fn special3(r: Regs, w: u32) -> Option<Built> {
    let (rs, rt, rd, sa, funct) = (bits(w, 25, 21), bits(w, 20, 16), bits(w, 15, 11), bits(w, 10, 6), w & 0x3f);
    // The bit field instructions: position `sa`, and a size or end in `rd`.
    let field = |m: &str, pos: u32, size: u32, insert: bool| {
        let b = Built::new(m, Kind::Other);
        let b = if insert { b.grw(r, rt) } else { b.gw(r, rt) };
        b.gr(r, rs).uimm(u64::from(pos)).uimm(u64::from(size))
    };
    Some(match funct {
        0 => field("ext", sa, rd + 1, false),
        // LLVM names the forms for wide fields and high positions by the plain `dext`/`dins`.
        1 => field("dext", sa, rd + 33, false),
        2 => field("dext", sa + 32, rd + 1, false),
        3 => field("dext", sa, rd + 1, false),
        // The size is the end less the position (an end below the position is undefined; LLVM
        // shows the difference modulo 64, and so do we).
        4 => field("ins", sa, (rd + 1).wrapping_sub(sa) & 0x3f, true),
        5 => field("dins", sa, (rd + 33).wrapping_sub(sa) & 0x3f, true),
        6 => field("dins", sa + 32, (rd + 1).wrapping_sub(sa) & 0x3f, true),
        7 => field("dins", sa, (rd + 1).wrapping_sub(sa) & 0x3f, true),
        0x20 | 0x24 if rs == 0 => {
            let m = match (funct, sa) {
                (0x20, 2) => "wsbh",
                (0x20, 0x10) => "seb",
                (0x20, 0x18) => "seh",
                (0x24, 2) => "dsbh",
                (0x24, 5) => "dshd",
                _ => return None,
            };
            Built::new(m, Kind::Other).gw(r, rd).gr(r, rt)
        }
        0x3b if rs == 0 && sa == 0 => Built::new("rdhwr", Kind::Other).gw(r, rt).word(format!("${rd}")),
        _ => return None,
    })
}

/// How many cases a switch has: the bound of the `sltiu` that checks its index, the first one
/// among `words` (the instructions before the jump, latest first).
pub fn switch_bound(words: impl Iterator<Item = u32>) -> Option<usize> {
    for w in words.take(12) {
        if w >> 26 == 0x0b {
            return usize::try_from(sext16(w)).ok().filter(|n| *n > 0 && *n <= 4096);
        }
    }
    None
}

/// Put each delay slot before the branch, jump or call it belongs to, which is when it runs, so
/// the lifter reads the slot's work (a call's last argument, a return's stack pop) first.
/// `likely` is [`delay_slot`] for an address. A slot that changes a register its branch reads
/// stays after it (the branch read the old value), and so does a likely branch's slot, which runs
/// only when the branch is taken.
pub fn slots_first(v: &mut [Insn], likely: impl Fn(u64) -> Option<bool>) {
    let mut k = 0usize;
    while let (Some(b), Some(s)) = (v.get(k), v.get(k + 1)) {
        let slot = likely(b.addr) == Some(false) && s.addr == b.end();
        // The registers the branch itself reads (not the arguments a caller may have added to
        // a call's reads, or the result to a return's): a jump's or call's register, or a
        // conditional branch's operands.
        let own = |r: &String| match b.flow {
            Flow::Call { .. } | Flow::Jump { .. } => false,
            Flow::Return | Flow::IndirectCall { .. } | Flow::IndirectJump { .. } => matches!(b.ops.first(), Some(Op::Reg(x)) if x == r),
            _ => b.reads.contains(r),
        };
        if slot && !s.writes.iter().any(own) {
            v.swap(k, k + 1);
            k += 2;
        } else {
            k += 1;
        }
    }
}

/// Follows the registers that hold known addresses in a straight run of MIPS code: `lui` and
/// what completes it (`addiu`, `ori`, a load or store's offset, even across a branch's delay
/// slot), copies, `addu` of two known values (the `$gp` set-up of position-independent code), and
/// jumps and calls through a register that holds one. A call changes the caller-saved registers
/// after its delay slot has run.
#[derive(Debug, Clone, Default)]
pub struct Consts {
    vals: [Option<u64>; 32],
    slots: [Option<u64>; 32],
    /// A known address plus an index that isn't known (`addu at, at, t0` after `lui at`): a
    /// load through it reads a table that starts at the address.
    bases: [Option<u64>; 32],
    /// The last instruction was a call: forget the caller-saved registers after this one (its
    /// delay slot).
    call_pending: bool,
    /// 32-bit registers: addresses wrap at 32 bits.
    narrow: bool,
}

impl Consts {
    pub fn new(narrow: bool) -> Consts {
        Consts { narrow, ..Consts::default() }
    }

    pub fn reset(&mut self) {
        *self = Consts::new(self.narrow);
    }

    pub fn value(&self, reg: &str) -> Option<u64> {
        self.vals.get(index(reg)?).copied().flatten()
    }

    /// Set a register's value (`t9` holds a position-independent function's own address).
    pub fn set(&mut self, reg: &str, v: u64) {
        let v = self.fit(v);
        if let Some(x) = index(reg).and_then(|n| self.vals.get_mut(n)) {
            *x = Some(v);
        }
    }

    fn fit(&self, v: u64) -> u64 {
        if self.narrow { u64::from(v as u32) } else { v }
    }

    fn put(&mut self, n: usize, val: Option<u64>, slot: Option<u64>) {
        if let Some(x) = self.vals.get_mut(n) {
            *x = val;
        }
        if let Some(x) = self.slots.get_mut(n) {
            *x = slot;
        }
        if let Some(x) = self.bases.get_mut(n) {
            *x = None;
        }
    }

    /// Update the state with `insn`, adding the addresses it resolves to its `refs` (and a jump or
    /// call through a known register to its flow).
    pub fn apply(&mut self, insn: &mut Insn) {
        let clobber = std::mem::take(&mut self.call_pending);
        self.step(insn);
        if clobber {
            for n in CALLER_SAVED {
                self.put(n, None, None);
            }
        }
        if matches!(insn.flow, Flow::Call { .. } | Flow::IndirectCall { .. }) {
            self.call_pending = true;
        }
    }

    fn step(&mut self, insn: &mut Insn) {
        let reg = |o: Option<&Op>| if let Some(Op::Reg(r)) = o { index(r) } else { None };
        let dst = reg(insn.ops.first());
        let val = |n: Option<usize>| n.and_then(|n| self.vals.get(n).copied().flatten());
        // (register, value, slot) this instruction leaves behind, and a table base.
        let mut result: Option<(usize, Option<u64>, Option<u64>)> = None;
        let mut base_of: Option<(usize, u64)> = None;
        match (insn.kind, insn.ops.get(1), insn.ops.get(2)) {
            (Kind::Adrp, Some(Op::Addr(v)), _) => {
                if let Some(d) = dst {
                    result = Some((d, Some(self.fit(*v)), None));
                }
            }
            (Kind::Add | Kind::Or, Some(Op::Reg(s)), Some(Op::Imm(i))) => {
                if let (Some(d), Some(base)) = (dst, val(index(s))) {
                    let v = if insn.kind == Kind::Or { base | (*i as u64) } else { self.fit(base.wrapping_add(*i as u64)) };
                    insn.refs.push(v);
                    result = Some((d, Some(v), None));
                }
            }
            // 64-bit code builds an address 16 bits at a time: `lui; daddiu; dsll 16; daddiu`.
            (Kind::Shl, Some(Op::Reg(s)), Some(Op::Imm(n))) if (0..64).contains(n) => {
                if let (Some(d), Some(v)) = (dst, val(index(s))) {
                    let shifted = if self.narrow { u64::from((v as u32).wrapping_shl(*n as u32)) } else { v.wrapping_shl(*n as u32) };
                    result = Some((d, Some(shifted), None));
                }
            }
            (Kind::Add, Some(Op::Reg(s)), Some(Op::Reg(t))) => match (dst, val(index(s)), val(index(t))) {
                (Some(d), Some(a), Some(b)) => result = Some((d, Some(self.fit(a.wrapping_add(b))), None)),
                (Some(d), Some(v), None) | (Some(d), None, Some(v)) => base_of = Some((d, v)),
                _ => {}
            },
            (Kind::Mov, Some(Op::Reg(s)), None) => {
                if let (Some(d), Some(n)) = (dst, index(s)) {
                    result = Some((d, val(Some(n)), self.slots.get(n).copied().flatten()));
                }
            }
            (Kind::Load | Kind::Store, Some(Op::Mem(m)), _) => {
                let b = m.base.as_deref().and_then(index);
                if let Some(base) = val(b) {
                    let a = self.fit(base.wrapping_add(m.disp as u64));
                    insn.refs.push(a);
                    if insn.kind == Kind::Load
                        && let Some(d) = dst
                    {
                        result = Some((d, None, Some(a)));
                    }
                } else if let Some(table) = b.and_then(|n| self.bases.get(n).copied().flatten())
                    && insn.kind == Kind::Load
                    && let Some(d) = dst
                {
                    // An entry of a table the index picks: which one isn't known, so it isn't a
                    // reference, but a jump through it is a switch over the table.
                    result = Some((d, None, Some(self.fit(table.wrapping_add(m.disp as u64)))));
                }
            }
            _ => {}
        }
        // A jump or call through a register: to the address it holds, or through the slot it
        // was loaded from.
        if let Flow::IndirectCall { slot: None } | Flow::IndirectJump { slot: None } = insn.flow
            && let Some(n) = reg(insn.ops.first())
        {
            let call = matches!(insn.flow, Flow::IndirectCall { .. });
            if let Some(target) = self.vals.get(n).copied().flatten() {
                insn.flow = if call { Flow::Call { target } } else { Flow::Jump { target } };
            } else if let Some(s) = self.slots.get(n).copied().flatten() {
                insn.flow = if call { Flow::IndirectCall { slot: Some(s) } } else { Flow::IndirectJump { slot: Some(s) } };
            }
        }
        for w in &insn.writes {
            if let Some(n) = index(w) {
                self.put(n, None, None);
            }
        }
        if let Some((d, v, s)) = result {
            self.put(d, v, s);
        }
        if let Some((d, v)) = base_of
            && let Some(x) = self.bases.get_mut(d)
        {
            *x = Some(v);
        }
    }
}

/// The global pointer of a MIPS program: the `_gp` symbol the linker defines (small data is
/// addressed from it, `lw v0, -0x7fac(gp)`).
pub fn global_pointer(bin: &craft_anything_formats::Binary) -> Option<u64> {
    bin.symbols.iter().find(|s| s.defined && s.name == "_gp").map(|s| s.addr)
}

/// A general register's tracker index; `zero` is never one.
fn index(r: &str) -> Option<usize> {
    reg_number(r).filter(|n| *n != 0)
}

/// Whether an instruction is frame bookkeeping in a prologue or epilogue: saving or restoring
/// `ra`, `fp`, `gp` or a callee-saved register (`s0`..`s7`) on the stack, or setting the frame
/// pointer from `sp`.
pub fn frame_save(i: &Insn) -> bool {
    let saved = |r: &str| matches!(r, "ra" | "fp" | "gp") || r.strip_prefix('s').is_some_and(|n| n.parse::<u8>().is_ok_and(|n| n <= 8));
    match (i.kind, i.ops.first(), i.ops.get(1)) {
        (Kind::Store | Kind::Load, Some(Op::Reg(r)), Some(Op::Mem(m))) => saved(r) && m.base.as_deref() == Some("sp"),
        (Kind::Mov, Some(Op::Reg(d)), Some(Op::Reg(s))) => d == "fp" && s == "sp",
        _ => false,
    }
}

/// MIPS instructions with no kind of their own, as statements: set-less-than, multiply and
/// divide through `hi`/`lo`, conditional moves, bit fields, FPU arithmetic and compares,
/// coprocessor moves, system calls. `None` for anything else. `d`, `s` and `t` are the first
/// three operands as the lifter writes them.
pub fn statement(i: &Insn, d: Option<&str>, s: Option<&str>, t: Option<&str>) -> Option<String> {
    let zero = |x: &str| if x == "zero" { "0".to_string() } else { x.to_string() };
    let m = i.mnemonic.as_str();
    let (d, s) = (d.unwrap_or_default(), s.unwrap_or_default());
    let fp = |op: &str| -> Option<String> { Some(format!("{d} = {s} {op} {};", t?)) };
    Some(match m {
        "slt" | "slti" => format!("{d} = {} < {};", zero(s), zero(t?)),
        "sltu" | "sltiu" => {
            let (a, b) = (zero(s), zero(t?));
            // `sltu rd, zero, x` is x != 0; `sltiu rd, x, 1` is x == 0.
            if a == "0" {
                format!("{d} = {b} != 0;")
            } else if b == "0x1" || b == "1" {
                format!("{d} = {a} == 0;")
            } else {
                format!("{d} = {a} < {b}; /* unsigned */")
            }
        }
        "not" => format!("{d} = ~{};", zero(s)),
        "nor" => format!("{d} = ~({} | {});", zero(s), zero(t?)),
        // The operands are the two factors; the product goes to hi and lo.
        "mult" | "dmult" => format!("hi_lo = {} * {};", zero(d), zero(s)),
        "multu" | "dmultu" => format!("hi_lo = {} * {}; /* unsigned */", zero(d), zero(s)),
        "madd" | "maddu" => format!("hi_lo += {} * {};", zero(d), zero(s)),
        "msub" | "msubu" => format!("hi_lo -= {} * {};", zero(d), zero(s)),
        // `div $zero, a, b`: the `$zero` is text only, so the operands are the dividend and divisor.
        "div" | "ddiv" => format!("lo = {d} / {s}; hi = {d} % {s};"),
        "divu" | "ddivu" => format!("lo = {d} / {s}; hi = {d} % {s}; /* unsigned */"),
        "movz" => format!("if ({} == 0) {d} = {};", zero(t?), zero(s)),
        "movn" => format!("if ({} != 0) {d} = {};", zero(t?), zero(s)),
        "rotr" | "drotr" | "drotr32" | "rotrv" | "drotrv" => format!("{d} = rotate_right({}, {});", zero(s), t?),
        "seb" => format!("{d} = (int8_t){};", zero(s)),
        "seh" => format!("{d} = (int16_t){};", zero(s)),
        "clz" | "dclz" => format!("{d} = count_leading_zeros({});", zero(s)),
        "clo" | "dclo" => format!("{d} = count_leading_ones({});", zero(s)),
        "ext" | "dext" => {
            let size = match i.ops.get(3) {
                Some(Op::Imm(v)) => *v,
                _ => return None,
            };
            let mask = if size >= 64 { u64::MAX } else { (1u64 << size.max(0)).wrapping_sub(1) };
            format!("{d} = ({} >> {}) & {mask:#x};", zero(s), t?)
        }
        "add.s" | "add.d" => fp("+")?,
        "sub.s" | "sub.d" => fp("-")?,
        "mul.s" | "mul.d" => fp("*")?,
        "div.s" | "div.d" => fp("/")?,
        "sqrt.s" | "sqrt.d" => format!("{d} = sqrt({s});"),
        "abs.s" | "abs.d" => format!("{d} = fabs({s});"),
        "neg.s" | "neg.d" => format!("{d} = -{s};"),
        "syscall" => "v0 = syscall(v0, a0, a1, a2, a3); /* system call */".into(),
        "mfc0" | "dmfc0" | "cfc1" | "mfc2" | "dmfc2" | "cfc2" | "rdhwr" => {
            format!("{d} = {m}({});", i.operands.split(", ").skip(1).collect::<Vec<_>>().join(", "))
        }
        "mtc0" | "dmtc0" | "ctc1" | "mtc2" | "dmtc2" | "ctc2" => format!("{m}({});", i.operands),
        m if m.starts_with("c.") => {
            // `c.olt.s $f0, $f2` sets the condition flag it names (fcc0 when none).
            let flag = i.writes.first()?;
            let (a, b) = (i.reads.first()?, i.reads.get(1)?);
            let op = match m.split('.').nth(1)? {
                "eq" | "seq" => "==",
                "olt" | "lt" => "<",
                "ole" | "le" => "<=",
                _ => return Some(format!("{flag} = {}({a}, {b});", m.replace('.', "_"))),
            };
            format!("{flag} = {a} {op} {b};")
        }
        // cvt, round, trunc and the rest: `f0 = cvt_s_w(f2);`.
        m if m.contains('.') && i.writes.first().is_some_and(|w| w.starts_with('f')) => {
            let args: Vec<&str> = i.reads.iter().map(String::as_str).collect();
            format!("{d} = {}({});", m.replace('.', "_"), args.join(", "))
        }
        _ => return None,
    })
}

#[cfg(test)]
#[path = "mips_tests.rs"]
mod tests;

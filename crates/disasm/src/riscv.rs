//! RISC-V decoding (RV32 and RV64: I, M, A, F, D and C, Zicsr, Zifencei and the privileged
//! instructions a kernel uses), our own, into the engine's [`Insn`]. Compressed instructions are
//! decoded to what they expand to (their operands, flow and registers) and shown in their own
//! `c.` form; the text follows the standard assembler syntax without pseudo-instructions
//! (`addi a0, zero, 1`, not `li a0, 1`), so a listing reads the same as `objdump -M no-aliases`.
//! Bytes that aren't a valid instruction give `None`, never a panic.

use crate::decode::{Cond, Flow, Insn, Kind, MemOp, Op};

/// Integer registers by their ABI names.
const X: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
    "s9", "s10", "s11", "t3", "t4", "t5", "t6",
];
/// Floating-point registers by their ABI names.
const F: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5",
    "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

/// The integer register number of an ABI name (`a0` is 10), for the address tracker.
pub fn reg_number(name: &str) -> Option<usize> {
    X.iter().position(|r| *r == name).or_else(|| (name == "fp").then_some(8))
}

/// Registers a call may change: the return address, temporaries and arguments.
pub const CALLER_SAVED: [usize; 16] = [1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31];

fn x(n: u32) -> &'static str {
    X.get(n as usize).copied().unwrap_or("?")
}

fn f(n: u32) -> &'static str {
    F.get(n as usize).copied().unwrap_or("?")
}

/// Sign-extend the low `bits` of `v`.
fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(v) << shift) as i64) >> shift
}

fn bit(w: u32, i: u32) -> u32 {
    (w >> i) & 1
}

/// Bits `hi..=lo` of `w` (callers pass constants with `hi >= lo`).
fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & (u32::MAX >> 31u32.saturating_sub(hi.saturating_sub(lo)))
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
}

impl Built {
    fn new(mnemonic: impl Into<String>, kind: Kind) -> Built {
        Built { mnemonic: mnemonic.into(), text: Vec::new(), ops: Vec::new(), kind, flow: Flow::Next, cond: None, reads: Vec::new(), writes: Vec::new() }
    }

    /// An integer register written (x0 is never written).
    fn rd(mut self, n: u32) -> Built {
        self.text.push(x(n).into());
        self.ops.push(Op::Reg(x(n).into()));
        if n != 0 {
            self.writes.push(x(n));
        }
        self
    }

    /// An integer register read (x0 reads as the constant zero, so it isn't a read).
    fn rs(mut self, n: u32) -> Built {
        self.text.push(x(n).into());
        self.ops.push(Op::Reg(x(n).into()));
        if n != 0 {
            self.reads.push(x(n));
        }
        self
    }

    fn frd(mut self, n: u32) -> Built {
        self.text.push(f(n).into());
        self.ops.push(Op::Reg(f(n).into()));
        self.writes.push(f(n));
        self
    }

    fn frs(mut self, n: u32) -> Built {
        self.text.push(f(n).into());
        self.ops.push(Op::Reg(f(n).into()));
        self.reads.push(f(n));
        self
    }

    fn imm(mut self, v: i64) -> Built {
        self.text.push(signed_hex(v));
        self.ops.push(Op::Imm(v));
        self
    }

    /// An immediate shown in hex, as assemblers show shift amounts and upper immediates.
    fn hex(mut self, v: u64) -> Built {
        self.text.push(format!("{v:#x}"));
        self.ops.push(Op::Imm(v as i64));
        self
    }

    /// `disp(base)`, `size` bytes.
    fn mem(mut self, base: u32, disp: i64, size: u8) -> Built {
        self.text.push(format!("{}({})", signed_hex(disp), x(base)));
        self.ops.push(Op::Mem(MemOp {
            index_shift: None,
            base: (base != 0).then(|| x(base).to_string()),
            index: None,
            scale: 1,
            disp,
            size,
            addr: (base == 0).then_some(disp as u64),
            seg: None,
            step: 0,
        }));
        if base != 0 {
            self.reads.push(x(base));
        }
        self
    }

    /// `(base)` for atomics.
    fn amem(mut self, base: u32, size: u8) -> Built {
        self.text.push(format!("({})", x(base)));
        self.ops.push(Op::Mem(MemOp {
            index_shift: None,
            base: Some(x(base).to_string()),
            index: None,
            scale: 1,
            disp: 0,
            size,
            addr: None,
            seg: None,
            step: 0,
        }));
        if base != 0 {
            self.reads.push(x(base));
        }
        self
    }

    fn target(mut self, t: u64) -> Built {
        self.text.push(format!("{t:#x}"));
        self.ops.push(Op::Addr(t));
        self
    }

    fn word(mut self, s: impl Into<String>) -> Built {
        self.text.push(s.into());
        self
    }

    fn flow(mut self, f: Flow) -> Built {
        self.flow = f;
        self
    }

    fn finish(self, addr: u64, len: u8, xlen: u8, fmt: bool) -> Insn {
        let mask = |t: u64| if xlen == 32 { t & 0xffff_ffff } else { t };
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
            len,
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

/// Decode one RISC-V instruction (`xlen` 32 or 64) at `addr` from `bytes`.
pub fn decode(xlen: u8, bytes: &[u8], addr: u64, fmt: bool) -> Option<Insn> {
    let lo = u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]);
    if lo & 3 != 3 {
        let b = compressed(xlen, u32::from(lo), addr)?;
        return Some(b.finish(addr, 2, xlen, fmt));
    }
    // 48-bit and longer encodings aren't standard instructions.
    if lo & 0x1f == 0x1f {
        return None;
    }
    let w = u32::from_le_bytes([*bytes.first()?, *bytes.get(1)?, *bytes.get(2)?, *bytes.get(3)?]);
    let b = full(xlen, w, addr)?;
    Some(b.finish(addr, 4, xlen, fmt))
}

fn csr_name(n: u32) -> String {
    let name = match n {
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        0x100 => "sstatus",
        0x104 => "sie",
        0x105 => "stvec",
        0x106 => "scounteren",
        0x10a => "senvcfg",
        0x140 => "sscratch",
        0x141 => "sepc",
        0x142 => "scause",
        0x143 => "stval",
        0x144 => "sip",
        0x14d => "stimecmp",
        0x180 => "satp",
        0x300 => "mstatus",
        0x301 => "misa",
        0x302 => "medeleg",
        0x303 => "mideleg",
        0x304 => "mie",
        0x305 => "mtvec",
        0x306 => "mcounteren",
        0x30a => "menvcfg",
        0x310 => "mstatush",
        0x31a => "menvcfgh",
        0x340 => "mscratch",
        0x341 => "mepc",
        0x342 => "mcause",
        0x343 => "mtval",
        0x344 => "mip",
        0x3a0 => "pmpcfg0",
        0x3b0 => "pmpaddr0",
        0x7a0 => "tselect",
        0xb00 => "mcycle",
        0xb02 => "minstret",
        0xc00 => "cycle",
        0xc01 => "time",
        0xc02 => "instret",
        0xc81 => "timeh",
        0xf11 => "mvendorid",
        0xf12 => "marchid",
        0xf13 => "mimpid",
        0xf14 => "mhartid",
        _ => return format!("{n:#x}"),
    };
    name.into()
}

fn ordering(w: u32) -> &'static str {
    match (bit(w, 26), bit(w, 25)) {
        (1, 1) => ".aqrl",
        (1, 0) => ".aq",
        (0, 1) => ".rl",
        _ => "",
    }
}

/// A rounding mode as assemblers write it (`dyn` is the one the `frm` register picks).
fn rounding(rm: u32) -> Option<&'static str> {
    match rm {
        0 => Some("rne"),
        1 => Some("rtz"),
        2 => Some("rdn"),
        3 => Some("rup"),
        4 => Some("rmm"),
        7 => Some("dyn"),
        _ => None,
    }
}

/// An immediate as LLVM's disassembler writes it: hex, with its sign (`-0x10`, `0x7f8`).
fn signed_hex(v: i64) -> String {
    if v < 0 { format!("-{:#x}", v.unsigned_abs()) } else { format!("{v:#x}") }
}

fn fence_set(v: u32) -> String {
    let mut s = String::new();
    for (b, c) in [(8, 'i'), (4, 'o'), (2, 'r'), (1, 'w')] {
        if v & b != 0 {
            s.push(c);
        }
    }
    if s.is_empty() { "0".into() } else { s }
}

fn full(xlen: u8, w: u32, addr: u64) -> Option<Built> {
    let rv64 = xlen == 64;
    let (rd, f3, rs1, rs2, f7) = (bits(w, 11, 7), bits(w, 14, 12), bits(w, 19, 15), bits(w, 24, 20), bits(w, 31, 25));
    let imm_i = sext(bits(w, 31, 20), 12);
    let imm_s = sext((bits(w, 31, 25) << 5) | bits(w, 11, 7), 12);
    let imm_b = sext((bit(w, 31) << 12) | (bit(w, 7) << 11) | (bits(w, 30, 25) << 5) | (bits(w, 11, 8) << 1), 13);
    let imm_j = sext((bit(w, 31) << 20) | (bits(w, 19, 12) << 12) | (bit(w, 20) << 11) | (bits(w, 30, 21) << 1), 21);
    let upper = bits(w, 31, 12);
    let rel = |off: i64| addr.wrapping_add(off as u64);
    Some(match bits(w, 6, 0) {
        // lui and auipc: the register holds an address (or constant) the next instruction completes.
        0x37 => {
            let v = sext(upper << 12, 32) as u64;
            let mut b = Built::new("lui", Kind::Adrp).rd(rd).hex(u64::from(upper));
            b.ops.truncate(1);
            b.ops.push(Op::Addr(if rv64 { v } else { v & 0xffff_ffff }));
            b
        }
        0x17 => {
            let v = rel(sext(upper << 12, 32));
            let mut b = Built::new("auipc", Kind::Adrp).rd(rd).hex(u64::from(upper));
            b.ops.truncate(1);
            b.ops.push(Op::Addr(v));
            b
        }
        0x6f => {
            let t = rel(imm_j);
            let (kind, flow) = if rd == 0 { (Kind::Branch, Flow::Jump { target: t }) } else { (Kind::Call, Flow::Call { target: t }) };
            Built::new("jal", kind).rd(rd).target(t).flow(flow)
        }
        0x67 if f3 == 0 => {
            let b = Built::new("jalr", Kind::Other).rd(rd).mem(rs1, imm_i, 0);
            if rd == 0 && rs1 == 1 && imm_i == 0 {
                Built { kind: Kind::Ret, ..b }.flow(Flow::Return)
            } else if rd == 0 {
                Built { kind: Kind::Branch, ..b }.flow(Flow::IndirectJump { slot: None })
            } else {
                Built { kind: Kind::Call, ..b }.flow(Flow::IndirectCall { slot: None })
            }
        }
        0x63 => {
            let (m, c) = match f3 {
                0 => ("beq", Cond::Eq),
                1 => ("bne", Cond::Ne),
                4 => ("blt", Cond::Lt),
                5 => ("bge", Cond::Ge),
                6 => ("bltu", Cond::Below),
                7 => ("bgeu", Cond::AboveEq),
                _ => return None,
            };
            let t = rel(imm_b);
            let cond = match (c, rs2) {
                (Cond::Eq, 0) => Cond::RegZero(x(rs1).into()),
                (Cond::Ne, 0) => Cond::RegNonZero(x(rs1).into()),
                (c, _) => c,
            };
            let mut b = Built::new(m, Kind::Other).rs(rs1).rs(rs2).target(t).flow(Flow::Cond { target: t });
            b.cond = Some(cond);
            b
        }
        0x03 => {
            let (m, size) = match f3 {
                0 => ("lb", 1),
                1 => ("lh", 2),
                2 => ("lw", 4),
                3 if rv64 => ("ld", 8),
                4 => ("lbu", 1),
                5 => ("lhu", 2),
                6 if rv64 => ("lwu", 4),
                _ => return None,
            };
            Built::new(m, Kind::Load).rd(rd).mem(rs1, imm_i, size)
        }
        0x23 => {
            let (m, size) = match f3 {
                0 => ("sb", 1),
                1 => ("sh", 2),
                2 => ("sw", 4),
                3 if rv64 => ("sd", 8),
                _ => return None,
            };
            Built::new(m, Kind::Store).rs(rs2).mem(rs1, imm_s, size)
        }
        0x13 => {
            let shamt_bits = if rv64 { 6 } else { 5 };
            let shamt = bits(w, 19 + shamt_bits, 20);
            let high = if rv64 { bits(w, 31, 26) } else { f7 };
            let shift_ok = |want: u32| if rv64 { high == want >> 1 } else { high == want };
            match f3 {
                0 => {
                    // addi with x0 is a constant; with 0 it copies a register.
                    let kind = if rs1 == 0 || imm_i == 0 { Kind::Mov } else { Kind::Add };
                    let mut b = Built::new("addi", kind).rd(rd).rs(rs1).imm(imm_i);
                    if rs1 == 0 {
                        b.ops = vec![Op::Reg(x(rd).into()), Op::Imm(imm_i)];
                    } else if imm_i == 0 {
                        b.ops.truncate(2);
                    }
                    b
                }
                2 => Built::new("slti", Kind::Other).rd(rd).rs(rs1).imm(imm_i),
                3 => Built::new("sltiu", Kind::Other).rd(rd).rs(rs1).imm(imm_i),
                4 => Built::new("xori", if imm_i == -1 { Kind::Not } else { Kind::Xor }).rd(rd).rs(rs1).imm(imm_i),
                6 => Built::new("ori", Kind::Or).rd(rd).rs(rs1).imm(imm_i),
                7 => Built::new("andi", Kind::And).rd(rd).rs(rs1).imm(imm_i),
                1 if shift_ok(0) => Built::new("slli", Kind::Shl).rd(rd).rs(rs1).hex(u64::from(shamt)),
                5 if shift_ok(0) => Built::new("srli", Kind::Shr).rd(rd).rs(rs1).hex(u64::from(shamt)),
                5 if shift_ok(0x20) => Built::new("srai", Kind::Sar).rd(rd).rs(rs1).hex(u64::from(shamt)),
                _ => return None,
            }
        }
        0x1b if rv64 => {
            let shamt = bits(w, 24, 20);
            match (f3, f7) {
                (0, _) => Built::new("addiw", if rs1 == 0 { Kind::Mov } else { Kind::Add }).rd(rd).rs(rs1).imm(imm_i),
                (1, 0) => Built::new("slliw", Kind::Shl).rd(rd).rs(rs1).hex(u64::from(shamt)),
                (5, 0) => Built::new("srliw", Kind::Shr).rd(rd).rs(rs1).hex(u64::from(shamt)),
                (5, 0x20) => Built::new("sraiw", Kind::Sar).rd(rd).rs(rs1).hex(u64::from(shamt)),
                _ => return None,
            }
        }
        0x33 => {
            let (m, kind) = match (f7, f3) {
                (0, 0) => ("add", Kind::Add),
                (0x20, 0) => ("sub", if rs1 == 0 { Kind::Neg } else { Kind::Sub }),
                (0, 1) => ("sll", Kind::Shl),
                (0, 2) => ("slt", Kind::Other),
                (0, 3) => ("sltu", Kind::Other),
                (0, 4) => ("xor", Kind::Xor),
                (0, 5) => ("srl", Kind::Shr),
                (0x20, 5) => ("sra", Kind::Sar),
                (0, 6) => ("or", Kind::Or),
                (0, 7) => ("and", Kind::And),
                (1, 0) => ("mul", Kind::Mul),
                (1, 1) => ("mulh", Kind::Mul),
                (1, 2) => ("mulhsu", Kind::Mul),
                (1, 3) => ("mulhu", Kind::Mul),
                (1, 4) => ("div", Kind::Div),
                (1, 5) => ("divu", Kind::Div),
                (1, 6) => ("rem", Kind::Div),
                (1, 7) => ("remu", Kind::Div),
                _ => return None,
            };
            Built::new(m, kind).rd(rd).rs(rs1).rs(rs2)
        }
        0x3b if rv64 => {
            let (m, kind) = match (f7, f3) {
                (0, 0) => ("addw", Kind::Add),
                (0x20, 0) => ("subw", Kind::Sub),
                (0, 1) => ("sllw", Kind::Shl),
                (0, 5) => ("srlw", Kind::Shr),
                (0x20, 5) => ("sraw", Kind::Sar),
                (1, 0) => ("mulw", Kind::Mul),
                (1, 4) => ("divw", Kind::Div),
                (1, 5) => ("divuw", Kind::Div),
                (1, 6) => ("remw", Kind::Div),
                (1, 7) => ("remuw", Kind::Div),
                _ => return None,
            };
            Built::new(m, kind).rd(rd).rs(rs1).rs(rs2)
        }
        0x0f => match f3 {
            0 if bits(w, 31, 28) == 8 && bits(w, 27, 20) == 0x33 => Built::new("fence.tso", Kind::Nop),
            0 => Built::new("fence", Kind::Nop).word(fence_set(bits(w, 27, 24))).word(fence_set(bits(w, 23, 20))),
            1 => Built::new("fence.i", Kind::Nop),
            _ => return None,
        },
        0x73 => match f3 {
            0 => match w {
                0x0000_0073 => Built::new("ecall", Kind::Other),
                0x0010_0073 => Built::new("ebreak", Kind::Other).flow(Flow::Stop),
                0x1020_0073 => Built::new("sret", Kind::Ret).flow(Flow::Return),
                0x3020_0073 => Built::new("mret", Kind::Ret).flow(Flow::Return),
                0x1050_0073 => Built::new("wfi", Kind::Nop),
                _ if f7 == 0x09 && rd == 0 => Built::new("sfence.vma", Kind::Other).rs(rs1).rs(rs2),
                _ => return None,
            },
            1..=3 => {
                let m = ["", "csrrw", "csrrs", "csrrc"].get(f3 as usize).copied().unwrap_or("");
                Built::new(m, Kind::Other).rd(rd).word(csr_name(bits(w, 31, 20))).rs(rs1)
            }
            5..=7 => {
                let m = ["", "", "", "", "", "csrrwi", "csrrsi", "csrrci"].get(f3 as usize).copied().unwrap_or("");
                Built::new(m, Kind::Other).rd(rd).word(csr_name(bits(w, 31, 20))).imm(i64::from(rs1))
            }
            _ => return None,
        },
        0x2f => {
            let (suffix, size) = match f3 {
                2 => ("w", 4),
                3 if rv64 => ("d", 8),
                _ => return None,
            };
            let op = match bits(w, 31, 27) {
                0x02 if rs2 == 0 => "lr",
                0x03 => "sc",
                0x01 => "amoswap",
                0x00 => "amoadd",
                0x04 => "amoxor",
                0x0c => "amoand",
                0x08 => "amoor",
                0x10 => "amomin",
                0x14 => "amomax",
                0x18 => "amominu",
                0x1c => "amomaxu",
                _ => return None,
            };
            let m = format!("{op}.{suffix}{}", ordering(w));
            if op == "lr" { Built::new(m, Kind::Load).rd(rd).amem(rs1, size) } else { Built::new(m, Kind::Other).rd(rd).rs(rs2).amem(rs1, size) }
        }
        0x07 => match f3 {
            2 => Built::new("flw", Kind::Load).frd(rd).mem(rs1, imm_i, 4),
            3 => Built::new("fld", Kind::Load).frd(rd).mem(rs1, imm_i, 8),
            _ => return None,
        },
        0x27 => match f3 {
            2 => Built::new("fsw", Kind::Store).frs(rs2).mem(rs1, imm_s, 4),
            3 => Built::new("fsd", Kind::Store).frs(rs2).mem(rs1, imm_s, 8),
            _ => return None,
        },
        op @ (0x43 | 0x47 | 0x4b | 0x4f) => {
            let t = match bits(w, 26, 25) {
                0 => "s",
                1 => "d",
                _ => return None,
            };
            let name = match op {
                0x43 => "fmadd",
                0x47 => "fmsub",
                0x4b => "fnmsub",
                _ => "fnmadd",
            };
            let b = Built::new(format!("{name}.{t}"), Kind::Other).frd(rd).frs(rs1).frs(rs2).frs(bits(w, 31, 27));
            match rounding(f3) {
                Some(r) => b.word(r),
                None => b,
            }
        }
        0x53 => op_fp(rd, f3, rs1, rs2, f7, rv64)?,
        _ => return None,
    })
}

fn op_fp(rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32, rv64: bool) -> Option<Built> {
    let t = |f7: u32| if f7 & 1 == 0 { "s" } else { "d" };
    let rm = |b: Built| match rounding(f3) {
        Some(r) => b.word(r),
        None => b,
    };
    // A conversion that's always exact (single to double, a 32-bit integer to double) is written
    // without its rounding mode when that's the default the assembler encodes (rne).
    let exact = |b: Built| if f3 == 0 { b } else { rm(b) };
    Some(match f7 {
        0x00 | 0x01 | 0x04 | 0x05 | 0x08 | 0x09 | 0x0c | 0x0d => {
            let op = ["fadd", "fsub", "fmul", "fdiv"].get((f7 >> 2) as usize).copied()?;
            rm(Built::new(format!("{op}.{}", t(f7)), Kind::Other).frd(rd).frs(rs1).frs(rs2))
        }
        0x2c | 0x2d if rs2 == 0 => rm(Built::new(format!("fsqrt.{}", t(f7)), Kind::Other).frd(rd).frs(rs1)),
        0x10 | 0x11 => {
            let op = ["fsgnj", "fsgnjn", "fsgnjx"].get(f3 as usize).copied()?;
            Built::new(format!("{op}.{}", t(f7)), Kind::Other).frd(rd).frs(rs1).frs(rs2)
        }
        0x14 | 0x15 => {
            let op = ["fmin", "fmax"].get(f3 as usize).copied()?;
            Built::new(format!("{op}.{}", t(f7)), Kind::Other).frd(rd).frs(rs1).frs(rs2)
        }
        0x20 if rs2 == 1 => rm(Built::new("fcvt.s.d", Kind::Other).frd(rd).frs(rs1)),
        0x21 if rs2 == 0 => exact(Built::new("fcvt.d.s", Kind::Other).frd(rd).frs(rs1)),
        0x50 | 0x51 => {
            let op = ["fle", "flt", "feq"].get(f3 as usize).copied()?;
            Built::new(format!("{op}.{}", t(f7)), Kind::Other).rd(rd).frs(rs1).frs(rs2)
        }
        0x60 | 0x61 => {
            let to = match rs2 {
                0 => "w",
                1 => "wu",
                2 if rv64 => "l",
                3 if rv64 => "lu",
                _ => return None,
            };
            rm(Built::new(format!("fcvt.{to}.{}", t(f7)), Kind::Other).rd(rd).frs(rs1))
        }
        0x68 | 0x69 => {
            let from = match rs2 {
                0 => "w",
                1 => "wu",
                2 if rv64 => "l",
                3 if rv64 => "lu",
                _ => return None,
            };
            let b = Built::new(format!("fcvt.{}.{from}", t(f7)), Kind::Other).frd(rd).rs(rs1);
            if f7 == 0x69 && rs2 < 2 { exact(b) } else { rm(b) }
        }
        0x70 if rs2 == 0 && f3 == 0 => Built::new("fmv.x.w", Kind::Mov).rd(rd).frs(rs1),
        0x71 if rs2 == 0 && f3 == 0 && rv64 => Built::new("fmv.x.d", Kind::Mov).rd(rd).frs(rs1),
        0x70 | 0x71 if rs2 == 0 && f3 == 1 => Built::new(format!("fclass.{}", t(f7)), Kind::Other).rd(rd).frs(rs1),
        0x78 if rs2 == 0 && f3 == 0 => Built::new("fmv.w.x", Kind::Mov).frd(rd).rs(rs1),
        0x79 if rs2 == 0 && f3 == 0 && rv64 => Built::new("fmv.d.x", Kind::Mov).frd(rd).rs(rs1),
        _ => return None,
    })
}

/// A compressed (16-bit) instruction, as the instruction it expands to, named in its `c.` form.
fn compressed(xlen: u8, w: u32, addr: u64) -> Option<Built> {
    let rv64 = xlen == 64;
    // The three-bit register fields name x8..x15.
    let r3 = |lo: u32| bits(w, lo + 2, lo) + 8;
    let rd = bits(w, 11, 7);
    let rs2 = bits(w, 6, 2);
    let imm6 = sext((bit(w, 12) << 5) | bits(w, 6, 2), 6);
    let rel = |off: i64| addr.wrapping_add(off as u64);
    let f3 = bits(w, 15, 13);
    Some(match (bits(w, 1, 0), f3) {
        (0, 0) => {
            let imm = (bits(w, 12, 11) << 4) | (bits(w, 10, 7) << 6) | (bit(w, 6) << 2) | (bit(w, 5) << 3);
            // The all-zero halfword is defined as an illegal instruction: code stops there.
            if w == 0 {
                return Some(Built::new("c.unimp", Kind::Other).flow(Flow::Stop));
            }
            if imm == 0 {
                return None;
            }
            let mut b = Built::new("c.addi4spn", Kind::Add).rd(r3(2)).rs(2).imm(i64::from(imm));
            b.ops = vec![Op::Reg(x(r3(2)).into()), Op::Reg("sp".into()), Op::Imm(i64::from(imm))];
            b
        }
        (0, 1) => {
            let off = (bits(w, 12, 10) << 3) | (bits(w, 6, 5) << 6);
            Built::new("c.fld", Kind::Load).frd(r3(2)).mem(r3(7), i64::from(off), 8)
        }
        (0, 2) => {
            let off = (bits(w, 12, 10) << 3) | (bit(w, 6) << 2) | (bit(w, 5) << 6);
            Built::new("c.lw", Kind::Load).rd(r3(2)).mem(r3(7), i64::from(off), 4)
        }
        (0, 3) if rv64 => {
            let off = (bits(w, 12, 10) << 3) | (bits(w, 6, 5) << 6);
            Built::new("c.ld", Kind::Load).rd(r3(2)).mem(r3(7), i64::from(off), 8)
        }
        (0, 3) => {
            let off = (bits(w, 12, 10) << 3) | (bit(w, 6) << 2) | (bit(w, 5) << 6);
            Built::new("c.flw", Kind::Load).frd(r3(2)).mem(r3(7), i64::from(off), 4)
        }
        (0, 5) => {
            let off = (bits(w, 12, 10) << 3) | (bits(w, 6, 5) << 6);
            Built::new("c.fsd", Kind::Store).frs(r3(2)).mem(r3(7), i64::from(off), 8)
        }
        (0, 6) => {
            let off = (bits(w, 12, 10) << 3) | (bit(w, 6) << 2) | (bit(w, 5) << 6);
            Built::new("c.sw", Kind::Store).rs(r3(2)).mem(r3(7), i64::from(off), 4)
        }
        (0, 7) if rv64 => {
            let off = (bits(w, 12, 10) << 3) | (bits(w, 6, 5) << 6);
            Built::new("c.sd", Kind::Store).rs(r3(2)).mem(r3(7), i64::from(off), 8)
        }
        (0, 7) => {
            let off = (bits(w, 12, 10) << 3) | (bit(w, 6) << 2) | (bit(w, 5) << 6);
            Built::new("c.fsw", Kind::Store).frs(r3(2)).mem(r3(7), i64::from(off), 4)
        }
        (1, 0) if rd == 0 => Built::new("c.nop", Kind::Nop),
        (1, 0) => {
            let mut b = Built::new("c.addi", Kind::Add).rd(rd).imm(imm6);
            b.ops = vec![Op::Reg(x(rd).into()), Op::Reg(x(rd).into()), Op::Imm(imm6)];
            b.reads.push(x(rd));
            b
        }
        (1, 1) if rv64 => {
            if rd == 0 {
                return None;
            }
            let mut b = Built::new("c.addiw", Kind::Add).rd(rd).imm(imm6);
            b.ops = vec![Op::Reg(x(rd).into()), Op::Reg(x(rd).into()), Op::Imm(imm6)];
            b.reads.push(x(rd));
            b
        }
        (1, 1) | (1, 5) => {
            let off = sext(
                (bit(w, 12) << 11)
                    | (bit(w, 11) << 4)
                    | (bits(w, 10, 9) << 8)
                    | (bit(w, 8) << 10)
                    | (bit(w, 7) << 6)
                    | (bit(w, 6) << 7)
                    | (bits(w, 5, 3) << 1)
                    | (bit(w, 2) << 5),
                12,
            );
            let t = rel(off);
            if f3 == 1 {
                let mut b = Built::new("c.jal", Kind::Call).target(t).flow(Flow::Call { target: t });
                b.writes.push("ra");
                b
            } else {
                Built::new("c.j", Kind::Branch).target(t).flow(Flow::Jump { target: t })
            }
        }
        (1, 2) => {
            let mut b = Built::new("c.li", Kind::Mov).rd(rd).imm(imm6);
            b.ops = vec![Op::Reg(x(rd).into()), Op::Imm(imm6)];
            b
        }
        (1, 3) if rd == 2 => {
            let imm = sext((bit(w, 12) << 9) | (bit(w, 6) << 4) | (bit(w, 5) << 6) | (bits(w, 4, 3) << 7) | (bit(w, 2) << 5), 10);
            if imm == 0 {
                return None;
            }
            let mut b = Built::new("c.addi16sp", Kind::Add).rd(2).imm(imm);
            b.ops = vec![Op::Reg("sp".into()), Op::Reg("sp".into()), Op::Imm(imm)];
            b.reads.push("sp");
            b
        }
        (1, 3) => {
            let field = (bit(w, 12) << 5) | bits(w, 6, 2);
            if field == 0 || rd == 0 {
                return None;
            }
            let v = sext(field << 12, 18) as u64;
            let mut b = Built::new("c.lui", Kind::Adrp).rd(rd).hex(u64::from(sext(field, 6) as u32 & 0xfffff));
            b.ops = vec![Op::Reg(x(rd).into()), Op::Addr(if rv64 { v } else { v & 0xffff_ffff })];
            b
        }
        (1, 4) => {
            let r = r3(7);
            let shamt = (bit(w, 12) << 5) | bits(w, 6, 2);
            let one = |m: &'static str, kind: Kind, imm: Op, text: String| {
                let mut b = Built::new(m, kind).rd(r).word(text);
                b.ops = vec![Op::Reg(x(r).into()), Op::Reg(x(r).into()), imm];
                b.reads.push(x(r));
                b
            };
            match bits(w, 11, 10) {
                0 if rv64 || bit(w, 12) == 0 => one("c.srli", Kind::Shr, Op::Imm(i64::from(shamt)), format!("{shamt:#x}")),
                1 if rv64 || bit(w, 12) == 0 => one("c.srai", Kind::Sar, Op::Imm(i64::from(shamt)), format!("{shamt:#x}")),
                2 => one("c.andi", Kind::And, Op::Imm(imm6), signed_hex(imm6)),
                3 => {
                    let (m, kind) = match (bit(w, 12), bits(w, 6, 5)) {
                        (0, 0) => ("c.sub", Kind::Sub),
                        (0, 1) => ("c.xor", Kind::Xor),
                        (0, 2) => ("c.or", Kind::Or),
                        (0, 3) => ("c.and", Kind::And),
                        (1, 0) if rv64 => ("c.subw", Kind::Sub),
                        (1, 1) if rv64 => ("c.addw", Kind::Add),
                        _ => return None,
                    };
                    let mut b = Built::new(m, kind).rd(r).rs(r3(2));
                    b.ops = vec![Op::Reg(x(r).into()), Op::Reg(x(r).into()), Op::Reg(x(r3(2)).into())];
                    b.reads.push(x(r));
                    b
                }
                _ => return None,
            }
        }
        (1, 6) | (1, 7) => {
            let off = sext((bit(w, 12) << 8) | (bits(w, 11, 10) << 3) | (bits(w, 6, 5) << 6) | (bits(w, 4, 3) << 1) | (bit(w, 2) << 5), 9);
            let t = rel(off);
            let r = r3(7);
            let (m, cond) = if f3 == 6 { ("c.beqz", Cond::RegZero(x(r).into())) } else { ("c.bnez", Cond::RegNonZero(x(r).into())) };
            let mut b = Built::new(m, Kind::Other).rs(r).target(t).flow(Flow::Cond { target: t });
            b.cond = Some(cond);
            b
        }
        (2, 0) => {
            let shamt = (bit(w, 12) << 5) | bits(w, 6, 2);
            if rd == 0 || !rv64 && bit(w, 12) == 1 {
                return None;
            }
            let mut b = Built::new("c.slli", Kind::Shl).rd(rd).hex(u64::from(shamt));
            b.ops = vec![Op::Reg(x(rd).into()), Op::Reg(x(rd).into()), Op::Imm(i64::from(shamt))];
            b.reads.push(x(rd));
            b
        }
        (2, 1) => {
            let off = (bit(w, 12) << 5) | (bits(w, 6, 5) << 3) | (bits(w, 4, 2) << 6);
            Built::new("c.fldsp", Kind::Load).frd(rd).mem(2, i64::from(off), 8)
        }
        (2, 2) if rd != 0 => {
            let off = (bit(w, 12) << 5) | (bits(w, 6, 4) << 2) | (bits(w, 3, 2) << 6);
            Built::new("c.lwsp", Kind::Load).rd(rd).mem(2, i64::from(off), 4)
        }
        (2, 3) if rv64 && rd != 0 => {
            let off = (bit(w, 12) << 5) | (bits(w, 6, 5) << 3) | (bits(w, 4, 2) << 6);
            Built::new("c.ldsp", Kind::Load).rd(rd).mem(2, i64::from(off), 8)
        }
        (2, 3) if !rv64 => {
            let off = (bit(w, 12) << 5) | (bits(w, 6, 4) << 2) | (bits(w, 3, 2) << 6);
            Built::new("c.flwsp", Kind::Load).frd(rd).mem(2, i64::from(off), 4)
        }
        (2, 4) => match (bit(w, 12), rd, rs2) {
            (0, 0, 0) => return None,
            (0, r, 0) => {
                let b = Built::new("c.jr", if r == 1 { Kind::Ret } else { Kind::Branch }).rs(r);
                let mut b = b.flow(if r == 1 { Flow::Return } else { Flow::IndirectJump { slot: None } });
                b.ops = vec![
                    Op::Reg("zero".into()),
                    Op::Mem(MemOp { index_shift: None, base: Some(x(r).into()), index: None, scale: 1, disp: 0, size: 0, addr: None, seg: None, step: 0 }),
                ];
                b
            }
            (0, r, s) => {
                if r == 0 {
                    return None;
                }
                let mut b = Built::new("c.mv", Kind::Mov).rd(r).rs(s);
                b.ops = vec![Op::Reg(x(r).into()), Op::Reg(x(s).into())];
                b
            }
            (1, 0, 0) => Built::new("c.ebreak", Kind::Other).flow(Flow::Stop),
            (1, r, 0) => {
                let mut b = Built::new("c.jalr", Kind::Call).rs(r).flow(Flow::IndirectCall { slot: None });
                b.ops = vec![
                    Op::Reg("ra".into()),
                    Op::Mem(MemOp { index_shift: None, base: Some(x(r).into()), index: None, scale: 1, disp: 0, size: 0, addr: None, seg: None, step: 0 }),
                ];
                b.writes.push("ra");
                b
            }
            (1, r, s) => {
                if r == 0 {
                    return None;
                }
                let mut b = Built::new("c.add", Kind::Add).rd(r).rs(s);
                b.ops = vec![Op::Reg(x(r).into()), Op::Reg(x(r).into()), Op::Reg(x(s).into())];
                b.reads.push(x(r));
                b
            }
            _ => return None,
        },
        (2, 5) => {
            let off = (bits(w, 12, 10) << 3) | (bits(w, 9, 7) << 6);
            Built::new("c.fsdsp", Kind::Store).frs(rs2).mem(2, i64::from(off), 8)
        }
        (2, 6) => {
            let off = (bits(w, 12, 9) << 2) | (bits(w, 8, 7) << 6);
            Built::new("c.swsp", Kind::Store).rs(rs2).mem(2, i64::from(off), 4)
        }
        (2, 7) if rv64 => {
            let off = (bits(w, 12, 10) << 3) | (bits(w, 9, 7) << 6);
            Built::new("c.sdsp", Kind::Store).rs(rs2).mem(2, i64::from(off), 8)
        }
        (2, 7) => {
            let off = (bits(w, 12, 9) << 2) | (bits(w, 8, 7) << 6);
            Built::new("c.fswsp", Kind::Store).frs(rs2).mem(2, i64::from(off), 4)
        }
        _ => return None,
    })
}

#[cfg(test)]
#[path = "riscv_tests.rs"]
mod tests;

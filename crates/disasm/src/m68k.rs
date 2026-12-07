//! Motorola 68000-family decoding (68000 to 68040, with the 68881/68882 FPU), our own, into the
//! engine's [`Insn`]: classic Mac OS, Amiga, Atari ST and Mega Drive code. Big-endian 16-bit
//! words; every addressing mode, including the 68020's full extension words. Text is Motorola
//! syntax (`move.l d0,-(sp)`); A-line words (classic Mac OS traps) are named calls where the trap
//! is known (`_ExitToShell`). Bytes that aren't a valid instruction give `None`, never a panic.

use crate::decode::{Cond, Flow, Insn, Kind, MemOp, Op};

/// Reads big-endian words from the instruction stream.
struct Words<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Words<'_> {
    fn u16(&mut self) -> Option<u16> {
        let b = self.bytes.get(self.at..self.at + 2)?;
        self.at += 2;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }

    fn u32(&mut self) -> Option<u32> {
        let hi = u32::from(self.u16()?);
        let lo = u32::from(self.u16()?);
        Some((hi << 16) | lo)
    }

    fn i16(&mut self) -> Option<i64> {
        Some(i64::from(self.u16()? as i16))
    }

    fn i32(&mut self) -> Option<i64> {
        Some(i64::from(self.u32()? as i32))
    }
}

/// An operation size.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sz {
    B,
    W,
    L,
}

impl Sz {
    fn suffix(self) -> &'static str {
        match self {
            Sz::B => ".b",
            Sz::W => ".w",
            Sz::L => ".l",
        }
    }

    fn bytes(self) -> u8 {
        match self {
            Sz::B => 1,
            Sz::W => 2,
            Sz::L => 4,
        }
    }

    /// The size in bits 7-6 of most instructions (`00` byte, `01` word, `10` long).
    fn from_76(w: u16) -> Option<Sz> {
        match (w >> 6) & 3 {
            0 => Some(Sz::B),
            1 => Some(Sz::W),
            2 => Some(Sz::L),
            _ => None,
        }
    }
}

const D: [&str; 8] = ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"];
const A: [&str; 8] = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "sp"];

fn dreg(n: u16) -> &'static str {
    D.get(usize::from(n & 7)).copied().unwrap_or("d0")
}

fn areg(n: u16) -> &'static str {
    A.get(usize::from(n & 7)).copied().unwrap_or("a0")
}

fn hex(v: i64) -> String {
    if v < 0 { format!("-${:x}", v.unsigned_abs()) } else { format!("${v:x}") }
}

/// A decoded effective address: its text, operand, the registers it reads and writes, and the
/// address it names when that doesn't depend on registers.
struct Ea {
    text: String,
    op: Op,
    reads: Vec<&'static str>,
    writes: Vec<&'static str>,
    /// For a register operand: written when it's the destination.
    reg: Option<&'static str>,
    addr: Option<u64>,
}

impl Ea {
    fn reg(r: &'static str) -> Ea {
        Ea { text: r.into(), op: Op::Reg(r.into()), reads: Vec::new(), writes: Vec::new(), reg: Some(r), addr: None }
    }

    fn mem(text: String, m: MemOp, reads: Vec<&'static str>, writes: Vec<&'static str>) -> Ea {
        let addr = m.addr;
        Ea { text, op: Op::Mem(m), reads, writes, reg: None, addr }
    }

    fn is_mem(&self) -> bool {
        matches!(self.op, Op::Mem(_))
    }
}

fn mem_op(base: Option<&str>, index: Option<&str>, scale: u8, disp: i64, size: u8, addr: Option<u64>) -> MemOp {
    MemOp { index_shift: None, base: base.map(str::to_string), index: index.map(str::to_string), scale, disp, size, addr, seg: None, step: 0 }
}

/// How far `(An)+` and `-(An)` move An for an access of `bytes`: a byte access through the
/// stack pointer still moves it by 2, to keep it even.
fn step(reg: u16, bytes: u8) -> i8 {
    let b = i8::try_from(bytes).unwrap_or(0);
    if reg == 7 && b == 1 { 2 } else { b }
}

/// An index register from an extension word: `d0.w*2`.
fn index(ext: u16) -> (&'static str, String, u8) {
    let r = if ext & 0x8000 != 0 { areg(ext >> 12) } else { dreg(ext >> 12) };
    let size = if ext & 0x0800 != 0 { "l" } else { "w" };
    let scale = 1u8 << ((ext >> 9) & 3);
    let text = if scale == 1 { format!("{r}.{size}") } else { format!("{r}.{size}*{scale}") };
    (r, text, scale)
}

/// The indexed modes, (An,Xn) and (PC,Xn): a brief extension word, or the 68020's full one with
/// base and outer displacements and memory indirection. `base` is `None` for the PC (whose value
/// is `pc`, the extension word's address).
fn indexed(w: &mut Words<'_>, base: Option<&'static str>, pc: u64, size: u8) -> Option<Ea> {
    let ext = w.u16()?;
    let (xr, xtext, scale) = index(ext);
    let base_text = base.unwrap_or("pc");
    if ext & 0x0100 == 0 {
        // Brief: 8-bit displacement.
        let disp = i64::from(ext as u8 as i8);
        let addr = base.is_none().then(|| pc.wrapping_add(disp as u64));
        let text = match addr {
            Some(a) => format!("${a:x}(pc,{xtext})"),
            None => format!("{}({base_text},{xtext})", hex(disp)),
        };
        let mut reads = vec![xr];
        reads.extend(base);
        return Some(Ea::mem(text, mem_op(base, Some(xr), scale, disp, size, None), reads, Vec::new()));
    }
    // Full extension word (68020+).
    let base_suppressed = ext & 0x0080 != 0;
    let index_suppressed = ext & 0x0040 != 0;
    // A base displacement size of 00 is reserved; it reads as none (as GNU's disassembler and
    // the 68000, which ignores the full format, both take it), so the length is the same.
    let bd = match (ext >> 4) & 3 {
        2 => w.i16()?,
        3 => w.i32()?,
        _ => 0,
    };
    let iis = ext & 7;
    let od = match iis & 3 {
        0 | 1 => 0,
        2 => w.i16()?,
        _ => w.i32()?,
    };
    let base_shown = if base_suppressed { String::new() } else { base_text.to_string() };
    let idx_shown = if index_suppressed { String::new() } else { xtext.clone() };
    let inner = [hex(bd), base_shown, idx_shown].into_iter().filter(|s| !s.is_empty() && s != "$0").collect::<Vec<_>>().join(",");
    let text = if iis == 0 { format!("({inner})") } else { format!("([{inner}],{})", hex(od)) };
    let mut reads = Vec::new();
    if !base_suppressed {
        reads.extend(base);
    }
    if !index_suppressed {
        reads.push(xr);
    }
    let pc_addr = (base.is_none() && !base_suppressed && index_suppressed && iis == 0).then(|| pc.wrapping_add(bd as u64));
    Some(Ea::mem(text, mem_op(base.filter(|_| !base_suppressed), (!index_suppressed).then_some(xr), scale, bd, size, pc_addr), reads, Vec::new()))
}

// The addressing modes, as bits, and the classes the 68000 manuals give each instruction's
// operands: data (not An), memory (not Dn or An), control (an address with no side effect),
// alterable (not PC-relative or immediate).
const M_DN: u16 = 1;
const M_AN: u16 = 2;
const M_IND: u16 = 4;
const M_POST: u16 = 8;
const M_PRE: u16 = 16;
const M_DISP: u16 = 32;
const M_IDX: u16 = 64;
const M_ABSW: u16 = 128;
const M_ABSL: u16 = 256;
const M_PCD: u16 = 512;
const M_PCX: u16 = 1024;
const M_IMM: u16 = 2048;
const ALL: u16 = 0x0fff;
const DATA: u16 = ALL & !M_AN;
const MEMORY: u16 = ALL & !(M_DN | M_AN);
const CONTROL: u16 = M_IND | M_DISP | M_IDX | M_ABSW | M_ABSL | M_PCD | M_PCX;
const ALTERABLE: u16 = ALL & !(M_PCD | M_PCX | M_IMM);
const DATA_ALT: u16 = DATA & ALTERABLE;
const MEM_ALT: u16 = MEMORY & ALTERABLE;
const CONTROL_ALT: u16 = CONTROL & ALTERABLE;

/// The mode bit of `mode`/`reg`; 0 for an encoding that's no mode.
fn mode_bit(mode: u16, reg: u16) -> u16 {
    match (mode & 7, reg & 7) {
        (0, _) => M_DN,
        (1, _) => M_AN,
        (2, _) => M_IND,
        (3, _) => M_POST,
        (4, _) => M_PRE,
        (5, _) => M_DISP,
        (6, _) => M_IDX,
        (7, 0) => M_ABSW,
        (7, 1) => M_ABSL,
        (7, 2) => M_PCD,
        (7, 3) => M_PCX,
        (7, 4) => M_IMM,
        _ => 0,
    }
}

/// `Some(())` when the instruction allows the mode (`allowed` is a class above).
fn allow(mode: u16, reg: u16, allowed: u16) -> Option<()> {
    (mode_bit(mode, reg) & allowed != 0).then_some(())
}

/// The effective address in `mode`/`reg` (bits 5-3 and 2-0 of most instructions), reading its
/// extension words; `size` is the operand's (an immediate's size, a memory access's width).
/// `ext_pc` is the address of the first extension word, for PC-relative modes.
fn ea(w: &mut Words<'_>, mode: u16, reg: u16, size: Option<Sz>, addr: u64, fpu: Option<u8>) -> Option<Ea> {
    let pc = addr.wrapping_add(w.at as u64);
    let bytes = fpu.unwrap_or_else(|| size.map_or(0, Sz::bytes));
    Some(match mode & 7 {
        0 => Ea::reg(dreg(reg)),
        1 => Ea::reg(areg(reg)),
        2 => Ea::mem(format!("({})", areg(reg)), mem_op(Some(areg(reg)), None, 1, 0, bytes, None), vec![areg(reg)], Vec::new()),
        3 => Ea::mem(
            format!("({})+", areg(reg)),
            MemOp { step: step(reg, bytes), ..mem_op(Some(areg(reg)), None, 1, 0, bytes, None) },
            vec![areg(reg)],
            vec![areg(reg)],
        ),
        4 => Ea::mem(
            format!("-({})", areg(reg)),
            MemOp { step: -step(reg, bytes), ..mem_op(Some(areg(reg)), None, 1, 0, bytes, None) },
            vec![areg(reg)],
            vec![areg(reg)],
        ),
        5 => {
            let d = w.i16()?;
            Ea::mem(format!("{}({})", hex(d), areg(reg)), mem_op(Some(areg(reg)), None, 1, d, bytes, None), vec![areg(reg)], Vec::new())
        }
        6 => indexed(w, Some(areg(reg)), pc, bytes)?,
        _ => match reg & 7 {
            0 => {
                let a = w.i16()? as u64 & 0xffff_ffff;
                Ea::mem(format!("${a:x}.w"), mem_op(None, None, 1, a as i64, bytes, Some(a)), Vec::new(), Vec::new())
            }
            1 => {
                let a = u64::from(w.u32()?);
                Ea::mem(format!("${a:x}.l"), mem_op(None, None, 1, a as i64, bytes, Some(a)), Vec::new(), Vec::new())
            }
            2 => {
                let d = w.i16()?;
                let a = pc.wrapping_add(d as u64) & 0xffff_ffff;
                Ea::mem(format!("${a:x}(pc)"), mem_op(None, None, 1, d, bytes, Some(a)), Vec::new(), Vec::new())
            }
            3 => indexed(w, None, pc, bytes)?,
            4 => {
                // An immediate: a byte or word takes one extension word, a long two; the FPU's
                // formats take their own size.
                let v: i64 = match fpu {
                    Some(12) => {
                        let (a, b, c) = (w.u32()?, w.u32()?, w.u32()?);
                        return Some(Ea {
                            text: format!("#${a:08x}{b:08x}{c:08x}"),
                            op: Op::Imm(0),
                            reads: Vec::new(),
                            writes: Vec::new(),
                            reg: None,
                            addr: None,
                        });
                    }
                    Some(8) => {
                        let (a, b) = (w.u32()?, w.u32()?);
                        return Some(Ea { text: format!("#${a:08x}{b:08x}"), op: Op::Imm(0), reads: Vec::new(), writes: Vec::new(), reg: None, addr: None });
                    }
                    Some(4) => i64::from(w.u32()?),
                    Some(2) => i64::from(w.u16()?),
                    Some(1) => i64::from(w.u16()? & 0xff),
                    _ => match size {
                        Some(Sz::B) => i64::from(w.u16()? as u8 as i8),
                        Some(Sz::W) => w.i16()?,
                        Some(Sz::L) => w.i32()?,
                        None => return None,
                    },
                };
                Ea { text: format!("#{}", hex(v)), op: Op::Imm(v), reads: Vec::new(), writes: Vec::new(), reg: None, addr: None }
            }
            _ => return None,
        },
    })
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
    refs: Vec<u64>,
    sets_flags: bool,
}

impl Built {
    fn new(m: impl Into<String>, kind: Kind) -> Built {
        Built {
            mnemonic: m.into(),
            text: Vec::new(),
            ops: Vec::new(),
            kind,
            flow: Flow::Next,
            cond: None,
            reads: Vec::new(),
            writes: Vec::new(),
            refs: Vec::new(),
            sets_flags: true,
        }
    }

    /// A source operand.
    fn src(mut self, e: Ea) -> Built {
        self.reads.extend(e.reg);
        self.reads.extend(e.reads);
        self.writes.extend(e.writes);
        self.refs.extend(e.addr);
        self.text.push(e.text);
        self.ops.push(e.op);
        self
    }

    /// A destination operand (`rmw` when it's read too, as in `add.l d0,d1`).
    fn dst(mut self, e: Ea, rmw: bool) -> Built {
        if let Some(r) = e.reg {
            self.writes.push(r);
            if rmw {
                self.reads.push(r);
            }
        }
        self.reads.extend(e.reads);
        self.writes.extend(e.writes);
        self.refs.extend(e.addr);
        self.text.push(e.text);
        // The engine reads the destination first.
        self.ops.insert(0, e.op);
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

    fn no_flags(mut self) -> Built {
        self.sets_flags = false;
        self
    }

    fn finish(mut self, addr: u64, len: usize, fmt: bool) -> Insn {
        // Everywhere else in the engine a store's operands are the value, then where it goes.
        if self.kind == Kind::Store && self.ops.len() == 2 {
            self.ops.swap(0, 1);
        }
        let mut reads: Vec<String> = Vec::new();
        for r in self.reads {
            if !reads.iter().any(|x| x == r) {
                reads.push(r.into());
            }
        }
        let mut writes: Vec<String> = Vec::new();
        for r in self.writes {
            if !writes.iter().any(|x| x == r) {
                writes.push(r.into());
            }
        }
        Insn {
            addr,
            len: u8::try_from(len).unwrap_or(u8::MAX),
            mnemonic: if fmt { self.mnemonic } else { String::new() },
            operands: if fmt { self.text.join(",") } else { String::new() },
            kind: self.kind,
            flow: self.flow,
            cond: self.cond,
            refs: self.refs,
            ops: self.ops,
            reads,
            writes,
            sets_flags: self.sets_flags,
        }
    }
}

/// Condition codes in bits 11-8: their names and the engine's condition (for branches).
const CC: [&str; 16] = ["t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le"];

fn cc_cond(c: u16) -> Option<Cond> {
    Some(match c & 15 {
        2 => Cond::Above,
        3 => Cond::BelowEq,
        4 => Cond::AboveEq,
        5 => Cond::Below,
        6 => Cond::Ne,
        7 => Cond::Eq,
        8 => Cond::NotOverflow,
        9 => Cond::Overflow,
        10 => Cond::NotSign,
        11 => Cond::Sign,
        12 => Cond::Ge,
        13 => Cond::Lt,
        14 => Cond::Gt,
        15 => Cond::Le,
        _ => return None,
    })
}

fn cc_name(c: u16) -> &'static str {
    CC.get(usize::from(c & 15)).copied().unwrap_or("?")
}

/// Decode one instruction at `addr` from `bytes` (big-endian).
pub fn decode(bytes: &[u8], addr: u64, fmt: bool) -> Option<Insn> {
    let mut w = Words { bytes, at: 0 };
    let op = w.u16()?;
    let b = one(&mut w, op, addr)?;
    Some(b.finish(addr, w.at, fmt))
}

fn one(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let rx = (op >> 9) & 7;
    match op >> 12 {
        0x0 => line0(w, op, addr),
        0x1..=0x3 => {
            let sz = match op >> 12 {
                1 => Sz::B,
                3 => Sz::W,
                _ => Sz::L,
            };
            // A byte can't come from an address register.
            if sz == Sz::B && mode == 1 {
                return None;
            }
            let src = ea(w, mode, reg, Some(sz), addr, None)?;
            let dmode = (op >> 6) & 7;
            if dmode == 1 {
                if sz == Sz::B {
                    return None;
                }
                let d = Ea::reg(areg(rx));
                return Some(Built::new(format!("movea{}", sz.suffix()), Kind::Mov).src(src).dst(d, false).no_flags());
            }
            allow(dmode, rx, DATA_ALT)?;
            let dst = ea(w, dmode, rx, Some(sz), addr, None)?;
            // A move to -(sp) pushes an argument (or saves a register) for what comes next.
            if dmode == 4 && rx == 7 {
                let mut b = Built::new(format!("move{}", sz.suffix()), Kind::Push).src(src).word("-(sp)");
                b.writes.push("sp");
                b.reads.push("sp");
                return Some(b);
            }
            if dmode == 7 && rx > 1 {
                return None;
            }
            let kind = if dst.is_mem() {
                Kind::Store
            } else if src.is_mem() {
                Kind::Load
            } else {
                Kind::Mov
            };
            Some(Built::new(format!("move{}", sz.suffix()), kind).src(src).dst(dst, false))
        }
        0x4 => line4(w, op, addr),
        0x5 => line5(w, op, addr),
        0x6 => {
            let c = (op >> 8) & 15;
            let base = addr.wrapping_add(2);
            let (disp, s) = match op & 0xff {
                0 => (w.i16()?, ".w"),
                0xff => (w.i32()?, ".l"),
                d => (i64::from(d as u8 as i8), ".s"),
            };
            let t = base.wrapping_add(disp as u64) & 0xffff_ffff;
            let (m, kind, flow) = match c {
                0 => ("bra", Kind::Branch, Flow::Jump { target: t }),
                1 => ("bsr", Kind::Call, Flow::Call { target: t }),
                _ => ("b", Kind::Other, Flow::Cond { target: t }),
            };
            let name = if c > 1 { format!("b{}{s}", cc_name(c)) } else { format!("{m}{s}") };
            let mut b = Built::new(name, kind).word(format!("${t:x}")).flow(flow).no_flags();
            b.ops.push(Op::Addr(t));
            b.cond = if c > 1 { cc_cond(c) } else { None };
            if c == 1 {
                b.writes.push("sp");
            }
            Some(b)
        }
        0x7 => {
            if op & 0x100 != 0 {
                return None;
            }
            let v = i64::from(op as u8 as i8);
            let mut b = Built::new("moveq", Kind::Mov).word(format!("#{}", hex(v)));
            b.ops.push(Op::Imm(v));
            Some(b.dst(Ea::reg(dreg(rx)), false))
        }
        0x8 | 0xc => line8c(w, op, addr),
        0x9 | 0xd => line9d(w, op, addr),
        0xa => Some(a_line(op)),
        0xb => lineb(w, op, addr),
        0xe => linee(w, op, addr),
        _ => linef(w, op, addr),
    }
}

/// Immediate operations, bit operations, movep, and the 68020's cas/chk2/cmp2/moves.
fn line0(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    // Dynamic bit operations and movep.
    if op & 0x100 != 0 {
        let dn = dreg(op >> 9);
        if mode == 1 {
            let d = w.i16()?;
            let sz = if op & 0x40 != 0 { Sz::L } else { Sz::W };
            let mem = Ea::mem(format!("{}({})", hex(d), areg(reg)), mem_op(Some(areg(reg)), None, 1, d, sz.bytes(), None), vec![areg(reg)], Vec::new());
            let b = Built::new(format!("movep{}", sz.suffix()), Kind::Other).no_flags();
            return Some(if op & 0x80 != 0 { b.src(Ea::reg(dn)).dst(mem, false) } else { b.src(mem).dst(Ea::reg(dn), false) });
        }
        let m = ["btst", "bchg", "bclr", "bset"].get(usize::from((op >> 6) & 3)).copied()?;
        allow(mode, reg, if m == "btst" { DATA } else { DATA_ALT })?;
        let sz = if mode == 0 { Sz::L } else { Sz::B };
        let target = ea(w, mode, reg, Some(sz), addr, None)?;
        return Some(Built::new(m, Kind::Test).src(Ea::reg(dn)).dst(target, m != "btst"));
    }
    let r9 = (op >> 9) & 7;
    // Static bit operations: bit number in an extension word.
    if r9 == 4 {
        let m = ["btst", "bchg", "bclr", "bset"].get(usize::from((op >> 6) & 3)).copied()?;
        allow(mode, reg, if m == "btst" { DATA & !M_IMM } else { DATA_ALT })?;
        let n = w.u16()? & 0xff;
        let sz = if mode == 0 { Sz::L } else { Sz::B };
        let target = ea(w, mode, reg, Some(sz), addr, None)?;
        let mut b = Built::new(m, Kind::Test).word(format!("#{}", hex(i64::from(n))));
        b.ops.push(Op::Imm(i64::from(n)));
        return Some(b.dst(target, m != "btst"));
    }
    // To CCR / SR.
    if mode == 7 && reg == 4 && matches!(r9, 0 | 1 | 5) {
        let m = match r9 {
            0 => "ori",
            1 => "andi",
            _ => "eori",
        };
        return match (op >> 6) & 3 {
            0 => {
                let v = i64::from(w.u16()? & 0xff);
                Some(Built::new(format!("{m}.b"), Kind::Other).word(format!("#{}", hex(v))).word("ccr"))
            }
            1 => {
                let v = i64::from(w.u16()?);
                Some(Built::new(format!("{m}.w"), Kind::Other).word(format!("#{}", hex(v))).word("sr"))
            }
            _ => None,
        };
    }
    // 68020: cmp2/chk2, cas, cas2, moves.
    if (op >> 6) & 3 == 3 {
        let ext = w.u16()?;
        return match r9 {
            0..=2 if op & 0x0800 == 0 => {
                let sz = match r9 {
                    0 => Sz::B,
                    1 => Sz::W,
                    _ => Sz::L,
                };
                allow(mode, reg, CONTROL)?;
                if ext & 0x07ff != 0 {
                    return None;
                }
                let target = ea(w, mode, reg, Some(sz), addr, None)?;
                let r = if ext & 0x8000 != 0 { areg(ext >> 12) } else { dreg(ext >> 12) };
                let m = if ext & 0x0800 != 0 { "chk2" } else { "cmp2" };
                Some(Built::new(format!("{m}{}", sz.suffix()), Kind::Cmp).src(target).src(Ea::reg(r)))
            }
            5..=7 => {
                let sz = match r9 {
                    5 => Sz::B,
                    6 => Sz::W,
                    _ => Sz::L,
                };
                if mode == 7 && reg == 4 {
                    // cas2: a second extension word, register pairs only.
                    let ext2 = w.u16()?;
                    let r = |e: u16| if e & 0x8000 != 0 { areg(e >> 12) } else { dreg(e >> 12) };
                    return Some(Built::new(format!("cas2{}", sz.suffix()), Kind::Other).word(format!(
                        "{}:{},{}:{},({}):({})",
                        dreg(ext),
                        dreg(ext2),
                        dreg(ext >> 6),
                        dreg(ext2 >> 6),
                        r(ext),
                        r(ext2)
                    )));
                }
                if ext & 0xfe38 != 0 {
                    return None;
                }
                allow(mode, reg, MEM_ALT)?;
                let target = ea(w, mode, reg, Some(sz), addr, None)?;
                Some(Built::new(format!("cas{}", sz.suffix()), Kind::Other).src(Ea::reg(dreg(ext))).src(Ea::reg(dreg(ext >> 6))).dst(target, true))
            }
            _ => None,
        };
    }
    let sz = Sz::from_76(op)?;
    if r9 == 7 {
        // moves (68010+): an extension word naming the register and direction.
        let ext = w.u16()?;
        if ext & 0x07ff != 0 {
            return None;
        }
        let r = if ext & 0x8000 != 0 { areg(ext >> 12) } else { dreg(ext >> 12) };
        allow(mode, reg, MEM_ALT)?;
        let target = ea(w, mode, reg, Some(sz), addr, None)?;
        let b = Built::new(format!("moves{}", sz.suffix()), Kind::Other).no_flags();
        return Some(if ext & 0x0800 != 0 { b.src(Ea::reg(r)).dst(target, false) } else { b.src(target).dst(Ea::reg(r), false) });
    }
    let (m, kind) = match r9 {
        0 => ("ori", Kind::Or),
        1 => ("andi", Kind::And),
        2 => ("subi", Kind::Sub),
        3 => ("addi", Kind::Add),
        5 => ("eori", Kind::Xor),
        6 => ("cmpi", Kind::Cmp),
        _ => return None,
    };
    // cmpi reads its operand (and the 68020 lets it be PC-relative); the rest write it.
    allow(mode, reg, if m == "cmpi" { DATA & !M_IMM } else { DATA_ALT })?;
    let imm = ea(w, 7, 4, Some(sz), addr, None)?;
    let target = ea(w, mode, reg, Some(sz), addr, None)?;
    Some(Built::new(format!("{m}{}", sz.suffix()), kind).src(imm).dst(target, true))
}

/// Line 4: the miscellaneous instructions (lea, clr, tst, movem, jsr, rts, link…).
fn line4(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let rx = (op >> 9) & 7;
    // Fixed words first.
    match op {
        0x4afc => return Some(Built::new("illegal", Kind::Other).flow(Flow::Stop)),
        0x4e70 => return Some(Built::new("reset", Kind::Other)),
        0x4e71 => return Some(Built::new("nop", Kind::Nop).no_flags()),
        0x4e72 => {
            let v = i64::from(w.u16()?);
            return Some(Built::new("stop", Kind::Other).word(format!("#{}", hex(v))).flow(Flow::Stop));
        }
        0x4e73 => return Some(Built::new("rte", Kind::Ret).flow(Flow::Return)),
        0x4e74 => {
            let v = w.i16()?;
            return Some(Built::new("rtd", Kind::Ret).word(format!("#{}", hex(v))).flow(Flow::Return));
        }
        0x4e75 => return Some(Built::new("rts", Kind::Ret).flow(Flow::Return).no_flags()),
        0x4e76 => return Some(Built::new("trapv", Kind::Other)),
        0x4e77 => return Some(Built::new("rtr", Kind::Ret).flow(Flow::Return)),
        0x4e7a | 0x4e7b => {
            let ext = w.u16()?;
            let r = if ext & 0x8000 != 0 { areg(ext >> 12) } else { dreg(ext >> 12) };
            let c = control_reg(ext & 0xfff);
            let b = Built::new("movec", Kind::Mov).no_flags();
            return Some(if op == 0x4e7a { b.word(c).dst(Ea::reg(r), false) } else { b.src(Ea::reg(r)).word(c) });
        }
        _ => {}
    }
    if op & 0xfff0 == 0x4e40 {
        let v = i64::from(op & 15);
        return Some(Built::new("trap", Kind::Other).word(format!("#{}", hex(v))).no_flags());
    }
    if op & 0xfff8 == 0x4e50 {
        let d = w.i16()?;
        let mut b = Built::new("link.w", Kind::Push).word(areg(reg)).word(format!("#{}", hex(d))).no_flags();
        b.ops = vec![Op::Reg(areg(reg).into()), Op::Imm(d)];
        b.reads.extend([areg(reg), "sp"]);
        b.writes.extend([areg(reg), "sp"]);
        return Some(b);
    }
    if op & 0xfff8 == 0x4808 {
        let d = w.i32()?;
        let mut b = Built::new("link.l", Kind::Push).word(areg(reg)).word(format!("#{}", hex(d))).no_flags();
        b.ops = vec![Op::Reg(areg(reg).into()), Op::Imm(d)];
        b.writes.extend([areg(reg), "sp"]);
        return Some(b);
    }
    if op & 0xfff8 == 0x4e58 {
        let mut b = Built::new("unlk", Kind::Leave).word(areg(reg)).no_flags();
        b.ops = vec![Op::Reg(areg(reg).into())];
        b.writes.extend([areg(reg), "sp"]);
        return Some(b);
    }
    if op & 0xfff0 == 0x4e60 {
        let b = Built::new("move.l", Kind::Mov).no_flags();
        return Some(if op & 8 == 0 { b.src(Ea::reg(areg(reg))).word("usp") } else { b.word("usp").dst(Ea::reg(areg(reg)), false) });
    }
    if op & 0xfff8 == 0x4840 {
        return Some(Built::new("swap", Kind::Other).dst(Ea::reg(dreg(reg)), true));
    }
    if op & 0xfff8 == 0x4848 {
        return Some(Built::new("bkpt", Kind::Other).word(format!("#{}", reg)).flow(Flow::Stop));
    }
    if matches!(op & 0xfff8, 0x4880 | 0x48c0 | 0x49c0) {
        let m = match op & 0xfff8 {
            0x4880 => "ext.w",
            0x48c0 => "ext.l",
            _ => "extb.l",
        };
        return Some(Built::new(m, Kind::MovSx).dst(Ea::reg(dreg(reg)), true));
    }
    match op & 0xffc0 {
        0x4ec0 | 0x4e80 => {
            // jmp / jsr: a fixed address is a direct jump or call.
            let call = op & 0xffc0 == 0x4e80;
            allow(mode, reg, CONTROL)?;
            let target = ea(w, mode, reg, None, addr, None)?;
            if !target.is_mem() {
                return None;
            }
            let fixed = target.addr;
            let flow = match (call, fixed) {
                (true, Some(t)) => Flow::Call { target: t },
                (false, Some(t)) => Flow::Jump { target: t },
                (true, None) => Flow::IndirectCall { slot: None },
                (false, None) => Flow::IndirectJump { slot: None },
            };
            let mut b = Built::new(if call { "jsr" } else { "jmp" }, if call { Kind::Call } else { Kind::Branch }).src(target).flow(flow).no_flags();
            b.refs.clear();
            if call {
                b.writes.push("sp");
            }
            return Some(b);
        }
        0x4840 => {
            allow(mode, reg, CONTROL)?;
            let target = ea(w, mode, reg, None, addr, None)?;
            let mut b = Built::new("pea", Kind::Push).src(target).no_flags();
            b.writes.push("sp");
            return Some(b);
        }
        0x40c0 | 0x42c0 | 0x4800 | 0x4ac0 if allow(mode, reg, DATA_ALT).is_none() => return None,
        0x44c0 | 0x46c0 if allow(mode, reg, DATA).is_none() => return None,
        0x40c0 => return Some(Built::new("move.w", Kind::Mov).word("sr").dst(ea(w, mode, reg, Some(Sz::W), addr, None)?, false)),
        0x42c0 => return Some(Built::new("move.w", Kind::Mov).word("ccr").dst(ea(w, mode, reg, Some(Sz::W), addr, None)?, false)),
        0x44c0 => return Some(Built::new("move.w", Kind::Mov).src(ea(w, mode, reg, Some(Sz::W), addr, None)?).word("ccr")),
        0x46c0 => return Some(Built::new("move.w", Kind::Mov).src(ea(w, mode, reg, Some(Sz::W), addr, None)?).word("sr")),
        0x4800 => return Some(Built::new("nbcd", Kind::Other).dst(ea(w, mode, reg, Some(Sz::B), addr, None)?, true)),
        0x4ac0 => return Some(Built::new("tas", Kind::Test).dst(ea(w, mode, reg, Some(Sz::B), addr, None)?, true)),
        0x4c00 | 0x4c40 => {
            // mul.l / div.l (68020).
            allow(mode, reg, DATA)?;
            let ext = w.u16()?;
            // Reserved bits (15, and 9 to 3) are zero in a real one.
            if ext & 0x83f8 != 0 {
                return None;
            }
            let src = ea(w, mode, reg, Some(Sz::L), addr, None)?;
            let signed = ext & 0x0800 != 0;
            let (dl, dh) = (dreg(ext >> 12), dreg(ext));
            let wide = ext & 0x0400 != 0;
            let div = op & 0xffc0 == 0x4c40;
            let m = match (div, signed, wide || (div && dl != dh)) {
                (false, true, _) => "muls.l",
                (false, false, _) => "mulu.l",
                (true, true, true) if !wide => "divsl.l",
                (true, false, true) if !wide => "divul.l",
                (true, true, _) => "divs.l",
                (true, false, _) => "divu.l",
            };
            let pair = if wide || (div && dl != dh) { format!("{dh}:{dl}") } else { dl.to_string() };
            let mut b = Built::new(m, if div { Kind::Div } else { Kind::Mul }).src(src).word(pair);
            b.writes.push(dl);
            b.reads.push(dl);
            if wide || (div && dl != dh) {
                b.writes.push(dh);
            }
            return Some(b);
        }
        _ => {}
    }
    // movem: a register mask word.
    if op & 0xfb80 == 0x4880 && mode >= 2 {
        let sz = if op & 0x40 != 0 { Sz::L } else { Sz::W };
        let mask = w.u16()?;
        let to_regs = op & 0x400 != 0;
        allow(mode, reg, if to_regs { CONTROL | M_POST } else { CONTROL_ALT | M_PRE })?;
        let target = ea(w, mode, reg, Some(sz), addr, None)?;
        // In predecrement mode the mask is written backwards (bit 0 is a7).
        let mask = if mode == 4 { mask.reverse_bits() } else { mask };
        let regs: Vec<&'static str> = (0..16u16).filter(|i| mask & (1 << i) != 0).map(|i| if i < 8 { dreg(i) } else { areg(i - 8) }).collect();
        let list = reg_list(&regs);
        let mut b = Built::new(format!("movem{}", sz.suffix()), if to_regs { Kind::Pop } else { Kind::Push }).no_flags();
        if to_regs {
            b = b.src(target).word(list);
            b.writes.extend(regs);
        } else {
            b.reads.extend(regs.iter().copied());
            b = b.word(list).src(target);
        }
        return Some(b);
    }
    if op & 0xf1c0 == 0x41c0 {
        allow(mode, reg, CONTROL)?;
        let target = ea(w, mode, reg, None, addr, None)?;
        if !target.is_mem() {
            return None;
        }
        let r = Ea::reg(areg(rx));
        return Some(Built::new("lea", Kind::Lea).src(target).dst(r, false).no_flags());
    }
    if op & 0xf040 == 0x4000 && op & 0x0100 != 0 {
        // chk.w / chk.l
        let sz = if op & 0x80 != 0 { Sz::W } else { Sz::L };
        allow(mode, reg, DATA)?;
        let src = ea(w, mode, reg, Some(sz), addr, None)?;
        return Some(Built::new(format!("chk{}", sz.suffix()), Kind::Cmp).src(src).src(Ea::reg(dreg(rx))));
    }
    let sz = Sz::from_76(op)?;
    let (m, kind) = match (op >> 8) & 0xf {
        0x0 => ("negx", Kind::Neg),
        0x2 => ("clr", Kind::Mov),
        0x4 => ("neg", Kind::Neg),
        0x6 => ("not", Kind::Not),
        0xa => ("tst", Kind::Test),
        _ => return None,
    };
    // tst reads any operand but an address register on the 68000 (the 68020 allows one, and
    // PC-relative and immediate ones); the others write theirs.
    allow(mode, reg, if m == "tst" { if sz == Sz::B { ALL & !M_AN } else { ALL } } else { DATA_ALT })?;
    let target = ea(w, mode, reg, Some(sz), addr, None)?;
    if m == "tst" {
        return Some(Built::new(format!("tst{}", sz.suffix()), kind).src(target));
    }
    if m == "clr" {
        let mut b = Built::new(format!("clr{}", sz.suffix()), Kind::Mov).dst(target, false);
        b.ops.push(Op::Imm(0));
        return Some(b);
    }
    Some(Built::new(format!("{m}{}", sz.suffix()), kind).dst(target, true))
}

/// A register list as assemblers write it: `d0-d3/a2/a5-sp`.
fn reg_list(regs: &[&'static str]) -> String {
    let order: Vec<&str> = D.iter().chain(A.iter()).copied().collect();
    let idx: Vec<usize> = regs.iter().filter_map(|r| order.iter().position(|o| o == r)).collect();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < idx.len() {
        let start = idx.get(i).copied().unwrap_or(0);
        let mut end = start;
        while idx.get(i + 1).is_some_and(|n| *n == end + 1 && (end + 1) % 8 != 0) {
            end += 1;
            i += 1;
        }
        let name = |n: usize| order.get(n).copied().unwrap_or("?");
        parts.push(if end > start { format!("{}-{}", name(start), name(end)) } else { name(start).to_string() });
        i += 1;
    }
    parts.join("/")
}

fn control_reg(n: u16) -> String {
    match n {
        0x000 => "sfc".into(),
        0x001 => "dfc".into(),
        0x002 => "cacr".into(),
        0x003 => "tc".into(),
        0x004 => "itt0".into(),
        0x005 => "itt1".into(),
        0x006 => "dtt0".into(),
        0x007 => "dtt1".into(),
        0x800 => "usp".into(),
        0x801 => "vbr".into(),
        0x802 => "caar".into(),
        0x803 => "msp".into(),
        0x804 => "isp".into(),
        0x805 => "mmusr".into(),
        0x806 => "urp".into(),
        0x807 => "srp".into(),
        n => format!("${n:x}"),
    }
}

/// Line 5: addq/subq, Scc, DBcc, TRAPcc.
fn line5(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    if (op >> 6) & 3 == 3 {
        let c = (op >> 8) & 15;
        if mode == 1 {
            let base = addr.wrapping_add(2);
            let d = w.i16()?;
            let t = base.wrapping_add(d as u64) & 0xffff_ffff;
            let mut b = Built::new(format!("db{}", cc_name(c)), Kind::Dec).flow(Flow::Cond { target: t }).no_flags();
            b = b.dst(Ea::reg(dreg(reg)), true).word(format!("${t:x}"));
            b.ops.push(Op::Addr(t));
            // The loop runs while the counter isn't -1 (and the condition is false).
            b.cond = Some(Cond::Ne);
            return Some(b);
        }
        if mode == 7 && reg >= 2 {
            let m = format!("trap{}", cc_name(c));
            return match reg {
                2 => {
                    let v = w.i16()?;
                    Some(Built::new(format!("{m}.w"), Kind::Other).word(format!("#{}", hex(v))))
                }
                3 => {
                    let v = w.i32()?;
                    Some(Built::new(format!("{m}.l"), Kind::Other).word(format!("#{}", hex(v))))
                }
                4 => Some(Built::new(m, Kind::Other)),
                _ => None,
            };
        }
        allow(mode, reg, DATA_ALT)?;
        let target = ea(w, mode, reg, Some(Sz::B), addr, None)?;
        return Some(Built::new(format!("s{}", cc_name(c)), Kind::Other).dst(target, false).no_flags());
    }
    let sz = Sz::from_76(op)?;
    let n = match (op >> 9) & 7 {
        0 => 8,
        n => i64::from(n),
    };
    let sub = op & 0x100 != 0;
    // An address register takes a word or long, never a byte.
    allow(mode, reg, if sz == Sz::B { DATA_ALT } else { ALTERABLE })?;
    let target = ea(w, mode, reg, Some(sz), addr, None)?;
    let mut b = Built::new(format!("{}q{}", if sub { "sub" } else { "add" }, sz.suffix()), if sub { Kind::Sub } else { Kind::Add }).word(format!("#{n}"));
    b.ops.push(Op::Imm(n));
    let b = b.dst(target, true);
    // The engine reads `dst, dst, imm` for an add of a constant.
    Some(Built { ops: three(b.ops), ..b })
}

/// `[dst, imm]` as `[dst, dst, imm]`, the shape the address tracker and lifter read.
fn three(ops: Vec<Op>) -> Vec<Op> {
    match ops.as_slice() {
        [d @ Op::Reg(_), i @ Op::Imm(_)] => vec![d.clone(), d.clone(), i.clone()],
        _ => ops,
    }
}

/// Lines 8 and C: or/and, divu/divs/mulu/muls (word), sbcd/abcd, pack/unpk, exg.
fn line8c(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let rx = (op >> 9) & 7;
    let and = op >> 12 == 0xc;
    if (op >> 6) & 3 == 3 {
        let signed = op & 0x100 != 0;
        let m = match (and, signed) {
            (false, false) => "divu.w",
            (false, true) => "divs.w",
            (true, false) => "mulu.w",
            (true, true) => "muls.w",
        };
        allow(mode, reg, DATA)?;
        let src = ea(w, mode, reg, Some(Sz::W), addr, None)?;
        return Some(Built::new(m, if and { Kind::Mul } else { Kind::Div }).src(src).dst(Ea::reg(dreg(rx)), true));
    }
    if op & 0x1f0 == 0x100 {
        let m = if and { "abcd" } else { "sbcd" };
        return Some(if op & 8 != 0 {
            Built::new(m, Kind::Other).word(format!("-({}),-({})", areg(reg), areg(rx)))
        } else {
            Built::new(m, Kind::Other).src(Ea::reg(dreg(reg))).dst(Ea::reg(dreg(rx)), true)
        });
    }
    if !and && matches!(op & 0x1f0, 0x140 | 0x180) {
        let m = if op & 0x1f0 == 0x140 { "pack" } else { "unpk" };
        let adj = w.u16()?;
        let pair = if op & 8 != 0 { format!("-({}),-({})", areg(reg), areg(rx)) } else { format!("{},{}", dreg(reg), dreg(rx)) };
        return Some(Built::new(m, Kind::Other).word(pair).word(format!("#{}", hex(i64::from(adj)))));
    }
    if and && matches!(op & 0x1f8, 0x140 | 0x148 | 0x188) {
        let (a, b) = match op & 0x1f8 {
            0x140 => (dreg(rx), dreg(reg)),
            0x148 => (areg(rx), areg(reg)),
            _ => (dreg(rx), areg(reg)),
        };
        let mut built = Built::new("exg", Kind::Other).word(a).word(b).no_flags();
        built.reads.extend([a, b]);
        built.writes.extend([a, b]);
        return Some(built);
    }
    let sz = Sz::from_76(op)?;
    let (m, kind) = if and { ("and", Kind::And) } else { ("or", Kind::Or) };
    let to_mem = op & 0x100 != 0;
    allow(mode, reg, if to_mem { MEM_ALT } else { DATA })?;
    let other = ea(w, mode, reg, Some(sz), addr, None)?;
    let dn = Ea::reg(dreg(rx));
    let b = Built::new(format!("{m}{}", sz.suffix()), kind);
    Some(if to_mem { b.src(dn).dst(other, true) } else { b.src(other).dst(dn, true) })
}

/// Lines 9 and D: sub/add, suba/adda, subx/addx.
fn line9d(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let rx = (op >> 9) & 7;
    let add = op >> 12 == 0xd;
    let (m, kind) = if add { ("add", Kind::Add) } else { ("sub", Kind::Sub) };
    if (op >> 6) & 3 == 3 {
        let sz = if op & 0x100 != 0 { Sz::L } else { Sz::W };
        let src = ea(w, mode, reg, Some(sz), addr, None)?;
        let b = Built::new(format!("{m}a{}", sz.suffix()), kind).src(src).dst(Ea::reg(areg(rx)), true).no_flags();
        let ops = match b.ops.as_slice() {
            [d, s] => vec![d.clone(), d.clone(), s.clone()],
            o => o.to_vec(),
        };
        return Some(Built { ops, ..b });
    }
    let sz = Sz::from_76(op)?;
    if op & 0x130 == 0x100 {
        let mx = format!("{m}x{}", sz.suffix());
        return Some(if op & 8 != 0 {
            Built::new(mx, kind).word(format!("-({}),-({})", areg(reg), areg(rx)))
        } else {
            Built::new(mx, kind).src(Ea::reg(dreg(reg))).dst(Ea::reg(dreg(rx)), true)
        });
    }
    let to_mem = op & 0x100 != 0;
    allow(
        mode,
        reg,
        if to_mem {
            MEM_ALT
        } else if sz == Sz::B {
            DATA
        } else {
            ALL
        },
    )?;
    let other = ea(w, mode, reg, Some(sz), addr, None)?;
    let dn = Ea::reg(dreg(rx));
    let b = Built::new(format!("{m}{}", sz.suffix()), kind);
    let b = if to_mem { b.src(dn).dst(other, true) } else { b.src(other).dst(dn, true) };
    let ops = match b.ops.as_slice() {
        [d, s] => vec![d.clone(), d.clone(), s.clone()],
        o => o.to_vec(),
    };
    Some(Built { ops, ..b })
}

/// Line B: cmp, cmpa, cmpm, eor.
fn lineb(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let rx = (op >> 9) & 7;
    if (op >> 6) & 3 == 3 {
        let sz = if op & 0x100 != 0 { Sz::L } else { Sz::W };
        let src = ea(w, mode, reg, Some(sz), addr, None)?;
        // The engine compares `a OP b` with the destination first.
        let b = Built::new(format!("cmpa{}", sz.suffix()), Kind::Cmp).src(src).src(Ea::reg(areg(rx)));
        return Some(Built { ops: b.ops.into_iter().rev().collect(), ..b });
    }
    let sz = Sz::from_76(op)?;
    if op & 0x100 == 0 {
        // A byte can't be compared from an address register.
        if sz == Sz::B && mode == 1 {
            return None;
        }
        let src = ea(w, mode, reg, Some(sz), addr, None)?;
        let b = Built::new(format!("cmp{}", sz.suffix()), Kind::Cmp).src(src).src(Ea::reg(dreg(rx)));
        return Some(Built { ops: b.ops.into_iter().rev().collect(), ..b });
    }
    if mode == 1 {
        // cmpm (Ay)+,(Ax)+: both through post-increment, so both registers move.
        let (ay, ax) = (ea(w, 3, reg, Some(sz), addr, None)?, ea(w, 3, rx, Some(sz), addr, None)?);
        let b = Built::new(format!("cmpm{}", sz.suffix()), Kind::Cmp).src(ay).src(ax);
        return Some(Built { ops: b.ops.into_iter().rev().collect(), ..b });
    }
    allow(mode, reg, DATA_ALT)?;
    let target = ea(w, mode, reg, Some(sz), addr, None)?;
    Some(Built::new(format!("eor{}", sz.suffix()), Kind::Xor).src(Ea::reg(dreg(rx))).dst(target, true))
}

/// Line E: shifts and rotates, and the 68020's bit-field instructions.
fn linee(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    if op & 0xf8c0 == 0xe8c0 {
        let ext = w.u16()?;
        let m = ["bftst", "bfextu", "bfchg", "bfexts", "bfclr", "bfffo", "bfset", "bfins"].get(usize::from((op >> 8) & 7)).copied()?;
        // The register field is used only by bfextu, bfexts, bfffo and bfins; elsewhere it and bit 15 are zero.
        if ext & 0x8000 != 0 || matches!(m, "bftst" | "bfchg" | "bfclr" | "bfset") && ext & 0xf000 != 0 {
            return None;
        }
        allow(mode, reg, if matches!(m, "bftst" | "bfextu" | "bfexts" | "bfffo") { CONTROL | M_DN } else { CONTROL_ALT | M_DN })?;
        let target = ea(w, mode, reg, None, addr, None)?;
        let off = if ext & 0x0800 != 0 { dreg(ext >> 6).to_string() } else { ((ext >> 6) & 31).to_string() };
        let width = if ext & 0x0020 != 0 {
            dreg(ext).to_string()
        } else {
            match ext & 31 {
                0 => "32".to_string(),
                n => n.to_string(),
            }
        };
        let field = format!("{{{off}:{width}}}");
        let b = Built::new(m, Kind::Other);
        return Some(match m {
            "bfextu" | "bfexts" | "bfffo" => b.src(target).word(field).dst(Ea::reg(dreg(ext >> 12)), false),
            "bfins" => b.src(Ea::reg(dreg(ext >> 12))).dst(target, true).word(field),
            _ => b.dst(target, m != "bftst").word(field),
        });
    }
    let names = ["as", "ls", "rox", "ro"];
    let dir = if op & 0x100 != 0 { "l" } else { "r" };
    if (op >> 6) & 3 == 3 {
        // Memory: shift a word by one.
        let ty = names.get(usize::from((op >> 9) & 3)).copied()?;
        allow(mode, reg, MEM_ALT)?;
        let target = ea(w, mode, reg, Some(Sz::W), addr, None)?;
        if !target.is_mem() {
            return None;
        }
        return Some(Built::new(format!("{ty}{dir}.w"), shift_kind(ty, dir)).dst(target, true));
    }
    let sz = Sz::from_76(op)?;
    let ty = names.get(usize::from((op >> 3) & 3)).copied()?;
    let count = (op >> 9) & 7;
    let b = Built::new(format!("{ty}{dir}{}", sz.suffix()), shift_kind(ty, dir));
    let b = if op & 0x20 != 0 {
        b.src(Ea::reg(dreg(count)))
    } else {
        let n = if count == 0 { 8 } else { i64::from(count) };
        let mut b = b.word(format!("#{n}"));
        b.ops.push(Op::Imm(n));
        b
    };
    let b = b.dst(Ea::reg(dreg(reg)), true);
    let ops = match b.ops.as_slice() {
        [d, s] => vec![d.clone(), d.clone(), s.clone()],
        o => o.to_vec(),
    };
    Some(Built { ops, ..b })
}

fn shift_kind(ty: &str, dir: &str) -> Kind {
    match (ty, dir) {
        ("as" | "ls", "l") => Kind::Shl,
        ("ls", "r") => Kind::Shr,
        ("as", "r") => Kind::Sar,
        _ => Kind::Other,
    }
}

/// Line F: the FPU (coprocessor 1), the 68030/68040 MMU (coprocessor 0), and the 68040's
/// move16, cinv and cpush.
fn linef(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let cp = (op >> 9) & 7;
    let ty = (op >> 6) & 7;
    if op & 0xfff8 == 0xf620 {
        // move16 (68040) between two post-incremented registers: the second in an extension word.
        let ext = w.u16()?;
        if ext & 0x8fff != 0x8000 {
            return None;
        }
        return Some(Built::new("move16", Kind::Other).word(format!("({})+,({})+", areg(reg), areg(ext >> 12))));
    }
    if op & 0xffe0 == 0xf600 {
        // move16 with an absolute long address, to or from (An) or (An)+.
        let a = w.u32()?;
        let an = if op & 0x10 != 0 { format!("({})", areg(reg)) } else { format!("({})+", areg(reg)) };
        let abs = format!("${a:x}.l");
        let b = Built::new("move16", Kind::Other);
        return Some(if op & 0x08 != 0 { b.word(abs).word(an) } else { b.word(an).word(abs) });
    }
    if op & 0xffe0 == 0xf500 {
        // pflush (68040): one page, its non-global pages, or all.
        let m = ["pflushn", "pflush", "pflushan", "pflusha"].get(usize::from((op >> 3) & 3)).copied()?;
        let b = Built::new(m, Kind::Other).no_flags();
        return Some(if op & 0x10 != 0 { b } else { b.word(format!("({})", areg(reg))) });
    }
    if op & 0xffd8 == 0xf548 {
        let m = if op & 0x20 != 0 { "ptestr" } else { "ptestw" };
        return Some(Built::new(m, Kind::Other).word(format!("({})", areg(reg))).no_flags());
    }
    if op & 0xff00 == 0xf400 {
        let caches = ["nc", "dc", "ic", "bc"].get(usize::from((op >> 6) & 3)).copied()?;
        let m = if op & 0x20 != 0 { "cpush" } else { "cinv" };
        let scope = match (op >> 3) & 3 {
            1 => "l",
            2 => "p",
            3 => "a",
            _ => return None,
        };
        let b = Built::new(format!("{m}{scope}"), Kind::Other).word(caches).no_flags();
        return Some(if scope == "a" { b } else { b.word(format!("({})", areg(reg))) });
    }
    if cp == 0 && matches!(ty, 4 | 5) {
        // psave and prestore (68851): the MMU's state to or from memory.
        allow(mode, reg, if ty == 4 { CONTROL_ALT | M_PRE } else { CONTROL | M_POST })?;
        let e = ea(w, mode, reg, None, addr, None)?;
        let b = Built::new(if ty == 4 { "psave" } else { "prestore" }, Kind::Other).no_flags();
        return Some(if ty == 4 { b.dst(e, false) } else { b.src(e) });
    }
    if cp == 0 {
        // The 68030's MMU: pmove to or from TC, SRP, CRP, TT0, TT1 or MMUSR, pflush and ptest,
        // in the shapes the 68030 manual gives (anything else is data).
        let ext = w.u16()?;
        let preg = (ext >> 10) & 7;
        let m = match ext >> 13 {
            2 if matches!(preg, 0 | 2 | 3) && ext & 0x00ff == 0 => "pmove",
            0 if matches!(preg, 2 | 3) && ext & 0x00ff == 0 => "pmove",
            3 if preg == 0 && ext & 0x01ff == 0 => "pmove",
            1 if ext == 0x2400 => return Some(Built::new("pflusha", Kind::Other).no_flags()),
            1 if matches!(preg, 4 | 6) && ext & 0x0300 == 0 => "pflush",
            4 => "ptest",
            _ => return None,
        };
        allow(mode, reg, CONTROL)?;
        let target = ea(w, mode, reg, Some(Sz::L), addr, None)?;
        return Some(Built::new(m, Kind::Other).src(target).no_flags());
    }
    if cp != 1 {
        return None;
    }
    match ty {
        0 => fpu_general(w, op, addr),
        1 => {
            // FScc, FDBcc, FTRAPcc: a condition word whose upper ten bits are zero.
            let cw = w.u16()?;
            if cw & 0xffc0 != 0 {
                return None;
            }
            let c = cw & 0x3f;
            let name = fcc_name(c);
            if mode == 1 {
                let base = addr.wrapping_add(4);
                let d = w.i16()?;
                let t = base.wrapping_add(d as u64) & 0xffff_ffff;
                let mut b = Built::new(format!("fdb{name}"), Kind::Dec).dst(Ea::reg(dreg(reg)), true).word(format!("${t:x}")).flow(Flow::Cond { target: t });
                b.ops.push(Op::Addr(t));
                return Some(b);
            }
            if mode == 7 && reg >= 2 {
                return match reg {
                    2 => {
                        let v = w.i16()?;
                        Some(Built::new(format!("ftrap{name}.w"), Kind::Other).word(format!("#{}", hex(v))))
                    }
                    3 => {
                        let v = w.i32()?;
                        Some(Built::new(format!("ftrap{name}.l"), Kind::Other).word(format!("#{}", hex(v))))
                    }
                    4 => Some(Built::new(format!("ftrap{name}"), Kind::Other)),
                    _ => None,
                };
            }
            allow(mode, reg, DATA_ALT)?;
            let target = ea(w, mode, reg, Some(Sz::B), addr, None)?;
            Some(Built::new(format!("fs{name}"), Kind::Other).dst(target, false))
        }
        2 | 3 => {
            // FBcc with a word or long displacement.
            let base = addr.wrapping_add(2);
            let d = if ty == 2 { w.i16()? } else { w.i32()? };
            let t = base.wrapping_add(d as u64) & 0xffff_ffff;
            let c = op & 0x3f;
            let flow = if c == 0x0f { Flow::Jump { target: t } } else { Flow::Cond { target: t } };
            let mut b = Built::new(format!("fb{}{}", fcc_name(c), if ty == 2 { "" } else { ".l" }), Kind::Other).word(format!("${t:x}")).flow(flow).no_flags();
            b.ops.push(Op::Addr(t));
            Some(b)
        }
        4 => {
            allow(mode, reg, CONTROL_ALT | M_PRE)?;
            Some(Built::new("fsave", Kind::Other).dst(ea(w, mode, reg, None, addr, None)?, false).no_flags())
        }
        5 => {
            allow(mode, reg, CONTROL | M_POST)?;
            Some(Built::new("frestore", Kind::Other).src(ea(w, mode, reg, None, addr, None)?).no_flags())
        }
        _ => None,
    }
}

const FCC: [&str; 32] = [
    "f", "eq", "ogt", "oge", "olt", "ole", "ogl", "or", "un", "ueq", "ugt", "uge", "ult", "ule", "ne", "t", "sf", "seq", "gt", "ge", "lt", "le", "gl", "gle",
    "ngle", "ngl", "nle", "nlt", "nge", "ngt", "sne", "st",
];

fn fcc_name(c: u16) -> &'static str {
    FCC.get(usize::from(c & 31)).copied().unwrap_or("?")
}

const FP: [&str; 8] = ["fp0", "fp1", "fp2", "fp3", "fp4", "fp5", "fp6", "fp7"];

fn fpreg(n: u16) -> &'static str {
    FP.get(usize::from(n & 7)).copied().unwrap_or("fp0")
}

/// An FPU operand format (bits 12-10 of the command word): its suffix and its size in bytes.
fn fformat(f: u16) -> (&'static str, u8) {
    match f & 7 {
        0 => (".l", 4),
        1 => (".s", 4),
        2 => (".x", 12),
        3 => (".p", 12),
        4 => (".w", 2),
        5 => (".d", 8),
        6 => (".b", 1),
        _ => (".p", 12),
    }
}

/// The FPU's general instructions: a command word, then an effective address when the operand
/// is in memory or an integer register.
fn fpu_general(w: &mut Words<'_>, op: u16, addr: u64) -> Option<Built> {
    let (mode, reg) = ((op >> 3) & 7, op & 7);
    let cmd = w.u16()?;
    let class = cmd >> 13;
    let rx = (cmd >> 10) & 7;
    let ry = (cmd >> 7) & 7;
    match class {
        // Register to register, or memory/integer register to register.
        0 | 2 => {
            let ext = cmd & 0x7f;
            if class == 2 && rx == 7 {
                // fmovecr: a constant from the FPU's ROM.
                return Some(Built::new("fmovecr.x", Kind::Other).word(format!("#{}", hex(i64::from(ext)))).word(fpreg(ry)));
            }
            let m = fpu_op(ext)?;
            let (src_text, src) = if class == 0 {
                (fpreg(rx).to_string(), None)
            } else {
                let (suffix, bytes) = fformat(rx);
                // Never an address register; a data register only for a byte, word, long or single.
                if mode == 1 || mode == 0 && bytes > 4 {
                    return None;
                }
                let sz = match bytes {
                    1 => Some(Sz::B),
                    2 => Some(Sz::W),
                    _ => Some(Sz::L),
                };
                let e = ea(w, mode, reg, sz, addr, Some(bytes))?;
                (format!("{suffix}|{}", e.text), Some(e))
            };
            let (suffix, shown) = match src_text.split_once('|') {
                Some((s, t)) => (s.to_string(), t.to_string()),
                None => (".x".to_string(), src_text),
            };
            let name = format!("{m}{suffix}");
            let mut b = Built::new(name, Kind::Other).word(shown);
            if let Some(e) = src {
                b.reads.extend(e.reads);
                b.refs.extend(e.addr);
                b.ops.push(e.op);
            }
            // ftst has no destination; fsincos names two.
            if m == "ftst" {
                return Some(b);
            }
            if ext & 0x78 == 0x30 {
                return Some(b.word(format!("{}:{}", fpreg(cmd & 7), fpreg(ry))));
            }
            Some(b.word(fpreg(ry)))
        }
        // fmove from a register to memory.
        3 => {
            let (suffix, bytes) = fformat(rx);
            if mode == 0 && bytes > 4 {
                return None;
            }
            allow(mode, reg, DATA_ALT)?;
            let sz = match bytes {
                1 => Some(Sz::B),
                2 => Some(Sz::W),
                _ => Some(Sz::L),
            };
            let e = ea(w, mode, reg, sz, addr, Some(bytes))?;
            let mut b = Built::new(format!("fmove{suffix}"), Kind::Store).word(fpreg(ry)).dst(e, false);
            if rx == 3 || rx == 7 {
                // The packed format takes a k-factor.
                b = b.word(format!("{{#{}}}", cmd & 0x7f));
            }
            Some(b)
        }
        // fmove/fmovem of the control registers.
        4 | 5 => {
            let regs: Vec<&str> = [(0x1000u16, "fpcr"), (0x0800, "fpsr"), (0x0400, "fpiar")].iter().filter(|(b, _)| cmd & b != 0).map(|(_, n)| *n).collect();
            // At least one register, an address register only for FPIAR alone, a data register
            // only for one, and the rest of the word zero.
            if regs.is_empty() || cmd & 0x03ff != 0 || mode == 1 && regs != ["fpiar"] || mode == 0 && regs.len() > 1 {
                return None;
            }
            let e = ea(w, mode, reg, Some(Sz::L), addr, if mode == 7 && reg == 4 { Some(4 * u8::try_from(regs.len().max(1)).unwrap_or(1)) } else { None })?;
            let m = if regs.len() > 1 { "fmovem.l" } else { "fmove.l" };
            let list = regs.join("/");
            Some(if class == 4 { Built::new(m, Kind::Load).src(e).word(list) } else { Built::new(m, Kind::Store).word(list).dst(e, false) })
        }
        // fmovem of the data registers.
        6 | 7 => {
            // Bits 10-8 are zero; the list goes to memory (or a predecrement) or comes from it.
            if cmd & 0x0700 != 0 {
                return None;
            }
            allow(mode, reg, if class == 6 { CONTROL | M_POST } else { CONTROL_ALT | M_PRE })?;
            let e = ea(w, mode, reg, None, addr, None)?;
            let dynamic = cmd & 0x0800 != 0;
            let list = if dynamic { dreg(cmd >> 4).to_string() } else { format!("#{}", hex(i64::from(cmd & 0xff))) };
            Some(if class == 6 { Built::new("fmovem.x", Kind::Pop).src(e).word(list) } else { Built::new("fmovem.x", Kind::Push).word(list).dst(e, false) })
        }
        _ => None,
    }
}

/// The FPU operation in the command word's low seven bits.
fn fpu_op(ext: u16) -> Option<&'static str> {
    Some(match ext {
        0x00 => "fmove",
        0x01 => "fint",
        0x02 => "fsinh",
        0x03 => "fintrz",
        0x04 => "fsqrt",
        0x06 => "flognp1",
        0x08 => "fetoxm1",
        0x09 => "ftanh",
        0x0a => "fatan",
        0x0c => "fasin",
        0x0d => "fatanh",
        0x0e => "fsin",
        0x0f => "ftan",
        0x10 => "fetox",
        0x11 => "ftwotox",
        0x12 => "ftentox",
        0x14 => "flogn",
        0x15 => "flog10",
        0x16 => "flog2",
        0x18 => "fabs",
        0x19 => "fcosh",
        0x1a => "fneg",
        0x1c => "facos",
        0x1d => "fcos",
        0x1e => "fgetexp",
        0x1f => "fgetman",
        0x20 => "fdiv",
        0x21 => "fmod",
        0x22 => "fadd",
        0x23 => "fmul",
        0x24 => "fsgldiv",
        0x25 => "frem",
        0x26 => "fscale",
        0x27 => "fsglmul",
        0x28 => "fsub",
        0x30..=0x37 => "fsincos",
        0x38 => "fcmp",
        0x3a => "ftst",
        0x40 => "fsmove",
        0x41 => "fssqrt",
        0x44 => "fdmove",
        0x45 => "fdsqrt",
        0x58 => "fsabs",
        0x5a => "fsneg",
        0x5c => "fdabs",
        0x5e => "fdneg",
        0x60 => "fsdiv",
        0x62 => "fsadd",
        0x63 => "fsmul",
        0x64 => "fddiv",
        0x66 => "fdadd",
        0x67 => "fdmul",
        0x68 => "fssub",
        0x6c => "fdsub",
        _ => return None,
    })
}

/// An A-line word: a classic Mac OS trap. Known ones are named calls (`_ExitToShell`, which
/// doesn't return); the rest are `_A9xx`. Bit 11 set is a Toolbox trap, clear an OS trap.
fn a_line(op: u16) -> Built {
    let name = trap_name(op);
    let shown = name.map_or_else(|| format!("_{op:04X}"), |n| format!("_{n}"));
    let mut b = Built::new(shown, Kind::Call).no_flags();
    if op & 0x0800 != 0 && op & 0x03ff == 0x01f4 {
        b.flow = Flow::Stop;
    }
    b.writes.extend(["d0", "d1", "d2", "a0", "a1"]);
    b
}

/// The classic Mac OS name of A-line word `op` (without its leading `_`), when it's known: the
/// same names Deep mode's Ghidra language gives the traps.
pub fn mac_trap_name(op: u16) -> Option<&'static str> {
    trap_name(op)
}

/// Names of common traps, by their number with the flag bits taken off: a Toolbox trap is
/// numbered by its low ten bits (0x0400 is auto-pop), an OS trap by its low eight (bits 8-10 are
/// flags: `_NewPtr` is A11E with the clear flag). Only ones whose numbers are certain are listed.
fn trap_name(op: u16) -> Option<&'static str> {
    let key = trap_key(op);
    match MAC_TRAPS.binary_search_by_key(&key, |(k, _)| *k) {
        Ok(at) => MAC_TRAPS.get(at).map(|(_, n)| *n),
        Err(_) => later_trap_name(op),
    }
}

/// A trap word with its flag bits taken off: a Toolbox trap by its low ten bits, an OS trap by its
/// low eight.
fn trap_key(op: u16) -> u16 {
    if op & 0x0800 != 0 { 0xa800 | (op & 0x03ff) } else { 0xa000 | (op & 0x00ff) }
}

/// Traps checked by hand, for those Inside Macintosh III and V don't list (`WaitNextEvent` came
/// with MultiFinder). Where the two overlap they agree (a test checks).
fn later_trap_name(op: u16) -> Option<&'static str> {
    let toolbox = op & 0x0800 != 0;
    let n = if toolbox { 0x0800 | (op & 0x03ff) } else { op & 0x00ff };
    Some(match (toolbox, 0xa000 | n) {
        (false, 0xa000) => "Open",
        (false, 0xa001) => "Close",
        (false, 0xa002) => "Read",
        (false, 0xa003) => "Write",
        (false, 0xa004) => "Control",
        (false, 0xa005) => "Status",
        (false, 0xa01f) => "DisposePtr",
        (false, 0xa023) => "DisposeHandle",
        (false, 0xa029) => "HLock",
        (false, 0xa02a) => "HUnlock",
        (false, 0xa02e) => "BlockMove",
        (false, 0xa025) => "GetHandleSize",
        (false, 0xa046) => "GetTrapAddress",
        (false, 0xa047) => "SetTrapAddress",
        (false, 0xa01e) => "NewPtr",
        (false, 0xa022) => "NewHandle",
        (true, 0xa850) => "InitCursor",
        (true, 0xa860) => "WaitNextEvent",
        (true, 0xa86e) => "InitGraf",
        (true, 0xa873) => "SetPort",
        (true, 0xa874) => "GetPort",
        (true, 0xa884) => "DrawString",
        (true, 0xa891) => "LineTo",
        (true, 0xa893) => "MoveTo",
        (true, 0xa8fe) => "InitFonts",
        (true, 0xa912) => "InitWindows",
        (true, 0xa913) => "NewWindow",
        (true, 0xa930) => "InitMenus",
        (true, 0xa970) => "GetNextEvent",
        (true, 0xa975) => "TickCount",
        (true, 0xa97b) => "InitDialogs",
        (true, 0xa9a0) => "GetResource",
        (true, 0xa9a3) => "ReleaseResource",
        (true, 0xa992) => "DetachResource",
        (true, 0xa9b4) => "SystemTask",
        (true, 0xa9c8) => "SysBeep",
        (true, 0xa9cc) => "TEInit",
        (true, 0xa9f0) => "LoadSeg",
        (true, 0xa9f4) => "ExitToShell",
        _ => return None,
    })
}

#[cfg(test)]
#[path = "m68k_tests.rs"]
mod tests;

#[path = "m68k_traps.rs"]
mod traps;
use traps::MAC_TRAPS;

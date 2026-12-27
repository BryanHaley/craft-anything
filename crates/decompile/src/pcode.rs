//! Machine code to P-code, for every processor there's a definition of.
//!
//! P-code is the decompiler's only intermediate form. SLEIGH, Ghidra's library for describing
//! processors, turns each instruction into a short list of simple operations that keep its
//! address, order, widths and flags; everything later is attached to these operations.

use libsla::{Address, GhidraSleigh, InstructionLoader, Sleigh, VarnodeData};
pub use libsla::{AnalysisOp, BoolOp, FloatOp, IntOp, IntSign, OpCode, PseudoOp};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// Where a value is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Space {
    Const,
    Register,
    Unique,
    Ram,
}

/// A place and a width: a register or part of one, memory, a temporary, or a constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Varnode {
    pub space: Space,
    pub offset: u64,
    pub size: u32,
}

/// One P-code operation, and the instruction it's from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    pub addr: u64,
    pub code: OpCode,
    pub out: Option<Varnode>,
    /// A load's or a store's first input (which memory it means) is left out.
    pub ins: Vec<Varnode>,
}

/// What a processor needs from SLEIGH, and the facts about it that P-code doesn't say.
#[derive(Debug, Clone, Copy)]
pub struct Processor {
    pub name: &'static str,
    definition: &'static [u8],
    settings: &'static str,
    pub big_endian: bool,
    pub word: u32,
    pub stack: &'static str,
    /// A jump takes the instruction after it along; how many bytes those have.
    pub delay: Option<u32>,
}

macro_rules! file {
    ($n:literal) => {
        include_bytes!(concat!("../sleigh/", $n)) as &[u8]
    };
}

/// Every processor the decompiler reads.
pub const PROCESSORS: &[Processor] = &[
    Processor {
        name: "x86",
        definition: file!("x86.sla"),
        settings: include_str!("../sleigh/x86.pspec"),
        big_endian: false,
        word: 4,
        stack: "ESP",
        delay: None,
    },
    Processor {
        name: crate::short::NAME,
        definition: file!("x86.sla"),
        settings: include_str!("../sleigh/x86-16-real.pspec"),
        big_endian: false,
        word: 4,
        stack: "ESP",
        delay: None,
    },
    Processor {
        name: "x64",
        definition: file!("x86-64.sla"),
        settings: include_str!("../sleigh/x86-64.pspec"),
        big_endian: false,
        word: 8,
        stack: "RSP",
        delay: None,
    },
    Processor {
        name: "arm",
        definition: file!("ARM8_le.sla"),
        settings: include_str!("../sleigh/ARMt.pspec"),
        big_endian: false,
        word: 4,
        stack: "sp",
        delay: None,
    },
    Processor {
        name: "thumb",
        definition: file!("ARM8_le.sla"),
        settings: include_str!("../sleigh/ARMtTHUMB.pspec"),
        big_endian: false,
        word: 4,
        stack: "sp",
        delay: None,
    },
    Processor {
        name: "arm64",
        definition: file!("AARCH64.sla"),
        settings: include_str!("../sleigh/AARCH64.pspec"),
        big_endian: false,
        word: 8,
        stack: "sp",
        delay: None,
    },
    Processor {
        name: "powerpc",
        definition: file!("ppc_32_be.sla"),
        settings: include_str!("../sleigh/ppc_32.pspec"),
        big_endian: true,
        word: 4,
        stack: "r1",
        delay: None,
    },
    Processor {
        name: "powerpc64",
        definition: file!("ppc_64_be.sla"),
        settings: include_str!("../sleigh/ppc_64.pspec"),
        big_endian: true,
        word: 8,
        stack: "r1",
        delay: None,
    },
    Processor {
        name: "68k",
        definition: file!("68020.sla"),
        settings: include_str!("../sleigh/68000.pspec"),
        big_endian: true,
        word: 4,
        stack: "SP",
        delay: None,
    },
    Processor {
        name: "mips",
        definition: file!("mips32be.sla"),
        settings: include_str!("../sleigh/mips32.pspec"),
        big_endian: true,
        word: 4,
        stack: "sp",
        delay: Some(4),
    },
    Processor {
        name: "mipsel",
        definition: file!("mips32le.sla"),
        settings: include_str!("../sleigh/mips32.pspec"),
        big_endian: false,
        word: 4,
        stack: "sp",
        delay: Some(4),
    },
    Processor {
        name: "mipsee",
        definition: file!("mipsee.sla"),
        settings: include_str!("../sleigh/mips64.pspec"),
        big_endian: false,
        word: 4,
        stack: "sp",
        delay: Some(4),
    },
    Processor {
        name: "sh",
        definition: file!("SuperH4_be.sla"),
        settings: include_str!("../sleigh/SuperH4.pspec"),
        big_endian: true,
        word: 4,
        stack: "r15",
        delay: Some(2),
    },
    Processor {
        name: "shel",
        definition: file!("SuperH4_le.sla"),
        settings: include_str!("../sleigh/SuperH4.pspec"),
        big_endian: false,
        word: 4,
        stack: "r15",
        delay: Some(2),
    },
];

/// The processor of that name.
pub fn processor(name: &str) -> Option<&'static Processor> {
    PROCESSORS.iter().find(|p| p.name == name)
}

/// Code at an address. SLEIGH reads past an instruction's end; past the code's, that's zeros.
struct Code<'a> {
    bytes: &'a [u8],
    start: u64,
}

impl InstructionLoader for Code<'_> {
    fn load_instruction_bytes(&self, at: &VarnodeData) -> Result<Vec<u8>, String> {
        let from = at.address.offset.wrapping_sub(self.start) as usize;
        Ok((from..from.saturating_add(at.size)).map(|i| self.bytes.get(i).copied().unwrap_or(0)).collect())
    }
}

/// What instructions were lifted to, by their address and bytes.
type Known = HashMap<(u64, [u8; 16]), (Vec<Op>, u32)>;

/// How many addresses SLEIGH remembers the instructions of.
const REMEMBERED: usize = 8;

/// SLEIGH set up for one processor.
pub struct Lifter {
    pub processor: &'static Processor,
    sleigh: GhidraSleigh,
    known: RefCell<Known>,
    /// The last addresses read, with their bytes, and how many made-up ones were.
    recent: RefCell<Vec<(u64, [u8; 16])>>,
    past: Cell<u64>,
    /// The compiler puts the same end of two ways there once, so that two that are the same say its
    /// assembler copied one.
    pub shares: Cell<bool>,
}

impl std::fmt::Debug for Lifter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lifter({})", self.processor.name)
    }
}

/// Whether bytes are ARM's instruction for several registers for fractions with more of them than
/// there are, as data may be: SLEIGH's definition reads on past them until it fails.
fn runs_over(code: &[u8], thumb: bool) -> bool {
    let Some(b) = code.first_chunk::<4>() else { return false };
    let w = if thumb { u32::from_le_bytes([b[2], b[3], b[0], b[1]]) } else { u32::from_le_bytes(*b) };
    let one = w >> 24 & 1 == 1 && w >> 21 & 1 == 0;
    // In Thumb code only one that starts so is of four bytes.
    if w & 0x0e00_0e00 != 0x0c00_0a00 || one || thumb && w >> 28 != 14 {
        return false;
    }
    let (d, extra, words) = (w >> 12 & 15, w >> 22 & 1, w & 0xff);
    let (first, count) = if w & 0x100 == 0 { (d << 1 | extra, words) } else { (extra << 4 | d, words / 2) };
    count == 0 || first + count > 32
}

impl Lifter {
    pub fn new(processor: &'static Processor) -> Result<Self, String> {
        let sleigh = GhidraSleigh::builder()
            .processor_spec(processor.settings)
            .map_err(|e| format!("{e:?}"))?
            .build(processor.definition)
            .map_err(|e| format!("{e:?}"))?;
        Ok(Self { processor, sleigh, known: RefCell::default(), recent: RefCell::default(), past: Cell::new(0), shares: Cell::new(true) })
    }

    /// The register of that name.
    pub fn register(&self, name: &str) -> Option<Varnode> {
        let v = self.sleigh.register_from_name(name).ok()?;
        Some(Varnode { space: Space::Register, offset: v.address.offset, size: v.size as u32 })
    }

    pub fn registers(&self) -> Vec<(Varnode, String)> {
        self.sleigh
            .register_name_map()
            .into_iter()
            .map(|(v, n)| (Varnode { space: Space::Register, offset: v.address.offset, size: v.size as u32 }, n))
            .collect()
    }

    /// The P-code of the instruction at `addr` and its length in bytes, with that of the one done
    /// along with it when it's a jump that has one (MIPS). `code` starts at the
    /// instruction and should go on past it: a branch may take the next one with it.
    pub fn lift(&self, code: &[u8], addr: u64) -> Result<(Vec<Op>, u32), String> {
        if matches!(self.processor.name, "arm" | "thumb") && runs_over(code, self.processor.name == "thumb") {
            return Err(format!("{addr:x}: a list of registers that goes on after the last"));
        }
        let mut bytes = [0; 16];
        bytes.iter_mut().zip(code).for_each(|(a, b)| *a = *b);
        if let Some(k) = self.known.borrow().get(&(addr, bytes)) {
            return Ok(k.clone());
        }
        self.forget(addr, &bytes);
        let new = self.read(code, addr)?;
        self.known.borrow_mut().insert((addr, bytes), new.clone());
        Ok(new)
    }

    /// The instruction at `addr` as an assembler writes it, and its length in bytes.
    pub fn text(&self, code: &[u8], addr: u64) -> Option<(String, u32)> {
        let mut bytes = [0; 16];
        bytes.iter_mut().zip(code).for_each(|(a, b)| *a = *b);
        self.forget(addr, &bytes);
        let at = Address::new(self.sleigh.default_code_space(), addr);
        let t = self.sleigh.disassemble_native(&Code { bytes: code, start: addr }, at).ok()?;
        Some((format!("{} {}", t.instruction.mnemonic, t.instruction.body), t.origin.size as u32))
    }

    /// SLEIGH knows the last few instructions by address alone: when others are there now, as in
    /// what was compiled again, have it read elsewhere until it has none of them left.
    fn forget(&self, addr: u64, bytes: &[u8; 16]) {
        let mut recent = self.recent.borrow_mut();
        let other = |(a, b): &(u64, [u8; 16])| {
            let (ours, theirs) = (a.saturating_sub(addr) as usize, addr.saturating_sub(*a) as usize);
            ours < 16 && theirs < 16 && bytes[ours..].iter().zip(&b[theirs..]).any(|(x, y)| x != y)
        };
        if recent.iter().any(other) {
            recent.clear();
            for _ in 0..REMEMBERED {
                let k = self.past.get();
                self.past.set(k + 1);
                // Whether there's an instruction there doesn't matter.
                let _ = self.read(&[], 0xf000_0000 + 4 * (k % 0x100_0000));
            }
        }
        if recent.len() == REMEMBERED {
            recent.remove(0);
        }
        recent.push((addr, *bytes));
    }

    fn read(&self, code: &[u8], addr: u64) -> Result<(Vec<Op>, u32), String> {
        let space = self.sleigh.default_code_space();
        let ram = space.name.to_string();
        let p = self.sleigh.disassemble_pcode(&Code { bytes: code, start: addr }, Address::new(space, addr)).map_err(|e| format!("{addr:x}: {e:?}"))?;
        let varnode = |v: &libsla::VarnodeData| {
            let space = match v.address.address_space.name.as_ref() {
                "const" => Space::Const,
                "register" => Space::Register,
                "unique" => Space::Unique,
                n if n == ram => Space::Ram,
                _ => Space::Ram,
            };
            Varnode { space, offset: v.address.offset, size: v.size as u32 }
        };
        let mut ops: Vec<Op> = p
            .instructions
            .iter()
            .map(|i| {
                let skip = usize::from(matches!(i.op_code, OpCode::Load | OpCode::Store));
                Op { addr, code: i.op_code, out: i.output.as_ref().map(varnode), ins: i.inputs.iter().skip(skip).map(varnode).collect() }
            })
            .collect();
        if self.processor.name == "68k" {
            wrap_rotates(&mut ops);
        }
        if self.processor.name == crate::short::NAME {
            ops = crate::short::widen(&ops, code);
        }
        if self.processor.name == "arm64" {
            compare_at_once(&mut ops);
        }
        Ok((ops, p.origin.size as u32))
    }
}

/// A 68k rotate by a register goes round as often as the register says, up to 63 places. The
/// definition shifts by all of that, which leaves nothing: make it the places past whole turns.
fn wrap_rotates(ops: &mut [Op]) {
    let made = |ops: &[Op], v: Varnode| ops.iter().rposition(|o| o.out == Some(v));
    for k in 0..ops.len() {
        if ops[k].code != OpCode::Int(IntOp::Bitwise(BoolOp::Or)) {
            continue;
        }
        let [Some(a), Some(b)] = [0, 1].map(|i| ops[k].ins.get(i).and_then(|v| made(&ops[..k], *v))) else { continue };
        let (Some(by), Some(back)) = (ops[a].ins.get(1).copied(), ops[b].ins.get(1).copied()) else { continue };
        let shifts = matches!(ops[a].code, OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(IntSign::Unsigned)))
            && matches!(ops[b].code, OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(IntSign::Unsigned)));
        if !shifts || ops[a].ins[0] != ops[b].ins[0] {
            continue;
        }
        // One of the two counts is the width less the other.
        for (n, rest) in [(by, back), (back, by)] {
            let bits = 8 * u64::from(ops[a].ins[0].size);
            let turns = made(&ops[..k], rest).is_some_and(|r| {
                ops[r].code == OpCode::Int(IntOp::Subtract) && ops[r].ins[0].offset == bits && ops[r].ins[0].space == Space::Const && ops[r].ins[1] == n
            });
            if turns
                && let Some(m) = made(&ops[..k], n)
                && ops[m].code == OpCode::Int(IntOp::Bitwise(BoolOp::And))
                && let Some(c) = ops[m].ins.get_mut(1).filter(|c| c.space == Space::Const && c.offset == 0x3f)
            {
                c.offset = bits - 1;
            }
        }
    }
}

/// ARM64's comparison of two fractions sets its flags one way when either isn't a number, and goes
/// round the rest: give each flag its value for both, so that there's no way round. Less and equal
/// are false there already.
fn compare_at_once(ops: &mut Vec<Op>) {
    let float = |o: &Op, f: FloatOp| o.code == OpCode::Float(f);
    let Some(jump) = ops.iter().position(|o| o.code == OpCode::BranchConditional) else { return };
    let Some(odd) = ops[jump].ins.get(1).copied() else { return };
    if ops.len() - jump != 5 || !ops[..jump].iter().any(|o| float(o, FloatOp::IsNaN)) || !float(&ops[jump + 1], FloatOp::LessThan) {
        return;
    }
    let Some(less) = ops[jump + 1].out else { return };
    (ops[jump + 3].code, ops[jump + 3].ins) = (OpCode::Bool(BoolOp::Negate), vec![less]);
    (ops[jump + 4].code, ops[jump + 4].ins) = (OpCode::Copy, vec![odd]);
    ops.remove(jump);
}

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }
}

/// `v`'s low `size` bytes as a signed number.
pub fn signed(v: u64, size: u32) -> i64 {
    if size == 0 || size >= 8 {
        return v as i64;
    }
    let s = 64 - 8 * size;
    ((v << s) as i64) >> s
}

/// What an operation on whole numbers gives; `sizes` are the inputs' and `out` the result's.
/// `None` when it isn't one (or divides by zero).
pub fn evaluate(code: OpCode, ins: &[u64], sizes: &[u32], out: u32) -> Option<u64> {
    let s = sizes.first().copied().unwrap_or(out);
    let a = *ins.first()? & mask(s);
    let b = ins.get(1).copied().unwrap_or(0) & mask(sizes.get(1).copied().unwrap_or(s));
    let (sa, sb) = (signed(a, s), signed(b, sizes.get(1).copied().unwrap_or(s)));
    let bits = 8 * u64::from(s);
    use IntSign::{Signed, Unsigned};
    let r = match code {
        OpCode::Copy => a,
        OpCode::Piece => a.checked_shl(8 * sizes.get(1).copied()?).unwrap_or(0) | b,
        OpCode::Subpiece => a.checked_shr(8 * b as u32).unwrap_or(0),
        OpCode::Popcount => u64::from(a.count_ones()),
        OpCode::LzCount => u64::from(a.leading_zeros()) - (64 - bits),
        OpCode::Bool(BoolOp::Negate) => u64::from(a == 0),
        OpCode::Bool(BoolOp::And) => a & b,
        OpCode::Bool(BoolOp::Or) => a | b,
        OpCode::Bool(BoolOp::Xor) => a ^ b,
        OpCode::Int(o) => match o {
            IntOp::Add => a.wrapping_add(b),
            IntOp::Subtract => a.wrapping_sub(b),
            IntOp::Negate => a.wrapping_neg(),
            IntOp::Multiply => a.wrapping_mul(b),
            IntOp::Divide(Unsigned) => a.checked_div(b)?,
            IntOp::Divide(Signed) => sa.checked_div(sb)? as u64,
            IntOp::Remainder(Unsigned) => a.checked_rem(b)?,
            IntOp::Remainder(Signed) => sa.checked_rem(sb)? as u64,
            IntOp::Equal => u64::from(a == b),
            IntOp::NotEqual => u64::from(a != b),
            IntOp::LessThan(Signed) => u64::from(sa < sb),
            IntOp::LessThan(Unsigned) => u64::from(a < b),
            IntOp::LessThanOrEqual(Signed) => u64::from(sa <= sb),
            IntOp::LessThanOrEqual(Unsigned) => u64::from(a <= b),
            IntOp::Extension(Signed) => sa as u64,
            IntOp::Extension(Unsigned) => a,
            IntOp::Carry(Unsigned) => u64::from(a.wrapping_add(b) & mask(s) < a),
            IntOp::Carry(Signed) => u64::from(signed(a.wrapping_add(b), s) != sa.wrapping_add(sb) || (s == 8 && sa.checked_add(sb).is_none())),
            IntOp::Borrow => u64::from(signed(a.wrapping_sub(b), s) != sa.wrapping_sub(sb) || (s == 8 && sa.checked_sub(sb).is_none())),
            IntOp::ShiftLeft => {
                if b >= bits {
                    0
                } else {
                    a << b
                }
            }
            IntOp::ShiftRight(Unsigned) => {
                if b >= bits {
                    0
                } else {
                    a >> b
                }
            }
            IntOp::ShiftRight(Signed) => (sa >> b.min(bits - 1)) as u64,
            IntOp::Bitwise(BoolOp::Negate) => !a,
            IntOp::Bitwise(BoolOp::And) => a & b,
            IntOp::Bitwise(BoolOp::Or) => a | b,
            IntOp::Bitwise(BoolOp::Xor) => a ^ b,
        },
        _ => return None,
    };
    Some(r & mask(out))
}

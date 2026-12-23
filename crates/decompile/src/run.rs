//! Running P-code: a processor's registers and memory, and what each operation does to them.
//!
//! It's how the tests know that what SLEIGH says an instruction does is what it does.

use crate::pcode::{IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode, evaluate};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// The state of a program being run from its P-code.
#[derive(Debug, Clone, Default)]
pub struct Machine {
    registers: HashMap<u64, u8>,
    temporaries: HashMap<u64, u8>,
    pub memory: HashMap<u64, u8>,
    big_endian: bool,
}

/// Why a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// It came to the address asked for.
    There,
    /// It did as many instructions as allowed.
    Long,
    /// An instruction couldn't be read or done.
    Unknown(String),
}

fn mask(size: u32) -> u128 {
    if size >= 16 { u128::MAX } else { (1u128 << (8 * size)) - 1 }
}

fn extended(v: u128, size: u32) -> i128 {
    let s = 128 - 8 * size.clamp(1, 16);
    ((v << s) as i128) >> s
}

/// Operations on numbers of more than 64 bits, which multiplying and vector instructions use.
fn wide(code: OpCode, ins: &[u128], sizes: &[u32], out: u32) -> Option<u128> {
    let s = *sizes.first()?;
    let a = *ins.first()? & mask(s);
    let b = ins.get(1).copied().unwrap_or(0);
    let shift = u32::try_from(b).unwrap_or(u32::MAX);
    let r = match code {
        OpCode::Copy | OpCode::Int(IntOp::Extension(IntSign::Unsigned)) => a,
        OpCode::Int(IntOp::Extension(IntSign::Signed)) => extended(a, s) as u128,
        OpCode::Piece => a.checked_shl(8 * sizes.get(1)?).unwrap_or(0) | b,
        OpCode::Subpiece => a.checked_shr(shift.saturating_mul(8)).unwrap_or(0),
        OpCode::Int(IntOp::Add) => a.wrapping_add(b),
        OpCode::Int(IntOp::Subtract) => a.wrapping_sub(b),
        OpCode::Int(IntOp::Multiply) => a.wrapping_mul(b),
        OpCode::Int(IntOp::ShiftLeft) => a.checked_shl(shift).unwrap_or(0),
        OpCode::Int(IntOp::ShiftRight(IntSign::Unsigned)) => a.checked_shr(shift).unwrap_or(0),
        OpCode::Int(IntOp::ShiftRight(IntSign::Signed)) => (extended(a, s) >> shift.min(127)) as u128,
        OpCode::Int(IntOp::Bitwise(o)) => match o {
            crate::pcode::BoolOp::And => a & b,
            crate::pcode::BoolOp::Or => a | b,
            crate::pcode::BoolOp::Xor => a ^ b,
            crate::pcode::BoolOp::Negate => !a,
        },
        OpCode::Int(IntOp::Equal) => u128::from(a == b),
        OpCode::Int(IntOp::NotEqual) => u128::from(a != b),
        _ => return None,
    };
    Some(r & mask(out))
}

impl Machine {
    pub fn new(big_endian: bool) -> Self {
        Self { big_endian, ..Self::default() }
    }

    fn bytes(map: &HashMap<u64, u8>, at: u64, size: u32, big: bool) -> u128 {
        (0..u64::from(size)).fold(0, |v, i| {
            let b = u128::from(map.get(&at.wrapping_add(i)).copied().unwrap_or(0));
            if big { v << 8 | b } else { v | b << (8 * i) }
        })
    }

    fn put(map: &mut HashMap<u64, u8>, at: u64, size: u32, big: bool, v: u128) {
        for i in 0..u64::from(size) {
            let shift = if big { u64::from(size) - 1 - i } else { i };
            map.insert(at.wrapping_add(i), (v >> (8 * shift)) as u8);
        }
    }

    pub fn load(&self, at: u64, size: u32) -> u128 {
        Self::bytes(&self.memory, at, size, self.big_endian)
    }

    pub fn store(&mut self, at: u64, size: u32, v: u128) {
        Self::put(&mut self.memory, at, size, self.big_endian, v);
    }

    pub fn read(&self, v: Varnode) -> u128 {
        match v.space {
            Space::Const => u128::from(v.offset) & mask(v.size),
            Space::Register => Self::bytes(&self.registers, v.offset, v.size, self.big_endian),
            Space::Unique => Self::bytes(&self.temporaries, v.offset, v.size, self.big_endian),
            Space::Ram => self.load(v.offset, v.size),
        }
    }

    pub fn write(&mut self, v: Varnode, value: u128) {
        let big = self.big_endian;
        match v.space {
            Space::Const => {}
            Space::Register => Self::put(&mut self.registers, v.offset, v.size, big, value),
            Space::Unique => Self::put(&mut self.temporaries, v.offset, v.size, big, value),
            Space::Ram => self.store(v.offset, v.size, value),
        }
    }

    /// Run from an address until it comes to another.
    pub fn run(&mut self, lifter: &Lifter, from: u64, to: u64, most: usize) -> Stop {
        let mut known: HashMap<u64, (Vec<Op>, u32)> = HashMap::new();
        let mut pc = from;
        for _ in 0..most {
            if pc == to {
                return Stop::There;
            }
            if let Entry::Vacant(new) = known.entry(pc) {
                let code: Vec<u8> = (0..32).map(|i| self.memory.get(&(pc + i)).copied().unwrap_or(0)).collect();
                match lifter.lift(&code, pc) {
                    Ok(x) => new.insert(x),
                    Err(e) => return Stop::Unknown(e),
                };
            }
            let Some((ops, len)) = known.get(&pc) else { return Stop::Unknown(format!("{pc:x}")) };
            pc = match self.instruction(ops, pc + u64::from(*len)) {
                Ok(p) => p,
                Err(e) => return Stop::Unknown(format!("{pc:x}: {e}")),
            };
        }
        Stop::Long
    }

    /// Do one instruction's operations; the address of the next.
    fn instruction(&mut self, ops: &[Op], next: u64) -> Result<u64, String> {
        self.temporaries.clear();
        let mut k = 0usize;
        while let Some(o) = ops.get(k) {
            k += 1;
            let ins: Vec<u128> = o.ins.iter().map(|v| self.read(*v)).collect();
            let first = o.ins.first().copied();
            // To another of the instruction's operations, or out of it.
            let jump = |k: usize| match first {
                Some(v) if v.space == Space::Const => {
                    let by = crate::pcode::signed(v.offset, v.size) as isize;
                    Err((k - 1).wrapping_add_signed(by))
                }
                Some(v) => Ok(v.offset),
                None => Ok(next),
            };
            match o.code {
                OpCode::Branch | OpCode::Call => match jump(k) {
                    Ok(p) => return Ok(p),
                    Err(j) => k = j,
                },
                OpCode::BranchConditional => {
                    if ins.get(1).is_some_and(|c| c & 0xff != 0) {
                        match jump(k) {
                            Ok(p) => return Ok(p),
                            Err(j) => k = j,
                        }
                    }
                }
                OpCode::BranchIndirect | OpCode::CallIndirect | OpCode::Return => return Ok(ins.first().copied().unwrap_or(0) as u64),
                OpCode::Load => {
                    let out = o.out.ok_or("a load into nothing")?;
                    let v = self.load(ins.first().copied().unwrap_or(0) as u64, out.size);
                    self.write(out, v);
                }
                OpCode::Store => {
                    let (Some(at), Some(v), Some(n)) = (ins.first(), ins.get(1), o.ins.get(1)) else { return Err("a store of nothing".to_string()) };
                    self.store(*at as u64, n.size, *v);
                }
                code => {
                    let Some(out) = o.out else { continue };
                    let sizes: Vec<u32> = o.ins.iter().map(|v| v.size).collect();
                    let v = if out.size <= 8 && sizes.iter().all(|s| *s <= 8) {
                        let small: Vec<u64> = ins.iter().map(|v| *v as u64).collect();
                        evaluate(code, &small, &sizes, out.size).map(u128::from)
                    } else {
                        wide(code, &ins, &sizes, out.size)
                    };
                    self.write(out, v.ok_or_else(|| format!("{code:?} of {sizes:?} bytes"))?);
                }
            }
        }
        Ok(next)
    }
}

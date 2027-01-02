//! Instructions a source can only have by a function its compiler knows: steps no other processor
//! gets between, a stop that can't be caught, and what each thread has of its own. Visual C++ has a
//! name for each; what each takes is here with it.

use crate::pcode::{IntOp, IntSign, Lifter, Op, OpCode, PseudoOp, Space, Varnode};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

/// A function the compiler puts an instruction in place of.
#[derive(Debug)]
pub struct Built {
    pub name: &'static str,
    pub declared: &'static str,
    /// What the pointer it takes first is to, where it takes one.
    pub pointer: Option<&'static str>,
    /// Bytes of what it gives back.
    pub gives: u32,
    /// It does nothing but give a value.
    pub pure: bool,
    pub returns: bool,
}

const fn one(name: &'static str, declared: &'static str, pointer: Option<&'static str>, gives: u32) -> Built {
    Built { name, declared, pointer, gives, pure: false, returns: true }
}

const LONG: Option<&str> = Some("long volatile *");
const WIDE: Option<&str> = Some("__int64 volatile *");
const SHORT: Option<&str> = Some("short volatile *");
const CHAR: Option<&str> = Some("char volatile *");

const ALL: &[Built] = &[
    Built { returns: false, ..one("__fastfail", "__declspec(noreturn) void __fastfail(unsigned int)", None, 0) },
    Built { pure: true, ..one("__readgsqword", "unsigned __int64 __readgsqword(unsigned long)", None, 8) },
    one("_InterlockedIncrement", "long _InterlockedIncrement(long volatile *)", LONG, 4),
    one("_InterlockedDecrement", "long _InterlockedDecrement(long volatile *)", LONG, 4),
    one("_InterlockedExchangeAdd", "long _InterlockedExchangeAdd(long volatile *, long)", LONG, 4),
    one("_InterlockedExchange", "long _InterlockedExchange(long volatile *, long)", LONG, 4),
    one("_InterlockedCompareExchange", "long _InterlockedCompareExchange(long volatile *, long, long)", LONG, 4),
    one("_InterlockedAnd", "long _InterlockedAnd(long volatile *, long)", LONG, 4),
    one("_InterlockedOr", "long _InterlockedOr(long volatile *, long)", LONG, 4),
    one("_InterlockedXor", "long _InterlockedXor(long volatile *, long)", LONG, 4),
    one("_InterlockedIncrement64", "__int64 _InterlockedIncrement64(__int64 volatile *)", WIDE, 8),
    one("_InterlockedDecrement64", "__int64 _InterlockedDecrement64(__int64 volatile *)", WIDE, 8),
    one("_InterlockedExchangeAdd64", "__int64 _InterlockedExchangeAdd64(__int64 volatile *, __int64)", WIDE, 8),
    one("_InterlockedExchange64", "__int64 _InterlockedExchange64(__int64 volatile *, __int64)", WIDE, 8),
    one("_InterlockedCompareExchange64", "__int64 _InterlockedCompareExchange64(__int64 volatile *, __int64, __int64)", WIDE, 8),
    one("_InterlockedExchange8", "char _InterlockedExchange8(char volatile *, char)", CHAR, 1),
    one("_InterlockedCompareExchange8", "char _InterlockedCompareExchange8(char volatile *, char, char)", CHAR, 1),
    one("_InterlockedExchange16", "short _InterlockedExchange16(short volatile *, short)", SHORT, 2),
];

/// Where calls of them go: no program has anything there.
const FROM: u32 = 0xffff_4000;

/// The one that a call of this address stands for.
pub fn at(to: u32) -> Option<&'static Built> {
    ALL.get(to.checked_sub(FROM)? as usize)
}

pub fn named(name: &str) -> Option<&'static Built> {
    ALL.iter().find(|b| b.name == name)
}

/// The one an operation is, with its address.
pub fn of(o: &Op) -> Option<(u32, &'static Built)> {
    let v = o.ins.first().filter(|v| v.space == Space::Const && o.code == OpCode::Pseudo(PseudoOp::CallOther))?;
    let to = u32::try_from(v.offset).ok()?;
    Some((to, at(to)?))
}

fn call(name: &str, addr: u64, out: Option<Varnode>, args: &[Varnode]) -> Option<Op> {
    let k = ALL.iter().position(|b| b.name == name)?;
    let to = Varnode { space: Space::Const, offset: u64::from(FROM) + k as u64, size: 4 };
    Some(Op { addr, code: OpCode::Pseudo(PseudoOp::CallOther), out, ins: std::iter::once(to).chain(args.iter().copied()).collect() })
}

/// A register's place by the name the decoder has for it.
fn place(r: Register, lifter: &Lifter) -> Option<Varnode> {
    let name = format!("{r:?}");
    let name = match name.strip_suffix('L') {
        Some(n) if n.starts_with('R') => format!("{n}B"),
        _ => name,
    };
    lifter.register(&name)
}

/// What an instruction at `at` is instead, where it's one of these and `ops` is what it does.
pub fn instead(bytes: &[u8], at: u32, ops: &[Op], lifter: &Lifter) -> Option<Vec<Op>> {
    // Nearly all start otherwise.
    if !bytes.iter().take(4).any(|b| matches!(b, 0xf0 | 0xcd | 0x65 | 0x86 | 0x87)) {
        return None;
    }
    let bits = lifter.processor.word * 8;
    let i = Decoder::with_ip(bits, bytes.get(..bytes.len().min(16))?, u64::from(at), DecoderOptions::NONE).decode();
    let addr = u64::from(at);
    let register = |k: u32| (i.op_kind(k) == OpKind::Register).then(|| place(i.op_register(k), lifter))?;
    if i.mnemonic() == Mnemonic::Int && i.immediate8() == 0x29 {
        return Some(vec![call("__fastfail", addr, None, &[lifter.register("ECX")?])?]);
    }
    if i.mnemonic() == Mnemonic::Mov && i.segment_prefix() == Register::GS && i.memory_base() == Register::None && i.memory_index() == Register::None {
        let out = register(0).filter(|r| r.size == 8)?;
        let from = Varnode { space: Space::Const, offset: i.memory_displacement64() & 0xffff_ffff, size: 4 };
        return Some(vec![call("__readgsqword", addr, Some(out), &[from])?]);
    }
    let memory = i.op0_kind() == OpKind::Memory;
    if !memory || !(i.has_lock_prefix() || i.mnemonic() == Mnemonic::Xchg) || matches!(i.memory_base(), Register::RSP | Register::ESP) {
        return None;
    }
    let size = i.memory_size().size() as u32;
    // Working out where comes before anything is read there.
    let first = ops.iter().position(|o| o.code == OpCode::Load || o.ins.iter().any(|v| v.space == Space::Ram))?;
    let mut out: Vec<Op> = ops[..first].iter().filter(|o| !matches!(o.code, OpCode::Pseudo(_))).cloned().collect();
    let to = match ops[first].code {
        OpCode::Load => ops[first].ins[0],
        _ => Varnode { space: Space::Const, offset: ops[first].ins.iter().find(|v| v.space == Space::Ram)?.offset, size: lifter.processor.word },
    };
    let name = |n: &str| match size {
        1 => format!("{n}8"),
        2 => format!("{n}16"),
        8 => format!("{n}64"),
        _ => n.to_string(),
    };
    let given = Varnode { space: Space::Unique, offset: 0x7fff_0000, size };
    let zero = Varnode { space: Space::Const, offset: 0, size };
    let op = |code: OpCode, out: Varnode, ins: Vec<Varnode>| Op { addr, code, out: Some(out), ins };
    // The flags of what's there after it.
    let flags = |out: &mut Vec<Op>, v: Varnode| -> Option<()> {
        out.push(op(OpCode::Int(IntOp::Equal), lifter.register("ZF")?, vec![v, zero]));
        out.push(op(OpCode::Int(IntOp::LessThan(IntSign::Signed)), lifter.register("SF")?, vec![v, zero]));
        Some(())
    };
    // Put at the end of a register of eight bytes, a number of four clears the rest.
    let whole = |out: &mut Vec<Op>, r: Register, v: Varnode| -> Option<()> {
        let r = place(r, lifter)?;
        out.push(op(OpCode::Copy, r, vec![v]));
        if r.size == 4 && bits == 64 {
            let all = Varnode { size: 8, ..r };
            out.push(op(OpCode::Int(IntOp::Extension(IntSign::Unsigned)), all, vec![r]));
        }
        Some(())
    };
    let value = |k: u32| match i.op_kind(k) {
        OpKind::Register => register(k),
        _ => Some(Varnode { space: Space::Const, offset: i.immediate(k) & if size >= 8 { u64::MAX } else { (1 << (8 * size)) - 1 }, size }),
    };
    match i.mnemonic() {
        m @ (Mnemonic::Inc | Mnemonic::Dec) => {
            out.push(call(&name(if m == Mnemonic::Inc { "_InterlockedIncrement" } else { "_InterlockedDecrement" }), addr, Some(given), &[to])?);
            flags(&mut out, given)?;
        }
        Mnemonic::Xadd => {
            out.push(call(&name("_InterlockedExchangeAdd"), addr, Some(given), &[to, register(1)?])?);
            whole(&mut out, i.op1_register(), given)?;
        }
        Mnemonic::Xchg => {
            out.push(call(&name("_InterlockedExchange"), addr, Some(given), &[to, register(1)?])?);
            whole(&mut out, i.op1_register(), given)?;
        }
        Mnemonic::Cmpxchg => {
            let old = [Register::AL, Register::AX, Register::EAX, Register::RAX][size.trailing_zeros().min(3) as usize];
            let was = place(old, lifter)?;
            let kept = Varnode { space: Space::Unique, offset: 0x7fff_0010, size };
            out.push(op(OpCode::Copy, kept, vec![was]));
            out.push(call(&name("_InterlockedCompareExchange"), addr, Some(given), &[to, register(1)?, was])?);
            out.push(op(OpCode::Int(IntOp::Equal), lifter.register("ZF")?, vec![given, kept]));
            whole(&mut out, old, given)?;
        }
        m @ (Mnemonic::Add | Mnemonic::Sub) => {
            let by = value(1)?;
            let by = match (m, by.space) {
                (Mnemonic::Add, _) => by,
                (_, Space::Const) => Varnode { offset: by.offset.wrapping_neg() & if size >= 8 { u64::MAX } else { (1 << (8 * size)) - 1 }, ..by },
                _ => {
                    let less = Varnode { space: Space::Unique, offset: 0x7fff_0020, size };
                    out.push(op(OpCode::Int(IntOp::Negate), less, vec![by]));
                    less
                }
            };
            out.push(call(&name("_InterlockedExchangeAdd"), addr, Some(given), &[to, by])?);
            let sum = Varnode { space: Space::Unique, offset: 0x7fff_0030, size };
            out.push(op(OpCode::Int(IntOp::Add), sum, vec![given, by]));
            flags(&mut out, sum)?;
        }
        m @ (Mnemonic::And | Mnemonic::Or | Mnemonic::Xor) => {
            let n = match m {
                Mnemonic::And => "_InterlockedAnd",
                Mnemonic::Or => "_InterlockedOr",
                _ => "_InterlockedXor",
            };
            out.push(call(&name(n), addr, None, &[to, value(1)?])?);
        }
        _ => return None,
    }
    Some(out)
}

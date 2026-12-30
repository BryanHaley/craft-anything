//! What every byte of a program's code is: a function's, a library's, a table, filler between
//! them, or something nobody has explained. A split that misses a function says nothing about it,
//! so what's left over is read again until nothing more in it is code.

use crate::image::Image;
use crate::program::{Program, decode, is_padding, table_of};
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    /// One of the program's own functions.
    Function,
    /// A library's.
    Library,
    /// What a function's exceptions run: its clean-ups and what registers its table.
    Cleanup,
    /// Jumps to functions of other files, which the linker makes.
    Stub,
    /// Where a `switch` goes, which of its cases a value is, or numbers kept among the code.
    Table,
    /// What's between functions so that they start at a round address.
    Padding,
    Unknown,
}

/// A stretch of code, `from` up to `to`, and the function or the like it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Piece {
    pub from: u32,
    pub to: u32,
    pub what: What,
    pub of: u32,
}

/// Whether an instruction does nothing, as compilers fill gaps with.
fn idle(i: &Instruction) -> bool {
    is_padding(i)
        || match i.mnemonic() {
            Mnemonic::Mov => i.op1_kind() == OpKind::Register && i.op0_kind() == OpKind::Register && i.op0_register() == i.op1_register(),
            Mnemonic::Lea => {
                i.memory_displacement32() == 0
                    && (i.memory_base() == i.op0_register() && matches!(i.memory_index(), Register::None | Register::ESP)
                        || i.memory_base() == Register::None && i.memory_index() == i.op0_register() && i.memory_index_scale() == 1)
            }
            // `add eax, 0`, which fills five bytes.
            Mnemonic::Add => i.op0_register() == Register::EAX && i.op1_kind() == OpKind::Immediate32 && i.immediate32() == 0,
            _ => false,
        }
}

/// How many of the bytes from `at` up to `to` are filler.
fn filler(image: &Image, at: u32, to: u32) -> u32 {
    let Some(b) = image.read(at, (to - at) as usize) else { return 0 };
    // A linker leaves zeros after the last function.
    if b.iter().all(|b| *b == 0) {
        return to - at;
    }
    let mut n = 0;
    for i in decode(b, at) {
        if i.is_invalid() || !idle(&i) {
            break;
        }
        n = i.next_ip32() - at;
    }
    n
}

/// Where code from `at` stops: at its first return or jump out that nothing before jumps past.
fn run(image: &Image, at: u32, to: u32) -> Option<u32> {
    let b = image.read(at, (to - at) as usize)?;
    let mut far = at;
    for i in decode(b, at) {
        if i.is_invalid() {
            return None;
        }
        if i.op_count() == 1 && i.op0_kind() == OpKind::NearBranch32 && !i.is_call_near() && (at..to).contains(&i.near_branch32()) {
            far = far.max(i.near_branch32());
        }
        let ends = matches!(
            i.flow_control(),
            FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception
        );
        if ends && i.next_ip32() > far {
            return Some(i.next_ip32());
        }
    }
    None
}

/// The tables of bytes that say which entry of a jump table a value goes to, and how long each is.
fn indexes(p: &Program, code: &[Instruction]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for (k, i) in code.iter().enumerate() {
        if table_of(i).is_none() {
            continue;
        }
        let loads = |j: &&Instruction| {
            matches!(j.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx)
                && j.op1_kind() == OpKind::Memory
                && j.memory_displ_size() >= 4
                && p.image.is_code(j.memory_displacement32())
        };
        let Some(load) = code[k.saturating_sub(6)..k].iter().rfind(loads) else { continue };
        // As many as the comparison before lets through.
        let number = |j: &&Instruction| j.mnemonic() == Mnemonic::Cmp && !matches!(j.op1_kind(), OpKind::Register | OpKind::Memory);
        if let Some(c) = code[k.saturating_sub(12)..k].iter().rfind(number) {
            out.push((load.memory_displacement32(), (c.immediate(1) as u32).min(0xffff) + 1));
        }
    }
    out
}

/// Whether a function is a jump the linker made: straight after another of its kind, where a
/// compiler's functions start at round addresses.
fn stub(p: &Program, f: &crate::program::Function) -> bool {
    let jumps = |at: u32| p.image.read(at, 6).is_some_and(|b| b[..2] == [0xff, 0x25]) && p.image.u32(at + 2).is_some_and(|t| p.image.imports.contains_key(&t));
    f.end == f.entry + 6 && jumps(f.entry) && (!f.entry.is_multiple_of(16) || jumps(f.entry + 6))
}

/// The jumps to other files' functions that the linker made.
pub fn stubs(p: &Program) -> BTreeSet<u32> {
    p.functions.values().filter(|f| stub(p, f)).map(|f| f.entry).collect()
}

/// Whether what's here is numbers and not code: more zeros than instructions have.
fn numbers(image: &Image, from: u32, to: u32) -> bool {
    image.read(from, (to - from) as usize).is_some_and(|b| b.len() >= 16 && b.iter().filter(|b| **b == 0).count() * 3 > b.len())
}

/// Where in the code instructions look for numbers, tables of jumps left out.
fn looked_at(p: &Program) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for f in p.functions.values() {
        for i in p.instructions(f) {
            let memory = (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory) && i.memory_displ_size() >= 4;
            if memory && !i.is_jmp_near_indirect() && p.image.is_code(i.memory_displacement32()) {
                out.insert(i.memory_displacement32());
            }
        }
    }
    out
}

/// Every byte of the program's code sections, in order. `library` says whether a function is one's.
pub fn cover(p: &Program, library: &dyn Fn(u32) -> bool) -> Vec<Piece> {
    let mut known: BTreeMap<u32, Piece> = BTreeMap::new();
    let mut put = |from: u32, to: u32, what: What, of: u32| {
        if to > from.max(known.get(&from).map_or(0, |o| o.to)) {
            known.insert(from, Piece { from, to, what, of });
        }
    };
    for f in p.functions.values() {
        let what = if stub(p, f) {
            What::Stub
        } else if library(f.entry) {
            What::Library
        } else {
            What::Function
        };
        put(f.entry, f.end, what, f.entry);
        for (a, b) in &f.pieces {
            put(*a, *b, What::Function, f.entry);
        }
        for (t, n) in &f.tables {
            put(*t, t + 4 * n, What::Table, f.entry);
        }
        if !f.tables.is_empty() {
            for (t, n) in indexes(p, &p.instructions(f)) {
                put(t, t + n, What::Table, f.entry);
            }
        }
    }
    let end = |at: u32| p.image.section(at).map_or(at, |s| s.va + s.raw.min(s.size));
    for (handler, t) in &p.exceptions {
        put(*handler, handler + 10, What::Cleanup, *handler);
        for (_, at) in t.unwind.iter().filter(|u| u.1 != 0) {
            put(*at, run(&p.image, *at, end(*at).min(at + 0x400)).unwrap_or(*at), What::Cleanup, *handler);
        }
    }
    let mut out: Vec<Piece> = Vec::new();
    let gap = |from: u32, to: u32, out: &mut Vec<Piece>| {
        if to > from {
            let n = filler(&p.image, from, to);
            if n > 0 {
                out.push(Piece { from, to: from + n, what: What::Padding, of: 0 });
            }
            if from + n < to {
                out.push(Piece { from: from + n, to, what: What::Unknown, of: 0 });
            }
        }
    };
    for s in p.image.sections.iter().filter(|s| s.code) {
        let stop = s.va + s.raw.min(s.size);
        let mut at = s.va;
        for k in known.range(s.va..stop).map(|k| k.1) {
            gap(at, k.from.max(at), &mut out);
            if k.to > at {
                out.push(Piece { from: k.from.max(at), ..k.clone() });
                at = k.to;
            }
        }
        gap(at, stop, &mut out);
    }
    let data = looked_at(p);
    for k in 0..out.len() {
        if out[k].what != What::Unknown {
            continue;
        }
        let code = |c: &&Piece| !matches!(c.what, What::Padding | What::Unknown | What::Table | What::Cleanup);
        let (before, after) = (out[..k].iter().rfind(code).map(|c| (c.what, c.of)), out[k + 1..].iter().find(code).map(|c| c.what));
        if let Some(at) = data.range(out[k].from..out[k].to).next() {
            (out[k].what, out[k].of) = (What::Table, *at);
        } else if let (Some((What::Library, of)), Some(What::Library) | None) = (before, after) {
            // A library's hand-written code goes where nothing else does.
            (out[k].what, out[k].of) = (What::Library, of);
        } else if run(&p.image, out[k].from, out[k].to).is_none() && numbers(&p.image, out[k].from, out[k].to) {
            out[k].what = What::Table;
        }
    }
    out
}

/// Where code starts that no function has: in each stretch nobody has explained, one after the
/// other for as long as it reads as instructions that end.
pub fn starts(p: &Program) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for c in cover(p, &|_| false).iter().filter(|c| c.what == What::Unknown) {
        let mut at = c.from;
        while let Some(end) = run(&p.image, at, c.to) {
            out.insert(at);
            at = end + filler(&p.image, end, c.to);
            if at >= c.to {
                break;
            }
        }
    }
    out
}

/// How many bytes there are of each kind.
pub fn totals(all: &[Piece]) -> BTreeMap<What, u32> {
    let mut out = BTreeMap::new();
    for p in all {
        *out.entry(p.what).or_default() += p.to - p.from;
    }
    out
}

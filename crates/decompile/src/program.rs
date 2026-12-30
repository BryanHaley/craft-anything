//! The functions of a program, with their true extents: a list of places code starts (from a
//! symbol table, or a tool that split the program) taken apart again into whole functions, with
//! pieces a jump leads back into joined up and the tables between functions left out.

use crate::image::Image;
use crate::library::Known;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet};

/// A function and where its code ends (tables and padding after it left out).
#[derive(Debug, Clone, Default)]
pub struct Function {
    pub entry: u32,
    pub end: u32,
    /// Jump tables: the address of each and how many entries it has.
    pub tables: BTreeMap<u32, u32>,
    /// Blocks an exception table reaches: `catch` bodies.
    pub handlers: BTreeSet<u32>,
    /// Where a `try` begins, by the instruction that says so, and its `catch (...)`.
    pub caught: BTreeMap<u32, u32>,
    /// Where it goes on after a `catch`, by the return that says so.
    pub onward: BTreeMap<u32, u32>,
    /// Code of its own somewhere else: where each piece starts and ends. GCC puts what's unlikely
    /// to run apart.
    pub pieces: Vec<(u32, u32)>,
}

impl Function {
    pub fn contains(&self, at: u32) -> bool {
        (self.entry..self.end).contains(&at)
    }

    /// Whether its code goes to an address.
    pub fn holds(&self, a: u32) -> bool {
        (self.entry..self.end).contains(&a) || self.pieces.iter().any(|p| (p.0..p.1).contains(&a))
    }
}

#[derive(Debug, Default)]
pub struct Program {
    pub image: Image,
    /// Addresses have eight bytes.
    pub wide: bool,
    /// Data found without the table of addresses, as only a file's own is where there may be one.
    pub near: BTreeSet<u32>,
    /// A fraction's upper half is first in memory, whatever the order of bytes.
    pub upper_first: bool,
    /// See [`crate::language::Language::moves`].
    pub moves: bool,
    /// Functions that never come back.
    pub never: BTreeSet<u32>,
    /// Functions outside whose arguments aren't known.
    pub open: BTreeSet<u32>,
    pub functions: BTreeMap<u32, Function>,
    /// Data reached from the small-data register: the compiler was told how few bytes it has.
    pub small: BTreeSet<u32>,
    /// Places in code that something calls or keeps a pointer to.
    pub called: BTreeSet<u32>,
    /// What a library's function at an address is called, as its symbol table spells it.
    pub names: BTreeMap<u32, String>,
    /// Functions of the C library, called by their names in the source.
    pub known: BTreeMap<u32, Known>,
    /// How many registers a function only its own file calls takes arguments in, and whether it
    /// takes more on the stack.
    pub own: BTreeMap<u32, (u32, bool)>,
    /// The places a linker fills in, where the file says.
    pub fixed: BTreeSet<u32>,
    /// The registers a function may change, by the byte, where all it calls is known: a compiler
    /// that looks keeps values in the others across a call of it.
    pub changes: BTreeMap<u32, BTreeSet<u32>>,
    /// Its compiler sends every `return` to one place ([`crate::plain`]).
    pub plain: bool,
    /// Exception tables, by the address of the handler that names them.
    pub exceptions: BTreeMap<u32, ExceptionTable>,
    /// It's made from C, which has no `this`.
    pub c: bool,
    /// It's an object file, not a linked program. What is done only for these came after the
    /// sources written for linked programs were fixed, and changes some of them.
    pub object: bool,
    /// [`crate::ssa`] reads its code, which is 32-bit Visual C++'s.
    pub visual: bool,
    /// Nothing was optimised: each variable is always in its place in the frame.
    pub kept: bool,
    /// Visual C++'s `/GS`: the function that looks whether a number at the end of a frame is still
    /// what it was, and where the program keeps that number.
    pub check: Option<(u32, u32)>,
}

/// Visual C++'s table of what to destroy, and what to catch, in one function.
#[derive(Debug, Clone, Default)]
pub struct ExceptionTable {
    pub at: u32,
    /// (the state to go to next, the code that destroys what this state added)
    pub unwind: Vec<(i32, u32)>,
    pub tries: Vec<TryBlock>,
}

#[derive(Debug, Clone, Default)]
pub struct TryBlock {
    pub low: i32,
    pub high: i32,
    pub catch_high: i32,
    pub catches: Vec<Catch>,
}

#[derive(Debug, Clone, Default)]
pub struct Catch {
    pub flags: u32,
    pub type_at: u32,
    pub object: i32,
    pub code: u32,
}

/// Decode x86 code until its bytes run out.
pub fn decode(code: &[u8], at: u32) -> Vec<Instruction> {
    Decoder::with_ip(32, code, u64::from(at), DecoderOptions::NONE).into_iter().collect()
}

pub fn is_padding(i: &Instruction) -> bool {
    matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Int3)
}

/// The address of the table an indexed jump reads, if this is one.
pub fn table_of(i: &Instruction) -> Option<u32> {
    let indexed = i.is_jmp_near_indirect() && i.op0_kind() == OpKind::Memory && i.memory_index() != Register::None;
    (indexed && i.memory_index_scale() == 4 && i.memory_base() == Register::None).then(|| i.memory_displacement32())
}

impl Program {
    /// Work out the functions from where a split says code starts.
    pub fn new(image: Image, starts: &BTreeSet<u32>, names: BTreeMap<u32, String>) -> Self {
        Self::among(image, starts, names, BTreeSet::new(), false)
    }

    /// The same, where `open` are functions outside and `c` says it's made from C.
    pub fn among(image: Image, starts: &BTreeSet<u32>, names: BTreeMap<u32, String>, open: BTreeSet<u32>, c: bool) -> Self {
        let mut p = Self { image, names, open, c, visual: true, ..Self::default() };
        p.read_exceptions();
        let handlers: BTreeSet<u32> = p.exceptions.values().flat_map(|t| t.tries.iter().flat_map(|t| t.catches.iter().map(|c| c.code))).collect();
        let list: Vec<u32> = starts.iter().copied().collect();
        let tables = p.read_calls(&list, starts, &handlers);
        let mut k = 0;
        while let Some(&entry) = list.get(k) {
            k += 1;
            if p.starts_table(&tables, entry) || !p.image.is_code(entry) {
                continue;
            }
            // Read on until a start that is a function of its own.
            let mut f = Function { entry, ..Function::default() };
            let mut limit = list.get(k).copied().unwrap_or_else(|| p.section_end(entry));
            loop {
                p.reach(&mut f, limit, &handlers);
                let Some(&next) = list.get(k).filter(|n| **n == limit) else { break };
                let own = p.called.contains(&next);
                let table = p.starts_table(&tables, next) || f.tables.range(..=next).next_back().is_some_and(|(t, n)| next < t + 4 * n);
                let aligned = next.is_multiple_of(16) && p.image.read(next - 1, 1).is_some_and(|b| matches!(b[0], 0x90 | 0xcc | 0xc3));
                let into = p.jumps_past(&f, limit).is_some_and(|t| t > next || !aligned);
                // Code that runs on into it, as into the start of a loop that was put at a round address.
                let goes_on = |i: &Instruction| matches!(i.flow_control(), FlowControl::Next | FlowControl::ConditionalBranch);
                let falls = f.end == next && p.instructions(&f).last().is_some_and(goes_on);
                if own || !(table || into || falls || handlers.contains(&next)) {
                    break;
                }
                k += 1;
                limit = list.get(k).copied().unwrap_or_else(|| p.section_end(entry));
            }
            if f.end > f.entry {
                p.find_tries(&mut f);
                p.functions.insert(entry, f);
            }
        }
        p.check = p.functions.keys().find_map(|e| p.checks(*e).map(|at| (*e, at)));
        p
    }

    /// `cmp ecx, [number]; jne out; ret; out: jmp failed`: the number, where that's what is here.
    fn checks(&self, entry: u32) -> Option<u32> {
        let code = decode(self.image.read(entry, 10)?, entry);
        let [compare, jump, back, out, ..] = &code[..] else { return None };
        let compares = compare.mnemonic() == Mnemonic::Cmp && compare.op0_kind() == OpKind::Register && compare.op0_register() == Register::ECX;
        let absolute = compare.op1_kind() == OpKind::Memory && compare.memory_base() == Register::None && compare.memory_index() == Register::None;
        let leaves = jump.mnemonic() == Mnemonic::Jne && jump.near_branch32() == out.ip32() && back.mnemonic() == Mnemonic::Ret;
        (compares && absolute && leaves).then(|| compare.memory_displacement32())
    }

    /// Where functions go on after a `catch` body, which gives that back (`mov eax, there; ret`), and the
    /// filters and bodies of `__except` in the table a function with one puts on the stack: -1 and
    /// both for each.
    fn parts_of_tries(&self, list: &[u32]) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        for (k, s) in list.iter().enumerate() {
            let end = list.get(k + 1).copied().unwrap_or(u32::MAX);
            let Some(code) = self.image.from(*s) else { continue };
            let code = decode(code.get(..((end - s) as usize).min(code.len())).unwrap_or(&[]), *s);
            for w in code.windows(2) {
                let gives = w[0].mnemonic() == Mnemonic::Mov && w[0].op0_register() == Register::EAX && w[0].op1_kind() == OpKind::Immediate32;
                if gives && w[1].mnemonic() == Mnemonic::Ret && w[1].op_count() == 0 && w[0].immediate32().abs_diff(*s) < 0x4000 {
                    out.insert(w[0].immediate32());
                }
            }
            let pushed: Vec<u32> =
                code.iter().take(6).filter(|i| i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Immediate32).map(Instruction::immediate32).collect();
            let [table, handler] = pushed[..] else { continue };
            if self.image.is_code(table) || !self.image.is_code(handler) || self.exceptions.contains_key(&handler) {
                continue;
            }
            for n in 0..16 {
                let word = |j: u32| self.image.u32(table + 12 * n + 4 * j);
                let (Some(from), Some(filter), Some(body)) = (word(0), word(1), word(2)) else { break };
                let own = |a: u32| (*s..s + 0x4000).contains(&a);
                if from != u32::MAX && from >= n || !own(body) || filter != 0 && !own(filter) {
                    break;
                }
                out.extend([filter, body]);
            }
        }
        out
    }

    /// Fill `called`; the tables jumps read are returned.
    fn read_calls(&mut self, list: &[u32], starts: &BTreeSet<u32>, handlers: &BTreeSet<u32>) -> BTreeSet<u32> {
        let mut tables = BTreeSet::new();
        for (k, s) in list.iter().enumerate() {
            let end = list.get(k + 1).copied().unwrap_or(u32::MAX);
            let Some(code) = self.image.from(*s) else { continue };
            let n = (end - s).min(code.len() as u32) as usize;
            for i in decode(code.get(..n).unwrap_or(&[]), *s) {
                if i.is_call_near() {
                    self.called.insert(i.near_branch32());
                }
                if let Some(t) = table_of(&i) {
                    tables.insert(t);
                } else if (i.memory_index() != Register::None || i.memory_base() != Register::None)
                    && i.memory_displ_size() >= 4
                    && self.image.is_code(i.memory_displacement32())
                {
                    // An index table beside a jump table: bytes, not code.
                    tables.insert(i.memory_displacement32());
                }
                if (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Immediate32) && starts.contains(&i.immediate32()) {
                    self.called.insert(i.immediate32());
                }
            }
        }
        self.called.insert(self.image.entry);
        self.called.extend(self.image.exports.keys().copied().filter(|a| starts.contains(a)));
        let mut held = Vec::new();
        for s in self.image.sections.iter().filter(|s| !s.code) {
            held.extend((s.va..s.va + s.raw.min(s.size)).step_by(4).filter_map(|at| self.image.u32(at)).filter(|v| starts.contains(v)));
        }
        self.called.extend(held);
        self.called.retain(|c| !handlers.contains(c));
        // Where a function goes on after a `catch`, and its `__except` parts, are parts of it.
        let calls: BTreeSet<u32> = list
            .iter()
            .enumerate()
            .filter_map(|(k, s)| Some((*s, list.get(k + 1).copied().unwrap_or(u32::MAX), self.image.from(*s)?)))
            .flat_map(|(s, end, code)| decode(code.get(..((end - s) as usize).min(code.len())).unwrap_or(&[]), s))
            .filter(Instruction::is_call_near)
            .map(|i| i.near_branch32())
            .collect();
        let parts = self.parts_of_tries(list);
        self.called.retain(|c| !parts.contains(c) || calls.contains(c));
        tables
    }

    /// Whether a table is here, or just past what fills the gap before it.
    fn starts_table(&self, tables: &BTreeSet<u32>, at: u32) -> bool {
        tables.range(at..at + 16).next().is_some_and(|t| {
            *t == at
                || self.image.read(at, (*t - at) as usize).is_some_and(|b| {
                    decode(b, at).iter().all(|i| {
                        is_padding(i) || matches!(i.mnemonic(), Mnemonic::Lea | Mnemonic::Mov) && i.op0_register() == i.op1_register().max(i.memory_base())
                    })
                })
        })
    }

    fn section_end(&self, va: u32) -> u32 {
        self.image.section(va).map_or(va, |s| s.va + s.raw.min(s.size))
    }

    /// The furthest place at or past `limit` that the function's code reaches, if any.
    fn jumps_past(&self, f: &Function, limit: u32) -> Option<u32> {
        let mut best = None;
        for i in self.instructions(f) {
            let jump = i.is_jcc_short_or_near() || i.is_jmp_short_or_near();
            if jump && i.near_branch32() >= limit && i.near_branch32() < limit + 0x2000 && !self.called.contains(&i.near_branch32()) {
                best = best.max(Some(i.near_branch32()));
            }
            let stops =
                matches!(i.flow_control(), FlowControl::UnconditionalBranch | FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt);
            if i.next_ip32() == limit && !stops && !is_padding(&i) {
                best = best.max(Some(limit + 1));
            }
        }
        best
    }

    /// Follow the function's code from its entry, up to `limit`; sets its end and tables.
    fn reach(&self, f: &mut Function, limit: u32, handlers: &BTreeSet<u32>) {
        let mut seen: BTreeMap<u32, u32> = BTreeMap::new();
        let mut todo = vec![f.entry];
        f.handlers.extend(handlers.range(f.entry..limit).copied());
        todo.extend(f.handlers.iter().copied());
        while let Some(mut at) = todo.pop() {
            while at >= f.entry && at < limit && !seen.contains_key(&at) {
                let Some(code) = self.image.from(at) else { break };
                let i = Decoder::with_ip(32, code.get(..16).unwrap_or(code), u64::from(at), DecoderOptions::NONE).decode();
                if i.is_invalid() || i.next_ip32() > limit {
                    break;
                }
                seen.insert(at, i.next_ip32());
                if let Some(t) = table_of(&i) {
                    let mut n = 0;
                    while let Some(v) = self.image.u32(t + 4 * n)
                        && v >= f.entry
                        && v < limit.max(t)
                        && n < 2048
                        && !(n > 0 && f.tables.contains_key(&(t + 4 * n)))
                    {
                        todo.push(v);
                        n += 1;
                    }
                    f.tables.insert(t, n);
                }
                match i.flow_control() {
                    FlowControl::ConditionalBranch => todo.push(i.near_branch32()),
                    FlowControl::UnconditionalBranch => {
                        if !self.called.contains(&i.near_branch32()) || i.near_branch32() == f.entry {
                            todo.push(i.near_branch32());
                        }
                        break;
                    }
                    FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => break,
                    _ => {}
                }
                at = i.next_ip32();
            }
        }
        f.end = seen.values().copied().max().unwrap_or(f.entry);
    }

    /// Find where the function's `try`s begin and where it goes on after what catches everything.
    fn find_tries(&self, f: &mut Function) {
        if f.handlers.is_empty() {
            return;
        }
        let code = self.instructions(f);
        let named = |i: &&Instruction| i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Immediate32 && self.exceptions.contains_key(&i.immediate32());
        let Some(table) = code.iter().take(14).find(named).and_then(|i| self.exceptions.get(&i.immediate32())) else { return };
        for t in &table.tries {
            // One for a type has the object it caught as well.
            let [Catch { type_at: 0, object: 0, code: body, .. }] = t.catches[..] else { continue };
            let starts = |i: &&Instruction| {
                i.mnemonic() == Mnemonic::Mov
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::EBP
                    && i.memory_index() == Register::None
                    && i.memory_displacement32() as i32 == -4
                    && match i.op1_kind() {
                        OpKind::Immediate8 | OpKind::Immediate32 => i.immediate(1) as u8 == t.low as u8,
                        // Nothing, in a register that was made it.
                        OpKind::Register => {
                            let r = i.op1_register().full_register32();
                            let last = code[..code.partition_point(|j| j.ip32() < i.ip32())]
                                .iter()
                                .rfind(|j| j.op0_kind() == OpKind::Register && j.op0_register() == r);
                            t.low == 0 && last.is_some_and(|j| j.mnemonic() == Mnemonic::Xor && j.op1_register() == r)
                        }
                        _ => false,
                    }
            };
            let from = code.partition_point(|i| i.ip32() < body);
            let back = code[from..].windows(2).take_while(|w| w[0].mnemonic() != Mnemonic::Ret).find(|w| w[1].mnemonic() == Mnemonic::Ret);
            let (Some(start), Some([gives, back])) = (code.iter().find(starts), back) else { continue };
            if gives.mnemonic() == Mnemonic::Mov && gives.op0_register() == Register::EAX && gives.op1_kind() == OpKind::Immediate32 {
                f.caught.insert(start.ip32(), body);
                f.onward.insert(back.ip32(), gives.immediate32());
            }
        }
    }

    /// The function's instructions in address order.
    pub fn instructions(&self, f: &Function) -> Vec<Instruction> {
        let n = (f.end - f.entry) as usize;
        let mut out = self.image.read(f.entry, n).map(|c| decode(c, f.entry)).unwrap_or_default();
        while out.last().is_some_and(is_padding) {
            out.pop();
        }
        out
    }

    /// Find each exception table: `mov eax, table; jmp handler`, the table starting with its mark.
    fn read_exceptions(&mut self) {
        let mut found = Vec::new();
        for s in self.image.sections.iter().filter(|s| s.code) {
            let Some(code) = self.image.from(s.va) else { continue };
            for (o, w) in code.windows(6).enumerate() {
                if w[0] == 0xb8 && w[5] == 0xe9 {
                    let t = u32::from_le_bytes([w[1], w[2], w[3], w[4]]);
                    if self.image.u32(t).is_some_and(|m| matches!(m, 0x1993_0520..=0x1993_0522)) {
                        found.push((s.va + o as u32, t));
                    }
                }
            }
        }
        for (handler, t) in found {
            if let Some(table) = self.exception_table(t) {
                self.exceptions.insert(handler, table);
            }
        }
    }

    fn exception_table(&self, at: u32) -> Option<ExceptionTable> {
        let g = |o: u32| self.image.u32(o);
        let mut t = ExceptionTable { at, ..ExceptionTable::default() };
        let map = g(at + 8)?;
        for i in 0..g(at + 4)?.min(4096) {
            t.unwind.push((g(map + 8 * i)? as i32, g(map + 8 * i + 4)?));
        }
        let tries = g(at + 16)?;
        for i in 0..g(at + 12)?.min(256) {
            let o = tries + 20 * i;
            let mut b = TryBlock { low: g(o)? as i32, high: g(o + 4)? as i32, catch_high: g(o + 8)? as i32, catches: Vec::new() };
            let list = g(o + 16)?;
            for k in 0..g(o + 12)?.min(64) {
                let c = list + 16 * k;
                b.catches.push(Catch { flags: g(c)?, type_at: g(c + 4)?, object: g(c + 8)? as i32, code: g(c + 12)? });
            }
            t.tries.push(b);
        }
        Some(t)
    }
}

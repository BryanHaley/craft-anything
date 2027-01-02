//! Each function's outside: how it's called, what it takes and gives back, and how deep the stack
//! is at each of its instructions. Worked out for the whole program at once, as each function's
//! depends on what it calls.

use crate::program::{Function, Program, table_of};
use crate::{facts, mangled};
use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Convention {
    #[default]
    Cdecl,
    Stdcall,
    /// `this` in ecx.
    This,
    /// First two in ecx and edx.
    Fast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Gives {
    #[default]
    Nothing,
    /// In eax, this many bytes.
    Int(u32),
    /// In edx:eax.
    Long,
    /// In ST0.
    Float,
    /// In the register for fractions, this many bytes.
    Real(u32),
}

/// One argument, where a convention has registers for them ([`crate::front`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Param {
    pub slot: i32,
    pub size: u32,
    /// It goes in a register for fractions.
    pub float: bool,
    /// It's a fraction, wherever it goes.
    pub fraction: bool,
}

/// How to call a function.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proto {
    pub convention: Convention,
    pub ecx: bool,
    pub edx: bool,
    /// Four-byte words of arguments on the stack.
    pub stack: u32,
    /// Bytes the function itself takes off the stack.
    pub pops: u32,
    pub gives: Gives,
    pub varargs: bool,
    pub returns: bool,
    /// Registers its compiler passes it arguments in by its own choice ([`CHOSEN`], and ecx and edx
    /// with one of those), as Visual C++ does for a `static` function.
    pub chosen: u32,
    /// Those registers in the order of the parameters, where the calls tell it.
    pub order: Vec<Register>,
    /// Numbers it takes off the floating-point stack.
    pub floats: u32,
    /// Its arguments in order, where a convention has registers for them; the fields above are of
    /// no use there.
    pub params: Vec<Param>,
    /// What it takes isn't known, only what each call seems to pass.
    pub open: bool,
    /// The argument that says, as text, what the ones after it are.
    pub format: Option<usize>,
    /// The stack's place after its named arguments, when it looks at more by their address.
    pub rest: Option<i32>,
    /// What it gives is what the code says, and there's nothing to guess.
    pub sure: bool,
    /// How many of the registers for whole arguments can have one of its, when some call of it has
    /// nothing in the next and it only hands that on.
    pub within: Option<usize>,
    /// How many bytes behind each address it's given it looks at or writes, by the argument's place.
    pub reach: BTreeMap<i32, i32>,
    /// Set when it's known by name, not worked out from its code.
    pub name: Option<String>,
}

/// What the stack is like through one function.
#[derive(Debug, Clone, Default)]
pub struct Shape {
    /// The stack pointer at each instruction, from its value at the entry (so 0 or less).
    pub depth: HashMap<u32, i32>,
    /// ebp at each instruction, where it points into the frame.
    pub frame: HashMap<u32, i32>,
    /// Calls through a pointer: words of arguments, and whether the callee takes them off.
    pub indirect: HashMap<u32, (u32, bool)>,
    /// Calls through a register that has an import's address: the compiler looks it up once.
    pub through: HashMap<u32, u32>,
    /// Pushes that keep a register's old value.
    pub saves: BTreeSet<u32>,
    /// The depth on return, when paths disagree or the count is off.
    pub unbalanced: bool,
    pub pops: Option<u32>,
    pub tail: Option<u32>,
    pub float_at_return: Option<i32>,
    pub args: BTreeMap<i32, u32>,
    /// The bytes some clean-ups leave as room for an object.
    pub left: HashMap<u32, i32>,
    /// Words pushed and not yet taken by a call, at each call.
    pub waiting: HashMap<u32, u32>,
    /// Calls of functions outside: which, the words each seems to take, and whether that's sure.
    pub open: BTreeMap<u32, (u32, u32, bool)>,
}

#[derive(Debug, Default)]
pub struct Shapes {
    pub protos: BTreeMap<u32, Proto>,
    pub shapes: BTreeMap<u32, Shape>,
    /// The registers a call of each of an object file's own functions changes, among eax, ecx and
    /// edx: the compiler looks into what's in the same file, and keeps values in the others.
    pub writes: BTreeMap<u32, u32>,
    /// Functions whose arguments are all one structure: their last call passes on every word, and still
    /// it isn't a jump.
    pub gathered: BTreeSet<u32>,
    /// Functions that give no fraction, whatever it looks like in them: no caller has anything to
    /// do with one after them, and each would have to.
    pub whole: BTreeSet<u32>,
    /// Functions that put what a comparison came to in a byte whose register wasn't cleared for it, as
    /// is done for a `bool`.
    pub bytes: BTreeSet<u32>,
    /// How far each function goes into what it's given ([`crate::reach`]).
    pub reach: crate::reach::Reach,
    /// Which of its arguments each function reads something behind.
    pub reads: crate::reach::Reads,
    /// The functions that give back the address they got first on the stack.
    pub back: BTreeSet<u32>,
    /// The bytes there are at least from each place in each function's frame that a callee goes into.
    pub rooms: BTreeMap<u32, BTreeMap<i32, i32>>,
}

/// What a pushed word is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Saved,
    Pushed,
    /// Taken by a call, and not taken off yet.
    Taken,
    Local,
}

/// A walk: how many words too few are left at a return, the guessed calls, and what one of them has
/// to take instead for a later call to have enough.
type Walked = (Shape, i32, Vec<(u32, u32, bool)>, Vec<(u32, (u32, bool))>);

/// A function's code from its start to the first return or jump.
fn straight(p: &Program, at: u32) -> Vec<Instruction> {
    let bytes = p.image.from(at).unwrap_or(&[]);
    let mut out = Vec::new();
    for i in crate::program::decode(&bytes[..bytes.len().min(64)], at) {
        let ends = matches!(i.flow_control(), FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch);
        out.push(i);
        if ends {
            break;
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct State {
    words: Vec<Word>,
    ebp: Option<i32>,
    /// Registers changed since the entry.
    written: u32,
    float: i32,
    /// Words taken off that were never there.
    under: i32,
    /// The import whose address each register has.
    imports: BTreeMap<Register, u32>,
}

impl State {
    fn depth(&self) -> i32 {
        -4 * self.words.len() as i32
    }

    fn pop(&mut self, bytes: i32) {
        for _ in 0..bytes / 4 {
            self.under += i32::from(self.words.pop().is_none());
        }
    }

    fn pending(&self) -> u32 {
        self.words.iter().rev().take_while(|w| **w == Word::Pushed).count() as u32
    }
}

fn bit(r: Register) -> u32 {
    match r.full_register32() {
        Register::EAX => 1,
        Register::ECX => 2,
        Register::EDX => 4,
        Register::EBX => 8,
        Register::ESP => 16,
        Register::EBP => 32,
        Register::ESI => 64,
        Register::EDI => 128,
        _ => 0,
    }
}

/// The registers no convention passes an argument in: eax, ebx, esi and edi.
const CHOSEN: u32 = 1 | 8 | 64 | 128;

/// Whether the stack pointer is soon noted down as it is now: what's there is room for an object.
fn room_follows(next: &[Instruction]) -> bool {
    let pointer = |j: &Instruction| {
        j.mnemonic() == Mnemonic::Mov && j.op1_register() == Register::ESP && j.op0_kind() == OpKind::Register && j.op0_register() != Register::EBP
    };
    let still = |j: &&Instruction| {
        j.flow_control() == FlowControl::Next && j.stack_pointer_increment() == 0 && !(j.op0_register() == Register::ESP && by_number(j).is_some())
    };
    next.iter().take(8).take_while(still).any(pointer)
}

/// The registers of a [`Proto::chosen`], in the order its parameters are written.
pub fn chosen_in(set: u32) -> impl Iterator<Item = Register> {
    [Register::EAX, Register::EDX, Register::ECX, Register::EBX, Register::ESI, Register::EDI].into_iter().filter(move |r| set & bit(*r) != 0)
}

impl Proto {
    /// The registers of [`Proto::chosen`], in the order its parameters are written.
    pub fn chosen_registers(&self) -> Vec<Register> {
        let mut all: Vec<Register> = self.order.iter().copied().filter(|r| self.chosen & bit(*r) != 0).collect();
        all.extend(chosen_in(self.chosen).filter(|r| !self.order.contains(r)));
        all
    }
}

/// `mov edi, edi` and `lea ebx, [ebx]`: they fill space.
fn fills(i: &Instruction) -> bool {
    match i.mnemonic() {
        Mnemonic::Mov => i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register(),
        Mnemonic::Lea => i.memory_base() == i.op0_register() && i.memory_index() == Register::None && i.memory_displacement32() == 0,
        _ => false,
    }
}

/// A value put in a register by an instruction that reads it for nothing: `or eax, -1`, `sbb eax, eax`.
fn makes(i: &Instruction) -> bool {
    match i.mnemonic() {
        Mnemonic::Or => {
            let ones = matches!(i.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate8to16) && i.immediate(1) == u64::MAX
                || i.op1_kind() == OpKind::Immediate8 && i.immediate8() == u8::MAX;
            i.op0_kind() == OpKind::Register && ones
        }
        Mnemonic::Sbb => i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register(),
        _ => false,
    }
}

/// `xor r, r` and `sub r, r`: a zero, not a use of the register.
pub fn clears(i: &Instruction) -> bool {
    matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Sub)
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
}

pub fn call_target(p: &Program, i: &Instruction) -> Target {
    if i.is_call_near() || i.is_jmp_short_or_near() {
        return Target::Direct(i.near_branch32());
    }
    import_at(p, i, 0)
}

/// The import whose place an operand reads.
fn import_at(p: &Program, i: &Instruction, op: u32) -> Target {
    if i.op_kind(op) == OpKind::Memory
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && p.image.imports.contains_key(&i.memory_displacement32())
    {
        return Target::Import(i.memory_displacement32());
    }
    Target::Pointer
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Direct(u32),
    Import(u32),
    Pointer,
}

/// Whether the last thing pushed before a call is the address of something on the stack.
fn given_a_place(code: &[Instruction], call: u32) -> bool {
    let before = &code[..code.partition_point(|i| i.ip32() < call)];
    let Some(k) = before.iter().rposition(|i| i.mnemonic() == Mnemonic::Push) else { return false };
    let r = before[k].op0_register();
    before[..k]
        .iter()
        .rev()
        .take(4)
        .find(|i| i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register() == r)
        .is_some_and(|i| i.mnemonic() == Mnemonic::Lea && i.memory_base() == Register::ESP)
}

/// Calls through the tables of the object a function is of, or of one it has a pointer to: those of
/// the same slot of the same object.
fn same_slots(code: &[Instruction]) -> Vec<Vec<u32>> {
    let to = |i: &Instruction| if i.op_count() > 0 && i.op0_kind() == OpKind::Register { i.op0_register() } else { Register::None };
    let loads = |i: &Instruction| i.mnemonic() == Mnemonic::Mov && i.op1_kind() == OpKind::Memory && i.memory_index() == Register::None;
    // The register that has the object, until it gets something else at the end.
    let me = code.iter().find(|i| i.mnemonic() == Mnemonic::Mov && i.op1_kind() == OpKind::Register && i.op1_register() == Register::ECX).map(to);
    let Some(me) = me.filter(|r| facts::is_kept(*r)) else { return Vec::new() };
    let mut writes = code.iter().enumerate().filter(|(_, i)| to(i) == me && i.mnemonic() != Mnemonic::Push).map(|(k, _)| k);
    let until = writes.nth(1).unwrap_or(code.len());
    let mut all: BTreeMap<(u32, u32), Vec<u32>> = BTreeMap::new();
    for (k, i) in code.iter().enumerate().take(until + 1) {
        if i.flow_control() != FlowControl::IndirectCall || i.op0_kind() != OpKind::Memory || i.memory_index() != Register::None {
            continue;
        }
        let set = |r: Register, k: usize| {
            let j = code[..k].iter().rposition(|j| to(j) == r || j.flow_control() != FlowControl::Next)?;
            (loads(&code[j]) && to(&code[j]) == r).then_some(j)
        };
        let Some(table) = set(i.memory_base(), k).filter(|j| code[*j].memory_displacement32() == 0) else { continue };
        let object = code[table].memory_base();
        let place = if object == me {
            u32::MAX
        } else if let Some(j) = set(object, table).filter(|j| code[*j].memory_base() == me) {
            code[j].memory_displacement32()
        } else {
            continue;
        };
        all.entry((place, i.memory_displacement32())).or_default().push(i.ip32());
    }
    all.into_values().filter(|v| v.len() > 1).collect()
}

impl Shapes {
    /// Whether a call may change a register.
    pub fn loses(&self, callee: Target, r: Register) -> bool {
        if let Target::Direct(t) = callee { self.writes.get(&t).is_none_or(|w| w & bit(r) != 0) } else { true }
    }

    fn find_writes(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>) {
        let mut factory = InstructionInfoFactory::new();
        let mut calls: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for (e, c) in code {
            let (mut own, mut to) = (0, BTreeSet::new());
            for i in c {
                let leaves = i.flow_control() == FlowControl::UnconditionalBranch && !(p.functions[e].entry..p.functions[e].end).contains(&i.near_branch32());
                if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) || leaves {
                    match call_target(p, i) {
                        Target::Direct(t) if code.contains_key(&t) => _ = to.insert(t),
                        _ => own |= 1 | 2 | 4,
                    }
                } else if i.flow_control() == FlowControl::IndirectBranch && table_of(i).is_none() {
                    // It goes on somewhere else.
                    own |= 1 | 2 | 4;
                }
                for r in factory.info(i).used_registers() {
                    if matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite) {
                        own |= bit(r.register()) & (1 | 2 | 4);
                    }
                }
            }
            self.writes.insert(*e, own);
            calls.insert(*e, to);
        }
        for _ in 0..64 {
            let mut changed = false;
            for (e, to) in &calls {
                let all = to.iter().fold(self.writes[e], |w, t| w | self.writes.get(t).copied().unwrap_or(7));
                changed |= self.writes.insert(*e, all) != Some(all);
            }
            if !changed {
                break;
            }
        }
    }

    pub fn new(p: &Program, imports: &HashMap<String, u32>) -> Self {
        Self::beside(p, imports, &[])
    }

    /// The same, with the library files the program comes with.
    pub fn beside(p: &Program, imports: &HashMap<String, u32>, modules: &[crate::reach::Module]) -> Self {
        let mut s = Self::default();
        let mut outside = crate::reach::Reach::new();
        for e in p.functions.keys() {
            s.protos.insert(*e, Proto { returns: !p.never.contains(e), ..Proto::default() });
        }
        for (slot, i) in &p.image.imports {
            let mut pr = facts::import(i, imports);
            if let Some(e) = modules.iter().find(|m| m.name.eq_ignore_ascii_case(&i.library)).and_then(|m| m.exports.get(&i.name)) {
                pr.gives = e.fraction.unwrap_or(pr.gives);
                // Fractions don't go in registers: with one of those left, all there are on the stack are such.
                let (all, stack) = (u32::from(pr.ecx) + u32::from(pr.edx) + pr.stack, e.pops / 4);
                if pr.convention == Convention::Fast && stack > pr.stack && stack <= all {
                    let within = all - stack;
                    let one = |fraction| Param { slot: 0, size: 4, float: false, fraction };
                    pr.params = (0..within).map(|_| one(false)).chain((within..all).map(|_| one(true))).collect();
                    (pr.ecx, pr.edx, pr.stack, pr.pops) = (within > 0, within > 1, stack, e.pops);
                }
                outside.insert(*slot, e.reach.clone());
            }
            s.protos.insert(*slot, pr);
        }
        for (e, name) in &p.names {
            if let Some(known) =
                facts::library(name).or_else(|| p.open.contains(e).then(|| facts::later_proto(name).or_else(|| mangled::proto(name))).flatten())
            {
                s.protos.insert(*e, known);
            }
        }
        for e in &p.never {
            if let Some(pr) = s.protos.get_mut(e) {
                pr.returns = false;
            }
        }
        let code: BTreeMap<u32, Vec<Instruction>> = p.functions.values().map(|f| (f.entry, p.instructions(f))).collect();
        // Functions of a library that nothing was said of, as far as their first way out.
        let beyond: BTreeMap<u32, Vec<Instruction>> = if p.visual && !p.object {
            let targets: BTreeSet<u32> = code
                .values()
                .flatten()
                .filter(|i| i.is_call_near() || i.is_jmp_near())
                .map(Instruction::near_branch32)
                .filter(|t| !p.functions.contains_key(t) && !s.known(*t))
                .collect();
            targets.into_iter().map(|t| (t, straight(p, t))).collect()
        } else {
            BTreeMap::new()
        };
        // A stub that only jumps to an import takes what that does.
        for (e, c) in code.iter().chain(&beyond) {
            if let [i] = &c[..]
                && i.is_jmp_near_indirect()
                && let Target::Import(slot) = call_target(p, i)
                && let Some(to) = s.protos.get(&slot).cloned()
                && !s.known(*e)
            {
                s.protos.insert(*e, Proto { name: None, ..to });
            }
        }
        // A stub that moves `this` on and jumps is for a member, wherever that is.
        if p.visual && !p.object {
            for c in code.values() {
                if let [before @ .., last] = &c[..]
                    && !before.is_empty()
                    && before
                        .iter()
                        .all(|i| i.op0_register() == Register::ECX && !matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Pop | Mnemonic::Cmp | Mnemonic::Test))
                    && last.is_jmp_near()
                    && beyond.contains_key(&last.near_branch32())
                {
                    s.protos.entry(last.near_branch32()).or_insert(Proto { ecx: true, returns: true, convention: Convention::This, ..Proto::default() });
                }
            }
        }
        s.pops(p, &code);
        if p.object || p.visual {
            s.find_writes(p, &code);
        }
        // What a function returns or reads can hang on what it calls, a few levels down.
        for round in 0..4 {
            let shapes: BTreeMap<u32, Shape> = p.functions.values().map(|f| (f.entry, s.walk(p, f, &code[&f.entry]))).collect();
            let changed = s.absorb(&shapes);
            s.shapes = shapes;
            if !changed && round > 0 {
                break;
            }
        }
        if p.visual {
            for _ in 0..4 {
                if !s.not_fractions(p, &code) {
                    break;
                }
                let shapes: BTreeMap<u32, Shape> = p.functions.values().map(|f| (f.entry, s.walk(p, f, &code[&f.entry]))).collect();
                s.absorb(&shapes);
                s.shapes = shapes;
            }
        }
        let any = p.visual && !p.object && s.any_number(&code);
        if s.outside() || any {
            s.shapes = p.functions.values().map(|f| (f.entry, s.walk(p, f, &code[&f.entry]))).collect();
        }
        s.registers(p, &code);
        // One an argument comes in isn't saved, so where it is pushed it is passed on.
        if s.protos.values().any(|p| p.chosen != 0) {
            for _ in 0..2 {
                let shapes: BTreeMap<u32, Shape> = p.functions.values().map(|f| (f.entry, s.walk(p, f, &code[&f.entry]))).collect();
                let changed = s.absorb(&shapes);
                s.shapes = shapes;
                if !changed {
                    break;
                }
            }
        }
        if !p.c {
            s.given_this(p, &code);
        }
        s.registers(p, &code);
        s.results(p, &code, &beyond);
        if p.object || p.visual {
            s.left_over(p, &code);
        }
        if p.visual {
            s.unread_arguments(&code);
            let bare = |c: &[Instruction]| {
                c.iter().enumerate().any(|(k, i)| {
                    let r = i.op0_register();
                    let cleared = |j: &Instruction| clears(j) && j.op0_register() == r.full_register32();
                    format!("{:?}", i.mnemonic()).starts_with("Set") && r.is_gpr8() && !c[k.saturating_sub(6)..k].iter().any(cleared)
                })
            };
            s.bytes = code.iter().filter(|(_, c)| bare(c)).map(|(e, _)| *e).collect();
        }
        for (e, pr) in &mut s.protos {
            if pr.name.is_some() || !p.functions.contains_key(e) {
                continue;
            }
            // Read from ecx or edx beside those, they are the compiler's choice too.
            if pr.chosen != 0 {
                pr.chosen |= if pr.ecx { 2 } else { 0 } | if pr.edx { 4 } else { 0 };
                (pr.ecx, pr.edx) = (false, false);
            }
            // C has no `this`: it's the first of two in registers, or the compiler's own choice where
            // the caller takes the others off.
            if p.c && pr.ecx && !pr.edx {
                if pr.stack > 0 && pr.pops == 0 {
                    (pr.ecx, pr.chosen) = (false, 2);
                } else {
                    pr.edx = pr.stack > 0;
                    pr.convention = Convention::Fast;
                    continue;
                }
            }
            // A member takes its own arguments off. One that leaves them only keeps what happened to be
            // in ecx, in a variable nothing was put in yet.
            let returns = || code.get(e).is_some_and(|c| c.iter().any(|i| i.flow_control() == FlowControl::Return));
            if p.visual && !p.object && pr.ecx && !pr.edx && pr.stack > 0 && pr.pops == 0 && !pr.varargs && returns() {
                pr.ecx = false;
            }
            pr.convention = match (pr.ecx, pr.edx, pr.pops) {
                (true, false, _) => Convention::This,
                (_, true, _) => Convention::Fast,
                (false, false, 0) => Convention::Cdecl,
                (false, false, _) => Convention::Stdcall,
            };
        }
        if p.object {
            s.order(&code);
        }
        if p.visual && !p.object {
            let known = crate::reach::find(p, &s, &outside);
            (s.reach, s.reads, s.rooms, s.back) = (known.reach, known.reads, known.rooms, known.back);
        }
        s
    }

    /// Functions that take any number of arguments: they take the address of the last one they're
    /// seen to have, and some of their callers take more than that off the stack again. Whether
    /// there are some.
    fn any_number(&mut self, code: &BTreeMap<u32, Vec<Instruction>>) -> bool {
        let mut most: BTreeMap<u32, u32> = BTreeMap::new();
        for c in code.values() {
            for (k, i) in c.iter().enumerate().filter(|(_, i)| i.is_call_near()) {
                // Right after it, or it may be for others too.
                if let Some(n) = c.get(k + 1).filter(|j| j.mnemonic() == Mnemonic::Add).and_then(by_number) {
                    let e = most.entry(i.near_branch32()).or_default();
                    *e = (*e).max(n as u32 / 4);
                }
            }
        }
        let mut found = false;
        for (e, c) in code {
            let Some(pr) = self.protos.get_mut(e).filter(|p| p.name.is_none() && p.pops == 0 && p.stack > 1 && !p.varargs) else { continue };
            let Some(shape) = self.shapes.get(e).filter(|_| most.get(e).is_some_and(|n| *n > pr.stack)) else { continue };
            let last = 4 * pr.stack as i32;
            let address = |i: &Instruction| {
                let at = shape.depth.get(&i.ip32()).map(|d| d + i.memory_displacement32() as i32);
                i.mnemonic() == Mnemonic::Lea && i.memory_base() == Register::ESP && i.memory_index() == Register::None && at == Some(last)
            };
            if c.iter().any(address) {
                pr.varargs = true;
                pr.rest = Some(last);
                pr.stack -= 1;
                found = true;
            }
        }
        found
    }

    /// Settle how much each function outside takes, going by all the calls of it; whether that
    /// changed anything.
    fn outside(&mut self) -> bool {
        let mut seen: BTreeMap<u32, (BTreeSet<u32>, BTreeMap<u32, u32>)> = BTreeMap::new();
        for (to, n, sure) in self.shapes.values().flat_map(|s| s.open.values()) {
            let e = seen.entry(*to).or_default();
            if *sure {
                e.0.insert(*n);
            } else {
                *e.1.entry(*n).or_default() += 1;
            }
        }
        for (to, (sure, others)) in &seen {
            let Some(pr) = self.protos.get_mut(to) else { continue };
            pr.open = false;
            // Calls that differ for certain are of one that takes any number.
            pr.varargs = sure.len() > 1;
            // What isn't sure may have missed some, or counted another call's: what most say.
            let most = others.iter().filter(|o| *o.0 > 0).max_by_key(|o| (*o.1, std::cmp::Reverse(*o.0))).map(|o| *o.0);
            pr.stack = if pr.varargs { 0 } else { sure.first().copied().or(most).unwrap_or(0) };
        }
        !seen.is_empty()
    }

    fn known(&self, e: u32) -> bool {
        self.protos.get(&e).is_some_and(|p| p.name.is_some())
    }

    fn pops(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>) {
        let mut tails = Vec::new();
        for (e, c) in code {
            let mut pops = None;
            for i in c {
                match i.flow_control() {
                    // What catches has a return of its own, which takes nothing off.
                    FlowControl::Return => pops = pops.max(Some(if i.op_count() > 0 { u32::from(i.immediate16()) } else { 0 })),
                    FlowControl::UnconditionalBranch => {
                        let f = &p.functions[e];
                        if i.near_branch32() < f.entry || i.near_branch32() >= f.end {
                            tails.push((*e, i.near_branch32()));
                        }
                    }
                    _ => {}
                }
            }
            if let (Some(n), Some(pr)) = (pops, self.protos.get_mut(e).filter(|p| p.name.is_none())) {
                pr.pops = n;
                pr.stack = pr.stack.max(n / 4);
            }
        }
        for _ in 0..4 {
            for (e, t) in &tails {
                let Some(to) = self.protos.get(t).cloned() else { continue };
                if let Some(pr) = self.protos.get_mut(e).filter(|p| p.name.is_none() && p.pops == 0) {
                    pr.pops = to.pops;
                    pr.stack = pr.stack.max(to.pops / 4);
                }
            }
        }
    }

    /// Follow the stack through a function.
    fn walk(&self, p: &Program, f: &Function, code: &[Instruction]) -> Shape {
        let mut guess: HashMap<u32, (u32, bool)> = HashMap::new();
        let mut best: Option<Shape> = None;
        let mut tries = 0;
        let again = if p.visual && !p.object { same_slots(code) } else { Vec::new() };
        while tries < 6 {
            let (sh, off, order, short) = self.walk_with(p, f, code, &guess);
            // The same function of the same object takes as much each time.
            let mut less = false;
            for sites in &again {
                let n = |at: &u32| sh.indirect.get(at).filter(|g| g.1).map(|g| g.0);
                let Some(least) = sites.iter().filter_map(n).min() else { continue };
                for at in sites.iter().filter(|at| n(at).is_some_and(|n| n > least)) {
                    less |= guess.insert(*at, (least, true)) != Some((least, true));
                }
            }
            if less {
                continue;
            }
            // One before a call that then had too few took what was waiting for that.
            let known = guess.len();
            let mut changed = false;
            for (at, g) in short {
                changed |= guess.insert(at, g) != Some(g);
            }
            if changed && known < 512 {
                continue;
            }
            tries += 1;
            let done = off == 0;
            if best.is_none() || done {
                best = Some(sh);
            }
            if done {
                break;
            }
            // What's taken off after a call can be the function's own, and the call took its words.
            if p.visual
                && let Some((at, n, _)) = order.iter().rev().find(|(at, n, own)| !own && *n > 0 && i64::from(*n) == -i64::from(off) && !guess.contains_key(at))
            {
                guess.insert(*at, (*n, true));
                continue;
            }
            // Some call through a pointer took a different number of words than were waiting.
            let fix = order.iter().rev().find(|(at, n, _)| {
                let want = i64::from(*n) - i64::from(off);
                !guess.contains_key(at) && (0..=i64::from(*n)).contains(&want)
            });
            let Some((at, n, _)) = fix else { break };
            guess.insert(*at, ((i64::from(*n) - i64::from(off)) as u32, true));
        }
        best.unwrap_or_default()
    }

    /// One walk; also how many words too few are left at a return, and the guessed calls.
    fn walk_with(&self, p: &Program, f: &Function, code: &[Instruction], guess: &HashMap<u32, (u32, bool)>) -> Walked {
        let mut short = Vec::new();
        let chosen = self.protos.get(&f.entry).map_or(0, |p| p.chosen);
        let index: HashMap<u32, usize> = code.iter().enumerate().map(|(k, i)| (i.ip32(), k)).collect();
        let mut sh = Shape::default();
        let mut factory = InstructionInfoFactory::new();
        // How many words were left when a guessed call had taken its own.
        let mut bases: HashMap<u32, usize> = HashMap::new();
        let (mut off, mut order): (i32, Vec<(u32, u32, bool)>) = (0, Vec::new());
        // How many fractions are kept at each instruction, and whether two ways to one disagree.
        let (mut fractions, mut uneven): (HashMap<u32, i32>, bool) = (HashMap::new(), false);
        // One whose old value is kept is had back, in a function that ends by doing so.
        let kept: BTreeSet<Register> = code.iter().filter(|i| i.mnemonic() == Mnemonic::Pop).map(Instruction::op0_register).collect();
        let back = |r: Register| !p.visual || kept.contains(&r) || !kept.iter().any(|k| facts::is_kept(*k));
        let mut todo = vec![(f.entry, State::default())];
        while let Some((mut at, mut st)) = todo.pop() {
            while let Some(&k) = index.get(&at) {
                if sh.depth.contains_key(&at) {
                    uneven |= fractions.get(&at).is_some_and(|n| *n != st.float);
                    break;
                }
                fractions.insert(at, st.float);
                let i = &code[k];
                sh.depth.insert(at, st.depth());
                if let Some(b) = st.ebp {
                    sh.frame.insert(at, b);
                }
                let next = i.next_ip32();
                // Arguments read, by how far above the return address.
                for m in factory.info(i).used_memory() {
                    let base = match m.base() {
                        Register::ESP => Some(st.depth()),
                        Register::EBP => st.ebp,
                        _ => None,
                    };
                    if let Some(b) = base.filter(|_| {
                        // One that's only written for what the function ends with a jump to is there
                        // all the same.
                        let leaves = |i: &Instruction| match i.flow_control() {
                            FlowControl::IndirectBranch => table_of(i).is_none(),
                            FlowControl::UnconditionalBranch => !(f.entry..f.end).contains(&i.near_branch32()),
                            _ => false,
                        };
                        let last = || code[k..].iter().take(6).find(|i| i.flow_control() != FlowControl::Next).is_some_and(leaves);
                        let written = p.visual && m.access() == OpAccess::Write && last();
                        m.index() == Register::None && (written || matches!(m.access(), OpAccess::Read | OpAccess::ReadWrite | OpAccess::CondRead))
                    }) {
                        let k = b + m.displacement() as i32;
                        if k >= 4 {
                            let n = m.memory_size().size() as u32;
                            let e = sh.args.entry(k).or_insert(n);
                            *e = (*e).max(n);
                        }
                    }
                }
                if i.mnemonic() == Mnemonic::Lea && matches!(i.memory_base(), Register::ESP | Register::EBP) {
                    let b = if i.memory_base() == Register::ESP { Some(st.depth()) } else { st.ebp };
                    if let Some(k) = b.map(|b| b + i.memory_displacement32() as i32).filter(|k| *k >= 4 && i.memory_index() == Register::None) {
                        sh.args.entry(k).or_insert(4);
                    }
                }
                let mut written = 0;
                for r in factory.info(i).used_registers() {
                    if matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite) {
                        written |= bit(r.register());
                    }
                }
                match i.mnemonic() {
                    Mnemonic::Push => {
                        let saves = i.op0_kind() == OpKind::Register
                            && facts::is_kept(i.op0_register())
                            && (st.written | chosen) & bit(i.op0_register()) == 0
                            && back(i.op0_register());
                        if saves {
                            sh.saves.insert(at);
                        }
                        st.words.push(if saves { Word::Saved } else { Word::Pushed });
                    }
                    Mnemonic::Pushad => st.words.extend([Word::Local; 8]),
                    Mnemonic::Popad => st.pop(32),
                    Mnemonic::Pop => st.pop(4),
                    Mnemonic::Sub if by_number(i).is_some() => {
                        let n = by_number(i).unwrap_or_default();
                        // Room for a floating-point argument is an argument.
                        let args = n <= 16
                            && code[k + 1..].iter().take(8).any(|j| {
                                (matches!(j.mnemonic(), Mnemonic::Fstp | Mnemonic::Fst)
                                    || p.object && matches!(j.mnemonic(), Mnemonic::Movsd | Mnemonic::Movss))
                                    && j.memory_base() == Register::ESP
                                    && j.memory_displacement32() == 0
                            })
                            && k > 6;
                        // So is room for an object, whose address is the stack pointer: a local's is
                        // worked out with `lea`.
                        let object = p.visual && !p.object && n > 4 && room_follows(&code[k + 1..]);
                        let args = args || object;
                        for _ in 0..n / 4 {
                            st.words.push(if args { Word::Pushed } else { Word::Local });
                        }
                    }
                    Mnemonic::Add if by_number(i).is_some() => {
                        st.pop(by_number(i).unwrap_or_default());
                        // What's left there of the arguments of the calls before is room for an object.
                        if p.visual && !p.object && room_follows(&code[k + 1..]) {
                            let left = st.words.iter().rev().take_while(|w| **w == Word::Taken).count();
                            st.words.iter_mut().rev().take(left).for_each(|w| *w = Word::Pushed);
                            // A call of any number was taken to have what's taken off here: one more was for it.
                            let mut before = code[..k].iter().rev().take(4);
                            let near = before.find(|i| i.is_call_near() || i.stack_pointer_increment() != 0 || i.flow_control() != FlowControl::Next);
                            let more = near.is_some_and(Instruction::is_call_near) && matches!(st.words.last(), Some(Word::Pushed));
                            if left > 0 || more {
                                sh.left.insert(at, 4 * left.max(1) as i32);
                            }
                        }
                    }
                    Mnemonic::Mov
                        if i.op0_kind() == OpKind::Register
                            && i.op0_register() == Register::EBP
                            && i.op1_kind() == OpKind::Register
                            && i.op1_register() == Register::ESP =>
                    {
                        st.ebp = Some(st.depth());
                        written &= !32;
                    }
                    Mnemonic::Mov
                        if i.op0_kind() == OpKind::Register
                            && i.op0_register() == Register::ESP
                            && i.op1_kind() == OpKind::Register
                            && i.op1_register() == Register::EBP =>
                    {
                        if let Some(b) = st.ebp {
                            st.words.resize((-b / 4).max(0) as usize, Word::Local);
                        }
                    }
                    Mnemonic::Lea if i.op0_register() == Register::EBP && i.memory_base() == Register::ESP && i.memory_index() == Register::None => {
                        st.ebp = Some(st.depth() + i.memory_displacement32() as i32);
                        written &= !32;
                    }
                    Mnemonic::Lea if i.op0_register() == Register::ESP && i.memory_base() == Register::EBP && i.memory_index() == Register::None => {
                        if let Some(b) = st.ebp {
                            st.words.resize((-(b + i.memory_displacement32() as i32) / 4).max(0) as usize, Word::Local);
                        }
                    }
                    Mnemonic::Leave => {
                        if let Some(b) = st.ebp {
                            st.words.resize((-b / 4).max(0) as usize, Word::Local);
                        }
                        st.words.pop();
                    }
                    _ => {}
                }
                if written & 32 != 0 || i.mnemonic() == Mnemonic::Leave {
                    st.ebp = None;
                }
                st.written |= written;
                if p.visual {
                    st.imports.retain(|r, _| bit(*r) & written == 0);
                    if i.mnemonic() == Mnemonic::Mov
                        && i.op0_kind() == OpKind::Register
                        && let Target::Import(slot) = import_at(p, i, 1)
                    {
                        st.imports.insert(i.op0_register(), slot);
                    }
                }
                // Less is more there: that's where the top is.
                st.float -= i.fpu_stack_increment_info().increment();
                match i.flow_control() {
                    FlowControl::Call | FlowControl::IndirectCall => {
                        let target = match call_target(p, i) {
                            Target::Pointer if i.op0_kind() == OpKind::Register => {
                                st.imports.get(&i.op0_register()).map_or(Target::Pointer, |s| Target::Import(*s))
                            }
                            t => t,
                        };
                        if let (Target::Import(slot), OpKind::Register) = (target, i.op0_kind()) {
                            sh.through.insert(at, slot);
                        }
                        st.imports.retain(|r, _| bit(*r) & 7 == 0);
                        let known = match target {
                            Target::Direct(t) | Target::Import(t) => self.protos.get(&t),
                            Target::Pointer => None,
                        };
                        let probe = known.is_some_and(|c| c.name.as_deref().and_then(facts::helper) == Some(facts::Helper::Stack));
                        if let Some(n) = facts::room(&code[..k]).filter(|_| probe) {
                            st.words.extend(vec![Word::Local; n as usize / 4]);
                            st.written |= 1;
                            at = next;
                            continue;
                        }
                        sh.waiting.insert(at, st.pending());
                        if let Some(c) = known {
                            let taken = if let (true, Target::Direct(t)) = (c.open, call_target(p, i)) {
                                let (n, clean) = (st.pending(), cleaned(code.get(k + 1..).unwrap_or(&[])));
                                let taken = clean.unwrap_or(n).min(n);
                                sh.open.insert(at, (t, taken, clean == Some(taken)));
                                taken
                            } else if c.varargs {
                                // Those of earlier calls were counted as taken there.
                                let n = st.pending();
                                cleaned_of_any(code.get(k + 1..).unwrap_or(&[])).unwrap_or(n).min(n)
                            } else {
                                c.stack - c.pops / 4
                            };
                            let lacks = c.stack.saturating_sub(st.pending());
                            if p.visual
                                && !p.object
                                && !c.varargs
                                && lacks > 0
                                // They're taken off again, so there are as many.
                                && (c.pops > 0 || cleaned_within(code.get(k + 1..).unwrap_or(&[]), 16).is_some_and(|n| n >= c.stack))
                                && short.is_empty()
                                // The nearest ones took them, as many of them as it needs: they were right
                                // under what's there now.
                                && let under = st.words.len() - st.pending() as usize
                            {
                                let fits = |o: &&(u32, u32, bool)| o.0 < at && o.1 > 0 && o.2 && bases.get(&o.0).is_some_and(|b| *b >= under);
                                let mut near = order.iter().rev().filter(|o| o.0 < at).take(3);
                                // The place for what a call hands back is for that.
                                let other = near.clone().find(|o| fits(o) && !(o.1 == lacks && given_a_place(code, o.0)));
                                if let Some((last, n, _)) = other.or_else(|| near.find(fits)) {
                                    short.push((*last, (n.saturating_sub(lacks), true)));
                                }
                            }
                            st.pop(c.pops as i32);
                            // The caller takes these off later; no other call gets them.
                            for w in st.words.iter_mut().rev().take(taken as usize) {
                                *w = Word::Taken;
                            }
                            // Unless it leaves them there as the room for an object.
                            if p.visual && !p.object && taken > 0 && c.pops == 0 && room_follows(&code[k + 1..]) {
                                st.words.iter_mut().rev().take(taken as usize).for_each(|w| *w = Word::Pushed);
                                sh.left.insert(at, 4 * taken as i32);
                            }
                            st.float += i32::from(c.gives == Gives::Float) - c.floats as i32;
                            if !c.returns {
                                break;
                            }
                        } else {
                            let clean = cleaned(code.get(k + 1..).unwrap_or(&[]));
                            let (n, own) = guess.get(&at).copied().unwrap_or_else(|| match clean {
                                Some(n) if n <= st.words.len() as u32 => {
                                    // What's taken off for a few calls at once isn't all this one's, and
                                    // those before it didn't take theirs.
                                    let mut own = n;
                                    if p.visual && !p.object && n > st.pending() {
                                        let taken = st.words.iter().rev().skip(st.pending() as usize).take_while(|w| **w == Word::Taken).count() as u32;
                                        let mut left = n - st.pending();
                                        let mut before = Vec::new();
                                        for o in order.iter().rev().filter(|_| taken == 0) {
                                            let next = bases.get(&o.0) == Some(&(st.words.len() - st.pending() as usize));
                                            if left == 0 || !o.2 || o.1 == 0 || o.1 > left || !next {
                                                break;
                                            }
                                            left -= o.1;
                                            before.push((o.0, (o.1, false)));
                                        }
                                        if left == 0 && short.is_empty() {
                                            short = before;
                                        }
                                        if taken >= n - st.pending() {
                                            own = st.pending();
                                        }
                                    }
                                    (own, false)
                                }
                                _ => (st.pending(), true),
                            });
                            sh.indirect.insert(at, (n, own));
                            order.push((at, n, own));
                            if own {
                                st.pop(4 * n as i32);
                                bases.insert(at, st.words.len());
                            } else {
                                for w in st.words.iter_mut().rev().take(n as usize) {
                                    *w = Word::Taken;
                                }
                            }
                        }
                        st.written |= 1 | 2 | 4;
                        if float_taken(code.get(k + 1..).unwrap_or(&[])) && known.is_none() {
                            st.float += 1;
                        }
                    }
                    FlowControl::ConditionalBranch => todo.push((i.near_branch32(), st.clone())),
                    FlowControl::UnconditionalBranch => {
                        let t = i.near_branch32();
                        if index.contains_key(&t) {
                            todo.push((t, st));
                        } else {
                            sh.tail = Some(t);
                            if st.depth() != 0 && off == 0 {
                                off = st.words.len() as i32;
                            }
                        }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if let Some(t) = table_of(i) {
                            for n in 0..f.tables.get(&t).copied().unwrap_or(0) {
                                if let Some(a) = p.image.u32(t + 4 * n) {
                                    todo.push((a, st.clone()));
                                }
                            }
                        } else if st.depth() != 0 && off == 0 {
                            off = st.words.len() as i32;
                        }
                        break;
                    }
                    // What catches gives back where to go on, with the stack as the `try` found it.
                    FlowControl::Return if f.onward.contains_key(&at) => {
                        todo.push((f.onward[&at], st));
                        break;
                    }
                    FlowControl::Return => {
                        sh.pops = Some(if i.op_count() > 0 { u32::from(i.immediate16()) } else { 0 });
                        // One that gives a fraction does so on every way out.
                        let least = sh.float_at_return.filter(|_| p.visual).map_or(st.float, |n| n.min(st.float));
                        sh.float_at_return = Some(least);
                        if st.depth() != 0 {
                            sh.unbalanced = true;
                            if off == 0 {
                                off = st.words.len() as i32;
                            }
                        } else if p.visual && st.under > 0 && off == 0 {
                            off = -st.under;
                        }
                        break;
                    }
                    FlowControl::Interrupt | FlowControl::Exception => break,
                    _ => {
                        if let Some(c) = f.caught.get(&at) {
                            todo.push((*c, st.clone()));
                        }
                    }
                }
                at = next;
            }
        }
        if p.visual && uneven && sh.float_at_return == Some(1) {
            sh.float_at_return = Some(0);
        }
        // Too many words left means a call took more; the sum is over the guessed calls.
        (sh, -off, order, short)
    }

    fn absorb(&mut self, shapes: &BTreeMap<u32, Shape>) -> bool {
        let mut changed = false;
        for (e, sh) in shapes {
            let through = sh.tail.and_then(|t| self.protos.get(&t)).cloned();
            let Some(pr) = self.protos.get_mut(e).filter(|p| p.name.is_none()) else { continue };
            let before = pr.clone();
            let most = sh.args.iter().map(|(k, n)| (*k as u32 - 4 + (*n).max(4)).div_ceil(4)).max().unwrap_or(0);
            pr.stack = pr.stack.max(most.min(64));
            if pr.pops > 0 {
                pr.stack = pr.pops / 4;
            }
            if self.whole.contains(e) {
                // Its callers know better.
            } else if sh.float_at_return == Some(1) || (sh.float_at_return.is_none() && through.as_ref().is_some_and(|t| t.gives == Gives::Float)) {
                pr.gives = Gives::Float;
            }
            if let Some(t) = through {
                pr.stack = pr.stack.max(t.stack);
            }
            changed |= *pr != before;
        }
        changed
    }

    /// Which functions read ecx or edx before setting them, themselves or through what they call,
    /// or a register no convention passes one in. Not one that is only jumped to: it is a part of
    /// another function. One nothing calls was put in its callers' place, and left. Nor one whose
    /// address is taken, which anything can call.
    fn registers(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>) {
        let called: BTreeSet<u32> = code.values().flatten().filter(|i| i.is_call_near()).map(Instruction::near_branch32).collect();
        let jumps = |i: &&Instruction| i.is_jmp_short_or_near() || i.is_jcc_short_or_near();
        let parts: BTreeSet<u32> = code
            .iter()
            .flat_map(|(e, c)| c.iter().filter(jumps).map(Instruction::near_branch32).filter(move |t| t != e))
            // An object file names its functions, so one that's only jumped to is one all the same.
            .filter(|t| code.contains_key(t) && !called.contains(t) && !p.object)
            .chain(code.values().flatten().filter_map(|i| {
                let k = (0..i.op_count()).find(|k| i.op_kind(*k) == OpKind::Immediate32)?;
                Some(i.immediate(k) as u32).filter(|a| code.contains_key(a))
            }))
            .collect();
        for _ in 0..12 {
            let mut found = Vec::new();
            for (e, c) in code {
                if self.known(*e) {
                    continue;
                }
                let live = self.live_in(p, &p.functions[e], c);
                let pr = &self.protos[e];
                let live = if parts.contains(e) { live & !CHOSEN } else { live };
                if (live & 2 != 0) != pr.ecx || (live & 4 != 0) != pr.edx || live & CHOSEN & !pr.chosen != 0 {
                    found.push((*e, live));
                }
            }
            if found.is_empty() {
                break;
            }
            for (e, live) in found {
                if let Some(pr) = self.protos.get_mut(&e) {
                    pr.ecx |= live & 2 != 0;
                    pr.edx |= live & 4 != 0;
                    pr.chosen |= live & CHOSEN;
                }
            }
        }
    }

    /// Members that never look at `this`: their callers put it in ecx all the same, where nobody
    /// reads it.
    fn given_this(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>) {
        let mut factory = InstructionInfoFactory::new();
        let mut calls: BTreeMap<u32, (u32, u32, u32)> = BTreeMap::new();
        for (e, c) in code {
            // What a member was given itself is still there.
            let mut own = p.visual && self.protos.get(e).is_some_and(|p| p.ecx);
            // What's in ecx was put there by a move, and nothing has read it since.
            let mut unread = false;
            for i in c {
                let mut read = false;
                let mut wrote = false;
                for r in factory.info(i).used_registers() {
                    if bit(r.register()) == 2 {
                        read |= !matches!(r.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::NoMemAccess | OpAccess::None);
                        wrote |= matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite);
                    }
                }
                if let Target::Direct(t) = call_target(p, i)
                    && (i.is_call_near() || (i.is_jmp_short_or_near() && code.contains_key(&t)))
                {
                    let n = calls.entry(t).or_default();
                    n.0 += u32::from(unread);
                    n.1 += 1;
                    n.2 += u32::from(own && !unread);
                }
                own &= !wrote && !matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
                if wrote {
                    unread = matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Lea) && i.op0_register() == Register::ECX;
                } else if read || i.flow_control() != FlowControl::Next {
                    unread = false;
                }
            }
        }
        for (t, (given, all, own)) in calls {
            if let Some(pr) = self.protos.get_mut(&t).filter(|p| p.name.is_none() && !p.ecx && !p.edx && p.chosen == 0 && !p.varargs)
                && (2 * given > all || given > 0 && given + own == all)
                // A member takes its own arguments off.
                && (pr.stack == 0 || pr.pops > 0)
                && code.get(&t).is_some_and(|c| !(c.len() == 1 && c[0].is_jmp_near_indirect()))
            {
                pr.ecx = true;
            }
        }
    }

    fn live_in(&self, p: &Program, f: &Function, code: &[Instruction]) -> u32 {
        let index: HashMap<u32, usize> = code.iter().enumerate().map(|(k, i)| (i.ip32(), k)).collect();
        let mut factory = InstructionInfoFactory::new();
        let saves = self.shapes.get(&f.entry).map(|s| &s.saves);
        let rooms = self.shapes.get(&f.entry).map(|s| crate::passed::rooms(code, s)).unwrap_or_default();
        let (mut live, mut seen) = (0, HashMap::<u32, u32>::new());
        let mut todo = vec![(f.entry, 0u32)];
        while let Some((mut at, mut set)) = todo.pop() {
            while let Some(&k) = index.get(&at) {
                // Again only with fewer registers set than any time before.
                match seen.get_mut(&at) {
                    Some(s) if *s & !set == 0 => break,
                    Some(s) => {
                        *s &= set;
                        set = *s;
                    }
                    None => {
                        seen.insert(at, set);
                    }
                }
                let i = &code[k];
                let (mut reads, mut writes) = (0, 0);
                for r in factory.info(i).used_registers() {
                    match r.access() {
                        OpAccess::Read | OpAccess::CondRead => reads |= bit(r.register()),
                        OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                            reads |= bit(r.register());
                            writes |= bit(r.register());
                        }
                        OpAccess::Write => writes |= bit(r.register()),
                        _ => {}
                    }
                }
                if clears(i) || makes(i) || fills(i) || crate::asm::by_hand(i, p.object) {
                    reads = 0;
                }
                if fills(i) {
                    writes = 0;
                }
                if saves.is_some_and(|s| s.contains(&at)) {
                    reads &= !CHOSEN;
                }
                // `push ecx` is the short way to make room for a local, or an argument.
                if rooms.contains_key(&at) {
                    reads &= !2;
                }
                if i.mnemonic() == Mnemonic::Push && matches!(i.op0_register(), Register::ECX) && k < 8 && !self.pushes_argument(p, code, k) {
                    reads &= !2;
                }
                let flow = i.flow_control();
                if matches!(flow, FlowControl::Call | FlowControl::IndirectCall)
                    || (flow == FlowControl::UnconditionalBranch && !index.contains_key(&i.near_branch32()))
                {
                    if let Target::Direct(t) | Target::Import(t) = call_target(p, i)
                        && let Some(c) = self.protos.get(&t)
                    {
                        reads |= if c.ecx { 2 } else { 0 } | if c.edx { 4 } else { 0 } | c.chosen;
                    }
                    let probe = matches!(call_target(p, i), Target::Direct(t) if self.protos.get(&t).and_then(|c| c.name.as_deref()).and_then(facts::helper) == Some(facts::Helper::Stack));
                    writes |= if probe {
                        1
                    } else if let Target::Direct(t) = call_target(p, i) {
                        self.writes.get(&t).copied().unwrap_or(7)
                    } else {
                        7
                    };
                }
                live |= reads & !set;
                set |= writes;
                match flow {
                    FlowControl::ConditionalBranch => todo.push((i.near_branch32(), set)),
                    FlowControl::UnconditionalBranch => {
                        todo.push((i.near_branch32(), set));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if let Some(t) = table_of(i) {
                            for n in 0..f.tables.get(&t).copied().unwrap_or(0) {
                                todo.extend(p.image.u32(t + 4 * n).map(|a| (a, set)));
                            }
                        }
                        break;
                    }
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                    _ => {}
                }
                at = i.next_ip32();
            }
        }
        live & (2 | 4 | CHOSEN)
    }

    /// Whether the word pushed at `k` is an argument of the next call, going by what that takes.
    fn pushes_argument(&self, p: &Program, code: &[Instruction], k: usize) -> bool {
        let mut waiting = 1;
        for i in code.get(k + 1..).unwrap_or(&[]).iter().take(40) {
            match i.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall => {
                    return match call_target(p, i) {
                        Target::Direct(t) | Target::Import(t) => self.protos.get(&t).is_some_and(|c| c.stack >= waiting),
                        Target::Pointer => true,
                    };
                }
                FlowControl::Next => {}
                _ => return false,
            }
            match i.mnemonic() {
                Mnemonic::Push => waiting += 1,
                Mnemonic::Pop => return false,
                Mnemonic::Sub if i.op0_register() == Register::ESP => return false,
                _ => {}
            }
            // The word is written before anything reads it: it's room for a local.
            if i.memory_base() == Register::ESP
                && i.op0_kind() == OpKind::Memory
                && i.mnemonic() == Mnemonic::Mov
                && i.memory_displacement32() == 4 * (waiting - 1)
            {
                return false;
            }
        }
        false
    }

    /// Arguments are worked out from the last to the first: the order the calls fill the registers
    /// in is the parameters', turned round.
    fn order(&mut self, code: &BTreeMap<u32, Vec<Instruction>>) {
        let mut votes: BTreeMap<u32, BTreeMap<Vec<u32>, u32>> = BTreeMap::new();
        for c in code.values() {
            for (k, i) in c.iter().enumerate().filter(|(_, i)| i.is_call_near()) {
                let t = i.near_branch32();
                let mut left = self.protos.get(&t).map_or(0, |p| p.chosen);
                if left.count_ones() < 2 || !code.contains_key(&t) {
                    continue;
                }
                let mut found = Vec::new();
                for j in c[..k].iter().rev().take(16).take_while(|j| j.flow_control() == FlowControl::Next) {
                    let b = if j.op_count() > 0 && j.op0_kind() == OpKind::Register && j.mnemonic() != Mnemonic::Push { bit(j.op0_register()) } else { 0 };
                    if left & b != 0 {
                        left &= !b;
                        found.push(b);
                    }
                }
                if left == 0 {
                    *votes.entry(t).or_default().entry(found).or_default() += 1;
                }
            }
        }
        for (t, v) in votes {
            if let (Some((best, _)), Some(pr)) = (v.into_iter().max_by_key(|v| v.1), self.protos.get_mut(&t)) {
                pr.order = best.iter().filter_map(|b| chosen_in(*b).next()).collect();
            }
        }
    }

    /// From 6 on, `pop ecx` takes one word off the stack where nobody wants what the call gave:
    /// a last call with `add esp, 4` after it gives this function's result.
    fn left_over(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>) {
        let pops = |i: &Instruction| i.mnemonic() == Mnemonic::Pop && i.op0_register() == Register::ECX;
        let calls = |i: &Instruction| matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
        if !code.values().any(|c| c.windows(2).any(|w| calls(&w[0]) && pops(&w[1]))) {
            return;
        }
        for (e, c) in code {
            // Another way to the end would have to set it too.
            if p.visual && c.iter().any(|i| matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::IndirectBranch)) {
                continue;
            }
            let mut found = false;
            for (k, w) in c.windows(2).enumerate() {
                let kept = |i: &&Instruction| i.mnemonic() == Mnemonic::Pop && facts::is_kept(i.op0_register());
                let last = c[k + 2..].iter().find(|i| !kept(i)).is_some_and(|i| i.flow_control() == FlowControl::Return);
                found |= calls(&w[0]) && w[1].mnemonic() == Mnemonic::Add && by_number(&w[1]) == Some(4) && last;
            }
            if let Some(pr) = self.protos.get_mut(e).filter(|p| found && p.name.is_none() && p.gives == Gives::Nothing) {
                pr.gives = Gives::Int(4);
            }
        }
    }

    /// Arguments nothing reads. Their callers take them off all the same; and a last call that takes
    /// as much as the function was given would have been a jump.
    fn unread_arguments(&mut self, code: &BTreeMap<u32, Vec<Instruction>>) {
        let mut off: BTreeMap<u32, u32> = BTreeMap::new();
        for (e, c) in code {
            for (k, i) in c.iter().enumerate().filter(|(_, i)| i.is_call_near()) {
                // Some of what's taken off may be earlier calls'.
                let own = self.shapes.get(e).and_then(|s| s.waiting.get(&i.ip32())).copied().unwrap_or(0);
                let n = cleaned(c.get(k + 1..).unwrap_or(&[])).unwrap_or(0).min(own);
                off.entry(i.near_branch32()).and_modify(|o| *o = n.min(*o)).or_insert(n);
            }
        }
        for (e, c) in code {
            let Some(pr) = self.protos.get(e).filter(|p| p.name.is_none() && !p.varargs && p.chosen == 0 && p.floats == 0) else { continue };
            let mut n = pr.stack;
            if pr.ecx && pr.pops == 0 {
                // A member takes its own arguments off.
                continue;
            }
            match off.get(e).filter(|_| pr.pops == 0) {
                Some(o) => n = n.max((*o).min(n + 4)),
                None => {
                    let kept = |i: &&Instruction| i.mnemonic() == Mnemonic::Pop && i.op0_register() != Register::ECX;
                    let mut back = c.iter().rev().skip_while(|i| i.flow_control() != FlowControl::Return).skip(1).skip_while(kept);
                    let mut last = back.next();
                    if last.is_some_and(|i| by_number(i).is_some() || i.mnemonic() == Mnemonic::Pop) {
                        last = back.next();
                    }
                    let callee = last.filter(|i| i.is_call_near()).and_then(|i| self.protos.get(&i.near_branch32()));
                    let framed = c.iter().any(|i| i.mnemonic() == Mnemonic::Sub && i.op0_register() == Register::ESP);
                    if !framed && callee.is_some_and(|t| t.stack == n && t.pops == pr.pops && t.returns && !t.varargs) {
                        if pr.pops == 0 {
                            n += 1;
                        } else if n > 1 {
                            self.gathered.insert(*e);
                        }
                    }
                }
            }
            if let Some(pr) = self.protos.get_mut(e) {
                pr.stack = n;
            }
        }
    }

    /// Find the functions that give no fraction by what their callers do after them. Whether some
    /// were taken for ones that do.
    fn not_fractions(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>) -> bool {
        let mut seen: BTreeMap<u32, (bool, bool)> = BTreeMap::new();
        for (entry, c) in code {
            for (k, i) in c.iter().enumerate().filter(|(_, i)| i.is_call_near()) {
                let after = c.get(k + 1..).unwrap_or(&[]);
                let end = after.iter().take(8).find(|i| i.flow_control() != FlowControl::Next).is_some_and(|i| i.flow_control() == FlowControl::Return);
                let e = seen.entry(i.near_branch32()).or_default();
                // A result in eax is another kind of number.
                let whole = after.iter().take(6).take_while(|i| i.flow_control() == FlowControl::Next).find_map(|i| {
                    let is = |r: Register| r != Register::None && r.full_register32() == Register::EAX;
                    let reads = is(i.memory_base())
                        || is(i.memory_index())
                        || (0..i.op_count()).any(|k| {
                            // How two fractions compare is put there.
                            let sets = k == 0
                                && matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Pop | Mnemonic::Fnstsw);
                            i.op_kind(k) == OpKind::Register && is(i.op_register(k)) && !sets
                        });
                    let sets = i.op_count() > 0 && i.op0_kind() == OpKind::Register && is(i.op0_register());
                    if reads && !clears(i) { Some(true) } else { (sets || clears(i)).then_some(false) }
                });
                // One that makes a whole number of it takes it.
                let next = after.iter().take(8).find(|i| i.flow_control() != FlowControl::Next).filter(|i| i.is_call_near());
                let made_whole = p.visual && next.and_then(|i| self.protos.get(&i.near_branch32())).is_some_and(|c| c.floats > 0);
                // It would still be there when a function that gives none is over.
                if made_whole && whole != Some(true) {
                    e.0 = true;
                } else if whole == Some(true) || end && self.whole.contains(entry) && !float_taken(after) {
                    e.1 = true;
                } else if float_taken(after) {
                    e.0 = true;
                } else if after.iter().take(8).find(|i| i.flow_control() != FlowControl::Next).is_none_or(|i| i.flow_control() == FlowControl::Call) {
                    // Nothing is kept there across a call.
                    e.1 = true;
                }
            }
        }
        let gives = |t: &u32| self.protos.get(t).is_some_and(|p| p.gives == Gives::Float && p.name.is_none());
        let wrong: Vec<u32> = seen.iter().filter(|(t, s)| **s == (false, true) && p.functions.contains_key(t) && gives(t)).map(|s| *s.0).collect();
        for t in &wrong {
            self.whole.insert(*t);
            if let Some(pr) = self.protos.get_mut(t) {
                pr.gives = Gives::Nothing;
            }
        }
        !wrong.is_empty()
    }

    /// Which functions' callers use what they leave in eax (and edx).
    fn results(&mut self, p: &Program, code: &BTreeMap<u32, Vec<Instruction>>, beyond: &BTreeMap<u32, Vec<Instruction>>) {
        let mut factory = InstructionInfoFactory::new();
        let mut used: BTreeMap<u32, (u32, bool)> = BTreeMap::new();
        let mut floats = BTreeSet::new();
        let mut taken: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
        for c in code.values() {
            for (k, i) in c.iter().enumerate() {
                if !matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                    continue;
                }
                let (Target::Direct(t) | Target::Import(t)) = call_target(p, i) else { continue };
                // Nothing is kept on the floating-point stack across a call: what's there after one is its result.
                if (p.object || p.visual) && float_taken(c.get(k + 1..).unwrap_or(&[])) {
                    floats.insert(t);
                    taken.entry(t).or_default().0 += 1;
                }
                taken.entry(t).or_default().1 += 1;
                let (mut width, mut high) = (0u32, false);
                let (mut eax, mut edx) = (true, true);
                for j in c.get(k + 1..).unwrap_or(&[]).iter().take(24) {
                    // `or r, -1` and `and r, 0` are numbers put there.
                    let set = match j.mnemonic() {
                        Mnemonic::Or => Some(u64::MAX),
                        Mnemonic::And => Some(0),
                        _ => None,
                    };
                    let number =
                        p.visual && !p.object && j.op0_kind() == OpKind::Register && j.op0_register().size() == 4 && j.op1_kind() == OpKind::Immediate8to32;
                    // Less itself, only the carry counts.
                    let carry =
                        p.visual && !p.object && j.mnemonic() == Mnemonic::Sbb && j.op1_kind() == OpKind::Register && j.op0_register() == j.op1_register();
                    let clear = clears(j) || carry || number && set == Some(j.immediate(1));
                    for r in factory.info(j).used_registers() {
                        let (reads, writes) = match r.access() {
                            OpAccess::Read | OpAccess::CondRead => (true, false),
                            OpAccess::ReadWrite | OpAccess::ReadCondWrite => (true, true),
                            OpAccess::Write => (false, true),
                            _ => (false, false),
                        };
                        let b = bit(r.register());
                        if b == 1 {
                            if reads && eax && !clear {
                                width = width.max(r.register().size() as u32);
                            }
                            // A byte put there is what's read from then on.
                            if writes && (r.register().size() == 4 || p.visual && !reads) || clear {
                                eax = false;
                            }
                        }
                        if b == 4 {
                            if reads && edx && eax && !clear {
                                high = true;
                            }
                            if writes || clear {
                                edx = false;
                            }
                        }
                    }
                    if !matches!(j.flow_control(), FlowControl::Next) || !eax {
                        break;
                    }
                }
                let e = used.entry(t).or_default();
                e.0 = e.0.max(width);
                e.1 |= high && width == 4;
            }
        }
        // edx filled just before a return and read by nothing there is half of what's returned.
        for (e, c) in code.iter().chain(beyond) {
            let long = c.iter().enumerate().filter(|(_, i)| i.flow_control() == FlowControl::Return).any(|(k, _)| {
                for j in c[..k].iter().rev().take(10).take_while(|j| j.flow_control() == FlowControl::Next) {
                    let (mut reads, mut writes) = (false, false);
                    for r in factory.info(j).used_registers().iter().filter(|r| bit(r.register()) == 4) {
                        reads |= matches!(r.access(), OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite);
                        writes |= matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite);
                    }
                    if writes && matches!(j.mnemonic(), Mnemonic::Mov | Mnemonic::Cdq) {
                        return true;
                    }
                    if reads || writes {
                        return false;
                    }
                }
                false
            });
            // One that's called here, and whose callers never look at it, gives no such half.
            let unwanted = p.object && used.get(e).is_some_and(|u| !u.1) || beyond.contains_key(e) && used.get(e).is_none_or(|u| !u.1);
            if long
                && !unwanted
                && let Some(pr) = self.protos.get_mut(e).filter(|p| p.name.is_none() && p.gives != Gives::Float)
            {
                pr.gives = Gives::Long;
            }
        }
        if p.visual {
            floats.retain(|t| (p.functions.contains_key(t) || p.image.imports.contains_key(t)) && taken.get(t).is_some_and(|(n, all)| 2 * n > *all));
            // What a function that gives a fraction on another way ends with a jump to gives one too.
            loop {
                let gives = |t: &u32| floats.contains(t) || self.protos.get(t).is_some_and(|p| p.gives == Gives::Float);
                let new: Vec<u32> =
                    self.shapes.iter().filter(|(e, s)| gives(e) && s.float_at_return == Some(1)).filter_map(|(_, s)| s.tail).filter(|t| !gives(t)).collect();
                if new.is_empty() {
                    break;
                }
                floats.extend(new);
            }
        }
        for t in floats {
            // One that leaves nothing there only had a number of its caller's under it.
            let leaves = !p.visual || self.shapes.get(&t).is_none_or(|s| s.float_at_return != Some(0));
            if leaves
                && used.get(&t).is_none_or(|u| u.0 == 0)
                && let Some(pr) = self.protos.get_mut(&t).filter(|p| p.name.is_none())
            {
                pr.gives = Gives::Float;
            }
        }
        if p.visual {
            // And one that only ends with such a jump gives what that does.
            for _ in 0..8 {
                let all: Vec<u32> = self
                    .shapes
                    .iter()
                    .filter(|(_, s)| s.float_at_return.is_none() && s.tail.is_some_and(|t| self.protos.get(&t).is_some_and(|p| p.gives == Gives::Float)))
                    .map(|s| *s.0)
                    .collect();
                for e in all {
                    if let Some(pr) = self.protos.get_mut(&e).filter(|p| p.name.is_none()) {
                        pr.gives = Gives::Float;
                    }
                }
            }
        }
        for (e, (width, high)) in used {
            if let Some(pr) = self.protos.get_mut(&e).filter(|p| p.name.is_none() && p.gives == Gives::Nothing && width > 0) {
                pr.gives = if high { Gives::Long } else { Gives::Int(width) };
            }
        }
    }
}

/// How far an instruction moves the stack pointer, when that is a number in it: bytes that aren't
/// code can read as `add esp, [ebx]` (FDNY's D3DDrv.dll has some).
pub fn by_number(i: &Instruction) -> Option<i32> {
    use OpKind::{Immediate8, Immediate8to16, Immediate8to32, Immediate16, Immediate32};
    let number = matches!(i.op1_kind(), Immediate8 | Immediate16 | Immediate32 | Immediate8to16 | Immediate8to32);
    (i.op0_register() == Register::ESP && i.op_count() > 1 && number).then(|| i.immediate(1) as i32)
}

/// `add esp, n` soon after a call: how many words the caller takes off.
pub fn cleaned(after: &[Instruction]) -> Option<u32> {
    cleaned_within(after, 6)
}

/// How many words were for a call of a function that takes any number: what's taken off after it, and
/// the one that's left there as the room for an object.
pub fn cleaned_of_any(after: &[Instruction]) -> Option<u32> {
    let n = cleaned(after)?;
    let k = after.iter().position(|i| i.mnemonic() == Mnemonic::Add && by_number(i).is_some())?;
    Some(n + u32::from(room_follows(&after[k + 1..])))
}

fn cleaned_within(after: &[Instruction], most: usize) -> Option<u32> {
    for i in after.iter().take(most) {
        if i.mnemonic() == Mnemonic::Add
            && let Some(n) = by_number(i)
        {
            return Some(n as u32 / 4);
        }
        if i.flow_control() != FlowControl::Next || matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Pop) {
            break;
        }
    }
    None
}

/// Whether the code right after a call uses a number the call left on the floating-point stack.
pub fn float_taken(after: &[Instruction]) -> bool {
    let mut n = 0;
    for i in after.iter().take(8) {
        let inc = i.fpu_stack_increment_info();
        // It works on the two on top, and only one of them was put there since.
        let two = matches!(
            i.mnemonic(),
            Mnemonic::Fmulp | Mnemonic::Faddp | Mnemonic::Fsubp | Mnemonic::Fsubrp | Mnemonic::Fdivp | Mnemonic::Fdivrp | Mnemonic::Fxch | Mnemonic::Fcompp
        );
        if two && n < 2 {
            return true;
        }
        n -= inc.increment();
        if n < 0 {
            return true;
        }
        if inc.increment() == 0
            && matches!(
                i.mnemonic(),
                Mnemonic::Fmul | Mnemonic::Fadd | Mnemonic::Fsub | Mnemonic::Fdiv | Mnemonic::Fst | Mnemonic::Fchs | Mnemonic::Fcom | Mnemonic::Fabs
            )
            && n == 0
        {
            return true;
        }
        if i.flow_control() != FlowControl::Next {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes that aren't code can take the stack pointer from memory, which is no number.
    #[test]
    fn only_a_number_moves_the_stack_by_a_known_amount() {
        let one = |bytes: &[u8]| iced_x86::Decoder::with_ip(32, bytes, 0, iced_x86::DecoderOptions::NONE).decode();
        assert_eq!(by_number(&one(&[0x83, 0xc4, 0x08])), Some(8));
        assert_eq!(by_number(&one(&[0x03, 0x23])), None, "add esp, [ebx]");
        assert_eq!(by_number(&one(&[0x83, 0xc0, 0x08])), None, "add eax, 8");
    }

    /// What only fills space or makes a value of its own reads no register.
    #[test]
    fn padding_and_made_values_read_nothing() {
        let one = |bytes: &[u8]| iced_x86::Decoder::with_ip(32, bytes, 0, iced_x86::DecoderOptions::NONE).decode();
        assert!(fills(&one(&[0x8b, 0xff])) && fills(&one(&[0x8d, 0x49, 0x00])), "mov edi, edi and lea ecx, [ecx]");
        assert!(!fills(&one(&[0x8b, 0xc6])) && !fills(&one(&[0x8d, 0x49, 0x04])));
        assert!(makes(&one(&[0x83, 0xc8, 0xff])) && !makes(&one(&[0x83, 0xc8, 0x01])), "or eax, -1");
        assert_eq!(chosen_in(64 | 4 | 1).collect::<Vec<_>>(), [Register::EAX, Register::EDX, Register::ESI]);
    }
}

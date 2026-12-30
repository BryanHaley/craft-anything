//! How far each function goes into what it's given a pointer to, and so how much room there is at
//! least behind each address a function takes of its own frame. Worked out from the machine code of
//! the whole program, following pointers down through calls; for what a program takes from a library
//! file, from that file's code where it's there.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use crate::image::Image;
use crate::program::{Function, Program};
use crate::shape::{Gives, Shape, Shapes, Target, call_target};

/// Where an argument comes: its place on the stack from the return address, or one of these.
pub type Place = i32;
pub const ECX: Place = -1;
pub const EDX: Place = -2;

/// The most anything is taken to go into something: more is a guess gone wrong.
const FAR: i32 = 0x4000;

/// By function or import slot, how many bytes from each argument are looked at or written.
pub type Reach = BTreeMap<u32, BTreeMap<Place, i32>>;

/// By function, the arguments it reads something behind; the others it only puts something there.
pub type Reads = BTreeMap<u32, BTreeSet<Place>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// An argument and so many bytes.
    Given(Place, i32),
    /// A place in the function's own frame.
    Frame(i32),
    Number(i32),
}

impl Value {
    fn plus(self, n: i32) -> Self {
        match self {
            Self::Given(p, k) => Self::Given(p, k.wrapping_add(n)),
            Self::Frame(k) => Self::Frame(k.wrapping_add(n)),
            Self::Number(k) => Self::Number(k.wrapping_add(n)),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Now {
    registers: [Option<Value>; 8],
    /// What was put in the frame; what isn't here is as it was at the start.
    slots: BTreeMap<i32, Option<Value>>,
}

impl Now {
    fn get(&self, r: Register) -> Option<Value> {
        if r.is_gpr32() { self.registers[r.number()] } else { None }
    }

    fn set(&mut self, r: Register, v: Option<Value>) {
        if r.is_gpr() {
            self.registers[r.full_register32().number()] = v.filter(|_| r.is_gpr32());
        }
    }

    fn slot(&self, k: i32) -> Option<Value> {
        self.slots.get(&k).copied().unwrap_or((k >= 4).then_some(Value::Given(k, 0)))
    }

    /// What's the same here and there; whether that's less than here.
    fn meet(&mut self, other: &Self) -> bool {
        let before = self.clone();
        for (a, b) in self.registers.iter_mut().zip(&other.registers) {
            *a = a.filter(|a| Some(*a) == *b);
        }
        let keys: BTreeSet<i32> = self.slots.keys().chain(other.slots.keys()).copied().collect();
        for k in keys {
            let same = self.slot(k).filter(|a| Some(*a) == other.slot(k));
            self.slots.insert(k, same);
        }
        *self != before
    }
}

/// One function's part: its arguments' reach, and the room behind the addresses in its frame.
#[derive(Default)]
struct Found {
    given: BTreeMap<Place, i32>,
    reads: BTreeSet<Place>,
    rooms: BTreeMap<i32, i32>,
    /// It gives back its first argument on the stack, whichever way it ends.
    back: Option<bool>,
}

impl Found {
    fn note(&mut self, v: Option<Value>, bytes: i32) {
        let (to, k, n) = match v {
            Some(Value::Given(p, k)) if k >= 0 => (&mut self.given, p, k.saturating_add(bytes)),
            Some(Value::Frame(k)) => (&mut self.rooms, k, bytes),
            _ => return,
        };
        if n > 0 && n <= FAR {
            let e = to.entry(k).or_default();
            *e = n.max(*e);
        }
    }
}

struct Walk<'a> {
    p: &'a Program,
    shape: &'a Shape,
    reach: &'a Reach,
    reads: &'a Reads,
    back: &'a BTreeSet<u32>,
    info: InstructionInfoFactory,
    found: Found,
}

impl Walk<'_> {
    /// The address an instruction's memory operand names.
    fn address(&self, now: &Now, i: &Instruction) -> Option<Value> {
        let n = i.memory_displacement32() as i32;
        let base = match i.memory_base() {
            Register::ESP => self.shape.depth.get(&i.ip32()).map(|d| Value::Frame(*d)),
            r => now.get(r),
        }?;
        match i.memory_index() {
            Register::None => Some(base.plus(n)),
            r => match now.get(r)? {
                Value::Number(k) => Some(base.plus(n.wrapping_add(k.wrapping_mul(i.memory_index_scale() as i32)))),
                _ => None,
            },
        }
    }

    /// A call, or a jump that does for one, with its return address at `at`.
    fn call(&mut self, now: &Now, i: &Instruction, at: i32) {
        let to = match self.shape.through.get(&i.ip32()).map_or_else(|| call_target(self.p, i), |s| Target::Import(*s)) {
            Target::Direct(t) | Target::Import(t) => t,
            Target::Pointer => return,
        };
        for (place, bytes) in self.reach.get(&to).into_iter().flatten() {
            let v = match *place {
                ECX => now.get(Register::ECX),
                EDX => now.get(Register::EDX),
                k => now.slot(at + k),
            };
            self.found.note(v, *bytes);
            if let Some(Value::Given(p, _)) = v
                && self.reads.get(&to).is_none_or(|r| r.contains(place))
            {
                self.found.reads.insert(p);
            }
        }
    }

    fn step(&mut self, now: &mut Now, i: &Instruction) {
        let depth = self.shape.depth.get(&i.ip32()).copied();
        if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            if let Some(d) = depth {
                self.call(now, i, d - 4);
            }
            let gives = match call_target(self.p, i) {
                Target::Direct(t) if self.back.contains(&t) => depth.and_then(|d| now.slot(d)),
                _ => None,
            };
            for r in [Register::EAX, Register::ECX, Register::EDX] {
                now.set(r, None);
            }
            now.set(Register::EAX, gives);
            return;
        }
        let at = if i.op_kinds().any(|k| k == OpKind::Memory) { self.address(now, i) } else { None };
        let bytes = i.memory_size().size() as i32;
        if i.is_string_instruction() {
            let times = match (i.has_rep_prefix() || i.has_repne_prefix(), now.get(Register::ECX)) {
                (false, _) => 1,
                (true, Some(Value::Number(n))) => n,
                _ => 0,
            };
            for k in i.op_kinds() {
                match k {
                    OpKind::MemoryESEDI => self.found.note(now.get(Register::EDI), bytes.saturating_mul(times)),
                    OpKind::MemorySegESI => {
                        let v = now.get(Register::ESI);
                        self.found.note(v, bytes.saturating_mul(times));
                        self.found.reads.extend(if let Some(Value::Given(p, _)) = v { Some(p) } else { None });
                    }
                    _ => {}
                }
            }
        } else if at.is_some_and(|v| matches!(v, Value::Given(..))) && i.mnemonic() != Mnemonic::Lea {
            self.found.note(at, bytes);
            let writes = |m: &iced_x86::UsedMemory| matches!(m.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::NoMemAccess);
            if let Some(Value::Given(p, _)) = at
                && !self.info.info(i).used_memory().iter().all(writes)
            {
                self.found.reads.insert(p);
            }
        }
        let from = |k: u32, now: &Now| match i.op_kind(k) {
            OpKind::Register if i.op_register(k) == Register::ESP => depth.map(Value::Frame),
            OpKind::Register => now.get(i.op_register(k)),
            OpKind::Memory if bytes == 4 => match at {
                Some(Value::Frame(k)) => now.slot(k),
                _ => None,
            },
            OpKind::Immediate32 | OpKind::Immediate8to32 | OpKind::Immediate8 => Some(Value::Number(i.immediate32() as i32)),
            _ => None,
        };
        let set = i.op0_register();
        let made = match i.mnemonic() {
            Mnemonic::Mov => from(1, now),
            Mnemonic::Lea => at,
            Mnemonic::Add | Mnemonic::Sub => match (from(0, now), from(1, now)) {
                (Some(a), Some(Value::Number(n))) => Some(a.plus(if i.mnemonic() == Mnemonic::Add { n } else { n.wrapping_neg() })),
                _ => None,
            },
            Mnemonic::Inc => from(0, now).map(|v| v.plus(1)),
            Mnemonic::Dec => from(0, now).map(|v| v.plus(-1)),
            Mnemonic::Xor if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op1_register() == set => Some(Value::Number(0)),
            Mnemonic::Push => {
                let v = from(0, now);
                if let Some(d) = depth {
                    now.slots.insert(d - 4, v);
                }
                return;
            }
            Mnemonic::Pop => depth.and_then(|d| now.slot(d)),
            _ => None,
        };
        let written: Vec<Register> = self
            .info
            .info(i)
            .used_registers()
            .iter()
            .filter(|r| matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite))
            .map(|r| r.register())
            .collect();
        for r in written {
            now.set(r, None);
        }
        if i.op0_kind() == OpKind::Register {
            if made.is_some() && set != Register::ESP && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                now.set(set, made);
            }
        } else if let (Some(Value::Frame(k)), OpKind::Memory) = (at, i.op0_kind())
            && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
        {
            now.slots.insert(k.div_euclid(4) * 4, made.filter(|_| k % 4 == 0 && bytes == 4));
        }
    }

    fn run(&mut self, f: &Function, code: &[Instruction]) {
        let mut start = Now::default();
        start.registers[Register::ECX.number()] = Some(Value::Given(ECX, 0));
        start.registers[Register::EDX.number()] = Some(Value::Given(EDX, 0));
        let mut into: BTreeMap<u32, Now> = BTreeMap::from([(f.entry, start)]);
        for _ in 0..8 {
            let mut again = false;
            self.found.back = None;
            let mut now: Option<Now> = None;
            for i in code {
                if let Some(other) = into.get_mut(&i.ip32()) {
                    if let Some(n) = &now {
                        other.meet(n);
                    }
                    now = Some(other.clone());
                }
                let Some(n) = &mut now else { continue };
                let mut go = |to: u32, n: &Now| {
                    let back = to <= i.ip32();
                    let less = match into.get_mut(&to) {
                        Some(o) => o.meet(n),
                        None => {
                            into.insert(to, n.clone());
                            true
                        }
                    };
                    again |= back && less;
                };
                match i.flow_control() {
                    FlowControl::ConditionalBranch => go(i.near_branch32(), n),
                    FlowControl::UnconditionalBranch if (f.entry..f.end).contains(&i.near_branch32()) => {
                        go(i.near_branch32(), n);
                        now = None;
                    }
                    FlowControl::IndirectBranch if crate::program::table_of(i).is_some_and(|t| f.tables.contains_key(&t)) => {
                        let t = crate::program::table_of(i).unwrap_or_default();
                        for k in 0..f.tables[&t] {
                            if let Some(to) = self.p.image.u32(t + 4 * k) {
                                go(to, n);
                            }
                        }
                        now = None;
                    }
                    FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                        self.found.back = Some(false);
                        if let Some(d) = self.shape.depth.get(&i.ip32()) {
                            let n = n.clone();
                            self.call(&n, i, *d);
                        }
                        now = None;
                    }
                    FlowControl::Return => {
                        let own = n.get(Register::EAX) == Some(Value::Given(4, 0));
                        self.found.back = Some(own && self.found.back != Some(false));
                        now = None;
                    }
                    FlowControl::Interrupt | FlowControl::Exception => now = None,
                    _ => self.step(n, i),
                }
            }
            if !again {
                break;
            }
        }
    }
}

/// The stretches of a function's frame that are copied word by word through registers for whole
/// numbers, from or to somewhere else as long: structures of its own. Where each starts, and its
/// bytes.
pub fn copied(code: &[Instruction], shape: &Shape) -> BTreeMap<i32, i32> {
    /// Something in memory: a register, when that was last set, and how far from it.
    type At = (Register, usize, i32);
    let mut info = InstructionInfoFactory::new();
    let mut set: BTreeMap<usize, usize> = BTreeMap::new();
    let mut held: BTreeMap<usize, At> = BTreeMap::new();
    let mut pairs: Vec<(At, At, usize)> = Vec::new();
    let mut run = 0;
    for (k, i) in code.iter().enumerate() {
        let place = |set: &BTreeMap<usize, usize>| -> Option<At> {
            let n = i.memory_displacement32() as i32;
            let plain = i.memory_index() == Register::None && i.memory_size().size() == 4 && i.segment_prefix() == Register::None;
            match i.memory_base() {
                _ if !plain => None,
                Register::None => Some((Register::None, 0, n)),
                Register::ESP => shape.depth.get(&i.ip32()).map(|d| (Register::ESP, 0, d + n)),
                Register::EBP if shape.frame.contains_key(&i.ip32()) => shape.frame.get(&i.ip32()).map(|d| (Register::ESP, 0, d + n)),
                r => Some((r, set.get(&r.number()).copied().unwrap_or(0), n)),
            }
        };
        let moves = i.mnemonic() == Mnemonic::Mov;
        let load = (moves && i.op0_register().is_gpr32() && i.op1_kind() == OpKind::Memory).then(|| place(&set)).flatten();
        if moves
            && i.op0_kind() == OpKind::Memory
            && i.op1_register().is_gpr32()
            && let (Some(from), Some(to)) = (held.remove(&i.op1_register().number()), place(&set))
        {
            pairs.push((from, to, run));
        }
        for r in info.info(i).used_registers() {
            if matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite) && r.register().is_gpr() {
                let n = r.register().full_register32().number();
                held.remove(&n);
                set.insert(n, k + 1);
            }
        }
        if let Some(at) = load {
            held.insert(i.op0_register().number(), at);
        }
        if !matches!(i.flow_control(), FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall) {
            run += 1;
            held.clear();
        }
    }
    let mut out = BTreeMap::new();
    let far = |a: &At, n: i32| (a.0, a.1, a.2 + n);
    for (from, to, run) in &pairs {
        let next = |n: i32| pairs.iter().any(|p| p.2 == *run && p.0 == far(from, n) && p.1 == far(to, n));
        if next(-4) {
            continue;
        }
        let words = 1 + (1..64).take_while(|k| next(4 * k)).count() as i32;
        for (at, least) in [(from, 2), (to, 3)] {
            if at.0 == Register::ESP && at.2 + 4 * words <= 0 && words >= least {
                let e = out.entry(at.2).or_insert(0);
                *e = (4 * words).max(*e);
            }
        }
    }
    out
}

/// What's known of the whole program.
#[derive(Debug, Default)]
pub struct Known {
    pub reach: Reach,
    pub reads: Reads,
    pub rooms: BTreeMap<u32, BTreeMap<i32, i32>>,
    /// The functions that give back the address they got first on the stack.
    pub back: BTreeSet<u32>,
}

/// Every function's reach, and the room behind the addresses in each one's frame, with what is known
/// of the functions outside.
pub fn find(p: &Program, shapes: &Shapes, outside: &Reach) -> Known {
    let code: Vec<(&Function, Vec<Instruction>)> = p.functions.values().map(|f| (f, p.instructions(f))).collect();
    let (mut reach, mut rooms) = (outside.clone(), BTreeMap::new());
    let mut back = BTreeSet::new();
    let mut reads: Reads = p.functions.keys().map(|e| (*e, BTreeSet::new())).collect();
    for _ in 0..8 {
        let mut changed = false;
        for (f, c) in &code {
            let Some(shape) = shapes.shapes.get(&f.entry) else { continue };
            let mut w = Walk { p, shape, reach: &reach, reads: &reads, back: &back, info: InstructionInfoFactory::new(), found: Found::default() };
            w.run(f, c);
            let Found { mut given, reads: own, rooms: r, back: gives } = w.found;
            if let Some(pr) = shapes.protos.get(&f.entry) {
                given.retain(|k, _| match *k {
                    ECX => pr.ecx || pr.chosen & 2 != 0,
                    EDX => pr.edx || pr.chosen & 4 != 0,
                    _ => true,
                });
            }
            rooms.insert(f.entry, r);
            if gives == Some(true) {
                changed |= back.insert(f.entry);
            }
            if reads.get(&f.entry) != Some(&own) {
                changed = true;
                reads.insert(f.entry, own);
            }
            if reach.get(&f.entry) != Some(&given) {
                changed = true;
                reach.insert(f.entry, given);
            }
        }
        if !changed {
            break;
        }
    }
    Known { reach, reads, rooms, back }
}

/// A library file that comes with the program, read for what it exports.
#[derive(Debug, Clone, Default)]
pub struct Module {
    pub name: String,
    /// By exported name, what's known of the function.
    pub exports: BTreeMap<String, Export>,
}

#[derive(Debug, Clone, Default)]
pub struct Export {
    pub reach: BTreeMap<Place, i32>,
    /// It leaves a fraction.
    pub fraction: Option<Gives>,
    /// How many bytes it takes off the stack.
    pub pops: u32,
}

impl Module {
    pub fn read(name: &str, image: Image) -> Self {
        let mut starts: BTreeSet<u32> = image.exports.keys().copied().filter(|e| image.is_code(*e)).collect();
        let mut program = Program::new(image.clone(), &starts, BTreeMap::new());
        for _ in 0..4 {
            let more: Vec<u32> = program.called.iter().copied().filter(|c| image.is_code(*c) && !starts.contains(c)).collect();
            if more.is_empty() {
                break;
            }
            starts.extend(more);
            program = Program::new(image.clone(), &starts, BTreeMap::new());
        }
        let shapes = Shapes::new(&program, &std::collections::HashMap::new());
        let exports = image
            .exports
            .iter()
            .map(|(e, n)| {
                let fraction = shapes.protos.get(e).map(|p| p.gives).filter(|g| matches!(g, Gives::Float | Gives::Real(_)));
                let pops = shapes.protos.get(e).map_or(0, |p| p.pops);
                (n.clone(), Export { reach: shapes.reach.get(e).cloned().unwrap_or_default(), fraction, pops })
            })
            .collect();
        Self { name: name.to_ascii_lowercase(), exports }
    }
}

//! A program's functions beside what was made of them, once linked at places of their own in the
//! same program: both run in an emulator from the same registers and memory. A call isn't run but
//! noted, and gives back a number that depends only on how many there were. What each called, what
//! it passed, what it left in memory and what it gave back is compared.

use craft_anything_decompile::shape::{Gives, Proto, float_taken};
use craft_anything_decompile::split::Split;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;
use unicorn_engine::{Arch, HookType, Mode, Prot, RegisterX86 as X, Unicorn};

/// Where a function made is, and all of its object.
#[derive(Debug, Clone)]
pub struct Made {
    pub entry: u32,
    pub at: u32,
    pub object: Range<u32>,
}

const PAGE: u32 = 0x1000;
const SCRATCH: u32 = 0x2000_0000;
const SIZE: u32 = 0x1_0000;
const STACK: Range<u32> = 0x3000_0000..0x3010_0000;
const TOP: u32 = 0x300f_0000;
const END: u32 = 0x0ee0_0000;
/// `fld dword ptr [HOLD]; jmp [HOLD + 4]`: a call that gives a fraction back.
const STUB: u32 = END + 0x100;
const HOLD: u32 = END + 0x800;
/// What a call leaves in ecx.
const LEFT: u32 = 0x5151_5151;
const STEPS: usize = 60_000;
/// The most instructions a function has that's run where it's called.
const SMALL: usize = 24;
pub const TRIALS: u32 = 12;
/// How much of a function, in percent, the runs have to reach for the same to mean anything.
const ENOUGH: usize = 50;
/// The most runs of one function, with those where what it compares is just what it's held against.
const RUNS: usize = 120;

/// The last page there is.
const LAST: u32 = 0xffff_f000;

/// Something in memory before a run: where, how many bytes, and what.
type Put = (u32, u32, u32);

/// How a call is made: words on the stack, bytes the callee takes off, ecx and edx used, the
/// registers of its own choosing, whether it gives a fraction, and whether it comes back.
#[derive(Debug, Clone, Default)]
struct How {
    words: u32,
    pops: u32,
    registers: Vec<Register>,
    float: bool,
    ends: bool,
    /// Nobody says what's in ecx.
    loose: bool,
}

#[derive(Debug, Clone)]
struct Called {
    to: u32,
    how: How,
    given: Vec<u32>,
    ecx: u32,
    /// What each of `given` points at, as far as the function called goes into it, for those on the stack.
    behind: Vec<Vec<u32>>,
}

struct State {
    own: Vec<Range<u32>>,
    /// The function, and where it is here.
    itself: (u32, u32),
    /// Whether a call of itself is run: a compiler may have made a loop of the last one.
    again: bool,
    split: Arc<Known>,
    /// The original's calls, where this is the other run.
    before: Option<Vec<Called>>,
    calls: Vec<Called>,
    code: HashMap<u32, Instruction>,
    fill: Fill,
    lazy: BTreeSet<u32>,
    over: bool,
    wrong: Option<String>,
    steps: usize,
    /// Where what's in each register came from, how many bytes, and what it was then.
    from: HashMap<Register, Put>,
    /// Where the last fraction put on the stack was read from, while it's still as it was.
    top: Option<u32>,
    /// Where a fraction was read from that holds none anybody would work with.
    tiny: BTreeSet<u32>,
    /// What each comparison would take to come out just at its edge, by where it is.
    edges: BTreeMap<(u32, u32), Put>,
    /// Those of them before a table, each of whose numbers goes elsewhere.
    tables: BTreeSet<u32>,
    /// The stack's top before anything was put on it for the next call.
    bare: u32,
}

/// What a run needs to know of the program.
pub struct Known {
    protos: BTreeMap<u32, Proto>,
    /// The registers each function may change, a bit for each.
    writes: BTreeMap<u32, u32>,
    /// The arguments that are smaller than a word: the function and which, and the bytes.
    sizes: BTreeMap<(u32, u32), u32>,
    /// Words and callee's pops, and whether a fraction is taken, for calls through pointers.
    indirect: BTreeMap<u32, (u32, bool, bool)>,
    imports: BTreeSet<u32>,
    /// How far each function goes into what it's given.
    reach: craft_anything_decompile::reach::Reach,
    reads: craft_anything_decompile::reach::Reads,
    back: BTreeSet<u32>,
    /// Library code small enough to just run.
    runs: BTreeSet<u32>,
    functions: BTreeSet<u32>,
    /// Functions of the program's own that are run as part of what calls them, and where they end: a
    /// compiler may well have put one in place of the call.
    small: BTreeMap<u32, u32>,
    sections: Vec<(u32, u32, Vec<u8>, bool)>,
    made: (u32, Vec<u8>),
    /// Other places functions are called at.
    doors: BTreeMap<u32, u32>,
    /// Functions some caller looks at eax after.
    used: BTreeSet<u32>,
}

/// The functions called where eax is looked at after, before anything else is put in it: they give
/// something back, whatever else is known of them.
fn looked_at(s: &Split) -> BTreeSet<u32> {
    use iced_x86::{InstructionInfoFactory, OpAccess};
    let p = &s.program;
    let mut out = BTreeSet::new();
    let mut info = InstructionInfoFactory::new();
    for f in p.functions.values() {
        let code = p.instructions(f);
        for (k, i) in code.iter().enumerate().filter(|(_, i)| i.is_call_near()) {
            let to = i.near_branch32();
            let mut at = k + 1;
            for _ in 0..12 {
                let Some(i) = code.get(at) else { break };
                if i.flow_control() == FlowControl::UnconditionalBranch {
                    let next = code.partition_point(|x| x.ip32() < i.near_branch32());
                    if code.get(next).is_none_or(|x| x.ip32() != i.near_branch32()) {
                        break;
                    }
                    at = next;
                    continue;
                }
                if !matches!(i.flow_control(), FlowControl::Next) {
                    break;
                }
                // `xor eax, eax` looks at nothing.
                let clears = i.op_count() == 2 && i.mnemonic() == Mnemonic::Xor && i.op0_register() == i.op1_register();
                let eax = |r: Register| r.full_register32() == Register::EAX;
                let all = info.info(i).used_registers().iter().filter(|r| eax(r.register())).map(|r| r.access()).collect::<Vec<_>>();
                if !clears && all.iter().any(|a| matches!(a, OpAccess::Read | OpAccess::ReadWrite | OpAccess::CondRead)) {
                    out.insert(to);
                    break;
                }
                if !all.is_empty() {
                    break;
                }
                at += 1;
            }
        }
    }
    out
}

/// Library functions that do sums or copy memory: whether one is called or put in place is for the compiler.
const PLAIN: &[&str] = &[
    "ftol",
    "all",
    "aull",
    "chkstk",
    "alloca",
    "EH_prolog",
    "security_check",
    "memcpy",
    "memset",
    "memmove",
    "memcmp",
    "strlen",
    "strcpy",
    "strcmp",
    "strcat",
    "CI",
    "fabs",
    "floor",
    "ceil",
    "sqrt",
];

impl Known {
    pub fn new(s: &Split, made: (u32, Vec<u8>), doors: BTreeMap<u32, u32>) -> Self {
        let p = &s.program;
        let mut indirect = BTreeMap::new();
        for f in p.functions.values() {
            let Some(shape) = s.shapes.shapes.get(&f.entry) else { continue };
            let code = p.instructions(f);
            for (k, i) in code.iter().enumerate() {
                if let Some((n, callee)) = shape.indirect.get(&i.ip32()) {
                    indirect.insert(i.ip32(), (*n, *callee, float_taken(&code[k + 1..])));
                }
            }
        }
        let bare = |n: &str| n.trim_start_matches(['_', '@']).split('@').next().unwrap_or_default().to_string();
        let mut runs: BTreeSet<u32> = p.names.iter().filter(|(_, n)| PLAIN.iter().any(|w| bare(n).starts_with(w))).map(|(a, _)| *a).collect();
        // `cmp ecx, [cookie]; jne; ret`: an array of another type isn't looked after.
        runs.extend(
            p.functions
                .values()
                .filter(|f| {
                    let c = p.instructions(f);
                    c.len() < 6
                        && c.first().is_some_and(|i| {
                            i.mnemonic() == Mnemonic::Cmp
                                && i.op0_register() == Register::ECX
                                && i.memory_base() == Register::None
                                && i.op1_kind() == OpKind::Memory
                        })
                })
                .map(|f| f.entry),
        );
        let short = |f: &&craft_anything_decompile::program::Function| {
            p.instructions(f).len() <= SMALL && !p.never.contains(&f.entry) && !p.names.contains_key(&f.entry)
        };
        let small = p.functions.values().filter(short).map(|f| (f.entry, f.end)).collect();
        let image = &p.image;
        let sections = image
            .sections
            .iter()
            .map(|x| (x.va, x.size.max(x.raw), image.data.get(x.offset as usize..(x.offset + x.raw) as usize).unwrap_or_default().to_vec(), x.writable))
            .collect();
        Self {
            protos: s.shapes.protos.clone(),
            reach: s.shapes.reach.clone(),
            reads: s.shapes.reads.clone(),
            back: s.shapes.back.clone(),
            writes: s.shapes.writes.clone(),
            sizes: s
                .shapes
                .shapes
                .iter()
                .flat_map(|(e, h)| h.args.iter().filter(|a| *a.1 < 4 && a.0 % 4 == 0).map(|a| ((*e, (*a.0 / 4 - 1) as u32), *a.1)))
                .collect(),
            indirect,
            imports: image.imports.keys().copied().collect(),
            runs,
            small,
            functions: p.functions.keys().copied().collect(),
            sections,
            made,
            doors,
            used: looked_at(s),
        }
    }
}

/// Numbers that look random and are the same every time.
#[derive(Clone, Copy)]
struct Fill {
    trial: u32,
}

fn mix(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^ x >> 16
}

impl Fill {
    /// What's at an address nothing else says anything of: addresses, small numbers and fractions.
    fn word(self, at: u32) -> u32 {
        let r = mix(at ^ self.trial.wrapping_mul(0x9e37_79b9));
        let floats = if self.trial % 3 == 1 { 3 } else { 1 };
        match r % 8 {
            k if k < floats => (((r >> 8) % 4001) as f32 / 20.0 - 100.0).to_bits(),
            k if k < floats + 1 => (r >> 8) % 3,
            k if k < floats + 2 => (r >> 8) % 300,
            _ => SCRATCH + SIZE / 4 + (r >> 8) % (SIZE / 2) / 16 * 16,
        }
    }

    fn page(self, at: u32) -> Vec<u8> {
        (0..PAGE / 4).flat_map(|k| self.word(at + 4 * k).to_le_bytes()).collect()
    }
}

type Emulator<'a> = Unicorn<'a, State>;

fn word(uc: &Emulator<'_>, at: u32) -> u32 {
    let mut b = [0; 4];
    if uc.mem_read(u64::from(at), &mut b).is_err() {
        return uc.get_data().fill.word(at & !3);
    }
    u32::from_le_bytes(b)
}

fn number(r: Register) -> Option<X> {
    Some(match r.full_register32() {
        Register::EAX => X::EAX,
        Register::ECX => X::ECX,
        Register::EDX => X::EDX,
        Register::EBX => X::EBX,
        Register::ESP => X::ESP,
        Register::EBP => X::EBP,
        Register::ESI => X::ESI,
        Register::EDI => X::EDI,
        _ => return None,
    })
}

fn register(uc: &Emulator<'_>, r: Register) -> u32 {
    number(r).and_then(|x| uc.reg_read(x).ok()).unwrap_or(0) as u32
}

fn held(uc: &Emulator<'_>, i: &Instruction) -> u32 {
    match i.op0_kind() {
        OpKind::Register => register(uc, i.op0_register()),
        OpKind::Memory => {
            let base = register(uc, i.memory_base());
            let index = register(uc, i.memory_index()).wrapping_mul(i.memory_index_scale());
            word(uc, base.wrapping_add(index).wrapping_add(i.memory_displacement32()))
        }
        _ => i.near_branch32(),
    }
}

/// The thread's list of handlers: nothing is ever on it, and what's put there is forgotten. Its address
/// is no address here.
fn thread(uc: &mut Emulator<'_>, i: &Instruction) {
    let esp = register(uc, Register::ESP);
    match i.mnemonic() {
        Mnemonic::Mov => {
            if let Some(r) = number(i.op0_register()).filter(|_| i.op0_kind() == OpKind::Register) {
                let _ = uc.reg_write(r, 0);
            }
        }
        Mnemonic::Push => {
            let _ = uc.mem_write(u64::from(esp - 4), &[0; 4]);
            let _ = uc.reg_write(X::ESP, u64::from(esp - 4));
        }
        Mnemonic::Pop => {
            let _ = uc.reg_write(X::ESP, u64::from(esp + 4));
        }
        _ => return,
    }
    let _ = uc.reg_write(X::EIP, u64::from(i.next_ip32()));
}

/// The most cases of a table that are each tried.
const CASES: u32 = 40;
/// Numbers a comparison is tried at: one in a loop has another each time round, and they're no news.
const EACH: u32 = 4;

/// How many words the instruction at `at` takes off the stack.
fn taken_off(uc: &Emulator<'_>, at: u32) -> u32 {
    let mut b = [0u8; 16];
    let _ = uc.mem_read(u64::from(at), &mut b);
    let i = Decoder::with_ip(32, &b, u64::from(at), DecoderOptions::NONE).decode();
    match i.mnemonic() {
        Mnemonic::Add if i.op0_kind() == OpKind::Register && i.op0_register() == Register::ESP && i.op1_kind() != OpKind::Register => i.immediate(1) as u32 / 4,
        Mnemonic::Pop if i.op0_register() == Register::ECX => 1,
        _ => 0,
    }
}

/// Whether what's at `at` goes elsewhere for a number above what it was held against, as before a table.
fn above(uc: &Emulator<'_>, at: u32) -> bool {
    let mut b = [0u8; 16];
    let _ = uc.mem_read(u64::from(at), &mut b);
    matches!(Decoder::with_ip(32, &b, u64::from(at), DecoderOptions::NONE).decode().mnemonic(), Mnemonic::Ja | Mnemonic::Jbe)
}

/// Keeps where numbers come from, and what a comparison would need in memory for its two to be equal:
/// numbers made up without looking are next to never just there, and that's where `<` and `<=` part.
fn note(uc: &mut Emulator<'_>, i: &Instruction) {
    use iced_x86::InstructionInfoFactory;
    let size = |n: u32| i.op_kind(n) == OpKind::Memory && matches!(i.memory_size().size(), 1 | 2 | 4) || i.op_kind(n) == OpKind::Register;
    let wide = |n: u32| match i.op_kind(n) {
        OpKind::Memory => i.memory_size().size() as u32,
        _ => i.op_register(n).size() as u32,
    };
    let cut = |v: u32, n: u32| if n >= 4 { v } else { v & ((1 << (8 * n)) - 1) };
    let place = |uc: &Emulator<'_>| {
        let index = register(uc, i.memory_index()).wrapping_mul(i.memory_index_scale());
        register(uc, i.memory_base()).wrapping_add(index).wrapping_add(i.memory_displacement32())
    };
    if i.op_count() == 1
        && i.op0_kind() == OpKind::Memory
        && i.memory_size() == iced_x86::MemorySize::Float32
        && !matches!(i.mnemonic(), Mnemonic::Fst | Mnemonic::Fstp)
    {
        let at = place(uc);
        let v = f32::from_bits(word(uc, at)).abs();
        if v != 0.0 && !(1e-6..1e6).contains(&v) {
            uc.get_data_mut().tiny.insert(at);
        }
    }
    fractions_compared(uc, i, &place);
    match i.mnemonic() {
        Mnemonic::Mov | Mnemonic::Movsx | Mnemonic::Movzx if i.op0_kind() == OpKind::Register && size(1) => {
            let to = i.op0_register().full_register32();
            let got = if i.op1_kind() == OpKind::Memory {
                let at = place(uc);
                Some((at, wide(1), cut(word(uc, at), wide(1))))
            } else {
                uc.get_data().from.get(&i.op1_register().full_register32()).copied()
            };
            match got {
                Some(p) => uc.get_data_mut().from.insert(to, p),
                None => uc.get_data_mut().from.remove(&to),
            };
        }
        Mnemonic::Cmp | Mnemonic::Test if size(0) => {
            let value = |uc: &Emulator<'_>, n: u32| match i.op_kind(n) {
                OpKind::Memory => cut(word(uc, place(uc)), wide(n)),
                OpKind::Register => cut(register(uc, i.op_register(n)), wide(n)),
                _ => cut(i.immediate(n) as u32, wide(0)),
            };
            let itself = i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register();
            if i.mnemonic() == Mnemonic::Test && !itself {
                return;
            }
            let (a, b) = (value(uc, 0), if i.mnemonic() == Mnemonic::Test { 0 } else { value(uc, 1) });
            let origin = |uc: &Emulator<'_>, n: u32, now: u32, want: u32| -> Option<Put> {
                match i.op_kind(n) {
                    OpKind::Memory => Some((place(uc), wide(n), want)),
                    OpKind::Register => {
                        let (at, bytes, was) = *uc.get_data().from.get(&i.op_register(n).full_register32())?;
                        // One more or less since it was read is as good.
                        let since = cut(now, bytes).wrapping_sub(was) as i32;
                        (since.abs() <= 16).then(|| (at, bytes, cut(want.wrapping_sub(since as u32), bytes)))
                    }
                    _ => None,
                }
            };
            if let Some(p) = origin(uc, 0, a, b).or_else(|| (i.mnemonic() == Mnemonic::Cmp).then(|| origin(uc, 1, b, a)).flatten()) {
                // Each of a table's cases is its own.
                let cases =
                    matches!(i.op1_kind(), OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32) && p.2 <= CASES && above(uc, i.next_ip32());
                if cases {
                    uc.get_data_mut().tables.insert(i.ip32());
                }
                for n in if cases { 0..=p.2 } else { p.2..=p.2 } {
                    uc.get_data_mut().edges.entry((i.ip32(), n)).or_insert((p.0, p.1, n));
                }
            }
        }
        _ => {
            let mut info = InstructionInfoFactory::new();
            for r in info.info(i).used_registers() {
                // What's counted up or down is still what was read, so far.
                let counts = matches!(i.mnemonic(), Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Add | Mnemonic::Sub);
                if !counts && !matches!(r.access(), iced_x86::OpAccess::Read | iced_x86::OpAccess::CondRead) {
                    uc.get_data_mut().from.remove(&r.register().full_register32());
                }
            }
        }
    }
}

/// What each comparison of fractions would take to come out either way.
fn fractions_compared(uc: &mut Emulator<'_>, i: &Instruction, place: &impl Fn(&Emulator<'_>) -> u32) {
    let short = i.op_count() == 1 && i.op0_kind() == OpKind::Memory && i.memory_size() == iced_x86::MemorySize::Float32;
    match i.mnemonic() {
        Mnemonic::Fld => uc.get_data_mut().top = short.then(|| place(uc)),
        Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fcompp | Mnemonic::Fucom | Mnemonic::Fucomp | Mnemonic::Fucompp => {
            let mut st = [0u8; 10];
            let _ = uc.reg_read_long(X::ST0).map(|b| st.copy_from_slice(&b[..10.min(b.len())]));
            let first = extended(&st) as f32;
            let second = if i.op0_kind() != OpKind::Memory {
                let _ = uc.reg_read_long(X::ST1).map(|b| st.copy_from_slice(&b[..10.min(b.len())]));
                extended(&st) as f32
            } else {
                let at = place(uc);
                if short { f32::from_bits(word(uc, at)) } else { f64::from_bits(u64::from(word(uc, at)) | u64::from(word(uc, at + 4)) << 32) as f32 }
            };
            let own = |uc: &Emulator<'_>, at: u32| !uc.get_data().split.sections.iter().any(|s| !s.3 && at.wrapping_sub(s.0) < s.1);
            let (at, by) = match uc.get_data().top {
                Some(at) if own(uc, at) => (at, second),
                _ if short && own(uc, place(uc)) => (place(uc), first),
                _ => return,
            };
            if by.is_finite() {
                for (n, v) in [by + 1.0, by - 1.0, by].into_iter().enumerate() {
                    uc.get_data_mut().edges.entry((i.ip32(), n as u32)).or_insert((at, 4, v.to_bits()));
                }
            }
        }
        // These leave what's on top as it was.
        Mnemonic::Fst | Mnemonic::Fnstsw | Mnemonic::Fstcw | Mnemonic::Fnstcw => {}
        _ if i.cpuid_features().contains(&iced_x86::CpuidFeature::FPU) => uc.get_data_mut().top = None,
        _ => {}
    }
}

/// Each instruction: one that leaves the function's own code for another's is a call.
fn step(uc: &mut Emulator<'_>, at: u32) {
    let d = uc.get_data_mut();
    d.steps += 1;
    let within = |a: u32| d.split.small.range(..=a).next_back().is_some_and(|(_, end)| a < *end);
    if d.over || !d.own.iter().any(|r| r.contains(&at)) && !within(at) {
        return;
    }
    let i = if let Some(i) = d.code.get(&at) {
        *i
    } else {
        let mut b = [0u8; 16];
        let _ = uc.mem_read(u64::from(at), &mut b);
        let i = Decoder::with_ip(32, &b, u64::from(at), DecoderOptions::NONE).decode();
        uc.get_data_mut().code.insert(at, i);
        i
    };
    if i.memory_segment() == Register::FS && i.op_kinds().any(|k| k == OpKind::Memory) {
        return thread(uc, &i);
    }
    if uc.get_data().before.is_none() {
        note(uc, &i);
    }
    // What's been taken off it isn't for the next call.
    if i.op0_kind() == OpKind::Register && i.op0_register() == Register::ESP && i.mnemonic() == Mnemonic::Add || i.mnemonic() == Mnemonic::Pop {
        let by = if i.mnemonic() == Mnemonic::Pop { 4 } else { i.immediate(1) as u32 };
        let top = register(uc, Register::ESP).wrapping_add(by);
        let d = uc.get_data_mut();
        d.bare = d.bare.max(top);
    }
    let call = matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
    let jump = matches!(i.flow_control(), FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::ConditionalBranch);
    if !call && !jump {
        return;
    }
    let to = held(uc, &i);
    let d = uc.get_data();
    if d.own.iter().any(|r| r.contains(&to)) && !(call && !d.again && d.itself.1 == to) || d.split.runs.contains(&to) {
        return;
    }
    if i.flow_control() == FlowControl::ConditionalBranch {
        // Taken out of the function, it's as good as a call; where it isn't, nothing happens here.
        return;
    }
    let small = |to: u32| {
        let to = d.split.doors.get(&to).copied().unwrap_or(to);
        d.split.small.contains_key(&to) && to != d.itself.0
    };
    if small(to) || d.split.small.range(..=at).next_back().is_some_and(|(from, end)| (*from..*end).contains(&at) && (*from..*end).contains(&to)) {
        return;
    }
    let to = if to == d.itself.1 { d.itself.0 } else { d.split.doors.get(&to).copied().unwrap_or(to) };
    let known = d.split.clone();
    let k = d.calls.len();
    let trial = d.fill.trial;
    let esp = register(uc, Register::ESP);
    // After a jump, the way back is on the stack already.
    let (back, args) = if call { (i.next_ip32(), esp) } else { (word(uc, esp), esp + 4) };
    let d = uc.get_data();
    let mut how = match known.protos.get(&to).filter(|_| known.imports.contains(&to) || known.functions.contains(&to)) {
        Some(p) => {
            let mut registers: Vec<Register> = p.chosen_registers();
            registers.extend(
                [(p.ecx, Register::ECX), (p.edx, Register::EDX)].into_iter().filter(|r| r.0 && !registers.contains(&r.1)).map(|r| r.1).collect::<Vec<_>>(),
            );
            How { words: p.stack, pops: p.pops, registers, float: p.gives == Gives::Float, ends: !p.returns, loose: false }
        }
        None => match known.indirect.get(&at) {
            Some((n, callee, float)) => How { words: *n, pops: if *callee { 4 * n } else { 0 }, float: *float, loose: true, ..How::default() },
            None => How { loose: true, ..How::default() },
        },
    };
    if d.before.is_none() && call && how.words == 0 && how.pops == 0 && known.imports.contains(&to) {
        // Nobody knows what a library's function takes: who calls it takes that off the stack after.
        how.words = taken_off(uc, back).min(uc.get_data().bare.saturating_sub(args) / 4);
    }
    let d = uc.get_data();
    if let Some(before) = &d.before {
        match before.get(k) {
            Some(b) if b.to == to => how = b.how.clone(),
            b => {
                let m = b.map_or_else(|| format!("calls {to:x} after all of the original's {k}"), |b| format!("call {k} is {to:x} for {:x}", b.to));
                let d = uc.get_data_mut();
                (d.over, d.wrong) = (true, Some(m));
                let _ = uc.emu_stop();
                return;
            }
        }
    }
    // What's made has no registers of its compiler's own choosing: those come first on the stack.
    let own = known.protos.get(&to).filter(|p| d.before.is_some() && p.chosen != 0).map_or(0, |p| p.chosen_registers().len() as u32);
    let mut given: Vec<u32> = (own..own + how.words).map(|n| word(uc, args + 4 * n)).collect();
    if own > 0 {
        given.extend((0..own).map(|n| word(uc, args + 4 * n)));
    } else {
        given.extend(how.registers.iter().map(|r| register(uc, *r)));
    }
    let (pops, float, ends) = (how.pops, how.float, how.ends);
    let (reach, reads) = (known.reach.get(&to), known.reads.get(&to));
    let far = |n: usize| {
        let place = if n < how.words as usize {
            4 * n as i32 + 4
        } else if how.registers[n - how.words as usize] == Register::ECX {
            craft_anything_decompile::reach::ECX
        } else {
            craft_anything_decompile::reach::EDX
        };
        if reads.is_some_and(|r| !r.contains(&place)) {
            return 0;
        }
        reach.and_then(|r| r.get(&place)).copied().unwrap_or(4).clamp(4, 256) as u32
    };
    // What it only puts something in has something then, the same in both.
    for (n, a) in given.iter().enumerate().filter(|(_, a)| STACK.contains(a)) {
        let place = if n < how.words as usize { Some(4 * n as i32 + 4) } else { None };
        let Some(place) = place.or_else(|| (how.registers[n - how.words as usize] == Register::ECX).then_some(craft_anything_decompile::reach::ECX)) else {
            continue;
        };
        if (reads.is_some_and(|r| !r.contains(&place)) || place == 4 && known.back.contains(&to))
            && let Some(bytes) = reach.and_then(|r| r.get(&place))
        {
            let words = (0..*bytes as u32 / 4).flat_map(|o| Fill { trial }.word(0x7000_0000 + 0x400 * k as u32 + 4 * o).to_le_bytes()).collect::<Vec<_>>();
            let _ = uc.mem_write(u64::from(*a), &words);
        }
    }
    let behind =
        given.iter().enumerate().map(|(n, a)| if STACK.contains(a) { (0..far(n) / 4).map(|k| word(uc, a + 4 * k)).collect() } else { Vec::new() }).collect();
    let ecx = register(uc, Register::ECX);
    let d = uc.get_data_mut();
    d.calls.push(Called { to, how: how.clone(), given: given.clone(), ecx, behind });
    if ends || d.calls.len() > 400 {
        d.over = true;
        let _ = uc.emu_stop();
        return;
    }
    let gives = match (k as u32 + trial) % 4 {
        0 => 0,
        1 => 1,
        2 => SCRATCH + SIZE / 2 + 64 * (k as u32 % 16),
        _ => 7,
    };
    // One that puts something where its first argument says and doesn't look there gives that place back.
    let room = given.first().copied().filter(|a| how.words > 0 && STACK.contains(a) && known.back.contains(&to) || reach.is_none() && how.loose);
    let gives = room.unwrap_or(gives);
    let _ = uc.reg_write(X::EAX, u64::from(gives));
    // One that's looked into leaves what it doesn't use alone.
    let writes = known.writes.get(&to).copied().unwrap_or(u32::MAX);
    if writes & 2 != 0 {
        let _ = uc.reg_write(X::ECX, u64::from(LEFT));
    }
    if writes & 4 != 0 {
        let _ = uc.reg_write(X::EDX, u64::from(gives >> 31));
    }
    uc.get_data_mut().bare = args + pops;
    let _ = uc.reg_write(X::ESP, u64::from(args + pops));
    if float {
        let f = [0.5f32, 2.0, -3.0, 40.0][(k + trial as usize) % 4];
        let _ = uc.mem_write(u64::from(HOLD), &f.to_bits().to_le_bytes());
        let _ = uc.mem_write(u64::from(HOLD + 4), &back.to_le_bytes());
        let _ = uc.reg_write(X::EIP, u64::from(STUB));
    } else {
        let _ = uc.reg_write(X::EIP, u64::from(back));
    }
}

/// What a local nobody set holds.
fn unset(trial: u32) -> u32 {
    [0, SCRATCH + SIZE / 2, 1, 0x4000_0000][trial as usize % 4]
}

struct Outcome {
    finished: bool,
    stopped: String,
    calls: Vec<Called>,
    wrong: Option<String>,
    eax: u32,
    edx: u32,
    st0: f64,
    /// How many numbers are on the floating-point stack.
    fractions: u32,
    esp: u32,
    kept: [u32; 4],
    pages: BTreeMap<u32, Vec<u8>>,
    edges: BTreeMap<(u32, u32), Put>,
    tables: BTreeSet<u32>,
    tiny: BTreeSet<u32>,
    /// The instructions that were run.
    code: Vec<u32>,
}

/// An emulator that's used again and again, and what its registers are at the start.
type Held = (Emulator<'static>, unicorn_engine::Context);

fn held_new(state: State) -> Option<Held> {
    let mut uc = Unicorn::new_with_data(Arch::X86, Mode::MODE_32, state).ok()?;
    uc.add_code_hook(1, 0, |uc, at, _| step(uc, at as u32)).ok()?;
    uc.add_mem_hook(HookType::MEM_READ_UNMAPPED | HookType::MEM_WRITE_UNMAPPED, 1, 0, |uc, _, at, size, _| {
        let fill = uc.get_data().fill;
        // Around the end of memory the emulator goes on for ever.
        if at as u32 >= LAST {
            return false;
        }
        for p in [at as u32 & !(PAGE - 1), (at as u32).wrapping_add(size as u32 - 1) & !(PAGE - 1)] {
            if uc.get_data().lazy.len() < 64 && uc.mem_map(u64::from(p), u64::from(PAGE), Prot::ALL).is_ok() {
                let _ = uc.mem_write(u64::from(p), &fill.page(p));
                uc.get_data_mut().lazy.insert(p);
            }
        }
        uc.get_data().lazy.len() < 64
    })
    .ok()?;
    let start = uc.context_init().ok()?;
    Some((uc, start))
}

thread_local! {
    /// One for each thread, never closed: closing one frees what any other thread's fault may just
    /// be going through (on Windows each emulator handles the whole process's faults).
    static HELD: std::cell::RefCell<Option<std::mem::ManuallyDrop<Held>>> = const { std::cell::RefCell::new(None) };
}

fn run(
    known: &Arc<Known>,
    (entry, start, again): (u32, u32, bool),
    own: Vec<Range<u32>>,
    (fill, puts): (Fill, &[Put]),
    before: Option<Vec<Called>>,
) -> Option<Outcome> {
    let state = State {
        own,
        itself: (entry, start),
        again,
        split: known.clone(),
        before,
        calls: Vec::new(),
        code: HashMap::new(),
        fill,
        lazy: BTreeSet::new(),
        over: false,
        wrong: None,
        steps: 0,
        from: HashMap::new(),
        edges: BTreeMap::new(),
        tables: BTreeSet::new(),
        bare: TOP,
        top: None,
        tiny: BTreeSet::new(),
    };
    HELD.with(|h| {
        let mut h = h.borrow_mut();
        let (uc, start_registers) = &mut **match &mut *h {
            Some(held) => {
                *held.0.get_data_mut() = state;
                held
            }
            none => none.insert(std::mem::ManuallyDrop::new(held_new(state)?)),
        };
        for r in uc.mem_regions().ok()? {
            uc.mem_unmap(r.begin, r.end - r.begin + 1).ok()?;
        }
        uc.ctl_flush_tb().ok()?;
        uc.context_restore(start_registers).ok()?;
        ran(uc, known, (entry, start), (fill, puts))
    })
}

fn ran(uc: &mut Emulator<'static>, known: &Arc<Known>, (entry, start): (u32, u32), (fill, puts): (Fill, &[Put])) -> Option<Outcome> {
    let t = fill.trial;
    let up = |n: u32| n.next_multiple_of(PAGE);
    let mut watched = Vec::new();
    for (va, size, bytes, writable) in &known.sections {
        uc.mem_map(u64::from(*va), u64::from(up(*size)), Prot::ALL).ok()?;
        uc.mem_write(u64::from(*va), bytes).ok()?;
        if *writable {
            // What starts as nothing holds something by the time most functions run.
            let from = if t.is_multiple_of(3) { *va + up(bytes.len() as u32) } else { *va };
            for p in (from..*va + up(*size)).step_by(PAGE as usize).filter(|_| t > 0) {
                uc.mem_write(u64::from(p), &fill.page(p)).ok()?;
            }
            watched.extend((*va..*va + up(*size)).step_by(PAGE as usize));
        }
    }
    for slot in &known.imports {
        uc.mem_write(u64::from(*slot), &slot.to_le_bytes()).ok()?;
    }
    uc.mem_map(u64::from(known.made.0), u64::from(up(known.made.1.len() as u32)), Prot::ALL).ok()?;
    uc.mem_write(u64::from(known.made.0), &known.made.1).ok()?;
    uc.mem_map(u64::from(SCRATCH), u64::from(SIZE), Prot::ALL).ok()?;
    for p in (SCRATCH..SCRATCH + SIZE).step_by(PAGE as usize) {
        uc.mem_write(u64::from(p), &fill.page(p)).ok()?;
        watched.push(p);
    }
    uc.mem_map(u64::from(STACK.start), u64::from(STACK.end - STACK.start), Prot::ALL).ok()?;
    // A local nobody set reads the same wherever it is.
    let unset = unset(t);
    uc.mem_write(u64::from(STACK.start), &unset.to_le_bytes().repeat((TOP - STACK.start) as usize / 4)).ok()?;
    uc.mem_map(u64::from(END), u64::from(PAGE), Prot::ALL).ok()?;
    let mut stub = vec![0xd9, 0x05];
    stub.extend(HOLD.to_le_bytes());
    stub.extend([0xff, 0x25]);
    stub.extend((HOLD + 4).to_le_bytes());
    uc.mem_write(u64::from(STUB), &stub).ok()?;
    let argument = |k: u32| {
        let r = mix(k ^ (t + 1).wrapping_mul(0x51ab_3377));
        match (r % 8, t % 3) {
            (0..=4, 0) | (0..=2, _) => SCRATCH + SIZE / 4 + SIZE / 64 * k,
            (5, _) => ((r >> 8) % 100) as f32 as u32,
            (_, 1) => (((r >> 8) % 401) as f32 / 4.0 - 50.0).to_bits(),
            _ => (r >> 8) % (4 << t.min(8)),
        }
    };
    uc.mem_write(u64::from(TOP), &END.to_le_bytes()).ok()?;
    for k in 0..24 {
        uc.mem_write(u64::from(TOP + 4 * (k + 1)), &argument(k).to_le_bytes()).ok()?;
    }
    let mine = SCRATCH + SIZE / 4;
    for (k, r) in [X::ECX, X::EDX, X::EAX, X::EBX, X::ESI, X::EDI, X::EBP].into_iter().enumerate() {
        uc.reg_write(r, u64::from(if k == 0 { mine } else { argument(32 + k as u32) })).ok()?;
    }
    if let Some(p) = known.protos.get(&entry).filter(|p| p.chosen != 0) {
        // The same in the original's registers, and first on the stack of what's made.
        let own = p.chosen_registers();
        for (k, r) in own.iter().enumerate() {
            let v = argument(24 + k as u32);
            if start == entry {
                uc.reg_write(number(*r)?, u64::from(v)).ok()?;
            } else {
                uc.mem_write(u64::from(TOP + 4 * (k as u32 + 1)), &v.to_le_bytes()).ok()?;
            }
        }
        for k in (0..16).filter(|_| start != entry) {
            uc.mem_write(u64::from(TOP + 4 * (own.len() as u32 + k + 1)), &argument(k).to_le_bytes()).ok()?;
        }
    }
    for (at, bytes, what) in puts.iter().filter(|p| p.0 < LAST) {
        // Where nothing is yet there's what the first look would have put there.
        for p in [at & !(PAGE - 1), at.wrapping_add(bytes - 1) & !(PAGE - 1)] {
            if uc.mem_read_as_vec(u64::from(p), 1).is_err() && uc.mem_map(u64::from(p), u64::from(PAGE), Prot::ALL).is_ok() {
                uc.mem_write(u64::from(p), &fill.page(p)).ok()?;
                uc.get_data_mut().lazy.insert(p);
            }
        }
        uc.mem_write(u64::from(*at), &what.to_le_bytes()[..*bytes as usize]).ok()?;
    }
    uc.reg_write(X::ESP, u64::from(TOP)).ok()?;
    let saved = |uc: &Emulator<'_>| [Register::EBX, Register::ESI, Register::EDI, Register::EBP].map(|r| register(uc, r));
    let kept = saved(uc);
    let ran = uc.emu_start(u64::from(start), u64::from(END), 0, STEPS);
    let at = uc.reg_read(X::EIP).unwrap_or(0) as u32;
    let d = uc.get_data_mut();
    let tiny = std::mem::take(&mut d.tiny);
    let code = d.code.keys().copied().collect();
    let (over, steps, calls, wrong, edges) = (d.over, d.steps, std::mem::take(&mut d.calls), d.wrong.take(), std::mem::take(&mut d.edges));
    let tables = std::mem::take(&mut d.tables);
    watched.extend(d.lazy.iter().copied().filter(|p| *p != 0));
    let pages = watched.into_iter().filter_map(|p| Some((p, uc.mem_read_as_vec(u64::from(p), PAGE as usize).ok()?))).collect();
    let mut st = [0u8; 10];
    let _ = uc.reg_read_long(X::ST0).map(|b| st.copy_from_slice(&b[..10.min(b.len())]));
    let now = saved(uc);
    Some(Outcome {
        finished: ran.is_ok() && (over && wrong.is_none() || at == END),
        stopped: format!("{ran:?} at {at:x} after {steps} steps"),
        wrong,
        calls,
        eax: register(uc, Register::EAX),
        edx: register(uc, Register::EDX),
        st0: extended(&st),
        fractions: (8 - (uc.reg_read(X::FPSW).unwrap_or(0) as u32 >> 11 & 7)) % 8,
        esp: register(uc, Register::ESP),
        kept: if over { [0; 4] } else { std::array::from_fn(|k| now[k] ^ kept[k]) },
        pages,
        edges,
        tables,
        tiny,
        code,
    })
}

fn extended(b: &[u8; 10]) -> f64 {
    let m = u64::from_le_bytes(b[..8].try_into().unwrap_or_default());
    let e = i32::from(u16::from_le_bytes([b[8], b[9]]) & 0x7fff);
    let v = m as f64 * 2f64.powi(e - 16383 - 63);
    if b[9] & 0x80 != 0 { -v } else { v }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Unknown,
    Same,
    /// Only something nobody can be sure counts wasn't the same.
    Doubt,
    Different,
}

/// Whether two numbers are the same thing in the two.
fn like(known: &Known, places: &mut BTreeMap<u32, u32>, a: u32, b: u32) -> bool {
    if a == b {
        return true;
    }
    if STACK.contains(&a) && STACK.contains(&b) {
        return *places.entry(a).or_insert(b) == b;
    }
    // A constant of the made object's own.
    let (from, bytes) = &known.made;
    let Some(new) = b.checked_sub(*from).and_then(|o| bytes.get(o as usize..)) else { return false };
    let old = known.sections.iter().find_map(|s| a.checked_sub(s.0).and_then(|o| s.2.get(o as usize..)).filter(|b| !b.is_empty()));
    let n = new.iter().position(|c| *c == 0).map_or(8, |n| n + 1).min(new.len());
    old.is_some_and(|o| o.get(..n) == Some(&new[..n]))
}

fn near(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits() || (a - b).abs() <= 1e-4 * a.abs().max(b.abs()).max(1e-3) || !a.is_finite() && !b.is_finite()
}

fn floats(a: u32, b: u32) -> bool {
    let (x, y) = (f64::from(f32::from_bits(a)), f64::from(f32::from_bits(b)));
    x.abs() > 1e-6 && x.abs() < 1e30 && near(x, y)
}

/// Run both, and say what's the first thing that isn't the same.
pub fn compare(s: &Split, known: &Arc<Known>, m: &Made) -> (Verdict, u32, String) {
    let Some(f) = s.program.functions.get(&m.entry) else { return (Verdict::Unknown, 0, String::new()) };
    let gives = s.shapes.protos.get(&m.entry).map_or(Gives::Nothing, |p| p.gives);
    let gives = if gives == Gives::Nothing && known.used.contains(&m.entry) { Gives::Int(4) } else { gives };
    let whole = f.entry..f.end;
    let first = s.program.instructions(f).iter().filter(|i| i.is_call_near() && i.near_branch32() == m.entry).count();
    let code = known.made.1.get((m.at - known.made.0) as usize..(m.object.end - known.made.0) as usize).unwrap_or_default();
    let second =
        Decoder::with_ip(32, code, u64::from(m.at), DecoderOptions::NONE).into_iter().filter(|i| i.is_call_near() && i.near_branch32() == m.at).count();
    let again = first != second;
    let (mut doubt, mut ran) = (None, 0);
    let mut tries: Vec<(u32, Vec<Put>)> = (0..TRIALS).map(|t| (t, Vec::new())).collect();
    let mut seen: BTreeMap<(u32, u32, usize), u32> = BTreeMap::new();
    let mut tried: BTreeMap<(u32, usize), u32> = BTreeMap::new();
    let mut reached: BTreeSet<u32> = BTreeSet::new();
    let mut turns: BTreeMap<u32, usize> = BTreeMap::new();
    let mut next = 0;
    while let Some((trial, puts)) = tries.get(next).cloned() {
        next += 1;
        let fill = Fill { trial };
        let Some(x) = run(known, (m.entry, m.entry, again), Vec::from([whole.clone()]), (fill, &puts), None) else { continue };
        let Some(y) = run(known, (m.entry, m.at, again), vec![m.at..m.object.end, m.object.start..m.at], (fill, &puts), Some(x.calls.clone())) else {
            continue;
        };
        // Again with fractions where some are read: an address read as one is next to nothing, and most
        // of what's done with that comes out the same. More may be read then.
        if !x.tiny.is_empty() && puts.len() < 40 && *turns.entry(trial).and_modify(|n| *n += 1).or_insert(1usize) <= 3 {
            const SOME: [f32; 12] = [0.25, 0.5, 1.0, 1.5, 2.0, 3.0, -0.5, -1.0, 10.0, 0.1, 40.0, 0.75];
            let new = x.tiny.iter().filter(|a| !puts.iter().any(|p| p.0 == **a)).take(24);
            let more: Vec<Put> = new.map(|a| (*a, 4, SOME[mix(a ^ trial.wrapping_mul(0x9e37_79b9)) as usize % SOME.len()].to_bits())).collect();
            if !more.is_empty() {
                tries.push((trial, puts.iter().copied().chain(more).collect()));
            }
        }
        // Again with each thing compared just what it's held against, from two different starts.
        for (at, put) in &x.edges {
            // With others already so, it's another matter.
            let n = seen.entry((at.0, at.1, puts.len().min(2))).or_default();
            let all = tried.entry((at.0, puts.len().min(2))).or_default();
            if *n < 2 && (*all < EACH || x.tables.contains(&at.0)) && tries.len() < RUNS && !puts.contains(put) {
                *n += 1;
                *all += 1;
                tries.push((trial, puts.iter().copied().chain([*put]).collect()));
            }
        }
        let mut places = BTreeMap::new();
        let list = |c: &[Called]| -> String {
            let one = |c: &Called| format!("{:x}({})", c.to, c.given.iter().map(|g| format!("{g:x}")).collect::<Vec<_>>().join(","));
            c.iter().map(one).collect::<Vec<_>>().join(" ")
        };
        let calls = if std::env::var_os("CALLS").is_some() { format!("\n  was  {}\n  made {}", list(&x.calls), list(&y.calls)) } else { String::new() };
        let bad = |w: String| (Verdict::Different, trial, format!("trial {trial}: {w}{calls}"));
        // What's called, and with what, as far as both got.
        for (k, (a, b)) in x.calls.iter().zip(&y.calls).enumerate() {
            for (n, (p, q)) in a.given.iter().zip(&b.given).enumerate() {
                // What the last call left in a register is nobody's argument.
                let left = [LEFT, LEFT & 0xff, LEFT & 0xffff].contains(p) || p >> 8 == LEFT >> 8;
                // What's above a small argument is whatever was there.
                let (p, q) = (*p, *q);
                if STACK.contains(&p) && STACK.contains(&q) {
                    let unset = unset(trial);
                    let same = a.behind[n]
                        .iter()
                        .zip(&b.behind[n])
                        .all(|(x, y)| x == y || floats(*x, *y) || STACK.contains(x) && STACK.contains(y) || like(known, &mut BTreeMap::new(), *x, *y));
                    if like(known, &mut places, p, q) || same {
                        // What's there and wasn't put there here may be left from something else.
                        if !same && a.behind[n].iter().zip(&b.behind[n]).any(|(x, y)| x != y && *x != unset && *y == unset) {
                            doubt.get_or_insert(format!("call {k} of {:x}: what argument {n} is the address of isn't set", a.to));
                        }
                        places.insert(p, q);
                        continue;
                    }
                }
                let (p, q) = (&p, &q);
                let small = known.sizes.get(&(a.to, n as u32)).filter(|_| (n as u32) < a.how.words).map_or(u32::MAX, |b| (1 << (8 * b)) - 1);
                if !left && *p & small != *q & small && !like(known, &mut places, *p, *q) {
                    let what = format!("call {k} of {:x}: argument {n} is {q:x} for {p:x}", a.to);
                    if floats(*p, *q) {
                        doubt.get_or_insert(what);
                    } else {
                        return bad(what);
                    }
                }
            }
            if a.how.loose && !like(known, &mut places, a.ecx, b.ecx) {
                doubt.get_or_insert(format!("call {k} of {:x}: ecx is {:x} for {:x}", a.to, b.ecx, a.ecx));
            }
        }
        if !x.finished {
            // It went astray on numbers it can't have; the other one may do so somewhere else.
            continue;
        }
        if let Some(w) = y.wrong {
            return bad(w);
        }
        if !y.finished {
            return bad(format!("{} for {}", y.stopped, x.stopped));
        }
        ran += 1;
        reached.extend(x.code.iter().filter(|a| whole.contains(a)));
        if x.calls.len() != y.calls.len() {
            return bad(format!("{} calls for {}", y.calls.len(), x.calls.len()));
        }
        let over = x.calls.last().is_some_and(|c| c.how.ends) || x.calls.len() > 400;
        if !over && x.esp != y.esp || x.kept != [0; 4] && x.kept != y.kept || x.kept == [0; 4] && y.kept != [0; 4] {
            return bad(format!("the stack or a register isn't put back: {:x} for {:x}, {:x?} for {:x?}", y.esp, x.esp, y.kept, x.kept));
        }
        // What works on numbers there takes them off, which isn't done here.
        let takes = x.calls.iter().any(|c| known.protos.get(&c.to).is_some_and(|p| p.floats > 0));
        if !over && !takes && x.fractions != y.fractions {
            return bad(format!("{} fractions are left for {}", y.fractions, x.fractions));
        }
        for (p, a) in &x.pages {
            let other = fill.page(*p);
            let b = y.pages.get(p).unwrap_or(&other);
            for (o, (a, b)) in a.as_chunks::<4>().0.iter().zip(b.as_chunks::<4>().0).enumerate() {
                let (a, b) = (u32::from_le_bytes(*a), u32::from_le_bytes(*b));
                if !like(known, &mut places, a, b) {
                    let what = format!("memory at {:x} is {b:x} for {a:x}", p + 4 * o as u32);
                    if floats(a, b) {
                        doubt.get_or_insert(what);
                    } else {
                        return bad(what);
                    }
                }
            }
        }
        if let Some((p, b)) = y.pages.iter().find(|(p, b)| !x.pages.contains_key(p) && **b != fill.page(**p)) {
            let o = b.iter().zip(fill.page(*p)).position(|(a, b)| *a != b).unwrap_or(0);
            return bad(format!("memory at {:x} is written", p + o as u32));
        }
        let mask = match gives {
            Gives::Int(1) => 0xff,
            Gives::Int(2) => 0xffff,
            Gives::Int(_) | Gives::Long => u32::MAX,
            _ => 0,
        };
        if !over {
            if (x.eax ^ y.eax) & mask != 0 && !like(known, &mut places, x.eax, y.eax) {
                return bad(format!("gives {:x} for {:x}", y.eax & mask, x.eax & mask));
            }
            if gives == Gives::Long && x.edx != y.edx {
                return bad(format!("gives {:x}:{:x} for {:x}:{:x}", y.edx, y.eax, x.edx, x.eax));
            }
            if gives == Gives::Float && !near(x.st0, y.st0) {
                return bad(format!("gives {} for {}", y.st0, x.st0));
            }
            if gives == Gives::Float && (x.st0 as f32).to_bits() != (y.st0 as f32).to_bits() {
                doubt.get_or_insert(format!("gives {} for {}: it rounds elsewhere", y.st0, x.st0));
            }
        }
    }
    let all = s.program.instructions(f).len();
    if ran > 0 && 100 * reached.len() < ENOUGH * all {
        doubt.get_or_insert(format!("only {} of its {all} instructions were reached", reached.len()));
    }
    match doubt {
        Some(w) => (Verdict::Doubt, ran, w),
        None if ran == 0 => (Verdict::Unknown, 0, String::new()),
        None => (Verdict::Same, ran, String::new()),
    }
}

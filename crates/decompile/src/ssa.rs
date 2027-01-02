//! P-code with its values linked: every operation points at the operations its inputs come from,
//! whatever register or stack slot carried them. Nothing else is changed: each operation keeps
//! the instruction it's from, and the order of loads, stores and calls is the program's.
//!
//! Ghidra's P-code is adapted in three places only, each a kind of its own here: repeated string
//! instructions (one operation in place of a loop inside an instruction), calls (with their
//! arguments and what they give back) and stack slots (places like registers, unless something
//! takes their address).

use crate::facts::{self, Helper};
use crate::guard::{Act, Guard, Place};
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode, evaluate, signed};
use crate::program::{Function, Program, table_of};
use crate::shape::{Convention, Gives, Proto, Shape, Shapes, Target, call_target};
use crate::weave::Weave;
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub type Id = u32;

/// A place a value lives between operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Loc {
    /// A register, by its offset in SLEIGH's register space.
    Reg(u32),
    /// A stack slot, by its distance from the return address; four and up are arguments.
    Slot(i32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Text {
    /// `rep stos`: to, value, how many bytes.
    Fill,
    /// `rep movs`: to, from, how many bytes.
    Copy,
    /// `repne scasb` and the arithmetic after it.
    Length,
    /// `repe cmps`: left, right, how many bytes, and those again for a string that's known; whether
    /// they're the same.
    Compare,
    /// `strcmp`: left and right; its result.
    Order,
    /// `strcpy`: to and from.
    Put,
    /// `strcat`: to and from.
    Join,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Const(u64),
    /// What a place holds when the function is entered.
    Entry(Loc),
    Undef,
    /// What a variable has that nothing was put in.
    Unset,
    Phi,
    /// The address of a place on the stack.
    Stack(i32),
    Op(OpCode),
    /// The second input where the first holds, the third where it doesn't.
    Pick,
    /// Memory at the first input.
    Load,
    /// To the first input, the second.
    Store,
    Text(Text),
    /// A mathematical function done by the processor.
    Math(&'static str),
    /// The callee, then its arguments: `ecx`, `edx`, those on the floating-point stack, the
    /// stack's in order.
    Call(Box<Callee>),
    /// The number of the newest object with a destructor is stored: so many as this are there.
    State(i32),
    /// Instructions written by hand, as [`crate::asm::line`] gives them; the input is the lowest
    /// place on the stack they use.
    Assembly(Vec<String>),
    /// The object that a state looks after begins, or ends.
    Mark(usize, bool),
    /// What a call left in a register.
    Gave(Loc),
    /// Whether something was thrown in the `try` that begins here.
    Caught,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Callee {
    pub target: Target,
    pub proto: Proto,
    /// The table slot's offset, when it's a virtual call: the callee is loaded from the table
    /// the object starts with.
    pub slot: Option<u32>,
    pub helper: Option<Helper>,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub kind: Kind,
    pub ins: Vec<Id>,
    pub size: u32,
    pub addr: u32,
    /// Its place in the order things were done.
    pub at: u32,
    pub block: u32,
}

#[derive(Debug, Clone)]
pub enum End {
    To(usize),
    If {
        cond: Id,
        yes: usize,
        no: usize,
    },
    Switch {
        value: Id,
        to: Vec<usize>,
    },
    Return {
        eax: Id,
        edx: Id,
        st0: Id,
    },
    /// A jump to another function, which returns for this one.
    Tail(Id),
    Stop,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub start: u32,
    pub code: std::ops::Range<usize>,
    pub preds: Vec<usize>,
    pub succs: Vec<usize>,
    /// Loads, stores and calls in order.
    pub effects: Vec<Id>,
    pub phis: Vec<Id>,
    pub end: End,
}

#[derive(Debug, Clone)]
pub struct Ssa {
    pub entry: u32,
    pub nodes: Vec<Node>,
    pub blocks: Vec<Block>,
    pub code: Vec<Instruction>,
    /// Parts of the stack something has the address of: start and end.
    pub objects: Vec<(i32, i32)>,
    /// The value each place holds at the end of each block.
    pub at_end: Vec<HashMap<Loc, Id>>,
    pub regs: Regs,
    /// Stores to `fs:[0]`: an exception frame is set up.
    pub guarded: bool,
    /// Zeros put in slots nothing reads. The compiler does this when it hands back an object
    /// that has a destructor.
    pub zeroed: BTreeSet<i32>,
    /// A comparison is an instruction of its own: a difference that's looked at was worked out.
    pub apart: bool,
    /// Fractions of this many bytes or more are worked on by functions, not by the processor; 0 when
    /// none are.
    pub soft: u32,
    /// See [`crate::abi::Abi::flags`].
    pub flags: bool,
    /// The stack pointer's value at the entry.
    pub top: i32,
    /// What's been put in each slot of a function with an exception frame.
    pub kept: BTreeMap<i32, Vec<Id>>,
    /// The object a `/GS` check guards: only one with an array of characters gets a check.
    pub buffer: Option<i32>,
    pub moved: Vec<Id>,
    /// See [`crate::program::Program::object`].
    pub object: bool,
    /// The same for a linked program of Visual C++'s ([`Program::visual`]).
    pub visual: bool,
    /// Sums of two numbers and something: which, the inner sum, and what was added to that.
    pub folds: Vec<(Id, Id, u64)>,
    /// They were looked at: from here on two sums stay two.
    pub parted: bool,
    /// Values that are known to have been variables in the source.
    pub variables: BTreeSet<Id>,
    /// The register each value was put in, where compilers have some for variables alone.
    pub held: BTreeMap<Id, u32>,
    /// Stores, by address, of what was in a register, for those compilers.
    pub put_from: BTreeSet<u32>,
    /// Values kept in an argument's own place on the stack, by which: the source set the argument.
    pub reset: Vec<(Id, i32)>,
    /// Without `code`: instructions that work out an address by themselves.
    pub sums: BTreeSet<u32>,
    /// Without `code`: each instruction's address and length.
    pub steps: std::sync::Arc<BTreeMap<u32, u32>>,
    /// Loads into a register for fractions, of one.
    pub real: BTreeSet<Id>,
    /// Instructions that keep the difference they work out.
    pub differences: BTreeSet<u32>,
    /// Values copied from register to register whole: that's how wide they are, whatever's looked at.
    pub whole: BTreeSet<Id>,
    /// Values that were made wider from so few of their bytes: nobody does that with a wider one.
    pub few: BTreeMap<Id, u32>,
    /// How far apart two bytes of the stack are in its places here: two for 16-bit code
    /// ([`crate::short`]).
    pub step: i32,
    /// For the same: instructions that load or store a fraction, and calls that did arithmetic.
    pub fractions: BTreeSet<u32>,
    /// What it gives back is turned round on every way out: how wide it was ([`turned_round`]), or 0.
    pub turned: u32,
    pub helped: BTreeSet<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct Regs {
    pub eax: u32,
    pub ecx: u32,
    pub edx: u32,
    pub ebx: u32,
    pub esi: u32,
    pub edi: u32,
    pub esp: u32,
    pub ebp: u32,
    pub st0: u32,
    pub fs: u32,
    pub status: u32,
}

const ST_STEP: u32 = 0x10;

impl Regs {
    pub fn new(l: &Lifter) -> Option<Self> {
        let g = |n: &str| l.register(n).map(|v| v.offset as u32);
        Some(Self {
            eax: g("EAX")?,
            ecx: g("ECX")?,
            edx: g("EDX")?,
            ebx: g("EBX")?,
            esi: g("ESI")?,
            edi: g("EDI")?,
            esp: g("ESP")?,
            ebp: g("EBP")?,
            st0: g("ST0")?,
            fs: g("FS_OFFSET")?,
            status: g("FPUStatusWord")?,
        })
    }

    /// The registers of a [`crate::shape::Proto::chosen`], in its parameters' order.
    pub fn chosen(self, proto: &Proto) -> impl Iterator<Item = u32> {
        use iced_x86::Register;
        proto.chosen_registers().into_iter().map(move |r| match r {
            Register::EAX => self.eax,
            Register::ECX => self.ecx,
            Register::EDX => self.edx,
            Register::EBX => self.ebx,
            Register::ESI => self.esi,
            _ => self.edi,
        })
    }

    /// The whole register a piece belongs to, and how far into it the piece is.
    fn whole(&self, v: &Varnode) -> (Loc, u32, u32) {
        let o = v.offset as u32;
        if o < 0x20 {
            return (Loc::Reg(o & !3), o & 3, 4);
        }
        let k = o.wrapping_sub(self.st0);
        if k < 8 * ST_STEP {
            return (Loc::Reg(self.st0 + k / ST_STEP * ST_STEP), k % ST_STEP, 10);
        }
        (Loc::Reg(o), 0, v.size)
    }

    pub fn st(&self, n: u32) -> Loc {
        Loc::Reg(self.st0 + n * ST_STEP)
    }
}

/// The registers for fractions a function uses, each as wide as the widest thing done with it.
type Wide = std::rc::Rc<BTreeMap<u32, u32>>;

/// Those of SSE2, which come after everything else a function of 32 bits has.
fn wide_registers(lifter: &Lifter, lifted: &[Vec<Op>]) -> Wide {
    let mut out: BTreeMap<u32, u32> = BTreeMap::new();
    let (Some(a), Some(b)) = (lifter.register("XMM0"), lifter.register("XMM7")) else { return Wide::default() };
    let mut spans: Vec<(u32, u32)> = lifted
        .iter()
        .flatten()
        .flat_map(|o| o.ins.iter().chain(&o.out))
        .filter(|v| v.space == Space::Register && (a.offset..b.offset + 16).contains(&v.offset))
        .map(|v| (v.offset as u32, v.size))
        .collect();
    spans.sort_unstable();
    for (at, n) in spans {
        match out.iter_mut().next_back().filter(|(b, m)| at < **b + **m) {
            Some((b, m)) => *m = (*m).max(at + n - *b),
            None => _ = out.insert(at, n),
        }
    }
    out.into()
}

struct Build<'a> {
    p: &'a Program,
    sse: Wide,
    f: &'a Function,
    shapes: &'a Shapes,
    shape: &'a Shape,
    lifted: &'a [Vec<Op>],
    weave: Weave,
    /// The stack's addresses that are used for something besides a load or a store.
    escapes: BTreeSet<i32>,
    /// Places only compared with, as pointers into an object are with where it ends.
    ends: BTreeSet<i32>,
    touched: BTreeMap<i32, u32>,
    looked_at: BTreeSet<i32>,
    stored: BTreeSet<i32>,
    /// The words put on the stack, and what each was.
    words: Vec<(i32, Id)>,
    /// Places in the frame named by how far they are from its register.
    framed: BTreeSet<i32>,
    /// Where the number a `/GS` check looks at is ([`Program::check`]).
    check: Option<i32>,
    /// Where room is made for an object passed by value.
    passes: crate::passed::Rooms,
    /// Structures of the function's own that are only copied: where, and how many bytes.
    copied: BTreeMap<i32, i32>,
    guard: Option<&'a Guard>,
}

impl std::ops::Deref for Build<'_> {
    type Target = Weave;

    fn deref(&self) -> &Weave {
        &self.weave
    }
}

impl std::ops::DerefMut for Build<'_> {
    fn deref_mut(&mut self) -> &mut Weave {
        &mut self.weave
    }
}

/// How many bytes a register has, by its place in SLEIGH's register space.
fn width(regs: &Regs, r: u32) -> u32 {
    match r {
        r if r < 0x20 => 4,
        r if r.wrapping_sub(regs.st0) < 8 * ST_STEP => 10,
        r if r == regs.fs => 4,
        r if (regs.status & !0xf..regs.st0).contains(&r) => 2,
        _ => 1,
    }
}

/// Build a function's linked P-code.
/// A function that gives back whether what one written into it gives is nothing: each way out turns
/// that round, also where it's a constant. The instructions that do, and how wide that is.
fn turned_round(code: &[Instruction]) -> (BTreeSet<u32>, u32) {
    let mut out = BTreeSet::new();
    let mut any = 0;
    for (k, _) in code.iter().enumerate().filter(|(_, i)| i.flow_control() == FlowControl::Return) {
        let ends = |i: &Instruction| match i.mnemonic() {
            Mnemonic::Pop => true,
            Mnemonic::Add => i.op0_register() == Register::ESP,
            _ => false,
        };
        let Some(last) = (0..k).rev().find(|j| !ends(&code[*j])) else { return Default::default() };
        let is = |j: usize, m: Mnemonic, a: Register, b: Register| {
            let i = &code[j];
            i.mnemonic() == m && i.op0_register() == a && (i.op_count() < 2 || i.op_count() == 2 && i.op1_register() == b)
        };
        if last < 4
            || !is(last, Mnemonic::Mov, Register::AL, Register::CL)
            || !is(last - 1, Mnemonic::Sete, Register::CL, Register::None)
            || !is(last - 2, Mnemonic::Test, Register::AL, Register::AL)
        {
            return Default::default();
        }
        let Some(clear) = (last - 4..last - 2).rev().find(|j| is(*j, Mnemonic::Xor, Register::ECX, Register::ECX)) else { return Default::default() };
        let set = (last - 4..last - 2).find(|j| {
            code[*j].op0_register().full_register32() == Register::EAX
                && (crate::shape::clears(&code[*j])
                    || code[*j].mnemonic() == Mnemonic::Mov && matches!(code[*j].op1_kind(), OpKind::Immediate8 | OpKind::Immediate32))
        });
        any = any.max(set.map_or(0, |j| if code[j].op0_register() == Register::EAX { 4 } else { 1 }));
        out.extend([clear, last - 2, last - 1, last].map(|j| code[j].ip32()));
    }
    // One that isn't known beforehand could be turned round anywhere.
    if any > 0 { (out, any) } else { Default::default() }
}

pub fn build(p: &Program, f: &Function, shapes: &Shapes, lifter: &Lifter, guard: Option<&Guard>) -> Option<Ssa> {
    let shape = shapes.shapes.get(&f.entry)?;
    let regs = Regs::new(lifter)?;
    let code = p.instructions(f);
    let mut lifted = Vec::new();
    let (turned, inner) = if p.visual && !p.object { turned_round(&code) } else { Default::default() };
    for i in &code {
        if turned.contains(&i.ip32()) {
            lifted.push(Default::default());
            continue;
        }
        let bytes = p.image.from(i.ip32()).unwrap_or(&[]);
        lifted.push(lifter.lift(bytes, i.ip()).map(|l| l.0).unwrap_or_default());
    }
    let blocks = blocks(p, f, &code);
    let sse = if p.object { wide_registers(lifter, &lifted) } else { Wide::default() };
    if blocks.is_empty() {
        return None;
    }
    // Once to see which slots have their address taken, and again with those left in memory.
    let mut objects = Vec::new();
    let mut wide = BTreeSet::new();
    let mut late = BTreeSet::new();
    for round in 0..4 {
        let s = Ssa {
            entry: f.entry,
            nodes: Vec::new(),
            blocks: blocks.clone(),
            code: code.clone(),
            objects: objects.clone(),
            at_end: vec![HashMap::new(); blocks.len()],
            regs,
            guarded: false,
            zeroed: BTreeSet::new(),
            apart: false,
            flags: false,
            top: 0,
            kept: BTreeMap::new(),
            buffer: None,
            moved: Vec::new(),
            object: p.object,
            visual: p.visual,
            folds: Vec::new(),
            parted: false,
            variables: BTreeSet::new(),
            held: BTreeMap::new(),
            put_from: BTreeSet::new(),
            reset: Vec::new(),
            sums: BTreeSet::new(),
            steps: std::sync::Arc::default(),
            real: BTreeSet::new(),
            differences: BTreeSet::new(),
            whole: BTreeSet::new(),
            few: BTreeMap::new(),
            step: 1,
            fractions: BTreeSet::new(),
            soft: 0,
            helped: BTreeSet::new(),
            turned: inner,
        };
        let mut b = Build {
            p,
            f,
            shapes,
            shape,
            lifted: &lifted,
            weave: Weave::new(s, wide.clone(), {
                let sse = Wide::clone(&sse);
                Box::new(move |regs: &Regs, r: u32| sse.get(&r).copied().unwrap_or_else(|| width(regs, r)))
            }),
            sse: Wide::clone(&sse),
            escapes: BTreeSet::new(),
            ends: BTreeSet::new(),
            touched: BTreeMap::new(),
            looked_at: BTreeSet::new(),
            stored: BTreeSet::new(),
            words: Vec::new(),
            framed: BTreeSet::new(),
            check: None,
            copied: if p.visual && !p.object { crate::reach::copied(&code, shape) } else { BTreeMap::new() },
            passes: if p.c || p.kept { crate::passed::Rooms::default() } else { crate::passed::Rooms::of(&code, shape, &blocks) },
            guard,
        };
        b.run();
        b.s.settle();
        b.later_states();
        late.extend(b.found_late());
        b.find_escapes();
        b.escapes.extend(&late);
        let next = b.extents();
        let more: BTreeSet<i32> = b.touched.iter().filter(|(_, n)| **n == 8).map(|(k, _)| *k).collect();
        if round == 3 || (next == objects && more == wide) {
            let looked_at = std::mem::take(&mut b.looked_at);
            b.s.zeroed.retain(|k| !looked_at.contains(k));
            let buffer = b.check.and_then(|c| next.iter().find(|o| o.1 == c)).map(|o| o.0);
            let mut s = b.weave.s;
            s.buffer = buffer;
            if !sse.is_empty()
                && let Some(abi) = crate::abi::abi("x86-visual")
            {
                crate::copies::join(&mut s, abi, &BTreeSet::new(), &BTreeSet::new());
            }
            if p.visual && !p.object {
                crate::idioms::strings(&mut s, &p.image);
                crate::copies::gather(&mut s);
                crate::idioms::unsigned(&mut s, &p.image);
            }
            crate::divide::undo(&mut s);
            if !p.kept {
                crate::idioms::find(&mut s);
            }
            if p.kept {
                s.part_returns();
            }
            // A source has nothing for a register of more than one number.
            let live = s.live();
            let wide = |id: &Id| live[*id as usize] && s.nodes[*id as usize].size > 10;
            if p.object && s.blocks.iter().flat_map(|b| &b.effects).any(|e| wide(e) || s.nodes[*e as usize].ins.iter().any(wide)) {
                return None;
            }
            return Some(s);
        }
        objects = next;
        wide = more;
    }
    None
}

/// A state that isn't known yet.
const LATER: i32 = i32::MIN;

/// The function's blocks in address order; only those reached from the entry.
fn blocks(p: &Program, f: &Function, code: &[Instruction]) -> Vec<Block> {
    let index: HashMap<u32, usize> = code.iter().enumerate().map(|(k, i)| (i.ip32(), k)).collect();
    let targets = |i: &Instruction| -> Vec<u32> {
        if let Some(c) = f.caught.get(&i.ip32()) {
            return vec![*c, i.next_ip32()];
        }
        match i.flow_control() {
            FlowControl::Return => f.onward.get(&i.ip32()).copied().into_iter().collect(),
            FlowControl::ConditionalBranch => vec![i.near_branch32(), i.next_ip32()],
            FlowControl::UnconditionalBranch => vec![i.near_branch32()],
            FlowControl::IndirectBranch => {
                table_of(i).map(|t| (0..f.tables.get(&t).copied().unwrap_or(0)).filter_map(|n| p.image.u32(t + 4 * n)).collect()).unwrap_or_default()
            }
            _ => Vec::new(),
        }
    };
    let ends = |i: &Instruction| {
        f.caught.contains_key(&i.ip32())
            || matches!(
                i.flow_control(),
                FlowControl::ConditionalBranch
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
                    | FlowControl::Return
                    | FlowControl::Interrupt
                    | FlowControl::Exception
            )
    };
    let mut leaders: BTreeSet<u32> = BTreeSet::from([f.entry]);
    for i in code {
        if ends(i) {
            leaders.extend(targets(i));
            leaders.insert(i.next_ip32());
        }
    }
    // What's reached.
    let mut seen = BTreeSet::new();
    let mut todo = vec![f.entry];
    let span = |l: u32| -> Option<(usize, usize)> {
        let a = *index.get(&l)?;
        let mut k = a;
        while k + 1 < code.len() && !ends(&code[k]) && !leaders.contains(&code[k + 1].ip32()) {
            k += 1;
        }
        Some((a, k + 1))
    };
    while let Some(l) = todo.pop() {
        let Some((_, e)) = span(l).filter(|_| seen.insert(l)) else { continue };
        let last = &code[e - 1];
        if ends(last) { todo.extend(targets(last)) } else { todo.push(last.next_ip32()) }
    }
    let list: Vec<u32> = seen.into_iter().collect();
    let number: HashMap<u32, usize> = list.iter().enumerate().map(|(k, l)| (*l, k)).collect();
    let mut out: Vec<Block> = list
        .iter()
        .filter_map(|l| {
            let (a, e) = span(*l)?;
            let last = &code[e - 1];
            let to = if ends(last) { targets(last) } else { vec![last.next_ip32()] };
            let succs = to.iter().filter_map(|t| number.get(t).copied()).collect();
            Some(Block { start: *l, code: a..e, preds: Vec::new(), succs, effects: Vec::new(), phis: Vec::new(), end: End::Stop })
        })
        .collect();
    for k in 0..out.len() {
        let mut once = HashSet::new();
        for s in out[k].succs.clone() {
            if once.insert(s) {
                out[s].preds.push(k);
            }
        }
    }
    out
}

impl Ssa {
    /// Read again from the address it was worked out from what the program did, where that address
    /// is used for more than reading and storing.
    pub fn unfold(&mut self) {
        self.parted = true;
        let live = self.live();
        let mut kept = BTreeSet::new();
        for (_, n) in self.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
            let memory = matches!(n.kind, Kind::Load | Kind::Store);
            kept.extend(n.ins.iter().skip(usize::from(memory)).map(|i| self.resolve(*i)));
        }
        for (new, a, c) in std::mem::take(&mut self.folds) {
            let (new, a) = (self.resolve(new), self.resolve(a));
            let whole = live[new as usize] && live[a as usize] && kept.contains(&a) && !kept.contains(&new);
            if whole
                && a != new
                && self.nodes[new as usize].kind == Kind::Op(OpCode::Int(IntOp::Add))
                && self.nodes[a as usize].kind == Kind::Op(OpCode::Int(IntOp::Add))
            {
                let k = self.number(c, self.nodes[new as usize].size, new);
                self.nodes[new as usize].ins = vec![a, k];
            }
        }
    }

    /// Whether an address on the stack is used that's in no object there.
    pub fn astray(&self) -> bool {
        let live = self.live();
        let known = |k: i32| self.objects.iter().any(|(a, b)| (*a..=*b).contains(&k));
        let out = |v: &Id| matches!(self.node(*v).kind, Kind::Stack(k) if !known(k));
        self.nodes.iter().enumerate().any(|(k, n)| live[k] && !matches!(n.kind, Kind::Call(_)) && n.ins.iter().any(out))
    }

    pub fn resolve(&self, mut id: Id) -> Id {
        while self.moved[id as usize] != id {
            id = self.moved[id as usize];
        }
        id
    }

    pub fn node(&self, id: Id) -> &Node {
        &self.nodes[self.resolve(id) as usize]
    }

    pub fn constant(&self, id: Id) -> Option<u64> {
        match self.node(id).kind {
            Kind::Const(c) => Some(c),
            _ => None,
        }
    }

    pub fn input(&self, n: &Node, k: usize) -> Option<&Node> {
        n.ins.get(k).map(|i| self.node(*i))
    }

    pub fn raw(&mut self, kind: Kind, ins: Vec<Id>, size: u32, addr: u32, block: u32) -> Id {
        let id = self.nodes.len() as Id;
        self.nodes.push(Node { kind, ins, size, addr, at: id, block });
        self.moved.push(id);
        id
    }

    pub fn number(&mut self, v: u64, size: u32, like: Id) -> Id {
        // A function that only goes round has nothing to be like.
        let (addr, block, at) = self.nodes.get(like as usize).map_or((self.entry, 0, 0), |n| (n.addr, n.block, n.at));
        let v = if size >= 8 { v } else { v & ((1u64 << (8 * size)) - 1) };
        let id = self.raw(Kind::Const(v), Vec::new(), size, addr, block);
        self.nodes[id as usize].at = at;
        id
    }

    /// An operation made from others, at the same place as `like`.
    pub fn derived(&mut self, op: OpCode, ins: Vec<Id>, size: u32, like: Id) -> Id {
        let (addr, block, at) = (self.nodes[like as usize].addr, self.nodes[like as usize].block, self.nodes[like as usize].at);
        let id = self.raw(Kind::Op(op), ins, size, addr, block);
        self.nodes[id as usize].at = at;
        self.simplify(id)
    }

    fn compares(&self, addr: u32) -> bool {
        // Without the instructions, a difference that's only looked at is taken for one.
        if self.code.is_empty() {
            return !self.apart && !self.differences.contains(&addr);
        }
        let k = self.code.partition_point(|i| i.ip32() < addr);
        self.code.get(k).is_some_and(|i| i.ip32() == addr && matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test))
    }

    /// An address the program worked out by itself, not as part of a load: `lea`, or `add` with
    /// a number.
    pub fn pointed(&self, id: Id) -> bool {
        let n = self.node(id);
        if self.code.is_empty() {
            return self.sums.contains(&n.addr) && n.kind == Kind::Op(OpCode::Int(IntOp::Add)) && n.ins.get(1).is_some_and(|c| self.constant(*c).is_some());
        }
        let k = self.code.partition_point(|i| i.ip32() < n.addr);
        let Some(i) = self.code.get(k).filter(|i| i.ip32() == n.addr) else { return false };
        match i.mnemonic() {
            Mnemonic::Lea => i.memory_index() == Register::None,
            Mnemonic::Inc | Mnemonic::Dec => i.op0_kind() == OpKind::Register,
            Mnemonic::Add | Mnemonic::Sub => i.op0_kind() == OpKind::Register && i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory,
            _ => false,
        }
    }

    /// Whether an instruction does nothing but put a number in a register, somewhere before the
    /// end of the block it's in or in a block before `b`: a statement of its own.
    pub fn put_early(&self, id: Id, b: u32) -> bool {
        let n = self.node(id);
        let k = self.code.partition_point(|i| i.ip32() < n.addr);
        let Some(i) = self.code.get(k).filter(|i| i.ip32() == n.addr) else { return false };
        let puts = match i.mnemonic() {
            Mnemonic::Mov => i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Immediate32,
            _ => crate::shape::clears(i),
        };
        let called = |b: usize| self.blocks[b].effects.iter().any(|e| self.node(*e).at > n.at && matches!(self.node(*e).kind, Kind::Call(_)));
        n.size == 4 && puts && (n.block != b || called(b as usize))
    }

    /// The same value by a simpler way, or `id` itself.
    pub fn simplify(&mut self, id: Id) -> Id {
        let id = self.resolve(id);
        for _ in 0..40 {
            let to = self.simpler(id).or_else(|| if self.flags { self.by_bits(id) } else { None }).map(|t| self.resolve(t));
            match to {
                Some(t) if t != id => {
                    self.moved[id as usize] = t;
                    return t;
                }
                Some(_) => {}
                None => break,
            }
        }
        id
    }

    /// The value one byte of a register was changed in, as a change of the whole of it: `or ah, 128`.
    fn byte_changed(&mut self, id: Id) -> Option<Id> {
        let size = self.nodes[id as usize].size;
        // Its parts from the lowest: each one's place and value.
        let (mut parts, mut todo, mut at) = (Vec::new(), vec![id], 0);
        while let Some(x) = todo.pop() {
            let n = self.node(x);
            if n.kind == Kind::Op(OpCode::Piece) {
                todo.extend([n.ins[0], n.ins[1]]);
            } else {
                parts.push((at, self.resolve(x)));
                at += n.size;
            }
        }
        let part = |s: &Self, x: Id| -> Option<(Id, u32)> {
            let n = s.node(x);
            (n.kind == Kind::Op(OpCode::Subpiece)).then_some(())?;
            Some((s.resolve(n.ins[0]), s.constant(n.ins[1])? as u32))
        };
        let (mut from, mut change) = (None, None);
        for (at, x) in parts {
            let n = self.node(x).clone();
            let own = match n.kind {
                Kind::Op(OpCode::Int(IntOp::Bitwise(o @ (BoolOp::And | BoolOp::Or | BoolOp::Xor)))) if change.is_none() => {
                    let c = self.constant(n.ins[1])?;
                    let ones = ((1u64 << (8 * n.size)) - 1) << (8 * at);
                    change = Some((o, if o == BoolOp::And { c << (8 * at) | !ones } else { c << (8 * at) }));
                    part(self, n.ins[0])?
                }
                // One byte cleared, or all of its bits set.
                Kind::Const(c) if change.is_none() && (c == 0 || c == (1u64 << (8 * n.size)) - 1) => {
                    let ones = ((1u64 << (8 * n.size)) - 1) << (8 * at);
                    change = Some(if c == 0 { (BoolOp::And, !ones) } else { (BoolOp::Or, ones) });
                    continue;
                }
                _ => part(self, x)?,
            };
            if own.1 != at || self.node(own.0).size != size || from.is_some_and(|f| f != own.0) {
                return None;
            }
            from = Some(own.0);
        }
        let (o, c) = change?;
        let c = self.number(c, size, id);
        Some(self.derived(OpCode::Int(IntOp::Bitwise(o)), vec![from?, c], size, id))
    }

    /// Whether both are the same address on the stack. Visual C++'s x86 code was measured without
    /// this, and keeps some such addresses in variables of their own.
    fn same_place(&self, a: Id, b: Id) -> bool {
        let (a, b) = (self.node(a), self.node(b));
        self.code.is_empty() && matches!(a.kind, Kind::Stack(_)) && a.kind == b.kind && a.size == b.size
    }

    /// One step: another node to use instead, `id` itself when it was changed in place, `None`
    /// when there's nothing to do.
    /// [`crate::short`]: two halves of a number looked at together.
    fn halves_together(&mut self, a: Id, b: Id, id: Id) -> Option<Id> {
        let part = |s: &Self, i: Id, at: u64| {
            let n = s.node(i);
            (n.kind == Kind::Op(OpCode::Subpiece) && s.constant(n.ins[1]) == Some(at) && s.node(n.ins[0]).size == 8 && n.size == 4).then(|| s.resolve(n.ins[0]))
        };
        let n = self.node(a).clone();
        if self.step == 1 || self.constant(b) != Some(0) || n.kind != Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Or))) {
            return None;
        }
        let (x, y) = (self.resolve(n.ins[0]), self.resolve(n.ins[1]));
        let whole = part(self, x, 0).filter(|w| part(self, y, 4) == Some(*w)).or_else(|| part(self, y, 0).filter(|w| part(self, x, 4) == Some(*w)))?;
        let zero = self.number(0, 8, id);
        self.nodes[id as usize].ins = vec![whole, zero];
        Some(id)
    }

    fn simpler(&mut self, id: Id) -> Option<Id> {
        let ins: Vec<Id> = self.nodes[id as usize].ins.iter().map(|i| self.resolve(*i)).collect();
        self.nodes[id as usize].ins.clone_from(&ins);
        let size = self.nodes[id as usize].size;
        let op = match self.nodes[id as usize].kind {
            Kind::Phi => {
                let mut other = ins.iter().copied().filter(|i| *i != id);
                let first = other.next()?;
                return other
                    .all(|o| o == first || self.same_place(o, first) || (self.constant(o).is_some() && self.constant(o) == self.constant(first)))
                    .then_some(first);
            }
            Kind::Op(op) => op,
            _ => return None,
        };
        let consts: Vec<Option<u64>> = ins.iter().map(|i| self.constant(*i)).collect();
        if !consts.is_empty() && consts.iter().all(Option::is_some) {
            let vals: Vec<u64> = consts.iter().flatten().copied().collect();
            let sizes: Vec<u32> = ins.iter().map(|i| self.nodes[*i as usize].size).collect();
            if let Some(v) = evaluate(op, &vals, &sizes, size) {
                return Some(self.number(v, size, id));
            }
        }
        let a = *ins.first()?;
        let b = ins.get(1).copied();
        let cb = consts.get(1).copied().flatten();
        let asize = self.nodes[a as usize].size;
        let akind = self.nodes[a as usize].kind.clone();
        let ains = self.nodes[a as usize].ins.clone();
        let sub = |s: &Self, k: usize| ains.get(k).map(|i| s.resolve(*i));
        use IntSign::{Signed, Unsigned};
        match op {
            // One variable put in another.
            OpCode::Copy if self.variables.contains(&id) => None,
            OpCode::Copy if asize == size => Some(a),
            OpCode::Int(IntOp::Extension(_)) if asize == size => Some(a),
            // An address is the same in a register of either width.
            OpCode::Int(IntOp::Extension(Signed))
                if size == 8
                    && let Kind::Stack(k) = akind =>
            {
                let new = self.stack(k, id);
                self.nodes[new as usize].size = 8;
                Some(new)
            }
            OpCode::Int(IntOp::Extension(k)) => match akind {
                Kind::Op(OpCode::Int(IntOp::Extension(j))) if j == k || j == Unsigned => {
                    Some(self.derived(OpCode::Int(IntOp::Extension(j)), vec![sub(self, 0)?], size, id))
                }
                _ => None,
            },
            OpCode::Float(FloatOp::FloatToFloat) => {
                if asize == size {
                    return Some(a);
                }
                match akind {
                    // Widened and rounded again.
                    Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) if self.flags && asize > size && self.node(self.nodes[a as usize].ins[0]).size == size => {
                        Some(self.resolve(self.nodes[a as usize].ins[0]))
                    }
                    // Widening and then going on is one step; so is giving back what was widened.
                    Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) => {
                        let x = sub(self, 0)?;
                        (self.nodes[x as usize].size <= asize).then(|| self.derived(op, vec![x], size, id))
                    }
                    _ => None,
                }
            }
            OpCode::Piece => {
                let b = b?;
                let bsize = self.nodes[b as usize].size;
                if consts[0] == Some(0) {
                    return Some(self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![b], size, id));
                }
                // A number worked on in its lowest byte alone.
                if self.step > 1
                    && bsize == 1
                    && let Kind::Op(OpCode::Subpiece) = &akind
                    && ains.get(1).and_then(|k| self.constant(*k)) == Some(1)
                    && let low = self.nodes[b as usize].clone()
                    && let Kind::Op(OpCode::Int(IntOp::Bitwise(o @ (BoolOp::And | BoolOp::Or | BoolOp::Xor)))) = low.kind
                    && let Some(c) = self.constant(low.ins[1])
                    && let part = self.node(low.ins[0]).clone()
                    && part.kind == Kind::Op(OpCode::Subpiece)
                    && self.constant(part.ins[1]) == Some(0)
                    && let whole = sub(self, 0)?
                    && self.resolve(part.ins[0]) == whole
                    && self.nodes[whole as usize].size == size
                {
                    let c = self.number(if o == BoolOp::And { c | !0xff } else { c }, size, id);
                    return Some(self.derived(OpCode::Int(IntOp::Bitwise(o)), vec![whole, c], size, id));
                }
                // `cdq`: the sign of a value above it.
                if let Kind::Op(OpCode::Subpiece) = &akind
                    && ains.get(1).and_then(|k| self.constant(*k)) == Some(u64::from(bsize))
                    && let wide = sub(self, 0)?
                    && let w = self.nodes[wide as usize].clone()
                    && w.kind == Kind::Op(OpCode::Int(IntOp::Extension(Signed)))
                    && self.resolve(w.ins[0]) == b
                {
                    return Some(if w.size == size { wide } else { self.derived(OpCode::Int(IntOp::Extension(Signed)), vec![b], size, id) });
                }
                // Two parts of one value put back together.
                if let (Kind::Op(OpCode::Subpiece), Kind::Op(OpCode::Subpiece)) = (&akind, &self.nodes[b as usize].kind) {
                    let (x, y) = (sub(self, 0)?, self.resolve(self.nodes[b as usize].ins[0]));
                    let (kx, ky) = (self.constant(*ains.get(1)?)?, self.constant(self.nodes[b as usize].ins[1])?);
                    if x == y && kx == ky + u64::from(bsize) {
                        return Some(if ky == 0 && self.nodes[x as usize].size == size { x } else { self.piece_of(x, ky as u32, size, id) });
                    }
                }
                if self.object && matches!(size, 2 | 4) { self.byte_changed(id) } else { None }
            }
            OpCode::Subpiece => {
                let k = cb? as u32;
                if k == 0 && size == asize {
                    return Some(a);
                }
                match akind {
                    Kind::Stack(at) if k == 0 && size == 4 => {
                        let new = self.stack(at, id);
                        self.nodes[new as usize].size = 4;
                        Some(new)
                    }
                    Kind::Op(OpCode::Piece) => {
                        let (hi, lo) = (sub(self, 0)?, sub(self, 1)?);
                        let ls = self.nodes[lo as usize].size;
                        if k + size <= ls {
                            return Some(self.piece_of(lo, k, size, id));
                        }
                        (k >= ls).then(|| self.piece_of(hi, k - ls, size, id))
                    }
                    Kind::Op(OpCode::Subpiece) => {
                        let j = self.constant(*ains.get(1)?)? as u32;
                        let x = sub(self, 0)?;
                        Some(self.piece_of(x, j + k, size, id))
                    }
                    Kind::Op(OpCode::Int(IntOp::Extension(sign))) => {
                        let x = sub(self, 0)?;
                        let xs = self.nodes[x as usize].size;
                        if k + size <= xs {
                            return Some(self.piece_of(x, k, size, id));
                        }
                        if k == 0 {
                            return Some(self.derived(OpCode::Int(IntOp::Extension(sign)), vec![x], size, id));
                        }
                        (sign == Unsigned && k >= xs).then(|| self.number(0, size, id))
                    }
                    // What a call gave is the whole number.
                    Kind::Op(_) if self.helped.contains(&self.nodes[a as usize].addr) && asize == 8 => None,
                    Kind::Op(OpCode::Int(o @ (IntOp::Add | IntOp::Subtract | IntOp::Multiply | IntOp::Negate | IntOp::Bitwise(_))))
                        if k == 0
                            && (asize == 8 || matches!(o, IntOp::Bitwise(_)))
                            // A product of two widened numbers was made for its upper half too.
                            && !(o == IntOp::Multiply
                                && self.flags
                                && ains.iter().all(|x| matches!(self.node(*x).kind, Kind::Op(OpCode::Int(IntOp::Extension(_)))))) =>
                    {
                        let parts: Vec<Id> = ains.iter().map(|x| self.piece_of(self.resolve(*x), 0, size, id)).collect();
                        Some(self.derived(OpCode::Int(o), parts, size, id))
                    }
                    // A whole-number division of widened numbers is one of the numbers themselves.
                    Kind::Op(OpCode::Int(o @ (IntOp::Divide(s) | IntOp::Remainder(s)))) if k == 0 && asize == 8 && size == 4 => {
                        let mut parts = Vec::new();
                        for x in &ains {
                            let x = self.resolve(*x);
                            let n = self.nodes[x as usize].clone();
                            let part = match n.kind {
                                Kind::Op(OpCode::Int(IntOp::Extension(t)))
                                    if (t == s || t == Unsigned && s == Unsigned) && self.nodes[self.resolve(n.ins[0]) as usize].size == 4 =>
                                {
                                    self.resolve(n.ins[0])
                                }
                                Kind::Const(c) if (s == Signed && signed(c, 8) == signed(c, 4)) || (s == Unsigned && c <= u64::from(u32::MAX)) => {
                                    self.number(c, 4, id)
                                }
                                _ => return None,
                            };
                            parts.push(part);
                        }
                        Some(self.derived(OpCode::Int(o), parts, 4, id))
                    }

                    _ => None,
                }
            }
            OpCode::Bool(BoolOp::Negate) => match akind {
                Kind::Op(OpCode::Bool(BoolOp::Negate)) => sub(self, 0),
                Kind::Op(OpCode::Int(IntOp::Equal)) => Some(self.derived(OpCode::Int(IntOp::NotEqual), ains, 1, id)),
                Kind::Op(OpCode::Int(IntOp::NotEqual)) => Some(self.derived(OpCode::Int(IntOp::Equal), ains, 1, id)),
                _ => None,
            },
            OpCode::Bool(o @ (BoolOp::And | BoolOp::Or)) => self.both(o, a, b?, id),
            OpCode::Int(o @ (IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(Signed) | IntOp::LessThanOrEqual(Signed)))
                if let Some((o, x, not)) = self.ordered(o, &ins, &consts) =>
            {
                let new = self.derived(OpCode::Float(o), x, 1, id);
                Some(if not { self.derived(OpCode::Bool(BoolOp::Negate), vec![new], 1, id) } else { new })
            }
            // Its sign alone says whether it's less than nothing.
            OpCode::Int(IntOp::ShiftRight(IntSign::Unsigned))
                if cb == Some(u64::from(self.node(a).size) * 8 - 1)
                    && let Some((o, x, not)) = self.ordered(IntOp::LessThan(Signed), &[a, a], &[None, Some(0)]) =>
            {
                let size = self.node(id).size;
                let new = self.derived(OpCode::Float(o), x, 1, id);
                let new = if not { self.derived(OpCode::Bool(BoolOp::Negate), vec![new], 1, id) } else { new };
                Some(self.derived(OpCode::Int(IntOp::Extension(IntSign::Unsigned)), vec![new], size, id))
            }
            OpCode::Int(IntOp::Equal | IntOp::NotEqual) if let Some(x) = self.halves_together(a, b?, id) => Some(x),
            OpCode::Int(IntOp::Equal | IntOp::NotEqual) => self.equality(op == OpCode::Int(IntOp::Equal), a, b?, cb, id),
            OpCode::Int(IntOp::LessThan(Signed)) if cb == Some(0) => {
                // The sign of a comparison's difference, kept as it is: `js` after `cmp`.
                None
            }
            // `not` after `neg`: one less.
            OpCode::Int(IntOp::Bitwise(BoolOp::Negate)) if !self.code.is_empty() => match akind {
                Kind::Op(OpCode::Int(IntOp::Negate)) => {
                    let less = self.number(u64::MAX, size, id);
                    Some(self.derived(OpCode::Int(IntOp::Add), vec![sub(self, 0)?, less], size, id))
                }
                _ => None,
            },
            OpCode::Int(IntOp::Add) => {
                let b = b?;
                if cb == Some(0) {
                    return Some(a);
                }
                if consts[0].is_some() && cb.is_none() {
                    self.nodes[id as usize].ins = vec![b, a];
                    return Some(id);
                }
                if let (Kind::Stack(k), Some(c)) = (&akind, cb) {
                    let k = k.wrapping_add(self.step.wrapping_mul(signed(c, size) as i32));
                    return Some(self.stack(k, id));
                }
                // A place in an array on the stack: how far in is part of where it starts.
                if let (Kind::Op(OpCode::Int(IntOp::Add)), Some(c), true) = (&akind, cb, self.apart || self.step > 1) {
                    let (x, y) = (sub(self, 0)?, sub(self, 1)?);
                    for (at, by) in [(x, y), (y, x)] {
                        if let Kind::Stack(k) = self.node(at).kind {
                            let new = self.stack(k.wrapping_add(self.step.wrapping_mul(signed(c, size) as i32)), at);
                            return Some(self.derived(op, vec![new, by], size, id));
                        }
                    }
                }
                // One constant, not two.
                if let (Kind::Op(OpCode::Int(IntOp::Add)), Some(c), false) =
                    (&akind, cb, self.pointed(a) || self.parted || self.variables.contains(&self.resolve(a)))
                    && let (x, Some(d)) = (sub(self, 0)?, self.constant(*ains.get(1)?))
                {
                    let sum = self.number(c.wrapping_add(d), size, id);
                    let new = self.derived(op, vec![x, sum], size, id);
                    // An address worked out on its own is one the source may have used again.
                    if self.apart && self.node(a).addr != self.node(id).addr && signed(d, size).abs() < 0x8000 {
                        self.folds.push((new, a, c));
                    }
                    return Some(new);
                }
                None
            }
            OpCode::Int(IntOp::Subtract) => {
                let b = b?;
                if cb == Some(0) {
                    return Some(a);
                }
                // A byte of a register is told by what it's a part of.
                if a == b || (self.step > 1 || self.visual) && size == 1 && self.alike(a, b, 0) {
                    return Some(self.number(0, size, id));
                }
                if consts[0] == Some(0) {
                    return Some(self.derived(OpCode::Int(IntOp::Negate), vec![b], size, id));
                }
                if let (Kind::Stack(k), Some(c)) = (&akind, cb) {
                    let k = k.wrapping_sub(self.step.wrapping_mul(signed(c, size) as i32));
                    return Some(self.stack(k, id));
                }
                None
            }
            OpCode::Int(IntOp::Multiply) if cb == Some(1) && self.code.is_empty() => Some(a),
            OpCode::Int(IntOp::Borrow) if cb == Some(0) || Some(a) == b => Some(self.number(0, 1, id)),
            // How a processor with no flags makes a number of a comparison for equality.
            OpCode::Int(IntOp::LessThan(Unsigned)) if self.apart && cb == Some(1) => {
                let (x, y) = self.differ(a, true, id);
                Some(self.derived(OpCode::Int(IntOp::Equal), vec![x, y], 1, id))
            }
            OpCode::Int(IntOp::LessThan(Unsigned)) if self.apart && consts[0] == Some(0) => {
                let (x, y) = self.differ(b?, true, id);
                Some(self.derived(OpCode::Int(IntOp::NotEqual), vec![x, y], 1, id))
            }
            OpCode::Int(IntOp::LessThan(_)) if Some(a) == b => Some(self.number(0, 1, id)),
            OpCode::Int(IntOp::LessThan(Unsigned)) if cb == Some(0) => Some(self.number(0, 1, id)),
            OpCode::Int(IntOp::Bitwise(o @ (BoolOp::And | BoolOp::Or | BoolOp::Xor))) => {
                let b = b?;
                if consts[0].is_some() && cb.is_none() {
                    self.nodes[id as usize].ins = vec![b, a];
                    return Some(id);
                }
                if self.alike(a, b, 0) {
                    return Some(if o == BoolOp::Xor { self.number(0, size, id) } else { a });
                }
                let full = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
                match (o, cb) {
                    (BoolOp::And, Some(0)) => return Some(self.number(0, size, id)),
                    (BoolOp::And, Some(c)) if c == full => return Some(a),
                    (BoolOp::Or | BoolOp::Xor, Some(0)) => return Some(a),
                    (BoolOp::Or, Some(c)) if c == full => return b.into(),
                    _ => {}
                }
                if o == BoolOp::And
                    && cb == Some(1)
                    && self.apart
                    && let Some(x) = self.bit_of(a, 0, 0)
                {
                    return Some(if size == 1 { x } else { self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![x], size, id) });
                }
                if o == BoolOp::And
                    && let Some(c) = cb
                {
                    // Keeping only the low byte or two of a register is widening them.
                    let low = match c {
                        0xff => 1,
                        0xffff => 2,
                        _ => 0,
                    };
                    if low > 0 && low < size {
                        let x = match akind {
                            Kind::Op(OpCode::Piece) => sub(self, 1).filter(|x| self.nodes[*x as usize].size == low),
                            Kind::Op(OpCode::Int(IntOp::Extension(_))) => sub(self, 0).filter(|x| self.nodes[*x as usize].size == low),
                            _ => None,
                        };
                        if let Some(x) = x {
                            return Some(self.derived(OpCode::Int(IntOp::Extension(Unsigned)), vec![x], size, id));
                        }
                    }
                }
                // edx:eax put together for a division.
                if o == BoolOp::Or && size == 8 {
                    let shifted = |s: &Self, x: Id| -> Option<Id> {
                        let n = &s.nodes[x as usize];
                        (n.kind == Kind::Op(OpCode::Int(IntOp::ShiftLeft)) && s.constant(n.ins[1]) == Some(32)).then(|| s.resolve(n.ins[0]))
                    };
                    let part = |s: &Self, x: Id| -> Option<Id> {
                        let n = &s.nodes[x as usize];
                        (n.kind == Kind::Op(OpCode::Int(IntOp::Extension(Unsigned)))).then(|| s.resolve(n.ins[0])).filter(|x| s.nodes[*x as usize].size == 4)
                    };
                    if let Some(hi) = shifted(self, a).and_then(|h| part(self, h)) {
                        let lo = match cb {
                            Some(c) => Some(self.number(c, 4, id)),
                            None => part(self, b),
                        };
                        if let Some(lo) = lo {
                            return Some(self.derived(OpCode::Piece, vec![hi, lo], 8, id));
                        }
                    }
                }
                if size == 1 && matches!(o, BoolOp::And | BoolOp::Or) && self.is_bool(a) && self.is_bool(b) {
                    return self.both(o, a, b, id);
                }
                None
            }
            OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(_)) if cb == Some(0) => Some(a),
            // Up and down again: the lower part, widened.
            OpCode::Int(IntOp::ShiftRight(sign))
                if self.code.is_empty()
                    && akind == Kind::Op(OpCode::Int(IntOp::ShiftLeft))
                    && let (Some(up), Some(down)) = (ains.get(1).and_then(|k| self.constant(*k)), cb)
                    && let kept = (8 * u64::from(size)).saturating_sub(up)
                    && (sign == Signed && matches!(kept, 8 | 16) || kept == 32)
                    && kept < 8 * u64::from(size)
                    && (up..8 * u64::from(size)).contains(&down) =>
            {
                let part = self.piece_of(sub(self, 0)?, 0, kept as u32 / 8, id);
                let count = self.number(down - up, 4, id);
                if sign == Unsigned || kept == 32 {
                    let moved = if down == up { part } else { self.derived(op, vec![part, count], kept as u32 / 8, id) };
                    return Some(self.derived(OpCode::Int(IntOp::Extension(sign)), vec![moved], size, id));
                }
                let whole = self.derived(OpCode::Int(IntOp::Extension(sign)), vec![part], size, id);
                Some(if down == up { whole } else { self.derived(op, vec![whole, count], size, id) })
            }
            OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(_)) => {
                // The processor only looks at five bits of the count.
                let n = self.nodes[b? as usize].clone();
                let all = |c: u64| c == 0x1f || size == 8 && c == 0x3f && self.code.is_empty();
                if n.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) && self.constant(n.ins[1]).is_some_and(all) {
                    self.nodes[id as usize].ins[1] = n.ins[0];
                    return Some(id);
                }
                None
            }
            OpCode::Int(IntOp::Negate) => match akind {
                Kind::Op(OpCode::Int(IntOp::Negate)) => sub(self, 0),
                // A comparison made a number by taking it from another, with what was borrowed.
                Kind::Op(OpCode::Int(IntOp::Subtract)) if self.flags => {
                    let n = self.nodes[a as usize].clone();
                    let k = self.constant(n.ins[0])?;
                    let less = self.number(k.wrapping_neg() & (u64::MAX >> (64 - 8 * size.min(8))), size, id);
                    Some(self.derived(OpCode::Int(IntOp::Add), vec![n.ins[1], less], size, id))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// The condition that's kept in one bit of a value, among others: a processor with a register for
    /// what comparisons of fractions gave does that.
    fn bit_of(&self, x: Id, k: u64, depth: u32) -> Option<Id> {
        let n = self.node(x);
        let ins = |k: usize| n.ins.get(k).map(|i| self.resolve(*i));
        let c = ins(1).and_then(|i| self.constant(i));
        if k == 0 && self.is_bool(x) {
            return Some(x);
        }
        if depth > 8 {
            return None;
        }
        let Kind::Op(o) = &n.kind else { return None };
        match (o, c) {
            (OpCode::Subpiece, Some(c)) => self.bit_of(ins(0)?, k + 8 * c, depth + 1),
            (OpCode::Int(IntOp::Extension(IntSign::Unsigned)), _) => self.bit_of(ins(0)?, k, depth + 1),
            (OpCode::Int(IntOp::ShiftRight(IntSign::Unsigned)), Some(c)) => self.bit_of(ins(0)?, k + c, depth + 1),
            (OpCode::Int(IntOp::ShiftLeft), Some(c)) => self.bit_of(ins(0)?, k.checked_sub(c)?, depth + 1),
            (OpCode::Int(IntOp::Bitwise(BoolOp::And)), Some(c)) if c >> k & 1 == 1 => self.bit_of(ins(0)?, k, depth + 1),
            (OpCode::Int(IntOp::Bitwise(BoolOp::Or)), _) => {
                let clear = |x: Id| {
                    let m = self.node(x);
                    m.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) && self.constant(m.ins[1]).is_some_and(|c| c >> k & 1 == 0)
                        || self.constant(x).is_some_and(|c| c >> k & 1 == 0)
                };
                let (a, b) = (ins(0)?, ins(1)?);
                if clear(a) {
                    self.bit_of(b, k, depth + 1)
                } else if clear(b) {
                    self.bit_of(a, k, depth + 1)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// What two values differ by nothing when `x` is zero: the sides of the operation that says so.
    fn differ(&mut self, x: Id, sums: bool, like: Id) -> (Id, Id) {
        let n = self.nodes[x as usize].clone();
        let ins: Vec<Id> = n.ins.iter().map(|i| self.resolve(*i)).collect();
        let c = ins.get(1).and_then(|i| self.constant(*i));
        match (n.kind, c) {
            (Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor))), _) => (ins[0], ins[1]),
            (Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Negate))), _) => {
                let all = self.number(u64::MAX, n.size, like);
                (ins[0], all)
            }
            (Kind::Op(OpCode::Int(IntOp::Subtract)), _) if sums => (ins[0], ins[1]),
            (Kind::Op(OpCode::Int(IntOp::Add)), Some(c)) if sums => {
                let c = self.number(c.wrapping_neg(), n.size, like);
                (ins[0], c)
            }
            _ => {
                let zero = self.number(0, n.size, like);
                (x, zero)
            }
        }
    }

    /// A comparison with zero of what a helper says two fractions compare as (see
    /// [`crate::helpers::Does::order`]): the fractions' own, and whether it's the opposite. The
    /// helper's answer is kept as a comparison of two bytes, widened, or of three when its sides were
    /// turned: only the sign that its name says is sure to be right.
    fn ordered(&self, o: IntOp, ins: &[Id], consts: &[Option<u64>]) -> Option<(FloatOp, Vec<Id>, bool)> {
        let order = |k: usize| -> Option<(FloatOp, bool, Vec<Id>)> {
            let n = self.node(ins[k]);
            let n = if n.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) { self.node(n.ins[0]) } else { return None };
            match n.kind {
                // Not a fraction made a number of four bytes.
                Kind::Op(OpCode::Float(f @ (FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual))) if matches!(n.size, 2..=4) => {
                    Some((f, n.size == 3, n.ins.iter().map(|i| self.resolve(*i)).collect()))
                }
                _ => None,
            }
        };
        let ((f, turned, x), c, left) = match (order(0), order(1)) {
            (Some(a), _) => (a, (*consts.get(1)?)?, true),
            (_, Some(b)) => (b, (*consts.first()?)?, false),
            _ => return None,
        };
        let c = signed(c, self.node(ins[0]).size);
        // What it lets through of less, the same and more.
        let lets = [-1, 0, 1].map(|r| {
            let (a, b) = if left { (r, c) } else { (c, r) };
            match o {
                IntOp::Equal => a == b,
                IntOp::NotEqual => a != b,
                IntOp::LessThan(_) => a < b,
                _ => a <= b,
            }
        });
        // One that says all three is any of them.
        let whole = |k: usize| self.node(ins[k]).ins.first().is_some_and(|i| self.node(*i).size == 4);
        if whole(usize::from(!left)) {
            return Some(match lets {
                [true, false, false] => (FloatOp::LessThan, x, false),
                [false, true, true] => (FloatOp::LessThan, x, true),
                [true, true, false] => (FloatOp::LessThanOrEqual, x, false),
                [false, false, true] => (FloatOp::LessThanOrEqual, x, true),
                [false, true, false] => (FloatOp::Equal, x, false),
                [true, false, true] => (FloatOp::Equal, x, true),
                _ => return None,
            });
        }
        let own = match (f, turned) {
            (FloatOp::Equal, _) => [false, true, false],
            (FloatOp::NotEqual, _) => [true, false, true],
            (FloatOp::LessThan, false) => [true, false, false],
            (FloatOp::LessThan, true) => [false, false, true],
            (FloatOp::LessThanOrEqual, false) => [true, true, false],
            (FloatOp::LessThanOrEqual, true) => [false, true, true],
            _ => return None,
        };
        if lets == own { Some((f, x, false)) } else { (lets == own.map(|l| !l)).then_some((f, x, true)) }
    }

    /// Whether two nodes are the same value: one node, or the same part of one.
    fn alike(&self, a: Id, b: Id, depth: u32) -> bool {
        let (a, b) = (self.resolve(a), self.resolve(b));
        if a == b {
            return true;
        }
        let (x, y) = (&self.nodes[a as usize], &self.nodes[b as usize]);
        x.kind == y.kind
            && x.size == y.size
            && depth < 4
            && matches!(x.kind, Kind::Const(_) | Kind::Op(OpCode::Subpiece))
            && x.ins.len() == y.ins.len()
            && x.ins.iter().zip(&y.ins).all(|(p, q)| self.alike(*p, *q, depth + 1))
    }

    pub fn is_bool(&self, id: Id) -> bool {
        let n = self.node(id);
        match &n.kind {
            Kind::Op(OpCode::Bool(_)) => true,
            Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_) | IntOp::Carry(_) | IntOp::Borrow)) => true,
            Kind::Op(OpCode::Float(FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::IsNaN)) => true,
            Kind::Text(Text::Compare) | Kind::Math(crate::bits::UNORDERED) => true,
            Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And | BoolOp::Or))) if n.size == 1 => self.is_bool(n.ins[0]) && self.is_bool(n.ins[1]),
            _ => false,
        }
    }

    pub fn piece_of(&mut self, x: Id, k: u32, size: u32, like: Id) -> Id {
        if k == 0 && self.nodes[x as usize].size == size {
            return x;
        }
        let k = self.number(u64::from(k), 4, like);
        self.derived(OpCode::Subpiece, vec![x, k], size, like)
    }

    pub fn stack(&mut self, k: i32, like: Id) -> Id {
        let (addr, block, at) = (self.nodes[like as usize].addr, self.nodes[like as usize].block, self.nodes[like as usize].at);
        let size = if self.nodes[like as usize].size == 8 { 8 } else { 4 };
        let id = self.raw(Kind::Stack(k), Vec::new(), size, addr, block);
        self.nodes[id as usize].at = at;
        id
    }

    /// `x`, or what it's the opposite of.
    fn peel(&self, x: Id) -> (Id, bool) {
        let n = self.node(x);
        match n.kind {
            Kind::Op(OpCode::Bool(BoolOp::Negate)) => (self.resolve(n.ins[0]), true),
            _ => (self.resolve(x), false),
        }
    }

    /// `and` and `or` of two conditions, seen through the flags a comparison sets.
    fn both(&mut self, o: BoolOp, a: Id, b: Id, id: Id) -> Option<Id> {
        let (ca, cb) = (self.constant(a), self.constant(b));
        for (c, other) in [(ca, b), (cb, a)] {
            match (c, o) {
                (Some(0), BoolOp::Or) | (Some(1), BoolOp::And) => return Some(other),
                (Some(0), BoolOp::And) => return Some(self.number(0, 1, id)),
                (Some(1), BoolOp::Or) => return Some(self.number(1, 1, id)),
                _ => {}
            }
        }
        if a == b {
            return Some(a);
        }
        if self.flags {
            return self.both_compared(o, a, b, id);
        }
        // Below or equal, and the opposites: with `and`, both sides turned round.
        let side = |s: &Self, x: Id| -> (Node, bool) {
            let (y, flipped) = s.peel(x);
            (s.nodes[y as usize].clone(), flipped)
        };
        for (x, y) in [(a, b), (b, a)] {
            let ((e, ef), (l, lf)) = (side(self, x), side(self, y));
            let equal = match e.kind {
                Kind::Op(OpCode::Int(IntOp::Equal)) => !ef,
                Kind::Op(OpCode::Int(IntOp::NotEqual)) => ef,
                _ => continue,
            };
            let Kind::Op(OpCode::Int(IntOp::LessThan(sign))) = l.kind else { continue };
            let same = |s: &Self| {
                (0..2).all(|k| {
                    s.resolve(e.ins[k]) == s.resolve(l.ins[k])
                        || (s.constant(e.ins[k]).is_some() && s.constant(e.ins[k]) == s.constant(l.ins[k]))
                        || s.code.is_empty() && s.alike(e.ins[k], l.ins[k], 0)
                })
            };
            if !same(self) {
                continue;
            }
            if o == BoolOp::Or && equal && !lf {
                return Some(self.derived(OpCode::Int(IntOp::LessThanOrEqual(sign)), l.ins, 1, id));
            }
            if o == BoolOp::And && !equal && lf {
                let r = self.derived(OpCode::Int(IntOp::LessThanOrEqual(sign)), l.ins, 1, id);
                return Some(self.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id));
            }
        }
        None
    }

    /// The two numbers a condition says can't be put in order, as one of them isn't a number.
    pub fn unordered(&self, x: Id) -> Option<(Id, Id)> {
        let n = self.node(x);
        let nan = |x: Id| (self.node(x).kind == Kind::Op(OpCode::Float(FloatOp::IsNaN))).then(|| self.resolve(self.node(x).ins[0]));
        if let Some(p) = nan(x) {
            return Some((p, p));
        }
        let or = matches!(n.kind, Kind::Op(OpCode::Bool(BoolOp::Or) | OpCode::Int(IntOp::Bitwise(BoolOp::Or))));
        if or { Some((nan(n.ins[0])?, nan(n.ins[1])?)) } else { None }
    }

    /// The two numbers a condition says are the same, or can't be put in order.
    pub fn maybe_equal(&self, x: Id) -> Option<(Id, Id)> {
        let n = self.node(x);
        if !matches!(n.kind, Kind::Op(OpCode::Bool(BoolOp::Or) | OpCode::Int(IntOp::Bitwise(BoolOp::Or)))) {
            return None;
        }
        let pair = self.unordered(n.ins[0])?;
        let e = self.node(n.ins[1]);
        (e.kind == Kind::Op(OpCode::Float(FloatOp::Equal)) && (self.resolve(e.ins[0]), self.resolve(e.ins[1])) == pair).then_some(pair)
    }

    fn equality(&mut self, equal: bool, a: Id, b: Id, cb: Option<u64>, id: Id) -> Option<Id> {
        let node = |s: &Self, x: Id| s.nodes[x as usize].clone();
        let (na, nb) = (node(self, a), node(self, b));
        let not = |s: &mut Self, x: Id| if equal { s.derived(OpCode::Bool(BoolOp::Negate), vec![x], 1, id) } else { x };
        // Less than, from the sign and the overflow of a difference.
        for (o, s, os) in [(&na, &nb, b), (&nb, &na, a)] {
            if o.kind == Kind::Op(OpCode::Int(IntOp::Borrow))
                && s.kind == Kind::Op(OpCode::Int(IntOp::LessThan(IntSign::Signed)))
                && self.constant(s.ins[1]) == Some(0)
            {
                let _ = os;
                let d = self.node(s.ins[0]).clone();
                if d.kind == Kind::Op(OpCode::Int(IntOp::Subtract)) || d.addr == o.addr {
                    let r = self.derived(OpCode::Int(IntOp::LessThan(IntSign::Signed)), o.ins.clone(), 1, id);
                    return Some(not(self, r));
                }
            }
            if self.flags
                && let Some(r) = self.less_by_sum(if os == b { a } else { b }, os, id)
            {
                return Some(not(self, r));
            }
            if matches!(o.kind, Kind::Const(0)) && s.kind == Kind::Op(OpCode::Int(IntOp::LessThan(IntSign::Signed))) {
                return Some(not(self, os));
            }
        }
        // A bit tested in one byte of a number is a bit of the number.
        if cb == Some(0)
            && self.code.is_empty()
            && na.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And)))
            && let Some(c) = self.constant(na.ins[1])
            && let part = self.node(na.ins[0]).clone()
            && part.kind == Kind::Op(OpCode::Subpiece)
            && let Some(k) = self.constant(part.ins[1])
            && let whole = self.resolve(part.ins[0])
            && self.nodes[whole as usize].size <= 8
            && !matches!(self.nodes[whole as usize].kind, Kind::Op(_))
        {
            let n = self.nodes[whole as usize].size;
            let c = self.number(c << (8 * k), n, id);
            let bits = self.derived(OpCode::Int(IntOp::Bitwise(BoolOp::And)), vec![whole, c], n, id);
            let zero = self.number(0, n, id);
            return Some(self.derived(OpCode::Int(if equal { IntOp::Equal } else { IntOp::NotEqual }), vec![bits, zero], 1, id));
        }
        if cb == Some(0) {
            if let Some(r) = self.float_flags(equal, a, id) {
                return Some(r);
            }
            // Bits of one byte of a register looked at: they're the whole's.
            if !self.code.is_empty()
                && na.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And)))
                && let Some(c) = self.constant(na.ins[1])
                && let part = self.node(na.ins[0]).clone()
                && part.kind == Kind::Op(OpCode::Subpiece)
                && let Some(k) = self.constant(part.ins[1])
                && let whole = self.resolve(part.ins[0])
                && self.node(whole).size == 4
            {
                let c = self.number(c << (8 * k), 4, id);
                let bits = self.derived(OpCode::Int(IntOp::Bitwise(BoolOp::And)), vec![whole, c], 4, id);
                let zero = self.number(0, 4, id);
                return Some(self.derived(OpCode::Int(if equal { IntOp::Equal } else { IntOp::NotEqual }), vec![bits, zero], 1, id));
            }
            if self.is_bool(a) {
                return Some(not(self, a));
            }
            if let Kind::Op(OpCode::Int(IntOp::Extension(_))) = na.kind {
                let x = self.resolve(na.ins[0]);
                if self.is_bool(x) {
                    return Some(not(self, x));
                }
            }
            // `cmp` subtracts only for the flags.
            if na.kind == Kind::Op(OpCode::Int(IntOp::Subtract)) && self.compares(na.addr) && self.compares(self.nodes[id as usize].addr) {
                return Some(self.derived(OpCode::Int(if equal { IntOp::Equal } else { IntOp::NotEqual }), na.ins, 1, id));
            }
        }
        None
    }

    /// `fnstsw ax; test ah, mask` and the like: which comparison of two numbers the bits tell.
    fn float_flags(&mut self, equal: bool, a: Id, id: Id) -> Option<Id> {
        let n = self.nodes[a as usize].clone();
        let and = Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And)));
        if n.kind != and {
            return None;
        }
        let one = self.constant(n.ins[1])?;
        // The parity of the bits kept.
        let mut parity = false;
        let mut from = n.clone();
        if one == 1
            && let Kind::Op(OpCode::Popcount) = self.node(n.ins[0]).kind
        {
            parity = true;
            from = self.node(self.node(n.ins[0]).ins[0]).clone();
            if from.kind == and && self.constant(from.ins[1]) == Some(0xff) {
                from = self.node(from.ins[0]).clone();
            }
        }
        if from.kind != and {
            return None;
        }
        let mask = self.constant(from.ins[1])?;
        let (less, same) = self.comparison(from.ins[0], 0)?;
        let less = self.nodes[less as usize].clone();
        let _ = same;
        let (x, y) = (less.ins[0], less.ins[1]);
        let make = |s: &mut Self, o: FloatOp, neg: bool| {
            let r = s.derived(OpCode::Float(o), vec![x, y], 1, id);
            if neg { s.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r }
        };
        // `equal` here: the masked bits are all clear, or an even number of them is set.
        // `a >= b` is less-than turned round with its operands kept in the order they were loaded.
        let ge = |s: &mut Self, neg: bool| {
            let r = s.derived(OpCode::Float(FloatOp::LessThanOrEqual), vec![y, x], 1, id);
            if neg { s.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r }
        };
        let gt = |s: &mut Self, neg: bool| {
            let r = s.derived(OpCode::Float(FloatOp::LessThan), vec![y, x], 1, id);
            if neg { s.derived(OpCode::Bool(BoolOp::Negate), vec![r], 1, id) } else { r }
        };
        Some(match (mask, parity) {
            (0x41, false) => gt(self, !equal),
            (0x1, false) => ge(self, !equal),
            (0x5, true) => make(self, FloatOp::LessThan, equal),
            (0x41, true) => make(self, FloatOp::LessThanOrEqual, equal),
            (0x44, true) => make(self, FloatOp::Equal, equal),
            (0x40, false) => make(self, FloatOp::Equal, equal),
            _ => return None,
        })
    }

    /// The less-than and the equal a status word was made from.
    fn comparison(&self, id: Id, depth: u32) -> Option<(Id, Id)> {
        let id = self.resolve(id);
        let n = &self.nodes[id as usize];
        if depth > 14 {
            return None;
        }
        let Kind::Op(op) = n.kind else { return None };
        match op {
            OpCode::Float(FloatOp::LessThan) => Some((id, id)),
            OpCode::Subpiece | OpCode::Int(IntOp::Extension(_) | IntOp::ShiftLeft | IntOp::Bitwise(_)) | OpCode::Bool(_) | OpCode::Piece => {
                n.ins.iter().rev().find_map(|i| self.comparison(*i, depth + 1))
            }
            _ => None,
        }
    }

    /// Everything a node that matters needs, by node.
    pub fn live(&self) -> Vec<bool> {
        let mut live = vec![false; self.nodes.len()];
        let mut todo: Vec<Id> = Vec::new();
        for b in &self.blocks {
            todo.extend(b.effects.iter().filter(|e| !matches!(self.nodes[**e as usize].kind, Kind::Load)));
            match &b.end {
                End::If { cond, .. } => todo.push(*cond),
                End::Switch { value, .. } => todo.push(*value),
                End::Return { eax, edx, st0 } => todo.extend([eax, edx, st0]),
                End::Tail(c) => todo.push(*c),
                _ => {}
            }
        }
        while let Some(i) = todo.pop() {
            let i = self.resolve(i);
            if !live[i as usize] {
                live[i as usize] = true;
                todo.extend(&self.nodes[i as usize].ins);
            }
        }
        live
    }

    /// Write each way to the one place a function returns from as a return of its own.
    pub fn part_returns(&mut self) {
        for r in 0..self.blocks.len() {
            let End::Return { eax, edx, st0 } = self.blocks[r].end else { continue };
            let preds = self.blocks[r].preds.clone();
            let own = |s: &Self, v: Id| s.node(v).kind == Kind::Phi && s.node(v).block as usize == r;
            let joined = [eax, edx, st0].iter().any(|v| own(self, *v));
            if !joined || r == 0 || !self.blocks[r].effects.is_empty() {
                continue;
            }
            // Where a test goes straight there, nothing was given.
            for (k, p) in preds.iter().enumerate().filter(|p| matches!(self.blocks[*p.1].end, End::To(_))).collect::<Vec<_>>() {
                let from = |v: Id| if own(self, v) { self.node(v).ins.get(k).map_or(v, |i| self.resolve(*i)) } else { v };
                let (eax, edx, st0) = (from(eax), from(edx), from(st0));
                self.blocks[*p].end = End::Return { eax, edx, st0 };
                self.blocks[*p].succs.clear();
            }
            let left: Vec<usize> = preds.into_iter().filter(|p| !self.blocks[*p].succs.is_empty()).collect();
            self.blocks[r].phis.clear();
            let none = self.raw(Kind::Undef, Vec::new(), 4, self.blocks[r].start, r as u32);
            self.blocks[r].end = if left.is_empty() { End::Stop } else { End::Return { eax: none, edx: none, st0: none } };
            self.blocks[r].preds = left;
        }
    }

    /// Take what's in the registers on return to be nothing anyone wants.
    pub fn forget_results(&mut self) {
        let zero = self.number(0, 4, 0);
        for b in &mut self.blocks {
            if let End::Return { .. } = b.end {
                b.end = End::Return { eax: zero, edx: zero, st0: zero };
            }
        }
    }

    /// Simplify until nothing changes.
    pub fn settle(&mut self) {
        for _ in 0..6 {
            let before = (self.nodes.len(), self.moved.iter().enumerate().filter(|(k, m)| *k as Id != **m).count());
            let live = self.live();
            for id in 0..live.len() as Id {
                if live[id as usize] && self.moved[id as usize] == id {
                    self.simplify(id);
                }
            }
            self.links();
            if before == (self.nodes.len(), self.moved.iter().enumerate().filter(|(k, m)| *k as Id != **m).count()) {
                break;
            }
        }
        self.narrow();
        self.links();
    }

    /// Have every use name the value itself, not one it was found to be the same as.
    pub fn links(&mut self) {
        for k in 0..self.nodes.len() {
            for j in 0..self.nodes[k].ins.len() {
                self.nodes[k].ins[j] = self.resolve(self.nodes[k].ins[j]);
            }
        }
        for k in 0..self.blocks.len() {
            let mut end = self.blocks[k].end.clone();
            match &mut end {
                End::If { cond, .. } => *cond = self.resolve(*cond),
                End::Switch { value, .. } => *value = self.resolve(*value),
                End::Return { eax, edx, st0 } => {
                    for x in [eax, edx, st0] {
                        *x = self.resolve(*x);
                    }
                }
                End::Tail(c) => *c = self.resolve(*c),
                _ => {}
            }
            self.blocks[k].end = end;
            let phis: Vec<Id> = self.blocks[k].phis.iter().copied().filter(|p| self.moved[*p as usize] == *p).collect();
            self.blocks[k].phis = phis;
        }
    }

    /// Which values are a byte or two put in a register that kept the rest of something else, on some
    /// way there: whoever takes one looks at no more than that.
    fn stale(&self) -> Vec<bool> {
        let mut out = vec![false; self.nodes.len()];
        if !self.visual {
            return out;
        }
        let left = |n: &Node| {
            let rest = self.node(n.ins[0]);
            let of = match rest.kind {
                Kind::Undef => return true,
                Kind::Op(OpCode::Subpiece) => self.resolve(rest.ins[0]),
                _ => return false,
            };
            // One made from what was there changes it.
            let mut todo = vec![(n.ins[1], 0)];
            while let Some((id, depth)) = todo.pop() {
                let id = self.resolve(id);
                if id == of || depth > 4 {
                    return false;
                }
                if matches!(self.nodes[id as usize].kind, Kind::Op(_)) {
                    todo.extend(self.nodes[id as usize].ins.iter().map(|i| (*i, depth + 1)));
                }
            }
            true
        };
        loop {
            let mut changed = false;
            for (k, n) in self.nodes.iter().enumerate().filter(|(_, n)| n.size == 4) {
                let is = match n.kind {
                    Kind::Op(OpCode::Piece) => left(n),
                    Kind::Phi => n.ins.iter().any(|i| out[self.resolve(*i) as usize]),
                    _ => false,
                };
                if is && !out[k] {
                    out[k] = true;
                    changed = true;
                }
            }
            if !changed {
                return out;
            }
        }
    }

    /// Values only the low part of which anything needs are made that size.
    fn narrow(&mut self) {
        for _ in 0..3 {
            let live = self.live();
            let stale = self.stale();
            let low = |id: Id| stale.get(id as usize) == Some(&true) && self.nodes[id as usize].kind == Kind::Phi;
            let mut need = vec![0u32; self.nodes.len()];
            let mut todo: Vec<Id> = Vec::new();
            for (k, n) in self.nodes.iter().enumerate() {
                if live[k] && !matches!(n.kind, Kind::Phi) && !matches!(n.kind, Kind::Op(_)) {
                    need[k] = n.size;
                    todo.push(k as Id);
                }
            }
            for b in &self.blocks {
                match &b.end {
                    End::If { cond, .. } => {
                        need[*cond as usize] = 1;
                        todo.push(*cond);
                    }
                    End::Switch { value, .. } => {
                        need[*value as usize] = 4;
                        todo.push(*value);
                    }
                    End::Return { eax, edx, st0 } => {
                        for x in [eax, edx, st0] {
                            need[*x as usize] = if low(*x) { 1 } else { self.nodes[*x as usize].size };
                            todo.push(*x);
                        }
                    }
                    _ => {}
                }
            }
            while let Some(id) = todo.pop() {
                let n = &self.nodes[id as usize];
                let d = need[id as usize];
                for (k, i) in n.ins.iter().enumerate() {
                    let s = self.nodes[*i as usize].size;
                    let want = match n.kind {
                        Kind::Call(_) if low(*i) => 1,
                        Kind::Phi => d,
                        Kind::Op(OpCode::Copy) => d,
                        Kind::Op(OpCode::Piece) => {
                            let low = self.nodes[n.ins[1] as usize].size;
                            if k == 1 { d.min(low) } else { d.saturating_sub(low) }
                        }
                        Kind::Op(OpCode::Subpiece) if k == 0 => d + self.constant(n.ins[1]).unwrap_or(0) as u32,
                        Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::Multiply | IntOp::Negate | IntOp::Bitwise(_))) => d,
                        Kind::Op(OpCode::Int(IntOp::Extension(_))) => d.min(s),
                        _ => s,
                    };
                    let want = want.min(s);
                    if want > need[*i as usize] {
                        need[*i as usize] = want;
                        todo.push(*i);
                    }
                }
            }
            let mut changed = false;
            for id in 0..need.len() as Id {
                let k = id as usize;
                if !live[k] || self.moved[k] != id {
                    continue;
                }
                let n = self.nodes[k].clone();
                match n.kind {
                    Kind::Op(OpCode::Piece) if need[k] <= self.nodes[n.ins[1] as usize].size && self.constant(n.ins[0]) != Some(0) => {
                        let z = self.number(0, self.nodes[n.ins[0] as usize].size, id);
                        self.nodes[k].ins[0] = z;
                        changed = true;
                    }
                    Kind::Phi if matches!(need[k], 1 | 2) && n.size == 4 => {
                        // A new narrow phi, widened back for those that ask for the whole.
                        let small = self.raw(Kind::Phi, Vec::new(), need[k], n.addr, n.block);
                        self.nodes[small as usize].at = n.at;
                        let wide = if stale.get(k) == Some(&true) {
                            let rest = self.raw(Kind::Undef, Vec::new(), 4 - need[k], n.addr, n.block);
                            self.raw(Kind::Op(OpCode::Piece), vec![rest, small], 4, n.addr, n.block)
                        } else {
                            self.raw(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))), vec![small], 4, n.addr, n.block)
                        };
                        self.nodes[wide as usize].at = n.at;
                        self.moved[k] = wide;
                        let ins = n
                            .ins
                            .iter()
                            .map(|i| {
                                let i = self.resolve(*i);
                                self.piece_of(i, 0, need[k], i)
                            })
                            .collect();
                        self.nodes[small as usize].ins = ins;
                        let b = n.block as usize;
                        for p in &mut self.blocks[b].phis {
                            if *p == id {
                                *p = small;
                            }
                        }
                        changed = true;
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
            let live = self.live();
            for _ in 0..3 {
                for id in 0..live.len() as Id {
                    if live[id as usize] && self.moved[id as usize] == id {
                        self.simplify(id);
                    }
                }
            }
            self.links();
        }
    }
}

impl Build<'_> {
    /// The whole register a piece belongs to, and how far into it the piece is.
    fn whole(&self, v: &Varnode) -> (Loc, u32) {
        let o = v.offset as u32;
        if let Some((a, _)) = self.sse.range(..=o).next_back().filter(|(a, n)| o < **a + **n) {
            return (Loc::Reg(*a), o - a);
        }
        let (l, k, _) = self.s.regs.whole(v);
        (l, k)
    }

    fn run(&mut self) {
        for b in self.order() {
            self.try_seal();
            self.here = b;
            self.block(b);
            self.filled[b] = true;
        }
        self.try_seal();
    }

    /// A place on the stack as an instruction sees it ([`crate::passed::Rooms`]).
    fn placed(&mut self, at: Id, addr: u32) -> Id {
        let at = self.s.resolve(at);
        let Kind::Stack(k) = self.s.nodes[at as usize].kind else { return at };
        let to = self.passes.at(k, addr);
        if to == k { at } else { self.put(Kind::Stack(to), Vec::new(), 4, addr) }
    }

    /// An address taken from the stack pointer is one in the room that's there.
    fn in_room(&mut self, i: &Instruction) {
        let taken = match i.mnemonic() {
            Mnemonic::Mov => i.op1_register() == Register::ESP,
            Mnemonic::Lea => i.memory_base() == Register::ESP,
            _ => false,
        };
        if taken && i.op0_kind() == OpKind::Register && i.op0_register().is_gpr32() && i.op0_register() != Register::ESP {
            let l = Loc::Reg(u32::from(i.op0_register().number() as u8) * 4);
            let now = self.now(l);
            let to = self.placed(now, i.ip32());
            if to != self.s.resolve(now) {
                self.keep(l, to);
            }
        }
    }

    fn load(&mut self, at: Id, size: u32, addr: u32) -> Id {
        let at = self.placed(at, addr);
        if let Kind::Stack(k) = self.s.nodes[at as usize].kind {
            let i = self.s.code.partition_point(|i| i.ip32() < addr);
            if self.s.code.get(i).is_some_and(|i| i.mnemonic() != Mnemonic::Pop) {
                self.looked_at.insert(k);
            }
            let t = self.touched.entry(k).or_default();
            *t = (*t).max(size);
            self.in_frame(k, addr);
            if !self.object_at(k) {
                let (l, o) = self.slot(k);
                if o + size <= self.size_of(l) {
                    return self.get(l, o, size, addr);
                }
                if size == 8 && o == 0 {
                    let (a, b) = (self.get(l, 0, 4, addr), self.load_slot(k + 4, addr));
                    return self.put(Kind::Op(OpCode::Piece), vec![b, a], 8, addr);
                }
            }
        }
        self.effect(Kind::Load, vec![at], size, addr)
    }

    fn load_slot(&mut self, k: i32, addr: u32) -> Id {
        if self.object_at(k) {
            let at = self.put(Kind::Stack(k), Vec::new(), 4, addr);
            return self.effect(Kind::Load, vec![at], 4, addr);
        }
        let (l, o) = self.slot(k);
        self.get(l, o, 4, addr)
    }

    fn store(&mut self, at: Id, v: Id, addr: u32) {
        if self.passes.mark(addr).is_some() {
            return;
        }
        let at = self.placed(at, addr);
        let v = self.placed(v, addr);
        let size = self.s.nodes[v as usize].size;
        let i = self.s.code.partition_point(|i| i.ip32() < addr);
        // What the compiler writes for "four bytes less" on the stack.
        let room = self.s.code.get(i).is_some_and(|i| i.mnemonic() == Mnemonic::Push && i.op0_register() == Register::ECX);
        if let Kind::Stack(k) = self.s.nodes[at as usize].kind {
            if room && self.object_at(k) {
                return;
            }
            if self.guards(v) {
                self.check = Some(k);
                return;
            }
            if let Some(g) = self.guard {
                if g.states.iter().any(|s| s.1 == Some(Act::Flag(k))) {
                    self.s.zeroed.insert(k);
                    return;
                }
                if k == g.state
                    && let Some(c) = self.s.constant(v)
                {
                    let n = if size == 4 { c as u32 as i32 } else { c as i32 };
                    self.effect(Kind::State(n), Vec::new(), 0, addr);
                    return;
                }
                // Where ways meet, what a register has is only known when all of them are.
                if k == g.state && self.p.visual && !self.p.object && self.s.nodes[v as usize].kind == Kind::Phi {
                    self.effect(Kind::State(LATER), vec![v], 0, addr);
                    return;
                }
                if size == 4 && !room {
                    self.s.kept.entry(k).or_default().push(v);
                }
            }
            self.stored.insert(k);
            if size == 4 {
                self.words.push((k, v));
            }
            if k < 0 && size == 4 && self.s.constant(v) == Some(0) && self.s.code.get(i).is_some_and(|i| i.mnemonic() == Mnemonic::Mov) {
                self.s.zeroed.insert(k);
            }
            let t = self.touched.entry(k).or_default();
            *t = (*t).max(size);
            self.in_frame(k, addr);
            if !self.object_at(k) {
                let (l, o) = self.slot(k);
                if o + size <= self.size_of(l) {
                    return self.set(l, o, v, addr);
                }
                if size == 8 && o == 0 {
                    let (a, b) = (self.part(v, 0, 4, addr), self.part(v, 4, 4, addr));
                    self.set(l, 0, a, addr);
                    let (l, o) = self.slot(k + 4);
                    return self.set(l, o, b, addr);
                }
            }
        }
        if self.s.code.get(i).is_some_and(|i| i.memory_segment() == Register::FS) {
            self.s.guarded = true;
            return;
        }
        self.effect(Kind::Store, vec![at, v], size, addr);
    }

    /// Whether a value is the program's `/GS` number mixed with the return address.
    fn guards(&self, v: Id) -> bool {
        let Some((_, number)) = self.p.check else { return false };
        let n = self.s.node(v);
        n.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor)))
            && n.ins.iter().any(|i| {
                let l = self.s.node(*i);
                l.kind == Kind::Load && self.s.constant(l.ins[0]) == Some(u64::from(number))
            })
    }

    fn in_frame(&mut self, k: i32, addr: u32) {
        let i = self.s.code.partition_point(|i| i.ip32() < addr);
        if self.p.kept
            && let Some(i) = self.s.code.get(i)
            && i.memory_base() == Register::EBP
            && i.memory_index() == Register::None
            && self.shape.frame.get(&addr).is_some_and(|b| b.wrapping_add(i.memory_displacement32() as i32) == k)
        {
            self.framed.insert(k);
        }
    }

    /// A stretch of assembly: one step that writes to the stack, and to registers unless it puts
    /// them all back.
    fn by_hand(&mut self, from: usize, to: usize) {
        let code: Vec<Instruction> = self.s.code[from..to].to_vec();
        let addr = code[0].ip32();
        let low = code.iter().filter_map(|i| Some(self.shape.depth.get(&i.ip32())? + crate::asm::stack(i)?)).min();
        let ins = low.map(|k| self.put(Kind::Stack(k), Vec::new(), 4, addr)).into_iter().collect();
        let lines = code.iter().map(|i| crate::asm::line(i, crate::asm::stack(i).and_then(|k| Some(self.shape.depth.get(&i.ip32())? + k - low?)))).collect();
        self.effect(Kind::Assembly(lines), ins, 0, addr);
        if !crate::asm::keeps(&code) {
            let r = self.s.regs;
            for l in [r.eax, r.ecx, r.edx] {
                let v = self.put(Kind::Undef, Vec::new(), 4, addr);
                self.keep(Loc::Reg(l), v);
            }
        }
    }

    fn block(&mut self, b: usize) {
        let range = self.s.blocks[b].code.clone();
        let regs = self.s.regs;
        let hand = crate::asm::stretches(&self.s.code[range.clone()], self.p.object);
        // What catches starts with none of the registers the function had.
        let start = self.s.code[range.start].ip32();
        if self.f.caught.values().any(|c| *c == start) {
            for r in [regs.eax, regs.ecx, regs.edx, 0x0c, 0x18, 0x1c] {
                let v = self.put(Kind::Undef, Vec::new(), 4, start);
                self.keep(Loc::Reg(r), v);
            }
        }
        for k in range.clone() {
            let i = self.s.code[k];
            if let Some(h) = hand.iter().find(|h| h.contains(&(k - range.start))) {
                if h.start == k - range.start {
                    self.by_hand(range.start + h.start, range.start + h.end);
                }
                continue;
            }
            let addr = i.ip32();
            // The stack pointer is known from the shape, whatever calls did to it.
            if let Some(d) = self.shape.depth.get(&addr) {
                let v = self.put(Kind::Stack(*d), Vec::new(), 4, addr);
                self.keep(Loc::Reg(regs.esp), v);
            }
            if let Some(d) = self.shape.frame.get(&addr) {
                let v = self.put(Kind::Stack(*d), Vec::new(), 4, addr);
                self.keep(Loc::Reg(regs.ebp), v);
            }
            match i.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall => {
                    self.call(&i);
                    continue;
                }
                // The compiler's own look at the frame's end is no call of the source's.
                FlowControl::UnconditionalBranch if self.p.check.is_some_and(|c| i.is_jmp_short_or_near() && i.near_branch32() == c.0) => {
                    return self.returned(b);
                }
                FlowControl::UnconditionalBranch if self.s.blocks[b].succs.is_empty() => {
                    let c = self.call(&i);
                    self.s.blocks[b].end = End::Tail(c);
                    return;
                }
                FlowControl::IndirectBranch if table_of(&i).is_none() => {
                    let c = self.call(&i);
                    self.s.blocks[b].end = End::Tail(c);
                    return;
                }
                FlowControl::Interrupt | FlowControl::Exception => return,
                _ => {}
            }
            if let Some(m) = self.passes.mark(addr) {
                self.effect(Kind::Mark(m, true), Vec::new(), 0, addr);
            }
            if self.string(&i) || self.math(&i) {
                continue;
            }
            self.instruction(k, &i, b);
            self.in_room(&i);
        }
        let last = self.s.code[range.end - 1];
        if self.f.caught.contains_key(&last.ip32()) {
            let cond = self.put(Kind::Caught, Vec::new(), 1, last.ip32());
            if let [yes, no] = self.s.blocks[b].succs[..] {
                self.s.blocks[b].end = End::If { cond, yes, no };
            }
            return;
        }
        match last.flow_control() {
            FlowControl::Return if self.f.onward.contains_key(&last.ip32()) => {
                // It gave back where to go on, which is nobody's number.
                let v = self.put(Kind::Undef, Vec::new(), 4, last.ip32());
                self.keep(Loc::Reg(regs.eax), v);
                if let Some(t) = self.s.blocks[b].succs.first() {
                    self.s.blocks[b].end = End::To(*t);
                }
            }
            FlowControl::Return => self.returned(b),
            FlowControl::ConditionalBranch | FlowControl::IndirectBranch => {}
            _ => {
                if let Some(t) = self.s.blocks[b].succs.first() {
                    self.s.blocks[b].end = End::To(*t);
                }
            }
        }
    }

    fn returned(&mut self, b: usize) {
        let regs = self.s.regs;
        let (eax, edx, st0) = (self.read(b, Loc::Reg(regs.eax)), self.read(b, Loc::Reg(regs.edx)), self.read(b, regs.st(0)));
        self.s.blocks[b].end = End::Return { eax, edx, st0 };
    }

    fn string(&mut self, i: &Instruction) -> bool {
        // SSE2 has moves of the same names.
        if self.p.object && !i.is_string_instruction() {
            return false;
        }
        let r = self.s.regs;
        let addr = i.ip32();
        let (edi, esi) = (Loc::Reg(0x1c), Loc::Reg(0x18));
        let unit = match i.mnemonic() {
            Mnemonic::Stosb | Mnemonic::Movsb | Mnemonic::Scasb | Mnemonic::Cmpsb => 1,
            Mnemonic::Stosw | Mnemonic::Movsw | Mnemonic::Scasw | Mnemonic::Cmpsw => 2,
            Mnemonic::Stosd | Mnemonic::Movsd | Mnemonic::Scasd | Mnemonic::Cmpsd => 4,
            _ => return false,
        };
        if i.op0_kind() == OpKind::Register && !matches!(i.mnemonic(), Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd) {
            return false;
        }
        let repeated = i.has_rep_prefix() || i.has_repne_prefix();
        let count = if repeated { self.get(Loc::Reg(r.ecx), 0, 4, addr) } else { self.put(Kind::Const(1), Vec::new(), 4, addr) };
        let units = self.put(Kind::Const(unit), Vec::new(), 4, addr);
        let bytes = if unit == 1 { count } else { self.put(Kind::Op(OpCode::Int(IntOp::Multiply)), vec![count, units], 4, addr) };
        let to = self.get(edi, 0, 4, addr);
        let ahead = |s: &mut Self, l: Loc, from: Id| {
            let v = s.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![from, bytes], 4, addr);
            s.set(l, 0, v, addr);
        };
        match i.mnemonic() {
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd => {
                let v = self.get(Loc::Reg(r.eax), 0, unit as u32, addr);
                self.effect(Kind::Text(Text::Fill), vec![to, v, bytes], 0, addr);
                ahead(self, edi, to);
            }
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd => {
                let from = self.get(esi, 0, 4, addr);
                self.effect(Kind::Text(Text::Copy), vec![to, from, bytes], 0, addr);
                ahead(self, edi, to);
                ahead(self, esi, from);
            }
            Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd => {
                let from = self.get(esi, 0, 4, addr);
                // Only a string that's known is compared in bytes with the zero after it.
                let string = |id: Id| self.weave.s.constant(id).and_then(|a| self.p.image.cstr(a as u32)).filter(|t| !t.is_empty()).map(|t| t.len() as u64 + 1);
                let known = self.p.visual && unit == 1 && self.weave.s.constant(count).is_some_and(|n| [from, to].iter().any(|s| string(*s) == Some(n)));
                let mut from_to = vec![from, to, bytes];
                from_to.extend(known.then_some(count));
                let same = self.effect(Kind::Text(Text::Compare), from_to, 1, addr);
                let zf = self.flag(0x206);
                self.keep(zf, same);
                if self.p.object {
                    // Where they weren't the same, nothing looks at how far it came.
                    ahead(self, edi, to);
                    ahead(self, esi, from);
                } else {
                    for l in [edi, esi] {
                        let u = self.put(Kind::Undef, Vec::new(), 4, addr);
                        self.keep(l, u);
                    }
                }
            }
            _ => {
                // What's left in ecx is the count less the bytes read, the zero included: `~ecx - 1`
                // or `-ecx - 2` afterwards is the length.
                let n = self.effect(Kind::Text(Text::Length), vec![to], 4, addr);
                let two = self.put(Kind::Const(2), Vec::new(), 4, addr);
                let sum = self.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![n, two], 4, addr);
                let left = self.put(Kind::Op(OpCode::Int(IntOp::Negate)), vec![sum], 4, addr);
                self.keep(Loc::Reg(r.ecx), left);
                let one = self.put(Kind::Const(1), Vec::new(), 4, addr);
                let past = self.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![n, one], 4, addr);
                let end = self.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![to, past], 4, addr);
                self.keep(edi, end);
                return true;
            }
        }
        if repeated {
            let zero = self.put(Kind::Const(0), Vec::new(), 4, addr);
            self.keep(Loc::Reg(r.ecx), zero);
        }
        true
    }

    /// Floating-point instructions that are a library function's whole work.
    fn math(&mut self, i: &Instruction) -> bool {
        let regs = self.s.regs;
        let addr = i.ip32();
        let two = |n: &'static str| (n, 2);
        // The number the logarithm is multiplied by says which logarithm it is.
        let scale = |s: &Self| {
            let k = s.s.code.partition_point(|c| c.ip32() < addr);
            s.s.code.get(..k).unwrap_or(&[]).iter().rev().take(6).find_map(|c| match c.mnemonic() {
                Mnemonic::Fldln2 => Some("log"),
                Mnemonic::Fldlg2 => Some("log10"),
                _ => None,
            })
        };
        let (name, takes) = match i.mnemonic() {
            Mnemonic::Fsin => ("sin", 1),
            Mnemonic::Fcos => ("cos", 1),
            Mnemonic::Fsqrt => ("sqrt", 1),
            Mnemonic::Fabs => ("fabs", 1),
            Mnemonic::Fpatan => two("atan2"),
            Mnemonic::Fyl2x => match scale(self) {
                Some(n) => two(n),
                None => return false,
            },
            Mnemonic::Fptan => ("tan", 1),
            _ => return false,
        };
        let mut st: Vec<Id> = (0..8).map(|n| self.now(regs.st(n))).collect();
        let x = st.remove(0);
        let mut ins = vec![x];
        if takes == 2 {
            let y = st.remove(0);
            if name == "atan2" {
                // `atan` puts a one there.
                ins = vec![y, x];
            }
        }
        let v = self.put(Kind::Math(name), ins, 10, addr);
        st.insert(0, v);
        if i.mnemonic() == Mnemonic::Fptan {
            let one = self.put(Kind::Undef, Vec::new(), 10, addr);
            st.insert(0, one);
        }
        for (n, v) in st.into_iter().take(8).enumerate() {
            self.keep(regs.st(n as u32), v);
        }
        true
    }

    fn flag(&self, offset: u32) -> Loc {
        Loc::Reg(offset)
    }

    fn instruction(&mut self, k: usize, i: &Instruction, b: usize) {
        let ops = self.lifted;
        let addr = i.ip32();
        // Nothing needs the half of `eax` that the status word leaves as it was.
        if i.mnemonic() == Mnemonic::Fnstsw && i.op0_register() == Register::AX {
            let zero = self.put(Kind::Const(0), Vec::new(), 4, addr);
            let l = Loc::Reg(self.s.regs.eax);
            self.keep(l, zero);
        }
        let mut temps: HashMap<u64, Id> = HashMap::new();
        // Under what condition the rest of the instruction isn't done.
        let mut skipped: Option<Id> = None;
        for o in &ops[k] {
            match o.code {
                OpCode::BranchConditional if self.p.object && i.flow_control() == FlowControl::Next => {
                    skipped = Some(self.input(&o.ins[1], &temps, addr));
                    continue;
                }
                OpCode::Branch | OpCode::BranchConditional | OpCode::BranchIndirect | OpCode::Return => {
                    if o.code == OpCode::BranchConditional && i.flow_control() == FlowControl::ConditionalBranch {
                        let mut cond = self.input(&o.ins[1], &temps, addr);
                        // `jbe` after `test` says the comparison was of unsigned numbers, though
                        // it comes to the same as `je`.
                        let n = self.s.node(cond).clone();
                        if matches!(i.mnemonic(), Mnemonic::Jbe | Mnemonic::Ja)
                            && n.ins.len() == 2
                            && self.s.constant(n.ins[1]) == Some(0)
                            && matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual)))
                        {
                            let r = self.put(Kind::Op(OpCode::Int(IntOp::LessThanOrEqual(IntSign::Unsigned))), n.ins, 1, addr);
                            cond = if i.mnemonic() == Mnemonic::Ja { self.put(Kind::Op(OpCode::Bool(BoolOp::Negate)), vec![r], 1, addr) } else { r };
                        }
                        let s = &self.s.blocks[b].succs;
                        if let (Some(yes), Some(no)) = (s.first().copied(), s.get(1).copied()) {
                            self.s.blocks[b].end = End::If { cond, yes, no };
                        }
                    }
                    if o.code == OpCode::BranchIndirect {
                        let size = 4;
                        let index = match i.memory_index() {
                            Register::None => None,
                            r => Some(Loc::Reg(u32::from(r.number() as u8) * 4)),
                        };
                        if let Some(l) = index {
                            let value = self.get(l, 0, size, addr);
                            let to = self.s.blocks[b].succs.clone();
                            self.s.blocks[b].end = End::Switch { value, to };
                        }
                    }
                    continue;
                }
                OpCode::Store => {
                    let at = self.input(&o.ins[0], &temps, addr);
                    let v = self.input(&o.ins[1], &temps, addr);
                    self.store(at, v, addr);
                    continue;
                }
                _ => {}
            }
            let ins: Vec<Id> = o.ins.iter().map(|v| self.input(v, &temps, addr)).collect();
            let Some(out) = o.out else { continue };
            let v = match o.code {
                OpCode::Load => {
                    if i.memory_segment() == Register::FS {
                        self.put(Kind::Undef, Vec::new(), out.size, addr)
                    } else {
                        self.load(ins[0], out.size, addr)
                    }
                }
                // A push of ST0 by `fstp` narrows; copies between the registers are only that.
                code => self.put(Kind::Op(code), ins, out.size, addr),
            };
            match out.space {
                Space::Unique => {
                    temps.insert(out.offset, v);
                    // Parts of a temporary are read by their own offsets.
                }
                Space::Register => {
                    let (l, k) = self.whole(&out);
                    let v = match skipped {
                        Some(c) => {
                            let old = self.get(l, k, out.size, addr);
                            self.put(Kind::Pick, vec![c, old, v], out.size, addr)
                        }
                        None => v,
                    };
                    self.set(l, k, v, addr);
                }
                Space::Ram => {
                    let at = self.put(Kind::Const(out.offset), Vec::new(), 4, addr);
                    self.store(at, v, addr);
                }
                Space::Const => {}
            }
        }
    }

    fn input(&mut self, v: &Varnode, temps: &HashMap<u64, Id>, addr: u32) -> Id {
        match v.space {
            Space::Const => self.put(Kind::Const(v.offset), Vec::new(), v.size, addr),
            Space::Register => {
                let (l, k) = self.whole(v);
                self.get(l, k, v.size, addr)
            }
            Space::Unique => match temps.get(&v.offset) {
                Some(t) => {
                    let t = self.s.resolve(*t);
                    if self.s.nodes[t as usize].size > v.size { self.part(t, 0, v.size, addr) } else { t }
                }
                None => {
                    let inside = temps
                        .iter()
                        .find(|(o, t)| **o < v.offset && v.offset + u64::from(v.size) <= **o + u64::from(self.s.node(**t).size))
                        .map(|(o, t)| (*o, *t));
                    match inside {
                        Some((o, t)) => {
                            let t = self.s.resolve(t);
                            self.part(t, (v.offset - o) as u32, v.size, addr)
                        }
                        None => self.put(Kind::Undef, Vec::new(), v.size, addr),
                    }
                }
            },
            Space::Ram => {
                let at = self.put(Kind::Const(v.offset), Vec::new(), 4, addr);
                self.load(at, v.size, addr)
            }
        }
    }

    fn call(&mut self, i: &Instruction) -> Id {
        let addr = i.ip32();
        let regs = self.s.regs;
        let target = self.shape.through.get(&addr).map_or_else(|| call_target(self.p, i), |s| Target::Import(*s));
        let tail = !matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
        let depth = self.shape.depth.get(&addr).copied().unwrap_or(0) + if tail { 4 } else { 0 };
        let mut ins = Vec::new();
        let mut slot = None;
        let mut proto = match target {
            Target::Direct(t) | Target::Import(t) => {
                ins.push(self.put(Kind::Const(u64::from(t)), Vec::new(), 4, addr));
                let known = self.shapes.protos.get(&t).cloned();
                match self.shape.indirect.get(&addr).filter(|_| known.is_none() && self.p.open.contains(&t)) {
                    Some((n, own)) => {
                        let (pops, convention) = if *own { (4 * n, Convention::Stdcall) } else { (0, Convention::Cdecl) };
                        Proto { stack: *n, pops, convention, gives: Gives::Int(4), returns: true, ..Proto::default() }
                    }
                    None => known.unwrap_or_default(),
                }
            }
            Target::Pointer => {
                let to = if i.op0_kind() == OpKind::Register {
                    self.get(Loc::Reg(u32::from(i.op0_register().number() as u8) * 4), 0, 4, addr)
                } else {
                    self.pointer(i, addr)
                };
                ins.push(to);
                let (n, own) = self.shape.indirect.get(&addr).copied().unwrap_or((0, true));
                let mut p = Proto {
                    stack: n,
                    pops: if own { 4 * n } else { 0 },
                    convention: if own { Convention::Stdcall } else { Convention::Cdecl },
                    gives: Gives::Int(4),
                    returns: true,
                    ..Proto::default()
                };
                if tail {
                    p.stack = self.shapes.protos.get(&self.f.entry).map_or(0, |p| p.stack);
                    p.pops = 4 * p.stack;
                }
                // Loaded from the table an object starts with, and the object in ecx.
                let object = self.table_owner(to).filter(|_| !self.p.c);
                if let Some((o, k)) = object {
                    let ecx = self.get(Loc::Reg(regs.ecx), 0, 4, addr);
                    if self.same_value(ecx, o) && (own || n == 0) {
                        p.convention = Convention::This;
                        p.ecx = true;
                        slot = Some(k);
                    }
                }
                if self.float_after(i) {
                    p.gives = Gives::Float;
                }
                p
            }
        };
        let named = proto.name.as_deref();
        let helper = named.and_then(facts::helper).or_else(|| named.filter(|_| self.p.object).and_then(facts::later));
        if proto.varargs {
            let n = self.shape.waiting.get(&addr).copied().unwrap_or(0);
            let k = self.s.code.partition_point(|c| c.ip32() <= addr);
            proto.stack = if tail {
                // Where this function's own were is all there can be for it.
                self.shapes.protos.get(&self.f.entry).map_or(0, |p| p.stack)
            } else {
                crate::shape::cleaned_of_any(self.s.code.get(k..).unwrap_or(&[])).map_or(n, |c| c.min(n))
            };
        }
        // The caller takes off fewer than the callee looks at: the last ones have defaults it
        // tests for, or were never passed.
        if proto.convention == Convention::Cdecl && proto.stack > 0 && !tail {
            let k = self.s.code.partition_point(|c| c.ip32() <= addr);
            if let Some(n) = self.s.code.get(k).filter(|c| c.mnemonic() == Mnemonic::Add).and_then(crate::shape::by_number) {
                proto.stack = proto.stack.min(n as u32 / 4);
            }
        }
        if proto.ecx {
            ins.push(self.get(Loc::Reg(regs.ecx), 0, 4, addr));
        }
        if proto.edx {
            ins.push(self.get(Loc::Reg(regs.edx), 0, 4, addr));
        }
        for r in regs.chosen(&proto) {
            ins.push(self.get(Loc::Reg(r), 0, 4, addr));
        }
        for n in 0..proto.floats {
            ins.push(self.get(regs.st(n), 0, 10, addr));
        }
        let mut n = 0;
        while n < proto.stack {
            let k = self.passes.at(depth + 4 * n as i32, addr);
            // An eight-byte number is one argument.
            if !self.object_at(k) && self.wide.contains(&k) && n + 1 < proto.stack {
                let v = self.get(Loc::Slot(k), 0, 8, addr);
                n += 2;
                // Two words that are nothing to each other only happen to be where one was.
                let halves = self.s.node(v).clone();
                if halves.kind == Kind::Op(OpCode::Piece) && !self.two_of_one(halves.ins[0], halves.ins[1]) {
                    ins.extend([halves.ins[1], halves.ins[0]]);
                } else {
                    ins.push(v);
                }
                continue;
            }
            let low = self.load_slot(k, addr);
            // The halves of one number are one argument.
            let outside = matches!(target, Target::Direct(t) if self.p.open.contains(&t));
            if outside && n + 1 < proto.stack && !self.object_at(k + 4) {
                let high = self.load_slot(k + 4, addr);
                if let Some(whole) = self.joined(high, low, addr) {
                    ins.push(whole);
                    n += 2;
                    continue;
                }
            }
            ins.push(low);
            n += 1;
        }
        let gives = proto.gives;
        let floats = proto.floats;
        // The compiler's own: finding room for a big frame, and looking whether its end was written over.
        let k = self.s.code.partition_point(|c| c.ip32() < addr);
        let probe = helper == Some(facts::Helper::Stack) && facts::room(&self.s.code[..k]).is_some();
        if probe || !tail && matches!((target, self.p.check), (Target::Direct(t), Some((c, _))) if t == c) {
            let v = self.put(Kind::Undef, Vec::new(), 4, addr);
            self.keep(Loc::Reg(if probe { regs.eax } else { regs.ecx }), v);
            return v;
        }
        let id = self.effect(Kind::Call(Box::new(Callee { target, proto, slot, helper })), ins, 4, addr);
        for (l, r) in [(regs.eax, Register::EAX), (regs.ecx, Register::ECX), (regs.edx, Register::EDX)] {
            if !self.shapes.loses(target, r) {
                continue;
            }
            let v = if l == regs.ecx { self.put(Kind::Undef, Vec::new(), 4, addr) } else { self.put(Kind::Gave(Loc::Reg(l)), vec![id], 4, addr) };
            self.keep(Loc::Reg(l), v);
        }
        // The floating-point stack: arguments taken off, the result put on.
        let mut left: Vec<Id> = (floats..8).map(|n| self.now(regs.st(n))).collect();
        if gives == Gives::Float {
            let v = self.put(Kind::Gave(regs.st(0)), vec![id], 10, addr);
            left.insert(0, v);
        }
        for (n, v) in left.into_iter().take(8).enumerate() {
            self.keep(regs.st(n as u32), v);
        }
        id
    }

    /// The number of eight bytes two words are the halves of, when they are.
    fn joined(&mut self, high: Id, low: Id, addr: u32) -> Option<Id> {
        if self.two_of_one(high, low) {
            return Some(self.put(Kind::Op(OpCode::Piece), vec![high, low], 8, addr));
        }
        let low = self.s.resolve(low);
        if crate::divide::sign_of(&self.s, high) == Some(low) {
            return Some(self.put(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))), vec![low], 8, addr));
        }
        let n = self.s.node(high);
        let whole = (n.kind == Kind::Op(OpCode::Subpiece) && self.s.constant(n.ins[1]) == Some(4)).then(|| self.s.resolve(n.ins[0]))?;
        let l = self.s.node(low);
        let same = l.kind == Kind::Op(OpCode::Subpiece) && self.s.constant(l.ins[1]) == Some(0) && self.s.resolve(l.ins[0]) == whole;
        (same && self.s.node(whole).size == 8).then_some(whole)
    }

    /// Whether two words are the halves of what one call gave.
    fn two_of_one(&self, hi: Id, lo: Id) -> bool {
        let (a, b) = (self.s.node(hi), self.s.node(lo));
        matches!((&a.kind, &b.kind), (Kind::Gave(_), Kind::Gave(_))) && self.s.resolve(a.ins[0]) == self.s.resolve(b.ins[0])
    }

    /// Whether the code after a call takes a number the call left on the floating-point stack.
    fn float_after(&self, i: &Instruction) -> bool {
        let k = self.s.code.partition_point(|c| c.ip32() <= i.ip32());
        crate::shape::float_taken(self.s.code.get(k..).unwrap_or(&[]))
    }

    fn pointer(&mut self, i: &Instruction, addr: u32) -> Id {
        let reg = |r: Register| Loc::Reg(u32::from(r.number() as u8) * 4);
        let mut at = self.put(Kind::Const(u64::from(i.memory_displacement32())), Vec::new(), 4, addr);
        if i.memory_index() != Register::None {
            let x = self.get(reg(i.memory_index()), 0, 4, addr);
            let n = self.put(Kind::Const(u64::from(i.memory_index_scale())), Vec::new(), 4, addr);
            let x = if i.memory_index_scale() == 1 { x } else { self.put(Kind::Op(OpCode::Int(IntOp::Multiply)), vec![x, n], 4, addr) };
            at = self.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![x, at], 4, addr);
        }
        if i.memory_base() != Register::None {
            let x = self.get(reg(i.memory_base()), 0, 4, addr);
            at = self.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![x, at], 4, addr);
        }
        self.load(at, 4, addr)
    }

    /// For a callee loaded as `[[object]+k]`: the object and `k`.
    fn table_owner(&self, to: Id) -> Option<(Id, u32)> {
        let n = self.s.node(to);
        if n.kind != Kind::Load {
            return None;
        }
        let at = self.s.node(n.ins[0]);
        let (table, k) = match at.kind {
            Kind::Op(OpCode::Int(IntOp::Add)) => (self.s.resolve(at.ins[0]), self.s.constant(at.ins[1])? as u32),
            _ => (self.s.resolve(n.ins[0]), 0),
        };
        let t = &self.s.nodes[table as usize];
        (t.kind == Kind::Load && t.size == 4 && k < 0x1000 && k.is_multiple_of(4)).then(|| (self.s.resolve(t.ins[0]), k))
    }

    fn same_value(&self, a: Id, b: Id) -> bool {
        let (a, b) = (self.s.resolve(a), self.s.resolve(b));
        if a == b {
            return true;
        }
        let (x, y) = (&self.s.nodes[a as usize], &self.s.nodes[b as usize]);
        x.kind == y.kind
            && (matches!(x.kind, Kind::Const(_) | Kind::Stack(_) | Kind::Load | Kind::Op(OpCode::Int(IntOp::Add)))
                || self.p.visual && matches!(x.kind, Kind::Op(OpCode::Int(IntOp::Multiply | IntOp::ShiftLeft))))
            && x.ins.len() == y.ins.len()
            && x.ins.iter().zip(&y.ins).all(|(p, q)| self.same_value(*p, *q))
    }

    /// The places on the stack read or written through what was only found to be their address when
    /// all of the function had been read: they have to be somewhere.
    fn found_late(&self) -> Vec<i32> {
        let live = self.s.live();
        let nodes = self.weave.s.nodes.iter().enumerate().filter(|(id, n)| live[*id] && matches!(n.kind, Kind::Load | Kind::Store));
        let places = nodes.filter_map(|(_, n)| if let Kind::Stack(k) = self.s.node(n.ins[0]).kind { Some(k) } else { None });
        places.filter(|k| !self.object_at(*k)).collect()
    }

    /// Whether a value was made by such an instruction.
    fn done_by(&self, id: Id, by: Mnemonic) -> bool {
        let at = self.s.node(id).addr;
        let k = self.s.code.partition_point(|c| c.ip32() < at);
        self.s.code.get(k).is_some_and(|c| c.ip32() == at && c.mnemonic() == by)
    }

    /// The stack addresses used for anything but loading and storing right there.
    fn find_escapes(&mut self) {
        for (_, a) in self.guard.map_or(&[][..], |g| &g.states) {
            if let Some(Act::Destroy(Place::Stack(k), _)) = a
                && (*k < g_state(self.guard) - 8 || *k >= 4)
            {
                self.escapes.insert(*k);
            }
        }
        let live = self.s.live();
        for (id, n) in self.weave.s.nodes.iter().enumerate() {
            if !live[id] {
                continue;
            }
            // Written all in one go, more than any number has.
            if self.p.object
                && n.kind == Kind::Store
                && self.s.node(n.ins[1]).size > 10
                && let Kind::Stack(o) = self.s.node(n.ins[0]).kind
            {
                self.escapes.insert(o);
            }
            for (k, i) in n.ins.iter().enumerate() {
                if let Kind::Stack(o) = self.s.node(*i).kind {
                    let direct = k == 0 && matches!(n.kind, Kind::Load | Kind::Store);
                    let compared = self.p.object
                        && !self.p.kept
                        && matches!(n.kind, Kind::Op(OpCode::Int(IntOp::LessThan(IntSign::Unsigned) | IntOp::LessThanOrEqual(IntSign::Unsigned))));
                    if compared {
                        self.ends.insert(o);
                    } else if !direct {
                        // `strcat` starts one below where the string does.
                        let visual = self.p.visual && !self.p.object;
                        let below = visual && n.kind == Kind::Phi && self.done_by(*i, Mnemonic::Dec);
                        // A pointer that goes on from there may look at what's before it too.
                        let back = if visual && n.kind == Kind::Phi { self.looks_back(id as Id) } else { 0 };
                        self.escapes.insert(o + i32::from(below) - back);
                    }
                }
            }
        }
        self.copied.retain(|k, _| !self.escapes.contains(k));
        self.escapes.extend(self.copied.keys());
        let first = self.escapes.first().copied();
        let (ends, starts) = self.ends.iter().partition(|e| first.is_some_and(|f| f < **e));
        self.ends = ends;
        self.escapes.extend::<BTreeSet<i32>>(starts);
    }

    /// The objects with a virtual base: where that is, is found in the table the object starts with.
    fn with_shared_bases(&self) -> BTreeSet<i32> {
        let s = &self.weave.s;
        let mut out = BTreeSet::new();
        if !self.p.visual || self.p.object {
            return out;
        }
        let load = |id: Id| {
            let n = s.node(id);
            // An index is counted once.
            let once = n.kind == Kind::Op(OpCode::Int(IntOp::Multiply)) && s.constant(n.ins[1]) == Some(1);
            let n = if once { s.node(n.ins[0]) } else { n };
            (n.kind == Kind::Load).then(|| n.ins[0])
        };
        for n in s.nodes.iter().filter(|n| n.kind == Kind::Op(OpCode::Int(IntOp::Add))) {
            for (a, b) in [(n.ins[0], n.ins[1]), (n.ins[1], n.ins[0])] {
                // What's four bytes into the table is how far on the first such base is.
                if let Kind::Stack(k) = s.node(a).kind
                    && let Some(at) = load(b)
                    && let (crate::copies::From::Value(table), 4) = crate::copies::apart(s, at)
                    && let Some(from) = load(table)
                    && let Kind::Stack(object) = s.node(from).kind
                    && (object..object + 16).contains(&k)
                {
                    out.insert(object);
                }
            }
        }
        out
    }

    /// Say which states those are that weren't known where they were stored.
    fn later_states(&mut self) {
        let s = &mut self.weave.s;
        for id in 0..s.nodes.len() {
            if s.nodes[id].kind == Kind::State(LATER) {
                let v = s.nodes[id].ins.first().copied().and_then(|v| Some((s.constant(v)?, s.node(v).size)));
                s.nodes[id].ins.clear();
                match v {
                    Some((c, size)) => s.nodes[id].kind = Kind::State(if size == 4 { c as u32 as i32 } else { c as i32 }),
                    None => {
                        let b = s.nodes[id].block as usize;
                        s.blocks[b].effects.retain(|e| *e as usize != id);
                    }
                }
            }
        }
    }

    /// How far before a pointer that's stepped along something is read or written.
    fn looks_back(&self, pointer: Id) -> i32 {
        let s = &self.weave.s;
        let mut most = 0;
        for n in s.nodes.iter().filter(|n| matches!(n.kind, Kind::Load | Kind::Store)) {
            let at = s.node(n.ins[0]);
            if at.kind == Kind::Op(OpCode::Int(IntOp::Add))
                && s.resolve(at.ins[0]) == pointer
                && let Some(c) = s.constant(at.ins[1])
            {
                most = most.max(-(c as u32 as i32)).min(256);
            }
        }
        most
    }

    /// How much of each place on the stack is read or written through a pointer that may be to it
    /// or to another such place.
    fn through_a_choice(&self) -> BTreeMap<i32, i32> {
        let s = &self.weave.s;
        let mut out: BTreeMap<i32, i32> = BTreeMap::new();
        if !self.p.visual || self.p.object {
            return out;
        }
        let place = |i: &Id| if let Kind::Stack(k) = s.node(*i).kind { Some(k) } else { None };
        let mut either: BTreeMap<Id, BTreeSet<i32>> = BTreeMap::new();
        for (id, n) in s.nodes.iter().enumerate().filter(|(_, n)| n.kind == Kind::Phi) {
            let places: BTreeSet<i32> = n.ins.iter().filter_map(place).collect();
            if places.len() > 1 {
                either.insert(id as Id, places);
            }
        }
        for n in s.nodes.iter().filter(|n| matches!(n.kind, Kind::Load | Kind::Store)) {
            if let (crate::copies::From::Value(pointer), far) = crate::copies::apart(s, n.ins[0])
                && let Some(places) = either.get(&s.resolve(pointer))
                && (0..4096).contains(&far)
            {
                let size = if n.kind == Kind::Store { s.node(n.ins[1]).size } else { n.size };
                for k in places {
                    let e = out.entry(*k).or_default();
                    *e = (*e).max(far as i32 + size as i32);
                }
            }
        }
        out
    }

    /// How far a pointer that starts at a place on the stack goes in a loop that's done a number of
    /// times that's known: that's an array, whose other elements may be used by their own places.
    fn walked(&self) -> BTreeMap<i32, i32> {
        let s = &self.weave.s;
        let mut out: BTreeMap<i32, i32> = BTreeMap::new();
        if !self.p.visual || self.p.object {
            return out;
        }
        // What a variable starts from, and how much is added each time round.
        let steps = |id: Id| {
            let n = s.node(id);
            let [a, b] = n.ins[..] else { return None };
            [(a, b), (b, a)].into_iter().find_map(|(from, next)| {
                let sum = s.node(next);
                let Kind::Op(OpCode::Int(op @ (IntOp::Add | IntOp::Subtract))) = sum.kind else { return None };
                let by = i64::from(s.constant(sum.ins[1])? as u32 as i32);
                (s.resolve(sum.ins[0]) == id).then_some((from, s.resolve(next), if op == IntOp::Add { by } else { -by }))
            })
        };
        let phis: Vec<Id> = (0..s.nodes.len() as Id).filter(|i| s.nodes[*i as usize].kind == Kind::Phi && s.resolve(*i) == *i).collect();
        for p in &phis {
            let Some((from, _, by @ 1..=1024)) = steps(*p) else { continue };
            let Kind::Stack(k) = s.node(from).kind else { continue };
            let block = s.node(*p).block;
            // How often it's done, by what else is counted there.
            let times = phis.iter().filter(|q| s.node(**q).block == block).find_map(|q| {
                let (start, next, each) = steps(*q)?;
                let start = i64::from(s.constant(start)? as u32 as i32);
                s.nodes.iter().find_map(|c| {
                    let Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))) = c.kind else { return None };
                    let [a, b] = c.ins[..] else { return None };
                    let end = i64::from(s.constant(b)? as u32 as i32);
                    (s.resolve(a) == next && each != 0 && (end - start) % each == 0).then(|| (end - start) / each).filter(|n| (2..=4096).contains(n))
                })
            });
            let Some(times) = times else { continue };
            let mut far = 0;
            for n in s.nodes.iter().filter(|n| matches!(n.kind, Kind::Load | Kind::Store)) {
                if let (crate::copies::From::Value(v), at) = crate::copies::apart(s, n.ins[0])
                    && s.resolve(v) == *p
                    && (0..by).contains(&at)
                {
                    far = far.max(at + i64::from(if n.kind == Kind::Store { s.node(n.ins[1]).size } else { n.size }));
                }
            }
            if far > 0 {
                let e = out.entry(k).or_default();
                *e = (*e).max((by * (times - 1) + far) as i32);
            }
        }
        out
    }

    /// Where room was made on the stack, and where each ends: an object put where a call takes it
    /// from has only that.
    fn rooms(&self) -> BTreeMap<i32, i32> {
        let mut out: BTreeMap<i32, i32> = BTreeMap::new();
        let mut last = None;
        for i in &self.s.code {
            let made =
                crate::passed::makes(i).filter(|_| self.passes.mark(i.ip32()).is_none()).and_then(|n| self.shape.depth.get(&i.ip32()).map(|d| (d - n, *d)));
            if let Some((a, b)) = made {
                // One right after another make room for one thing.
                let b = last.filter(|l: &(i32, i32)| l.0 == b).map_or(b, |l| l.1);
                let e = out.entry(a).or_insert(b);
                *e = b.min(*e);
                last = Some((a, b));
            } else {
                last = None;
            }
        }
        out
    }

    /// How much of each place on the stack is copied word after word from one other place: that
    /// much is one structure.
    fn copied_words(&self) -> BTreeMap<i32, i32> {
        let mut out: BTreeMap<i32, i32> = BTreeMap::new();
        if !self.p.visual || self.p.object {
            return out;
        }
        let mut pairs: BTreeSet<(u32, i32, crate::copies::From, i64)> = BTreeSet::new();
        for (k, v) in &self.words {
            let load = self.s.node(*v);
            if load.kind == Kind::Load && load.size == 4 {
                let (from, far) = crate::copies::apart(&self.s, load.ins[0]);
                if from != crate::copies::From::Stack {
                    pairs.insert((load.block, *k, from, far));
                }
            }
        }
        for (b, k, from, far) in &pairs {
            let n = (1..16).take_while(|j| pairs.contains(&(*b, k + 4 * j, *from, far + 4 * i64::from(*j)))).count() as i32;
            // Two words may be two variables read from members next to each other.
            if n > 1 {
                let e = out.entry(*k).or_default();
                *e = (*e).max(4 + 4 * n);
            }
        }
        out
    }

    /// How far each object with its address taken goes: up to the next one, or to where the
    /// saved registers start.
    fn extents(&self) -> Vec<(i32, i32)> {
        let saves: Vec<i32> = self.shape.saves.iter().filter_map(|a| self.shape.depth.get(a).map(|d| d - 4)).collect();
        let rooms = self.rooms();
        // What a callee goes into is one thing, though the address of a part of it is taken too.
        let mut needs: Vec<(i32, i32)> = Vec::new();
        let words = self.copied_words();
        let shared = self.with_shared_bases();
        let mut chosen = self.through_a_choice();
        for (k, n) in self.walked() {
            let e = chosen.entry(k).or_default();
            *e = (*e).max(n);
        }
        // A number that isn't at a multiple of its size is no variable: it's in the packed one it's after.
        for (k, size) in self.touched.iter().filter(|(k, n)| self.p.visual && !self.p.object && **n > 1 && k.rem_euclid((**n).min(4) as i32) != 0) {
            if let Some(start) = self.escapes.range(..k).next_back().filter(|s| k - **s < 256) {
                let e = chosen.entry(*start).or_default();
                *e = (*e).max(k - start + *size as i32);
            }
        }
        for k in &self.escapes {
            let n = self.shapes.rooms.get(&self.f.entry).and_then(|r| r.get(k)).or_else(|| self.copied.get(k)).copied().unwrap_or(1);
            let n = n.max(words.get(k).copied().unwrap_or(0)).max(chosen.get(k).copied().unwrap_or(0));
            let mut end = k + n;
            // The base it shares with others comes last in it, and its address is taken too.
            if shared.contains(k)
                && let Some(next) = self.escapes.range(k + 16..).next()
            {
                end = end.max(next + 1);
            }
            if *k < 0 {
                end = end.min(0);
            }
            end = self.guard.filter(|g| *k < g.state - 8).map_or(end, |g| end.min(g.state - 8));
            end = saves.iter().copied().filter(|s| *s > *k).fold(end, i32::min);
            end = self.check.filter(|c| c > k).map_or(end, |c| end.min(c));
            end = rooms.get(k).map_or(end, |r| end.min(*r));
            match needs.last_mut() {
                Some(l) if *k < l.1 => l.1 = l.1.max(end),
                _ => needs.push((*k, end)),
            }
        }
        let list: Vec<i32> = needs.iter().map(|n| n.0).collect();
        let mut out: Vec<(i32, i32)> = Vec::new();
        for (n, k) in list.iter().enumerate() {
            let mut end = if *k < 0 { 0 } else { k.div_euclid(4) * 4 + 4 };
            if let Some(g) = self.guard.filter(|g| *k < g.state - 8) {
                end = g.state - 8;
                for s in &g.states {
                    if let Some(Act::Flag(f)) = s.1
                        && f > *k
                    {
                        end = end.min(f);
                    }
                }
            }
            end = saves.iter().copied().filter(|s| *s > *k).fold(end, i32::min);
            end = rooms.get(k).map_or(end, |r| end.min(*r));
            end = self.check.filter(|c| c > k).map_or(end, |c| end.min(c));
            if let Some(next) = list.get(n + 1) {
                end = end.min(*next);
            }
            let least = needs[n].1;
            // Where the compiler keeps an object's address for its clean-up isn't the source's.
            if self.p.visual && !self.p.object {
                let states = self.guard.map_or(&[][..], |g| &g.states);
                let kept = states.iter().filter_map(|s| if let Some(Act::Destroy(Place::Held(at, _), _)) = s.1 { Some(at) } else { None });
                end = kept.filter(|at| at > k && *at >= least).fold(end, i32::min);
            }
            // Nothing has its address, so it's only what is copied.
            if self.copied.contains_key(k) && least <= end {
                out.push((*k, least));
                continue;
            }
            if let Some(e) = self.ends.range(k + 1..=end).find(|e| **e >= least) {
                out.push((*k, *e));
                continue;
            }
            // What's both put there and read back right there is a variable of its own.
            if let Some(own) = self.stored.range((k + 1).max(least)..end.max(k + 1).max(least)).find(|k| self.looked_at.contains(k)) {
                // One that's only put there is for whoever has the address, so the object goes on.
                let on = self.stored.range(own + 1..end).any(|k| !self.looked_at.contains(k));
                if !on {
                    end = *own;
                }
            }
            out.push((*k, end.max(k + 1)));
        }
        out.retain(|o| !self.passes.places().any(|p| (p.0..p.1).contains(&o.0)));
        out.extend(self.passes.places());
        // Where nothing was optimised, every other place is a variable of its own.
        for k in &self.framed {
            if !out.iter().any(|(a, b)| k >= a && k < b) {
                out.push((*k, k + self.touched.get(k).copied().unwrap_or(4) as i32));
            }
        }
        out.sort_unstable();
        out
    }
}

/// Whether a value is a number of the floating-point kind.
pub fn is_float(n: &Node, regs: &Regs) -> bool {
    match &n.kind {
        Kind::Op(OpCode::Float(o)) => {
            !matches!(o, FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::IsNaN | FloatOp::Truncate)
        }
        Kind::Gave(l) => *l == regs.st(0),
        Kind::Math(crate::bits::FROM_UNSIGNED) => true,
        _ => n.size == 10,
    }
}

/// Where the exception frame's state is.
fn g_state(g: Option<&Guard>) -> i32 {
    g.map_or(0, |g| g.state)
}

//! From linked P-code to statements: which values are written where they're used and which are
//! variables, and which values share a variable.

use crate::copies::apart as place_of;
use crate::facts::Helper;
use crate::guard::{Act, Guard, Place, part_of_this};
use crate::language::{Habits, Late};
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, OpCode, signed};
use crate::program::Program;
use crate::shape::{Convention, Gives, Proto, Shapes, Target};
use crate::ssa::{Callee, End, Id, Kind, Loc, Node, Ssa, Text, is_float};
use crate::tree::{Bin, Call, Expr, INT, Role, Slot, Source, Stmt, Thing, Ty, Un, Var, Where, Who, Whole};
use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Where something happens: a block, and the place in it.
type Point = (u32, u32);

/// Past everything in a block, where its last jump looks at its condition.
const LAST: u32 = u32::MAX;
/// Where the variables the next block expects are set.
const COPIES: u32 = u32::MAX - 1;

/// A form: whatever is checked and then read is, through a function that does both.
pub const ACCESSORS: u32 = 1;
/// A form: whatever was read into a register to be compared is kept in a variable.
pub const COMPARED: u32 = 2;
/// A form: so is what has a call's object in it, whatever was pushed before.
pub const APART: u32 = 4;
/// A form: an address worked out once is written wherever it's used ([`Choices::pointers`]).
pub const REPEATED: u32 = 8;
/// A form: whatever is read into the register it's read through is kept in a variable.
pub const SAME: u32 = 16;
/// A form: what a call takes is read before the call is written ([`Choices::before`]).
pub const BEFORE: u32 = 32;
/// What the original never makes a `float` on the way is a `double`, so that no compiler does.
pub const WIDE: u32 = 64;
/// All of them: each is tried alone, and then with those that did some good.
pub const FORMS: [u32; 6] = [BEFORE, ACCESSORS, COMPARED, APART, REPEATED, SAME];

/// How the raising can go either way; the search tries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Choices {
    /// Whether it gives something back, when nothing in the program says: `None` guesses.
    pub gives: Option<bool>,
    /// Repeat a computed value where it's used instead of keeping it in a variable.
    pub repeat: bool,
    /// Keep an address the original worked out once and used more than once.
    pub pointers: bool,
    /// Copies of whole structures, where words next to each other are copied.
    pub structures: bool,
    /// Hands back an object with a destructor, when it looks like it.
    pub object: bool,
    /// Its class has virtual functions, when it looks like a constructor or destructor of one.
    pub table: bool,
    /// Read what a call takes before the call is written, not among its arguments.
    pub before: bool,
    /// Which of the forms that fit some functions and not others to write ([`ACCESSORS`] and on).
    pub forms: u32,
    pub habits: Habits,
}

impl Choices {
    fn early(&self) -> bool {
        self.before || self.forms & BEFORE != 0
    }

    fn point(&self) -> bool {
        self.pointers && self.forms & REPEATED == 0
    }
}

#[derive(Debug, Clone)]
pub enum Out {
    To(usize),
    If(Expr, usize, usize),
    Switch(Expr, Vec<usize>),
    /// Where each number goes, and any other: a `switch` done with comparisons.
    Pick(Expr, Vec<(i64, usize)>, usize),
    Return(Option<Expr>),
    Stop,
}

#[derive(Debug, Clone)]
pub struct Piece {
    pub start: u32,
    pub body: Vec<Stmt>,
    pub out: Out,
    pub preds: Vec<usize>,
}

/// What has to be set on the way from one block to another.
type Edges = HashMap<(usize, usize), Vec<Stmt>>;

/// A function as blocks of statements.
#[derive(Debug, Clone)]
pub struct Raised {
    pub source: Source,
    pub blocks: Vec<Piece>,
    /// What to do on the way from one block to another, when it can't be done in either.
    pub edges: HashMap<(usize, usize), Vec<Stmt>>,
    /// What's done at the end of a block though only one of the blocks after it needs it: that block
    /// and the variable.
    pub early: HashMap<usize, Vec<(usize, Var)>>,
    /// Whether tests one after another are to be taken for a `switch`. The search for 32-bit Visual
    /// C++ has its own ways to them.
    pub picks: bool,
    /// See [`Habits::takes`].
    pub takes: bool,
    /// Cases that go on to the same code were followed by it.
    pub together: bool,
    /// The compiler makes one of the same ending written twice.
    pub shares: bool,
    /// Nothing was optimised: each jump in the code is one in the source.
    pub plain: bool,
    /// Blocks with a jump behind them that nothing gets to, and where it goes: past an `else`.
    pub elses: HashMap<usize, u32>,
    /// A way out of its own that a branch jumps to comes first in the source: it's put last because
    /// it's done under the condition.
    pub outward: bool,
    /// Endings that are alike were put together by the compiler: rather than a jump to one, each way has its own.
    pub parts: bool,
    /// Which side a short one goes on is told apart later ([`Habits::late`]).
    pub short: bool,
    /// See [`Habits::leaves`].
    pub leaves: bool,
    /// Its blocks are in the source's order (16-bit code whose loops nobody turned round).
    pub still: bool,
    /// See [`Habits::elses_first`].
    pub elses_first: bool,
    /// What the variables of a loop that the function starts with have the first time round.
    pub first: Vec<Stmt>,
    /// See [`Habits::tests_last`].
    pub tests_last: bool,
    /// Blocks, by address, whose last jump goes to what comes right after it: `c ? f() : (void)0`.
    pub hops: std::collections::BTreeSet<u32>,
    /// Blocks, by address, that test a copy of what they choose by, where that shows: a `switch` makes one.
    pub asked: Option<std::collections::BTreeSet<u32>>,
}

/// A use of a value, by the user's place and address, that has it change right after.
type Uses = HashMap<(u32, u32, Id), i64>;

struct Raise<'a> {
    s: &'a Ssa,
    p: &'a Program,
    live: Vec<bool>,
    users: Vec<Vec<User>>,
    /// The variable a value is kept in; `None` when it's written where it's used.
    named: Vec<Option<Var>>,
    keep: Vec<bool>,
    points: HashMap<Id, Vec<Point>>,
    clobbers: Vec<Vec<u32>>,
    /// Calls through an object, which of what they're given that is, and the variable made for it there.
    copies: Vec<(Id, usize, usize)>,
    /// Stores through an address of their own, and the variable for that.
    places: Vec<(Id, Var)>,
    /// Where the number each store puts somewhere is picked up ([`picked_up`]).
    picked: HashMap<u32, u32>,
    vars: Vec<Slot>,
    params: BTreeMap<i32, Var>,
    /// The registers its compiler chose to pass it arguments in.
    chosen: Vec<u32>,
    objects: Vec<(i32, i32, Var)>,
    /// Variables that are in one place one after the other: the first, and another.
    one_home: Vec<(Var, Var)>,
    /// Loads of one or two bytes that are made wider without a sign.
    unsigned: HashSet<Id>,
    /// Parameters that have a place on the stack: the store that puts each there, its slot and the place.
    homes: Vec<(Id, i32, Var)>,
    floats: HashSet<Id>,
    choices: Choices,
    member: bool,
    early: HashMap<usize, Vec<(usize, Var)>>,
    /// Where a variable goes up or down right after it's looked at, and the values that makes.
    steps: Uses,
    stepped: HashSet<Id>,
}

#[derive(Debug, Clone, Copy)]
enum User {
    Node(Id),
    /// A phi, by way of a block before it.
    Phi(u32),
    End(u32),
}

fn is_named(kind: &Kind) -> bool {
    matches!(kind, Kind::Phi)
}

pub fn raise(s: &Ssa, p: &Program, shapes: &Shapes, choices: Choices, guard: Option<&Guard>) -> Raised {
    let proto = shapes.protos.get(&s.entry).cloned().unwrap_or_default();
    let mut s = s.clone();
    let mut gives = returned(&mut s, &proto, choices);
    if p.object && gives == Some(Ty::Float(4)) && !singles(&s) {
        gives = Some(Ty::Float(8));
    }
    // What's above a byte given back is nobody's.
    if p.visual && matches!(gives, Some(Ty::Int(1 | 2, _))) {
        s.settle();
    }
    if p.visual && !p.object {
        let own = moved_on(&s);
        s.variables.extend(own);
    }
    let live = s.live();
    let n = s.nodes.len();
    let mut r = Raise {
        s: &s,
        p,
        live,
        users: vec![Vec::new(); n],
        named: vec![None; n],
        keep: vec![false; n],
        points: HashMap::new(),
        clobbers: vec![Vec::new(); s.blocks.len()],
        copies: Vec::new(),
        places: Vec::new(),
        picked: if s.step == 1 { picked_up(&s.code) } else { HashMap::new() },
        vars: Vec::new(),
        params: BTreeMap::new(),
        chosen: s.regs.chosen(&proto).collect(),
        objects: Vec::new(),
        one_home: Vec::new(),
        unsigned: HashSet::new(),
        homes: Vec::new(),
        floats: HashSet::new(),
        choices,
        member: proto.convention == Convention::This,
        early: HashMap::new(),
        steps: HashMap::new(),
        stepped: HashSet::new(),
    };
    r.find_users();
    if p.wide {
        // Whether anything still looks at the wider number or not: that's how it was read.
        let widened = |n: &&Node| n.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned)));
        r.unsigned = s.nodes.iter().filter(widened).map(|n| s.resolve(n.ins[0])).filter(|i| s.node(*i).kind == Kind::Load && s.node(*i).size < 4).collect();
    }
    r.find_floats(&proto, gives);
    r.decide();
    r.name(&proto);
    r.find_homes(&proto);
    r.find_copies();
    r.find_unset();
    r.find_places();
    if s.step > 1 {
        r.find_steps();
    }
    let (blocks, edges) = r.statements(gives);
    let early = std::mem::take(&mut r.early);
    let first = r.at_first();
    let params = r.arguments(&proto);
    let things = r.things(guard);
    let hops = crate::short::hops(&s, &p.image);
    let asked = (s.step > 1 && choices.habits.merges && !choices.habits.alone).then(|| crate::short::asked(&s, &p.image));
    let (anew, kept) = crate::short::stores(&s, &p.image);
    let source = Source {
        consts: BTreeMap::new(),
        gathered: false,
        idle: false,
        turned: s.turned,
        entry: s.entry,
        top: s.top,
        buffer: r.objects.iter().find(|o| Some(o.0) == s.buffer).map(|o| o.2),
        places: r.objects.iter().map(|(a, _, v)| (*v, *a)).collect(),
        homes: r.homes(),
        far: std::collections::BTreeSet::new(),
        anew,
        twice: std::collections::BTreeSet::new(),
        adds: crate::short::adds(&s, &p.image),
        steady: !s.held.is_empty(),
        one_home: std::mem::take(&mut r.one_home),
        scoped: std::collections::BTreeSet::new(),
        kept,
        apart: BTreeMap::new(),
        inner: BTreeMap::new(),
        mirrored: Vec::new(),
        vars: r.vars,
        gives,
        member: proto.convention == Convention::This,
        fast: proto.convention == Convention::Fast,
        stdcall: proto.convention == Convention::Stdcall,
        chosen: proto.chosen != 0,
        params,
        body: Vec::new(),
        object: choices.object && s.zeroed.iter().any(|k| *k != -4 || !s.guarded) && hands_back(&s),
        things,
        whole: Whole::Plain,
        table: None,
        base: None,
        inherited: 0,
        left: Vec::new(),
        notes: BTreeMap::new(),
    };
    Raised {
        source,
        blocks,
        edges,
        early,
        picks: s.code.is_empty() || !p.kept,
        takes: choices.habits.takes || p.visual && !p.object,
        together: false,
        shares: false,
        plain: false,
        elses: HashMap::new(),
        leaves: choices.habits.leaves,
        outward: s.flags && !choices.habits.elses_first,
        parts: choices.habits.elses_first,
        still: s.step > 1 && !choices.habits.alone,
        first,
        elses_first: choices.habits.elses_first,
        tests_last: choices.habits.tests_last,
        hops,
        asked,
        short: choices.habits.late != Late::Never,
    }
}

/// Whether every number given back was made a `float` first.
fn singles(s: &Ssa) -> bool {
    let mut all = s.blocks.iter().filter_map(|b| if let End::Return { st0, .. } = b.end { Some(s.node(st0)) } else { None }).peekable();
    let widened = Kind::Op(OpCode::Float(FloatOp::FloatToFloat));
    all.peek().is_some() && all.all(|n| n.kind == widened && s.node(n.ins[0]).size == 4 && s.node(n.ins[0]).kind != Kind::Load)
}

/// What stands for a value nothing has set, until the function is refused for it.
pub const UNSET: &str = "nothing has set this";

/// What asks whether something was thrown: the other way is a `try`'s body.
pub const CAUGHT: &str = "something was thrown";

/// Arguments of calls that were variables: a word loaded over the register its address was in,
/// and moved on there. As part of the call the compiler puts it in another register.
fn moved_on(s: &Ssa) -> Vec<Id> {
    use iced_x86::Mnemonic;
    let live = s.live();
    let mut uses: HashMap<Id, (u32, bool)> = HashMap::new();
    for n in s.nodes.iter().enumerate().filter(|(k, _)| live[*k] && s.resolve(*k as Id) == *k as Id).map(|n| n.1) {
        for i in &n.ins {
            let u = uses.entry(s.resolve(*i)).or_insert((0, true));
            u.0 += 1;
            // The object a member works on is in ecx anyway.
            u.1 &= matches!(&n.kind, Kind::Call(c) if c.proto.convention != Convention::This || n.ins.get(1) != Some(i));
        }
    }
    let at = |a: u32| s.code.get(s.code.partition_point(|i| i.ip32() < a)).filter(|i| i.ip32() == a);
    let on = |id: &Id| {
        let n = s.node(*id);
        if n.kind != Kind::Op(OpCode::Int(IntOp::Add)) || s.constant(n.ins[1]).is_none() || s.node(n.ins[0]).kind != Kind::Load {
            return false;
        }
        let from = s.node(n.ins[0]);
        let (Some(add), Some(load)) = (at(n.addr), at(from.addr)) else { return false };
        let r = load.op0_register();
        add.mnemonic() == Mnemonic::Add
            && add.op1_kind() != OpKind::Memory
            && add.op0_register() == r
            && load.mnemonic() == Mnemonic::Mov
            && load.op1_kind() == OpKind::Memory
            && load.memory_base() == r
    };
    uses.iter().filter(|(_, u)| **u == (1, true)).map(|u| *u.0).filter(on).collect()
}

/// Decide what the function gives back, and drop what it doesn't.
pub fn returned(s: &mut Ssa, proto: &Proto, choices: Choices) -> Option<Ty> {
    let zero = s.raw(Kind::Undef, Vec::new(), 4, s.entry, 0);
    let mut gives = match proto.gives {
        Gives::Float => Some(Ty::Float(4)),
        Gives::Real(n) => Some(Ty::Float(n)),
        Gives::Long => Some(Ty::Int(8, true)),
        Gives::Int(1) => Some(Ty::Int(1, true)),
        Gives::Int(2) => Some(Ty::Int(2, true)),
        Gives::Int(8) => Some(Ty::Int(8, true)),
        Gives::Int(_) => Some(INT),
        Gives::Nothing => None,
    };
    if !proto.sure && (gives.is_none() || gives == Some(Ty::Int(1, true))) {
        let guess = leaves(s);
        if gives.is_some() && guess == Some(INT) {
            gives = guess;
        }
        // Something is left on the floating-point stack.
        let mut st = s.blocks.iter().filter_map(|b| if let End::Return { st0, .. } = b.end { Some(s.resolve(st0)) } else { None }).peekable();
        let there = |v: Id| {
            // On every way there, where ways join.
            let (mut todo, mut seen) = (vec![v], HashSet::new());
            while let Some(v) = todo.pop() {
                let v = s.resolve(v);
                match s.node(v).kind {
                    Kind::Entry(_) | Kind::Undef => return false,
                    Kind::Phi if s.visual && seen.insert(v) => todo.extend(&s.node(v).ins),
                    _ => {}
                }
            }
            true
        };
        if gives.is_none() && st.peek().is_some() && st.all(there) {
            gives = Some(Ty::Float(4));
        }
        let left = s.blocks.iter().filter_map(|b| if let End::Return { eax, .. } = b.end { Some(s.node(eax).size) } else { None });
        gives = match (choices.gives, gives) {
            (Some(false), _) => None,
            // What was cut to so many bytes when this was decided before is that wide.
            (Some(true), None) => guess.or(Some(Ty::Int(left.max().filter(|n| *n < 4 && s.visual).unwrap_or(4), true))),
            (_, None) => guess,
            (_, g) => g,
        };
    }
    for k in 0..s.blocks.len() {
        if let End::Return { eax, edx, st0 } = s.blocks[k].end.clone() {
            let keep = match gives {
                None => (zero, zero, zero),
                Some(Ty::Float(_)) => (zero, zero, st0),
                Some(Ty::Int(8, _)) => (eax, edx, zero),
                Some(t) => {
                    let v = if t.size() < 4 { s.piece_of(eax, 0, t.size(), eax) } else { eax };
                    (v, zero, zero)
                }
            };
            s.blocks[k].end = End::Return { eax: keep.0, edx: keep.1, st0: keep.2 };
        }
    }
    gives
}

/// Whether a function gives back its first argument, as one that hands back an object does with
/// where to put it: it's in eax on every way out, and what's put there goes through a copy.
fn hands_on(s: &Ssa) -> bool {
    let ends: Vec<Id> = s.blocks.iter().filter_map(|b| if let End::Return { eax, .. } = b.end { Some(eax) } else { None }).collect();
    let copied = |i: &iced_x86::Instruction| {
        i.mnemonic() == iced_x86::Mnemonic::Mov && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op1_register() == Register::EAX
    };
    let stored =
        s.blocks.iter().flat_map(|b| &b.effects).any(|e| s.node(*e).kind == Kind::Store && s.node(s.node(*e).ins[0]).kind == Kind::Entry(Loc::Slot(4)));
    !ends.is_empty() && stored && ends.iter().all(|e| s.node(*e).kind == Kind::Entry(Loc::Slot(4))) && s.code.iter().any(copied)
}

/// Whether a byte is all that's put in eax on every way to a block that has nothing put there itself.
fn bytes_before(s: &Ssa, block: usize) -> bool {
    let (mut todo, mut seen, mut any) = (vec![block], HashSet::new(), false);
    while let Some(b) = todo.pop() {
        if !seen.insert(b) {
            continue;
        }
        let b = &s.blocks[b];
        let sets = |i: &&Instruction| {
            let own = i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == Register::EAX;
            let reads = matches!(i.mnemonic(), iced_x86::Mnemonic::Cmp | iced_x86::Mnemonic::Test | iced_x86::Mnemonic::Push);
            own && !reads || matches!(i.flow_control(), iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall)
        };
        match s.code.get(b.code.clone()).unwrap_or(&[]).iter().rev().find(sets) {
            Some(i) if i.op_count() == 2 && i.op0_register() == Register::AL && (i.mnemonic() == iced_x86::Mnemonic::Mov || crate::shape::clears(i)) => {
                any = true
            }
            Some(_) => return false,
            None if b.preds.is_empty() => return false,
            None => todo.extend(&b.preds),
        }
    }
    any
}

/// Whether eax is set for the caller: something puts a value there that nothing else uses.
fn leaves(s: &Ssa) -> Option<Ty> {
    if s.visual && hands_on(s) {
        return Some(INT);
    }
    let mut bare = s.clone();
    let zero = bare.number(0, 4, 0);
    let mut found: Vec<Id> = Vec::new();
    for b in &mut bare.blocks {
        if let End::Return { eax, .. } = b.end {
            found.push(eax);
            b.end = End::Return { eax: zero, edx: zero, st0: zero };
        }
    }
    let live = bare.live();
    let mut some = false;
    // The last thing put in eax before a return is only a byte.
    let mut size = 4;
    for (k, b) in s.blocks.iter().enumerate() {
        if let End::Return { .. } = b.end {
            if s.visual && bytes_before(s, k) {
                size = 1;
            }
            let last = s
                .code
                .get(b.code.clone())
                .unwrap_or(&[])
                .iter()
                .rev()
                .find(|i| i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == Register::EAX);
            if last.is_some_and(|i| i.op0_register() == Register::AL && (i.mnemonic() == iced_x86::Mnemonic::Mov || crate::shape::clears(i))) {
                size = 1;
            }
        }
    }
    // Look through what joins at the return.
    let mut todo = found;
    let mut seen = HashSet::new();
    while let Some(id) = todo.pop() {
        let id = s.resolve(id);
        if !seen.insert(id) {
            continue;
        }
        let n = s.node(id);
        // The floating-point status word is only looked at, never handed back.
        let k = s.code.partition_point(|i| i.ip32() < n.addr);
        if s.code.get(k).is_some_and(|i| i.ip32() == n.addr && i.mnemonic() == iced_x86::Mnemonic::Fnstsw) {
            return None;
        }
        match &n.kind {
            Kind::Entry(l) if *l == Loc::Reg(s.regs.ecx) => some = true,
            Kind::Undef | Kind::Entry(Loc::Reg(_)) => return None,
            Kind::Phi => {
                some |= copied_for_return(s, id);
                todo.extend(&n.ins);
            }
            Kind::Gave(_) => some |= copied_for_return(s, id),
            Kind::Entry(Loc::Slot(_)) if s.visual && always(s, id) => some = true,
            // It's kept for what it does; what it gives is what counts here.
            Kind::Text(_) if !s.code.is_empty() => {
                let used = bare.nodes.iter().enumerate().any(|(k, n)| live.get(k) == Some(&true) && n.ins.iter().any(|i| s.resolve(*i) == id));
                some |= !used || copied_for_return(s, id);
            }
            // Its low byte is there because all of it is.
            Kind::Op(OpCode::Subpiece) if s.visual && s.constant(n.ins[1]) == Some(0) => todo.push(n.ins[0]),
            // Ways that join here with a byte each.
            Kind::Op(OpCode::Piece) if s.visual && s.node(n.ins[1]).size == 1 && s.node(n.ins[1]).kind == Kind::Phi => {
                size = 1;
                some |= copied_for_return(s, id);
                todo.extend(&s.node(n.ins[1]).ins);
            }
            // Only its low byte was set.
            Kind::Op(OpCode::Piece) if s.node(n.ins[1]).size == 1 => {
                some |= !live[s.resolve(n.ins[1]) as usize];
                size = 1;
            }
            _ => some |= !live[id as usize] || copied_for_return(s, id),
        }
    }
    some.then_some(Ty::Int(size, true))
}

/// Whether every return gives back the first stack argument: room the caller made.
fn hands_back(s: &Ssa) -> bool {
    let mut any = false;
    s.blocks.iter().all(|b| match b.end {
        End::Return { eax, .. } => {
            any = true;
            s.node(eax).kind == Kind::Entry(Loc::Slot(4))
        }
        End::Tail(_) => false,
        _ => true,
    }) && any
}

/// `memset` and `memcpy` of a number of bytes are done in words and then what's left over.
fn join_texts(body: &mut Vec<Stmt>) {
    let mut k = 0;
    while k + 1 < body.len() {
        let joined = match (&body[k], &body[k + 1]) {
            (Stmt::Do(Expr::Call(a)), Stmt::Do(Expr::Call(b))) if a.who == b.who && matches!(a.who, Who::Named("memset" | "memcpy")) => {
                match (&a.args[2], &b.args[2]) {
                    (Expr::Num(x, _), Expr::Num(y, _)) => Some((a.clone(), Expr::num(x + y))),
                    (x, Expr::Bin(Bin::And, n, three)) if **three == Expr::num(3) && in_words(x, n) => Some((a.clone(), (**n).clone())),
                    _ => None,
                }
            }
            (Stmt::CopyAll(x, a, b), Stmt::CopyAll(y, ..)) if x.is_multiple_of(4) && *y < 4 => {
                let c = Call {
                    who: Who::Named("memcpy"),
                    args: vec![a.clone(), b.clone(), Expr::num(i64::from(x + y))],
                    gives: Ty::Void,
                    varargs: false,
                    returns: true,
                    addr: 0,
                };
                Some((Box::new(c), Expr::num(i64::from(x + y))))
            }
            _ => None,
        };
        match joined {
            Some((mut c, n)) => {
                if c.who == Who::Named("memset") {
                    c.args[1] = one_byte(&c.args[1]);
                }
                c.args[2] = n;
                body[k] = Stmt::Do(Expr::Call(c));
                body.remove(k + 1);
            }
            None => k += 1,
        }
    }
    for s in body {
        if let Stmt::Do(Expr::Call(c)) = s
            && c.who == Who::Named("memset")
        {
            c.args[1] = one_byte(&c.args[1]);
        }
    }
}

/// Whether `x` is `n` with its last two bits cleared: `(n >> 2) * 4`.
pub fn in_words(x: &Expr, n: &Expr) -> bool {
    let Expr::Bin(Bin::Mul, s, four) = x else { return false };
    let Expr::Bin(Bin::Shr, m, two) = &**s else { return false };
    let m = match &**m {
        Expr::Cast(_, m) => m,
        m => m,
    };
    **four == Expr::num(4) && **two == Expr::num(2) && *m == *n
}

/// The byte a word is made of when it's one byte four times.
fn one_byte(e: &Expr) -> Expr {
    if let Expr::Num(v, _) = e {
        return Expr::num(v & 0xff);
    }
    let mut low = None;
    let mut at = e;
    while let Expr::Bin(Bin::Or, _, b) = at {
        low = Some(&**b);
        at = b;
    }
    match low {
        Some(b) => b.clone(),
        None => e.clone(),
    }
}

/// A place in memory as what it's counted from and how far.
pub fn apart(e: &Expr) -> (Expr, i64) {
    match e {
        Expr::Bin(Bin::Add, a, b) => match &**b {
            Expr::Num(n, _) => ((**a).clone(), *n),
            _ => (e.clone(), 0),
        },
        Expr::Bin(Bin::Sub, a, b) => match &**b {
            Expr::Num(n, _) => ((**a).clone(), -*n),
            _ => (e.clone(), 0),
        },
        Expr::Local(v, k) => (Expr::Local(*v, 0), i64::from(*k)),
        e => (e.clone(), 0),
    }
}

/// Words copied one after another from one place to another are a structure copied whole, when
/// both sides start at the place itself: that's how the compiler does it.
///
/// `uses` counts where each variable is read: a word may go through one of its own.
pub fn join_copies(body: &mut Vec<Stmt>, uses: &HashMap<Var, u32>, code: &[Instruction], visual: Option<bool>) {
    // Bring each word's load to its store first, on a copy that's kept only if it helps.
    let mut trial = body.clone();
    let mut k = 0;
    while k < trial.len() {
        if let Stmt::Store(_, _, Expr::Var(v), _) = &trial[k]
            && uses.get(v) == Some(&1)
            && let Some(j) = trial[..k].iter().rposition(|s| matches!(s, Stmt::Set(x, _) if x == v))
            && let Stmt::Set(_, e @ Expr::At(ty @ Ty::Int(..), from)) = &trial[j]
            && let Stmt::Store(_, to, _, _) = &trial[k]
            && trial[j + 1..k].iter().all(|s| match s {
                Stmt::Set(_, Expr::Call(_)) => false,
                Stmt::Set(..) => true,
                Stmt::Store(t, other, _, _) => {
                    // Not one that changes what the load reads.
                    let ((a, i), (b, j)) = (apart(from), apart(other));
                    b == apart(to).0 && (a != b || i + i64::from(ty.size()) <= j || j + i64::from(t.size()) <= i)
                }
                _ => false,
            })
        {
            let e = e.clone();
            if let Stmt::Store(_, _, v, _) = &mut trial[k] {
                *v = e;
            }
            trial.remove(j);
        } else {
            k += 1;
        }
    }
    let led = if visual.is_some() { led_copies(&mut trial, uses) } else { Vec::new() };
    let count = |b: &[Stmt]| b.iter().filter(|s| matches!(s, Stmt::CopyAll(..))).count();
    let before = count(body);
    join_runs(&mut trial, code, visual);
    if count(&trial) > before {
        *body = trial;
    }
    // An address worked out only for this is written where it's used.
    let mut k = 0;
    while k < body.len() {
        if let Stmt::Set(v, e) = &body[k]
            && !matches!(e, Expr::At(..))
            && !has_call(e)
            && !led.contains(v)
        {
            let (v, e) = (*v, e.clone());
            let mut inside = 0;
            let mut hit = false;
            for s in &mut body[k + 1..] {
                if matches!(s, Stmt::Set(x, _) if *x == v) {
                    break;
                }
                if let Stmt::CopyAll(_, a, b) = s {
                    for x in [a, b] {
                        x.each_mut(&mut |y| {
                            if *y == Expr::Var(v) {
                                *y = e.clone();
                                hit = true;
                            }
                        });
                    }
                }
            }
            for s in &body[k + 1..] {
                for x in s.exprs() {
                    x.each(&mut |y| inside += u32::from(*y == Expr::Var(v)));
                }
            }
            // Reads left in other blocks keep it.
            let gone = hit && inside == 0 && uses.get(&v).is_some_and(|n| *n <= 8) && !body.iter().any(|s| s.bodies().iter().any(|b| reads(b, v)));
            if gone {
                body.remove(k);
                continue;
            }
        }
        k += 1;
    }
}

fn has_call(e: &Expr) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::Call(_)));
    found
}

/// The stores of a value the code goes on with a copy of, in another register: that's what's left
/// of an assignment that is itself the value wanted, as in `--p->count > 0`.
pub fn copied_stores(code: &[Instruction]) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    let whole = |i: &Instruction| i.mnemonic() == Mnemonic::Mov && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register;
    for (k, i) in code.iter().enumerate().filter(|(_, i)| whole(i)) {
        let (to, from) = (i.op0_register(), i.op1_register());
        let near = &code[k + 1..code.len().min(k + 4)];
        let looks =
            |t: &Instruction| t.mnemonic() == Mnemonic::Test && t.op1_register() == to || t.mnemonic() == Mnemonic::Cmp && t.op1_kind() == OpKind::Register;
        if !near.iter().any(|t| t.op_count() == 2 && t.op0_register() == to && looks(t)) {
            continue;
        }
        let store = near.iter().chain(code[k.saturating_sub(2)..k].iter());
        let stores = |s: &&Instruction| s.mnemonic() == Mnemonic::Mov && s.op0_kind() == OpKind::Memory && s.op1_register() == from;
        out.extend(store.filter(stores).map(Instruction::ip32));
    }
    out
}

/// The stores of a fraction that was put in the frame and picked up from there as a word, by where
/// it's picked up: that's where the source puts it in its other place. Written later, the compiler
/// goes on with the number it had before it was made a `float`.
fn picked_up(code: &[Instruction]) -> HashMap<u32, u32> {
    let mut out = HashMap::new();
    for (k, i) in code.iter().enumerate() {
        let kept = i.mnemonic() == Mnemonic::Fstp && i.memory_size().size() == 4 && matches!(i.memory_base(), Register::ESP | Register::EBP);
        if !kept || i.memory_index() != Register::None {
            continue;
        }
        let plain = |j: &&Instruction| j.flow_control() == iced_x86::FlowControl::Next && j.stack_pointer_increment() == 0;
        let near = || code[k + 1..].iter().take(8).take_while(plain);
        let same = |j: &Instruction| {
            j.memory_base() == i.memory_base() && j.memory_index() == Register::None && j.memory_displacement32() == i.memory_displacement32()
        };
        let mov = |j: &&Instruction| j.mnemonic() == Mnemonic::Mov;
        let Some(up) =
            near().filter(mov).find(|j| j.op0_kind() == OpKind::Register && j.op0_register().size() == 4 && j.op1_kind() == OpKind::Memory && same(j))
        else {
            continue;
        };
        let to = near().filter(mov).filter(|j| j.ip32() > up.ip32()).find(|j| {
            j.op0_kind() == OpKind::Memory
                && j.op1_kind() == OpKind::Register
                && j.op1_register() == up.op0_register()
                && !matches!(j.memory_base(), Register::ESP | Register::EBP)
        });
        if let Some(j) = to {
            out.insert(j.ip32(), up.ip32());
        }
    }
    out
}

/// The stores of a register that another was just copied to, and that nothing else reads.
fn copied_to_store(code: &[Instruction]) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    let whole =
        |i: &Instruction| i.mnemonic() == Mnemonic::Mov && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op0_register().size() == 4;
    for (k, i) in code.iter().enumerate().filter(|(_, i)| whole(i)) {
        let (to, from) = (i.op0_register(), i.op1_register());
        if from == Register::ESP || to == Register::EBP {
            continue;
        }
        for j in &code[k + 1..code.len().min(k + 5)] {
            let is = |x: Register| x != Register::None && x.full_register32() == to;
            if j.flow_control() != iced_x86::FlowControl::Next || is(j.memory_base()) || is(j.memory_index()) {
                break;
            }
            if j.mnemonic() == Mnemonic::Mov && j.op0_kind() == OpKind::Memory && j.op1_register() == to {
                if wanted_after(code, j.ip32(), to, true) == Some(false) {
                    out.insert(j.ip32());
                }
                break;
            }
            if (0..j.op_count()).any(|k| j.op_kind(k) == OpKind::Register && is(j.op_register(k))) {
                break;
            }
        }
    }
    out
}

/// Put an assignment where its value is tested, for those stores that were `written` there.
pub fn assign_inside(body: &mut Vec<Stmt>, written: impl Fn(u32) -> bool) {
    let mut uses: HashMap<Var, u32> = HashMap::new();
    crate::tree::each_expr(body, &mut |e| {
        if let Expr::Var(v) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    crate::tree::each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k + 2 < b.len() {
            if let [Stmt::Set(v, x), Stmt::Store(t, p, Expr::Var(w), at), Stmt::If(c, ..)] = &b[k..k + 3]
                && v == w
                && written(*at)
                && uses.get(v) == Some(&2)
                && let Expr::Bin(o, a, n) = c
                && **a == Expr::Var(*v)
                && matches!(**n, Expr::Num(..))
            {
                let set = Expr::Assign(Box::new(Expr::At(*t, Box::new(p.clone()))), Box::new(x.clone()));
                let now = Expr::Bin(*o, Box::new(set), n.clone());
                if let Stmt::If(c, ..) = &mut b[k + 2] {
                    *c = now;
                }
                b.drain(k..k + 2);
            }
            k += 1;
        }
    });
}

fn reads(b: &[Stmt], v: Var) -> bool {
    let mut found = false;
    crate::tree::each_expr(b, &mut |e| found |= *e == Expr::Var(v) || matches!(e, Expr::Local(x, _) if *x == v));
    found
}

/// A structure's first word may be read before the pointer to it is worked out, and only the others
/// through that: `x = p[25]; p += 25; *q = x; q[1] = p[1]`. That's how one is copied that a function
/// put in place was given a reference to.
fn led_copies(b: &mut Vec<Stmt>, uses: &HashMap<Var, u32>) -> Vec<Var> {
    let mut led = Vec::new();
    let mut k = 0;
    while k < b.len() {
        k += 1;
        let Stmt::Set(p, from) = &b[k - 1] else { continue };
        let (p, from) = (*p, from.clone());
        if apart(&from).1 == 0 {
            continue;
        }
        let to = if let Some(Stmt::Set(q, _)) = b.get(k) { Some(*q) } else { None };
        let first = k + usize::from(to.is_some());
        let word = |n: i64, s: Option<&Stmt>| -> Option<(Expr, i64)> {
            let Some(Stmt::Store(Ty::Int(4, _), to, Expr::At(Ty::Int(4, _), x), _)) = s else { return None };
            let right = if n == 0 { apart(x) == apart(&from) } else { apart(x) == (Expr::Var(p), 4 * n) };
            right.then(|| apart(to))
        };
        let Some((base, at)) = word(0, b.get(first)) else { continue };
        let mut n = 1;
        while word(n, b.get(first + n as usize)).is_some_and(|w| w == (base.clone(), at + 4 * n)) {
            n += 1;
        }
        if n < 3 || uses.get(&p).copied().unwrap_or(0) as i64 != n - 1 {
            continue;
        }
        let place = add(base.clone(), at);
        b.splice(first..first + n as usize, [Stmt::CopyAll(4 * n as u32, place, Expr::Var(p))]);
        led.push(p);
        led.extend(to);
    }
    led
}

/// How the program reached a copied word's two places: a register and how far from it.
#[derive(Clone, Copy)]
struct Reached {
    to: (iced_x86::Register, i64),
    from: (iced_x86::Register, i64),
}

fn reached(code: &[Instruction], at: u32) -> Option<Reached> {
    let k = code.partition_point(|i| i.ip32() < at);
    let store = code.get(k).filter(|i| i.ip32() == at && i.op0_kind() == OpKind::Memory && i.op1_kind() == OpKind::Register)?;
    let place = |i: &Instruction| (i.memory_index() == Register::None).then(|| (i.memory_base(), i64::from(i.memory_displacement32() as i32)));
    let through = store.op1_register().full_register32();
    let load =
        code[..k].iter().rev().take(24).find(|i| i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == through)?;
    (load.op1_kind() == OpKind::Memory).then_some(())?;
    Some(Reached { to: place(store)?, from: place(load)? })
}

/// Whether a register still counts after an instruction: a structure's copy has pointers of its own,
/// so one that's wanted afterwards was used for one member after another. `None` where the ways part
/// before that shows.
fn wanted_after(code: &[Instruction], at: u32, r: Register, gives: bool) -> Option<bool> {
    let k = code.partition_point(|i| i.ip32() <= at);
    let r = r.full_register32();
    for i in code.get(k..).unwrap_or(&[]).iter().take(40) {
        let is = |x: Register| x != Register::None && x.full_register32() == r;
        let sets = i.op_count() > 0 && i.op0_kind() == OpKind::Register && is(i.op0_register());
        let moves = matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Pop);
        if is(i.memory_base())
            || is(i.memory_index())
            || (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Register && is(i.op_register(k)) && !(k == 0 && moves))
        {
            return Some(!crate::shape::clears(i));
        }
        match i.flow_control() {
            iced_x86::FlowControl::Next if !sets => {}
            iced_x86::FlowControl::Next => return Some(false),
            iced_x86::FlowControl::Return => return Some(r == Register::EAX && gives),
            iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall if r != Register::ECX && crate::facts::is_kept(r) => {}
            iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall if r != Register::ECX => return Some(false),
            _ => return None,
        }
    }
    None
}

fn join_runs(body: &mut Vec<Stmt>, code: &[Instruction], visual: Option<bool>) {
    let parts = |s: &Stmt| -> Option<(Expr, i64, Expr, i64, u32, Reached)> {
        let Stmt::Store(t, to, Expr::At(u, from), at) = s else { return None };
        if t.size() != u.size() || t.is_float() || u.is_float() {
            return None;
        }
        let ((a, j), (b, k)) = (apart(to), apart(from));
        Some((a, j, b, k, t.size(), reached(code, *at)?))
    };
    // A register that points at the first word itself was made for the copy; one that points
    // at the structure around it was not.
    let whole = |(r, d): (Register, i64), logical: i64| -> Option<bool> {
        if matches!(r, Register::ESP | Register::EBP | Register::None) {
            None
        } else if d == 0 {
            (logical != 0).then_some(true)
        } else {
            Some(false)
        }
    };
    let mut k = 0;
    while k < body.len() {
        let Some((a, j, b, m, _, first)) = parts(&body[k]) else {
            k += 1;
            continue;
        };
        let (mut size, mut n) = (0, 0);
        while let Some((c, x, d, y, s, r)) = body.get(k + n).and_then(parts) {
            let to = r.to.1 == first.to.1 + size && (r.to.0 == first.to.0 || matches!(first.to.0, Register::ESP | Register::EBP));
            let from = r.from.1 == first.from.1 + size && (r.from.0 == first.from.0 || matches!(first.from.0, Register::ESP | Register::EBP));
            if c != a || d != b || x != j + size || y != m + size || !to || !from {
                break;
            }
            size += i64::from(s);
            n += 1;
            if s < 4 && body.get(k + n).and_then(parts).is_some_and(|p| p.4 >= s) {
                break;
            }
        }
        let told = [whole(first.to, j), whole(first.from, m)];
        let last = if let Some(Stmt::Store(_, _, _, at)) = body.get((k + n).saturating_sub(1)) { *at } else { 0 };
        let start = if let Stmt::Store(_, _, _, at) = &body[k] { *at } else { 0 };
        // The last word can go through the register that pointed at them.
        let gone = |r: Register| {
            let (a, b) = (code.partition_point(|i| i.ip32() <= start), code.partition_point(|i| i.ip32() < last));
            code.get(a..b).unwrap_or(&[]).iter().any(|i| i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == r)
        };
        let kept = |(r, d): (Register, i64)| {
            d == 0
                && !matches!(r, Register::ESP | Register::EBP | Register::None)
                && !gone(r)
                && visual.is_some_and(|gives| wanted_after(code, last, r, gives) == Some(true))
        };
        let kept = n >= 2 && (kept(first.to) || kept(first.from));
        if n >= 2 && size >= 4 && !told.contains(&Some(false)) && !kept {
            let s = Stmt::CopyAll(size as u32, add(a, j), add(b, m));
            body.splice(k..k + n, [s]);
        }
        k += 1;
    }
}

/// Whether every return gives back one value, which the code went out of its way to have in eax:
/// what it needed before that went to another register.
fn always(s: &Ssa, id: Id) -> bool {
    use iced_x86::Mnemonic::{Lea, Mov};
    let to = |i: &Instruction| {
        if matches!(i.mnemonic(), Mov | Lea) && i.op0_kind() == OpKind::Register { i.op0_register().full_register32() } else { Register::None }
    };
    let first = s.code.iter().map(to).find(|r| matches!(r, Register::EAX | Register::ECX | Register::EDX));
    first.is_some_and(|r| r != Register::EAX)
        && s.blocks.iter().all(|b| match b.end {
            End::Return { eax, .. } => s.resolve(eax) == id,
            End::Tail(_) => false,
            _ => true,
        })
}

/// `mov eax, r` right before the return.
fn copied_for_return(s: &Ssa, id: Id) -> bool {
    let given = |b: &crate::ssa::Block| matches!(b.end, End::Return { eax, .. } if s.resolve(eax) == id);
    // Where ways join at the return, one of them may have put it there.
    let joined = |k: usize| {
        let b = &s.blocks[k];
        s.visual
            && b.succs.iter().any(|t| {
                let t = &s.blocks[*t];
                let End::Return { eax, .. } = t.end else { return false };
                let sets = |i: &Instruction| i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == Register::EAX;
                s.node(eax).kind == Kind::Phi
                    && s.node(eax).ins.iter().any(|i| s.resolve(*i) == id)
                    && !s.code.get(t.code.clone()).unwrap_or(&[]).iter().any(sets)
            })
    };
    s.blocks.iter().enumerate().any(|(k, b)| {
        if !given(b) && !joined(k) {
            return false;
        }
        use iced_x86::Mnemonic;
        let mut read = false;
        for i in s.code.get(b.code.clone()).unwrap_or(&[]).iter().rev() {
            let is = |r: Register| r.full_register32() == Register::EAX;
            read |= is(i.memory_base()) || is(i.memory_index()) || (1..i.op_count()).any(|k| is(i.op_register(k)));
            if i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == Register::EAX {
                return i.mnemonic() == Mnemonic::Mov
                    && (i.op1_kind() == OpKind::Register || !read && matches!(i.memory_base(), Register::EBP | Register::ESP))
                    || matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Lea) && i.next_ip32() > b.start;
            }
        }
        false
    })
}

impl<'a> Raise<'a> {
    /// The register each variable is in at the end of the most blocks.
    fn homes(&self) -> BTreeMap<Var, u32> {
        let mut seen: BTreeMap<(Var, u32), u32> = BTreeMap::new();
        for (l, id) in self.s.at_end.iter().flatten() {
            if let (Loc::Reg(r), Some(v)) = (l, self.named.get(self.s.resolve(*id) as usize).copied().flatten()) {
                *seen.entry((v, *r)).or_default() += 1;
            }
        }
        for (id, r) in &self.s.held {
            if let Some(v) = self.named.get(self.s.resolve(*id) as usize).copied().flatten() {
                // A home of its own counts for more than wherever else it goes.
                *seen.entry((v, *r)).or_default() += if crate::short::is_home(*r) { 1000 } else { 1 };
            }
        }
        let mut out: BTreeMap<Var, (u32, u32)> = BTreeMap::new();
        for ((v, r), n) in seen {
            out.entry(v).and_modify(|b| *b = if n > b.1 { (r, n) } else { *b }).or_insert((r, n));
        }
        out.into_iter().map(|(v, (r, _))| (v, r)).collect()
    }

    fn node(&self, id: Id) -> &'a Node {
        let s: &'a Ssa = self.s;
        s.node(id)
    }

    fn find_users(&mut self) {
        for id in 0..self.s.nodes.len() {
            if !self.live[id] {
                continue;
            }
            let n = &self.s.nodes[id];
            if n.kind == Kind::Phi {
                let preds = &self.s.blocks[n.block as usize].preds;
                let extra = n.ins.len() - preds.len().min(n.ins.len());
                for (k, i) in n.ins.iter().enumerate() {
                    if k >= extra {
                        self.users[*i as usize].push(User::Phi(preds[k - extra] as u32));
                    }
                }
            } else {
                for i in &n.ins {
                    self.users[*i as usize].push(User::Node(id as Id));
                }
            }
        }
        for (b, block) in self.s.blocks.iter().enumerate() {
            let mut end = |i: Id| self.users[i as usize].push(User::End(b as u32));
            match &block.end {
                End::If { cond, .. } => end(*cond),
                End::Switch { value, .. } => end(*value),
                End::Return { eax, edx, st0 } => {
                    for x in [eax, edx, st0] {
                        end(*x);
                    }
                }
                End::Tail(c) => end(*c),
                _ => {}
            }
            self.clobbers[b] = block
                .effects
                .iter()
                .filter(|e| !matches!(self.s.nodes[**e as usize].kind, Kind::Load | Kind::State(_) | Kind::Mark(_, true)))
                .map(|e| self.s.nodes[*e as usize].at)
                .collect();
        }
    }

    /// Whether a value is a number of the floating-point kind, going by what's done with it.
    fn find_floats(&mut self, proto: &Proto, gives: Option<Ty>) {
        if self.p.wide && !self.s.apart {
            return self.follow_floats(proto, gives);
        }
        let mut todo: Vec<Id> = Vec::new();
        for (id, n) in self.s.nodes.iter().enumerate() {
            if self.live[id] {
                if is_float(n, &self.s.regs) || n.kind == Kind::Load && self.s.fractions.contains(&n.addr) {
                    self.floats.insert(id as Id);
                }
                // Given back in a register for whole numbers by a function that gives a fraction.
                if self.s.apart
                    && matches!(n.kind, Kind::Gave(l) if l == Loc::Reg(self.s.regs.eax))
                    && matches!(&self.s.node(n.ins[0]).kind, Kind::Call(c) if c.proto.gives == Gives::Real(n.size))
                {
                    todo.push(id as Id);
                }
                let worked_out = |i: Id| self.p.visual && matches!(self.s.nodes[i as usize].kind, Kind::Op(OpCode::Int(_)));
                if n.kind == Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) && !worked_out(n.ins[0]) {
                    todo.push(n.ins[0]);
                } else if let (Kind::Op(OpCode::Float(o)), true) = (&n.kind, self.s.code.is_empty())
                    && *o != FloatOp::IntToFloat
                {
                    // What fractions are made of are fractions, wherever they come from.
                    todo.extend(n.ins.iter().filter(|i| !matches!(self.s.nodes[**i as usize].kind, Kind::Const(_) | Kind::Op(_))));
                }
                if let (Kind::Call(c), true) = (&n.kind, self.s.flags)
                    && let Some(k) = c.proto.name.as_deref().and_then(crate::library::known)
                {
                    let takes = k.takes(if self.p.wide { 8 } else { 4 });
                    todo.extend(n.ins.iter().skip(1).zip(takes).filter(|(_, t)| t.is_float()).map(|(i, _)| *i));
                }
                if matches!(n.kind, Kind::Math(crate::bits::TO_UNSIGNED | crate::bits::UNORDERED)) {
                    todo.extend(&n.ins);
                }
                // One that's only handed on is what the function called takes.
                if let Kind::Call(c) = &n.kind {
                    let takes = n.ins.iter().skip(1).zip(&c.proto.params).filter(|(i, a)| a.fraction && self.s.node(**i).size == a.size);
                    todo.extend(takes.map(|(i, _)| *i).filter(|i| !matches!(self.s.node(*i).kind, Kind::Op(_) | Kind::Stack(_) | Kind::Const(_))));
                }
                // Where fractions go in whole numbers' registers, only what's done with one tells.
                if (self.s.apart || self.s.flags)
                    && let Kind::Op(OpCode::Float(o)) = n.kind
                    && o != FloatOp::IntToFloat
                {
                    todo.extend(
                        n.ins
                            .iter()
                            .copied()
                            .filter(|i| matches!(self.s.node(*i).kind, Kind::Load | Kind::Entry(_) | Kind::Phi | Kind::Gave(_) | Kind::Const(_))),
                    );
                }
                // SSE2 works on numbers where they are, without a register of a kind of its own.
                if let Kind::Op(OpCode::Float(o)) = n.kind
                    && self.p.object
                    && o != FloatOp::IntToFloat
                {
                    todo.extend(n.ins.iter().filter(|i| matches!(self.s.nodes[**i as usize].size, 4 | 8)));
                }
            }
        }
        if self.p.visual {
            // A number that's only copied goes through the floating-point stack when it's one of its kind.
            let through = |a: u32| {
                let k = self.s.code.partition_point(|i| i.ip32() < a);
                self.s.code.get(k).is_some_and(|i| i.ip32() == a && matches!(i.mnemonic(), iced_x86::Mnemonic::Fst | iced_x86::Mnemonic::Fstp))
            };
            let stores = self.s.nodes.iter().enumerate().filter(|(id, n)| self.live[*id] && n.kind == Kind::Store && through(n.addr));
            todo.extend(
                stores
                    .map(|(_, n)| n.ins[1])
                    .filter(|v| matches!(self.s.nodes[*v as usize].kind, Kind::Entry(_) | Kind::Load) && self.s.nodes[*v as usize].size == 4),
            );
            // So does one that's copied to another register for nothing but to be stored from there.
            let copied = copied_to_store(&self.s.code);
            let stores = self.s.nodes.iter().enumerate().filter(|(id, n)| self.live[*id] && n.kind == Kind::Store && copied.contains(&n.addr));
            let only = |v: &Id| {
                self.users[*v as usize].iter().all(|u| match u {
                    User::Node(u) => {
                        let u = &self.s.nodes[*u as usize];
                        u.kind == Kind::Store && u.ins[0] != *v || matches!(u.kind, Kind::Call(_) | Kind::Op(OpCode::Float(_)))
                    }
                    _ => false,
                })
            };
            todo.extend(
                stores
                    .map(|(_, n)| n.ins[1])
                    .filter(|v| matches!(self.s.nodes[*v as usize].kind, Kind::Entry(_) | Kind::Load) && self.s.nodes[*v as usize].size == 4 && only(v)),
            );
        }
        while let Some(id) = todo.pop() {
            if self.floats.insert(id) || matches!(self.s.nodes[id as usize].kind, Kind::Phi) && self.s.nodes[id as usize].size != 10 {
                let n = &self.s.nodes[id as usize];
                if n.kind == Kind::Phi {
                    todo.extend(n.ins.iter().filter(|i| !self.floats.contains(i)));
                }
            }
        }
        // And the phis such values go into.
        for _ in 0..3 {
            for (id, n) in self.s.nodes.iter().enumerate() {
                if self.live[id]
                    && n.kind == Kind::Phi
                    && !self.floats.contains(&(id as Id))
                    && n.ins.iter().any(|i| self.floats.contains(i))
                    && n.ins.iter().all(|i| self.floats.contains(i) || matches!(self.s.nodes[*i as usize].kind, Kind::Const(_) | Kind::Load | Kind::Entry(_)))
                {
                    self.floats.insert(id as Id);
                    self.floats.extend(n.ins.iter().copied());
                }
            }
        }
    }

    /// The same where registers for fractions hold nothing else: from what makes them and what
    /// takes them, both ways along what only hands them on.
    fn follow_floats(&mut self, proto: &Proto, gives: Option<Ty>) {
        let places: HashSet<i32> = proto.params.iter().filter(|p| p.float).map(|p| p.slot).collect();
        let mut todo: Vec<Id> = Vec::new();
        for (id, n) in self.s.nodes.iter().enumerate().filter(|(id, _)| self.live[*id]) {
            let id = id as Id;
            match &n.kind {
                Kind::Entry(Loc::Slot(k)) if places.contains(k) => todo.push(id),
                Kind::Load if self.s.real.contains(&id) => todo.push(id),
                Kind::Call(c) => {
                    let floats = c.proto.params.iter().zip(n.ins.iter().skip(1)).filter(|(p, _)| p.float);
                    todo.extend(floats.map(|(_, i)| *i));
                }
                Kind::Op(OpCode::Float(o)) => {
                    if is_float(n, &self.s.regs) {
                        todo.push(id);
                    }
                    if *o != FloatOp::IntToFloat {
                        todo.extend(&n.ins);
                    }
                }
                _ if is_float(n, &self.s.regs) => todo.push(id),
                _ => {}
            }
        }
        if matches!(gives, Some(Ty::Float(_))) {
            todo.extend(self.s.blocks.iter().filter_map(|b| if let End::Return { st0, .. } = b.end { Some(st0) } else { None }));
        }
        while let Some(id) = todo.pop() {
            if !matches!(self.s.nodes[id as usize].size, 4 | 8 | 10) || !self.floats.insert(id) {
                continue;
            }
            if self.s.nodes[id as usize].kind == Kind::Phi {
                todo.extend(&self.s.nodes[id as usize].ins);
            }
            for u in &self.users[id as usize] {
                if let User::Phi(b) = u {
                    let phis = self.s.blocks[*b as usize].succs.iter().flat_map(|s| &self.s.blocks[*s].phis);
                    todo.extend(phis.filter(|p| self.live[**p as usize] && self.s.nodes[**p as usize].ins.contains(&id)));
                }
            }
        }
    }

    fn points(&mut self, id: Id) -> Vec<Point> {
        if let Some(p) = self.points.get(&id) {
            return p.clone();
        }
        // While it's worked out, a value that needs itself has none.
        self.points.insert(id, Vec::new());
        let mut out = Vec::new();
        for u in self.users[id as usize].clone() {
            match u {
                User::Phi(b) => out.push((b, COPIES)),
                User::End(b) => out.push((b, LAST)),
                User::Node(n) => {
                    let node = &self.s.nodes[n as usize];
                    // What a call is given is worked out before it, wherever its result is written.
                    let given = (self.p.visual && !self.choices.early() || self.p.wide || self.choices.habits.rooms) && matches!(node.kind, Kind::Call(_));
                    if self.stands(n) || given { out.push((node.block, node.at)) } else { out.extend(self.points(n)) }
                }
            }
        }
        self.points.insert(id, out.clone());
        out
    }

    /// Whether a node is a statement, or the start of one, by itself.
    fn stands(&mut self, id: Id) -> bool {
        let n = &self.s.nodes[id as usize];
        match n.kind {
            Kind::Store | Kind::Phi => true,
            Kind::Text(Text::Fill | Text::Copy | Text::Put | Text::Join) => true,
            Kind::Call(_) => !self.call_inline(id),
            _ => {
                self.settle(id);
                self.keep[id as usize]
            }
        }
    }

    /// Whether a call is the last thing done, which gives back what that does.
    fn last_call(&self, id: Id) -> bool {
        let ends = |u: &User| matches!(u, User::End(_));
        self.users[id as usize].iter().all(|u| ends(u) || matches!(u, User::Node(g) if self.users[*g as usize].iter().all(ends)))
            && !self.users[id as usize].is_empty()
    }

    /// A call is written where its result is used when only one thing uses it, once, with
    /// nothing in between.
    fn call_inline(&mut self, id: Id) -> bool {
        let gave: Vec<Id> = self.users[id as usize]
            .iter()
            .filter_map(|u| match u {
                User::Node(n) => Some(*n),
                _ => None,
            })
            .collect();
        if gave.is_empty() {
            return self.users[id as usize].iter().any(|u| matches!(u, User::End(_)));
        }
        if gave.len() != 1 {
            return false;
        }
        self.settle(gave[0]);
        !self.keep[gave[0] as usize]
    }

    fn settle(&mut self, id: Id) {
        if self.points.contains_key(&id) {
            return;
        }
        let n = &self.s.nodes[id as usize];
        let points = self.points(id);
        let phi = self.users[id as usize].iter().any(|u| matches!(u, User::Phi(_)));
        let keep = match &n.kind {
            Kind::Const(_) if self.p.visual && phi => self.users[id as usize].iter().any(|u| matches!(u, User::Phi(b) if self.s.put_early(id, *b))),
            Kind::Const(_) if self.choices.habits.elses_first && points.len() == 1 && self.held_over(id, points[0]) => true,
            Kind::Const(_)
            | Kind::Stack(_)
            | Kind::Undef
            | Kind::Unset
            | Kind::Caught
            | Kind::Entry(_)
            | Kind::Store
            | Kind::Call(_)
            | Kind::State(_)
            | Kind::Mark(..)
            | Kind::Assembly(..) => false,
            Kind::Phi => true,
            Kind::Load if self.s.constant(n.ins[0]).is_some_and(|a| self.floats.contains(&id) && self.real(a as u32, n.size).is_some()) => false,
            Kind::Load | Kind::Op(_) if self.s.variables.contains(&id) => true,
            Kind::Load if self.choices.habits.rooms && self.before_whom(id) => true,
            Kind::Load | Kind::Gave(_) if self.p.visual && self.before_pushes(id) => true,
            Kind::Op(OpCode::Int(IntOp::Add)) if self.p.visual && !self.p.object && self.part_of_result(id) && self.before_pushes(id) => true,
            Kind::Load if self.p.visual && !self.p.object && self.object_apart(id) => true,
            Kind::Load if self.p.visual && !self.p.object && self.compared_apart(id) => true,
            Kind::Load if self.choices.forms & SAME != 0 && self.through_itself(id) => true,
            Kind::Load if self.p.visual && self.divides_a_constant(id) => true,
            Kind::Load if self.choices.habits.rooms && self.read_both_ways(id) => false,
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) if self.choices.habits.rooms && self.signed_for_nothing(id) => true,
            Kind::Gave(_) if self.s.step > 1 && self.s.variables.contains(&id) => true,
            // Both halves of a long number are wanted, each by itself: it's kept whole.
            Kind::Gave(l) if self.other_half(id).is_some() => *l == Loc::Reg(self.s.regs.eax),
            // A number read into a whole register was one in the source.
            Kind::Load if points.len() < 2 && self.widened(id).is_some() => false,
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) if points.len() < 2 && self.widened(self.s.resolve(n.ins[0])) == Some(id) => {
                phi || points.is_empty() || !self.quiet(self.s.resolve(n.ins[0]), points[0])
            }
            // An object of the function's own is read again each time.
            Kind::Load
                if (self.s.apart || self.s.step > 1)
                    && points.len() > 1
                    && matches!(self.s.node(n.ins[0]).kind, Kind::Stack(_))
                    && !phi
                    && points.iter().all(|p| self.quiet(id, *p)) =>
            {
                false
            }
            Kind::Load
                if self.choices.habits.rereads
                    && self.s.apart
                    && points.len() > 1
                    && points.iter().any(|p| p.0 == n.block)
                    && !phi
                    && !matches!(self.s.node(n.ins[0]).kind, Kind::Stack(_))
                    && points.iter().all(|p| self.quiet(id, *p)) =>
            {
                false
            }
            Kind::Load if self.s.apart && points.len() > 1 && !phi && self.read_after(id) && points.iter().all(|p| self.quiet(id, *p)) => false,
            Kind::Load if self.s.apart => phi || points.len() != 1 || !self.quiet(id, points[0]),
            Kind::Load if self.choices.habits.rereads && !phi && self.unchanged(id, n, &points) => false,
            // Put in a variable's register for what comes next, and nothing else.
            Kind::Load if self.s.step > 1 && points.len() == 1 && points[0] == (n.block, COPIES) && self.quiet(id, points[0]) => false,
            Kind::Load | Kind::Text(Text::Length | Text::Compare | Text::Order) => phi || !self.reaches(id, n.at, n.block, &points),
            Kind::Gave(_) => {
                let c = &self.s.nodes[n.ins[0] as usize];
                let (at, block) = (c.at, c.block);
                // A call whose other register is looked at too is made once, by itself.
                let twice =
                    self.users[n.ins[0] as usize].iter().filter(|u| matches!(u, User::Node(g) if matches!(self.node(*g).kind, Kind::Gave(_)))).count() > 1;
                phi || twice || !self.reaches(id, at, block, &points) || self.p.visual && !self.p.object && self.read_between(at, block, &points)
            }
            Kind::Op(_) if phi => true,
            // Its bits are read as a fraction: they have to be somewhere.
            Kind::Op(OpCode::Int(_)) if self.p.visual && self.read_as_fraction(id) => true,
            Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) if self.p.visual && !self.p.object && n.size == 4 && self.bits_read(id) => true,
            Kind::Op(OpCode::Int(IntOp::Add))
                if self.choices.habits.rooms && (self.worked_out_apart(id) || points.len() > 1 && !self.places_only(id, 0) && self.sum_of_one_read(n)) =>
            {
                true
            }
            Kind::Op(OpCode::Int(IntOp::Add)) if self.p.visual && self.choices.point() && self.pointer_apart(id) => true,
            Kind::Op(OpCode::Int(IntOp::Add)) if self.p.visual && !self.p.object && self.over_a_call(id, &points) => true,
            Kind::Op(OpCode::Int(IntOp::Add)) if self.choices.habits.elses_first && points.iter().any(|p| self.held_over(id, *p)) => true,
            Kind::Op(_) if self.p.object && self.on_the_way(id) => true,
            // Loaded and widened by one instruction, and used after what may change the place.
            Kind::Op(OpCode::Int(IntOp::Extension(_))) if self.p.visual && self.loaded_wide(n) && !self.reaches(id, n.at, n.block, &points) => true,
            // Worked out before something in the way of what it was read from, and used after that.
            Kind::Op(OpCode::Float(_)) if self.p.visual && self.done_before(id, &points) => true,
            // Its halves are looked at where it's kept.
            Kind::Op(OpCode::Float(_)) if self.p.object && self.halved(id) => true,
            // Its bits are looked at one by one: it has to be somewhere.
            Kind::Op(OpCode::Float(_)) if self.s.code.is_empty() && self.in_pieces(id) => true,
            Kind::Op(_) if points.len() <= 1 => false,
            // An instruction that changes a place says it once.
            Kind::Op(_) if self.s.step > 1 && self.in_place(id) => false,
            // Worked out before the ways part, and used on more than one.
            Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) if self.choices.habits.signs && points.iter().all(|p| p.0 != n.block) => true,
            Kind::Op(op) => !self.cheap(id, *op),
            Kind::Text(_) => false,
            Kind::Math(_) | Kind::Pick => phi || points.len() > 1,
        };
        self.keep[id as usize] = keep;
    }

    /// Whether something is read into a variable after a call and before its result is used: it would
    /// be what was there before the call, with that written later.
    fn read_between(&mut self, at: u32, block: u32, points: &[Point]) -> bool {
        let Some((_, to)) = points.first().filter(|p| p.0 == block) else { return false };
        let to = *to;
        let loads: Vec<Id> = self.s.blocks[block as usize]
            .effects
            .iter()
            .copied()
            .filter(|e| {
                let n = self.node(*e);
                n.kind == Kind::Load && self.live[*e as usize] && at < n.at && n.at < to && matches!(self.node(n.ins[0]).kind, Kind::Stack(_))
            })
            .collect();
        loads.into_iter().any(|l| {
            self.settle(l);
            self.keep[l as usize]
        })
    }

    fn sign_above(&self, n: &Node) -> Option<Id> {
        let w = self.node(n.ins[0]);
        let widened = w.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) && self.node(w.ins[0]).size == 4;
        (widened && n.size == 4 && self.s.constant(n.ins[1]) == Some(4)).then(|| self.s.resolve(w.ins[0]))
    }

    /// `cdq; xor eax, edx; sub eax, edx`: the number without its sign.
    fn without_sign(&self, n: &Node) -> Option<Id> {
        let sign = self.s.resolve(n.ins[1]);
        let x = crate::divide::sign_of(self.s, sign)?;
        let flipped = self.node(n.ins[0]);
        let is = flipped.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor)));
        (is && self.s.resolve(flipped.ins[0]) == x && self.s.resolve(flipped.ins[1]) == sign).then_some(x)
    }

    /// The byte or two an argument is, when what else is in its word is left over from before.
    fn passed_small(&self, id: Id) -> Option<Id> {
        let n = self.node(id);
        let rest = n.ins.first().map(|i| self.node(*i))?;
        let left = matches!(rest.kind, Kind::Op(OpCode::Subpiece) | Kind::Undef);
        if self.p.visual && n.kind == Kind::Op(OpCode::Piece) && n.size == 4 && left {
            return Some(self.s.resolve(n.ins[1]));
        }
        // An `int` is widened with `movzx`; for a parameter that's as small the register is cleared
        // and the byte put in it.
        let low = match n.kind {
            Kind::Op(OpCode::Piece) if matches!(rest.kind, Kind::Const(0)) => n.ins[1],
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => n.ins[0],
            _ => return None,
        };
        let x = self.node(low);
        let k = self.s.code.partition_point(|i| i.ip32() < x.addr);
        let i = self.s.code.get(k).filter(|i| i.ip32() == x.addr && self.p.visual && !self.p.object && x.kind == Kind::Load && x.size < 4 && n.size == 4)?;
        let clears = |j: &Instruction| crate::shape::clears(j) && j.op0_register() == i.op0_register().full_register32();
        (i.mnemonic() == iced_x86::Mnemonic::Mov && self.s.code[k.saturating_sub(4)..k].iter().any(clears)).then(|| self.s.resolve(low))
    }

    /// Whether a load of less than a whole register leaves zeros above it.
    fn above_is_zero(&self, n: &Node) -> bool {
        use iced_x86::Mnemonic;
        let k = self.s.code.partition_point(|i| i.ip32() < n.addr);
        let Some(i) = self.s.code.get(k).filter(|i| i.ip32() == n.addr && self.p.object && n.size < 4) else { return false };
        let clears = |j: &Instruction| crate::shape::clears(j) && j.op0_register() == i.op0_register().full_register32();
        i.mnemonic() == Mnemonic::Movzx || i.mnemonic() == Mnemonic::Mov && self.s.code[k.saturating_sub(3)..k].iter().any(clears)
    }

    /// `shl r, 1`: twice a number is `add r, r`.
    fn doubled(&self, n: &Node) -> bool {
        let k = self.s.code.partition_point(|i| i.ip32() < n.addr);
        let shifts = |i: &Instruction| i.ip32() == n.addr && i.mnemonic() == iced_x86::Mnemonic::Shl;
        self.s.constant(n.ins[1]) == Some(1) && self.s.code.get(k).is_some_and(shifts)
    }

    /// Whether ARM code shifts a sum by itself: ADS would have multiplied each part of it by a number.
    fn moved_up(&self, n: &Node) -> bool {
        let of = self.node(n.ins[0]);
        // `mov rd, rm, lsl #n`
        let alone = |w: u32| w & 0x0fff_0070 == 0x01a0_0000 && w & 0xf80 != 0;
        self.choices.habits.elses_first
            && matches!(of.kind, Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract)))
            && of.ins.iter().any(|i| self.s.constant(*i).is_some())
            && self.p.image.u32(n.addr).is_some_and(alone)
    }

    /// The value an instruction changes where it is, as `add eax, 1` does.
    fn reworked(&self, id: Id) -> Option<Id> {
        use iced_x86::Mnemonic::{Add, And, Dec, Imul, Inc, Neg, Not, Or, Sar, Shl, Shr, Sub, Xor};
        let n = &self.s.nodes[id as usize];
        let k = self.s.code.partition_point(|i| i.ip32() < n.addr);
        let i = self.s.code.get(k).filter(|i| i.ip32() == n.addr)?;
        let changes = matches!(i.mnemonic(), Add | Sub | And | Or | Xor | Shl | Shr | Sar | Inc | Dec | Neg | Not) || i.mnemonic() == Imul && i.op_count() == 2;
        let whole = matches!(n.kind, Kind::Op(OpCode::Int(_))) && n.size == 4 && i.op0_kind() == OpKind::Register;
        (changes && whole).then(|| n.ins.first().copied()).flatten()
    }

    /// Whether a value is one step of a variable's change, all in the variable's own register:
    /// each step was a statement.
    fn on_the_way(&self, id: Id) -> bool {
        let next = |id: Id| match self.users[id as usize][..] {
            [User::Node(k)] if self.reworked(k) == Some(id) => Some(k),
            _ => None,
        };
        let Some(mut from) = self.reworked(id) else { return false };
        while self.s.nodes[from as usize].kind != Kind::Phi {
            match self.reworked(from) {
                Some(x) if next(x) == Some(from) => from = x,
                _ => return false,
            }
        }
        let mut to = id;
        while let Some(k) = next(to) {
            to = k;
        }
        to != id && self.s.nodes[from as usize].ins.contains(&to)
    }

    /// Whether a place in a list was worked out, all but what's in it, before a call and used only
    /// after that: what's written after a call is worked out after it.
    fn over_a_call(&self, id: Id, points: &[Point]) -> bool {
        let n = self.node(id);
        let Ok(k) = self.s.code.binary_search_by_key(&n.addr, Instruction::ip32) else { return false };
        let i = &self.s.code[k];
        let sum = i.mnemonic() == Mnemonic::Lea && i.memory_index() != Register::None && i.memory_base() != Register::None;
        let within = self.users[id as usize].iter().any(|u| matches!(u, User::Node(u) if self.s.nodes[*u as usize].addr == n.addr));
        let calls = |b: u32, from: u32, to: u32| {
            let called = |e: &Id| matches!(self.node(*e).kind, Kind::Call(_)) && (from + 1..to).contains(&self.node(*e).at);
            self.s.blocks[b as usize].effects.iter().any(called)
        };
        sum && !within
            && crate::facts::is_kept(i.op0_register())
            && !points.is_empty()
            && points.iter().all(|(b, to)| calls(n.block, n.at, if *b == n.block { *to } else { LAST }))
    }

    fn halved(&self, id: Id) -> bool {
        self.users[id as usize].iter().any(|u| matches!(u, User::Node(k) if self.s.nodes[*k as usize].kind == Kind::Op(OpCode::Subpiece)))
    }

    fn loaded_wide(&self, n: &Node) -> bool {
        let from = &self.s.nodes[n.ins[0] as usize];
        from.kind == Kind::Load && from.addr == n.addr && n.size == 4 && self.users[n.ins[0] as usize].len() == 1
    }

    /// Whether a number is taken off a value, and maybe more after it, only to test what's left:
    /// that's how a `switch` goes through its cases.
    fn only_tested(&self, id: Id, depth: u32) -> bool {
        let tests = |n: &Node| matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))));
        let takes = |n: &Node| {
            matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract)))
                && n.ins.get(1).is_some_and(|c| matches!(self.s.nodes[*c as usize].kind, Kind::Const(_)))
        };
        depth < 24
            && !self.users[id as usize].is_empty()
            && self.users[id as usize].iter().all(|u| {
                let User::Node(k) = u else { return false };
                let n = &self.s.nodes[*k as usize];
                tests(n) || takes(n) && self.only_tested(*k, depth + 1)
            })
    }

    /// Whether more is taken off after this, or was before it.
    fn taken_more(&self, id: Id) -> bool {
        let takes = |k: Id| {
            let n = self.node(k);
            matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract))) && self.s.constant(n.ins[1]).is_some()
        };
        let before = self.s.resolve(self.node(id).ins[0]);
        takes(before) && self.only_tested(before, 0) || self.users[id as usize].iter().any(|u| matches!(u, User::Node(k) if takes(*k)))
    }

    /// Whether a value is only the address of what one instruction loads, changes and stores.
    fn in_place(&self, id: Id) -> bool {
        let mut at = None;
        self.users[id as usize].iter().all(|u| match u {
            User::Node(n) => {
                let n = &self.s.nodes[*n as usize];
                matches!(n.kind, Kind::Load | Kind::Store) && n.ins[0] == id && n.ins.get(1) != Some(&id) && *at.get_or_insert(n.addr) == n.addr
            }
            _ => false,
        })
    }

    fn in_pieces(&self, id: Id) -> bool {
        self.users[id as usize].iter().any(|u| matches!(u, User::Node(n) if self.s.nodes[*n as usize].kind == Kind::Op(OpCode::Subpiece)))
    }

    /// Whether a value is worked out from a loop's variable and looked at where that changes.
    fn outrun(&self, id: Id) -> bool {
        let phi = self.node(self.node(id).ins[0]);
        let ends = |b: u32| phi.kind == Kind::Phi && self.s.blocks[phi.block as usize].preds.contains(&(b as usize));
        let looks = |u: &User| match u {
            User::End(b) => ends(*b),
            User::Node(n) => self.users[*n as usize].iter().any(|u| matches!(u, User::End(b) if ends(*b))),
            User::Phi(_) => false,
        };
        self.users[id as usize].iter().any(looks)
    }

    /// Worth writing again rather than keeping.
    fn cheap(&self, id: Id, op: OpCode) -> bool {
        let n = &self.s.nodes[id as usize];
        let plain = |k: usize| n.ins.get(k).is_some_and(|i| matches!(self.s.nodes[*i as usize].kind, Kind::Const(_)));
        match op {
            // Loaded and widened by one instruction: the variable has the whole.
            OpCode::Int(IntOp::Extension(_)) if self.p.visual && self.loaded_wide(n) => false,
            OpCode::Int(IntOp::Extension(_)) | OpCode::Subpiece | OpCode::Copy | OpCode::Float(FloatOp::FloatToFloat) => true,
            OpCode::Int(IntOp::Add | IntOp::Subtract) if plain(1) && self.p.object && self.only_tested(id, 0) => true,
            OpCode::Int(IntOp::Add | IntOp::Subtract) if plain(1) && self.p.visual && self.only_tested(id, 0) && self.taken_more(id) => true,
            // Each time an address is needed it's worked out in the load itself; a number that's
            // used twice was kept.
            OpCode::Int(IntOp::Add) if plain(1) && self.s.apart && self.picks(id) => true,
            // One worked out by itself, from what nothing else needs, was an address in the source.
            OpCode::Int(IntOp::Add) if plain(1) && self.s.apart && self.whole_address(id) => false,
            OpCode::Int(IntOp::Add) if plain(1) && self.s.apart => self.users[id as usize].iter().all(|u| match u {
                User::Node(u) => {
                    let n = &self.s.nodes[*u as usize];
                    matches!(n.kind, Kind::Load | Kind::Store) && n.ins[0] == id && !(n.kind == Kind::Store && n.ins[1] == id)
                }
                _ => false,
            }),
            // One that a loop's test looks at after the variable it's worked out from moved on.
            OpCode::Int(IntOp::Add) if plain(1) && self.s.flags && self.outrun(id) => false,
            OpCode::Int(IntOp::Add) if plain(1) => !self.choices.point() || !self.s.pointed(id),
            OpCode::Int(IntOp::Multiply | IntOp::ShiftLeft) if plain(1) && self.choices.habits.scales && self.places_only(id, 0) => true,
            _ if self.choices.repeat => true,
            OpCode::Bool(BoolOp::Negate) => true,
            _ => self.s.is_bool(id) && self.users[id as usize].iter().all(|u| matches!(u, User::End(_))),
        }
    }

    /// Whether a value is read after another that it's worked with first: a variable would have been
    /// set before, so it was read there, and again wherever else it's used.
    fn read_after(&self, id: Id) -> bool {
        let n = &self.s.nodes[id as usize];
        let earlier = |i: Id| {
            let x = self.node(i);
            let (i, x) = if matches!(x.kind, Kind::Op(OpCode::Int(IntOp::Extension(_)))) {
                (self.s.resolve(x.ins[0]), self.node(x.ins[0]))
            } else {
                (self.s.resolve(i), x)
            };
            i != id && x.kind == Kind::Load && x.block == n.block && x.at < n.at && self.users[i as usize].len() == 1
        };
        self.users[id as usize].iter().any(|u| match u {
            User::Node(u) => {
                let x = &self.s.nodes[*u as usize];
                matches!(x.kind, Kind::Op(OpCode::Int(_))) && x.block == n.block && x.ins.len() == 2 && x.ins.iter().any(|i| earlier(*i))
            }
            _ => false,
        })
    }

    /// Whether what a call takes was there before what's to the right of it was worked out. What's
    /// written among the arguments comes after those to the right of it.
    fn before_pushes(&self, id: Id) -> bool {
        let [User::Node(u)] = self.users[id as usize][..] else { return false };
        let u = &self.s.nodes[u as usize];
        let Kind::Call(c) = &u.kind else { return false };
        if self.early(id, u, c) {
            return true;
        }
        // One loaded before another that was is no different.
        let n = &self.s.nodes[id as usize];
        n.kind == Kind::Load
            && u.ins.iter().skip(1).any(|i| {
                let x = &self.s.nodes[*i as usize];
                x.kind == Kind::Load && x.block == n.block && n.addr < x.addr && self.users[*i as usize].len() == 1 && self.early(*i, u, c)
            })
    }

    /// Whether something was read into a register only to be compared with another or with a number:
    /// written in the comparison, that's done where it is.
    fn compared_apart(&self, id: Id) -> bool {
        let n = self.node(id);
        let Ok(k) = self.s.code.binary_search_by_key(&n.addr, Instruction::ip32) else { return false };
        let read = &self.s.code[k];
        let Some(compare) = self.s.code[k + 1..].iter().take(3).find(|i| i.mnemonic() == Mnemonic::Cmp) else { return false };
        self.users[id as usize].len() == 1
            && read.mnemonic() == Mnemonic::Mov
            && read.op0_kind() == OpKind::Register
            && compare.op0_kind() == OpKind::Register
            && compare.op0_register() == read.op0_register()
            && (compare.op1_kind() == OpKind::Register || self.choices.forms & COMPARED != 0 && compare.op1_kind() != OpKind::Memory)
    }

    /// Whether something was read into the register that had what it's read through.
    fn through_itself(&self, id: Id) -> bool {
        let Ok(k) = self.s.code.binary_search_by_key(&self.node(id).addr, Instruction::ip32) else { return false };
        let i = &self.s.code[k];
        i.mnemonic() == Mnemonic::Mov
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Memory
            && i.op0_register().size() == 4
            && i.op0_register() == i.memory_base()
    }

    /// Whether a pointer to what has a call's object in it was read into a register of its own, before
    /// anything was pushed for the call: written in the call, it's read into the one for the object.
    fn object_apart(&self, id: Id) -> bool {
        let [User::Node(sum)] = self.users[id as usize][..] else { return false };
        let [User::Node(call)] = self.users[sum as usize][..] else { return false };
        let (n, sum_of, u) = (self.node(id), &self.s.nodes[sum as usize], &self.s.nodes[call as usize]);
        let Kind::Call(c) = &u.kind else { return false };
        let here = |at: u32| self.s.code.partition_point(|i| i.ip32() < at);
        let Some(lea) = self.s.code.get(here(sum_of.addr)) else { return false };
        c.proto.ecx
            && u.ins.get(1).is_some_and(|i| self.s.resolve(*i) == sum)
            && n.block == u.block
            && sum_of.kind == Kind::Op(OpCode::Int(IntOp::Add))
            && self.s.constant(sum_of.ins[1]).is_some()
            && lea.mnemonic() == Mnemonic::Lea
            && lea.op0_register() == Register::ECX
            && lea.memory_base() != Register::ECX
            && self.s.code.get(here(n.addr)..here(sum_of.addr)).unwrap_or(&[]).iter().any(|i| i.mnemonic() == Mnemonic::Push)
            // What's pushed before it was read is worked out in the call.
            && (self.choices.forms & APART != 0
                || self.s.code.get(here(n.addr)..here(u.addr)).unwrap_or(&[]).iter().filter(|i| i.mnemonic() == Mnemonic::Push).count() as u32 == c.proto.stack)
    }

    /// Whether a value is so far from where what a call gives points, and nothing else is.
    fn part_of_result(&self, id: Id) -> bool {
        let n = self.node(id);
        n.kind == Kind::Op(OpCode::Int(IntOp::Add))
            && self.s.constant(n.ins[1]).is_some()
            && matches!(self.node(n.ins[0]).kind, Kind::Gave(_))
            && self.users[self.s.resolve(n.ins[0]) as usize].len() == 1
    }

    fn early(&self, id: Id, u: &Node, c: &Callee) -> bool {
        let n = &self.s.nodes[id as usize];
        let (own, all) = (u.ins.iter().skip(1).position(|i| *i == id), u.ins.len() - 1);
        let words = c.proto.stack as usize;
        // Those in registers come first.
        let right = own.map_or(words, |k| (all - k - 1).min(words));
        if n.block != u.block || right == 0 || words > all {
            return false;
        }
        let (a, b) = (self.s.code.partition_point(|i| i.ip32() <= n.addr), self.s.code.partition_point(|i| i.ip32() < u.addr));
        let between = self.s.code.get(a..b).unwrap_or(&[]);
        let calls = |i: &Instruction| matches!(i.flow_control(), iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall);
        let pushes: Vec<usize> = between.iter().enumerate().filter(|(_, i)| i.mnemonic() == Mnemonic::Push).map(|i| i.0).collect();
        if between.iter().any(calls) || pushes.len() != words {
            return false;
        }
        let gave = if self.part_of_result(id) { self.node(n.ins[0]) } else { n };
        if matches!(gave.kind, Kind::Gave(_)) {
            // What a call hands back may be the object made for this one.
            return !self.node(gave.ins[0]).ins.iter().skip(1).any(|i| matches!(self.node(*i).kind, Kind::Stack(_)));
        }
        // The compiler moves a load up past a push or two, or past what's done to the first of them.
        right > 3
            || pushes.iter().take(right).enumerate().any(|(nth, k)| {
                let r = between[*k].op0_register();
                let makes = |i: &Instruction| {
                    (nth > 0 || i.mnemonic() == Mnemonic::Mov)
                        && i.op_count() > 0
                        && i.op0_kind() == OpKind::Register
                        && i.op0_register().full_register32() == r
                };
                r != Register::None && between[..*k].iter().any(makes)
            })
    }

    /// Whether a fraction was loaded, and then a constant divided by it or made less by it: written
    /// at one go the constant is loaded first.
    fn divides_a_constant(&self, id: Id) -> bool {
        let n = &self.s.nodes[id as usize];
        let k = self.s.code.partition_point(|i| i.ip32() < n.addr);
        let [load, next, ..] = self.s.code.get(k..).unwrap_or(&[]) else { return false };
        load.ip32() == n.addr
            && load.mnemonic() == Mnemonic::Fld
            && matches!(next.mnemonic(), Mnemonic::Fdivr | Mnemonic::Fsubr)
            && next.op0_kind() == OpKind::Memory
            && next.memory_base() == Register::None
            && self.users[id as usize].len() == 1
    }

    /// Whether a fraction's bits are worked with as a whole number's.
    fn bits_read(&self, id: Id) -> bool {
        self.users[id as usize].iter().any(|u| matches!(u, User::Node(n) if matches!(self.s.nodes[*n as usize].kind, Kind::Op(OpCode::Int(_)))))
    }

    fn read_as_fraction(&self, id: Id) -> bool {
        let reads = |n: &Node| n.kind == Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) && n.ins[0] == id;
        self.s.nodes[id as usize].size == 4 && self.users[id as usize].iter().any(|u| matches!(u, User::Node(n) if reads(&self.s.nodes[*n as usize])))
    }

    /// Whether an address was a pointer of its own: one place is read or written through it, whose
    /// instruction would have had the number in it, or it was worked out before a test it's only used after.
    fn pointer_apart(&self, id: Id) -> bool {
        let n = &self.s.nodes[id as usize];
        if self.s.constant(n.ins[1]).is_none() || matches!(self.node(n.ins[0]).kind, Kind::Stack(_) | Kind::Const(_)) {
            return false;
        }
        let k = self.s.code.partition_point(|i| i.ip32() < n.addr);
        let Some(i) = self.s.code.get(k).filter(|i| i.ip32() == n.addr) else { return false };
        if !matches!(i.mnemonic(), iced_x86::Mnemonic::Lea | iced_x86::Mnemonic::Add) || i.op0_kind() != OpKind::Register || i.op0_register().size() != 4 {
            return false;
        }
        let [User::Node(u)] = self.users[id as usize][..] else { return false };
        let u = &self.s.nodes[u as usize];
        let through = matches!(u.kind, Kind::Load | Kind::Store) && u.ins[0] == id && u.addr != n.addr;
        let later = matches!(u.kind, Kind::Call(_)) && u.block != n.block && self.s.blocks[n.block as usize].succs.len() > 1;
        // One whose place is also used by itself is the compiler's own, for an address written twice.
        let place = place_of(self.s, id);
        let itself = |x: &Node| matches!(x.kind, Kind::Load | Kind::Store) && x.ins[0] != id && place_of(self.s, x.ins[0]) == place;
        through || later && !self.s.nodes.iter().enumerate().any(|(k, x)| self.live[k] && itself(x))
    }

    /// Whether an address has its number added in an instruction of its own though it needn't have.
    fn whole_address(&self, id: Id) -> bool {
        let n = &self.s.nodes[id as usize];
        let x = n.ins[0] as usize;
        let alone = self.users[x].len() == 1 && matches!(self.s.nodes[x].kind, Kind::Op(OpCode::Int(IntOp::Add)));
        let used = |u: &User| matches!(u, User::Node(u) if self.s.nodes[*u as usize].addr != n.addr);
        alone && self.s.nodes[x].addr != n.addr && self.users[id as usize].iter().all(used)
    }

    /// Whether a value is only for addresses that something is read from or stored at.
    fn places_only(&self, id: Id, depth: u32) -> bool {
        depth < 5
            && self.users[id as usize].iter().all(|u| match u {
                User::Node(u) => {
                    let n = &self.s.nodes[*u as usize];
                    match n.kind {
                        Kind::Load => true,
                        Kind::Store => n.ins[0] == id && n.ins[1] != id,
                        Kind::Op(OpCode::Int(IntOp::Add)) => self.places_only(*u as Id, depth + 1),
                        _ => false,
                    }
                }
                _ => false,
            })
    }

    /// Whether an address is in a local, and the other what the function was given or a global's.
    fn outside(&self, other: Id, local: Id) -> bool {
        let root = |i: Id| {
            let mut i = self.s.resolve(i);
            for _ in 0..8 {
                let x = &self.s.nodes[i as usize];
                if x.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
                    break;
                }
                i = self.s.resolve(x.ins[0]);
            }
            &self.s.nodes[i as usize].kind
        };
        matches!(root(local), Kind::Stack(_)) && matches!(root(other), Kind::Entry(_) | Kind::Const(_))
    }

    /// Where a store comes when it's written where its number is picked up, unless something in
    /// between could be about the same place.
    fn sooner(&self, store: Id, up: u32) -> Option<u32> {
        let n = self.node(store);
        if n.kind != Kind::Store || self.p.object {
            return None;
        }
        let (base, low) = place_of(self.s, n.ins[0]);
        let same = |x: &Node| x.block == n.block && x.at < n.at && x.addr >= up && x.addr < n.addr;
        let all = || self.s.nodes.iter().filter(|x| same(x));
        let clear = all().all(|x| match x.kind {
            Kind::Load => {
                let (b, at) = place_of(self.s, x.ins[0]);
                matches!(self.node(x.ins[0]).kind, Kind::Const(_)) || b == base && (at + i64::from(x.size) <= low || low + i64::from(n.size) <= at)
            }
            Kind::Store | Kind::Call(_) | Kind::Text(_) | Kind::Assembly(..) => false,
            _ => true,
        });
        all().map(|x| x.at).min().filter(|_| clear)
    }

    /// Whether what's stored at a point can't be what a load reads: another place from the same
    /// pointer, or a number of another size where that's told apart.
    fn apart_from(&self, load: Id, at: u32, block: u32) -> bool {
        let n = &self.s.nodes[load as usize];
        if self.p.visual && !self.p.object && n.kind == Kind::Load {
            let store = self.s.blocks[block as usize].effects.iter().map(|e| &self.s.nodes[*e as usize]).find(|e| e.at == at);
            return store.is_some_and(|e| e.kind == Kind::Store && self.outside(n.ins[0], e.ins[0]));
        }
        if !self.s.code.is_empty() || n.kind != Kind::Load {
            return false;
        }
        let Some(store) = self.s.blocks[block as usize].effects.iter().map(|e| &self.s.nodes[*e as usize]).find(|e| e.at == at) else { return false };
        let size = match store.kind {
            Kind::Store => self.node(store.ins[1]).size,
            Kind::Text(Text::Copy) => self.s.constant(store.ins[2]).unwrap_or(0) as u32,
            _ => return false,
        };
        let from = |i: Id| -> (Id, i64) {
            let (mut i, mut far) = (self.s.resolve(i), 0);
            while let Kind::Op(OpCode::Int(IntOp::Add)) = self.s.nodes[i as usize].kind {
                let x = &self.s.nodes[i as usize];
                let Some(c) = self.s.constant(x.ins[1]) else { break };
                far += signed(c, x.size);
                i = self.s.resolve(x.ins[0]);
            }
            (i, far)
        };
        let ((a, j), (b, k)) = (from(n.ins[0]), from(store.ins[0]));
        a == b && (j + i64::from(n.size) <= k || k + i64::from(size) <= j) || self.choices.habits.strict && size != n.size && size > 1 && n.size > 1
    }

    /// When the first of what a value is worked out from was read.
    fn begun(&self, x: Id, depth: u32) -> Option<u32> {
        let n = &self.s.nodes[x as usize];
        match n.kind {
            Kind::Load => n.ins.iter().filter_map(|i| self.begun(*i, depth + 1)).chain([n.at]).min(),
            Kind::Op(_) if depth < 12 => n.ins.iter().filter_map(|i| self.begun(*i, depth + 1)).min(),
            _ => None,
        }
    }

    /// Whether a value was worked out from memory before something that may change it is done, and is
    /// used once after that.
    fn done_before(&self, id: Id, points: &[Point]) -> bool {
        let n = &self.s.nodes[id as usize];
        let [(b, to)] = points else { return false };
        // Put in four bytes, it's worked out whole.
        let rounds = n.kind == Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) && n.size == 4;
        if *b != n.block || n.ins.len() != 2 && !rounds {
            return false;
        }
        let read = |x: Id| self.s.nodes[x as usize].kind == Kind::Load;
        let mut loads = Vec::new();
        let mut todo = n.ins.clone();
        while let Some(x) = todo.pop() {
            let x = self.s.resolve(x);
            if self.s.nodes[x as usize].kind == Kind::Op(OpCode::Float(FloatOp::IntToFloat)) {
                return false;
            }
            if read(x) {
                loads.push(x);
            } else if matches!(self.s.nodes[x as usize].kind, Kind::Op(_)) && loads.len() < 16 {
                todo.extend(&self.s.nodes[x as usize].ins);
            }
        }
        let late = |c: &u32| {
            let e = self.s.blocks[*b as usize].effects.iter().map(|e| self.s.node(*e)).find(|e| e.at == *c);
            *c < *to && e.is_some_and(|e| e.addr > n.addr)
        };
        let after: Vec<u32> = self.clobbers[*b as usize].iter().copied().filter(late).collect();
        loads.iter().any(|l| {
            let l = &self.s.nodes[*l as usize];
            l.block == *b && after.iter().any(|c| *c > l.at)
        })
    }

    /// Whether a value is worked out from another.
    fn needs(&self, x: Id, from: Id, depth: u32) -> bool {
        x == from || depth < 12 && self.s.nodes[x as usize].kind != Kind::Phi && self.s.nodes[x as usize].ins.iter().any(|i| self.needs(*i, from, depth + 1))
    }

    /// The whole number with a sign that one instruction made of what it read, when nothing else uses that.
    fn widened(&self, id: Id) -> Option<Id> {
        let n = &self.s.nodes[id as usize];
        let [User::Node(u)] = self.users[id as usize][..] else { return None };
        let x = &self.s.nodes[u as usize];
        let signed = x.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) && x.size == 4 && x.addr == n.addr;
        (self.s.apart && n.kind == Kind::Load && n.size < 4 && signed).then_some(u as Id)
    }

    /// Whether a value picks a `switch`'s case: what's taken off it first is the compiler's.
    fn picks(&self, id: Id) -> bool {
        let ends = |b: &u32| matches!(self.s.blocks[*b as usize].end, End::Switch { value, .. } if self.s.resolve(value) == id);
        self.users[id as usize].iter().any(|u| matches!(u, User::End(b) if ends(b)))
    }

    /// Whether a number, or a sum with one, was put in a register that outlives calls, and used after one
    /// where it's as easily had anew: the source had a variable for it. What a loop needs each time round
    /// ADS works out before the loop by itself.
    fn held_over(&self, id: Id, (to, last): Point) -> bool {
        let n = self.node(id);
        let kept = self.p.image.u32(n.addr).is_some_and(|w| {
            let put = w >> 28 == 14 && (w & 0x0fef_0000 == 0x03a0_0000 && n.ins.is_empty() || w & 0x0fe0_0000 == 0x0280_0000 && !n.ins.is_empty());
            put && (4..12).contains(&(w >> 12 & 15))
        });
        if !kept || !n.ins.is_empty() && self.s.constant(n.ins[1]).is_none() {
            return false;
        }
        let called = |b: u32, from: u32, to: u32| {
            let within = |e: &&Id| matches!(self.node(**e).kind, Kind::Call(_)) && (from + 1..to).contains(&self.node(**e).at);
            self.s.blocks[b as usize].effects.iter().any(|e| within(&e))
        };
        if to == n.block {
            return called(to, n.at, last);
        }
        // Every block on the way there, and whether that comes by the last one twice.
        let (mut seen, mut todo, mut found) = (BTreeSet::new(), self.s.blocks[to as usize].preds.clone(), called(to, 0, last));
        while let Some(b) = todo.pop() {
            if b == to as usize {
                return false;
            }
            if b == n.block as usize {
                found |= called(n.block, n.at, LAST);
            } else if b == 0 {
                // There's a way that doesn't come by where it's set: another like it was, there.
                return false;
            } else if seen.insert(b) {
                found |= called(b as u32, 0, LAST);
                todo.extend(&self.s.blocks[b].preds);
            }
        }
        found
    }

    /// Whether where something is has an instruction of its own although the one that reads or writes
    /// it could have done that: the source has a pointer to it there.
    fn worked_out_apart(&self, id: Id) -> bool {
        let [User::Node(u)] = self.users[id as usize][..] else { return false };
        let (n, user) = (self.node(id), &self.s.nodes[u as usize]);
        // A word or a byte from a register and no number.
        let plain = |w: u32| w & 0x0e00_0fff == 0x0400_0000;
        matches!(user.kind, Kind::Load | Kind::Store)
            && self.s.resolve(user.ins[0]) == id
            && user.addr != n.addr
            && self.s.constant(n.ins[1]).is_none()
            && self.p.image.u32(user.addr).is_some_and(plain)
    }

    /// Whether a number was added to something that was only read for that.
    fn sum_of_one_read(&self, n: &Node) -> bool {
        let from = self.s.resolve(n.ins[0]);
        self.s.constant(n.ins[1]).is_some() && self.node(from).kind == Kind::Load && self.users[from as usize].len() == 1
    }

    /// Whether a number was just found to be nothing on the way from a block to one that's given it, and
    /// ARM code doesn't copy it there: ADS leaves out setting a register to the nothing it has.
    fn known_nothing(&self, b: usize, to: usize, id: Id) -> bool {
        let End::If { cond, yes, no } = self.s.blocks[b].end else { return false };
        if !self.choices.habits.elses_first || yes == no || self.s.constant(id).is_some() {
            return false;
        }
        let (mut c, mut when) = (self.node(cond), to == yes);
        while c.kind == Kind::Op(OpCode::Bool(BoolOp::Negate)) {
            (c, when) = (self.node(c.ins[0]), !when);
        }
        let nothing = match c.kind {
            Kind::Op(OpCode::Int(IntOp::Equal)) => when,
            Kind::Op(OpCode::Int(IntOp::NotEqual)) => !when,
            _ => return false,
        };
        // `moveq rd, rm` within the few instructions after the test.
        let copied = |a: u32| self.p.image.u32(a).is_some_and(|w| w >> 28 == 0 && w & 0x0fff_0ff0 == 0x01a0_0000);
        nothing && self.s.resolve(c.ins[0]) == self.s.resolve(id) && self.s.constant(c.ins[1]) == Some(0) && !(1..4).any(|k| copied(c.addr + 4 * k))
    }

    /// Whether something read after what a condition asks for is used once on each way from there: the
    /// source reads it on both, and the compiler once before.
    fn read_both_ways(&self, id: Id) -> bool {
        let n = self.node(id);
        let block = &self.s.blocks[n.block as usize];
        let End::If { cond, yes, no } = block.end else { return false };
        let asked = |e: &Id| self.s.node(*e).kind == Kind::Load && self.s.node(*e).at < n.at && self.needs(cond, *e, 0);
        let quiet = |b: usize, from: u32, to: u32| !self.clobbers[b].iter().any(|c| *c > from && *c < to);
        let used = |b: usize| {
            let at: Vec<u32> = (self.users[id as usize].iter())
                .filter_map(|u| if let User::Node(x) = u { Some(self.node(*x)) } else { None })
                .filter(|x| x.block as usize == b)
                .map(|x| x.at)
                .collect();
            matches!(at[..], [at] if self.s.blocks[b].preds == [n.block as usize] && quiet(b, 0, at))
        };
        self.users[id as usize].len() == 2 && yes != no && block.effects.iter().any(asked) && quiet(n.block as usize, n.at, LAST) && used(yes) && used(no)
    }

    /// Whether ARM code read a small number with its sign only to ask whether it's one that has none:
    /// without a variable in between it's read without.
    fn signed_for_nothing(&self, id: Id) -> bool {
        let n = self.node(id);
        let with = |w: u32| w & 0x0e10_00d0 == 0x0010_00d0;
        let [User::Node(u)] = self.users[id as usize][..] else { return false };
        let asks = &self.s.nodes[u as usize];
        matches!(asks.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual)))
            && self.s.constant(asks.ins[1]).is_some_and(|c| signed(c, 4) >= 0)
            && self.node(n.ins[0]).kind == Kind::Load
            && self.p.image.u32(n.addr).is_some_and(with)
    }

    /// Whether the one thing a call is given was read before whom to call: ADS looks that up first
    /// unless the source had the other in a variable already.
    fn before_whom(&self, id: Id) -> bool {
        let [User::Node(c)] = self.users[id as usize][..] else { return false };
        let call = &self.s.nodes[c as usize];
        let ([to, given], Kind::Call(_)) = (&call.ins[..], &call.kind) else { return false };
        let to = self.node(*to);
        self.s.resolve(*given) == id && to.kind == Kind::Load && to.block == call.block && self.node(id).at < to.at
    }

    /// Whether nothing changes what a load reads between it and a point after it, in its block or
    /// one only reached from there.
    fn quiet(&self, id: Id, (to, last): Point) -> bool {
        let n = &self.s.nodes[id as usize];
        let (from, low) = place_of(self.s, n.ins[0]);
        let changes = |e: &Id| {
            let x = &self.s.nodes[*e as usize];
            match x.kind {
                Kind::Load | Kind::State(_) | Kind::Mark(_, true) => false,
                Kind::Store => {
                    let (base, at) = place_of(self.s, x.ins[0]);
                    if self.p.visual && !self.p.object && self.outside(n.ins[0], x.ins[0]) {
                        return false;
                    }
                    base != from || at < low + i64::from(n.size) && low < at + i64::from(x.size)
                }
                // A call it's worked out for comes after it, wherever that is written.
                Kind::Call(_) => !self.needs(*e, id, 0),
                _ => true,
            }
        };
        let (mut b, mut before) = (to, last);
        for _ in 0..8 {
            let start = if b == n.block { n.at } else { 0 };
            let within = |e: &&Id| (start + 1..before).contains(&self.s.nodes[**e as usize].at) || start == 0 && self.s.nodes[**e as usize].at == 0;
            if self.s.blocks[b as usize].effects.iter().filter(within).any(changes) {
                return false;
            }
            if b == n.block {
                return true;
            }
            let [p] = self.s.blocks[b as usize].preds[..] else { return false };
            (b, before) = (p as u32, LAST);
        }
        false
    }

    /// Whether a value read at one point can be written at its only use instead.
    fn reaches(&self, id: Id, at: u32, block: u32, points: &[Point]) -> bool {
        // A call it's worked out for comes after it, wherever that is written.
        let feeds = |c: u32| {
            self.s.step > 1
                && self.s.blocks[block as usize].effects.iter().any(|e| {
                    let x = &self.s.nodes[*e as usize];
                    x.at == c && matches!(x.kind, Kind::Call(_)) && self.needs(*e, id, 0)
                })
        };
        // Nor does one worked out for the same thing: `f(a) + f(b)`.
        let beside = |c: u32| {
            let users = &self.users[id as usize];
            self.s.step > 1
                && matches!(self.s.nodes[id as usize].kind, Kind::Gave(_))
                && users.len() == 1
                && matches!(users[0], User::Node(u) if self.s.nodes[u as usize].kind != Kind::Store && self.s.blocks[block as usize].effects.iter().any(|e| {
                    let x = &self.s.nodes[*e as usize];
                    x.at == c && matches!(x.kind, Kind::Call(_)) && self.needs(u, *e, 0)
                }))
        };
        match points {
            [(b, to)] if *b == block => {
                !self.clobbers[*b as usize].iter().any(|c| *c > at && *c < *to && !self.apart_from(id, *c, block) && !feeds(*c) && !beside(*c))
            }
            [(b, to)] => {
                // The next block, when it's the only way on and nothing's done before the use.
                let next = &self.s.blocks[*b as usize];
                next.preds.len() == 1
                    && next.preds[0] as u32 == block
                    && !self.clobbers[block as usize].iter().any(|c| *c > at)
                    && !self.clobbers[*b as usize].iter().any(|c| *c < *to)
                    && matches!(self.s.blocks[block as usize].end, End::To(_))
            }
            _ => false,
        }
    }

    /// Whether memory read here still holds the same at each of a few uses, the first of them near.
    fn unchanged(&self, id: Id, n: &Node, points: &[Point]) -> bool {
        let quiet = |b: u32, from: u32, to: u32| !self.clobbers[b as usize].iter().any(|c| *c > from && *c < to);
        let clear = |(b, to): &Point| {
            if *b == n.block {
                return quiet(*b, n.at, *to);
            }
            // Straight back to where it was read.
            let (mut at, mut end) = (*b, *to);
            for _ in 0..8 {
                if !quiet(at, 0, end) {
                    return false;
                }
                let [p] = self.s.blocks[at as usize].preds[..] else { return false };
                (at, end) = (p as u32, LAST);
                if at == n.block {
                    return quiet(at, n.at, LAST);
                }
            }
            false
        };
        // One read before it's needed was put in a variable.
        let first = self.users[id as usize].iter().filter_map(|u| if let User::Node(x) = u { Some(self.s.nodes[*x as usize].addr) } else { None }).min();
        if !self.choices.habits.rooms && self.s.steps.get(&n.addr).is_some_and(|l| first.is_some_and(|f| f > n.addr + l)) {
            return false;
        }
        // Only where the address is as plain as a field's.
        let mut at = self.node(n.ins[0]);
        if matches!(at.kind, Kind::Op(OpCode::Int(IntOp::Add))) && self.s.constant(at.ins[1]).is_some() {
            at = self.node(at.ins[0]);
        }
        let plain = !matches!(at.kind, Kind::Op(_)) || self.keep[n.ins[0] as usize];
        plain && (2..=4).contains(&points.len()) && points.iter().any(|p| p.0 == n.block) && points.iter().all(clear)
    }

    fn decide(&mut self) {
        for id in 0..self.s.nodes.len() as Id {
            if self.live[id as usize] {
                self.points(id);
            }
        }
        // Whether each is kept is known once all the places it's used are.
        let known: HashMap<Id, Vec<Point>> = self.points.clone();
        for id in 0..self.s.nodes.len() as Id {
            if self.live[id as usize] {
                self.points.remove(&id);
                self.settle(id);
                self.points.insert(id, known.get(&id).cloned().unwrap_or_default());
            }
        }
        self.points.clear();
        for id in 0..self.s.nodes.len() as Id {
            if self.live[id as usize] {
                self.points(id);
            }
        }
    }

    /// Give the kept values variables, sharing one between a phi and what goes into it where
    /// their lives don't cross.
    fn name(&mut self, proto: &Proto) {
        let n = self.s.nodes.len();
        for (a, b) in &self.s.objects {
            self.vars.push(Slot { role: Role::Object((*b - *a) as u32 / self.s.step as u32), ty: INT });
            self.objects.push((*a, *b, self.vars.len() - 1));
        }
        let mut group: Vec<Id> = (0..n as Id).collect();
        fn root(g: &mut [Id], mut a: Id) -> Id {
            while g[a as usize] != a {
                g[a as usize] = g[g[a as usize] as usize];
                a = g[a as usize];
            }
            a
        }
        let kept: Vec<Id> = (0..n as Id).filter(|i| self.live[*i as usize] && (self.keep[*i as usize] || self.is_param(*i))).collect();
        let lives: HashMap<Id, Life> = kept.iter().map(|i| (*i, self.life(*i))).collect();
        let mut members: HashMap<Id, Vec<Id>> = kept.iter().map(|i| (*i, vec![*i])).collect();
        for phi in &kept {
            let node = &self.s.nodes[*phi as usize];
            if node.kind != Kind::Phi {
                continue;
            }
            for i in &node.ins {
                if !lives.contains_key(i) {
                    continue;
                }
                let (a, b) = (root(&mut group, *phi), root(&mut group, *i));
                if a == b || self.s.nodes[*i as usize].size != node.size || self.floats.contains(phi) != self.floats.contains(i) {
                    continue;
                }
                let (ma, mb) = (members[&a].clone(), members[&b].clone());
                let two_params = ma.iter().chain(&mb).filter(|m| self.is_param(**m)).count() > 1;
                let cross = ma.iter().any(|x| mb.iter().any(|y| self.cross(&lives[x], &lives[y])));
                // Moved from one register to another, it was put in another variable.
                let home = |i: &Id| self.s.held.get(i).copied().filter(|r| crate::short::is_home(*r));
                let apart = if let (Some(x), Some(y)) = (home(phi), home(i)) {
                    x != y
                } else {
                    self.s.step > 1 && {
                        let (x, y) = (self.born(*phi), self.born(*i));
                        !x.is_empty() && !y.is_empty() && !x.iter().any(|r| y.contains(r))
                    }
                };
                if cross || two_params || apart {
                    continue;
                }
                group[b as usize] = a;
                let all: Vec<Id> = ma.into_iter().chain(mb).collect();
                members.insert(a, all);
                members.remove(&b);
            }
        }
        for i in &kept {
            let n = &self.s.nodes[*i as usize];
            // One that's only changed where something holds is the same variable after, also when the
            // number it's changed to had a register first.
            let from = match n.kind {
                Kind::Pick => n.ins[1..].iter().copied().find(|i| !matches!(self.s.nodes[*i as usize].kind, Kind::Const(_))),
                Kind::Op(_) if self.p.object && self.on_the_way(*i) => self.reworked(*i),
                _ => None,
            };
            let Some(from) = from.filter(|f| lives.contains_key(f)) else { continue };
            let (a, b) = (root(&mut group, from), root(&mut group, *i));
            if a == b || self.floats.contains(i) != self.floats.contains(&from) {
                continue;
            }
            let (ma, mb) = (members[&a].clone(), members[&b].clone());
            if ma.iter().any(|x| mb.iter().any(|y| self.cross(&lives[x], &lives[y]))) {
                continue;
            }
            group[b as usize] = a;
            members.insert(a, ma.into_iter().chain(mb).collect());
            members.remove(&b);
        }
        let entry = |k: i32| kept.iter().copied().find(|i| self.s.nodes[*i as usize].kind == Kind::Entry(Loc::Slot(k)));
        for (i, k) in &self.s.reset {
            let i = self.s.resolve(*i);
            let Some(p) = entry(*k).filter(|_| lives.contains_key(&i)) else { continue };
            let (a, b) = (root(&mut group, p), root(&mut group, i));
            if a == b || self.s.nodes[i as usize].size != self.s.nodes[p as usize].size || self.floats.contains(&i) != self.floats.contains(&p) {
                continue;
            }
            let (ma, mb) = (members[&a].clone(), members[&b].clone());
            let two_params = ma.iter().chain(&mb).filter(|m| self.is_param(**m)).count() > 1;
            if !two_params && !ma.iter().any(|x| mb.iter().any(|y| self.cross(&lives[x], &lives[y]))) {
                group[b as usize] = a;
                members.insert(a, ma.into_iter().chain(mb).collect());
                members.remove(&b);
            }
        }
        // What one register for variables holds after another is one variable, set again.
        let mut held: HashMap<Id, u32> = HashMap::new();
        for (i, r) in &self.s.held {
            let e = held.entry(self.s.resolve(*i)).or_insert(*r);
            *e = if crate::short::is_home(*e) { *e } else { *r };
        }
        let places: std::collections::BTreeSet<u32> = held.values().copied().filter(|r| crate::short::is_home(*r)).collect();
        let mut one: Vec<(Id, Id)> = Vec::new();
        for home in &places {
            // Where ways meet, it's where that value is afterwards.
            let there = |m: Id| {
                let end = self.s.at_end.get(self.s.nodes[m as usize].block as usize)?;
                let at = |l: &Loc| match l {
                    Loc::Reg(r) => *r,
                    Loc::Slot(k) => crate::short::place(*k),
                };
                let mut homes = end.iter().filter(|x| self.s.resolve(*x.1) == m).map(|x| at(x.0)).filter(|r| crate::short::is_home(*r));
                homes.next().filter(|h| homes.all(|x| x == *h))
            };
            let within = |m: &Id| match held.get(m) {
                Some(r) => r == home,
                None => self.s.nodes[*m as usize].kind == Kind::Phi && there(*m) == Some(*home),
            };
            let mut roots: Vec<Id> = members.iter().filter(|m| m.1.iter().all(within)).map(|m| *m.0).collect();
            roots.sort_by_key(|g| members[g].iter().min().copied());
            // The first, and what goes with it, as far as they never cross.
            let mut whole: Option<(Id, Vec<Id>)> = None;
            for g in roots {
                let Some((first, all)) = &mut whole else {
                    whole = Some((g, members[&g].clone()));
                    continue;
                };
                let mine = &members[&g];
                let same = self.s.nodes[g as usize].size == self.s.nodes[*first as usize].size && self.floats.contains(&g) == self.floats.contains(first);
                let two_params = all.iter().chain(mine).filter(|m| self.is_param(**m)).count() > 1;
                if same && !two_params && !all.iter().any(|x| mine.iter().any(|y| self.cross(&lives[x], &lives[y]))) {
                    all.extend(mine);
                    one.push((*first, g));
                }
            }
        }
        let mut done: HashMap<Id, Var> = HashMap::new();
        for i in &kept {
            let g = root(&mut group, *i);
            let v = match done.get(&g) {
                Some(v) => *v,
                None => {
                    let all = members.get(&g).cloned().unwrap_or_default();
                    // A number no variable starts with is written where it's used.
                    let held = |m: &Id| self.choices.habits.elses_first && matches!(self.points.get(m).map(|p| &p[..]), Some([p]) if self.held_over(*m, *p));
                    if all.iter().all(|m| matches!(self.s.nodes[*m as usize].kind, Kind::Const(_)) && !held(m)) {
                        continue;
                    }
                    let v = self.vars.len();
                    let param = all.iter().find_map(|m| match self.s.nodes[*m as usize].kind {
                        Kind::Entry(Loc::Slot(k)) => Some(k),
                        Kind::Entry(Loc::Reg(r)) => Some(-(r as i32)),
                        _ => None,
                    });
                    let ty = self.var_type(&all);
                    self.vars.push(Slot { role: Role::Local, ty });
                    if let Some(k) = param {
                        self.params.insert(k, v);
                    }
                    done.insert(g, v);
                    v
                }
            };
            self.named[*i as usize] = Some(v);
        }
        self.one_home = one.iter().filter_map(|(a, b)| Some((self.named[*a as usize]?, self.named[*b as usize]?))).collect();
        let _ = proto;
    }

    /// Objects a variable of its own was made for before one of their functions was called: ADS then
    /// looks the function up through another register than the one the object is given in.
    fn find_copies(&mut self) {
        if !self.choices.habits.rooms {
            return;
        }
        let s = self.s;
        // A word read from a register, into any but the one the object is given in.
        let elsewhere = |w: u32, at: usize| w & 0x0e50_0000 == 0x0410_0000 && (w >> 12 & 15) as usize != at - 1;
        for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| self.live[*k]) {
            let (Kind::Call(c), [to, first, ..]) = (&n.kind, &n.ins[..]) else { continue };
            if c.target != Target::Pointer || c.slot.is_some() {
                continue;
            }
            // Where what's given back is put comes before the object.
            let at = if matches!(s.node(*first).kind, Kind::Stack(_)) && n.ins.len() > 2 { 2 } else { 1 };
            let own = s.resolve(n.ins[at]);
            let named = self.named[own as usize].is_some() || matches!(s.node(own).kind, Kind::Entry(_));
            if !named || self.users[own as usize].len() < 2 {
                continue;
            }
            let table = |j: usize, l: &Node| l.kind == Kind::Load && l.block == n.block && s.resolve(l.ins[0]) == own && self.needs(*to, j as Id, 0);
            let mut tables = s.nodes.iter().enumerate().filter(|(j, l)| self.live[*j] && table(*j, l));
            // For the last call it may never have left the first register.
            let there = |w: u32| w >> 16 & 15 == 0 && self.last_call(k as Id);
            if let (Some((_, l)), None) = (tables.next(), tables.next())
                && self.p.image.u32(l.addr).is_some_and(|w| elsewhere(w, at) && !there(w))
            {
                let v = self.vars.len();
                let ty = self.var_type(&[own]);
                self.vars.push(Slot { role: Role::Local, ty });
                self.copies.push((k as Id, at, v));
            }
        }
    }

    /// Numbers stored in a member that had its address worked out first, as a constructor put inline does.
    fn find_places(&mut self) {
        if !self.choices.habits.elses_first {
            return;
        }
        for (k, n) in self.s.nodes.iter().enumerate() {
            if n.kind == Kind::Store
                && n.size == 4
                && self.live[k]
                && matches!(self.node(n.ins[1]).kind, Kind::Const(_))
                && matches!(self.node(n.ins[0]).kind, Kind::Op(OpCode::Int(IntOp::Add)))
                && crate::armed::stored_by_address(&self.p.image, n.addr)
            {
                self.places.push((k as Id, self.vars.len()));
                self.vars.push(Slot { role: Role::Local, ty: INT });
            }
        }
    }

    /// Where a variable is given another value: where the code does it, or after a statement further on
    /// that has a call written in it which was made before that, with what the variable had. `None`
    /// where the new value is needed by then.
    fn put_off(&self, id: Id, v: Var) -> Option<u32> {
        let n = self.node(id);
        let block = &self.s.blocks[n.block as usize];
        let kept = |k: Id| self.named[k as usize].is_some() && self.node(k).kind != Kind::Phi;
        let named = (0..self.s.nodes.len() as Id).filter(|k| self.node(*k).block == n.block && self.live[*k as usize] && kept(*k));
        let mut at = n.at;
        let mut later: Vec<(u32, Id)> = block.effects.iter().copied().chain(named).map(|k| (self.node(k).at, k)).filter(|l| l.0 > n.at).collect();
        later.sort_unstable();
        later.dedup();
        for (when, k) in &later {
            if self.node(*k).ins.iter().any(|i| self.reads_early(*i, v, n.at, false, 0)) {
                at = *when;
            }
        }
        let last = match block.end {
            End::If { cond: e, .. } | End::Switch { value: e, .. } | End::Return { eax: e, .. } => self.reads_early(e, v, n.at, false, 0),
            _ => false,
        };
        let needed = |k: Id| self.node(k).ins.iter().any(|i| self.reads_node(*i, id, 0));
        // What a loop's variables get on the way round is written after all this.
        let on: Vec<Id> = block.succs.iter().flat_map(|t| self.handed_to(n.block as usize, *t)).filter(|i| self.named[*i as usize].is_none()).collect();
        if on.iter().any(|i| self.reads_early(*i, v, n.at, false, 0)) {
            let read = later.iter().any(|(_, k)| needed(*k)) || on.iter().any(|i| self.reads_node(*i, id, 0));
            return (!last && !read && block.succs.len() == 1).then_some(LAST);
        }
        (!last && (at == n.at || !later.iter().any(|(when, k)| *when <= at && needed(*k)))).then_some(at)
    }

    /// What the variables a block starts with get on the way there from another.
    fn handed_to(&self, from: usize, to: usize) -> Vec<Id> {
        let next = &self.s.blocks[to];
        let Some(k) = next.preds.iter().position(|p| *p == from) else { return Vec::new() };
        let of = |phi: &Id| {
            let node = self.node(*phi);
            let extra = node.ins.len() - next.preds.len().min(node.ins.len());
            node.ins.get(k + extra).map(|i| self.s.resolve(*i))
        };
        next.phis.iter().filter(|p| self.live[**p as usize]).filter_map(of).collect()
    }

    /// Whether what's written for a value has a call in it that was made before `at` and is given a variable.
    fn reads_early(&self, id: Id, v: Var, at: u32, within: bool, depth: u32) -> bool {
        let id = self.s.resolve(id);
        let n = self.node(id);
        if let Some(x) = self.named[id as usize] {
            return within && x == v;
        }
        let call = matches!(n.kind, Kind::Call(_));
        if depth > 40 || call && n.at >= at {
            return false;
        }
        n.ins.iter().any(|i| self.reads_early(*i, v, at, within || call, depth + 1))
    }

    /// Whether what's written for a value has another in it.
    fn reads_node(&self, id: Id, other: Id, depth: u32) -> bool {
        let id = self.s.resolve(id);
        id == other || depth < 40 && self.named[id as usize].is_none() && self.node(id).ins.iter().any(|i| self.reads_node(*i, other, depth + 1))
    }

    /// A variable of its own for each that nothing was put in.
    fn find_unset(&mut self) {
        for k in 0..self.s.nodes.len() {
            if self.s.nodes[k].kind == Kind::Unset && self.live[k] && self.named[k].is_none() {
                self.named[k] = Some(self.vars.len());
                self.vars.push(Slot { role: Role::Local, ty: INT });
            }
        }
    }

    /// Parameters put on the stack before anything else is done, as one is whose address is taken.
    fn find_homes(&mut self, proto: &Proto) {
        if !self.p.wide && !self.choices.habits.rooms {
            return;
        }
        let s = self.s;
        let mut stored = BTreeSet::new();
        for e in &s.blocks[0].effects {
            let n = s.node(*e);
            if n.kind != Kind::Store {
                break;
            }
            // ADS puts them there with the registers it saves; what's stored later is another variable's.
            if self.choices.habits.elses_first && self.p.image.u32(n.addr).is_none_or(|w| w >> 16 != 0xe92d) {
                break;
            }
            let Kind::Stack(k) = s.node(n.ins[0]).kind else { continue };
            // Over what was put there before, it's a variable given another number.
            if !stored.insert(k) {
                continue;
            }
            let mut from = s.resolve(n.ins[1]);
            let size = s.node(from).size;
            if s.node(from).kind == Kind::Op(OpCode::Subpiece) && s.constant(s.node(from).ins[1]) == Some(0) {
                from = s.resolve(s.node(from).ins[0]);
            }
            let Kind::Entry(Loc::Slot(p)) = s.node(from).kind else { continue };
            let Some(a) = proto.params.iter().find(|a| a.slot == p) else { continue };
            let Some(v) = self.objects.iter().find(|o| o.0 == k).map(|o| o.2) else { continue };
            if self.homes.iter().any(|h| h.1 == p || h.2 == v) || self.users[from as usize].len() != 1 {
                continue;
            }
            self.vars[v].ty = if a.float { Ty::Float(size) } else { Ty::Int(size, true) };
            self.homes.push((*e, p, v));
        }
    }

    fn is_param(&self, id: Id) -> bool {
        match self.s.nodes[id as usize].kind {
            Kind::Entry(Loc::Slot(k)) => k >= 4,
            Kind::Entry(Loc::Reg(r)) => (r == self.s.regs.ecx && !self.member) || r == self.s.regs.edx || self.chosen.contains(&r),
            _ => false,
        }
    }

    /// Whether a fraction is put away in four bytes for later, and never in eight: it's a `float`,
    /// though what's still in its register is used as it is.
    fn kept_short(&self, all: &[Id]) -> bool {
        let mut short = false;
        for m in all {
            for u in &self.users[*m as usize] {
                let User::Node(u) = u else { continue };
                let n = self.node(*u);
                if n.kind != Kind::Op(OpCode::Float(FloatOp::FloatToFloat)) {
                    continue;
                }
                let worked = |x: &User| matches!(x, User::Node(x) if matches!(self.node(*x).kind, Kind::Op(_)));
                if n.size == 8 {
                    return false;
                }
                short |= n.size == 4 && self.users[*u as usize].iter().any(worked);
            }
        }
        short
    }

    fn var_type(&self, all: &[Id]) -> Ty {
        if all.iter().any(|m| matches!(self.s.nodes[*m as usize].kind, Kind::Gave(_)) && self.other_half(*m).is_some()) {
            return Ty::Int(8, true);
        }
        let size = all.first().map_or(4, |m| self.s.nodes[*m as usize].size);
        if all.iter().any(|m| self.floats.contains(m)) {
            if size == 8 {
                return Ty::Float(8);
            }
            if size == 10 {
                if self.p.visual && !self.p.object && self.kept_short(all) {
                    return Ty::Float(4);
                }
                // As wide as the widest number that goes in.
                return Ty::Float(if self.choices.forms & WIDE != 0 || all.iter().any(|m| self.width(*m, 0) == 8) { 8 } else { 4 });
            }
            return Ty::Float(4);
        }
        // Whole when every use widens it one way.
        if size < 4 {
            let mut unsigned = 0;
            let mut sign = 0;
            for m in all {
                for u in &self.users[*m as usize] {
                    if let User::Node(n) = u {
                        match self.s.nodes[*n as usize].kind {
                            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => unsigned += 1,
                            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) => sign += 1,
                            _ => {}
                        }
                    }
                }
            }
            return Ty::Int(size, unsigned <= sign);
        }
        // Without a sign when that's the only way it's looked at.
        if self.s.flags {
            let looked = |m: &Id, u: &User| {
                let User::Node(k) = u else { return None };
                let n = &self.s.nodes[*k as usize];
                match n.kind {
                    Kind::Op(OpCode::Int(IntOp::ShiftRight(s))) if n.ins[0] == *m => Some(s),
                    Kind::Op(OpCode::Int(IntOp::LessThan(s) | IntOp::LessThanOrEqual(s) | IntOp::Divide(s) | IntOp::Remainder(s) | IntOp::Extension(s))) => {
                        Some(s)
                    }
                    _ => None,
                }
            };
            let signs: Vec<IntSign> = all.iter().flat_map(|m| self.users[*m as usize].iter().filter_map(move |u| looked(m, u))).collect();
            return Ty::Int(size, signs.is_empty() || signs.contains(&IntSign::Signed));
        }
        Ty::Int(size, true)
    }

    /// The precision a floating-point value was made with.
    fn width(&self, id: Id, depth: u32) -> u32 {
        let n = self.node(id);
        if n.size != 10 || depth > 6 {
            return n.size;
        }
        match &n.kind {
            Kind::Gave(_) if self.p.object => 8,
            Kind::Op(OpCode::Float(FloatOp::IntToFloat)) if self.p.object => 8,
            Kind::Gave(_) if self.s.code.is_empty() => match &self.node(n.ins[0]).kind {
                Kind::Call(c) if matches!(c.proto.gives, Gives::Real(4)) => 4,
                _ => 8,
            },
            Kind::Op(OpCode::Float(FloatOp::IntToFloat)) if self.s.code.is_empty() => 8,
            Kind::Op(OpCode::Float(FloatOp::IntToFloat)) | Kind::Phi | Kind::Gave(_) => 4,
            Kind::Op(_) => n.ins.iter().map(|i| self.width(*i, depth + 1)).max().unwrap_or(4),
            _ => 4,
        }
    }

    fn life(&self, id: Id) -> Life {
        let n = &self.s.nodes[id as usize];
        let def = match n.kind {
            Kind::Phi | Kind::Entry(_) => (n.block, 0),
            Kind::Gave(_) => (n.block, self.s.nodes[n.ins[0] as usize].at),
            _ => (n.block, n.at),
        };
        let mut life = Life { def, last: HashMap::new(), into: HashSet::new(), handed: false };
        let mut todo = Vec::new();
        for (b, at) in self.points.get(&id).cloned().unwrap_or_default() {
            let l = life.last.entry(b).or_insert(0);
            *l = (*l).max(at);
            if b != def.0 || at < def.1 {
                todo.push(b);
            }
        }
        while let Some(b) = todo.pop() {
            if life.into.insert(b) {
                for p in &self.s.blocks[b as usize].preds {
                    let p = *p as u32;
                    life.last.insert(p, LAST);
                    if p != def.0 {
                        todo.push(p);
                    }
                }
            }
        }
        life.handed = matches!(n.kind, Kind::Entry(_)) && life.last.is_empty();
        life
    }

    fn cross(&self, a: &Life, b: &Life) -> bool {
        !a.handed && !b.handed && (a.holds(b.def) || b.holds(a.def) || a.def == b.def)
    }

    // ---- writing expressions ----

    fn value(&self, id: Id) -> Expr {
        if let Some(v) = self.named[id as usize].filter(|_| self.choices.habits.elses_first || !matches!(self.s.nodes[id as usize].kind, Kind::Const(_))) {
            return Expr::Var(v);
        }
        self.expr(id)
    }

    fn arg(&self, n: &Node, k: usize) -> Expr {
        n.ins.get(k).map_or(Expr::num(0), |i| self.after(n, *i).unwrap_or_else(|| self.value(*i)))
    }

    /// A value one node uses, when it's a variable that changes right after that.
    fn after(&self, n: &Node, i: Id) -> Option<Expr> {
        let by = self.steps.get(&(n.at, n.addr, self.s.resolve(i)))?;
        Some(Expr::Stepped(self.named[i as usize]?, *by))
    }

    /// Variables that go up or down where they're looked at, as `*p++` has it: what's added comes
    /// before the old value's last use, in code that's done in the source's order.
    fn find_steps(&mut self) {
        let phis: Vec<Id> = self.s.blocks.iter().flat_map(|b| b.phis.iter().copied()).filter(|p| self.live[*p as usize]).collect();
        for phi in &phis {
            let Some(v) = self.named[*phi as usize] else { continue };
            for new in self.node(*phi).ins.clone() {
                let new = self.s.resolve(new);
                let sum = self.node(new);
                let by = match sum.kind {
                    Kind::Op(OpCode::Int(IntOp::Add)) => self.s.constant(sum.ins[1]).map(|c| signed(c, sum.size)),
                    Kind::Op(OpCode::Int(IntOp::Subtract)) => self.s.constant(sum.ins[1]).map(|c| -signed(c, sum.size)),
                    _ => None,
                };
                let Some(by) = by else { continue };
                let (old, b) = (self.s.resolve(sum.ins[0]), sum.block);
                // It goes nowhere but in the variable, though that had the old value until then.
                let into = |p: &&Id| self.node(**p).ins.iter().any(|i| self.s.resolve(*i) == new);
                if self.named[old as usize] != Some(v)
                    || self.users[new as usize].iter().any(|u| !matches!(u, User::Phi(_)))
                    || phis.iter().filter(into).any(|p| self.named[*p as usize] != Some(v))
                {
                    continue;
                }
                let mut uses: Vec<Id> = Vec::new();
                let mut fits = true;
                for u in &self.users[old as usize] {
                    match u {
                        User::Node(n) if *n == new => {}
                        User::Node(n) if self.node(*n).block == b => uses.push(*n),
                        _ => fits = false,
                    }
                }
                uses.sort_by_key(|u| self.node(*u).at);
                uses.dedup();
                let Some((last, before)) = uses.split_last() else { continue };
                let done = |u: Id| self.points.get(&u).and_then(|p| p.iter().map(|p| if p.0 == b { p.1 } else { u32::MAX }).max()).unwrap_or(self.node(u).at);
                // Worked out once, though it may be looked at more often where it's kept.
                let once = self.keep[*last as usize] || self.points.get(last).is_none_or(|p| p.len() <= 1);
                let once = once && self.node(*last).ins.iter().filter(|i| self.s.resolve(**i) == old).count() == 1;
                fits &= self.node(*last).at > sum.at && before.iter().all(|u| self.node(*u).at < sum.at && done(*u) < done(*last)) && once;
                // One that's worth a statement by itself is left as one.
                if fits && !matches!(self.node(*last).kind, Kind::Phi | Kind::Call(_)) {
                    let n = self.node(*last);
                    self.steps.insert((n.at, n.addr, old), by);
                    self.stepped.insert(new);
                }
            }
        }
    }

    fn constant(&self, c: u64, size: u32) -> Expr {
        let v = signed(c, size);
        if size == 4 || size == 8 && c >> 32 == 0 && self.p.wide {
            let a = c as u32;
            if a >= self.p.image.base + 0x1000 && self.p.image.mapped(a) {
                return self.wide(self.address(a), size);
            }
            // What a program that may be anywhere has before its code is told by where that starts.
            let first = self.p.image.sections.iter().map(|s| s.va).min().filter(|s| self.p.moves && *s > a && s - a <= 64);
            if let Some(s) = first {
                return add(self.address(s), i64::from(a) - i64::from(s));
            }
            // A little before where something starts: an index from one, or a field taken off.
            let next = self.p.image.sections.iter().map(|s| s.va).filter(|s| *s > a && s - a <= 4096).min();
            if let (true, Some(s)) = (self.p.wide && a >= self.p.image.base + 0x1000, next) {
                return self.wide(add(Expr::Global(s), i64::from(a) - i64::from(s)), size);
            }
        }
        Expr::Num(v, Ty::Int(size.min(8), true))
    }

    /// Whether a number that could be an address is written in its instruction with nothing there
    /// for a linker to fill in.
    fn only_number(&self, c: u64, n: &Node) -> bool {
        let Some(len) = self.s.steps.get(&n.addr).filter(|_| n.size == 4 && !self.p.fixed.is_empty()) else { return false };
        let written = self.p.image.from(n.addr).and_then(|b| b.get(..*len as usize)).is_some_and(|b| b.windows(4).any(|w| w == (c as u32).to_le_bytes()));
        written && self.p.fixed.range(n.addr..n.addr + len).next().is_none()
    }

    /// An address as the number of eight bytes it is where addresses have so many.
    fn wide(&self, e: Expr, size: u32) -> Expr {
        if size == 8 && self.p.wide { Expr::Cast(Ty::Int(8, true), Box::new(e)) } else { e }
    }

    /// An address to look at: what it's a number of says nothing there.
    fn spot(&self, id: Id) -> Expr {
        match self.value(id) {
            Expr::Cast(Ty::Int(8, true), e) if self.p.wide && e.is_address() => *e,
            e => e,
        }
    }

    /// What a number that's an address in the program is written as.
    fn address(&self, a: u32) -> Expr {
        if self.p.functions.contains_key(&a) || self.p.names.contains_key(&a) {
            return Expr::Func(a);
        }
        // What the linker fills in is an address, whatever it looks like.
        let filled = self.p.wide && self.p.image.relocs.range(a..a.saturating_add(4)).next().is_some();
        let points = |s: &String| self.p.object && self.p.image.relocs.range(a.saturating_sub(3)..=a.saturating_add(s.len() as u32)).next().is_some();
        if let Some(s) = self
            .p
            .image
            .cstr(a)
            .filter(|_| !filled)
            .filter(|s| !points(s))
            // A table of functions, whose addresses can spell something.
            .filter(|_| !(self.p.visual && !self.p.object && a.is_multiple_of(4) && self.p.image.u32(a).is_some_and(|f| self.starts(f))))
            .filter(|s| {
                !(self.p.visual
                    && a.is_multiple_of(4)
                    && (0..s.len() as u32 / 4 + 1).any(|k| self.p.image.u32(a + 4 * k).is_some_and(|f| self.p.functions.contains_key(&f))))
            })
            .filter(|s| s.len() >= 2 && s.bytes().all(|c| (0x20..0x7f).contains(&c) || matches!(c, b'\n' | b'\t' | b'\r')))
        {
            return Expr::Text(s.into_bytes(), a);
        }
        Expr::Global(a)
    }

    /// Whether a function nobody calls by its address may start somewhere: after another's end and
    /// what fills up to a multiple of sixteen.
    fn starts(&self, at: u32) -> bool {
        let image = &self.p.image;
        at.is_multiple_of(16)
            && image.section(at).is_some_and(|s| s.code)
            && image.from(at.wrapping_sub(3)).is_some_and(|b| matches!(b, [_, _, 0x90 | 0xcc | 0xc3, ..] | [0xc2, _, 0, ..]))
    }

    fn expr(&self, id: Id) -> Expr {
        let n = self.node(id);
        if let Some(e) = self.before_array(n) {
            return e;
        }
        match &n.kind {
            Kind::Const(c)
                if (self.s.apart || self.s.flags || self.p.wide)
                    && self.floats.contains(&id)
                    && let Some(v) = fraction(*c, n.size) =>
            {
                Expr::Real(v, n.size)
            }
            Kind::Const(c) if self.only_number(*c, n) => Expr::Num(signed(*c, n.size), Ty::Int(n.size.min(8), true)),
            Kind::Const(c) => self.constant(*c, n.size),
            Kind::Undef | Kind::Unset => Expr::Num(0, Ty::Int(n.size.min(4), true)),
            Kind::Caught => {
                Expr::Call(Box::new(Call { who: Who::Named(CAUGHT), args: Vec::new(), gives: Ty::Bool, varargs: false, returns: true, addr: n.addr }))
            }
            Kind::Phi => Expr::num(0),
            Kind::Entry(Loc::Reg(r)) if *r == self.s.regs.ecx => Expr::This,
            // A register whose value is only kept for the caller: an argument nobody saw it was.
            Kind::Entry(Loc::Reg(0x0c | 0x14 | 0x18 | 0x1c)) if self.p.object => {
                Expr::Call(Box::new(Call { who: Who::Named(UNSET), args: Vec::new(), gives: INT, varargs: false, returns: true, addr: n.addr }))
            }
            Kind::Entry(_) => Expr::num(0),
            Kind::Stack(k) => self.wide(self.place(*k), n.size),
            Kind::Load => self
                .memory(n, if self.floats.contains(&id) { Ty::Float(n.size) } else { Ty::Int(n.size, !self.unsigned.contains(&id) && !self.above_is_zero(n)) }),
            Kind::Gave(l) => {
                let c = self.node(n.ins[0]);
                let whole = self.other_half(id).and_then(|o| self.named[o as usize]).filter(|_| *l == Loc::Reg(self.s.regs.edx));
                let e = whole.map_or_else(|| self.call(c), Expr::Var);
                if *l == Loc::Reg(self.s.regs.edx) { Expr::bin(Bin::Shr, e, Expr::num(32)) } else { e }
            }
            Kind::Call(_) => self.call(n),
            Kind::Text(t) => {
                let string = |e: Expr| match e {
                    // However short it is.
                    Expr::Global(a) if n.ins.len() > 3 || matches!(t, Text::Put | Text::Join) && self.p.image.section(a).is_some_and(|s| !s.writable) => {
                        self.p.image.cstr(a).map_or(Expr::Global(a), |s| Expr::Text(s.into_bytes(), a))
                    }
                    e => e,
                };
                let known = *t == Text::Compare && n.ins.len() > 3;
                let args = (0..if known { 2 } else { n.ins.len() }).map(|k| string(self.arg(n, k))).collect();
                let (name, gives) = match t {
                    Text::Fill => ("memset", Ty::Void),
                    Text::Copy => ("memcpy", Ty::Void),
                    Text::Length => ("strlen", if n.size == 8 { Ty::Int(8, false) } else { INT }),
                    Text::Compare if known => ("strcmp", INT),
                    Text::Compare => ("memcmp", INT),
                    Text::Order => ("strcmp", INT),
                    Text::Put => ("strcpy", Ty::Void),
                    Text::Join => ("strcat", Ty::Void),
                };
                let e = Expr::Call(Box::new(Call { who: Who::Named(name), args, gives, varargs: false, returns: true, addr: n.addr }));
                if *t == Text::Compare { Expr::bin(Bin::Eq, e, Expr::num(0)) } else { e }
            }
            // Compilers know this for what it is, and not every one has a function for it.
            Kind::Math(crate::bits::TO_UNSIGNED) => Expr::cast(Ty::Int(n.size, false), self.arg(n, 0)),
            Kind::Math(crate::bits::FROM_UNSIGNED) => Expr::cast(Ty::Float(n.size), self.unsigned(self.arg(n, 0))),
            Kind::Math(name @ crate::bits::UNORDERED) => {
                let args = vec![self.arg(n, 0), self.arg(n, 1)];
                Expr::Call(Box::new(Call { who: Who::Named(name), args, gives: INT, varargs: false, returns: true, addr: n.addr }))
            }
            Kind::Math(crate::bits::ABSOLUTE) => {
                let x = self.signed(self.arg(n, 0));
                let below = Expr::bin(Bin::Lt, x.clone(), Expr::Num(0, x.ty(&self.vars)));
                Expr::Choose(Box::new(below), Box::new(Expr::Un(Un::Neg, Box::new(x.clone()))), Box::new(x))
            }
            Kind::Math(name) => {
                let args: Vec<Expr> = (0..n.ins.len()).map(|k| self.arg(n, k)).collect();
                if *name == crate::sums::SWAP || crate::sums::HIGH.contains(name) || crate::built::named(name).is_some() {
                    let gives = Ty::Int(n.size, *name == crate::sums::HIGH[0]);
                    return Expr::Call(Box::new(Call { who: Who::Named(name), args, gives, varargs: false, returns: true, addr: n.addr }));
                }
                if *name == "atan2" && args.last() == Some(&Expr::Real(1.0, 10)) {
                    return Expr::Call(Box::new(Call {
                        who: Who::Named("atan"),
                        args: args[..1].to_vec(),
                        gives: Ty::Float(8),
                        varargs: false,
                        returns: true,
                        addr: n.addr,
                    }));
                }
                Expr::Call(Box::new(Call { who: Who::Named(name), args, gives: Ty::Float(8), varargs: false, returns: true, addr: n.addr }))
            }
            Kind::Pick => Expr::Choose(Box::new(self.arg(n, 0)), Box::new(self.arg(n, 1)), Box::new(self.arg(n, 2))),
            Kind::Store | Kind::State(_) | Kind::Mark(..) | Kind::Assembly(..) => Expr::num(0),
            Kind::Op(op) => self.op(n, *op),
        }
    }

    /// The address of a place on the stack.
    /// A place on the stack that a pointer is compared with is where an array ends, though another
    /// variable is there.
    fn ended(&self, n: &Node, k: usize) -> Option<Expr> {
        let own = self.node(n.ins[k]);
        let Kind::Stack(at) = own.kind else { return None };
        let (a, _, v) = self.objects.iter().find(|o| o.1 == at && o.1 - o.0 > 16).filter(|_| self.s.flags)?;
        Some(self.wide(Expr::Local(*v, at - a), own.size))
    }

    fn place(&self, k: i32) -> Expr {
        match self.objects.iter().find(|(a, b, _)| k >= *a && k < *b) {
            Some((a, _, v)) => Expr::Local(*v, (k - a) / self.s.step),
            // Where one ends.
            None => self.objects.iter().find(|o| o.1 == k).map_or(Expr::num(0), |(a, _, v)| Expr::Local(*v, (k - a) / self.s.step)),
        }
    }

    /// An array looked at from one before its start, which is where something else is that's no bigger
    /// than one of it: a number that starts from one, less one. Nothing says so but that.
    fn before_array(&self, n: &Node) -> Option<Expr> {
        if !self.p.visual || self.p.object || n.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
            return None;
        }
        let scale = |i: Id| {
            let index = self.node(i);
            let by = match index.kind {
                Kind::Op(OpCode::Int(IntOp::Multiply)) => self.s.constant(index.ins[1])?,
                Kind::Op(OpCode::Int(IntOp::ShiftLeft)) => 1 << self.s.constant(index.ins[1]).filter(|c| *c < 8)?,
                _ => return None,
            };
            i32::try_from(by).ok().filter(|b| (4..=256).contains(b))
        };
        let one = |a: Id, b: Id| {
            let Kind::Stack(k) = self.node(a).kind else { return None };
            let by = scale(b)?;
            let small = self.objects.iter().find(|o| k >= o.0 && k < o.1)?;
            let next = self.objects.iter().find(|o| o.0 == k + by)?;
            // Of one that's more than that, only the end is looked at so, and the other is an array elsewhere.
            let elsewhere = || {
                self.s.nodes.iter().any(|m| {
                    m.kind == Kind::Op(OpCode::Int(IntOp::Add))
                        && m.ins.iter().any(|i| self.node(*i).kind == Kind::Stack(next.0))
                        && m.ins.iter().any(|i| scale(*i) == Some(by))
                })
            };
            (small.1 == next.0 && next.1 - next.0 >= 2 * by && (small.0 == k || elsewhere()))
                .then(|| Expr::bin(Bin::Add, Expr::Local(next.2, -by), self.value(b)))
        };
        one(n.ins[0], n.ins[1]).or_else(|| one(n.ins[1], n.ins[0]))
    }

    fn memory(&self, n: &Node, ty: Ty) -> Expr {
        // A number the compiler keeps with the program's constants.
        if let (Ty::Float(size), Some(a)) = (ty, self.s.constant(n.ins[0]))
            && let Some(v) = self.real(a as u32, size)
        {
            return Expr::Real(v, size);
        }
        Expr::At(ty, Box::new(self.after(n, n.ins[0]).unwrap_or_else(|| self.spot(n.ins[0]))))
    }

    fn real(&self, a: u32, size: u32) -> Option<f64> {
        if !self.p.image.section(a).is_some_and(|s| !s.writable && !s.code) {
            return None;
        }
        let b = self.p.image.read(a, size as usize)?;
        let bits = crate::field::Order { big: self.p.image.big }.get(b, 0, size as u8)?;
        fraction(if size == 8 && self.p.upper_first { bits.rotate_left(32) } else { bits }, size)
    }

    /// Whether a number an instruction stores by itself would be a likely fraction. A whole number
    /// that's needed more than once goes in a register first; a fraction never does.
    fn looks_real(&self, c: u64, addr: u32) -> bool {
        let code = &self.s.code;
        let i = code.get(code.partition_point(|i| i.ip32() < addr));
        let itself = i.is_some_and(|i| i.mnemonic() == Mnemonic::Mov && i.op0_kind() == OpKind::Memory && i.op1_kind() == OpKind::Immediate32);
        let size = f32::from_bits(c as u32).abs();
        itself && (c == 0 || (1e-7..1e12).contains(&size))
    }

    /// A floating-point number that's worked on as the whole number its bits are.
    fn bits(&self, e: Expr) -> Expr {
        let whole = Ty::Int(8, true);
        match &e {
            Expr::Var(v) if self.p.wide && e.ty(&self.vars) == Ty::Float(8) => return Expr::At(whole, Box::new(Expr::Local(*v, 0))),
            Expr::At(Ty::Float(8), p) if self.p.wide => return Expr::At(whole, p.clone()),
            _ => {}
        }
        if e.ty(&self.vars) != Ty::Float(4) {
            return e;
        }
        match e {
            Expr::Real(v, _) => Expr::num(i64::from((v as f32).to_bits() as i32)),
            Expr::At(_, p) => Expr::At(INT, p),
            Expr::Var(v) => Expr::At(INT, Box::new(Expr::Local(v, 0))),
            e => e,
        }
    }

    /// Whether it's some bits of a small number without a sign, which a mask with one would say more of
    /// than there is.
    fn masked(&self, e: &Expr, size: u32) -> bool {
        match e {
            Expr::Bin(Bin::And | Bin::Or | Bin::Xor, x, m) if matches!(**m, Expr::Num(..)) => {
                x.ty(&self.vars) == Ty::Int(size, false) && !matches!(**x, Expr::Bin(..)) || self.masked(x, size)
            }
            _ => false,
        }
    }

    fn unsigned(&self, e: Expr) -> Expr {
        let size = e.ty(&self.vars).size().max(1);
        match e {
            Expr::Num(v, t) => {
                let keep = if size >= 8 { v } else { v & ((1i64 << (8 * size)) - 1) };
                Expr::Num(keep, Ty::Int(t.size(), false))
            }
            Expr::At(Ty::Int(n, _), a) => Expr::At(Ty::Int(n, false), a),
            e if matches!(e.ty(&self.vars), Ty::Int(_, false) | Ty::Bool) => e,
            e => Expr::cast(Ty::Int(size, false), e),
        }
    }

    fn signed(&self, e: Expr) -> Expr {
        match e.ty(&self.vars) {
            // It's a whole `int` with a sign once anything is done with it.
            Ty::Int(1 | 2, false) if self.p.visual => e,
            Ty::Int(n @ 1..=4, false) => Expr::cast(Ty::Int(n, true), e),
            _ => e,
        }
    }

    fn op(&self, n: &Node, op: OpCode) -> Expr {
        let one = |k: usize| if matches!(op, OpCode::Int(_)) { self.bits(self.arg(n, k)) } else { self.arg(n, k) };
        let a = || one(0);
        let b = || one(1);
        let two = |o: Bin| if self.second_first(n, o) { Expr::bin(o, b(), a()) } else { self.turned(o, a(), b()) };
        let int = Ty::Int(n.size.min(8), true);
        match op {
            OpCode::Copy => a(),
            // Two halves next to each other in memory are one number.
            OpCode::Piece
                if n.size == 8
                    && let Some(whole) = halves(&a(), &b()) =>
            {
                whole
            }
            OpCode::Piece => {
                let low = self.node(n.ins[1]).size;
                // Three bytes are only ever part of four: the sign of the last would be in the fourth too.
                let hi = if n.size == 3 { Expr::cast(Ty::Int(n.size - low, false), a()) } else { Expr::cast(Ty::Int(n.size, true), a()) };
                let lower = b();
                // Worked out as an `int`, whose sign would be in the upper part too.
                let lower = if self.s.step > 1 && low == 1 && lower.ty(&self.vars).size() > 1 { Expr::cast(Ty::Int(1, false), lower) } else { lower };
                // Two bytes put together the same way have a sign of their own.
                let pieces = low == 2 && self.node(n.ins[1]).kind == Kind::Op(OpCode::Piece);
                let lower = if pieces { Expr::cast(Ty::Int(2, false), lower) } else { self.unsigned(lower) };
                Expr::bin(Bin::Or, Expr::bin(Bin::Shl, hi, Expr::num(i64::from(8 * low))), lower)
            }
            // All of a value's sign bits.
            OpCode::Subpiece
                if self.p.visual
                    && let Some(x) = self.sign_above(n) =>
            {
                Expr::bin(Bin::Shr, self.signed(self.value(x)), Expr::num(31))
            }
            OpCode::Subpiece => {
                let k = self.s.constant(n.ins[1]).unwrap_or(0) as i64;
                let x = a();
                // Part of a fraction is looked at where it is in memory.
                if let (Expr::Var(v), true) = (&x, self.s.code.is_empty() && (x.ty(&self.vars).is_float() || self.floats.contains(&n.ins[0]))) {
                    let k = if self.p.image.big || self.p.upper_first { i64::from(self.node(n.ins[0]).size) - k - i64::from(n.size) } else { k };
                    return Expr::At(int, Box::new(Expr::Local(*v, k as i32)));
                }
                // Loaded whole: storing or passing it is what cuts it off.
                if self.s.apart && k == 0 && matches!(x, Expr::At(Ty::Int(..), _)) {
                    return Expr::cast(int, x);
                }
                // Words are read as if they were wider: only what's really there is at a place of its own.
                let (k, there) = match &x {
                    Expr::At(Ty::Int(8, _), _) if self.s.step > 1 && (k == 4 || k == 5 && n.size == 1) => (k - 2, true),
                    Expr::At(Ty::Int(..), _) if self.s.step > 1 => (k, k == 0 || k == 1 && n.size == 1),
                    _ => (k, true),
                };
                if let (Expr::At(Ty::Int(..) | Ty::Float(_), p), true) = (&x, there) {
                    let p = p.clone();
                    // Part of what's in memory is memory too.
                    let at = if k == 0 { *p } else { add(*p, k) };
                    return Expr::At(int, Box::new(at));
                }
                // Part of a number of the other kind is part of where it's kept.
                if let (Expr::Var(v), true) = (&x, self.p.visual && x.ty(&self.vars).is_float()) {
                    return Expr::At(int, Box::new(Expr::Local(*v, k as i32)));
                }
                // What widening put above a word is refused by how far it's shifted.
                let filler = self.s.step > 1 && self.node(n.ins[0]).size == 8 && (k % 4 > 1 || k % 4 == 1 && n.size > 1);
                let (x, k) = if filler { (Expr::cast(INT, x), k.max(2)) } else { (x, k) };
                let x = if k == 0 { x } else { Expr::bin(Bin::Shr, x, Expr::num(8 * k)) };
                if let Expr::Num(v, _) = x { Expr::Num(signed(v as u64, n.size), int) } else { Expr::cast(int, x) }
            }
            OpCode::Bool(o) => match o {
                BoolOp::Negate => a().opposite(),
                BoolOp::And => two(Bin::Both),
                BoolOp::Or => two(Bin::Either),
                BoolOp::Xor => two(Bin::Ne),
            },
            OpCode::Int(o) => match o {
                IntOp::Add => self.sum(n),
                IntOp::Subtract
                    if self.p.visual
                        && let Some(x) = self.without_sign(n) =>
                {
                    let args = vec![self.value(x)];
                    Expr::Call(Box::new(Call { who: Who::Named("abs"), args, gives: INT, varargs: false, returns: true, addr: n.addr }))
                }
                IntOp::Subtract => {
                    if let Expr::Num(c, _) = b() {
                        add(a(), -c)
                    } else {
                        two(Bin::Sub)
                    }
                }
                IntOp::Negate => {
                    // `neg` of a condition, from `sbb`.
                    Expr::Un(Un::Neg, Box::new(a()))
                }
                IntOp::Multiply if self.plain_product(n) => Expr::bin(Bin::Mul, self.unsigned(a()), self.unsigned(b())),
                IntOp::Multiply => self.linear(n).unwrap_or_else(|| {
                    // The first of the two in the instruction, unless that's where it goes, which it can't be.
                    let number = |k: usize| matches!(self.node(n.ins[k]).kind, Kind::Const(_));
                    let free = !number(0) && !number(1);
                    if self.choices.habits.second_first && free { Expr::bin(Bin::Mul, b(), a()) } else { two(Bin::Mul) }
                }),
                IntOp::Divide(s) => self.sided(n, Bin::Div, s, a(), b()),
                IntOp::Remainder(s) => self.sided(n, Bin::Rem, s, a(), b()),
                IntOp::Equal | IntOp::NotEqual if self.choices.habits.signs => {
                    let o = if o == IntOp::Equal { Bin::Eq } else { Bin::Ne };
                    // `cmplwi` and `cmplw`.
                    let word = |k: u32| self.p.image.u32(n.addr.wrapping_sub(4 * k));
                    let without = |w: u32| w >> 26 == 10 || w >> 26 == 31 && w >> 1 & 0x3ff == 32;
                    // A branch looks at what the last comparison there said.
                    let last = word(0).filter(|w| w >> 26 == 16).and_then(|b| {
                        let own = |w: &u32| (matches!(w >> 26, 10 | 11) || w >> 26 == 31 && matches!(w >> 1 & 0x3ff, 0 | 32)) && w >> 23 & 7 == b >> 18 & 7;
                        (1..16).map_while(word).find(own)
                    });
                    // As a number it's made by taking the first from the second.
                    if word(0).is_some_and(|w| w >> 26 == 21) && self.s.constant(n.ins[1]).is_none() {
                        return Expr::bin(o, self.signed(b()), self.signed(a()));
                    }
                    if last.or(word(0)).is_some_and(without) {
                        Expr::bin(o, self.unsigned(a()), self.unsigned(b()))
                    } else {
                        Expr::bin(o, self.signed(a()), self.signed(b()))
                    }
                }
                IntOp::Equal | IntOp::NotEqual => {
                    let o = if o == IntOp::Equal { Bin::Eq } else { Bin::Ne };
                    match (two(o), self.node(n.ins[0]).size) {
                        (Expr::Bin(o, x, y), size @ (1 | 2)) if self.p.wide && self.masked(&x, size) && matches!(*y, Expr::Num(..)) => {
                            Expr::bin(o, without(*x, size), without(*y, size))
                        }
                        (e, _) => e,
                    }
                }
                IntOp::LessThan(s) => self.sided(n, Bin::Lt, s, self.ended(n, 0).unwrap_or_else(a), self.ended(n, 1).unwrap_or_else(b)),
                IntOp::LessThanOrEqual(s) => self.sided(n, Bin::Le, s, self.ended(n, 0).unwrap_or_else(a), self.ended(n, 1).unwrap_or_else(b)),
                // The upper byte of a word by itself is the word moved down.
                IntOp::Extension(IntSign::Unsigned)
                    if self.s.step > 1
                        && let part = self.node(n.ins[0])
                        && part.kind == Kind::Op(OpCode::Subpiece)
                        && part.size == 1
                        && self.s.constant(part.ins[1]) == Some(1)
                        && self.node(part.ins[0]).size == 4 =>
                {
                    Expr::bin(Bin::Shr, self.unsigned(self.arg(part, 0)), Expr::num(8))
                }
                // No number has three bytes: it's four without the last.
                IntOp::Extension(IntSign::Unsigned) if n.size == 4 && self.node(n.ins[0]).size == 3 => Expr::bin(Bin::And, a(), Expr::num(0xff_ffff)),
                IntOp::Extension(s) => {
                    let x = a();
                    let t = x.ty(&self.vars);
                    if t == Ty::Bool {
                        return if n.size == 4 { x } else { Expr::cast(int, x) };
                    }
                    let x = if s == IntSign::Unsigned { self.unsigned(x) } else { self.signed(x) };
                    if n.size <= 4 { x } else { Expr::cast(Ty::Int(n.size, s == IntSign::Signed), x) }
                }
                IntOp::Carry(_) => {
                    let mut sum = Expr::bin(Bin::Add, a(), b());
                    let size = self.node(n.ins[0]).size;
                    if self.p.wide && size < 4 {
                        sum = Expr::cast(Ty::Int(size, false), sum);
                    }
                    Expr::bin(Bin::Lt, self.unsigned(sum), self.unsigned(a()))
                }
                // Left by itself, whether a difference is too much is that its sign is the wrong one.
                IntOp::Borrow if self.p.wide => {
                    // Without a sign, as a compiler takes a difference with one never to go over.
                    let size = self.node(n.ins[0]).size;
                    let gap = Expr::bin(Bin::Sub, self.unsigned(a()), self.unsigned(b()));
                    let less = Expr::bin(Bin::Lt, Expr::cast(Ty::Int(size, true), gap), Expr::num(0));
                    Expr::bin(Bin::Ne, two(Bin::Lt), less)
                }
                // Less, but for the sign of what's left: too much was taken.
                IntOp::Borrow => {
                    let left = self.signed(Expr::bin(Bin::Sub, a(), b()));
                    Expr::bin(Bin::Ne, two(Bin::Lt), Expr::bin(Bin::Lt, left, Expr::num(0)))
                }
                // With `or` around it, it moves bits and isn't a multiplication.
                IntOp::ShiftLeft if self.p.object && self.doubled(n) => two(Bin::Shl),
                IntOp::ShiftLeft if self.moved_up(n) => Expr::bin(Bin::Shl, a(), self.count(n)),
                IntOp::ShiftLeft if (self.s.code.is_empty() || self.p.object) && self.in_bits(n) => Expr::bin(Bin::Shl, a(), self.count(n)),
                IntOp::ShiftLeft => self.linear(n).unwrap_or_else(|| Expr::bin(Bin::Shl, a(), self.count(n))),
                IntOp::ShiftRight(s) => {
                    let x = self.side(n, 0, s, a());
                    // A small number is an `int` once it's widened, and shifted as one.
                    let small = self.s.code.is_empty() && matches!(x.ty(&self.vars), Ty::Int(1 | 2, false)) && !matches!(x, Expr::Num(..));
                    let x = if small && s == IntSign::Unsigned && self.node(n.ins[0]).size == 4 { Expr::cast(Ty::Int(4, false), x) } else { x };
                    Expr::bin(Bin::Shr, x, self.count(n))
                }
                IntOp::Bitwise(o) => {
                    if o == BoolOp::Negate {
                        return Expr::Un(Un::Not, Box::new(a()));
                    }
                    let o = match o {
                        BoolOp::And => Bin::And,
                        BoolOp::Or => Bin::Or,
                        _ => Bin::Xor,
                    };
                    let turned = || if self.s.apart { self.chosen(o, b(), a()) } else { None };
                    self.chosen(o, a(), b()).or_else(turned).unwrap_or_else(|| two(o))
                }
            },
            OpCode::Float(o) => {
                let wide = self.p.wide;
                // Which way round a comparison of variables may be turned is for their type to say.
                let one = |k: usize| match self.arg(n, k) {
                    e @ Expr::Var(_) if wide && !matches!(o, FloatOp::IntToFloat) => Expr::Cast(Ty::Float(self.node(n.ins[k]).size), Box::new(e)),
                    e => e,
                };
                let a = || one(0);
                let b = || one(1);
                let two = |o: Bin| Expr::bin(o, a(), b());
                let call = |name: &'static str| {
                    Expr::Call(Box::new(Call { who: Who::Named(name), args: vec![a()], gives: Ty::Float(8), varargs: false, returns: true, addr: n.addr }))
                };
                match o {
                    // Its opposite is written as that, so that the same function is asked.
                    FloatOp::Equal | FloatOp::NotEqual if self.s.soft > 0 && self.node(n.ins[0]).size >= self.s.soft => {
                        Expr::Cast(INT, Box::new(two(if o == FloatOp::Equal { Bin::Eq } else { Bin::Ne })))
                    }
                    // With one side worked out, SGI's compilers have them the other way round.
                    FloatOp::Equal | FloatOp::NotEqual
                        if self.choices.habits.numbers && {
                            let made = |i: Id| matches!(self.node(i).kind, Kind::Op(_));
                            made(n.ins[0]) != made(n.ins[1])
                        } =>
                    {
                        Expr::bin(if o == FloatOp::Equal { Bin::Eq } else { Bin::Ne }, b(), a())
                    }
                    FloatOp::Equal => two(Bin::Eq),
                    FloatOp::NotEqual => two(Bin::Ne),
                    FloatOp::LessThan | FloatOp::LessThanOrEqual => {
                        let less = o == FloatOp::LessThan;
                        // So that the opposite is known for a fraction's.
                        let whole = |e: Expr| match e {
                            Expr::Var(_) if self.s.apart => Expr::Cast(Ty::Float(self.node(n.ins[0]).size), Box::new(e)),
                            e => e,
                        };
                        let (a, b) = (|| whole(a()), || whole(b()));
                        // Loaded first is written first.
                        // Of two arguments, the first.
                        let place = |i: Id| if let (Kind::Entry(Loc::Slot(k)), true) = (&self.node(i).kind, self.s.apart) { *k } else { 0 };
                        let (x, y) = (n.ins[0], n.ins[1]);
                        if (self.node(x).at, place(x)) > (self.node(y).at, place(y)) {
                            Expr::bin(if less { Bin::Gt } else { Bin::Ge }, b(), a())
                        } else {
                            Expr::bin(if less { Bin::Lt } else { Bin::Le }, a(), b())
                        }
                    }
                    FloatOp::IsNaN if wide => Expr::bin(Bin::Ne, a(), a()),
                    FloatOp::IsNaN => two(Bin::Ne),
                    FloatOp::Add => two(Bin::Add),
                    FloatOp::Subtract => two(Bin::Sub),
                    FloatOp::Multiply => two(Bin::Mul),
                    FloatOp::Divide => two(Bin::Div),
                    FloatOp::Negate => Expr::Un(Un::Neg, Box::new(a())),
                    FloatOp::AbsoluteValue => call("fabs"),
                    FloatOp::SquareRoot => call("sqrt"),
                    FloatOp::IntToFloat
                        if self.s.step > 1
                            && let Expr::Num(v, _) = a() =>
                    {
                        Expr::Real(v as f64, 8)
                    }
                    // One without a sign was widened on the way.
                    FloatOp::IntToFloat
                        if self.s.flags
                            && let x = self.node(n.ins[0])
                            && x.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned)))
                            && self.node(x.ins[0]).size == 4 =>
                    {
                        Expr::cast(Ty::Float(if n.size == 4 { 4 } else { 8 }), self.unsigned(self.value(x.ins[0])))
                    }
                    FloatOp::IntToFloat if self.s.code.is_empty() || self.p.object => Expr::cast(Ty::Float(if n.size == 4 { 4 } else { 8 }), a()),
                    FloatOp::IntToFloat => Expr::cast(Ty::Float(4), a()),
                    FloatOp::FloatToFloat => {
                        let x = a();
                        if n.size >= 10 {
                            return if x.ty(&self.vars).is_float() { x } else { self.as_float(x, self.node(n.ins[0]).size) };
                        }
                        let x = if x.ty(&self.vars).is_float() || !self.p.visual { x } else { self.as_float(x, self.node(n.ins[0]).size) };
                        if x.ty(&self.vars) == Ty::Float(n.size) { x } else { Expr::cast(Ty::Float(n.size), x) }
                    }
                    FloatOp::Round if self.s.code.is_empty() => call("rint"),
                    FloatOp::Truncate if n.size == 8 => Expr::cast(int, a()),
                    FloatOp::Truncate | FloatOp::Round => Expr::cast(INT, a()),
                    FloatOp::Ceiling => call("ceil"),
                    FloatOp::Floor => call("floor"),
                }
            }
            OpCode::Analysis(crate::pcode::AnalysisOp::Cast) => Expr::Cast(Ty::Far, Box::new(a())),
            OpCode::Analysis(crate::pcode::AnalysisOp::PointerAdd) => Expr::bin(Bin::Add, Expr::Cast(Ty::Far, Box::new(a())), b()),
            _ => Expr::num(0),
        }
    }

    /// The registers a value is in at the end of its own block.
    fn born(&self, id: Id) -> Vec<u32> {
        let id = self.s.resolve(id);
        let Some(end) = self.s.at_end.get(self.s.nodes[id as usize].block as usize) else { return Vec::new() };
        let mut out: Vec<u32> = end.iter().filter_map(|(l, v)| if let Loc::Reg(r) = l { (self.s.resolve(*v) == id).then_some(*r) } else { None }).collect();
        out.sort_unstable();
        out
    }

    /// How far a shift goes: a processor looks at a register's low byte, the source at the whole.
    fn count(&self, n: &Node) -> Expr {
        let c = self.node(n.ins[1]);
        if self.p.visual {
            // The instruction looks only at a byte of the number.
            let whole = c.kind == Kind::Op(OpCode::Subpiece) && self.s.constant(c.ins[1]) == Some(0) && self.node(c.ins[0]).size == 4;
            let x = if whole { self.arg(c, 0) } else { self.arg(n, 1) };
            return self.bits(x);
        }
        if !self.s.code.is_empty() || c.size != 1 {
            return self.arg(n, 1);
        }
        match c.kind {
            Kind::Op(OpCode::Subpiece) if self.s.constant(c.ins[1]) == Some(0) => self.arg(c, 0),
            _ => self.unsigned(self.arg(n, 1)),
        }
    }

    /// Bits that are a floating-point number.
    fn as_float(&self, e: Expr, size: u32) -> Expr {
        match e {
            Expr::Num(v, _) if size == 4 && f32::from_bits(v as u32).is_finite() => Expr::Real(f64::from(f32::from_bits(v as u32)), 4),
            Expr::At(_, p) => Expr::At(Ty::Float(size), p),
            e @ Expr::Var(_) if self.p.visual && size == 4 && e.ty(&self.vars).size() == 4 => Expr::Un(Un::Bits, Box::new(e)),
            e => Expr::cast(Ty::Float(size), e),
        }
    }

    fn sided(&self, n: &Node, o: Bin, s: IntSign, a: Expr, b: Expr) -> Expr {
        // In code as it was written, what's first in it is worked out first.
        if self.choices.habits.plain
            && self.s.apart
            && s == IntSign::Signed
            && matches!(o, Bin::Lt | Bin::Le)
            && let (Some(i), Some(j)) = (self.begun(n.ins[0], 0), self.begun(n.ins[1], 0))
            && j < i
        {
            return Expr::bin(if o == Bin::Lt { Bin::Gt } else { Bin::Ge }, self.side(n, 1, s, b), self.side(n, 0, s, a));
        }
        Expr::bin(o, self.side(n, 0, s, a), self.side(n, 1, s, b))
    }

    /// One side of an operation that goes by the sign. A smaller number that was widened is an
    /// `int` by then, whatever its own type says.
    fn side(&self, n: &Node, k: usize, s: IntSign, e: Expr) -> Expr {
        let size = self.node(n.ins[k]).size;
        if self.s.code.is_empty()
            && let Ty::Int(own, sign) = e.ty(&self.vars)
            && own < size.min(4)
            && !matches!(e, Expr::Num(..))
        {
            return if s == IntSign::Unsigned && sign { Expr::cast(Ty::Int(size, false), e) } else { e };
        }
        // Compared as it is, before it's widened to an `int`, it has a sign of its own.
        if self.p.visual
            && s == IntSign::Signed
            && size < 4
            && let Ty::Int(own @ (1 | 2), false) = e.ty(&self.vars)
            && !matches!(e, Expr::Num(..))
        {
            return Expr::cast(Ty::Int(own, true), e);
        }
        if s == IntSign::Unsigned { self.unsigned(e) } else { self.signed(e) }
    }

    fn sum(&self, n: &Node) -> Expr {
        if let Some(e) = self.linear(n) {
            return e;
        }
        let (a, b) = (self.bits(self.arg(n, 0)), self.bits(self.arg(n, 1)));
        if let Expr::Num(c, _) = b {
            // `sbb` and `inc`: the opposite of a condition.
            if let Expr::Un(Un::Neg, x) = &a
                && x.ty(&self.vars) == Ty::Bool
                && c == 1
            {
                return x.clone().opposite();
            }
            if let Expr::Choose(q, x, y) = &a
                && let (Expr::Num(x, _), Expr::Num(y, _)) = (&**x, &**y)
            {
                return Expr::Choose(q.clone(), Box::new(self.constant((x + c) as u32 as u64, 4)), Box::new(self.constant((y + c) as u32 as u64, 4)));
            }
            return add(a, c);
        }
        if let (Expr::Choose(q, x, y), Expr::Global(g)) = (&a, &b)
            && let (Expr::Num(x, _), Expr::Num(y, _)) = (&**x, &**y)
        {
            return Expr::Choose(
                q.clone(),
                Box::new(self.constant(u64::from((x + i64::from(*g)) as u32), 4)),
                Box::new(self.constant(u64::from((y + i64::from(*g)) as u32), 4)),
            );
        }
        if let Expr::Un(Un::Neg, y) = b {
            return Expr::bin(Bin::Sub, a, *y);
        }
        // In code as it was written, what's read first is.
        if self.choices.habits.plain
            && self.s.apart
            && let (Some(i), Some(j)) = (self.begun(n.ins[0], 0), self.begun(n.ins[1], 0))
            && j < i
        {
            return Expr::bin(Bin::Add, b, a);
        }
        // A place in the program is what's counted from.
        if self.s.flags && !a.is_address() && (b.is_address() || self.second_first(n, Bin::Add)) {
            return Expr::bin(Bin::Add, b, a);
        }
        // A number goes last, as it does in one address.
        if self.s.code.is_empty()
            && self.choices.habits.last
            && let Expr::Bin(Bin::Add, x, c) = &a
            && let Expr::Num(c, _) = **c
            && !x.is_address()
        {
            return add(Expr::bin(Bin::Add, (**x).clone(), b), c);
        }
        self.turned(Bin::Add, a, b)
    }

    /// When the first of what a value is worked out from, here, was done; none for one that's only
    /// looked up.
    fn begins(&self, id: Id, depth: u32) -> Option<u32> {
        let n = self.node(id);
        if self.named[id as usize].is_some() || depth > 12 {
            return None;
        }
        match n.kind {
            // What's only looked at is left where it is until it's needed.
            Kind::Load | Kind::Gave(_) if depth == 0 => None,
            Kind::Op(_) | Kind::Math(_) => Some(n.ins.iter().filter_map(|i| self.begins(*i, depth + 1)).min().unwrap_or(n.at).min(n.at)),
            Kind::Load | Kind::Gave(_) => Some(n.at),
            _ => None,
        }
    }

    /// Whether the second of two sides, where either may come first, was worked out before the
    /// first. Only one of them can be shifted by the instruction itself, so that one's second in it.
    fn second_first(&self, n: &Node, o: Bin) -> bool {
        let moved = |i: Id| {
            let x = self.node(i);
            x.addr == n.addr && matches!(x.kind, Kind::Op(OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(_) | IntOp::Multiply)))
        };
        self.s.flags
            && matches!(o, Bin::Add | Bin::Mul | Bin::And | Bin::Or | Bin::Xor)
            && moved(n.ins[1])
            && matches!((self.begins(n.ins[0], 0), self.begins(n.ins[1], 0)), (Some(a), Some(b)) if b < a)
    }

    /// Two sides as the source had them, where the compiler doesn't keep their order.
    fn turned(&self, o: Bin, a: Expr, b: Expr) -> Expr {
        if !self.choices.habits.turns
            || !matches!(o, Bin::Add | Bin::Mul | Bin::And | Bin::Or | Bin::Xor)
            || a.ty(&self.vars).is_float()
            || b.ty(&self.vars).is_float()
        {
            return Expr::bin(o, a, b);
        }
        let leaf = |e: &Expr| matches!(e, Expr::Var(_)) || matches!(e, Expr::At(_, p) if matches!(**p, Expr::Local(_, 0)));
        if leaf(&a) && !leaf(&b) && !matches!(b, Expr::Num(..)) {
            // First only when something is done to it.
            let t = a.ty(&self.vars);
            let whole = if let Ty::Int(n, _) = t { Ty::Int(n, false) } else { t };
            return Expr::bin(o, Expr::Cast(whole, Box::new(a)), b);
        }
        Expr::bin(o, a, b)
    }

    /// `-condition & n`: one number or none.
    fn chosen(&self, o: Bin, a: Expr, b: Expr) -> Option<Expr> {
        if o != Bin::And {
            return None;
        }
        let zero = Box::new(Expr::num(0));
        if self.p.visual
            && let Expr::Bin(o @ (Bin::Sub | Bin::Add), x, y) = &a
            && x.ty(&self.vars) == Ty::Bool
            && matches!((o, &**y), (Bin::Sub, Expr::Num(1, _)) | (Bin::Add, Expr::Num(-1, _)))
        {
            // `setne al; dec eax; and eax, n`: `n` where they're equal.
            let c = Box::new(x.clone().opposite());
            return Some(Expr::Choose(c, Box::new(b), zero));
        }
        let Expr::Num(n, _) = b else {
            return match a {
                Expr::Un(Un::Neg, x) if x.ty(&self.vars) == Ty::Bool => Some(Expr::Choose(x, Box::new(b), zero)),
                Expr::Bin(Bin::Sub, x, y) if x.ty(&self.vars) == Ty::Bool && matches!(*y, Expr::Num(1, _)) => Some(Expr::Choose(x, zero, Box::new(b))),
                _ => None,
            };
        };
        match a {
            Expr::Un(Un::Neg, x) if x.ty(&self.vars) == Ty::Bool => Some(Expr::Choose(x, Box::new(Expr::num(n)), zero)),
            Expr::Bin(Bin::Sub, x, y) if x.ty(&self.vars) == Ty::Bool && matches!(*y, Expr::Num(1, _)) => Some(Expr::Choose(x, zero, Box::new(Expr::num(n)))),
            Expr::Bin(Bin::Add, x, y) if x.ty(&self.vars) == Ty::Bool && matches!(*y, Expr::Num(-1, _)) => Some(Expr::Choose(x, zero, Box::new(Expr::num(n)))),
            _ => None,
        }
    }

    /// Shifts and additions of one value that are one multiplication of it.
    fn linear(&self, n: &Node) -> Option<Expr> {
        let (x, k, steps, more) = self.times(n, 0)?;
        if steps == 0 || k == 0 {
            return None;
        }
        let e = add(self.value(x), more);
        Some(if k == 1 { e } else { Expr::bin(Bin::Mul, e, if n.size == 8 { Expr::Num(k, Ty::Int(8, true)) } else { Expr::num(k) }) })
    }

    /// The value, what it's multiplied by, in how many steps, and what's added to it before.
    fn times(&self, n: &Node, depth: u32) -> Option<(Id, i64, u32, i64)> {
        if depth > 8 || n.size != 4 && !(n.size == 8 && self.s.code.is_empty()) {
            return None;
        }
        let fit = |k: i64| signed(k as u64, n.size);
        let of = |i: Id| -> (Id, i64, u32, i64) {
            let i = self.s.resolve(i);
            if self.named[i as usize].is_some() {
                return (i, 1, 0, 0);
            }
            self.times(&self.s.nodes[i as usize], depth + 1).unwrap_or((i, 1, 0, 0))
        };
        match n.kind {
            Kind::Op(OpCode::Int(IntOp::Multiply)) => {
                let c = signed(self.s.constant(n.ins[1])?, n.size);
                let (x, k, s, m) = of(n.ins[0]);
                Some((x, fit(k.wrapping_mul(c)), s + 1, m))
            }
            Kind::Op(OpCode::Int(IntOp::ShiftLeft)) => {
                let c = self.s.constant(n.ins[1])?;
                let (x, k, s, m) = of(n.ins[0]);
                (c < u64::from(8 * n.size)).then(|| (x, fit(k << c), s + 1, m))
            }
            // `(3 * x - 3) * 4` is `(x - 1) * 12`.
            Kind::Op(OpCode::Int(o @ (IntOp::Add | IntOp::Subtract))) if self.s.code.is_empty() && depth > 0 && self.s.constant(n.ins[1]).is_some() => {
                let c = signed(self.s.constant(n.ins[1])?, n.size);
                let (x, k, s, m) = of(n.ins[0]);
                let c = if o == IntOp::Add { c } else { -c };
                (k != 0 && c % k == 0).then(|| (x, k, s, m + c / k))
            }
            Kind::Op(OpCode::Int(o @ (IntOp::Add | IntOp::Subtract))) => {
                let ((x, j, s, m), (y, k, t, more)) = (of(n.ins[0]), of(n.ins[1]));
                // `(x - 3) + x * 2` is `(x - 1) * 3`.
                let (own, other) = (j * m, if o == IntOp::Add { k * more } else { -k * more });
                let all = if o == IntOp::Add { j + k } else { j - k };
                if own + other != 0 && (depth == 0 || all == 0 || (own + other) % all != 0) || x != y || matches!(self.s.nodes[x as usize].kind, Kind::Const(_))
                {
                    return None;
                }
                let k = if o == IntOp::Add { j.wrapping_add(k) } else { j.wrapping_sub(k) };
                Some((x, fit(k), s + t + 1, if all == 0 { 0 } else { (own + other) / all }))
            }
            _ => None,
        }
    }

    fn call(&self, n: &Node) -> Expr {
        let Kind::Call(c) = &n.kind else { return Expr::num(0) };
        let c: &Callee = c;
        let mut ins = n.ins.iter().copied();
        let to = ins.next().unwrap_or(0);
        let copied = self.copies.iter().find(|c| std::ptr::eq(self.node(c.0), n)).map(|c| (c.1 - 1, c.2));
        // One widened for the call is passed as a whole number.
        let widened = |i: Id| {
            self.p.visual && self.node(i).size == 4 && self.passed_small(i).is_none() && matches!(self.node(i).kind, Kind::Op(OpCode::Int(IntOp::Extension(_))))
        };
        let small = |e: &Expr| matches!(e.ty(&self.vars), Ty::Int(1 | 2, _));
        let mut args: Vec<Expr> = ins
            .map(|i| match self.value(self.passed_small(i).unwrap_or(i)) {
                e if widened(i) && small(&e) => Expr::Cast(INT, Box::new(e)),
                // A number put in a register's low bytes only is one of that size.
                e @ Expr::Num(..) if self.p.wide && self.node(i).size < 4 => Expr::Cast(Ty::Int(self.node(i).size, true), Box::new(e)),
                e => e,
            })
            .collect();
        // Where it stops is no other variable's place.
        if let Some(w) = crate::front::walks(self.s, n).filter(|_| self.choices.habits.rooms)
            && let (Expr::Local(v, k), Some(past)) = (self.place(w.low), args.get_mut(1))
        {
            *past = Expr::Local(v, k + (w.past - w.low) / self.s.step);
        }
        for (x, _) in args.iter_mut().zip(&c.proto.params).filter(|(_, a)| a.fraction && a.size == 4) {
            if let Expr::Num(v, _) = *x {
                *x = Expr::Real(f64::from(f32::from_bits(v as u32)), 4);
            }
        }
        let gives = match c.proto.gives {
            Gives::Float => Ty::Float(if self.p.object && !self.cut_short(n) { 8 } else { 4 }),
            Gives::Real(n) => Ty::Float(n),
            Gives::Long | Gives::Int(8) => Ty::Int(8, true),
            _ if !self.uses_result(n) => Ty::Void,
            Gives::Int(1) => Ty::Int(1, true),
            Gives::Int(2) => Ty::Int(2, true),
            _ => INT,
        };
        match c.helper {
            Some(Helper::FloatToInt) => return Expr::cast(INT, args.pop().unwrap_or(Expr::num(0))),
            Some(Helper::Math(name, _)) => {
                args.reverse();
                return Expr::Call(Box::new(Call { who: Who::Named(name), args, gives: Ty::Float(8), varargs: false, returns: true, addr: n.addr }));
            }
            Some(Helper::Long(o)) if self.p.object && n.ins.len() == 5 => {
                let (a, b) = (self.long(n.ins[1], n.ins[2]), self.long(n.ins[3], n.ins[4]));
                let (o, unsigned) = o.strip_prefix('u').map_or((o, false), |o| (o, true));
                let o = match o {
                    "*" => Bin::Mul,
                    "/" => Bin::Div,
                    _ => Bin::Rem,
                };
                let side = |e: Expr| if unsigned { self.unsigned(e) } else { e };
                return Expr::bin(o, side(a), side(b));
            }
            // eax, ecx and edx, in that order.
            Some(Helper::Shift(o)) if n.ins.len() == 4 => {
                let (a, by) = (self.long(n.ins[1], n.ins[3]), self.value(n.ins[2]));
                return match o {
                    "<<" => Expr::bin(Bin::Shl, a, by),
                    "u>>" => Expr::bin(Bin::Shr, self.unsigned(a), by),
                    _ => Expr::bin(Bin::Shr, a, by),
                };
            }
            _ => {}
        }
        let stdcall = c.proto.convention == Convention::Stdcall;
        let who = match c.target {
            Target::Direct(at) if let Some(b) = crate::built::at(at) => Who::Named(b.name),
            Target::Direct(at) => Who::At { at, member: c.proto.convention == Convention::This, fast: c.proto.convention == Convention::Fast, stdcall },
            Target::Import(at) => Who::Import { at, fast: c.proto.convention == Convention::Fast, stdcall },
            Target::Pointer => match c.slot {
                Some(k) => Who::Virtual(k),
                None => Who::Pointer { at: Box::new(self.value(to)), stdcall },
            },
        };
        let who = match (copied, copied.and_then(|c| args.get(c.0).cloned()), who) {
            (Some((k, v)), Some(own), Who::Pointer { mut at, stdcall }) => {
                at.each_mut(&mut |x| {
                    if *x == own {
                        *x = Expr::Var(v);
                    }
                });
                args[k] = Expr::Var(v);
                Who::Pointer { at, stdcall }
            }
            (_, _, who) => who,
        };
        if c.proto.convention == Convention::Fast && !c.proto.ecx {
            args.insert(0, Expr::num(0));
        }
        Expr::Call(Box::new(Call { who, args, gives, varargs: c.proto.varargs, returns: c.proto.returns, addr: n.addr }))
    }

    /// Whether all that's done with a call's number is to make a `float` of it.
    fn cut_short(&self, call: &Node) -> bool {
        let mut uses =
            self.s.nodes.iter().enumerate().filter(|(k, g)| self.live[*k] && matches!(g.kind, Kind::Gave(_)) && std::ptr::eq(self.node(g.ins[0]), call));
        let short = Kind::Op(OpCode::Float(FloatOp::FloatToFloat));
        uses.next().is_some_and(|(k, _)| {
            !self.users[k].is_empty() && self.users[k].iter().all(|u| matches!(u, User::Node(n) if self.node(*n).kind == short && self.node(*n).size == 4))
        })
    }

    fn uses_result(&self, n: &Node) -> bool {
        self.s.nodes.iter().enumerate().any(|(k, g)| self.live[k] && matches!(g.kind, Kind::Gave(_)) && std::ptr::eq(self.node(g.ins[0]), n))
            || self.s.blocks.iter().any(|b| matches!(b.end, End::Tail(c) if std::ptr::eq(self.node(c), n)))
    }

    // ---- statements ----

    fn statements(&mut self, gives: Option<Ty>) -> (Vec<Piece>, Edges) {
        let mut inline_calls = HashSet::new();
        for id in 0..self.s.nodes.len() as Id {
            if self.live[id as usize] && matches!(self.s.nodes[id as usize].kind, Kind::Call(_)) && self.call_inline(id) {
                inline_calls.insert(id);
            }
        }
        let mut edges: HashMap<(usize, usize), Vec<Stmt>> = HashMap::new();
        let mut out = Vec::new();
        for (b, block) in self.s.blocks.iter().enumerate() {
            let mut list: Vec<(u32, Stmt)> = Vec::new();
            for e in &block.effects {
                let n = &self.s.nodes[*e as usize];
                let effect = e;
                if self.homes.iter().any(|h| h.0 == *e) {
                    continue;
                }
                if let Some((_, k, v)) = self.copies.iter().find(|c| c.0 == *e) {
                    list.push((n.at, Stmt::Set(*v, self.value(n.ins[*k]))));
                }
                match &n.kind {
                    Kind::Store => {
                        let v = n.ins[1];
                        let e = self.value(v);
                        // A small number whose sign isn't spread above it was put in a place with none.
                        let bare = |c: u64| n.size < 4 && c >> (8 * n.size) == 0 && signed(c, n.size) < 0;
                        let plain = (self.s.apart || self.s.flags) && matches!(self.node(v).kind, Kind::Const(c) if bare(c));
                        let e = if let (true, Expr::Num(c, _)) = (plain, &e) { Expr::Num(c & ((1i64 << (8 * n.size)) - 1), Ty::Int(n.size, false)) } else { e };
                        // Put there as a fraction is.
                        let real = match self.node(v).kind {
                            Kind::Const(c) if self.s.apart && self.s.fractions.contains(&n.addr) && matches!(e, Expr::Num(..)) => fraction(c, n.size),
                            Kind::Const(c)
                                if self.p.visual
                                    && !self.p.object
                                    && n.size == 4
                                    && matches!(e, Expr::Num(..))
                                    && !matches!(self.node(n.ins[0]).kind, Kind::Const(_))
                                    && self.looks_real(c, n.addr) =>
                            {
                                fraction(c, 4)
                            }
                            _ => None,
                        };
                        let e = real.map_or(e, |x| Expr::Real(x, n.size));
                        let to = self.node(n.ins[0]);
                        let far = to.ins.get(1).and_then(|c| self.s.constant(*c)).map_or(0, |c| c as u32);
                        let bare = plain || self.choices.habits.elses_first && n.size == 1 && !crate::armed::signed_byte(&self.p.image, n.addr, far);
                        let t = if self.floats.contains(&v) || e.ty(&self.vars).is_float() { Ty::Float(n.size) } else { Ty::Int(n.size, !bare) };
                        let e = match e {
                            Expr::Cast(c, x) if c == t && x.ty(&self.vars).is_float() == t.is_float() => *x,
                            Expr::Num(v, Ty::Int(4, _)) if t == Ty::Float(4) => Expr::Real(f64::from(f32::from_bits(v as u32)), 4),
                            e => e,
                        };
                        let mut to = self.after(n, n.ins[0]).unwrap_or_else(|| self.value(n.ins[0]));
                        // Written as a plain number, which may be any other's place.
                        if self.choices.habits.strict && !self.s.flags && self.looked_again(block, n) {
                            to = Expr::Cast(Ty::Int(if self.p.wide { 8 } else { 4 }, true), Box::new(to));
                        }
                        if let Some((_, v)) = self.places.iter().find(|p| p.0 == *effect) {
                            list.push((n.at, Stmt::Set(*v, to)));
                            to = Expr::Var(*v);
                        }
                        list.push((n.at, Stmt::Store(t, to, e, n.addr)));
                    }
                    Kind::Assembly(lines) => {
                        let low = n.ins.first().and_then(|i| if let Kind::Stack(k) = self.s.node(*i).kind { Some(k) } else { None });
                        let args = low.map(|k| self.place(k)).into_iter().collect();
                        list.push((
                            n.at,
                            Stmt::Do(Expr::Call(Box::new(Call {
                                who: Who::Assembly(lines.clone()),
                                args,
                                gives: Ty::Void,
                                varargs: false,
                                returns: true,
                                addr: n.addr,
                            }))),
                        ));
                    }
                    Kind::Mark(k, up) => list.push((n.at, Stmt::Mark(*k, *up))),
                    Kind::Text(Text::Fill) => list.push((n.at, self.fill(n))),
                    Kind::Text(Text::Put | Text::Join) => list.push((n.at, Stmt::Do(self.expr(*e)))),
                    Kind::Text(Text::Copy) => {
                        let (to, from, size) = (self.arg(n, 0), self.arg(n, 1), self.arg(n, 2));
                        list.push((
                            n.at,
                            match size {
                                Expr::Num(c, _) if n.size > 0 => Stmt::CopySteps(n.size, c as u32, to, from),
                                Expr::Num(c, _) => Stmt::CopyAll(c as u32, to, from),
                                _ => Stmt::Do(self.expr(*e)),
                            },
                        ));
                    }
                    Kind::Call(_) if self.live[*e as usize] && !inline_calls.contains(e) => {
                        // Set the variable its result is kept in, if there is one.
                        let gave = self.users[*e as usize].iter().find_map(|u| match u {
                            User::Node(g) if self.named[*g as usize].is_some() => Some(*g),
                            _ => None,
                        });
                        let call = self.expr(*e);
                        list.push((
                            n.at,
                            match gave.and_then(|g| self.named[g as usize]) {
                                Some(v) => Stmt::Set(v, call),
                                None => Stmt::Do(call),
                            },
                        ));
                    }
                    _ => {}
                }
            }
            // What's only set after all else here, that on the way on too.
            let (mut late, mut put_off) = (Vec::new(), Vec::new());
            for (id, n) in self.s.nodes.iter().enumerate() {
                if n.block as usize != b || !self.live[id] || matches!(n.kind, Kind::Phi | Kind::Entry(_) | Kind::Gave(_) | Kind::Store | Kind::Call(_)) {
                    continue;
                }
                if n.kind == Kind::Unset {
                    continue;
                }
                if let Some(v) = self.named[id].filter(|_| !self.stepped.contains(&(id as Id))) {
                    let e = match (self.expr(id as Id), self.vars[v].ty) {
                        // Read as what it's kept as.
                        (Expr::At(Ty::Int(k, true), p), Ty::Int(j, false)) if self.s.apart && j == k && k < 4 => Expr::At(Ty::Int(k, false), p),
                        (e, _) => e,
                    };
                    // One that can't have its place has the function refused.
                    let Some(at) = self.put_off(id as Id, v) else {
                        let who = Who::Named(UNSET);
                        list.push((
                            n.at,
                            Stmt::Do(Expr::Call(Box::new(Call { who, args: Vec::new(), gives: INT, varargs: false, returns: true, addr: n.addr }))),
                        ));
                        continue;
                    };
                    match at {
                        LAST => late.push(Stmt::Set(v, e)),
                        // Right after what it was put off for, which has that place too.
                        _ if at != n.at => put_off.push((at, Stmt::Set(v, e))),
                        _ => list.push((at, Stmt::Set(v, e))),
                    }
                }
            }
            list.extend(put_off);
            for e in &block.effects {
                if let Some(at) = self.picked.get(&self.node(*e).addr).and_then(|up| self.sooner(*e, *up)) {
                    let was = self.node(*e).at;
                    list.iter_mut().filter(|l| l.0 == was && matches!(l.1, Stmt::Store(..))).for_each(|l| l.0 = at);
                }
            }
            list.sort_by_key(|l| l.0);
            let mut ats: Vec<u32> = list.iter().map(|l| l.0).collect();
            let mut early: HashMap<Var, u32> = HashMap::new();
            let mut body: Vec<Stmt> = list.into_iter().map(|l| l.1).collect();
            join_texts(&mut body);
            // What the blocks after this one expect in their variables.
            let mut ways: Vec<(usize, Vec<(Var, Expr)>)> = Vec::new();
            let mut both: Vec<(Var, Expr)> = Vec::new();
            for t in &block.succs {
                if self.s.code.is_empty() && ways.iter().any(|w| w.0 == *t) {
                    continue;
                }
                let next = &self.s.blocks[*t];
                let Some(k) = next.preds.iter().position(|p| *p == b) else { continue };
                let mut sets = Vec::new();
                for phi in &next.phis {
                    let node = &self.s.nodes[*phi as usize];
                    let (Some(v), true) = (self.named[*phi as usize], self.live[*phi as usize]) else { continue };
                    let extra = node.ins.len() - next.preds.len().min(node.ins.len());
                    let Some(i) = node.ins.get(k + extra) else { continue };
                    // One variable for what's looked at and what's given back is still given back as nothing.
                    let end = &self.s.blocks[*t];
                    let back = end.effects.is_empty() && matches!(end.end, End::Return { eax, .. } if self.s.resolve(eax) == *phi);
                    if self.named[*i as usize] == Some(v) && back && self.known_nothing(b, *t, *i) {
                        sets.push((v, Expr::num(0)));
                        continue;
                    }
                    if matches!(self.s.nodes[*i as usize].kind, Kind::Undef) || self.named[*i as usize] == Some(v) || self.stepped.contains(&self.s.resolve(*i))
                    {
                        continue;
                    }
                    let e = if self.known_nothing(b, *t, *i) { Expr::num(0) } else { self.value(*i) };
                    let from = self.node(self.s.resolve(*i));
                    if (self.s.step > 1 || self.choices.habits.elses_first) && from.block as usize == b {
                        early.insert(v, from.at);
                    } else if self.choices.habits.elses_first {
                        early.insert(v, 0);
                    }
                    if e != Expr::Var(v) {
                        let e = match (&e, self.vars[v].ty) {
                            (Expr::Num(x, Ty::Int(4, _)), Ty::Float(4)) => Expr::Real(f64::from(f32::from_bits(*x as u32)), 4),
                            _ => e,
                        };
                        sets.push((v, e));
                    }
                }
                if sets.is_empty() {
                    continue;
                }
                // As the instructions had them, where the compiler keeps the source's order.
                if self.s.step > 1 || self.s.apart {
                    let when = |v: &Var| {
                        let phi = next.phis.iter().find(|p| self.named[**p as usize] == Some(*v));
                        let extra = phi.map_or(0, |p| self.s.nodes[*p as usize].ins.len() - next.preds.len().min(self.s.nodes[*p as usize].ins.len()));
                        phi.and_then(|p| self.s.nodes[*p as usize].ins.get(k + extra))
                            .map(|i| self.s.node(*i))
                            .map_or(0, |n| if n.block as usize == b { n.at } else { 0 })
                    };
                    // Of two copies of one number, the one that's left last was put there first.
                    if self.s.step > 1 {
                        sets.reverse();
                    }
                    sets.sort_by_key(|s| when(&s.0));
                }
                // Where neither way minds what the other one sets, all are set together.
                let agrees = |v: &Var, e: &Expr| both.iter().all(|(w, x)| w != v || x == e);
                if (self.s.apart || self.s.flags)
                    && !sets.iter().any(|(v, _)| block.succs.len() > 1 && self.needed(*v, b, *t))
                    && sets.iter().all(|(v, e)| agrees(v, e))
                {
                    if block.succs.len() > 1 {
                        self.early.entry(b).or_default().extend(sets.iter().map(|s| (*t, s.0)));
                    }
                    let new: Vec<_> = sets.into_iter().filter(|s| !both.contains(s)).collect();
                    both.extend(new);
                    continue;
                }
                let sets = one_at_a_time(sets, self.s.code.is_empty().then_some(&mut self.vars));
                ways.push((*t, sets));
            }
            // What every way sets to the same is set before they part.
            if self.s.step > 1 && ways.len() > 1 && block.succs.iter().all(|t| ways.iter().any(|w| w.0 == *t)) {
                let looked = |v: Var| {
                    self.named
                        .iter()
                        .enumerate()
                        .any(|(id, n)| *n == Some(v) && self.live[id] && self.points.get(&(id as Id)).is_some_and(|p| p.contains(&(b as u32, LAST))))
                };
                let same: Vec<(Var, Expr)> = ways[0].1.iter().filter(|s| !looked(s.0) && ways.iter().all(|w| w.1.contains(s))).cloned().collect();
                let free = |s: &(Var, Expr)| ways.iter().all(|w| w.1.iter().all(|o| o == s || !reads(&[Stmt::Do(o.1.clone())], s.0)));
                let same: Vec<(Var, Expr)> = same.into_iter().filter(free).collect();
                ways.iter_mut().for_each(|w| w.1.retain(|s| !same.contains(s)));
                ways.retain(|w| !w.1.is_empty());
                both.extend(same);
            }
            // Numbers every way needs were there before what only one does.
            if self.s.step > 1 && both.iter().all(|s| matches!(s.1, Expr::Num(..))) && !ways.is_empty() {
                let read = |v: Var| ways.iter().any(|w| w.1.iter().any(|s| reads(&[Stmt::Do(s.1.clone())], v)));
                if !both.iter().any(|s| read(s.0)) {
                    body.extend(std::mem::take(&mut both).into_iter().map(|(v, e)| Stmt::Set(v, e)));
                }
            }
            // What one way reads comes before another way's set of it.
            let mut clashes = false;
            if !self.s.code.is_empty() {
                let mut left = std::mem::take(&mut ways);
                while !left.is_empty() {
                    let read = |k: usize| {
                        left.iter().enumerate().any(|(j, w)| j != k && w.1.iter().any(|s| left[k].1.iter().any(|x| reads(&[Stmt::Do(s.1.clone())], x.0))))
                    };
                    let free = (0..left.len()).find(|k| !read(*k));
                    clashes |= free.is_none();
                    ways.push(left.remove(free.unwrap_or(0)));
                }
            }
            for (k, (t, sets)) in ways.iter().enumerate() {
                // One way's sets come before the others' too, if they're not on the way itself.
                let spoils = |v: Var| {
                    self.s.code.is_empty()
                        && ways.iter().enumerate().any(|(j, w)| {
                            j != k
                                && w.1.iter().any(|(x, e)| {
                                    let mut found = *x == v;
                                    e.each(&mut |y| found |= *y == Expr::Var(v));
                                    found
                                })
                        })
                };
                let busy = block.succs.len() > 1 && (clashes || sets.iter().any(|(v, _)| self.needed(*v, b, *t) || spoils(*v)));
                let sets = sets.clone();
                let stmts: Vec<Stmt> = sets.into_iter().map(|(v, e)| Stmt::Set(v, e)).collect();
                if busy { edges.entry((b, *t)).or_default().extend(stmts) } else { body.extend(stmts) }
            }
            let both = one_at_a_time(both, self.s.code.is_empty().then_some(&mut self.vars));
            body.extend(both.into_iter().map(|(v, e)| Stmt::Set(v, e)));
            body.extend(late);
            // A number put in a variable is there from then on.
            for k in ats.len()..body.len() {
                let Stmt::Set(v, e) = &body[k] else { continue };
                let (v, number, Some(at)) = (*v, matches!(e, Expr::Num(..)), early.get(v)) else { continue };
                let to = ats.iter().position(|a| a > at).unwrap_or(ats.len());
                // Between calls ADS has its own order.
                let free = self.s.step > 1 || body[to..k].iter().any(calls);
                if number && free && to < k && crate::merge::occurs(&body[to..k], v) == 0 {
                    let s = body.remove(k);
                    body.insert(to, s);
                    ats.insert(to, *at);
                } else if k == ats.len() {
                    ats.push(ats.last().map_or(*at, |l| *at.max(l)));
                }
            }
            let end = match &block.end {
                End::To(t) => Out::To(*t),
                End::If { cond, yes, no } => Out::If(self.above_zero(self.value(*cond), *yes, *no), *yes, *no),
                End::Switch { value, to } => Out::Switch(self.value(*value), to.clone()),
                End::Return { eax, edx, st0 } => Out::Return(gives.map(|t| match t {
                    Ty::Float(_) => self.value(*st0),
                    Ty::Int(8, _) => self.long(*eax, *edx),
                    _ => self.value(*eax),
                })),
                End::Tail(c) => {
                    let e = self.expr(*c);
                    if gives.is_some() {
                        Out::Return(Some(e))
                    } else {
                        body.push(Stmt::Do(e));
                        Out::Return(None)
                    }
                }
                End::Stop => Out::Stop,
            };
            out.push(Piece { start: block.start, body, out: end, preds: block.preds.clone() });
        }
        (out, edges)
    }

    /// The function's first block, when it's gone back to, takes values from no block before it: a
    /// variable that isn't the argument's own is set to it first.
    fn at_first(&mut self) -> Vec<Stmt> {
        let start = &self.s.blocks[0];
        let sets: Vec<_> = start
            .phis
            .iter()
            .filter(|p| self.live[**p as usize])
            .filter_map(|phi| {
                let node = &self.s.nodes[*phi as usize];
                let v = self.named[*phi as usize]?;
                let i = *node.ins.first().filter(|_| node.ins.len() > start.preds.len())?;
                let own = self.named[i as usize] == Some(v) || matches!(self.s.node(i).kind, Kind::Undef);
                let e = if own { return None } else { self.value(i) };
                (e != Expr::Var(v)).then_some((v, e))
            })
            .collect();
        one_at_a_time(sets, self.s.code.is_empty().then_some(&mut self.vars)).into_iter().map(|(v, e)| Stmt::Set(v, e)).collect()
    }

    /// A byte that was made a word before it was asked whether it's nothing: `!x` does that, and
    /// `x == 0` doesn't.
    fn word_of_byte(&self, c: Expr, no: usize) -> Expr {
        fn small(e: &Expr) -> bool {
            match e {
                Expr::Cast(_, x) | Expr::Bin(Bin::And, x, _) => small(x),
                e => matches!(e, Expr::At(Ty::Int(1, _), _)),
            }
        }
        let jump = self.s.blocks[no].start.wrapping_sub(2);
        let before = |n: u32| jump.checked_sub(n).and_then(|a| self.p.image.read(a, n as usize));
        // `or ax, ax`, or `test ax` with a number.
        let word = before(2) == Some(&[0x0b, 0xc0][..]) || before(3).is_some_and(|b| b[0] == 0xa9);
        match c {
            Expr::Bin(o @ (Bin::Eq | Bin::Ne), x, z) if word && matches!(*z, Expr::Num(0, _)) && small(&x) => {
                let not = Expr::Un(Un::No, x);
                if o == Bin::Eq { not } else { Expr::Un(Un::No, Box::new(not)) }
            }
            c => c,
        }
    }

    /// Whether a product of words was made by the instruction for those without a sign.
    fn plain_product(&self, n: &Node) -> bool {
        self.s.step > 1 && n.size == 4 && self.p.image.read(n.addr, 2).is_some_and(|b| b[0] == 0xf7 && b[1] >> 3 & 7 == 4)
    }

    /// A number without a sign that's asked whether it's above zero: the flags say no more than that
    /// it's not zero, but the jump is another one.
    fn above_zero(&self, c: Expr, yes: usize, no: usize) -> Expr {
        let next = self.s.blocks[no].start;
        let jump = |b: &[u8]| next.wrapping_add(b[1] as i8 as u32) == self.s.blocks[yes].start && matches!(b[0], 0x76 | 0x77);
        let c = if self.s.step > 1 && self.s.blocks[yes].start != next { self.word_of_byte(c, no) } else { c };
        if self.s.step == 1 || !next.checked_sub(2).and_then(|a| self.p.image.read(a, 2)).is_some_and(jump) {
            return c;
        }
        match c {
            Expr::Bin(o @ (Bin::Eq | Bin::Ne), x, z) if matches!(*z, Expr::Num(0, _)) && x.ty(&self.vars).size() == 4 => {
                Expr::bin(if o == Bin::Eq { Bin::Le } else { Bin::Gt }, self.unsigned(*x), *z)
            }
            c => c,
        }
    }

    /// Whether the original read something again after a store, as if that could have changed it:
    /// to its compiler the two could be one place.
    fn looked_again(&self, block: &crate::ssa::Block, store: &Node) -> bool {
        let size = self.node(store.ins[1]).size;
        let place = |n: &Node| {
            let x = self.node(n.ins[0]);
            match (&x.kind, x.ins.get(1).and_then(|c| self.s.constant(*c))) {
                (Kind::Op(OpCode::Int(IntOp::Add)), Some(c)) => (self.s.resolve(x.ins[0]), c),
                _ => (self.s.resolve(n.ins[0]), 0),
            }
        };
        let loads = |after: bool| -> HashSet<(Id, u64)> {
            let all = block.effects.iter().map(|e| &self.s.nodes[*e as usize]);
            all.filter(|n| n.kind == Kind::Load && n.size == size && (n.at > store.at) == after).map(place).collect()
        };
        !loads(false).is_disjoint(&loads(true))
    }

    /// Of a call that gives a long number whose halves are each put somewhere by themselves, the half
    /// that isn't this.
    fn other_half(&self, id: Id) -> Option<Id> {
        let n = self.node(id);
        let Kind::Call(c) = &self.node(*n.ins.first()?).kind else { return None };
        if !self.p.visual || self.p.object || c.proto.gives != Gives::Long {
            return None;
        }
        let half = |k: &usize| self.live[*k] && matches!(self.s.nodes[*k].kind, Kind::Gave(_)) && self.s.nodes[*k].ins == n.ins && *k as Id != id;
        let other = (0..self.s.nodes.len()).find(half)?;
        let stored = |k: usize| self.users[k].iter().any(|u| matches!(u, User::Node(s) if self.node(*s).kind == Kind::Store));
        (stored(other) && stored(id as usize)).then_some(other as Id)
    }

    fn long(&self, eax: Id, edx: Id) -> Expr {
        let (lo, hi) = (self.node(eax), self.node(edx));
        if lo.size == 8 {
            return self.value(eax);
        }
        if let (Kind::Gave(_), Kind::Gave(_)) = (&lo.kind, &hi.kind)
            && lo.ins == hi.ins
        {
            return self.value(eax);
        }
        if hi.kind == Kind::Const(0) {
            return self.unsigned(self.value(eax));
        }
        let hi = Expr::cast(Ty::Int(8, true), self.value(edx));
        if let Some(whole) = halves(&self.value(edx), &self.value(eax)) {
            return whole;
        }
        Expr::bin(Bin::Or, Expr::bin(Bin::Shl, hi, Expr::num(32)), self.unsigned(self.value(eax)))
    }

    /// Whether a variable set on the way from `b` to `to` still matters another way.
    fn needed(&self, v: Var, b: usize, to: usize) -> bool {
        // One that goes on in the same variable isn't set again on its way.
        let stays = |s: &usize| {
            let next = &self.s.blocks[*s];
            let Some(k) = next.preds.iter().position(|p| *p == b) else { return false };
            next.phis.iter().map(|p| (*p as usize, &self.s.nodes[*p as usize])).any(|(p, n)| {
                let extra = n.ins.len() - next.preds.len().min(n.ins.len());
                self.live[p] && self.named[p] == Some(v) && n.ins.get(k + extra).is_some_and(|i| self.named[*i as usize] == Some(v))
            })
        };
        if self.s.blocks[b].succs.iter().any(|s| *s != to && stays(s)) {
            return true;
        }
        self.named.iter().enumerate().any(|(id, n)| {
            *n == Some(v) && self.live[id] && {
                let l = self.life(id as Id);
                self.points.get(&(id as Id)).is_some_and(|p| p.contains(&(b as u32, LAST)))
                    || self.s.blocks[b].succs.iter().any(|s| *s != to && l.into.contains(&(*s as u32)))
            }
        })
    }

    /// Whether something puts a value's bits together with others.
    fn in_bits(&self, n: &Node) -> bool {
        let bits = |x: &Node| matches!(x.kind, Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Or | BoolOp::Xor))));
        self.s.nodes.iter().any(|x| bits(x) && x.ins.iter().any(|i| std::ptr::eq(self.node(*i), n)))
    }

    fn fill(&self, n: &Node) -> Stmt {
        // `memset` takes the byte that's repeated.
        let v = match self.arg(n, 1) {
            Expr::Num(v, _) => Expr::num(v & 0xff),
            e => e,
        };
        let args = vec![self.arg(n, 0), v, self.arg(n, 2)];
        Stmt::Do(Expr::Call(Box::new(Call { who: Who::Named("memset"), args, gives: Ty::Void, varargs: false, returns: true, addr: n.addr })))
    }

    fn arguments(&mut self, proto: &Proto) -> Vec<(Ty, Option<Var>)> {
        let mut out = Vec::new();
        if let Some(k) = proto.rest
            && let Some(o) = self.objects.iter().find(|o| o.0 == k)
        {
            self.vars[o.2].role = Role::Rest;
        }
        for a in &proto.params {
            let home = self.homes.iter().find(|h| h.1 == a.slot).map(|h| h.2);
            // With the register read by itself and never put there, what's in its place is a variable.
            let other = self.p.wide && self.params.contains_key(&a.slot);
            let object = home.or_else(|| self.objects.iter().find(|o| o.0 == a.slot && !other).map(|o| o.2));
            let ty = match home {
                Some(v) => self.vars[v].ty,
                None if a.fraction => Ty::Float(a.size),
                None => Ty::Int(a.size, true),
            };
            if let Some(v) = object {
                self.vars[v].role = Role::Param(out.len() as u32);
                if a.fraction {
                    self.vars[v].ty = ty;
                }
            }
            let v = object.or_else(|| self.params.get(&a.slot).copied());
            if let Some(v) = object.filter(|_| self.p.wide) {
                self.vars[v].ty = ty;
            }
            let n = out.len();
            out.push(match self.argument(v, n) {
                (_, None) => (ty, None),
                (_, v) if object.is_some() => (ty, v),
                known => known,
            });
        }
        if proto.convention == Convention::Fast {
            for r in [self.s.regs.ecx, self.s.regs.edx].into_iter().take(if proto.edx { 2 } else { 1 }) {
                let v = self.params.get(&-(r as i32)).copied();
                out.push(self.argument(v, out.len()));
            }
        }
        for r in self.chosen.clone() {
            let v = self.params.get(&-(r as i32)).copied();
            out.push(self.argument(v, out.len()));
        }
        let mut n = 0;
        while n < proto.stack {
            let k = 4 + 4 * n as i32;
            if let Some((_, _, v)) = self.objects.iter().find(|(a, _, _)| *a == k) {
                let v = *v;
                self.vars[v].role = Role::Param(out.len() as u32);
                out.push((INT, Some(v)));
                n += if self.p.kept && self.objects.iter().any(|(a, b, _)| *a == k && b - a == 8) { 2 } else { 1 };
                continue;
            }
            let v = self.params.get(&k).copied();
            let a = self.argument(v, out.len());
            n += if a.0.size() == 8 { 2 } else { 1 };
            out.push(a);
        }
        out
    }

    /// The objects a function's states look after that have a place in the source.
    fn things(&self, guard: Option<&Guard>) -> BTreeMap<usize, Thing> {
        let mut out = BTreeMap::new();
        for (k, (_, a)) in guard.map_or(&[][..], |g| &g.states).iter().enumerate() {
            let Some(Act::Destroy(place, by)) = a else { continue };
            let at = match place {
                Place::Stack(j) => self.objects.iter().find(|o| o.0 == *j).map(|o| if *j >= 4 { Where::Param(o.2) } else { Where::Local(o.2) }),
                place => part_of_this(self.s, *place).map(Where::Member),
            };
            if let Some(at) = at {
                out.insert(k, Thing { at, by: *by, code: None, inline: false, many: None });
            }
        }
        out
    }

    fn argument(&mut self, v: Option<Var>, k: usize) -> (Ty, Option<Var>) {
        match v {
            Some(v) => {
                self.vars[v].role = Role::Param(k as u32);
                (self.vars[v].ty, Some(v))
            }
            None => (INT, None),
        }
    }
}

#[derive(Debug, Clone)]
struct Life {
    def: Point,
    /// The last place it matters in each block.
    last: HashMap<u32, u32>,
    into: HashSet<u32>,
    /// An argument that only a loop the function starts with takes over: it's gone once that has it.
    handed: bool,
}

impl Life {
    /// Whether the value still matters after `at`.
    fn holds(&self, at: Point) -> bool {
        let Some(last) = self.last.get(&at.0) else { return false };
        if self.into.contains(&at.0) {
            return *last > at.1;
        }
        at.0 == self.def.0 && self.def.1 <= at.1 && *last > at.1
    }
}

/// Put sets that happen together into an order in which none spoils another.
/// With `vars`, one value of several that go round is kept in a variable of its own.
fn one_at_a_time(mut sets: Vec<(Var, Expr)>, mut vars: Option<&mut Vec<Slot>>) -> Vec<(Var, Expr)> {
    let mut out = Vec::new();
    let uses = |v: Var, e: &Expr| {
        let mut found = false;
        e.each(&mut |x| found |= *x == Expr::Var(v));
        found
    };
    while !sets.is_empty() {
        let free = (0..sets.len()).find(|k| sets.iter().enumerate().all(|(j, (_, e))| j == *k || !uses(sets[*k].0, e)));
        if let (None, Some(vars)) = (free, vars.as_deref_mut()) {
            let (old, kept) = (sets[0].0, vars.len());
            vars.push(Slot { role: Role::Local, ty: vars[old].ty });
            out.push((kept, Expr::Var(old)));
            for (_, e) in sets.iter_mut().skip(1) {
                e.each_mut(&mut |x| {
                    if *x == Expr::Var(old) {
                        *x = Expr::Var(kept);
                    }
                });
            }
        }
        out.push(sets.remove(free.unwrap_or(0)));
    }
    out
}

/// An address with a number added, folded into what's there.
/// Two halves next to each other in memory, as the one number they are.
fn halves(high: &Expr, low: &Expr) -> Option<Expr> {
    match (high, low) {
        (Expr::At(Ty::Int(4, _), h), Expr::At(Ty::Int(4, _), l)) if **h == add((**l).clone(), 4) => Some(Expr::At(Ty::Int(8, true), l.clone())),
        _ => None,
    }
}

pub fn add(e: Expr, c: i64) -> Expr {
    if c == 0 {
        return e;
    }
    match e {
        Expr::Num(v, t) => Expr::Num(i64::from((v + c) as i32), t),
        Expr::Local(v, k) => Expr::Local(v, k + c as i32),
        Expr::Bin(Bin::Add, a, b) if matches!(*b, Expr::Num(..)) => {
            let Expr::Num(v, _) = *b else { return *a };
            add(*a, i64::from((v + c) as i32))
        }
        Expr::Bin(Bin::Sub, a, b) if matches!(*b, Expr::Num(..)) => {
            let Expr::Num(v, _) = *b else { return *a };
            add(*a, i64::from((c - v) as i32))
        }
        e if c < 0 => Expr::bin(Bin::Sub, e, Expr::num(-c)),
        e => Expr::bin(Bin::Add, e, Expr::num(c)),
    }
}

/// An expression with its numbers as they are without a sign, in so many bytes.
fn without(e: Expr, size: u32) -> Expr {
    match e {
        Expr::Num(v, t) => Expr::Num(v & ((1 << (8 * size)) - 1), t),
        Expr::Bin(o, x, m) => Expr::Bin(o, Box::new(without(*x, size)), Box::new(without(*m, size))),
        e => e,
    }
}

/// The fraction that bits are.
fn fraction(bits: u64, size: u32) -> Option<f64> {
    let v = if size == 4 { f64::from(f32::from_bits(bits as u32)) } else { f64::from_bits(bits) };
    v.is_finite().then_some(v)
}

/// Whether a kind is always a variable.
pub fn always_kept(kind: &Kind) -> bool {
    is_named(kind)
}

fn calls(s: &Stmt) -> bool {
    let mut found = false;
    crate::tree::each_expr(std::slice::from_ref(s), &mut |e| found |= matches!(e, Expr::Call(_) | Expr::Made(..)));
    found
}

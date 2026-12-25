//! From machine code to linked values for any processor, going by its P-code and the calling
//! convention ([`crate::abi`]) alone. It gives what [`crate::ssa`] gives for 32-bit Visual C++
//! code, which knows that compiler's stack and helpers and so stays apart.
//!
//! The registers arguments come in are read as argument slots: the later stages then see every
//! convention as one that passes arguments in order.

use crate::abi::Abi;
use crate::field::Order;
use crate::flow::{Code, Go, Strings, blocks};
use crate::image::Image;
use crate::known::{self, Known, What};
use crate::pcode::{BoolOp, IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode, evaluate};
use crate::program::{Function, Program};
use crate::shape::{Gives, Param, Proto, Target};
use crate::ssa::{Callee, End, Id, Kind, Loc, Node, Regs, Ssa, Text};
use crate::weave::Weave;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// Where the slots of arguments that come in registers start, out of the way of the stack's.
const ARGUMENTS: i32 = 0x10_0000;
/// No register is here.
const NOWHERE: u32 = u32::MAX - 0xff;
/// The most entries a jump table is read for.
const MOST: u32 = 1024;

/// A register's place and size.
type Reg = (u32, u32);

/// A convention with its registers looked up.
#[derive(Debug, Clone)]
pub struct Front {
    pub abi: &'static Abi,
    ints: Vec<Reg>,
    floats: Vec<Reg>,
    kept: Vec<Reg>,
    small: Vec<Reg>,
    sp: Reg,
    result: Reg,
    upper: Option<Reg>,
    float: Option<Reg>,
    link: Option<Reg>,
    zero: Option<Reg>,
    variadic: Option<Reg>,
    /// What the small-data register holds.
    gp: u32,
    big: bool,
    /// Every variable has its place on the stack, and is read there each time.
    pub memory: bool,
    pub places: Places,
    /// A function that gives nothing back has an instruction that does nothing before it ends.
    pub nops: bool,
}

/// Where a compiler puts variables that have places on the stack, as they're declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Places {
    /// From the highest to the lowest.
    Down,
    /// From the lowest to the highest.
    Up,
    /// Up, and then those whose address is used, down.
    Split,
}

/// What building one function told.
#[derive(Debug, Clone)]
pub struct Built {
    pub ssa: Ssa,
    /// Something in it couldn't be read: the reason.
    pub odd: Option<String>,
    /// What it gives back, as far as its own code says.
    pub gives: Gives,
    /// Blocks that end by going on in another function.
    tails: BTreeSet<usize>,
    /// Blocks whose last change of the result's register only put another's value there.
    copied: BTreeSet<usize>,
    /// What each call of a function by its address seems to pass it.
    sites: Vec<Site>,
    /// Functions of the program that it's plain the compiler looked at before it wrote calls of them.
    pub known: BTreeSet<u32>,
    /// Whether each block with a way back has an instruction that does nothing in it.
    last: BTreeMap<usize, bool>,
    /// Each way back: where, to what, the stack pointer after it, and the registers callers count on.
    ends: Vec<Way>,
    /// Jumps written as something else, found and read as what they are.
    pub undone: BTreeSet<u32>,
    /// What's wrong for a function with the ways back, as compilers make them.
    pub odd_ends: Vec<(u32, &'static str)>,
    /// The code as it was followed.
    pub code: Code,
}

/// What a register an argument could be in holds at a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    /// Nothing: a call before this one spoilt it.
    Lost,
    /// What it held when the function was entered.
    Kept,
    /// A value of so many bytes that's used for something else too.
    Used(u32),
    /// One that's there only for the call.
    Passed(u32),
}

/// A call, and what's in the registers and on the stack for it.
#[derive(Debug, Clone)]
struct Site {
    target: Option<u32>,
    call: Id,
    ints: Vec<Seen>,
    floats: Vec<Seen>,
    /// Arguments on the stack, if all the registers are taken.
    stack: Vec<Param>,
    /// How many whole numbers it takes at least.
    least: usize,
    /// How many registers for fractions the call says it uses, to one that takes any number of arguments.
    reals: Option<usize>,
    open: bool,
}

/// Whether calls of one function pass it different numbers of arguments: one has something where
/// another has nothing left.
fn torn(sites: &[Site]) -> bool {
    let differs = |of: &dyn Fn(&Site) -> &Vec<Seen>| {
        let most = sites.iter().filter_map(|s| of(s).iter().position(|x| *x == Seen::Lost)).min().unwrap_or(usize::MAX);
        sites.iter().any(|s| of(s).iter().skip(most).any(|x| matches!(x, Seen::Passed(_))))
    };
    let stack = |s: &Site| s.stack.len();
    differs(&|s| &s.ints) || sites.iter().map(stack).min() != sites.iter().map(stack).max()
}

/// How many arguments of each kind the calls of one function agree on, and how wide they are.
/// `outside`: nothing else says what it takes.
fn agreed(sites: &[&Site], shared: bool, outside: bool) -> (Vec<Param>, Vec<Param>) {
    let one = |lists: &[Vec<Seen>], float: bool| -> Vec<Param> {
        let all = |k: usize| lists.iter().filter_map(move |l| l.get(k).copied());
        let n = lists.iter().map(Vec::len).max().unwrap_or(0);
        let most = lists.iter().map(|l| l.iter().position(|x| *x == Seen::Lost).unwrap_or(n)).min().unwrap_or(0);
        // What the function itself doesn't read is only an argument if every call has one.
        let passed = |k: usize| all(k).any(|x| matches!(x, Seen::Passed(_))) && (outside || all(k).all(|x| matches!(x, Seen::Passed(_) | Seen::Kept)));
        let mut least = (0..most).rev().find(|k| passed(*k)).map_or(0, |k| k + 1);
        // One used for something else as well is an argument when every call has it.
        let every = |k: usize| all(k).any(|x| matches!(x, Seen::Used(_))) && all(k).all(|x| x != Seen::Lost);
        let alone = lists.len() == 1 && least > 0;
        while !float && outside && !alone && least < most && every(least) {
            least += 1;
        }
        let size = |k: usize| all(k).map(|x| if let Seen::Passed(n) | Seen::Used(n) = x { n } else { 0 }).max().unwrap_or(0);
        (0..least).map(|k| Param { slot: k as i32, size: size(k), float }).collect()
    };
    let lists = |of: &dyn Fn(&Site) -> Vec<Seen>| sites.iter().map(|s| of(s)).collect::<Vec<_>>();
    if !shared {
        return (one(&lists(&|s| s.ints.clone()), false), one(&lists(&|s| s.floats.clone()), true));
    }
    // A place has one or the other: the one that's there for the call.
    let both = |s: &Site| s.ints.iter().enumerate().map(|(k, i)| s.floats.get(k).map_or(*i, |f| *i.max(f))).collect::<Vec<_>>();
    let real = |k: usize| {
        sites.iter().any(|s| matches!(s.floats.get(k), Some(Seen::Passed(_)))) && !sites.iter().any(|s| matches!(s.ints.get(k), Some(Seen::Passed(_))))
    };
    let mut out = one(&lists(&both), false);
    for (k, p) in out.iter_mut().enumerate() {
        p.float = real(k);
        let of = |s: &&Site| if p.float { s.floats.get(k).copied() } else { s.ints.get(k).copied() };
        p.size = sites.iter().filter_map(of).map(|x| if let Seen::Passed(n) | Seen::Used(n) = x { n } else { 0 }).max().unwrap_or(0);
    }
    (out, Vec::new())
}

#[derive(Debug, Clone)]
struct Way {
    at: u32,
    to: Id,
    stack: Id,
    kept: Vec<(u32, Id)>,
}

fn inside(x: &Reg, r: u32) -> bool {
    x.0 <= r && r < x.0 + x.1
}

impl Front {
    pub fn new(abi: &'static Abi, lifter: &Lifter, gp: u32) -> Option<Self> {
        let get = |n: &str| lifter.register(n).map(|v| (v.offset as u32, v.size));
        let all = |l: &[&str]| l.iter().filter_map(|n| get(n)).collect::<Vec<_>>();
        Some(Self {
            abi,
            ints: all(abi.ints),
            floats: all(abi.floats),
            kept: all(abi.kept),
            small: all(abi.small),
            sp: get(lifter.processor.stack)?,
            result: get(abi.result)?,
            upper: abi.upper.and_then(get),
            float: abi.float.and_then(get),
            link: abi.link.and_then(get),
            zero: abi.zero.and_then(get),
            variadic: abi.variadic.and_then(get),
            gp,
            big: lifter.processor.big_endian,
            memory: false,
            places: Places::Down,
            nops: false,
        })
    }

    /// The stack pointer's value at the entry, so that the first argument on the stack is past
    /// everything of the function's own.
    fn base(&self) -> i32 {
        if self.abi.first >= 4 { 0 } else { 4 }
    }

    /// The slot of the n-th register for whole numbers, or for fractions.
    fn slot(&self, n: usize, float: bool) -> i32 {
        let n = n as i32;
        match (float, self.abi.homes) {
            (true, _) => ARGUMENTS + 0x1000 + 8 * n,
            (false, true) => self.base() + self.abi.first + n * self.abi.word as i32,
            (false, false) => ARGUMENTS + 8 * n,
        }
    }

    /// Which argument a register is.
    fn argument(&self, r: u32) -> Option<(usize, bool)> {
        let find = |l: &[Reg]| l.iter().position(|x| inside(x, r));
        find(&self.ints).map(|n| (n, false)).or_else(|| find(&self.floats).map(|n| (n, true)))
    }

    /// The first argument on the stack that no register has.
    fn past(&self) -> i32 {
        self.base() + self.abi.first + if self.abi.homes { self.ints.len() as i32 * self.abi.word as i32 } else { 0 }
    }

    /// Whether a call may change a register.
    fn lost(&self, r: u32) -> bool {
        !(self.kept.iter().chain(&self.small).chain(&self.zero).any(|x| inside(x, r)) || inside(&self.sp, r))
    }

    /// Each register as wide as the widest thing done with it, so that a number of eight bytes in
    /// two registers is one value, and one of four in a wider register is no wider.
    fn registers(&self, c: &Code) -> BTreeMap<u32, u32> {
        // What a call gives may be handed on without a look at it.
        let mut spans: Vec<Reg> = vec![self.sp, self.result];
        spans.extend(self.float);
        // Nor may what it's passed: what was there before goes on to it.
        if c.ops.iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Branch)) {
            spans.extend(self.ints.iter().chain(&self.floats));
        }
        for o in &c.ops {
            spans.extend(o.ins.iter().chain(&o.out).filter(|v| v.space == Space::Register).map(|v| (v.offset as u32, v.size)));
        }
        for s in c.strings.values() {
            let w = self.abi.word;
            spans.extend([(7 * w, w), (6 * w, w)].iter().take(if s.copy { 2 } else { 1 }));
            spans.extend(s.repeated.then_some((w, w)));
            spans.extend((!s.copy).then_some((0, w)));
        }
        spans.sort_unstable();
        let mut out: BTreeMap<u32, u32> = BTreeMap::new();
        for (a, n) in spans {
            match out.iter_mut().next_back().filter(|(b, m)| a < **b + **m) {
                Some((b, m)) => *m = (*m).max(a + n - *b),
                None => _ = out.insert(a, n),
            }
        }
        out
    }

    /// Build a function's linked P-code.
    pub fn build(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, lifter: &Lifter) -> Option<Built> {
        // A jump through a table says where it goes only once its address is worked out.
        let (mut tables, mut undone) = (BTreeMap::new(), BTreeSet::new());
        loop {
            let code = Code::read(&p.image, f, &tables, &p.never, lifter)?;
            let mut out = self.link(p, f, protos, &code)?;
            let mut more = false;
            for (b, (r, g)) in code.blocks.iter().enumerate() {
                if matches!(g, Go::Out(None))
                    && let Some(c) = out.ssa.blocks[b].effects.last()
                    && let Some(to) = out.ssa.node(*c).ins.first()
                    && let Some(t) = entries(&out.ssa, *to, b, &p.image, f, !self.abi.odd)
                {
                    more |= tables.insert(code.ops[r.end - 1].addr as u32, t).is_none();
                }
            }
            // One to a place that's known is a plain jump, hidden.
            // What a table that never changes holds is known too.
            let known = |v: Id| value_at(&out.ssa, v, Id::MAX, 0, &p.image, 0).map(|a| a as u32 & !self.abi.odd);
            let hidden = out.ends.iter().filter_map(|w| Some((w.at, known(w.to)?))).collect::<Vec<_>>();
            for (at, to) in hidden.into_iter().filter(|(_, t)| *t >= f.entry && *t < f.end) {
                if tables.insert(at, vec![to]).is_none() {
                    undone.insert(at);
                    more = true;
                }
            }
            if !more {
                out.odd_ends = self.odd_ends(&out);
                out.undone = undone;
                out.code = code;
                self.name_arguments(&mut out.ssa);
                crate::reals::signs(&mut out.ssa, &p.image);
                crate::reals::unordered(&mut out.ssa);
                crate::copies::split(&mut out.ssa, &p.image);
                crate::idioms::read(&mut out.ssa);
                crate::cases::find(&mut out.ssa, self.memory);
                out.gives = self.gives_back(&out, protos);
                let known = protos.get(&f.entry).map_or(Gives::Nothing, |p| p.gives);
                self.keep_result(&mut out.ssa, wider(out.gives, known));
                crate::copies::join(&mut out.ssa);
                crate::narrow::narrow(&mut out.ssa);
                self.pointed(&mut out.ssa);
                if let Some(a) = crate::reals::wide(&out.ssa) {
                    out.odd = out.odd.or_else(|| Some(format!("a value of more than eight bytes at {a:x}")));
                }
                if self.memory {
                    self.declared(&mut out.ssa);
                }
                return Some(out);
            }
        }
    }

    /// Put the variables on the stack in the order they'd be declared in to get their places.
    fn declared(&self, s: &mut Ssa) {
        if self.places == Places::Up {
            return;
        }
        let mut used: BTreeSet<i32> = BTreeSet::new();
        for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| s.moved[*k] == *k as Id) {
            for (k, i) in n.ins.iter().enumerate() {
                if let Kind::Stack(o) = s.node(*i).kind
                    && !(k == 0 && matches!(n.kind, Kind::Load | Kind::Store))
                {
                    used.insert(o);
                }
            }
        }
        let (mut given, mut plain): (Vec<(i32, i32)>, Vec<(i32, i32)>) = s.objects.iter().copied().partition(|o| self.places == Places::Split && used.range(o.0..o.1).next().is_some());
        if self.places == Places::Down {
            plain.reverse();
        }
        given.reverse();
        plain.extend(given);
        s.objects = plain;
    }

    /// Ways back that leave the stack or a register as no compiler does.
    fn odd_ends(&self, b: &Built) -> Vec<(u32, &'static str)> {
        let mut out = Vec::new();
        for w in &b.ends {
            if let Kind::Stack(k) = b.ssa.node(w.stack).kind {
                let past = k - self.base() - self.abi.pushes;
                if past < 0 || past % 4 != 0 || self.abi.pushes == 0 && past != 0 {
                    out.push((w.at, "the stack isn't as it was"));
                }
            }
            // Where the stack isn't known, neither is what's taken back from it.
            let known = matches!(b.ssa.node(w.stack).kind, Kind::Stack(_));
            let lost = |(r, v): &(u32, Id)| match b.ssa.node(*v).kind {
                Kind::Const(_) | Kind::Op(_) => true,
                Kind::Entry(Loc::Reg(e)) => e != *r,
                _ => false,
            };
            if known && w.kept.iter().any(lost) {
                out.push((w.at, "a register callers count on isn't as it was"));
            }
        }
        out
    }

    fn link(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, code: &Code) -> Option<Built> {
        let widths = Rc::new(self.registers(code));
        let blocks = blocks(code);
        let regs = Regs {
            eax: whole(&widths, self.result).0,
            edx: self.upper.map_or(NOWHERE, |r| whole(&widths, r).0),
            st0: self.float.map_or(NOWHERE + 1, |r| whole(&widths, r).0),
            esp: self.sp.0,
            ecx: NOWHERE + 2,
            ebx: NOWHERE + 3,
            esi: NOWHERE + 4,
            edi: NOWHERE + 5,
            ebp: NOWHERE + 6,
            fs: NOWHERE + 7,
            status: NOWHERE + 8,
        };
        let (mut objects, mut wide): (Vec<(i32, i32)>, BTreeSet<i32>) = (Vec::new(), BTreeSet::new());
        // Registers that can't be taken to hold the same place on the stack all round a loop.
        let mut doubt: BTreeSet<u32> = BTreeSet::new();
        for round in 0..8 {
            let s = Ssa {
                entry: f.entry,
                nodes: Vec::new(),
                blocks: blocks.clone(),
                code: Vec::new(),
                objects: objects.clone(),
                at_end: vec![HashMap::new(); blocks.len()],
                regs,
                guarded: false,
                zeroed: BTreeSet::new(),
                kept: BTreeMap::new(),
                moved: Vec::new(),
                real: BTreeSet::new(),
                differences: BTreeSet::new(),
                whole: BTreeSet::new(),
            };
            let (w, word, sp) = (Rc::clone(&widths), self.abi.word, self.base());
            let width = move |_: &Regs, r: u32| w.get(&r).copied().unwrap_or(word);
            let mut weave = Weave::new(s, wide.clone(), Box::new(width));
            weave.base = sp;
            let mut b = Build {
                front: self,
                image: &p.image,
                spoils: &p.spoils,
                protos,
                widths: &widths,
                weave,
                temps: vec![HashMap::new(); blocks.len()],
                touched: BTreeMap::new(),
                looked_at: BTreeSet::new(),
                stored: BTreeSet::new(),
                saves: BTreeSet::new(),
                fresh: BTreeMap::new(),
                outgoing: BTreeSet::new(),
                odd: None,
                goes: false,
                tails: BTreeSet::new(),
                copied: BTreeSet::new(),
                plain: vec![BTreeSet::new(); blocks.len()],
                stale: vec![BTreeMap::new(); blocks.len()],
                known: BTreeSet::new(),
                sites: Vec::new(),
                given: HashMap::new(),
                ends: Vec::new(),
                doubt: doubt.clone(),
                taken: Vec::new(),
            };
            for k in b.weave.order() {
                b.weave.try_seal();
                b.weave.here = k;
                b.block(k, code);
                b.weave.filled[k] = true;
            }
            b.weave.try_seal();
            b.arguments();
            b.weave.s.settle();
            let wrong = b.wrong();
            if !wrong.is_empty() {
                doubt.extend(wrong);
                continue;
            }
            let next = b.extents();
            let more: BTreeSet<i32> = b.touched.iter().filter(|(_, n)| **n == 8).map(|(k, _)| *k).collect();
            if round >= 5 || (next == objects && more == wide) {
                return Some(Built {
                    ssa: b.weave.s,
                    odd: b.odd,
                    gives: Gives::Nothing,
                    tails: b.tails,
                    copied: b.copied,
                    sites: b.sites,
                    known: b.known,
                    last: code
                        .blocks
                        .iter()
                        .enumerate()
                        .filter(|(_, x)| matches!(x.1, Go::Return))
                        .map(|(k, x)| (k, code.ops[x.0.clone()].iter().any(|o| p.image.from(o.addr as u32).is_some_and(|b| b[0] == 0x90))))
                        .collect(),
                    ends: b.ends,
                    undone: BTreeSet::new(),
                    odd_ends: Vec::new(),
                    code: Code::default(),
                });
            }
            objects = next;
            wide = more;
        }
        None
    }

    /// Read every register argument as its slot.
    fn name_arguments(&self, s: &mut Ssa) {
        for n in &mut s.nodes {
            if let Kind::Entry(Loc::Reg(r)) = n.kind
                && let Some((k, float)) = self.argument(r)
            {
                n.kind = Kind::Entry(Loc::Slot(self.slot(k, float)));
            }
        }
    }

    /// Leave at the ends only what's given back.
    fn keep_result(&self, s: &mut Ssa, gives: Gives) {
        let none = s.raw(Kind::Undef, Vec::new(), 4, s.entry, 0);
        for k in 0..s.blocks.len() {
            let End::Return { eax, edx, st0 } = s.blocks[k].end else { continue };
            let low = |s: &mut Ssa, v: Id, n: u32| if s.node(v).size > n { s.piece_of(v, 0, n, v) } else { v };
            let (eax, edx, st0) = match gives {
                Gives::Nothing => (none, none, none),
                Gives::Real(n) => (none, none, low(s, st0, n)),
                Gives::Int(n) => (low(s, eax, n), none, none),
                _ => (eax, edx, none),
            };
            s.blocks[k].end = End::Return { eax, edx, st0 };
        }
    }

    /// What a function's own code says it gives back: something it puts in the result's register
    /// that nothing else uses, or that it put there from another only for this.
    fn gives_back(&self, b: &Built, protos: &BTreeMap<u32, Proto>) -> Gives {
        let s = &b.ssa;
        let mut bare = s.clone();
        let zero = bare.number(0, 4, 0);
        let (mut whole, mut real) = (Vec::new(), Vec::new());
        for (k, x) in bare.blocks.iter_mut().enumerate() {
            if let End::Return { eax, st0, .. } = x.end {
                whole.push((eax, k));
                real.push((st0, k));
                x.end = End::Return { eax: zero, edx: zero, st0: zero };
            }
        }
        let live = bare.live();
        let look = |mut todo: Vec<(Id, usize)>, float: bool| -> Option<u32> {
            let (mut some, mut size, mut seen) = (false, 0, BTreeSet::new());
            // What's handed on from a function nobody knows is as wide as what's given elsewhere.
            let mut unsure = 0;
            while let Some((id, k)) = todo.pop() {
                let mut id = s.resolve(id);
                if !seen.insert(id) {
                    continue;
                }
                // The register for fractions is wider than any: it's what's low in it that counts.
                while let (true, Kind::Op(o @ (OpCode::Piece | OpCode::Int(IntOp::Extension(IntSign::Unsigned))))) = (float, &s.node(id).kind) {
                    id = s.resolve(s.node(id).ins[usize::from(*o == OpCode::Piece)]);
                }
                let n = s.node(id);
                let fraction = matches!(n.kind, Kind::Op(OpCode::Float(_)) | Kind::Const(_) | Kind::Phi | Kind::Gave(_)) || s.real.contains(&id);
                if float && !fraction {
                    return None;
                }
                match &n.kind {
                    // A register that's as it was: nothing was given.
                    Kind::Undef => return None,
                    // Only a register that arguments come in may still have one there.
                    Kind::Entry(Loc::Slot(_)) if !float && self.argument(self.result.0).is_none() && (seen.len() > 1 || b.copied.contains(&k)) => {
                        some = true;
                        size = size.max(n.size);
                    }
                    Kind::Entry(_) if !b.copied.contains(&k) => return None,
                    // Only its lowest part was set: a number of one or two bytes.
                    Kind::Op(OpCode::Piece) if !float && self.rest(s, n.ins[0]) => {
                        let low = s.resolve(n.ins[1]);
                        size = size.max(s.node(low).size);
                        some |= matches!(s.node(low).kind, Kind::Const(_)) || !live[low as usize] || b.copied.contains(&k);
                        continue;
                    }
                    Kind::Phi => {
                        todo.extend(n.ins.iter().copied().zip(s.blocks[n.block as usize].preds.iter().copied()));
                        continue;
                    }
                    Kind::Gave(_) => {
                        let Kind::Call(c) = &s.node(n.ins[0]).kind else { return None };
                        // A copy's result is where it went, which its caller knew.
                        if c.proto.name.as_deref().is_some_and(known::ignored) {
                            return None;
                        }
                        let known = if let Target::Direct(t) = c.target { protos.get(&t).filter(|p| !p.open) } else { None };
                        size = size.max(match known.map(|p| p.gives) {
                            None if !float => {
                                unsure = n.size.min(self.abi.word);
                                0
                            }
                            None => n.size.min(8),
                            Some(Gives::Int(m)) if !float => m,
                            Some(Gives::Real(m)) if float => m,
                            Some(Gives::Long) if !float => self.abi.word,
                            Some(_) => return None,
                        });
                        some |= b.tails.contains(&k) || b.copied.contains(&k) || self.nops && b.last.get(&k) == Some(&false);
                        continue;
                    }
                    // Nothing could be an address or a number of any size.
                    Kind::Const(0) => some = true,
                    Kind::Const(c) => {
                        some = true;
                        size = size.max(if n.size > 4 && *c >> 32 != 0 { 8 } else { 4 });
                    }
                    // Clearing the upper half comes with any change of the lower one.
                    Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => {
                        let low = s.node(n.ins[0]);
                        // The upper half is cleared; what's above a byte or two below it was there before.
                        if low.kind == Kind::Op(OpCode::Piece) {
                            todo.push((n.ins[0], k));
                            continue;
                        }
                        size = size.max(low.size.max(4));
                        let x = s.resolve(n.ins[0]);
                        some |= !matches!(s.node(x).kind, Kind::Entry(_)) && !live[x as usize] && !in_part(s, &live, x) || b.copied.contains(&k);
                        continue;
                    }
                    _ => size = size.max(n.size),
                }
                some |= !live[id as usize] && !in_part(s, &live, id) || b.copied.contains(&k);
            }
            some.then_some(if size == 0 { unsure.max(4) } else { size })
        };
        let int = look(whole, false);
        if let Some(n) = int {
            return Gives::Int(n.min(self.abi.word));
        }
        if s.regs.st0 >= NOWHERE {
            return Gives::Nothing;
        }
        look(real, true).map_or(Gives::Nothing, |n| Gives::Real(n.clamp(4, 8)))
    }

    /// Whether a value is only what's left above a part of a register that was set.
    fn rest(&self, s: &Ssa, id: Id) -> bool {
        let n = s.node(id);
        match n.kind {
            Kind::Undef | Kind::Entry(Loc::Reg(_)) => true,
            Kind::Op(OpCode::Subpiece) => s.constant(n.ins[1]).is_some_and(|k| k > 0),
            // Cleared, or a comparison's: a number of four bytes is set with one that clears it.
            Kind::Const(0) => n.size == 7,
            _ => false,
        }
    }

    /// What a call through a pointer gives is as much as is used of it.
    fn pointed(&self, s: &mut Ssa) {
        for (id, gives, _) in used(s) {
            if let Kind::Call(c) = &mut s.nodes[id as usize].kind
                && c.target == Target::Pointer
            {
                c.proto.gives = wider(c.proto.gives, gives);
            }
        }
    }

    /// What a function reads that its caller must have put there, in order.
    fn takes(&self, s: &Ssa) -> Vec<Param> {
        let live = s.live();
        let mut sizes: BTreeMap<i32, u32> = BTreeMap::new();
        for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
            if let Kind::Entry(Loc::Slot(k)) = n.kind
                && k >= 4
            {
                let e = sizes.entry(k).or_default();
                *e = (*e).max(n.size);
            }
        }
        for (a, _) in s.objects.iter().filter(|(a, _)| *a >= 4) {
            sizes.entry(*a).or_insert(self.abi.word);
        }
        let word = self.abi.word;
        let mut out = Vec::new();
        let ints: Vec<i32> = (0..self.ints.len()).map(|n| self.slot(n, false)).collect();
        let floats: Vec<i32> = (0..self.floats.len()).map(|n| self.slot(n, true)).collect();
        let last = |l: &[i32]| l.iter().rposition(|k| sizes.contains_key(k)).map_or(0, |n| n + 1);
        let mut n = 0;
        while n < last(&ints) {
            let size = sizes.get(&ints[n]).copied().unwrap_or(word);
            out.push(Param { slot: ints[n], size, float: false });
            n += if size > word { 2 } else { 1 };
        }
        for (n, k) in floats.iter().take(last(&floats)).enumerate() {
            let a = Param { slot: *k, size: sizes.get(k).copied().unwrap_or(4).min(8), float: true };
            // Where an argument has one register or the other, only one of them counts.
            match out.get_mut(n).filter(|_| self.abi.shared) {
                Some(o) if sizes.contains_key(k) => *o = a,
                Some(_) => {}
                None => out.push(a),
            }
        }
        let mut at = self.past();
        for (k, size) in sizes.range(at..ARGUMENTS) {
            // Ones it never looks at still take their room.
            while at < *k {
                out.push(Param { slot: at, size: word, float: false });
                at += word as i32;
            }
            out.push(Param { slot: *k, size: *size, float: false });
            at = k + (*size).max(word) as i32;
        }
        out
    }

    /// What every function takes and gives, worked out from what each reads before it writes and
    /// what its callers use.
    pub fn protos(&self, p: &Program, known: &BTreeMap<u32, Proto>, lifter: &Lifter) -> BTreeMap<u32, Proto> {
        let mut out = known.clone();
        for e in p.functions.keys() {
            out.entry(*e).or_insert_with(|| Proto { returns: !p.never.contains(e), sure: true, ..Proto::default() });
        }
        for e in p.names.keys() {
            out.entry(*e).or_insert_with(|| Proto { returns: !p.never.contains(e), open: true, ..Proto::default() });
        }
        // What can't be read has only its callers to say what it takes.
        let mut unread: BTreeSet<u32> = p.names.keys().filter(|e| out.get(e).is_some_and(|p| p.name.is_none())).copied().collect();
        for _ in 0..5 {
            let before = out.clone();
            let mut gives: BTreeMap<u32, Gives> = BTreeMap::new();
            let mut handed: BTreeMap<u32, Gives> = BTreeMap::new();
            let mut sites: BTreeMap<u32, Vec<Site>> = BTreeMap::new();
            for (e, f) in &p.functions {
                let Some(b) = self.build(p, f, &before, lifter) else {
                    unread.insert(*e);
                    continue;
                };
                for (t, g, sure) in taken(&b.ssa) {
                    let x = if sure { &mut gives } else { &mut handed }.entry(t).or_default();
                    *x = wider(*x, g);
                }
                let x = gives.entry(*e).or_default();
                *x = wider(*x, b.gives);
                if let Some(pr) = out.get_mut(e) {
                    pr.params = self.takes(&b.ssa);
                }
                for s in b.sites {
                    if let Some(t) = s.target {
                        sites.entry(t).or_default().push(s);
                    }
                }
            }
            for (t, pr) in out.iter_mut().filter(|p| p.1.name.is_none()) {
                pr.gives = gives.get(t).or_else(|| handed.get(t)).copied().unwrap_or_default();
                let Some(l) = sites.get(t) else {
                    pr.open |= unread.contains(t);
                    continue;
                };
                // One that takes any number says so at each call.
                pr.varargs = unread.contains(t) && l.iter().all(|s| s.reals.is_some());
                pr.open = pr.varargs || unread.contains(t) && torn(l);
                if !pr.open {
                    let read = if unread.contains(t) { Vec::new() } else { std::mem::take(&mut pr.params) };
                    pr.params = self.settled(l, read, unread.contains(t));
                }
            }
            if out == before {
                break;
            }
        }
        out
    }

    /// What a function takes, from what it reads itself and what its callers put there for it.
    fn settled(&self, sites: &[Site], read: Vec<Param>, outside: bool) -> Vec<Param> {
        let all: Vec<&Site> = sites.iter().collect();
        let (ints, floats) = agreed(&all, self.abi.shared, outside);
        let own = |p: &Param| read.iter().find(|r| r.slot == p.slot).copied();
        let mut out = Vec::new();
        for (list, float) in [(&ints, false), (&floats, true)] {
            let regs = if float { self.floats.len() } else { self.ints.len() };
            let last = (0..regs).rev().find(|k| read.iter().any(|r| r.slot == self.slot(*k, float))).map_or(0, |k| k + 1);
            for k in 0..last.max(list.len()) {
                let p = list.get(k).copied().unwrap_or(Param { slot: 0, size: self.abi.word, float });
                let p = Param { slot: self.slot(k, p.float), size: if p.size == 0 { self.abi.word } else { p.size }, float: p.float };
                // Its own reading of an argument says more than what a caller had at hand.
                let swapped = Param { slot: self.slot(k, !p.float), ..p };
                match own(&p).or_else(|| own(&swapped).filter(|_| self.abi.shared)) {
                    Some(r) => out.push(r),
                    None => out.push(p),
                }
            }
        }
        let in_registers = |p: &Param| self.ints.iter().enumerate().any(|(n, _)| self.slot(n, false) == p.slot) || p.float;
        let stack: Vec<Param> = read.iter().filter(|p| !in_registers(p)).copied().collect();
        if !stack.is_empty() {
            out.extend(stack);
        } else if ints.len() >= self.ints.len()
            && let Some(s) = sites.iter().min_by_key(|s| s.stack.len())
        {
            out.extend(&s.stack);
        }
        // A number of two words takes two registers, which are read as one.
        let mut k = 0;
        while k + 1 < out.len() {
            if out[k].size > self.abi.word && !out[k].float && out[k + 1].slot == out[k].slot + self.abi.word as i32 {
                out.remove(k + 1);
            }
            k += 1;
        }
        out
    }

    /// How many bytes C's `long` has.
    pub fn long(&self) -> u32 {
        if self.abi.homes { 4 } else { self.abi.word }
    }

    /// Where a list of arguments goes.
    pub fn laid(&self, list: &[What]) -> Vec<Param> {
        let word = self.abi.word;
        let (mut n, mut reals, mut at) = (0, 0, self.past());
        let mut out = Vec::new();
        for w in list {
            let (size, float) = match w {
                What::Nothing => continue,
                What::Int(s) => (*s, false),
                What::Real(s) => (*s, true),
                What::Pointer(_) => (word, false),
            };
            if self.abi.shared && word == 8 {
                reals = n;
            }
            if float && reals < self.floats.len() {
                out.push(Param { slot: self.slot(reals, true), size, float });
                reals += 1;
                n += usize::from(self.abi.shared && word == 8);
                continue;
            }
            let words = size.div_ceil(word) as usize;
            // Two words start at an even register where registers go in pairs.
            if words == 2 && !self.ints.is_empty() {
                n += n % 2;
            }
            if n + words <= self.ints.len() {
                out.push(Param { slot: self.slot(n, false), size, float: false });
                n += words;
            } else {
                n = n.max(self.ints.len());
                out.push(Param { slot: at, size, float: false });
                at += size.max(word) as i32;
            }
        }
        out
    }

    /// How to call a library's function that's known by its name.
    pub fn proto(&self, k: &Known, returns: bool) -> Proto {
        Proto {
            params: self.laid(&k.params),
            gives: match k.gives {
                What::Nothing => Gives::Nothing,
                What::Int(n) if n > self.abi.word => Gives::Long,
                What::Int(n) => Gives::Int(n),
                What::Real(n) => Gives::Real(n),
                What::Pointer(_) => Gives::Int(self.abi.word),
            },
            varargs: k.varargs,
            returns,
            sure: true,
            name: Some(k.name.to_string()),
            ..Proto::default()
        }
    }
}

/// The whole of a register as a function uses it.
fn whole(widths: &BTreeMap<u32, u32>, r: Reg) -> Reg {
    widths.range(..=r.0).next_back().filter(|(a, n)| r.0 < **a + **n).map_or(r, |(a, n)| (*a, *n))
}

/// Whether all that's done with a value is to compare it.
fn only_tested(s: &Ssa, live: &[bool], v: Id) -> bool {
    let test = |n: &Node| matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))));
    s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.ins.iter().any(|i| s.resolve(*i) == v)).all(|(_, n)| test(n))
}

/// Whether something uses the low part of a value: that's worked out by itself, from the low parts
/// of what the whole is made of.
fn in_part(s: &Ssa, live: &[bool], id: Id) -> bool {
    fn part(s: &Ssa, whole: Id, low: Id, depth: u32) -> bool {
        let (whole, low) = (s.resolve(whole), s.resolve(low));
        let (x, y) = (s.node(whole), s.node(low));
        if whole == low {
            return true;
        }
        if let (Kind::Const(a), Kind::Const(b)) = (&x.kind, &y.kind) {
            return y.size <= x.size && crate::pcode::signed(*a, y.size) == crate::pcode::signed(*b, y.size);
        }
        if x.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) || x.kind == Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Signed))) {
            return part(s, x.ins[0], low, depth);
        }
        if y.kind == Kind::Op(OpCode::Subpiece) && s.constant(y.ins[1]) == Some(0) {
            return part(s, whole, y.ins[0], depth);
        }
        depth < 4 && x.kind == y.kind && matches!(x.kind, Kind::Op(_)) && x.ins.len() == y.ins.len() && x.ins.iter().zip(&y.ins).all(|(a, b)| part(s, *a, *b, depth + 1))
    }
    let n = s.node(id);
    matches!(n.kind, Kind::Op(_))
        && s.nodes.iter().enumerate().any(|(k, y)| live.get(k) == Some(&true) && y.size < n.size && y.kind == n.kind && part(s, id, k as Id, 0))
}

/// The wider of two results.
fn wider(a: Gives, b: Gives) -> Gives {
    match (a, b) {
        (Gives::Nothing, x) | (x, Gives::Nothing) => x,
        (Gives::Real(m), Gives::Real(n)) => Gives::Real(m.max(n)),
        (Gives::Int(m), Gives::Int(n)) => Gives::Int(m.max(n)),
        (Gives::Long, _) | (_, Gives::Long) => Gives::Long,
        (a, _) => a,
    }
}

/// How much of each callee's result a function uses.
fn taken(s: &Ssa) -> Vec<(u32, Gives, bool)> {
    let to = |id: Id| if let Kind::Call(c) = &s.node(id).kind { if let Target::Direct(t) = c.target { Some(t) } else { None } } else { None };
    used(s).into_iter().filter_map(|(id, g, sure)| Some((to(id)?, g, sure))).collect()
}

/// The same by call, and whether more is done with it than giving it back.
fn used(s: &Ssa) -> Vec<(Id, Gives, bool)> {
    let live = s.live();
    let mut size: HashMap<Id, u32> = HashMap::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        for i in &n.ins {
            let i = s.resolve(*i);
            let w = if n.kind == Kind::Op(OpCode::Subpiece) { n.size } else { s.node(i).size };
            let e = size.entry(i).or_default();
            *e = (*e).max(w);
        }
    }
    let mut only: BTreeSet<Id> = BTreeSet::new();
    for b in &s.blocks {
        if let End::Return { eax, st0, .. } = b.end {
            for v in [eax, st0] {
                let v = s.resolve(v);
                size.entry(v).or_insert_with(|| {
                    only.insert(v);
                    s.node(v).size
                });
            }
        }
    }
    let whole: BTreeSet<Id> = s.whole.iter().map(|w| s.resolve(*w)).collect();
    let mut out = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let Kind::Gave(Loc::Reg(l)) = n.kind else { continue };
        let call = s.resolve(n.ins[0]);
        if !matches!(s.node(call).kind, Kind::Call(_)) {
            continue;
        }
        // One that's only handed on to this function's own caller may be left over.
        let Some(w) = size.get(&(k as Id)).copied() else { continue };
        let w = if whole.contains(&(k as Id)) { w.max(n.size) } else { w };
        let gives = match l {
            l if l == s.regs.eax => Gives::Int(w),
            l if l == s.regs.edx => Gives::Long,
            _ => Gives::Real(w.min(8)),
        };
        out.push((call, gives, !only.contains(&(k as Id))));
    }
    out
}

/// What a value is when `index` is `n`, going by the program's own unchanging memory.
fn value_at(s: &Ssa, id: Id, index: Id, n: u64, image: &Image, depth: u32) -> Option<u64> {
    let id = s.resolve(id);
    if id == index {
        return Some(n);
    }
    let node = s.node(id);
    let get = |i: &Id| value_at(s, *i, index, n, image, depth + 1);
    match &node.kind {
        _ if depth > 24 => None,
        Kind::Const(c) => Some(*c),
        Kind::Load => {
            let at = get(node.ins.first()?)? as u32;
            image.section(at).filter(|s| !s.writable)?;
            let b = image.read(at, node.size as usize)?;
            Order { big: image.big }.get(b, 0, node.size as u8)
        }
        Kind::Op(op) => {
            let ins: Vec<u64> = node.ins.iter().map(get).collect::<Option<_>>()?;
            let sizes: Vec<u32> = node.ins.iter().map(|i| s.node(*i).size).collect();
            evaluate(*op, &ins, &sizes, node.size)
        }
        _ => None,
    }
}

/// Whether a value is worked out from anything but numbers.
fn moves(s: &Ssa, id: Id, depth: u32) -> bool {
    let n = s.node(id);
    match n.kind {
        Kind::Const(_) => false,
        Kind::Op(_) | Kind::Load if depth < 24 => n.ins.iter().any(|i| moves(s, *i, depth + 1)),
        _ => true,
    }
}

/// Where each entry of the table a jump reads goes.
fn entries(s: &Ssa, to: Id, block: usize, image: &Image, f: &Function, mask: u32) -> Option<Vec<u32>> {
    let index = chosen_by(s, to)?;
    let most = guarded(s, index, block, image).or_else(|| bound(s, index)).unwrap_or(MOST);
    let out: Vec<u32> =
        (0..u64::from(most)).map_while(|n| value_at(s, to, index, n, image, 0).map(|v| v as u32 & mask).filter(|a| *a >= f.entry && *a < f.end)).collect();
    (out.len() > 1).then_some(out)
}

/// The value that picks a table's entry, below any table of bytes that says which entry.
fn chosen_by(s: &Ssa, to: Id) -> Option<Id> {
    let mut index = scaled(s, to)?;
    for _ in 0..3 {
        let n = s.node(bare(s, index));
        let Some(at) = n.ins.first().copied().filter(|_| n.kind == Kind::Load && n.size <= 4) else { break };
        let from = s.node(at);
        let table = matches!(from.kind, Kind::Op(OpCode::Int(IntOp::Add))) && from.ins.iter().any(|i| s.constant(*i).is_some_and(|c| c > 0x1000));
        let Some(inner) = table.then(|| from.ins.iter().copied().find(|i| moves(s, *i, 0))).flatten() else { break };
        index = scaled(s, inner).unwrap_or(inner);
    }
    Some(index)
}

/// Below the load from a table, what is multiplied by an entry's size.
fn scaled(s: &Ssa, to: Id) -> Option<Id> {
    let mut at = s.resolve(to);
    for _ in 0..24 {
        let n = s.node(at);
        let mut moving = n.ins.iter().map(|i| s.resolve(*i)).filter(|i| moves(s, *i, 0));
        let one = moving.next().filter(|_| moving.next().is_none())?;
        if matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Multiply | IntOp::ShiftLeft))) {
            return Some(one);
        }
        if !matches!(n.kind, Kind::Op(_) | Kind::Load) {
            return None;
        }
        at = one;
    }
    None
}

/// How many values an index can have where it's used: how long the conditions on the way there let
/// it through, counting up.
fn guarded(s: &Ssa, index: Id, block: usize, image: &Image) -> Option<u32> {
    let mut at = block;
    for _ in 0..6 {
        let [p] = s.blocks[at].preds[..] else { return None };
        if let End::If { cond, yes, no } = s.blocks[p].end
            && yes != no
        {
            for x in [s.resolve(index), bare(s, index)] {
                let through = |n: u32| value_at(s, cond, x, u64::from(n), image, 0).map(|v| (v != 0) == (yes == at));
                if through(0) == Some(true)
                    && let Some(n) = (1..MOST).find(|n| through(*n) != Some(true))
                {
                    return Some(n);
                }
            }
        }
        at = p;
    }
    None
}

/// How many values an index can have, from an unsigned comparison of it with a number.
fn bound(s: &Ssa, index: Id) -> Option<u32> {
    let index = bare(s, index);
    s.blocks.iter().find_map(|b| {
        let End::If { cond, .. } = b.end else { return None };
        let mut n = s.node(cond);
        while n.kind == Kind::Op(OpCode::Bool(BoolOp::Negate)) {
            n = s.node(n.ins[0]);
        }
        let Kind::Op(OpCode::Int(o)) = n.kind else { return None };
        let (x, y) = (*n.ins.first()?, *n.ins.get(1)?);
        let left = if bare(s, x) == index { s.constant(y) } else { None };
        let right = if bare(s, y) == index { s.constant(x) } else { None };
        let most = match (o, left, right) {
            (IntOp::LessThan(IntSign::Unsigned), Some(c), _) | (IntOp::LessThanOrEqual(IntSign::Unsigned), _, Some(c)) => c,
            (IntOp::LessThanOrEqual(IntSign::Unsigned), Some(c), _) | (IntOp::LessThan(IntSign::Unsigned), _, Some(c)) => c.checked_add(1)?,
            _ => return None,
        };
        u32::try_from(most).ok().filter(|m| (1..=MOST).contains(m))
    })
}

/// A value without the widening around it.
fn bare(s: &Ssa, id: Id) -> Id {
    let n = s.node(id);
    if let Kind::Op(OpCode::Int(IntOp::Extension(_))) = n.kind { bare(s, n.ins[0]) } else { s.resolve(id) }
}

struct Build<'a> {
    front: &'a Front,
    image: &'a Image,
    spoils: &'a BTreeMap<u32, BTreeSet<u32>>,
    protos: &'a BTreeMap<u32, Proto>,
    widths: &'a BTreeMap<u32, u32>,
    weave: Weave,
    /// Each block's temporaries at its end: they outlive a jump inside an instruction.
    temps: Vec<HashMap<u64, Id>>,
    touched: BTreeMap<i32, u32>,
    looked_at: BTreeSet<i32>,
    stored: BTreeSet<i32>,
    /// Slots that keep a register's old value.
    saves: BTreeSet<i32>,
    /// Slots written since the last call: arguments, if they're where those go.
    fresh: BTreeMap<i32, u32>,
    /// Slots a call takes arguments from.
    outgoing: BTreeSet<i32>,
    odd: Option<String>,
    /// The instruction being read jumps, calls or returns.
    goes: bool,
    tails: BTreeSet<usize>,
    copied: BTreeSet<usize>,
    /// Registers whose last change only put a number or another register's value there, by block.
    plain: Vec<BTreeSet<u32>>,
    /// Registers that still hold what a call before found there, as what it called leaves them alone.
    stale: Vec<BTreeMap<u32, u32>>,
    known: BTreeSet<u32>,
    sites: Vec<Site>,
    /// What's in the registers for arguments at each of those, then on the stack.
    given: HashMap<Id, Vec<Id>>,
    ends: Vec<Way>,
    doubt: BTreeSet<u32>,
    /// Registers taken to hold an address on the stack where a block starts, before all the ways
    /// there were read.
    taken: Vec<(usize, u32, i32)>,
}

impl Build<'_> {
    /// Take a register that holds a place on the stack on every way here that was read to hold it
    /// on the others too: a loop leaves the stack as it found it.
    fn level(&mut self, b: usize) {
        let preds: Vec<usize> = self.weave.s.blocks[b].preds.iter().copied().filter(|p| self.weave.filled[*p]).collect();
        // Where the only way here comes from is all there is to say.
        let sealed = self.weave.sealed[b];
        if preds.is_empty() || sealed && preds.len() < 2 {
            return;
        }
        let f = self.front;
        let own: BTreeSet<u32> = f.kept.iter().chain([&f.sp]).map(|r| whole(self.widths, *r).0).collect();
        for r in self.widths.keys().copied().filter(|r| !self.doubt.contains(r)).collect::<Vec<_>>() {
            // Those that keep an address over calls may have it from further back.
            let place = |x: &mut Self, p: usize| {
                let v = match x.weave.s.at_end[p].get(&Loc::Reg(r)) {
                    Some(v) => *v,
                    None if own.contains(&r) => x.weave.read(p, Loc::Reg(r)),
                    None => return None,
                };
                if let Kind::Stack(k) = x.weave.s.node(v).kind { Some(k) } else { None }
            };
            let Some(k) = place(self, preds[0]) else { continue };
            if !preds.iter().all(|p| place(self, *p) == Some(k)) {
                continue;
            }
            let addr = self.weave.s.blocks[b].start;
            let v = self.weave.put(Kind::Stack(k), Vec::new(), self.weave.size_of(Loc::Reg(r)), addr);
            self.weave.keep(Loc::Reg(r), v);
            if !sealed {
                self.taken.push((b, r, k));
            }
        }
    }

    /// Those that turned out to hold something else on a way read later.
    fn wrong(&mut self) -> Vec<u32> {
        let mut out = Vec::new();
        for (b, r, k) in self.taken.clone() {
            for p in self.weave.s.blocks[b].preds.clone() {
                let v = self.weave.read(p, Loc::Reg(r));
                if self.weave.s.node(v).kind != Kind::Stack(k) {
                    out.push(r);
                }
            }
        }
        out
    }

    fn block(&mut self, b: usize, code: &Code) {
        let (range, go) = &code.blocks[b];
        if let [p] = self.weave.s.blocks[b].preds[..] {
            self.temps[b] = self.temps[p].clone();
            self.plain[b] = self.plain[p].clone();
            self.stale[b] = self.stale[p].clone();
        }
        self.level(b);
        self.fresh.clear();
        for k in range.clone() {
            let from = code.ops[k].addr;
            let leaves = |o: &Op| matches!(o.code, OpCode::Return | OpCode::Call | OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Branch);
            let near = |l: &[Op]| l.iter().any(|o| o.addr == from && leaves(o));
            self.goes = near(&code.ops[k..code.ops.len().min(k + 40)]) || near(&code.ops[k.saturating_sub(40)..k]);
            // The way back that a call puts on the stack is the call's own.
            let o = &code.ops[k];
            let call = |o: &&Op| matches!(o.code, OpCode::Call | OpCode::CallIndirect);
            let back = o.code == OpCode::Store
                && self.front.abi.pushes > 0
                && o.ins[1].space == Space::Const
                && code.ops[k..].iter().take_while(|x| x.addr == o.addr).any(|x| call(&x));
            if let Some(s) = code.strings.get(&(o.addr as u32)) {
                self.string(*s, o.addr as u32);
            } else if !back {
                self.op(o);
            }
        }
        if self.only_copies(&code.ops[range.clone()]) {
            self.copied.insert(b);
        }
        let last = &code.ops[range.end - 1];
        let addr = last.addr as u32;
        let end = match go {
            Go::To(a) => End::To(*a),
            Go::If(yes, no) => End::If { cond: self.input(&last.ins[1], addr), yes: *yes, no: *no },
            Go::Return => {
                self.way(last, addr);
                self.gives()
            }
            Go::Out(Some(a)) => self.goes_on(Target::Direct(*a & !self.front.abi.odd), None, addr),
            Go::Out(None) => {
                let to = self.input(&last.ins[0], addr);
                self.ends.push(Way { at: addr, to, stack: to, kept: Vec::new() });
                self.goes_on(Target::Pointer, Some(to), addr)
            }
            Go::Table(t) => {
                let to = self.input(&last.ins[0], addr);
                chosen_by(&self.weave.s, to).map_or(End::Stop, |value| End::Switch { value, to: t.clone() })
            }
            Go::Stop => End::Stop,
        };
        self.weave.s.blocks[b].end = end;
    }

    /// x86's `stos` and `movs`: `rdi` is where to, `rsi` where from and `rcx` how many.
    fn string(&mut self, s: Strings, addr: u32) {
        let w = self.front.abi.word;
        let reg = |k: u32| (k * w, w);
        let (to, from) = (self.register(reg(7).0, w, addr), self.register(reg(6).0, w, addr));
        let mut bytes = self.weave.put(Kind::Const(u64::from(s.unit)), Vec::new(), w, addr);
        if s.repeated {
            let count = self.register(reg(1).0, w, addr);
            bytes = self.weave.put(Kind::Op(OpCode::Int(IntOp::Multiply)), vec![count, bytes], w, addr);
            let zero = self.weave.put(Kind::Const(0), Vec::new(), w, addr);
            self.write_register(reg(1).0, zero, addr);
        }
        let (text, mid) = if s.copy { (Text::Copy, from) } else { (Text::Fill, self.register(0, s.unit.min(4), addr)) };
        self.weave.effect(Kind::Text(text), vec![to, mid, bytes], 0, addr);
        for (r, v) in [(7, to), (6, from)].into_iter().take(if s.copy { 2 } else { 1 }) {
            let after = self.weave.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![v, bytes], w, addr);
            self.write_register(reg(r).0, after, addr);
        }
    }

    fn write_register(&mut self, r: u32, v: Id, addr: u32) {
        let size = self.weave.s.node(v).size;
        let (l, k) = self.piece(r, size);
        self.weave.set(l, k, v, addr);
    }

    /// What a way back does, for judging later.
    fn way(&mut self, o: &Op, addr: u32) {
        let f = self.front;
        let to = match o.ins.first() {
            Some(v) => self.input(v, addr),
            None => self.weave.put(Kind::Undef, Vec::new(), 4, addr),
        };
        let stack = self.register(f.sp.0, f.sp.1, addr);
        let kept = f.kept.iter().map(|r| whole(self.widths, *r).0).filter(|r| self.widths.contains_key(r)).collect::<BTreeSet<_>>();
        let kept = kept.into_iter().map(|r| (r, self.weave.now(Loc::Reg(r)))).collect();
        self.ends.push(Way { at: addr, to, stack, kept });
    }

    fn gives(&mut self) -> End {
        let r = self.weave.s.regs;
        End::Return { eax: self.result(r.eax), edx: self.result(r.edx), st0: self.result(r.st0) }
    }

    /// Going on in another function is calling it and giving back what it gives.
    fn goes_on(&mut self, target: Target, to: Option<Id>, addr: u32) -> End {
        self.call(target, to, addr, true);
        self.tails.insert(self.weave.here);
        self.gives()
    }

    /// Whether the last instruction here that changes the result only copies another register.
    fn only_copies(&self, ops: &[Op]) -> bool {
        let sets = |o: &&Op| o.out.is_some_and(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
        let Some(last) = ops.iter().rfind(sets) else { return false };
        let plain = |o: &Op| matches!(o.code, OpCode::Copy | OpCode::Int(IntOp::Extension(_)) | OpCode::Return | OpCode::Branch);
        ops.iter().filter(|o| o.addr == last.addr).all(plain) && last.ins.iter().all(|v| v.space != Space::Const)
    }

    /// What's in a result's register on the way out; a convention may have none.
    fn result(&mut self, r: u32) -> Id {
        if r >= NOWHERE {
            let at = self.weave.s.entry;
            return self.weave.put(Kind::Undef, Vec::new(), 4, at);
        }
        self.weave.now(Loc::Reg(r))
    }

    fn op(&mut self, o: &Op) {
        let addr = o.addr as u32;
        match o.code {
            OpCode::Branch | OpCode::BranchConditional | OpCode::BranchIndirect | OpCode::Return => return,
            OpCode::Call => {
                self.call(Target::Direct(o.ins[0].offset as u32 & !self.front.abi.odd), None, addr, false);
                return;
            }
            OpCode::CallIndirect => {
                let to = self.input(&o.ins[0], addr);
                let target = self.weave.s.constant(to).map_or(Target::Pointer, |a| Target::Direct(a as u32 & !self.front.abi.odd));
                self.call(target, Some(to), addr, false);
                return;
            }
            OpCode::Store => {
                let (at, v) = (self.input(&o.ins[0], addr), self.input(&o.ins[1], addr));
                self.store(at, v, addr);
                return;
            }
            _ => {}
        }
        let known = !matches!(o.code, OpCode::Pseudo(_) | OpCode::Analysis(_));
        // Which kind of code comes next is nothing a source says.
        if !known && !(o.out.is_none() && self.goes) {
            self.odd = Some(format!("an instruction with no meaning in C: {:?} at {addr:x}", o.code));
        }
        let ins: Vec<Id> = o.ins.iter().map(|v| self.input(v, addr)).collect();
        let Some(out) = o.out else { return };
        if out.space == Space::Register && matches!(o.code, OpCode::Int(IntOp::Subtract)) {
            self.weave.s.differences.insert(addr);
        }
        if out.space == Space::Register {
            let (l, _) = self.piece(out.offset as u32, out.size);
            let same = |v: &Varnode| v.space == Space::Const || v.space == Space::Register;
            let widens = o.ins.first().is_some_and(|v| v.space == Space::Register && self.piece(v.offset as u32, v.size).0 == l);
            if let Loc::Reg(r) = l {
                self.stale[self.weave.here].remove(&r);
                match o.code {
                    OpCode::Copy if o.ins.iter().all(same) => _ = self.plain[self.weave.here].insert(r),
                    OpCode::Int(IntOp::Extension(_)) if widens => {}
                    _ => _ = self.plain[self.weave.here].remove(&r),
                }
            }
        }
        if o.code == OpCode::Copy && out.space == Space::Register && o.ins[0].space == Space::Register && out.size == 8 {
            let v = self.weave.s.resolve(ins[0]);
            if self.weave.s.node(v).size == 8 {
                self.weave.s.whole.insert(v);
            }
        }
        let v = match o.code {
            OpCode::Load => {
                let v = self.load(ins[0], out.size, addr);
                if self.fraction(addr, &out) {
                    self.weave.s.real.insert(v);
                }
                v
            }
            code if known => self.weave.put(Kind::Op(code), ins, out.size, addr),
            _ => self.weave.put(Kind::Undef, Vec::new(), out.size, addr),
        };
        match out.space {
            Space::Unique => {
                let s = &self.weave.s;
                let temps = &mut self.temps[self.weave.here];
                temps.retain(|a, t| *a + u64::from(s.node(*t).size) <= out.offset || *a >= out.offset + u64::from(out.size));
                temps.insert(out.offset, v);
            }
            Space::Register => {
                let (l, k) = self.piece(out.offset as u32, out.size);
                self.weave.set(l, k, v, addr);
            }
            Space::Ram => {
                let at = self.weave.put(Kind::Const(out.offset), Vec::new(), self.front.abi.word, addr);
                self.store(at, v, addr);
            }
            Space::Const => {}
        }
    }

    /// Whether the instruction there loads a number of the floating-point kind: into a register for
    /// one, and on x64, where those hold anything, going by which it is: `movss`, `movsd` and the
    /// sums with memory.
    fn fraction(&self, addr: u32, out: &Varnode) -> bool {
        if !matches!(out.size, 4 | 8) {
            return false;
        }
        if self.front.abi.processor != "x64" {
            return out.space == Space::Register && self.front.floats.iter().chain(&self.front.float).any(|r| inside(r, out.offset as u32));
        }
        let Some(b) = self.image.from(addr) else { return false };
        let b = &b[usize::from(b.first() == Some(&0x66))..];
        let rex = usize::from(b.get(1).is_some_and(|x| x & 0xf0 == 0x40));
        matches!(b, [0xf2 | 0xf3, ..]) && matches!(b.get(1 + rex..), Some([0x0f, 0x10 | 0x51 | 0x58..=0x5f, ..]))
    }

    /// Which register a piece belongs to, and how far above its lowest byte the piece is.
    fn piece(&self, r: u32, size: u32) -> (Loc, u32) {
        let (a, n) = whole(self.widths, (r, size));
        (Loc::Reg(a), if self.front.big { (a + n).saturating_sub(r + size) } else { r - a })
    }

    fn register(&mut self, r: u32, size: u32, addr: u32) -> Id {
        if self.front.zero.is_some_and(|z| z.0 == r) {
            return self.weave.put(Kind::Const(0), Vec::new(), size, addr);
        }
        let (l, k) = self.piece(r, size);
        if let Loc::Reg(a) = l
            && let Some(by) = self.stale[self.weave.here].get(&a)
        {
            self.known.insert(*by);
        }
        let v = self.weave.get(l, k, size, addr);
        match self.weave.s.node(v).kind {
            Kind::Entry(Loc::Reg(e)) if self.front.small.iter().any(|g| g.0 == e) => {
                self.weave.put(Kind::Const(u64::from(self.front.gp)), Vec::new(), size, addr)
            }
            _ => v,
        }
    }

    fn input(&mut self, v: &Varnode, addr: u32) -> Id {
        match v.space {
            Space::Const => self.weave.put(Kind::Const(v.offset), Vec::new(), v.size, addr),
            Space::Register => self.register(v.offset as u32, v.size, addr),
            Space::Ram => {
                let at = self.weave.put(Kind::Const(v.offset), Vec::new(), self.front.abi.word, addr);
                self.load(at, v.size, addr)
            }
            Space::Unique => {
                let s = &self.weave.s;
                let has = |o: &u64, t: &Id| *o <= v.offset && v.offset + u64::from(v.size) <= *o + u64::from(s.node(*t).size);
                let found = self.temps[self.weave.here].iter().find(|(o, t)| has(o, t)).map(|(o, t)| (*o, s.resolve(*t), s.node(*t).size));
                let Some((o, t, n)) = found else { return self.weave.put(Kind::Undef, Vec::new(), v.size, addr) };
                let k = (v.offset - o) as u32;
                self.weave.part(t, if self.front.big { n - k - v.size } else { k }, v.size, addr)
            }
        }
    }

    /// A slot, and how far above its lowest byte a piece of it is.
    fn place(&self, k: i32, size: u32) -> Option<(Loc, u32)> {
        let (l, o) = self.weave.slot(k);
        let n = self.weave.size_of(l);
        (o + size <= n).then(|| (l, if self.front.big { n - o - size } else { o }))
    }

    /// Two halves in memory's order as one number.
    fn joined(&mut self, a: Id, b: Id, addr: u32) -> Id {
        let ins = if self.front.big { vec![a, b] } else { vec![b, a] };
        let size = self.weave.s.node(a).size + self.weave.s.node(b).size;
        self.weave.put(Kind::Op(OpCode::Piece), ins, size, addr)
    }

    fn load(&mut self, at: Id, size: u32, addr: u32) -> Id {
        let at = self.weave.s.resolve(at);
        if let Kind::Stack(k) = self.weave.s.node(at).kind {
            self.looked_at.insert(k);
            let t = self.touched.entry(k).or_default();
            *t = (*t).max(size);
            if !self.weave.object_at(k) {
                if let Some((l, o)) = self.place(k, size) {
                    return self.weave.get(l, o, size, addr);
                }
                if size == 8 {
                    let (a, b) = (self.weave.get(Loc::Slot(k), 0, 4, addr), self.weave.get(Loc::Slot(k + 4), 0, 4, addr));
                    return self.joined(a, b, addr);
                }
            }
        }
        // Where shared code finds an address, only the address is the source's.
        let word = self.front.abi.word;
        if let Some(a) = self.weave.s.constant(at).and_then(|a| u32::try_from(a).ok())
            && size == word
            && self.image.section(a).is_some_and(|s| s.name == crate::laid::ADDRESSES)
            && let Some(b) = self.image.read(a, word as usize)
        {
            let to = Order { big: self.image.big }.get(b, 0, word as u8).unwrap_or(0);
            return self.weave.put(Kind::Const(to), Vec::new(), size, addr);
        }
        self.weave.effect(Kind::Load, vec![at], size, addr)
    }

    fn store(&mut self, at: Id, v: Id, addr: u32) {
        let (at, v) = (self.weave.s.resolve(at), self.weave.s.resolve(v));
        let size = self.weave.s.node(v).size;
        if let Kind::Stack(k) = self.weave.s.node(at).kind {
            // An old value kept, the way back among them: nothing in the source says so.
            if let Kind::Entry(Loc::Reg(r)) = self.weave.s.node(v).kind
                && (!self.front.lost(r) || self.front.link.is_some_and(|l| inside(&l, r)))
            {
                self.saves.insert(k);
                self.weave.keep(Loc::Slot(k), v);
                return;
            }
            self.stored.insert(k);
            self.fresh.insert(k, size);
            let t = self.touched.entry(k).or_default();
            *t = (*t).max(size);
            if !self.weave.object_at(k) {
                if let Some((l, o)) = self.place(k, size) {
                    return self.weave.set(l, o, v, addr);
                }
                if size == 8 {
                    let (low, high) = (self.weave.part(v, 0, 4, addr), self.weave.part(v, 4, 4, addr));
                    let (a, b) = if self.front.big { (high, low) } else { (low, high) };
                    self.weave.set(Loc::Slot(k), 0, a, addr);
                    return self.weave.set(Loc::Slot(k + 4), 0, b, addr);
                }
            }
        }
        self.weave.effect(Kind::Store, vec![at, v], size, addr);
    }

    /// How many bytes of a value count as the argument it is.
    fn width(&self, v: Id, depth: u32) -> u32 {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        let word = self.front.abi.word.min(n.size);
        match n.kind {
            // An address of the program's is one, however it was put there.
            Kind::Const(c) if u32::try_from(c).is_ok_and(|a| a >= self.image.base + 0x1000 && self.image.mapped(a)) => word,
            Kind::Const(c) if c >> 32 == 0 => n.size.min(4),
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => {
                let x = self.weave.s.node(n.ins[0]);
                if x.size <= 4 { n.size.min(4) } else { x.size }
            }
            Kind::Phi if depth < 6 => n.ins.iter().filter(|i| self.weave.s.resolve(**i) != v).map(|i| self.width(*i, depth + 1)).max().unwrap_or(word),
            _ => n.size.min(8),
        }
    }

    /// What a register that arguments come in holds here, but for whether something else uses it.
    fn holds(&self, v: Id, r: u32, seen: &mut BTreeSet<Id>) -> Seen {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        match n.kind {
            Kind::Undef => Seen::Lost,
            // The upper half of a result is seldom looked at.
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.edx) => Seen::Lost,
            Kind::Entry(l) if l == Loc::Reg(r) => Seen::Kept,
            // A fraction a call gave back is only there if it's one that does.
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.st0) => {
                let gives = |c: &Callee| matches!(c.proto.gives, Gives::Real(_)) && !c.proto.open;
                if matches!(&self.weave.s.node(n.ins[0]).kind, Kind::Call(c) if gives(c)) { Seen::Used(n.size.min(8)) } else { Seen::Lost }
            }
            Kind::Phi => {
                let (mut least, mut most) = (Seen::Used(0), Seen::Lost);
                for i in &n.ins {
                    if seen.insert(self.weave.s.resolve(*i)) {
                        let x = self.holds(*i, r, seen);
                        (least, most) = (least.min(x), most.max(x));
                    }
                }
                if least == Seen::Lost { least } else { most.max(Seen::Kept) }
            }
            _ => Seen::Used(self.width(v, 0)),
        }
    }

    /// The arguments of a call that has a format, by what that asks for.
    fn asked(&mut self, p: &Proto, addr: u32, depth: i32) -> Option<Vec<Param>> {
        let f = self.front;
        let k = known::known(p.name.as_deref()?, f.long(), f.abi.word)?;
        let text = self.passed(p.params.last()?, depth, addr);
        let at = u32::try_from(self.weave.s.constant(text)?).ok()?;
        let more = known::asked(&self.image.cstr(at).filter(|_| self.image.mapped(at))?, k.format?, f.long(), f.abi.word)?;
        // Where registers have four bytes, fractions go another way when there may be any number.
        if f.abi.word == 4 && more.iter().any(|w| matches!(w, What::Real(_))) {
            return None;
        }
        Some(f.laid(&k.params.iter().copied().chain(more).collect::<Vec<_>>()))
    }

    /// The places on the stack after the registers that something was put in for a call.
    fn on_stack(&self, depth: i32) -> Vec<Param> {
        let f = self.front;
        let mut out = Vec::new();
        // As the callee sees it, and as this function does.
        let mut k = f.past();
        let own = |k: i32| self.fresh.contains_key(&k) && (!f.abi.homes || !self.looked_at.contains(&k) && !self.weave.object_at(k));
        while own(k - f.base() + depth) && out.len() < 24 {
            let size = self.fresh.get(&(k - f.base() + depth)).copied().unwrap_or(4).max(4);
            out.push(Param { slot: k, size, float: false });
            k += size.max(f.abi.word) as i32;
        }
        out
    }

    /// What each register for arguments has in it for a call.
    fn seen(&mut self, regs: &[Reg], addr: u32) -> (Vec<Seen>, Vec<Id>) {
        let mut out = (Vec::new(), Vec::new());
        for r in regs {
            let (a, w) = whole(self.widths, *r);
            let none = !self.widths.contains_key(&a);
            let none = none || self.stale[self.weave.here].contains_key(&a);
            let v = if none { self.weave.put(Kind::Undef, Vec::new(), w, addr) } else { self.weave.get(Loc::Reg(a), 0, w, addr) };
            // A register nothing here touches still has what the function was given.
            out.0.push(if none { Seen::Kept } else { Seen::Used(u32::from(self.plain[self.weave.here].contains(&a))) });
            out.1.push(v);
        }
        out
    }

    /// Now that every use of every value is known, settle which registers were set for each call,
    /// and leave out what a call of an unknown function was given and doesn't take.
    fn arguments(&mut self) {
        let mut sites = std::mem::take(&mut self.sites);
        // Those of the calls that aren't settled don't count as uses.
        let mut bare = self.weave.s.clone();
        for s in &sites {
            if s.open {
                bare.nodes[s.call as usize].ins.truncate(1);
            }
        }
        let live = bare.live();
        for s in &mut sites {
            let (ints, floats) = (self.front.ints.len(), self.front.floats.len());
            let given: Vec<Id> = self.given.remove(&s.call).unwrap_or_default();
            // One a value only went through on its way to another isn't one.
            for k in 0..ints.min(given.len()) {
                let twin = |j: usize| s.ints[j] == Seen::Used(1) && self.weave.s.resolve(given[j]) == self.weave.s.resolve(given[k]);
                if s.ints[k] == Seen::Used(0) && (0..ints).any(|j| j != k && twin(j)) {
                    s.ints[k] = Seen::Kept;
                }
            }
            // What another argument is worked out from is used for that.
            let mut used: BTreeSet<Id> = BTreeSet::new();
            let mut todo: Vec<Id> = given.iter().flat_map(|v| self.weave.s.node(*v).ins.clone()).collect();
            while let Some(v) = todo.pop() {
                let v = self.weave.s.resolve(v);
                if used.insert(v) {
                    todo.extend(&self.weave.s.node(v).ins);
                }
            }
            for (k, v) in given.iter().enumerate().take(ints + floats) {
                let float = k >= ints;
                let r = if float { self.front.floats[k - ints] } else { self.front.ints[k] };
                let a = whole(self.widths, r).0;
                let v = self.weave.s.resolve(*v);
                let place = if float { &mut s.floats[k - ints] } else { &mut s.ints[k] };
                let plain = *place == Seen::Used(1);
                if *place == Seen::Kept {
                    continue;
                }
                let mut x = self.holds(v, a, &mut BTreeSet::new());
                // Put back where it came from.
                if x == Seen::Kept && plain {
                    x = Seen::Used(self.width(v, 0));
                }
                // A division leaves both its results, whichever was asked for.
                let n = self.weave.s.node(v);
                if n.kind == Kind::Op(OpCode::Subpiece) || matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Remainder(_) | IntOp::Extension(_)))) {
                    let other = |m: &Node| m.addr == n.addr && matches!(m.kind, Kind::Op(OpCode::Int(IntOp::Divide(_) | IntOp::Multiply)));
                    if !live[v as usize] && self.weave.s.nodes.iter().enumerate().any(|(k, m)| live.get(k) == Some(&true) && other(m)) {
                        x = Seen::Lost;
                    }
                }
                if let Seen::Used(n) = x {
                    let alone = !used.contains(&v) && (!live[v as usize] || only_tested(&bare, &live, v));
                    x = if alone || plain && !float { Seen::Passed(n) } else { Seen::Used(n) };
                }
                let place = if float { &mut s.floats[k - ints] } else { &mut s.ints[k] };
                *place = x;
            }
            if s.open {
                let (mut a, mut b) = agreed(&[&*s], self.front.abi.shared, true);
                if let Some(n) = s.reals {
                    b = (0..n).map(|k| Param { slot: k as i32, size: 8, float: true }).collect();
                }
                while a.len() < s.least.min(ints) {
                    a.push(Param { slot: a.len() as i32, size: self.front.abi.word, float: false });
                }
                // Something put on the stack for it has every register's arguments before it.
                if self.front.abi.homes && !s.stack.is_empty() {
                    while a.len() < ints {
                        a.push(Param { slot: a.len() as i32, size: self.front.abi.word, float: false });
                    }
                }
                let full = a.len() >= ints;
                let mut params = Vec::new();
                let mut ins = vec![self.weave.s.node(s.call).ins[0]];
                for p in a.iter().chain(&b) {
                    let k = p.slot as usize + if p.float { ints } else { 0 };
                    let size = if p.size == 0 { self.front.abi.word } else { p.size };
                    params.push(Param { slot: self.front.slot(p.slot as usize, p.float), size, float: p.float });
                    let v = given[k];
                    ins.push(self.weave.s.piece_of(v, 0, size.min(self.weave.s.node(v).size), s.call));
                }
                if full {
                    for (k, p) in s.stack.iter().enumerate() {
                        params.push(*p);
                        ins.push(given[ints + floats + k]);
                    }
                }
                let n = &mut self.weave.s.nodes[s.call as usize];
                n.ins = ins;
                if let Kind::Call(c) = &mut n.kind {
                    c.proto.params = params;
                }
            }
        }
        self.sites = sites;
    }

    /// The value a call passes for one of its parameters.
    fn passed(&mut self, a: &Param, depth: i32, addr: u32) -> Id {
        let f = self.front;
        let list = if a.float { &f.floats } else { &f.ints };
        if let Some(n) = (0..list.len()).find(|n| f.slot(*n, a.float) == a.slot) {
            let (r, word) = (list[n], f.abi.word);
            // A number of two words is in this register and the next.
            if !a.float
                && a.size > word
                && let Some(next) = list.get(n + 1)
            {
                let (x, y) = (self.register(r.0, word, addr), self.register(next.0, word, addr));
                return self.joined(x, y, addr);
            }
            let w = r.1.max(whole(self.widths, r).1).max(a.size);
            return self.register(if f.big { r.0 + w - a.size } else { r.0 }, a.size, addr);
        }
        let k = a.slot - f.base() + depth;
        let at = self.weave.put(Kind::Stack(k), Vec::new(), f.abi.word, addr);
        let own = self.looked_at.contains(&k);
        let v = self.load(at, a.size, addr);
        self.outgoing.insert(k);
        if !own {
            self.looked_at.remove(&k);
        }
        v
    }

    fn call(&mut self, target: Target, to: Option<Id>, addr: u32, tail: bool) -> Id {
        let f = self.front;
        let sp = self.register(f.sp.0, f.sp.1, addr);
        // The stack as the callee finds it: the way back is on it, whoever put it there.
        let depth = if let Kind::Stack(k) = self.weave.s.node(sp).kind { k } else { 0 };
        // A call that leaves the stack uneven is of one that was seen not to mind.
        if let Target::Direct(t) = target
            && f.abi.processor == "x64"
            && !tail
            && depth.rem_euclid(16) != 0
            && self.spoils.contains_key(&t)
        {
            self.known.insert(t);
        }
        let known = match target {
            Target::Direct(t) | Target::Import(t) => self.protos.get(&t).cloned(),
            Target::Pointer => None,
        };
        let mut proto = known.unwrap_or_else(|| Proto { returns: true, open: true, ..Proto::default() });
        // How many registers for fractions a call of one that takes any number of arguments says it has.
        let mut reals = None;
        if let Some(r) = f.variadic.filter(|r| self.widths.contains_key(&whole(self.widths, *r).0)) {
            let n = self.register(r.0, 4, addr);
            reals = self.weave.s.constant(n).filter(|n| *n <= 8).map(|n| n as usize);
        }
        let (mut open, mut least) = (proto.open, 0);
        let library = proto.name.is_some();
        if library && proto.varargs {
            match self.asked(&proto, addr, depth) {
                Some(l) => proto.params = l,
                None => (open, least) = (true, proto.params.len()),
            }
        } else if open {
            proto.varargs = reals.is_some();
        }
        let word = f.abi.word;
        let mut ins = vec![match (target, to) {
            (Target::Pointer, Some(to)) => to,
            (Target::Direct(t) | Target::Import(t), _) => self.weave.put(Kind::Const(u64::from(t)), Vec::new(), word, addr),
            _ => self.weave.put(Kind::Undef, Vec::new(), word, addr),
        }];
        let mut site = None;
        if !library || open {
            let ((ints, mut given), (floats, more)) = (self.seen(&f.ints, addr), self.seen(&f.floats, addr));
            // Where registers have places on the stack too, what's past those is there for a call.
            let some = if f.abi.homes { Seen::Kept } else { Seen::Used(0) };
            let full = f.ints.iter().zip(&given).all(|(r, v)| self.holds(*v, whole(self.widths, *r).0, &mut BTreeSet::new()) >= some);
            given.extend(more);
            let stack = if full { self.on_stack(depth) } else { Vec::new() };
            if open {
                for a in &stack {
                    given.push(self.passed(a, depth, addr));
                }
                ins.extend(&given);
            }
            let to = if let Target::Direct(t) = target { Some(t) } else { None };
            site = Some((Site { target: to, call: 0, ints, floats, stack, least, reals, open }, given));
        }
        if !open {
            for a in proto.params.clone() {
                ins.push(self.passed(&a, depth, addr));
            }
        }
        let id = self.weave.effect(Kind::Call(Box::new(Callee { target, proto, slot: None, helper: None })), ins, word, addr);
        if let Some((mut s, given)) = site {
            s.call = id;
            self.sites.push(s);
            self.given.insert(id, given);
        }
        let r = self.weave.s.regs;
        let spoilt = if let Target::Direct(t) = target { self.spoils.get(&t) } else { None };
        for (a, n) in self.widths.iter().filter(|(a, _)| f.lost(**a)) {
            self.plain[self.weave.here].remove(a);
            if spoilt.is_some_and(|s| s.range(*a..*a + *n).next().is_none()) {
                if let Target::Direct(t) = target {
                    self.stale[self.weave.here].insert(*a, t);
                }
                continue;
            }
            let gave = [r.eax, r.edx, r.st0].contains(a);
            let v = if gave { self.weave.put(Kind::Gave(Loc::Reg(*a)), vec![id], *n, addr) } else { self.weave.put(Kind::Undef, Vec::new(), *n, addr) };
            self.weave.keep(Loc::Reg(*a), v);
        }
        if f.abi.pushes > 0 && !tail {
            // The callee takes the way back off.
            let v = self.weave.put(Kind::Stack(depth + f.abi.pushes), Vec::new(), f.sp.1, addr);
            self.weave.keep(Loc::Reg(f.sp.0), v);
        }
        self.fresh.clear();
        id
    }

    /// The parts of the stack that must stay in memory, as something has their address: each goes
    /// up to the next one, or to a place that's plainly a variable of its own.
    fn extents(&self) -> Vec<(i32, i32)> {
        let s = &self.weave.s;
        let live = s.live();
        let (mut list, mut large) = (BTreeSet::new(), BTreeSet::new());
        for (_, n) in s.nodes.iter().enumerate().filter(|(id, _)| live[*id]) {
            for (k, i) in n.ins.iter().enumerate() {
                if let Kind::Stack(o) = s.node(*i).kind
                    && !(k == 0 && matches!(n.kind, Kind::Load | Kind::Store))
                {
                    list.insert(o);
                } else if let (Kind::Stack(o), true) = (&s.node(*i).kind, k == 0 && n.size > 8) {
                    // Too wide for a variable that's a number.
                    list.insert(*o);
                    large.insert(o + n.size as i32);
                }
            }
        }
        let top = self.front.base();
        if self.front.memory {
            // Each is a variable from where it starts to what's looked at of it, or to the next one.
            let own = |k: &i32| !self.saves.contains(k) && (self.looked_at.contains(k) || !self.outgoing.contains(k));
            let mut ends: BTreeMap<i32, i32> = self.touched.iter().filter(|(k, _)| own(k)).map(|(k, n)| (*k, *k + *n as i32)).collect();
            for k in list.iter().filter(|k| !self.outgoing.contains(k)) {
                ends.entry(*k).or_insert(*k + 1);
            }
            let starts: Vec<i32> = ends.keys().copied().chain(self.saves.iter().copied()).chain([top]).collect::<BTreeSet<_>>().into_iter().collect();
            let mut out: Vec<(i32, i32)> = Vec::new();
            for (k, end) in ends {
                let next = starts.iter().find(|s| **s > k).copied().filter(|_| list.contains(&k)).unwrap_or(end);
                let end = end.max(next);
                match out.last_mut().filter(|o| k < o.1) {
                    Some(o) => o.1 = o.1.max(end),
                    None => out.push((k, end)),
                }
            }
            return out;
        }
        let list: Vec<i32> = list.into_iter().collect();
        list.iter()
            .enumerate()
            .map(|(n, k)| {
                let mut end = if *k < top { top } else { k + self.front.abi.word as i32 };
                end = self.saves.range(k + 1..).next().map_or(end, |s| end.min(*s));
                end = list.get(n + 1).map_or(end, |next| end.min(*next));
                end = self.stored.range(k + 1..end.max(k + 1)).find(|k| self.looked_at.contains(k)).map_or(end, |own| *own);
                // As far as the last thing wider than a number in it goes.
                let wide = large.range(k + 1..=k + 16).next().copied().unwrap_or(k + 1);
                // A function that calls others keeps the stack even: with an even number of words
                // above it, the frame's own top word only fills it up.
                let first = self.saves.range(..top).next().copied().unwrap_or(top);
                let odd = self.front.abi.word == 8 && !self.sites.is_empty() && (top + 8 - first) % 16 == 8;
                if *k < end - 8 && (end == top || end == first) && odd {
                    end -= 8;
                }
                (*k, end.max(wide))
            })
            .collect()
    }
}

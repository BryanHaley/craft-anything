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
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode, evaluate};
use crate::program::{Function, Program};
use crate::shape::{Gives, Param, Proto, Target};
use crate::tree::Ty;
use crate::ssa::{Callee, End, Id, Kind, Loc, Regs, Ssa, Text};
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
    /// What a function no other file calls may take arguments in besides.
    own: Vec<Reg>,
    floats: Vec<Reg>,
    kept: Vec<Reg>,
    small: Vec<Reg>,
    sp: Reg,
    result: Reg,
    upper: Option<Reg>,
    float: Option<Reg>,
    link: Option<Reg>,
    zero: Option<Reg>,
    /// Says how fractions are rounded, where instructions change it.
    control: Option<Reg>,
    variadic: Option<Reg>,
    /// What the small-data register holds.
    gp: u32,
    big: bool,
    /// Every variable is read from its place on the stack ([`crate::language::Language::flat`]).
    pub flat: bool,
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
    pub copied: BTreeSet<usize>,
    /// Each way back: where, to what, the stack pointer after it, and the registers callers count on.
    ends: Vec<Way>,
    /// Jumps written as something else, found and read as what they are.
    pub undone: BTreeSet<u32>,
    /// What's wrong for a function with the ways back, as compilers make them.
    pub odd_ends: Vec<(u32, &'static str)>,
    /// The first block with a call where the stack's depth isn't known.
    lost: Option<usize>,
    /// It uses something nothing has set.
    unset: bool,
    /// The code as it was followed.
    pub code: Code,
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
            own: all(abi.own),
            floats: all(abi.floats),
            kept: all(abi.kept),
            small: all(abi.small),
            sp: get(lifter.processor.stack)?,
            result: get(abi.result)?,
            upper: abi.upper.and_then(get),
            float: abi.float.and_then(get),
            link: abi.link.and_then(get),
            zero: abi.zero.and_then(get),
            control: get("FPUControlWord"),
            variadic: abi.variadic.and_then(get),
            gp,
            big: lifter.processor.big_endian,
            flat: false,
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

    /// The slot of the n-th of the registers only the file's own functions take arguments in.
    fn own_slot(&self, n: usize) -> i32 {
        ARGUMENTS + 0x2000 + 8 * n as i32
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

    /// Whether an argument may come in a register.
    fn takes_in(&self, r: u32) -> bool {
        self.ints.iter().chain(&self.floats).chain(&self.own).any(|x| inside(x, r))
    }

    /// The register `mov r, [esp]; ret` puts its caller's address in.
    pub fn thunk(&self, image: &Image, at: u32) -> Option<u32> {
        match *image.from(at).filter(|_| self.abi.pushes == 4)?.get(..4)? {
            [0x8b, r, 0x24, 0xc3] if r & 0xc7 == 0x04 => Some(4 * u32::from(r >> 3 & 7)),
            _ => None,
        }
    }

    /// Whether a call may change a register.
    fn lost(&self, r: u32) -> bool {
        !(self.kept.iter().chain(&self.small).chain(&self.zero).any(|x| inside(x, r)) || inside(&self.sp, r) || self.control.is_some_and(|c| inside(&c, r)))
    }

    /// Each register as wide as the widest thing done with it, so that a number of eight bytes in
    /// two registers is one value, and one of four in a wider register is no wider.
    fn registers(&self, c: &Code) -> BTreeMap<u32, u32> {
        let mut spans: Vec<Reg> = vec![self.sp];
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
        let out = self.follow(p, f, protos, lifter, false)?;
        if !out.unset {
            return Some(out);
        }
        // Its compiler may have looked at what the callees leave alone.
        let with = self.follow(p, f, protos, lifter, true).filter(|b| b.odd.is_none());
        Some(with.unwrap_or(out))
    }

    /// The same; `keeps` when registers a callee in the file doesn't change stay as they were.
    fn follow(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, lifter: &Lifter, keeps: bool) -> Option<Built> {
        // A jump through a table says where it goes only once its address is worked out.
        let (mut tables, mut undone) = (BTreeMap::new(), BTreeSet::new());
        loop {
            let mut code = Code::read(&p.image, f, &tables, &p.never, lifter)?;
            let mut stops = BTreeSet::new();
            let mut out = self.link(p, f, protos, &code, &stops, keeps)?;
            for _ in 0..60 {
                let Some(b) = out.lost else { break };
                if !crate::untangle::untangle(&mut code, &out.ssa, b, self.sp.0, &p.image, &mut stops) {
                    break;
                }
                out = self.link(p, f, protos, &code, &stops, keeps)?;
            }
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
                crate::narrow::unasked(&mut out.ssa);
                out.code = code;
                self.name_arguments(&mut out.ssa);
                out.gives = self.gives_back(&out, protos);
                let known = protos.get(&f.entry).map_or(Gives::Nothing, |p| p.gives);
                self.keep_result(&mut out.ssa, wider(out.gives, known));
                crate::copies::join(&mut out.ssa);
                if self.abi.pushes == 4 {
                    crate::copies::halves(&mut out.ssa);
                }
                crate::narrow::narrow(&mut out.ssa);
                crate::floats::ordered(&mut out.ssa);
                counted(&mut out.ssa);
                out.ssa.links();
                let missing = self.missing(&out.ssa);
                out.unset = out.odd.is_none() && missing.is_some();
                out.odd = out.odd.or(missing);
                return Some(out);
            }
        }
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

    fn link(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, code: &Code, stops: &BTreeSet<u32>, keeps: bool) -> Option<Built> {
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
        let sums = if self.abi.pushes == 4 { self.sums(code) } else { BTreeSet::new() };
        let steps = Rc::new(if self.abi.pushes == 4 { code.instructions.clone() } else { BTreeMap::new() });
        let mut moving = Some(BTreeSet::new());
        let (mut round, mut tries, mut only) = (0, 0, None);
        loop {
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
                sums: BTreeSet::new(),
                steps: Rc::clone(&steps),
            };
            let (w, word, sp) = (Rc::clone(&widths), self.abi.word, self.base());
            let width = move |_: &Regs, r: u32| w.get(&r).copied().unwrap_or(word);
            let mut weave = Weave::new(s, wide.clone(), Box::new(width));
            weave.base = sp;
            weave.sp = (self.abi.pushes > 0).then_some(Loc::Reg(self.sp.0));
            weave.s.sums.clone_from(&sums);
            weave.moving.clone_from(&moving);
            weave.only.clone_from(&only);
            let mut b = Build {
                front: self,
                image: &p.image,
                protos,
                widths: &widths,
                weave,
                temps: vec![HashMap::new(); blocks.len()],
                touched: BTreeMap::new(),
                looked_at: BTreeSet::new(),
                stored: BTreeSet::new(),
                saves: BTreeSet::new(),
                fresh: BTreeMap::new(),
                lost: None,
                stops,
                changes: keeps.then_some(&p.changes),
                given: BTreeSet::new(),
                odd: None,
                goes: false,
                tails: BTreeSet::new(),
                copied: BTreeSet::new(),
                ends: Vec::new(),
            };
            for k in b.weave.order() {
                b.weave.try_seal();
                b.weave.here = k;
                b.block(k, code);
                b.weave.filled[k] = true;
            }
            b.weave.try_seal();
            let moved = b.weave.moved();
            if !moved.is_empty() {
                tries += 1;
                if let Some(m) = &mut moving {
                    m.extend(moved);
                }
                // Too many pointers that go along: only the frame's register, then none but the stack's.
                only = match tries {
                    0..12 => None,
                    12..24 => Some(self.kept.iter().map(|r| Loc::Reg(whole(&widths, *r).0)).collect()),
                    _ => Some(Vec::new()),
                };
                continue;
            }
            b.weave.s.settle();
            let next = b.extents();
            let more: BTreeSet<i32> = b.touched.iter().filter(|(_, n)| **n == 8).map(|(k, _)| *k).collect();
            if round >= 3 || (next == objects && more == wide) {
                return Some(Built {
                    ssa: b.weave.s,
                    odd: b.odd,
                    gives: Gives::Nothing,
                    tails: b.tails,
                    copied: b.copied,
                    ends: b.ends,
                    undone: BTreeSet::new(),
                    odd_ends: Vec::new(),
                    unset: false,
                    lost: b.weave.clash.iter().copied().find(|m| crate::untangle::matters(code, *m, self.sp.0)).or(b.lost),
                    code: Code::default(),
                });
            }
            objects = next;
            wide = more;
            round += 1;
        }
    }

    /// Instructions that only add a number to a register: an address the source had by itself.
    fn sums(&self, code: &Code) -> BTreeSet<u32> {
        let (mut out, mut no) = (BTreeSet::new(), BTreeSet::new());
        for o in &code.ops {
            let at = o.addr as u32;
            match (o.code, o.out) {
                (OpCode::Load | OpCode::Store, _) => _ = no.insert(at),
                (OpCode::Int(IntOp::Add), Some(v)) if o.ins.iter().any(|i| i.space == Space::Const) && !inside(&self.sp, v.offset as u32) => _ = out.insert(at),
                _ => {}
            }
            no.extend(o.ins.iter().chain(&o.out).any(|v| v.space == Space::Ram).then_some(at));
        }
        out.retain(|a| !no.contains(a));
        out
    }

    /// What the source would have to say and can't: a value nobody gave, or a place on the stack
    /// that isn't a variable's.
    fn missing(&self, s: &Ssa) -> Option<String> {
        let live = s.live();
        let unknown = |i: Id| match s.node(i).kind {
            Kind::Stack(k) if !s.objects.iter().any(|(a, b)| k >= *a && k <= *b) => Some("a place on the stack that isn't any variable's"),
            Kind::Entry(Loc::Reg(_)) => Some("what was in a register before the function"),
            Kind::Entry(Loc::Slot(k)) if k < self.base() + self.abi.first => Some("what its caller has on the stack"),
            Kind::Undef => Some("a value nothing has set"),
            _ => None,
        };
        let used = s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.kind != Kind::Phi).flat_map(|(_, n)| n.ins.iter().map(|i| (*i, n.addr)));
        let ends = s.blocks.iter().filter_map(|b| match b.end {
            End::If { cond, .. } => Some((cond, b.start)),
            End::Switch { value, .. } => Some((value, b.start)),
            _ => None,
        });
        let bits = s.nodes.iter().enumerate().filter(|(k, _)| live[*k]).find_map(|(_, n)| {
            let Kind::Op(OpCode::Float(o)) = n.kind else { return None };
            let whole = |i: &Id| matches!(s.node(*i).kind, Kind::Op(OpCode::Int(_) | OpCode::Piece | OpCode::Subpiece | OpCode::Popcount));
            (o != FloatOp::IntToFloat && n.ins.iter().any(whole)).then(|| format!("a fraction made of a number's bits at {:x}", n.addr))
        });
        used.chain(ends).find_map(|(i, at)| Some(format!("it uses {} at {at:x}", unknown(i)?))).or(bits)
    }

    /// Read every register argument as its slot.
    fn name_arguments(&self, s: &mut Ssa) {
        for n in &mut s.nodes {
            if let Kind::Entry(Loc::Reg(r)) = n.kind
            {
                if let Some((k, float)) = self.argument(r) {
                    n.kind = Kind::Entry(Loc::Slot(self.slot(k, float)));
                } else if let Some(k) = self.own.iter().position(|x| inside(x, r)) {
                    n.kind = Kind::Entry(Loc::Slot(self.own_slot(k)));
                }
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
                Gives::Int(n) => (low(s, eax, n.max(4)), none, none),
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
            let copied = |k: usize| !float && b.copied.contains(&k);
            while let Some((id, k)) = todo.pop() {
                let id = s.resolve(id);
                if !seen.insert(id) {
                    continue;
                }
                let n = s.node(id);
                match &n.kind {
                    // A register that's as it was: nothing was given.
                    Kind::Undef => return None,
                    Kind::Entry(_) if !copied(k) => return None,
                    Kind::Phi => {
                        todo.extend(n.ins.iter().copied().zip(s.blocks[n.block as usize].preds.iter().copied()));
                        continue;
                    }
                    Kind::Gave(_) => {
                        let Kind::Call(c) = &s.node(n.ins[0]).kind else { return None };
                        let known = if let Target::Direct(t) = c.target { protos.get(&t).filter(|p| !p.open) } else { None };
                        size = size.max(match known.map(|p| p.gives) {
                            None => n.size.min(if float { 8 } else { self.abi.word }),
                            Some(Gives::Int(m)) if !float => m,
                            Some(Gives::Real(m)) if float => m,
                            Some(Gives::Long) if !float => self.abi.word,
                            Some(_) => return None,
                        });
                        some |= b.tails.contains(&k) || copied(k);
                        continue;
                    }
                    Kind::Const(c) => {
                        some = true;
                        size = size.max(if n.size > 4 && *c >> 32 != 0 { 8 } else { 4 });
                    }
                    // Clearing the upper half comes with any change of the lower one.
                    Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => {
                        size = size.max(s.node(n.ins[0]).size.max(4));
                        let x = s.resolve(n.ins[0]);
                        some |= !matches!(s.node(x).kind, Kind::Entry(_)) && !live[x as usize] || copied(k);
                        continue;
                    }
                    Kind::Op(OpCode::Piece) if float => size = size.max(s.node(n.ins[1]).size),
                    _ => size = size.max(n.size),
                }
                some |= !live[id as usize] || copied(k);
            }
            some.then_some(size)
        };
        if let Some(n) = look(whole, false) {
            return Gives::Int(n.min(self.abi.word));
        }
        if s.regs.st0 >= NOWHERE {
            return Gives::Nothing;
        }
        look(real, true).map_or(Gives::Nothing, |n| Gives::Real(n.clamp(4, 8)))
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
        for (a, b) in s.objects.iter().filter(|(a, _)| *a >= 4) {
            sizes.entry(*a).or_insert(if self.flat { (b - a) as u32 } else { self.abi.word });
        }
        let word = self.abi.word;
        let mut out = Vec::new();
        let ints: Vec<i32> = (0..self.ints.len()).map(|n| self.slot(n, false)).collect();
        let floats: Vec<i32> = (0..self.floats.len()).map(|n| self.slot(n, true)).collect();
        let last = |l: &[i32]| l.iter().rposition(|k| sizes.contains_key(k)).map_or(0, |n| n + 1);
        let own: Vec<i32> = (0..self.own.len()).map(|n| self.own_slot(n)).collect();
        for k in own.iter().take(last(&own)) {
            out.push(Param { slot: *k, size: word, float: false });
        }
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

    /// Where a function finds arguments of these types, where that's plain.
    fn known_arguments(&self, types: &[Ty]) -> Option<Vec<Param>> {
        let (mut ints, mut floats, mut at) = (0, 0, self.past());
        let word = self.abi.word;
        let mut out = Vec::new();
        for t in types {
            let size = t.size().max(4);
            let (n, list, float) = if t.is_float() && !self.floats.is_empty() { (&mut floats, &self.floats, true) } else { (&mut ints, &self.ints, false) };
            if t.is_float() && self.abi.shared || size > word && !self.ints.is_empty() && !float {
                return None;
            }
            if *n < list.len() {
                out.push(Param { slot: self.slot(*n, float), size, float });
                *n += 1;
            } else {
                out.push(Param { slot: at, size, float: false });
                at += size.max(word) as i32;
            }
        }
        Some(out)
    }

    /// How many registers of its compiler's choice a function takes arguments in, if any, and
    /// whether there are more on the stack.
    pub fn own_arguments(&self, p: &Proto) -> Option<(u32, bool)> {
        let mine = |a: &&Param| (0..self.own.len()).any(|n| self.own_slot(n) == a.slot);
        let n = p.params.iter().filter(mine).count();
        (n > 0).then_some((n as u32, p.params.len() > n))
    }

    /// Where the arguments a function has no names for start: only the address of the last is
    /// looked at, as `va_start` does.
    fn rest(&self, s: &Ssa, params: &[Param]) -> Option<i32> {
        let last = params.last().filter(|a| params.len() > 1 && a.slot >= self.past() && a.slot < ARGUMENTS && self.abi.pushes == 4)?;
        let live = s.live();
        let mut only = false;
        for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
            for (k, i) in n.ins.iter().enumerate() {
                if let Kind::Stack(o) = s.node(*i).kind
                    && o >= last.slot
                {
                    only = o == last.slot && !(k == 0 && matches!(n.kind, Kind::Load | Kind::Store));
                    if !only {
                        return None;
                    }
                }
            }
        }
        (only && s.objects.iter().any(|o| o.0 == last.slot)).then_some(last.slot)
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
        for (e, k) in &p.known {
            let params = self.known_arguments(&k.takes(self.abi.word)).unwrap_or_default();
            let open = k.varargs() || params.is_empty() && !k.takes(self.abi.word).is_empty();
            let gives = k.gives(self.abi.word);
            out.insert(*e, Proto { returns: !p.never.contains(e), open, varargs: k.varargs(), gives, params, name: Some(k.name.into()), ..Proto::default() });
        }
        for _ in 0..3 {
            let before = out.clone();
            for (e, f) in &p.functions {
                let Some(b) = self.build(p, f, &out, lifter) else {
                    // Only its callers say what it takes.
                    if let Some(pr) = out.get_mut(e) {
                        pr.open = true;
                    }
                    continue;
                };
                let mut params = self.takes(&b.ssa);
                let rest = self.rest(&b.ssa, &params);
                params.retain(|a| rest.is_none_or(|k| a.slot != k));
                for (t, g) in taken(&b.ssa) {
                    if let Some(pr) = out.get_mut(&t).filter(|p| p.name.is_none()) {
                        pr.gives = wider(pr.gives, g);
                    }
                }
                if let Some(pr) = out.get_mut(e) {
                    pr.params = params;
                    pr.rest = rest;
                    pr.varargs = rest.is_some();
                    pr.open = rest.is_some();
                    pr.gives = wider(pr.gives, b.gives);
                }
            }
            if out == before {
                break;
            }
        }
        out
    }
}

/// Flags a subtraction leaves besides its result compare the result: `if (--n == 0)`.
fn counted(s: &mut Ssa) {
    let live = s.live();
    let mut subs: HashMap<u32, Vec<Id>> = HashMap::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        if n.kind == Kind::Op(OpCode::Int(IntOp::Subtract)) && s.resolve(k as Id) == k as Id {
            subs.entry(n.block).or_default().push(k as Id);
        }
    }
    let same = |a: Id, b: Id| s.resolve(a) == s.resolve(b) || s.constant(a).is_some() && s.constant(a) == s.constant(b);
    let mut found = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        // A jump on the opposite asks it at the jump's own address.
        let like = |x: &Id| *x != k as Id && n.ins.len() == 2 && (0..2).all(|j| same(n.ins[j], s.nodes[*x as usize].ins[j]));
        let Some(sub) = subs.get(&n.block).into_iter().flatten().copied().rfind(|x| like(x) && s.nodes[*x as usize].addr <= n.addr) else { continue };
        let of = &s.nodes[sub as usize];
        // Something other than this instruction's own flags needs the difference.
        let wanted = |u: &crate::ssa::Node| u.addr != of.addr && u.ins.iter().any(|i| s.resolve(*i) == sub);
        let kept = s.nodes.iter().enumerate().any(|(j, u)| live[j] && wanted(u));
        let given = s.blocks.iter().any(|b| matches!(b.end, End::Return { eax, edx, .. } if s.resolve(eax) == sub || s.resolve(edx) == sub));
        if !kept && !given {
            continue;
        }
        match n.kind {
            Kind::Op(op @ OpCode::Int(IntOp::Equal | IntOp::NotEqual)) => found.push((k, sub, Some(op))),
            // `n-- > 0`, asked of the one or the other.
            Kind::Op(op @ OpCode::Int(IntOp::LessThanOrEqual(IntSign::Signed))) if s.constant(n.ins[1]) == Some(1) => found.push((k, sub, Some(op))),
            // One was taken from nothing, which is found by the borrow.
            Kind::Op(OpCode::Int(IntOp::LessThan(IntSign::Unsigned))) if s.constant(n.ins[1]) == Some(1) => {
                found.push((k, sub, None));
            }
            _ => {}
        }
    }
    for (k, sub, op) in found {
        let zero = s.number(if op.is_some() { 0 } else { u64::MAX }, s.node(sub).size, k as Id);
        s.nodes[k].kind = Kind::Op(op.unwrap_or(OpCode::Int(IntOp::Equal)));
        s.nodes[k].ins = vec![sub, zero];
    }
}

/// The whole of a register as a function uses it.
fn whole(widths: &BTreeMap<u32, u32>, r: Reg) -> Reg {
    widths.range(..=r.0).next_back().filter(|(a, n)| r.0 < **a + **n).map_or(r, |(a, n)| (*a, *n))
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
fn taken(s: &Ssa) -> Vec<(u32, Gives)> {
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
    for b in &s.blocks {
        if let End::Return { eax, st0, .. } = b.end {
            for v in [eax, st0] {
                let v = s.resolve(v);
                let e = size.entry(v).or_default();
                *e = (*e).max(s.node(v).size);
            }
        }
    }
    let mut out = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let Kind::Gave(Loc::Reg(l)) = n.kind else { continue };
        let Kind::Call(c) = &s.node(n.ins[0]).kind else { continue };
        let Target::Direct(t) = c.target else { continue };
        // One that's only handed on to this function's own caller may be left over.
        let Some(w) = size.get(&(k as Id)).copied() else { continue };
        let gives = match l {
            l if l == s.regs.eax => Gives::Int(w),
            l if l == s.regs.edx => Gives::Long,
            _ => Gives::Real(w.min(8)),
        };
        out.push((t, gives));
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
    lost: Option<usize>,
    /// Functions that don't come back from here.
    stops: &'a BTreeSet<u32>,
    /// The registers each function of the file may change, when others are to be kept.
    changes: Option<&'a BTreeMap<u32, BTreeSet<u32>>>,
    /// Slots calls take their arguments from.
    given: BTreeSet<i32>,
    odd: Option<String>,
    /// The instruction being read jumps, calls or returns.
    goes: bool,
    tails: BTreeSet<usize>,
    copied: BTreeSet<usize>,
    ends: Vec<Way>,
}

impl Build<'_> {
    fn block(&mut self, b: usize, code: &Code) {
        let (range, go) = &code.blocks[b];
        if let [p] = self.weave.s.blocks[b].preds[..] {
            self.temps[b] = self.temps[p].clone();
        }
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
            if let Some(next) = self.asks_where(o, code) {
                self.here(o, next);
                continue;
            }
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

    /// The address after a call whose only use is to learn it, as x86 code that can be anywhere
    /// does: of the very next instruction, or of a function that gives back where it returns to.
    fn asks_where(&self, o: &Op, code: &Code) -> Option<u32> {
        if o.code != OpCode::Call || self.front.abi.pushes != 4 {
            return None;
        }
        let (at, to) = (o.addr as u32, o.ins.first()?.offset as u32);
        let next = at + code.instructions.get(&at)?;
        (to == next || self.front.thunk(self.image, to).is_some()).then_some(next)
    }

    fn here(&mut self, o: &Op, next: u32) {
        let (addr, to) = (o.addr as u32, o.ins[0].offset as u32);
        let v = self.weave.put(Kind::Const(u64::from(next)), Vec::new(), 4, addr);
        if to == next {
            let sp = self.register(self.front.sp.0, 4, addr);
            return self.store(sp, v, addr);
        }
        if let Some(r) = self.front.thunk(self.image, to) {
            self.write_register(r, v, addr);
            let sp = self.register(self.front.sp.0, 4, addr);
            let four = self.weave.put(Kind::Const(4), Vec::new(), 4, addr);
            let up = self.weave.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![sp, four], 4, addr);
            self.write_register(self.front.sp.0, up, addr);
        }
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
        // An argument read from the stack, with nothing looking at the register after.
        if self.front.abi.pushes > 0 && ops.iter().any(|o| o.addr == last.addr && o.code == OpCode::Load) {
            let reads = |o: &Op| o.ins.iter().any(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
            return !ops.iter().rev().take_while(|o| o.addr != last.addr).any(reads);
        }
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
        let v = match o.code {
            OpCode::Load => self.load(ins[0], out.size, addr),
            OpCode::Int(IntOp::Bitwise(BoolOp::And)) if let Some(k) = self.aligned(&ins) => self.weave.put(Kind::Stack(k), Vec::new(), out.size, addr),
            // Told to round towards zero, which is how C makes a whole number.
            OpCode::Float(FloatOp::Round) if self.towards_zero(addr) => ins[0],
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

    /// Whether the floating-point unit's control word isn't the one the function was given.
    fn towards_zero(&mut self, addr: u32) -> bool {
        let Some(c) = self.front.control else { return false };
        let v = self.register(c.0, c.1, addr);
        !matches!(self.weave.s.node(v).kind, Kind::Entry(_))
    }

    /// The stack pointer brought down to a round address: its caller's was one before the call.
    fn aligned(&self, ins: &[Id]) -> Option<i32> {
        let (s, f) = (&self.weave.s, self.front);
        let [a, b] = ins[..] else { return None };
        let (Kind::Stack(k), Kind::Const(c)) = (&s.node(a).kind, &s.node(b).kind) else { return None };
        let step = (*c as i32).checked_neg().filter(|n| (8..=128).contains(n) && n.count_ones() == 1)?;
        let top = f.base() + f.abi.pushes;
        (f.abi.pushes > 0).then(|| (k - top).div_euclid(step) * step + top)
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
        // A slot of the table of addresses holds what a linker put there.
        if let Some(a) = self.weave.s.constant(at).map(|a| a as u32)
            && size == self.front.abi.word
            && self.image.section(a).is_some_and(|s| s.name == "addresses")
            && let Some(v) = self.image.read(a, size as usize).and_then(|b| Order { big: self.front.big }.get(b, 0, size as u8))
        {
            return self.weave.put(Kind::Const(v), Vec::new(), size, addr);
        }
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
        self.weave.effect(Kind::Load, vec![at], size, addr)
    }

    fn store(&mut self, at: Id, v: Id, addr: u32) {
        let (at, v) = (self.weave.s.resolve(at), self.weave.s.resolve(v));
        let size = self.weave.s.node(v).size;
        if let Kind::Stack(k) = self.weave.s.node(at).kind {
            // An old value kept, the way back among them: nothing in the source says so.
            if let Kind::Entry(Loc::Reg(r)) = self.weave.s.node(v).kind
                && self.front.control.is_none_or(|c| !inside(&c, r))
                && (!self.front.lost(r) || self.front.link.is_some_and(|l| inside(&l, r)) || self.front.abi.pushes > 0 && !self.front.takes_in(r))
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

    /// How wide the value put in an argument's register since the entry or the last call is.
    fn given(&mut self, r: Reg, addr: u32) -> Option<u32> {
        let (a, w) = whole(self.widths, r);
        if !self.widths.contains_key(&a) {
            return None;
        }
        let v = self.weave.get(Loc::Reg(a), 0, w, addr);
        if self.left(v, a, &mut BTreeSet::new()) {
            return None;
        }
        // A number of four bytes, whatever the register has room for.
        let n = self.weave.s.node(v);
        let low = match n.kind {
            Kind::Const(c) => c >> 31 == 0,
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => self.weave.s.node(n.ins[0]).size <= 4,
            _ => false,
        };
        Some(if low { w.min(4) } else { w })
    }

    /// Whether a value is what a register held before the function put anything there.
    fn left(&self, v: Id, r: u32, seen: &mut BTreeSet<Id>) -> bool {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        match n.kind {
            Kind::Undef => true,
            // The upper half of a result is seldom looked at.
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.edx) => true,
            // Nor is there a fraction where the function called isn't known to give one.
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.st0) && l != Loc::Reg(self.weave.s.regs.eax) => {
                !matches!(&self.weave.s.node(n.ins[0]).kind, Kind::Call(c) if matches!(c.proto.gives, Gives::Real(_)))
            }
            Kind::Entry(l) => l == Loc::Reg(r),
            Kind::Phi => !seen.insert(v) || n.ins.iter().all(|i| self.left(*i, r, seen)),
            _ => false,
        }
    }

    /// The arguments a call seems to have: registers something was put in, and the stack's places
    /// after them.
    fn guess(&mut self, addr: u32, depth: i32) -> Vec<Param> {
        let f = self.front;
        let ints: Vec<Option<u32>> = f.ints.iter().map(|r| self.given(*r, addr)).collect();
        let floats: Vec<Option<u32>> = f.floats.iter().map(|r| self.given(*r, addr)).collect();
        let last = |l: &[Option<u32>]| l.iter().rposition(Option::is_some).map_or(0, |n| n + 1);
        let mut out: Vec<Param> = Vec::new();
        for (n, w) in ints.iter().take(last(&ints)).enumerate() {
            out.push(Param { slot: f.slot(n, false), size: w.unwrap_or(f.abi.word), float: false });
        }
        for (n, w) in floats.iter().take(last(&floats)).enumerate() {
            let a = Param { slot: f.slot(n, true), size: w.unwrap_or(4).min(8), float: true };
            match out.get_mut(n).filter(|_| f.abi.shared) {
                Some(o) if ints[n].is_none() => *o = a,
                Some(_) => {}
                None => out.push(a),
            }
        }
        let first = out.len();
        if out.len() >= f.ints.len() {
            // As the callee sees it, and as this function does.
            let mut k = f.past();
            while self.fresh.contains_key(&(k - f.base() + depth)) && !self.weave.object_at(k - f.base() + depth) && out.len() < 24 {
                let size = self.fresh.get(&(k - f.base() + depth)).copied().unwrap_or(4).max(4);
                out.push(Param { slot: k, size, float: false });
                k += size.max(f.abi.word) as i32;
            }
        }
        // Room to keep the stack at a round address, made by pushing any register at all.
        let held = |b: &Self, a: &Param| b.weave.s.at_end[b.weave.here].get(&Loc::Slot(a.slot - f.base() + depth)).map(|v| b.weave.s.resolve(*v));
        if f.abi.frame > 0 && (depth - f.base() - f.abi.pushes).rem_euclid(f.abi.frame) == 0 {
            if let [.., a, b] = out[first..]
                && let (Some(x), Some(y)) = (held(self, &a), held(self, &b))
                && x == y
                && !matches!(self.weave.s.node(x).kind, Kind::Const(_) | Kind::Stack(_))
            {
                out.truncate(out.len() - 2);
            } else if let [.., b] = out[first..]
                && let Some(y) = held(self, &b)
                && (matches!(self.weave.s.node(y).kind, Kind::Undef | Kind::Entry(Loc::Reg(_))) || self.weave.s.node(y).kind == Kind::Gave(Loc::Reg(self.weave.s.regs.edx)))
            {
                out.pop();
            }
        }
        out
    }

    /// The value a call passes for one of its parameters.
    fn passed(&mut self, a: &Param, depth: i32, addr: u32) -> Id {
        let f = self.front;
        if let Some(n) = (0..f.own.len()).find(|n| f.own_slot(*n) == a.slot) {
            return self.register(f.own[n].0, f.own[n].1, addr);
        }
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
        self.given.insert(a.slot - f.base() + depth);
        let at = self.weave.put(Kind::Stack(a.slot - f.base() + depth), Vec::new(), f.abi.word, addr);
        self.load(at, a.size, addr)
    }

    fn call(&mut self, target: Target, to: Option<Id>, addr: u32, tail: bool) -> Id {
        let f = self.front;
        let sp = self.register(f.sp.0, f.sp.1, addr);
        // The stack as the callee finds it: the way back is on it, whoever put it there.
        let depth = if let Kind::Stack(k) = self.weave.s.node(sp).kind {
            k
        } else {
            if f.abi.pushes > 0 {
                self.lost.get_or_insert(self.weave.here);
                self.odd = Some(format!("how deep the stack is at the call at {addr:x} isn't known"));
            }
            0
        };
        let known = match target {
            Target::Direct(t) | Target::Import(t) => self.protos.get(&t).cloned(),
            Target::Pointer => None,
        };
        let mut proto = known.unwrap_or_else(|| Proto { returns: true, open: true, ..Proto::default() });
        if proto.open {
            let named = std::mem::replace(&mut proto.params, self.guess(addr, depth));
            let have = proto.params.len();
            proto.params.extend(named.into_iter().skip(have));
            if let Some(r) = f.variadic.filter(|r| self.widths.contains_key(&whole(self.widths, *r).0)) {
                let n = self.register(r.0, 4, addr);
                proto.varargs |= self.weave.s.constant(n).is_some_and(|n| n <= 8);
            }
        }
        if matches!(target, Target::Direct(t) if self.stops.contains(&t)) {
            proto.returns = false;
        }
        let word = f.abi.word;
        let mut ins = vec![match (target, to) {
            (Target::Pointer, Some(to)) => to,
            (Target::Direct(t) | Target::Import(t), _) => self.weave.put(Kind::Const(u64::from(t)), Vec::new(), word, addr),
            _ => self.weave.put(Kind::Undef, Vec::new(), word, addr),
        }];
        for a in proto.params.clone() {
            ins.push(self.passed(&a, depth, addr));
        }
        let id = self.weave.effect(Kind::Call(Box::new(Callee { target, proto, slot: None, helper: None })), ins, word, addr);
        let r = self.weave.s.regs;
        let changed = match target {
            Target::Direct(t) => self.changes.and_then(|c| c.get(&t)),
            _ => None,
        };
        let same = |a: u32, n: u32| changed.is_some_and(|c| c.range(a..a + n).next().is_none());
        for (a, n) in self.widths.iter().filter(|(a, n)| f.lost(**a) && !same(**a, **n)) {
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
        // A pointer that goes down starts at the last of what it's for.
        let down = |o: i32| {
            s.nodes.iter().enumerate().any(|(id, n)| {
                let less = |i: Id| {
                    let x = s.node(i);
                    let c = x.ins.get(1).and_then(|c| s.constant(*c));
                    match x.kind {
                        Kind::Op(OpCode::Int(IntOp::Add)) => c.is_some_and(|c| (c as i32) < 0) && s.resolve(x.ins[0]) == id as Id,
                        Kind::Op(OpCode::Int(IntOp::Subtract)) => c.is_some_and(|c| c as i32 > 0) && s.resolve(x.ins[0]) == id as Id,
                        _ => false,
                    }
                };
                live[id] && n.kind == Kind::Phi && n.ins.iter().any(|i| s.node(*i).kind == Kind::Stack(o)) && n.ins.iter().any(|i| less(*i))
            })
        };
        let last: Vec<i32> = list.iter().copied().filter(|o| down(*o)).collect();
        for o in last {
            let one = |n: &crate::ssa::Node| n.kind != Kind::Phi && n.ins.iter().any(|i| s.node(*i).kind == Kind::Stack(o));
            if list.range(..o).next_back().is_some() && !s.nodes.iter().enumerate().any(|(id, n)| live[id] && one(n)) {
                list.remove(&o);
            }
        }
        // An address that's only compared with others is where the one below it ends.
        let ends: BTreeSet<i32> = if self.front.flat {
            BTreeSet::new()
        } else {
            let compares = |n: &crate::ssa::Node| {
                matches!(n.kind, Kind::Op(OpCode::Int(IntOp::LessThan(_) | IntOp::LessThanOrEqual(_) | IntOp::Equal | IntOp::NotEqual)))
            };
            let only = |o: i32| {
                s.nodes.iter().enumerate().all(|(id, n)| !live[id] || compares(n) || !n.ins.iter().any(|i| s.node(*i).kind == Kind::Stack(o)))
            };
            list.iter().copied().filter(|o| list.range(..*o).next().is_some() && only(*o)).collect()
        };
        list.retain(|o| !ends.contains(o));
        let top = self.front.base();
        let own = |k: &i32| if *k < top { !self.saves.contains(k) && !self.given.contains(k) } else { *k >= self.front.past() };
        let flat: BTreeMap<i32, u32> = self.touched.iter().filter(|(k, _)| self.front.flat && own(k) && !list.contains(k)).map(|(k, n)| (*k, *n)).collect();
        list.extend(flat.keys());
        let list: Vec<i32> = list.into_iter().collect();
        let above = top + self.front.abi.pushes;
        let kept = self.saves.range(..top).next().map_or(self.front.abi.pushes, |k| above - k);
        let filled = Some(self.front.abi.frame).filter(|f| *f > 0).map(|f| above - (kept + f - 1) / f * f);
        list.iter()
            .enumerate()
            .map(|(n, k)| {
                if let Some(n) = flat.get(k) {
                    let n = if *k < top { *n } else { (*n).max(self.front.abi.word) };
                    return (*k, k + n as i32);
                }
                let mut end = if *k < top { top } else { k + self.front.abi.word as i32 };
                end = self.saves.range(k + 1..).next().map_or(end, |s| end.min(*s));
                end = list.get(n + 1).map_or(end, |next| end.min(*next));
                end = ends.range(k + 1..).next().map_or(end, |e| end.min(*e));
                // Where optimized code pushes, a place above one that's looked at by its address is
                // part of it: registers that didn't fit are kept below.
                if self.front.flat || self.front.abi.pushes == 0 {
                    end = self.stored.range(k + 1..end.max(k + 1)).find(|k| self.looked_at.contains(k)).map_or(end, |own| *own);
                }
                // As far as the last thing wider than a number in it goes.
                let wide = large.range(k + 1..=k + 16).next().copied().unwrap_or(k + 1);
                end = filled.filter(|f| k < f && *f < end && !self.touched.range(f..&end).any(|_| true)).unwrap_or(end);
                (*k, end.max(wide))
            })
            .collect()
    }
}

//! From machine code to linked values for any processor, going by its P-code and the calling
//! convention ([`crate::abi`]) alone. It gives what [`crate::ssa`] gives for 32-bit Visual C++
//! code, which knows that compiler's stack and helpers and so stays apart.
//!
//! The registers arguments come in are read as argument slots: the later stages then see every
//! convention as one that passes arguments in order.

use crate::abi::Abi;
use crate::field::Order;
use crate::helpers::{Does, Help};
use crate::flow::{Code, Go, Strings, blocks};
use crate::image::Image;
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode, evaluate};
use crate::program::{Function, Program};
use crate::pairs::{self, Halves};
use crate::shape::{Gives, Param, Proto, Target};
use crate::ssa::{Block, Callee, End, Id, Kind, Loc, Node, Regs, Ssa, Text};
use crate::weave::Weave;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// Where the slots of arguments that come in registers start, out of the way of the stack's.
const ARGUMENTS: i32 = 0x10_0000;
/// No register is here.
const NOWHERE: u32 = u32::MAX - 0xff;
/// The most entries a jump table is read for.
const MOST: u32 = 1024;

/// How many arguments, whole numbers all, the C library's functions take that don't take any number.
const TAKES: &[(&str, usize)] = &[
    ("memcpy", 3),
    ("memmove", 3),
    ("memset", 3),
    ("memcmp", 3),
    ("memchr", 3),
    ("strncpy", 3),
    ("strncmp", 3),
    ("strncat", 3),
    ("strcpy", 2),
    ("strcat", 2),
    ("strcmp", 2),
    ("strchr", 2),
    ("strrchr", 2),
    ("strstr", 2),
    ("realloc", 2),
    ("calloc", 2),
    ("strlen", 1),
    ("malloc", 1),
    ("free", 1),
    ("atoi", 1),
];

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
    /// The registers fractions are worked out in.
    fractions: Vec<Reg>,
    /// Outside functions that only go on to where a register says.
    pub via: BTreeMap<u32, Varnode>,
    /// Outside functions that do an operator's work.
    pub helpers: BTreeMap<u32, Help>,
    /// A fraction in two registers has its upper half in the first, whatever the order of bytes.
    pub upper_first: bool,
    /// A number in two registers starts in the first, the third, and so on.
    pub aligned: bool,
    /// What the small-data register holds.
    gp: u32,
    big: bool,
}

/// What building one function told.
#[derive(Debug, Clone)]
pub struct Built {
    pub ssa: Ssa,
    /// Something in it couldn't be read: the reason.
    pub odd: Option<String>,
    /// What it gives back, as far as its own code says.
    pub gives: Gives,
    /// Whether it says itself that it gives something: Thumb code takes the way back in the first
    /// register that has no result in it.
    says: Option<bool>,
    /// Blocks that end by going on in another function.
    tails: BTreeSet<usize>,
    /// Blocks whose last change of the result's register only put another's value there.
    copied: BTreeSet<usize>,
    /// Each way back: where, to what, the stack pointer after it, and the registers callers count on.
    ends: Vec<Way>,
    /// Jumps written as something else, found and read as what they are.
    pub undone: BTreeSet<u32>,
    /// What's wrong for a function with the ways back, as compilers make them.
    pub odd_ends: Vec<(u32, &'static str)>,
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
            fractions: (0..32).filter_map(|n| get(&format!("f{n}"))).collect(),
            via: BTreeMap::new(),
            helpers: BTreeMap::new(),
            upper_first: false,
            aligned: abi.aligned,
            gp,
            big: lifter.processor.big_endian,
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
        // A jump through a table says where it goes only once its address is worked out.
        let (mut tables, mut undone) = (BTreeMap::new(), BTreeSet::new());
        loop {
            let mut code = Code::read(&p.image, f, &tables, &p.never, lifter)?;
            self.see_through(p, &mut code, lifter);
            let mut out = self.link(&p.image, f, protos, &code)?;
            let mut more = false;
            for (b, (r, g)) in code.blocks.iter().enumerate() {
                if matches!(g, Go::Out(None))
                    && let Some(c) = out.ssa.blocks[b].effects.last()
                    && let Some(to) = out.ssa.node(*c).ins.first()
                    && let Some(t) = entries(&out.ssa, *to, &p.image, f)
                {
                    more |= tables.insert(code.ops[r.end - 1].addr as u32, t).is_none();
                }
            }
            // One to a place that's known is a plain jump, hidden.
            let hidden = out.ends.iter().filter_map(|w| Some((w.at, out.ssa.constant(w.to)? as u32 & !self.abi.odd))).collect::<Vec<_>>();
            for (at, to) in hidden.into_iter().filter(|(_, t)| *t >= f.entry && *t < f.end) {
                if tables.insert(at, vec![to]).is_none() {
                    undone.insert(at);
                    more = true;
                }
            }
            if !more {
                out.odd_ends = self.odd_ends(&out);
                out.undone = undone;
                self.name_arguments(&mut out.ssa);
                if self.abi.word == 4 {
                    let h = Halves { big: self.big, upper_first: self.upper_first, step: self.slot(1, false) - self.slot(0, false), registers: ARGUMENTS };
                    pairs::join(&mut out.ssa, h);
                }
                out.gives = self.gives_back(&out, protos);
                let known = protos.get(&f.entry).map_or(Gives::Nothing, |p| p.gives);
                if let (None, Gives::Real(_)) = (self.float, out.gives) {
                    for b in &mut out.ssa.blocks {
                        if let End::Return { eax, st0, .. } = &mut b.end {
                            *st0 = *eax;
                        }
                    }
                }
                let own = matches!(out.gives, Gives::Real(_)) && self.float.is_none();
                self.keep_result(&mut out.ssa, if own { out.gives } else { wider(out.gives, known) });
                pointed_give(&mut out.ssa);
                self.return_apart(&mut out);
                crate::copies::join(&mut out.ssa);
                crate::narrow::narrow(&mut out.ssa, self.abi.pointer.unwrap_or(8));
                as_worked_out(&mut out.ssa);
                return Some(out);
            }
        }
    }

    /// A call of a jump to where a register says is a call of what's there: Thumb code has no
    /// other way to call one.
    fn see_through(&self, p: &Program, code: &mut Code, lifter: &Lifter) {
        // PowerPC compilers keep registers by calling a piece of code for it, and go back by another.
        let named = |o: &Op, what: &str| {
            let name = o.ins.first().and_then(|v| p.names.get(&(v.offset as u32)));
            name.is_some_and(|n| ["gpr", "fpr", "32gpr", "64gpr", "vmx"].iter().any(|r| n.trim_start_matches('_').strip_prefix(what).is_some_and(|n| n.starts_with(r))))
        };
        for (r, go) in &mut code.blocks {
            let o = &mut code.ops[r.end - 1];
            if matches!(go, Go::Out(Some(_))) && named(o, "rest") {
                *go = Go::Return;
                (o.code, o.ins) = (OpCode::Return, Vec::new());
            }
        }
        for o in code.ops.iter_mut().filter(|o| o.code == OpCode::Call) {
            if named(o, "save") || named(o, "rest") {
                (o.code, o.ins) = (OpCode::Copy, vec![Varnode { space: Space::Const, offset: 0, size: 4 }]);
            }
        }
        for o in code.ops.iter_mut().filter(|o| o.code == OpCode::Call) {
            let t = o.ins[0].offset as u32 & !self.abi.odd;
            let jump = || if p.functions.contains_key(&t) { None } else { jump_by(&p.image, t, self.abi.word, lifter) };
            if let Some(r) = self.via.get(&t).copied().or_else(jump) {
                o.code = OpCode::CallIndirect;
                o.ins = vec![r];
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
            let lost = |(r, v): &(u32, Id)| match b.ssa.node(*v).kind {
                Kind::Const(_) | Kind::Op(_) => true,
                Kind::Entry(Loc::Reg(e)) => e != *r,
                _ => false,
            };
            if w.kept.iter().any(lost) {
                out.push((w.at, "a register callers count on isn't as it was"));
            }
        }
        out
    }

    fn link(&self, image: &Image, f: &Function, protos: &BTreeMap<u32, Proto>, code: &Code) -> Option<Built> {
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
        let mut fixed = BTreeMap::new();
        for round in 0..6 {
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
            };
            let (w, word, sp) = (Rc::clone(&widths), self.abi.word, self.base());
            let width = move |_: &Regs, r: u32| w.get(&r).copied().unwrap_or(word);
            let mut weave = Weave::new(s, wide.clone(), Box::new(width));
            weave.base = sp;
            weave.fixed.clone_from(&fixed);
            let mut b = Build {
                front: self,
                image,
                protos,
                widths: &widths,
                weave,
                temps: vec![HashMap::new(); blocks.len()],
                touched: BTreeMap::new(),
                put: HashMap::new(),
                looked_at: BTreeSet::new(),
                stored: BTreeSet::new(),
                saves: BTreeSet::new(),
                fresh: BTreeSet::new(),
                odd: None,
                goes: false,
                fraction: false,
                says: None,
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
            b.weave.s.settle();
            let next = b.extents();
            let more: BTreeSet<i32> = b.touched.iter().filter(|(_, n)| **n == 8).map(|(k, _)| *k).collect();
            let stack = b.weave.on_stack();
            if round == 5 || (next == objects && more == wide && stack == fixed) {
                return Some(Built {
                    ssa: b.weave.s,
                    odd: b.odd,
                    gives: Gives::Nothing,
                    says: b.says,
                    tails: b.tails,
                    copied: b.copied,
                    ends: b.ends,
                    undone: BTreeSet::new(),
                    odd_ends: Vec::new(),
                });
            }
            objects = next;
            wide = more;
            fixed = stack;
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
            } else if let Kind::Entry(Loc::Reg(r)) = n.kind
                && self.lost(r)
                && !self.link.is_some_and(|l| inside(&l, r))
            {
                // Nobody puts anything there for a function to find.
                n.kind = Kind::Undef;
            }
        }
        s.settle();
    }

    /// A function that gives back what it put in the result's register on several ways says so at
    /// each: one variable for all would be copied there at the end.
    fn return_apart(&self, b: &mut Built) {
        let s = &mut b.ssa;
        for k in 0..s.blocks.len() {
            let End::Return { eax, edx, st0 } = s.blocks[k].end else { continue };
            let joins = [eax, st0].iter().any(|v| s.node(*v).kind == Kind::Phi && s.node(*v).block as usize == k);
            if !joins || b.copied.contains(&k) || !s.blocks[k].effects.is_empty() || s.blocks[k].preds.contains(&k) {
                continue;
            }
            while s.blocks[k].preds.len() > 1 {
                let Some(j) = s.blocks[k].preds.iter().position(|p| matches!(s.blocks[*p].end, End::To(_))) else { break };
                let p = s.blocks[k].preds.remove(j);
                let phis = s.blocks[k].phis.clone();
                let [eax, edx, st0] = [eax, edx, st0].map(|v| {
                    let v = s.resolve(v);
                    if phis.contains(&v) { s.resolve(s.node(v).ins[j]) } else { v }
                });
                for f in phis {
                    s.nodes[f as usize].ins.remove(j);
                }
                s.blocks[p].end = End::Return { eax, edx, st0 };
                s.blocks[p].succs.clear();
            }
        }
        s.settle();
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
        let look = |todo: Vec<(Id, usize)>, float: bool| -> Option<u32> {
            // Each with whether it was put there on purpose, on the way from where ways meet.
            let mut todo: Vec<(Id, usize, bool)> = todo.into_iter().map(|(v, k)| (v, k, false)).collect();
            let (mut some, mut size, mut seen) = (false, 0, BTreeSet::new());
            while let Some((id, k, put)) = todo.pop() {
                let put = put || !float && b.copied.contains(&k);
                let id = s.resolve(id);
                if !seen.insert(id) {
                    continue;
                }
                let n = s.node(id);
                match &n.kind {
                    // A register that's as it was: nothing was given.
                    Kind::Undef => return None,
                    Kind::Entry(_) if float => return None,
                    // The argument that comes in the same register, on some ways only.
                    Kind::Entry(_) if !put => {
                        size = size.max(n.size);
                        continue;
                    }
                    Kind::Phi => {
                        todo.extend(n.ins.iter().zip(&s.blocks[n.block as usize].preds).map(|(i, p)| (*i, *p, put)));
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
                        some |= b.tails.contains(&k) || put;
                        continue;
                    }
                    Kind::Const(c) => {
                        // One put there for a call that isn't always done is left over.
                        some |= !live[id as usize] || put;
                        size = size.max(if n.size > 4 && *c >> 32 != 0 { 8 } else { 4 });
                    }
                    // Clearing the upper half comes with any change of the lower one.
                    Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => {
                        size = size.max(s.node(n.ins[0]).size.max(4));
                        let x = s.resolve(n.ins[0]);
                        some |= !matches!(s.node(x).kind, Kind::Entry(_)) && !live[x as usize] || put;
                        continue;
                    }
                    Kind::Op(OpCode::Piece) if float => size = size.max(s.node(n.ins[1]).size),
                    _ => size = size.max(n.size),
                }
                some |= !live[id as usize] || put;
            }
            some.then_some(size)
        };
        if b.says == Some(false) {
            return Gives::Nothing;
        }
        if let Some(n) = look(whole, false).or(b.says.map(|_| self.abi.word)) {
            let two = |k: &Block| matches!(k.end, End::Return { eax, .. } if s.node(eax).size > self.abi.word);
            let fraction = |k: &Block| matches!(k.end, End::Return { eax, st0, .. } if s.resolve(eax) == s.resolve(st0));
            if n > self.abi.word && s.blocks.iter().any(two) {
                return if s.blocks.iter().any(fraction) { Gives::Real(8) } else { Gives::Int(8) };
            }
            if self.float.is_none() && ends_in_fraction(s) {
                return Gives::Real(n.min(self.abi.word));
            }
            let long = |b: &Block| matches!(b.end, End::Return { eax, .. } if s.node(eax).kind == Kind::Load && s.node(eax).size == 8);
            if self.abi.pointer == Some(4) && !s.blocks.iter().any(long) {
                return Gives::Int(4);
            }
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
            let two = |k: usize| ints.get(k).and_then(|k| sizes.get(k)).is_some_and(|s| *s > word);
            if self.aligned && n % 2 == 1 && !sizes.contains_key(&ints[n]) && two(n + 1) {
                n += 1;
                continue;
            }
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
        for (e, name) in &p.names {
            let count = |l: &&(&str, usize)| name.trim_start_matches('_') == l.0;
            if let (Some((_, n)), Some(pr)) = (TAKES.iter().find(count), out.get_mut(e))
                && *n <= self.ints.len()
            {
                let address = self.abi.pointer.unwrap_or(self.abi.word);
                // Those that look for a byte or fill with one take it as a number.
                let size = |k: usize| if k == 1 && ["memset", "memchr", "strchr", "strrchr"].contains(&name.trim_start_matches('_')) { 4 } else { address };
                pr.params = (0..*n).map(|k| Param { slot: self.slot(k, false), size: size(k), float: false }).collect();
                pr.agreed = true;
            }
        }
        let mut agreed = false;
        for round in 0..5 {
            let before = out.clone();
            let mut sites: BTreeMap<u32, Vec<Vec<Param>>> = BTreeMap::new();
            for (e, f) in &p.functions {
                let Some(b) = self.build(p, f, &out, lifter) else {
                    // Only its callers say what it takes.
                    if let Some(pr) = out.get_mut(e) {
                        pr.open = true;
                    }
                    continue;
                };
                let params = self.takes(&b.ssa);
                for c in b.ssa.blocks.iter().flat_map(|b| &b.effects).filter_map(|e| if let Kind::Call(c) = &b.ssa.node(*e).kind { Some(c) } else { None }) {
                    let Target::Direct(t) = c.target else { continue };
                    if let (Some(k), Some(pr)) = (c.proto.format, out.get_mut(&t)) {
                        pr.format = Some(k);
                    } else if c.proto.open && !c.proto.agreed && !c.proto.varargs {
                        sites.entry(t).or_default().push(c.proto.params.clone());
                    }
                }
                for (t, g) in taken(&b.ssa) {
                    if let Some(pr) = out.get_mut(&t).filter(|p| p.name.is_none()) {
                        pr.gives = wider(pr.gives, g);
                    }
                }
                if let Some(pr) = out.get_mut(e) {
                    pr.params = params;
                    pr.gives = if self.float.is_none() && matches!(b.gives, Gives::Real(_)) { b.gives } else { wider(pr.gives, b.gives) };
                }
            }
            if out == before && agreed {
                break;
            }
            // What most calls pass is what it takes: another only has something left in one more
            // register, or passes on what it was given.
            // What each function itself takes is known a little from the second time on.
            if agreed || round == 0 && out != before {
                continue;
            }
            for (t, lists) in sites {
                let (Some(n), Some(pr)) = (most_have(&lists), out.get_mut(&t).filter(|p| p.format.is_none())) else { continue };
                let mut same = lists.into_iter().filter(|l| l.len() == n);
                let Some(mut l) = same.next() else { continue };
                for other in same {
                    for (a, b) in l.iter_mut().zip(other) {
                        // Two registers left over look like one number of both.
                        a.size = if self.abi.word == 8 { a.size.max(b.size) } else { a.size.min(b.size) };
                    }
                }
                pr.params = l;
                pr.agreed = true;
            }
            agreed = true;
        }
        out
    }
}

/// The bytes of what each conversion in a text for `printf` takes, and whether it's a fraction.
fn conversions(text: &str) -> Vec<(u32, bool)> {
    let mut out = Vec::new();
    let mut rest = text.chars();
    while rest.by_ref().any(|c| c == '%') {
        let mut long = 0;
        for c in rest.by_ref() {
            match c {
                'l' => long += 1,
                '*' => out.push((4, false)),
                'h' | 'z' | '.' | '-' | '+' | ' ' | '#' | '0'..='9' => {}
                'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'c' | 's' | 'p' | 'n' => {
                    out.push((if long > 1 { 8 } else { 4 }, false));
                    break;
                }
                'f' | 'g' | 'e' | 'G' | 'E' => {
                    out.push((8, true));
                    break;
                }
                // A percent sign, or no such text.
                _ => break,
            }
        }
    }
    out
}

/// The register that the one instruction at an address jumps to, if that's what it does.
pub fn jump_by(image: &Image, at: u32, word: u32, lifter: &Lifter) -> Option<Varnode> {
    let (ops, _) = lifter.lift(image.from(at).filter(|_| image.is_code(at))?, u64::from(at)).ok()?;
    let from = ops.iter().flat_map(|o| &o.ins).find(|v| v.space == Space::Register && v.size == word)?;
    ops.last().filter(|o| matches!(o.code, OpCode::BranchIndirect | OpCode::Return)).map(|_| *from)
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

/// Whether what's given back was worked out as a fraction.
fn ends_in_fraction(s: &Ssa) -> bool {
    let mut todo: Vec<Id> = s.blocks.iter().filter_map(|b| if let End::Return { eax, .. } = b.end { Some(eax) } else { None }).collect();
    let mut seen = BTreeSet::new();
    while let Some(v) = todo.pop() {
        let v = s.resolve(v);
        if !seen.insert(v) {
            continue;
        }
        let n = s.node(v);
        match &n.kind {
            Kind::Op(OpCode::Float(o)) => return !matches!(o, FloatOp::Truncate | FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::IsNaN),
            Kind::Phi => todo.extend(&n.ins),
            Kind::Gave(_) => {
                if matches!(&s.node(n.ins[0]).kind, Kind::Call(c) if matches!(c.proto.gives, Gives::Real(_))) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// A test of whether two numbers are the same, done by the instruction that works out their
/// difference for something else, asks whether that is zero.
fn as_worked_out(s: &mut Ssa) {
    let live = s.live();
    let mut sums: HashMap<(u32, Id), Vec<Id>> = HashMap::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        if matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract))) {
            sums.entry((n.addr, s.resolve(n.ins[0]))).or_default().push(k as Id);
        }
    }
    for k in 0..live.len() {
        let n = s.nodes[k].clone();
        if !live[k] || !matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual))) {
            continue;
        }
        let (x, y) = (s.resolve(n.ins[0]), s.resolve(n.ins[1]));
        let zero = |d: &&Id| {
            let d = s.node(**d);
            let bits = 64 - 8 * d.size.min(8);
            match (d.kind == Kind::Op(OpCode::Int(IntOp::Add)), s.constant(d.ins[1]), s.constant(y)) {
                (true, Some(c), Some(e)) => c.wrapping_add(e) << bits == 0,
                (false, _, _) => s.resolve(d.ins[1]) == y,
                _ => false,
            }
        };
        if let Some(d) = sums.get(&(n.addr, x)).and_then(|l| l.iter().find(zero)).copied() {
            let none = s.number(0, s.node(d).size, k as Id);
            s.nodes[k].ins = vec![d, none];
        }
    }
}

/// Say of each function called through a pointer what it gives: only its call tells.
fn pointed_give(s: &mut Ssa) {
    let mut found: BTreeMap<Id, Gives> = BTreeMap::new();
    for (c, target, g) in taken_by(s) {
        if target == Target::Pointer {
            let e = found.entry(c).or_insert(Gives::Nothing);
            *e = wider(*e, g);
        }
    }
    for (c, g) in found {
        if let Kind::Call(c) = &mut s.nodes[c as usize].kind {
            c.proto.gives = g;
        }
    }
}

/// How many arguments most of a function's calls have, when it has more than one; the fewer when as
/// many have more.
fn most_have(lists: &[Vec<Param>]) -> Option<usize> {
    let mut count: BTreeMap<usize, usize> = BTreeMap::new();
    for l in lists {
        *count.entry(l.len()).or_default() += 1;
    }
    let most = *count.values().max().filter(|_| lists.len() > 1)?;
    count.into_iter().find(|c| c.1 == most).map(|c| c.0)
}

/// How much of each callee's result a function uses.
fn taken(s: &Ssa) -> Vec<(u32, Gives)> {
    taken_by(s).into_iter().filter_map(|(_, t, g)| if let Target::Direct(t) = t { Some((t, g)) } else { None }).collect()
}

/// The same by call.
fn taken_by(s: &Ssa) -> Vec<(Id, Target, Gives)> {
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
    // An upper half that's only handed on is one that was left in its register.
    let worked = |v: Id| s.nodes.iter().enumerate().any(|(k, n)| live[k] && matches!(n.kind, Kind::Op(_) | Kind::Store | Kind::Load) && n.ins.iter().any(|i| s.resolve(*i) == v));
    let mut out = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let Kind::Gave(Loc::Reg(l)) = n.kind else { continue };
        let Kind::Call(c) = &s.node(n.ins[0]).kind else { continue };
        // One that's only handed on to this function's own caller may be left over.
        let Some(w) = size.get(&(k as Id)).copied() else { continue };
        let gives = match l {
            l if l == s.regs.eax && w == 8 && pairs::is_fraction(s, k as Id) => Gives::Real(8),
            l if l == s.regs.eax => Gives::Int(w),
            l if l == s.regs.edx && !worked(k as Id) => continue,
            l if l == s.regs.edx => Gives::Long,
            _ => Gives::Real(w.min(8)),
        };
        out.push((s.resolve(n.ins[0]), c.target, gives));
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
            let b = image.read(get(node.ins.first()?)? as u32, node.size as usize)?;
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
fn entries(s: &Ssa, to: Id, image: &Image, f: &Function) -> Option<Vec<u32>> {
    let index = chosen_by(s, to)?;
    let most = bound(s, index).unwrap_or(MOST);
    let out: Vec<u32> =
        (0..u64::from(most)).map_while(|n| value_at(s, to, index, n, image, 0).map(|v| v as u32 & !1).filter(|a| *a >= f.entry && *a < f.end)).collect();
    (out.len() > 1).then_some(out)
}

/// The value that picks a table's entry: below the load from it, what is multiplied by an entry's size.
fn chosen_by(s: &Ssa, to: Id) -> Option<Id> {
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

/// What a register holds before a call.
enum Given {
    /// What it did at the entry.
    Untouched,
    /// Nothing, after another call.
    Lost,
    /// Nothing, as a number of two registers has to start in the next.
    Over,
    /// A value put there, and how wide it is.
    Set(Id, u32),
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
    /// How many bytes the last thing put in each register in this block had.
    put: HashMap<u32, u32>,
    looked_at: BTreeSet<i32>,
    stored: BTreeSet<i32>,
    /// Slots that keep a register's old value.
    saves: BTreeSet<i32>,
    /// Slots written since the last call: arguments, if they're where those go.
    fresh: BTreeSet<i32>,
    odd: Option<String>,
    /// The instruction being read jumps, calls or returns.
    goes: bool,
    /// It works on fractions.
    fraction: bool,
    says: Option<bool>,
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
        self.put.clear();
        for k in range.clone() {
            let from = code.ops[k].addr;
            let leaves = |o: &Op| matches!(o.code, OpCode::Return | OpCode::Call | OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Branch);
            let near = |l: &[Op]| l.iter().any(|o| o.addr == from && leaves(o));
            self.goes = near(&code.ops[k..code.ops.len().min(k + 40)]) || near(&code.ops[k.saturating_sub(40)..k]);
            let real = |o: &Op| {
                matches!(o.code, OpCode::Float(_)) || o.out.is_some_and(|v| v.space == Space::Register && self.front.fractions.iter().any(|f| inside(f, v.offset as u32)))
            };
            self.fraction = code.ops[k..].iter().take_while(|o| o.addr == from).any(real);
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
                let to = self.place_of(to);
                let back = self.goes_back(to, &mut BTreeSet::new());
                if back {
                    let by = code.ops[range.clone()].iter().filter(|o| o.addr == last.addr).flat_map(|o| &o.ins).find(|v| v.space == Space::Register);
                    self.says = by.and_then(|v| match self.front.argument(v.offset as u32) {
                        Some((0, false)) => Some(false),
                        Some((1, false)) => Some(true),
                        _ => None,
                    });
                    self.gives()
                } else { self.goes_on(Target::Pointer, Some(to), addr) }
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
        match (target, self.front.helpers.get(&if let Target::Direct(t) = target { t } else { 0 })) {
            (Target::Direct(_), Some(h)) => self.help(*h, addr, true),
            _ => _ = self.call(target, to, addr, true),
        }
        self.tails.insert(self.weave.here);
        self.gives()
    }

    /// Whether the last instruction here that changes the result only copies another register.
    fn only_copies(&self, ops: &[Op]) -> bool {
        let sets = |o: &&Op| o.out.is_some_and(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
        let Some(k) = ops.iter().rposition(|o| sets(&o)) else { return false };
        let last = &ops[k];
        if ops[k..].iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect)) {
            return false;
        }
        // Some processors copy by adding nothing, and set their flags with it.
        let zero = |o: &Op| o.code == OpCode::Int(IntOp::Add) && o.ins[1].space == Space::Const && o.ins[1].offset == 0;
        let flag = |o: &Op| o.out.is_some_and(|v| v.size == 1 && v.space != Space::Ram) && o.code != OpCode::Load;
        let twice = |o: &Op| o.code == OpCode::Int(IntOp::Bitwise(BoolOp::Or)) && o.ins[0] == o.ins[1];
        let plain = |o: &Op| zero(o) || twice(o) || flag(o) || matches!(o.code, OpCode::Copy | OpCode::Int(IntOp::Extension(_)) | OpCode::Return | OpCode::Branch);
        if zero(last) {
            return ops.iter().filter(|o| o.addr == last.addr).all(plain);
        }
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
            OpCode::Call if let Some(h) = self.front.helpers.get(&(o.ins[0].offset as u32 & !self.front.abi.odd)) => {
                self.help(*h, addr, false);
                return;
            }
            OpCode::Call => {
                self.call(Target::Direct(o.ins[0].offset as u32 & !self.front.abi.odd), None, addr, false);
                return;
            }
            OpCode::CallIndirect => {
                let to = self.input(&o.ins[0], addr);
                let to = self.place_of(to);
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
            // The instruction compared them the other way round and kept that there was no borrow.
            OpCode::Int(IntOp::LessThanOrEqual(s)) => {
                let less = self.weave.put(Kind::Op(OpCode::Int(IntOp::LessThan(s))), vec![ins[1], ins[0]], out.size, addr);
                self.weave.put(Kind::Op(OpCode::Bool(BoolOp::Negate)), vec![less], out.size, addr)
            }
            OpCode::Load => self.load(ins[0], out.size, addr),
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
                if let Loc::Reg(r) = l {
                    let widened = o.code == OpCode::Int(IntOp::Extension(IntSign::Unsigned));
                    let narrow = |v: &&Varnode| widened && v.size == 4;
                    self.put.insert(r, o.ins.first().filter(narrow).map_or(out.size, |v| v.size));
                }
                self.weave.set(l, k, v, addr);
            }
            Space::Ram => {
                let at = self.weave.put(Kind::Const(out.offset), Vec::new(), self.front.abi.word, addr);
                self.store(at, v, addr);
            }
            Space::Const => {}
        }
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
                let Some((o, t, n)) = found else { return self.met(v, addr) };
                let k = (v.offset - o) as u32;
                self.weave.part(t, if self.front.big { n - k - v.size } else { k }, v.size, addr)
            }
        }
    }

    /// A temporary that was made in more than one way through an instruction.
    fn met(&mut self, v: &Varnode, addr: u32) -> Id {
        let b = self.weave.here;
        let preds = self.weave.s.blocks[b].preds.clone();
        let ins: Option<Vec<Id>> = preds.iter().map(|p| self.temps[*p].get(&v.offset).copied()).collect();
        let whole = ins.filter(|l| l.len() > 1 && l.iter().all(|i| self.weave.s.node(*i).size == v.size));
        let Some(ins) = whole else { return self.weave.put(Kind::Undef, Vec::new(), v.size, addr) };
        let phi = self.weave.s.raw(Kind::Phi, ins, v.size, addr, b as u32);
        self.weave.s.blocks[b].phis.push(phi);
        self.temps[b].insert(v.offset, phi);
        phi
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
        // A number kept among the code never changes, nor an address in a table of them.
        if let Some(a) = self.weave.s.constant(at).map(|a| a as u32).filter(|a| self.image.is_fixed(*a) || self.fraction && self.image.is_constant(*a))
            && let Some(v) = self.image.read(a, size as usize).and_then(|b| Order { big: self.front.big }.get(b, 0, size as u8)).filter(|_| size <= 8)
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
                && (!self.front.lost(r) || self.front.link.is_some_and(|l| inside(&l, r)))
            {
                self.saves.insert(k);
                self.weave.keep(Loc::Slot(k), v);
                return;
            }
            self.stored.insert(k);
            self.fresh.insert(k);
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
    fn given(&mut self, r: Reg, addr: u32) -> Given {
        let (a, w) = whole(self.widths, r);
        if !self.widths.contains_key(&a) {
            return Given::Untouched;
        }
        let v = self.weave.get(Loc::Reg(a), 0, w, addr);
        // Something was put there since the last call, if only what it held at the entry.
        let entry = matches!(self.weave.s.node(v).kind, Kind::Entry(_)) && self.put.contains_key(&a);
        if !entry && self.left(v, a, &mut BTreeSet::new()) {
            return if matches!(self.weave.s.node(v).kind, Kind::Entry(_)) { Given::Untouched } else { Given::Lost };
        }
        // A number of four bytes, whatever the register has room for.
        let n = self.weave.s.node(v);
        let low = match n.kind {
            // Where a register's halves have names, the one that's put there says how wide it is.
            Kind::Const(c) => c >> 31 == 0 && !(self.front.abi.halves && self.put.get(&a) == Some(&8)),
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => self.weave.s.node(n.ins[0]).size <= 4,
            _ => false,
        };
        // Where addresses have four, so has nearly everything.
        let low = low || self.front.abi.pointer == Some(4) && !matches!((&n.kind, n.size), (Kind::Load, 8));
        Given::Set(v, if low { w.min(4) } else { w })
    }

    /// How wide each argument seems to be, in a list of registers that take them in turn: up to
    /// one an earlier call left nothing in, and without what's there for something else.
    fn seem(&mut self, list: &[Reg], to: Option<Id>, addr: u32) -> Vec<Option<u32>> {
        let mut all: Vec<Given> = Vec::new();
        for (n, r) in list.iter().enumerate() {
            match self.given(*r, addr) {
                // One that's passed over so that the next number starts where it must.
                Given::Lost | Given::Untouched
                    if self.front.aligned
                        && n % 2 == 1
                        && n + 2 < list.len()
                        && matches!((self.given(list[n + 1], addr), self.given(list[n + 2], addr)), (Given::Set(x, _), Given::Set(y, _)) if self.halves(x, y)) =>
                {
                    all.push(Given::Over);
                }
                // Each kind of register is counted by itself, unless they share their places.
                Given::Lost if !self.front.abi.shared => break,
                g => all.push(g),
            }
        }
        let known = self.protos.get(&self.weave.s.entry).map_or(0, |p| p.params.iter().filter(|a| !a.float).count());
        while let Some(g) = all.last() {
            let Given::Set(v, _) = g else {
                all.pop();
                continue;
            };
            let v = self.weave.s.resolve(*v);
            // One that's passed on untouched before this should be looked at somewhere.
            let gap = all.iter().enumerate().any(|(n, g)| matches!(g, Given::Untouched) && n >= known);
            let s = &self.weave.s;
            // Setting flags by it is no use of it.
            let flags = |n: &Node| n.size == 1 && n.ins.get(1).is_none_or(|b| s.constant(*b) == Some(0));
            let uses = |n: &Node| n.kind != Kind::Phi && !flags(n) && n.ins.iter().any(|i| s.resolve(*i) == v);
            let busy = || s.nodes.iter().enumerate().any(|(k, n)| s.moved[k] == k as Id && uses(n));
            if to.is_some_and(|t| s.resolve(t) == v) || !self.front.abi.shared && gap && busy() {
                all.pop();
            } else {
                break;
            }
        }
        let width = |g| match g {
            Given::Set(_, w) => Some(w),
            Given::Over => Some(0),
            _ => None,
        };
        all.into_iter().map(width).collect()
    }

    /// Whether two values are the halves of one number, or what one call left in two registers.
    fn halves(&self, x: Id, y: Id) -> bool {
        let s = &self.weave.s;
        let (a, b) = (s.node(x), s.node(y));
        match (&a.kind, &b.kind) {
            (Kind::Op(OpCode::Subpiece), Kind::Op(OpCode::Subpiece)) => s.resolve(a.ins[0]) == s.resolve(b.ins[0]),
            (Kind::Gave(_), Kind::Gave(_)) => a.ins == b.ins,
            (Kind::Phi, Kind::Phi) => a.block == b.block,
            (Kind::Load, Kind::Load) | (Kind::Const(_), Kind::Const(_)) => true,
            _ => false,
        }
    }

    /// Whether a value is what a register held before the function put anything there.
    fn left(&self, v: Id, r: u32, seen: &mut BTreeSet<Id>) -> bool {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        match n.kind {
            Kind::Undef => true,
            // The upper half of a result is seldom looked at.
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.edx) => l == Loc::Reg(r),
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
    fn guess(&mut self, to: Option<Id>, addr: u32, depth: i32) -> Vec<Param> {
        let f = self.front;
        let ints = self.seem(&f.ints, to, addr);
        let floats = self.seem(&f.floats, to, addr);
        let last = |l: &[Option<u32>]| l.iter().rposition(Option::is_some).map_or(0, |n| n + 1);
        let mut out: Vec<Param> = Vec::new();
        for (n, w) in ints.iter().take(last(&ints)).enumerate().filter(|(_, w)| **w != Some(0)) {
            out.push(Param { slot: f.slot(n, false), size: w.unwrap_or(f.abi.word), float: false });
        }
        for (n, w) in floats.iter().take(last(&floats)).enumerate() {
            let a = Param { slot: f.slot(n, true), size: w.unwrap_or(4).min(8), float: true };
            match out.get_mut(n).filter(|_| f.abi.shared) {
                Some(o) if ints.get(n).copied().flatten().is_none() => *o = a,
                Some(_) => {}
                None => out.push(a),
            }
        }
        if out.len() >= f.ints.len() {
            // As the callee sees it, and as this function does.
            let mut k = f.past();
            while self.fresh.contains(&(k - f.base() + depth)) && out.len() < 24 {
                let size = self.touched.get(&(k - f.base() + depth)).copied().unwrap_or(4).max(4);
                out.push(Param { slot: k, size, float: false });
                k += size.max(f.abi.word) as i32;
            }
        }
        out
    }

    /// What a text among the arguments says of those after it, when it's one for `printf`.
    fn format(&mut self, proto: &mut Proto, addr: u32) {
        let shared = self.front.abi.shared || !self.front.abi.floats.is_empty();
        for k in 0..proto.params.len().min(self.front.ints.len()) {
            let a = proto.params[k];
            if a.float || proto.format.is_some_and(|f| f != k) {
                continue;
            }
            let v = self.passed(&a, 0, addr);
            let Some(text) = self.weave.s.constant(v).and_then(|c| self.image.cstr(c as u32)) else { continue };
            let sizes = conversions(&text);
            if sizes.is_empty() && proto.format.is_none() {
                continue;
            }
            // Where fractions go elsewhere they aren't counted here.
            let words = |s: &(u32, bool)| if shared && s.1 { 0 } else { s.0.div_ceil(self.front.abi.word) as usize };
            let n = k + 1 + sizes.iter().map(words).sum::<usize>();
            let ints = proto.params.iter().filter(|a| !a.float).count();
            if ints >= n {
                let mut seen = 0;
                proto.params.retain(|a| {
                    seen += usize::from(!a.float);
                    a.float || seen <= n
                });
                proto.format = Some(k);
                proto.varargs = true;
                return;
            }
        }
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
                let n = self.weave.s.node(x);
                let upper = f.upper_first && n.kind == Kind::Op(OpCode::Subpiece) && self.weave.s.constant(n.ins[1]) == Some(4);
                return if upper { self.two(x, y, true, addr) } else { self.joined(x, y, addr) };
            }
            let w = r.1.max(whole(self.widths, r).1).max(a.size);
            return self.register(if f.big { r.0 + w - a.size } else { r.0 }, a.size, addr);
        }
        let at = self.weave.put(Kind::Stack(a.slot - f.base() + depth), Vec::new(), f.abi.word, addr);
        self.load(at, a.size, addr)
    }

    fn call(&mut self, target: Target, to: Option<Id>, addr: u32, tail: bool) -> Id {
        let f = self.front;
        let sp = self.register(f.sp.0, f.sp.1, addr);
        // The stack as the callee finds it: the way back is on it, whoever put it there.
        let depth = if let Kind::Stack(k) = self.weave.s.node(sp).kind { k } else { 0 };
        let known = match target {
            Target::Direct(t) | Target::Import(t) => self.protos.get(&t).cloned(),
            Target::Pointer => None,
        };
        let mut proto = known.unwrap_or_else(|| Proto { returns: true, open: true, ..Proto::default() });
        if proto.open && !proto.agreed {
            proto.params = self.guess(to, addr, depth);
            self.format(&mut proto, addr);
            if let Some(r) = f.variadic.filter(|r| self.widths.contains_key(&whole(self.widths, *r).0)) {
                let n = self.register(r.0, 4, addr);
                proto.varargs = self.weave.s.constant(n).is_some_and(|n| n <= 8);
            }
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
        for (a, n) in self.widths.iter().filter(|(a, _)| f.lost(**a)) {
            let gave = [r.eax, r.edx, r.st0].contains(a);
            let v = if gave { self.weave.put(Kind::Gave(Loc::Reg(*a)), vec![id], *n, addr) } else { self.weave.put(Kind::Undef, Vec::new(), *n, addr) };
            self.weave.keep(Loc::Reg(*a), v);
        }
        self.comes_back(depth, addr, tail);
        self.put.clear();
        id
    }

    /// The stack after a call.
    fn comes_back(&mut self, depth: i32, addr: u32, tail: bool) {
        let f = self.front;
        if f.abi.pushes > 0 && !tail {
            // The callee takes the way back off.
            let v = self.weave.put(Kind::Stack(depth + f.abi.pushes), Vec::new(), f.sp.1, addr);
            self.weave.keep(Loc::Reg(f.sp.0), v);
        }
        self.fresh.clear();
    }

    /// Whether a value is where the function was called from, whichever way it got here.
    fn goes_back(&self, v: Id, seen: &mut BTreeSet<Id>) -> bool {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        match n.kind {
            Kind::Entry(Loc::Reg(r)) => self.front.link.is_some_and(|l| inside(&l, r)),
            Kind::Phi => !n.ins.is_empty() && (!seen.insert(v) || n.ins.iter().all(|i| self.goes_back(*i, seen))),
            _ => false,
        }
    }

    /// What a jump to a value goes to, as the source would name it.
    fn place_of(&self, to: Id) -> Id {
        let s = &self.weave.s;
        let n = s.node(to);
        if self.front.abi.described && n.kind == Kind::Load {
            return s.resolve(n.ins[0]);
        }
        // Only the kind of code is in the lowest bit.
        let odd = self.front.abi.odd;
        let bare = odd > 0 && n.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))) && s.constant(n.ins[1]) == Some(u64::from(!odd));
        s.resolve(if bare { n.ins[0] } else { to })
    }

    /// Two registers' values as one number of twice the size.
    fn two(&mut self, first: Id, second: Id, upper_first: bool, addr: u32) -> Id {
        let size = 2 * self.weave.s.node(first).size;
        self.weave.put(Kind::Op(OpCode::Piece), if upper_first { vec![first, second] } else { vec![second, first] }, size, addr)
    }

    /// Do what a call of a compiler's helper does.
    fn help(&mut self, h: Help, addr: u32, tail: bool) {
        let f = self.front;
        let word = f.abi.word;
        let sp = self.register(f.sp.0, f.sp.1, addr);
        let depth = if let Kind::Stack(k) = self.weave.s.node(sp).kind { k } else { 0 };
        let part = |o: &OpCode| matches!(o, OpCode::Float(_));
        let fraction = matches!(h.does, Does::One(o) | Does::Turned(o) if part(&o)) || matches!(h.does, Does::Order(_) | Does::Truth(..) | Does::FromUnsigned);
        let upper_first = f.big || f.upper_first && fraction;
        let (mut n, mut k, mut args) = (0, f.past(), Vec::new());
        for size in h.takes {
            let many = size.div_ceil(word) as usize;
            let Some(l) = f.ints.get(n..n + many) else {
                args.push(self.passed(&Param { slot: k, size: *size, float: false }, depth, addr));
                k += (*size).max(word) as i32;
                continue;
            };
            n += many;
            let x = self.register(if f.big { l[0].0 + l[0].1 - (*size).min(word) } else { l[0].0 }, (*size).min(word), addr);
            args.push(match l.get(1) {
                Some(r) => {
                    let y = self.register(r.0, word, addr);
                    self.two(x, y, upper_first, addr)
                }
                None => x,
            });
        }
        let mut second = None;
        let v = match h.does {
            Does::One(o) => self.weave.put(Kind::Op(o), args, h.gives, addr),
            Does::Turned(o) => self.weave.put(Kind::Op(o), args.into_iter().rev().collect(), h.gives, addr),
            Does::Both(s) => {
                second = Some(self.weave.put(Kind::Op(OpCode::Int(IntOp::Remainder(s))), args.clone(), h.gives, addr));
                self.weave.put(Kind::Op(OpCode::Int(IntOp::Divide(s))), args, h.gives, addr)
            }
            Does::Order(name) => self.weave.put(Kind::Math(name), args, h.gives, addr),
            Does::Truth(o, turned) => {
                if turned {
                    args.reverse();
                }
                let b = self.weave.put(Kind::Op(OpCode::Float(o)), args, 1, addr);
                self.weave.put(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))), vec![b], h.gives, addr)
            }
            Does::FromUnsigned => {
                let w = self.weave.put(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))), args, 8, addr);
                self.weave.put(Kind::Op(OpCode::Float(FloatOp::IntToFloat)), vec![w], h.gives, addr)
            }
        };
        for (a, n) in self.widths.iter().filter(|(a, _)| f.lost(**a)) {
            let v = self.weave.put(Kind::Undef, Vec::new(), *n, addr);
            self.weave.keep(Loc::Reg(*a), v);
        }
        // Where the results go: each in as many registers as it needs, one after another.
        let mut places: Vec<Reg> = [Some(f.result), f.upper].into_iter().flatten().collect();
        places.extend(f.ints.iter().skip(2));
        let mut places = places.into_iter();
        for v in std::iter::once(v).chain(second) {
            let Some(r) = places.next() else { break };
            if h.gives <= word {
                self.put_register(if f.big { r.0 + r.1 - h.gives } else { r.0 }, v, addr);
                continue;
            }
            let (low, high) = (self.weave.part(v, 0, word, addr), self.weave.part(v, word, word, addr));
            let (x, y) = if upper_first { (high, low) } else { (low, high) };
            self.put_register(r.0, x, addr);
            if let Some(next) = places.next() {
                self.put_register(next.0, y, addr);
            }
        }
        self.comes_back(depth, addr, tail);
    }

    /// Put a value in a register, if the function looks at it at all.
    fn put_register(&mut self, r: u32, v: Id, addr: u32) {
        let (l, k) = self.piece(r, self.weave.s.node(v).size);
        self.weave.set(l, k, v, addr);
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
                (*k, end.max(wide))
            })
            .collect()
    }
}

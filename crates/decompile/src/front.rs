//! From machine code to linked values for any processor, going by its P-code and the calling
//! convention ([`crate::abi`]) alone. It gives what [`crate::ssa`] gives for 32-bit Visual C++
//! code, which knows that compiler's stack and helpers and so stays apart.
//!
//! The registers arguments come in are read as argument slots: the later stages then see every
//! convention as one that passes arguments in order.

use crate::abi::Abi;
use crate::bits::{FROM_UNSIGNED, ORDER, ORDER_UNSIGNED, TO_UNSIGNED, UNORDERED};
use crate::field::Order;
use crate::flow::{Code, Go, Strings, blocks};
use crate::helpers::{Does, helper, upper_first};
use crate::image::{Image, SLOTS};
use crate::pcode::{BoolOp, FloatOp, IntOp, IntSign, Lifter, Op, OpCode, Space, Varnode, evaluate};
use crate::program::{Function, Program};
use crate::shape::{Gives, Param, Proto, Target};
use crate::ssa::{Callee, End, Id, Kind, Loc, Node, Regs, Ssa, Text};
use crate::tree::Ty;
use crate::weave::Weave;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;

mod short;

/// Where the slots of arguments that come in registers start, out of the way of the stack's.
const ARGUMENTS: i32 = 0x10_0000;
/// No register is here.
const NOWHERE: u32 = u32::MAX - 0xff;
/// The most entries a jump table is read for.
const MOST: u32 = 4096;

/// A register's place and size.
type Reg = (u32, u32);

/// A convention with its registers looked up.
#[derive(Debug, Clone)]
pub struct Front {
    pub abi: &'static Abi,
    ints: Vec<Reg>,
    /// What a function no other file calls may take arguments in besides.
    inner: Vec<Reg>,
    floats: Vec<Reg>,
    kept: Vec<Reg>,
    /// Each with what it holds, if that's known.
    small: Vec<(Reg, Option<u32>)>,
    sp: Reg,
    result: Reg,
    upper: Option<Reg>,
    float: Option<Reg>,
    link: Option<Reg>,
    zero: Option<Reg>,
    /// Says how fractions are rounded, where instructions change it.
    control: Option<Reg>,
    own: Option<Reg>,
    variadic: Option<Reg>,
    big: bool,
    /// Functions that do arithmetic, by address.
    helpers: BTreeMap<u32, Does>,
    /// Functions that only go on to where a register says, by address.
    via: BTreeMap<u32, Varnode>,
    /// The registers fractions are worked out in.
    fractions: Vec<Reg>,
    /// A fraction in two registers has its upper half in the first, whatever the order of bytes.
    pub upper_first: bool,
    /// See [`Abi::aligned`].
    aligned: bool,
    /// Nothing was optimised: every variable is kept on the stack.
    pub plain: bool,
    /// See [`crate::language::Habits::spares`].
    pub spares: bool,
    /// See [`crate::language::Habits::numbers`].
    pub numbers: bool,
    ring: Vec<Reg>,
    /// See [`crate::language::Habits::last_store`].
    pub last_store: u8,
    /// See [`crate::language::Habits::spelled`].
    pub spelled: bool,
    /// See [`crate::language::Habits::echoes`].
    pub echoes: bool,
    /// See [`crate::language::Habits::reads_early`].
    pub reads_early: bool,
    /// See [`crate::language::Habits::alone`].
    pub alone: bool,
}

/// How to follow a function's code.
struct How<'a> {
    /// Calls that never come back here, though they may elsewhere.
    stops: &'a BTreeSet<u32>,
    /// Registers a callee in the file doesn't change stay as they were.
    keeps: bool,
    /// Argument registers that are only handed on.
    handed: &'a BTreeSet<u32>,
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
    pub copied: BTreeSet<usize>,
    /// ARM64 instructions that work on whole registers.
    long: BTreeSet<u32>,
    /// Blocks after which the result's register has been read since it was last written.
    read: BTreeSet<usize>,
    /// Each way back: where, to what, the stack pointer after it, and the registers callers count on.
    ends: Vec<Way>,
    /// Jumps written as something else, found and read as what they are.
    pub undone: BTreeSet<u32>,
    /// Jumps through a table that was found: each one's address, where it goes, and its block.
    jumps: Vec<(u32, Id, usize)>,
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
    pub fn new(abi: &'static Abi, lifter: &Lifter, held: &dyn Fn(&str) -> Option<u32>) -> Option<Self> {
        let get = |n: &str| lifter.register(n).map(|v| (v.offset as u32, v.size));
        let all = |l: &[&str]| l.iter().filter_map(|n| get(n)).collect::<Vec<_>>();
        Some(Self {
            abi,
            ints: all(abi.ints),
            inner: all(abi.inner),
            floats: all(abi.floats),
            kept: all(abi.kept).into_iter().chain(crate::short::NEAR.into_iter().filter(|_| abi.short)).collect(),
            small: abi.small.iter().filter_map(|n| Some((get(n)?, held(n)))).collect(),
            sp: get(lifter.processor.stack)?,
            result: get(abi.result)?,
            upper: abi.upper.and_then(get),
            float: abi.float.and_then(get),
            link: abi.link.and_then(get),
            zero: abi.zero.and_then(get),
            control: get("FPUControlWord"),
            own: abi.own.and_then(get),
            variadic: abi.variadic.and_then(get),
            big: lifter.processor.big_endian,
            helpers: BTreeMap::new(),
            via: BTreeMap::new(),
            fractions: (0..32).filter_map(|n| get(&format!("f{n}"))).collect(),
            upper_first: false,
            aligned: abi.aligned,
            plain: false,
            spares: false,
            numbers: false,
            last_store: 0,
            ring: all(abi.ring),
            spelled: false,
            echoes: false,
            alone: false,
            reads_early: false,
        })
    }

    /// Say what the program calls functions from outside it.
    pub fn name(&mut self, names: &BTreeMap<u32, String>, lifter: &Lifter) {
        let find = if self.abi.short { short::helper } else { helper };
        // Which of two whole numbers is greater is told from the answer where bits are looked into.
        let told = |d: &Does| self.abi.flags || !matches!(d.op, OpCode::Int(IntOp::LessThan(_)));
        self.helpers = names.iter().filter_map(|(a, n)| Some((*a, find(n).filter(told)?))).collect();
        if self.abi.pools {
            let via = |n: &str| n.rsplit_once("_via_").and_then(|(_, r)| lifter.register(r));
            self.via = names.iter().filter_map(|(a, n)| Some((*a, via(n)?))).collect();
            // ARM's first way of passing numbers doesn't line them up either.
            self.upper_first = upper_first(names.values());
            self.aligned = !self.upper_first;
        }
    }

    /// Whether a number may be in two registers whose halves are to be brought together.
    fn in_pairs(&self) -> bool {
        self.abi.word == 4 && self.upper.is_some() && (self.abi.apart || self.abi.flags)
    }

    /// A call of a jump to where a register says is a call of what's there: Thumb code has no other
    /// way to call one. And PowerPC compilers keep registers by calling a piece of code for it, and
    /// go back by another.
    fn see_through(&self, p: &Program, code: &mut Code, lifter: &Lifter) {
        if !self.abi.flags {
            return;
        }
        let named = |o: &Op, what: &str| {
            let name = o.ins.first().and_then(|v| p.names.get(&(v.offset as u32)));
            let of = |n: &str| ["gpr", "fpr", "32gpr", "64gpr", "vmx"].iter().any(|r| n.starts_with(r));
            name.is_some_and(|n| n.trim_start_matches('_').strip_prefix(what).is_some_and(of))
        };
        for (r, go) in &mut code.blocks {
            let o = &mut code.ops[r.end - 1];
            if matches!(go, Go::Out(Some(_))) && named(o, "rest") {
                *go = Go::Return;
                (o.code, o.ins) = (OpCode::Return, Vec::new());
            }
        }
        for o in code.ops.iter_mut().filter(|o| o.code == OpCode::Call) {
            if named(o, "save") {
                // `__savegprlr_29` keeps the way back above those from the 29th on.
                let name = o.ins.first().and_then(|v| p.names.get(&(v.offset as u32))).map_or("", |n| n.as_str());
                let first = name.rsplit('_').next().and_then(|n| n.parse::<i32>().ok()).filter(|n| (14..32).contains(n));
                let (link, wide) = (name.contains("lr_"), self.abi.word == 8 || name.contains("fpr"));
                let bytes = if wide { 8 } else { 4 };
                if let Some(n) = first.filter(|_| !name.contains("vmx") && !(name.contains("fpr") && self.abi.word == 8)) {
                    code.kept = (1..=32 - n + i32::from(link)).map(|k| self.base() - k * bytes).collect();
                }
            }
            if named(o, "save") || named(o, "rest") {
                (o.code, o.ins) = (OpCode::Copy, vec![Varnode { space: Space::Const, offset: 0, size: 4 }]);
                continue;
            }
            let t = o.ins[0].offset as u32 & !self.abi.odd;
            let jump = || if !self.abi.pools || p.functions.contains_key(&t) { None } else { jump_by(&p.image, t, self.abi.word, lifter) };
            if let Some(r) = self.via.get(&t).copied().or_else(jump) {
                (o.code, o.ins) = (OpCode::CallIndirect, vec![r]);
            }
        }
    }

    /// The stack pointer's value at the entry, so that the first argument on the stack is past
    /// everything of the function's own.
    fn base(&self) -> i32 {
        if self.abi.first >= 4 { 0 } else { 4 }
    }

    /// Whether it passes everything on the stack, as x86 code does.
    fn stacks(&self) -> bool {
        self.abi.pushes == 4 || self.abi.short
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
        self.ints.iter().chain(&self.floats).chain(&self.inner).any(|x| inside(x, r))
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
        !(self.kept.iter().chain(self.small.iter().map(|s| &s.0)).chain(&self.zero).any(|x| inside(x, r))
            || inside(&self.sp, r)
            || self.control.is_some_and(|c| inside(&c, r)))
    }

    /// Each register as wide as the widest thing done with it, so that a number of eight bytes in
    /// two registers is one value, and one of four in a wider register is no wider.
    fn registers(&self, c: &Code) -> BTreeMap<u32, u32> {
        // What a call gives is there whether anything looks at it or not.
        let mut spans: Vec<Reg> = vec![self.sp, self.result];
        spans.extend(self.float.filter(|_| self.abi.flags));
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
        let first = self.follow(p, f, protos, lifter, false, &BTreeSet::new())?;
        if first.unset {
            // Its compiler may have looked at what the callees leave alone.
            let with = self.follow(p, f, protos, lifter, true, &BTreeSet::new()).filter(|b| b.odd.is_none());
            return Some(with.unwrap_or(first));
        }
        if !self.abi.apart {
            return Some(first);
        }
        // An argument nothing looks at, though it looks at a later one, was handed on as it came.
        let s = &first.ssa;
        let live = s.live();
        let read = |n: usize| {
            let slots = [self.slot(n, false), self.slot(n, true)];
            s.nodes.iter().enumerate().any(|(k, x)| live[k] && matches!(x.kind, Kind::Entry(Loc::Slot(a)) if slots.contains(&a)))
                || s.objects.iter().any(|o| slots.contains(&o.0))
        };
        let last = (0..self.ints.len()).rev().find(|n| read(*n)).unwrap_or(0);
        let code = Code::read(&p.image, f, &BTreeMap::new(), &p.never, lifter)?;
        let stored = |r: Reg| {
            code.ops.iter().any(|o| o.code == OpCode::Store && o.ins.get(1).is_some_and(|v| v.space == Space::Register && inside(&r, v.offset as u32)))
        };
        let handed: BTreeSet<u32> = (0..last).filter(|n| !read(*n) && !stored(self.ints[*n])).map(|n| self.ints[n].0).collect();
        if handed.is_empty() { Some(first) } else { self.follow(p, f, protos, lifter, false, &handed) }
    }

    /// The same; `keeps` when registers a callee in the file doesn't change stay as they were, and
    /// `handed` the arguments it only hands on.
    fn follow(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, lifter: &Lifter, keeps: bool, handed: &BTreeSet<u32>) -> Option<Built> {
        // A jump through a table says where it goes only once its address is worked out.
        let (mut tables, mut undone) = (BTreeMap::new(), BTreeSet::new());
        // Tables whose bounds are still to be found: what chooses looked like one number while the
        // code that changes it wasn't read.
        let mut open: BTreeSet<u32> = BTreeSet::new();
        loop {
            let mut code = Code::read(&p.image, f, &tables, &p.never, lifter)?;
            self.see_through(p, &mut code, lifter);
            let mut stops = BTreeSet::new();
            let mut out = self.link(p, f, protos, &code, &How { stops: &stops, keeps, handed })?;
            for _ in 0..60 {
                let Some(b) = out.lost else { break };
                if !crate::untangle::untangle(&mut code, &out.ssa, b, self.sp.0, &p.image, &mut stops) {
                    break;
                }
                out = self.link(p, f, protos, &code, &How { stops: &stops, keeps, handed })?;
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
            for (at, to, b) in out.jumps.clone() {
                if !open.contains(&at) {
                    continue;
                }
                match entries(&out.ssa, to, b, &p.image, f, !self.abi.odd) {
                    Some(t) => {
                        open.remove(&at);
                        more |= tables.insert(at, t.clone()) != Some(t);
                    }
                    None => _ = out.odd.get_or_insert("a choice whose ways weren't all found".into()),
                }
            }
            // One to a place that's known is a plain jump, hidden.
            // What a table that never changes holds is known too.
            let known = |v: Id| value_at(&out.ssa, v, Id::MAX, 0, &p.image, 0).map(|a| a as u32 & !self.abi.odd);
            let hidden = out.ends.iter().filter_map(|w| Some((w.at, known(w.to)?))).collect::<Vec<_>>();
            for (at, to) in hidden.into_iter().filter(|(_, t)| f.holds(*t)) {
                // One of several places beside each other is the one a loop starts with.
                let run = out.ends.iter().find(|w| w.at == at).map(|w| beside(&out.ssa, w.to, &p.image, f, !self.abi.odd)).unwrap_or_default();
                if run.len() > 1 {
                    more |= tables.insert(at, run).is_none();
                    open.insert(at);
                } else if tables.insert(at, vec![to]).is_none() {
                    undone.insert(at);
                    more = true;
                }
            }
            if !more {
                if self.abi.address < self.abi.word {
                    crate::words::shrink(&mut out.ssa, self.abi.whole);
                    if self.abi.whole {
                        crate::words::once(&mut out.ssa);
                    }
                }
                if self.in_pairs() {
                    // One that leaves the register before it unused shows it has two words.
                    let live = out.ssa.live();
                    let read = |r: u32| (0..live.len()).any(|k| live[k] && out.ssa.nodes[k].kind == Kind::Entry(Loc::Reg(r)));
                    let shows = |n: usize| n > 1 && !read(self.ints[n - 1].0) && read(self.ints[n - 2].0);
                    let lined = self.abi.apart || self.aligned;
                    let next: Vec<(u32, u32, bool)> =
                        self.ints.windows(2).enumerate().filter(|(n, _)| !lined || n % 2 == 0).map(|(n, c)| (c[0].0, c[1].0, lined && shows(n))).collect();
                    crate::pairs::join(&mut out.ssa, self.big, self.upper_first, &next);
                }
                if self.abi.short {
                    crate::short::whole(&mut out.ssa);
                }
                if lifter.processor.delay.is_some() {
                    into_one_way(&mut out.ssa, &code, (!self.numbers).then_some(self.result));
                }
                out.odd_ends = self.odd_ends(&out);
                out.undone = undone;
                if self.abi.flags {
                    crate::bits::through_phis(&mut out.ssa);
                }
                if self.abi.flags {
                    crate::bits::converted(&mut out.ssa);
                }
                if self.abi.singles {
                    crate::singles::narrow(&mut out.ssa);
                }
                if self.reads_early {
                    crate::copies::read_where_they_meet(&mut out.ssa);
                }
                crate::narrow::unasked(&mut out.ssa);
                out.code = code.clone();
                if self.last_store > 0 && !crate::numbered::together(&mut out.ssa) {
                    crate::numbered::last_store(&mut out.ssa, usize::from(self.last_store) - 1);
                }
                if self.numbers {
                    let ring: Vec<u32> = self.ring.iter().map(|r| r.0).collect();
                    crate::numbered::order(&mut out.ssa, &code, &ring);
                    crate::numbered::again(&mut out.ssa, &code, &ring);
                    let own: Vec<u32> = self.ints.iter().chain(&self.upper).map(|r| r.0).collect();
                    let homes = (0..self.ints.len()).map(|n| self.slot(n, false));
                    out.ssa.reset = homes.filter_map(|k| Some((only(&out.ssa, k)?, k))).collect();
                    if !self.spelled {
                        out.ssa.variables = crate::numbered::variables(&out.ssa, &code, &own);
                    }
                }
                if self.abi.apart || self.abi.flags {
                    crate::divide::undo(&mut out.ssa);
                }
                self.name_arguments(&mut out.ssa);
                out.gives = self.gives_back(&out, protos);
                let known = protos.get(&f.entry).map_or(Gives::Nothing, |p| p.gives);
                // Its callers say it gives something, and what's there was worked out as a fraction.
                if known == Gives::Int(4) && self.gives_fraction(&out.ssa) {
                    out.gives = Gives::Real(4);
                }
                let gives = self.wider(known, out.gives);
                self.as_fraction(&mut out.ssa, gives);
                self.keep_result(&mut out.ssa, gives);
                if self.abi.short {
                    crate::short::whole(&mut out.ssa);
                }
                pointed_give(&mut out.ssa);
                if !self.alone {
                    self.split_returns(&mut out.ssa, &code);
                }
                crate::copies::join(&mut out.ssa, self.abi, &self.through(&code), &code.loose);
                if self.stacks() && !self.abi.short {
                    crate::copies::halves(&mut out.ssa);
                }
                // A lone number that may start anywhere has no type in the language.
                let live = out.ssa.live();
                let left = out
                    .ssa
                    .nodes
                    .iter()
                    .enumerate()
                    .find(|(k, n)| live[*k] && matches!(n.kind, Kind::Load | Kind::Store) && n.size >= 4 && code.loose.contains(&n.addr));
                if let Some((_, n)) = left {
                    out.odd.get_or_insert(format!("a number that isn't at a multiple of its size at {:x}", n.addr));
                }
                crate::narrow::narrow(&mut out.ssa);
                out.ssa.unfold();
                crate::induction::index(&mut out.ssa, &code);
                out.ssa.variables = out.ssa.variables.iter().map(|v| out.ssa.resolve(*v)).collect();
                if out.ssa.astray() {
                    out.odd.get_or_insert("an address on the stack where no variable is known".into());
                }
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

    /// Put what's given back where fractions are looked for, where the convention has no register
    /// for them.
    fn as_fraction(&self, s: &mut Ssa, gives: Gives) {
        let Gives::Real(n) = gives else { return };
        if self.float.is_some() {
            return;
        }
        for k in 0..s.blocks.len() {
            let End::Return { eax, edx, .. } = s.blocks[k].end else { continue };
            let one = s.node(eax);
            let st0 = if n != 8 || self.abi.word != 4 {
                eax
            } else if one.kind == Kind::Op(OpCode::Subpiece) && s.node(one.ins[0]).size == 8 {
                s.resolve(one.ins[0])
            } else {
                let (high, low) = if self.big || self.upper_first { (eax, edx) } else { (edx, eax) };
                let like = s.resolve(low);
                s.derived(OpCode::Piece, vec![high, low], 8, like)
            };
            s.blocks[k].end = End::Return { eax, edx, st0 };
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

    fn link(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, code: &Code, how: &How) -> Option<Built> {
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
        let sums = if self.stacks() { self.sums(code) } else { BTreeSet::new() };
        let steps = Arc::new(if self.stacks() { code.instructions.clone() } else { BTreeMap::new() });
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
                apart: self.abi.apart,
                flags: self.abi.flags,
                top: self.base(),
                kept: BTreeMap::new(),
                moved: Vec::new(),
                object: false,
                folds: Vec::new(),
                parted: false,
                variables: BTreeSet::new(),
                reset: Vec::new(),
                sums: BTreeSet::new(),
                steps: Arc::clone(&steps),
                step: if self.abi.short { 2 } else { 1 },
                fractions: code.fractions.clone(),
                helped: BTreeSet::new(),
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
                loosely: BTreeSet::new(),
                loose: &code.loose,
                fractions: &code.fractions,
                moves: &code.moves,
                placed: BTreeSet::new(),
                states: BTreeSet::new(),
                stated: &code.states,
                handed: how.handed,
                kept_past: if self.abi.spares { crate::keeps::read_after_calls(code, &self.ints) } else { BTreeSet::new() },
                pushes: self.abi.spares.then(|| crate::keeps::Pushes::of(code, self.sp.0, self.ints.get(1..).unwrap_or(&[]))),
                just_put: if self.abi.spares { crate::keeps::put_before_calls(code, &self.ints) } else { BTreeMap::new() },
                looked_at: BTreeSet::new(),
                stored: BTreeSet::new(),
                saves: code.kept.iter().copied().collect(),
                fresh: BTreeMap::new(),
                lost: None,
                stops: how.stops,
                changes: how.keeps.then_some(&p.changes),
                passed: BTreeSet::new(),
                homed: BTreeSet::new(),
                spent: BTreeSet::new(),
                odd: None,
                goes: false,
                varied: false,
                fraction: false,
                says: None,
                jumps: Vec::new(),
                unsure: Vec::new(),
                put: HashMap::new(),
                tails: BTreeSet::new(),
                copied: BTreeSet::new(),
                unread: self.never_read(code),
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
            if self.spelled {
                b.weave.s.variables = b.homed.clone();
            }
            if self.abi.processor.starts_with('x') {
                crate::bytes::part(&mut b.weave.s);
            }
            b.weave.s.settle();
            for (k, to, places, addr) in std::mem::take(&mut b.unsure) {
                b.weave.here = k;
                match b.chosen(b.weave.s.resolve(to), &places, addr) {
                    Some(end) => b.weave.s.blocks[k].end = end,
                    None => _ = b.odd.get_or_insert("a choice of what isn't known".into()),
                }
                b.weave.s.settle();
            }
            let next = b.extents();
            let more: BTreeSet<i32> = b.touched.iter().filter(|(_, n)| **n == 8).map(|(k, _)| *k).collect();
            if round >= 3 || (next == objects && more == wide) {
                return Some(Built {
                    ssa: b.weave.s,
                    odd: b.odd,
                    says: b.says,
                    gives: Gives::Nothing,
                    tails: b.tails,
                    copied: self.carried(code, b.copied),
                    long: code.instructions.keys().copied().filter(|a| self.abi.name == "arm64" && p.image.u32(*a).is_some_and(|w| w >> 31 == 1)).collect(),
                    read: self.read_since(code),
                    ends: b.ends,
                    undone: BTreeSet::new(),
                    jumps: b.jumps,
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
        let ordered = |n: &Node| matches!(n.kind, Kind::Op(OpCode::Float(o)) if compares(o)) || matches!(n.kind, Kind::Math(ORDER | ORDER_UNSIGNED));
        let order = s.nodes.iter().enumerate().find(|(k, n)| live[*k] && n.size > 1 && ordered(n));
        let order = order.map(|(_, n)| format!("which of two numbers is greater, as a number, at {:x}", n.addr));
        let bits = s.nodes.iter().enumerate().filter(|(k, _)| live[*k]).find_map(|(_, n)| {
            let Kind::Op(OpCode::Float(o)) = n.kind else { return None };
            let whole = |i: &Id| matches!(s.node(*i).kind, Kind::Op(OpCode::Int(_) | OpCode::Piece | OpCode::Subpiece | OpCode::Popcount));
            (o != FloatOp::IntToFloat && n.ins.iter().any(whole)).then(|| format!("a fraction made of a number's bits at {:x}", n.addr))
        });
        let zeros = s.nodes.iter().enumerate().find(|(k, n)| live[*k] && n.kind == Kind::Op(OpCode::LzCount));
        let bits = bits.or_else(|| zeros.map(|(_, n)| format!("how many zeros a number starts with at {:x}", n.addr)));
        used.chain(ends).find_map(|(i, at)| Some(format!("it uses {} at {at:x}", unknown(i)?))).or(order).or(bits)
    }

    /// Read every register argument as its slot.
    fn name_arguments(&self, s: &mut Ssa) {
        for n in &mut s.nodes {
            if let Kind::Entry(Loc::Reg(r)) = n.kind {
                if let Some((k, float)) = self.argument(r) {
                    n.kind = Kind::Entry(Loc::Slot(self.slot(k, float)));
                } else if let Some(k) = self.inner.iter().position(|x| inside(x, r)) {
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
            let whole = |s: &mut Ssa, eax: Id, edx: Id| {
                let (high, low) = if self.big { (eax, edx) } else { (edx, eax) };
                let like = s.resolve(low);
                s.derived(OpCode::Piece, vec![high, low], 8, like)
            };
            let (eax, edx, st0) = match gives {
                Gives::Nothing => (none, none, none),
                // The unit's own number is wider than any the language has.
                Gives::Real(n) if s.node(st0).size == 10 => (none, none, s.derived(OpCode::Float(FloatOp::FloatToFloat), vec![st0], n, st0)),
                Gives::Real(n) => (none, none, low(s, st0, n)),
                Gives::Int(n) => (low(s, eax, if self.abi.short { n } else { n.max(4) }), none, none),
                Gives::Long if self.abi.word == 4 => (whole(s, eax, edx), none, none),
                _ => (eax, edx, none),
            };
            s.blocks[k].end = End::Return { eax, edx, st0 };
        }
    }

    /// Registers for arguments that no instruction of a function looks at.
    fn never_read(&self, code: &Code) -> BTreeSet<u32> {
        let read = |r: &Reg| code.ops.iter().flat_map(|o| &o.ins).any(|v| v.space == Space::Register && inside(r, v.offset as u32));
        self.ints.iter().filter(|r| self.abi.flags && !read(r)).map(|r| r.0).collect()
    }

    /// A block that only returns what others put in the result's register is each one's own
    /// `return`: a value kept in a variable until then would be put there in the block.
    fn split_returns(&self, s: &mut Ssa, code: &Code) {
        // Thumb code takes the way back in the register an upper half would be in.
        let two = s.blocks.iter().any(|b| matches!(b.end, End::Return { edx, .. } if s.node(edx).kind != Kind::Undef));
        let upper = self.upper.filter(|_| two || !self.abi.pools);
        let result = |o: &Op| {
            let mine = |r: &Option<Reg>, v: &Varnode| r.is_some_and(|r| inside(&r, v.offset as u32));
            o.out.is_some_and(|v| v.space == Space::Register && [Some(self.result), upper, self.float].iter().any(|r| mine(r, &v)))
        };
        // In code as it was written, every jump to the end is a `return`.
        if self.plain {
            for k in 1..code.blocks.len() {
                let end = s.blocks[k].end.clone();
                if !matches!(end, End::Return { .. })
                    || !s.blocks[k].effects.is_empty()
                    || code.ops[code.blocks[k].0.clone()].iter().any(result)
                    || !s.blocks[k].phis.is_empty()
                {
                    continue;
                }
                let jumps = |p: &usize| code.blocks.get(*p).is_some_and(|b| code.ops[b.0.end - 1].code == OpCode::Branch);
                for p in s.blocks[k].preds.clone() {
                    if s.blocks[k].preds.len() > 1 && matches!(s.blocks[p].end, End::To(_)) && jumps(&p) {
                        s.blocks[p].succs.clear();
                        s.blocks[p].end = end.clone();
                        s.blocks[k].preds.retain(|x| *x != p);
                    }
                }
            }
        }
        loop {
            let found = (1..code.blocks.len()).find(|k| {
                let b = &s.blocks[*k];
                let End::Return { eax, edx, st0 } = b.end else { return false };
                // Ways that meet before they go to the end were one expression.
                b.effects.is_empty()
                    && (!self.abi.short || matches!(code.blocks[*k].1, Go::Return))
                    && b.preds.len() > 1
                    && !code.ops[code.blocks[*k].0.clone()].iter().any(result)
                    && [eax, edx, st0].iter().any(|v| s.node(*v).kind == Kind::Phi && s.node(*v).block as usize == *k)
            });
            let Some(k) = found else { return };
            let End::Return { eax, edx, st0 } = s.blocks[k].end else { return };
            for (n, p) in std::mem::take(&mut s.blocks[k].preds).into_iter().enumerate() {
                let each = [eax, edx, st0].map(|v| {
                    let x = s.node(v);
                    if x.kind == Kind::Phi && x.block as usize == k { x.ins.get(n).map_or(v, |i| s.resolve(*i)) } else { v }
                });
                let end = End::Return { eax: each[0], edx: each[1], st0: each[2] };
                if matches!(s.blocks[p].end, End::To(_)) {
                    s.blocks[p].succs.clear();
                    s.blocks[p].end = end;
                    continue;
                }
                let new = s.blocks.len();
                let mut b = s.blocks[k].clone();
                (b.preds, b.phis, b.end) = (vec![p], Vec::new(), end);
                b.start = b.start.wrapping_add(1 + n as u32);
                s.blocks.push(b);
                s.at_end.push(HashMap::new());
                let turn = |t: &mut usize| {
                    if *t == k {
                        *t = new;
                    }
                };
                s.blocks[p].succs.iter_mut().for_each(turn);
                match &mut s.blocks[p].end {
                    End::If { yes, no, .. } => [yes, no].into_iter().for_each(turn),
                    End::Switch { to, .. } => to.iter_mut().for_each(turn),
                    _ => {}
                }
            }
            s.blocks[k].phis.clear();
            s.blocks[k].end = End::Stop;
        }
    }

    /// Instructions that load a register only the assembler uses: the compiler copies a structure
    /// through it.
    fn through(&self, code: &Code) -> BTreeSet<u32> {
        let own = |v: &Varnode| v.space == Space::Register && self.own.is_some_and(|r| inside(&r, v.offset as u32));
        let loads: BTreeSet<u64> = code.ops.iter().filter(|o| o.code == OpCode::Load).map(|o| o.addr).collect();
        code.ops.iter().filter(|o| o.out.as_ref().is_some_and(own) && loads.contains(&o.addr)).map(|o| o.addr as u32).collect()
    }

    /// Blocks where the result's register has what others put there only to be given back.
    fn carried(&self, code: &Code, mut copied: BTreeSet<usize>) -> BTreeSet<usize> {
        let mine = |v: &Varnode| v.space == Space::Register && inside(&self.result, v.offset as u32);
        let all = blocks(code);
        // One that's looked at again on the way on was put there for that.
        let first = |b: usize| {
            let ops = &code.ops[code.blocks[b].0.clone()];
            ops.iter()
                .find(|o| o.ins.iter().any(mine) || o.out.as_ref().is_some_and(mine) || matches!(o.code, OpCode::Call | OpCode::CallIndirect))
                .map(|o| o.ins.iter().any(mine))
        };
        let mut read: BTreeSet<usize> = (0..all.len()).filter(|b| first(*b) == Some(true)).collect();
        for _ in 0..all.len().min(16) {
            let more: Vec<usize> =
                (0..all.len()).filter(|b| !read.contains(b) && first(*b).is_none() && all[*b].succs.iter().any(|t| read.contains(t))).collect();
            if more.is_empty() {
                break;
            }
            read.extend(more);
        }
        if self.abi.apart {
            copied.retain(|b| !all[*b].succs.iter().any(|t| read.contains(t)));
        }
        for _ in 0..all.len().min(8) {
            let more: Vec<usize> = (0..all.len())
                .filter(|b| !copied.contains(b) && !all[*b].preds.is_empty() && all[*b].preds.iter().all(|p| copied.contains(p)))
                .filter(|b| {
                    !code.ops[code.blocks[*b].0.clone()]
                        .iter()
                        .any(|o| o.out.as_ref().is_some_and(mine) || matches!(o.code, OpCode::Call | OpCode::CallIndirect))
                })
                .collect();
            if !self.abi.apart || more.is_empty() {
                break;
            }
            copied.extend(more);
        }
        copied
    }

    fn read_since(&self, code: &Code) -> BTreeSet<usize> {
        let mine = |v: &Varnode| v.space == Space::Register && inside(&self.result, v.offset as u32);
        // Whether each block reads it after the last time it writes it, and whether it writes it.
        let each: Vec<(bool, bool)> = code
            .blocks
            .iter()
            .map(|(r, _)| {
                let ops = &code.ops[r.clone()];
                let last = ops.iter().rposition(|o| o.out.as_ref().is_some_and(mine) || matches!(o.code, OpCode::Call | OpCode::CallIndirect));
                (ops[last.map_or(0, |k| k + 1)..].iter().any(|o| o.ins.iter().any(mine)), last.is_some())
            })
            .collect();
        // Whether it's read on the way from a block before anything is put there.
        let needs: Vec<bool> = code
            .blocks
            .iter()
            .map(|(r, _)| {
                let ops = &code.ops[r.clone()];
                let first = ops
                    .iter()
                    .position(|o| o.ins.iter().any(mine) || o.out.as_ref().is_some_and(mine) || matches!(o.code, OpCode::Call | OpCode::CallIndirect));
                first.is_some_and(|k| ops[k].ins.iter().any(mine))
            })
            .collect();
        let with_jump = |k: usize| {
            let ops = &code.ops[code.blocks[k].0.clone()];
            let jump = ops.last().map(|o| o.addr);
            ops.iter().rfind(|o| o.out.as_ref().is_some_and(mine)).is_some_and(|o| Some(o.addr) == jump)
        };
        let next: Vec<Vec<usize>> = blocks(code).into_iter().map(|b| b.succs).collect();
        let each: Vec<(bool, bool)> = each
            .into_iter()
            .enumerate()
            .map(|(k, (read, wrote))| {
                // What goes with a jump is done whichever way that goes. Where code is read in other
                // widths than it was written, what comes next may look at a part of it.
                let goes_on = !self.abi.apart && !self.abi.flags || next[k].len() > 1 && with_jump(k);
                (read || wrote && goes_on && next[k].iter().any(|t| needs[*t]), wrote)
            })
            .collect();
        let mut out: BTreeSet<usize> = (0..each.len()).filter(|k| each[*k].0).collect();
        let mut todo: Vec<usize> = out.iter().copied().collect();
        while let Some(k) = todo.pop() {
            for t in &next[k] {
                if !each[*t].1 && out.insert(*t) {
                    todo.push(*t);
                }
            }
        }
        out
    }

    /// What a function's own code says it gives back: something it puts in the result's register
    /// that nothing else uses, or that it put there from another only for this.
    fn gives_back(&self, b: &Built, protos: &BTreeMap<u32, Proto>) -> Gives {
        let s = &b.ssa;
        let (mut whole, mut real) = (Vec::new(), Vec::new());
        for (k, x) in s.blocks.iter().enumerate() {
            if let End::Return { eax, st0, .. } = x.end {
                whole.push((eax, k));
                real.push((st0, k));
            }
        }
        // What's needed when neither is given back, or, where the registers for fractions are apart
        // from the others, when only the other one is.
        let without = |both: bool, float: bool| {
            let mut bare = s.clone();
            let zero = bare.number(0, 4, 0);
            for x in &mut bare.blocks {
                if let End::Return { eax, edx, st0 } = x.end {
                    x.end = match (both, float) {
                        (true, _) => End::Return { eax: zero, edx: zero, st0: zero },
                        (_, true) => End::Return { eax, edx, st0: zero },
                        _ => End::Return { eax: zero, edx: zero, st0 },
                    };
                }
            }
            bare.live()
        };
        let apart = self.abi.apart && s.regs.st0 < NOWHERE;
        let lives = [without(!apart, false), without(!apart, true)];
        let look = |todo: Vec<(Id, usize)>, float: bool| -> Option<u32> {
            // Each with whether it was put there on purpose on the way from where ways meet.
            let mut todo: Vec<(Id, usize, bool)> = todo.into_iter().map(|(v, k)| (v, k, false)).collect();
            let live = &lives[usize::from(float)];
            // The code read it, though what was made of that no longer does.
            let read = |k: &usize| self.abi.apart && !float && b.read.contains(k);
            let (mut some, mut size, mut seen) = (false, 0, BTreeSet::new());
            while let Some((id, k, put)) = todo.pop() {
                let put = put || !float && b.copied.contains(&k);
                let id = s.resolve(id);
                if !seen.insert(id) {
                    continue;
                }
                let n = s.node(id);
                match &n.kind {
                    // The argument that comes in the same register, on some ways only.
                    Kind::Entry(Loc::Slot(a)) if self.abi.flags && !put && *a == self.slot(0, float) => {
                        size = size.max(n.size);
                        continue;
                    }
                    // Nor is what the unit for fractions said, or half of a number moved whole.
                    _ if self.abi.short && (b.code.states.contains(&n.addr) || !live[id as usize] && crate::short::half(s, live, id)) => {
                        if !put {
                            continue;
                        }
                        some = true;
                    }
                    // A register that's as it was: nothing was given.
                    Kind::Undef => return None,
                    Kind::Entry(_) if !put => return None,
                    // Bytes above the one that was set, which nobody gave.
                    // Or a wider number did.
                    Kind::Op(OpCode::Piece)
                        if self.abi.short
                            && s.node(n.ins[1]).size == 1
                            && (s.node(n.ins[0]).kind == Kind::Op(OpCode::Subpiece) || nobodys(s, n.ins[0], &mut BTreeSet::new())) =>
                    {
                        if !put && live[s.resolve(n.ins[1]) as usize] {
                            return None;
                        }
                        (some, size) = (true, size.max(1));
                        continue;
                    }
                    Kind::Phi => {
                        // Whatever it is of what it may be, it was put there to be given back.
                        some |= self.abi.short && put || put && !self.abi.flags && !b.read.contains(&k);
                        let on = put && self.abi.flags;
                        todo.extend(n.ins.iter().zip(&s.blocks[n.block as usize].preds).map(|(i, p)| (*i, *p, on)));
                        continue;
                    }
                    // Another way out says whether this one's is given back too.
                    Kind::Gave(_)
                        if (!put || !self.abi.apart)
                            && matches!(&s.node(n.ins[0]).kind, Kind::Call(c) if matches!(c.target, Target::Direct(t) if protos.get(&t).is_some_and(|p| p.gives == Gives::Nothing))) =>
                    {
                        continue;
                    }
                    Kind::Gave(_) => {
                        let Kind::Call(c) = &s.node(n.ins[0]).kind else { return None };
                        let known = if let Target::Direct(t) = c.target { protos.get(&t).filter(|p| !p.open) } else { None };
                        if self.echoes && b.tails.contains(&k) && known.and_then(|p| p.name.as_deref()).is_some_and(crate::library::echoes) {
                            continue;
                        }
                        size = size.max(match known.map(|p| p.gives) {
                            None => n.size.min(if float { 8 } else { self.abi.word }),
                            Some(Gives::Int(m)) if !float => m,
                            Some(Gives::Real(m)) if float || self.float.is_none() => m.min(self.abi.word),
                            Some(Gives::Long) if !float => self.abi.word,
                            Some(Gives::Nothing) => self.abi.address,
                            Some(_) => return None,
                        });
                        // On MIPS going on in a function is the same whether what it gives is given back or not.
                        some |= b.tails.contains(&k) && !self.abi.processor.starts_with("mips") || put;
                        continue;
                    }
                    Kind::Const(c) => {
                        // Put there for something else that's a number of two words now.
                        let used = || {
                            self.abi.short
                                && s.nodes.iter().enumerate().any(|(j, m)| live.get(j) == Some(&true) && m.addr == n.addr && matches!(m.kind, Kind::Const(_)))
                        };
                        some |= !live[id as usize] && !read(&k) && !used() || put && self.abi.flags;
                        // `mov x0, 0` or `mov w0, 0`.
                        let long = self.abi.name == "arm64" && b.long.contains(&n.addr);
                        size = size.max(if n.size > 4 && (*c >> 32 != 0 || long) { 8 } else { 4 });
                    }
                    // Clearing the upper half comes with any change of the lower one.
                    Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => {
                        size = size.max(s.node(n.ins[0]).size.max(4));
                        let x = s.resolve(n.ins[0]);
                        some |= !matches!(s.node(x).kind, Kind::Entry(_)) && !live[x as usize] && !read(&k) || put;
                        continue;
                    }
                    Kind::Op(OpCode::Piece) if float => size = size.max(s.node(n.ins[1]).size),
                    _ => size = size.max(n.size),
                }
                some |= !live[id as usize] && !read(&k) || put;
            }
            some.then_some(size)
        };
        if b.says == Some(false) {
            return Gives::Nothing;
        }
        let worked = real.iter().any(|(v, _)| matches!(s.node(*v).kind, Kind::Op(OpCode::Float(_))));
        let whole = if apart && worked { look(real.clone(), true).map_or_else(|| look(whole, false), |_| None) } else { look(whole, false) };
        let whole = whole.or(b.says.map(|_| self.abi.word));
        // Both halves of one number.
        if whole.is_some() && self.abi.short && self.upper.is_some() && self.abi.word == 4 && crate::short::gives_two(s) {
            return Gives::Long;
        }
        if whole.is_some() && self.in_pairs() && halves(s) {
            return if self.gives_fraction(s) { Gives::Real(8) } else { Gives::Long };
        }
        if whole == Some(4) && self.gives_fraction(s) {
            return Gives::Real(4);
        }
        if let Some(n) = whole {
            // Registers there are wider than nearly all that's in them.
            let long = |b: &crate::ssa::Block| matches!(b.end, End::Return { eax, .. } if s.node(eax).kind == Kind::Load && s.node(eax).size == 8);
            let most = if self.abi.whole && !s.blocks.iter().any(long) { self.abi.address } else { self.abi.word };
            return Gives::Int(n.min(most));
        }
        // What calls gave is there on every way out: one that wants to give nothing seldom has that.
        let left = |v: Id| match &s.node(v).kind {
            Kind::Gave(Loc::Reg(r)) if *r == self.result.0 => match &s.node(s.node(v).ins[0]).kind {
                Kind::Call(c) => match c.target {
                    Target::Direct(t) => protos.get(&t).filter(|p| !matches!(p.gives, Gives::Nothing | Gives::Real(_))).map(|_| (s.node(v).ins[0], s.node(v).size)),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        let ways: Option<Vec<(Id, u32)>> = s.blocks.iter().filter_map(|x| if let End::Return { eax, .. } = x.end { Some(left(s.resolve(eax))) } else { None }).collect();
        if self.abi.flags
            && let Some(ways) = ways
            && ways.iter().any(|w| w.0 != ways[0].0)
        {
            return Gives::Int(ways[0].1);
        }
        if s.regs.st0 >= NOWHERE {
            return Gives::Nothing;
        }
        // As it came on one way and what a call left on another is nothing that was given.
        let (mut todo, mut seen) = (real.iter().map(|r| r.0).collect::<Vec<Id>>(), BTreeSet::new());
        let (mut came, mut made) = (false, false);
        while let Some(v) = todo.pop().map(|v| s.resolve(v)) {
            match s.node(v).kind {
                Kind::Phi if seen.insert(v) => todo.extend(&s.node(v).ins),
                Kind::Entry(_) => came = true,
                Kind::Phi | Kind::Gave(_) => {}
                _ => made = true,
            }
        }
        if self.abi.flags && came && !made && !seen.is_empty() {
            return Gives::Nothing;
        }
        look(real, true).map_or(Gives::Nothing, |n| Gives::Real(n.clamp(4, 8)))
    }

    /// What two readings of a function say it gives back. Where fractions go in the registers for
    /// whole numbers, one that says fraction knows more.
    fn wider(&self, a: Gives, b: Gives) -> Gives {
        match (a, b) {
            (_, Gives::Real(_)) if self.float.is_none() => b,
            (Gives::Real(_), _) if self.float.is_none() => a,
            _ => wider(a, b),
        }
    }

    /// Whether what's given back in registers for whole numbers was worked out as a fraction.
    fn gives_fraction(&self, s: &Ssa) -> bool {
        self.float.is_none() && self.in_pairs() && ends_in_fraction(s)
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
            sizes.entry(*a).or_insert(if self.plain { (b - a) as u32 } else { self.abi.word });
        }
        let word = self.abi.word;
        let mut out = Vec::new();
        let ints: Vec<i32> = (0..self.ints.len()).map(|n| self.slot(n, false)).collect();
        let floats: Vec<i32> = (0..self.floats.len()).map(|n| self.slot(n, true)).collect();
        let last = |l: &[i32]| l.iter().rposition(|k| sizes.contains_key(k)).map_or(0, |n| n + 1);
        let own: Vec<i32> = (0..self.inner.len()).map(|n| self.own_slot(n)).collect();
        for k in own.iter().take(last(&own)) {
            out.push(Param { slot: *k, size: word, float: false });
        }
        let mut n = 0;
        while n < last(&ints) {
            let two = |k: usize| ints.get(k).and_then(|k| sizes.get(k)).is_some_and(|s| *s > word);
            if self.abi.flags && self.aligned && n % 2 == 1 && !sizes.contains_key(&ints[n]) && two(n + 1) {
                n += 1;
                continue;
            }
            let size = sizes.get(&ints[n]).copied().unwrap_or(self.abi.address);
            // One that takes two registers starts at an even one: what's left out isn't an argument.
            let whole = |k: usize| ints.get(k).and_then(|s| sizes.get(s)).is_some_and(|w| *w == 2 * word);
            if self.abi.pushes == 0 && word == 4 && n % 2 == 1 && !sizes.contains_key(&ints[n]) && whole(n + 1) {
                n += 1;
                continue;
            }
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
            while at < *k && !(self.abi.pushes == 0 && word == 4 && *size == 8 && at + 4 == *k && (k - self.past()) % 8 == 0) {
                out.push(Param { slot: at, size: self.abi.address, float: false });
                at += word as i32;
            }
            out.push(Param { slot: *k, size: *size, float: false });
            at = k + (*size).max(word) as i32;
        }
        out
    }

    /// Where a function finds arguments of these types, where that's plain.
    fn known_arguments(&self, types: &[Ty]) -> Option<Vec<Param>> {
        let (mut ints, mut floats, mut at) = (0usize, 0usize, self.past());
        let word = self.abi.word;
        let mut out = Vec::new();
        for t in types {
            let size = if t.is_float() { t.size() } else { t.size().max(4) };
            // A fraction takes twice as much of the stack's words where those have two bytes.
            let room = if self.abi.short && t.is_float() { 2 * size } else { size };
            let (n, list, float) = if t.is_float() && !self.floats.is_empty() { (&mut floats, &self.floats, true) } else { (&mut ints, &self.ints, false) };
            // One in two registers of whole numbers.
            if size == 2 * word && !float && self.in_pairs() && self.abi.flags {
                *n = if self.aligned { (*n).next_multiple_of(2) } else { *n };
                if *n + 1 >= list.len() {
                    return None;
                }
                out.push(Param { slot: self.slot(*n, false), size, float: false });
                *n += 2;
                continue;
            }
            if t.is_float() && self.abi.shared || size > word && !self.ints.is_empty() && !float {
                return None;
            }
            if *n < list.len() {
                out.push(Param { slot: self.slot(*n, float), size, float });
                *n += 1;
            } else {
                out.push(Param { slot: at, size, float: false });
                at += room.max(word) as i32;
            }
        }
        Some(out)
    }

    /// How many registers of its compiler's choice a function takes arguments in, if any, and
    /// whether there are more on the stack.
    pub fn own_arguments(&self, p: &Proto) -> Option<(u32, bool)> {
        let mine = |a: &&Param| (0..self.inner.len()).any(|n| self.own_slot(n) == a.slot);
        let n = p.params.iter().filter(mine).count();
        (n > 0).then_some((n as u32, p.params.len() > n))
    }

    /// Where the arguments a function has no names for start: only the address of the last is
    /// looked at, as `va_start` does.
    fn rest(&self, s: &Ssa, params: &[Param]) -> Option<i32> {
        let last = params.last().filter(|a| params.len() > 1 && a.slot >= self.past() && a.slot < ARGUMENTS && self.stacks())?;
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
            let params = self.known_arguments(&k.takes(self.abi.address)).unwrap_or_default();
            let open = k.varargs() || params.is_empty() && !k.takes(self.abi.address).is_empty();
            let gives = k.gives(self.abi.address);
            out.insert(*e, Proto { returns: !p.never.contains(e), open, varargs: k.varargs(), gives, params, name: Some(k.name.into()), ..Proto::default() });
        }
        // Where registers of arguments keep what an earlier call left in them, all calls together
        // say how many there are.
        let mut agreed = !self.abi.flags;
        for round in 0..8 {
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
                let mut params = self.takes(&b.ssa);
                let rest = self.rest(&b.ssa, &params);
                params.retain(|a| rest.is_none_or(|k| a.slot != k));
                if self.abi.flags {
                    each_call(&b.ssa, &mut out, &mut sites);
                }
                for (t, g) in taken(&b.ssa) {
                    let own = p.functions.contains_key(&t);
                    if let Some(pr) = out.get_mut(&t).filter(|p| p.name.is_none()) {
                        pr.gives = match (pr.gives, g) {
                            // Where registers are wider than addresses, not every use says how much was given.
                            (Gives::Int(m), Gives::Int(n)) if self.abi.whole && !own => Gives::Int(m.min(n)),
                            (a, b) => self.wider(a, b),
                        };
                    }
                }
                for n in &b.ssa.nodes {
                    let Kind::Call(c) = &n.kind else { continue };
                    if let Target::Direct(t) = c.target
                        && let Some(pr) = out.get_mut(&t).filter(|p| p.open)
                    {
                        pr.fewest = Some(pr.fewest.map_or(n.ins.len() - 1, |m| m.min(n.ins.len() - 1)));
                    }
                }
                if let Some(pr) = out.get_mut(e) {
                    pr.params = params;
                    pr.rest = rest;
                    pr.varargs = rest.is_some();
                    pr.open = rest.is_some();
                    pr.gives = self.wider(pr.gives, b.gives);
                }
            }
            if out == before && agreed {
                break;
            }
            // What each function itself takes is known a little from the second time on.
            if agreed || round == 0 && out != before {
                continue;
            }
            self.agree(sites, &mut out);
            agreed = true;
        }
        out
    }

    /// What most calls pass is what a function takes: another only has something left in one more
    /// register, or passes on what it was given.
    fn agree(&self, sites: BTreeMap<u32, Vec<Vec<Param>>>, out: &mut BTreeMap<u32, Proto>) {
        for (t, lists) in sites {
            let (Some(n), Some(pr)) = (most_have(&lists), out.get_mut(&t).filter(|p| p.format.is_none())) else { continue };
            let mut same = lists.into_iter().filter(|l| l.len() == n);
            let Some(mut l) = same.next() else { continue };
            for other in same {
                for (a, b) in l.iter_mut().zip(other) {
                    // Two registers left over look like one number of both.
                    a.size = if self.abi.word == 8 && !self.abi.whole { a.size.max(b.size) } else { a.size.min(b.size) };
                }
            }
            pr.params = l;
            pr.agreed = true;
        }
    }
}

/// Note what each call of a function that nothing is known of passes.
fn each_call(s: &Ssa, out: &mut BTreeMap<u32, Proto>, sites: &mut BTreeMap<u32, Vec<Vec<Param>>>) {
    for c in s.blocks.iter().flat_map(|b| &b.effects).filter_map(|e| if let Kind::Call(c) = &s.node(*e).kind { Some(c) } else { None }) {
        let Target::Direct(t) = c.target else { continue };
        if let (Some(k), Some(pr)) = (c.proto.format, out.get_mut(&t)) {
            pr.format = Some(k);
        } else if c.proto.open && !c.proto.agreed && !c.proto.varargs && c.proto.name.is_none() {
            sites.entry(t).or_default().push(c.proto.params.clone());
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

/// Flags a subtraction leaves besides its result compare the result: `if (--n == 0)`.
fn counted(s: &mut Ssa) {
    let live = s.live();
    let mut subs: HashMap<u32, Vec<Id>> = HashMap::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let taken = n.kind == Kind::Op(OpCode::Int(IntOp::Add)) && s.flags && s.constant(n.ins[1]).is_some();
        if (n.kind == Kind::Op(OpCode::Int(IntOp::Subtract)) || taken) && s.resolve(k as Id) == k as Id {
            subs.entry(n.block).or_default().push(k as Id);
        }
    }
    let same = |a: Id, b: Id| s.resolve(a) == s.resolve(b) || s.constant(a).is_some() && s.constant(a) == s.constant(b);
    let mut found = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        // A jump on the opposite asks it at the jump's own address.
        let like = |x: &Id| {
            let d = &s.nodes[*x as usize];
            let bits = 64 - 8 * d.size.min(8);
            let by = || match (d.kind == Kind::Op(OpCode::Int(IntOp::Add)), s.constant(d.ins[1]), n.ins.get(1).and_then(|c| s.constant(*c))) {
                (true, Some(c), Some(e)) => c.wrapping_add(e) << bits == 0,
                (true, ..) => false,
                _ => same(n.ins[1], d.ins[1]),
            };
            *x != k as Id && n.ins.len() == 2 && same(n.ins[0], d.ins[0]) && by()
        };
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

/// What's worked out along with a jump that may not be taken, and needed only one way, belongs to
/// that way: the assembler or the compiler's last pass moved it up.
fn into_one_way(s: &mut Ssa, code: &Code, result: Option<Reg>) {
    let live = s.live();
    let mut used: Vec<Vec<usize>> = vec![Vec::new(); s.nodes.len()];
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        for (j, i) in n.ins.iter().enumerate() {
            let preds = &s.blocks[n.block as usize].preds;
            let at = if n.kind == Kind::Phi { preds.get((j + preds.len()).wrapping_sub(n.ins.len())).copied().unwrap_or(0) } else { n.block as usize };
            used[s.resolve(*i) as usize].push(at);
        }
        let _ = k;
    }
    for (b, x) in s.blocks.iter().enumerate() {
        let ends = match &x.end {
            End::If { cond, .. } => vec![*cond],
            End::Switch { value, .. } => vec![*value],
            End::Return { eax, edx, st0 } => vec![*eax, *edx, *st0],
            End::Tail(c) => vec![*c],
            _ => Vec::new(),
        };
        ends.into_iter().for_each(|i| used[s.resolve(i) as usize].push(b));
    }
    for b in 0..code.blocks.len() {
        let End::If { cond, yes, no } = s.blocks[b].end else { continue };
        let Some(jump) = code.ops.get(code.blocks[b].0.end - 1).map(|o| o.addr as u32) else { continue };
        // What's only done when a jump is taken is on the way there, not in front of what comes next.
        let first = |k: usize| code.blocks.get(k).and_then(|x| code.ops.get(x.0.start)).map(|o| o.addr as u32);
        let returns = match s.blocks[no].end {
            End::To(t) => matches!(s.blocks[t].end, End::Return { .. }) && s.blocks[t].effects.is_empty(),
            End::Return { .. } => true,
            _ => false,
        };
        if first(no) == Some(jump) && first(yes) != Some(jump) && yes != b && !returns {
            let not = s.derived(OpCode::Bool(BoolOp::Negate), vec![cond], 1, cond);
            s.blocks[b].end = End::If { cond: not, yes: no, no: yes };
        }
        // A jump to a bare `return` that goes with what's given back was in front of what follows:
        // the compiler turned it round when nothing was left between.
        let gives = |r: &std::ops::Range<usize>, at: Option<u32>| {
            code.ops[r.clone()].iter().any(|o| {
                at.is_none_or(|a| o.addr as u32 == a)
                    && o.out.is_some_and(|v| v.space == Space::Register && result.is_some_and(|r| inside(&r, v.offset as u32)))
            })
        };
        let (from, to, past) = (&code.blocks[b].0, &code.blocks[yes].0, &code.blocks[no].0);
        let bare = |k: usize| matches!(s.blocks[k].end, End::Return { .. }) && s.blocks[k].effects.is_empty();
        // What's given back on the way from one block to a `return`.
        let given = |k: usize, by: usize| {
            let End::Return { eax, .. } = s.blocks[k].end else { return None };
            let n = s.node(eax);
            let v = if n.kind == Kind::Phi && n.block as usize == k {
                s.blocks[k].preds.iter().position(|p| *p == by).and_then(|p| n.ins.get(p).copied())
            } else {
                Some(eax)
            };
            v.and_then(|v| s.constant(v))
        };
        let after = match s.blocks[no].end {
            End::To(t) if t == yes => given(yes, no),
            End::Return { .. } => given(no, b),
            _ => None,
        };
        let same = after.is_some() && given(yes, b) == after || matches!(s.blocks[no].end, End::To(t) if t == yes) && s.blocks[no].preds.len() > 1;
        if yes > no
            && !same
            && bare(yes)
            && !gives(to, None)
            && gives(from, Some(jump))
            && (matches!(s.blocks[no].end, End::Return { .. }) && gives(past, None) || given(yes, b).is_some())
        {
            let not = s.derived(OpCode::Bool(BoolOp::Negate), vec![cond], 1, cond);
            s.blocks[b].end = End::If { cond: not, yes: no, no: yes };
        }
        for way in [yes, no] {
            if s.blocks[way].preds != [b] {
                continue;
            }
            // What can be reached without going this way.
            let (mut other, mut todo) = (BTreeSet::new(), vec![0]);
            while let Some(k) = todo.pop() {
                if k != way && other.insert(k) {
                    todo.extend(&s.blocks[k].succs);
                }
            }
            let first = s.nodes.iter().filter(|n| n.block as usize == way && !matches!(n.kind, Kind::Phi)).map(|n| n.at).min();
            for id in 0..live.len() {
                let n = &s.nodes[id];
                let mine = live[id] && n.addr == jump && n.block as usize == b && s.resolve(id as Id) == id as Id && matches!(n.kind, Kind::Op(_));
                if mine && !used[id].is_empty() && used[id].iter().all(|k| !other.contains(k)) {
                    s.nodes[id].block = way as u32;
                    s.nodes[id].at = first.unwrap_or(s.nodes[id].at);
                }
            }
        }
    }
}

/// The one value a place on the stack is ever given that isn't what it had.
fn only(s: &Ssa, k: i32) -> Option<Id> {
    let there: BTreeSet<Id> = s.at_end.iter().filter_map(|m| m.get(&Loc::Slot(k))).map(|v| s.resolve(*v)).collect();
    let mut own = there.into_iter().filter(|v| !matches!(s.node(*v).kind, Kind::Entry(_) | Kind::Undef | Kind::Const(_) | Kind::Stack(_)));
    own.next().filter(|_| own.next().is_none())
}

/// Whether a value is only what a register held before anything was put there
/// (its upper part, where only the lower one was).
fn nobodys(s: &Ssa, id: Id, seen: &mut BTreeSet<Id>) -> bool {
    let id = s.resolve(id);
    let n = s.node(id);
    !seen.insert(id)
        || match n.kind {
            Kind::Undef | Kind::Entry(_) => true,
            Kind::Op(OpCode::Subpiece | OpCode::Piece) => nobodys(s, n.ins[0], seen),
            Kind::Phi => n.ins.iter().all(|i| nobodys(s, *i, seen)),
            _ => false,
        }
}

/// Whether every way out leaves two halves of one number in the result's registers.
fn halves(s: &Ssa) -> bool {
    let from = |v: Id| {
        let n = s.node(v);
        (n.kind == Kind::Op(OpCode::Subpiece)).then(|| (s.resolve(n.ins[0]), s.constant(n.ins[1])))
    };
    let mut any = false;
    s.blocks.iter().all(|b| {
        let End::Return { eax, edx, .. } = b.end else { return true };
        any = true;
        let (Some((x, j)), Some((y, k))) = (from(eax), from(edx)) else { return false };
        x == y && j != k && s.node(x).size == 8
    }) && any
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
    taken_by(s).into_iter().filter_map(|(_, t, g)| if let Target::Direct(t) = t { Some((t, g)) } else { None }).collect()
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

/// The same for each call, with what it calls.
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
    let mut out = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let Kind::Gave(Loc::Reg(l)) = n.kind else { continue };
        let Kind::Call(c) = &s.node(n.ins[0]).kind else { continue };
        // One that's only handed on to this function's own caller may be left over.
        let Some(w) = size.get(&(k as Id)).copied() else { continue };
        let gives = match l {
            l if l == s.regs.eax && (s.apart || s.flags) && n.size == 8 && s.node(n.ins[0]).size == 4 => {
                if s.regs.st0 >= NOWHERE && crate::pairs::is_fraction(s, k as Id) { Gives::Real(8) } else { Gives::Long }
            }
            l if l == s.regs.eax && s.flags && s.regs.st0 >= NOWHERE && crate::pairs::is_fraction(s, k as Id) => Gives::Real(w),
            l if l == s.regs.eax => Gives::Int(w),
            // Two halves used as one number are together by now; anything else there is left over.
            l if l == s.regs.edx && (s.apart || s.flags) => continue,
            l if l == s.regs.edx => Gives::Long,
            _ => Gives::Real(w.min(8)),
        };
        out.push((s.resolve(n.ins[0]), c.target, gives));
    }
    out
}

fn compares(o: FloatOp) -> bool {
    matches!(o, FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual)
}

/// Whether what's given back was worked out as a fraction.
fn ends_in_fraction(s: &Ssa) -> bool {
    s.blocks.iter().any(|b| {
        let End::Return { eax, .. } = b.end else { return false };
        let n = s.node(eax);
        let v = if n.kind == Kind::Op(OpCode::Subpiece) && s.node(n.ins[0]).size == 8 { s.resolve(n.ins[0]) } else { s.resolve(eax) };
        !matches!(s.node(v).kind, Kind::Entry(_) | Kind::Const(_)) && crate::pairs::is_fraction(s, v)
    })
}

/// The register that the one instruction at an address jumps to, if that's what it does.
pub fn jump_by(image: &Image, at: u32, word: u32, lifter: &Lifter) -> Option<Varnode> {
    let (ops, _) = lifter.lift(image.from(at).filter(|_| image.is_code(at))?, u64::from(at)).ok()?;
    let from = ops.iter().flat_map(|o| &o.ins).find(|v| v.space == Space::Register && v.size == word)?;
    ops.last().filter(|o| matches!(o.code, OpCode::BranchIndirect | OpCode::Return)).map(|_| *from)
}

/// What a value is when `index` is `n`, going by the program's own unchanging memory.
fn value_at(s: &Ssa, id: Id, index: Id, n: u64, image: &Image, depth: u32) -> Option<u64> {
    value_in(s, id, index, n, image, false, depth)
}

/// The same; `written` to go by what's in data the program could change, too.
fn value_in(s: &Ssa, id: Id, index: Id, n: u64, image: &Image, written: bool, depth: u32) -> Option<u64> {
    let id = s.resolve(id);
    if id == index {
        return Some(n);
    }
    let node = s.node(id);
    let get = |i: &Id| value_in(s, *i, index, n, image, written, depth + 1);
    match &node.kind {
        _ if depth > 24 => None,
        Kind::Const(c) => Some(*c),
        Kind::Load => {
            let at = get(node.ins.first()?)? as u32;
            image.section(at).filter(|s| !s.writable || written)?;
            if image.short && node.size == 4 {
                return image.near.get(&at).map(|a| u64::from(*a)).or_else(|| crate::short::word(image, at));
            }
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

/// What picks a table's entry: a value that's `step` for the second one, and how many there are
/// when it can't be more.
struct Chosen {
    id: Id,
    step: u32,
    most: Option<u32>,
}

/// Where each entry of the table a jump reads goes.
fn entries(s: &Ssa, to: Id, block: usize, image: &Image, f: &Function, mask: u32) -> Option<Vec<u32>> {
    let c = chosen_by(s, to)?;
    let known = c.most.or_else(|| guarded(s, &c, block, image)).or_else(|| if c.step == 1 { bound(s, c.id) } else { None });
    let most = known.unwrap_or(MOST);
    // In data that could be changed it takes all of them to be places in this function.
    for written in [false, true] {
        let at = |n: u64| value_in(s, to, c.id, n * u64::from(c.step), image, written, 0).map(|v| v as u32 & mask).filter(|a| f.holds(*a));
        let out: Vec<u32> = (0..u64::from(most)).map_while(at).collect();
        // More or fewer than there are would be other code.
        if out.len() > 1 && if known.is_some() { out.len() == most as usize } else { !written && out.len() < MOST as usize } {
            return Some(out);
        }
    }
    None
}

/// The entries on both sides of the one a jump reads when what chooses it is one number so far.
fn beside(s: &Ssa, to: Id, image: &Image, f: &Function, mask: u32) -> Vec<u32> {
    let mut todo = vec![to];
    let mut loads = Vec::new();
    while let Some(x) = todo.pop() {
        let n = s.node(x);
        match n.kind {
            Kind::Load => loads.push(s.resolve(x)),
            Kind::Op(_) if todo.len() < 24 => todo.extend(&n.ins),
            _ => {}
        }
    }
    let [load] = loads[..] else { return Vec::new() };
    let (at, size) = (s.resolve(s.node(load).ins[0]), u64::from(s.node(load).size));
    let Some(here) = value_at(s, at, Id::MAX, 0, image, 0) else { return Vec::new() };
    let one = |a: u64| value_at(s, to, at, a, image, 0).map(|v| v as u32 & mask).filter(|a| f.holds(*a));
    let mut before: Vec<u32> = (1..u64::from(MOST)).map_while(|k| one(here.checked_sub(k * size)?)).collect();
    before.reverse();
    before.extend((0..u64::from(MOST)).map_while(|k| one(here + k * size)));
    before
}

/// Whether an address is read from a table, by something that isn't always the same.
fn picks(s: &Ssa, to: Id, image: &Image) -> bool {
    let (mut todo, mut seen) = (vec![to], BTreeSet::new());
    while let Some(x) = todo.pop() {
        let x = s.resolve(x);
        let n = s.node(x);
        if !seen.insert(x) || seen.len() > 24 {
            continue;
        }
        if n.kind == Kind::Load {
            let from = s.node(n.ins[0]);
            let table = |i: &Id| s.constant(*i).is_some_and(|c| image.section(c as u32).is_some_and(|x| x.raw > 0));
            if from.kind == Kind::Op(OpCode::Int(IntOp::Add)) && from.ins.iter().any(table) && moves(s, n.ins[0], 0) {
                return true;
            }
        } else if matches!(n.kind, Kind::Op(_)) {
            todo.extend(&n.ins);
        }
    }
    false
}

/// The value that picks a table's entry, below any table of bytes that says which entry.
fn chosen_by(s: &Ssa, to: Id) -> Option<Chosen> {
    let mut c = scaled(s, to)?;
    for _ in 0..3 {
        let n = s.node(bare(s, c.id));
        let Some(at) = n.ins.first().copied().filter(|_| n.kind == Kind::Load && n.size <= 4 && c.step == 1) else { break };
        let from = s.node(at);
        let table = matches!(from.kind, Kind::Op(OpCode::Int(IntOp::Add))) && from.ins.iter().any(|i| s.constant(*i).is_some_and(|c| c > 0x1000));
        let Some(inner) = table.then(|| from.ins.iter().copied().find(|i| moves(s, *i, 0))).flatten() else { break };
        c = scaled(s, inner).unwrap_or(Chosen { id: inner, step: 1, most: None });
    }
    Some(c)
}

/// Below the load from a table, what is multiplied by an entry's size; or, when nothing is, what's
/// added to the table's address.
fn scaled(s: &Ssa, to: Id) -> Option<Chosen> {
    let mut at = s.resolve(to);
    let mut read: Option<(Id, u32)> = None;
    for _ in 0..24 {
        let n = s.node(at);
        let mut moving: Vec<Id> = n.ins.iter().map(|i| s.resolve(*i)).filter(|i| moves(s, *i, 0)).collect();
        let twice = moving.len() == 2 && moving[0] == moving[1] && n.kind == Kind::Op(OpCode::Int(IntOp::Add));
        moving.dedup();
        let whole = |id: Id| Chosen { id, step: 1, most: None };
        if let ([one], true) = (&moving[..], twice || matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Multiply | IntOp::ShiftLeft)))) {
            return Some(whole(*one));
        }
        // Some of its bits, already where they're to be: there can't be more than those say.
        if let (Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And))), Some((_, size)), [_]) = (&n.kind, read, &moving[..])
            && let Some(bits) = n.ins.iter().find_map(|i| s.constant(*i))
            && let Some(most) = (bits / u64::from(size)).checked_add(1).filter(|m| m.is_power_of_two() && bits % u64::from(size) == 0 && *m <= u64::from(MOST))
        {
            return Some(Chosen { id: at, step: size, most: Some(most as u32) });
        }
        let goes_on = matches!(n.kind, Kind::Op(_) | Kind::Load) && moving.len() == 1;
        if !goes_on {
            // It's the last table's place that something was added to.
            return read.map(|(id, step)| Chosen { id, step, most: None });
        }
        if n.kind == Kind::Load {
            let from = s.node(moving[0]);
            let added = from.ins.iter().map(|i| s.resolve(*i)).find(|i| moves(s, *i, 0));
            let table = from.kind == Kind::Op(OpCode::Int(IntOp::Add)) && from.ins.iter().any(|i| s.constant(*i).is_some_and(|c| c > 0x1000));
            if let (true, Some(x)) = (table, added) {
                read = Some((x, n.size));
            }
        }
        at = moving[0];
    }
    None
}

/// How many values an index can have where it's used: how long the conditions on the way there let
/// it through, counting up.
fn guarded(s: &Ssa, c: &Chosen, block: usize, image: &Image) -> Option<u32> {
    let index = c.id;
    let mut at = block;
    for _ in 0..6 {
        let [p] = s.blocks[at].preds[..] else { return None };
        if let End::If { cond, yes, no } = s.blocks[p].end
            && yes != no
        {
            for x in [s.resolve(index), bare(s, index)] {
                let through = |n: u32| value_at(s, cond, x, u64::from(n) * u64::from(c.step), image, 0).map(|v| (v != 0) == (yes == at));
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
    /// Places on the stack that numbers which may start anywhere are put in or taken from.
    loosely: BTreeSet<i32>,
    loose: &'a BTreeSet<u32>,
    fractions: &'a BTreeSet<u32>,
    /// Instructions that push or pop, and the places on the stack that others use: only those are
    /// variables' where all of them are in memory.
    moves: &'a BTreeSet<u32>,
    placed: BTreeSet<i32>,
    jumps: Vec<(u32, Id, usize)>,
    /// Words that only hold how a comparison of fractions came out, and what puts it there.
    states: BTreeSet<i32>,
    stated: &'a BTreeSet<u32>,
    /// Registers of arguments that calls are given as they came.
    handed: &'a BTreeSet<u32>,
    /// Calls, each with a register that's read after it: not one of its arguments.
    kept_past: BTreeSet<(u32, u32)>,
    /// Calls, each with a register something was put in since the last one, and how many bytes.
    just_put: BTreeMap<(u32, u32), u32>,
    /// What's put on the stack for a call, where that says which arguments it has.
    pushes: Option<crate::keeps::Pushes>,
    looked_at: BTreeSet<i32>,
    stored: BTreeSet<i32>,
    /// Slots of arguments for calls.
    passed: BTreeSet<i32>,
    /// Slots that keep a register's old value.
    saves: BTreeSet<i32>,
    /// Slots written since the last call: arguments, if they're where those go.
    /// Values put in a place of the function's own on the stack.
    homed: BTreeSet<Id>,
    /// Registers of arguments something has read since they were set: variables' own.
    spent: BTreeSet<u32>,
    fresh: BTreeMap<i32, u32>,
    lost: Option<usize>,
    /// Functions that don't come back from here.
    stops: &'a BTreeSet<u32>,
    /// The registers each function of the file may change, when others are to be kept.
    changes: Option<&'a BTreeMap<u32, BTreeSet<u32>>>,
    odd: Option<String>,
    /// The instruction being read jumps, calls or returns.
    goes: bool,
    /// The bit was just set that says whether a call passes fractions to a function that takes any
    /// number of arguments: PowerPC code sets it for no other.
    varied: bool,
    /// It works on fractions.
    fraction: bool,
    says: Option<bool>,
    /// How many bytes the last thing put in each register had, in this block since the last call.
    put: HashMap<u32, u32>,
    /// Jumps by a number that wasn't found: the block, where to, and what may be there.
    unsure: Vec<(usize, Id, Vec<usize>, u32)>,
    tails: BTreeSet<usize>,
    copied: BTreeSet<usize>,
    /// Registers for arguments that no instruction looks at.
    unread: BTreeSet<u32>,
    ends: Vec<Way>,
}

impl Build<'_> {
    fn block(&mut self, b: usize, code: &Code) {
        let (range, go) = &code.blocks[b];
        let preds = self.weave.s.blocks[b].preds.clone();
        if let Some((p, more)) = preds.split_first() {
            // Where ways inside an instruction meet again, what was the same on all of them still is.
            let mut kept = self.temps[*p].clone();
            kept.retain(|a, t| more.iter().all(|q| self.temps[*q].get(a) == Some(t)));
            self.temps[b] = kept;
        }
        self.fresh.clear();
        self.spent.clear();
        self.put.clear();
        for k in range.clone() {
            let from = code.ops[k].addr;
            let leaves = |o: &Op| matches!(o.code, OpCode::Return | OpCode::Call | OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Branch);
            let near = |l: &[Op]| l.iter().any(|o| o.addr == from && leaves(o));
            self.goes = near(&code.ops[k..code.ops.len().min(k + 40)]) || near(&code.ops[k.saturating_sub(40)..k]);
            let real = |o: &Op| {
                matches!(o.code, OpCode::Float(_))
                    || o.out.is_some_and(|v| v.space == Space::Register && self.front.fractions.iter().any(|f| inside(f, v.offset as u32)))
            };
            // `crclr` and `crset` of the seventh bit.
            self.varied |= self.front.abi.name.starts_with("powerpc") && matches!(self.image.u32(from as u32), Some(0x4cc6_3182 | 0x4cc6_3242));
            self.fraction = self.front.abi.flags && code.ops[k..].iter().take_while(|o| o.addr == from).any(real);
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
        let brought = |ops: &[Op]| {
            let sets = |o: &&Op| o.out.is_some_and(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
            let mine = |v: &Varnode| v.space == Space::Register && inside(&self.front.result, v.offset as u32);
            let Some(k) = ops.iter().rposition(|o| sets(&o)).filter(|_| self.front.spares || self.front.abi.apart && self.front.abi.pushes == 0) else {
                return false;
            };
            let Some(from) = crate::numbered::reloads(code, ops[k].addr as u32, self.front.sp.0) else { return false };
            // One that's used here too is only brought to the result's register when it was made in
            // one of the two variables have first.
            let used = ops[k + 1..].iter().any(|o| o.ins.iter().any(mine));
            let first = |r: &u32| [Some(self.front.result), self.front.upper].iter().flatten().any(|x| inside(x, *r));
            !used || self.front.spares && crate::numbered::saved(code, from, self.front.sp.0).is_none_or(|r| first(&r))
        };
        if self.only_copies(&code.ops, range) || brought(&code.ops[range.clone()]) {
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
                let to = if self.front.abi.flags { self.without_mode(to) } else { to };
                if self.front.abi.flags && self.goes_back(to, &mut BTreeSet::new()) {
                    let by = code.ops[range.clone()].iter().filter(|o| o.addr == last.addr).flat_map(|o| &o.ins).find(|v| v.space == Space::Register);
                    self.says = by.filter(|_| self.front.abi.pools).and_then(|v| match self.front.argument(v.offset as u32) {
                        Some((0, false)) => Some(false),
                        Some((1, false)) => Some(true),
                        _ => None,
                    });
                    self.gives()
                } else {
                    // Going on in a function comes after the stack is given back, and doesn't choose one
                    // of several by a number.
                    let sp = self.register(self.front.sp.0, self.front.sp.1, addr);
                    let held = matches!(self.weave.s.node(sp).kind, Kind::Stack(k) if k != self.front.base());
                    if held || picks(&self.weave.s, to, self.image) {
                        self.odd.get_or_insert("a jump to one of several places that weren't found".into());
                    }
                    self.ends.push(Way { at: addr, to, stack: to, kept: Vec::new() });
                    self.goes_on(Target::Pointer, Some(to), addr)
                }
            }
            Go::Table(t) => {
                let to = self.input(&last.ins[0], addr);
                self.jumps.push((addr, to, b));
                self.chosen(to, t, addr).unwrap_or_else(|| {
                    // What a register keeps through a loop is known once the loop is read.
                    self.unsure.push((b, to, t.clone(), addr));
                    End::Stop
                })
            }
            Go::Stop => End::Stop,
        };
        self.weave.s.blocks[b].end = end;
    }

    /// A jump to one of several places, by the number that chooses.
    fn chosen(&mut self, to: Id, places: &[usize], addr: u32) -> Option<End> {
        let Chosen { id, step, .. } = chosen_by(&self.weave.s, to)?;
        if step == 1 {
            return Some(End::Switch { value: id, to: places.to_vec() });
        }
        // As it was before it was multiplied.
        let size = self.weave.s.node(id).size;
        let by = self.weave.put(Kind::Const(u64::from(step.trailing_zeros())), Vec::new(), size, addr);
        let value = self.weave.put(Kind::Op(OpCode::Int(IntOp::ShiftRight(IntSign::Unsigned))), vec![id, by], size, addr);
        Some(End::Switch { value, to: places.to_vec() })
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
        let (mut to, from) = (self.register(reg(7).0, w, addr), self.register(reg(6).0, w, addr));
        if self.front.abi.short {
            to = self.reached(to, addr);
        }
        let mut bytes = self.weave.put(Kind::Const(u64::from(s.unit)), Vec::new(), w, addr);
        if s.repeated {
            let count = self.register(reg(1).0, w, addr);
            bytes = self.weave.put(Kind::Op(OpCode::Int(IntOp::Multiply)), vec![count, bytes], w, addr);
            let zero = self.weave.put(Kind::Const(0), Vec::new(), w, addr);
            self.write_register(reg(1).0, zero, addr);
        }
        let (text, mid) = if s.copy { (Text::Copy, from) } else { (Text::Fill, self.register(0, s.unit.min(4), addr)) };
        self.weave.effect(Kind::Text(text), vec![to, mid, bytes], 0, addr);
        let to = self.register(reg(7).0, w, addr);
        for (r, v) in [(7, to), (6, from)].into_iter().take(if s.copy { 2 } else { 1 }) {
            let after = self.weave.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![v, bytes], w, addr);
            self.write_register(reg(r).0, after, addr);
        }
    }

    /// Whether a value is the segment near data is in.
    fn is_near(&self, v: Id) -> bool {
        matches!(self.weave.s.node(v).kind, Kind::Entry(Loc::Reg(r)) if crate::short::NEAR.iter().any(|s| s.0 == r))
    }

    /// Where a string instruction writes: near data when that's the segment it's given.
    fn reached(&mut self, to: Id, addr: u32) -> Id {
        let (r, n) = crate::short::FAR;
        let seg = self.register(r, n, addr);
        if self.is_near(seg) {
            return to;
        }
        self.weave.put(Kind::Op(OpCode::Piece), vec![seg, to], 2 * n, addr)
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

    /// An address to go to without the bit that says which kind of code is there (MIPS, ARM), or,
    /// where a pointer is to a function's description, that pointer.
    fn without_mode(&self, to: Id) -> Id {
        let s = &self.weave.s;
        let n = s.node(to);
        if self.front.abi.described && n.kind == Kind::Load {
            return s.resolve(n.ins[0]);
        }
        let and = n.kind == Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::And)));
        if and && s.constant(n.ins[1]).is_some_and(|c| crate::pcode::signed(c, n.size) == -2) { s.resolve(n.ins[0]) } else { to }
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
    fn only_copies(&self, all: &[Op], range: &std::ops::Range<usize>) -> bool {
        let ops = &all[range.clone()];
        let sets = |o: &&Op| o.out.is_some_and(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
        let Some(k) = ops.iter().rposition(|o| sets(&o)) else { return false };
        let last = &ops[k];
        // What's put there for a call isn't given back.
        if ops[k..].iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect)) {
            return false;
        }
        // An argument read from the stack, with nothing looking at the register after.
        if self.front.abi.pushes > 0 && ops.iter().any(|o| o.addr == last.addr && o.code == OpCode::Load) {
            let reads = |o: &Op| o.ins.iter().any(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
            return !ops.iter().rev().take_while(|o| o.addr != last.addr).any(reads);
        }
        // Some processors copy by adding nothing.
        let nothing =
            |v: &Varnode| v.space == Space::Const && v.offset == 0 || self.front.zero.is_some_and(|z| v.space == Space::Register && z.0 == v.offset as u32);
        // Half of x86's registers have no name for their lowest byte: one kept there is brought here to
        // be put away as a byte.
        let for_a_byte = |from: &Varnode| {
            let byte = |v: &Varnode| v.space == Space::Register && v.size == 1 && inside(&self.front.result, v.offset as u32);
            self.front.abi.processor == "x86" && from.offset >= 0x10 && ops[k + 1..].iter().any(|o| o.ins.iter().any(byte))
        };
        // Back to a register through what the instruction does on the way.
        let mine: Vec<&Op> = all[..range.end].iter().rev().skip_while(|o| !std::ptr::eq(*o, last)).skip(1).take_while(|o| o.addr == last.addr).collect();
        let mut o = last;
        for _ in 0..8 {
            let from: Vec<&Varnode> = match o.code {
                OpCode::Copy | OpCode::Int(IntOp::Extension(_)) => o.ins.iter().collect(),
                OpCode::Int(IntOp::Bitwise(BoolOp::Or)) if o.ins[0] == o.ins[1] => vec![&o.ins[0]],
                OpCode::Int(IntOp::Add | IntOp::Bitwise(BoolOp::Or)) if o.ins.iter().any(nothing) => o.ins.iter().filter(|v| !nothing(v)).collect(),
                _ => return false,
            };
            let [v] = from[..] else { return false };
            // Loading half a register clears the rest with a copy of what was just loaded.
            match mine.iter().rev().find(|x| x.out == Some(*v)) {
                Some(before) => o = before,
                None => return v.space == Space::Register && !for_a_byte(v),
            }
        }
        false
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
        self.spent.extend(o.ins.iter().filter(|v| v.space == Space::Register).map(|v| v.offset as u32));
        if let Some(v) = o.out.filter(|v| v.space == Space::Register) {
            self.spent.remove(&(v.offset as u32));
        }
        match o.code {
            OpCode::Branch | OpCode::BranchConditional | OpCode::BranchIndirect | OpCode::Return => return,
            OpCode::Call => {
                self.call(Target::Direct(o.ins[0].offset as u32 & !self.front.abi.odd), None, addr, false);
                return;
            }
            OpCode::CallIndirect => {
                let to = self.input(&o.ins[0], addr);
                // By way of the slot that an import's address is in, it's the import that is called.
                let slot = Some(self.weave.s.node(to)).filter(|n| n.kind == Kind::Load).and_then(|n| self.weave.s.constant(n.ins[0])).map(|a| a as u32);
                if let Some(a) = slot.filter(|a| self.protos.contains_key(a)) {
                    self.call(Target::Direct(a), None, addr, false);
                    return;
                }
                let to = self.without_mode(to);
                let target = self.weave.s.constant(to).map_or(Target::Pointer, |a| Target::Direct(a as u32 & !self.front.abi.odd));
                self.call(target, Some(to), addr, false);
                return;
            }
            OpCode::Store => {
                let (at, mut v) = (self.input(&o.ins[0], addr), self.input(&o.ins[1], addr));
                // How a small number was put in its register says whether it has a sign.
                if self.front.abi.apart && o.ins[1].size < 4 && o.ins[1].space == Space::Register && self.weave.s.constant(v).is_some_and(|c| c != 0) {
                    let (l, _) = self.piece(o.ins[1].offset as u32, o.ins[1].size);
                    let whole = self.weave.now(l);
                    if let Some(c) = self.weave.s.constant(whole) {
                        v = self.weave.s.raw(Kind::Const(c), Vec::new(), o.ins[1].size, addr, self.weave.here as u32);
                    }
                }
                self.store(at, v, addr);
                return;
            }
            _ => {}
        }
        let known = !matches!(o.code, OpCode::Pseudo(_) | OpCode::Analysis(_));
        // Compilers for PowerPC stop a division by nothing themselves.
        let trap = |w: u32| matches!(w >> 26, 2 | 3) || w >> 26 == 31 && matches!(w >> 1 & 0x3ff, 4 | 68);
        if !known && self.front.abi.processor.starts_with("powerpc") && self.image.u32(addr).is_some_and(trap) {
            return;
        }
        // Which kind of code comes next is nothing a source says.
        if !known && !(o.out.is_none() && self.goes) {
            self.odd = Some(format!("an instruction with no meaning in C: {:?} at {addr:x}", o.code));
        }
        let ins: Vec<Id> = o.ins.iter().map(|v| self.input(v, addr)).collect();
        let Some(out) = o.out else { return };
        let v = match o.code {
            // The instruction compared them the other way round and kept that there was no borrow.
            OpCode::Int(IntOp::LessThanOrEqual(s)) if self.front.abi.flags => {
                let less = self.weave.put(Kind::Op(OpCode::Int(IntOp::LessThan(s))), vec![ins[1], ins[0]], out.size, addr);
                self.weave.put(Kind::Op(OpCode::Bool(BoolOp::Negate)), vec![less], out.size, addr)
            }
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
                if let (Loc::Reg(r), true) = (l, self.front.abi.flags || self.front.abi.apart) {
                    let half = self.front.abi.halves && self.image.u32(addr).is_some_and(|w| w >> 31 == 0);
                    self.put.insert(r, if half { out.size.min(4) } else { out.size });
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
        if self.front.abi.pushes == 0
            && (inside(&self.front.sp, r) || self.front.plain && !self.front.lost(r))
            && let Some(v) = self.steady(r)
        {
            self.weave.keep(l, v);
        }
        let v = self.weave.get(l, k, size, addr);
        let v = if self.weave.s.node(v).kind == Kind::Phi { self.only(v) } else { v };
        match self.weave.s.node(v).kind {
            Kind::Entry(Loc::Reg(e)) if let Some((_, held)) = self.front.small.iter().find(|s| s.0.0 == e) => match held {
                Some(c) => self.weave.put(Kind::Const(u64::from(*c)), Vec::new(), size, addr),
                None => {
                    self.odd.get_or_insert_with(|| format!("where the register small data is found from points isn't known, at {addr:x}"));
                    v
                }
            },
            // Nobody puts anything in a register of flags for a function to find.
            Kind::Entry(Loc::Reg(e)) if self.front.abi.flags && self.weave.s.node(v).size == 1 && self.front.lost(e) && !self.front.takes_in(e) => {
                self.weave.put(Kind::Undef, Vec::new(), size, addr)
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

    /// Note how much of the stack is used at a place.
    fn touch(&mut self, k: i32, size: u32, addr: u32) {
        // A byte is half a word there, and a fraction has its real size.
        let size = if self.front.abi.short && (size < 4 || self.fractions.contains(&addr)) { 2 * size } else { size };
        // A parameter's place is at least a word, whichever of its bytes is looked at.
        let odd = if self.front.abi.short && k >= self.front.past() { k % 4 } else { 0 };
        let (k, size) = (k - odd, size + odd as u32);
        let t = self.touched.entry(k).or_default();
        *t = (*t).max(size);
        if !self.moves.contains(&addr) {
            self.placed.insert(k);
        }
        if self.stated.contains(&addr) {
            self.states.insert(k);
        }
    }

    fn load(&mut self, at: Id, size: u32, addr: u32) -> Id {
        let at = self.weave.s.resolve(at);
        // A slot of the table of addresses holds what a linker put there.
        if let Some(a) = self.weave.s.constant(at).map(|a| a as u32)
            && size <= 8
            && if self.front.abi.flags {
                // Nor does a number kept among the code change, or one a fraction is read from.
                self.image.is_fixed(a) && (self.front.abi.pools || self.front.abi.processor == "powerpc" || !self.image.is_code(a))
                    || self.fraction && self.image.is_constant(a)
            } else {
                size == self.front.abi.word && self.image.section(a).is_some_and(|s| s.name == SLOTS)
            }
            && let Some(v) = self.image.read(a, size as usize).and_then(|b| Order { big: self.front.big }.get(b, 0, size as u8))
        {
            return self.weave.put(Kind::Const(v), Vec::new(), size, addr);
        }
        if let Kind::Stack(k) = self.weave.s.node(at).kind {
            self.looked_at.insert(k);
            if self.loose.contains(&addr) && k < self.front.base() {
                self.loosely.insert(k);
            }
            self.touch(k, size, addr);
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
        // `stwu r1, -n(r1)` leaves where the caller's stack is, for whoever looks at it from outside.
        let chain = |w: u32| w >> 16 == 0x9421 || w >> 16 == 0x7c21 && w >> 1 & 0x3ff == 183;
        if self.front.abi.processor == "powerpc" && self.image.u32(addr).is_some_and(chain) {
            return;
        }
        if let Kind::Stack(k) = self.weave.s.node(at).kind {
            // An old value kept, the way back among them: nothing in the source says so.
            if let Kind::Entry(Loc::Reg(r)) = self.weave.s.node(v).kind
                && self.front.control.is_none_or(|c| !inside(&c, r))
                && (!self.front.lost(r)
                    || self.front.link.is_some_and(|l| inside(&l, r))
                    || self.front.abi.pushes > 0 && !self.front.takes_in(r)
                    || self.pushes.as_ref().is_some_and(|p| p.saves.contains(&addr)))
            {
                self.saves.insert(k);
                self.weave.keep(Loc::Slot(k), v);
                return;
            }
            if self.front.abi.flags && self.all_kept(v, 0) == Some(true) {
                self.saves.insert(k);
                self.weave.keep(Loc::Slot(k), v);
                return;
            }
            let from = self.weave.s.node(v);
            // An argument put where it would be had it come on the stack is there from the start.
            if self.front.plain
                && self.front.abi.homes
                && let Kind::Entry(Loc::Reg(r)) = from.kind
                && self.front.argument(r).is_some_and(|(n, _)| self.front.base() + self.front.abi.first + n as i32 * self.front.abi.word as i32 == k)
            {
                self.touched.entry(k).or_insert(size);
                return;
            }
            if k < self.front.base() && (self.loose.contains(&addr) || from.kind == Kind::Load && self.loose.contains(&from.addr)) {
                self.loosely.insert(k);
            }
            self.stored.insert(k);
            if k < self.front.base() {
                self.homed.insert(v);
            }
            if self.pushes.as_ref().is_none_or(|p| p.all.contains(&addr)) && (!self.front.abi.short || self.moves.contains(&addr)) {
                self.fresh.insert(k, size);
            }
            self.touch(k, size, addr);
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
        // Something was put there since the last call, if only what it held at the entry.
        let again = self.put.contains_key(&a) && matches!(self.weave.s.node(v).kind, Kind::Entry(_));
        if !again && self.left(v, a, &mut BTreeSet::new()) {
            let own = self.handed.contains(&a) && matches!(self.weave.s.node(v).kind, Kind::Entry(_));
            return own.then_some(self.front.abi.address);
        }
        // A number of four bytes, whatever the register has room for.
        let n = self.weave.s.node(v);
        let low = match n.kind {
            // Where a register's halves have names, the one that's put there says how wide it is.
            Kind::Const(c) => {
                if self.front.abi.halves {
                    self.put.get(&a) == Some(&4)
                } else {
                    c >> 31 == 0
                }
            }
            Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => self.weave.s.node(n.ins[0]).size <= 4,
            // Widened with its sign, as nearly all are.
            _ if self.front.abi.address < w => !self.eight(v, 0),
            _ => false,
        };
        Some(if low { w.min(4) } else { w })
    }

    /// Whether a value in a register of eight bytes shows it needs them all.
    fn eight(&self, v: Id, depth: u32) -> bool {
        let s = &self.weave.s;
        let n = s.node(v);
        match &n.kind {
            Kind::Load => n.size == 8,
            Kind::Const(c) => crate::pcode::signed(*c, 8) != crate::pcode::signed(*c, 4),
            Kind::Phi | Kind::Op(OpCode::Int(IntOp::Bitwise(_))) => depth < 4 && n.ins.iter().any(|i| self.eight(*i, depth + 1)),
            Kind::Op(OpCode::Int(IntOp::Extension(_))) => false,
            Kind::Op(_) => n.size == 8,
            Kind::Gave(_) => matches!(&s.node(n.ins[0]).kind, Kind::Call(c) if c.proto.gives == Gives::Int(8) && !c.proto.open),
            _ => false,
        }
    }

    /// Whether a value is made of what registers to be kept held at the entry, and of nothing else:
    /// PowerPC code keeps the results of comparisons in one word.
    fn all_kept(&self, v: Id, depth: u32) -> Option<bool> {
        let n = self.weave.s.node(self.weave.s.resolve(v));
        match n.kind {
            Kind::Entry(Loc::Reg(r)) => (!self.front.lost(r) && !self.front.takes_in(r)).then_some(true),
            Kind::Const(_) | Kind::Undef => Some(false),
            Kind::Op(_) if depth < 24 => n.ins.iter().try_fold(false, |some, i| Some(some | self.all_kept(*i, depth + 1)?)),
            _ => None,
        }
    }

    /// Whether nothing gave a value on any way here.
    fn nothing(&self, v: Id, seen: &mut BTreeSet<Id>) -> bool {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        match n.kind {
            Kind::Undef => true,
            Kind::Phi => !n.ins.is_empty() && (!seen.insert(v) || n.ins.iter().all(|i| self.nothing(*i, seen))),
            Kind::Op(OpCode::Subpiece) => self.nothing(n.ins[0], seen),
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
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.edx) => !self.front.abi.flags || l == Loc::Reg(r),
            // Nor is there a fraction where the function called isn't known to give one.
            Kind::Gave(l) if l == Loc::Reg(self.weave.s.regs.st0) && l != Loc::Reg(self.weave.s.regs.eax) => {
                !matches!(&self.weave.s.node(n.ins[0]).kind, Kind::Call(c) if matches!(c.proto.gives, Gives::Real(_)))
            }
            Kind::Entry(l) => l == Loc::Reg(r),
            // One of a loop that isn't read to its end yet is what's in the register it was made for.
            Kind::Phi if n.ins.is_empty() => self.weave.waits(v).is_none_or(|l| l == Loc::Reg(r)),
            Kind::Phi => !seen.insert(v) || n.ins.iter().all(|i| self.left(*i, r, seen)),
            _ => false,
        }
    }

    /// Take out what registers of arguments hold for something else, going by an earlier call having
    /// left nothing in one before them, or by nothing having looked at one that would be passed on.
    /// Zero stands for one that's passed over so that the next number starts where it must.
    fn only_given(&mut self, list: &[Reg], given: &mut Vec<Option<u32>>, to: Option<Id>, addr: u32) {
        self.really_given(list, given, to, addr);
        let Some(to) = to.map(|t| self.weave.s.resolve(t)).filter(|_| list == &self.front.ints[..]) else { return };
        // A call through a pointer may hand on what came in, where it came in.
        let held = |b: &mut Self, r: &Reg| {
            let (a, w) = whole(b.widths, *r);
            b.widths.contains_key(&a).then(|| b.weave.get(Loc::Reg(a), 0, w, addr))
        };
        let known = self.protos.get(&self.weave.s.entry).map_or(0, |p| p.params.iter().filter(|a| !a.float).count());
        // ARM64 compilers have the pointer in the first register that nothing's in.
        let first = if self.front.abi.name == "arm64" { list.iter().position(|r| held(self, r) == Some(to)) } else { None };
        while given.len() < list.len() {
            let n = given.len();
            let r = list[n];
            let came = held(self, &r).is_some_and(|v| matches!(self.weave.s.node(v).kind, Kind::Entry(Loc::Reg(a)) if a == whole(self.widths, r).0));
            // One that's there and never looked at is there for this.
            if !came || !(first.is_some_and(|f| n < f) || n < known && self.unread.contains(&r.0)) {
                break;
            }
            given.push(None);
            // Those after it came for the same.
            while first.is_none() && given.len() < known.min(list.len()) {
                given.push(None);
            }
            if let Some(l) = given.last_mut() {
                l.get_or_insert(self.front.abi.word);
            }
        }
    }

    /// Take off what other uses were made of, from the last on.
    fn really_given(&mut self, list: &[Reg], given: &mut Vec<Option<u32>>, to: Option<Id>, addr: u32) {
        let held: Vec<Option<Id>> = list
            .iter()
            .map(|r| {
                let (a, w) = whole(self.widths, *r);
                self.widths.contains_key(&a).then(|| self.weave.get(Loc::Reg(a), 0, w, addr))
            })
            .collect();
        let s = &self.weave.s;
        let kind = |n: usize| held[n].map(|v| &s.node(v).kind);
        let known = self.protos.get(&s.entry).map_or(0, |p| p.params.iter().filter(|a| !a.float).count());
        for n in 0..given.len() {
            if given[n].is_some() {
                continue;
            }
            let pair = self.front.aligned && n % 2 == 1 && n + 2 < given.len() && given[n + 1].is_some() && given[n + 2].is_some();
            if pair && matches!((held[n + 1], held[n + 2]), (Some(x), Some(y)) if self.one_number(x, y)) {
                given[n] = Some(0);
            } else if !matches!(kind(n), None | Some(Kind::Entry(_))) {
                given.truncate(n);
                return;
            }
        }
        while let Some(last) = given.iter().rposition(Option::is_some) {
            given.truncate(last + 1);
            let Some(v) = held[last].map(|v| s.resolve(v)) else { break };
            let untouched = given.iter().enumerate().filter(|(n, g)| g.is_none() && *n >= known).count();
            // Nobody hands on several as they came, and puts another in after them: that's a register
            // for something else, which compilers take from the last on.
            if untouched > 1 && self.front.abi.name.starts_with("powerpc") {
                given.pop();
                continue;
            }
            let gap = untouched > 0;
            // Setting flags by it is no use of it.
            let flags = |n: &Node| n.size == 1 && n.ins.get(1).is_none_or(|b| s.constant(*b) == Some(0));
            let uses = |n: &Node| n.kind != Kind::Phi && !flags(n) && n.ins.iter().any(|i| s.resolve(*i) == v);
            // Or it says where a jump goes.
            let goes = |to: &(u32, Id, usize)| {
                let n = s.node(to.1);
                s.resolve(to.1) == v || n.ins.iter().any(|i| s.resolve(*i) == v)
            };
            let busy = || self.jumps.iter().any(goes) || s.nodes.iter().enumerate().any(|(k, n)| s.moved[k] == k as Id && uses(n));
            // So far on, one with another use is seldom an argument too.
            let far = last >= 4 && !self.front.abi.pools;
            if to.is_some_and(|t| s.resolve(t) == v) || (gap || far) && busy() {
                given.pop();
            } else {
                break;
            }
        }
    }

    /// Whether two values may be the halves of one number.
    fn one_number(&self, x: Id, y: Id) -> bool {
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
            if sizes.is_empty() && proto.format.is_none() && !proto.varargs {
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

    /// The arguments a call seems to have: registers something was put in, and the stack's places
    /// after them.
    fn guess(&mut self, to: Option<Id>, addr: u32, depth: i32, fewest: Option<usize>) -> Vec<Param> {
        let f = self.front;
        let mut ints: Vec<Option<u32>> = f.ints.iter().map(|r| self.given(*r, addr)).collect();
        if f.abi.spares {
            // One after another, up to the first that isn't one.
            let end = (1..ints.len()).find(|n| self.kept_past.contains(&(addr, f.ints[*n].0))).unwrap_or(ints.len());
            let put = |r: &Reg| self.just_put.get(&(addr, r.0)).copied();
            // One before the last that something was put in is handed on as it came.
            let last = f.ints[..end].iter().rposition(|r| put(r).is_some()).map_or(0, |n| n + 1);
            ints = f.ints[..last].iter().map(|r| put(r).or(Some(f.abi.word))).collect();
        }
        let mut floats: Vec<Option<u32>> = f.floats.iter().map(|r| self.given(*r, addr)).collect();
        if f.abi.flags {
            self.only_given(&f.ints, &mut ints, to, addr);
            self.only_given(&f.floats, &mut floats, to, addr);
        }
        let last = |l: &[Option<u32>]| l.iter().rposition(Option::is_some).map_or(0, |n| n + 1);
        // One that's only a variable's own register comes after those that are arguments.
        if f.numbers || f.abi.processor.starts_with("mips") && fewest.is_some() {
            let least = if f.numbers { 0 } else { fewest.unwrap_or(0) };
            while let Some(k) = ints.iter().rposition(Option::is_some).filter(|k| *k >= least && f.ints.get(*k).is_some_and(|r| self.spent.contains(&r.0))) {
                ints[k] = None;
            }
        }
        let mut out: Vec<Param> = Vec::new();
        for (n, w) in ints.iter().take(last(&ints)).enumerate().filter(|(_, w)| **w != Some(0)) {
            out.push(Param { slot: f.slot(n, false), size: w.unwrap_or(f.abi.address), float: false });
        }
        for (n, w) in floats.iter().take(last(&floats)).enumerate() {
            let a = Param { slot: f.slot(n, true), size: w.unwrap_or(4).min(8), float: true };
            match out.get_mut(n).filter(|_| f.abi.shared) {
                Some(o) if ints[n].is_none() => *o = a,
                Some(_) => {}
                None => out.push(a),
            }
        }
        // Where the caller takes them off again, all of them are on the stack.
        let cleaned = self.pushes.as_ref().and_then(|p| p.cleans.get(&addr)).copied();
        if let Some(n) = cleaned {
            let k = f.past();
            return (0..n / f.abi.word).map(|n| Param { slot: k + (n * f.abi.word) as i32, size: f.abi.word, float: false }).collect();
        }
        let first = out.len();
        if out.len() >= f.ints.len() || f.abi.spares && out.is_empty() {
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
        // Near data's segment above a place in it: one far address.
        let mut k = first;
        while f.abi.short && k + 1 < out.len() {
            if held(self, &out[k + 1]).is_some_and(|v| self.is_near(v)) {
                out[k].size = 8;
                out.remove(k + 1);
            }
            k += 1;
        }
        if f.abi.frame > 0 && (depth - f.base() - f.abi.pushes).rem_euclid(f.abi.frame) == 0 {
            if let [.., a, b] = out[first..]
                && let (Some(x), Some(y)) = (held(self, &a), held(self, &b))
                && x == y
                && !matches!(self.weave.s.node(x).kind, Kind::Const(_) | Kind::Stack(_))
            {
                out.truncate(out.len() - 2);
            } else if let [.., b] = out[first..]
                && let Some(y) = held(self, &b)
                && (matches!(self.weave.s.node(y).kind, Kind::Undef | Kind::Entry(Loc::Reg(_)))
                    || self.weave.s.node(y).kind == Kind::Gave(Loc::Reg(self.weave.s.regs.edx)))
            {
                out.pop();
            }
        }
        out
    }

    /// The value a call passes for one of its parameters.
    fn passed(&mut self, a: &Param, depth: i32, addr: u32) -> Id {
        let f = self.front;
        if let Some(n) = (0..f.inner.len()).find(|n| f.own_slot(*n) == a.slot) {
            return self.register(f.inner[n].0, f.inner[n].1, addr);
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
                let n = self.weave.s.node(x);
                if f.upper_first && n.kind == Kind::Op(OpCode::Subpiece) && self.weave.s.constant(n.ins[1]) == Some(4) {
                    return self.weave.put(Kind::Op(OpCode::Piece), vec![x, y], 2 * word, addr);
                }
                return self.joined(x, y, addr);
            }
            if a.float && a.size == 4 && f.abi.singles {
                let v = self.register(r.0, 8, addr);
                return self.weave.put(Kind::Op(OpCode::Float(FloatOp::FloatToFloat)), vec![v], 4, addr);
            }
            let w = r.1.max(whole(self.widths, r).1).max(a.size);
            return self.register(if f.big { r.0 + w - a.size } else { r.0 }, a.size, addr);
        }
        self.passed.insert(a.slot - f.base() + depth);
        if f.abi.short && a.size == 8 {
            let k = a.slot - f.base() + depth;
            let seg = self.weave.now(Loc::Slot(k + 4));
            if self.is_near(seg) {
                self.passed.insert(k + 4);
                let at = self.weave.now(Loc::Slot(k));
                return self.weave.put(Kind::Op(OpCode::Analysis(crate::pcode::AnalysisOp::Cast)), vec![at], 8, addr);
            }
        }
        let at = self.weave.put(Kind::Stack(a.slot - f.base() + depth), Vec::new(), f.abi.word, addr);
        self.load(at, a.size, addr)
    }

    /// What a helper does, done with no call.
    fn compute(&mut self, does: &Does, addr: u32) {
        let (f, word) = (self.front, self.front.abi.word);
        let (mut ins, mut n) = (Vec::new(), 0u32);
        let fraction = matches!(does.op, OpCode::Float(_));
        let takes = fraction && does.op != OpCode::Float(FloatOp::IntToFloat);
        let given = matches!(does.op, OpCode::Float(o) if !compares(o) && !matches!(o, FloatOp::Truncate | FloatOp::IsNaN));
        // Where fractions have registers of their own, a helper has them there.
        let apart = fraction && f.abi.flags && !f.floats.is_empty();
        let (from, to) = (apart && takes, apart && given);
        for (k, size) in does.takes.iter().enumerate().filter(|_| from) {
            let (r, n) = f.floats[k.min(f.floats.len() - 1)];
            let v = self.register(r, n.min(8), addr);
            ins.push(if *size < 8 { self.weave.put(Kind::Op(OpCode::Float(FloatOp::FloatToFloat)), vec![v], *size, addr) } else { v });
        }
        for size in does.takes.iter().filter(|_| !from) {
            let words = size.div_ceil(word);
            if !f.upper_first {
                n = n.next_multiple_of(words);
            }
            let at = f.ints.get(n as usize).map(|r| r.0);
            let next = f.ints.get(n as usize + 1).map(|r| r.0);
            ins.push(match (at, next) {
                (Some(a), Some(b)) if words == 2 => {
                    let (x, y) = (self.register(a, word, addr), self.register(b, word, addr));
                    if f.upper_first && takes { self.weave.put(Kind::Op(OpCode::Piece), vec![x, y], 2 * word, addr) } else { self.joined(x, y, addr) }
                }
                (Some(a), _) => self.register(if f.big { a + word - size } else { a }, *size, addr),
                _ => self.weave.put(Kind::Undef, Vec::new(), *size, addr),
            });
            n += words;
        }
        let r = self.weave.s.regs;
        for (a, n) in self.widths.iter().filter(|(a, _)| f.lost(**a)) {
            let v = self.weave.put(Kind::Undef, Vec::new(), *n, addr);
            self.weave.keep(Loc::Reg(*a), v);
        }
        if does.turned {
            ins.reverse();
        }
        if does.unsigned && does.takes[0] == 4 && does.op == OpCode::Float(FloatOp::IntToFloat) {
            ins = ins.into_iter().map(|i| self.weave.put(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))), vec![i], 8, addr)).collect();
        }
        let second = does.also.map(|o| self.weave.put(Kind::Op(o), ins.clone(), does.gives, addr));
        let truth = matches!(does.op, OpCode::Float(o) if compares(o) || o == FloatOp::IsNaN);
        let size = match (truth, does.order) {
            (true, true) => 2 + u32::from(does.turned),
            (true, false) => 1,
            _ => does.gives,
        };
        let mut v = match does.op {
            OpCode::Float(FloatOp::IsNaN) => self.weave.put(Kind::Math(UNORDERED), ins, size, addr),
            OpCode::Int(IntOp::LessThan(sign)) => {
                let name = if sign == IntSign::Signed { ORDER } else { ORDER_UNSIGNED };
                let v = self.weave.put(Kind::Math(name), ins, size, addr);
                let same = self.weave.put(Kind::Const(u64::from(does.same)), Vec::new(), size, addr);
                self.weave.put(Kind::Op(OpCode::Int(IntOp::Add)), vec![v, same], size, addr)
            }
            OpCode::Float(FloatOp::Truncate) if does.unsigned => self.weave.put(Kind::Math(TO_UNSIGNED), ins, size, addr),
            OpCode::Float(FloatOp::IntToFloat) if does.unsigned && does.takes[0] == 8 => self.weave.put(Kind::Math(FROM_UNSIGNED), ins, size, addr),
            op => self.weave.put(Kind::Op(op), ins, size, addr),
        };
        if to && let Some(r) = f.float {
            if size < 8 {
                v = self.weave.put(Kind::Op(OpCode::Float(FloatOp::FloatToFloat)), vec![v], 8, addr);
            }
            self.write_register(r.0, v, addr);
            self.put.clear();
            self.fresh.clear();
            return;
        }
        if size < word {
            let sign = if truth && !does.order { IntSign::Unsigned } else { IntSign::Signed };
            v = self.weave.put(Kind::Op(OpCode::Int(IntOp::Extension(sign))), vec![v], word, addr);
        }
        // Each result in as many registers as it needs, one after another.
        let mut places = [Some(r.eax), Some(r.edx)].into_iter().flatten().chain(f.ints.iter().skip(2).map(|r| r.0));
        for v in std::iter::once(v).chain(second) {
            let Some(a) = places.next() else { break };
            if does.gives <= word {
                self.weave.keep(Loc::Reg(a), v);
                continue;
            }
            let (low, high) = (self.weave.part(v, 0, word, addr), self.weave.part(v, word, word, addr));
            let (first, last) = if f.big || f.upper_first && given { (high, low) } else { (low, high) };
            self.weave.keep(Loc::Reg(a), first);
            if let Some(b) = places.next() {
                self.weave.keep(Loc::Reg(b), last);
            }
        }
        self.put.clear();
        self.fresh.clear();
    }

    /// What a value is once ways that only bring it here are looked through: they're not joined
    /// up yet while a function is read.
    fn only(&self, v: Id) -> Id {
        let (mut todo, mut seen, mut found) = (vec![v], BTreeSet::new(), None);
        while let Some(x) = todo.pop() {
            let x = self.weave.s.resolve(x);
            if !seen.insert(x) {
                continue;
            }
            let n = self.weave.s.node(x);
            if n.kind == Kind::Phi && !n.ins.is_empty() && seen.len() < 64 {
                todo.extend(&n.ins);
            } else if found.is_none_or(|f| f == x || matches!(n.kind, Kind::Stack(_)) && self.weave.s.node(f).kind == n.kind) {
                found = Some(x);
            } else {
                return v;
            }
        }
        found.unwrap_or(v)
    }

    /// The stack pointer, where a loop's start is still open: nothing changes it on the way round.
    fn steady(&self, r: u32) -> Option<Id> {
        let b = self.weave.here;
        let (mut todo, mut seen) = (vec![b], BTreeSet::new());
        while let Some(x) = todo.pop() {
            if !seen.insert(x) {
                continue;
            }
            if let Some(v) = self.weave.s.at_end[x].get(&Loc::Reg(r)).map(|v| self.only(*v)).filter(|v| matches!(self.weave.s.node(*v).kind, Kind::Stack(_))) {
                return Some(v);
            }
            todo.extend(&self.weave.s.blocks[x].preds);
        }
        None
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
        if proto.open && !proto.agreed {
            let fewest = proto.fewest;
            let named = std::mem::replace(&mut proto.params, self.guess(to, addr, depth, fewest));
            let have = proto.params.len();
            proto.params.extend(named.into_iter().skip(have));
            proto.varargs |= std::mem::take(&mut self.varied);
            if f.abi.flags {
                self.format(&mut proto, addr);
            }
            if let Some(r) = f.variadic.filter(|r| self.widths.contains_key(&whole(self.widths, *r).0)) {
                let n = self.register(r.0, 4, addr);
                proto.varargs |= self.weave.s.constant(n).is_some_and(|n| n <= 8);
            }
            proto.varargs |= self.pushes.as_ref().is_some_and(|p| p.cleans.contains_key(&addr));
        }
        if matches!(target, Target::Direct(t) if self.stops.contains(&t)) {
            proto.returns = false;
        }
        let word = f.abi.word;
        if let Target::Direct(t) = target
            && (!tail || f.abi.flags)
            && let Some(does) = f.helpers.get(&t)
        {
            if f.abi.short {
                self.on_words(does, depth, addr);
                return self.weave.put(Kind::Undef, Vec::new(), word, addr);
            }
            self.compute(does, addr);
            return self.weave.put(Kind::Undef, Vec::new(), word, addr);
        }
        let mut ins = vec![match (target, to) {
            (Target::Pointer, Some(to)) => to,
            (Target::Direct(t) | Target::Import(t), _) => self.weave.put(Kind::Const(u64::from(t)), Vec::new(), word, addr),
            _ => self.weave.put(Kind::Undef, Vec::new(), word, addr),
        }];
        for a in proto.params.clone() {
            ins.push(self.passed(&a, depth, addr));
        }
        // What nothing was put in isn't passed, nor what would come after it, whatever others pass
        // or the function called hands on.
        if f.abi.flags && proto.name.is_none() && target != Target::Direct(self.weave.s.entry) {
            let mut ended = [false; 2];
            let passed: Vec<(Param, Id)> = proto.params.iter().copied().zip(ins.split_off(1)).collect();
            let mut stays = |(a, v): &(Param, Id)| {
                ended[usize::from(a.float)] |= self.nothing(*v, &mut BTreeSet::new());
                !ended[usize::from(a.float)]
            };
            let (params, values): (Vec<Param>, Vec<Id>) = passed.into_iter().filter(&mut stays).unzip();
            proto.params = params;
            ins.extend(values);
        }
        let passed = proto.params.iter().filter(|p| !p.float && p.slot >= ARGUMENTS).count();
        let id = self.weave.effect(Kind::Call(Box::new(Callee { target, proto, slot: None, helper: None })), ins, word, addr);
        let r = self.weave.s.regs;
        let spared = |a: u32| f.abi.spares && a != r.eax && f.argument(a).is_some_and(|(n, float)| !float && n >= passed);
        let changed = match target {
            Target::Direct(t) => self.changes.and_then(|c| c.get(&t)),
            _ => None,
        };
        let same = |a: u32, n: u32| changed.is_some_and(|c| c.range(a..a + n).next().is_none());
        for (a, n) in self.widths.iter().filter(|(a, n)| f.lost(**a) && !same(**a, **n) && !spared(**a)) {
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
        self.put.clear();
        id
    }

    /// Every place on the stack that's used as a variable of its own, where none is in a register.
    fn each_apart(&self, taken: &BTreeSet<i32>) -> Vec<(i32, i32)> {
        let used = |k: &i32| !self.saves.contains(k) && !self.passed.contains(k);
        let mut starts: BTreeMap<i32, i32> = self.touched.iter().filter(|(k, _)| used(k)).map(|(k, n)| (*k, k + *n as i32)).collect();
        for k in taken {
            starts.entry(*k).or_insert(k + 1);
        }
        let top = self.front.base();
        let list: Vec<(i32, i32)> = starts.into_iter().collect();
        let mut out: Vec<(i32, i32)> = Vec::new();
        for (n, (k, end)) in list.iter().enumerate() {
            if out.last().is_some_and(|l| l.1 > *k) {
                continue;
            }
            // One something has the address of may be an array, up to the next.
            // What's set and never looked at after it is a part of it: only the address leads there.
            let own = |x: &&(i32, i32)| !taken.contains(k) || taken.contains(&x.0) || self.looked_at.contains(&x.0) || !self.stored.contains(&x.0);
            let next = list[n + 1..].iter().find(own).map_or(if *k < top { top } else { k + 4 }, |x| x.0);
            let next = self.saves.range(k + 1..next).next().copied().unwrap_or(next);
            out.push((*k, if taken.contains(k) { next.max(*end) } else { *end }));
        }
        out
    }

    /// Words of the stack that are read or written a part at a time, or as what may start anywhere:
    /// each one's place and size.
    fn memory(&self) -> Vec<(i32, i32)> {
        if !self.front.abi.apart {
            return Vec::new();
        }
        let mut parts: BTreeMap<i32, BTreeSet<i32>> = BTreeMap::new();
        for (k, n) in self.touched.iter().filter(|(k, n)| **n < 4 && **k < self.front.base()) {
            parts.entry(k.div_euclid(4) * 4).or_default().extend(*k..k + *n as i32);
        }
        let mut out: Vec<(i32, i32)> =
            parts.iter().filter(|(k, b)| b.len() > 1 && !self.touched.get(k).is_some_and(|n| *n >= 4)).map(|(k, _)| (*k, 4)).collect();
        out.extend(self.loosely.iter().map(|k| (*k, 4)));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The parts of the stack that must stay in memory, as something has their address: each goes
    /// up to the next one, or to a place that's plainly a variable of its own.
    fn extents(&self) -> Vec<(i32, i32)> {
        let s = &self.weave.s;
        let live = s.live();
        let (mut list, mut large) = (BTreeSet::new(), BTreeSet::new());
        // An array of small numbers, or a structure copied to or from anywhere, is in memory too.
        let mut runs: BTreeMap<i32, i32> = BTreeMap::new();
        for (k, n) in self.memory() {
            match runs.iter_mut().next_back().filter(|r| *r.1 == k) {
                Some(r) => *r.1 += n,
                None => _ = runs.insert(k, k + n),
            }
        }
        list.extend(runs.keys());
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
        if self.front.plain && self.front.abi.apart {
            return self.each_apart(&list);
        }
        list.extend(crate::induction::arrays(s).into_iter().filter(|k| self.touched.contains_key(k)));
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
        let ends: BTreeSet<i32> = if self.front.plain {
            BTreeSet::new()
        } else {
            let compares =
                |n: &crate::ssa::Node| matches!(n.kind, Kind::Op(OpCode::Int(IntOp::LessThan(_) | IntOp::LessThanOrEqual(_) | IntOp::Equal | IntOp::NotEqual)));
            let only = |o: i32| s.nodes.iter().enumerate().all(|(id, n)| !live[id] || compares(n) || !n.ins.iter().any(|i| s.node(*i).kind == Kind::Stack(o)));
            list.iter().copied().filter(|o| list.range(..*o).next().is_some() && only(*o)).collect()
        };
        list.retain(|o| !ends.contains(o));
        let top = self.front.base();
        let own = |k: &i32| {
            if *k < top {
                let told = self.states.contains(&(k.div_euclid(4) * 4));
                !self.saves.contains(k) && !self.passed.contains(k) && !told && (!self.front.abi.short || self.placed.contains(k))
            } else {
                *k >= self.front.past()
            }
        };
        let mut flat: BTreeMap<i32, u32> =
            self.touched.iter().filter(|(k, _)| self.front.plain && own(k) && !list.contains(k)).map(|(k, n)| (*k, *n)).collect();
        if self.front.abi.short {
            // Past a place whose address is taken, what's only written is more of it.
            let mut inside = false;
            for k in self.touched.keys().copied().chain(list.iter().copied()).collect::<BTreeSet<_>>() {
                if list.contains(&k) || k >= top || self.looked_at.contains(&k) || !flat.contains_key(&k) {
                    inside = list.contains(&k);
                } else if inside {
                    flat.remove(&k);
                }
            }
        }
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
                // With many registers to keep values in, nothing else would be there at all.
                let many = self.front.abi.flags && !self.front.abi.pools;
                if self.front.plain || self.front.abi.pushes == 0 && !many {
                    end = self.stored.range(k + 1..end.max(k + 1)).find(|k| self.looked_at.contains(k)).map_or(end, |own| *own);
                }
                // As far as the last thing wider than a number in it goes.
                let wide = large.range(k + 1..=k + 16).next().copied().unwrap_or(k + 1);
                // Room for variables there is so many times eight bytes, and saved registers are above.
                let eights = k + (end - k) / 8 * 8;
                if self.front.abi.name.starts_with("powerpc-") && k % 8 == 0 && eights > *k && !self.touched.range(eights..end).any(|_| true) {
                    end = eights;
                }
                end = filled.filter(|f| k < f && *f < end && !self.touched.range(f..&end).any(|_| true)).unwrap_or(end);
                (*k, end.max(wide).max(runs.get(k).copied().unwrap_or(end)))
            })
            .collect()
    }
}

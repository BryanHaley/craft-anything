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
use crate::helpers::{Does, before_rules, helper, upper_first};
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

/// Where one word of what a function is given is ([`Front::words_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Register(usize),
    Stack(i32),
}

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
    pub result: Reg,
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
    /// The flags for less than nothing, nothing, no borrow and too much, where they have registers.
    signs: Option<[Reg; 4]>,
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
    /// See [`crate::language::Habits::again`].
    pub again: bool,
    /// See [`crate::language::Habits::spelled`].
    pub spelled: bool,
    /// The registers calls keep hold only variables of the source ([`crate::short::VARIABLES`]).
    pub steady: bool,
    /// See [`crate::language::Habits::rooms`].
    pub rooms: bool,
    /// See [`crate::language::Habits::echoes`].
    pub echoes: bool,
    /// See [`crate::language::Habits::reads_early`].
    pub reads_early: bool,
    /// A `nop` goes after a call that's the last thing done, unless what it gives is given back.
    pub nops: bool,
    /// See [`crate::language::Habits::alone`].
    pub alone: bool,
}

/// How to follow a function's code.
struct How<'a> {
    /// Calls that never come back here, though they may elsewhere.
    stops: &'a BTreeSet<u32>,
    /// Registers a callee in the file doesn't change stay as they were.
    keeps: bool,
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
    /// The upper half of a result is put in its register on some way out, and nothing looks at it.
    upper: bool,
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
    /// It jumps to one of several places that weren't found.
    pub choices: bool,
    /// What each call seems to pass, where calls of one function are looked at together.
    sites: Vec<Site>,
    /// The code as it was followed.
    pub code: Code,
    /// Functions of the file it counts on to leave registers alone.
    pub relied: BTreeSet<u32>,
    /// Blocks that end the function, and whether there's a `nop` in each.
    last: BTreeMap<usize, bool>,
}

#[derive(Debug, Clone)]
struct Way {
    at: u32,
    to: Id,
    stack: Id,
    kept: Vec<(u32, Id)>,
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
    /// How many it can take, where the caller still needs what's in the next register.
    most: usize,
    /// The first register for whole numbers that has nothing in it, however the call was come to.
    nothing: usize,
    /// How many registers for fractions the call says it uses, to one that takes any number of arguments.
    reals: Option<usize>,
    /// Which argument is a text that says what the others are.
    format: Option<usize>,
    /// The caller takes the arguments off the stack again.
    cleaned: bool,
    /// Whether each register has been used since something was put in it.
    spent: Vec<bool>,
    open: bool,
}

/// Whether something is done with an argument, other than handing it on.
fn works(s: &Ssa, live: &[bool], k: i32) -> bool {
    let takes = |n: &crate::ssa::Node| !matches!(n.kind, Kind::Phi | Kind::Call(_)) && n.ins.iter().any(|i| s.node(*i).kind == Kind::Entry(Loc::Slot(k)));
    s.nodes.iter().enumerate().any(|(i, n)| live.get(i) == Some(&true) && takes(n))
}

/// Whether a value is an argument as it came, or the lower part of it.
fn came(s: &Ssa, v: Id, k: i32) -> bool {
    let n = s.node(v);
    n.kind == Kind::Entry(Loc::Slot(k)) || n.kind == Kind::Op(OpCode::Subpiece) && s.node(n.ins[0]).kind == Kind::Entry(Loc::Slot(k))
}

/// Whether calls of one function pass it different numbers of arguments: what's on the stack is there
/// for the call, where a register may have something left in it.
fn torn(sites: &[Site]) -> bool {
    let stack = |s: &Site| s.stack.len();
    sites.iter().map(stack).min() != sites.iter().map(stack).max()
}

/// Whether ARM code that pushed the result's register for room keeps what's in it when it takes the
/// room away again: ADS pops that register too where nothing is given back.
fn room_says(code: &Code, image: &Image) -> Option<bool> {
    let words: Vec<u32> = code.instructions.keys().map_while(|a| image.u32(*a)).collect();
    if only_an_address(code, image) {
        return Some(false);
    }
    // The result is why the register before that one wasn't free.
    let from_result = |a: &u32| image.u32(*a).is_some_and(|w| w >> 12 & 0xff == 2) && crate::armed::stored_by_address(image, *a);
    if code.instructions.keys().any(from_result) {
        return Some(true);
    }
    let first = words.iter().take(8).position(|w| w >> 16 == 0xe92d)?;
    let list = words[first] & 0xffff;
    if list & 1 == 0 || list & 0x4000 == 0 || words.iter().any(|w| w & 0x0fff_f000 == 0x024d_d000) {
        return None;
    }
    // `add sp, sp, #n`, as much as the registers for arguments took; `ldmia sp!, {...}`.
    let room = 0x028d_d000 | (4 * (list & 0xf).count_ones());
    let pops = |w: &u32| w & 0x0fff_0000 == 0x08bd_0000;
    if words.iter().any(|w| pops(w) && w & 1 == 1) {
        return Some(false);
    }
    words.windows(2).any(|w| w[0] & 0x0fff_ffff == room && (pops(&w[1]) || w[1] & 0x0fff_ffff == 0x049d_e004)).then_some(true)
}

/// Whether all that ARM code has in the result's register at every way out is where it last stored
/// something: a register that was free. What a caller does with it can still say otherwise.
fn only_an_address(code: &Code, image: &Image) -> bool {
    let mut ways = code.blocks.iter().filter(|b| matches!(b.1, Go::Return)).peekable();
    ways.peek().is_some()
        && ways.all(|(ops, _)| {
            let mut words: Vec<(u32, u32)> = code.ops[ops.clone()].iter().filter_map(|o| Some((o.addr as u32, image.u32(o.addr as u32)?))).collect();
            words.dedup();
            let mut stored = false;
            for (_, w) in words.iter().rev() {
                let (base, to) = (w >> 16 & 15 == 0, w >> 12 & 15 == 0);
                // One word or byte, several words, and half a word.
                let one = w & 0x0c00_0000 == 0x0400_0000;
                let many = w & 0x0e00_0000 == 0x0800_0000;
                let half = w & 0x0e00_0090 == 0x90 && w & 0x60 != 0;
                let loads = w & 0x0010_0000 != 0;
                let moves = if many { w & 0x0020_0000 != 0 } else { w & 0x0100_0000 == 0 || w & 0x0020_0000 != 0 };
                if (one || many || half) && base && moves {
                    return w >> 28 == 14 && !loads;
                }
                if one || many || half {
                    if loads && if many { w & 1 != 0 } else { to } {
                        return stored && one && w >> 28 == 14;
                    }
                    stored |= base && !loads;
                } else if w & 0x0e00_0000 == 0x0a00_0000 || w & 0x0fff_ffd0 == 0x012f_ff10 && w & 15 != 14 || w & 0x0fc0_00f0 == 0x90 {
                    return false;
                } else if w & 0x0c00_0000 == 0 && to && w & 0x0180_0000 != 0x0100_0000 {
                    // `add r0, rn, #n`
                    return stored && w & 0xffe0_0000 == 0xe280_0000;
                }
            }
            false
        })
}

/// How many arguments of each kind the calls of one function agree on, and how wide they are.
/// `outside`: nothing else says what it takes. `narrow`: registers are wider than addresses, and one
/// call that needs less says more than one that seems to need it all.
fn agreed(sites: &[&Site], shared: bool, outside: bool, narrow: bool) -> (Vec<Param>, Vec<Param>) {
    let one = |lists: &[Vec<Seen>], float: bool| -> Vec<Param> {
        let all = |k: usize| lists.iter().filter_map(move |l| l.get(k).copied());
        let n = lists.iter().map(Vec::len).max().unwrap_or(0);
        let most = lists.iter().map(|l| l.iter().position(|x| *x == Seen::Lost).unwrap_or(n)).min().unwrap_or(0);
        // What the function itself doesn't read is only an argument if every call has one.
        // Fractions are left behind in their registers more than numbers are: each call has to have one.
        let whole = |x: Seen| if float { matches!(x, Seen::Passed(_) | Seen::Used(_)) } else { outside || matches!(x, Seen::Passed(_) | Seen::Kept) };
        let passed = |k: usize| all(k).any(|x| matches!(x, Seen::Passed(_))) && all(k).all(whole);
        let mut least = (0..most).rev().find(|k| passed(*k)).map_or(0, |k| k + 1);
        // One used for something else as well is an argument when every call has it.
        let every = |k: usize| all(k).any(|x| matches!(x, Seen::Used(_))) && all(k).all(|x| x != Seen::Lost);
        let alone = lists.len() == 1 && least > 0;
        while !float && outside && !alone && least < most && every(least) {
            least += 1;
        }
        let sizes = |k: usize| all(k).filter_map(|x| if let Seen::Passed(n) | Seen::Used(n) = x { Some(n) } else { None });
        // Where one call puts less than a number there, that's all there is of it.
        let size = |k: usize| {
            let kept = if narrow { sizes(k).filter(|n| *n > 1).min() } else { sizes(k).min().filter(|n| (1..4).contains(n)).or_else(|| sizes(k).max()) };
            kept.unwrap_or(0)
        };
        (0..least).map(|k| Param { slot: k as i32, size: size(k), float, fraction: float }).collect()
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
            signs: (|| Some([get("NG")?, get("ZR")?, get("CY")?, get("OV")?]))(),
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
            again: false,
            ring: all(abi.ring),
            spelled: false,
            steady: false,
            rooms: false,
            echoes: false,
            nops: false,
            alone: false,
            reads_early: false,
        })
    }

    /// Say what the program calls functions from outside it.
    pub fn name(&mut self, names: &BTreeMap<u32, String>, lifter: &Lifter) {
        let find = |n: &str| match self.abi.processor {
            _ if self.abi.short => short::helper(n),
            "arm" => helper(n).or_else(|| before_rules(n)),
            _ => helper(n),
        };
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
        // A fraction in two registers starts in the second of them where the upper half is first.
        let pair = || self.floats.iter().position(|x| self.big && self.abi.homes && self.abi.apart && x.1 == 4 && r + 4 == x.0);
        find(&self.ints).map(|n| (n, false)).or_else(|| find(&self.floats).or_else(pair).map(|n| (n, true)))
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
        if c.ops.iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Branch)) {
            // What was there before goes on to what's called.
            spans.extend(self.ints.iter().chain(&self.floats).chain(&self.float));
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

    /// Where the branches of ARM code go, for a compiler whose habits need it.
    fn jumped_to(&self, code: &BTreeMap<u32, u32>, image: &Image) -> BTreeSet<u32> {
        let to = |a: &u32| image.u32(*a).filter(|w| w >> 24 & 15 == 10).map(|w| a.wrapping_add(8).wrapping_add(((w << 8) as i32 >> 6) as u32));
        code.keys().filter(|_| self.rooms && self.abi.processor == "arm").filter_map(to).collect()
    }

    /// Where a choice's ways lead when its table is made of jumps: ADS writes `add pc, pc, r0, lsl #2`
    /// over a `b` for each, and its cases have the order those are in.
    fn past_branches(&self, image: &Image, f: &Function, ways: Vec<u32>) -> Vec<u32> {
        let to = |a: u32| {
            let w = image.u32(a).filter(|w| self.rooms && self.abi.processor == "arm" && w >> 24 == 0xea)?;
            Some(a.wrapping_add(8).wrapping_add(((w << 8) as i32 >> 6) as u32)).filter(|t| f.holds(*t))
        };
        let all: Option<Vec<u32>> = ways.iter().map(|a| to(*a)).collect();
        all.unwrap_or(ways)
    }

    /// Whether something in the second register of a result is taken for what a callee gave that never touches it.
    fn kept_by_callee(&self, p: &Program, s: &Ssa) -> bool {
        let (live, r) = (s.live(), s.regs.edx);
        let kept = |call: Id| match &s.node(call).kind {
            Kind::Call(c) => matches!(c.target, Target::Direct(t) if p.changes.get(&t).is_some_and(|c| !c.contains(&r))),
            _ => false,
        };
        s.nodes.iter().enumerate().any(|(k, n)| live[k] && n.kind == Kind::Gave(Loc::Reg(r)) && n.ins.first().is_some_and(|c| kept(*c)))
    }

    /// Build a function's linked P-code.
    pub fn build(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, lifter: &Lifter) -> Option<Built> {
        let first = self.follow(p, f, protos, lifter, false)?;
        if first.unset || self.rooms && self.kept_by_callee(p, &first.ssa) {
            // Its compiler may have looked at what the callees leave alone.
            let with = self.follow(p, f, protos, lifter, true).filter(|b| b.odd.is_none());
            return Some(with.unwrap_or(first));
        }
        Some(first)
    }

    /// The same; `keeps` when registers a callee in the file doesn't change stay as they were, and
    /// `handed` the arguments it only hands on.
    fn follow(&self, p: &Program, f: &Function, protos: &BTreeMap<u32, Proto>, lifter: &Lifter, keeps: bool) -> Option<Built> {
        // A jump through a table says where it goes only once its address is worked out.
        let (mut tables, mut undone) = (BTreeMap::new(), BTreeSet::new());
        // Tables whose bounds are still to be found: what chooses looked like one number while the
        // code that changes it wasn't read.
        let mut open: BTreeSet<u32> = BTreeSet::new();
        // What isn't a function's code may have tables that change each other's ends for ever.
        let mut rounds = 0;
        loop {
            rounds += 1;
            if rounds > 100 {
                return None;
            }
            let mut code = Code::read(&p.image, f, &tables, &p.never, lifter)?;
            self.see_through(p, &mut code, lifter);
            if self.abi.vectors {
                crate::cookies::forget(&mut code, &p.image, self.sp.0, self.abi.word);
            }
            let mut stops = BTreeSet::new();
            let mut out = self.link(p, f, protos, &code, &How { stops: &stops, keeps })?;
            for _ in 0..60 {
                let Some(b) = out.lost else { break };
                if !crate::untangle::untangle(&mut code, &out.ssa, b, self.sp.0, &p.image, &mut stops) {
                    break;
                }
                out = self.link(p, f, protos, &code, &How { stops: &stops, keeps })?;
            }
            let mut more = false;
            for (b, (r, g)) in code.blocks.iter().enumerate() {
                if matches!(g, Go::Out(None))
                    && let Some(c) = out.ssa.blocks[b].effects.last()
                    && let Some(to) = out.ssa.node(*c).ins.first()
                    && let Some(t) = entries(&out.ssa, *to, b, &p.image, f, !self.abi.odd)
                {
                    more |= tables.insert(code.ops[r.end - 1].addr as u32, self.past_branches(&p.image, f, t)).is_none();
                }
            }
            for (at, to, b) in out.jumps.clone() {
                if !open.contains(&at) {
                    continue;
                }
                match entries(&out.ssa, to, b, &p.image, f, !self.abi.odd) {
                    Some(t) => {
                        let t = self.past_branches(&p.image, f, t);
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
                    if self.rooms {
                        crate::pairs::left_over(&mut out.ssa);
                    }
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
                self.name_arguments(&mut out.ssa);
                if self.abi.vectors {
                    crate::reals::signs(&mut out.ssa, &p.image);
                    crate::reals::unordered(&mut out.ssa);
                    crate::copies::parts(&mut out.ssa, false);
                    crate::copies::split(&mut out.ssa, &p.image);
                }
                if self.abi.vectors && self.abi.homes {
                    crate::idioms::counted(&mut out.ssa);
                }
                if self.abi.apart || self.abi.flags || self.abi.vectors {
                    crate::divide::undo(&mut out.ssa);
                    if p.wide {
                        crate::sums::named(&mut out.ssa);
                    }
                }
                out.gives = self.gives_back(&out, protos);
                let spoilt = self.abi.vectors && out.gives == Gives::Nothing && spoilt(&out);
                let known = protos.get(&f.entry).map_or(Gives::Nothing, |p| p.gives);
                // Its callers say it gives something, and what's there was worked out as a fraction.
                if matches!(known, Gives::Int(4) | Gives::Real(4)) && self.gives_fraction(&out.ssa, 4) {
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
                // One that other things are done in the middle of.
                if self.abi.vectors && self.abi.homes && crate::reals::wide(&out.ssa).is_some() {
                    crate::copies::parts(&mut out.ssa, true);
                    crate::copies::split(&mut out.ssa, &p.image);
                }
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
                let steps = |v: &Id| crate::short::halfway(p.image.read(out.ssa.nodes[*v as usize].addr, 2));
                let own: Vec<Id> = out.ssa.held.iter().filter(|x| crate::short::VARIABLES.contains(x.1) && !steps(x.0)).map(|x| *x.0).collect();
                out.ssa.variables.extend(own);
                out.ssa.variables = out.ssa.variables.iter().map(|v| out.ssa.resolve(*v)).collect();
                if out.ssa.astray() {
                    out.odd.get_or_insert("an address on the stack where no variable is known".into());
                }
                crate::floats::ordered(&mut out.ssa);
                counted(&mut out.ssa);
                out.ssa.links();
                if let Some(a) = crate::reals::wide(&out.ssa).filter(|_| self.abi.vectors) {
                    out.odd.get_or_insert(format!("a value of more than eight bytes at {a:x}"));
                }
                // Said before some of it is taken for something nobody set: a callee may have left it alone.
                if self.abi.vectors {
                    self.without_upper(&mut out.ssa);
                }
                let open = self.rooms && self.missing(&out.ssa).is_some();
                if self.rooms {
                    never_set(&mut out.ssa, &p.image);
                }
                if self.abi.vectors && self.abi.homes {
                    let within = protos.get(&f.entry).and_then(|p| p.within);
                    self.only_given(&mut out.ssa, within);
                }
                let missing = self.missing(&out.ssa);
                out.unset = out.odd.is_none() && (spoilt || open || missing.is_some());
                out.odd = out.odd.or(missing);
                return Some(out);
            }
        }
    }

    /// Put what's given back where fractions are looked for, where the convention has no register
    /// for them.
    fn as_fraction(&self, s: &mut Ssa, gives: Gives) {
        let Gives::Real(n) = gives else { return };
        if !self.whole_fraction(n) {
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
        let mut widths = self.registers(code);
        if self.abi.apart {
            // A call changes those for arguments too, whether the code has them or not.
            for a in &self.ints {
                if !widths.keys().any(|k| inside(a, *k)) && whole(&widths, *a).0 == a.0 {
                    widths.insert(a.0, self.abi.word);
                }
            }
        }
        let widths = Rc::new(widths);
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
                soft: if self.float.is_none() {
                    4
                } else if self.abi.single {
                    8
                } else {
                    0
                },
                flags: self.abi.flags,
                top: self.base(),
                kept: BTreeMap::new(),
                buffer: None,
                moved: Vec::new(),
                object: false,
                visual: false,
                folds: Vec::new(),
                parted: false,
                variables: BTreeSet::new(),
                held: BTreeMap::new(),
                put_from: BTreeSet::new(),
                reset: Vec::new(),
                sums: BTreeSet::new(),
                steps: Arc::clone(&steps),
                real: BTreeSet::new(),
                differences: BTreeSet::new(),
                whole: BTreeSet::new(),
                few: BTreeMap::new(),
                step: if self.abi.short { 2 } else { 1 },
                fractions: code.fractions.clone(),
                helped: BTreeSet::new(),
                turned: 0,
            };
            let (w, word, sp) = (Rc::clone(&widths), self.abi.word, self.base());
            let width = move |_: &Regs, r: u32| w.get(&r).copied().unwrap_or(word);
            let mut weave = Weave::new(s, wide.clone(), Box::new(width));
            weave.base = sp;
            if self.steady {
                weave.home = crate::short::home;
            }
            weave.empties = self.rooms && self.abi.processor == "arm";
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
                kept_past: if self.abi.spares { crate::keeps::read_after_calls(code, &self.ints) } else { BTreeSet::new() },
                pushes: self.abi.spares.then(|| crate::keeps::Pushes::of(code, self.sp.0, self.ints.get(1..).unwrap_or(&[]))),
                slotted: BTreeSet::new(),
                just_put: if self.abi.spares { crate::keeps::put_before_calls(code, &self.ints) } else { BTreeMap::new() },
                looked_at: BTreeSet::new(),
                pushed: BTreeSet::new(),
                joined: self.jumped_to(&code.instructions, &p.image),
                stored: BTreeSet::new(),
                saves: code.kept.iter().copied().collect(),
                fresh: BTreeMap::new(),
                left: vec![BTreeMap::new(); blocks.len()],
                lost: None,
                stops: how.stops,
                changes: how.keeps.then_some(&p.changes),
                passed: BTreeSet::new(),
                homed: BTreeSet::new(),
                spilled: BTreeMap::new(),
                spent: BTreeSet::new(),
                odd: None,
                goes: false,
                varied: false,
                fraction: false,
                says: None,
                choices: false,
                jumps: Vec::new(),
                unsure: Vec::new(),
                put: HashMap::new(),
                calls: false,
                again: Vec::new(),
                tails: BTreeSet::new(),
                copied: BTreeSet::new(),
                unread: self.never_read(code),
                ends: Vec::new(),
                plain: vec![BTreeSet::new(); blocks.len()],
                stale: vec![BTreeMap::new(); blocks.len()],
                sites: Vec::new(),
                wholes: BTreeSet::new(),
                relied: BTreeSet::new(),
                known: &p.changes,
                given: HashMap::new(),
            };
            for k in b.weave.order() {
                b.weave.try_seal();
                b.weave.here = k;
                b.block(k, code);
                b.left[k].clone_from(&b.fresh);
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
            b.arguments();
            if self.abi.vectors && self.abi.homes {
                crate::shared::from_objects(&mut b.weave.s);
                if !self.plain {
                    b.put_home();
                }
            }
            if self.spelled {
                b.weave.s.variables = b.homed.clone();
            }
            if self.steady {
                b.weave.s.variables.extend(b.slotted.iter().copied());
            }
            if self.abi.processor.starts_with('x') {
                crate::bytes::part(&mut b.weave.s);
            }
            // One that only the copy was made of was read once.
            for (first, second) in std::mem::take(&mut b.again) {
                let s = &mut b.weave.s;
                let used = |s: &Ssa, id: Id| {
                    let live = s.live();
                    s.nodes.iter().enumerate().any(|(k, n)| live[k] && n.ins.iter().any(|i| s.resolve(*i) == id))
                };
                if !used(s, first) || !used(s, second) {
                    s.moved[second as usize] = first;
                    s.blocks.iter_mut().for_each(|b| b.effects.retain(|e| *e != second));
                } else {
                    along(s, code, second);
                }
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
                    says: b.says.or_else(|| if self.rooms { room_says(code, &p.image) } else { None }),
                    gives: Gives::Nothing,
                    tails: b.tails,
                    copied: self.carried(code, b.copied),
                    long: code.instructions.keys().copied().filter(|a| self.abi.name == "arm64" && p.image.u32(*a).is_some_and(|w| w >> 31 == 1)).collect(),
                    read: self.read_since(code),
                    upper: self.abi.apart && self.upper_unread(code),
                    ends: b.ends,
                    undone: BTreeSet::new(),
                    jumps: b.jumps,
                    odd_ends: Vec::new(),
                    unset: false,
                    choices: b.choices,
                    sites: b.sites,
                    lost: b.weave.clash.iter().copied().find(|m| crate::untangle::matters(code, *m, self.sp.0)).or(b.lost),
                    code: Code::default(),
                    relied: b.relied,
                    last: code
                        .blocks
                        .iter()
                        .enumerate()
                        .filter(|(_, x)| self.nops && matches!(x.1, Go::Return))
                        .map(|(k, x)| (k, code.ops[x.0.clone()].iter().any(|o| p.image.from(o.addr as u32).is_some_and(|b| b.first() == Some(&0x90)))))
                        .collect(),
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
        // Of two registers one argument could be in, the other holds none.
        let other = |k: i32| {
            let n = (0..self.floats.len()).find(|n| self.slot(*n, true) == k).filter(|n| self.abi.shared && *n < self.ints.len());
            n.is_some_and(|n| works(s, &live, self.slot(n, false)))
        };
        let unknown = |i: Id| match s.node(i).kind {
            Kind::Entry(Loc::Slot(k)) if other(k) => Some("what was in a register before the function"),
            Kind::Stack(k) if !s.objects.iter().any(|(a, b)| k >= *a && k <= *b) => Some("a place on the stack that isn't any variable's"),
            Kind::Entry(Loc::Reg(_)) => Some("what was in a register before the function"),
            Kind::Entry(Loc::Slot(k)) if k < self.base() + self.abi.first => Some("what its caller has on the stack"),
            Kind::Undef => Some("a value nothing has set"),
            _ => None,
        };
        let used = s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.kind != Kind::Phi).flat_map(|(_, n)| {
            // Where a call through an array stops is nobody's.
            let past = if self.rooms && walks(s, n).is_some() { 2 } else { usize::MAX };
            n.ins.iter().enumerate().filter(move |(k, _)| *k != past).map(|(_, i)| (*i, n.addr))
        });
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

    /// Leave out the last arguments of a call that nothing was put in: a linker keeps one of several
    /// functions with the same code, which needn't take as many.
    fn only_given(&self, s: &mut Ssa, within: Option<usize>) {
        let over: Vec<i32> = (within.unwrap_or(self.ints.len())..self.ints.len()).map(|k| self.slot(k, false)).collect();
        for k in 0..s.nodes.len() {
            let Kind::Call(c) = &s.nodes[k].kind else { continue };
            if c.proto.name.is_some() || c.proto.varargs || c.proto.params.len() + 1 != s.nodes[k].ins.len() {
                continue;
            }
            let none = |id: &Id| match s.node(*id).kind {
                Kind::Undef => true,
                Kind::Entry(Loc::Slot(k)) => over.contains(&k),
                _ => false,
            };
            let n = s.nodes[k].ins[1..].iter().rposition(|i| !none(i)).map_or(0, |n| n + 1);
            s.nodes[k].ins.truncate(n + 1);
            if let Kind::Call(c) = &mut s.nodes[k].kind {
                c.proto.params.truncate(n);
            }
            // An object with nothing in it is passed as whatever was there.
            for a in 1..=n {
                let id = s.nodes[k].ins[a];
                let mut from = id;
                while let Kind::Op(OpCode::Subpiece | OpCode::Int(IntOp::Extension(_))) = s.node(from).kind {
                    from = s.resolve(s.node(from).ins[0]);
                }
                if s.node(from).kind == Kind::Undef {
                    s.nodes[k].ins[a] = s.number(0, s.node(id).size, k as Id);
                }
            }
        }
    }

    /// Put what has nothing above its low bytes as a number of its own.
    fn without_upper(&self, s: &mut Ssa) {
        for k in 0..s.nodes.len() {
            let n = &s.nodes[k];
            if s.resolve(k as Id) != k as Id || n.kind != Kind::Op(OpCode::Piece) {
                continue;
            }
            let high = s.node(n.ins[0]);
            let empty = |n: &Node| n.kind == Kind::Undef;
            if empty(high) || high.kind == Kind::Op(OpCode::Subpiece) && empty(s.node(high.ins[0])) {
                let low = n.ins[1];
                s.nodes[k].kind = Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned)));
                s.nodes[k].ins = vec![low];
            }
        }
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
        if self.abi.vectors && self.abi.homes {
            self.low_arguments(s);
        }
    }

    /// An argument whose whole wide register is moved somewhere else is as wide as what's looked at.
    fn low_arguments(&self, s: &mut Ssa) {
        let live = s.live();
        for id in 0..s.nodes.len() as Id {
            if !live[id as usize] || s.resolve(id) != id || s.node(id).size <= 8 || !matches!(s.node(id).kind, Kind::Entry(Loc::Slot(k)) if k > ARGUMENTS) {
                continue;
            }
            let uses = |u: &usize| live[*u] && s.resolve(*u as Id) == *u as Id && s.nodes[*u].ins.iter().any(|i| s.resolve(*i) == id);
            let all: Vec<usize> = (0..s.nodes.len()).filter(uses).collect();
            let low = |u: &usize| {
                let n = &s.nodes[*u];
                (n.kind == Kind::Op(OpCode::Subpiece) && n.size <= 8 && s.constant(n.ins[1]) == Some(0)).then_some(n.size)
            };
            let Some(size) = all.iter().map(low).collect::<Option<Vec<u32>>>().and_then(|l| l.into_iter().max()) else { continue };
            s.nodes[id as usize].size = size;
            for u in all.into_iter().filter(|u| s.nodes[*u].size == size).collect::<Vec<_>>() {
                s.moved[u] = id;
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
                Gives::Int(n @ 1..4) if let Some(v) = self.lowest(s, eax, n) => {
                    (s.derived(OpCode::Int(IntOp::Extension(IntSign::Unsigned)), vec![v], 4, v), none, none)
                }
                Gives::Int(n) => (low(s, eax, if self.abi.short { n } else { n.max(4) }), none, none),
                Gives::Long if self.abi.word == 4 => (whole(s, eax, edx), none, none),
                _ => (eax, edx, none),
            };
            s.blocks[k].end = End::Return { eax, edx, st0 };
        }
    }

    /// The low part of a result of so many bytes, where nothing was put in the register above it.
    fn lowest(&self, s: &Ssa, id: Id, n: u32) -> Option<Id> {
        let v = s.node(s.resolve(id));
        let &[high, low] = &v.ins[..] else { return None };
        let old = |id: Id| match s.node(s.resolve(id)).kind {
            Kind::Entry(_) => true,
            Kind::Op(OpCode::Subpiece) => s.constant(s.node(s.resolve(id)).ins[1]).is_some_and(|k| k > 0),
            _ => false,
        };
        (self.abi.vectors && v.kind == Kind::Op(OpCode::Piece) && s.node(low).size == n && old(high)).then(|| s.resolve(low))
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
        if self.abi.apart || self.abi.short {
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

    /// Whether something is put in the register for a result's upper half that nothing looks at again.
    fn upper_unread(&self, code: &Code) -> bool {
        let Some(upper) = self.upper else { return false };
        let mine = |v: &Varnode| v.space == Space::Register && inside(&upper, v.offset as u32);
        let jumps: BTreeSet<u64> = code.ops.iter().filter(|o| o.code == OpCode::BranchConditional).map(|o| o.addr).collect();
        let next = blocks(code);
        // What a block does to it last: whether that's a result's half, where anything is.
        let last = |b: usize| -> Option<bool> {
            code.ops[code.blocks[b].0.clone()].iter().rev().find_map(|o| {
                if o.out.as_ref().is_some_and(mine) {
                    // One that goes along with a test may be for the other way.
                    return Some(!jumps.contains(&o.addr));
                }
                if matches!(o.code, OpCode::Call | OpCode::CallIndirect) {
                    let does = o.ins.first().and_then(|v| self.helpers.get(&(v.offset as u32)));
                    return Some(does.is_some_and(|d| d.gives == 2 * self.abi.word && self.whole_fraction(d.gives)));
                }
                o.ins.iter().any(mine).then_some(false)
            })
        };
        let mut todo: Vec<usize> = (0..next.len()).filter(|k| matches!(code.blocks[*k].1, Go::Return)).collect();
        let mut seen = BTreeSet::new();
        while let Some(b) = todo.pop() {
            if !seen.insert(b) {
                continue;
            }
            match last(b) {
                Some(true) => return true,
                Some(false) => {}
                None => todo.extend(&next[b].preds),
            }
        }
        false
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
                // The flags an instruction sets with a result are no look at it.
                let itself = |o: &Op| self.abi.short && last.is_some_and(|k| ops[k].addr == o.addr);
                (ops[last.map_or(0, |k| k + 1)..].iter().any(|o| !itself(o) && o.ins.iter().any(mine)), last.is_some())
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

    /// Whether a call fills memory that was only just asked for and that nothing else keeps: with
    /// nobody given it, the compiler would have left out both.
    fn only_filled(&self, s: &Ssa, live: &[bool], call: Id, protos: &BTreeMap<u32, Proto>) -> bool {
        let Some(to) = s.node(call).ins.get(1).map(|i| s.resolve(*i)) else { return false };
        let Kind::Gave(_) = s.node(to).kind else { return false };
        let asks = |c: &Callee| {
            let name = if let Target::Direct(t) = c.target { protos.get(&t).and_then(|p| p.name.as_deref()) } else { None };
            name.is_some_and(crate::library::allots)
        };
        let new = matches!(&s.node(s.node(to).ins[0]).kind, Kind::Call(c) if asks(c));
        let tests = |n: &crate::ssa::Node| matches!(n.kind, Kind::Phi | Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual)));
        let keeps =
            |(k, n): (usize, &crate::ssa::Node)| live.get(k) == Some(&true) && k as Id != call && !tests(n) && n.ins.iter().any(|i| s.resolve(*i) == to);
        new && !s.nodes.iter().enumerate().any(keeps)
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
        // On some way to a block it was brought back from another register, where the others still
        // had it.
        let brought = |k: usize, id: Id| {
            let there = |p: &usize| s.at_end[*p].get(&Loc::Reg(self.result.0)).is_some_and(|v| s.resolve(*v) == id);
            self.abi.flags && s.blocks[k].preds.iter().any(|p| b.copied.contains(p) && there(p))
        };
        let look = |todo: Vec<(Id, usize)>, float: bool| -> Option<u32> {
            // Each with whether it was put there on purpose on the way from where ways meet.
            let mut todo: Vec<(Id, usize, bool)> = todo.into_iter().map(|(v, k)| (v, k, false)).collect();
            let live = &lives[usize::from(float)];
            // The code read it, though what was made of that no longer does.
            let read = |k: &usize| (self.abi.apart || self.abi.short) && !float && b.read.contains(k);
            let (mut some, mut size, mut seen) = (false, 0, BTreeSet::new());
            // One way out that only sets the lowest bytes says there are no others.
            let mut lowest = None;
            // What's handed on from a function nobody knows is as wide as what's given elsewhere.
            let mut unsure = 0;
            let wide = self.abi.vectors;
            while let Some((id, k, put)) = todo.pop() {
                let mut id = s.resolve(id);
                let put = put || !float && (b.copied.contains(&k) || brought(k, id));
                if !seen.insert(id) {
                    continue;
                }
                // The register for fractions is wider than any: it's what's low in it that counts.
                while let (true, Kind::Op(o @ (OpCode::Piece | OpCode::Int(IntOp::Extension(IntSign::Unsigned))))) = (float && wide, &s.node(id).kind) {
                    id = s.resolve(s.node(id).ins[usize::from(*o == OpCode::Piece)]);
                }
                let n = s.node(id);
                let fraction = matches!(n.kind, Kind::Op(OpCode::Float(_)) | Kind::Const(_) | Kind::Phi | Kind::Gave(_)) || s.real.contains(&id);
                if float && wide && !fraction {
                    return None;
                }
                match &n.kind {
                    // Only a register that arguments come in may still have one there.
                    Kind::Entry(Loc::Slot(_)) if wide && !float && self.argument(self.result.0).is_none() && (seen.len() > 1 || put) => {
                        some = true;
                        size = size.max(n.size);
                    }
                    // Only its lowest part was set: a number of one or two bytes.
                    Kind::Op(OpCode::Piece) if wide && !float && self.above(s, n.ins[0]) => {
                        let low = s.resolve(n.ins[1]);
                        size = size.max(s.node(low).size);
                        lowest = Some(s.node(low).size).max(lowest);
                        some |= matches!(s.node(low).kind, Kind::Const(_)) || !live[low as usize] || put;
                        continue;
                    }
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
                            if wide && self.only_filled(s, live, n.ins[0], protos) {
                                (some, size) = (true, size.max(self.abi.word));
                            }
                            continue;
                        }
                        // A copy's result is where it went, which its caller knew.
                        if wide && known.and_then(|p| p.name.as_deref()).is_some_and(crate::library::ignored) {
                            if !self.only_filled(s, live, n.ins[0], protos) {
                                return None;
                            }
                            (some, size) = (true, size.max(self.abi.word));
                            continue;
                        }
                        size = size.max(match known.map(|p| p.gives) {
                            None if (wide || self.abi.flags) && !float => {
                                let gives = if let Target::Direct(t) = c.target { protos.get(&t).map(|p| p.gives) } else { None };
                                unsure = if let Some(Gives::Int(m)) = gives { m } else { n.size.min(self.abi.word) };
                                0
                            }
                            None => n.size.min(if float { 8 } else { self.abi.word }),
                            Some(Gives::Int(m)) if !float => m,
                            Some(Gives::Real(m)) if float || self.whole_fraction(m) => m.min(self.abi.word),
                            Some(Gives::Long) if !float => self.abi.word,
                            Some(Gives::Nothing) => self.abi.address,
                            Some(_) => return None,
                        });
                        // On MIPS going on in a function is the same whether what it gives is given back or not.
                        some |= b.tails.contains(&k) && !self.abi.processor.starts_with("mips") || put || b.last.get(&k) == Some(&false);
                        continue;
                    }
                    // Nothing could be an address or a number of any size.
                    Kind::Const(0) if wide && !float => some = true,
                    Kind::Const(c) => {
                        // Put there for something else that's a number of two words now.
                        let used = || {
                            self.abi.short
                                && s.nodes.iter().enumerate().any(|(j, m)| live.get(j) == Some(&true) && m.addr == n.addr && matches!(m.kind, Kind::Const(_)))
                        };
                        // Or that's only what was put somewhere last.
                        let stored = s.blocks[n.block as usize]
                            .effects
                            .iter()
                            .map(|e| s.node(*e))
                            .any(|m| m.kind == Kind::Store && m.addr > n.addr && s.put_from.contains(&m.addr) && s.constant(m.ins[1]) == Some(*c));
                        some |= wide && !float || !live[id as usize] && !read(&k) && !used() && !stored || put && self.abi.flags;
                        // `mov x0, 0` or `mov w0, 0`.
                        let long = self.abi.name == "arm64" && b.long.contains(&n.addr);
                        size = size.max(if n.size > 4 && (*c >> 32 != 0 || long) { 8 } else { 4 });
                    }
                    // Clearing the upper half comes with any change of the lower one.
                    Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))) => {
                        // The upper half is cleared; what's above a byte or two below it was there before.
                        if wide && s.node(n.ins[0]).kind == Kind::Op(OpCode::Piece) {
                            todo.push((n.ins[0], k, put));
                            continue;
                        }
                        size = size.max(s.node(n.ins[0]).size.max(4));
                        let x = s.resolve(n.ins[0]);
                        some |= !matches!(s.node(x).kind, Kind::Entry(_)) && !live[x as usize] && !(wide && in_part(s, live, x)) && !read(&k) || put;
                        continue;
                    }
                    Kind::Op(OpCode::Piece) if float => size = size.max(s.node(n.ins[1]).size),
                    _ => size = size.max(n.size),
                }
                some |= !live[id as usize] && !(wide && in_part(s, live, id)) && !read(&k) || put;
            }
            some.then_some(if let Some(n) = lowest.filter(|_| self.abi.homes) {
                n
            } else if size == 0 {
                unsure.max(4)
            } else {
                size
            })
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
            return if self.gives_fraction(s, 8) { Gives::Real(8) } else { Gives::Long };
        }
        // The upper half is there for nobody else, whatever the lower one is.
        if whole.is_none() && self.in_pairs() && b.upper && one_has_halves(s) {
            return if self.gives_fraction(s, 8) { Gives::Real(8) } else { Gives::Long };
        }
        if whole == Some(8) && self.abi.single && self.gives_fraction(s, 8) {
            return Gives::Real(8);
        }
        if whole == Some(4) && self.gives_fraction(s, 4) {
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
                    Target::Direct(t) => {
                        protos.get(&t).filter(|p| !matches!(p.gives, Gives::Nothing | Gives::Real(_))).map(|_| (s.node(v).ins[0], s.node(v).size))
                    }
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        let ways: Option<Vec<(Id, u32)>> =
            s.blocks.iter().filter_map(|x| if let End::Return { eax, .. } = x.end { Some(left(s.resolve(eax))) } else { None }).collect();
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

    /// Whether a value is only what's left above a part of a register that was set.
    fn above(&self, s: &Ssa, id: Id) -> bool {
        let n = s.node(id);
        match n.kind {
            Kind::Undef | Kind::Entry(Loc::Reg(_)) => true,
            Kind::Op(OpCode::Subpiece) => s.constant(n.ins[1]).is_some_and(|k| k > 0),
            // Cleared, or a comparison's: a number of four bytes is set with one that clears it.
            Kind::Const(0) => n.size == 7,
            _ => false,
        }
    }

    /// What two readings of a function say it gives back. Where fractions go in the registers for
    /// whole numbers, one that says fraction knows more.
    fn wider(&self, a: Gives, b: Gives) -> Gives {
        match (a, b) {
            (_, Gives::Real(n)) if self.whole_fraction(n) => b,
            (Gives::Real(n), _) if self.whole_fraction(n) => a,
            _ => wider(a, b),
        }
    }

    /// Whether what's given back in registers for whole numbers was worked out as a fraction.
    fn gives_fraction(&self, s: &Ssa, size: u32) -> bool {
        self.whole_fraction(size) && (self.in_pairs() || self.abi.single) && ends_in_fraction(s)
    }

    /// The register a result is in.
    pub fn given_back_in(&self) -> u32 {
        self.result.0
    }

    /// Whether fractions of so many bytes go in the registers for whole numbers.
    fn whole_fraction(&self, size: u32) -> bool {
        self.float.is_none() || self.abi.single && size == 8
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
        // Where arguments in registers have places too, one nothing was put in is a variable's.
        let kept = |k: i32| {
            s.blocks[0].effects.iter().map(|e| s.node(*e)).any(|n| n.kind == Kind::Store && s.node(n.ins[0]).kind == Kind::Stack(k) && came(s, n.ins[1], k))
        };
        let homes = if self.abi.vectors && self.abi.homes { self.base() + self.abi.first..self.past() } else { 0..0 };
        for (a, b) in s.objects.iter().filter(|(a, _)| *a >= 4 && (!homes.contains(a) || kept(*a))) {
            sizes.entry(*a).or_insert(if self.plain || self.abi.homes && !self.abi.vectors { (b - a) as u32 } else { self.abi.word });
        }
        let word = self.abi.word;
        let mut out = Vec::new();
        let ints: Vec<i32> = (0..self.ints.len()).map(|n| self.slot(n, false)).collect();
        let floats: Vec<i32> = (0..self.floats.len()).map(|n| self.slot(n, true)).collect();
        let last = |l: &[i32]| l.iter().rposition(|k| sizes.contains_key(k)).map_or(0, |n| n + 1);
        let used = |k: i32| works(s, &live, k);
        let own: Vec<i32> = (0..self.inner.len()).map(|n| self.own_slot(n)).collect();
        for k in own.iter().take(last(&own)) {
            out.push(Param { slot: *k, size: word, float: false, fraction: false });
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
            out.push(Param { slot: ints[n], size, float: false, fraction: false });
            n += if size > word { 2 } else { 1 };
        }
        for (n, k) in floats.iter().take(last(&floats)).enumerate() {
            let a = Param { slot: *k, size: sizes.get(k).copied().unwrap_or(4).min(8), float: true, fraction: true };
            // Where an argument has one register or the other, only one of them counts.
            match out.get_mut(n).filter(|_| self.abi.shared) {
                Some(o) if sizes.contains_key(k) && !(sizes.contains_key(&ints[n]) && used(ints[n])) => *o = a,
                Some(_) => {}
                None => out.push(a),
            }
        }
        let mut at = self.past();
        for (k, size) in sizes.range(at..ARGUMENTS) {
            // The upper word of a far address, looked at by itself too.
            if self.abi.short && *k < at {
                continue;
            }
            // Ones it never looks at still take their room.
            while at < *k && !(self.abi.pushes == 0 && word == 4 && *size == 8 && at + 4 == *k && (k - self.past()) % 8 == 0) {
                out.push(Param { slot: at, size: self.abi.address, float: false, fraction: false });
                at += word as i32;
            }
            out.push(Param { slot: *k, size: *size, float: false, fraction: false });
            at = k + (*size).max(word) as i32;
        }
        let fractions = self.fractions(s, &live);
        for a in &mut out {
            a.fraction |= fractions.contains(&a.slot);
        }
        out
    }

    /// The arguments that are fractions, going by what's done with them, or by what a function they're
    /// handed on to takes.
    fn fractions(&self, s: &Ssa, live: &[bool]) -> BTreeSet<i32> {
        let given = |v: Id| match s.node(v).kind {
            Kind::Entry(Loc::Slot(k)) if s.node(v).size >= 4 => Some((s.resolve(v), k)),
            _ => None,
        };
        let mut out = BTreeSet::new();
        for (id, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
            if let Some((_, k)) = given(id as Id).filter(|(v, k)| *k >= 4 && !out.contains(k) && crate::pairs::is_fraction(s, *v)) {
                out.insert(k);
            }
            // One that's in memory, as something has its address.
            if let (Kind::Load, Some(Kind::Stack(k))) = (&n.kind, n.ins.first().map(|i| &s.node(*i).kind))
                && s.objects.iter().any(|(a, b)| a == k && b - a == n.size as i32)
                && (s.fractions.contains(&n.addr) || crate::pairs::is_fraction(s, id as Id))
            {
                out.insert(*k);
            }
            if let Kind::Call(c) = &n.kind {
                let takes = n.ins.iter().skip(1).zip(&c.proto.params).filter(|(_, a)| a.fraction);
                out.extend(takes.filter_map(|(i, _)| given(*i)).map(|(_, k)| k));
            }
        }
        out
    }

    /// What a function takes, from what it reads itself and what its callers put there for it.
    fn settled(&self, sites: &[Site], read: Vec<Param>, outside: bool) -> Vec<Param> {
        // Where memory is only reached by way of registers its own code says it all, in order.
        if !outside && self.abi.apart {
            return read;
        }
        let mut all: Vec<&Site> = sites.iter().collect();
        if self.abi.spares {
            // What a call shows there is only what was put in registers just before it: most of them
            // have it right. Where as many say one as another, it's one whose next register the caller
            // still needs, or else the more.
            let given = |s: &Site| s.ints.iter().position(|x| *x == Seen::Lost).unwrap_or(s.ints.len());
            let mut count: BTreeMap<usize, usize> = BTreeMap::new();
            all.iter().for_each(|s| *count.entry(given(s)).or_default() += 1);
            let stops = |n: usize| all.iter().any(|s| given(s) == n && s.most == n && n < s.ints.len());
            let most = count.iter().max_by_key(|(n, c)| (**c, stops(**n), **n)).map(|(n, _)| *n);
            all.retain(|s| Some(given(s)) == most);
        }
        let mut limit = self.ints.len();
        let counted: Vec<Site>;
        if self.abi.apart {
            // With many registers for arguments, what's left in the next one looks like one more: what
            // most calls have there for them is right, or the fewer. One that was used since it was put
            // there is a variable's own, unless every call has as many; with SGI's compilers it's always
            // one. A call with nothing at all in a register says there's no argument in it.
            let there = |s: &Site| s.ints.iter().rposition(|x| *x > Seen::Kept).map_or(0, |k| k + 1);
            let least = if self.numbers { 0 } else { all.iter().map(|s| there(s)).min().unwrap_or(0) };
            let given = |s: &Site| {
                let n = there(s);
                (least..n).rev().find(|k| !s.spent[*k]).map_or(least, |k| k + 1)
            };
            let mut count: BTreeMap<usize, usize> = BTreeMap::new();
            all.iter().for_each(|s| *count.entry(given(s)).or_default() += 1);
            let most = count.iter().max_by_key(|(n, c)| (**c, std::cmp::Reverse(**n))).map_or(0, |(n, _)| *n);
            limit = all.iter().map(|s| s.nothing).min().unwrap_or(limit);
            counted = all
                .iter()
                .filter(|s| given(s) == most)
                .map(|s| {
                    let mut s = (*s).clone();
                    for (k, x) in s.ints.iter_mut().enumerate() {
                        *x = match *x {
                            Seen::Used(n) | Seen::Passed(n) if k < most => Seen::Passed(n),
                            _ if k < most => Seen::Passed(0),
                            _ => Seen::Kept,
                        };
                    }
                    s
                })
                .collect();
            all = counted.iter().collect();
        }
        let (mut ints, mut floats) = agreed(&all, self.abi.shared, outside, self.abi.whole);
        if limit < self.ints.len() {
            ints.truncate(limit);
        }
        // Where memory is only reached by way of registers, those of arguments hold much else.
        // ADS leaves nothing there that isn't for the call.
        if !outside && (self.abi.flags || self.abi.apart) && !self.rooms {
            ints.clear();
        }
        if !outside {
            // A fraction it doesn't look at was only left there.
            floats.clear();
        }
        let own = |p: &Param| read.iter().find(|r| r.slot == p.slot).copied();
        let mut out = Vec::new();
        for (list, float) in [(&ints, false), (&floats, true)].into_iter().take(if self.abi.shared { 1 } else { 2 }) {
            let regs = if float { self.floats.len() } else { self.ints.len() };
            let mine = |r: &Param, k: usize| r.slot == self.slot(k, float) || self.abi.shared && r.slot == self.slot(k, true);
            let last = (0..regs).rev().find(|k| read.iter().any(|r| mine(r, *k))).map_or(0, |k| k + 1);
            // With one on the stack every register has one, looked at or not.
            let stacked =
                !float && self.abi.flags && self.floats.is_empty() && !self.abi.homes && read.iter().any(|r| r.slot < ARGUMENTS && r.slot >= self.past());
            let last = if stacked { regs } else { last };
            for k in 0..last.max(list.len()) {
                let p = list.get(k).copied().unwrap_or(Param { slot: 0, size: self.abi.word, float, fraction: float });
                let p = Param { slot: self.slot(k, p.float), size: if p.size == 0 { self.abi.address } else { p.size }, float: p.float, fraction: p.fraction };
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
        } else if (ints.len() >= self.ints.len() || self.abi.spares && ints.is_empty())
            // One that's only on the stack is read by the function, if it's there at all.
            && (outside || !self.ints.is_empty())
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

    /// Where a function finds arguments of these types, where that's plain.
    fn known_arguments(&self, types: &[Ty]) -> Option<Vec<Param>> {
        let (mut ints, mut floats, mut at) = (0usize, 0usize, self.past());
        let word = self.abi.word;
        let mut out = Vec::new();
        if self.abi.homes && self.abi.apart {
            // Each has its place on the stack; the first ones are in registers instead, fractions in
            // those for them as long as nothing else came before.
            let mut only = !self.floats.is_empty();
            let mut place = 0;
            for (k, t) in types.iter().enumerate() {
                let words = t.size().max(4).div_ceil(word) as usize;
                place = usize::next_multiple_of(place, words);
                only &= t.is_float() && k < self.floats.len();
                let slot = if only { self.slot(k, true) } else { self.slot(place, false) };
                out.push(Param { slot, size: words as u32 * word, float: only, fraction: t.is_float() });
                place += words;
            }
            return Some(out);
        }
        for t in types {
            // The n-th has the n-th register of its kind, whatever those before it are.
            if self.abi.shared {
                (ints, floats) = (out.len(), out.len());
            }
            let size = if t.is_float() { t.size() } else { t.size().max(4) };
            // A fraction takes twice as much of the stack's words where those have two bytes.
            let room = if self.abi.short && t.is_float() { 2 * size } else { size };
            let (n, list, float) = if t.is_float() && !self.floats.is_empty() && !self.whole_fraction(size) {
                (&mut floats, &self.floats, true)
            } else {
                (&mut ints, &self.ints, false)
            };
            // One in two registers of whole numbers.
            if size == 2 * word && !float && self.in_pairs() && (self.abi.flags || self.abi.single) {
                *n = if self.aligned || self.abi.single { (*n).next_multiple_of(2) } else { *n };
                if *n + 1 >= list.len() {
                    return None;
                }
                out.push(Param { slot: self.slot(*n, false), size, float: false, fraction: t.is_float() });
                *n += 2;
                continue;
            }
            if t.is_float() && self.abi.shared && word == 4 || size > word && !self.ints.is_empty() && !float {
                return None;
            }
            if *n < list.len() {
                out.push(Param { slot: self.slot(*n, float), size, float, fraction: t.is_float() });
                *n += 1;
            } else {
                out.push(Param { slot: at, size, float: false, fraction: t.is_float() });
                at += room.max(word) as i32;
            }
        }
        Some(out)
    }

    /// Where the words of an argument that's a whole number, or goes where those do, are at a
    /// function's first instruction: a register by its place among those for them, or a place on
    /// the stack from where its pointer is.
    pub fn words_of(&self, a: &Param) -> Vec<Taken> {
        if a.float {
            return Vec::new();
        }
        let count = a.size.div_ceil(self.abi.word) as usize;
        if let Some(n) = (0..self.ints.len()).find(|n| self.slot(*n, false) == a.slot) {
            return (n..(n + count).min(self.ints.len())).map(Taken::Register).collect();
        }
        if a.slot >= ARGUMENTS {
            return Vec::new();
        }
        (0..count).map(|k| Taken::Stack(a.slot - self.base() + (k as u32 * self.abi.word) as i32)).collect()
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
        for (e, n) in p.names.iter().filter(|_| self.abi.vectors && self.abi.homes) {
            let Some((takes, gives, varargs)) = crate::mangled::wide(n) else { continue };
            let Some(params) = self.known_arguments(&takes) else { continue };
            let gives = match gives {
                Ty::Void => Gives::Nothing,
                Ty::Float(n) => Gives::Real(n),
                t => Gives::Int(t.size()),
            };
            out.insert(*e, Proto { returns: !p.never.contains(e), open: varargs, varargs, gives, params, name: Some(n.clone()), ..Proto::default() });
        }
        for (e, k) in &p.known {
            let params = self.known_arguments(&k.takes(self.abi.address)).unwrap_or_default();
            let open = k.varargs() || params.is_empty() && !k.takes(self.abi.address).is_empty();
            let gives = k.gives(self.abi.address);
            out.insert(*e, Proto { returns: !p.never.contains(e), open, varargs: k.varargs(), gives, params, name: Some(k.name.into()), ..Proto::default() });
        }
        // What can't be read has only its callers to say what it takes.
        let mut unread: BTreeSet<u32> = p.names.keys().filter(|e| out.get(e).is_none_or(|x| x.name.is_none())).copied().collect();
        let mut told = BTreeMap::new();
        for _ in 0..8 {
            let before = out.clone();
            self.agree(p, &before, &mut told, &mut unread, &mut out, lifter);
            if out == before {
                break;
            }
        }
        if self.abi.vectors && self.abi.homes {
            self.reaches(p, &mut out, lifter);
        }
        out
    }

    /// How far each function goes into what it's given the address of, by itself and in what it
    /// calls.
    fn reaches(&self, p: &Program, protos: &mut BTreeMap<u32, Proto>, lifter: &Lifter) {
        // An argument and so many bytes, handed on as which argument of which function.
        type Place = (u32, i32, i32);
        let mut on: Vec<(Place, (u32, i32))> = Vec::new();
        let mut reach: BTreeMap<(u32, i32), i32> = BTreeMap::new();
        for (e, f) in &p.functions {
            let Some(b) = self.build(p, f, protos, lifter) else { continue };
            let (s, live) = (&b.ssa, b.ssa.live());
            let given = |i: Id| -> Option<(i32, i32)> {
                let n = s.node(i);
                match n.kind {
                    Kind::Entry(Loc::Slot(k)) => Some((k, 0)),
                    Kind::Op(OpCode::Int(IntOp::Add)) => {
                        let (Kind::Entry(Loc::Slot(k)), Some(c)) = (&s.node(n.ins[0]).kind, s.constant(n.ins[1])) else { return None };
                        Some((*k, i32::try_from(c as i64).ok()?))
                    }
                    _ => None,
                }
            };
            for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
                let mut far = |i: Id, size: i32| {
                    if let Some((k, c)) = given(i).filter(|g| (0..FAR).contains(&g.1)) {
                        let r = reach.entry((*e, k)).or_default();
                        *r = (*r).max(c + size);
                    }
                };
                match &n.kind {
                    Kind::Load | Kind::Store => far(n.ins[0], n.size as i32),
                    Kind::Call(c) => {
                        if let (Some("memcpy" | "memmove" | "memset"), Some(size)) = (c.proto.name.as_deref(), n.ins.get(3).and_then(|i| s.constant(*i))) {
                            n.ins[1..3].iter().for_each(|i| far(*i, size.min(FAR as u64) as i32));
                        }
                        let Target::Direct(to) = c.target else { continue };
                        for (i, a) in n.ins[1..].iter().zip(&c.proto.params) {
                            if let Some((k, by)) = given(*i).filter(|g| (0..FAR).contains(&g.1)) {
                                on.push(((*e, k, by), (to, a.slot)));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Each round follows one more call down; going round in a circle adds without end.
        for _ in 0..16 {
            let mut more = false;
            for ((e, k, by), to) in &on {
                let Some(r) = reach.get(to).map(|r| r + by).filter(|r| *r < FAR) else { continue };
                let own = reach.entry((*e, *k)).or_default();
                (more, *own) = (more || r > *own, r.max(*own));
            }
            if !more {
                break;
            }
        }
        for ((e, k), r) in reach {
            if let Some(x) = protos.get_mut(&e) {
                x.reach.insert(k, r);
            }
        }
    }
}

/// The most anything is taken to go into something: more is a guess gone wrong.
const FAR: i32 = 0x4000;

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

/// A value read in the instruction that goes along with a test, and only used on one way from there, was
/// read on that way.
fn along(s: &mut Ssa, code: &Code, id: Id) {
    let (b, addr) = (s.node(id).block as usize, s.node(id).addr);
    let test = code.ops[code.blocks[b].0.clone()].last().is_some_and(|o| o.code == OpCode::BranchConditional && o.addr as u32 == addr);
    if !test || s.blocks[b].succs.len() != 2 {
        return;
    }
    // Where each use is: a value that ways bring together is used at the end of its own.
    let live = s.live();
    let mut uses = BTreeSet::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        for (k, i) in n.ins.iter().enumerate().filter(|(_, i)| s.resolve(**i) == id) {
            let _ = i;
            uses.insert(if n.kind == Kind::Phi { s.blocks[n.block as usize].preds.get(k).copied().unwrap_or(b) } else { n.block as usize });
        }
    }
    for x in 0..s.blocks.len() {
        let ends = match s.blocks[x].end {
            End::Return { eax, edx, st0 } => [eax, edx, st0].iter().any(|v| s.resolve(*v) == id),
            End::If { cond, .. } => s.resolve(cond) == id,
            End::Switch { value, .. } => s.resolve(value) == id,
            _ => false,
        };
        if ends {
            uses.insert(x);
        }
    }
    let from = |start: usize, not: usize| {
        let (mut todo, mut seen) = (vec![start], BTreeSet::new());
        while let Some(x) = todo.pop() {
            if x != not && seen.insert(x) {
                todo.extend(&s.blocks[x].succs);
            }
        }
        seen
    };
    let (x, y) = (s.blocks[b].succs[0], s.blocks[b].succs[1]);
    let on = [(x, y), (y, x)].into_iter().find(|(t, other)| s.blocks[*t].preds == [b] && !uses.contains(&b) && uses.is_disjoint(&from(*other, *t)));
    let Some((t, _)) = on.filter(|_| !uses.is_empty() && x != y) else { return };
    s.blocks[b].effects.retain(|e| *e != id);
    s.blocks[t].effects.insert(0, id);
    s.nodes[id as usize].block = t as u32;
    s.nodes[id as usize].at = 0;
}

/// What one function's code says of itself and of those it calls, as long as nothing it was read with
/// is another.
struct Told {
    /// What was known of itself and of every function it has something to do with.
    with: Vec<(u32, Option<Proto>)>,
    taken: Vec<(u32, Gives, bool)>,
    gives: Gives,
    params: Vec<Param>,
    /// Which of the registers for whole arguments hold one it does something with itself.
    works: Vec<bool>,
    rest: Option<i32>,
    sites: Vec<Site>,
    /// It ends by what a library function that gives nothing does.
    nothing: bool,
}

impl Front {
    /// Whether every way out of a function goes by way of a library function that gives nothing.
    fn ends_with_nothing(&self, code: &Code, before: &BTreeMap<u32, Proto>) -> bool {
        let none = |o: &Op| {
            let to = o.ins.first().filter(|v| v.space == Space::Ram).and_then(|v| before.get(&(v.offset as u32)));
            matches!(o.code, OpCode::Call | OpCode::Branch) && to.is_some_and(|p| p.name.is_some() && p.returns && p.gives == Gives::Nothing)
        };
        let set = |o: &Op| o.out.as_ref().is_some_and(|v| v.space == Space::Register && v.offset as u32 == self.result.0);
        let mut ends = code.blocks.iter().filter(|b| matches!(b.1, Go::Return | Go::Out(_))).map(|b| &code.ops[b.0.clone()]).peekable();
        ends.peek().is_some() && ends.all(|b| b.iter().rposition(none).is_some_and(|k| !b[k..].iter().any(set)))
    }

    /// Read one function for [`Front::agree`].
    fn tell(&self, p: &Program, f: &Function, before: &BTreeMap<u32, Proto>, lifter: &Lifter) -> Option<Told> {
        let b = self.build(p, f, before, lifter)?;
        let goes = |o: &&Op| matches!(o.code, OpCode::Call | OpCode::Branch | OpCode::BranchConditional);
        let to = b.code.ops.iter().filter(goes).filter_map(|o| o.ins.first()).filter(|v| v.space != Space::Unique).map(|v| v.offset as u32);
        let kept = b.ssa.nodes.iter().filter_map(|n| if let Kind::Const(c) = n.kind { u32::try_from(c).ok() } else { None });
        let on: BTreeSet<u32> = to.chain(kept).flat_map(|a| [a, a & !self.abi.odd]).filter(|a| before.contains_key(a)).chain([f.entry]).collect();
        let mut params = self.takes(&b.ssa);
        let rest = self.rest(&b.ssa, &params);
        params.retain(|a| rest.is_none_or(|k| a.slot != k));
        let with = on.into_iter().map(|a| (a, before.get(&a).cloned())).collect();
        let live = b.ssa.live();
        let works = (0..self.ints.len()).map(|n| works(&b.ssa, &live, self.slot(n, false))).collect();
        Some(Told {
            with,
            taken: taken(&b.ssa).into_iter().collect(),
            gives: b.gives,
            params,
            works,
            rest,
            nothing: self.ends_with_nothing(&b.code, before),
            sites: b.sites,
        })
    }

    /// One more round of working out what every function takes and gives, from what each does and what
    /// all the calls of it have in common. A function is only read again when what's known of one it
    /// has something to do with has changed.
    fn agree(
        &self,
        p: &Program,
        before: &BTreeMap<u32, Proto>,
        told: &mut BTreeMap<u32, Told>,
        unread: &mut BTreeSet<u32>,
        out: &mut BTreeMap<u32, Proto>,
        lifter: &Lifter,
    ) {
        let (mut gives, mut handed): (BTreeMap<u32, Gives>, BTreeMap<u32, Gives>) = (BTreeMap::new(), BTreeMap::new());
        let mut sites: BTreeMap<u32, Vec<Site>> = BTreeMap::new();
        for (e, f) in &p.functions {
            if told.get(e).is_none_or(|t| t.with.iter().any(|(a, was)| before.get(a) != was.as_ref())) {
                match self.tell(p, f, before, lifter) {
                    Some(t) => _ = told.insert(*e, t),
                    None => _ = told.remove(e),
                }
            }
            let Some(b) = told.get(e) else {
                unread.insert(*e);
                continue;
            };
            for (t, g, sure) in b.taken.iter().copied() {
                let x = if sure { &mut gives } else { &mut handed }.entry(t).or_default();
                *x = match (*x, g) {
                    // Where registers are wider than addresses, not every use says how much was given.
                    (Gives::Int(m), Gives::Int(n)) if self.abi.whole && !p.functions.contains_key(&t) => Gives::Int(m.min(n)),
                    (a, b) => self.wider(a, b),
                };
            }
            let x = gives.entry(*e).or_default();
            *x = self.wider(*x, b.gives);
            if let Some(pr) = out.get_mut(e) {
                (pr.params, pr.rest) = (b.params.clone(), b.rest);
            }
            for s in &b.sites {
                if let Some(t) = s.target {
                    sites.entry(t).or_default().push(s.clone());
                }
            }
        }
        for (t, pr) in out.iter_mut().filter(|p| p.1.name.is_none()) {
            // One that only hands on what it's given says less than one that uses it.
            pr.gives = gives
                .get(t)
                .filter(|g| **g != Gives::Nothing)
                .or_else(|| handed.get(t).filter(|_| !told.get(t).is_some_and(|t| t.nothing)))
                .copied()
                .unwrap_or_default();
            if pr.rest.is_some() {
                (pr.varargs, pr.open) = (true, true);
                continue;
            }
            let Some(l) = sites.get(t) else {
                pr.open |= unread.contains(t);
                continue;
            };
            // One that takes any number says so at each call.
            pr.format = pr.format.or_else(|| l.iter().find_map(|s| s.format)).filter(|_| unread.contains(t));
            pr.varargs =
                unread.contains(t) && (l.iter().any(|s| s.cleaned) || pr.format.is_some() || 2 * l.iter().filter(|s| s.reals.is_some()).count() > l.len());
            pr.open = pr.varargs || unread.contains(t) && torn(l);
            if self.abi.vectors && self.abi.homes && !unread.contains(t) {
                let nothing =
                    |k: usize| l.iter().any(|s| s.ints.get(k) == Some(&Seen::Lost)) && !l.iter().any(|s| matches!(s.ints.get(k), Some(Seen::Passed(_))));
                let works = told.get(t).map_or(&[][..], |t| &t.works);
                let last = works.iter().rposition(|w| *w).map_or(0, |k| k + 1);
                let to = (last..works.len()).find(|k| nothing(*k));
                pr.within = [pr.within, to].into_iter().flatten().min();
                if let Some(n) = pr.within {
                    let over: Vec<i32> = (n..self.ints.len()).map(|k| self.slot(k, false)).collect();
                    pr.params.retain(|a| !over.contains(&a.slot));
                }
            }
            if !pr.open {
                let read = if unread.contains(t) { Vec::new() } else { std::mem::take(&mut pr.params) };
                pr.params = self.settled(l, read, unread.contains(t));
            }
        }
    }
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

/// Whether some way out leaves two halves of one number in the result's registers.
fn one_has_halves(s: &Ssa) -> bool {
    let from = |v: Id| {
        let n = s.node(v);
        (n.kind == Kind::Op(OpCode::Subpiece) && s.node(n.ins[0]).size == 8).then(|| (s.resolve(n.ins[0]), s.constant(n.ins[1])))
    };
    s.blocks.iter().any(|b| {
        let End::Return { eax, edx, .. } = b.end else { return false };
        from(eax).zip(from(edx)).is_some_and(|((x, j), (y, k))| x == y && j != k)
    })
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

/// Whether what's put in the result's register on purpose is what a call before it spoilt.
fn spoilt(b: &Built) -> bool {
    let (s, mut seen) = (&b.ssa, BTreeSet::new());
    let ends = s.blocks.iter().enumerate().filter_map(|(k, x)| if let End::Return { eax, .. } = x.end { Some((eax, k)) } else { None });
    let mut todo: Vec<(Id, usize)> = ends.collect();
    while let Some((v, k)) = todo.pop() {
        let n = s.node(v);
        match n.kind {
            Kind::Undef if b.copied.contains(&k) => return true,
            Kind::Phi if seen.insert(s.resolve(v)) => todo.extend(n.ins.iter().copied().zip(s.blocks[n.block as usize].preds.iter().copied())),
            _ => {}
        }
    }
    false
}

/// Whether a value is what a comparison said.
fn answers(s: &Ssa, v: Id) -> bool {
    match s.node(v).kind {
        Kind::Op(OpCode::Int(IntOp::Extension(_))) => answers(s, s.node(v).ins[0]),
        Kind::Op(OpCode::Bool(_) | OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))) => true,
        _ => false,
    }
}

/// Whether all that's done with a value is to compare it.
fn only_tested(s: &Ssa, live: &[bool], v: Id) -> bool {
    let test = |n: &crate::ssa::Node| matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))));
    s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.ins.iter().any(|i| s.resolve(*i) == v)).all(|(_, n)| test(n))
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
        depth < 4
            && x.kind == y.kind
            && matches!(x.kind, Kind::Op(_))
            && x.ins.len() == y.ins.len()
            && x.ins.iter().zip(&y.ins).all(|(a, b)| part(s, *a, *b, depth + 1))
    }
    let n = s.node(id);
    matches!(n.kind, Kind::Op(_))
        && s.nodes.iter().enumerate().any(|(k, y)| live.get(k) == Some(&true) && y.size < n.size && y.kind == n.kind && part(s, id, k as Id, 0))
}

/// How much of each callee's result a function uses, and whether it does more than give it back.
fn taken(s: &Ssa) -> Vec<(u32, Gives, bool)> {
    taken_by(s).into_iter().filter_map(|(_, t, g, more)| if let Target::Direct(t) = t { Some((t, g, more)) } else { None }).collect()
}

/// Say of each function called through a pointer what it gives: only its call tells.
fn pointed_give(s: &mut Ssa) {
    let mut found: BTreeMap<Id, Gives> = BTreeMap::new();
    for (c, target, g, _) in taken_by(s) {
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
fn taken_by(s: &Ssa) -> Vec<(Id, Target, Gives, bool)> {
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
                if !size.contains_key(&v) {
                    only.insert(v);
                }
                size.entry(v).or_insert(s.node(v).size);
            }
        }
    }
    let whole: BTreeSet<Id> = s.whole.iter().map(|w| s.resolve(*w)).collect();
    let mut out = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let Kind::Gave(Loc::Reg(l)) = n.kind else { continue };
        let Kind::Call(c) = &s.node(n.ins[0]).kind else { continue };
        // One that's only handed on to this function's own caller may be left over.
        let Some(w) = size.get(&(k as Id)).copied() else { continue };
        let w = if whole.contains(&(k as Id)) { w.max(n.size) } else { w };
        let gives = match l {
            l if l == s.regs.eax && (s.apart || s.flags) && n.size == 8 && s.node(n.ins[0]).size == 4 => {
                if s.soft > 0 && crate::pairs::is_fraction(s, k as Id) { Gives::Real(8) } else { Gives::Long }
            }
            l if l == s.regs.eax && s.flags && s.regs.st0 >= NOWHERE && crate::pairs::is_fraction(s, k as Id) => Gives::Real(w),
            l if l == s.regs.eax && s.soft == 8 && w == 8 && crate::pairs::is_fraction(s, k as Id) => Gives::Real(8),
            l if l == s.regs.eax => Gives::Int(w),
            // Two halves used as one number are together by now; anything else there is left over.
            l if l == s.regs.edx && (s.apart || s.flags || n.size == 8) => continue,
            l if l == s.regs.edx => Gives::Long,
            _ => Gives::Real(w.min(8)),
        };
        out.push((s.resolve(n.ins[0]), c.target, gives, !only.contains(&(k as Id))));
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
        Kind::Phi => kept_address(s, id),
        _ => None,
    }
}

/// Whether a value is worked out from anything but numbers.
fn moves(s: &Ssa, id: Id, depth: u32) -> bool {
    let n = s.node(id);
    match n.kind {
        Kind::Const(_) => false,
        Kind::Op(_) | Kind::Load if depth < 24 => n.ins.iter().any(|i| moves(s, *i, depth + 1)),
        Kind::Phi => kept_address(s, id).is_none(),
        _ => true,
    }
}

/// The address of something in the program that a loop only keeps, where that's all a value is.
fn kept_address(s: &Ssa, id: Id) -> Option<u64> {
    let (mut todo, mut seen, mut found) = (vec![s.resolve(id)], BTreeSet::new(), None);
    while let Some(x) = todo.pop() {
        if !seen.insert(x) {
            continue;
        }
        let n = s.node(x);
        match n.kind {
            Kind::Phi if n.ins.is_empty() => {
                // The loop isn't read to its end yet: what's there on the way in.
                let b = &s.blocks[n.block as usize];
                let place = s.at_end[n.block as usize].iter().find(|(_, v)| s.resolve(**v) == x)?.0;
                todo.extend(b.preds.iter().filter_map(|p| s.at_end[*p].get(place)).map(|v| s.resolve(*v)));
            }
            Kind::Phi if seen.len() < 16 => todo.extend(n.ins.iter().map(|i| s.resolve(*i))),
            Kind::Const(c) if c > 0x1000 && found.is_none_or(|f| f == c) => found = Some(c),
            _ => return None,
        }
    }
    found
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
    let c = chosen_by(s, to, image)?;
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

/// Whether a number is where a table may be: a structure can be as large as many an address.
fn in_file(s: &Ssa, id: Id, image: &Image) -> bool {
    s.constant(id).is_some_and(|c| c > 0x1000 && image.section(c as u32).is_some_and(|x| x.raw > 0))
}

/// The value that picks a table's entry, below any table of bytes that says which entry.
fn chosen_by(s: &Ssa, to: Id, image: &Image) -> Option<Chosen> {
    let mut c = scaled(s, to, image)?;
    for _ in 0..3 {
        let n = s.node(bare(s, c.id));
        let Some(at) = n.ins.first().copied().filter(|_| n.kind == Kind::Load && n.size <= 4 && c.step == 1) else { break };
        let from = s.node(at);
        let table = matches!(from.kind, Kind::Op(OpCode::Int(IntOp::Add))) && from.ins.iter().any(|i| in_file(s, *i, image));
        let own = || table.then(|| from.ins.iter().copied().find(|i| moves(s, *i, 0))).flatten();
        let Some(inner) = own().filter(|i| s.node(*i).kind != Kind::Op(OpCode::Int(IntOp::Add))).or_else(|| in_table(s, at, image)).or_else(own) else { break };
        c = scaled(s, inner, image).unwrap_or(Chosen { id: inner, step: 1, most: None });
    }
    Some(c)
}

/// Whether an address is made of what goes round a loop whose ways aren't all read.
fn unread_loop(s: &Ssa, to: Id) -> bool {
    let (mut todo, mut seen) = (vec![to], BTreeSet::new());
    while let Some(x) = todo.pop() {
        let x = s.resolve(x);
        if seen.insert(x) && seen.len() < 48 {
            let n = s.node(x);
            match n.kind {
                Kind::Phi if n.ins.is_empty() => return true,
                Kind::Load | Kind::Op(_) => todo.extend(&n.ins),
                _ => {}
            }
        }
    }
    false
}

/// What's added to a table's place that comes in parts: where the program starts, and how far on the
/// table is.
fn in_table(s: &Ssa, at: Id, image: &Image) -> Option<Id> {
    let (mut todo, mut sum, mut moving) = (vec![at], 0u64, Vec::new());
    while let Some(x) = todo.pop() {
        let n = s.node(x);
        match n.kind {
            Kind::Const(c) => sum = sum.wrapping_add(c),
            Kind::Op(OpCode::Int(IntOp::Add)) if moving.len() < 4 => todo.extend(&n.ins),
            // A register that's the same all through a loop.
            Kind::Phi => {
                let mut others: Vec<Option<u64>> = n.ins.iter().filter(|i| s.resolve(**i) != s.resolve(x)).map(|i| s.constant(*i)).collect();
                others.dedup();
                match others[..] {
                    [Some(c)] => sum = sum.wrapping_add(c),
                    _ => moving.push(s.resolve(x)),
                }
            }
            _ => moving.push(s.resolve(x)),
        }
    }
    let [one] = moving[..] else { return None };
    image.section(u32::try_from(sum).ok()?).is_some_and(|x| x.raw > 0).then_some(one)
}

/// Below the load from a table, what is multiplied by an entry's size; or, when nothing is, what's
/// added to the table's address.
fn scaled(s: &Ssa, to: Id, image: &Image) -> Option<Chosen> {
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
            let table = from.kind == Kind::Op(OpCode::Int(IntOp::Add)) && from.ins.iter().any(|i| in_file(s, *i, image));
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
    choices: bool,
    jumps: Vec<(u32, Id, usize)>,
    /// Words that only hold how a comparison of fractions came out, and what puts it there.
    states: BTreeSet<i32>,
    stated: &'a BTreeSet<u32>,
    /// Calls, each with a register that's read after it: not one of its arguments.
    kept_past: BTreeSet<(u32, u32)>,
    /// Calls, each with a register something was put in since the last one, and how many bytes.
    just_put: BTreeMap<(u32, u32), u32>,
    /// Values that are in a place on the stack of their own.
    slotted: BTreeSet<Id>,
    /// What's put on the stack for a call, where that says which arguments it has.
    pushes: Option<crate::keeps::Pushes>,
    looked_at: BTreeSet<i32>,
    /// Where ARM code jumps to.
    joined: BTreeSet<u32>,
    /// Places on the stack that arguments were pushed to.
    pushed: BTreeSet<i32>,
    stored: BTreeSet<i32>,
    /// Slots of arguments for calls.
    passed: BTreeSet<i32>,
    /// Slots that keep a register's old value.
    saves: BTreeSet<i32>,
    /// Slots written since the last call: arguments, if they're where those go.
    /// Values put in a place of the function's own on the stack.
    homed: BTreeSet<Id>,
    /// Arguments in registers that were put where they'd be had they come on the stack.
    spilled: BTreeMap<i32, Id>,
    /// Registers of arguments something has read since they were set: variables' own.
    spent: BTreeSet<u32>,
    fresh: BTreeMap<i32, u32>,
    /// The same at the end of each block.
    left: Vec<BTreeMap<i32, u32>>,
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
    /// The block being read has a call in it.
    calls: bool,
    /// Memory read again: the first value and the second.
    again: Vec<(Id, Id)>,
    tails: BTreeSet<usize>,
    copied: BTreeSet<usize>,
    /// Registers for arguments that no instruction looks at.
    unread: BTreeSet<u32>,
    ends: Vec<Way>,
    /// Registers whose last change only put a number or another register's value there, by block.
    plain: Vec<BTreeSet<u32>>,
    /// Registers that still hold what a call before found there, as what it called leaves them alone:
    /// the function called.
    stale: Vec<BTreeMap<u32, u32>>,
    relied: BTreeSet<u32>,
    /// What's known of the registers each function of the file changes.
    known: &'a BTreeMap<u32, BTreeSet<u32>>,
    /// Registers of arguments that were given a number of eight bytes, by call.
    wholes: BTreeSet<(u32, u32)>,
    sites: Vec<Site>,
    /// What's in the registers for arguments at each of those, then on the stack.
    given: HashMap<Id, Vec<Id>>,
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
        if let [p] = preds[..] {
            self.plain[b] = self.plain[p].clone();
            self.stale[b] = self.stale[p].clone();
        }
        self.fresh.clear();
        // Ways that meet before a call may each have put its own there.
        if self.front.abi.vectors && self.front.abi.homes && preds.iter().all(|p| self.weave.filled[*p]) {
            let mut ways = preds.iter().map(|p| &self.left[*p]);
            self.fresh = ways.next().cloned().unwrap_or_default();
            ways.for_each(|w| self.fresh.retain(|k, n| w.get(k) == Some(n)));
        }
        self.spent.clear();
        self.calls = code.ops[code.blocks[b].0.clone()].iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect));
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
            Go::If(yes, no) => {
                let cond = self.input(&last.ins[1], addr);
                End::If { cond: if self.front.rooms { self.on_each_way(cond, addr) } else { cond }, yes: *yes, no: *no }
            }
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
                        self.odd.get_or_insert_with(|| format!("a jump to one of several places that weren't found, at {addr:x}"));
                        self.choices = true;
                    }
                    self.ends.push(Way { at: addr, to, stack: to, kept: Vec::new() });
                    match self.import(to) {
                        Some(a) => self.goes_on(Target::Direct(a), None, addr),
                        None => self.goes_on(Target::Pointer, Some(to), addr),
                    }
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
        // What a register keeps through a loop isn't known before the loop is read.
        if unread_loop(&self.weave.s, to) {
            return None;
        }
        let Chosen { id, step, .. } = chosen_by(&self.weave.s, to, self.image)?;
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

    /// By way of the slot that an import's address is in, it's the import that is called.
    fn import(&self, to: Id) -> Option<u32> {
        let n = self.weave.s.node(to);
        let slot = self.weave.s.constant(*n.ins.first().filter(|_| n.kind == Kind::Load)?)? as u32;
        self.protos.contains_key(&slot).then_some(slot)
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
            // Its sign put in the register above makes it the lower half of what's given.
            let widens = |o: &Op| self.front.abi.short && o.code == OpCode::Int(IntOp::Extension(IntSign::Signed));
            let reads = |o: &Op| !widens(o) && o.ins.iter().any(|v| v.space == Space::Register && inside(&self.front.result, v.offset as u32));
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
                // A register or-ed with itself is copied, but in place it's only looked at.
                OpCode::Int(IntOp::Bitwise(BoolOp::Or)) if o.ins[0] == o.ins[1] => {
                    if sets(&&Op { out: Some(o.ins[0]), ..o.clone() }) {
                        return false;
                    }
                    vec![&o.ins[0]]
                }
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

    /// Whether an operation only copies one register to another that a value is kept in.
    fn copies(&self, o: &Op) -> bool {
        let register = |v: &Varnode| v.space == Space::Register && self.front.zero.is_none_or(|z| !inside(&z, v.offset as u32));
        let from: Vec<&Varnode> = o.ins.iter().filter(|v| register(v)).collect();
        let nothing = o.ins.iter().all(|v| register(v) || v.space != Space::Const || v.offset == 0);
        // What's put in a register for a call is only passed.
        let to =
            o.out.is_some_and(|v| (!self.front.lost(v.offset as u32) || !self.calls) && from.first().is_some_and(|f| f.offset != v.offset && f.size == v.size));
        self.front.again && matches!(o.code, OpCode::Copy | OpCode::Int(IntOp::Add | IntOp::Bitwise(BoolOp::Or))) && from.len() == 1 && nothing && to
    }

    /// The same memory read once more, where nothing has changed it since a value was read from it.
    fn read_again(&mut self, v: Id, addr: u32) -> Id {
        let id = self.weave.s.resolve(v);
        let n = self.weave.s.node(id).clone();
        // Read into a wider register.
        if let Kind::Op(OpCode::Int(IntOp::Extension(_))) = n.kind {
            let inner = self.read_again(n.ins[0], addr);
            return if self.weave.s.resolve(inner) == self.weave.s.resolve(n.ins[0]) { v } else { self.weave.put(n.kind, vec![inner], n.size, addr) };
        }
        let effects = &self.weave.s.blocks[self.weave.here].effects;
        let since = effects.iter().rposition(|e| self.weave.s.resolve(*e) == id).map(|k| &effects[k + 1..]);
        let quiet = since.is_some_and(|l| l.iter().all(|e| self.weave.s.node(*e).kind == Kind::Load));
        if n.kind != Kind::Load || !quiet || matches!(self.weave.s.node(n.ins[0]).kind, Kind::Stack(_)) {
            return v;
        }
        let again = self.weave.effect(Kind::Load, n.ins, n.size, addr);
        self.again.push((id, again));
        again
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
                let mut to = self.input(&o.ins[0], addr);
                let n = self.weave.s.node(to);
                if self.image.guard.is_some() && n.kind == Kind::Load && self.weave.s.constant(n.ins[0]).map(|a| a as u32) == self.image.guard {
                    to = self.register(self.front.result.0, self.front.abi.word, addr);
                }
                if let Some(a) = self.import(to) {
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
                if self.front.steady && !self.image.read(addr, 2).is_some_and(|b| matches!(b, [0xc6 | 0xc7, _] | [0x26 | 0x2e | 0x36 | 0x3e, 0xc6 | 0xc7])) {
                    self.weave.s.put_from.insert(addr);
                }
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
        let built = crate::built::of(o);
        let known = built.is_some() || !matches!(o.code, OpCode::Pseudo(_) | OpCode::Analysis(_));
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
        let gave = built.map(|(to, b)| {
            if b.pure {
                return self.weave.put(Kind::Math(b.name), ins[1..].to_vec(), b.gives, addr);
            }
            let gives = if b.gives == 0 { Gives::Nothing } else { Gives::Int(b.gives) };
            let proto = Proto { returns: b.returns, gives, sure: true, ..Proto::default() };
            let id = self.weave.effect(
                Kind::Call(Box::new(Callee { target: Target::Direct(to), proto, slot: None, helper: None })),
                ins.clone(),
                self.front.abi.word,
                addr,
            );
            self.weave.put(Kind::Gave(Loc::Reg(self.weave.s.regs.eax)), vec![id], b.gives.max(1), addr)
        });
        let Some(out) = o.out else { return };
        self.changed(o, &out);
        if out.space == Space::Register && o.code == OpCode::Int(IntOp::Subtract) && self.front.abi.vectors {
            self.weave.s.differences.insert(addr);
        }
        if o.code == OpCode::Copy && self.front.abi.vectors && out.space == Space::Register && o.ins[0].space == Space::Register && out.size == 8 {
            let v = self.weave.s.resolve(ins[0]);
            if self.weave.s.node(v).size == 8 {
                self.weave.s.whole.insert(v);
            }
        }
        if let (OpCode::Int(IntOp::Extension(_)), true) = (o.code, self.front.abi.vectors && self.front.abi.homes)
            && o.ins[0].space == Space::Register
            && o.ins[0].size < 4
        {
            let (l, k) = self.piece(o.ins[0].offset as u32, o.ins[0].size);
            let v = self.weave.now(l);
            if k == 0 {
                self.weave.s.few.insert(v, o.ins[0].size);
            }
        }
        let v = match o.code {
            OpCode::Pseudo(_) if let Some(v) = gave => v,
            // Nothing, whatever was there.
            OpCode::Int(IntOp::Bitwise(BoolOp::Xor) | IntOp::Subtract) if o.ins.len() == 2 && o.ins[0] == o.ins[1] && self.front.abi.vectors => {
                self.weave.put(Kind::Const(0), Vec::new(), out.size, addr)
            }
            OpCode::Load => {
                let v = self.load(ins[0], out.size, addr);
                if self.loads_fraction(addr, &out) {
                    self.weave.s.real.insert(v);
                }
                v
            }
            // The instruction compared them the other way round and kept that there was no borrow.
            OpCode::Int(IntOp::LessThanOrEqual(s)) if self.front.abi.flags => {
                let less = self.weave.put(Kind::Op(OpCode::Int(IntOp::LessThan(s))), vec![ins[1], ins[0]], out.size, addr);
                self.weave.put(Kind::Op(OpCode::Bool(BoolOp::Negate)), vec![less], out.size, addr)
            }
            OpCode::Int(IntOp::Bitwise(BoolOp::And)) if let Some(k) = self.aligned(&ins) => self.weave.put(Kind::Stack(k), Vec::new(), out.size, addr),
            // Told to round towards zero, which is how C makes a whole number.
            OpCode::Float(FloatOp::Round) if self.towards_zero(addr) => ins[0],
            code if known => {
                // A number moved from register to register is still the one that was put in the first.
                let was = ins.first().copied().filter(|_| self.front.rooms);
                let v = self.weave.put(Kind::Op(code), ins, out.size, addr);
                let same = |i: Id| matches!((self.weave.s.node(i), self.weave.s.node(v)), (a, b) if a.size == b.size && a.kind == b.kind && matches!(a.kind, Kind::Const(_)));
                let v = was.filter(|i| same(*i)).unwrap_or(v);
                if code == OpCode::Int(IntOp::Add) && self.front.rooms && self.moves_base(addr) {
                    self.weave.s.variables.insert(v);
                }
                v
            }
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
                let v = if k == 0 && self.copies(o) { self.read_again(v, addr) } else { v };
                let whole = k == 0 && self.front.steady && out.size == self.front.abi.word;
                let to = if let Loc::Reg(r) = l { whole.then_some(r) } else { None };
                let home = to.and_then(|r| if crate::short::VARIABLES.contains(&r) { Some(r) } else { self.block_home(r, v, addr) });
                let v = if let Some(h) = home { self.another(v, h, addr) } else { v };
                // One that was in a variable's own register is that variable, wherever else it goes.
                if let Some(r) = home.or(to)
                    && !self.weave.s.held.get(&v).is_some_and(|r| crate::short::is_home(*r))
                {
                    self.weave.s.held.insert(v, r);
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

    /// Whether the instruction there loads a number of the floating-point kind: into a register for
    /// one, and on x64, where those hold anything, going by which it is: `movss`, `movsd` and the
    /// sums with memory.
    fn loads_fraction(&self, addr: u32, out: &Varnode) -> bool {
        if !matches!(out.size, 4 | 8) {
            return false;
        }
        if !self.front.abi.vectors {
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
            self.relied.insert(*by);
        }
        if self.front.abi.pushes == 0
            && (inside(&self.front.sp, r) || self.front.plain && !self.front.lost(r))
            && let Some(v) = self.steady(r)
        {
            self.weave.keep(l, v);
        }
        // Nothing changes which segment near data is in, whatever loop this is.
        if self.front.abi.short && crate::short::NEAR.iter().any(|s| s.0 == r) {
            return self.weave.read(0, l);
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

    /// Whether what's loaded from an address that's known is one of the numbers a compiler keeps by its
    /// code. ADS loads those by where the code is; it would know what's in a constant by itself, so any
    /// other load is of something that's set while the program runs.
    fn kept_among_code(&self, addr: u32) -> bool {
        let by_code = |w: u32| w & 0x0f3f_0000 == 0x051f_0000;
        !self.front.rooms || self.image.u32(addr).is_some_and(by_code) || self.image.read(addr, 2).is_some_and(|b| b[1] >> 3 == 9)
    }

    fn load(&mut self, at: Id, size: u32, addr: u32) -> Id {
        let at = self.weave.s.resolve(at);
        // A slot of the table of addresses holds what a linker put there.
        if let Some(a) = self.weave.s.constant(at).map(|a| a as u32).filter(|_| self.kept_among_code(addr))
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
            // Taking registers off the stack gives its room back, whatever is in it.
            let off = |w: u32| w & 0x0fff_0000 == 0x08bd_0000;
            let half = |b: &[u8]| b[1] & 0xfe == 0xbc;
            let popped = self.front.abi.pools && (self.image.u32(addr).is_some_and(off) || self.image.read(addr, 2).is_some_and(half));
            if !popped {
                self.looked_at.insert(k);
            }
            let copied = || self.front.abi.apart && self.front.abi.own.is_some() && size == 4 && crate::jumps::copied_on(self.image, addr);
            if k < self.front.base() && (self.loose.contains(&addr) || copied()) {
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

    /// Whether a place is the top of the stack: a fraction is passed by storing it there.
    fn on_top(&self, k: i32) -> bool {
        let sp = self.weave.s.at_end[self.weave.here].get(&Loc::Reg(self.front.sp.0));
        sp.is_some_and(|v| self.weave.s.node(self.weave.s.resolve(*v)).kind == Kind::Stack(k))
    }

    /// The home of a variable of a block, when that's what's put in a register: another variable's
    /// value moved to one that's used for little else.
    fn block_home(&self, r: u32, v: Id, addr: u32) -> Option<u32> {
        let v = self.weave.s.resolve(v);
        let known = self.weave.s.held.get(&v).is_some_and(|r| crate::short::is_home(*r)) || self.slotted.contains(&v);
        let word = self.front.abi.word;
        let moved = |b: &[u8]| matches!(b, [0x8b, 0xc8..=0xd7]);
        (known && (r == word || r == 2 * word) && self.image.read(addr, 2).is_some_and(moved)).then_some(crate::short::BLOCKS + r)
    }

    /// A value that's put in a variable's place: when it's another variable's already, a copy of it.
    fn another(&mut self, v: Id, home: u32, addr: u32) -> Id {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        let (kind, size) = (n.kind.clone(), n.size);
        let held = self.weave.s.held.get(&v).copied().filter(|r| crate::short::is_home(*r));
        let had = match kind {
            Kind::Undef => false,
            // Nothing's known of what a variable holds.
            Kind::Const(_) | Kind::Stack(_) => true,
            Kind::Entry(Loc::Slot(k)) if k >= self.front.past() => home >= crate::short::PLACES || held.is_some_and(|h| h != home),
            Kind::Entry(_) => false,
            _ => held.is_some_and(|h| h != home),
        };
        if !had {
            return v;
        }
        let new = self.weave.s.raw(Kind::Op(OpCode::Copy), vec![v], size, addr, self.weave.here as u32);
        self.weave.s.variables.extend([v, new]);
        new
    }

    /// Whether a register for arguments is only pushed for the room it takes. An argument is pushed
    /// with those before it, which gives each its place; room is made with the last ones.
    fn makes_room(&self, v: Id, addr: u32) -> bool {
        let Kind::Entry(Loc::Reg(r)) = self.weave.s.node(v).kind else { return false };
        let word = self.image.u32(addr).filter(|w| w >> 16 == 0xe92d).map(|w| w & 0xffff);
        let half = || self.image.read(addr, 2).filter(|b| b[1] & 0xfe == 0xb4).map(|b| u32::from(b[0]));
        let Some(k) = self.front.ints.iter().position(|i| i.0 == r) else { return false };
        // Or its place gets something else before anyone could have looked at it.
        word.is_some_and(|w| self.written_over(addr, 4 * k as u32) || self.four_for_room(addr, w)) || word.or_else(half).is_some_and(|list| list & 1 == 0)
    }

    /// Whether all four registers for arguments are pushed for room, along with those that are kept:
    /// that comes out even by itself, and nobody reads one of the places before the first call.
    /// A structure handed over by value looks the same, and is the same code as one of its own.
    fn four_for_room(&self, addr: u32, list: u32) -> bool {
        if list & 0xf != 0xf || list >> 4 == 0 {
            return false;
        }
        for a in (1..40).map(|k| addr + 4 * k) {
            let Some(w) = self.image.u32(a) else { return false };
            let reads = w & 0x0f1f_0000 == 0x051d_0000 || w & 0x0f1f_0090 == 0x011d_0090;
            let moves = w & 0x0fff_f000 == 0x024d_d000;
            if reads || moves {
                return false;
            }
            if w >> 25 & 7 == 5 || w & 0x0fff_ffd0 == 0x012f_ff10 {
                return true;
            }
        }
        false
    }

    /// Whether an ARM load or store leaves the address it worked out in the register that it's from:
    /// ADS does that where the source has a pointer of its own there.
    fn moves_base(&self, addr: u32) -> bool {
        let Some(w) = self.image.u32(addr) else { return false };
        let (word, half) = (w & 0x0f20_0000 == 0x0520_0000, w & 0x0f60_0090 == 0x0160_0090);
        (word || half) && w >> 16 & 15 != 13
    }

    /// Whether ARM code puts something in a place on the stack, so far above where a push at `addr`
    /// left it, before it loads from there, calls or jumps.
    fn written_over(&self, addr: u32, place: u32) -> bool {
        let mut down = 0;
        for a in (1..24).map(|k| addr + 4 * k) {
            let Some(w) = self.image.u32(a) else { return false };
            let (what, at) = (w & 0xffff_0000, (w & 0xfff).wrapping_sub(down));
            let half = (w >> 4 & 0xf0 | w & 15).wrapping_sub(down);
            match what {
                0xe24d_0000 if w >> 12 & 15 == 13 => down += (w & 0xff).rotate_right(w >> 7 & 0x1e),
                0xe58d_0000 if at == place => return true,
                0xe1cd_0000 if w & 0xf0 == 0xb0 && half == place => return true,
                0xe59d_0000 if at == place => return false,
                0xe88d_0000 | 0xe98d_0000 => {
                    let first = if what == 0xe98d_0000 { 4 } else { 0 };
                    let places = first..first + 4 * (w & 0xffff).count_ones();
                    if places.contains(&place.wrapping_add(down)) {
                        return true;
                    }
                }
                // Any jump, and what changes the stack another way.
                _ if w >> 25 & 7 == 5 || w & 0x0fff_ffd0 == 0x012f_ff10 || w & 0x0fff_0000 == 0x092d_0000 => return false,
                _ => {}
            }
        }
        false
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
            if self.front.rooms && self.makes_room(v, addr) {
                return;
            }
            // An argument that's pushed is in a place of its own, whatever is above it.
            if self.front.rooms && matches!(self.weave.s.node(v).kind, Kind::Entry(_)) && self.image.u32(addr).is_some_and(|w| w >> 16 == 0xe92d) {
                self.pushed.insert(k);
            }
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
            if (self.front.plain || self.weave.object_at(k))
                && self.front.abi.homes
                && let Kind::Entry(Loc::Reg(r)) = from.kind
                && self.front.argument(r).is_some_and(|(n, _)| self.front.base() + self.front.abi.first + n as i32 * self.front.abi.word as i32 == k)
            {
                self.touched.entry(k).or_insert(size);
                self.spilled.insert(k, v);
                return;
            }
            if k < self.front.base() && (self.loose.contains(&addr) || from.kind == Kind::Load && self.loose.contains(&from.addr)) {
                self.loosely.insert(k);
            }
            self.stored.insert(k);
            if k < self.front.base() {
                self.homed.insert(v);
            }
            if self.pushes.as_ref().is_none_or(|p| p.all.contains(&addr)) && (!self.front.abi.short || self.moves.contains(&addr) || size > 4 && self.on_top(k))
            {
                self.fresh.insert(k, size);
            }
            self.touch(k, size, addr);
            if !self.weave.object_at(k) {
                if let Some((l, o)) = self.place(k, size) {
                    // Not what's passed on: one variable that's put in another.
                    if self.front.steady && k < self.front.base() && !self.moves.contains(&addr) {
                        let v = self.another(v, crate::short::place(k), addr);
                        self.slotted.insert(v);
                        self.weave.s.held.insert(v, crate::short::place(k));
                        return self.weave.set(l, o, v, addr);
                    }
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

    /// Whether a value is only what a call left in the second register: nobody gives back two words
    /// there but with the first, and then that's passed along right before.
    fn left_over(&self, v: Id, before: Option<Id>) -> bool {
        let gave = |v: Id| {
            let n = self.weave.s.node(self.weave.s.resolve(v));
            if let Kind::Gave(Loc::Reg(r)) = n.kind { Some((r, self.weave.s.resolve(n.ins[0]))) } else { None }
        };
        let r = self.weave.s.regs;
        matches!(gave(v), Some((a, c)) if a == r.edx && before.and_then(gave) != Some((r.eax, c)))
    }

    /// Whether a value is what calls left in a register, or nothing, on one of the ways here: nobody
    /// passes that along.
    fn unset(&self, v: Id, seen: &mut BTreeSet<Id>) -> bool {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        match n.kind {
            Kind::Undef => true,
            // Where nothing jumps to, instructions done on a condition come together: one of the ways
            // may never be taken.
            Kind::Phi if !self.joined.contains(&self.weave.s.blocks[n.block as usize].start) => self.nothing(v, seen),
            Kind::Phi => seen.insert(v) && n.ins.iter().any(|i| self.unset(*i, seen) || self.left_over(*i, None)),
            _ => false,
        }
    }

    /// Which argument is a text for `printf`, and how many whole numbers it says there are with it.
    fn formatted(&self, params: &[Param], values: &[Id], known: Option<usize>) -> Option<(usize, usize)> {
        let shared = self.front.abi.shared || !self.front.abi.floats.is_empty();
        // Where fractions go elsewhere they aren't counted here.
        let words = |s: &(u32, bool)| if shared && s.1 { 0 } else { s.0.div_ceil(self.front.abi.word) as usize };
        let ints = params.iter().filter(|a| !a.float).count();
        params.iter().zip(values).enumerate().take(self.front.ints.len()).filter(|(k, (a, _))| !a.float && known.is_none_or(|f| f == *k)).find_map(
            |(k, (_, v))| {
                let text = self.weave.s.constant(*v).and_then(|c| self.image.cstr(c as u32));
                let sizes = conversions(&text?);
                let n = if self.front.abi.apart {
                    // Among those without names a fraction goes where a whole number of its size does.
                    sizes.iter().fold(k + 1, |at, s| {
                        let words = s.0.div_ceil(self.front.abi.word) as usize;
                        at.next_multiple_of(words) + words
                    })
                } else {
                    k + 1 + sizes.iter().map(words).sum::<usize>()
                };
                (ints >= n && (known.is_some() || !sizes.is_empty())).then_some((k, n))
            },
        )
    }

    /// How much a near or far call's caller takes off the stack right after it, as this code counts it.
    fn taken_off(&self, addr: u32) -> u32 {
        let long = match self.image.read(addr, 1) {
            Some([0xe8]) => 3,
            Some([0x9a]) => 5,
            _ => return 0,
        };
        let Some(b) = self.image.from(addr + long) else { return 0 };
        let step = self.weave.s.step as u32;
        match b {
            [0x83, 0xc4, n @ 1..=0x7f, ..] => step * u32::from(*n),
            _ => step * 2 * b.iter().take_while(|x| **x == 0x59).count() as u32,
        }
    }

    /// The same with the arguments on the stack after those in registers.
    fn stacked(&self, mut out: Vec<Param>, addr: u32, depth: i32) -> Vec<Param> {
        let f = self.front;
        // Where the caller takes them off again, all of them are on the stack.
        let cleaned = self.pushes.as_ref().and_then(|p| p.cleans.get(&addr)).copied();
        if let Some(n) = cleaned {
            let k = f.past();
            return (0..n / f.abi.word).map(|n| Param { slot: k + (n * f.abi.word) as i32, size: f.abi.word, float: false, fraction: false }).collect();
        }
        let first = out.len();
        if out.len() >= f.ints.len() || f.abi.spares && out.is_empty() {
            out.extend(self.on_stack(depth));
        }
        // What was put there before ways met is one of them too: the caller takes all of them off.
        let taken = if f.abi.short { self.taken_off(addr) } else { 0 };
        let have = |l: &[Param]| l.iter().map(|p| p.size.max(f.abi.word)).sum::<u32>();
        while have(&out) < taken && out.len() < 24 {
            out.push(Param { slot: f.past() + have(&out) as i32, size: f.abi.word, float: false, fraction: false });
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

    /// Note how a register is changed, for what it says of a call that comes after.
    fn changed(&mut self, o: &Op, out: &Varnode) {
        if out.space != Space::Register {
            return;
        }
        let (Loc::Reg(r), _) = self.piece(out.offset as u32, out.size) else { return };
        let same = |v: &Varnode| v.space == Space::Const || v.space == Space::Register;
        let widens = o.ins.first().is_some_and(|v| v.space == Space::Register && self.piece(v.offset as u32, v.size).0 == Loc::Reg(r));
        self.stale[self.weave.here].remove(&r);
        // With no way to put a number in memory or compare one there but by a register, only another
        // register's value put in one says something. Some copy by adding nothing.
        let nothing =
            |v: &Varnode| v.space == Space::Const && v.offset == 0 || self.front.zero.is_some_and(|z| v.space == Space::Register && z.0 == v.offset as u32);
        let whole = |v: &&Varnode| v.space == Space::Register;
        let copies = match (o.code, &o.ins[..]) {
            (OpCode::Copy, l) if !self.front.abi.flags => l.iter().all(same),
            (OpCode::Copy, [a]) => whole(&a),
            (OpCode::Int(IntOp::Bitwise(BoolOp::Or)), [a, b]) if self.front.abi.flags => whole(&a) && whole(&b) && a == b,
            (OpCode::Int(IntOp::Add | IntOp::Bitwise(BoolOp::Or)), [a, b]) if self.front.abi.flags => {
                nothing(a) && whole(&b) && !nothing(b) || nothing(b) && whole(&a) && !nothing(a)
            }
            // Where a number can be put in memory by itself too, zero is one that's put there.
            (OpCode::Int(IntOp::Add | IntOp::Bitwise(BoolOp::Or)), [a, b]) if self.front.zero.is_some() => nothing(a) && same(b) || nothing(b) && same(a),
            _ => false,
        };
        match o.code {
            _ if copies => _ = self.plain[self.weave.here].insert(r),
            OpCode::Int(IntOp::Extension(_)) if widens => {}
            _ => _ = self.plain[self.weave.here].remove(&r),
        }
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

    /// How many bytes of a value count as the argument it is.
    fn width(&self, v: Id, depth: u32) -> u32 {
        let v = self.weave.s.resolve(v);
        let n = self.weave.s.node(v);
        let word = self.front.abi.word.min(n.size);
        // With only its low bytes put there, the rest is what was left in the register.
        if let (Kind::Op(OpCode::Piece), true) = (&n.kind, self.front.abi.vectors) {
            let low = self.weave.s.node(n.ins[1]).size;
            let high = self.weave.s.node(n.ins[0]);
            if low <= 2 && matches!(high.kind, Kind::Op(OpCode::Subpiece) | Kind::Undef) {
                return low;
            }
        }
        // With registers wider than addresses, only what shows it needs all of one is as wide.
        if self.front.abi.address < self.front.abi.word {
            return if self.eight(v, 0) { word } else { word.min(self.front.abi.address) };
        }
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

    /// How many bytes of a value count, in this register: one for whole numbers has no more than a word
    /// for a call, though a processor with wider ones may have copied it all.
    fn room(&self, v: Id, r: u32) -> u32 {
        let n = self.width(v, 0);
        if self.front.ints.iter().any(|x| whole(self.widths, *x).0 == r) { n.min(self.front.abi.word) } else { n }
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
            _ => Seen::Used(self.room(v, r)),
        }
    }

    /// The arguments of a call that has a format, by what that asks for.
    fn asked(&mut self, p: &Proto, addr: u32, depth: i32) -> Option<Vec<Param>> {
        let f = self.front;
        // Where a word has two bytes, what was pushed says how many words each takes.
        if f.abi.short {
            return None;
        }
        let k = crate::library::known(p.name.as_deref()?)?;
        let last = p.params.last().copied()?;
        let text = self.passed(&last, depth, addr);
        let at = u32::try_from(self.weave.s.constant(text)?).ok().filter(|a| self.image.mapped(*a))?;
        let word = f.abi.word.min(f.abi.address);
        let more = k.asks(&self.image.cstr(at)?, if f.abi.homes { 4 } else { word }, word)?;
        f.known_arguments(&k.takes(word).into_iter().chain(more).collect::<Vec<_>>())
    }

    /// The places on the stack after the registers that something was put in for a call.
    fn on_stack(&self, depth: i32) -> Vec<Param> {
        let f = self.front;
        let mut out = Vec::new();
        // As the callee sees it, and as this function does.
        let mut k = f.past();
        // Where every argument has its place on the stack, or is pushed, a variable is no argument.
        let whole = |k: i32| !f.stacks() && !f.abi.homes || !self.weave.object_at(k);
        let own = |k: i32| self.fresh.contains_key(&k) && whole(k) && (!f.abi.homes || !self.looked_at.contains(&k));
        while own(k - f.base() + depth) && out.len() < 24 {
            let size = self.fresh.get(&(k - f.base() + depth)).copied().unwrap_or(4).max(4);
            out.push(Param { slot: k, size, float: false, fraction: false });
            k += size.max(f.abi.word) as i32;
        }
        out
    }

    /// What registers of arguments show where the function called keeps all it isn't given one in:
    /// those put there one after another, up to the first that isn't. None are where the caller takes
    /// them off the stack again.
    fn one_after_another(&self, addr: u32) -> Vec<Seen> {
        let ints = &self.front.ints;
        if self.cleaned(addr).is_some() {
            return vec![Seen::Lost; ints.len()];
        }
        let end = self.unspoilt(addr);
        let put = |r: &Reg| self.just_put.get(&(addr, r.0)).copied();
        // One before the last that something was put in is handed on as it came.
        let last = ints[..end].iter().rposition(|r| put(r).is_some()).map_or(0, |n| n + 1);
        ints.iter().enumerate().map(|(n, r)| if n < last { Seen::Passed(put(r).unwrap_or(self.front.abi.word)) } else { Seen::Lost }).collect()
    }

    /// How many registers for arguments come before the first that's looked at after a call.
    fn unspoilt(&self, addr: u32) -> usize {
        let ints = &self.front.ints;
        (1..ints.len()).find(|n| self.kept_past.contains(&(addr, ints[*n].0))).unwrap_or(ints.len())
    }

    /// How many bytes of arguments a call takes off the stack again itself.
    fn cleaned(&self, addr: u32) -> Option<u32> {
        self.pushes.as_ref().and_then(|p| p.cleans.get(&addr)).copied()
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
            // Where a register's halves have names, the one that's put there says how wide a number is.
            if self.front.abi.halves && self.put.get(&a) == Some(&8) {
                self.wholes.insert((addr, r.0));
            }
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
            bare.nodes[s.call as usize].ins.truncate(1);
        }
        let live = bare.live();
        let own = self.protos.get(&self.weave.s.entry).map_or(0, |p| p.params.iter().filter(|a| !a.float).count());
        let calls: BTreeSet<Id> = sites.iter().map(|s| s.call).collect();
        for s in &mut sites {
            let (ints, floats) = (self.front.ints.len(), self.front.floats.len());
            let given: Vec<Id> = self.given.remove(&s.call).unwrap_or_default();
            let ints_known = self.front.abi.spares;
            // Where the function called is isn't one for it.
            let to = self.weave.s.node(s.call).ins.first().map(|t| self.weave.s.resolve(*t)).filter(|_| s.target.is_none());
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
            // What the call before gave, still in its register with nothing put in the next one, is an
            // argument only to a function that reads it.
            let left = |s: &Site| s.ints.first() == Some(&Seen::Used(1)) && !matches!(s.ints.get(1), Some(Seen::Used(_) | Seen::Passed(_)));
            let gave = given.first().is_some_and(|v| matches!(self.weave.s.node(self.weave.s.resolve(*v)).kind, Kind::Gave(_)));
            let left = self.front.rooms && s.target.is_some() && gave && left(s);
            for (k, v) in given.iter().enumerate().take(ints + floats) {
                let float = k >= ints;
                let r = if float { self.front.floats[k - ints] } else { self.front.ints[k] };
                let a = whole(self.widths, r).0;
                let v = self.weave.s.resolve(*v);
                let place = if float { &mut s.floats[k - ints] } else { &mut s.ints[k] };
                let plain = *place == Seen::Used(1);
                if *place == Seen::Kept || ints_known && !float {
                    continue;
                }
                let mut x = if to == Some(v) { Seen::Lost } else { self.holds(v, a, &mut BTreeSet::new()) };
                // Put back where it came from.
                if x == Seen::Kept && plain {
                    x = Seen::Used(self.room(v, a));
                }
                if let Seen::Used(n) = &mut x
                    && self.wholes.contains(&(self.weave.s.node(s.call).addr, r.0))
                {
                    *n = 8;
                }
                // A division leaves both its results, whichever was asked for.
                let n = self.weave.s.node(v);
                if n.kind == Kind::Op(OpCode::Subpiece) || matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Remainder(_) | IntOp::Extension(_)))) {
                    let other = |m: &crate::ssa::Node| m.addr == n.addr && matches!(m.kind, Kind::Op(OpCode::Int(IntOp::Divide(_) | IntOp::Multiply)));
                    if !live[v as usize] && self.weave.s.nodes.iter().enumerate().any(|(k, m)| live.get(k) == Some(&true) && other(m)) {
                        x = Seen::Lost;
                    }
                }
                if let Seen::Used(n) = x {
                    // Nobody works out a place on the stack for later.
                    let alone = if self.front.abi.flags {
                        !used.contains(&v) && !self.busy(&calls, v)
                    } else {
                        !used.contains(&v) && (!live[v as usize] || only_tested(&bare, &live, v) && !answers(&self.weave.s, v))
                            || !float && matches!(self.weave.s.node(v).kind, Kind::Stack(_))
                    };
                    x = if alone || plain && !float { Seen::Passed(n) } else { Seen::Used(n) };
                }
                let place = if float { &mut s.floats[k - ints] } else { &mut s.ints[k] };
                *place = x;
            }
            if left && !matches!(s.ints.get(1), Some(Seen::Passed(_))) {
                s.ints[0] = Seen::Lost;
            }
            // One this function takes and doesn't look at, though it looks at a later one, was handed on.
            for (k, v) in given.iter().enumerate().take(ints.min(own.saturating_sub(1))) {
                let v = self.weave.s.resolve(*v);
                let mine = matches!(self.weave.s.node(v).kind, Kind::Entry(_)) && live.get(v as usize) != Some(&true);
                if self.front.abi.apart && mine && s.ints[k] == Seen::Kept {
                    s.ints[k] = Seen::Passed(self.front.abi.address);
                }
            }
            // One that's only a variable's own register comes after those that are arguments.
            let read = |k: &usize| self.front.numbers && s.spent[*k];
            for k in (0..ints).rev().skip_while(|k| !matches!(s.ints[*k], Seen::Passed(_))).take_while(read).collect::<Vec<_>>() {
                if let Seen::Passed(n) = s.ints[k] {
                    s.ints[k] = Seen::Used(n);
                }
            }
            if s.target.is_none() && self.front.abi.flags {
                // A call through a pointer may hand on what came in, where it came in: on ARM the
                // pointer is in the first register that nothing's in, and what's there and never
                // looked at is there for this, with those after it.
                let first =
                    given.iter().take(ints).position(|v| to == Some(self.weave.s.resolve(*v))).filter(|_| self.front.abi.name == "arm64" || self.front.rooms);
                // In none of those, but `ip`, there was something in each.
                let by = self.image.u32(self.weave.s.node(s.call).addr);
                let first = first.or_else(|| by.filter(|w| self.front.rooms && w & 0x0fff_ffff == 0x012f_ff1c).map(|_| ints));
                let next = s.ints.iter().rposition(|x| matches!(x, Seen::Passed(_) | Seen::Used(_))).map_or(0, |k| k + 1);
                let end = first.or_else(|| Some(own).filter(|n| next < *n && self.front.ints.get(next).is_some_and(|r| self.unread.contains(&r.0))));
                for x in s.ints.iter_mut().take(end.unwrap_or(0)).filter(|x| **x == Seen::Kept) {
                    *x = Seen::Passed(self.front.abi.word);
                }
            }
            if self.front.abi.name.starts_with("powerpc") {
                // Nobody hands on several as they came and puts another in after them: that's a
                // register for something else, which compilers take from the last on.
                let mut came = 0;
                for (k, x) in s.ints.iter_mut().enumerate() {
                    came += usize::from(*x == Seen::Kept && k >= own);
                    if came > 1 || k >= 4 && matches!(x, Seen::Used(_)) {
                        *x = Seen::Lost;
                    }
                }
            }
            if self.front.abi.flags {
                // With every register before it there for the call, one that's used elsewhere is too.
                for k in 0..ints {
                    match s.ints[k] {
                        Seen::Used(n) => s.ints[k] = Seen::Passed(n),
                        Seen::Lost => break,
                        Seen::Kept if k >= own => break,
                        _ => {}
                    }
                }
            }
            if s.open {
                let (mut a, mut b) = agreed(&[&*s], self.front.abi.shared, true, self.front.abi.whole);
                // A number left where that is said, with nothing in the registers, says nothing.
                if s.reals.is_some_and(|n| s.floats.iter().take(n).any(|x| !matches!(x, Seen::Passed(_) | Seen::Used(_)))) {
                    s.reals = None;
                    if let Kind::Call(c) = &mut self.weave.s.nodes[s.call as usize].kind {
                        c.proto.varargs = false;
                    }
                }
                if let Some(n) = s.reals {
                    b = (0..n).map(|k| Param { slot: k as i32, size: 8, float: true, fraction: true }).collect();
                }
                while a.len() < s.least.min(ints) {
                    a.push(Param { slot: a.len() as i32, size: self.front.abi.word, float: false, fraction: false });
                }
                // Something put on the stack for it has every register's arguments before it.
                if self.front.abi.homes && !s.stack.is_empty() {
                    while a.len() < ints {
                        a.push(Param { slot: a.len() as i32, size: self.front.abi.word, float: false, fraction: false });
                    }
                }
                let full = a.len() >= ints || self.front.abi.spares && a.is_empty();
                let mut params = Vec::new();
                let mut ins = vec![self.weave.s.node(s.call).ins[0]];
                for p in a.iter().chain(&b) {
                    let k = p.slot as usize + if p.float { ints } else { 0 };
                    let size = if p.size == 0 { self.front.abi.address } else { p.size };
                    params.push(Param { slot: self.front.slot(p.slot as usize, p.float), size, float: p.float, fraction: p.float });
                    let v = given[k];
                    ins.push(self.weave.s.piece_of(v, 0, size.min(self.weave.s.node(v).size), s.call));
                }
                if full {
                    for (k, p) in s.stack.iter().enumerate() {
                        params.push(*p);
                        ins.push(given[ints + floats + k]);
                    }
                }
                let known = if let Kind::Call(c) = &self.weave.s.node(s.call).kind { c.proto.format } else { None };
                if self.front.abi.variadic.is_none() && (self.front.abi.flags || self.front.abi.apart) {
                    s.format = known;
                    if let Some((k, n)) = self.formatted(&params, &ins[1..], known) {
                        s.format = Some(k);
                        let mut seen = 0;
                        let stays: Vec<bool> = params
                            .iter()
                            .map(|a| {
                                seen += usize::from(!a.float);
                                a.float || seen <= n
                            })
                            .collect();
                        let mut stay = stays.iter();
                        params.retain(|_| *stay.next().unwrap_or(&true));
                        let mut stay = [true].iter().chain(&stays);
                        ins.retain(|_| *stay.next().unwrap_or(&true));
                    }
                }
                let n = &mut self.weave.s.nodes[s.call as usize];
                n.ins = ins;
                if let Kind::Call(c) = &mut n.kind {
                    c.proto.params = params;
                    c.proto.varargs |= s.format.is_some();
                    c.proto.format = s.format;
                }
            }
        }
        self.sites = sites;
    }

    /// Whether anything but calls uses a value, or what it's the wider form of, if only for flags.
    fn busy(&self, calls: &BTreeSet<Id>, v: Id) -> bool {
        let s = &self.weave.s;
        let n = s.node(v);
        let low = if let Kind::Op(OpCode::Int(IntOp::Extension(_))) = n.kind { s.resolve(n.ins[0]) } else { v };
        // Setting flags by it is no use of it.
        let flags = |n: &Node| n.size == 1 && n.ins.get(1).is_none_or(|b| s.constant(*b) == Some(0));
        let uses = |k: Id, n: &Node| k != v && n.kind != Kind::Phi && !flags(n) && n.ins.iter().any(|i| [v, low].contains(&s.resolve(*i)));
        // Or it says where a jump goes.
        let goes = |to: &(u32, Id, usize)| s.resolve(to.1) == v || s.node(to.1).ins.iter().any(|i| s.resolve(*i) == v);
        self.jumps.iter().any(goes) || s.nodes.iter().enumerate().any(|(k, n)| s.moved[k] == k as Id && !calls.contains(&(k as Id)) && uses(k as Id, n))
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
        let k = a.slot - f.base() + depth;
        let at = self.weave.put(Kind::Stack(k), Vec::new(), f.abi.word, addr);
        // Passing it isn't the function's own look at it.
        let looked = self.looked_at.contains(&k);
        let v = self.load(at, a.size, addr);
        if !looked {
            self.looked_at.remove(&k);
        }
        v
    }

    /// Leave in the flags how two numbers compare: less is a subtraction that borrowed, also between
    /// those that have a sign.
    fn compared(&mut self, op: OpCode, ins: Vec<Id>, addr: u32) {
        let same = if matches!(op, OpCode::Float(_)) { OpCode::Float(FloatOp::Equal) } else { OpCode::Int(IntOp::Equal) };
        let less = self.weave.put(Kind::Op(op), ins.clone(), 1, addr);
        let same = self.weave.put(Kind::Op(same), ins, 1, addr);
        let more = self.weave.put(Kind::Op(OpCode::Bool(BoolOp::Negate)), vec![less], 1, addr);
        let never = self.weave.put(Kind::Const(0), Vec::new(), 1, addr);
        for (r, v) in self.front.signs.iter().flatten().copied().zip([less, same, more, never]) {
            self.write_register(r.0, v, addr);
        }
        self.put.clear();
        self.fresh.clear();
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
        // Those of a size the processor has registers for are in them.
        let own = |size: u32| fraction && !f.whole_fraction(size);
        let compared = matches!(does.op, OpCode::Float(o) if compares(o) || o == FloatOp::Truncate);
        for (k, size) in does.takes.iter().enumerate().filter(|_| !from) {
            let words = size.div_ceil(word);
            if let (true, Some(r)) = (own(*size) && does.op != OpCode::Float(FloatOp::IntToFloat), f.floats.get(k)) {
                let w = r.1.max(whole(self.widths, *r).1).max(*size);
                ins.push(self.register(if f.big { r.0 + w - size } else { r.0 }, *size, addr));
                n += words;
                continue;
            }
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
        if does.by != 0 {
            ins.push(self.weave.put(Kind::Const(u64::from(does.by)), Vec::new(), does.gives.max(word), addr));
        }
        if does.flags {
            return self.compared(does.op, ins, addr);
        }
        if does.unsigned && does.takes[0] == 4 && does.op == OpCode::Float(FloatOp::IntToFloat) {
            ins = ins.into_iter().map(|i| self.weave.put(Kind::Op(OpCode::Int(IntOp::Extension(IntSign::Unsigned))), vec![i], 8, addr)).collect();
        }
        let second = does.also.map(|o| self.weave.put(Kind::Op(o), ins.clone(), does.gives, addr));
        let truth = matches!(does.op, OpCode::Float(o) if compares(o) || o == FloatOp::IsNaN);
        let size = match (truth, does.order) {
            (true, true) if does.whole => 4,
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
        if let (true, Some(r)) = (own(does.gives) && !compared, f.float) {
            let v = if self.weave.s.node(v).size > does.gives { self.weave.part(v, 0, does.gives, addr) } else { v };
            let w = r.1.max(whole(self.widths, r).1).max(does.gives);
            self.write_register(if f.big { r.0 + w - does.gives } else { r.0 }, v, addr);
            self.put.clear();
            self.fresh.clear();
            return;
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

    /// A condition made of several flags that each come from the ways here, worked out on each way instead:
    /// there they're one comparison's.
    fn on_each_way(&mut self, cond: Id, addr: u32) -> Id {
        let here = self.weave.here;
        let preds = self.weave.s.blocks[here].preds.clone();
        // What it's made of, each after what it needs.
        let (mut parts, mut flags, mut todo) = (Vec::new(), BTreeSet::new(), vec![cond]);
        while let Some(i) = todo.pop() {
            let i = self.weave.s.resolve(i);
            let n = self.weave.s.node(i);
            match n.kind {
                Kind::Phi if n.block as usize == here && n.size == 1 && n.ins.len() == preds.len() => _ = flags.insert(i),
                Kind::Const(_) => {}
                Kind::Op(_) if n.size == 1 && parts.len() < 12 => {
                    parts.retain(|p| *p != i);
                    parts.push(i);
                    todo.extend(&n.ins);
                }
                _ => return cond,
            }
        }
        if here == 0 || flags.len() < 2 || preds.iter().any(|p| !self.weave.filled[*p]) {
            return cond;
        }
        let mut ways = Vec::new();
        for (k, p) in preds.iter().enumerate() {
            self.weave.here = *p;
            let mut is: BTreeMap<Id, Id> = flags.iter().map(|f| (*f, self.weave.s.node(*f).ins[k])).collect();
            for part in parts.iter().rev() {
                let n = self.weave.s.node(*part).clone();
                let ins = n.ins.iter().map(|i| self.weave.s.resolve(*i)).map(|i| is.get(&i).copied().unwrap_or(i)).collect();
                let new = self.weave.put(n.kind, ins, n.size, addr);
                is.insert(*part, new);
            }
            ways.push(is.get(&self.weave.s.resolve(cond)).copied().unwrap_or(cond));
        }
        self.weave.here = here;
        let phi = self.weave.s.raw(Kind::Phi, ways, 1, addr, here as u32);
        self.weave.s.blocks[here].phis.push(phi);
        phi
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
        let (mut site, mut open) = (None, proto.open);
        // A call that leaves the stack uneven is of one that was seen not to mind.
        if let Target::Direct(t) = target
            && !tail
            && depth.rem_euclid(16) != 0
            && self.known.contains_key(&t)
        {
            self.relied.insert(t);
        }
        let library = proto.name.is_some();
        // How many registers for fractions a call of one that takes any number of arguments says it has.
        let mut reals = None;
        if let Some(r) = f.variadic.filter(|r| self.widths.contains_key(&whole(self.widths, *r).0)) {
            let n = self.register(r.0, 4, addr);
            reals = self.weave.s.constant(n).filter(|n| *n <= 8).map(|n| n as usize);
        }
        let mut least = 0;
        if library && proto.varargs {
            match self.asked(&proto, addr, depth) {
                Some(l) => (proto.params, open) = (l, false),
                None => (open, least) = (true, proto.params.len()),
            }
        } else if open {
            proto.varargs = reals.is_some();
        }
        if !library || open {
            let ((ints, mut given), (floats, more)) = (self.seen(&f.ints, addr), self.seen(&f.floats, addr));
            // Where registers have places on the stack too, what's past those is there for a call.
            // And what was put at the end of the stack, where nobody looks at it, is for this call: then
            // every register has its argument, also one that's still where it came in.
            let end = f.past() - f.base() + depth;
            let put = f.rooms && self.fresh.contains_key(&end) && !self.looked_at.contains(&end) && !self.weave.object_at(end);
            let some = if f.abi.homes || put { Seen::Kept } else { Seen::Used(0) };
            let full = f.ints.iter().zip(&given).all(|(r, v)| self.holds(*v, whole(self.widths, *r).0, &mut BTreeSet::new()) >= some);
            given.extend(more);
            let ints = if f.abi.spares { self.one_after_another(addr) } else { ints };
            let full = if f.abi.spares { !ints.contains(&Seen::Lost) || ints.iter().all(|x| *x == Seen::Lost) } else { full };
            let any = std::mem::take(&mut self.varied) || self.cleaned(addr).is_some();
            proto.varargs |= any;
            let stack = match full {
                true if f.ints.is_empty() || f.abi.spares => self.stacked(Vec::new(), addr, depth),
                true => self.on_stack(depth),
                false => Vec::new(),
            };
            if open {
                for a in &stack {
                    given.push(self.passed(a, depth, addr));
                }
            }
            let to = if let Target::Direct(t) = target { Some(t) } else { None };
            let spent = f.ints.iter().map(|r| f.abi.apart && self.spent.contains(&r.0)).collect();
            site = Some((
                Site {
                    target: to,
                    call: 0,
                    ints,
                    floats,
                    stack,
                    least,
                    most: self.unspoilt(addr),
                    nothing: given.iter().take(f.ints.len()).position(|v| self.nothing(*v, &mut BTreeSet::new())).unwrap_or(f.ints.len()),
                    reals,
                    format: None,
                    cleaned: any,
                    spent,
                    open,
                },
                given,
            ));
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
        if let Some((_, given)) = site.as_ref().filter(|_| open) {
            ins.extend(given);
        } else {
            for a in proto.params.clone() {
                ins.push(self.passed(&a, depth, addr));
            }
        }
        // What nothing was put in isn't passed, nor what would come after it, whatever others pass
        // or the function called hands on.
        if (f.abi.flags || f.abi.spares || f.abi.apart) && !open && proto.name.is_none() && target != Target::Direct(self.weave.s.entry) {
            let mut ended = [false; 2];
            let passed: Vec<(Param, Id)> = proto.params.iter().copied().zip(ins.split_off(1)).collect();
            let mut before = None;
            let mut stays = |(a, v): &(Param, Id)| {
                // One a call before this left as it was is a variable's, not what came in.
                let old = |(n, r): (usize, &Reg)| f.slot(n, false) == a.slot && self.stale[self.weave.here].contains_key(&whole(self.widths, *r).0);
                let mine = matches!(self.weave.s.node(self.weave.s.resolve(*v)).kind, Kind::Entry(_));
                let unset = || mine && f.ints.iter().enumerate().any(old) || self.left_over(*v, before) || self.unset(*v, &mut BTreeSet::new());
                ended[usize::from(a.float)] |= self.nothing(*v, &mut BTreeSet::new()) || f.rooms && unset();
                before = Some(*v);
                !ended[usize::from(a.float)]
            };
            let (params, values): (Vec<Param>, Vec<Id>) = passed.into_iter().filter(&mut stays).unzip();
            proto.params = params;
            ins.extend(values);
        }
        let passed = match &site {
            Some((s, _)) if open => s.ints.iter().filter(|x| matches!(x, Seen::Passed(_))).count(),
            _ => proto.params.iter().filter(|p| !p.float && p.slot >= ARGUMENTS).count(),
        };
        let id = self.weave.effect(Kind::Call(Box::new(Callee { target, proto, slot: None, helper: None })), ins, word, addr);
        let r = self.weave.s.regs;
        let spared = |a: u32| f.abi.spares && a != r.eax && f.argument(a).is_some_and(|(n, float)| !float && n >= passed);
        let changed = match target {
            Target::Direct(t) => self.changes.and_then(|c| c.get(&t)),
            _ => None,
        };
        if let Some((mut s, given)) = site {
            s.call = id;
            self.sites.push(s);
            self.given.insert(id, given);
        }
        let same = |a: u32, n: u32| changed.is_some_and(|c| c.range(a..a + n).next().is_none());
        for (a, n) in self.widths.iter().filter(|(a, _)| f.lost(**a)) {
            self.plain[self.weave.here].remove(a);
            if let Target::Direct(t) = target
                && same(*a, *n)
            {
                self.stale[self.weave.here].insert(*a, t);
            }
        }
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

    /// Where an argument's register is looked at by itself too, what's put in its place on the stack
    /// is a variable's. What's read there though nothing was put there is anything.
    fn put_home(&mut self) {
        let homes = self.front.base() + self.front.abi.first..self.front.past();
        for n in &mut self.weave.s.nodes {
            if matches!(n.kind, Kind::Entry(Loc::Slot(k)) if homes.contains(&k) && !self.spilled.contains_key(&k)) {
                n.kind = Kind::Const(0);
            }
        }
        let live = self.weave.s.live();
        for (k, v) in std::mem::take(&mut self.spilled) {
            let s = &self.weave.s;
            let v = s.resolve(v);
            let read = (0..s.nodes.len()).any(|u| live[u] && s.resolve(u as Id) == u as Id && s.nodes[u].ins.iter().any(|i| s.resolve(*i) == v));
            if read && self.weave.s.objects.iter().any(|o| o.0 == k) {
                let s = &mut self.weave.s;
                let (addr, size) = (s.entry, s.node(v).size);
                let at = s.raw(Kind::Stack(k), Vec::new(), size, addr, 0);
                let put = s.raw(Kind::Store, vec![at, v], size, addr, 0);
                (s.nodes[at as usize].at, s.nodes[put as usize].at) = (0, 0);
                s.blocks[0].effects.insert(0, put);
            }
        }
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
        // What the C library is told to fill or read is one thing, as far as it's told.
        for (_, n) in s.nodes.iter().enumerate().filter(|(id, _)| self.front.abi.apart && live[*id]) {
            let Kind::Call(c) = &n.kind else { continue };
            if let (Some("memcpy" | "memmove" | "memset" | "memcmp"), Some(size)) = (c.proto.name.as_deref(), n.ins.get(3).and_then(|i| s.constant(*i))) {
                for i in &n.ins[1..3] {
                    if let Kind::Stack(o) = s.node(*i).kind {
                        let end = o + size.min(1 << 16) as i32;
                        list.retain(|k| *k <= o || *k >= end);
                        runs.entry(o).and_modify(|e| *e = end.max(*e)).or_insert(end);
                    }
                }
            }
        }
        // An object with a virtual base goes on to where that is, and as far as it does.
        if self.front.abi.vectors && self.front.abi.homes {
            for (k, end) in crate::shared::copied(s) {
                list.retain(|x| *x <= k || *x >= end);
                runs.retain(|x, _| *x <= k || *x >= end);
                runs.entry(k).and_modify(|e| *e = end.max(*e)).or_insert(end);
            }
            for (k, b) in crate::shared::bases(s, self.image, &list) {
                list.retain(|x| *x <= k || *x > b);
                runs.retain(|x, _| *x <= k || *x > b);
            }
        }
        // And what a function is given the address of, as far as it goes into that.
        for (_, n) in s.nodes.iter().enumerate().filter(|(id, _)| live[*id]) {
            let Kind::Call(c) = &n.kind else { continue };
            let Target::Direct(to) = c.target else { continue };
            let Some(known) = self.protos.get(&to).map(|p| &p.reach).filter(|r| !r.is_empty()) else { continue };
            for (i, a) in n.ins[1..].iter().zip(&c.proto.params) {
                if let (Kind::Stack(o), Some(r)) = (&s.node(*i).kind, known.get(&a.slot)) {
                    let end = o + r;
                    list.retain(|k| *k <= *o || *k >= end);
                    runs.retain(|k, _| *k <= *o || *k >= end);
                    runs.entry(*o).and_modify(|e| *e = end.max(*e)).or_insert(end);
                }
            }
        }
        // So is an array of objects that's made or unmade by a call.
        for (_, n) in s.nodes.iter().enumerate().filter(|(id, _)| self.front.rooms && live[*id]) {
            let Some(w) = walks(s, n) else { continue };
            let other = |(id, m): (usize, &Node)| live[id] && walks(s, m).is_none() && m.ins.iter().any(|i| s.node(*i).kind == Kind::Stack(w.past));
            if !s.nodes.iter().enumerate().any(other) {
                list.remove(&w.past);
            }
            list.retain(|k| *k <= w.low || *k >= w.high);
            list.insert(w.low);
            runs.entry(w.low).and_modify(|e| *e = w.high.max(*e)).or_insert(w.high);
        }
        list.extend(crate::induction::arrays(s).into_iter().filter(|k| self.touched.contains_key(k) && !runs.iter().any(|(a, b)| a < k && k < b)));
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
            // Through ways that only bring it to the comparison, too.
            let only = |o: i32| {
                let (mut some, mut todo, mut seen) = (false, vec![], BTreeSet::new());
                let uses = |x: &dyn Fn(Id) -> bool| -> Vec<Id> {
                    (0..s.nodes.len() as Id).filter(|k| live[*k as usize] && s.node(*k).ins.iter().any(|i| x(s.resolve(*i)))).collect()
                };
                todo.extend(uses(&|i| s.node(i).kind == Kind::Stack(o)));
                while let Some(u) = todo.pop() {
                    if !seen.insert(u) {
                        continue;
                    }
                    if s.node(u).kind == Kind::Phi {
                        todo.extend(uses(&|i| i == u));
                    } else if compares(s.node(u)) {
                        some = true;
                    } else {
                        return false;
                    }
                }
                some || self.front.abi.pushes > 0
            };
            list.iter().copied().filter(|o| list.range(..*o).next().is_some() && !runs.contains_key(o) && only(*o)).collect()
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
                // An argument may be a number of two words.
                let word = self.front.abi.word;
                let mut end =
                    if *k < top { top } else { k + self.touched.get(k).map_or(word, |n| if self.front.abi.homes { word.max(*n) } else { word }) as i32 };
                end = self.saves.range(k + 1..).next().map_or(end, |s| end.min(*s));
                end = self.pushed.range(k + 1..).next().map_or(end, |s| end.min(*s));
                end = list.get(n + 1).map_or(end, |next| end.min(*next));
                end = ends.range(k + 1..).next().map_or(end, |e| end.min(*e));
                // Where optimized code pushes, a place above one that's looked at by its address is
                // part of it: registers that didn't fit are kept below.
                // With many registers to keep values in, nothing else would be there at all.
                // ADS keeps few there, and what it's told of by address may be changed by a call.
                let many = self.front.abi.flags && (!self.front.abi.pools || self.front.rooms);
                if self.front.plain || self.front.abi.pushes == 0 && !many {
                    end = self.stored.range(k + 1..end.max(k + 1)).find(|k| self.looked_at.contains(k)).map_or(end, |own| *own);
                }
                // As far as the last thing wider than a number in it goes.
                let wide = large.range(k + 1..=k + 16).next().copied().unwrap_or(k + 1);
                // Room for variables there is so many times eight bytes, and saved registers are above.
                let eights = k + (end - k) / 8 * 8;
                if self.front.abi.name.starts_with("powerpc-")
                    && k % 8 == 0
                    && list.get(n + 1).is_none_or(|next| *next != end)
                    && eights > *k
                    && !self.touched.range(eights..end).any(|_| true)
                {
                    end = eights;
                }
                end = filled.filter(|f| k < f && *f < end && !self.touched.range(f..&end).any(|_| true)).unwrap_or(end);
                end = end.max(wide).max(runs.get(k).copied().unwrap_or(end));
                // The frame is a multiple of sixteen bytes: the last eight may only be there for that,
                // which what's put in the eight before them shows.
                let spare = self.front.abi.vectors && self.front.abi.homes && *k < top && list.get(n + 1).is_none_or(|x| *x >= top);
                let half = end - 8;
                let put = |from: i32, to: i32| self.touched.iter().any(|(a, n)| *a < to && a + *n as i32 > from);
                if spare && (half - k) % 16 == 0 && half > *k && put(half - 8, half) && !put(half, end) {
                    end = half;
                }
                (*k, end)
            })
            .collect()
    }
}

/// An array on the stack a call goes through, from its first object or from its last.
pub struct Walk {
    pub low: i32,
    pub high: i32,
    /// Where it stops, which is no place of the array's.
    pub past: i32,
}

/// Whether a call is told where to start and stop, how far each object is from the one before it, and
/// what to do with each: how C++ makes and unmakes arrays of objects.
pub fn walks(s: &Ssa, n: &Node) -> Option<Walk> {
    let (Kind::Call(_), [_, from, to, step, with]) = (&n.kind, &n.ins[..]) else { return None };
    let (Kind::Stack(from), Kind::Stack(past)) = (&s.node(*from).kind, &s.node(*to).kind) else { return None };
    let step = s.constant(*step)? as u32 as i32;
    let far = past - from;
    if step == 0 || far % step != 0 || !(1..4096).contains(&(far / step)) || s.constant(*with)? < 0x1000 {
        return None;
    }
    let (low, high) = if step > 0 { (*from, *past) } else { (past - step, from - step) };
    Some(Walk { low, high, past: *past })
}

/// A variable nothing was put in has whatever its register had. Where that register is one the function
/// saves for its caller and it's only stored, as with a structure copied whole, or handed on, that's what was
/// written.
fn never_set(s: &mut Ssa, image: &Image) {
    // One that's set on some ways only is a variable already.
    let none = s.raw(Kind::Undef, Vec::new(), 4, s.entry, 0);
    for k in 0..s.nodes.len() {
        if s.nodes[k].kind == Kind::Phi {
            let empty: Vec<bool> = s.nodes[k].ins.iter().map(|i| s.node(*i).kind == Kind::Unset).collect();
            s.nodes[k].ins.iter_mut().zip(empty).filter(|x| x.1).for_each(|x| *x.0 = none);
        }
    }
    let live = s.live();
    let start = s.entry & !3;
    let saves = (0..8).filter_map(|k| image.u32(start + 4 * k)).filter(|w| w >> 16 == 0xe92d).fold(0, |all, w| all | w);
    for k in 0..s.nodes.len() {
        let nobodys = match s.nodes[k].kind {
            // From r4 to r11, or `ip`, which nobody passes anything in.
            Kind::Entry(Loc::Reg(r)) => (0x30..=0x4c).contains(&r) && saves >> ((r - 0x20) / 4) & 1 != 0 || r == 0x50,
            Kind::Undef => true,
            _ => false,
        };
        if !live[k] || s.nodes[k].size > 4 || !nobodys {
            continue;
        }
        // Stored, given to a call, or part of what is.
        let part = |k: &Kind| matches!(k, Kind::Op(OpCode::Piece | OpCode::Subpiece | OpCode::Int(IntOp::Bitwise(_))));
        let on = |n: &Node, at: usize| n.kind == Kind::Store && at == 1 || matches!(n.kind, Kind::Call(_)) && at > 0 || part(&n.kind);
        let stored = |n: &Node| n.ins.iter().enumerate().all(|(at, i)| s.resolve(*i) as usize != k || on(n, at));
        let ends = s.blocks.iter().any(|b| match b.end {
            End::If { cond, .. } => s.resolve(cond) as usize == k,
            End::Switch { value, .. } => s.resolve(value) as usize == k,
            End::Return { eax, edx, st0 } => [eax, edx, st0].iter().any(|i| s.resolve(*i) as usize == k),
            _ => false,
        });
        if !ends && s.nodes.iter().enumerate().all(|(j, n)| !live[j] || stored(n)) {
            s.nodes[k].kind = Kind::Unset;
        }
    }
}

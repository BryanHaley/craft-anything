//! Where functions start and end in linked code that has no names left. The same for every
//! processor: a function's own jumps say how far it goes; what it calls, and what it jumps to past
//! other code, are more functions; and what's left between them is filling, data or a function that
//! only a pointer leads to.

use crate::any::NEVER;
use crate::field::Order;
use crate::flow::{Code, Go};
use crate::front::Front;
use crate::image::Image;
use crate::pcode::{BoolOp, IntOp, Lifter, Op, OpCode, Space, Varnode, evaluate};
use crate::program::{Function, Program};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// What fills the room between functions, beside zeros and what x86 has: an instruction that does
/// nothing.
const NOTHING: &[(&str, u64)] = &[
    ("powerpc", 0x6000_0000),
    ("powerpc64", 0x6000_0000),
    ("arm64", 0xd503_201f),
    ("arm", 0xe1a0_0000),
    ("arm", 0xe320_f000),
    ("thumb", 0x46c0),
    ("thumb", 0xbf00),
    ("sh", 0x0009),
    ("shel", 0x0009),
];

/// What reading one function told.
#[derive(Debug, Clone, Default)]
struct Body {
    /// Past the last of its own code.
    end: u32,
    calls: Vec<u32>,
    /// Where it jumps out of itself.
    away: Vec<u32>,
    /// Data among the code that it uses, and how many bytes of it for sure.
    data: Vec<(u32, u32)>,
    /// Addresses of code it keeps or hands on.
    points: Vec<u32>,
    /// It jumps to places that couldn't be worked out: what follows may be its own.
    open: bool,
    /// Whether it ever goes back, or on to something else.
    comes: bool,
    /// Its last instruction is a call that never comes back: a compiler may leave some more after it.
    cut: bool,
}

pub struct Finder<'a> {
    lifter: &'a Lifter,
    front: Option<Front>,
    program: Program,
    /// What's outside, by the address of its stub.
    stubs: &'a BTreeMap<u32, String>,
    /// Bits of an address that aren't part of it.
    mask: u32,
    x86: bool,
    /// Where functions start, and where they end if a table says.
    starts: BTreeMap<u32, u32>,
    bodies: BTreeMap<u32, Body>,
    /// Bytes that turned out not to be code.
    data: BTreeMap<u32, u32>,
    /// What was read from each start up to each limit.
    seen: RefCell<HashMap<(u32, u32), Option<Body>>>,
}

impl<'a> Finder<'a> {
    pub fn new(image: &Image, front: Option<Front>, lifter: &'a Lifter, stubs: &'a BTreeMap<u32, String>, starts: BTreeMap<u32, u32>) -> Self {
        let name = lifter.processor.name;
        let never = stubs.iter().filter(|n| NEVER.contains(&n.1.trim_matches('_'))).map(|n| *n.0).collect();
        let program = Program { image: image.clone(), wide: lifter.processor.word == 8, plain: true, never, ..Program::default() };
        let mask = if name == "arm" || name == "thumb" { !1 } else { !0 };
        Self { lifter, front, program, stubs, mask, x86: name.starts_with('x'), starts, bodies: BTreeMap::new(), data: BTreeMap::new(), seen: RefCell::default() }
    }

    /// Every function's start and end.
    pub fn find(mut self) -> BTreeMap<u32, u32> {
        self.starts.retain(|a, _| self.program.image.section(*a).is_some_and(|s| s.code && !of_linker(&s.name)));
        // Each round finds at least one more, and there are only so many places.
        for _ in 0..100_000 {
            self.follow();
            if !self.jumped_to() && !self.between() && !self.pointed_at() {
                break;
            }
        }
        self.bodies.iter().map(|(a, b)| (*a, self.starts.get(a).copied().filter(|e| *e > *a).unwrap_or(b.end))).filter(|(a, e)| e > a).collect()
    }

    /// Where a function has to end at the latest.
    fn limit(&self, a: u32) -> u32 {
        let end = self.program.image.section(a).map_or(a, |s| s.va + s.raw);
        let next = self.starts.range(a + 1..).next().map_or(end, |n| *n.0);
        let stub = self.stubs.range(a + 1..).next().map_or(end, |n| *n.0);
        end.min(next).min(stub)
    }

    /// The function an address is inside, and not at the start of.
    fn inside(&self, a: u32) -> Option<u32> {
        let (at, b) = self.bodies.range(..a).next_back()?;
        let end = if b.open { self.after_open(b.end, a + 1) } else { b.end };
        (a < end).then_some(*at)
    }

    fn starts_here(&mut self, a: u32, why: &str, by: u32) -> bool {
        let made = self.program.image.section(a).is_none_or(|s| !s.code || of_linker(&s.name));
        if self.starts.contains_key(&a) || self.stubs.contains_key(&a) || made {
            return false;
        }
        if std::env::var_os("SAY").is_some() {
            eprintln!("start {a:08x} {why} {by:08x} in {:08x}", self.bodies.range(..a).next_back().map_or(0, |b| *b.0));
        }
        self.starts.insert(a, 0);
        // Whatever was read past it has to be read again.
        if let Some(b) = self.bodies.range(..a).next_back().map(|b| *b.0) {
            self.bodies.remove(&b);
        }
        true
    }

    /// Read every function there is a start for, and those they call.
    fn follow(&mut self) {
        while let Some(a) = self.starts.keys().copied().find(|a| !self.bodies.contains_key(a)) {
            let mut todo = vec![a];
            while let Some(a) = todo.pop() {
                if self.bodies.contains_key(&a) {
                    continue;
                }
                let end = self.limit(a);
                let mut body = self.read(a, end).unwrap_or(Body { end: a, comes: true, ..Body::default() });
                if let Some(e) = self.starts.get(&a).copied().filter(|e| *e > a) {
                    (body.end, body.open) = (e, false);
                }
                if body.open && std::env::var_os("SAY").is_some() {
                    eprintln!("open {a:08x}..{:08x} limit {end:08x}", body.end);
                }
                let new = !body.comes && body.end > a && self.program.never.insert(a);
                if new {
                    // Those that call it end there.
                    self.seen.borrow_mut().clear();
                    self.bodies.retain(|_, b| !b.calls.contains(&a));
                }
                let calls = body.calls.clone();
                for (d, n) in &body.data {
                    let held = self.data.entry(*d).or_default();
                    *held = (*held).max(*n);
                }
                self.bodies.insert(a, body);
                for to in calls {
                    if self.starts_here(to, "called", a) {
                        todo.push(to);
                    }
                }
            }
        }
    }

    /// Functions that others go on in.
    fn jumped_to(&mut self) -> bool {
        let away: BTreeSet<u32> = self.bodies.values().flat_map(|b| b.away.iter().copied()).collect();
        let mut more = false;
        for a in away {
            if self.inside(a).is_none() {
                more |= self.starts_here(a, "jumped to", 0);
            }
        }
        more
    }

    /// Code that something has the address of.
    fn pointed_at(&mut self) -> bool {
        let mut all: BTreeSet<u32> = self.bodies.values().flat_map(|b| b.points.iter().copied()).collect();
        let n = if self.program.wide { 8 } else { 4 };
        let image = &self.program.image;
        for s in image.sections.iter().filter(|s| !s.code && s.raw >= n) {
            for a in (s.va.next_multiple_of(n)..=s.va + s.raw - n).step_by(n as usize) {
                let half = |k: u32| image.u32(a + k);
                let (low, high) = match (n, image.big) {
                    (8, false) => (half(0), half(4)),
                    (8, true) => (half(4), half(0)),
                    _ => (half(0), Some(0)),
                };
                all.extend(low.filter(|_| high == Some(0)));
            }
        }
        let mut more = false;
        for a in all {
            let at = a & self.mask;
            let new = self.program.image.is_code(at) && self.inside(at).is_none() && !self.starts.contains_key(&at) && !self.is_data(at);
            if new && self.likely(at) {
                more |= self.starts_here(at, "pointed at", 0);
            }
        }
        more
    }

    /// The first function in each stretch that nothing is known of.
    fn between(&mut self) -> bool {
        let mut found = Vec::new();
        let sections: Vec<(u32, u32)> =
            self.program.image.sections.iter().filter(|s| s.code && !of_linker(&s.name)).map(|s| (s.va, s.va + s.raw)).collect();
        for (from, to) in sections {
            let mut at = from;
            while at < to {
                if let Some((_, b)) = self.bodies.range(..=at).next_back().filter(|(a, b)| at < b.end || **a == at) {
                    let (open, cut) = (b.open, b.cut);
                    at = b.end.max(at + 1);
                    if open || cut && self.x86 {
                        at = self.after_open(at, to);
                    }
                    continue;
                }
                let end = self.bodies.range(at..).next().map_or(to, |b| *b.0).min(to);
                let end = self.stubs.range(at..).next().map_or(end, |b| end.min(*b.0));
                match self.first_code(at, end) {
                    Some(a) => {
                        found.push(a);
                        at = end;
                    }
                    None => at = end,
                }
                // A stub is what the linker made.
                if self.stubs.contains_key(&at) {
                    at += 1;
                }
            }
        }
        let mut more = false;
        for a in found {
            more |= self.starts_here(a, "between", 0);
        }
        more
    }

    /// Past what may belong to a function with a jump that isn't understood, or be left of one.
    fn after_open(&self, mut at: u32, to: u32) -> u32 {
        while at < to && !self.starts.contains_key(&at) {
            let filled = self.fills(at, to);
            if self.x86 && filled > 0 && (at + filled).is_multiple_of(16) {
                return at + filled;
            }
            at += filled.max(1);
        }
        at
    }

    /// The first place in a stretch that's likely a function.
    fn first_code(&mut self, mut at: u32, end: u32) -> Option<u32> {
        let step = if self.x86 { 1 } else { self.word() };
        at = at.next_multiple_of(step);
        while at + step <= end {
            if let Some(n) = self.data.range(..=at).next_back().map(|d| d.0 + d.1).filter(|e| *e > at) {
                at = n.next_multiple_of(step);
                continue;
            }
            let n = self.fills(at, end);
            if n > 0 {
                at += n;
                continue;
            }
            // Addresses in a row are what a jump chooses from.
            let table = |a: u32| a.is_multiple_of(4) && a + 4 <= end && self.program.image.u32(a).is_some_and(|w| self.program.image.is_code(w));
            if table(at) {
                at += 4;
                continue;
            }
            if self.likely(at) {
                return Some(at);
            }
            // Not code: it goes on at least up to where the next could start.
            let next = if self.x86 { (at + 1).next_multiple_of(16) } else { at + step };
            self.data.insert(at, next.min(end) - at);
            at = next;
        }
        None
    }

    fn is_data(&self, a: u32) -> bool {
        self.data.range(..=a).next_back().is_some_and(|d| a < d.0 + d.1)
    }

    /// The size instructions are multiples of.
    fn word(&self) -> u32 {
        match self.lifter.processor.name {
            "sh" | "shel" | "thumb" | "68000" | "68k" => 2,
            n if n.starts_with('x') => 1,
            _ => 4,
        }
    }

    /// Whether what's at an address reads as a whole function would.
    fn likely(&self, a: u32) -> bool {
        if !a.is_multiple_of(self.word()) || self.fills(a, u32::MAX) > 0 {
            return false;
        }
        let end = self.limit(a);
        self.read(a, end).is_some_and(|b| {
            let fine = |t: &u32| self.program.image.is_code(*t) || self.stubs.contains_key(t);
            b.end > a && b.calls.iter().all(fine) && b.away.iter().all(fine)
        })
    }

    /// How many bytes at an address do nothing, as those between functions.
    fn fills(&self, at: u32, end: u32) -> u32 {
        let Some(bytes) = self.program.image.from(at).filter(|_| at < end) else { return 0 };
        if self.x86 && matches!(bytes[0], 0xcc | 0x90) {
            return 1;
        }
        let n = if self.x86 { 1 } else { self.word() };
        let Some(w) = (Order { big: self.program.image.big }).get(bytes, 0, n as u8) else { return 0 };
        if w == 0 || NOTHING.contains(&(self.lifter.processor.name, w)) {
            return n;
        }
        // The mark of a place that's jumped to, and what's left to put a jump in at a function's start.
        let marks = bytes.starts_with(&[0xf3, 0x0f, 0x1e]) || at.is_multiple_of(16) && bytes.starts_with(&[0x8b, 0xff, 0x55]);
        if !self.x86 || marks {
            return 0;
        }
        let Ok((ops, n)) = self.lifter.lift(bytes.get(..32).unwrap_or(bytes), u64::from(at)) else { return 0 };
        if nothing(&ops) { n } else { 0 }
    }

    /// Follow a function from its start to `limit` at most.
    fn read(&self, a: u32, limit: u32) -> Option<Body> {
        if let Some(b) = self.seen.borrow().get(&(a, limit)) {
            return b.clone();
        }
        let body = self.read_again(a, limit);
        self.seen.borrow_mut().insert((a, limit), body.clone());
        body
    }

    fn read_again(&self, a: u32, limit: u32) -> Option<Body> {
        let mut never = self.program.never.clone();
        let f = Function { entry: a, end: limit, ..Function::default() };
        let mut code = Code::read(&self.program.image, &f, &BTreeMap::new(), &never, self.lifter)?;
        let unknown = |c: &Code| c.blocks.iter().any(|(r, g)| matches!(g, Go::Out(None)) && c.ops[r.end - 1].code == OpCode::BranchIndirect);
        let mut open = false;
        if unknown(&code)
            && let Some(b) = self.front.as_ref().and_then(|x| x.build(&self.program, &f, &BTreeMap::new(), self.lifter))
        {
            (code, open) = (b.code, b.choices);
        }
        // A call with filling after it that nothing jumps past never comes back.
        for _ in 0..16 {
            let targets = jumps(&code);
            let last = code.ops.iter().filter(|o| o.code == OpCode::Call).find_map(|o| {
                let at = o.addr as u32;
                let to = o.ins.first().filter(|v| v.space == Space::Ram)?.offset as u32;
                let mut end = at + code.instructions.get(&at)?;
                let from = end;
                while self.fills(end, limit) > 0 {
                    end += self.fills(end, limit);
                }
                let looked = targets.iter().any(|t| (from..=end).contains(&t.1));
                (end > from && self.x86 && end.is_multiple_of(16) && !looked && !never.contains(&to)).then_some(to)
            });
            let Some(to) = last else { break };
            never.insert(to);
            code = Code::read(&self.program.image, &f, &BTreeMap::new(), &never, self.lifter)?;
        }
        Some(self.taken_apart(a, &code, open))
    }

    /// Which of the code read is one function's.
    fn taken_apart(&self, a: u32, code: &Code, open: bool) -> Body {
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for (at, n) in &code.instructions {
            match runs.last_mut().filter(|r| r.1 >= *at) {
                Some(r) => r.1 = r.1.max(at + n),
                None => runs.push((*at, at + n)),
            }
        }
        let data = self.uses(code);
        // Whether nothing but filling and the function's own data is in a stretch.
        let idle = |mut at: u32, end: u32| {
            while at < end {
                let n = data.iter().find(|d| (d.0..d.0 + d.1).contains(&at)).map(|d| d.0 + d.1 - at);
                match n.or_else(|| Some(self.fills(at, end)).filter(|n| *n > 0)) {
                    Some(n) => at += n,
                    None => return false,
                }
            }
            true
        };
        let edges = jumps(code);
        let mut kept: Vec<(u32, u32)> = Vec::new();
        for r in &runs {
            if (r.0..r.1).contains(&a) {
                kept.push(*r);
            }
        }
        let holds = |k: &[(u32, u32)], x: u32| k.iter().any(|r| (r.0..r.1).contains(&x));
        for _ in 0..runs.len() {
            let mut more = false;
            for r in runs.iter().filter(|r| !holds(&kept, r.0)).copied().collect::<Vec<_>>() {
                let near = kept.iter().map(|k| k.1).filter(|e| *e <= r.0).max().unwrap_or(r.0);
                let into = |e: &&(u32, u32, bool)| holds(&kept, e.0) && (r.0..r.1).contains(&e.1);
                // A jump that's always done, past code nobody here gets to, goes on in another function.
                let sure = edges.iter().filter(into).any(|e| e.2);
                // One loop's body may come before its test, with filling in front that lines it up.
                let first = edges.iter().filter(into).all(|e| e.1 == r.0);
                let only = edges.iter().any(|e| into(&e)) && idle(near, r.0) && !(first && self.lone_filling(near, r.0));
                if open || sure || only {
                    kept.push(r);
                    more = true;
                }
            }
            if !more {
                break;
            }
        }
        let end = kept.iter().map(|k| k.1).max().unwrap_or(a);
        let own = |x: u32| holds(&kept, x);
        let mut body = Body { end, open, data, ..Body::default() };
        for o in code.ops.iter().filter(|o| own(o.addr as u32)) {
            let at = o.addr as u32;
            let Some(v) = o.ins.first().copied() else { continue };
            let to = v.offset as u32 & self.mask;
            let next = code.instructions.get(&at).map_or(0, |n| at + n);
            match o.code {
                OpCode::Call if v.space == Space::Ram && to != next => body.calls.push(to),
                OpCode::Branch | OpCode::BranchConditional if v.space == Space::Ram && !own(to) => body.away.push(to),
                OpCode::Copy | OpCode::Store => {
                    let held = o.ins.iter().filter(|v| v.space == Space::Const && v.offset >> 32 == 0).map(|v| v.offset as u32);
                    body.points.extend(held.filter(|t| self.program.image.is_code(*t & self.mask) && !own(*t & self.mask)));
                }
                _ => {}
            }
        }
        // What's in the numbers kept beside the code may be addresses too.
        body.points.extend(body.data.iter().filter(|d| d.1 == 4).filter_map(|d| self.program.image.u32(d.0)).filter(|t| self.program.image.is_code(*t & self.mask)));
        body.cut = code.ops.iter().filter(|o| own(o.addr as u32)).max_by_key(|o| o.addr).is_some_and(|o| o.code == OpCode::Call);
        body.comes = code.blocks.iter().any(|(r, g)| own(code.ops[r.start].addr as u32) && matches!(g, Go::Return | Go::Out(_))) || open;
        body
    }

    /// Data in code sections that the code read uses, with how many bytes of it for sure.
    fn uses(&self, code: &Code) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        // What's worked out inside an instruction from numbers alone.
        let (mut at, mut known): (u64, HashMap<u64, u64>) = (u64::MAX, HashMap::new());
        for o in &code.ops {
            if o.addr != at {
                (at, known) = (o.addr, HashMap::new());
            }
            let value = |v: &Varnode| match v.space {
                Space::Const => Some(v.offset),
                Space::Unique => known.get(&v.offset).copied(),
                _ => None,
            };
            let here = |a: u64| a >> 32 == 0 && self.program.image.is_code(a as u32) && !code.instructions.contains_key(&(a as u32));
            let jumps = matches!(o.code, OpCode::Call | OpCode::Branch | OpCode::BranchConditional);
            out.extend(o.ins.iter().filter(|v| v.space == Space::Ram && !jumps && here(v.offset)).map(|v| (v.offset as u32, v.size)));
            let all: Vec<Option<u64>> = o.ins.iter().map(value).collect();
            if o.code == OpCode::Load {
                let size = o.out.map_or(1, |v| v.size);
                out.extend(all.first().copied().flatten().filter(|a| here(*a)).map(|a| (a as u32, size)));
            }
            if o.code == OpCode::Int(IntOp::Add) && all.iter().any(Option::is_none) {
                out.extend(all.iter().flatten().filter(|a| here(**a)).map(|a| (*a as u32, 1)));
            }
            if let (Some(v), Some(ins)) = (o.out.filter(|v| v.space == Space::Unique), all.into_iter().collect::<Option<Vec<u64>>>()) {
                let sizes: Vec<u32> = o.ins.iter().map(|v| v.size).collect();
                match evaluate(o.code, &ins, &sizes, v.size) {
                    Some(n) => _ = known.insert(v.offset, n),
                    None => _ = known.remove(&v.offset),
                }
            }
        }
        out
    }

    /// Whether a stretch is only filling, up to where a function could start.
    fn lone_filling(&self, mut at: u32, end: u32) -> bool {
        let from = at;
        while at < end && self.fills(at, end) > 0 {
            at += self.fills(at, end);
        }
        at == end && end > from
    }
}

/// Whether a section has only stubs the linker made.
fn of_linker(name: &str) -> bool {
    name.starts_with(".plt") || name == ".iplt" || name == ".MIPS.stubs"
}

/// Every jump inside the code read: from where, to where, and whether it's only sometimes done or
/// chosen from a table, so that it stays in the function.
fn jumps(code: &Code) -> Vec<(u32, u32, bool)> {
    let start = |b: usize| code.ops[code.blocks[b].0.start].addr as u32;
    let mut out = Vec::new();
    for (r, g) in &code.blocks {
        let last = &code.ops[r.end - 1];
        let at = last.addr as u32;
        match g {
            Go::To(b) if last.code == OpCode::Branch => out.push((at, start(*b), false)),
            Go::To(b) => out.push((at, start(*b), true)),
            Go::If(x, y) => out.extend([(at, start(*x), true), (at, start(*y), true)]),
            Go::Table(t) => out.extend(t.iter().map(|b| (at, start(*b), true))),
            _ => {}
        }
    }
    out
}

/// Whether an instruction changes nothing: it only puts things where they already are.
fn nothing(ops: &[Op]) -> bool {
    // What each temporary holds, where that's a register as it was.
    let mut held: BTreeMap<u64, Varnode> = BTreeMap::new();
    for o in ops {
        let Some(out) = o.out else { return false };
        let zero = |v: &Varnode| v.space == Space::Const && v.offset == 0;
        let same = match o.code {
            OpCode::Copy => true,
            OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::ShiftLeft) => o.ins.get(1).is_some_and(zero),
            OpCode::Int(IntOp::Bitwise(BoolOp::Or)) => o.ins.get(1).is_some_and(zero) || o.ins.first() == o.ins.get(1),
            _ => false,
        };
        let from = o.ins.first().filter(|_| same).and_then(|v| if v.space == Space::Unique { held.get(&v.offset).copied() } else { Some(*v) });
        match (out.space, from) {
            (Space::Unique, Some(v)) => _ = held.insert(out.offset, v),
            (Space::Unique, None) => _ = held.remove(&out.offset),
            (Space::Register, Some(v)) if v == out => {}
            _ => return false,
        }
    }
    true
}

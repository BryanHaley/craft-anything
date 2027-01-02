//! Where functions start and end in linked code that has no names left. The same for every
//! processor: a function's own jumps say how far it goes; what it calls, and what it jumps to past
//! other code, are more functions; and what's left between them is filling, data or a function that
//! only a pointer leads to.

use crate::any::NEVER;
use crate::field::Order;
use crate::flow::{Code, Go, site};
use crate::front::Front;
use crate::image::Image;
use crate::pcode::{IntOp, Lifter, Op, OpCode, Space, Varnode, evaluate, signed};
use crate::program::{Function, Program};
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

/// What was called last, as it's noted when it never comes back, and how many instructions ago.
type Called = (u32, u32);

/// What reading one function told.
#[derive(Debug, Clone, Default)]
struct Body {
    /// Past the last of its own code.
    end: u32,
    calls: Vec<u32>,
    /// Where it jumps out of itself.
    away: Vec<u32>,
    /// Those of them that are only sometimes done.
    maybe: Vec<u32>,
    /// Data among the code that it uses, and how many bytes of it for sure.
    data: Vec<(u32, u32)>,
    /// Addresses of code it keeps or hands on.
    points: Vec<u32>,
    /// It jumps to places that couldn't be worked out: what follows may be its own.
    open: bool,
    /// What it calls that never comes back, by what's after the calls.
    ends: Vec<u32>,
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
    /// What's between functions is traps.
    traps: bool,
    /// Where functions start, and where they end if a table says.
    starts: BTreeMap<u32, u32>,
    bodies: BTreeMap<u32, Body>,
    /// Bytes that turned out not to be code.
    data: BTreeMap<u32, u32>,
    /// What was read from each start up to each limit.
    seen: HashMap<(u32, u32), Option<Body>>,
}

impl<'a> Finder<'a> {
    pub fn new(image: &Image, front: Option<Front>, lifter: &'a Lifter, stubs: &'a BTreeMap<u32, String>, starts: BTreeMap<u32, u32>) -> Self {
        let name = lifter.processor.name;
        let never = stubs.iter().filter(|n| NEVER.contains(&n.1.trim_matches('_'))).map(|n| *n.0).collect();
        let program = Program { image: image.clone(), wide: lifter.processor.word == 8, plain: true, never, ..Program::default() };
        let mask = if name == "arm" || name == "thumb" { !1 } else { !0 };
        let ends = starts.values().filter(|e| !e.is_multiple_of(16)).filter_map(|e| image.read(*e, 1));
        let (all, traps) = ends.fold((0, 0), |(n, k), b| (n + 1, k + usize::from(b == [0xcc])));
        Self {
            traps: name.starts_with('x') && traps * 2 > all,
            lifter,
            front,
            program,
            stubs,
            mask,
            x86: name.starts_with('x'),
            starts,
            bodies: BTreeMap::new(),
            data: BTreeMap::new(),
            seen: HashMap::new(),
        }
    }

    /// Stretches that are known to be parts of functions, but not a start.
    #[must_use]
    pub fn leaving_out(mut self, pieces: &BTreeMap<u32, u32>) -> Self {
        self.data.extend(pieces.iter().map(|(a, z)| (*a, z - a)));
        self
    }

    /// Every function's start and end, and what never comes back.
    pub fn find(mut self) -> (BTreeMap<u32, u32>, BTreeSet<u32>) {
        self.starts.retain(|a, _| self.program.image.section(*a).is_some_and(|s| s.code && !of_linker(&s.name)));
        // Each round finds at least one more, and there are only so many places.
        for _ in 0..100_000 {
            self.follow();
            if !self.jumped_to() && !self.between() && !self.pointed_at() {
                break;
            }
        }
        // What a compiler leaves after a call that never comes back is still the function's.
        let lined = self.lined();
        let own = |a: u32, b: &Body| if b.cut && lined { self.after_dead(b.end, self.limit(a)) } else { b.end };
        let all = self.bodies.iter().map(|(a, b)| (*a, self.starts.get(a).copied().filter(|e| *e > *a).unwrap_or_else(|| own(*a, b))));
        let all = all.filter(|(a, e)| e > a).collect();
        (all, self.program.never)
    }

    /// Where a function has to end at the latest.
    fn limit(&self, a: u32) -> u32 {
        // None goes on for longer than this.
        let end = self.program.image.section(a).map_or(a, |s| s.va + s.raw).min(a.saturating_add(0x4_0000));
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

    fn starts_here(&mut self, a: u32) -> bool {
        let made = self.program.image.section(a).is_none_or(|s| !s.code || of_linker(&s.name));
        if self.starts.contains_key(&a) || self.stubs.contains_key(&a) || made {
            return false;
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
                let mut body = self.read(a, end).unwrap_or(Body { end: a, ..Body::default() });
                if let Some(e) = self.starts.get(&a).copied().filter(|e| *e > a) {
                    (body.end, body.open) = (e, false);
                }
                self.program.never.extend(&body.ends);
                let (calls, reach) = (body.calls.clone(), body.end);
                for (d, n) in &body.data {
                    let held = self.data.entry(*d).or_default();
                    *held = (*held).max(*n);
                }
                self.bodies.insert(a, body);
                // Thumb has no other jump so far as a call.
                let thumb = self.lifter.processor.name == "thumb";
                let calls = calls.into_iter().filter(|to| !(thumb && (a + 1..reach).contains(to) && !self.enters(*to))).collect::<Vec<_>>();
                for to in calls {
                    if self.starts_here(to) {
                        todo.push(to);
                    }
                }
            }
        }
    }

    /// Whether ARM code starts by keeping the way back: that's a function, whatever was thought to be around it.
    fn keeps_its_way(&self, a: u32) -> bool {
        self.lifter.processor.name == "arm" && self.program.image.u32(a).is_some_and(|w| w & 0xffff_4000 == 0xe92d_4000)
    }

    /// Whether ARM code has a branch there, and not something that's only done on a condition.
    fn branches(&self, a: u32) -> bool {
        self.program.image.u32(a).is_some_and(|w| w >> 24 & 15 == 10)
    }

    /// Functions that others go on in.
    fn jumped_to(&mut self) -> bool {
        let away: BTreeSet<u32> = self.bodies.values().flat_map(|b| b.away.iter().copied()).collect();
        let mut more = false;
        for a in away {
            if self.inside(a).is_none() || self.keeps_its_way(a) {
                more |= self.starts_here(a);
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
                more |= self.starts_here(at);
            }
        }
        more
    }

    /// Whether functions start at multiples of 16, as most compilers for x86 have them.
    fn lined(&self) -> bool {
        self.x86 && self.bodies.keys().filter(|a| a.is_multiple_of(16)).count() * 10 > self.bodies.len() * 8
    }

    /// The first function in each stretch that nothing is known of.
    fn between(&mut self) -> bool {
        let mut found = Vec::new();
        let lined = self.lined();
        let sections: Vec<(u32, u32)> = self.program.image.sections.iter().filter(|s| s.code && !of_linker(&s.name)).map(|s| (s.va, s.va + s.raw)).collect();
        for (from, to) in sections {
            let mut at = from;
            while at < to {
                if let Some((_, b)) = self.bodies.range(..=at).next_back().filter(|(a, b)| at < b.end || **a == at) {
                    let (open, cut) = (b.open, b.cut);
                    at = b.end.max(at + 1);
                    if open {
                        at = self.after_open(at, to);
                    } else if cut && lined {
                        at = self.after_dead(at, to);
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
            more |= self.starts_here(a);
        }
        more
    }

    /// Past data of nobody knows how many bytes: up to the next that's known, or to where filling
    /// lines the next function up.
    fn after_bytes(&self, at: u32, end: u32) -> u32 {
        let next = self.data.range(at + 1..).next().map_or(end, |d| *d.0).min(end);
        let lined = |a: &u32| a.is_multiple_of(16) && self.program.image.read(a - 1, 1).is_some_and(|b| matches!(b[0], 0x90 | 0xcc));
        (at + 1..next).find(lined).unwrap_or(next)
    }

    /// Past the few instructions a compiler leaves after a call that never comes back.
    fn after_dead(&self, mut at: u32, to: u32) -> u32 {
        while at < to && !at.is_multiple_of(16) && self.fills(at, to) == 0 {
            at += self.program.image.from(at).and_then(|b| self.lifter.lift(b.get(..32).unwrap_or(b), u64::from(at)).ok()).map_or(1, |l| l.1.max(1));
        }
        at
    }

    /// Past what may belong to a function with a jump that isn't understood: up to filling that
    /// lines the next one up, or a return that nothing jumps past.
    fn after_open(&self, mut at: u32, to: u32) -> u32 {
        let mut far = at;
        while at < to && !self.starts.contains_key(&at) {
            let filled = self.fills(at, to);
            if self.x86 && filled > 0 && (at + filled).is_multiple_of(16) {
                return at + filled;
            }
            let Some((ops, n)) = self.program.image.from(at).and_then(|b| self.lifter.lift(b.get(..32).unwrap_or(b), u64::from(at)).ok()) else {
                at += self.word();
                continue;
            };
            at += n.max(1);
            for o in &ops {
                match (o.code, o.ins.first()) {
                    (OpCode::Branch | OpCode::BranchConditional, Some(v)) if v.space == Space::Ram && (v.offset as u32) < to => far = far.max(v.offset as u32),
                    (OpCode::Return | OpCode::BranchIndirect, _) if at >= far && !self.x86 => return at,
                    _ => {}
                }
            }
        }
        at
    }

    /// The first place in a stretch that's likely a function.
    fn first_code(&mut self, mut at: u32, end: u32) -> Option<u32> {
        let step = if self.x86 { 1 } else { self.word() };
        at = at.next_multiple_of(step);
        while at + step <= end {
            // Addresses in a row are what a jump chooses from.
            let word = self.program.image.u32(at).filter(|_| at.is_multiple_of(4) && at + 4 <= end);
            if word.is_some_and(|w| w.is_multiple_of(step) && self.program.image.is_code(w)) {
                at += 4;
                continue;
            }
            if let Some((d, n)) = self.data.range(..=at).next_back().map(|d| (*d.0, *d.1)).filter(|d| d.0 + d.1 > at) {
                at = if n == 1 && self.x86 { self.after_bytes(d, end) } else { (d + n).next_multiple_of(step) };
                continue;
            }
            let n = self.fills(at, end);
            if n > 0 {
                at += n;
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
        step(self.lifter)
    }

    /// Whether what's at an address reads as a whole function would.
    fn likely(&mut self, a: u32) -> bool {
        // No function of ARM code starts with something it may not do.
        if self.lifter.processor.name == "arm" && self.program.image.u32(a).is_some_and(|w| w >> 28 != 14) {
            return false;
        }
        if !a.is_multiple_of(self.word()) || self.fills(a, u32::MAX) > 0 {
            return false;
        }
        let end = self.limit(a);
        let body = self.read(a, end);
        body.is_some_and(|b| {
            // A function that may be missing, and is, is at zero, wherever that is now.
            let fine = |t: &u32| *t == 0 || *t == self.program.image.base || self.program.image.is_code(*t) || self.stubs.contains_key(t);
            b.end > a && b.calls.iter().all(fine) && b.away.iter().all(fine)
        })
    }

    fn fills(&self, at: u32, end: u32) -> u32 {
        filling(&self.program.image, self.lifter, at, end)
    }

    /// Follow a function from its start to `limit` at most.
    fn read(&mut self, a: u32, limit: u32) -> Option<Body> {
        if let Some(b) = self.seen.get(&(a, limit)) {
            return b.clone();
        }
        // Most are short: further than that only for one that goes there.
        let mut body = None;
        for far in [0x1000, 0x8000, u32::MAX] {
            let end = limit.min(a.saturating_add(far));
            body = self.read_again(a, end);
            let past = |b: &Body| b.open || b.end >= end || b.maybe.iter().any(|t| (end..limit).contains(t) && !self.starts.contains_key(t));
            if end == limit || body.as_ref().is_none_or(|b| !past(b)) {
                break;
            }
        }
        self.seen.insert((a, limit), body.clone());
        body
    }

    fn read_again(&mut self, a: u32, limit: u32) -> Option<Body> {
        let mut never = self.program.never.clone();
        let f = Function { entry: a, end: limit, ..Function::default() };
        for _ in 0..24 {
            let Some(mut code) = Code::read(&self.program.image, &f, &BTreeMap::new(), &never, self.lifter) else {
                never.insert(self.runs_out(&f, &never)?);
                continue;
            };
            let mut open = false;
            // Where a jump through a table goes takes more to find out.
            if code.blocks.iter().any(|(r, g)| matches!(g, Go::Out(None)) && code.ops[r.end - 1].code == OpCode::BranchIndirect) {
                let known = std::mem::replace(&mut self.program.never, never.clone());
                let built = self.front.as_ref().and_then(|x| x.build(&self.program, &f, &BTreeMap::new(), self.lifter));
                self.program.never = known;
                if let Some(b) = built {
                    (code, open) = (b.code, b.choices);
                }
            }
            let Some(to) = self.over(&code, limit, &never) else {
                let ends = never.difference(&self.program.never).copied().collect();
                return Some(Body { ends, ..self.taken_apart(a, &code, open) });
            };
            never.insert(to);
        }
        None
    }

    /// What never comes back though it's read as if it did: a call with filling or a function's
    /// first instructions after it, that nothing jumps past.
    fn over(&self, code: &Code, limit: u32, never: &BTreeSet<u32>) -> Option<u32> {
        let targets = jumps(code);
        code.ops.iter().filter(|o| o.code == OpCode::Call).find_map(|o| {
            let at = o.addr as u32;
            let to = o.ins.first().filter(|v| v.space == Space::Ram)?.offset as u32;
            let from = at + code.instructions.get(&at)?;
            let end = self.next_function(from, limit)?;
            let looked = targets.iter().any(|t| (from..=end).contains(&t.1));
            (!looked && !never.contains(&to) && !never.contains(&site(o))).then(|| self.ender(o, to))
        })
    }

    /// Where the next function starts, if what's after a call is only the way to one: filling that
    /// lines it up, with at most a few instructions before it that put the stack right though
    /// nothing gets there, or its first instructions themselves.
    fn next_function(&self, from: u32, limit: u32) -> Option<u32> {
        let mut at = from;
        for _ in 0..5 {
            let mut end = at;
            while self.fills(end, limit) > 0 {
                end += self.fills(end, limit);
            }
            // Where functions are lined up with traps, other filling lines up a loop.
            if self.traps && end > at && self.program.image.read(end - 1, 1) != Some(&[0xcc]) {
                return None;
            }
            if end > at && self.x86 && end.is_multiple_of(16) || at == from && self.enters(end) {
                return Some(end);
            }
            if !self.x86 || end > at {
                return None;
            }
            at += self.goes_on(at)?;
        }
        None
    }

    /// How long an instruction is, if what's after it is done next.
    fn goes_on(&self, at: u32) -> Option<u32> {
        let (ops, n) = self.program.image.from(at).and_then(|b| self.lifter.lift(b.get(..32).unwrap_or(b), u64::from(at)).ok())?;
        let leaves = |o: &Op| {
            matches!(o.code, OpCode::Branch | OpCode::BranchConditional | OpCode::BranchIndirect | OpCode::Return | OpCode::Call | OpCode::CallIndirect)
        };
        (!ops.iter().any(leaves)).then_some(n.max(1))
    }

    /// What to note for a call that never comes back: what it calls, or only this call where that's
    /// what every function that's missing has for an address.
    fn ender(&self, o: &Op, to: u32) -> u32 {
        if to == 0 || to == self.program.image.base { site(o) } else { to }
    }

    /// The function called last before something that can't be code: it never comes back.
    fn runs_out(&self, f: &Function, never: &BTreeSet<u32>) -> Option<u32> {
        let (mut seen, mut todo): (_, Vec<(u32, Option<Called>)>) = (BTreeSet::new(), vec![(f.entry, None)]);
        while let Some((mut at, mut last)) = todo.pop() {
            while f.holds(at) && seen.insert(at) {
                let Some((ops, n)) = self.program.image.from(at).and_then(|b| self.lifter.lift(b.get(..32).unwrap_or(b), u64::from(at)).ok()) else {
                    // The first of what's after it may look like code.
                    return last.filter(|l| l.1 < 4).map(|l| l.0);
                };
                last = last.map(|l| (l.0, l.1 + 1));
                let mut on = true;
                for o in &ops {
                    let to = o.ins.first().filter(|v| v.space == Space::Ram).map(|v| v.offset as u32);
                    match (o.code, to) {
                        (OpCode::BranchConditional, Some(to)) => todo.push((to, None)),
                        (OpCode::Branch, Some(to)) => {
                            todo.push((to, None));
                            on = false;
                        }
                        (OpCode::Return | OpCode::BranchIndirect, _) => on = false,
                        (OpCode::Call, Some(to)) => {
                            on &= !never.contains(&to) && !never.contains(&site(o));
                            last = Some((self.ender(o, to), 0));
                        }
                        (OpCode::CallIndirect, _) => {
                            on &= !never.contains(&site(o));
                            last = Some((site(o), 0));
                        }
                        _ => {}
                    }
                }
                if !on {
                    break;
                }
                at += n.max(1);
            }
        }
        None
    }

    /// Whether what's at an address is how a function starts that uses the stack, and nothing else.
    fn enters(&self, mut at: u32) -> bool {
        let Some(bytes) = self.program.image.from(at) else { return false };
        if self.x86 {
            return [&[0x55, 0x89, 0xe5][..], &[0x55, 0x8b, 0xec], &[0x55, 0x48, 0x89, 0xe5], &[0xf3, 0x0f, 0x1e]].iter().any(|p| bytes.starts_with(p));
        }
        let sh = self.lifter.processor.name.starts_with("sh");
        let Some(sp) = self.lifter.register(self.lifter.processor.stack) else { return false };
        for _ in 0..if sh { 8 } else { 3 } {
            let Some(bytes) = self.program.image.from(at) else { return false };
            if sh {
                // Any register may be pushed for a call; the way back only at the start.
                match (Order { big: self.program.image.big }).get(bytes, 0, 2) {
                    Some(0x4f22) => return true,
                    Some(w) if w & 0xff0f == 0x2f06 => {}
                    _ => return false,
                }
            }
            let Ok((ops, n)) = self.lifter.lift(bytes.get(..32).unwrap_or(bytes), u64::from(at)) else { return false };
            let down = |o: &Op| {
                let k = o.ins.get(1).filter(|v| v.space == Space::Const).map(|v| signed(v.offset, v.size));
                o.ins.first() == Some(&sp)
                    && (o.code == OpCode::Int(IntOp::Add) && k.is_some_and(|k| k < 0) || o.code == OpCode::Int(IntOp::Subtract) && k.is_some_and(|k| k > 0))
            };
            if !sh && ops.iter().any(down) {
                return true;
            }
            // Past a jump it's no longer the same function.
            if ops.iter().any(|o| {
                matches!(o.code, OpCode::Branch | OpCode::BranchConditional | OpCode::BranchIndirect | OpCode::Return | OpCode::Call | OpCode::CallIndirect)
            }) {
                return false;
            }
            at += n.max(1);
        }
        false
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
        // Whether nothing but filling, the function's own data and these runs is in a stretch.
        let idle = |mut at: u32, end: u32, with: &BTreeSet<usize>| {
            while at < end {
                if let Some(k) = with.iter().find(|k| runs[**k].0 == at) {
                    at = runs[*k].1;
                    continue;
                }
                let n = data.iter().find(|d| (d.0..d.0 + d.1).contains(&at)).map(|d| d.0 + d.1 - at);
                match n.or_else(|| Some(self.fills(at, end)).filter(|n| *n > 0)) {
                    Some(n) => at += n,
                    None => return false,
                }
            }
            true
        };
        let run = |x: u32| runs.partition_point(|r| r.0 <= x).checked_sub(1).filter(|k| x < runs[*k].1);
        // Each jump from one run to another: whether it's to that one's start, and only sometimes done.
        let edges: BTreeSet<(usize, usize, bool, bool)> = jumps(code)
            .into_iter()
            .filter_map(|(from, to, sure)| Some((run(from)?, run(to)?)).filter(|(x, y)| x != y).map(|(x, y)| (x, y, to == runs[y].0, sure)))
            .collect();
        let mut mine: Vec<bool> = runs.iter().map(|r| (r.0..r.1).contains(&a)).collect();
        loop {
            let more = (0..runs.len()).filter(|k| !mine[*k]).find(|k| {
                let into: Vec<_> = edges.iter().filter(|e| e.1 == *k && mine[e.0]).collect();
                // A jump that's always done, past code nobody here gets to, goes on in another function.
                let sure = into.iter().any(|e| e.3);
                let only = || {
                    let near = (0..*k).rev().find(|j| mine[*j]).map_or(runs[*k].0, |j| runs[j].1);
                    // One loop's body may come before its test, with filling in front that lines it up.
                    let first = into.iter().all(|e| e.2);
                    // What's before it may only be reached from it.
                    let (mut from, mut todo) = (BTreeSet::new(), vec![*k]);
                    while let Some(x) = todo.pop() {
                        if from.insert(x) {
                            todo.extend(edges.iter().filter(|e| e.0 == x).map(|e| e.1));
                        }
                    }
                    idle(near, runs[*k].0, &from) && !(first && self.lone_filling(near, runs[*k].0))
                };
                !into.is_empty() && (open || sure || only())
            });
            match more {
                Some(k) => mine[k] = true,
                None => break,
            }
        }
        let kept: Vec<(u32, u32)> = runs.iter().zip(&mine).filter(|(_, m)| **m).map(|(r, _)| *r).collect();
        let holds = |k: &[(u32, u32)], x: u32| k.iter().any(|r| (r.0..r.1).contains(&x));
        let end = kept.iter().map(|k| k.1).max().unwrap_or(a);
        let own = |x: u32| holds(&kept, x);
        let mut body = Body { end, open, data, ..Body::default() };
        let skips = skips(code);
        // The way back a call leaves is no place anyone keeps.
        let calls: BTreeSet<u64> = code.ops.iter().filter(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect)).map(|o| o.addr).collect();
        for o in code.ops.iter().filter(|o| own(o.addr as u32)) {
            let at = o.addr as u32;
            let Some(v) = o.ins.first().copied() else { continue };
            let to = v.offset as u32 & self.mask;
            let next = code.instructions.get(&at).map_or(0, |n| at + n);
            match o.code {
                OpCode::Call if v.space == Space::Ram && to != next => body.calls.push(to),
                // Instructions that aren't done are passed over: that goes nowhere, only a branch does.
                OpCode::Branch | OpCode::BranchConditional
                    if v.space == Space::Ram && (!own(to) || to != a && self.branches(o.addr as u32) && self.keeps_its_way(to)) =>
                {
                    body.away.push(to);
                    body.maybe.extend((o.code == OpCode::BranchConditional || skips.contains(&o.addr)).then_some(to));
                }
                OpCode::Copy | OpCode::Store if !calls.contains(&o.addr) => {
                    let held = o.ins.iter().filter(|v| v.space == Space::Const && v.offset >> 32 == 0).map(|v| v.offset as u32);
                    body.points.extend(held.filter(|t| self.program.image.is_code(*t & self.mask) && !own(*t & self.mask)));
                }
                _ => {}
            }
        }
        // What's in the numbers kept beside the code may be addresses too.
        body.points
            .extend(body.data.iter().filter(|d| d.1 == 4).filter_map(|d| self.program.image.u32(d.0)).filter(|t| self.program.image.is_code(*t & self.mask)));
        body.cut = code.ops.iter().filter(|o| own(o.addr as u32)).max_by_key(|o| o.addr).is_some_and(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect));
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

/// Instructions that are only done under a condition, as ARM's: they start by jumping over the rest
/// of themselves.
fn skips(code: &Code) -> BTreeSet<u64> {
    code.ops.iter().filter(|o| o.code == OpCode::BranchConditional && o.ins.first().is_some_and(|v| v.space == Space::Const)).map(|o| o.addr).collect()
}

/// Every jump inside the code read: from where, to where, and whether it's only sometimes done or
/// chosen from a table, so that it stays in the function.
fn jumps(code: &Code) -> Vec<(u32, u32, bool)> {
    let skips = skips(code);
    let start = |b: usize| code.ops[code.blocks[b].0.start].addr as u32;
    let mut out = Vec::new();
    for (r, g) in &code.blocks {
        let last = &code.ops[r.end - 1];
        let at = last.addr as u32;
        match g {
            Go::To(b) if last.code == OpCode::Branch && !skips.contains(&last.addr) => out.push((at, start(*b), false)),
            Go::To(b) => out.push((at, start(*b), true)),
            Go::If(x, y) => out.extend([(at, start(*x), true), (at, start(*y), true)]),
            Go::Table(t) => out.extend(t.iter().map(|b| (at, start(*b), true))),
            _ => {}
        }
    }
    out
}

/// How many bytes at an address do nothing, as those between functions.
pub fn filling(image: &Image, lifter: &Lifter, at: u32, end: u32) -> u32 {
    let x86 = lifter.processor.name.starts_with('x');
    let Some(bytes) = image.from(at).filter(|_| at < end) else { return 0 };
    if x86 && matches!(bytes[0], 0xcc | 0x90) {
        return 1;
    }
    let wide = bytes.iter().take_while(|b| **b == 0x66).count();
    if x86 && wide > 0 && bytes.get(wide) == Some(&0x90) {
        return wide as u32 + 1;
    }
    // GNU's assembler jumps over a long stretch of filling.
    if x86
        && let [0xeb, n, ..] = *bytes
        && (at + 2 + u32::from(n)).is_multiple_of(16)
        && n > 1
        && bytes.get(2..2 + usize::from(n)).is_some_and(|b| b.iter().all(|x| *x == 0x90))
    {
        return 2 + u32::from(n);
    }
    let n = if x86 { 1 } else { step(lifter) };
    let Some(w) = (Order { big: image.big }).get(bytes, 0, n as u8) else { return 0 };
    if w == 0 || NOTHING.contains(&(lifter.processor.name, w)) {
        return n;
    }
    // The mark of a place that's jumped to, and what's left to put a jump in at a function's start.
    let marks = bytes.starts_with(&[0xf3, 0x0f, 0x1e]) || at.is_multiple_of(16) && bytes.starts_with(&[0x8b, 0xff, 0x55]);
    if !x86 || marks {
        return 0;
    }
    let Ok((ops, n)) = lifter.lift(bytes.get(..32).unwrap_or(bytes), u64::from(at)) else { return 0 };
    if nothing(&ops) { n } else { 0 }
}

/// The size a processor's instructions are multiples of.
fn step(lifter: &Lifter) -> u32 {
    match lifter.processor.name {
        "sh" | "shel" | "thumb" | "68k" => 2,
        n if n.starts_with('x') => 1,
        _ => 4,
    }
}

/// Whether an instruction changes nothing: it only puts things where they already are.
fn nothing(ops: &[Op]) -> bool {
    // What each temporary holds: a register as it was, and a number added to it.
    let mut held: HashMap<u64, (Option<Varnode>, u64)> = HashMap::new();
    for o in ops {
        let Some(out) = o.out else { return false };
        let value = |k: usize| match o.ins.get(k)? {
            v if v.space == Space::Unique => held.get(&v.offset).copied(),
            v if v.space == Space::Const => Some((None, v.offset)),
            v => Some((Some(*v), 0)),
        };
        let from = match o.code {
            OpCode::Copy => value(0),
            OpCode::Int(IntOp::Add) => match (value(0), value(1)) {
                (Some((a, x)), Some((b, y))) if a.is_none() || b.is_none() => Some((a.or(b), x.wrapping_add(y))),
                _ => None,
            },
            OpCode::Int(IntOp::Multiply) if value(1) == Some((None, 1)) => value(0),
            _ => None,
        };
        match (out.space, from) {
            (Space::Unique, Some(v)) => _ = held.insert(out.offset, v),
            (Space::Unique, None) => _ = held.remove(&out.offset),
            (Space::Register, Some((Some(v), 0))) if v == out => {}
            _ => return false,
        }
    }
    true
}

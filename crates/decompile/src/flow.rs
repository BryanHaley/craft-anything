//! A function's P-code in address order, cut into blocks, going only by the operations: jumps
//! inside an instruction count as any other, as an instruction done under a condition has one.

use crate::field::Order;
use crate::image::Image;
use crate::pcode::{Lifter, Op, OpCode, Space, Varnode, signed};
use crate::program::Function;
use crate::ssa::{Block, End};
use crate::when::{self, Step};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

/// Where control goes at the end of a block; the numbers are blocks'.
#[derive(Debug, Clone)]
pub enum Go {
    To(usize),
    /// When the condition holds, and when not.
    If(usize, usize),
    /// Out of the function: to an address, or one that's worked out.
    Out(Option<u32>),
    Table(Vec<usize>),
    Return,
    Stop,
}

#[derive(Debug, Clone, Default)]
pub struct Code {
    pub ops: Vec<Op>,
    /// Each block's operations, and how it ends; the entry's is the first.
    pub blocks: Vec<(Range<usize>, Go)>,
    /// Each instruction's address and length.
    pub instructions: BTreeMap<u32, u32>,
    /// Instructions that finish a load or store of a number that may start at any address.
    pub loose: BTreeSet<u32>,
    /// Instructions that fill or copy memory in one go.
    pub strings: BTreeMap<u32, Strings>,
    /// Instructions that load or store a fraction (16-bit x86, where a word on the stack is
    /// smaller).
    pub fractions: BTreeSet<u32>,
    /// Instructions that push or pop (the same), and those that say how a comparison came out.
    pub moves: BTreeSet<u32>,
    pub states: BTreeSet<u32>,
    /// Places below where the stack was that another piece of code keeps registers in.
    pub kept: Vec<i32>,
}

/// `rep stos` and `rep movs`, and the bytes each step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strings {
    pub copy: bool,
    pub unit: u32,
    pub repeated: bool,
}

/// x86's string instructions, whose P-code is a loop over itself.
fn strings(bytes: &[u8], long: bool, short: bool) -> Option<Strings> {
    let (mut k, mut repeated, mut unit) = (0, false, if short { 2 } else { 4 });
    loop {
        match *bytes.get(k)? {
            0xf3 => repeated = true,
            0x66 => unit = 2,
            x if long && x & 0xf8 == 0x48 => unit = 8,
            x if long && x & 0xf0 == 0x40 => {}
            x @ (0xa4 | 0xaa) => return Some(Strings { copy: x == 0xa4, unit: 1, repeated }),
            x @ (0xa5 | 0xab) => return Some(Strings { copy: x == 0xa5, unit, repeated }),
            _ => return None,
        }
        k += 1;
    }
}

/// Whether an operation jumps to another inside its own instruction.
fn inner(o: &Op) -> bool {
    o.ins.first().is_some_and(|v| v.space == Space::Const)
}

/// What says that this one call never comes back: a number that's no function's address.
pub fn site(o: &Op) -> u32 {
    !(o.addr as u32)
}

/// Whether a call never comes back: what it calls is among those, or its own place where that's
/// only known there.
fn stops(o: &Op, never: &BTreeSet<u32>) -> bool {
    never.contains(&site(o)) || o.code == OpCode::Call && o.ins.first().is_some_and(|v| never.contains(&(v.offset as u32)))
}

impl Code {
    /// What has to never come back, as nothing is after a call of it; and whether this doesn't
    /// itself.
    pub fn never(&self) -> (Vec<u32>, bool) {
        let mut last = Vec::new();
        let mut comes = false;
        for (r, g) in &self.blocks {
            comes |= matches!(g, Go::Return | Go::Out(_));
            // By way of the slot an import's address is in, it's the import.
            if let (Go::Stop, Some(o)) = (g, self.ops.get(r.end - 1))
                && let (OpCode::Call | OpCode::CallIndirect, Some(v)) = (o.code, o.ins.first())
                && v.space == Space::Ram
            {
                last.push(v.offset as u32);
            }
        }
        (last, !comes)
    }

    /// Functions the compiler took to come back, whatever they do: there's code behind a call that
    /// nothing else gets to. Read with nothing said to stop.
    pub fn comes_back(&self, result: u32, image: &Image) -> BTreeSet<u32> {
        let to = |o: &Op| o.ins.first().filter(|v| v.space == Space::Ram).map(|v| v.offset as u32);
        // Where a jump through a table goes isn't known yet.
        if self.ops.iter().any(|o| o.code == OpCode::BranchIndirect) {
            return BTreeSet::new();
        }
        let jumps = |o: &&Op| matches!(o.code, OpCode::Branch | OpCode::BranchConditional);
        // One that takes its target's first instruction along was made to go to that ([`crate::jumps`]).
        let word = |a: u32| image.u32(a);
        let own = |o: &&Op| to(o).is_none_or(|a| word(a) != word(o.addr as u32 + 4));
        let reached: BTreeSet<u32> = self.ops.iter().filter(jumps).filter(own).filter_map(to).collect();
        let behind = |o: &Op| Some(o.addr as u32 + self.instructions.get(&(o.addr as u32))?);
        // The way out is written at a function's end whether anything gets there or not: more than that
        // has to be behind the call.
        let more = |a: u32| {
            for o in self.ops.iter().filter(|o| o.addr as u32 >= a) {
                match o.code {
                    OpCode::Return => return false,
                    OpCode::Store | OpCode::Call | OpCode::CallIndirect | OpCode::Branch | OpCode::BranchConditional => return true,
                    _ if o.out.is_some_and(|v| v.space == Space::Register && v.offset as u32 == result) => return true,
                    _ => {}
                }
            }
            false
        };
        let calls = self.ops.iter().filter(|o| o.code == OpCode::Call);
        calls.filter(|o| behind(o).is_some_and(|a| !reached.contains(&a) && more(a))).filter_map(to).collect()
    }

    /// Follow a function's code from its entry; `tables` says where jumps through one go.
    pub fn read(image: &Image, f: &Function, tables: &BTreeMap<u32, Vec<u32>>, never: &BTreeSet<u32>, lifter: &Lifter) -> Option<Self> {
        let mut lifted: BTreeMap<u32, (Vec<Op>, u32)> = BTreeMap::new();
        let mut todo = vec![f.entry];
        let (x86, long) = (lifter.processor.name.starts_with('x'), lifter.processor.word == 8);
        let mut text = BTreeMap::new();
        let mut loose = BTreeSet::new();
        let mut never = std::borrow::Cow::Borrowed(never);
        let (mut fractions, mut moves, mut states) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        while let Some(mut at) = todo.pop() {
            while f.holds(at) && !lifted.contains_key(&at) {
                let bytes = image.from(at)?;
                let (mut ops, n) = lifter.lift(bytes.get(..32).unwrap_or(bytes), u64::from(at)).ok()?;
                if let Some(s) = strings(bytes, long, image.short).filter(|_| x86) {
                    text.insert(at, s);
                    ops.clear();
                }
                let n = n.max(1);
                if x86
                    && !image.short
                    && let Some(own) = crate::built::instead(bytes, at, &ops, lifter)
                {
                    ops = own;
                }
                let mut n = n;
                if image.short {
                    if let Some((all, long)) = crate::short::searched(image, lifter, at).or_else(|| crate::short::shifted(image, at)) {
                        (ops, n) = (all, long);
                    }
                    crate::short::addresses(image, at, n, &mut ops)?;
                    fractions.extend(crate::short::fraction(&ops).then_some(at));
                    moves.extend(crate::short::pushes(&ops).then_some(at));
                    states.extend(crate::short::state(bytes).then_some(at));
                }
                crate::jumps::straighten(image, lifter, at, &mut ops, n);
                if lifter.processor.name == "powerpc" {
                    crate::jumps::asks_where(image, at, &mut ops);
                }
                if lifter.processor.name == "arm" {
                    crate::jumps::comes_back(image, at, &mut ops);
                    crate::armed::in_two_parts(image, lifter, at, &mut ops);
                }
                if lifter.processor.delay == Some(4) {
                    // One done along with a jump is among the jump's own.
                    for a in (at..at + n).step_by(4) {
                        // The loads and stores of the unit for fractions.
                        if image.u32(a).is_some_and(|w| matches!(w >> 26, 0x31 | 0x35 | 0x39 | 0x3d)) {
                            fractions.insert(at);
                        }
                        if let Some(whole) = crate::jumps::unaligned(image, lifter, a, (f.entry, f.end)) {
                            loose.insert(at);
                            crate::jumps::instead(image, lifter, a, at, &mut ops, &whole);
                        }
                        if let Some(o) = crate::jumps::greater(image, lifter, a) {
                            crate::jumps::instead(image, lifter, a, at, &mut ops, &o);
                        }
                    }
                }
                // What comes after a condition inside the instruction may not be done.
                let mut maybe = false;
                let mut on = true;
                for o in &ops {
                    match o.code {
                        OpCode::Branch | OpCode::BranchConditional if inner(o) => maybe |= o.code == OpCode::BranchConditional,
                        OpCode::BranchConditional => todo.extend(o.ins.first().map(|v| v.offset as u32)),
                        OpCode::Branch => {
                            todo.extend(o.ins.first().map(|v| v.offset as u32));
                            on = maybe;
                        }
                        OpCode::BranchIndirect | OpCode::Return => on = maybe,
                        OpCode::Pseudo(_) if crate::built::of(o).is_some_and(|b| !b.1.returns) => on = maybe,
                        // Later versions of Visual C++ put a trap where nothing comes back to.
                        OpCode::Call | OpCode::CallIndirect if stops(o, &never) || x86 && !image.short && bytes.get(n as usize) == Some(&0xcc) => {
                            if !stops(o, &never) {
                                never.to_mut().insert(site(o));
                            }
                            on = maybe;
                        }
                        _ => {}
                    }
                }
                todo.extend(tables.get(&at).into_iter().flatten());
                lifted.insert(at, (ops, n));
                if !on {
                    break;
                }
                at += n;
            }
        }
        let instructions = lifted.iter().map(|(at, l)| (*at, l.1)).collect();
        let thumb = lifter.processor.name == "thumb";
        let steps = if thumb || lifter.processor.name == "arm" {
            let flags: Vec<Varnode> =
                ["NG", "ZR", "CY", "OV", "tmpNG", "tmpZR", "tmpCY", "tmpOV", "shift_carry"].iter().filter_map(|n| lifter.register(n)).collect();
            let code = |at: u32| image.read(at, if thumb { 2 } else { 4 }).and_then(|b| Order { big: image.big }.get(b, 0, b.len() as u8)).map(|w| w as u32);
            when::steps(lifted, tables, thumb, &flags, &code)
        } else {
            lifted.into_iter().map(|(at, (ops, n))| Step { at, ops, next: at + n }).collect()
        };
        let mut c = Self::cut(f, steps, tables, &never)?;
        c.strings = text;
        c.instructions = instructions;
        c.loose = loose;
        c.fractions = fractions;
        c.moves = moves;
        c.states = states;
        Some(c)
    }

    fn cut(f: &Function, steps: Vec<Step>, tables: &BTreeMap<u32, Vec<u32>>, never: &BTreeSet<u32>) -> Option<Self> {
        let mut c = Self::default();
        // Code it goes on in may be before it, and it starts with its own all the same.
        let (mut steps, before): (Vec<Step>, Vec<Step>) = steps.into_iter().partition(|s| s.at >= f.entry);
        steps.extend(before);
        let mut first: BTreeMap<u32, usize> = BTreeMap::new();
        // Where each step's operations start, and the address after it.
        let mut each: Vec<(usize, u32)> = Vec::new();
        for Step { at, ops, next } in steps {
            let start = c.ops.len();
            first.insert(at, start);
            each.push((start, next));
            c.ops.extend(ops);
            // One that does nothing still has to be somewhere to go to.
            if c.ops.len() == start {
                let nothing = Varnode { space: Space::Const, offset: 0, size: 4 };
                c.ops.push(Op { addr: u64::from(at), code: OpCode::Copy, out: None, ins: vec![nothing] });
            }
        }
        // A conditional jump out of the function goes on elsewhere on one of its ways: that way gets
        // a place of its own, past all others.
        let mut leaves: BTreeMap<usize, usize> = BTreeMap::new();
        for k in 0..c.ops.len() {
            let o = &c.ops[k];
            if o.code == OpCode::BranchConditional
                && let Some(v) = o.ins.first().copied().filter(|v| v.space != Space::Const && !first.contains_key(&(v.offset as u32)))
            {
                let away = Op { addr: o.addr, code: OpCode::Branch, out: None, ins: vec![v] };
                leaves.insert(k, c.ops.len());
                c.ops.push(away);
            }
        }
        // The end of the instruction an operation is in, as a place in the list and an address.
        let ends = |k: usize| -> (usize, u32) {
            let i = each.partition_point(|a| a.0 <= k) - 1;
            (each.get(i + 1).map_or(c.ops.len(), |a| a.0), each[i].1)
        };
        let next = |k: usize| -> Option<usize> {
            let (end, after) = ends(k);
            if k + 1 < end { Some(k + 1) } else { first.get(&after).copied() }
        };
        let to = |k: usize| -> Result<usize, u32> {
            let Some(v) = c.ops[k].ins.first() else { return Err(0) };
            if v.space == Space::Const {
                let (end, after) = ends(k);
                let t = (k as i64 + signed(v.offset, v.size)) as usize;
                return if t < end { Ok(t) } else { first.get(&after).copied().ok_or(after) };
            }
            first.get(&(v.offset as u32)).copied().ok_or(v.offset as u32)
        };
        let entry = *first.get(&f.entry)?;
        let mut leaders = BTreeSet::from([entry]);
        let mut goes: BTreeMap<usize, Go> = BTreeMap::new();
        for (k, o) in c.ops.iter().enumerate() {
            let go = match o.code {
                OpCode::Branch => to(k).map_or_else(|a| Go::Out(Some(a)), Go::To),
                OpCode::BranchConditional => match (leaves.get(&k).map_or_else(|| to(k), |a| Ok(*a)), next(k)) {
                    (Ok(a), Some(b)) => Go::If(a, b),
                    _ => Go::Stop,
                },
                OpCode::BranchIndirect => match tables.get(&(o.addr as u32)) {
                    Some(t) if t.len() == 1 => Go::To(first.get(&t[0]).copied()?),
                    Some(t) => Go::Table(t.iter().map(|a| first.get(a).copied()).collect::<Option<Vec<_>>>()?),
                    None => Go::Out(None),
                },
                // One that goes back to a place it put there itself is a jump.
                OpCode::Return if tables.contains_key(&(o.addr as u32)) => first.get(tables[&(o.addr as u32)].first()?).copied().map(Go::To)?,
                OpCode::Return => Go::Return,
                OpCode::Call | OpCode::CallIndirect if stops(o, never) => Go::Stop,
                OpCode::Pseudo(_) if crate::built::of(o).is_some_and(|b| !b.1.returns) => Go::Stop,
                _ => match next(k) {
                    Some(n) if n == k + 1 => continue,
                    Some(n) => Go::To(n),
                    None => Go::Stop,
                },
            };
            match &go {
                Go::To(a) => _ = leaders.insert(*a),
                Go::If(a, b) => leaders.extend([*a, *b]),
                Go::Table(t) => leaders.extend(t),
                _ => {}
            }
            leaders.insert(k + 1);
            goes.insert(k, go);
        }
        let block = |l: usize| -> (Range<usize>, Go) {
            let stop = leaders.range(l + 1..).next().copied().unwrap_or(c.ops.len());
            match goes.range(l..stop).next() {
                Some((k, g)) => (l..k + 1, g.clone()),
                None => (l..stop, Go::To(stop)),
            }
        };
        // Only what's reached.
        let (mut seen, mut todo) = (BTreeSet::new(), vec![entry]);
        while let Some(l) = todo.pop() {
            if seen.insert(l) {
                match block(l).1 {
                    Go::To(a) => todo.push(a),
                    Go::If(a, b) => todo.extend([a, b]),
                    Go::Table(t) => todo.extend(t),
                    _ => {}
                }
            }
        }
        let number: HashMap<usize, usize> = seen.iter().enumerate().map(|(k, l)| (*l, k)).collect();
        let at = |a: usize| number.get(&a).copied().unwrap_or(0);
        let made = seen.iter().map(|l| {
            let (r, g) = block(*l);
            let g = match g {
                Go::To(a) => Go::To(at(a)),
                Go::If(a, b) => Go::If(at(a), at(b)),
                Go::Table(t) => Go::Table(t.into_iter().map(at).collect()),
                g => g,
            };
            (r, g)
        });
        let blocks = made.collect();
        c.blocks = blocks;
        Some(c)
    }
}

/// The blocks as the later stages take them, with nothing in them yet.
pub fn blocks(code: &Code) -> Vec<Block> {
    let mut starts = HashSet::new();
    let mut out: Vec<Block> = code
        .blocks
        .iter()
        .map(|(r, g)| {
            let succs = match g {
                Go::To(a) => vec![*a],
                Go::If(a, b) => vec![*a, *b],
                Go::Table(t) => t.clone(),
                _ => Vec::new(),
            };
            // Those in one instruction are told apart by how many of it are before each, and those of
            // which there are several have a name for each.
            let mut start = code.ops.get(r.start).map_or(0, |o| {
                let before = code.blocks.iter().filter(|b| b.0.start < r.start && code.ops.get(b.0.start).is_some_and(|x| x.addr == o.addr));
                o.addr as u32 + before.count() as u32
            });
            while !starts.insert(start) {
                start = start.wrapping_add(0x1000_0000);
            }
            Block { start, code: 0..0, preds: Vec::new(), succs, effects: Vec::new(), phis: Vec::new(), end: End::Stop }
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

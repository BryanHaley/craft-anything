//! 16-bit x86 code read as the 32-bit code it would be: a word is the processor's own number, two of
//! them the wide one, so everything after the lift works on it as on any 32-bit compiler's code.
//!
//! A number of two bytes becomes one of four, one of four one of eight. What it stands for in the
//! source ([`crate::language::Language::short`]) and how far apart places in memory are stay as they
//! were; the stack alone has twice the room ([`crate::ssa::Ssa::step`]), so that no two words of it
//! share a slot. A constant is widened with its sign, which keeps every comparison as it was.

mod blocks;
mod places;
mod settle;
mod whole;

pub use blocks::{asked, hops, thread};
pub use places::{adds, choices, stores};
pub use settle::{beyond, settle, tidy, upward};
pub use whole::{gives_two, half, whole};

use crate::image::Image;
use crate::laid::{Laid, Named};
use crate::pcode::{FloatOp, IntOp, IntSign, Lifter, Op, OpCode, PseudoOp, Space, Varnode, signed};
use std::collections::{BTreeSet, HashMap};

/// The processor's name.
pub const NAME: &str = "x86-16";

/// The segment registers as SLEIGH has them, two bytes apart, and where they're moved to.
const OLD: u64 = 0x100;
const NEW: u64 = 0x6000;
const ES: u64 = 0;
const CS: u64 = 1;
const SS: u64 = 2;
const DS: u64 = 3;

/// SI and DI.
pub const VARIABLES: [u32; 2] = [0x18, 0x1c];
/// From here on a home is a register that a variable of a block has.
pub const BLOCKS: u32 = 0x800;
/// From here on a home is a place on the stack, by how far down it is.
pub const PLACES: u32 = 0x1000;

/// The home that's so far from where the stack was on the way in.
pub fn place(k: i32) -> u32 {
    PLACES + (0x10_0000 - k).max(0) as u32
}

/// The home a place is, for a variable.
pub fn home(l: crate::ssa::Loc) -> Option<u32> {
    match l {
        crate::ssa::Loc::Reg(r) => Some(r).filter(|r| VARIABLES.contains(r)),
        crate::ssa::Loc::Slot(k) => Some(place(k)),
    }
}

/// Whether an instruction and the next step SI or DI the same way by one: what's there between them
/// is on the way to a step of two.
pub fn halfway(b: Option<&[u8]>) -> bool {
    matches!(b, Some([a @ (0x46 | 0x47 | 0x4e | 0x4f), b]) if a == b)
}

/// Whether a home is one a variable of the source has, and not a register things pass through.
pub fn is_home(r: u32) -> bool {
    VARIABLES.contains(&r) || r >= BLOCKS
}
/// The registers that hold the segment near data is in, which a function leaves alone.
pub const NEAR: [(u32, u32); 2] = [((NEW + 4 * SS) as u32, 4), ((NEW + 4 * DS) as u32, 4)];
/// The one that far data is reached through.
pub const FAR: (u32, u32) = ((NEW + 4 * ES) as u32, 4);

/// What a temporary of four bytes is when it isn't a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is {
    /// An address in the one segment of near data.
    Near,
    /// A segment and a place in it.
    Far,
    /// A fraction, which stays as it is.
    Fraction,
}

struct Widen {
    out: Vec<Op>,
    is: HashMap<(Space, u64), Is>,
    /// Instructions of the unit for fractions.
    fpu: bool,
    /// Temporaries of its own.
    own: u64,
    addr: u64,
    /// What's been loaded from each address since anything was stored: SLEIGH reads an operand each
    /// time it's named.
    loaded: Vec<(Varnode, Varnode)>,
}

fn segment(v: &Varnode) -> Option<u64> {
    (v.space == Space::Register && (OLD..OLD + 12).contains(&v.offset)).then(|| (v.offset - OLD) / 2)
}

impl Widen {
    fn of(&self, v: &Varnode) -> Option<Is> {
        self.is.get(&(v.space, v.offset)).copied()
    }

    /// The varnode as it's read from now on.
    fn wide(&self, v: &Varnode) -> Varnode {
        if let Some(k) = segment(v) {
            return Varnode { space: Space::Register, offset: NEW + 4 * k, size: 4 };
        }
        let size = match (v.size, self.of(v)) {
            (4, Some(Is::Near)) => 4,
            (4, Some(Is::Far)) => 8,
            (4, Some(Is::Fraction)) => 4,
            // The unit's own words of state.
            (2, _) if v.space == Space::Register && v.offset >= 0x1000 => 2,
            (n @ (2 | 4), _) => 2 * n,
            (n, _) => n,
        };
        let offset = if v.space == Space::Const && size != v.size { signed(v.offset, v.size) as u64 & mask(size) } else { v.offset };
        Varnode { offset, size, ..*v }
    }

    fn temp(&mut self, size: u32) -> Varnode {
        self.own += 0x10;
        Varnode { space: Space::Unique, offset: 0x7000_0000 + self.own, size }
    }

    fn push(&mut self, code: OpCode, out: Option<Varnode>, ins: Vec<Varnode>) {
        self.out.push(Op { addr: self.addr, code, out, ins });
    }

    /// A value put in a place as wide as the place is.
    fn put(&mut self, code: OpCode, out: Varnode, ins: Vec<Varnode>) {
        // The second byte of a register, and all above it that isn't there: its sign.
        if out.space == Space::Register && out.offset < 0x10 && out.offset % 4 == 1 && out.size == 1 {
            let t = self.temp(1);
            self.push(code, Some(t), ins);
            return self.push(OpCode::Int(IntOp::Extension(IntSign::Signed)), Some(Varnode { size: 3, ..out }), vec![t]);
        }
        if code == OpCode::Copy && ins[0].size != out.size {
            if ins[0].space == Space::Const {
                return self.push(code, Some(out), vec![Varnode { size: out.size, ..ins[0] }]);
            }
            return if ins[0].size < out.size {
                self.push(OpCode::Int(IntOp::Extension(IntSign::Unsigned)), Some(out), ins)
            } else {
                self.push(OpCode::Subpiece, Some(out), vec![ins[0], number(0, 4)])
            };
        }
        self.push(code, Some(out), ins);
    }

    fn op(&mut self, o: &Op) {
        let reg = |v: &Varnode, k: u64| segment(v) == Some(k);
        // Where the code is, is known.
        if o.out.as_ref().is_some_and(|v| reg(v, CS)) {
            return;
        }
        if let (OpCode::Pseudo(PseudoOp::CallOther), Some(out), [_, seg, at]) = (o.code, o.out, &o.ins[..]) {
            let near = [CS, SS, DS].iter().any(|k| reg(seg, *k));
            self.is.insert((out.space, out.offset), if near { Is::Near } else { Is::Far });
            let (to, from) = (self.wide(&out), [self.wide(seg), self.wide(at)]);
            return if near { self.push(OpCode::Copy, Some(to), vec![from[1]]) } else { self.push(OpCode::Piece, Some(to), from.to_vec()) };
        }
        // What's worked out from an address is one.
        if let (OpCode::Copy | OpCode::Int(IntOp::Add), Some(out)) = (o.code, o.out)
            && out.size == 4
            && let Some(k) = o.ins.iter().find_map(|v| self.of(v))
        {
            self.is.insert((out.space, out.offset), k);
        }
        if self.fpu
            && let Some(out) = o.out.filter(|v| v.size == 4 && !self.is.contains_key(&(v.space, v.offset)))
            && matches!(o.code, OpCode::Float(f) if f != FloatOp::Truncate)
        {
            self.is.insert((out.space, out.offset), Is::Fraction);
        }
        // Compilers keep string instructions going upwards.
        let up = |v: &Varnode| v.space == Space::Register && v.offset == 0x20a;
        let mut ins: Vec<Varnode> = o.ins.iter().map(|v| if up(v) { number(0, v.size) } else { self.wide(v) }).collect();
        let old = o.ins.first().map_or(0, |v| v.size);
        match o.code {
            // The upper word of two, and the two put together.
            OpCode::Subpiece if old == 4 && ins[0].size == 8 && ins[1].offset == 2 => ins[1].offset = 4,
            OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(_)) if old == 4 && ins[0].size == 8 && ins[1] == self.wide(&number(16, o.ins[1].size)) => {
                ins[1].offset = 32;
            }
            // An address goes up by what's added alone.
            OpCode::Int(IntOp::Add) if o.out.is_some_and(|v| self.of(&v).is_some()) => {
                let size = ins.iter().zip(&o.ins).find(|x| self.of(x.1).is_some()).map_or(4, |x| x.0.size);
                ins.iter_mut().filter(|v| v.space == Space::Const).for_each(|v| (v.offset, v.size) = (v.offset & mask(size), size));
            }
            _ => {}
        }
        // How far to shift is a number of its own.
        if let (OpCode::Int(IntOp::ShiftLeft | IntOp::ShiftRight(_)), Some(n)) = (o.code, ins.get_mut(1))
            && n.space == Space::Const
        {
            n.size = 4;
        }
        match o.out {
            Some(v) => {
                let v = self.wide(&v);
                let had = self.loaded.iter().find(|l| o.code == OpCode::Load && l.0 == ins[0] && l.1.size == v.size).map(|l| l.1);
                // Often it's the same temporary again.
                if had == Some(v) {
                    return;
                }
                self.loaded.retain(|l| l.0 != v && l.1 != v);
                if let Some(had) = had {
                    return self.push(OpCode::Copy, Some(v), vec![had]);
                }
                if o.code == OpCode::Load {
                    self.loaded.push((ins[0], v));
                }
                self.put(o.code, v, ins);
            }
            None => {
                self.loaded.clear();
                self.push(o.code, None, ins);
            }
        }
    }
}

fn number(v: u64, size: u32) -> Varnode {
    Varnode { space: Space::Const, offset: v, size }
}

fn mask(size: u32) -> u64 {
    if size >= 8 { u64::MAX } else { (1 << (8 * size)) - 1 }
}

/// An instruction's operations on the processor there would be.
pub fn widen(ops: &[Op], code: &[u8]) -> Vec<Op> {
    let first = code.iter().copied().find(|b| !matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x9b)).unwrap_or(0);
    let next = code.get(1).copied().unwrap_or(0) >> 3 & 7;
    let addr = ops.first().map_or(0, |o| o.addr);
    let mut w = Widen { out: Vec::new(), is: HashMap::new(), fpu: first & 0xf8 == 0xd8, own: 0, addr, loaded: Vec::new() };
    // Going round has no operator; near data's segment stays what it is.
    let round = matches!(first, 0xc0 | 0xc1 | 0xd0..=0xd3) && next < 4;
    let moves = first == 0xc5 || first == 0x8e && next == DS as u8;
    if round || moves {
        w.push(OpCode::Pseudo(PseudoOp::CallOther), None, vec![number(u64::from(first), 4)]);
        return w.out;
    }
    if w.fpu {
        // Loads and stores of fractions, going by what's done with what they bring.
        let whole = |v: &Varnode| {
            ops.iter().any(|o| match o.code {
                OpCode::Float(FloatOp::IntToFloat) => o.ins[0] == *v,
                OpCode::Float(FloatOp::Truncate) => o.out == Some(*v),
                _ => false,
            })
        };
        for v in ops.iter().filter(|o| matches!(o.code, OpCode::Load | OpCode::Store)).filter_map(|o| o.out.or(o.ins.get(1).copied())) {
            if v.size == 4 && !whole(&v) {
                w.is.insert((v.space, v.offset), Is::Fraction);
            }
        }
    }
    let calls = ops.iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect));
    for o in ops {
        let mut o = o.clone();
        // The way back is nothing the source says.
        if calls && o.code == OpCode::Store {
            o.ins[1] = number(0, 2);
        }
        w.op(&o);
    }
    w.out
}

/// Write the whole addresses an instruction has where it only had their lower halves; `None` when
/// it can't be told which of its numbers they are.
pub fn addresses(image: &Image, at: u32, n: u32, ops: &mut [Op]) -> Option<()> {
    for (place, to) in image.near.range(at..at + n) {
        let old = word(image, *place)?;
        if let Some(o) = ops.iter_mut().find(|o| matches!(o.code, OpCode::Call | OpCode::Branch)) {
            o.ins[0].offset = u64::from(*to);
            continue;
        }
        let code = image.read(at, n as usize)?;
        let same = code.windows(2).filter(|w| image.read(*place, 2) == Some(*w)).count();
        if same > 1 {
            return None;
        }
        for v in ops.iter_mut().flat_map(|o| o.ins.iter_mut()).filter(|v| v.space == Space::Const && v.size == 4 && v.offset == old) {
            v.offset = u64::from(*to);
        }
    }
    Some(())
}

/// Whether a name only tells the linker that an instruction is one for fractions.
pub fn marks(name: &str) -> bool {
    matches!(name.as_bytes(), [b'F', b'I' | b'J', b'A' | b'C' | b'D' | b'E' | b'S' | b'W', b'R', b'Q', b'Q'])
}

/// Whether an instruction puts what the unit for fractions says of itself in memory, for the next
/// to look at.
pub fn state(code: &[u8]) -> bool {
    let code = code.strip_prefix(&[0x9b]).unwrap_or(code);
    matches!(code, [0xdd, m, ..] if m >> 3 & 7 == 7 && m >> 6 != 3)
}

/// Whether an instruction loads or stores a fraction.
pub fn fraction(ops: &[Op]) -> bool {
    let whole = |o: &Op| matches!(o.code, OpCode::Float(FloatOp::IntToFloat | FloatOp::Truncate));
    ops.iter().any(|o| matches!(o.code, OpCode::Float(_))) && !ops.iter().any(whole)
}

/// The tables in code: places next to each other that each hold an address in it, and the values
/// looked for before them, where Borland's `switch` has those.
fn tables(l: &Laid) -> Vec<(u32, u32)> {
    let places: Vec<u32> = l.image.near.iter().filter(|(p, to)| l.image.is_code(**p) && l.image.is_code(**to)).map(|x| *x.0).collect();
    let runs = places.chunk_by(|a, b| b - a == 2).filter(|r| r.len() > 1);
    let whole = |r: &[u32]| {
        let long = 2 * r.len() as u32;
        let listed = l.image.near.values().any(|to| to + long == r[0]);
        (if listed { r[0] - long } else { r[0] }, r[0] + long)
    };
    runs.map(whole).collect()
}

/// Name the functions no other file can call, which these compilers' files don't: one that's called,
/// and one that starts where another's code has ended.
pub fn unnamed(l: &mut Laid) {
    use iced_x86::{Decoder, DecoderOptions, FlowControl};
    let ranges: Vec<(u32, u32)> = l.image.sections.iter().filter(|s| s.code).map(|s| (s.va, s.va + s.raw)).collect();
    let inside = |a: u32| ranges.iter().any(|r| (r.0..r.1).contains(&a));
    let data = tables(l);
    let named: BTreeSet<u32> = l.functions.iter().map(|f| f.at).collect();
    let (mut starts, mut away) = (named.clone(), false);
    starts.extend(ranges.iter().filter(|r| r.0 < r.1).map(|r| r.0));
    // Each round finds at least one more, and there can't be more than this.
    for _ in 0..10_000 {
        let mut more = BTreeSet::new();
        for (from, to) in &ranges {
            for first in starts.range(from..to) {
                let end = starts.range(first + 1..=*to).next().copied().unwrap_or(*to);
                // How far a jump goes, and whether nothing goes on from what's before.
                let (mut at, mut far, mut over) = (*first, *first, false);
                while at < end {
                    if let Some(t) = data.iter().find(|t| (t.0..t.1).contains(&at)) {
                        at = t.1;
                        continue;
                    }
                    let Some(code) = l.image.read(at, (end - at) as usize) else { break };
                    let skip = usize::from(matches!(code[0], 0x90 | 0));
                    let begins = matches!(code.get(skip..), Some([0x55, 0x8b, 0xec, ..] | [0x56 | 0x57, 0x55, 0x8b, 0xec, ..] | [0xc8, _, 0, 0, ..]));
                    if over && at > *first && at >= far && begins {
                        more.insert(at + skip as u32);
                        break;
                    }
                    let i = Decoder::with_ip(16, code, 0, DecoderOptions::NONE).decode();
                    let next = at + i.len().max(1) as u32;
                    let to = at.wrapping_add_signed(i32::from(i.near_branch16() as i16));
                    let flow = i.flow_control();
                    away |= i.mnemonic() == iced_x86::Mnemonic::Retf;
                    if flow == FlowControl::Call {
                        let filled = l.image.near.range(at..next).next().map(|x| *x.1);
                        more.extend(filled.or(i.is_call_near().then_some(to)).filter(|a| inside(*a)));
                    }
                    if matches!(flow, FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) && to < end {
                        far = far.max(to);
                    }
                    // Filling between the two doesn't go on either.
                    over = matches!(flow, FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch) || over && code[0] == 0x90;
                    at = next;
                }
            }
        }
        let before = starts.len();
        starts.extend(more);
        if starts.len() == before {
            break;
        }
    }
    for at in starts.difference(&named) {
        l.functions.push(Named { at: *at, size: 0, name: format!("static_{at:x}"), local: true, shared: false });
    }
    l.functions.sort_by_key(|f| f.at);
    // Called from any segment: the way back has two words.
    if away {
        l.convention = Some("x86-16-far");
    }
}

/// The word at an address, as wide as words are here.
pub fn word(image: &Image, at: u32) -> Option<u64> {
    let b = image.read(at, 2)?;
    Some(signed(u64::from(b[0]) | u64::from(b[1]) << 8, 2) as u64 & mask(4))
}

/// Whether an instruction puts something on top of the stack or takes it off.
pub fn pushes(ops: &[Op]) -> bool {
    let moves = |o: &Op| o.out.is_some_and(|v| v.space == Space::Register && v.offset == 0x10);
    ops.iter().any(moves) && ops.iter().any(|o| matches!(o.code, OpCode::Load | OpCode::Store))
}

/// Borland's `switch` over a list of values it looks through: `mov cx, n; mov bx, list` and a loop
/// that ends in a jump by the place found, all as one comparison after another; and its length.
pub fn searched(image: &Image, lifter: &Lifter, at: u32) -> Option<(Vec<Op>, u32)> {
    let b = image.from(at)?;
    let pair = |k: usize| Some(u32::from(*b.get(k)?) | u32::from(*b.get(k + 1)?) << 8);
    let (0xb9, 0xbb, [0x2e, 0x8b, 0x07]) = (*b.first()?, *b.get(3)?, b.get(6..9)?) else { return None };
    let (many, list) = (pair(1)?, *image.near.get(&(at + 4))?);
    // Compared with the value picked, wherever that is.
    let (compare, long) = lifter.lift(b.get(9..25)?, u64::from(at + 9)).ok()?;
    let k = 9 + long as usize;
    let ([0x74, _, 0x43, 0x43, 0xe2, _], true) = (b.get(k..k + 6)?, b[9] == 0x3b && (1..256).contains(&many)) else { return None };
    let (default, after) = match b[k + 6] {
        0xeb => ((k as u32 + 8).wrapping_add_signed(i32::from(b[k + 7] as i8)), k + 8),
        0xe9 => ((k as u32 + 9).wrapping_add_signed(i32::from(pair(k + 7)? as i16)), k + 9),
        _ => return None,
    };
    let (gap, end) = match b.get(after..after + 3)? {
        [0x2e, 0xff, 0x67] => (u32::from(*b.get(after + 3)?), after + 4),
        [0x2e, 0xff, 0xa7] => (pair(after + 3)?, after + 5),
        _ => return None,
    };
    if gap != 2 * many || at + k as u32 + 2 + u32::from(b[k + 1]) != at + after as u32 {
        return None;
    }
    let ax = Varnode { space: Space::Register, offset: 0, size: 4 };
    let equal = compare.iter().find(|o| matches!(o.code, OpCode::Int(IntOp::LessThan(IntSign::Unsigned))) && o.ins[0] == ax)?;
    let value = equal.ins[1];
    let addr = u64::from(at);
    let mut ops: Vec<Op> = compare
        .iter()
        .take_while(|o| !std::ptr::eq(*o, equal))
        .filter(|o| o.out.is_some_and(|v| v.space == Space::Unique))
        .map(|o| Op { addr, ..o.clone() })
        .collect();
    let place = |a: u32| Varnode { space: Space::Ram, offset: u64::from(a), size: 4 };
    for n in 0..many {
        let v = word(image, list + 2 * n)?;
        let to = *image.near.get(&(list + gap + 2 * n))?;
        let same = Varnode { space: Space::Unique, offset: 0x7100_0000 + 0x10 * u64::from(n), size: 1 };
        ops.push(Op { addr, code: OpCode::Int(IntOp::Equal), out: Some(same), ins: vec![value, number(v, 4)] });
        ops.push(Op { addr, code: OpCode::BranchConditional, out: None, ins: vec![place(to), same] });
    }
    ops.push(Op { addr, code: OpCode::Branch, out: None, ins: vec![place(at.wrapping_add(default))] });
    Some((ops, end as u32))
}

/// A number of two words shifted by one place, or in a loop by as many as CL says: `shl lo, 1; rcl
/// hi, 1` or `sar hi, 1; rcr lo, 1`, all as the one shift it is; and its length.
pub fn shifted(image: &Image, at: u32) -> Option<(Vec<Op>, u32)> {
    let b = image.from(at)?;
    // With no optimisation each test goes round a jump: to the end, or up again.
    if let [0x80, 0xf9, 0, 0x75, 3, 0xe9, _, _, 0xd1, x, 0xd1, y, 0xfe, 0xc9, 0x80, 0xf9, 0, 0x75, 3, 0xe9, _, _, 0xe9, ..] = b {
        return shifts(at, *x, *y, true).map(|o| (o, 25));
    }
    // Skipped when there's nothing to shift by.
    let guard = b.starts_with(&[0x0a, 0xc9, 0x74, 0x08]);
    // Or the test comes last, and is gone to first.
    let first = b.starts_with(&[0xeb, 0x06]);
    let b = if guard {
        &b[4..]
    } else if first {
        &b[2..]
    } else {
        b
    };
    let [0xd1, x, 0xd1, y, rest @ ..] = b else { return None };
    let last = first && rest.starts_with(&[0xfe, 0xc9, 0x0a, 0xc9, 0x75, 0xf6]);
    let round = last || rest.starts_with(&[0xfe, 0xc9, 0x75, 0xf8]);
    if (guard || first) && !round || first && !last {
        return None;
    }
    let long = match (guard, last, round) {
        (true, ..) => 12,
        (_, true, _) => 12,
        (_, _, true) => 8,
        _ => 4,
    };
    shifts(at, *x, *y, round).map(|o| (o, long))
}

/// The operations of such a shift, going by which registers its two instructions name.
fn shifts(at: u32, x: u8, y: u8, round: bool) -> Option<Vec<Op>> {
    if x >> 6 != 3 || y >> 6 != 3 {
        return None;
    }
    let (code, high, low) = match (x >> 3 & 7, y >> 3 & 7) {
        (4, 2) => (IntOp::ShiftLeft, y & 7, x & 7),
        (7, 3) => (IntOp::ShiftRight(IntSign::Signed), x & 7, y & 7),
        (5, 3) => (IntOp::ShiftRight(IntSign::Unsigned), x & 7, y & 7),
        _ => return None,
    };
    let register = |r: u8, size: u32| Varnode { space: Space::Register, offset: 4 * u64::from(r), size };
    let temp = |k: u64| Varnode { space: Space::Unique, offset: 0x7200_0000 + 0x10 * k, size: 8 };
    let addr = u64::from(at);
    let op = |code: OpCode, out: Varnode, ins: Vec<Varnode>| Op { addr, code, out: Some(out), ins };
    let count = if round { register(1, 1) } else { number(1, 1) };
    let mut ops = vec![
        op(OpCode::Piece, temp(0), vec![register(high, 4), register(low, 4)]),
        op(OpCode::Int(code), temp(1), vec![temp(0), count]),
        op(OpCode::Subpiece, register(low, 4), vec![temp(1), number(0, 4)]),
        op(OpCode::Subpiece, register(high, 4), vec![temp(1), number(4, 4)]),
    ];
    if round {
        ops.push(op(OpCode::Copy, register(1, 1), vec![number(0, 1)]));
    }
    Some(ops)
}

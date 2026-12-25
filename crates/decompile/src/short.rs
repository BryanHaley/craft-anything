//! 16-bit x86 code read as the 32-bit code it would be: a word is the processor's own number, two of
//! them the wide one, so everything after the lift works on it as on any 32-bit compiler's code.
//!
//! A number of two bytes becomes one of four, one of four one of eight. What it stands for in the
//! source ([`crate::language::Language::short`]) and how far apart places in memory are stay as they
//! were; the stack alone has twice the room ([`crate::ssa::Ssa::step`]), so that no two words of it
//! share a slot. A constant is widened with its sign, which keeps every comparison as it was.

use crate::image::Image;
use crate::laid::{Laid, Named};
use crate::pcode::{FloatOp, IntOp, IntSign, Lifter, Op, OpCode, PseudoOp, Space, Varnode, signed};
use crate::ssa::{End, Id, Kind, Ssa, Text};
use crate::tree::{self, Bin, Expr, Role, Source, Stmt, Ty, Var};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The processor's name.
pub const NAME: &str = "x86-16";

/// The segment registers as SLEIGH has them, two bytes apart, and where they're moved to.
const OLD: u64 = 0x100;
const NEW: u64 = 0x6000;
const ES: u64 = 0;
const CS: u64 = 1;
const SS: u64 = 2;
const DS: u64 = 3;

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
        let mut ins: Vec<Varnode> = o.ins.iter().map(|v| self.wide(v)).collect();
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
        match o.out {
            Some(v) => {
                let v = self.wide(&v);
                self.put(o.code, v, ins);
            }
            None => self.push(o.code, None, ins),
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
    let mut w = Widen { out: Vec::new(), is: HashMap::new(), fpu: first & 0xf8 == 0xd8, own: 0, addr };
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
        let old = image.read(*place, 2)?;
        let old = signed(u64::from(old[0]) | u64::from(old[1]) << 8, 2) as u64 & mask(4);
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

/// Put the halves of numbers of two words together, and those of far addresses.
pub fn whole(s: &mut Ssa) {
    comparisons(s);
    crate::pairs::join(s, false, &[]);
    let live = s.live();
    for id in (0..live.len()).filter(|k| live[*k]) {
        let addresses = match s.nodes[id].kind {
            Kind::Text(Text::Copy) => 2,
            Kind::Load | Kind::Store | Kind::Text(_) => 1,
            _ => continue,
        };
        for k in 0..addresses.min(s.nodes[id].ins.len()) {
            let at = s.nodes[id].ins[k];
            if let Some(new) = address(s, at) {
                s.nodes[id].ins[k] = new;
            }
        }
    }
    s.settle();
}

/// A segment and a place in it as one address and how far past it.
fn address(s: &mut Ssa, id: Id) -> Option<Id> {
    let id = s.resolve(id);
    let n = s.node(id).clone();
    if n.kind != Kind::Op(OpCode::Piece) || n.size != 8 {
        return None;
    }
    let (hi, mut lo) = (s.resolve(n.ins[0]), s.resolve(n.ins[1]));
    if let Some(w) = crate::pairs::one(s, hi, lo) {
        return Some(w);
    }
    // What's added to the lower half alone is added to the address.
    let mut more = Vec::new();
    for _ in 0..8 {
        let x = s.node(lo).clone();
        if x.kind != Kind::Op(OpCode::Int(IntOp::Add)) {
            return None;
        }
        let ways = [(x.ins[0], x.ins[1]), (x.ins[1], x.ins[0])];
        if let Some((w, by)) = ways.into_iter().find_map(|(a, b)| Some((crate::pairs::one(s, hi, a)?, b))) {
            more.push(by);
            return Some(more.into_iter().rev().fold(w, |at, by| {
                let by = match s.constant(by) {
                    Some(c) => s.number(signed(c, 4) as u64, 8, id),
                    None => s.derived(OpCode::Int(IntOp::Extension(IntSign::Signed)), vec![by], 8, id),
                };
                s.derived(OpCode::Int(IntOp::Add), vec![at, by], 8, id)
            }));
        }
        more.push(s.resolve(x.ins[1]));
        lo = s.resolve(x.ins[0]);
    }
    None
}

/// Whether every way back leaves something in the upper word's register that nothing else is for.
pub fn gives_two(s: &Ssa) -> bool {
    let mut bare = s.clone();
    let zero = bare.number(0, 4, 0);
    for b in &mut bare.blocks {
        if let End::Return { eax, st0, .. } = b.end {
            b.end = End::Return { eax, edx: zero, st0 };
        }
    }
    let live = bare.live();
    let mut any = false;
    let all = s.blocks.iter().all(|b| {
        let End::Return { eax, edx, .. } = b.end else { return true };
        any = true;
        let (hi, lo) = (s.node(edx), s.node(eax));
        let from = |n: &crate::ssa::Node| (n.kind == Kind::Op(OpCode::Subpiece)).then(|| s.resolve(n.ins[0]));
        let number = |k: &Kind| matches!(k, Kind::Op(OpCode::Int(IntOp::Multiply | IntOp::Divide(_) | IntOp::Remainder(_))));
        // Multiplying and dividing leave something there whether it's wanted or not.
        let left = |n: &crate::ssa::Node| number(&n.kind) || from(n).is_some_and(|x| number(&s.node(x).kind));
        match hi.kind {
            _ if from(hi).is_some() && from(hi) == from(lo) && !left(hi) => true,
            Kind::Undef | Kind::Entry(_) | Kind::Gave(_) => false,
            _ => !live[s.resolve(edx) as usize] && !left(hi),
        }
    });
    any && all
}

/// How one place on the stack is used: how wide, how often with a sign and without one, and whether
/// as anything but one number.
#[derive(Default)]
struct Used {
    sizes: BTreeSet<(u32, bool)>,
    signed: u32,
    unsigned: u32,
    stored: u32,
    met: u32,
    other: bool,
}

/// Every place on the stack that's always read and written whole is a variable, with the sign that
/// what's done with it goes by.
///
/// Microsoft's compilers give a fraction back at an address, `fac`.
pub fn settle(s: &mut Source, fac: Option<u32>) {
    if let Some(at) = fac {
        given_back(s, at);
    }
    far(s);
    let mut used: BTreeMap<Var, Used> = BTreeMap::new();
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::At(t, a) if let Expr::Local(v, 0) = **a => {
            let u = used.entry(v).or_default();
            u.sizes.insert((t.size(), t.is_float()));
            *if matches!(t, Ty::Int(_, false)) { &mut u.unsigned } else { &mut u.signed } += 1;
        }
        // Each place is also met by itself, inside what reads it.
        Expr::Local(v, k) => {
            let u = used.entry(*v).or_default();
            u.met += 1;
            u.other |= *k != 0;
        }
        _ => {}
    });
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, Expr::Local(v, 0), ..) = x {
            let u = used.entry(*v).or_default();
            u.stored += 1;
            u.sizes.insert((t.size(), t.is_float()));
        }
    });
    let mut own: BTreeMap<Var, Ty> = BTreeMap::new();
    for (v, u) in &used {
        let [(size, float)] = u.sizes.iter().copied().collect::<Vec<_>>()[..] else { continue };
        let Some(slot) = s.vars.get_mut(*v).filter(|_| !u.other && u.met == u.signed + u.unsigned + u.stored) else { continue };
        match slot.role {
            Role::Object(_) => slot.role = Role::Local,
            Role::Param(_) => {}
            _ => continue,
        }
        slot.ty = match (float, size) {
            (true, n) => Ty::Float(n),
            // A small number's sign shows each time it's widened, a word's only sometimes.
            (_, 1) => Ty::Int(1, u.signed >= u.unsigned),
            (_, n) => Ty::Int(n, u.unsigned == 0),
        };
        own.insert(*v, slot.ty);
    }
    for (t, v) in &mut s.params {
        if let Some(own) = v.and_then(|v| own.get(&v)) {
            *t = *own;
        }
    }
    tree::each_expr_mut(&mut s.body, &mut |e| {
        if let Expr::At(t, a) = e
            && let Expr::Local(v, 0) = **a
            && let Some(ty) = own.get(&v)
        {
            *e = if t == ty { Expr::Var(v) } else { Expr::Cast(*t, Box::new(Expr::Var(v))) };
        }
    });
    // A word's sign only matters to some operators.
    let vars = s.vars.clone();
    let bare = |x: &mut Expr| {
        if let Expr::Cast(Ty::Int(4, _), y) = x
            && let Expr::Var(v) = **y
            && matches!(vars[v].ty, Ty::Int(4, _))
        {
            *x = Expr::Var(v);
        }
    };
    tree::each_expr_mut(&mut s.body, &mut |e| match e {
        Expr::Bin(Bin::Add | Bin::Sub | Bin::Mul | Bin::And | Bin::Or | Bin::Xor | Bin::Eq | Bin::Ne, a, b) => {
            bare(a);
            bare(b);
        }
        Expr::At(_, a) => bare(a),
        Expr::Call(c) => c.args.iter_mut().for_each(bare),
        _ => {}
    });
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(_, Expr::Local(v, 0), e, _) = x
                && own.contains_key(v)
            {
                *x = Stmt::Set(*v, e.clone());
            }
            if let Stmt::Set(_, e) | Stmt::Store(_, _, e, _) | Stmt::Return(Some(e)) = x {
                bare(e);
            }
        }
    });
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
    let word = |k: usize| Some(u32::from(*b.get(k)?) | u32::from(*b.get(k + 1)?) << 8);
    let (0xb9, 0xbb, [0x2e, 0x8b, 0x07]) = (*b.first()?, *b.get(3)?, b.get(6..9)?) else { return None };
    let (many, list) = (word(1)?, *image.near.get(&(at + 4))?);
    // Compared with the value picked, wherever that is.
    let (compare, long) = lifter.lift(b.get(9..25)?, u64::from(at + 9)).ok()?;
    let k = 9 + long as usize;
    let ([0x74, _, 0x43, 0x43, 0xe2, _], true) = (b.get(k..k + 6)?, b[9] == 0x3b && (1..256).contains(&many)) else { return None };
    let (default, after) = match b[k + 6] {
        0xeb => ((k as u32 + 8).wrapping_add_signed(i32::from(b[k + 7] as i8)), k + 8),
        0xe9 => ((k as u32 + 9).wrapping_add_signed(i32::from(word(k + 7)? as i16)), k + 9),
        _ => return None,
    };
    let (gap, end) = match b.get(after..after + 3)? {
        [0x2e, 0xff, 0x67] => (u32::from(*b.get(after + 3)?), after + 4),
        [0x2e, 0xff, 0xa7] => (word(after + 3)?, after + 5),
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
        let v = image.read(list + 2 * n, 2)?;
        let to = *image.near.get(&(list + gap + 2 * n))?;
        let same = Varnode { space: Space::Unique, offset: 0x7100_0000 + 0x10 * u64::from(n), size: 1 };
        let v = signed(u64::from(v[0]) | u64::from(v[1]) << 8, 2) as u64 & mask(4);
        ops.push(Op { addr, code: OpCode::Int(IntOp::Equal), out: Some(same), ins: vec![value, number(v, 4)] });
        ops.push(Op { addr, code: OpCode::BranchConditional, out: None, ins: vec![place(to), same] });
    }
    ops.push(Op { addr, code: OpCode::Branch, out: None, ins: vec![place(at.wrapping_add(default))] });
    Some((ops, end as u32))
}

/// Which of two numbers is more, by both halves: less, the same or more, for each.
const WAYS: [i8; 3] = [-1, 0, 1];

/// A comparison of two numbers of one word: the two, whether it goes by the sign, and for which
/// ways it holds.
fn compared(s: &Ssa, id: Id) -> Option<((Id, Id), Option<IntSign>, [bool; 3])> {
    let n = s.node(id);
    let Kind::Op(o) = n.kind else { return None };
    if o == OpCode::Bool(crate::pcode::BoolOp::Negate) {
        let (p, sign, holds) = compared(s, n.ins[0])?;
        return Some((p, sign, holds.map(|h| !h)));
    }
    let (sign, holds) = match o {
        OpCode::Int(IntOp::Equal) => (None, [false, true, false]),
        OpCode::Int(IntOp::NotEqual) => (None, [true, false, true]),
        OpCode::Int(IntOp::LessThan(g)) => (Some(g), [true, false, false]),
        OpCode::Int(IntOp::LessThanOrEqual(g)) => (Some(g), [true, true, false]),
        _ => return None,
    };
    (s.node(n.ins[0]).size == 4).then(|| ((s.resolve(n.ins[0]), s.resolve(n.ins[1])), sign, holds))
}

/// Two words are the same value.
fn same(s: &Ssa, a: Id, b: Id) -> bool {
    let (x, y) = (s.node(a), s.node(b));
    a == b
        || s.constant(a).is_some() && s.constant(a) == s.constant(b)
        // Looked at again with nothing between but this.
        || x.kind == Kind::Load && y.kind == Kind::Load && x.size == y.size && crate::copies::apart(s, x.ins[0]) == crate::copies::apart(s, y.ins[0])
}

/// Blocks that compare two numbers of two words, the upper halves first, are one comparison.
pub fn comparisons(s: &mut Ssa) {
    for a in 0..s.blocks.len() {
        // The lower halves' sides may be found the other way round.
        let sure = |f: &Found| mates(s, f.upper.0, f.lower.0) + mates(s, f.upper.1, f.lower.1);
        let found = [false, true].into_iter().filter_map(|turn| comparison(s, a, turn)).rev().max_by_key(sure);
        if let Some(f) = found {
            join(s, a, &f);
        }
    }
}

/// How sure it is that two words are the upper and the lower half of one number; less than nothing
/// when they aren't.
fn mates(s: &Ssa, hi: Id, lo: Id) -> i32 {
    let (h, l) = (s.node(hi), s.node(lo));
    let part = |n: &crate::ssa::Node| (n.kind == Kind::Op(OpCode::Subpiece)).then(|| (s.resolve(n.ins[0]), s.constant(n.ins[1])));
    match (&h.kind, &l.kind) {
        (Kind::Const(_), Kind::Const(_)) => 1,
        (Kind::Const(_), _) | (_, Kind::Const(_)) => 0,
        (Kind::Load, Kind::Load) => {
            let ((a, j), (b, k)) = (crate::copies::apart(s, h.ins[0]), crate::copies::apart(s, l.ins[0]));
            let gap = if a == crate::copies::From::Stack { 4 } else { 2 };
            if a == b && j == k + gap { 3 } else { -3 }
        }
        (Kind::Load, _) | (_, Kind::Load) => -1,
        _ => match (part(h), part(l)) {
            (Some((x, Some(4))), Some((y, Some(0)))) if x == y => 3,
            _ => 1,
        },
    }
}

/// One found: the blocks after the first, the halves (upper, then lower), the operator, whether the
/// sides trade places, and where to go when it holds and when not.
struct Found {
    rest: Vec<usize>,
    upper: (Id, Id),
    lower: (Id, Id),
    op: IntOp,
    turned: bool,
    to: (usize, usize),
}

fn comparison(s: &Ssa, a: usize, turn: bool) -> Option<Found> {
    let ends = |b: usize| if let End::If { cond, yes, no } = s.blocks[b].end { Some((compared(s, cond)?, yes, no)) } else { None };
    let (((x, y), _, _), ..) = ends(a)?;
    // Looked at again, both have to be as they were.
    let read = [x, y].iter().filter(|i| s.node(**i).kind == Kind::Load).map(|i| s.node(*i).at).min().unwrap_or(u32::MAX);
    if s.blocks[a].effects.iter().any(|e| s.node(*e).kind != Kind::Load && s.node(*e).at > read) {
        return None;
    }
    // Each block after it, only there for this.
    let quiet = |b: usize, from: &[usize]| {
        s.blocks[b].preds.len() == 1
            && from.contains(&s.blocks[b].preds[0])
            && s.blocks[b].phis.is_empty()
            && s.blocks[b].effects.iter().all(|e| s.node(*e).kind == Kind::Load)
    };
    let mut chain = vec![a];
    let (mut lower, mut upper_sign, mut lower_sign) = (None, None, None);
    // Which way the sides go in each: the same as in the first, or turned round.
    let mut ways: Vec<(usize, bool, bool)> = Vec::new();
    let mut k = 0;
    while k < chain.len() && chain.len() < 5 {
        let b = chain[k];
        let ((p, sign, _), yes, no) = ends(b)?;
        let is = |q: (Id, Id)| if same(s, p.0, q.0) && same(s, p.1, q.1) { Some(false) } else { (same(s, p.0, q.1) && same(s, p.1, q.0)).then_some(true) };
        if let Some(t) = is((x, y)) {
            upper_sign = upper_sign.or(sign);
            ways.push((b, true, t));
        } else {
            let q = *lower.get_or_insert(p);
            ways.push((b, false, is(q)?));
            lower_sign = lower_sign.or(sign);
        }
        for t in [yes, no] {
            if !chain.contains(&t)
                && quiet(t, &chain)
                && ends(t).is_some_and(|((q, ..), ..)| {
                    let one = |r: (Id, Id)| same(s, q.0, r.0) && same(s, q.1, r.1) || same(s, q.0, r.1) && same(s, q.1, r.0);
                    one((x, y)) || lower.is_none_or(one)
                })
            {
                chain.push(t);
            }
        }
        k += 1;
    }
    let (lx, ly) = lower?;
    if lower_sign == Some(IntSign::Signed) {
        return None;
    }
    let go = |high: i8, low: i8| -> Option<usize> {
        let mut b = a;
        for _ in 0..6 {
            let Some((_, upper, turned)) = ways.iter().find(|w| w.0 == b) else { return Some(b) };
            let ((_, _, holds), yes, no) = ends(b)?;
            let way = if *upper { high } else { low } * if *turned != (turn && !upper) { -1 } else { 1 };
            b = if holds[(way + 1) as usize] { yes } else { no };
        }
        None
    };
    let [less, equal, more] = [go(0, -1)?, go(0, 0)?, go(0, 1)?];
    if WAYS.iter().any(|l| go(-1, *l) != Some(less) || go(1, *l) != Some(more)) {
        return None;
    }
    let sign = upper_sign.unwrap_or(IntSign::Signed);
    let (op, turned, to) = match () {
        () if less == more && less != equal => (IntOp::Equal, false, (equal, less)),
        () if less == equal && more != equal => (IntOp::LessThanOrEqual(sign), false, (less, more)),
        () if more == equal && less != equal => (IntOp::LessThan(sign), false, (less, more)),
        () => return None,
    };
    Some(Found { rest: chain[1..].to_vec(), upper: (x, y), lower: if turn { (ly, lx) } else { (lx, ly) }, op, turned, to })
}

fn join(s: &mut Ssa, a: usize, f: &Found) {
    // What each way brings along has to be the same from every block it's left by.
    let from: Vec<usize> = std::iter::once(a).chain(f.rest.iter().copied()).collect();
    for t in [f.to.0, f.to.1] {
        let ways: Vec<usize> = s.blocks[t].preds.iter().enumerate().filter(|p| from.contains(p.1)).map(|p| p.0).collect();
        for phi in &s.blocks[t].phis {
            let n = s.node(*phi);
            if n.ins.len() != s.blocks[t].preds.len() || ways.iter().any(|k| s.resolve(n.ins[*k]) != s.resolve(n.ins[ways[0]])) {
                return;
            }
        }
    }
    let last = s.nodes.iter().filter(|n| n.block as usize == a).map(|n| n.at).max().unwrap_or(0);
    let mut at = last;
    let mut kept = Vec::new();
    for b in &f.rest {
        for e in std::mem::take(&mut s.blocks[*b].effects) {
            at += 1;
            kept.push(e);
            s.blocks[a].effects.push(e);
        }
        for n in s.nodes.iter_mut().filter(|n| n.block as usize == *b) {
            n.block = a as u32;
            n.at = at;
        }
    }
    let pairs = [(f.upper.0, f.lower.0), (f.upper.1, f.lower.1)];
    let whole = pairs.map(|(hi, lo)| crate::pairs::one(s, hi, lo).unwrap_or_else(|| s.derived(OpCode::Piece, vec![hi, lo], 8, lo)));
    let ins = if f.turned { vec![whole[1], whole[0]] } else { whole.to_vec() };
    let cond = s.derived(OpCode::Int(f.op), ins, 1, f.upper.0);
    s.nodes[cond as usize].at = at + 1;
    let (yes, no) = f.to;
    for b in &f.rest {
        (s.blocks[*b].preds, s.blocks[*b].succs, s.blocks[*b].end) = (Vec::new(), Vec::new(), End::Stop);
    }
    for t in [yes, no] {
        let ways: Vec<usize> = s.blocks[t].preds.iter().enumerate().filter(|p| from.contains(p.1)).map(|p| p.0).collect();
        for k in ways.iter().skip(1).rev() {
            s.blocks[t].preds.remove(*k);
            for phi in s.blocks[t].phis.clone() {
                s.nodes[phi as usize].ins.remove(*k);
            }
        }
        if let Some(k) = ways.first() {
            s.blocks[t].preds[*k] = a;
        }
    }
    s.blocks[a].succs = vec![yes, no];
    s.blocks[a].end = End::If { cond, yes, no };
}

/// A number of two words shifted by one place, or in a loop by as many as CL says: `shl lo, 1; rcl
/// hi, 1` or `sar hi, 1; rcr lo, 1`, all as the one shift it is; and its length.
pub fn shifted(image: &Image, at: u32) -> Option<(Vec<Op>, u32)> {
    let b = image.from(at)?;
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
    if (guard || first) && !round || first && !last || x >> 6 != 3 || y >> 6 != 3 {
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
    let long = match (guard, last, round) {
        (true, ..) | (_, false, true) => 8 + if guard { 4 } else { 0 },
        (_, true, _) => 12,
        _ => 4,
    };
    Some((ops, long))
}

/// Where an address starts: what isn't added to it.
fn start(a: &Expr) -> &Expr {
    match a {
        Expr::Bin(Bin::Add | Bin::Sub, x, _) if !matches!(**x, Expr::Cast(..) | Expr::Num(..)) => start(x),
        a => a,
    }
}

/// Places on the stack that hold a far address: something is reached through them, or only the
/// place in the segment goes up.
fn far(s: &mut Source) {
    let place = |e: &Expr| match e {
        Expr::At(Ty::Int(n, _), a) if let Expr::Local(v, 0) = **a => Some((v, *n)),
        _ => None,
    };
    let steps = |x: &Stmt| match x {
        Stmt::Store(Ty::Int(4, _), Expr::Local(v, 0), Expr::Bin(o @ (Bin::Add | Bin::Sub), y, by), _) if place(y) == Some((*v, 4)) => {
            Some((*v, *o, (**by).clone()))
        }
        _ => None,
    };
    // How often each is met at all, and how often as an address.
    let (mut met, mut fine, mut known): (BTreeMap<Var, u32>, BTreeMap<Var, u32>, BTreeSet<Var>) = Default::default();
    let mut through = |a: &Expr| known.extend(place(start(a)).filter(|p| p.1 == 8).map(|p| p.0));
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::Local(v, _) => *met.entry(*v).or_default() += 1,
        Expr::At(_, a) => {
            if let Some((v, 8)) = place(e) {
                *fine.entry(v).or_default() += 1;
            }
            through(a);
        }
        _ => {}
    });
    let mut stepped = BTreeSet::new();
    tree::each_stmt(&s.body, &mut |x| {
        if let Some((v, ..)) = steps(x) {
            *fine.entry(v).or_default() += 2;
            stepped.insert(v);
        } else if let Stmt::Store(t, a, ..) = x {
            through(a);
            if let (Expr::Local(v, 0), Ty::Int(8, _)) = (a, t) {
                *fine.entry(*v).or_default() += 1;
            }
        }
    });
    known.extend(stepped);
    known.retain(|v| met.get(v) == fine.get(v));
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Some((v, o, by)) = steps(x).filter(|p| known.contains(&p.0)) {
                let whole = Expr::At(Ty::Int(8, true), Box::new(Expr::Local(v, 0)));
                *x = Stmt::Store(Ty::Int(8, true), Expr::Local(v, 0), Expr::bin(o, whole, Expr::Cast(Ty::Int(8, true), Box::new(by))), 0);
            }
        }
    });
    s.far = known;
}

/// A fraction put where Microsoft's compilers give them back, and its address returned, is returned.
fn given_back(s: &mut Source, at: u32) {
    let mut size = None;
    tree::each_body_mut(&mut s.body, &mut |b| {
        for k in 1..b.len() {
            if let (Stmt::Store(Ty::Float(n), Expr::Global(a), e, _), Stmt::Return(Some(Expr::Global(c)))) = (&b[k - 1], &b[k])
                && (*a, *c) == (at, at)
            {
                size = size.max(Some(*n));
                b[k] = Stmt::Return(Some(e.clone()));
                b[k - 1] = Stmt::Label(0);
            }
        }
        b.retain(|x| *x != Stmt::Label(0));
    });
    if let Some(n) = size {
        s.gives = Some(Ty::Float(n));
    }
}

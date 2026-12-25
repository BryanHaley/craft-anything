//! Sums that stand for something else: a division by a constant done as a multiplication, what's
//! left of one, bytes turned round, a multiplication done in shifts. Each compiler has its own ways,
//! so none is looked for by its steps: what the steps give for well-chosen numbers says what they are.

use crate::pcode::{BoolOp, IntOp, IntSign, OpCode, signed};
use crate::ssa::{Id, Kind, Ssa};

/// Bytes the other way round, as an operation with a name of its own.
pub const SWAP: &str = "bswap";

/// The upper half of a multiplication of two numbers of eight bytes, with a sign and without.
pub const HIGH: [&str; 2] = ["mulh", "umulh"];

fn mask(size: u32) -> u128 {
    if size >= 16 { u128::MAX } else { (1u128 << (8 * size)) - 1 }
}

fn wide(v: u128, size: u32) -> i128 {
    let s = 128 - 8 * size.clamp(1, 16);
    ((v << s) as i128) >> s
}

/// What a value is when `x` is `v`, `None` when it depends on anything else.
fn given(s: &Ssa, id: Id, x: Id, v: u128, depth: u32) -> Option<u128> {
    let id = s.resolve(id);
    if id == x {
        return Some(v);
    }
    let n = s.node(id);
    if let Kind::Const(c) = n.kind {
        return Some(u128::from(c) & mask(n.size));
    }
    let Kind::Op(op) = n.kind else { return None };
    if depth > 12 || n.size > 16 {
        return None;
    }
    let get = |k: usize| given(s, *n.ins.get(k)?, x, v, depth + 1);
    let size = |k: usize| n.ins.get(k).map_or(4, |i| s.node(*i).size);
    let a = get(0)?;
    use IntSign::{Signed, Unsigned};
    let r = match op {
        OpCode::Copy => a,
        OpCode::Piece => a.checked_shl(8 * size(1))? | get(1)?,
        OpCode::Subpiece => a.checked_shr(8 * get(1)? as u32)?,
        OpCode::Int(o) => match o {
            IntOp::Extension(Unsigned) => a,
            IntOp::Extension(Signed) => wide(a, size(0)) as u128,
            IntOp::Negate => a.wrapping_neg(),
            IntOp::Bitwise(BoolOp::Negate) => !a,
            _ => {
                let b = get(1)?;
                let many = || u32::try_from(b).ok().filter(|b| *b < 8 * n.size);
                match o {
                    IntOp::Add => a.wrapping_add(b),
                    IntOp::Subtract => a.wrapping_sub(b),
                    IntOp::Multiply => a.wrapping_mul(b),
                    IntOp::Bitwise(BoolOp::And) => a & b,
                    IntOp::Bitwise(BoolOp::Or) => a | b,
                    IntOp::Bitwise(BoolOp::Xor) => a ^ b,
                    IntOp::ShiftLeft => a << many()?,
                    IntOp::ShiftRight(Unsigned) => a >> many()?,
                    IntOp::ShiftRight(Signed) => (wide(a, size(0)) >> many()?) as u128,
                    IntOp::Divide(Unsigned) => a.checked_div(b)?,
                    IntOp::Divide(Signed) => wide(a, size(0)).checked_div(wide(b, size(1)))? as u128,
                    _ => return None,
                }
            }
        },
        _ => return None,
    };
    Some(r & mask(n.size))
}

/// Numbers that tell a division by `d` from anything near it.
fn trials(d: i128, size: u32) -> Vec<u128> {
    let top = 1i128 << (8 * size);
    let mut out: Vec<i128> = vec![0, 1, 2, 3, top / 2 - 1, top / 2, top / 2 + 1, top - 1, top - 2, top / 3, top / 5, top / 7 * 5];
    let step = d.abs().max(1);
    for k in [1, 2, 3, 7, 100, 12345, top / 2 / step, top / step, top / 4 / step] {
        for e in [-1, 0, 1] {
            out.push(k * step + e);
            out.push(top - k * step + e);
        }
    }
    out.into_iter().map(|v| v as u128 & mask(size)).collect()
}

/// Whether a value is what `f` gives, for all of a list of numbers.
fn is(s: &Ssa, id: Id, x: Id, list: &[u128], f: &dyn Fn(u128) -> Option<u128>) -> bool {
    let m = mask(s.node(id).size);
    list.iter().all(|v| matches!((given(s, id, x, *v, 0), f(*v)), (Some(a), Some(b)) if a == b & m))
}

/// Every value a value is worked out from, near first.
fn under(s: &Ssa, id: Id) -> Vec<Id> {
    let mut out = vec![s.resolve(id)];
    let mut k = 0;
    while k < out.len() && out.len() < 40 {
        let n = s.node(out[k]);
        if matches!(n.kind, Kind::Op(OpCode::Int(_) | OpCode::Piece | OpCode::Subpiece | OpCode::Copy)) {
            for i in &n.ins {
                let i = s.resolve(*i);
                if !out.contains(&i) {
                    out.push(i);
                }
            }
        }
        k += 1;
    }
    out
}

/// A value without what makes it wider.
fn narrowest(s: &Ssa, id: Id) -> Id {
    let n = s.node(id);
    if let Kind::Op(OpCode::Int(IntOp::Extension(_))) = n.kind { narrowest(s, n.ins[0]) } else { s.resolve(id) }
}

/// What's divided and by what, with the sign it's done with.
fn division(s: &Ssa, id: Id) -> Option<(Id, i64, IntSign)> {
    for m in under(s, id) {
        let n = s.node(m);
        if n.kind != Kind::Op(OpCode::Int(IntOp::Multiply)) {
            continue;
        }
        let Some(c) = n.ins.iter().find_map(|i| s.constant(narrowest(s, *i))) else { continue };
        if c < 0x1000 {
            continue;
        }
        let Some(x) = n.ins.iter().map(|i| narrowest(s, *i)).find(|i| s.constant(*i).is_none()) else { continue };
        // What's shifted down first is shifted for the division.
        let mut all = vec![x];
        let y = s.node(x);
        if matches!(y.kind, Kind::Op(OpCode::Int(IntOp::ShiftRight(_)))) {
            all.insert(0, narrowest(s, y.ins[0]));
        }
        for x in all {
            let size = s.node(x).size;
            if !matches!(size, 4 | 8) {
                continue;
            }
            for sign in [IntSign::Unsigned, IntSign::Signed] {
                let big = if sign == IntSign::Signed { mask(size) >> 1 } else { mask(size) };
                let Some(q) = given(s, id, x, big, 0) else { break };
                let q = if sign == IntSign::Signed { wide(q, s.node(id).size) } else { q as i128 };
                if q == 0 || q.unsigned_abs() > big / 2 {
                    continue;
                }
                let near = big as i128 / q;
                for d in [near, near - 1, near + 1] {
                    let f = |v: u128| -> Option<u128> {
                        Some(if sign == IntSign::Signed { wide(v, size).checked_div(d)? as u128 } else { v.checked_div(u128::try_from(d).ok()?)? })
                    };
                    if d.abs() > 2 && is(s, id, x, &trials(d, size), &f) {
                        return Some((x, i64::try_from(d).ok()?, sign));
                    }
                }
            }
        }
    }
    None
}

/// What's left of a division that's already found.
fn rest(s: &Ssa, id: Id) -> Option<(Id, i64, IntSign)> {
    under(s, id).into_iter().skip(1).find_map(|q| {
        let n = s.node(q);
        let Kind::Op(OpCode::Int(IntOp::Divide(sign))) = n.kind else { return None };
        let (x, size) = (s.resolve(n.ins[0]), n.size);
        let d = i128::from(signed(s.constant(n.ins[1])?, size));
        let f = |v: u128| Some(if sign == IntSign::Signed { wide(v, size).checked_rem(d)? as u128 } else { v.checked_rem(d as u128 & mask(size))? });
        is(s, id, x, &trials(d, size), &f).then_some((x, d as i64, sign))
    })
}

/// A value whose bytes are those of another the other way round.
fn turned(s: &Ssa, id: Id) -> Option<Id> {
    let size = s.node(id).size;
    let list: Vec<u128> = [0u64, 1, 0x80, 0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210, 0xff00_0000_00ff, 0x8000_0000_8000_0000, u64::MAX]
        .iter()
        .map(|v| u128::from(*v) & mask(size))
        .collect();
    let f = |v: u128| Some(if size == 4 { u128::from((v as u32).swap_bytes()) } else { u128::from((v as u64).swap_bytes()) });
    under(s, id).into_iter().skip(1).find(|x| s.node(*x).size == size && s.constant(*x).is_none() && is(s, id, *x, &list, &f))
}

/// The two numbers a value is the upper half of the product of, and whether they have signs.
fn upper(s: &mut Ssa, id: Id) -> Option<(Id, Id, bool)> {
    let n = s.node(id);
    if n.kind != Kind::Op(OpCode::Subpiece) || n.size != 8 || s.constant(n.ins[1]) != Some(8) {
        return None;
    }
    let m = s.node(n.ins[0]);
    if m.kind != Kind::Op(OpCode::Int(IntOp::Multiply)) || m.size != 16 {
        return None;
    }
    let half = |i: Id| match s.node(i).kind {
        Kind::Op(OpCode::Int(IntOp::Extension(g))) if s.node(s.node(i).ins[0]).size <= 8 => Some((s.resolve(s.node(i).ins[0]), g)),
        _ => None,
    };
    let ((x, g), other) = half(m.ins[0]).map(|x| (x, m.ins[1])).or_else(|| Some((half(m.ins[1])?, m.ins[0])))?;
    let y = match (half(other), s.constant(other)) {
        (Some((y, h)), _) if h == g => y,
        (None, Some(c)) => s.number(c, 8, id),
        _ => return None,
    };
    let mut eight = |x: Id| if s.node(x).size < 8 { s.derived(OpCode::Int(IntOp::Extension(g)), vec![x], 8, id) } else { x };
    Some((eight(x), eight(y), g == IntSign::Signed))
}

/// Turn each back into what it stands for; `wide` where the compiler has words for the bytes turned
/// round and for the upper half of a multiplication.
pub fn read(s: &mut Ssa, wide: bool) {
    divisions(s, wide);
    for id in 0..s.nodes.len() as Id {
        if wide
            && s.resolve(id) == id
            && let Some((x, y, signed)) = upper(s, id)
        {
            let n = &mut s.nodes[id as usize];
            (n.kind, n.ins) = (Kind::Math(HIGH[usize::from(!signed)]), vec![x, y]);
        }
    }
    s.settle();
}

fn divisions(s: &mut Ssa, wide: bool) {
    let live = s.live();
    for id in (0..live.len() as Id).rev() {
        let n = s.node(id);
        let or = matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Or)) | OpCode::Piece));
        if wide
            && live[id as usize]
            && s.resolve(id) == id
            && or
            && matches!(n.size, 4 | 8)
            && let Some(x) = turned(s, id)
        {
            let n = &mut s.nodes[id as usize];
            (n.kind, n.ins) = (Kind::Math(SWAP), vec![x]);
        }
    }
    for left in [false, true] {
        let live = s.live();
        // The outermost of the steps is the whole of it.
        for id in (0..live.len() as Id).rev() {
            if !live[id as usize] || s.resolve(id) != id {
                continue;
            }
            let n = s.node(id).clone();
            let step = matches!(
                n.kind,
                Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::ShiftRight(_) | IntOp::Negate | IntOp::Extension(_)) | OpCode::Subpiece)
            );
            if !step || !matches!(n.size, 4 | 8) {
                continue;
            }
            let Some((x, d, sign)) = (if left { rest(s, id) } else { division(s, id) }) else { continue };
            let size = s.node(x).size;
            let by = s.number(d as u64, size, id);
            let op = if left { IntOp::Remainder(sign) } else { IntOp::Divide(sign) };
            let mut made = s.derived(OpCode::Int(op), vec![x, by], size, id);
            if n.size > size {
                made = s.derived(OpCode::Int(IntOp::Extension(sign)), vec![made], n.size, id);
            } else if n.size < size {
                made = s.piece_of(made, 0, n.size, id);
            }
            if made != id {
                s.moved[id as usize] = made;
            }
        }
        s.settle();
    }
}

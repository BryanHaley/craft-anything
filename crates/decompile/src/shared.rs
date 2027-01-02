//! Objects on the stack that have a virtual base (Visual C++, 64 bits): a table the object points at
//! says how far on that base is, so what looks like two objects side by side is one.

use std::collections::BTreeSet;

use crate::copies::{From, apart};
use crate::image::Image;
use crate::pcode::{IntOp, OpCode};
use crate::ssa::{Id, Kind, Node, Ssa};

/// Where each such object on the stack has its pointer to a table, and where its base is.
pub fn bases(s: &Ssa, image: &Image, known: &BTreeSet<i32>) -> Vec<(i32, i32)> {
    let live = s.live();
    let stores = s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.kind == Kind::Store).map(|(_, n)| n);
    let far = |t: u32| {
        let (own, on) = (image.u32(t)? as i32, image.u32(t + 4)? as i32);
        ((-0x1000..=0).contains(&own) && (8..0x4000).contains(&on) && on % 4 == 0).then_some(on)
    };
    let found = stores.filter_map(|n| {
        let Kind::Stack(k) = s.node(n.ins[0]).kind else { return said(s, n) };
        let on = far(u32::try_from(s.constant(n.ins[1])?).ok()?)?;
        Some((k, k + on))
    });
    found.filter(|(_, b)| known.contains(b)).collect()
}

/// What's so far from a place beside an object, as the object's table has it, is so far from the
/// object: `[rsp + n + 2ch]` is four bytes before the base of the one at `[rsp + 30h]`.
pub fn from_objects(s: &mut Ssa) {
    for id in 0..s.nodes.len() as Id {
        if s.resolve(id) != id || s.nodes[id as usize].kind != Kind::Op(OpCode::Int(IntOp::Add)) {
            continue;
        }
        let ins = s.nodes[id as usize].ins.clone();
        let found = [(ins[0], ins[1]), (ins[1], ins[0])].into_iter().find_map(|(a, by)| {
            let Kind::Stack(k) = s.node(a).kind else { return None };
            let object = object(s, by)?;
            (k != object && (object - 16..object + 16).contains(&k)).then_some((k, object, by))
        });
        let Some((k, object, by)) = found else { continue };
        let size = s.node(id).size;
        let (addr, block) = (s.nodes[id as usize].addr, s.nodes[id as usize].block);
        let at = s.raw(Kind::Stack(object), Vec::new(), size, addr, block);
        s.nodes[at as usize].at = s.nodes[id as usize].at;
        let base = s.derived(OpCode::Int(IntOp::Add), vec![at, by], size, id);
        let more = s.number(i64::from(k - object) as u64, size, id);
        s.nodes[id as usize].ins = vec![base, more];
    }
}

/// The object whose table a distance is from: `*(int*)(*(char**)object + 4)`.
fn object(s: &Ssa, by: Id) -> Option<i32> {
    let mut n = s.node(by);
    while matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Extension(_)))) {
        n = s.node(n.ins[0]);
    }
    let at = (n.kind == Kind::Load).then(|| s.node(n.ins[0]))?;
    let first = matches!(at.kind, Kind::Op(OpCode::Int(IntOp::Add))) && s.constant(at.ins[1]).is_some_and(|c| c > 0 && c < 64 && c % 4 == 0);
    let table = first.then(|| s.node(at.ins[0])).filter(|t| t.kind == Kind::Load)?;
    let Kind::Stack(k) = s.node(table.ins[0]).kind else { return None };
    Some(k)
}

/// Where the base is, as what's put just before it says: how far the table has it from where it is in
/// an object that's nothing more, which for such an object is nothing.
fn said(s: &Ssa, n: &Node) -> Option<(i32, i32)> {
    let add = Kind::Op(OpCode::Int(IntOp::Add));
    let (to, put) = (s.node(n.ins[0]), s.node(n.ins[1]));
    if to.kind != add || s.constant(to.ins[1])? as i32 != -4 || n.size != 4 || put.kind != add {
        return None;
    }
    let (base, on) = (s.node(to.ins[0]), (s.constant(put.ins[1])? as i32).checked_neg()?);
    let object = (base.kind == add).then(|| object(s, base.ins[1]))??;
    (base.ins[0] == s.resolve(base.ins[0]) && s.node(base.ins[0]).kind == Kind::Stack(object) && (8..0x4000).contains(&on)).then_some((object, object + on))
}

/// Places on the stack that are copied as one thing, sixteen bytes at a time: where each starts and
/// how far it goes.
pub fn copied(s: &Ssa) -> Vec<(i32, i32)> {
    let live = s.live();
    let mut all: Vec<(From, i64, From, i64, i64)> = Vec::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && n.kind == Kind::Store && n.size >= 8) {
        let v = s.node(n.ins[1]);
        if v.kind == Kind::Load && v.size == n.size {
            let ((to, a), (from, b)) = (apart(s, n.ins[0]), apart(s, v.ins[0]));
            all.push((to, a, from, b, i64::from(n.size)));
        }
    }
    let mut out = Vec::new();
    for (to, a, from, b, n) in all.iter().filter(|x| x.4 == 16) {
        let mut end = *n;
        while let Some(x) = all.iter().find(|x| x.0 == *to && x.1 == a + end && x.2 == *from && x.3 == b + end) {
            end += x.4;
        }
        let side = [(to, a), (from, b)].into_iter().filter(|x| *x.0 == From::Stack);
        out.extend(side.filter(|_| end > *n).filter_map(|(_, k)| Some((i32::try_from(*k).ok()?, i32::try_from(k + end).ok()?))));
    }
    out
}

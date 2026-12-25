//! Structures copied and cleared a wide register at a time: the loads and stores together are one
//! assignment in the source.

use crate::pcode::{IntOp, OpCode};
use crate::ssa::{Id, Kind, Ssa, Text};
use std::collections::HashMap;

/// An address as what it's counted from and how far past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum From {
    Value(Id),
    Stack,
    Nothing,
}

fn apart(s: &Ssa, id: Id) -> (From, i64) {
    let id = s.resolve(id);
    let n = s.node(id);
    match &n.kind {
        Kind::Stack(k) => (From::Stack, i64::from(*k)),
        Kind::Const(c) => (From::Nothing, *c as i64),
        Kind::Op(OpCode::Int(IntOp::Add)) => match s.constant(n.ins[1]) {
            Some(c) => {
                let (f, k) = apart(s, n.ins[0]);
                (f, k.wrapping_add(crate::pcode::signed(c, n.size)))
            }
            None => (From::Value(id), 0),
        },
        _ => (From::Value(id), 0),
    }
}

/// One store of a value that's a load of the same size, or of zeros.
struct Piece {
    /// Its place in the block's effects, and its load's.
    store: usize,
    load: Option<usize>,
    to: (From, i64),
    from: (From, i64),
    size: i64,
}

/// The stretches without a gap in them, each with how many bytes it has.
fn runs(mut l: Vec<Piece>) -> Vec<(Vec<Piece>, i64)> {
    l.sort_by_key(|p| p.to.1);
    let mut out: Vec<(Vec<Piece>, i64)> = Vec::new();
    for p in l {
        match out.last_mut().filter(|(r, n)| p.to.1 <= r[0].to.1 + n) {
            Some((r, n)) => {
                *n = (*n).max(p.to.1 + p.size - r[0].to.1);
                r.push(p);
            }
            None => {
                let n = p.size;
                out.push((vec![p], n));
            }
        }
    }
    out
}

/// Join them, where a register wider than any number the language has is used.
pub fn join(s: &mut Ssa) {
    let mut users: HashMap<Id, u32> = HashMap::new();
    let live = s.live();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        for i in &n.ins {
            *users.entry(s.resolve(*i)).or_default() += 1;
        }
    }
    for b in 0..s.blocks.len() {
        let effects = s.blocks[b].effects.clone();
        let place: HashMap<Id, usize> = effects.iter().enumerate().map(|(k, e)| (s.resolve(*e), k)).collect();
        let mut groups: Vec<Vec<Piece>> = Vec::new();
        for (k, e) in effects.iter().enumerate() {
            let n = s.node(*e);
            if n.kind != Kind::Store {
                continue;
            }
            let v = s.resolve(n.ins[1]);
            let value = s.node(v);
            let piece = match value.kind {
                Kind::Load if place.contains_key(&v) => {
                    Piece { store: k, load: place.get(&v).copied(), to: apart(s, n.ins[0]), from: apart(s, value.ins[0]), size: i64::from(value.size) }
                }
                Kind::Const(0) => Piece { store: k, load: None, to: apart(s, n.ins[0]), from: (From::Nothing, 0), size: i64::from(value.size) },
                _ => continue,
            };
            let fits = |l: &&mut Vec<Piece>| {
                let p = &l[0];
                p.load.is_some() == piece.load.is_some()
                    && p.to.0 == piece.to.0
                    && p.from.0 == piece.from.0
                    && (p.load.is_none() || p.to.1.wrapping_sub(p.from.1) == piece.to.1.wrapping_sub(piece.from.1))
            };
            match groups.iter_mut().rev().find(fits) {
                Some(l) => l.push(piece),
                None => groups.push(vec![piece]),
            }
        }
        let mut gone = vec![false; effects.len()];
        let mut new: HashMap<usize, Id> = HashMap::new();
        for (l, bytes) in groups.into_iter().flat_map(runs) {
            if !l.iter().any(|p| p.size >= 16) {
                continue;
            }
            let first = l.iter().map(|p| p.load.unwrap_or(p.store).min(p.store)).min().unwrap_or(0);
            let last = l.iter().map(|p| p.store).max().unwrap_or(0);
            let ours = |k: usize| l.iter().any(|p| p.store == k || p.load == Some(k));
            let quiet = (first..=last).all(|k| ours(k) || s.node(effects[k]).kind == Kind::Load || gone[k]);
            let once = l.iter().filter_map(|p| p.load).all(|k| users.get(&s.resolve(effects[k])).copied().unwrap_or(0) <= 1);
            if !quiet || !once {
                continue;
            }
            let Some(low) = l.iter().min_by_key(|p| p.to.1) else { continue };
            let like = effects[low.store];
            let to = s.node(like).ins[0];
            let size = s.number(bytes as u64, 4, like);
            let (text, mid) = match low.load {
                Some(k) => (Text::Copy, s.node(effects[k]).ins[0]),
                None => (Text::Fill, s.number(0, 1, like)),
            };
            let n = s.node(effects[last]).clone();
            let id = s.raw(Kind::Text(text), vec![to, mid, size], 0, n.addr, n.block);
            s.nodes[id as usize].at = n.at;
            for p in &l {
                gone[p.store] = true;
                if let Some(k) = p.load {
                    gone[k] = true;
                }
            }
            new.insert(last, id);
        }
        if !new.is_empty() {
            s.blocks[b].effects = effects.iter().enumerate().filter_map(|(k, e)| new.get(&k).copied().or((!gone[k]).then_some(*e))).collect();
        }
    }
}

/// The two halves of a value of sixteen bytes that was put together from them, the low one first.
fn halves(s: &mut Ssa, v: Id, image: &crate::image::Image) -> Option<(Id, Id)> {
    let n = s.node(v).clone();
    if n.size != 16 {
        return None;
    }
    match n.kind {
        Kind::Op(OpCode::Piece) if s.node(n.ins[0]).size == 8 && s.node(n.ins[1]).size == 8 => Some((s.resolve(n.ins[1]), s.resolve(n.ins[0]))),
        Kind::Op(OpCode::Int(IntOp::Extension(crate::pcode::IntSign::Unsigned))) if s.node(n.ins[0]).size == 8 => {
            let none = s.number(0, 8, v);
            Some((s.resolve(n.ins[0]), none))
        }
        // Constants kept side by side.
        Kind::Load => {
            let at = u32::try_from(s.constant(n.ins[0])?).ok()?;
            image.section(at).filter(|x| !x.writable && !x.code)?;
            let b = image.read(at, 16)?;
            let half = |k: usize| b.get(k..k + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
            let (low, high) = (half(0)?, half(8)?);
            Some((s.number(low, 8, v), s.number(high, 8, v)))
        }
        _ => None,
    }
}

/// Two numbers put in a wide register to be stored in one go are two of the source's stores.
pub fn split(s: &mut Ssa, image: &crate::image::Image) {
    for b in 0..s.blocks.len() {
        let mut out = Vec::new();
        for e in s.blocks[b].effects.clone() {
            let n = s.node(e).clone();
            let two = if n.kind == Kind::Store { halves(s, n.ins[1], image) } else { None };
            let Some((low, high)) = two else {
                out.push(e);
                continue;
            };
            let word = s.node(n.ins[0]).size;
            let eight = s.number(8, word, e);
            let next = s.derived(OpCode::Int(IntOp::Add), vec![n.ins[0], eight], word, e);
            for (to, v) in [(n.ins[0], low), (next, high)] {
                let id = s.raw(Kind::Store, vec![to, v], 8, n.addr, n.block);
                s.nodes[id as usize].at = n.at;
                out.push(id);
            }
        }
        s.blocks[b].effects = out;
    }
}

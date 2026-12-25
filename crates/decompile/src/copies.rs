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

/// How many bytes in a row from the lowest, when they leave no gap.
fn run(l: &[Piece]) -> Option<i64> {
    let start = l.iter().map(|p| p.to.1).min()?;
    let mut parts: Vec<(i64, i64)> = l.iter().map(|p| (p.to.1, p.size)).collect();
    parts.sort_unstable();
    let mut end = start;
    for (a, n) in parts {
        if a > end {
            return None;
        }
        end = end.max(a + n);
    }
    Some(end - start)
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
        for mut l in groups {
            if !l.iter().any(|p| p.size >= 16) {
                continue;
            }
            // Smaller ones at the ends may be the source's own.
            while run(&l).is_none() {
                let Some(k) = l.iter().rposition(|p| p.size < 16) else { break };
                l.remove(k);
            }
            let Some(bytes) = run(&l) else { continue };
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

/// Two words read and then both written next to each other are something of eight bytes copied:
/// where registers have four, a compiler moves its halves together.
pub fn halves(s: &mut Ssa) {
    let live = s.live();
    let mut users: HashMap<Id, u32> = HashMap::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        for i in &n.ins {
            *users.entry(s.resolve(*i)).or_default() += 1;
        }
    }
    for b in 0..s.blocks.len() {
        let mut k = 0;
        while k < s.blocks[b].effects.len() {
            let effects = &s.blocks[b].effects;
            let stores = |e: Id| {
                let n = s.node(e);
                let v = s.resolve(*n.ins.get(1)?);
                let load = s.node(v);
                let once = users.get(&v).copied().unwrap_or(0) == 1;
                if n.kind != Kind::Store || load.kind != Kind::Load || load.size != 4 || !once {
                    return None;
                }
                Some((apart(s, n.ins[0]), apart(s, load.ins[0]), effects.iter().position(|x| s.resolve(*x) == v)?))
            };
            let next = (k + 1..effects.len()).find(|j| s.node(effects[*j]).kind != Kind::Load);
            let pair = stores(effects[k]).zip(next).and_then(|(x, j)| {
                let y = stores(effects[j])?;
                let beside = |a: (From, i64), b: (From, i64)| a.0 == b.0 && a.0 != From::Stack && b.1.wrapping_sub(a.1) == 4;
                let (low, high) = if beside(x.0, y.0) { (x, y) } else { (y, x) };
                let quiet = (low.2.min(high.2)..k).all(|m| s.node(effects[m]).kind == Kind::Load);
                (beside(low.0, high.0) && beside(low.1, high.1) && low.2.max(high.2) < k && quiet).then_some((j, low.2, high.2, low.0 == x.0))
            });
            let Some((j, low, high, first)) = pair else {
                k += 1;
                continue;
            };
            let (to, from) = (effects[if first { k } else { j }], effects[low]);
            let ins = [s.node(to).ins[0], s.node(from).ins[0]];
            let last = s.node(effects[j]).clone();
            let size = s.number(8, 4, to);
            let id = s.raw(Kind::Text(Text::Copy), vec![ins[0], ins[1], size], 0, last.addr, last.block);
            s.nodes[id as usize].at = last.at;
            s.blocks[b].effects[j] = id;
            let mut gone = [k, low, high];
            gone.sort_unstable();
            for g in gone.iter().rev() {
                s.blocks[b].effects.remove(*g);
            }
            k = j.saturating_sub(2);
        }
    }
}

//! Structures copied and cleared a wide register at a time: the loads and stores together are one
//! assignment in the source.

use crate::abi::Abi;
use crate::pcode::{IntOp, OpCode};
use crate::ssa::{Id, Kind, Ssa, Text};
use std::collections::{BTreeSet, HashMap};

/// An address as what it's counted from and how far past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum From {
    Value(Id),
    Stack,
    Nothing,
}

pub fn apart(s: &Ssa, id: Id) -> (From, i64) {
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

/// The runs of words that were copied as one structure, going by the order it was done in: as many
/// loaded as there are registers for it and then stored, over and over, or one after another with
/// every other one `through` the assembler's own register.
fn grouped(s: &Ssa, effects: &[Id], mut l: Vec<Piece>, through: &BTreeSet<u32>, loose: &BTreeSet<u32>, eight: bool) -> Vec<Vec<Piece>> {
    const ROOM: usize = 4;
    l.sort_by_key(|p| p.store);
    let own = |p: &Piece| p.load.is_some_and(|k| through.contains(&s.node(effects[k]).addr));
    // Eight bytes at once, where that's more than a number has: each is copied by itself.
    if l.iter().all(|p| p.size == 8) && eight {
        let mut out: Vec<Vec<Piece>> = Vec::new();
        for p in l {
            match out.last_mut().filter(|r| r.last().is_some_and(|q| q.to.1 + 8 == p.to.1)) {
                Some(r) => r.push(p),
                None => out.push(vec![p]),
            }
        }
        return out;
    }
    let mut out: Vec<Vec<Piece>> = Vec::new();
    // How many were loaded together last, and whether another may follow.
    let mut open = false;
    let mut l = l.into_iter().peekable();
    while let Some(p) = l.next() {
        let after = |r: &Vec<Piece>, p: &Piece| r.last().is_some_and(|q| q.to.1 + q.size == p.to.1);
        // Bytes are only the end of something wider, unless it can start anywhere.
        let wide = p.size >= 4 || out.last().is_some_and(|r| open && after(r, &p));
        if !wide {
            open = false;
            continue;
        }
        if own(&p) {
            match out.last_mut().filter(|r| open && r.len() % 2 == 0 && after(r, &p)) {
                Some(r) => r.push(p),
                None => out.push(vec![p]),
            }
            open = true;
            let next = l.next_if(|q| !own(q) && out.last().is_some_and(|r| after(r, q)));
            if let (Some(r), Some(q)) = (out.last_mut(), next) {
                r.push(q);
            }
            continue;
        }
        let first = p.store;
        let mut group = vec![p];
        while let Some(q) = l.next_if(|q| q.load.is_some_and(|k| k < first) && after(&group, q)) {
            group.push(q);
        }
        let full = group.len() == ROOM;
        match out.last_mut().filter(|r| open && after(r, &group[0])) {
            Some(r) => r.extend(group),
            None if group.len() > 1 || group[0].load.is_some_and(|k| loose.contains(&s.node(effects[k]).addr)) => out.push(group),
            None => {}
        }
        open = full;
    }
    out
}

/// Join them, where a register wider than any number the language has is used, or where the order
/// they're done in says so.
pub fn join(s: &mut Ssa, abi: &Abi, through: &BTreeSet<u32>, loose: &BTreeSet<u32>) {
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
            // Two things side by side on the stack aren't one.
            let thing = |(from, k): (From, i64)| {
                let held = |o: &(i32, i32)| (i64::from(o.0)..i64::from(o.1)).contains(&k);
                if from == From::Stack && abi.vectors && abi.homes { s.objects.iter().position(held) } else { None }
            };
            let fits = |l: &&mut Vec<Piece>| {
                let p = &l[0];
                if thing(p.to) != thing(piece.to) || thing(p.from) != thing(piece.from) {
                    return false;
                }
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
        let words = abi.copies < 16;
        if words {
            groups = groups.into_iter().filter(|l| l[0].load.is_some()).flat_map(|l| grouped(s, &effects, l, through, loose, abi.address < abi.word)).collect();
        }
        let mut left: Vec<(Vec<Piece>, i64)> = groups.into_iter().flat_map(runs).rev().collect();
        while let Some((l, bytes)) = left.pop() {
            if !words && !l.iter().any(|p| p.size >= 16) {
                continue;
            }
            let first = l.iter().map(|p| p.load.unwrap_or(p.store).min(p.store)).min().unwrap_or(0);
            let last = l.iter().map(|p| p.store).max().unwrap_or(0);
            let ours = |k: usize| l.iter().any(|p| p.store == k || p.load == Some(k));
            let quiet = (first..=last).all(|k| ours(k) || s.node(effects[k]).kind == Kind::Load || gone[k]);
            let once = l.iter().filter_map(|p| p.load).all(|k| users.get(&s.resolve(effects[k])).copied().unwrap_or(0) <= 1);
            let Some(low) = l.iter().min_by_key(|p| p.to.1) else { continue };
            // What's done between the load and the store may be put after them, when it's in neither's way.
            let (base, start) = low.to;
            let apart_from = |k: usize| {
                let e = s.node(effects[k]);
                let (other, at) = e.ins.first().map_or((From::Nothing, 0), |i| apart(s, *i));
                let size = if e.kind == Kind::Store { i64::from(s.node(e.ins[1]).size) } else { i64::from(e.size) };
                matches!(e.kind, Kind::Store | Kind::Load) && other == base && (at + size <= start || at >= start + bytes)
            };
            let early = !s.code.is_empty() && !quiet && l.len() == 1 && (first..=last).all(|k| ours(k) || gone[k] || apart_from(k));
            if !(quiet || early) || !once {
                // No number is that wide, so it's one by itself.
                if !words && l.len() > 1 {
                    left.extend(l.into_iter().filter(|p| p.size >= 16).map(|p| {
                        let n = p.size;
                        (vec![p], n)
                    }));
                }
                continue;
            }
            let last = if early { first } else { last };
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
            if l.iter().any(|p| loose.contains(&s.node(effects[p.store]).addr)) {
                s.nodes[id as usize].size = if abi.address < abi.word { 0 } else { 1 };
            } else if abi.address < abi.word && l.iter().any(|p| p.size == 8) {
                s.nodes[id as usize].size = 8;
            }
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

/// Bring the words of a structure copied through registers together where the compiler did other
/// things in between: all of them to one place where nothing in the way asks for the old order.
pub fn gather(s: &mut Ssa) {
    let live = s.live();
    let mut users: HashMap<Id, u32> = HashMap::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        for i in &n.ins {
            *users.entry(s.resolve(*i)).or_default() += 1;
        }
    }
    for b in 0..s.blocks.len() {
        let mut done: BTreeSet<Id> = BTreeSet::new();
        while let Some(order) = gathered(s, b, &users, &mut done) {
            let mut at: Vec<u32> = s.blocks[b].effects.iter().map(|e| s.node(*e).at).collect();
            at.sort_unstable();
            for (e, at) in order.iter().zip(at) {
                let e = s.resolve(*e);
                s.nodes[e as usize].at = at;
            }
            for e in &order {
                before(s, s.resolve(*e), 0);
            }
            s.blocks[b].effects = order;
        }
    }
}

/// Have what a node needs that's only worked out come before it, as it may have been brought forward.
fn before(s: &mut Ssa, id: Id, depth: u32) {
    let (at, block) = (s.nodes[id as usize].at, s.nodes[id as usize].block);
    for i in s.nodes[id as usize].ins.clone() {
        let i = s.resolve(i);
        let n = &mut s.nodes[i as usize];
        if depth < 40 && n.block == block && n.at > at && matches!(n.kind, Kind::Op(_)) {
            n.at = at.saturating_sub(1);
            before(s, i, depth + 1);
        }
    }
}

/// A block's effects with the next such structure's words together, if there's one; its stores are
/// then `done`.
fn gathered(s: &Ssa, b: usize, users: &HashMap<Id, u32>, done: &mut BTreeSet<Id>) -> Option<Vec<Id>> {
    let effects = &s.blocks[b].effects;
    let place: HashMap<Id, usize> = effects.iter().enumerate().map(|(k, e)| (s.resolve(*e), k)).collect();
    let piece = |k: usize| -> Option<Piece> {
        let n = s.node(effects[k]);
        let v = s.resolve(*n.ins.get(1)?);
        let value = s.node(v);
        let whole = |i: u32| s.code.get(s.code.partition_point(|c| c.ip32() < i)).is_some_and(|c| c.mnemonic() == iced_x86::Mnemonic::Mov);
        let one = n.kind == Kind::Store && value.kind == Kind::Load && value.size == 4 && users.get(&v) == Some(&1) && whole(n.addr) && whole(value.addr);
        let load = *place.get(&v).filter(|_| one)?;
        Some(Piece { store: k, load: Some(load), to: apart(s, n.ins[0]), from: apart(s, value.ins[0]), size: 4 })
    };
    let pieces: Vec<Piece> = (0..effects.len()).filter_map(piece).collect();
    for p in &pieces {
        if done.contains(&effects[p.store]) {
            continue;
        }
        let find = |n: i64| pieces.iter().find(|q| q.to == (p.to.0, p.to.1 + n) && q.from == (p.from.0, p.from.1 + n));
        if find(-4).is_some() {
            continue;
        }
        let run: Vec<&Piece> = (0..64).map_while(|k| find(4 * k)).collect();
        done.extend(run.iter().map(|q| effects[q.store]));
        let own = |k: usize| run.iter().any(|q| q.store == k || q.load == Some(k));
        let (first, last) = (run.iter().filter_map(|q| q.load).min()?, run.iter().map(|q| q.store).max()?);
        // Two of the program's own numbers next to each other are often just that.
        let least = if p.from.0 == From::Nothing || p.to.0 == From::Nothing { 3 } else { 2 };
        if run.len() < least || (first..=last).all(own) {
            continue;
        }
        // Whether something in the way has to do with a word.
        let meets = |k: usize, at: (From, i64), written: bool| {
            let e = s.node(effects[k]);
            match e.kind {
                _ if own(k) => false,
                Kind::Load if !written => false,
                Kind::Load | Kind::Store => {
                    let other = apart(s, e.ins[0]);
                    let size = if e.kind == Kind::Store { i64::from(s.node(e.ins[1]).size) } else { i64::from(e.size) };
                    let frame = |f: From| f == From::Stack;
                    if other.0 == at.0 { other.1 < at.1 + 4 && at.1 < other.1 + size } else { !frame(other.0) && !frame(at.0) }
                }
                Kind::Mark(..) => false,
                _ => true,
            }
        };
        let between = |a: usize, b: usize| a.min(b) + 1..a.max(b);
        let fits = |t: usize| {
            run.iter().all(|q| !between(q.load.unwrap_or(t), t).any(|k| meets(k, q.from, false)) && !between(q.store, t).any(|k| meets(k, q.to, true)))
        };
        let Some(to) = run.iter().map(|q| q.store).filter(|t| fits(*t)).min() else { continue };
        let mut out = Vec::with_capacity(effects.len());
        for (k, e) in effects.iter().enumerate() {
            if k == to {
                out.extend(run.iter().flat_map(|q| [q.load.map(|l| effects[l]), Some(effects[q.store])]).flatten());
            } else if !own(k) {
                out.push(*e);
            }
        }
        return Some(out);
    }
    None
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

/// The last thing a block does to a place in memory: a value that's there afterwards, read or
/// written, and whether it was read. `None` when something else may have changed it since.
fn left_there(s: &Ssa, b: usize, v: Id) -> Option<((From, i64), Id, bool)> {
    let effects = &s.blocks[b].effects;
    let size = i64::from(s.node(v).size);
    let own = effects.iter().rposition(|e| match s.node(*e).kind {
        Kind::Load => s.resolve(*e) == v,
        Kind::Store => s.node(*e).size == s.node(v).size && s.resolve(s.node(*e).ins[1]) == v,
        _ => false,
    })?;
    let n = s.node(effects[own]);
    let at = apart(s, n.ins[0]);
    let quiet = |e: &Id| match s.node(*e).kind {
        Kind::Load => true,
        Kind::Store => {
            let (f, k) = apart(s, s.node(*e).ins[0]);
            f == at.0 && (k + i64::from(s.node(*e).size) <= at.1 || at.1 + size <= k)
        }
        _ => false,
    };
    effects[own + 1..].iter().all(quiet).then(|| (at, n.ins[0], n.kind == Kind::Load))
}

/// One value that's memory read on some ways and what was put there on the others is that memory,
/// read where the ways meet.
pub fn read_where_they_meet(s: &mut Ssa) {
    let live = s.live();
    let mut some = false;
    for b in 0..s.blocks.len() {
        for p in s.blocks[b].phis.clone() {
            let n = s.node(p).clone();
            if !live[p as usize] || s.resolve(p) != p || n.ins.len() != s.blocks[b].preds.len() || n.ins.len() < 2 {
                continue;
            }
            let each: Option<Vec<_>> = n.ins.iter().zip(&s.blocks[b].preds).map(|(i, q)| left_there(s, *q, s.resolve(*i))).collect();
            let Some(each) = each else { continue };
            let (at, _, _) = each[0];
            let From::Value(base) = at.0 else { continue };
            // The pointer has to be the same on every way, and both kinds be there.
            if each.iter().any(|e| e.0 != at) || each.iter().all(|e| e.2) || !each.iter().any(|e| e.2) || s.node(base).block as usize == b {
                continue;
            }
            let word = s.node(base).size;
            let mut to = base;
            if at.1 != 0 {
                let far = s.number(at.1 as u64, word, p);
                to = s.derived(OpCode::Int(IntOp::Add), vec![base, far], word, p);
            }
            let load = s.raw(Kind::Load, vec![to], n.size, n.addr, b as u32);
            s.nodes[load as usize].at = n.at;
            s.blocks[b].effects.insert(0, load);
            s.moved[p as usize] = load;
            some = true;
        }
    }
    if some {
        s.settle();
    }
}

/// The two halves of a value of sixteen bytes that was put together from them, the low one first.
fn sixteen(s: &mut Ssa, v: Id, image: &crate::image::Image) -> Option<(Id, Id)> {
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

/// Work on sixteen bytes as on two numbers of eight where anything but a copy looks at part of them:
/// a register that wide holds two of the source's numbers then. `all`: where nothing does, too.
pub fn parts(s: &mut Ssa, all: bool) {
    let wide = |s: &Ssa, id: Id| s.node(id).size == 16;
    let taken = |n: &crate::ssa::Node| n.kind == Kind::Op(OpCode::Subpiece);
    // Each part is part of a half.
    for id in 0..s.nodes.len() as Id {
        let n = s.nodes[id as usize].clone();
        if !taken(&n) || n.size >= 8 || !wide(s, n.ins[0]) {
            continue;
        }
        let Some(at) = s.constant(n.ins[1]).filter(|k| k / 8 == (k + u64::from(n.size) - 1) / 8) else { continue };
        let half = s.number(at / 8 * 8, 4, id);
        let half = s.derived(OpCode::Subpiece, vec![n.ins[0], half], 8, id);
        let rest = s.number(at % 8, 4, id);
        s.nodes[id as usize].ins = vec![half, rest];
    }
    let live = s.live();
    let mut parted: std::collections::HashSet<Id> = std::collections::HashSet::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, n)| live[*k] && (all || !matches!(n.kind, Kind::Store))) {
        parted.extend(n.ins.iter().map(|i| s.resolve(*i)).filter(|i| wide(s, *i) && s.node(*i).kind == Kind::Load));
    }
    let mut new: HashMap<Id, Id> = HashMap::new();
    for b in 0..s.blocks.len() {
        let mut out = Vec::new();
        for e in s.blocks[b].effects.clone() {
            let n = s.node(e).clone();
            if s.resolve(e) != e || !parted.contains(&e) {
                out.push(e);
                continue;
            }
            let word = s.node(n.ins[0]).size;
            let eight = s.number(8, word, e);
            let next = s.derived(OpCode::Int(IntOp::Add), vec![n.ins[0], eight], word, e);
            let mut each = [n.ins[0], next].map(|from| s.raw(Kind::Load, vec![from], 8, n.addr, n.block));
            each.iter().for_each(|id| s.nodes[*id as usize].at = n.at);
            out.extend(each);
            each.reverse();
            let whole = s.raw(Kind::Op(OpCode::Piece), each.to_vec(), 16, n.addr, n.block);
            s.nodes[whole as usize].at = n.at;
            new.insert(e, whole);
        }
        s.blocks[b].effects = out;
    }
    for (old, whole) in new {
        s.moved[old as usize] = whole;
    }
    // What's left of one moved down by eight bytes is its upper half.
    for id in 0..s.nodes.len() as Id {
        let n = s.nodes[id as usize].clone();
        let down = n.kind == Kind::Op(OpCode::Int(IntOp::ShiftRight(crate::pcode::IntSign::Unsigned))) && n.size == 16;
        if down && s.resolve(id) == id && s.constant(n.ins[1]) == Some(64) {
            let half = s.number(8, 4, id);
            let high = s.derived(OpCode::Subpiece, vec![n.ins[0], half], 8, id);
            let n = &mut s.nodes[id as usize];
            (n.kind, n.ins) = (Kind::Op(OpCode::Int(IntOp::Extension(crate::pcode::IntSign::Unsigned))), vec![high]);
        }
    }
    s.settle();
}

/// Two numbers put in a wide register to be stored in one go are two of the source's stores.
pub fn split(s: &mut Ssa, image: &crate::image::Image) {
    for b in 0..s.blocks.len() {
        let mut out = Vec::new();
        for e in s.blocks[b].effects.clone() {
            let n = s.node(e).clone();
            let two = if n.kind == Kind::Store { sixteen(s, n.ins[1], image) } else { None };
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

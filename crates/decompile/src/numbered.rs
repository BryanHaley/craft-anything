//! The order of statements, where the compiler's assembler changed it. SGI's compilers take
//! registers for what no variable is kept in from a ring, one after another as the source needs
//! them; the assembler moves instructions afterwards and leaves the registers as they are.

use crate::copies::apart;
use crate::flow::Code;
use crate::pcode::{OpCode, Space};
use crate::ssa::{End, Id, Kind, Ssa};
use std::collections::{BTreeMap, BTreeSet};

/// An instruction: its address, and the registers it reads and writes.
#[derive(Debug, Default)]
struct Step {
    addr: u32,
    reads: BTreeSet<u32>,
    writes: BTreeSet<u32>,
}

/// What a store needed first: its number in the ring's order, and the first and last addresses.
#[derive(Debug, Clone, Copy)]
struct Need {
    number: i64,
    first: u32,
    last: u32,
}

/// Put stores in the order their registers were taken in.
pub fn order(s: &mut Ssa, code: &Code, ring: &[u32]) {
    for (b, (range, _)) in code.blocks.iter().enumerate() {
        let mut steps: Vec<Step> = Vec::new();
        // What went with the jump here is part of this.
        let own = |a: u32| code.ops[range.clone()].iter().any(|o| o.addr as u32 == a);
        let before: BTreeSet<u32> =
            s.nodes.iter().filter(|n| n.block as usize == b && matches!(n.kind, Kind::Op(_) | Kind::Load) && !own(n.addr)).map(|n| n.addr).collect();
        let moved = code.ops.iter().filter(|o| before.contains(&(o.addr as u32)) && !matches!(o.code, OpCode::Branch | OpCode::BranchConditional));
        for o in moved.chain(&code.ops[range.clone()]) {
            if steps.last().is_none_or(|l| l.addr != o.addr as u32) {
                steps.push(Step { addr: o.addr as u32, ..Step::default() });
            }
            let Some(l) = steps.last_mut() else { continue };
            l.reads.extend(o.ins.iter().filter(|v| v.space == Space::Register).map(|v| v.offset as u32));
            l.writes.extend(o.out.iter().filter(|v| v.space == Space::Register).map(|v| v.offset as u32));
        }
        // The number of each taking of a register, the ring gone round as often as it takes.
        let mut numbers: BTreeMap<usize, i64> = BTreeMap::new();
        let mut last: Option<i64> = None;
        for (k, l) in steps.iter().enumerate() {
            let Some(r) = l.writes.iter().find_map(|w| ring.iter().position(|r| r == w)) else { continue };
            let n = ring.len() as i64;
            let next = last.map_or(r as i64, |l| l + 1);
            let near = next + (r as i64 - next).rem_euclid(n);
            let number = if last.is_some() && near - next > n / 2 { near - n } else { near };
            numbers.insert(k, number);
            last = Some(last.map_or(number, |l| l.max(number)));
        }
        let need = |addr: u32| -> Option<Need> {
            let k = steps.iter().position(|l| l.addr == addr)?;
            let (mut todo, mut seen, mut out) = (vec![k], BTreeSet::new(), None::<Need>);
            while let Some(k) = todo.pop() {
                if !seen.insert(k) {
                    continue;
                }
                for r in steps[k].reads.iter().filter(|r| ring.contains(r)) {
                    todo.extend(steps[..k].iter().rposition(|l| l.writes.contains(r)));
                }
                if let Some(n) = numbers.get(&k) {
                    let (first, last) = (steps[k].addr, steps[k].addr);
                    out = Some(out.map_or(Need { number: *n, first, last }, |o| Need {
                        number: o.number.min(*n),
                        first: o.first.min(first),
                        last: o.last.max(last),
                    }));
                }
            }
            out
        };
        let effects = s.blocks[b].effects.clone();
        let mut run: Vec<(usize, Id)> = Vec::new();
        for (k, e) in effects.iter().enumerate() {
            match s.node(*e).kind {
                Kind::Store => run.push((k, *e)),
                Kind::Load => {}
                _ => {
                    sort(s, b, &run, &need);
                    run.clear();
                }
            }
        }
        sort(s, b, &run, &need);
    }
}

fn sort(s: &mut Ssa, b: usize, run: &[(usize, Id)], need: &dyn Fn(u32) -> Option<Need>) {
    let mut list: Vec<(Id, u32, Option<Need>)> = run.iter().map(|(_, e)| (*e, s.node(*e).addr, need(s.node(*e).addr))).collect();
    let disjoint = |x: Id, y: Id| {
        let (m, n) = (s.node(x), s.node(y));
        let ((a, i), (b, j)) = (apart(s, m.ins[0]), apart(s, n.ins[0]));
        a == b && (i + i64::from(m.size) <= j || j + i64::from(n.size) <= i)
    };
    let mut moved = false;
    for q in 1..list.len() {
        let Some(own) = list[q].2 else { continue };
        let passes = |l: &(Id, u32, Option<Need>)| l.2.is_none_or(|n| n.number > own.number) && l.1 > own.last && disjoint(l.0, list[q].0);
        let mut p = q;
        while p > 0 && passes(&list[p - 1]) {
            p -= 1;
        }
        // Up to where something taken later is, and what needed nothing in front of that.
        if p < q && list[p..q].iter().any(|l| l.2.is_some()) {
            let e = list.remove(q);
            list.insert(p, e);
            moved = true;
        }
    }
    if !moved {
        return;
    }
    let mut at: Vec<u32> = list.iter().map(|l| s.node(l.0).at).collect();
    at.sort_unstable();
    for ((k, _), (e, a)) in run.iter().zip(list.iter().zip(at)) {
        s.blocks[b].effects[*k] = e.0;
        s.nodes[e.0 as usize].at = a;
    }
}

/// What was worked out in a register for what no variable is kept in, stored, and used again, was
/// read again from where it was stored.
pub fn again(s: &mut Ssa, code: &Code, ring: &[u32]) {
    let live = s.live();
    let taken: BTreeSet<u32> = written(code, ring);
    for b in 0..s.blocks.len() {
        for e in s.blocks[b].effects.clone() {
            let n = s.node(e).clone();
            if n.kind != Kind::Store {
                continue;
            }
            let v = s.resolve(n.ins[1]);
            let x = s.node(v).clone();
            if !matches!(x.kind, Kind::Op(_)) || x.size != 4 || n.size != 4 || !taken.contains(&x.addr) || x.block as usize != b {
                continue;
            }
            // Until something else may change what's there.
            let end =
                s.blocks[b].effects.iter().map(|o| s.node(*o)).filter(|o| o.at > n.at && !matches!(o.kind, Kind::Load)).map(|o| o.at).min().unwrap_or(u32::MAX);
            let users: Vec<usize> = (0..live.len()).filter(|k| live[*k] && *k as Id != e && s.nodes[*k].ins.iter().any(|i| s.resolve(*i) == v)).collect();
            let near = |k: &usize| {
                s.nodes[*k].block as usize == b && s.nodes[*k].at > n.at && s.nodes[*k].at <= end && matches!(s.nodes[*k].kind, Kind::Op(_) | Kind::Store)
            };
            if users.is_empty() || !users.iter().all(near) || ends_with(s, v) {
                continue;
            }
            for u in users {
                let load = s.raw(Kind::Load, vec![n.ins[0]], 4, s.nodes[u].addr, b as u32);
                s.nodes[load as usize].at = n.at;
                let place = s.blocks[b].effects.iter().position(|o| *o == e).map_or(0, |k| k + 1);
                s.blocks[b].effects.insert(place, load);
                for j in 0..s.nodes[u].ins.len() {
                    if s.resolve(s.nodes[u].ins[j]) == v {
                        s.nodes[u].ins[j] = load;
                    }
                }
            }
        }
    }
}

fn ends_with(s: &Ssa, v: Id) -> bool {
    s.blocks.iter().any(|b| match &b.end {
        End::If { cond, .. } => s.resolve(*cond) == v,
        End::Switch { value, .. } => s.resolve(*value) == v,
        End::Return { eax, edx, st0 } => [eax, edx, st0].iter().any(|x| s.resolve(**x) == v),
        _ => false,
    })
}

/// The addresses of instructions that write one of these registers.
fn written(code: &Code, regs: &[u32]) -> BTreeSet<u32> {
    let one = |v: &crate::pcode::Varnode| v.space == Space::Register && regs.contains(&(v.offset as u32));
    code.ops.iter().filter(|o| o.out.as_ref().is_some_and(one)).map(|o| o.addr as u32).collect()
}

/// Values used once that are in a register variables are kept in: `regs`, those of them that are
/// for nothing else when it isn't a call's argument.
pub fn variables(s: &Ssa, code: &Code, regs: &[u32]) -> BTreeSet<Id> {
    let live = s.live();
    let theirs = written(code, regs);
    let mut users: BTreeMap<Id, Vec<usize>> = BTreeMap::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        n.ins.iter().for_each(|i| users.entry(s.resolve(*i)).or_default().push(k));
    }
    let plain = |id: &Id| {
        let n = s.node(*id);
        let Some([u]) = users.get(id).map(Vec::as_slice) else { return false };
        let own = matches!(n.kind, Kind::Load) || matches!(n.kind, Kind::Op(OpCode::Int(_)));
        // What a value is worked out from on the way is in the register it ends in.
        let regs: BTreeSet<u64> =
            code.ops.iter().filter(|o| o.addr as u32 == n.addr).filter_map(|o| o.out).filter(|v| v.space == Space::Register).map(|v| v.offset).collect();
        let again = code.blocks.iter().filter(|b| code.ops[b.0.clone()].iter().any(|o| o.addr as u32 == n.addr)).any(|b| {
            code.ops[b.0.clone()].iter().any(|o| o.addr as u32 > n.addr && o.out.is_some_and(|v| v.space == Space::Register && regs.contains(&v.offset)))
        });
        own && !again && theirs.contains(&n.addr) && s.nodes[*u].addr != n.addr && matches!(s.nodes[*u].kind, Kind::Op(_) | Kind::Load | Kind::Store)
    };
    (0..live.len() as Id).filter(|id| live[*id as usize] && s.resolve(*id) == *id).filter(plain).collect()
}

/// Put a store back where the value it stores was read or given by a call, when that's all the
/// value is for: the compiler does what waits for nothing in between. Says whether it did.
pub fn together(s: &mut Ssa) -> bool {
    let live = s.live();
    let mut users: BTreeMap<Id, usize> = BTreeMap::new();
    for (_, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        n.ins.iter().for_each(|i| *users.entry(s.resolve(*i)).or_default() += 1);
    }
    let mut any = false;
    for b in 0..s.blocks.len() {
        for e in s.blocks[b].effects.clone() {
            let n = s.node(e).clone();
            if n.kind != Kind::Store || n.size != 4 {
                continue;
            }
            let mut v = s.resolve(n.ins[1]);
            while matches!(s.node(v).kind, Kind::Op(OpCode::Int(crate::pcode::IntOp::Extension(_)))) && users.get(&v) == Some(&1) {
                v = s.resolve(s.node(v).ins[0]);
            }
            let x = s.node(v);
            if !matches!(x.kind, Kind::Load | Kind::Gave(_)) || users.get(&v) != Some(&1) || x.block as usize != b || ends_with(s, v) {
                continue;
            }
            let made = if let Kind::Gave(_) = x.kind { s.node(x.ins[0]).at } else { x.at };
            let list = s.blocks[b].effects.clone();
            let Some(own) = list.iter().position(|x| *x == e) else { continue };
            let first = list[..own].iter().rposition(|x| s.node(*x).at <= made).map_or(0, |k| k + 1);
            let between = &list[first..own];
            let (base, low) = apart(s, n.ins[0]);
            let clear = |x: &Id| {
                let m = s.node(*x);
                let (other, at) = apart(s, m.ins[0]);
                let disjoint = other == base && (low + i64::from(n.size) <= at || at + i64::from(m.size) <= low);
                matches!(m.kind, Kind::Store) && disjoint || m.kind == Kind::Load && (disjoint || other != base)
            };
            if !between.iter().any(|x| s.node(*x).kind == Kind::Store) || !between.iter().all(clear) {
                continue;
            }
            // Each takes the time of the one it's put in front of.
            let mut at: Vec<u32> = list[first..=own].iter().map(|x| s.node(*x).at).collect();
            at.sort_unstable();
            let list = &mut s.blocks[b].effects;
            list.remove(own);
            list.insert(first, e);
            let moved: Vec<Id> = list[first..=own].to_vec();
            for (x, a) in moved.into_iter().zip(at) {
                s.nodes[x as usize].at = a;
            }
            any = true;
        }
    }
    any
}

/// Put back the last store through a pointer that's needed no more, which was done at `place` among
/// those before it: the compiler does first what gives registers back.
pub fn last_store(s: &mut Ssa, place: usize) {
    let live = s.live();
    for b in 0..s.blocks.len() {
        let effects = s.blocks[b].effects.clone();
        let from = effects.iter().rposition(|e| !matches!(s.node(*e).kind, Kind::Store | Kind::Load)).map_or(0, |k| k + 1);
        let run: Vec<(usize, Id)> = (from..effects.len()).map(|k| (k, effects[k])).filter(|(_, e)| s.node(*e).kind == Kind::Store).collect();
        let [(_, first), .., (_, last)] = run[..] else { continue };
        if run.len() <= place {
            continue;
        }
        let base = |e: Id| apart(s, s.node(e).ins[0]).0;
        let crate::copies::From::Value(pointer) = base(first) else { continue };
        let ended = s.node(last).at;
        // Loads among them set an order of their own.
        let copies = run.iter().any(|(_, e)| s.node(s.node(*e).ins[1]).kind == Kind::Load);
        let loads = copies || effects[from..].iter().any(|e| s.node(*e).kind == Kind::Load && s.node(*e).at > s.node(first).at);
        let needed = s
            .nodes
            .iter()
            .enumerate()
            .any(|(k, n)| live[k] && n.ins.iter().any(|i| s.resolve(*i) == pointer) && (n.block as usize != b || n.at > ended || n.kind == Kind::Phi))
            || s.blocks.iter().any(|x| matches!(x.end, crate::ssa::End::Return { eax, edx, .. } if [eax, edx].iter().any(|v| s.resolve(*v) == pointer)));
        if loads || needed || run.iter().any(|(_, e)| base(*e) != crate::copies::From::Value(pointer)) {
            continue;
        }
        let mut list: Vec<Id> = run.iter().map(|r| r.1).collect();
        let e = list.remove(place);
        list.push(e);
        let mut at: Vec<u32> = list.iter().map(|e| s.node(*e).at).collect();
        at.sort_unstable();
        for ((k, _), (e, a)) in run.iter().zip(list.into_iter().zip(at)) {
            s.blocks[b].effects[*k] = e;
            s.nodes[e as usize].at = a;
        }
    }
}

/// How far from the stack pointer the value is that an instruction only brings back.
pub fn reloads(code: &Code, addr: u32, sp: u32) -> Option<u64> {
    code.ops.iter().any(|o| o.addr as u32 == addr && o.code == OpCode::Load).then(|| place(code, addr, sp)).flatten()
}

/// The place on the stack an instruction reads or writes.
fn place(code: &Code, addr: u32, sp: u32) -> Option<u64> {
    let base = |v: &crate::pcode::Varnode| v.space == Space::Register && v.offset as u32 == sp;
    let o = code.ops.iter().filter(|o| o.addr as u32 == addr).find(|o| o.ins.iter().any(base))?;
    Some(o.ins.iter().find(|v| v.space == Space::Const).map_or(0, |v| v.offset))
}

/// The register something was put in that place from, the first time.
pub fn saved(code: &Code, at: u64, sp: u32) -> Option<u32> {
    let stores = code.ops.iter().filter(|o| o.code == OpCode::Store);
    let there = stores.filter(|o| place(code, o.addr as u32, sp) == Some(at)).min_by_key(|o| o.addr)?;
    there.ins.iter().rfind(|v| v.space == Space::Register && v.offset as u32 != sp).map(|v| v.offset as u32)
}

//! The order of statements, where the compiler's assembler changed it. SGI's compilers take
//! registers for what no variable is kept in from a ring, one after another as the source needs
//! them; the assembler moves instructions afterwards and leaves the registers as they are.

use crate::copies::apart;
use crate::flow::Code;
use crate::pcode::{OpCode, Space};
use crate::ssa::{Id, Kind, Ssa};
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
        for o in &code.ops[range.clone()] {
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
                    out = Some(out.map_or(Need { number: *n, first, last }, |o| Need { number: o.number.min(*n), first: o.first.min(first), last: o.last.max(last) }));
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
        let needed = s.nodes.iter().enumerate().any(|(k, n)| live[k] && n.ins.iter().any(|i| s.resolve(*i) == pointer) && (n.block as usize != b || n.at > ended || n.kind == Kind::Phi))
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

/// Whether an instruction only brings a value back from the stack.
pub fn reloads(code: &Code, addr: u32, sp: u32) -> bool {
    let ops: Vec<_> = code.ops.iter().filter(|o| o.addr as u32 == addr).collect();
    ops.iter().any(|o| o.code == OpCode::Load) && ops.iter().any(|o| o.ins.iter().any(|v| v.space == Space::Register && v.offset as u32 == sp))
}

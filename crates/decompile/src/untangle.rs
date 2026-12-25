//! Ways that come together with the stack at different depths. Either one of them came from a call
//! that never comes back, with only filler after it; or a compiler had one copy do for endings that
//! were the same (cross-jumping), and each way gets its own again, as its source had.

use crate::flow::{Code, Go};
use crate::image::Image;
use crate::pcode::OpCode;
use crate::ssa::{Kind, Loc, Ssa};
use std::collections::BTreeSet;

/// Take one of the ways apart that lead to a block where the stack's depth isn't known. `sp` is the
/// stack pointer; functions found never to come back are put in `never`.
pub fn untangle(code: &mut Code, s: &Ssa, at: usize, sp: u32, image: &Image, never: &mut BTreeSet<u32>) -> bool {
    let depth = |b: usize| match s.at_end[b].get(&Loc::Reg(sp)).map(|v| &s.node(*v).kind) {
        Some(Kind::Stack(k)) => Some(*k),
        _ => None,
    };
    let (mut m, mut seen) = (at, BTreeSet::new());
    let ways: Vec<(usize, i32)> = loop {
        if !seen.insert(m) {
            return false;
        }
        let preds = &s.blocks[m].preds;
        match preds[..] {
            [] => return false,
            [p] => m = p,
            _ => match preds.iter().find(|p| depth(**p).is_none()) {
                Some(p) => m = *p,
                None => break preds.iter().filter_map(|p| Some((*p, depth(*p)?))).collect(),
            },
        }
    };
    let count = |k: i32| ways.iter().filter(|w| w.1 == k).count();
    let Some(usual) = ways.iter().map(|w| w.1).max_by_key(|k| (count(*k), *k)) else { return false };
    let Some((other, _)) = ways.iter().copied().find(|w| w.1 != usual) else { return false };
    // One that came straight from a call, with the stack as no way after a return has it.
    let called = ways.iter().copied().filter(|w| ways.iter().any(|x| x.1 != w.1)).filter_map(|w| Some((w, last_call(code, w.0, image)?)));
    let (p, cut) = match called.min_by_key(|((_, d), _)| (count(*d), *d)) {
        Some(((p, d), k)) if d != usual || count(usual) == 1 => (p, Some(k)),
        _ => (other, None),
    };
    if let Some(k) = cut {
        if let (OpCode::Call, Some(v)) = (code.ops[k].code, code.ops[k].ins.first()) {
            never.insert(v.offset as u32);
        }
        code.blocks[p] = (code.blocks[p].0.start..k + 1, Go::Stop);
        only_reached(code);
        return true;
    }
    if reaches(code, m, p) || code.blocks.len() > 2000 {
        return false;
    }
    copy(code, m, p);
    true
}

/// Whether how deep the stack is matters after a block: there's a call before it's set anew.
pub fn matters(code: &Code, m: usize, sp: u32) -> bool {
    let (mut todo, mut seen) = (vec![m], BTreeSet::new());
    while let Some(b) = todo.pop() {
        if !seen.insert(b) {
            continue;
        }
        let mut anew = false;
        for o in &code.ops[code.blocks[b].0.clone()] {
            if matches!(o.code, OpCode::Call | OpCode::CallIndirect) {
                return true;
            }
            let is = |v: &crate::pcode::Varnode| v.space == crate::pcode::Space::Register && v.offset as u32 == sp;
            if o.out.as_ref().is_some_and(is) && !o.ins.iter().any(is) && o.code == OpCode::Copy {
                anew = true;
                break;
            }
        }
        if !anew {
            todo.extend(next(&code.blocks[b].1));
        }
    }
    false
}

/// The call a block ends in, when only filler comes after it.
fn last_call(code: &Code, b: usize, image: &Image) -> Option<usize> {
    let range = code.blocks[b].0.clone();
    let k = range.clone().rfind(|k| matches!(code.ops[*k].code, OpCode::Call | OpCode::CallIndirect))?;
    let filler = |at: u32| {
        let starts = |l: &[&[u8]]| image.from(at).is_some_and(|b| l.iter().any(|p| b.starts_with(p)));
        starts(&[
            &[0x90],
            &[0x66],
            &[0x2e],
            &[0x0f, 0x1f],
            &[0x8d, 0x76, 0],
            &[0x8d, 0xb6],
            &[0x8d, 0x74, 0x26],
            &[0x8d, 0xb4, 0x26],
            &[0x8d, 0xbc, 0x27],
            &[0x89, 0xf6],
        ])
    };
    let from = code.ops[k].addr;
    code.ops[k..range.end].iter().filter(|o| o.addr != from).all(|o| filler(o.addr as u32)).then_some(k)
}

fn next(g: &Go) -> Vec<usize> {
    match g {
        Go::To(a) => vec![*a],
        Go::If(a, b) => vec![*a, *b],
        Go::Table(t) => t.clone(),
        _ => Vec::new(),
    }
}

fn reaches(code: &Code, from: usize, to: usize) -> bool {
    let (mut todo, mut seen) = (vec![from], BTreeSet::new());
    while let Some(b) = todo.pop() {
        if b == to {
            return true;
        }
        if seen.insert(b) {
            todo.extend(next(&code.blocks[b].1));
        }
    }
    false
}

/// Leave out the blocks nothing goes to any more.
fn only_reached(code: &mut Code) {
    let (mut todo, mut seen) = (vec![0], BTreeSet::new());
    while let Some(b) = todo.pop() {
        if seen.insert(b) {
            todo.extend(next(&code.blocks[b].1));
        }
    }
    let place: std::collections::HashMap<usize, usize> = seen.iter().enumerate().map(|(k, b)| (*b, k)).collect();
    let to = |x: &mut usize| *x = place.get(x).copied().unwrap_or(0);
    let mut left = Vec::with_capacity(seen.len());
    for b in &seen {
        let (r, mut g) = code.blocks[*b].clone();
        match &mut g {
            Go::To(a) => to(a),
            Go::If(a, b) => {
                to(a);
                to(b);
            }
            Go::Table(t) => t.iter_mut().for_each(to),
            _ => {}
        }
        left.push((r, g));
    }
    code.blocks = left;
}

/// Give the way from `p` a copy of `m` of its own, right after `p`.
fn copy(code: &mut Code, m: usize, p: usize) {
    let new = code.blocks[m].clone();
    let shift = |x: &mut usize| *x += usize::from(*x > p);
    code.blocks.insert(p + 1, new);
    for (b, (_, g)) in code.blocks.iter_mut().enumerate() {
        let to = |x: &mut usize| {
            if b == p && *x == m {
                *x = p + 1;
            } else {
                shift(x);
            }
        };
        match g {
            Go::To(a) => to(a),
            Go::If(a, b) => {
                to(a);
                to(b);
            }
            Go::Table(t) => t.iter_mut().for_each(to),
            _ => {}
        }
    }
}

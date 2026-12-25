//! Which registers are looked at after a call: where a call leaves the registers it isn't given
//! anything in as they were, one that's looked at afterwards wasn't given to it.

use crate::flow::{Code, Go};
use crate::pcode::{BoolOp, IntOp, Op, OpCode, Space, Varnode};
use std::collections::{BTreeMap, BTreeSet};

/// The most rounds until nothing changes; there can't be more than blocks times registers.
const ROUNDS: usize = 1000;

/// Each call's address with each of these registers (where it starts, and its bytes) that is read
/// after it before anything is put there.
pub fn read_after_calls(code: &Code, registers: &[(u32, u32)]) -> BTreeSet<(u32, u32)> {
    let touches = |v: &Varnode, r: &(u32, u32)| {
        let at = v.offset as u32;
        v.space == Space::Register && at < r.0 + r.1 && r.0 < at + v.size
    };
    // One bit for each register.
    let which = |v: &Varnode| registers.iter().enumerate().filter(|r| touches(v, r.1)).fold(0u32, |a, (k, _)| a | 1 << k);
    let whole = |v: &Varnode| registers.iter().enumerate().filter(|r| touches(v, r.1) && v.size >= r.1.1).fold(0u32, |a, (k, _)| a | 1 << k);
    let mut found = BTreeSet::new();
    let mut back = |b: usize, mut live: u32, keep: bool| {
        for o in code.ops[code.blocks[b].0.clone()].iter().rev() {
            if matches!(o.code, OpCode::Call | OpCode::CallIndirect) && keep {
                found.extend(registers.iter().enumerate().filter(|(k, _)| live >> k & 1 == 1).map(|(_, r)| (o.addr as u32, r.0)));
            }
            live &= !o.out.as_ref().map_or(0, whole);
            // Taking a register from itself puts nothing there, whatever it had.
            let clears = matches!(o.code, OpCode::Int(IntOp::Subtract | IntOp::Bitwise(BoolOp::Xor))) && o.ins.len() == 2 && o.ins[0] == o.ins[1];
            if !clears {
                live |= o.ins.iter().fold(0, |a, v| a | which(v));
            }
        }
        live
    };
    let mut starts = vec![0u32; code.blocks.len()];
    let ends = |starts: &[u32], b: usize| match &code.blocks[b].1 {
        Go::To(a) => starts[*a],
        Go::If(x, y) => starts[*x] | starts[*y],
        Go::Table(l) => l.iter().fold(0, |a, x| a | starts[*x]),
        _ => 0,
    };
    for _ in 0..ROUNDS {
        let mut more = false;
        for b in (0..starts.len()).rev() {
            let now = back(b, ends(&starts, b), false);
            more |= now != starts[b];
            starts[b] = now;
        }
        if !more {
            break;
        }
    }
    for b in 0..starts.len() {
        back(b, ends(&starts, b), true);
    }
    found
}

/// Each call's address with each of these registers that something was put in since the call before
/// it on every way there, and the bytes of it. What the last call gave back, in the first of them,
/// is put there too, until it's looked at.
pub fn put_before_calls(code: &Code, registers: &[(u32, u32)]) -> BTreeMap<(u32, u32), u32> {
    /// None is a way that isn't known yet.
    type State = Option<Vec<u32>>;
    let mut found = BTreeMap::new();
    let mut ends: Vec<State> = vec![None; code.blocks.len()];
    let mut ways: Vec<Vec<usize>> = vec![Vec::new(); code.blocks.len()];
    for (k, (_, go)) in code.blocks.iter().enumerate() {
        let to: Vec<usize> = match go {
            Go::To(a) => vec![*a],
            Go::If(a, b) => vec![*a, *b],
            Go::Table(l) => l.clone(),
            _ => Vec::new(),
        };
        to.into_iter().for_each(|t| ways[t].push(k));
    }
    let mut over = |b: usize, mut put: Vec<u32>, keep: bool| {
        let mut gave = false;
        for o in &code.ops[code.blocks[b].0.clone()] {
            let of = |v: &Varnode, r: &(u32, u32)| v.space == Space::Register && (r.0..r.0 + r.1).contains(&(v.offset as u32));
            if matches!(o.code, OpCode::Call | OpCode::CallIndirect) {
                if keep {
                    found.extend(registers.iter().zip(&put).filter(|x| *x.1 > 0).map(|(r, n)| ((o.addr as u32, r.0), *n)));
                }
                put.fill(0);
                put[0] = registers[0].1;
                gave = true;
                continue;
            }
            if gave && o.ins.iter().any(|v| of(v, &registers[0])) {
                (gave, put[0]) = (false, 0);
            }
            for (r, n) in registers.iter().zip(&mut put) {
                if let Some(v) = o.out.filter(|v| of(v, r)) {
                    *n = v.size.max(*n);
                }
            }
            gave &= !o.out.is_some_and(|v| of(&v, &registers[0]));
        }
        put
    };
    let start = |ends: &[State], b: usize| -> State {
        let known: Vec<&Vec<u32>> = ways[b].iter().filter_map(|w| ends[*w].as_ref()).collect();
        let none = vec![0; registers.len()];
        match b {
            0 => Some(none),
            _ => known.into_iter().cloned().reduce(|a, c| a.iter().zip(&c).map(|(x, y)| *x.min(y)).collect()),
        }
    };
    for _ in 0..ROUNDS {
        let mut more = false;
        for b in 0..ends.len() {
            let Some(put) = start(&ends, b) else { continue };
            let now = Some(over(b, put, false));
            more |= now != ends[b];
            ends[b] = now;
        }
        if !more {
            break;
        }
    }
    for b in 0..ends.len() {
        if let Some(put) = start(&ends, b) {
            over(b, put, true);
        }
    }
    found
}

/// What a function does with the stack around its calls.
#[derive(Debug, Clone, Default)]
pub struct Pushes {
    /// Instructions that put something on top of the stack.
    pub all: BTreeSet<u32>,
    /// Those of them that keep a register's old value while the function runs.
    pub saves: BTreeSet<u32>,
    /// Calls after which the caller takes arguments off again, and how many bytes.
    pub cleans: BTreeMap<u32, u32>,
}

impl Pushes {
    /// `registers` are those a function may keep though arguments go in them.
    pub fn of(code: &Code, stack: u32, registers: &[(u32, u32)]) -> Self {
        let moves = |o: &Op| o.out.is_some_and(|v| v.space == Space::Register && v.offset as u32 == stack);
        let one = |l: &[Op]| -> Vec<Vec<Op>> { l.chunk_by(|a, b| a.addr == b.addr).map(<[Op]>::to_vec).collect() };
        let all: Vec<Vec<Vec<Op>>> = code.blocks.iter().map(|b| one(&code.ops[b.0.clone()])).collect();
        let is = |i: &[Op], what: OpCode| i.iter().any(moves) && i.iter().any(|o| o.code == what);
        let of = |v: &Varnode| registers.iter().position(|r| v.space == Space::Register && v.offset as u32 == r.0 && v.size == r.1);
        let popped: BTreeSet<usize> = all.iter().flatten().filter(|i| is(i, OpCode::Load)).flat_map(|i| i.iter().filter_map(|o| of(&o.out?))).collect();
        let mut out = Self { all: all.iter().flatten().filter(|i| is(i, OpCode::Store)).map(|i| i[0].addr as u32).collect(), ..Self::default() };
        // They're the first thing a function does.
        for i in all.first().into_iter().flatten().take_while(|i| is(i, OpCode::Store)) {
            if i.iter().flat_map(|o| &o.ins).filter_map(of).any(|r| popped.contains(&r)) {
                out.saves.insert(i[0].addr as u32);
            }
        }
        for w in all.iter().flat_map(|b| b.windows(2)) {
            let adds = |o: &Op| {
                let by = o.ins.get(1).filter(|v| v.space == Space::Const);
                if o.code == OpCode::Int(IntOp::Add) && moves(o) { by.map(|v| v.offset as u32) } else { None }
            };
            if w[0].iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallIndirect))
                && !is(&w[1], OpCode::Load)
                && let Some(n) = w[1].iter().find_map(adds)
            {
                out.cleans.insert(w[0][0].addr as u32, n);
            }
        }
        out
    }
}

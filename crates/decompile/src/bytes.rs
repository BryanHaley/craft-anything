//! Registers whose bytes are variables of their own: x86 code keeps one in CH and another in CL.

use crate::pcode::OpCode;
use crate::ssa::{End, Id, Kind, Ssa};
use std::collections::HashMap;

/// A part of a value: where it starts, and its bytes.
type Part = (Id, u32, u32);

struct Bytes<'a> {
    s: &'a mut Ssa,
    /// Values that are only ever looked at a part at a time.
    loose: Vec<bool>,
    made: HashMap<Part, Id>,
}

/// Give each part a value of its own where the whole is never looked at.
pub fn part(s: &mut Ssa) {
    let live = s.live();
    let carries = |k: &Kind| matches!(k, Kind::Phi | Kind::Op(OpCode::Piece));
    let mut loose: Vec<bool> = s.nodes.iter().zip(&live).map(|(n, l)| *l && carries(&n.kind) && n.size <= 4).collect();
    let mut users: Vec<(Id, Id)> = Vec::new();
    for (k, n) in s.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        users.extend(n.ins.iter().map(|i| (s.resolve(*i), k as Id)));
    }
    let mut whole: Vec<Id> = Vec::new();
    for b in &s.blocks {
        match &b.end {
            End::Return { eax, edx, st0 } => whole.extend([eax, edx, st0]),
            End::If { cond, .. } => whole.push(*cond),
            End::Switch { value, .. } => whole.push(*value),
            _ => {}
        }
    }
    for w in whole {
        loose[s.resolve(w) as usize] = false;
    }
    // A chain of them is no longer than there are values.
    for _ in 0..s.nodes.len() {
        let mut more = false;
        for (v, u) in &users {
            let n = &s.nodes[*u as usize];
            if loose[*v as usize] && !loose[*u as usize] && n.kind != Kind::Op(OpCode::Subpiece) {
                loose[*v as usize] = false;
                more = true;
            }
        }
        if !more {
            break;
        }
    }
    let looks: Vec<(Id, Id)> = users.into_iter().filter(|(v, u)| loose[*v as usize] && !loose[*u as usize]).collect();
    // Only the second byte has a name of its own: without it, it's one variable that's looked at in part.
    let second = |u: Id| s.nodes[u as usize].size == 1 && s.nodes[u as usize].ins.get(1).and_then(|k| s.constant(*k)) == Some(1);
    if !looks.iter().any(|(v, u)| s.nodes[*v as usize].kind == Kind::Phi && second(*u)) {
        return;
    }
    let mut b = Bytes { s, loose, made: HashMap::new() };
    for (v, u) in looks {
        let n = b.s.nodes[u as usize].clone();
        let Some(k) = n.ins.get(1).and_then(|k| b.s.constant(*k)) else { continue };
        let new = b.of((v, k as u32, n.size), u);
        if new != u {
            b.s.moved[u as usize] = new;
        }
    }
    s.settle();
}

impl Bytes<'_> {
    fn of(&mut self, (v, k, size): Part, like: Id) -> Id {
        let v = self.s.resolve(v);
        if let Some(x) = self.made.get(&(v, k, size)) {
            return *x;
        }
        let n = self.s.nodes[v as usize].clone();
        // A part of a part is a part of the whole.
        if n.kind == Kind::Op(OpCode::Subpiece)
            && let Some(more) = self.s.constant(n.ins[1])
        {
            return self.of((n.ins[0], k + more as u32, size), like);
        }
        if !self.loose.get(v as usize).copied().unwrap_or(false) {
            return self.s.piece_of(v, k, size, like);
        }
        if n.kind == Kind::Phi {
            let new = self.s.raw(Kind::Phi, Vec::new(), size, n.addr, n.block);
            self.s.nodes[new as usize].at = n.at;
            self.made.insert((v, k, size), new);
            let ins = n.ins.iter().map(|i| self.of((*i, k, size), new)).collect();
            self.s.nodes[new as usize].ins = ins;
            self.s.blocks[n.block as usize].phis.push(new);
            return new;
        }
        let low = self.s.node(n.ins[1]).size;
        match () {
            () if k + size <= low => self.of((n.ins[1], k, size), like),
            () if k >= low => self.of((n.ins[0], k - low, size), like),
            () => {
                let (high, low) = (self.of((n.ins[0], 0, k + size - low), like), self.of((n.ins[1], k, low - k), like));
                self.s.derived(OpCode::Piece, vec![high, low], size, like)
            }
        }
    }
}

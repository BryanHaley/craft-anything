//! Fractions of four bytes in registers that hold eight whatever is in them, as PowerPC's do: a
//! load widens one, and arithmetic for such rounds what it gives. The source has only the four.

use crate::pcode::{FloatOp, OpCode};
use crate::shape::Gives;
use crate::ssa::{End, Id, Kind, Ssa};
use std::collections::{HashMap, HashSet};

const CONVERT: Kind = Kind::Op(OpCode::Float(FloatOp::FloatToFloat));

fn works(k: &Kind) -> bool {
    matches!(k, Kind::Op(OpCode::Float(FloatOp::Add | FloatOp::Subtract | FloatOp::Multiply | FloatOp::Divide | FloatOp::Negate | FloatOp::AbsoluteValue)))
}

struct Singles<'a> {
    s: &'a mut Ssa,
    /// What each value is as one of four bytes.
    small: HashMap<Id, Id>,
}

/// Write what's done with four bytes as that.
pub fn narrow(s: &mut Ssa) {
    let live = s.live();
    let ids = |s: &Ssa| (0..live.len() as Id).filter(|i| live[*i as usize] && s.resolve(*i) == *i).collect::<Vec<Id>>();
    // Arithmetic and what rounds it are one instruction.
    let rounds = |s: &Ssa, i: Id| {
        let n = s.node(i);
        let x = s.resolve(*n.ins.first()?);
        (n.kind == CONVERT && n.size == 4 && works(&s.node(x).kind) && s.node(x).size == 8 && s.node(x).addr == n.addr).then_some(x)
    };
    let all: Vec<(Id, Id)> = ids(s).into_iter().filter_map(|i| Some((i, rounds(s, i)?))).collect();
    let mut p = Singles { s, small: HashMap::new() };
    for (i, x) in all {
        let new = p.worked(x);
        p.s.moved[i as usize] = new;
    }
    p.compared(&ids(p.s));
    p.s.links();
    p.given();
    p.s.settle();
}

impl Singles<'_> {
    /// Arithmetic on eight bytes as the same on four.
    fn worked(&mut self, x: Id) -> Id {
        let n = self.s.node(x).clone();
        let ins: Vec<Id> = n.ins.iter().map(|i| self.of(*i)).collect();
        let new = self.s.raw(n.kind, ins, 4, n.addr, n.block);
        self.s.nodes[new as usize].at = n.at;
        new
    }

    /// Whether a value can be one of four bytes with nothing rounded.
    fn can(&self, v: Id, seen: &mut HashSet<Id>) -> bool {
        let v = self.s.resolve(v);
        let n = self.s.node(v);
        match &n.kind {
            _ if self.small.contains_key(&v) => true,
            k if *k == CONVERT => self.s.node(n.ins[0]).size == 4,
            // Kept whole, it's one of eight.
            Kind::Entry(_) => !self.s.nodes.iter().any(|n| n.kind == Kind::Store && n.size == 8 && self.s.resolve(n.ins[1]) == v),
            Kind::Phi => !seen.insert(v) || n.ins.iter().all(|i| self.can(*i, seen)),
            Kind::Const(c) => f64::from(f64::from_bits(*c) as f32).to_bits() == *c,
            _ => false,
        }
    }

    fn of(&mut self, v: Id) -> Id {
        let v = self.s.resolve(v);
        if let Some(x) = self.small.get(&v) {
            return *x;
        }
        let n = self.s.node(v).clone();
        let new = match n.kind {
            ref k if *k == CONVERT && self.s.node(n.ins[0]).size == 4 => return self.s.resolve(n.ins[0]),
            Kind::Const(c) if self.can(v, &mut HashSet::new()) => return self.s.number(u64::from((f64::from_bits(c) as f32).to_bits()), 4, v),
            // It's rounded only because it's an operand here: the instruction takes no other.
            ref k if works(k) => return self.worked(v),
            Kind::Entry(_) | Kind::Gave(_) => {
                if let (Kind::Gave(_), Kind::Call(c)) = (&n.kind, &mut self.s.nodes[n.ins.first().copied().unwrap_or(v) as usize].kind)
                    && matches!(c.proto.gives, Gives::Real(_))
                {
                    c.proto.gives = Gives::Real(4);
                }
                let new = self.s.raw(n.kind.clone(), n.ins.clone(), 4, n.addr, n.block);
                self.s.nodes[new as usize].at = n.at;
                new
            }
            Kind::Phi if self.can(v, &mut HashSet::new()) => {
                let new = self.s.raw(Kind::Phi, Vec::new(), 4, n.addr, n.block);
                self.s.nodes[new as usize].at = n.at;
                self.s.blocks[n.block as usize].phis.push(new);
                self.small.insert(v, new);
                let ins = n.ins.iter().map(|i| self.of(*i)).collect();
                self.s.nodes[new as usize].ins = ins;
                new
            }
            _ => return self.s.derived(OpCode::Float(FloatOp::FloatToFloat), vec![v], 4, v),
        };
        self.small.insert(v, new);
        // Everything else that looks at it sees it widened.
        let wide = self.s.raw(CONVERT, vec![new], 8, n.addr, n.block);
        self.s.nodes[wide as usize].at = n.at;
        self.s.moved[v as usize] = wide;
        new
    }

    /// Comparisons of two such.
    fn compared(&mut self, ids: &[Id]) {
        for i in ids {
            let n = self.s.node(*i).clone();
            let looks =
                matches!(n.kind, Kind::Op(OpCode::Float(FloatOp::Equal | FloatOp::NotEqual | FloatOp::LessThan | FloatOp::LessThanOrEqual | FloatOp::IsNaN)));
            let widened = |s: &Ssa, x: Id| s.node(x).kind == CONVERT && s.node(s.node(x).ins[0]).size == 4;
            // One that isn't only a number says what the other is.
            let says = |s: &Ssa, x: Id| {
                let own = s.node(x).ins.first().map(|i| s.node(*i));
                widened(s, x) && own.is_some_and(|n| !matches!(n.kind, Kind::Const(_)) && !(n.kind == Kind::Load && s.constant(n.ins[0]).is_some()))
            };
            if !looks || !n.ins.iter().any(|x| says(self.s, *x)) || !n.ins.iter().all(|x| widened(self.s, *x) || self.can(*x, &mut HashSet::new())) {
                continue;
            }
            let ins = n.ins.iter().map(|x| self.of(*x)).collect();
            self.s.nodes[*i as usize].ins = ins;
        }
    }

    /// What's given back is one when every way gives one, and something more than a number says so.
    fn given(&mut self) {
        let mut some = false;
        for b in &self.s.blocks {
            let End::Return { st0, .. } = b.end else { continue };
            let n = self.s.node(st0);
            if n.kind != CONVERT || self.s.node(n.ins[0]).size != 4 {
                return;
            }
            let x = self.s.node(n.ins[0]);
            some |= !(x.kind == Kind::Load && self.s.constant(x.ins[0]).is_some());
        }
        if !some {
            return;
        }
        for b in 0..self.s.blocks.len() {
            if let End::Return { eax, edx, st0 } = self.s.blocks[b].end {
                let st0 = self.s.resolve(self.s.node(st0).ins[0]);
                self.s.blocks[b].end = End::Return { eax, edx, st0 };
            }
        }
    }
}

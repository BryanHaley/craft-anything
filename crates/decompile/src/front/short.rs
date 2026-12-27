//! What 16-bit code ([`crate::short`]) needs while a function is followed: functions that do
//! arithmetic on two words, each taking them its own way.

use super::{Build, Does};
use crate::pcode::{FloatOp, IntOp, IntSign, OpCode};
use crate::ssa::{Id, Kind, Loc, Text};

/// Where a function that does arithmetic finds its two numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Takes {
    /// In DX and AX, and in CX and BX.
    Registers,
    /// On the stack, the first on top, and it takes them off.
    Stack,
    /// In DX and AX, and how far to shift in CL.
    Count,
    /// A fraction on top of the unit's own stack.
    Fraction,
    /// How many bytes of the stack to give the function, in AX.
    Room,
    /// Where a structure is copied from and to, on the stack, and its size in CX.
    Structure,
}

/// What Borland's and Microsoft's libraries have for numbers of two words, by name: near or far,
/// it's the same.
fn known(name: &str) -> Option<(OpCode, Takes)> {
    use IntOp::{Divide, Multiply, Remainder, ShiftLeft, ShiftRight};
    use IntSign::{Signed, Unsigned};
    if let Some(n) = name.strip_prefix("N_").or_else(|| name.strip_prefix("F_")).and_then(|n| n.strip_suffix('@')) {
        return Some(match n {
            "SCOPY" => (OpCode::Copy, Takes::Structure),
            "LXMUL" => (OpCode::Int(Multiply), Takes::Registers),
            "LDIV" => (OpCode::Int(Divide(Signed)), Takes::Stack),
            "LUDIV" => (OpCode::Int(Divide(Unsigned)), Takes::Stack),
            "LMOD" => (OpCode::Int(Remainder(Signed)), Takes::Stack),
            "LUMOD" => (OpCode::Int(Remainder(Unsigned)), Takes::Stack),
            "LXLSH" => (OpCode::Int(ShiftLeft), Takes::Count),
            "LXRSH" => (OpCode::Int(ShiftRight(Signed)), Takes::Count),
            "LXURSH" => (OpCode::Int(ShiftRight(Unsigned)), Takes::Count),
            "FTOL" => (OpCode::Float(FloatOp::Truncate), Takes::Fraction),
            _ => return None,
        });
    }
    let n = name.trim_start_matches('_');
    if n == "ftol" {
        return Some((OpCode::Float(FloatOp::Truncate), Takes::Fraction));
    }
    if matches!(n, "chkstk" | "aNchkstk" | "aFchkstk") {
        return Some((OpCode::Copy, Takes::Room));
    }
    Some(match n.strip_prefix("aN").or_else(|| n.strip_prefix("aF"))? {
        "lmul" | "ulmul" => (OpCode::Int(Multiply), Takes::Stack),
        "ldiv" => (OpCode::Int(Divide(Signed)), Takes::Stack),
        "uldiv" => (OpCode::Int(Divide(Unsigned)), Takes::Stack),
        "lrem" => (OpCode::Int(Remainder(Signed)), Takes::Stack),
        "ulrem" => (OpCode::Int(Remainder(Unsigned)), Takes::Stack),
        "lshl" | "ulshl" => (OpCode::Int(ShiftLeft), Takes::Count),
        "lshr" => (OpCode::Int(ShiftRight(Signed)), Takes::Count),
        "ulshr" => (OpCode::Int(ShiftRight(Unsigned)), Takes::Count),
        _ => return None,
    })
}

/// The operation a function of that name does, as [`crate::helpers`] says it.
pub(super) fn helper(name: &str) -> Option<Does> {
    let (op, takes) = known(name)?;
    let takes: &'static [u32] = match takes {
        Takes::Registers => &[4, 4, 4, 4],
        Takes::Stack => &[8, 8],
        Takes::Count => &[8, 1],
        Takes::Fraction => &[10],
        Takes::Room => &[],
        Takes::Structure => &[4, 4],
    };
    Some(Does { op, takes, gives: 8, order: false, whole: false, turned: false, also: None, unsigned: false, same: 0, flags: false, by: 0 })
}

impl Build<'_> {
    /// Do what such a function does with no call, given how deep the stack is there.
    pub(super) fn on_words(&mut self, does: &Does, depth: i32, addr: u32) {
        let r = self.weave.s.regs;
        let word = self.front.abi.word;
        let register = |b: &mut Self, k: u32| b.register(k * word, word, addr);
        let mut up = self.front.abi.pushes;
        let ins: Vec<Id> = match does.takes {
            [] => {
                let ax = register(self, 0);
                let room = self.weave.s.constant(ax).unwrap_or(0) as i32;
                let sp = self.weave.put(Kind::Stack(depth + up - self.weave.s.step * room), Vec::new(), word, addr);
                self.weave.keep(Loc::Reg(self.front.sp.0), sp);
                return;
            }
            [4, 4] => {
                let first = depth + up;
                let mut place = |k: i32| {
                    self.passed.extend([first + k, first + k + 4]);
                    let [at, seg] = [k, k + 4].map(|k| self.weave.now(Loc::Slot(first + k)));
                    if self.is_near(seg) { at } else { self.weave.put(Kind::Op(OpCode::Piece), vec![seg, at], 2 * word, addr) }
                };
                let [from, to] = [0, 8].map(&mut place);
                let size = register(self, 1);
                self.weave.effect(Kind::Text(Text::Copy), vec![to, from, size], 0, addr);
                // It takes them off, and leaves every register but this one.
                let none = self.weave.put(Kind::Undef, Vec::new(), word, addr);
                self.weave.keep(Loc::Reg(word), none);
                let sp = self.weave.put(Kind::Stack(first + 16), Vec::new(), word, addr);
                self.weave.keep(Loc::Reg(self.front.sp.0), sp);
                self.fresh.clear();
                return;
            }
            [4, ..] => {
                let [ax, cx, dx, bx] = [0, 1, 2, 3].map(|k| register(self, k));
                // What was worked out first is out of the way of the second.
                vec![self.joined(bx, cx, addr), self.joined(ax, dx, addr)]
            }
            [8, 8] => {
                let first = depth + self.front.abi.pushes;
                up += 16;
                let mut half = |k: i32| {
                    self.passed.insert(first + k);
                    let at = self.weave.put(Kind::Stack(first + k), Vec::new(), word, addr);
                    self.load(at, word, addr)
                };
                let [a, b, c, d] = [0, 4, 8, 12].map(&mut half);
                vec![self.joined(a, b, addr), self.joined(c, d, addr)]
            }
            [8, _] => {
                let (ax, dx) = (register(self, 0), register(self, 2));
                let count = self.register(word, 1, addr);
                vec![self.joined(ax, dx, addr), count]
            }
            _ => {
                let v = self.weave.now(Loc::Reg(r.st0));
                self.weave.keep(Loc::Reg(r.st0), v);
                vec![v]
            }
        };
        self.weave.s.helped.insert(addr);
        let v = self.weave.put(Kind::Op(does.op), ins, does.gives, addr);
        for (a, n) in self.widths.iter().filter(|(a, _)| self.front.lost(**a) && **a < 0x10) {
            let none = self.weave.put(Kind::Undef, Vec::new(), *n, addr);
            self.weave.keep(Loc::Reg(*a), none);
        }
        let (low, high) = (self.weave.part(v, 0, word, addr), self.weave.part(v, word, word, addr));
        self.weave.keep(Loc::Reg(r.eax), low);
        self.weave.keep(Loc::Reg(r.edx), high);
        let sp = self.weave.put(Kind::Stack(depth + up), Vec::new(), word, addr);
        self.weave.keep(Loc::Reg(self.front.sp.0), sp);
        self.fresh.clear();
    }
}

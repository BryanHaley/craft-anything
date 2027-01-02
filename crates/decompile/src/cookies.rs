//! What Visual C++ adds to a 64-bit function with an array, to find out when something was written
//! past its end (`/GS`): a number put behind the array at the start, and looked at before every way
//! out. No source has it.

use crate::flow::Code;
use crate::image::Image;
use crate::pcode::{BoolOp, IntOp, Op, OpCode, Space, Varnode};
use std::collections::BTreeSet;

/// Take it out of a function's code. Nothing else works out a number from where the stack is.
pub fn forget(code: &mut Code, image: &Image, stack: u32, word: u32) {
    let Some(cookie) = image.cookie else { return };
    let register = |v: &Varnode, r: u32| v.space == Space::Register && v.offset as u32 == r && v.size == word;
    let mut gone: BTreeSet<u64> = BTreeSet::new();
    for (range, _) in &code.blocks {
        let ops = &code.ops[range.clone()];
        for (k, o) in ops.iter().enumerate() {
            let OpCode::Int(IntOp::Bitwise(BoolOp::Xor)) = o.code else { continue };
            let (Some(out), [a, b]) = (&o.out, &o.ins[..]) else { continue };
            if out.space != Space::Register || !register(b, stack) || a != out {
                continue;
            }
            let Some(from) = ops[..k].iter().rposition(|x| x.out.as_ref() == Some(out)) else { continue };
            let read = |x: &Op| {
                ops.iter()
                    .filter(|y| y.addr == x.addr)
                    .flat_map(|y| &y.ins)
                    .any(|v| matches!(v.space, Space::Ram | Space::Const) && v.offset == u64::from(cookie))
            };
            let stores = |x: &Op| ops.iter().any(|y| y.addr == x.addr && y.code == OpCode::Store);
            let uses = |x: &Op| x.addr != o.addr && x.ins.iter().any(|v| v.space == Space::Register && v.offset == out.offset);
            let next =
                if read(&ops[from]) { ops[k..].iter().find(|x| uses(x)).filter(|x| stores(x)) } else { ops[k..].iter().find(|x| x.code == OpCode::Call) };
            if let Some(next) = next {
                gone.extend([ops[from].addr, o.addr, next.addr]);
            }
        }
    }
    // Ways out that go to where it's looked at in another block leave only the last part there.
    for o in code.ops.iter_mut().filter(|o| gone.contains(&o.addr)) {
        *o = Op {
            code: OpCode::Copy,
            out: Some(Varnode { space: Space::Unique, offset: u64::MAX - 64, size: 1 }),
            ins: vec![Varnode { space: Space::Const, offset: 0, size: 1 }],
            ..o.clone()
        };
    }
}

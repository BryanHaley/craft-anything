//! Assembly the original's author wrote by hand, inside a function or for all of one.
//!
//! The evidence is an instruction the compiler never emits: the table of those is with the other
//! facts about it. A function that's only hard to match isn't one of these.

use crate::facts;
use iced_x86::{FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};
use std::ops::Range;

/// The stretches of a function that have to be assembly, by instruction: straight-line code from
/// the first such instruction to the last, to the end of what it saves all registers for.
pub fn stretches(code: &[Instruction]) -> Vec<Range<usize>> {
    let mut out: Vec<Range<usize>> = Vec::new();
    let mut k = 0;
    while k < code.len() {
        if !facts::by_hand(code[k].mnemonic()) {
            k += 1;
            continue;
        }
        let run = code[k..].iter().take_while(|i| i.flow_control() == FlowControl::Next).count();
        let block = &code[k..k + run];
        let closes = if code[k].mnemonic() == Mnemonic::Pushad { block.iter().position(|i| i.mnemonic() == Mnemonic::Popad) } else { None };
        let last = closes.unwrap_or_else(|| block.iter().rposition(|i| facts::by_hand(i.mnemonic())).unwrap_or(0));
        out.push(k..k + last + 1);
        k += last + 1;
    }
    out
}

/// Whether a stretch leaves every register as it was.
pub fn keeps(code: &[Instruction]) -> bool {
    code.first().is_some_and(|i| i.mnemonic() == Mnemonic::Pushad) && code.last().is_some_and(|i| i.mnemonic() == Mnemonic::Popad)
}

/// An instruction as the compiler's inline assembler takes it, with what's on the stack at `at`
/// bytes from the lowest place the stretch uses written as `{}`.
pub fn line(i: &Instruction, at: Option<i32>) -> String {
    let mut f = IntelFormatter::new();
    f.options_mut().set_hex_prefix("0x");
    f.options_mut().set_hex_suffix("");
    let mut text = String::new();
    let Some(at) = at else {
        f.format(i, &mut text);
        return text;
    };
    f.format_mnemonic(i, &mut text);
    let mut ops = Vec::new();
    for k in 0..i.op_count() {
        let mut o = String::new();
        if i.op_kind(k) == OpKind::Memory {
            let size = match i.memory_size().size() {
                1 => "byte",
                2 => "word",
                8 => "qword",
                _ => "dword",
            };
            o = format!("{size} ptr {{}}[{at}]");
        } else if f.format_operand(i, &mut o, k).is_err() {
            o.clear();
        }
        ops.push(o);
    }
    format!("{text} {}", ops.join(", "))
}

/// How far from the stack pointer an instruction reads or writes the stack, when it does.
pub fn stack(i: &Instruction) -> Option<i32> {
    (i.memory_base() == Register::ESP && i.memory_index() == Register::None && (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory))
        .then(|| i.memory_displacement32() as i32)
}

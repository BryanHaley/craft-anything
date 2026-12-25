//! What Visual C++'s 32-bit compiler made, read from an object file by the front end that knows
//! its stack, its conventions and its exception frames ([`crate::shape`], [`crate::ssa`]).

use crate::field::Form;
use crate::image::Import;
use crate::laid::Laid;
use crate::pcode::Lifter;
use crate::program::{Function, Program};
use crate::shape::Shapes;
use crate::tree::Source;
use crate::{CHOICES, Destructors, Studied, raise::Choices, source};
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Default)]
pub struct Visual {
    pub studied: Studied,
    destructors: Destructors,
}

/// Whether nothing was optimised: every function has a frame, none keeps anything in a register
/// callers want back, and something just stored is loaded again.
fn kept(p: &Program) -> bool {
    let (mut again, mut others, mut all) = (false, 0, 0);
    for f in p.functions.values() {
        let code = p.instructions(f);
        // A jump on to another function is all some have.
        if code.len() < 3 {
            continue;
        }
        let framed = code.iter().take(2).any(|i| i.mnemonic() == Mnemonic::Push && i.op0_register() == Register::EBP)
            && code.iter().take(4).any(|i| i.mnemonic() == Mnemonic::Mov && i.op0_register() == Register::EBP && i.op1_register() == Register::ESP);
        let keeps = |i: &Instruction| {
            matches!(i.op0_register().full_register32(), Register::EBX | Register::ESI | Register::EDI)
                && !matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Pop | Mnemonic::Cmp | Mnemonic::Test)
        };
        let strings = code.iter().any(Instruction::is_string_instruction);
        if !framed || !strings && code.iter().any(keeps) {
            others += 1;
        }
        all += 1;
        let place = |i: &Instruction, k: u32| {
            (i.op_kind(k) == OpKind::Memory && i.memory_base() == Register::EBP && i.memory_index() == Register::None).then(|| i.memory_displacement32())
        };
        again |= code.windows(2).any(|w| {
            let moves = |i: &Instruction| i.mnemonic() == Mnemonic::Mov && i.op1_kind() != OpKind::Immediate32;
            moves(&w[0]) && moves(&w[1]) && place(&w[0], 0).is_some_and(|a| place(&w[1], 1) == Some(a))
        });
    }
    // Assembly, and structures copied, use more registers.
    again && 8 * others <= all
}

/// Functions outside that every call pushes something for that nobody takes off: what's after each
/// is only jumped to, and the compiler knew they don't come back.
fn uncleaned(p: &Program) -> BTreeSet<u32> {
    let mut comes: BTreeMap<u32, bool> = BTreeMap::new();
    for f in p.functions.values() {
        let code = p.instructions(f);
        let to: BTreeSet<u32> = code.iter().filter(|i| i.is_jcc_short_or_near() || i.is_jmp_short_or_near()).map(|i| i.near_branch32()).collect();
        for (k, i) in code.iter().enumerate().filter(|(_, i)| i.is_call_near() && p.open.contains(&i.near_branch32())) {
            let pushed = code[..k].iter().rev().take_while(|j| j.flow_control() == FlowControl::Next).take(8).any(|j| j.mnemonic() == Mnemonic::Push);
            let ends = |n: &Instruction| matches!(n.mnemonic(), Mnemonic::Add | Mnemonic::Pop | Mnemonic::Leave | Mnemonic::Ret) || n.op0_register() == Register::ESP;
            let after = code.get(k + 1).is_none_or(|n| to.contains(&n.ip32()) && !ends(n));
            *comes.entry(i.near_branch32()).or_default() |= !(pushed && after);
        }
    }
    // One whose name says how much it takes cleans up itself.
    comes.into_iter().filter(|(t, comes)| !comes && p.names.get(t).is_some_and(|n| n.starts_with('_') && !n.contains('@'))).map(|c| c.0).collect()
}

/// Whether an address is given to an instruction as a number, as a function's is.
fn pushed(l: &Laid, at: u32) -> bool {
    let before = |n: u32| l.image.read(at.wrapping_sub(n), 1).map_or(0, |b| b[0]);
    // `push n` and `mov r, n`; anything else may look at what's there.
    before(1) == 0x68 || matches!(before(1), 0xb8..=0xbf)
}

impl Visual {
    /// `plus` when it was made from C++; `never` are the functions that don't come back.
    pub fn new(l: &Laid, plus: bool, never: &BTreeSet<u32>) -> Self {
        let mut image = l.image.clone();
        let mut names: BTreeMap<u32, String> = BTreeMap::new();
        for (at, name) in &l.missing {
            // The slot a loader puts a library's function in.
            if let Some(n) = name.strip_prefix("__imp_") {
                let plain = !n.starts_with(['?', '@']) && !n.contains('@');
                let name = if plain { n.strip_prefix('_').unwrap_or(n) } else { n }.to_string();
                image.imports.insert(*at, Import { library: String::new(), name });
            } else {
                names.insert(*at, name.clone());
            }
        }
        // One nothing calls and something reads is data.
        let called: BTreeSet<u32> = l.fixes.values().filter(|x| matches!(x.form, Form::Far(..))).map(|x| x.symbol).collect();
        let data = |a: &u32| !called.contains(a) && l.fixes.values().any(|x| x.symbol == *a && !pushed(l, x.at));
        names.retain(|a, _| !data(a));
        let starts: BTreeSet<u32> = l.functions.iter().map(|f| f.at).collect();
        // Every one the file names starts where it says, called or not.
        image.exports = starts.iter().map(|a| (*a, String::new())).collect();
        let open = names.keys().copied().collect();
        let mut program = Program::among(image, &starts, names, open, !plus);
        program.kept = kept(&program);
        program.object = true;
        // The compiler only knew it of those that something calls last of all.
        let last = |f: &Function| program.instructions(f).last().filter(|i| i.is_call_near()).map(|i| i.near_branch32());
        let known: BTreeSet<u32> = program.functions.values().filter_map(last).collect();
        program.never = never.intersection(&known).copied().collect();
        program.never.extend(uncleaned(&program));
        let shapes = Shapes::new(&program, &HashMap::new());
        let list = program.functions.keys().copied().collect();
        let studied = Studied { program, shapes, list };
        let destructors = if plus { Destructors::of(&studied) } else { Destructors::default() };
        Self { studied, destructors }
    }

    /// The functions of the program's own that `entry` calls and that take arguments in registers
    /// the compiler chose: a caller of one gets it right only when it's in the same file.
    pub fn chosen(&self, entry: u32) -> Vec<u32> {
        let p = &self.studied.program;
        let Some(f) = p.functions.get(&entry) else { return Vec::new() };
        let calls = p.instructions(f).into_iter().filter(|i| i.is_call_near() || i.is_jmp_short_or_near()).map(|i| i.near_branch32());
        let list: BTreeSet<u32> =
            calls.filter(|t| *t != entry && p.functions.contains_key(t) && self.studied.shapes.protos.get(t).is_some_and(|p| p.chosen != 0)).collect();
        list.into_iter().collect()
    }

    /// A function's source, or why this can't read it.
    pub fn source(&self, entry: u32, lifter: &Lifter) -> Result<Source, String> {
        let plus = !self.studied.program.c;
        let choices = Choices { object: plus, table: plus, ..CHOICES };
        if !self.studied.program.functions.contains_key(&entry) {
            return Err("its code can't be followed".into());
        }
        source(&self.studied, entry, lifter, &self.destructors, choices, plus).ok_or_else(|| "its code can't be linked".to_string())
    }
}

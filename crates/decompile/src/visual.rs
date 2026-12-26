//! What Visual C++'s 32-bit compiler made, read from an object file by the front end that knows
//! its stack, its conventions and its exception frames ([`crate::shape`], [`crate::ssa`]).

use crate::field::Form;
use crate::image::Import;
use crate::laid::Laid;
use crate::language::{Habits, Language};
use crate::pcode::Lifter;
use crate::program::{Function, Program};
use crate::shape::Shapes;
use crate::tree::{Expr, Source, Stmt, Ty, Who, Whole, each_stmt};
use crate::{CHOICES, Destructors, Studied, raise::Choices, source};
use iced_x86::{FlowControl, Instruction, Mnemonic, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Default)]
pub struct Visual {
    pub studied: Studied,
    destructors: Destructors,
    habits: Habits,
}

/// Functions outside that calls push something for that nobody takes off: what's after each
/// is only jumped to, and the compiler knew they don't come back.
fn uncleaned(p: &Program) -> BTreeSet<u32> {
    let mut comes: BTreeMap<u32, (bool, bool)> = BTreeMap::new();
    for f in p.functions.values() {
        let code = p.instructions(f);
        let to: BTreeSet<u32> = code.iter().filter(|i| i.is_jcc_short_or_near() || i.is_jmp_short_or_near()).map(|i| i.near_branch32()).collect();
        for (k, i) in code.iter().enumerate().filter(|(_, i)| i.is_call_near() && p.open.contains(&i.near_branch32())) {
            let pushed = code[..k].iter().rev().take_while(|j| j.flow_control() == FlowControl::Next).take(8).any(|j| j.mnemonic() == Mnemonic::Push);
            let ends =
                |n: &Instruction| matches!(n.mnemonic(), Mnemonic::Add | Mnemonic::Pop | Mnemonic::Leave | Mnemonic::Ret) || n.op0_register() == Register::ESP;
            let after = code.get(k + 1).is_none_or(|n| to.contains(&n.ip32()) && !ends(n));
            let e = comes.entry(i.near_branch32()).or_default();
            *e = (e.0 || !after, e.1 || pushed);
        }
    }
    // One whose name says how much it takes cleans up itself.
    comes
        .into_iter()
        .filter(|(t, (comes, pushed))| !comes && *pushed && p.names.get(t).is_some_and(|n| n.starts_with('_') && !n.contains('@')))
        .map(|c| c.0)
        .collect()
}

/// Whether an address is given to an instruction as a number, as a function's is.
fn pushed(l: &Laid, at: u32) -> bool {
    let before = |n: u32| l.image.read(at.wrapping_sub(n), 1).map_or(0, |b| b[0]);
    // `push n` and `mov r, n`; anything else may look at what's there.
    before(1) == 0x68 || matches!(before(1), 0xb8..=0xbf)
}

impl Visual {
    /// `never` are the functions that don't come back.
    pub fn new(l: &Laid, language: &Language, never: &BTreeSet<u32>) -> Self {
        let plus = language.plus;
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
        program.kept = language.habits.plain;
        program.object = true;
        // The compiler only knew it of those that something calls last of all.
        let last = |f: &Function| program.instructions(f).last().filter(|i| i.is_call_near()).map(|i| i.near_branch32());
        let known: BTreeSet<u32> = program.functions.values().filter_map(last).collect();
        program.never = never.intersection(&known).copied().collect();
        program.never.extend(uncleaned(&program));
        let shapes = Shapes::new(&program, &HashMap::new());
        let list = program.functions.keys().copied().collect();
        let studied = Studied { program, shapes, list };
        // The search has its own way to where branches meet.
        let habits = Habits { leaves: false, ..language.habits };
        let destructors = if plus { Destructors::of(&studied) } else { Destructors::default() };
        Self { studied, destructors, habits }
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

    /// One that jumps to another at its end gives what that one gives: a call whose result nobody
    /// wanted would have come back first.
    pub fn give_on(&self, all: &mut [(u32, Result<Source, String>)]) {
        let p = &self.studied.program;
        let mut gives: BTreeMap<u32, Ty> = all.iter().filter_map(|s| Some((s.0, s.1.as_ref().ok()?.gives?))).collect();
        for _ in 0..8 {
            let before = gives.len();
            for s in all.iter_mut().filter_map(|s| s.1.as_mut().ok()).filter(|s| s.gives.is_none() && s.whole == Whole::Plain && !s.object) {
                let Some(Stmt::Do(Expr::Call(c))) = s.body.last() else { continue };
                let Who::At { at, .. } = c.who else { continue };
                let Some(t) = gives.get(&at).copied() else { continue };
                let jumps = p.functions.get(&s.entry).is_some_and(|f| p.instructions(f).iter().any(|i| i.ip32() == c.addr && i.is_jmp_short_or_near()));
                let mut leaves = false;
                each_stmt(&s.body, &mut |x| leaves |= matches!(x, Stmt::Return(_)));
                if !jumps || leaves {
                    continue;
                }
                if let Some(Stmt::Do(Expr::Call(mut c))) = s.body.pop() {
                    c.gives = t;
                    s.body.push(Stmt::Return(Some(Expr::Call(c))));
                }
                s.gives = Some(t);
                gives.insert(s.entry, t);
            }
            if gives.len() == before {
                return;
            }
        }
    }

    /// A function's source, or why this can't read it.
    pub fn source(&self, entry: u32, lifter: &Lifter) -> Result<Source, String> {
        let plus = !self.studied.program.c;
        let choices = Choices { object: plus, table: plus, habits: self.habits, ..CHOICES };
        if !self.studied.program.functions.contains_key(&entry) {
            return Err("its code can't be followed".into());
        }
        source(&self.studied, entry, lifter, &self.destructors, choices, plus).ok_or_else(|| "its code can't be linked".to_string())
    }
}

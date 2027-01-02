//! Decompiling an object file or library of any processor, and comparing what its compiler makes of
//! the result with the original.

use crate::abi::abi;
use crate::classes::Classes;
use crate::field::{Form, Order};
use crate::flow::Code;
use crate::front::Front;
use crate::laid::{Fix, Laid};
use crate::language::{Language, Late};
use crate::pcode::{Lifter, Op, OpCode, Space, Varnode, processor};
use crate::program::{Function, Program};
use crate::raise::{Choices, Out, Raised};
use crate::score::address_in;
use crate::seen::with_callees;
use crate::shape::{Gives, Proto, Shapes};
use crate::signs::{self, Signs};
use crate::ssa::{Kind, Node};
use crate::tree::{Bin, Call, Expr, INT, Loop, Role, Slot, Source, Stmt, Ty, Un, Var, Who, Whole};
use crate::types::Types;
use crate::visual::Visual;
use crate::{CHOICES, as_whole, plain, raise, shape_up, structure, tree};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Functions from which a program is read by several at once.
const MANY: usize = 128;

#[derive(Debug)]
pub struct Any {
    pub laid: Laid,
    pub program: Program,
    pub language: Language,
    front: Front,
    shapes: Shapes,
    visual: Option<Visual>,
    /// The program's classes, once its source was written as C++.
    classes: OnceLock<Classes>,
}

/// The C library's functions that never come back, without the underscores before them.
pub(crate) const NEVER: &[&str] =
    &["exit", "Exit", "abort", "assert_fail", "assert_rtn", "assert", "longjmp", "siglongjmp", "stack_chk_fail", "cxa_throw", "cxa_rethrow", "Unwind_Resume"];

/// A function's source, or why there is none.
#[derive(Debug, Clone)]
pub struct Written {
    pub entry: u32,
    pub text: Result<String, String>,
    /// The same without the callees put in front of it, for when those don't compile with it.
    pub alone: Option<String>,
    /// It's C++.
    pub plus: bool,
}

/// How near what was made is to the original.
#[derive(Debug, Clone, Default)]
pub struct Near {
    pub exact: bool,
    /// Instructions of the original.
    pub instructions: usize,
    /// The share of both sides' instructions that are the other's too, in order.
    pub share: f64,
}

/// The processor a file's code is for, down to which of ARM's two kinds of code it is.
pub fn mode(l: &Laid) -> &'static str {
    let thumb = l.functions.iter().any(|f| l.is_thumb(f.at)) || l.functions.is_empty() && l.thumb.values().any(|t| *t);
    if l.processor == "arm" && thumb { "thumb" } else { l.processor }
}

/// SLEIGH set up for a processor.
pub fn lifter(name: &str) -> Option<Lifter> {
    Lifter::new(processor(name)?).ok()
}

impl Any {
    /// The calling convention's name.
    pub fn convention(&self) -> &'static str {
        self.front.abi.name
    }

    pub fn new(laid: Laid, convention: Option<&str>, language: Language, lifter: &Lifter) -> Option<Self> {
        let usual = if laid.coff && laid.processor == "x64" { "x64-windows" } else { laid.convention.unwrap_or(mode(&laid)) };
        let held = |r: &str| laid.held(r);
        let mut front = Front::new(abi(convention.unwrap_or(usual))?, lifter, &held)?;
        let functions: BTreeMap<u32, Function> = laid
            .functions
            .iter()
            .filter(|f| laid.extent(f.at) > 0)
            .map(|f| (f.at, Function { entry: f.at, end: f.at + laid.extent(f.at), ..Function::default() }))
            .collect();
        let wide = front.abi.address == 8;
        let mut program =
            Program { image: laid.image.clone(), wide, plain: true, fixed: laid.fixes.keys().copied().collect(), functions, ..Program::default() };
        program.small = laid.fixes.values().filter(|x| matches!(x.form, Form::Small(_)) && !x.slot).map(Fix::to).collect();
        // What's outside is a function when something calls it.
        let (mut called, mut back) = (BTreeSet::new(), BTreeSet::new());
        for f in program.functions.values() {
            let Some(c) = Code::read(&program.image, f, &BTreeMap::new(), &BTreeSet::new(), lifter) else { continue };
            if front.abi.apart {
                back.extend(c.comes_back(front.given_back_in(), &program.image));
            }
            let to = |o: &crate::pcode::Op| Some(o.ins.first().filter(|_| matches!(o.code, OpCode::Call | OpCode::Branch))?.offset as u32 & !front.abi.odd);
            called.extend(c.ops.iter().filter_map(to));
            if laid.coff {
                // By way of the slot a Windows program has an import's address in.
                let at = |v: &Varnode| matches!(v.space, Space::Ram | Space::Const).then_some(v.offset as u32);
                let goes = |o: &Op| matches!(o.code, OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Load | OpCode::Copy);
                let used = c.ops.iter().filter(|o| goes(o)).flat_map(|o| &o.ins).filter_map(at);
                // A variable's name says it's one: a function's ends with what it throws.
                let function = |n: &String| !n.starts_with('?') || n.ends_with('Z');
                called.extend(used.filter(|a| laid.image.holds(*a) && laid.missing.get(a).is_some_and(function)));
            }
            // What's behind a jump through a table isn't read yet: its calls are found one instruction
            // after another.
            let least = match front.abi.processor {
                "x86" | "x64" => 1,
                "thumb" | "sh" | "shel" | "68k" => 2,
                _ => 4,
            };
            let mut at = f.entry;
            while at < f.end && c.ops.iter().any(|o| o.code == OpCode::BranchIndirect) {
                let one = program.image.from(at).and_then(|b| lifter.lift(b.get(..32).unwrap_or(b), u64::from(at)).ok());
                let (ops, n) = one.unwrap_or_default();
                called.extend(ops.iter().filter_map(to));
                at += n.max(least);
            }
        }
        program.names = laid.missing.iter().filter(|m| called.contains(m.0)).map(|(a, n)| (*a, n.clone())).collect();
        let short = laid.image.short;
        program.known = program.names.iter().filter_map(|(a, n)| Some((*a, crate::library::known(n)?.with_words(short)))).collect();
        front.name(&program.names, lifter);
        program.upper_first = front.upper_first;
        if front.abi.flags || front.abi.vectors {
            let code = |x: &&Fix| {
                laid.image.is_code(x.at)
                    && !x.slot
                    && !matches!(x.form, Form::Branch { .. } | Form::ThumbCall)
                    && !(front.abi.vectors && laid.missing.contains_key(&x.symbol))
            };
            // An address that counts from the end of its place is written as four less.
            let to = |x: &Fix| if matches!(x.form, Form::Far(..)) && front.abi.vectors { x.to().wrapping_add(4) } else { x.to() };
            program.near = laid.fixes.values().filter(code).map(to).collect();
        }
        front.plain = language.habits.plain || front.abi.short;
        front.spares = language.habits.spares;
        front.last_store = language.habits.last_store;
        front.again = language.habits.again;
        front.numbers = language.habits.numbers;
        front.spelled = language.habits.spelled;
        front.echoes = language.habits.echoes;
        front.rooms = language.habits.rooms;
        program.moves = language.moves;
        // `nop; pop rbp; ret` and `nop; leave; ret`
        let mut code = laid.functions.iter().filter_map(|f| laid.image.from(f.at)?.get(..laid.extent(f.at) as usize));
        front.nops = wide && language.habits.plain && code.any(|c| c.ends_with(&[0x90, 0x5d, 0xc3]) || c.ends_with(&[0x90, 0xc9, 0xc3]));
        front.alone = language.habits.alone;
        front.reads_early = language.habits.reads_early;
        front.steady = front.abi.short && language.habits.merges && !language.habits.alone;
        lifter.shares.set(!language.habits.turns);
        program.open = program.names.keys().copied().collect();
        program.never = program
            .names
            .iter()
            .filter(|n| NEVER.contains(&n.1.trim_matches('_')) && !back.contains(n.0))
            .map(|n| *n.0)
            .chain(laid.never.iter().copied())
            .collect();
        loop {
            let mut more = BTreeSet::new();
            for f in program.functions.values() {
                let Some(c) = Code::read(&program.image, f, &BTreeMap::new(), &program.never, lifter) else { continue };
                let (last, never) = c.never();
                more.extend(last);
                if never {
                    more.insert(f.entry);
                }
            }
            more.retain(|a| !program.never.contains(a) && !back.contains(a));
            if more.is_empty() {
                break;
            }
            program.never.extend(more);
        }
        apart(&mut program, &laid, lifter);
        program.changes = changes(&program, lifter);
        let protos = front.protos(&program, &BTreeMap::new(), lifter);
        program.own = protos.iter().filter_map(|(a, p)| Some((*a, front.own_arguments(p)?))).collect();
        let shapes = Shapes { protos, ..Shapes::default() };
        let visual = front.abi.visual.then(|| Visual::new(&laid, &language, &program.never));
        Some(Self { laid, program, language: Language { wide, ..language }, front, shapes, visual, classes: OnceLock::new() })
    }

    fn source(&self, entry: u32, lifter: &Lifter, visual: Option<&Visual>) -> Result<(Source, BTreeSet<u32>), String> {
        if let Some(v) = visual
            && let Ok(mut s) = v.source(entry, lifter)
        {
            if !v.studied.program.kept {
                self.polish(&mut s)?;
            }
            let mut unset = false;
            tree::each_expr(&s.body, &mut |e| unset |= matches!(e, Expr::Call(c) if c.who == Who::Named(raise::UNSET)));
            if !unset && plain::unfit(&s.body, &s.vars).is_none() {
                return Ok((s, BTreeSet::new()));
            }
        }
        let f = self.program.functions.get(&entry).ok_or("not a function")?;
        if self.front.thunk(&self.program.image, entry).is_some() {
            return Err("the compiler's own, to learn where its code is".into());
        }
        let built = self.front.build(&self.program, f, &self.shapes.protos, lifter).ok_or("its code can't be followed")?;
        if let Some(why) = built.odd {
            return Err(why);
        }
        // C has no number so wide: what's worked out in one can't be written.
        let live = built.ssa.live();
        let wide = |n: &Node| n.size > 8 && matches!(n.kind, Kind::Op(OpCode::Int(_)));
        if built.ssa.nodes.iter().enumerate().any(|(k, n)| live[k] && wide(n)) {
            return Err("a number of sixteen bytes".into());
        }
        let habits = self.language.habits;
        let mut raised = raise::raise(&built.ssa, &self.program, &self.shapes, Choices { habits, repeat: CHOICES.repeat || habits.spelled, ..CHOICES }, None);
        if self.language.short {
            crate::short::thread(&mut raised);
        }
        plain::cases(&mut raised);
        if habits.tails {
            part_tails(&mut raised, self.language.short);
        }
        // Where a `return` in the middle doesn't go its own way out, the others' places say more.
        raised.together = !self.language.habits.leaves;
        raised.plain = self.language.habits.plain && raised.together;
        if raised.plain {
            let last = |r: &std::ops::Range<usize>| built.code.ops.get(r.end.checked_sub(1)?).map(|o| o.addr as u32);
            let read: BTreeSet<u32> = built.code.ops.iter().map(|o| o.addr as u32).collect();
            raised.elses = (built.code.blocks.iter().enumerate())
                .filter_map(|(k, b)| Some((k, crate::jumps::left_over(&self.program.image, lifter, last(&b.0)?)?)))
                .filter(|(k, _)| built.code.blocks[*k].0.end > 0 && !last(&built.code.blocks[*k].0).is_some_and(|a| read.contains(&(a + 8))))
                .collect();
        }
        raised.shares = self.language.habits.tails;
        let mut source = raised.source.clone();
        source.body = structure::structure(&self.program, &raised);
        if built.ssa.soft > 0 {
            plain::asked(&mut source.body);
        }
        if raised.shares && raised.together {
            plain::either(&mut source.body);
            plain::two_ways(&mut source.body);
            plain::own_endings(&mut source.body);
            plain::own_tails(&mut source.body);
            plain::own_values(&mut source.body, self.language.habits.last_store > 0);
            structure::tidy(&mut source.body);
        }
        let whole = self.laid.processor.starts_with("mips");
        if self.language.short {
            crate::short::choices(&mut source, self.front.result.0);
            crate::short::settle(&mut source, self.laid.missing.iter().find(|m| m.1 == "__fac").map(|m| *m.0));
        }
        if habits.plain && (whole || self.front.abi.flags) && !self.front.abi.homes {
            shape_up(&mut source, &[], false);
            kept_arguments(&mut source);
        }
        let own = crate::frames::temporaries(&source);
        // 16-bit code's were settled with its longs and far addresses ([`crate::short::settle`]).
        if !self.language.short {
            crate::frames::scalars(&mut source);
        }
        if habits.plain && !whole && !self.language.short {
            crate::frames::joined(&mut source, &|v| own[v]);
        }
        shape_up(&mut source, &[], false);
        self.polish(&mut source)?;
        if self.short_of_arguments(&source) {
            return Err("a library function's arguments weren't all found".into());
        }
        plain::unfit(&source.body, &source.vars).map_or(Ok((source, built.relied)), |why| Err(why.into()))
    }

    /// Whether a function has `return -1;` between its checks and the rest: `ble` over `li` and `blr`
    /// that other branches go to.
    fn leaves_between(&self, entry: u32) -> bool {
        let Some(f) = self.program.functions.get(&entry) else { return false };
        let word = |a: u32| self.program.image.u32(a).filter(|_| (f.entry..f.end).contains(&a));
        let to = |a: u32| word(a).filter(|w| w >> 26 == 16).map(|w| a.wrapping_add((w & 0xfffc) as i16 as u32));
        let all = || (f.entry..f.end).step_by(4);
        all().any(|a| {
            let leaves = word(a + 4).is_some_and(|w| w >> 16 == 0x3860) && word(a + 8) == Some(0x4e80_0020);
            leaves && to(a) == Some(a + 12) && all().any(|b| to(b) == Some(a + 4))
        })
    }

    /// Statements as they're written by people, where the compiler changed them.
    fn polish(&self, source: &mut Source) -> Result<(), String> {
        let habits = self.language.habits;
        let whole = self.laid.processor.starts_with("mips");
        // Those that only change what these compilers did themselves; others left loops as they were,
        // as ADS does: a pointer that's stepped is the source's.
        let arrays = (!self.language.short || habits.alone) && !habits.elses_first;
        tree::each_body_mut(&mut source.body, &mut |b| own_value(b));
        tree::each_expr_mut(&mut source.body, &mut |e| {
            if let Expr::Call(c) = e
                && c.who == Who::Named(crate::library::CLEARS)
                && c.args.len() == 2
            {
                c.who = Who::Named("memset");
                c.args.insert(1, Expr::num(0));
            }
        });
        if habits.merges {
            crate::merge::copies(source, self.front.result.0);
        }
        if habits.tails && whole {
            without_sign(&mut source.body);
        }
        if habits.scales {
            products(&mut source.body);
        }
        plain::repeats(&mut source.body);
        plain::answers(&mut source.body, &source.vars);
        plain::empties(&mut source.body);
        if !habits.twice {
            plain::once(&mut source.body);
            plain::known_result(&mut source.body);
        }
        if habits.strict {
            plain::in_order(&mut source.body);
        }
        tree::each_body_mut(&mut source.body, &mut tested_last);
        steps_last(&mut source.body);
        if whole {
            small(source);
        }
        if habits.reverses && whole {
            tree::each_body_mut(&mut source.body, &mut |b| turned_round(b));
        }
        plain::loops(&mut source.body, !self.language.short || !habits.plain);
        if self.language.short && habits.alone {
            crate::short::upward(&mut source.body);
        }
        if arrays {
            plain::arrays(&mut source.body, self.language.short);
        }
        if habits.reverses {
            plain::turned(&mut source.body);
        }
        tree::each_body_mut(&mut source.body, &mut |b| b.retain(|s| !matches!(s, Stmt::Do(e) if !reads_memory(e))));
        if habits.counts {
            tree::each_body_mut(&mut source.body, &mut |b| counted(b));
        }
        if self.front.abi.flags {
            crate::undone::conditions(source, habits.rooms);
            if habits.elses_first {
                crate::undone::asked_once(source);
            }
            if habits.signs && self.leaves_between(source.entry) {
                crate::undone::checked_first(source);
            }
            if !habits.plain {
                crate::undone::loops(source, self.laid.processor == "powerpc");
            }
        }
        picked_at_once(&mut source.body);
        if habits.numbers {
            plain::chosen(&mut source.body);
        }
        plain::empties(&mut source.body);
        if habits.late != Late::Never {
            plain::late(&mut source.body, habits.late == Late::Straight);
        }
        if self.language.short {
            crate::short::tidy(source, habits.alone, self.front.result.0);
            if crate::short::beyond(source) {
                return Err("more of a word than there is".into());
            }
        }
        let vars = source.vars.clone();
        tree::each_expr_mut(&mut source.body, &mut |e| as_whole(e, &vars));
        if habits.regroups {
            tree::each_expr_mut(&mut source.body, &mut plain::regrouped);
        }
        if whole && never_set(source) {
            return Err("a value whose place wasn't found".into());
        }
        plain::used_results(&mut source.body);
        Ok(())
    }

    /// Whether a function of the C library is called with fewer arguments than it has names for,
    /// which no compiler takes.
    fn short_of_arguments(&self, s: &Source) -> bool {
        let word = if self.program.wide { 8 } else { 4 };
        let mut found = false;
        tree::each_expr(&s.body, &mut |e| {
            if let Expr::Call(c) = e
                && let Who::At { at, .. } = c.who
                && let Some(k) = self.program.known.get(&at)
            {
                found |= c.args.len() < k.takes(word).len();
            }
        });
        found
    }

    /// Signs that no compiler made a function as it is.
    pub fn signs(&self, entry: u32, lifter: &Lifter) -> Signs {
        let Some(f) = self.program.functions.get(&entry) else { return Signs::default() };
        let built = self.front.build(&self.program, f, &self.shapes.protos, lifter);
        let Some(code) = Code::read(&self.program.image, f, &BTreeMap::new(), &self.program.never, lifter) else { return Signs::default() };
        signs::of(&code, built.as_ref(), &self.program.image, self.laid.processor)
    }

    /// Every function's source.
    pub fn decompile(&self, lifter: &Lifter) -> Vec<Written> {
        self.written(lifter, self.visual.as_ref(), &|_| true, false)
    }

    /// The source of some functions, going only by those for what structures are.
    pub fn decompile_some(&self, lifter: &Lifter, some: &dyn Fn(u32) -> bool) -> Vec<Written> {
        self.written(lifter, self.visual.as_ref(), some, false)
    }

    /// The same by the other front end, where there are two: of what one writes in a way its
    /// compiler makes other code of, the other may write what was there.
    pub fn other_way(&self, lifter: &Lifter) -> Vec<Written> {
        if self.visual.is_some() || self.classes.get().is_some() { self.written(lifter, None, &|_| true, true) } else { Vec::new() }
    }

    fn written(&self, lifter: &Lifter, visual: Option<&Visual>, some: &dyn Fn(u32) -> bool, other: bool) -> Vec<Written> {
        type Read = Result<(Source, BTreeSet<u32>), String>;
        let list: Vec<u32> = self.program.functions.keys().filter(|e| some(**e)).copied().collect();
        // Each stretch of a big program has a lifter of its own: one can't be shared.
        let read: Vec<(u32, Read)> = if list.len() < MANY {
            list.iter().map(|e| (*e, self.source(*e, lifter, visual))).collect()
        } else {
            let (processor, shares) = (lifter.processor, lifter.shares.get());
            list.par_chunks(MANY / 4)
                .flat_map_iter(|c| {
                    let own = Lifter::new(processor).ok();
                    if let Some(l) = &own {
                        l.shares.set(shares);
                    }
                    let one = |e: &u32| (*e, own.as_ref().map_or_else(|| Err("no processor definition".to_string()), |l| self.source(*e, l, visual)));
                    c.iter().map(one).collect::<Vec<_>>()
                })
                .collect()
        };
        let mut relied: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        let mut all: Vec<(u32, Result<Source, String>)> = Vec::with_capacity(read.len());
        for (e, r) in read {
            all.push((
                e,
                r.map(|(s, on)| {
                    relied.insert(e, on);
                    s
                }),
            ));
        }
        let sources: Vec<Source> = all.iter().filter_map(|s| s.1.as_ref().ok().cloned()).collect();
        if let Some(v) = visual {
            return self.visual_texts(v, all, &sources);
        }
        let (mut all, mut sources) = (all, sources);
        let mut language = self.language;
        let mut classes = None;
        if language.plus || language.both {
            // Calls through tables are only written as such in what's kept.
            let mut read = sources.clone();
            classes = crate::classes::find(&self.program, &self.laid.missing, &mut read).filter(|c| language.plus || c.certain(&self.laid.missing));
            language.plus |= classes.is_some();
        }
        if let Some(c) = &mut classes {
            c.apply(&mut all.iter_mut().filter_map(|s| s.1.as_mut().ok()).collect::<Vec<_>>(), other);
            sources = all.iter().filter_map(|s| s.1.as_ref().ok().cloned()).collect();
        }
        let mut types = Types::of(&self.program, &sources);
        if let Some(c) = classes {
            let _ = self.classes.set(c.clone());
            types = types.with_classes(c, &sources);
        }
        types.single = true;
        let texts: BTreeMap<u32, Result<String, String>> =
            all.into_iter().map(|(entry, s)| (entry, s.map(|s| crate::print::print_in(&self.program, &types, &s, &language)))).collect();
        let callees: BTreeMap<u32, Vec<u32>> = sources
            .iter()
            .map(|s| {
                let on = relied.get(&s.entry).into_iter().flatten().filter(|t| **t != s.entry).copied();
                (s.entry, self.own_callees(s).into_iter().chain(on).collect::<BTreeSet<_>>().into_iter().collect())
            })
            .collect();
        let written = |(entry, text): (&u32, &Result<String, String>)| {
            let front = self.language.habits.front.zip(text.as_ref().ok()).and_then(|(before, text)| {
                let own: Vec<(u32, &str)> = callees.get(entry)?.iter().map(|c| Some((*c, texts.get(c)?.as_ref().ok()?.as_str()))).collect::<Option<_>>()?;
                (!own.is_empty()).then(|| crate::seen::in_front(text, &own, before))?
            });
            match (front, text) {
                (Some(f), Ok(t)) => Written { entry: *entry, text: Ok(f), alone: Some(t.clone()), plus: language.plus },
                (_, t) => Written { entry: *entry, text: t.clone(), alone: None, plus: language.plus },
            }
        };
        texts.iter().map(written).collect()
    }

    /// The functions only this file calls that a function calls.
    fn own_callees(&self, s: &Source) -> Vec<u32> {
        let mut out = BTreeSet::new();
        tree::each_expr(&s.body, &mut |e| {
            if let Expr::Call(c) = e
                && let Who::At { at, .. } = c.who
                && at != s.entry
                && self.program.own.contains_key(&at)
            {
                out.insert(at);
            }
        });
        out.into_iter().collect()
    }

    /// The same for 32-bit Visual C++'s.
    fn visual_texts(&self, v: &Visual, mut all: Vec<(u32, Result<Source, String>)>, sources: &[Source]) -> Vec<Written> {
        v.give_on(&mut all);
        // What's after one in the same file that never comes back was left out by the compiler, which
        // saw that for itself.
        for (entry, s) in all.iter_mut().filter_map(|(e, s)| Some((*e, s.as_mut().ok()?))).filter(|s| s.1.gives.is_some()) {
            let gone: BTreeSet<u32> = v.chosen(entry).into_iter().filter(|c| self.program.never.contains(c)).collect();
            tree::each_body_mut(&mut s.body, &mut |b| {
                if let [.., Stmt::Do(Expr::Call(c)), Stmt::Return(None)] = &b[..]
                    && matches!(c.who, Who::At { at, .. } if gone.contains(&at))
                {
                    b.pop();
                }
            });
        }
        // One whose result something works with gives one, whatever its own code says; where it's
        // only given on, it may be what was left over.
        let mut wanted = BTreeSet::new();
        for s in sources {
            let mut given_on = Vec::new();
            tree::each_stmt(&s.body, &mut |x| {
                if let Stmt::Return(Some(Expr::Call(c))) = x {
                    given_on.push(c.addr);
                }
            });
            tree::each_expr(&s.body, &mut |e| {
                if let Expr::Call(c) = e
                    && let Who::At { at, .. } = c.who
                    && c.gives != Ty::Void
                    && !given_on.contains(&c.addr)
                {
                    wanted.insert(at);
                }
            });
        }
        let nothing: BTreeSet<u32> =
            all.iter().filter_map(|s| s.1.as_ref().ok()).filter(|s| s.gives.is_none() && !wanted.contains(&s.entry)).map(|s| s.entry).collect();
        for s in all.iter_mut().filter_map(|s| s.1.as_mut().ok()) {
            if s.gives.is_none() && wanted.contains(&s.entry) && s.whole == Whole::Plain && !s.object {
                s.gives = Some(INT);
                if !structure::ends(&s.body) {
                    s.body.push(Stmt::Return(Some(Expr::num(0))));
                }
            }
            tree::each_body_mut(&mut s.body, &mut |b| {
                let gives = |x: &Stmt| matches!(x, Stmt::Return(Some(Expr::Call(c))) if matches!(c.who, Who::At { at, .. } if nothing.contains(&at)));
                while let Some(k) = b.iter().position(gives) {
                    if let Stmt::Return(e) = &mut b[k]
                        && let Some(mut call) = e.replace(Expr::num(0))
                    {
                        if let Expr::Call(c) = &mut call {
                            c.gives = Ty::Void;
                        }
                        b.insert(k, Stmt::Do(call));
                    }
                }
            });
        }
        let program = &v.studied.program;
        let types = Types::of(program, sources);
        let mut out: Vec<Written> = all
            .into_iter()
            .map(|(entry, s)| Written {
                entry,
                text: s.map(|s| crate::print::print_in(program, &types, &s, &self.language)),
                alone: None,
                plus: self.language.plus,
            })
            .collect();
        let texts: BTreeMap<u32, String> = out.iter().filter_map(|w| Some((w.entry, w.text.clone().ok()?))).collect();
        for w in &mut out {
            let callees: Vec<(u32, &str)> = v.chosen(w.entry).iter().filter_map(|e| Some((*e, texts.get(e)?.as_str()))).collect();
            if let (Ok(text), false) = (&w.text, callees.is_empty())
                && let Some(both) = with_callees(text, &callees)
            {
                w.alone = std::mem::replace(&mut w.text, Ok(both)).ok();
            }
        }
        out
    }

    /// Each instruction's address and length.
    fn instructions(l: &Laid, at: u32, lifter: &Lifter) -> Option<Code> {
        let f = Function { entry: at, end: at + l.extent(at), ..Function::default() };
        // A jump that's worked out goes to any place in the function that a table there names.
        let to: Vec<u32> = l.fixes.range(f.entry..f.end).filter(|x| matches!(x.1.form, Form::Whole(_))).map(|x| x.1.to()).collect();
        let to: Vec<u32> = to.into_iter().filter(|a| *a > f.entry && *a < f.end && !l.fixes.contains_key(a)).collect();
        let mut tables = BTreeMap::new();
        let mut last = None;
        for _ in 0..16 {
            let Some(c) = Code::read(&l.image, &f, &tables, &BTreeSet::new(), lifter) else { return last };
            let more: Vec<u32> = c.ops.iter().filter(|o| o.code == OpCode::BranchIndirect).map(|o| o.addr as u32).filter(|a| !tables.contains_key(a)).collect();
            if to.is_empty() || more.is_empty() {
                return Some(c);
            }
            tables.extend(more.into_iter().map(|a| (a, to.clone())));
            last = Some(c);
        }
        last
    }

    /// The original's address that a compiled name is of. `there` is what the original has in the same
    /// place, for a class with several constructors.
    pub fn address_of(&self, name: &str, there: Option<u32>) -> Option<u32> {
        address_in(name).or_else(|| self.classes.get()?.function(name, there))
    }

    /// Where a function is in what was made of its source.
    pub fn made_of(&self, entry: u32, made: &Laid) -> Option<u32> {
        made.functions.iter().find(|f| self.address_of(&f.name, Some(entry)) == Some(entry)).map(|f| f.at)
    }

    /// Each call in a function's code: where it is, and where it goes.
    pub fn called(l: &Laid, at: u32, lifter: &Lifter) -> Option<Vec<(u32, u32)>> {
        let c = Self::instructions(l, at, lifter)?;
        let end = at + l.extent(at);
        let out = |o: &&crate::pcode::Op| {
            let to = o.ins.first().map(|v| v.offset as u32);
            o.code == OpCode::Call || matches!(o.code, OpCode::Branch | OpCode::BranchConditional) && to.is_some_and(|t| !(at..end).contains(&t))
        };
        Some(c.ops.iter().filter(out).filter_map(|o| Some((o.addr as u32, o.ins.first()?.offset as u32))).collect())
    }

    /// Compare what was made for a function with the original.
    pub fn compare(&self, entry: u32, made: &Laid, at: u32, lifter: &Lifter) -> Option<Near> {
        let (ours, theirs) = (Self::instructions(made, at, lifter)?, Self::instructions(&self.laid, entry, lifter)?);
        let (n, m) = (made.extent(at), self.laid.extent(entry));
        let order = Order { big: self.laid.image.big };
        let mut code = made.image.from(at)?.get(..n as usize)?.to_vec();
        let original = self.laid.image.from(entry)?.get(..m as usize)?;
        // Where each place a linker fills in goes, in the original's addresses.
        let mut goes: BTreeMap<u32, Option<u32>> = BTreeMap::new();
        let mut known = true;
        let pooled = self.front.abi.name == "ppc-mac";
        for (a, x) in made.fixes.range(at..at + n) {
            let k = a - at;
            let to = self.place(made, x, (at, entry), entry + k, past(&ours, *a), past(&theirs, entry + k));
            let was = known;
            known &= to.is_some();
            goes.insert(k, to);
            // Which slot of the table of addresses a name has is the linker's choice.
            if x.slot {
                // The start of what's kept for the whole file: what's used of it is looked at below.
                let both = (made.image.section(x.to()), self.laid.fixes.get(&(entry + k)).filter(|f| f.slot).and_then(|f| self.laid.image.section(f.to())));
                if let (None, (Some(p), Some(q))) = (to, both)
                    && pooled
                    && !p.code
                    && !q.code
                    && p.raw > 0
                    && q.raw > 0
                {
                    known = was;
                    if let (Some(a), Some(b)) = (code.get_mut(k as usize..k as usize + 2), original.get(k as usize..k as usize + 2)) {
                        a.copy_from_slice(b);
                    }
                    continue;
                }
                let theirs = self.laid.fixes.get(&(entry + k)).filter(|f| f.slot && f.form == x.form && Some(f.to()) == to);
                known &= theirs.is_some();
                let (k, w) = (k as usize, usize::from(x.form.bytes()));
                if let (Some(_), Some(a), Some(b)) = (theirs, code.get_mut(k..k + w), original.get(k..k + w)) {
                    a.copy_from_slice(b);
                }
                continue;
            }
            if let Some(to) = to {
                x.form.write(order, &mut code, k as usize, entry + k, to, self.laid.gp);
            }
        }
        // A call of a function in the same file is filled in already, for where that one is.
        for (k, to) in inner_calls(made, at, &ours) {
            let theirs = made.functions.iter().find(|f| f.at == to).and_then(|f| self.address_of(&f.name, None));
            let place = entry + k;
            if let Some(to) = theirs {
                let n = distance(made);
                goes.insert(k, Some(to.wrapping_sub(u32::from(n))));
                Form::Far(n, 0).write(order, &mut code, k as usize, place, to.wrapping_sub(u32::from(n)), 0);
            } else {
                known = false;
            }
        }
        // One of a jump to where a register says: the one for a whole file is where it happens to be.
        for o in ours.ops.iter().filter(|o| self.front.abi.pools && o.code == OpCode::Call && !made.fixes.contains_key(&(o.addr as u32))) {
            let odd = self.front.abi.odd;
            let jump = |l: &Laid, a: u32| crate::front::jump_by(&l.image, a & !odd, self.front.abi.word, lifter);
            let place = |c: &crate::pcode::Op| c.ins.first().map_or(0, |v| v.offset as u32);
            let to = theirs.ops.iter().filter(|t| t.code == OpCode::Call && !self.laid.fixes.contains_key(&(t.addr as u32))).map(place);
            let Some(r) = jump(made, place(o)) else { continue };
            if let Some(to) = to.into_iter().find(|t| jump(&self.laid, *t) == Some(r)) {
                let k = o.addr as u32 - at;
                Form::ThumbCall.write(order, &mut code, k as usize, entry + k, to & !odd, 0);
            }
        }
        if pooled {
            let side = |file, at| crate::pool::Side { file, at };
            known &= crate::pool::settle(side(made, at), side(&self.laid, entry), &mut code, original, &|a, b| self.alike(made, a, b));
        }
        if self.laid.processor == "powerpc" {
            let side = |file, at| crate::pool::Side { file, at };
            let same =
                |x: &Fix, there: u32| self.place(made, x, (at, entry), there, 0, 0).filter(|to| self.laid.fixes.get(&there).is_some_and(|f| f.to() == *to));
            match crate::pool::found(side(made, at), side(&self.laid, entry), &mut code, original, &same) {
                Some(l) => goes.extend(l.into_iter().map(|(k, to)| (k, Some(to)))),
                None => known = false,
            }
        }
        let long = code.len().min(original.len());
        let alike = code[..long] == original[..long] && padding(&code[long..]) && padding(&original[long..]);
        // Which filling comes after a function depends on what comes next.
        let own = || {
            let (x, y) = (filled_from(made, at, n, &ours, lifter), filled_from(&self.laid, entry, m, &theirs, lifter));
            x == y && code.get(..x as usize) == original.get(..y as usize)
        };
        let exact = known && (alike || own());
        let a = tokens(made, at, &ours, &|k| goes.get(&k).copied().flatten().map(u64::from).or(Some(u64::MAX)));
        let calls: BTreeMap<u32, u32> = inner_calls(&self.laid, entry, &theirs).into_iter().collect();
        let b = tokens(&self.laid, entry, &theirs, &|k| {
            self.laid
                .fixes
                .get(&(entry + k))
                .map(|x| u64::from(x.to()))
                .or_else(|| calls.get(&k).map(|t| u64::from(t.wrapping_sub(u32::from(distance(&self.laid))))))
        });
        let share = if a.is_empty() && b.is_empty() { 0.0 } else { 2.0 * common(&a, &b) as f64 / (a.len() + b.len()) as f64 };
        Some(Near { exact, instructions: b.len(), share })
    }

    /// The place in the original that something the made code uses stands for.
    fn place(&self, made: &Laid, x: &Fix, (at, entry): (u32, u32), here: u32, ours: u32, theirs: u32) -> Option<u32> {
        let there = self.laid.fixes.get(&here).map(Fix::to);
        let name = x.name.as_deref().map(|n| n.strip_prefix("__imp_").unwrap_or(n));
        if let Some(a) = name.and_then(|n| self.address_of(n, there)) {
            return Some(a.wrapping_add(x.add as u32));
        }
        if let Some(n) = made.missing.get(&x.symbol) {
            let n = n.strip_prefix("__imp_").unwrap_or(n);
            let same = |b: &&String| b.trim_start_matches('_') == n.trim_start_matches('_');
            return self.laid.missing.iter().find(|m| same(&m.1)).map(|m| m.0.wrapping_add(x.add as u32));
        }
        let table = x.name.as_deref().is_some_and(|n| n.starts_with("??_7"));
        // A segment is all there is to say.
        if x.form == Form::Segment {
            return self.laid.fixes.get(&here).filter(|f| f.form == x.form).map(Fix::to);
        }
        // The middle of the table of addresses, wherever what's in it is.
        if matches!(x.form, Form::FarHigh | Form::FarLow) {
            let table = |l: &Laid, f: &Fix| l.image.section(f.symbol).is_some_and(|s| s.name == crate::pool::TABLE);
            return self.laid.fixes.get(&here).filter(|f| f.form == x.form && table(made, x) && table(&self.laid, f)).map(Fix::to);
        }
        // One with no name is known by what's there.
        let to = match self.laid.fixes.get(&here) {
            Some(f) => f.to(),
            None => self.said(made, x, (at, entry))?,
        };
        // The function's own code is where it is in the function, as a table of its places is.
        let own = |a: u32| (at..at + made.extent(at)).contains(&a);
        if own(x.to()) {
            return (x.to() - at == to.wrapping_sub(entry)).then_some(to);
        }
        // A case's address, or how far it is from the table's start.
        let case = |f: &Fix, step: u32| match f.form {
            Form::Whole(_) => Some(f.to()),
            Form::Far(..) if self.laid.processor == "powerpc" => Some(f.to().wrapping_sub(step)),
            _ => None,
        };
        let entries = |l: &'_ Laid, a: u32, start: u32| -> Vec<u32> {
            (0..1024)
                .map_while(|n| {
                    let step = u32::from(distance(l)) * n;
                    l.fixes.get(&a.wrapping_add(step)).and_then(|f| case(f, step))
                })
                .map(|to| to.wrapping_sub(start))
                .collect()
        };
        if made.fixes.get(&x.to()).and_then(|f| case(f, 0)).is_some_and(own) {
            let (ours, theirs) = (entries(made, x.to(), at), entries(&self.laid, to, entry));
            return theirs.starts_with(&ours).then_some(to);
        }
        let (skip, over) = if matches!(x.form, Form::Far(..)) { (ours, theirs) } else { (0, 0) };
        if table {
            return self.same_table(made, x.to(), to).then_some(to);
        }
        self.alike(made, x.to().wrapping_add(skip), to.wrapping_add(over)).then_some(to)
    }

    /// The address the original's code has where the made code has something's, put together from
    /// all the places that have a part of it.
    fn said(&self, made: &Laid, x: &Fix, (at, entry): (u32, u32)) -> Option<u32> {
        let order = Order { big: self.laid.image.big };
        let read = |y: &Fix| {
            let here = y.at - at + entry;
            y.form.read(order, self.laid.image.from(here)?, 0, here, self.laid.gp)
        };
        let own = read(x)?;
        if let crate::field::Part::Whole(a) = own {
            return Some(a);
        }
        // The other halves of the same thing, the nearest first.
        let mut others: Vec<&Fix> = made.fixes.range(at..at + made.extent(at)).map(|f| f.1).filter(|y| y.symbol == x.symbol && y.add == x.add).collect();
        others.sort_by_key(|y| y.at.abs_diff(x.at));
        let parts: Vec<_> = others.into_iter().filter_map(read).collect();
        parts.iter().find_map(|p| crate::field::together(&[*p, own]))
    }

    /// Whether two tables of virtual functions have the same ones, as far as names say.
    fn same_table(&self, made: &Laid, a: u32, b: u32) -> bool {
        let end = made.image.section(a).map_or(a, |s| s.va + s.size);
        let mut some = false;
        for (at, x) in made.fixes.range(a..end) {
            let Some(own) = x.name.as_deref().and_then(address_in) else { continue };
            if self.laid.fixes.get(&(b + (at - a))).map(Fix::to) != Some(own) {
                return false;
            }
            some = true;
        }
        some
    }

    /// Another object's sections as they'd be beside the original, so far after its own addresses:
    /// what it shares with the original is the original's.
    pub fn beside(&self, made: &Laid, after: u32) -> Option<Vec<(u32, Vec<u8>)>> {
        let order = Order { big: made.image.big };
        let mut data = made.image.data.clone();
        for (a, x) in &made.fixes {
            let s = made.image.section(*a)?;
            let named = x.name.as_deref().and_then(|n| self.address_of(n, None)).map(|n| n.wrapping_add(x.add as u32));
            let same = |b: &&String| x.name.as_ref().is_some_and(|n| b.trim_start_matches('_') == n.trim_start_matches('_'));
            let outside = || self.laid.missing.iter().find(|m| same(&m.1)).map(|m| m.0.wrapping_add(x.add as u32));
            // The compiler's own copy of a class's table is the original's too.
            let table = || {
                let s = made.image.section(x.to()).filter(|s| s.name.contains("VTABLE"))?;
                self.address_of(&s.name, None).map(|t| t.wrapping_add(x.to() - s.va))
            };
            let to = named.or_else(table).or_else(outside).unwrap_or_else(|| x.to().wrapping_add(after));
            if x.slot || made.missing.contains_key(&x.symbol) && to == x.to().wrapping_add(after) {
                return None;
            }
            x.form.write(order, &mut data, (a - s.va + s.offset) as usize, a.wrapping_add(after), to, self.laid.gp)?;
        }
        let own = made.image.sections.iter().filter(|s| s.name != "outside" && s.name != "addresses");
        Some(
            own.map(|s| {
                let mut b = data.get(s.offset as usize..(s.offset + s.raw) as usize).unwrap_or(&[]).to_vec();
                b.resize(s.size as usize, 0);
                (s.va.wrapping_add(after), b)
            })
            .collect(),
        )
    }

    /// How a function is called, as far as is known.
    fn proto(&self, entry: u32) -> Option<&Proto> {
        self.visual.as_ref().map_or(&self.shapes, |v| &v.studied.shapes).protos.get(&entry)
    }

    /// What a function gives back, as far as is known.
    pub fn gives(&self, entry: u32) -> Gives {
        self.proto(entry).map_or(Gives::Nothing, |p| p.gives)
    }

    /// Where the words it's given are; none for one that isn't known.
    pub fn takes(&self, entry: u32) -> Vec<crate::front::Taken> {
        let words = |p: &Proto| -> Vec<crate::front::Taken> {
            if self.visual.is_some() {
                return (1..=p.stack as i32).map(|k| crate::front::Taken::Stack(4 * k)).collect();
            }
            p.params.iter().flat_map(|a| self.front.words_of(a)).collect()
        };
        self.proto(entry).filter(|p| !p.open && !p.varargs && p.chosen == 0).map_or(Vec::new(), words)
    }

    /// Whether its compiler chose the registers it takes arguments in: it may choose others for
    /// what's made of it, so the two can't be started alike.
    pub fn chosen(&self, entry: u32) -> bool {
        self.proto(entry).is_some_and(|p| p.chosen != 0)
    }

    /// Bytes a function takes off the stack besides the way back.
    pub fn pops(&self, entry: u32) -> u32 {
        self.proto(entry).map_or(0, |p| p.pops)
    }

    /// Whether it takes arguments in ecx and in edx, which only 32-bit x86 has beside the stack.
    pub fn registers(&self, entry: u32) -> (bool, bool) {
        self.proto(entry).map_or((false, false), |p| (p.ecx, p.edx))
    }

    fn alike(&self, made: &Laid, a: u32, b: u32) -> bool {
        let (Some(x), Some(y)) = (made.image.from(a), self.laid.image.from(b)) else { return false };
        // Text is compared to its end, anything else for as long as a number of eight bytes is.
        let text = x.iter().position(|c| *c == 0).filter(|n| *n > 0 && x[..*n].iter().all(|c| (0x09..0x7f).contains(c)));
        // Windows' compilers put each number in a section or under a name of its own.
        let next = made.data.range(a + 1..).next().map_or(usize::MAX, |d| (d.0 - a) as usize);
        let most = if made.coff { next.min(8) } else { 4 };
        let n = text.map_or_else(|| x.len().min(most), |n| n + 1);
        y.get(..n) == x.get(..n)
    }
}

/// Whether a variable is read that nothing sets anywhere: it stands for what wasn't understood. One
/// that's only handed to calls is what was left in a register between their arguments.
fn never_set(s: &Source) -> bool {
    let (mut read, mut set): (BTreeMap<Var, i32>, BTreeSet<Var>) = Default::default();
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::Var(v) => *read.entry(*v).or_default() += 1,
        Expr::Call(c) => {
            for a in &c.args {
                if let Expr::Var(v) = a {
                    *read.entry(*v).or_default() -= 1;
                }
            }
        }
        Expr::Local(v, _) => _ = set.insert(*v),
        _ => {}
    });
    tree::each_stmt(&s.body, &mut |x| match x {
        Stmt::Set(v, _) => _ = set.insert(*v),
        Stmt::Store(_, Expr::Local(v, _), ..) => _ = set.insert(*v),
        _ => {}
    });
    read.iter().any(|(v, n)| *n > 0 && s.vars[*v].role == Role::Local && !set.contains(v))
}

/// Where a convention has no places for arguments on the stack, one that nothing optimised keeps
/// is put in a place of its own first: that place is the argument.
fn kept_arguments(s: &mut Source) {
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *reads.entry(*v).or_default() += 1;
        }
    });
    let own = |p: Var| matches!(s.vars[p], Slot { role: Role::Param(_), ty: Ty::Int(4 | 8, _) | Ty::Float(4 | 8) }) && reads.get(&p) == Some(&1);
    let mut same: BTreeMap<Var, Var> = BTreeMap::new();
    let mut gone = Vec::new();
    for (k, x) in s.body.iter().enumerate() {
        match x {
            Stmt::Label(_) => {}
            Stmt::Set(v, Expr::Var(p)) if own(*p) && !same.contains_key(v) => {
                same.insert(*v, *p);
                gone.push(k);
            }
            Stmt::Store(t, Expr::Local(v, 0), Expr::Var(p), _)
                if own(*p) && t.size() == s.vars[*p].ty.size() && s.vars[*v].role == Role::Object(t.size()) && !same.contains_key(v) =>
            {
                same.insert(*v, *p);
                gone.push(k);
            }
            _ => break,
        }
    }
    for k in gone.into_iter().rev() {
        s.body.remove(k);
    }
    let vars = s.vars.clone();
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            match x {
                Stmt::Set(v, _) => *v = same.get(v).copied().unwrap_or(*v),
                Stmt::Store(t, Expr::Local(v, 0), e, _) if same.get(v).is_some_and(|p| vars[*p].ty.size() == t.size()) => *x = Stmt::Set(same[v], e.clone()),
                _ => {}
            }
        }
    });
    tree::each_expr_mut(&mut s.body, &mut |e| match e {
        Expr::At(t, p) if matches!(&**p, Expr::Local(v, 0) if same.get(v).is_some_and(|p| vars[*p].ty.size() == t.size())) => {
            let Expr::Local(v, _) = **p else { return };
            let p = same[&v];
            *e = if vars[p].ty == *t || vars[p].ty.is_float() { Expr::Var(p) } else { Expr::Cast(*t, Box::new(Expr::Var(p))) };
        }
        Expr::Var(v) | Expr::Local(v, _) => *v = same.get(v).copied().unwrap_or(*v),
        _ => {}
    });
}

/// A counter that nothing looks at counts down in the code, and in the source up as counters do.
fn turned_round(b: &mut [Stmt]) {
    for k in 0..b.len() {
        let (before, rest) = b.split_at_mut(k);
        let Some((Stmt::Loop(Loop::Do, c, body), after)) = rest.split_first_mut() else { continue };
        let v = match c {
            Expr::Bin(Bin::Ne, v, n) if matches!((&**v, &**n), (Expr::Var(_), Expr::Num(-1, _))) => v,
            Expr::Bin(Bin::Ge, v, n) if matches!((&**v, &**n), (Expr::Var(_), Expr::Num(0, _))) => v,
            Expr::Bin(Bin::Le, n, v) if matches!((&**v, &**n), (Expr::Var(_), Expr::Num(0, _))) => v,
            _ => continue,
        };
        let Expr::Var(v) = **v else { continue };
        let down = |s: &Stmt| match s {
            Stmt::Set(w, Expr::Bin(Bin::Sub, x, n)) => *w == v && **x == Expr::Var(v) && matches!(**n, Expr::Num(1, _)),
            Stmt::Set(w, Expr::Bin(Bin::Add, x, n)) => *w == v && **x == Expr::Var(v) && matches!(**n, Expr::Num(-1, _)),
            _ => false,
        };
        let Some(step) = body.iter().position(down) else { continue };
        let looks = |l: &[Stmt]| {
            let mut n = 0;
            tree::each_expr(l, &mut |e| n += usize::from(matches!(e, Expr::Var(w) | Expr::Local(w, _) if *w == v)));
            n
        };
        let start = before.iter().rposition(|s| matches!(s, Stmt::Set(w, _) if *w == v));
        let Some(start) = start.filter(|s| looks(body) == 1 && looks(after) == 0 && looks(&before[s + 1..]) == 0) else { continue };
        let Stmt::Set(_, first) = &mut before[start] else { continue };
        let count = match first {
            Expr::Num(n, t) if *n > 0 => Expr::Num(*n + 1, *t),
            Expr::Bin(Bin::Sub, x, n) if matches!((&**x, &**n), (Expr::Var(_), Expr::Num(1, _))) => (**x).clone(),
            _ => continue,
        };
        *first = Expr::num(0);
        body.remove(step);
        body.push(Stmt::Set(v, Expr::bin(Bin::Add, Expr::Var(v), Expr::num(1))));
        *c = Expr::bin(Bin::Lt, Expr::Var(v), count);
    }
}

/// Of two products added in an address, the compiler works out the last one first.
fn products(body: &mut Vec<Stmt>) {
    fn turn(e: &mut Expr) {
        let Expr::Bin(Bin::Add, a, b) = e else { return };
        let product = |e: &Expr| matches!(e, Expr::Bin(Bin::Mul | Bin::Shl, _, n) if matches!(**n, Expr::Num(..)));
        if product(a) && product(b) {
            std::mem::swap(a, b);
        } else {
            turn(a);
            turn(b);
        }
    }
    tree::each_expr_mut(body, &mut |e| {
        if let Expr::At(_, p) = e {
            turn(p);
        }
    });
    tree::each_body_mut(body, &mut |b| {
        for s in b {
            if let Stmt::Store(_, p, ..) = s {
                turn(p);
            }
        }
    });
}

/// A variable that's cut to one or two bytes each time it's set, or each time it's read but to
/// count it on, is of that size: the processor has only whole registers.
fn small(s: &mut Source) {
    let cut = |e: &Expr| -> Option<(Var, i64)> {
        let Expr::Bin(Bin::And, a, b) = e else { return None };
        match (&**a, &**b) {
            (Expr::Var(v), Expr::Num(m @ (255 | 65535), _)) => Some((*v, *m)),
            _ => None,
        }
    };
    // By variable: how often it's read, how often cut by each number, and what it's set to.
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    let mut cuts: BTreeMap<(Var, i64), usize> = BTreeMap::new();
    let mut placed: BTreeSet<Var> = BTreeSet::new();
    tree::each_expr(&s.body, &mut |e| match e {
        Expr::Local(v, _) => _ = placed.insert(*v),
        Expr::Var(v) => *reads.entry(*v).or_default() += 1,
        e => {
            if let Some(k) = cut(e) {
                *cuts.entry(k).or_default() += 1;
            }
        }
    });
    let mut sets: BTreeMap<Var, Vec<Expr>> = BTreeMap::new();
    tree::each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, e) = x {
            sets.entry(*v).or_default().push(e.clone());
        }
    });
    // One that's cut to be kept is counted on before that's used.
    for e in sets.values().flatten() {
        if let Some((v, _)) = cut(e) {
            placed.insert(v);
        }
    }
    let onwards = |v: Var, e: &Expr| matches!(e, Expr::Bin(Bin::Add | Bin::Sub, a, b) if **a == Expr::Var(v) && matches!(**b, Expr::Num(..)));
    for (v, sets) in &sets {
        if !matches!(s.vars[*v], Slot { role: Role::Local, ty: Ty::Int(4, _) }) || placed.contains(v) {
            continue;
        }
        let read = reads.get(v).copied().unwrap_or(0);
        for m in [255i64, 65535] {
            let within = |e: &Expr| matches!(e, Expr::Num(n, _) if (0..=m).contains(n));
            let masked = |e: &Expr| matches!(e, Expr::Bin(Bin::And, _, b) if matches!(**b, Expr::Num(n, _) if n == m));
            let whole = sets.iter().any(masked) && sets.iter().all(|e| within(e) || masked(e));
            let counted = sets.iter().filter(|e| onwards(*v, e)).count();
            let cut_each = cuts.get(&(*v, m)).is_some_and(|n| *n > 0 && n + counted == read) && counted > 0 && sets.iter().all(|e| within(e) || onwards(*v, e));
            if !whole && !cut_each {
                continue;
            }
            s.vars[*v].ty = Ty::Int(if m == 255 { 1 } else { 2 }, false);
            tree::each_body_mut(&mut s.body, &mut |b| {
                for x in b {
                    if let Stmt::Set(w, e) = x
                        && w == v
                        && masked(e)
                        && let Expr::Bin(_, a, _) = e
                    {
                        *e = (**a).clone();
                    }
                }
            });
            if cut_each {
                tree::each_expr_mut(&mut s.body, &mut |e| {
                    if cut(e) == Some((*v, m)) {
                        *e = Expr::Var(*v);
                    }
                });
            }
            break;
        }
    }
}

/// Make what only one function jumps to, on a condition, a piece of it.
fn apart(p: &mut Program, laid: &Laid, lifter: &Lifter) {
    let (mut from, mut called): (BTreeMap<u32, BTreeSet<u32>>, BTreeSet<u32>) = (BTreeMap::new(), BTreeSet::new());
    let mut maybe = BTreeSet::new();
    for f in p.functions.values() {
        let Some(c) = Code::read(&p.image, f, &BTreeMap::new(), &p.never, lifter) else { continue };
        for o in &c.ops {
            let Some(to) = o.ins.first().filter(|v| v.space == crate::pcode::Space::Ram).map(|v| v.offset as u32).filter(|a| *a != f.entry) else { continue };
            match o.code {
                OpCode::Call => _ = called.insert(to),
                OpCode::Branch | OpCode::BranchConditional if p.functions.contains_key(&to) => {
                    from.entry(to).or_default().insert(f.entry);
                    if o.code == OpCode::BranchConditional {
                        maybe.insert(to);
                    }
                }
                _ => {}
            }
        }
    }
    let own = |a: u32| laid.functions.iter().any(|f| f.at == a && f.local);
    // What starts by keeping the way back does so for itself.
    let keeps = |a: u32| laid.processor == "arm" && p.image.u32(a).is_some_and(|w| w & 0xffff_4000 == 0xe92d_4000);
    let own = |a: u32| own(a) && !keeps(a);
    for (a, by) in from {
        let ([f], true) = (&by.iter().copied().collect::<Vec<_>>()[..], maybe.contains(&a) && !called.contains(&a) && own(a)) else { continue };
        // One that's a piece itself has gone already.
        if let Some(g) = p.functions.get(f).and(p.functions.get(&a)).map(|g| (g.entry, g.end)) {
            p.functions.remove(&a);
            p.functions.entry(*f).and_modify(|f| f.pieces.push(g));
        }
    }
}

/// The registers each function may change, with those of what it calls; not for one that calls
/// something that isn't known.
fn changes(p: &Program, lifter: &Lifter) -> BTreeMap<u32, BTreeSet<u32>> {
    let mut own: BTreeMap<u32, (BTreeSet<u32>, BTreeSet<u32>)> = BTreeMap::new();
    for (e, f) in &p.functions {
        let tables = if lifter.processor.name == "arm" { crate::armed::tables(&p.image, f.entry, f.end) } else { BTreeMap::new() };
        let Some(c) = Code::read(&p.image, f, &tables, &p.never, lifter) else { continue };
        let known = |o: &crate::pcode::Op| match o.code {
            OpCode::BranchIndirect => tables.contains_key(&(o.addr as u32)),
            OpCode::CallIndirect => false,
            OpCode::Call => o.ins.first().is_some_and(|v| p.functions.contains_key(&(v.offset as u32))),
            _ => true,
        };
        let away = c.blocks.iter().any(|b| matches!(b.1, crate::flow::Go::Out(_)));
        if away || !c.strings.is_empty() || !c.ops.iter().all(known) {
            continue;
        }
        let calls = c.ops.iter().filter(|o| o.code == OpCode::Call).filter_map(|o| Some(o.ins.first()?.offset as u32)).collect();
        let outs = c.ops.iter().filter_map(|o| o.out).filter(|v| v.space == crate::pcode::Space::Register);
        own.insert(*e, (outs.flat_map(|v| (v.offset as u32)..(v.offset as u32 + v.size)).collect(), calls));
    }
    loop {
        let all: BTreeSet<u32> = own.keys().copied().collect();
        let before = own.clone();
        own.retain(|_, (_, calls)| calls.is_subset(&all));
        for (regs, calls) in own.values_mut() {
            for c in calls.iter() {
                regs.extend(before.get(c).into_iter().flat_map(|b| &b.0));
            }
        }
        if own == before {
            return own.into_iter().map(|(e, (regs, _))| (e, regs)).collect();
        }
    }
}

/// How often a function reads a variable, and how often it's set.
fn uses(r: &Raised, v: Var) -> (usize, usize) {
    let (mut reads, mut sets) = (0, 0);
    let mut look = |b: &[Stmt]| {
        tree::each_expr(b, &mut |e| reads += usize::from(matches!(e, Expr::Var(x) | Expr::Local(x, _) if *x == v)));
        tree::each_stmt(b, &mut |s| sets += usize::from(matches!(s, Stmt::Set(x, _) if *x == v)));
    };
    r.edges.values().for_each(|b| look(b));
    for b in &r.blocks {
        look(&b.body);
        if let Out::If(e, ..) | Out::Switch(e, _) | Out::Pick(e, ..) | Out::Return(Some(e)) = &b.out {
            look(&[Stmt::Do(e.clone())]);
        }
    }
    (reads, sets)
}

/// What each way to a place sets, only for the first thing done there, was done by each of them.
///
/// `two` when a `switch` with two such ways says so too.
fn part_tails(r: &mut Raised, two: bool) {
    let mut tries = 0;
    while let Some((k, vars)) = (0..r.blocks.len()).find_map(|k| Some((k, tail(r, k, two)?))) {
        tries += 1;
        if tries > 400 {
            return;
        }
        let first = r.blocks[k].body.remove(0);
        let mut named = BTreeSet::new();
        for p in r.blocks[k].preds.clone() {
            let body = &mut r.blocks[p].body;
            let mut own = first.clone();
            body.retain(|s| {
                let Stmt::Set(v, e) = s else { return true };
                if !vars.contains(v) {
                    return true;
                }
                for x in own.exprs_mut() {
                    x.each_mut(&mut |y| {
                        if *y == Expr::Var(*v) {
                            *y = e.clone();
                        }
                    });
                }
                false
            });
            if let Stmt::Store(t, _, e, _) = &mut own
                && let Expr::Cast(c, x) = e
                && c == t
            {
                *e = (**x).clone();
            }
            // A plain number another variable has here is what the source had.
            let numbers: Vec<(Var, Expr)> = body
                .iter()
                .rev()
                .map_while(|s| if let Stmt::Set(v, e) = s { Some((*v, e.clone())) } else { None })
                .filter(|(v, e)| matches!(e, Expr::Num(..)) && !vars.contains(v))
                .collect();
            for x in own.exprs_mut() {
                x.each_mut(&mut |y| {
                    if let Some((_, e)) = numbers.iter().find(|(v, _)| *y == Expr::Var(*v)) {
                        *y = e.clone();
                    }
                });
            }
            named.extend(numbers.iter().map(|n| n.0));
            // What's set for the things after it stays last.
            let reads = |v: Var| own.exprs().iter().any(|e| has(e, v));
            let last = body.len() - body.iter().rev().take_while(|s| matches!(s, Stmt::Set(v, _) if !reads(*v))).count();
            body.insert(last, own);
        }
        part_rest(r, k);
        for v in named {
            for b in 0..r.blocks.len() {
                let last = r.blocks[b].body.iter().rposition(|s| matches!(s, Stmt::Set(x, Expr::Num(..)) if *x == v));
                if let Some(at) = last.filter(|at| !read_after(r, b, at + 1, v)) {
                    r.blocks[b].body.remove(at);
                }
            }
        }
    }
}

/// Whether a variable is read after a place in a block before it's set again.
fn read_after(r: &Raised, b: usize, from: usize, v: Var) -> bool {
    let (mut todo, mut seen) = (vec![(b, from)], BTreeSet::new());
    while let Some((b, from)) = todo.pop() {
        let mut set = false;
        for s in &r.blocks[b].body[from..] {
            let mut read = false;
            tree::each_expr(std::slice::from_ref(s), &mut |e| read |= matches!(e, Expr::Var(x) | Expr::Local(x, _) if *x == v));
            if read {
                return true;
            }
            if matches!(s, Stmt::Set(x, _) if *x == v) {
                set = true;
                break;
            }
        }
        if set {
            continue;
        }
        if let Out::If(e, ..) | Out::Switch(e, _) | Out::Pick(e, ..) | Out::Return(Some(e)) = &r.blocks[b].out
            && has(e, v)
        {
            return true;
        }
        for t in structure::succs(&r.blocks[b].out) {
            let on = r.edges.get(&(b, t));
            if on.is_some_and(|l| l.iter().any(|s| s.exprs().iter().any(|e| has(e, v)))) {
                return true;
            }
            if seen.insert(t) {
                todo.push((t, 0));
            }
        }
    }
    false
}

/// The rest of an ending whose first part was each way's own is each one's too, when it's short.
fn part_rest(r: &mut Raised, k: usize) {
    let b = r.blocks[k].clone();
    let plain = b.body.iter().all(|s| matches!(s, Stmt::Set(..) | Stmt::Store(..) | Stmt::Do(_)));
    let near = |p: &usize| r.edges.contains_key(&(*p, k));
    if !plain || b.body.len() > 3 || !matches!(b.out, Out::To(_) | Out::Return(_)) || b.preds.iter().any(near) {
        return;
    }
    let on = if let Out::To(t) = b.out { Some(t) } else { None };
    // What a loop does last isn't a way out of it, nor is what more is set on the way for.
    if on.is_some_and(|t| t <= k || r.edges.contains_key(&(k, t))) {
        return;
    }
    for p in &b.preds {
        r.blocks[*p].body.extend(b.body.iter().cloned());
        r.blocks[*p].out = b.out.clone();
    }
    if let Some(t) = on {
        let preds = &mut r.blocks[t].preds;
        preds.retain(|p| *p != k);
        preds.extend(&b.preds);
        preds.sort_unstable();
    }
    r.blocks[k].preds.clear();
    r.blocks[k].body.clear();
}

/// The variables that are only there for the first statement of a block, set at the end of each way
/// to it.
fn tail(r: &Raised, k: usize, two: bool) -> Option<BTreeSet<Var>> {
    let b = &r.blocks[k];
    let first = b.body.first().filter(|s| matches!(s, Stmt::Store(..) | Stmt::Do(_) | Stmt::Set(..)))?;
    // Two ways that only make a number to pass on may well be a variable with that number.
    let halves = match b.preds[..] {
        [x, y] => r.blocks[x].preds == r.blocks[y].preds && r.blocks[x].preds.iter().all(|p| matches!(r.blocks[*p].out, Out::If(..))),
        _ => false,
    };
    // Where both sides come before it, what they made is one value: `a = c ? b : d`.
    if two && b.preds.len() == 2 && b.preds.iter().all(|p| r.blocks[*p].start < b.start) && halves {
        return None;
    }
    let halves = halves && !(two && r.blocks[b.preds[0]].preds.iter().any(|p| matches!(r.blocks[*p].out, Out::Switch(..) | Out::Pick(..))));
    let least = if matches!(first, Stmt::Store(..)) || !halves { 2 } else { 3 };
    if b.preds.len() < least || b.preds.contains(&k) {
        return None;
    }
    let mut read = BTreeSet::new();
    first.exprs().iter().for_each(|e| {
        e.each(&mut |x| {
            if let Expr::Var(v) = x {
                read.insert(*v);
            }
        });
    });
    let sets = |p: &usize| -> Option<Vec<(Var, Expr)>> {
        let p = &r.blocks[*p];
        let last = p.body.iter().rev().map_while(|s| if let Stmt::Set(v, e) = s { Some((*v, e.clone())) } else { None }).collect();
        matches!(p.out, Out::To(x) if x == k).then_some(last)
    };
    let each: Vec<Vec<(Var, Expr)>> = b.preds.iter().map(sets).collect::<Option<_>>()?;
    let own: BTreeSet<Var> =
        read.into_iter().filter(|v| uses(r, *v) == (1, each.len()) && each.iter().all(|l| l.iter().filter(|s| s.0 == *v).count() == 1)).collect();
    // Doing it earlier must not change what the rest of them read.
    let alone = |l: &Vec<(Var, Expr)>| {
        l.iter().all(|(v, e)| own.contains(v) || matches!(e, Expr::Num(..) | Expr::Var(_)) || !matches!(first, Stmt::Do(_) | Stmt::Set(..)) && !reads_memory(e))
    };
    let once = |l: &Vec<(Var, Expr)>| l.iter().all(|(_, e)| own.iter().all(|v| !has(e, *v)));
    (!own.is_empty() && each.iter().all(alone) && each.iter().all(once)).then_some(own)
}

fn reads_memory(e: &Expr) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::At(..) | Expr::Call(_) | Expr::Stepped(..) | Expr::Step(..) | Expr::Assign(..)));
    found
}

/// `do { w = v + 1; ...v...; v = w; } while (w < n);` with `w` for nothing else counts at its end:
/// the compiler only worked out the next value early.
fn steps_last(body: &mut Vec<Stmt>) {
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    tree::each_expr(body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *reads.entry(*v).or_default() += 1;
        }
    });
    tree::each_body_mut(body, &mut |b| {
        for s in b {
            let Stmt::Loop(kind, test, body) = s else { continue };
            // The steps may also be in front of a way back that isn't at the end.
            let mut k = body.len();
            while k > 0 && matches!(body[k - 1], Stmt::Set(_, Expr::Var(_))) {
                k -= 1;
                let Stmt::Set(v, Expr::Var(w)) = body[k].clone() else { break };
                let Some(early) = body[..k].iter().position(|s| matches!(s, Stmt::Set(x, _) if *x == w)) else { continue };
                let Stmt::Set(_, next) = body[early].clone() else { continue };
                let moves = matches!(&next, Expr::Bin(Bin::Add | Bin::Sub, x, n) if **x == Expr::Var(v) && matches!(**n, Expr::Num(..)))
                    || matches!(&next, Expr::Cast(_, x) if matches!(&**x, Expr::Bin(Bin::Add | Bin::Sub, x, n) if has(x, v) && matches!(**n, Expr::Num(..))));
                // Cut to a byte or two as it's counted on.
                let cut = matches!(&next, Expr::Bin(Bin::And, x, m) if matches!(**m, Expr::Num(255 | 65535, _))
                    && matches!(&**x, Expr::Bin(Bin::Add | Bin::Sub, x, n) if **x == Expr::Var(v) && matches!(**n, Expr::Num(..))));
                let moves = moves || cut;
                let looked = usize::from(*kind == Loop::Do) * count(test, w);
                let sets = |l: &[Stmt], v: Var| {
                    let mut n = 0;
                    tree::each_stmt(l, &mut |s| n += usize::from(matches!(s, Stmt::Set(x, _) if *x == v)));
                    n
                };
                if !moves || reads.get(&w).copied().unwrap_or(0) != 1 + looked || sets(body, w) != 1 || sets(body, v) != 1 {
                    continue;
                }
                body[k] = Stmt::Set(v, next);
                body.remove(early);
                k -= 1;
                if *kind == Loop::Do {
                    test.each_mut(&mut |e| {
                        if *e == Expr::Var(w) {
                            *e = Expr::Var(v);
                        }
                    });
                }
            }
        }
    });
}

fn count(e: &Expr, v: Var) -> usize {
    let mut n = 0;
    e.each(&mut |x| n += usize::from(matches!(x, Expr::Var(w) | Expr::Local(w, _) if *w == v)));
    n
}

/// `for (;;) { ...; w = v - 1; if (v == 0) break; v = w; }` has its test at the end, once the
/// step is in front of it.
fn tested_last(b: &mut Vec<Stmt>) {
    for s in b {
        let Stmt::Loop(kind @ Loop::Forever, test, body) = s else { continue };
        let [.., Stmt::Set(w, Expr::Bin(o @ (Bin::Add | Bin::Sub), x, by)), Stmt::If(c, out, rest), Stmt::Set(v, Expr::Var(y))] = body.as_slice() else {
            continue;
        };
        let (Expr::Num(n, _), true, true, true) = (&**by, y == w, **x == Expr::Var(*v), rest.is_empty() && matches!(out.as_slice(), [Stmt::Break])) else {
            continue;
        };
        let Expr::Bin(e @ (Bin::Eq | Bin::Ne), l, z) = c else { continue };
        let (Expr::Num(z, t), true) = (&**z, **l == Expr::Var(*v)) else { continue };
        let mut breaks = 0;
        tree::each_stmt(body, &mut |s| breaks += usize::from(matches!(s, Stmt::Continue)));
        if breaks > 0 {
            continue;
        }
        let after = if *o == Bin::Add { z + n } else { z - n };
        let new = Expr::Bin(*e, Box::new(Expr::Var(*v)), Box::new(Expr::Num(after, *t))).opposite();
        let step = Stmt::Set(*v, Expr::Bin(*o, x.clone(), by.clone()));
        body.truncate(body.len() - 3);
        body.push(step);
        (*kind, *test) = (Loop::Do, new);
    }
}

/// `do { ... i = i + 1; } while (i != n);` where `i` starts below `n` counts while it's less.
fn counted(b: &mut [Stmt]) {
    for k in 0..b.len() {
        let (before, rest) = b.split_at_mut(k);
        let Some(Stmt::Loop(kind @ (Loop::Do | Loop::For(_)), Expr::Bin(o @ Bin::Ne, i, n), body)) = rest.first_mut() else { continue };
        let Expr::Var(v) = **i else { continue };
        let up = matches!(body.last(), Some(Stmt::Set(w, Expr::Bin(Bin::Add, x, by)))
            if *w == v && **x == Expr::Var(v) && matches!(**by, Expr::Num(c, _) if c > 0));
        let start = before.iter().rev().find_map(|s| if let Stmt::Set(w, Expr::Num(c, _)) = s { (*w == v).then_some(*c) } else { None });
        let below = match (start, &**n) {
            (Some(a), Expr::Num(c, _)) => a < *c,
            (Some(_), _) => *kind == Loop::Do,
            _ => false,
        };
        if up && below {
            *o = Bin::Lt;
        }
    }
}

fn has(e: &Expr, v: Var) -> bool {
    let mut found = false;
    e.each(&mut |x| found |= matches!(x, Expr::Var(w) | Expr::Local(w, _) if *w == v));
    found
}

/// `v = e; switch (v) ...` where nothing else looks at `v`.
fn picked_at_once(body: &mut Vec<Stmt>) {
    let mut reads: BTreeMap<Var, usize> = BTreeMap::new();
    tree::each_expr(body, &mut |e| {
        if let Expr::Var(v) | Expr::Local(v, _) = e {
            *reads.entry(*v).or_default() += 1;
        }
    });
    tree::each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k + 1 < b.len() {
            let (before, rest) = b.split_at_mut(k + 1);
            if let (Some(Stmt::Set(v, e)), Some(Stmt::Switch(x, _))) = (before.last(), rest.first_mut())
                && *x == Expr::Var(*v)
                && reads.get(v) == Some(&1)
            {
                *x = e.clone();
                b.remove(k);
            } else {
                k += 1;
            }
        }
    });
}

/// `v = w; if (w < 0) v = -v;` is `v = abs(w);`, which GCC does itself; it's written where it's
/// used when that's once.
fn without_sign(body: &mut Vec<Stmt>) {
    let mut found: Vec<(Var, Expr)> = Vec::new();
    tree::each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k + 1 < b.len() {
            let new = match (&b[k], &b[k + 1]) {
                (Stmt::Set(v, w @ Expr::Var(_)), Stmt::If(c, yes, no)) if no.is_empty() => {
                    let below = match c {
                        Expr::Bin(Bin::Gt, z, x) => **z == Expr::num(0) && **x == *w,
                        Expr::Bin(Bin::Lt, x, z) => **z == Expr::num(0) && (**x == *w || **x == Expr::Var(*v)),
                        _ => false,
                    };
                    match yes.as_slice() {
                        [Stmt::Set(x, Expr::Un(Un::Neg, y))] if below && x == v && (**y == Expr::Var(*v) || **y == *w) => {
                            let args = vec![w.clone()];
                            let c = Call { who: Who::Named("abs"), args, gives: tree::INT, varargs: false, returns: true, addr: 0 };
                            Some((*v, Expr::Call(Box::new(c))))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((v, e)) = new {
                found.push((v, e.clone()));
                b[k] = Stmt::Set(v, e);
                b.remove(k + 1);
            }
            k += 1;
        }
    });
    for (v, e) in found {
        let Expr::Call(c) = &e else { continue };
        let Some(Expr::Var(w)) = c.args.first() else { continue };
        let (mut reads, mut sets, mut others) = (0, 0, 0);
        tree::each_expr(body, &mut |e| reads += usize::from(matches!(e, Expr::Var(x) | Expr::Local(x, _) if *x == v)));
        tree::each_stmt(body, &mut |s| {
            sets += usize::from(matches!(s, Stmt::Set(x, _) if *x == v));
            others += usize::from(matches!(s, Stmt::Set(x, _) if x == w));
        });
        if (reads, sets, others) != (1, 1, 0) {
            continue;
        }
        tree::each_body_mut(body, &mut |b| b.retain(|s| !matches!(s, Stmt::Set(x, _) if *x == v)));
        tree::each_expr_mut(body, &mut |x| {
            if *x == Expr::Var(v) {
                *x = e.clone();
            }
        });
    }
}

/// `v = w; if (c) v = -w;` changes the variable itself.
fn own_value(b: &mut [Stmt]) {
    for k in 1..b.len() {
        let (before, rest) = b.split_at_mut(k);
        if let (Some(Stmt::Set(v, Expr::Var(w))), Some(Stmt::If(_, yes, no))) = (before.last(), rest.first_mut())
            && let ([Stmt::Set(x, e)], []) = (yes.as_mut_slice(), no.as_slice())
            && x == v
        {
            let mut own = false;
            e.each(&mut |y| own |= *y == Expr::Var(*v));
            if !own {
                e.each_mut(&mut |y| {
                    if *y == Expr::Var(*w) {
                        *y = Expr::Var(*v);
                    }
                });
            }
        }
    }
}

/// How far the end of the instruction around an address is from it.
fn past(c: &Code, a: u32) -> u32 {
    c.instructions.range(..=a).next_back().map_or(0, |(i, n)| (i + n).saturating_sub(a))
}

/// How much of a function's room is its own: up to what's reached, where only filling is after it.
fn filled_from(l: &Laid, at: u32, size: u32, code: &Code, lifter: &Lifter) -> u32 {
    let reached = code.instructions.iter().map(|(a, n)| a + n).max().unwrap_or(at + size);
    let mut end = reached;
    while end < at + size {
        match crate::starts::filling(&l.image, lifter, end, at + size) {
            0 => return size,
            n => end += n,
        }
    }
    reached - at
}

/// Whether bytes are only what fills the room between functions.
fn padding(b: &[u8]) -> bool {
    // Some assemblers begin with one-byte instructions that do nothing.
    let b = &b[b.iter().take_while(|x| **x == 0x90).count()..];
    b.iter().all(|x| matches!(x, 0 | 0x90 | 0xcc)) || b.starts_with(&[0x66]) || b.starts_with(&[0x0f, 0x1f]) || b.starts_with(&[0x2e]) || b.starts_with(&[0x8d])
}

/// How many bytes an x86 call says where to go in.
fn distance(l: &Laid) -> u8 {
    if l.image.short { 2 } else { 4 }
}

/// Where a function's x86 code calls or goes on in another of its file with nothing for a linker to
/// fill in: the place of each distance, and where to.
fn inner_calls(l: &Laid, at: u32, c: &Code) -> Vec<(u32, u32)> {
    if !l.processor.starts_with('x') {
        return Vec::new();
    }
    let end = at + l.extent(at);
    let mut out: Vec<(u32, u32)> = Vec::new();
    for o in c.ops.iter().filter(|o| matches!(o.code, OpCode::Call | OpCode::Branch | OpCode::BranchConditional)) {
        let (a, Some(v)) = (o.addr as u32, o.ins.first()) else { continue };
        let (to, n) = (v.offset as u32, c.instructions.get(&a).copied().unwrap_or(0));
        let outside = v.space != crate::pcode::Space::Const && !(at..end).contains(&to) || o.code == OpCode::Call && to == at;
        let w = u32::from(distance(l));
        if outside && n > w && l.fixes.range(a..a + n).next().is_none() {
            out.push((a + n - w - at, to));
        }
    }
    out.dedup();
    out
}

/// Each instruction in a form two functions' can be compared in: a jump inside the function says
/// only what kind it is.
fn tokens(l: &Laid, at: u32, c: &Code, to: &dyn Fn(u32) -> Option<u64>) -> Vec<Vec<u8>> {
    let order = Order { big: l.image.big };
    let mut kinds: BTreeMap<u32, String> = BTreeMap::new();
    let calls = inner_calls(l, at, c);
    let end = at + l.extent(at);
    for o in &c.ops {
        if matches!(o.code, OpCode::Branch | OpCode::BranchConditional) && o.ins.first().is_some_and(|v| (at..end).contains(&(v.offset as u32))) {
            kinds.insert(o.addr as u32, String::new());
        }
    }
    for o in &c.ops {
        if let Some(k) = kinds.get_mut(&(o.addr as u32)) {
            k.push_str(&format!("{:?}{:?}", o.code, o.ins.get(1).filter(|v| v.space == crate::pcode::Space::Register)));
        }
    }
    c.instructions
        .iter()
        .filter_map(|(a, n)| {
            if let Some(k) = kinds.remove(a) {
                return Some(k.into_bytes());
            }
            let mut b = l.image.from(*a)?.get(..*n as usize)?.to_vec();
            for (p, x) in l.fixes.range(*a..a + n) {
                let (k, w) = ((p - a) as usize, x.form.bytes());
                if let Some(v) = order.get(&b, k, w) {
                    order.put(&mut b, k, w, v & !x.form.mask());
                }
                b.extend(to(p - at).unwrap_or(0).to_le_bytes());
            }
            if let Some((k, _)) = calls.iter().find(|x| (*a - at..*a - at + n).contains(&x.0)) {
                let k = (k + at - a) as usize;
                order.put(&mut b, k, distance(l), 0);
                b.extend(to(*a - at + k as u32).unwrap_or(0).to_le_bytes());
            }
            Some(b)
        })
        .collect()
}

/// The length of the longest run of things two lists have in the same order.
fn common(a: &[Vec<u8>], b: &[Vec<u8>]) -> usize {
    if a.len().saturating_mul(b.len()) > 60_000_000 {
        return 0;
    }
    let mut row = vec![0usize; b.len() + 1];
    for x in a {
        let mut left = 0;
        for (j, y) in b.iter().enumerate() {
            let up = row[j + 1];
            let new = if x == y { left + 1 } else { up.max(row[j]) };
            left = up;
            row[j + 1] = new;
        }
    }
    row[b.len()]
}

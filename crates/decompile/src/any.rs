//! Decompiling an object file or library of any processor, and comparing what its compiler makes of
//! the result with the original.

use crate::abi::abi;
use crate::field::{Form, Order};
use crate::flow::Code;
use crate::front::Front;
use crate::laid::{Fix, Laid};
use crate::language::{Language, Places};
use crate::pcode::{Lifter, OpCode, processor};
use crate::program::{Function, Program};
use crate::raise::{Choices, Out, Raised};
use crate::score::address_in;
use crate::shape::{Gives, Shapes};
use crate::signs::{self, Signs};
use crate::ssa::{Kind, Node};
use crate::tree::{Bin, Call, Expr, Loop, Role, Slot, Source, Stmt, Ty, Un, Var, Who};
use crate::types::Types;
use crate::{CHOICES, as_whole, raise, shape_up, structure, tree};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub struct Any {
    pub laid: Laid,
    pub program: Program,
    pub language: Language,
    front: Front,
    shapes: Shapes,
}

/// The C library's functions that never come back, without the underscores before them.
const NEVER: &[&str] =
    &["exit", "Exit", "abort", "assert_fail", "assert_rtn", "assert", "longjmp", "siglongjmp", "stack_chk_fail", "cxa_throw", "cxa_rethrow", "Unwind_Resume"];

/// A function's source, or why there is none.
#[derive(Debug, Clone)]
pub struct Written {
    pub entry: u32,
    pub text: Result<String, String>,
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
    if l.processor == "arm" && l.functions.iter().any(|f| l.is_thumb(f.at)) { "thumb" } else { l.processor }
}

/// SLEIGH set up for a processor.
pub fn lifter(name: &str) -> Option<Lifter> {
    Lifter::new(processor(name)?).ok()
}

impl Any {
    pub fn new(laid: Laid, convention: Option<&str>, language: Language, lifter: &Lifter) -> Option<Self> {
        let usual = if laid.coff && laid.processor == "x64" { "x64-windows" } else { laid.convention.unwrap_or(mode(&laid)) };
        let mut front = Front::new(abi(convention.unwrap_or(usual))?, lifter, laid.gp)?;
        let functions: BTreeMap<u32, Function> = laid
            .functions
            .iter()
            .filter(|f| laid.extent(f.at) > 0)
            .map(|f| (f.at, Function { entry: f.at, end: f.at + laid.extent(f.at), ..Function::default() }))
            .collect();
        let wide = front.abi.address == 8;
        let mut program = Program { image: laid.image.clone(), wide, functions, ..Program::default() };
        program.small = laid.fixes.values().filter(|x| matches!(x.form, Form::Small(_)) && !x.slot).map(Fix::to).collect();
        // What's outside is a function when something calls it.
        let mut called = BTreeSet::new();
        for f in program.functions.values() {
            let Some(c) = Code::read(&program.image, f, &BTreeMap::new(), &BTreeSet::new(), lifter) else { continue };
            called.extend(
                c.ops.iter().filter(|o| matches!(o.code, OpCode::Call | OpCode::Branch)).filter_map(|o| Some(o.ins.first()?.offset as u32 & !front.abi.odd)),
            );
        }
        program.names = laid.missing.iter().filter(|m| called.contains(m.0)).map(|(a, n)| (*a, n.clone())).collect();
        front.name(&program.names);
        front.plain = language.habits.plain && front.abi.apart;
        front.spares = language.habits.spares;
        front.last_store = language.habits.last_store;
        front.numbers = language.habits.numbers;
        front.returns = language.habits.returns;
        front.spelled = language.habits.spelled;
        lifter.shares.set(!language.habits.turns);
        program.open = program.names.keys().copied().collect();
        program.never = program.names.iter().filter(|n| NEVER.contains(&n.1.trim_start_matches('_'))).map(|n| *n.0).collect();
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
            more.retain(|a| !program.never.contains(a));
            if more.is_empty() {
                break;
            }
            program.never.extend(more);
        }
        let protos = front.protos(&program, &BTreeMap::new(), lifter);
        let shapes = Shapes { protos, ..Shapes::default() };
        Some(Self { laid, program, language: Language { wide, ..language }, front, shapes })
    }

    fn source(&self, entry: u32, lifter: &Lifter) -> Result<Source, String> {
        let f = self.program.functions.get(&entry).ok_or("not a function")?;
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
        let mut raised = raise::raise(&built.ssa, &self.program, &self.shapes, Choices { habits: self.language.habits, repeat: CHOICES.repeat || self.language.habits.spelled, ..CHOICES }, None);
        if self.language.habits.tails {
            part_tails(&mut raised);
        }
        raised.together = true;
        raised.plain = self.language.habits.plain && self.front.abi.apart;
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
        shape_up(&mut source, &[]);
        if self.language.habits.plain && self.front.abi.apart && !self.front.abi.homes {
            kept_arguments(&mut source);
        }
        if self.language.habits.places != Places::Unknown {
            scalars(&mut source);
        }
        tree::each_body_mut(&mut source.body, &mut |b| own_value(b));
        if self.language.habits.tails {
            without_sign(&mut source.body);
        }
        if self.language.habits.scales {
            products(&mut source.body);
        }
        tree::each_body_mut(&mut source.body, &mut tested_last);
        steps_last(&mut source.body);
        if self.language.habits.places != Places::Unknown {
            small(&mut source);
        }
        if self.language.habits.reverses {
            tree::each_body_mut(&mut source.body, &mut |b| turned_round(b));
        }
        tree::each_body_mut(&mut source.body, &mut whole_loops);
        tree::each_body_mut(&mut source.body, &mut |b| b.retain(|s| !matches!(s, Stmt::Do(e) if !reads_memory(e))));
        if self.language.habits.counts {
            tree::each_body_mut(&mut source.body, &mut |b| counted(b));
        }
        tree::each_body_mut(&mut source.body, &mut one_condition);
        tree::each_body_mut(&mut source.body, &mut given_at_once);
        picked_at_once(&mut source.body);
        tree::each_body_mut(&mut source.body, &mut |b| {
            for s in b {
                if let Stmt::If(c, yes, no) = s
                    && yes.is_empty()
                    && !no.is_empty()
                {
                    *s = Stmt::If(c.clone().opposite(), std::mem::take(no), Vec::new());
                }
            }
        });
        let vars = source.vars.clone();
        tree::each_expr_mut(&mut source.body, &mut |e| as_whole(e, &vars));
        if self.front.abi.apart && never_set(&source) {
            return Err("a value whose place wasn't found".into());
        }
        Ok(source)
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
        let all: Vec<(u32, Result<Source, String>)> = self.program.functions.keys().map(|e| (*e, self.source(*e, lifter))).collect();
        let sources: Vec<Source> = all.iter().filter_map(|s| s.1.as_ref().ok().cloned()).collect();
        let types = Types::of(&self.program, &sources);
        all.into_iter().map(|(entry, s)| Written { entry, text: s.map(|s| crate::print::print_in(&self.program, &types, &s, &self.language)) }).collect()
    }

    /// Each instruction's address and length.
    fn instructions(l: &Laid, at: u32, lifter: &Lifter) -> Option<Code> {
        let f = Function { entry: at, end: at + l.extent(at), ..Function::default() };
        Code::read(&l.image, &f, &BTreeMap::new(), &BTreeSet::new(), lifter)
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
        for (a, x) in made.fixes.range(at..at + n) {
            let k = a - at;
            let to = self.place(made, x, (at, entry), entry + k, past(&ours, *a), past(&theirs, entry + k));
            known &= to.is_some();
            goes.insert(k, to);
            if let Some(to) = to {
                x.form.write(order, &mut code, k as usize, entry + k, to, self.laid.gp);
            }
        }
        let long = code.len().min(original.len());
        let exact = known && code[..long] == original[..long] && padding(&code[long..]) && padding(&original[long..]);
        let a = tokens(made, at, &ours, &|k| goes.get(&k).copied().flatten().map(u64::from).or(Some(u64::MAX)));
        let b = tokens(&self.laid, entry, &theirs, &|k| self.laid.fixes.get(&(entry + k)).map(|x| u64::from(x.to())));
        let share = if a.is_empty() && b.is_empty() { 0.0 } else { 2.0 * common(&a, &b) as f64 / (a.len() + b.len()) as f64 };
        Some(Near { exact, instructions: b.len(), share })
    }

    /// The place in the original that something the made code uses stands for.
    fn place(&self, made: &Laid, x: &Fix, (at, entry): (u32, u32), here: u32, ours: u32, theirs: u32) -> Option<u32> {
        if let Some(a) = x.name.as_deref().and_then(address_in) {
            return Some(a.wrapping_add(x.add as u32));
        }
        if let Some(n) = made.missing.get(&x.symbol) {
            let same = |b: &&String| b.trim_start_matches('_') == n.trim_start_matches('_');
            return self.laid.missing.iter().find(|m| same(&m.1)).map(|m| m.0.wrapping_add(x.add as u32));
        }
        // One with no name is known by what's there.
        let to = match self.laid.fixes.get(&here) {
            Some(f) => f.to(),
            None => match x.form.read(Order { big: self.laid.image.big }, self.laid.image.from(here)?, 0, here, self.laid.gp)? {
                crate::field::Part::Whole(a) => a,
                _ => return None,
            },
        };
        // The function's own code is where it is in the function, as a table of its places is.
        let own = |a: u32| (at..at + made.extent(at)).contains(&a);
        if own(x.to()) {
            return (x.to() - at == to.wrapping_sub(entry)).then_some(to);
        }
        let entries = |l: &'_ Laid, a: u32, start: u32| -> Vec<u32> {
            (0..1024)
                .map_while(|n| l.fixes.get(&a.wrapping_add(4 * n)).filter(|f| matches!(f.form, Form::Whole(_))))
                .map(|f| f.to().wrapping_sub(start))
                .collect()
        };
        if made.fixes.get(&x.to()).is_some_and(|f| matches!(f.form, Form::Whole(_)) && own(f.to())) {
            let (ours, theirs) = (entries(made, x.to(), at), entries(&self.laid, to, entry));
            return theirs.starts_with(&ours).then_some(to);
        }
        let (skip, over) = if matches!(x.form, Form::Far(..)) { (ours, theirs) } else { (0, 0) };
        self.alike(made, x.to().wrapping_add(skip), to.wrapping_add(over)).then_some(to)
    }

    /// Another object's sections as they'd be beside the original, so far after its own addresses:
    /// what it shares with the original is the original's.
    pub fn beside(&self, made: &Laid, after: u32) -> Option<Vec<(u32, Vec<u8>)>> {
        let order = Order { big: made.image.big };
        let mut data = made.image.data.clone();
        for (a, x) in &made.fixes {
            let s = made.image.section(*a)?;
            let named = x.name.as_deref().and_then(address_in).map(|n| n.wrapping_add(x.add as u32));
            let same = |b: &&String| x.name.as_ref().is_some_and(|n| b.trim_start_matches('_') == n.trim_start_matches('_'));
            let outside = || self.laid.missing.iter().find(|m| same(&m.1)).map(|m| m.0.wrapping_add(x.add as u32));
            let to = named.or_else(outside).unwrap_or_else(|| x.to().wrapping_add(after));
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

    /// What a function gives back, as far as is known.
    pub fn gives(&self, entry: u32) -> Gives {
        self.shapes.protos.get(&entry).map_or(Gives::Nothing, |p| p.gives)
    }

    /// How many arguments it takes in order; none for one that isn't known.
    pub fn takes(&self, entry: u32) -> usize {
        self.shapes.protos.get(&entry).filter(|p| !p.open).map_or(0, |p| p.params.iter().filter(|a| !a.float).count())
    }

    fn alike(&self, made: &Laid, a: u32, b: u32) -> bool {
        let (Some(x), Some(y)) = (made.image.from(a), self.laid.image.from(b)) else { return false };
        // Text is compared to its end, anything else for as long as a number of eight bytes is.
        let text = x.iter().position(|c| *c == 0).filter(|n| *n > 0 && x[..*n].iter().all(|c| (0x09..0x7f).contains(c)));
        let n = text.map_or_else(|| x.len().min(4), |n| n + 1);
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
    let own = |p: Var| matches!(s.vars[p], Slot { role: Role::Param(_), ty: Ty::Int(4, _) | Ty::Float(4) }) && reads.get(&p) == Some(&1);
    let mut same: BTreeMap<Var, Var> = BTreeMap::new();
    let mut gone = Vec::new();
    for (k, x) in s.body.iter().enumerate() {
        match x {
            Stmt::Label(_) => {}
            Stmt::Set(v, Expr::Var(p)) if own(*p) && !same.contains_key(v) => {
                same.insert(*v, *p);
                gone.push(k);
            }
            Stmt::Store(t, Expr::Local(v, 0), Expr::Var(p), _) if own(*p) && t.size() == 4 && matches!(s.vars[*v].role, Role::Object(4)) && !same.contains_key(v) => {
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
                Stmt::Store(t, Expr::Local(v, 0), e, _) if t.size() == 4 && same.contains_key(v) => *x = Stmt::Set(same[v], e.clone()),
                _ => {}
            }
        }
    });
    tree::each_expr_mut(&mut s.body, &mut |e| match e {
        Expr::At(t, p) if t.size() == 4 && matches!(&**p, Expr::Local(v, 0) if same.contains_key(v)) => {
            let Expr::Local(v, _) = **p else { return };
            let p = same[&v];
            *e = if vars[p].ty == *t || vars[p].ty == Ty::Float(4) { Expr::Var(p) } else { Expr::Cast(*t, Box::new(Expr::Var(p))) };
        }
        Expr::Var(v) | Expr::Local(v, _) => *v = same.get(v).copied().unwrap_or(*v),
        _ => {}
    });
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

/// An object on the stack that's always read and written whole is a variable that something has the
/// address of.
fn scalars(s: &mut Source) {
    let mut kinds: BTreeMap<Var, Option<Ty>> = BTreeMap::new();
    let mut seen = |v: Var, t: Option<Ty>| {
        kinds
            .entry(v)
            .and_modify(|k| {
                if *k != t {
                    *k = None
                }
            })
            .or_insert(t);
    };
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::At(t, a) = e
            && let Expr::Local(v, k) = &**a
        {
            seen(*v, (*k == 0).then_some(*t));
        }
    });
    tree::each_stmt(&s.body, &mut |x| match x {
        Stmt::Store(t, Expr::Local(v, k), ..) => seen(*v, (*k == 0).then_some(*t)),
        Stmt::CopyAll(_, a, b) | Stmt::CopySteps(_, _, a, b) => {
            for e in [a, b] {
                e.each(&mut |e| {
                    if let Expr::Local(v, _) = e {
                        seen(*v, None);
                    }
                });
            }
        }
        _ => {}
    });
    // Another place in one, as something may go by.
    tree::each_expr(&s.body, &mut |e| {
        if let Expr::Local(v, k) = e
            && *k != 0
        {
            seen(*v, None);
        }
    });
    let own: BTreeMap<Var, Ty> = kinds
        .into_iter()
        .filter_map(|(v, t)| Some((v, t?)))
        .filter(|(v, t)| matches!(s.vars.get(*v).map(|s| &s.role), Some(Role::Object(n)) if *n == t.size() || t.size() < 4 && *n == 4))
        .collect();
    for (v, t) in &own {
        s.vars[*v] = tree::Slot { role: Role::Local, ty: *t };
    }
    let whole = |e: &mut Expr| {
        if let Expr::At(_, a) = e
            && let Expr::Local(v, 0) = **a
            && own.contains_key(&v)
        {
            *e = Expr::Var(v);
        }
    };
    tree::each_expr_mut(&mut s.body, &mut |e| whole(e));
    tree::each_body_mut(&mut s.body, &mut |b| {
        for x in b {
            if let Stmt::Store(_, Expr::Local(v, 0), e, _) = x
                && own.contains_key(v)
            {
                *x = Stmt::Set(*v, e.clone());
            }
        }
    });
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
fn part_tails(r: &mut Raised) {
    let mut tries = 0;
    while let Some((k, vars)) = (0..r.blocks.len()).find_map(|k| Some((k, tail(r, k)?))) {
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
fn tail(r: &Raised, k: usize) -> Option<BTreeSet<Var>> {
    let b = &r.blocks[k];
    let first = b.body.first().filter(|s| matches!(s, Stmt::Store(..) | Stmt::Do(_) | Stmt::Set(..)))?;
    // Two ways that only make a number to pass on may well be a variable with that number.
    let halves = match b.preds[..] {
        [x, y] => r.blocks[x].preds == r.blocks[y].preds && r.blocks[x].preds.iter().all(|p| matches!(r.blocks[*p].out, Out::If(..))),
        _ => false,
    };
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
    e.each(&mut |x| found |= matches!(x, Expr::At(..) | Expr::Call(_)));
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

/// `do { ... i = i + 1; } while (i != n);` where `i` starts below `n` counts while it's less.
fn counted(b: &mut [Stmt]) {
    for k in 0..b.len() {
        let (before, rest) = b.split_at_mut(k);
        let Some(Stmt::Loop(kind @ (Loop::Do | Loop::For), Expr::Bin(o @ Bin::Ne, i, n), body)) = rest.first_mut() else { continue };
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

/// Whether an expression is one or zero.
fn is_truth(e: &Expr) -> bool {
    match e {
        Expr::Bin(o, ..) => o.compares() || matches!(o, Bin::Both | Bin::Either),
        Expr::Un(Un::No, _) => true,
        _ => false,
    }
}

/// `v = 0; if (a) v = b;` with `b` a condition too is `v = a && b;`, and with one for zero `||`.
/// Conditions one after another that lead to the same are one.
fn one_condition(b: &mut Vec<Stmt>) {
    let mut k = 0;
    while k + 1 < b.len() {
        let new = match (&b[k], &b[k + 1]) {
            (Stmt::Set(v, Expr::Num(n @ (0 | 1), _)), Stmt::If(c, yes, no)) if no.is_empty() => match yes.as_slice() {
                [Stmt::Set(w, e)] if w == v && is_truth(e) && !has(c, *v) && !has(e, *v) => {
                    let (o, c) = if *n == 0 { (Bin::Both, c.clone()) } else { (Bin::Either, c.clone().opposite()) };
                    Some(Stmt::Set(*v, Expr::bin(o, c, e.clone())))
                }
                _ => None,
            },
            (Stmt::If(c, x, y), Stmt::If(d, z, w)) if y.is_empty() && w.is_empty() && x == z && matches!(x.as_slice(), [Stmt::Return(_)]) => {
                Some(Stmt::If(Expr::bin(Bin::Either, c.clone(), d.clone()), x.clone(), Vec::new()))
            }
            _ => None,
        };
        match new {
            Some(s) => {
                b[k] = s;
                b.remove(k + 1);
                k = k.saturating_sub(1);
            }
            None => k += 1,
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

/// `v = a && b; return v;`
fn given_at_once(b: &mut Vec<Stmt>) {
    if let [.., Stmt::Set(v, e), Stmt::Return(Some(Expr::Var(w)))] = b.as_slice()
        && v == w
        && matches!(e, Expr::Bin(Bin::Both | Bin::Either, ..))
    {
        let e = e.clone();
        b.truncate(b.len() - 2);
        b.push(Stmt::Return(Some(e)));
    }
}

/// A loop tested at its end, only entered when the same test holds, is tested at its start.
fn whole_loops(b: &mut Vec<Stmt>) {
    let mut k = 0;
    while k < b.len() {
        let (before, rest) = b.split_at_mut(k);
        k += 1;
        // One that starts where its test holds has no need of a test in front.
        if let Some(Stmt::Loop(kind @ Loop::Do, Expr::Bin(o, x, n), body)) = rest.first_mut()
            && let (Expr::Var(v), Expr::Num(n, _)) = (&**x, &**n)
            && matches!(body.last(), Some(Stmt::Set(w, _)) if w == v)
            && let Some(first) = before.iter().rev().find_map(|s| if let Stmt::Set(w, Expr::Num(c, _)) = s { (w == v).then_some(*c) } else { None })
            && match o {
                Bin::Lt => first < *n,
                Bin::Le => first <= *n,
                Bin::Gt => first > *n,
                Bin::Ge => first >= *n,
                Bin::Ne => first != *n,
                _ => false,
            }
        {
            *kind = Loop::For;
        }
        let Some(Stmt::If(c, yes, no)) = rest.first_mut() else { continue };
        // Set once more to what it is.
        while let [Stmt::Set(v, Expr::Num(n, _)), _, ..] = yes.as_slice() {
            let again = before.iter().rev().find_map(|s| if let Stmt::Set(w, e) = s { (w == v).then(|| matches!(e, Expr::Num(m, _) if m == n)) } else { None });
            let more = yes.iter().filter(|s| matches!(s, Stmt::Set(..))).count() > 1;
            if again != Some(true) || !more {
                break;
            }
            yes.remove(0);
        }
        // What sets the counter may be past the test that skips the loop.
        let (inner, mut set) = match yes.as_mut_slice() {
            [l @ Stmt::Loop(Loop::Do, ..)] => (l, None),
            [s @ Stmt::Set(_, Expr::Num(..)), l @ Stmt::Loop(Loop::Do, ..)] => (l, Some(s.clone())),
            _ => continue,
        };
        let Stmt::Loop(_, d, body) = inner else { continue };
        let mut read = Vec::new();
        d.each(&mut |e| {
            if let Expr::Var(v) = e {
                read.push(*v);
            }
        });
        let start = |v: Var| match &set {
            Some(Stmt::Set(w, e)) if *w == v => Some(e.clone()),
            _ => before.iter().rev().find_map(|s| if let Stmt::Set(w, e @ Expr::Num(..)) = s { (*w == v).then(|| e.clone()) } else { None }),
        };
        let first = |v: Option<Var>| {
            let mut e = d.clone();
            if let Some((v, n)) = v.and_then(|v| Some((v, start(v)?))) {
                e.each_mut(&mut |x| {
                    if *x == Expr::Var(v) {
                        *x = n.clone();
                    }
                });
            }
            e
        };
        let same = no.is_empty() && (alike(c, &first(None)) || read.iter().any(|v| alike(c, &first(Some(*v)))));
        if !same {
            continue;
        }
        // The step is what the test looks at.
        let kind = if matches!(body.last(), Some(Stmt::Set(v, _)) if read.contains(v)) { Loop::For } else { Loop::While };
        let new = Stmt::Loop(kind, d.clone(), std::mem::take(body));
        b[k - 1] = new;
        if let Some(s) = set.take() {
            b.insert(k - 1, s);
            k += 1;
        }
    }
}

/// Whether two comparisons are the same, whichever side comes first.
fn alike(a: &Expr, b: &Expr) -> bool {
    let turned = |e: &Expr| match e {
        Expr::Bin(o @ (Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge), x, y) => {
            let o = match o {
                Bin::Lt => Bin::Gt,
                Bin::Le => Bin::Ge,
                Bin::Gt => Bin::Lt,
                _ => Bin::Le,
            };
            Some(Expr::Bin(o, y.clone(), x.clone()))
        }
        _ => None,
    };
    a == b || turned(a).as_ref() == Some(b)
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

/// Whether bytes are only what fills the room between functions.
fn padding(b: &[u8]) -> bool {
    b.iter().all(|x| matches!(x, 0 | 0x90 | 0xcc)) || b.starts_with(&[0x66]) || b.starts_with(&[0x0f, 0x1f]) || b.starts_with(&[0x2e]) || b.starts_with(&[0x8d])
}

/// Each instruction in a form two functions' can be compared in: a jump inside the function says
/// only what kind it is.
fn tokens(l: &Laid, at: u32, c: &Code, to: &dyn Fn(u32) -> Option<u64>) -> Vec<Vec<u8>> {
    let order = Order { big: l.image.big };
    let mut kinds: BTreeMap<u32, String> = BTreeMap::new();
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

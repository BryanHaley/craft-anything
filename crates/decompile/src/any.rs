//! Decompiling an object file or library of any processor, and comparing what its compiler makes of
//! the result with the original.

use crate::abi::abi;
use crate::field::{Form, Order};
use crate::flow::Code;
use crate::front::Front;
use crate::laid::{Fix, Laid};
use crate::language::Language;
use crate::pcode::{Lifter, OpCode, processor};
use crate::program::{Function, Program};
use crate::score::address_in;
use crate::raise::{Choices, Out, Raised};
use crate::shape::{Gives, Shapes};
use crate::signs::{self, Signs};
use crate::ssa::{Kind, Node};
use crate::tree::{Bin, Expr, Loop, Source, Stmt, Un, Var};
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
        let mut raised = raise::raise(&built.ssa, &self.program, &self.shapes, Choices { habits: self.language.habits, ..CHOICES }, None);
        if self.language.habits.tails {
            part_tails(&mut raised);
        }
        let mut source = raised.source.clone();
        source.body = structure::structure(&self.program, &raised);
        shape_up(&mut source, &[]);
        tree::each_body_mut(&mut source.body, &mut own_value);
        tree::each_body_mut(&mut source.body, &mut whole_loops);
        tree::each_body_mut(&mut source.body, &mut one_condition);
        tree::each_body_mut(&mut source.body, &mut given_at_once);
        let vars = source.vars.clone();
        tree::each_expr_mut(&mut source.body, &mut |e| as_whole(e, &vars));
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
            (0..1024).map_while(|n| l.fixes.get(&a.wrapping_add(4 * n)).filter(|f| matches!(f.form, Form::Whole(_)))).map(|f| f.to().wrapping_sub(start)).collect()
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
        if let Out::If(e, ..) | Out::Switch(e, _) | Out::Return(Some(e)) = &b.out {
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
        for p in r.blocks[k].preds.clone() {
            let body = &mut r.blocks[p].body;
            let mut own = first.clone();
            for s in body.split_off(body.len() - vars.len()) {
                let Stmt::Set(v, e) = s else { continue };
                for x in own.exprs_mut() {
                    x.each_mut(&mut |y| {
                        if *y == Expr::Var(v) {
                            *y = e.clone();
                        }
                    });
                }
            }
            if let Stmt::Store(t, _, e, _) = &mut own
                && let Expr::Cast(c, x) = e
                && c == t
            {
                *e = (**x).clone();
            }
            body.push(own);
        }
    }
}

/// The variables that are only there for the first statement of a block, set last by each way to it.
fn tail(r: &Raised, k: usize) -> Option<BTreeSet<Var>> {
    let b = &r.blocks[k];
    let first = b.body.first().filter(|s| matches!(s, Stmt::Store(..) | Stmt::Do(_) | Stmt::Set(..)))?;
    if b.preds.len() < 2 || b.preds.contains(&k) {
        return None;
    }
    let last = |p: &usize, n: usize| -> Option<BTreeSet<Var>> {
        let p = &r.blocks[*p];
        let from = p.body.len().checked_sub(n)?;
        let sets = p.body[from..].iter().map(|s| if let Stmt::Set(v, _) = s { Some(*v) } else { None }).collect::<Option<BTreeSet<Var>>>()?;
        (matches!(p.out, Out::To(x) if x == k) && sets.len() == n).then_some(sets)
    };
    let mut read = BTreeSet::new();
    first.exprs().iter().for_each(|e| {
        e.each(&mut |x| {
            if let Expr::Var(v) = x {
                read.insert(*v);
            }
        })
    });
    // As many as every way sets the same of.
    let mut found = (1..=read.len()).rev().filter_map(|n| {
        let sets = last(&b.preds[0], n)?;
        let all = b.preds.iter().all(|p| last(p, n).as_ref() == Some(&sets));
        (all && sets.is_subset(&read) && sets.iter().all(|v| uses(r, *v) == (1, b.preds.len()))).then_some(sets)
    });
    let sets = found.next()?;
    // None of them is worked out from another.
    let alone = |p: &usize| {
        let body = &r.blocks[*p].body;
        body[body.len() - sets.len()..].iter().all(|s| !matches!(s, Stmt::Set(_, e) if sets.iter().any(|v| has(e, *v))))
    };
    b.preds.iter().all(alone).then_some(sets)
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
    for s in b {
        let Stmt::If(c, yes, no) = s else { continue };
        let [Stmt::Loop(Loop::Do, d, body)] = yes.as_mut_slice() else { continue };
        if !no.is_empty() || c != d {
            continue;
        }
        // The step is what the test looks at.
        let mut read = Vec::new();
        c.each(&mut |e| {
            if let Expr::Var(v) = e {
                read.push(*v);
            }
        });
        let kind = if matches!(body.last(), Some(Stmt::Set(v, _)) if read.contains(v)) { Loop::For } else { Loop::While };
        *s = Stmt::Loop(kind, c.clone(), std::mem::take(body));
    }
}

/// `v = w; if (c) v = -w;` changes the variable itself.
fn own_value(b: &mut Vec<Stmt>) {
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

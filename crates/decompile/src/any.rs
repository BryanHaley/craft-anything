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
use crate::seen::with_callees;
use crate::shape::{Gives, Proto, Shapes};
use crate::signs::{self, Signs};
use crate::ssa::{Kind, Node};
use crate::tree::{Expr, INT, Source, Stmt, Ty, Who, Whole};
use crate::types::Types;
use crate::visual::Visual;
use crate::{CHOICES, as_whole, raise, shape_up, structure, tree};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub struct Any {
    pub laid: Laid,
    pub program: Program,
    pub language: Language,
    front: Front,
    shapes: Shapes,
    visual: Option<Visual>,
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
        let usual = if laid.coff && laid.processor == "x64" { "x64-windows" } else { mode(&laid) };
        let front = Front::new(abi(convention.unwrap_or(usual))?, lifter, laid.gp)?;
        let functions: BTreeMap<u32, Function> = laid
            .functions
            .iter()
            .filter(|f| laid.extent(f.at) > 0)
            .map(|f| (f.at, Function { entry: f.at, end: f.at + laid.extent(f.at), ..Function::default() }))
            .collect();
        let wide = front.abi.word == 8;
        let mut program = Program { image: laid.image.clone(), wide, functions, ..Program::default() };
        // What's outside is a function when something calls it.
        let mut called = BTreeSet::new();
        for f in program.functions.values() {
            let Some(c) = Code::read(&program.image, f, &BTreeMap::new(), &BTreeSet::new(), lifter) else { continue };
            called.extend(
                c.ops.iter().filter(|o| matches!(o.code, OpCode::Call | OpCode::Branch)).filter_map(|o| Some(o.ins.first()?.offset as u32 & !front.abi.odd)),
            );
        }
        program.names = laid.missing.iter().filter(|m| called.contains(m.0)).map(|(a, n)| (*a, n.clone())).collect();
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
        let visual = front.abi.visual.then(|| Visual::new(&laid, language.plus, &program.never));
        Some(Self { laid, program, language: Language { wide, ..language }, front, shapes, visual })
    }

    fn source(&self, entry: u32, lifter: &Lifter) -> Result<Source, String> {
        if let Some(Ok(s)) = self.visual.as_ref().map(|v| v.source(entry, lifter)) {
            return Ok(s);
        }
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
        let raised = raise::raise(&built.ssa, &self.program, &self.shapes, CHOICES, None);
        let mut source = raised.source.clone();
        source.body = structure::structure(&self.program, &raised);
        shape_up(&mut source, &[]);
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
        let mut all = all;
        if self.visual.is_some() {
            // One whose result something works with gives one, whatever its own code says; where it's
            // only given on, it may be what was left over.
            let mut wanted = BTreeSet::new();
            for s in &sources {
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
            let nothing: BTreeSet<u32> = sources.iter().filter(|s| s.gives.is_none() && !wanted.contains(&s.entry)).map(|s| s.entry).collect();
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
        }
        let program = self.visual.as_ref().map_or(&self.program, |v| &v.studied.program);
        let types = Types::of(program, &sources);
        let mut out: Vec<Written> =
            all.into_iter().map(|(entry, s)| Written { entry, text: s.map(|s| crate::print::print_in(program, &types, &s, &self.language)) }).collect();
        let Some(v) = &self.visual else { return out };
        let texts: BTreeMap<u32, String> = out.iter().filter_map(|w| Some((w.entry, w.text.clone().ok()?))).collect();
        for w in &mut out {
            let callees: Vec<(u32, &str)> = v.chosen(w.entry).iter().filter_map(|e| Some((*e, texts.get(e)?.as_str()))).collect();
            if let (Ok(text), false) = (&w.text, callees.is_empty())
                && let Some(both) = with_callees(text, &callees)
            {
                w.text = Ok(both);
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
        loop {
            let Some(c) = Code::read(&l.image, &f, &tables, &BTreeSet::new(), lifter) else { return last };
            let more: Vec<u32> = c.ops.iter().filter(|o| o.code == OpCode::BranchIndirect).map(|o| o.addr as u32).filter(|a| !tables.contains_key(a)).collect();
            if to.is_empty() || more.is_empty() {
                return Some(c);
            }
            tables.extend(more.into_iter().map(|a| (a, to.clone())));
            last = Some(c);
        }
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
            // A place in the function itself, as a table's cases are, is as far into the original.
            let own = (at..at + n).contains(&x.to()) && x.name.as_deref().and_then(address_in).is_none();
            let to = if own { Some(entry + (x.to() - at)) } else { self.place(made, x, entry + k, past(&ours, *a), past(&theirs, entry + k)) };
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
    fn place(&self, made: &Laid, x: &Fix, here: u32, ours: u32, theirs: u32) -> Option<u32> {
        if let Some(a) = x.name.as_deref().and_then(address_in) {
            return Some(a.wrapping_add(x.add as u32));
        }
        if let Some(n) = made.missing.get(&x.symbol) {
            let same = |b: &&String| b.trim_start_matches('_') == n.trim_start_matches('_');
            return self.laid.missing.iter().find(|m| same(&m.1)).map(|m| m.0.wrapping_add(x.add as u32));
        }
        let table = x.name.as_deref().is_some_and(|n| n.starts_with("??_7"));
        // One with no name is known by what's there.
        let to = match self.laid.fixes.get(&here) {
            Some(f) => f.to(),
            None => match x.form.read(Order { big: self.laid.image.big }, self.laid.image.from(here)?, 0, here, self.laid.gp)? {
                crate::field::Part::Whole(a) => a,
                _ => return None,
            },
        };
        let (skip, over) = if matches!(x.form, Form::Far(..)) { (ours, theirs) } else { (0, 0) };
        if table {
            return self.same_table(made, x.to(), to).then_some(to);
        }
        self.alike(made, x.to().wrapping_add(skip), to.wrapping_add(over)).then_some(to)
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

    /// How a function is called, as far as is known.
    fn proto(&self, entry: u32) -> Option<&Proto> {
        self.visual.as_ref().map_or(&self.shapes, |v| &v.studied.shapes).protos.get(&entry)
    }

    /// What a function gives back, as far as is known.
    pub fn gives(&self, entry: u32) -> Gives {
        self.proto(entry).map_or(Gives::Nothing, |p| p.gives)
    }

    /// How many arguments it takes in order; none for one that isn't known.
    pub fn takes(&self, entry: u32) -> usize {
        let count = |p: &Proto| if self.visual.is_some() { p.stack as usize } else { p.params.iter().filter(|a| !a.float).count() };
        self.proto(entry).filter(|p| !p.open && !p.varargs && p.chosen == 0).map_or(0, count)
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

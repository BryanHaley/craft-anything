//! Decompiling an object file or library of any processor, and comparing what its compiler makes of
//! the result with the original.

use crate::abi::abi;
use crate::field::{Form, Order};
use crate::flow::Code;
use crate::front::Front;
use crate::laid::{Fix, Laid};
use crate::language::{Language, Late};
use crate::pcode::{Lifter, OpCode, processor};
use crate::program::{Function, Program};
use crate::score::address_in;
use crate::shape::{Gives, Shapes};
use crate::signs::{self, Signs};
use crate::ssa::{Kind, Node};
use crate::tree::{Expr, Source, Who};
use crate::types::Types;
use crate::raise::Choices;
use crate::{CHOICES, as_whole, plain, raise, shape_up, structure, tree};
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
    /// The same without the callees put in front of it, for when those don't compile with it.
    pub alone: Option<String>,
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
        let mut front = Front::new(abi(convention.unwrap_or(usual))?, lifter, laid.gp)?;
        front.flat = language.flat;
        let functions: BTreeMap<u32, Function> = laid
            .functions
            .iter()
            .filter(|f| laid.extent(f.at) > 0)
            .map(|f| (f.at, Function { entry: f.at, end: f.at + laid.extent(f.at), ..Function::default() }))
            .collect();
        let wide = front.abi.word == 8;
        let mut program = Program { image: laid.image.clone(), wide, plain: true, fixed: laid.fixes.keys().copied().collect(), functions, ..Program::default() };
        // What's outside is a function when something calls it.
        let mut called = BTreeSet::new();
        for f in program.functions.values() {
            let Some(c) = Code::read(&program.image, f, &BTreeMap::new(), &BTreeSet::new(), lifter) else { continue };
            called.extend(
                c.ops.iter().filter(|o| matches!(o.code, OpCode::Call | OpCode::Branch)).filter_map(|o| Some(o.ins.first()?.offset as u32 & !front.abi.odd)),
            );
        }
        program.names = laid.missing.iter().filter(|m| called.contains(m.0)).map(|(a, n)| (*a, n.clone())).collect();
        program.known = program.names.iter().filter_map(|(a, n)| Some((*a, crate::library::known(n)?))).collect();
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
        program.changes = changes(&program, lifter);
        let protos = front.protos(&program, &BTreeMap::new(), lifter);
        program.own = protos.iter().filter_map(|(a, p)| Some((*a, front.own_arguments(p)?))).collect();
        let shapes = Shapes { protos, ..Shapes::default() };
        Some(Self { laid, program, language: Language { wide, ..language }, front, shapes })
    }

    fn source(&self, entry: u32, lifter: &Lifter) -> Result<Source, String> {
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
        let mut raised = raise::raise(&built.ssa, &self.program, &self.shapes, Choices { again: true, strict: self.language.strict, ..CHOICES }, None);
        plain::cases(&mut raised);
        plain::returns(&mut raised, &built.copied);
        let mut source = raised.source.clone();
        source.body = structure::structure(&self.program, &raised);
        shape_up(&mut source, &[]);
        plain::repeats(&mut source.body);
        plain::answers(&mut source.body, &source.vars);
        plain::empties(&mut source.body);
        plain::once(&mut source.body);
        if self.language.strict {
            plain::in_order(&mut source.body);
        }
        plain::loops(&mut source.body);
        plain::arrays(&mut source.body);
        if self.language.turns {
            plain::turned(&mut source.body);
        }
        if self.language.late != Late::Never {
            plain::late(&mut source.body, self.language.late == Late::Straight);
        }
        let vars = source.vars.clone();
        tree::each_expr_mut(&mut source.body, &mut |e| as_whole(e, &vars));
        plain::used_results(&mut source.body);
        plain::unfit(&source.body, &source.vars).map_or(Ok(source), |why| Err(why.into()))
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
        let mut types = Types::of(&self.program, &sources);
        types.single = true;
        let texts: BTreeMap<u32, Result<String, String>> =
            all.into_iter().map(|(entry, s)| (entry, s.map(|s| crate::print::print_in(&self.program, &types, &s, &self.language)))).collect();
        let callees: BTreeMap<u32, Vec<u32>> = sources.iter().map(|s| (s.entry, self.own_callees(s))).collect();
        let written = |(entry, text): (&u32, &Result<String, String>)| {
            let front = self.language.front.zip(text.as_ref().ok()).and_then(|(before, text)| {
                let own: Vec<(u32, &str)> = callees.get(entry)?.iter().map(|c| Some((*c, texts.get(c)?.as_ref().ok()?.as_str()))).collect::<Option<_>>()?;
                (!own.is_empty()).then(|| crate::seen::in_front(text, &own, before))?
            });
            match (front, text) {
                (Some(f), Ok(t)) => Written { entry: *entry, text: Ok(f), alone: Some(t.clone()) },
                (_, t) => Written { entry: *entry, text: t.clone(), alone: None },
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
            let to = self.place(made, x, entry + k, past(&ours, *a), past(&theirs, entry + k));
            known &= to.is_some();
            goes.insert(k, to);
            // Which slot of the table of addresses a name has is the linker's choice.
            if x.slot {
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
            let theirs = made.functions.iter().find(|f| f.at == to).and_then(|f| address_in(&f.name));
            let place = entry + k;
            if let Some(to) = theirs {
                goes.insert(k, Some(to.wrapping_sub(4)));
                Form::Far(4, 0).write(order, &mut code, k as usize, place, to.wrapping_sub(4), 0);
            } else {
                known = false;
            }
        }
        let long = code.len().min(original.len());
        let exact = known && code[..long] == original[..long] && padding(&code[long..]) && padding(&original[long..]);
        let a = tokens(made, at, &ours, &|k| goes.get(&k).copied().flatten().map(u64::from).or(Some(u64::MAX)));
        let calls: BTreeMap<u32, u32> = inner_calls(&self.laid, entry, &theirs).into_iter().collect();
        let b = tokens(&self.laid, entry, &theirs, &|k| self.laid.fixes.get(&(entry + k)).map(|x| u64::from(x.to())).or_else(|| calls.get(&k).map(|t| u64::from(t.wrapping_sub(4)))));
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
        // One with no name is known by what's there.
        let to = match self.laid.fixes.get(&here) {
            Some(f) => f.to(),
            None => match x.form.read(Order { big: self.laid.image.big }, self.laid.image.from(here)?, 0, here, self.laid.gp)? {
                crate::field::Part::Whole(a) => a,
                _ => return None,
            },
        };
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

/// The registers each function may change, with those of what it calls; not for one that calls
/// something that isn't known.
fn changes(p: &Program, lifter: &Lifter) -> BTreeMap<u32, BTreeSet<u32>> {
    let mut own: BTreeMap<u32, (BTreeSet<u32>, BTreeSet<u32>)> = BTreeMap::new();
    for (e, f) in &p.functions {
        let Some(c) = Code::read(&p.image, f, &BTreeMap::new(), &p.never, lifter) else { continue };
        let known = |o: &crate::pcode::Op| match o.code {
            OpCode::CallIndirect | OpCode::BranchIndirect => false,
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

/// How far the end of the instruction around an address is from it.
fn past(c: &Code, a: u32) -> u32 {
    c.instructions.range(..=a).next_back().map_or(0, |(i, n)| (i + n).saturating_sub(a))
}

/// Whether bytes are only what fills the room between functions.
fn padding(b: &[u8]) -> bool {
    b.iter().all(|x| matches!(x, 0 | 0x90 | 0xcc)) || b.starts_with(&[0x66]) || b.starts_with(&[0x0f, 0x1f]) || b.starts_with(&[0x2e]) || b.starts_with(&[0x8d])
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
        if outside && n >= 5 && l.fixes.range(a..a + n).next().is_none() {
            out.push((a + n - 4 - at, to));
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
                order.put(&mut b, k, 4, 0);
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

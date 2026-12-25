//! Decompiling an object file or library of any processor, and comparing what its compiler makes of
//! the result with the original.

use crate::abi::abi;
use crate::field::{Form, Order};
use crate::flow::Code;
use crate::front::{Front, Places};
use crate::known::known;
use crate::laid::{Fix, Laid};
use crate::language::Language;
use crate::pcode::{Lifter, OpCode, processor};
use crate::program::{Function, Program};
use crate::score::address_in;
use crate::shape::{Gives, Proto, Shapes};
use crate::signs::{self, Signs};
use crate::ssa::{Kind, Node};
use crate::tree::Source;
use crate::types::Types;
use crate::{CHOICES, as_whole, raise, shape_up, structure, tree};
use std::collections::{BTreeMap, BTreeSet};

/// What a compiler does with the flags it's given, where that decides what its code came from.
#[derive(Debug, Clone, Copy)]
pub struct Habits {
    /// Puts a loop's test at its end, and leaves out the first one where that's sure to hold.
    pub rotates: bool,
    /// Keeps every variable on the stack, where each statement reads it again.
    pub memory: bool,
    pub places: Places,
    /// Looks at a function of the same file before it writes a call of it.
    pub looks: bool,
}

impl Default for Habits {
    fn default() -> Self {
        Self { rotates: true, memory: false, places: Places::Down, looks: false }
    }
}

impl Habits {
    /// By the version and flags of a compiler of some family. The last level is the one that counts.
    pub fn of(family: &str, version: &str, flags: &[String]) -> Self {
        let mut parts = version.split(|c: char| !c.is_ascii_digit()).filter_map(|p| p.parse::<u32>().ok());
        let version = (parts.next().unwrap_or(99), parts.next().unwrap_or(0));
        let places = match family {
            "msvc" => Places::Up,
            _ if family.contains("gcc") && version < (4, 5) => Places::Split,
            _ => Places::Down,
        };
        let level = |f: &String| f.strip_prefix(['-', '/'])?.strip_prefix('O').filter(|l| !l.starts_with(['y', 'i', 'b', 'p'])).map(str::to_string);
        let last = flags.iter().filter_map(level).next_back().unwrap_or_default();
        let last = last.as_str();
        let none = match family {
            "msvc" => matches!(last, "" | "d"),
            _ => matches!(last, "" | "0") && !flags.iter().any(|f| f == "-O"),
        };
        Self { rotates: !none, memory: none, looks: !none && family.contains("gcc"), places }
    }
}

#[derive(Debug)]
pub struct Any {
    pub habits: Habits,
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
        Self::made_by(laid, convention, language, Habits::default(), lifter)
    }

    /// The same, where it's known what its compiler does with the flags it was given.
    pub fn made_by(laid: Laid, convention: Option<&str>, language: Language, habits: Habits, lifter: &Lifter) -> Option<Self> {
        let usual = if laid.coff && laid.processor == "x64" { "x64-windows" } else { mode(&laid) };
        let mut front = Front::new(abi(convention.unwrap_or(usual))?, lifter, laid.gp)?;
        front.memory = habits.memory;
        front.places = habits.places;
        // `nop; pop rbp; ret` and `nop; leave; ret`
        let code = laid.functions.iter().filter_map(|f| laid.image.from(f.at)?.get(..laid.extent(f.at) as usize));
        front.nops = habits.memory && code.into_iter().any(|c| c.ends_with(&[0x90, 0x5d, 0xc3]) || c.ends_with(&[0x90, 0xc9, 0xc3]));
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
        program.spoils = spoils(&program, lifter);
        let library = |(a, n): (&u32, &String)| Some((*a, front.proto(&known(n, front.long(), front.abi.word)?, !program.never.contains(a))));
        let library: BTreeMap<u32, Proto> = program.names.iter().filter_map(library).collect();
        let protos = front.protos(&program, &library, lifter);
        let shapes = Shapes { protos, ..Shapes::default() };
        Some(Self { habits, laid, program, language: Language { wide, ..language }, front, shapes })
    }

    /// A function's source, and the functions its compiler looked at for it.
    fn source(&self, entry: u32, lifter: &Lifter) -> Result<(Source, BTreeSet<u32>), String> {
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
        let own = crate::frames::temporaries(&source);
        crate::frames::scalars(&mut source);
        if self.habits.memory {
            crate::frames::joined(&mut source, &|v| own[v]);
        }
        crate::loops::rotate(&mut source, self.habits.rotates);
        shape_up(&mut source, &[]);
        let vars = source.vars.clone();
        tree::each_expr_mut(&mut source.body, &mut |e| as_whole(e, &vars));
        Ok((source, built.known))
    }

    /// A function's values as they're linked, for a look at why something came out as it did.
    pub fn linked(&self, entry: u32, lifter: &Lifter) -> Option<crate::ssa::Ssa> {
        Some(self.front.build(&self.program, self.program.functions.get(&entry)?, &self.shapes.protos, lifter)?.ssa)
    }

    /// Signs that no compiler made a function as it is.
    pub fn signs(&self, entry: u32, lifter: &Lifter) -> Signs {
        let Some(f) = self.program.functions.get(&entry) else { return Signs::default() };
        let built = self.front.build(&self.program, f, &self.shapes.protos, lifter);
        let Some(code) = Code::read(&self.program.image, f, &BTreeMap::new(), &self.program.never, lifter) else { return Signs::default() };
        signs::of(&code, built.as_ref(), &self.program.image, self.laid.processor)
    }

    /// One function's source, by itself: what others know of it is left out.
    pub fn alone(&self, entry: u32, lifter: &Lifter) -> Result<String, String> {
        let (s, _) = self.source(entry, lifter)?;
        Ok(crate::print::print_in(&self.program, &Types::of(&self.program, std::slice::from_ref(&s)), &s, &self.language))
    }

    /// Every function's source.
    pub fn decompile(&self, lifter: &Lifter) -> Vec<Written> {
        let all: Vec<(u32, Result<(Source, BTreeSet<u32>), String>)> = self.program.functions.keys().map(|e| (*e, self.source(*e, lifter))).collect();
        let sources: Vec<Source> = all.iter().filter_map(|s| Some(s.1.as_ref().ok()?.0.clone())).collect();
        let types = Types::of(&self.program, &sources);
        let print = |s: &Source| crate::print::print_in(&self.program, &types, s, &self.language);
        let texts: BTreeMap<u32, String> = sources.iter().map(|s| (s.entry, print(s))).collect();
        let whole = |entry: u32, known: &BTreeSet<u32>| {
            let text = texts.get(&entry).cloned().unwrap_or_default();
            let with: Vec<(u32, &str)> = known.iter().filter(|e| **e != entry).filter_map(|e| Some((*e, texts.get(e)?.as_str()))).collect();
            if self.habits.looks && !with.is_empty() { crate::beside::with(&text, &with) } else { text }
        };
        all.into_iter().map(|(entry, s)| Written { entry, text: s.map(|(_, known)| whole(entry, &known)) }).collect()
    }

    /// The function a call in what was made goes to, as the original has it, where the linker has
    /// nothing to do with it.
    fn called(made: &Laid, to: u32) -> Option<u32> {
        made.functions.iter().filter(|f| f.at == to).find_map(|f| address_in(&f.name))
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
            if let Some(to) = to {
                x.form.write(order, &mut code, k as usize, entry + k, to, self.laid.gp);
            }
        }
        // Calls within a file are already filled in.
        for (a, len, to) in away(&ours, made, at) {
            if made.processor.starts_with('x') && len >= 5 && !made.fixes.contains_key(&(a + len - 4)) {
                let there = Self::called(made, to);
                known &= there.is_some();
                if let (Some(t), Some(b)) = (there, code.get_mut((a - at + len - 4) as usize..(a - at + len) as usize)) {
                    b.copy_from_slice(&t.wrapping_sub(entry + a - at + len).to_le_bytes());
                }
            }
        }
        let long = code.len().min(original.len());
        let exact = known && code[..long] == original[..long] && padding(&code[long..]) && padding(&original[long..]);
        let a = tokens(made, at, &ours, &|k| goes.get(&k).copied().flatten().map(u64::from).or(Some(u64::MAX)), &|t| Self::called(made, t));
        let b = tokens(&self.laid, entry, &theirs, &|k| self.laid.fixes.get(&(entry + k)).map(|x| u64::from(x.to())), &Some);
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

/// Which registers each function changes, itself or by what it calls, where all of that can be seen.
fn spoils(p: &Program, lifter: &Lifter) -> BTreeMap<u32, BTreeSet<u32>> {
    let (mut out, mut calls) = (BTreeMap::new(), BTreeMap::new());
    for (e, f) in &p.functions {
        let Some(c) = Code::read(&p.image, f, &BTreeMap::new(), &p.never, lifter) else { continue };
        let (mut set, mut to, mut seen) = (BTreeSet::new(), BTreeSet::new(), c.strings.is_empty());
        for o in &c.ops {
            if let Some(v) = o.out.filter(|v| v.space == crate::pcode::Space::Register) {
                set.extend((v.offset as u32..v.offset as u32 + v.size).step_by(4));
            }
            let there = o.ins.first().map(|v| v.offset as u32);
            match o.code {
                OpCode::Call => to.extend(there),
                OpCode::Branch if !o.ins[0].is_constant() && there.is_some_and(|a| a < f.entry || a >= f.end) => to.extend(there),
                OpCode::CallIndirect | OpCode::BranchIndirect | OpCode::Pseudo(_) => seen = false,
                _ => {}
            }
        }
        if seen {
            out.insert(*e, set);
            calls.insert(*e, to);
        }
    }
    // What one changes gets to all that call it, however many calls lie between.
    for _ in 0..=p.functions.len() {
        let before: usize = out.values().map(BTreeSet::len).sum::<usize>() + out.len();
        let unseen: Vec<u32> = out.keys().filter(|e| calls[*e].iter().any(|t| !out.contains_key(t))).copied().collect();
        for e in unseen {
            out.remove(&e);
        }
        for e in out.keys().copied().collect::<Vec<_>>() {
            let more: Vec<u32> = calls[&e].iter().filter_map(|t| out.get(t)).flatten().copied().collect();
            out.entry(e).or_default().extend(more);
        }
        if before == out.values().map(BTreeSet::len).sum::<usize>() + out.len() {
            return out;
        }
    }
    // Not settled: nothing can be said of any.
    BTreeMap::new()
}

/// How far the end of the instruction around an address is from it.
fn past(c: &Code, a: u32) -> u32 {
    c.instructions.range(..=a).next_back().map_or(0, |(i, n)| (i + n).saturating_sub(a))
}

/// Whether bytes are only what fills the room between functions.
fn padding(b: &[u8]) -> bool {
    b.iter().all(|x| matches!(x, 0 | 0x90 | 0xcc)) || b.starts_with(&[0x66]) || b.starts_with(&[0x0f, 0x1f]) || b.starts_with(&[0x2e]) || b.starts_with(&[0x8d])
}

/// The calls and jumps out of a function to another by its address: where each is, how long it is
/// and where it goes.
fn away(c: &Code, l: &Laid, at: u32) -> Vec<(u32, u32, u32)> {
    let end = at + l.extent(at);
    let far = |o: &&crate::pcode::Op| {
        matches!(o.code, OpCode::Call | OpCode::Branch | OpCode::BranchConditional)
            && o.ins.first().is_some_and(|v| !v.is_constant() && !(at..end).contains(&(v.offset as u32)))
    };
    let one = |o: &crate::pcode::Op| Some((o.addr as u32, *c.instructions.get(&(o.addr as u32))?, o.ins[0].offset as u32));
    c.ops.iter().filter(far).filter_map(one).collect()
}

/// Each instruction in a form two functions' can be compared in: a jump inside the function says
/// only what kind it is.
fn tokens(l: &Laid, at: u32, c: &Code, to: &dyn Fn(u32) -> Option<u64>, own: &dyn Fn(u32) -> Option<u32>) -> Vec<Vec<u8>> {
    let order = Order { big: l.image.big };
    let calls: BTreeMap<u32, u32> = if l.processor.starts_with('x') { away(c, l, at).into_iter().map(|(a, _, t)| (a, t)).collect() } else { BTreeMap::new() };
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
            if l.fixes.range(*a..a + n).next().is_none()
                && *n >= 5
                && let Some(t) = calls.get(a)
            {
                b.truncate(*n as usize - 4);
                b.extend([0; 4]);
                b.extend(own(*t).map_or(u64::MAX, u64::from).to_le_bytes());
            }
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

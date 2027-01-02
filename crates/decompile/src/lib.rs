//! Craft Anything's matching decompiler: machine code to P-code to source that the original's own
//! compiler turns back into the same instructions, with no AI.

pub mod abi;
pub mod any;
pub mod armed;
pub mod arrays;
pub mod asm;
pub mod bench;
pub mod bits;
pub mod brew;
pub mod brought;
pub mod built;
pub mod bytes;
pub mod cases;
mod checked;
pub mod classes;
pub mod cleanups;
pub mod compiler;
pub mod cookies;
pub mod copies;
mod counted;
pub mod cover;
pub mod dated;
pub mod divide;
pub mod drafts;
pub mod ecoff;
pub mod facts;
pub mod field;
pub mod finished;
pub mod first;
pub mod floats;
pub mod flow;
pub mod fractions;
pub mod frame;
pub mod frames;
pub mod front;
pub mod guard;
mod handed;
pub mod helpers;
pub mod idioms;
pub mod image;
pub mod induction;
pub mod join;
pub mod jumps;
pub mod keeps;
pub mod laid;
pub mod language;
pub mod library;
pub mod linked;
pub mod live;
pub mod maker;
pub mod mangled;
mod many;
mod members;
pub mod merge;
mod mirror;
pub mod moves;
pub mod narrow;
mod nested;
pub mod numbered;
pub mod object;
pub mod omf;
pub mod pairs;
pub mod passed;
pub mod pcode;
mod phrases;
pub mod picks;
pub mod placed;
pub mod plain;
pub mod pool;
pub mod print;
pub mod program;
pub mod raise;
pub mod reach;
pub mod reals;
pub mod report;
pub mod rest;
pub mod rewrite;
pub mod run;
#[cfg(feature = "emulator")]
pub mod running;
pub mod scope;
pub mod score;
pub mod search;
pub mod seen;
pub mod shape;
pub mod shared;
pub mod short;
pub mod signs;
pub mod singles;
pub mod split;
pub mod ssa;
pub mod starts;
pub mod structure;
pub mod style;
pub mod sums;
pub mod things;
pub mod tree;
pub mod tries;
pub mod types;
pub mod undone;
mod unnoted;
pub mod untangle;
pub mod visual;
pub mod weave;
pub mod when;
pub mod which;
pub mod whole;
pub mod windows;
pub mod words;
pub mod xcoff;

use guard::{Act, Guard, Place};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// A program, and what's known of its functions' outsides: all that reading them takes.
#[derive(Debug, Default)]
pub struct Studied {
    pub program: program::Program,
    pub shapes: shape::Shapes,
    /// The functions to read: not a library's.
    pub list: Vec<u32>,
}

/// Write each function's source, in one pass with no search.
pub fn decompile(s: &Studied, entries: &[u32]) -> Vec<(u32, String)> {
    decompile_as(s, entries, 0)
}

/// The same with some of the forms that fit only some functions ([`raise::Choices::forms`]).
pub fn decompile_as(s: &Studied, entries: &[u32], forms: u32) -> Vec<(u32, String)> {
    Writer::new(s).write(entries, forms, true)
}

/// Writes functions of one program in one way or another.
#[derive(Debug)]
pub struct Writer<'a> {
    s: &'a Studied,
    destructors: Destructors,
    types: types::Types,
}

impl<'a> Writer<'a> {
    pub fn new(s: &'a Studied) -> Self {
        let destructors = Destructors::of(s);
        let types = whole_types(s, &destructors);
        Self { s, destructors, types }
    }

    /// `objects` when objects with destructors are to be written as such, and not as the calls that
    /// make and end them.
    pub fn write(&self, entries: &[u32], forms: u32, objects: bool) -> Vec<(u32, String)> {
        in_parallel(entries, |e, l| {
            let mut x = source(self.s, e, l, &self.destructors, Choices { forms, ..CHOICES }, objects)?;
            handed::apply(&mut x, &self.types.handed);
            Some((e, print::print(&self.s.program, &self.types, &x)))
        })
    }
}

/// The program's structures, with the classes of its objects.
pub fn whole_types(s: &Studied, destructors: &Destructors) -> types::Types {
    let mut types = types_of(s, destructors);
    if s.program.visual && !s.program.object {
        types.made = made_of(s, destructors, &types);
    }
    types
}

/// The classes of the program's objects, as its functions make and end them.
pub fn made_of(s: &Studied, destructors: &Destructors, types: &types::Types) -> print::made::Made {
    let sources = in_parallel(&s.list, |e, l| {
        let mut x = source(s, e, l, destructors, CHOICES, true)?;
        handed::apply(&mut x, &types.handed);
        Some(x)
    });
    print::made::Made::of(&s.program, types, &sources, &language::VISUAL)
}

/// The program's structures, from the first draft of every function.
pub fn types_of(s: &Studied, destructors: &Destructors) -> types::Types {
    let mut all = in_parallel(&s.list, |e, l| source(s, e, l, destructors, Choices { table: false, ..CHOICES }, false));
    all.sort_by_key(|s| s.entry);
    let seen = if s.program.visual && !s.program.object {
        // With its objects, each function says how big they are and what's in them.
        let whole = in_parallel(&s.list, |e, l| source(s, e, l, destructors, CHOICES, true));
        types::Objects::of(&s.program, &all, &whole)
    } else {
        types::Objects::default()
    };
    let mut out = types::Types::with(&s.program, &all, &seen);
    if s.program.visual {
        out.bools = types::bools(&all, &s.shapes.bytes);
        out.fractions = types::fractions(&all);
        if !s.program.object {
            out.handed = handed::all(&all);
        }
    }
    out
}

impl Studied {
    /// Learn from the whole program how big its objects with destructors are, for each function that
    /// shows only the start of one: what it does to the rest is then done to that object too.
    pub fn know_objects(&mut self) {
        if !self.program.visual || self.program.object {
            return;
        }
        let types = types_of(self, &Destructors::of(self));
        // Every object there is, by function and place, and the room there is for it.
        let mut all: BTreeMap<u32, Vec<(u32, i32, i32)>> = BTreeMap::new();
        for e in &self.list {
            let (Some(f), Some(shape)) = (self.program.functions.get(e), self.shapes.shapes.get(e)) else { continue };
            let Some(g) = Guard::read(&self.program, f, shape) else { continue };
            let here: BTreeSet<(i32, u32)> = g
                .states
                .iter()
                .filter_map(|s| match s.1 {
                    Some(Act::Destroy(Place::Stack(k), by)) if k < g.state - 8 => Some((k, by)),
                    _ => None,
                })
                .collect();
            for (k, by) in &here {
                let next = here.iter().map(|x| x.0).find(|x| x > k).unwrap_or(g.state - 8);
                all.entry(*by).or_default().push((*e, *k, next.min(g.state - 8) - k));
            }
        }
        for (by, places) in all {
            let size = types.size_of(by).min(places.iter().map(|p| p.2).min().unwrap_or(0));
            for (e, k, _) in places.iter().filter(|_| size >= 4 && size % 4 == 0) {
                let n = self.shapes.rooms.entry(*e).or_default().entry(*k).or_default();
                *n = size.max(*n);
            }
        }
    }
}

/// SLEIGH is set up once for each stretch of work: it can't be shared.
fn in_parallel<T: Send>(entries: &[u32], f: impl Fn(u32, &pcode::Lifter) -> Option<T> + Sync) -> Vec<T> {
    let Some(x86) = pcode::processor("x86") else { return Vec::new() };
    let f = &f;
    entries
        .par_chunks(entries.len().div_ceil(64).max(1))
        .flat_map_iter(|c| {
            let lifter = pcode::Lifter::new(x86).ok();
            c.iter().filter_map(move |e| f(*e, lifter.as_ref()?)).collect::<Vec<_>>()
        })
        .collect()
}

/// The program's destructors that are small enough for its compiler to have put them inline.
#[derive(Debug, Default)]
pub struct Destructors {
    /// What makes arrays of objects.
    makers: BTreeSet<u32>,
    linked: BTreeMap<u32, ssa::Ssa>,
    source: BTreeMap<u32, Arc<tree::Source>>,
    /// The same, when what they stored and loaded is remembered.
    kept: BTreeMap<u32, Arc<tree::Source>>,
}

impl Destructors {
    /// How much of its object one looks at.
    fn size(&self, by: u32) -> i64 {
        let mut far = 0;
        if let Some(s) = self.source.get(&by) {
            tree::each_expr(&s.body, &mut |e| {
                if let tree::Expr::Bin(tree::Bin::Add, x, n) = e
                    && let (tree::Expr::This, tree::Expr::Num(n, _)) = (&**x, &**n)
                {
                    far = far.max(*n);
                }
            });
        }
        far + 4
    }

    pub fn of(s: &Studied) -> Self {
        let mut all = BTreeSet::new();
        // Those some function has without calling them were where it could see them.
        let mut inline = BTreeSet::new();
        let mut makers = BTreeSet::new();
        for e in &s.list {
            let (Some(f), Some(shape)) = (s.program.functions.get(e), s.shapes.shapes.get(e)) else { continue };
            let Some(g) = Guard::read(&s.program, f, shape) else { continue };
            many::makers(&g, &s.program.instructions(f), &mut makers);
            let calls: BTreeSet<u32> =
                s.program.instructions(f).iter().filter(|i| i.is_call_near() || i.is_jmp_near() || i.is_jmp_short()).map(|i| i.near_branch32()).collect();
            for (_, a) in &g.states {
                if let Some(Act::Destroy(_, by)) = a {
                    all.insert(*by);
                    if !calls.contains(by) {
                        inline.insert(*by);
                    }
                }
            }
        }
        let list: Vec<u32> = all.into_iter().collect();
        let made = in_parallel(&list, |e, l| {
            let f = s.program.functions.get(&e)?;
            let shape = s.shapes.shapes.get(&e)?;
            if Guard::read(&s.program, f, shape).is_some() || s.program.instructions(f).len() > 60 {
                return None;
            }
            let mut linked = ssa::build(&s.program, f, &s.shapes, l, None)?;
            let source = written(s, &linked, Choices { gives: Some(false), ..CHOICES }, None);
            // What it leaves in registers is nobody's.
            linked.forget_results();
            Some((e, linked, Arc::new(source)))
        });
        let mut out = Self { makers, ..Self::default() };
        for (e, linked, source) in made {
            if inline.contains(&e) && source.params.is_empty() {
                out.kept.insert(e, Arc::new(scope::kept(&source)));
                out.source.insert(e, source);
            }
            out.linked.insert(e, linked);
        }
        out
    }
}

use raise::Choices;

const CHOICES: Choices = Choices {
    gives: None,
    repeat: false,
    pointers: true,
    structures: true,
    object: true,
    table: true,
    before: false,
    forms: 0,
    habits: language::PLAIN.habits,
};

const LEAKS: &str = "memory given back when a constructor fails";

/// Write each `new` as one, where a state gives its memory back.
fn news(out: &mut tree::Source, guard: &Guard, entered: &BTreeSet<i32>, left: &mut Vec<(usize, &'static str)>, visual: bool) {
    let frees: Vec<usize> =
        guard.states.iter().enumerate().filter(|(k, s)| matches!(s.1, Some(Act::Free(_))) && entered.contains(&(*k as i32))).map(|k| k.0).collect();
    if frees.is_empty() {
        return;
    }
    if visual {
        let mut body = std::mem::take(&mut out.body);
        if out.gives.is_some() && scope::nothing_back(&mut body, out) {
            out.gives = None;
            scope::no_result(&mut body);
        }
        scope::one_way(&mut body);
        out.body = body;
    }
    if scope::allocations(&mut out.body, &tested) >= frees.len() {
        left.retain(|l| l.1 != LEAKS);
    }
}

/// The variable tested, whatever type it's tested as.
fn tested(e: &tree::Expr) -> Option<tree::Var> {
    match e {
        tree::Expr::Var(v) => Some(*v),
        tree::Expr::Cast(_, x) => {
            if let tree::Expr::Var(v) = &**x {
                Some(*v)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A function that never says which objects it has, as nothing in it throws: the compiler only
/// took out what did after it had made ready for that. The parts a constructor has are still
/// known from its clean-ups.
fn idle(out: &mut tree::Source, guard: &Guard, destructors: &Destructors) {
    out.idle = true;
    let mut parts: BTreeMap<i32, (usize, u32)> = BTreeMap::new();
    let mut held = BTreeSet::new();
    for (k, s) in guard.states.iter().enumerate() {
        let Some(Act::Destroy(guard::Place::Held(place, off), by)) = s.1 else { continue };
        held.insert(place);
        if off < 0 || off % 4 != 0 || parts.insert(off, (k, by)).is_some() {
            return;
        }
    }
    if held.len() == 1 && guard.arrays.is_empty() && !out.object && out.member {
        let mut found: Vec<(usize, i64, i64)> = parts.iter().map(|(off, (k, by))| (*k, i64::from(*off), destructors.size(*by))).collect();
        for i in 1..found.len() {
            found[i - 1].2 = found[i - 1].2.min(found[i].1 - found[i - 1].1);
        }
        // A class it's built on goes up to its first part.
        if let [a, b, ..] = &mut found[..] {
            a.2 = if a.1 == 0 { b.1 } else { a.2 };
        }
        let mut x = out.clone();
        x.things.extend(parts.iter().map(|(off, (k, by))| (*k, tree::Thing { at: tree::Where::Member(*off), by: *by, code: None, inline: false, many: None })));
        let new = guard.states.len();
        if let Some(more) = unnoted::note(&mut x, &found, new) {
            for (k, off) in more.into_iter().enumerate() {
                x.things.insert(new + k, tree::Thing { at: tree::Where::Member(off as i32), by: 0, code: None, inline: false, many: None });
            }
            if scope::scopes(&mut x, true).is_ok() {
                *out = x;
                return;
            }
        }
    }
    if held.len() != 1 || out.object || !out.member || !scope::constructs(out) {
        return;
    }
    out.things.extend(parts.into_iter().map(|(off, (k, by))| (k, tree::Thing { at: tree::Where::Member(off), by, code: None, inline: false, many: None })));
    out.whole = tree::Whole::Constructor(Vec::new());
    let before = out.clone();
    if !many::idle(out, guard, &destructors.makers) {
        *out = before;
        out.things.clear();
        out.whole = tree::Whole::Plain;
    }
}

/// An object made where a pointer says, if there is anything there: `new (p) T`.
fn placed(out: &mut tree::Source, guard: &Guard) {
    let states: Vec<usize> = guard.states.iter().enumerate().filter(|(_, s)| s.1 == Some(Act::Placed)).map(|k| k.0).collect();
    let mut body = std::mem::take(&mut out.body);
    for k in states {
        if let Some((v, by)) = scope::placement(&mut body, k) {
            out.things.insert(k, tree::Thing { at: tree::Where::Placed(v), by, code: None, inline: false, many: None });
            out.left.retain(|l| l.0 != k);
        }
    }
    out.body = body;
}

fn written(s: &Studied, linked: &ssa::Ssa, choices: Choices, guard: Option<&Guard>) -> tree::Source {
    let raised = raise::raise(linked, &s.program, &s.shapes, choices, guard);
    let mut source = raised.source.clone();
    source.body = structure::structure(&s.program, &raised);
    // Its last call is given its own arguments as they came.
    let last = match source.body.last() {
        Some(tree::Stmt::Do(tree::Expr::Call(c)) | tree::Stmt::Return(Some(tree::Expr::Call(c)))) => Some(c),
        Some(tree::Stmt::Return(None)) => match source.body.iter().nth_back(1) {
            Some(tree::Stmt::Do(tree::Expr::Call(c))) => Some(c),
            _ => None,
        },
        _ => None,
    };
    let own: Vec<tree::Expr> = source.params.iter().filter_map(|p| p.1).map(tree::Expr::Var).collect();
    let whole = own.len() == source.params.len() && last.is_some_and(|c| c.args.ends_with(&own));
    if s.program.visual && !s.program.object {
        phrases::all(&mut source, &linked.code);
    }
    source.gathered = whole && s.shapes.gathered.contains(&source.entry);
    shape_up(&mut source, &linked.code, s.program.visual);
    if s.program.kept {
        frame::settle(&mut source);
    } else if s.program.object {
        frame::own_rooms(&mut source, &s.shapes.reads);
        frame::changes(&mut source.body);
        frame::one_compare(&mut source.body);
        frame::one_end(&mut source.body);
    } else if s.program.visual {
        frame::own_rooms(&mut source, &s.shapes.reads);
    }
    source
}

/// What works on whole numbers has whole numbers: a place that holds a fraction elsewhere is read
/// as its bits here, and a constant that would be a fraction next to nothing is a whole number.
fn as_whole(e: &mut tree::Expr, vars: &[tree::Slot]) {
    use tree::{Bin, Expr, INT, Ty};
    let Expr::Bin(o, a, b) = e else { return };
    let sums = matches!(o, Bin::Add | Bin::Sub | Bin::Mul);
    let odd = |x: &Expr| match x {
        Expr::Real(v, 4) => *v != 0.0 && v.abs() < f64::from(f32::MIN_POSITIVE),
        Expr::Num(v, Ty::Int(4, _)) => sums && *v != 0,
        _ => false,
    };
    if !matches!(o, Bin::And | Bin::Or | Bin::Xor | Bin::Shl | Bin::Shr | Bin::Rem) && !odd(a) && !odd(b) {
        return;
    }
    for x in [a, b] {
        if x.ty(vars) != Ty::Float(4) {
            continue;
        }
        match &mut **x {
            Expr::Real(v, _) => **x = Expr::num(i64::from((*v as f32).to_bits() as i32)),
            Expr::Var(v) => **x = Expr::At(INT, Box::new(Expr::Local(*v, 0))),
            Expr::At(t, _) => *t = INT,
            Expr::Call(c) => c.gives = INT,
            _ => {}
        }
    }
}

/// Changes to the tree that every function gets.
fn shape_up(source: &mut tree::Source, code: &[iced_x86::Instruction], visual: bool) {
    let mut uses: HashMap<tree::Var, u32> = HashMap::new();
    tree::each_expr(&source.body, &mut |e| {
        if let tree::Expr::Var(v) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let gives = source.gives.is_some();
    let mut body = std::mem::take(&mut source.body);
    tree::each_body_mut(&mut body, &mut |b| raise::join_copies(b, &uses, code, visual.then_some(gives)));
    tries::part(&mut body);
    let copied = raise::copied_stores(code);
    if !copied.is_empty() {
        raise::assign_inside(&mut body, |at| copied.contains(&at));
    }
    // One that never says what it gives back gives nothing: what's in the register is left over.
    let mut says = false;
    tree::each_stmt(&body, &mut |s| says |= matches!(s, tree::Stmt::Return(Some(_)) | tree::Stmt::Give(_)));
    if !says && !source.object {
        source.gives = None;
    }
    source.body = body;
}

/// `x * 0.1 * 3.0` is `x * 0.3` to a compiler, rounded once, and `x * 0.1 * y` is `x * y * 0.1`;
/// `3.0 * (x * 0.1)` is what it says.
fn twice(e: &mut tree::Expr) {
    use tree::{Bin, Expr};
    if let Expr::Bin(Bin::Mul, a, b) = e
        && matches!(&**a, Expr::Bin(Bin::Mul | Bin::Div, x, y) if matches!(**x, Expr::Real(..)) || matches!(**y, Expr::Real(..)))
    {
        std::mem::swap(a, b);
    }
}

/// A function's source, read one way; `objects` when its objects with destructors are to be
/// written as such.
fn source(s: &Studied, entry: u32, lifter: &pcode::Lifter, destructors: &Destructors, choices: Choices, objects: bool) -> Option<tree::Source> {
    let mut out = plain_source(s, entry, lifter, destructors, choices, objects)?;
    let deep = s.program.visual && !s.program.object;
    let before = if deep { Some(out.clone()) } else { None };
    let crossed = passed::group(&mut out, deep);
    if let Some(before) = before
        && !crossed.is_empty()
        && !scope::chained(&mut out, &crossed)
    {
        out = before;
        passed::group(&mut out, false);
    }
    // Now that what's passed by value to a constructor is one thing.
    if deep && out.left.iter().any(|l| l.1 == LEAKS) {
        let mut body = std::mem::take(&mut out.body);
        if out.gives.is_some() && scope::nothing_back(&mut body, &out) {
            out.gives = None;
            scope::no_result(&mut body);
        }
        scope::one_way(&mut body);
        out.body = body;
    }
    if deep && out.left.iter().any(|l| l.1 == LEAKS) && scope::allocations(&mut out.body, &tested) > 0 {
        let more = out.left.iter().filter(|l| l.1 == LEAKS).count();
        if more == 1 {
            out.left.retain(|l| l.1 != LEAKS);
        }
    }
    for v in std::mem::take(&mut out.mirrored) {
        mirror::place(&mut out, v);
    }
    if choices.table {
        scope::table(&mut out, |t| !types::slots(&s.program, t).is_empty());
        if deep && !out.idle {
            scope::whole_parts(&mut out);
        }
        let below = |t: &tree::Thing| t.at == tree::Where::Member(0);
        if deep && let tree::Whole::Constructor(made) = &mut out.whole {
            for (k, make) in made {
                if out.things.get(k).is_some_and(|t| t.many.is_none() && !(out.table.is_some() && below(t)))
                    && let Some(i) = unnoted::inner(make, |t| !types::slots(&s.program, t).is_empty())
                {
                    out.inner.insert(*k, i);
                }
            }
        }
    }
    if deep {
        nested::arguments(&mut out);
    }
    let vars = out.vars.clone();
    if s.program.visual {
        tree::each_expr_mut(&mut out.body, &mut twice);
        members::put_back(&mut out.body, &|v| vars[v].ty == tree::Ty::Float(4));
    }
    tree::each_expr_mut(&mut out.body, &mut |e| as_whole(e, &vars));
    if deep {
        checked::only_this(&mut out);
        checked::reads(&mut out, choices.forms & raise::ACCESSORS != 0);
    }
    Some(out)
}

fn plain_source(s: &Studied, entry: u32, lifter: &pcode::Lifter, destructors: &Destructors, choices: Choices, objects: bool) -> Option<tree::Source> {
    let f = s.program.functions.get(&entry)?;
    let guard = s.shapes.shapes.get(&entry).and_then(|h| Guard::read(&s.program, f, h));
    let linked = ssa::build(&s.program, f, &s.shapes, lifter, guard.as_ref())?;
    let Some(guard) = guard else { return Some(written(s, &linked, choices, None)) };
    // What it leaves in registers for nobody would keep a destructor's values alive.
    let mut linked = linked;
    let proto = s.shapes.protos.get(&entry).cloned().unwrap_or_default();
    let gives = raise::returned(&mut linked, &proto, choices);
    let choices = Choices { gives: Some(gives.is_some()), ..choices };
    let mut guard = guard;
    if s.program.visual && !s.program.object {
        guard.merge(&mut linked);
    }
    // Objects that turn out not to be understood are left as the plain code they are.
    let mut skip: BTreeSet<usize> = guard
        .states
        .iter()
        .enumerate()
        .filter(|(_, (_, a))| match a {
            Some(Act::Destroy(place @ Place::Held(..), _)) => guard::part_of_this(&linked, *place).is_none(),
            Some(Act::Destroy(..)) => false,
            _ => true,
        })
        .map(|k| k.0)
        .collect();
    // The compiler keeps states for what it then found can't be there.
    let entered: BTreeSet<i32> = linked
        .blocks
        .iter()
        .flat_map(|b| &b.effects)
        .filter_map(|e| if let ssa::Kind::State(n) = linked.node(*e).kind { Some(n) } else { None })
        .flat_map(|n| guard.chain(n))
        .collect();
    skip.extend((0..guard.states.len()).filter(|k| !entered.contains(&(*k as i32))));
    if s.program.visual && !s.program.object && objects {
        guard.unnoted(&mut linked, &destructors.linked);
    }
    let mut left: Vec<(usize, &'static str)> = skip
        .iter()
        .filter(|k| guard.states[**k].1.is_some_and(|a| !matches!(a, Act::Flag(_))) && entered.contains(&(**k as i32)))
        .map(|k| {
            (
                *k,
                match guard.states[*k].1 {
                    Some(Act::Free(_)) => LEAKS,
                    Some(Act::Destroy(..)) => "part of something else than this",
                    _ => "a clean-up of another kind",
                },
            )
        })
        .collect();
    let copied = !raise::copied_stores(&linked.code).is_empty();
    let linked_calls: Vec<u32> = linked.code.iter().filter(|i| i.is_call_near() || i.is_jmp_near()).map(iced_x86::Instruction::near_branch32).collect();
    skip.extend((0..guard.states.len()).filter(|k| guard.same[*k] != *k));
    while objects && skip.range(..guard.states.len()).count() < guard.states.len() {
        let mut x = linked.clone();
        let mut kept = BTreeSet::new();
        let bad = guard::resolve(&mut x, &guard, &destructors.linked, &skip, &mut kept);
        if !bad.is_empty() {
            skip.extend(bad.keys());
            left.extend(bad);
            continue;
        }
        let mut out = written(s, &x, choices, Some(&guard));
        // One that isn't an object of its own here ends by what the code does.
        let lost = |k: &usize| matches!(guard.states[*k].1, Some(Act::Destroy(Place::Stack(_), _))) && !out.things.contains_key(k);
        let lost: Vec<usize> = (0..guard.states.len()).filter(|k| !skip.contains(k) && entered.contains(&(*k as i32)) && lost(k)).collect();
        if s.program.visual && !s.program.object && !lost.is_empty() {
            left.extend(lost.iter().map(|k| (*k, "it's in another object")));
            skip.extend(lost);
            continue;
        }
        news(&mut out, &guard, &entered, &mut left, s.program.visual && !s.program.object);
        out.things.retain(|k, _| !skip.contains(k));
        many::parts(&mut out, &guard, &destructors.makers, &skip, |t| choices.table && !types::slots(&s.program, t).is_empty());
        // One that's called for every object there is here wasn't where this function could see it.
        let calls = |by: u32| linked_calls.iter().filter(|c| **c == by).count();
        let called: BTreeSet<u32> = out
            .things
            .values()
            .map(|t| t.by)
            .filter(|by| {
                calls(*by)
                    >= guard.states.iter().enumerate().filter(|s| guard.same[s.0] == s.0 && matches!(s.1.1, Some(Act::Destroy(_, b)) if b == *by)).count()
            })
            .collect();
        for (k, t) in out.things.iter_mut().filter(|t| t.1.many.is_none()) {
            let written = if kept.contains(k) { &destructors.kept } else { &destructors.source };
            t.code = written.get(&t.by).filter(|_| !s.program.visual || !called.contains(&t.by)).cloned();
            if let Some(&[size, count, one]) = guard.arrays.get(k) {
                let who = tree::Who::At { at: t.by, member: false, fast: false, stdcall: true };
                let args = vec![tree::Expr::This, tree::Expr::num(i64::from(size)), tree::Expr::num(i64::from(count)), tree::Expr::Func(one)];
                let call = tree::Call { who, args, gives: tree::Ty::Void, varargs: false, returns: true, addr: 0 };
                let body = vec![tree::Stmt::Do(tree::Expr::Call(Box::new(call)))];
                t.code = Some(Arc::new(tree::Source { entry: t.by, member: true, body, ..tree::Source::default() }));
                continue;
            }
            // The way it was written shows here, where the compiler put it into something else.
            if let Some(d) = t.code.as_mut().filter(|_| copied) {
                raise::assign_inside(&mut Arc::make_mut(d).body, |_| true);
            }
        }
        match scope::scopes(&mut out, s.program.visual && !s.program.object) {
            Ok(()) => {
                out.left = left;
                placed(&mut out, &guard);
                return Some(out);
            }
            Err((k, why)) => {
                left.push((k, why));
                if !skip.insert(k) {
                    break;
                }
            }
        }
    }
    let mut x = linked;
    guard::resolve(&mut x, &guard, &destructors.linked, &(0..guard.states.len()).collect(), &mut BTreeSet::new());
    let mut out = written(s, &x, choices, Some(&guard));
    if objects {
        news(&mut out, &guard, &entered, &mut left, s.program.visual && !s.program.object);
    }
    out.things.clear();
    out.left = left;
    if objects && s.program.visual && !s.program.object && !guard.states.is_empty() && entered.is_empty() {
        idle(&mut out, &guard, destructors);
    }
    if objects {
        placed(&mut out, &guard);
    }
    Some(out)
}

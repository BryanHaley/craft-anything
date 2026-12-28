//! The program's classes, for a compiler whose code doesn't say by itself which functions are
//! methods: 32-bit Visual C++ passes `this` in a register of its own, others as the first argument.
//!
//! What tells: a constructor gives the object its table of methods, a destructor gives it back, a
//! function listed in a table is a method of that table's class, and a constructor that calls
//! another on the same object belongs to a class built on the other's. From there it's followed
//! which class each variable, argument, result and member has, and a function that's always given
//! one as its first argument is its method.
//!
//! What doesn't fit is left as the plain function it can also be written as: a class is only said
//! where the code does.

use crate::program::Program;
use crate::tree::{Bin, Call, Expr, INT, Role, Source, Stmt, Ty, Var, Who, Whole, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// How a table of methods says where each is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Entries {
    /// By its address.
    #[default]
    Whole,
    /// By how far it is from the table's start, in code that can be loaded anywhere (ADS's `/ropi`).
    FromStart,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Class {
    /// Its table, or its constructor when it has none: what it's named by.
    pub at: u32,
    pub table: Option<u32>,
    /// The method in each place of the table; none where a class built on it has to have one.
    pub slots: Vec<Option<u32>>,
    pub parent: Option<usize>,
    /// Bytes an object has, where a constructor asks for them.
    pub size: Option<i32>,
    pub constructors: Vec<u32>,
    pub destructor: Option<u32>,
    /// Nothing makes one by itself: its constructor doesn't ask for memory, or its destructor
    /// doesn't give it back, where the compiler has them do it for every other class.
    pub bare: bool,
    /// Its constructor asks for memory or its destructor gives it back: it leaves nothing to others.
    pub whole: bool,
    /// The source has no destructor for it: one the compiler writes itself doesn't give the object
    /// its table back first.
    pub unwritten: bool,
}

/// What a function is to its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    Constructor,
    Destructor,
    /// The one in this place of the table.
    Virtual(usize),
    Method,
}

/// How a method that classes have in common is declared in all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// Arguments, without the object: what those that look at one take it for, where they agree.
    pub takes: Vec<Option<Ty>>,
    pub gives: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Classes {
    pub list: Vec<Class>,
    /// Each function that's part of a class.
    pub of: BTreeMap<u32, (usize, Is)>,
    pub entries: Entries,
    /// By the first class that has the place, and the place.
    pub shapes: BTreeMap<(usize, usize), Shape>,
    /// What an object asks its memory from, and gives it back to.
    /// How many arguments each constructor takes, once that's known ([`Classes::apply`]).
    pub takes: BTreeMap<u32, usize>,
    pub allocates: BTreeSet<u32>,
    pub frees: BTreeSet<u32>,
    flow: Flow,
}

/// Where a pointer can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Place {
    Var(u32, Var),
    Gives(u32),
    Global(u32),
    /// So far into an object of a class.
    Field(usize, i32),
}

/// The classes an address may be of, and how far into the object it is.
type Kinds = BTreeSet<(usize, i32)>;

/// More kinds than this at one place says nothing.
const MOST: usize = 24;
/// Times the program is gone through at most.
const ROUNDS: usize = 30;
/// Methods in a table at most.
const SLOTS: u32 = 512;

#[derive(Debug, Clone, Default)]
struct Flow {
    held: HashMap<Place, Kinds>,
    wild: BTreeSet<Place>,
    changed: bool,
}

impl Flow {
    fn add(&mut self, p: Place, k: &Kinds) {
        if k.is_empty() || self.wild.contains(&p) {
            return;
        }
        let have = self.held.entry(p).or_default();
        let n = have.len();
        have.extend(k.iter().copied());
        if have.len() > MOST {
            have.clear();
            self.wild.insert(p);
            self.changed = true;
        } else if have.len() != n {
            self.changed = true;
        }
    }

    fn at(&self, p: Place) -> Kinds {
        self.held.get(&p).cloned().unwrap_or_default()
    }
}

/// An expression without casts that change nothing.
fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Cast(t, x) if t.size() == 4 && !t.is_float() => bare(x),
        e => e,
    }
}

/// An address as a place and a distance from it.
fn apart(e: &Expr) -> (&Expr, i32) {
    match bare(e) {
        Expr::Bin(o @ (Bin::Add | Bin::Sub), a, b) if matches!(bare(b), Expr::Num(..)) => {
            let Expr::Num(k, _) = bare(b) else { return (e, 0) };
            let (x, j) = apart(a);
            (x, if *o == Bin::Add { j.wrapping_add(*k as i32) } else { j.wrapping_sub(*k as i32) })
        }
        x => (x, 0),
    }
}

fn is_var(e: &Expr, v: Var) -> bool {
    matches!(bare(e), Expr::Var(w) if *w == v)
}

/// The variable a condition says is nothing, or (`false`) isn't.
fn tested(c: &Expr) -> Option<(Var, bool)> {
    match c {
        Expr::Bin(o @ (Bin::Eq | Bin::Ne), a, z) if matches!(bare(z), Expr::Num(0, _)) => match bare(a) {
            Expr::Var(v) => Some((*v, *o == Bin::Eq)),
            _ => None,
        },
        _ => None,
    }
}

/// What's in memory at an address, when that's a whole word.
fn loaded(e: &Expr) -> Option<&Expr> {
    match bare(e) {
        Expr::At(t, a) if t.size() == 4 && !t.is_float() => Some(a),
        _ => None,
    }
}

/// What each variable that's set once holds.
type Once = HashMap<Var, Expr>;

fn set_once(s: &Source) -> Once {
    let mut out: HashMap<Var, Option<Expr>> = HashMap::new();
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Set(v, e) = x {
            out.entry(*v).and_modify(|o| *o = None).or_insert_with(|| Some(e.clone()));
        }
    });
    let param = |v: &Var| !matches!(s.vars.get(*v).map(|x| &x.role), Some(Role::Local));
    out.into_iter().filter(|(v, _)| !param(v)).filter_map(|(v, e)| Some((v, e?))).collect()
}

/// The place of a call through its object's table, by what is called.
fn through_table(at: &Expr, object: &Expr, once: &Once) -> Option<(u32, Entries)> {
    // The compiler keeps the table, or what it read there, where it's read more than once.
    fn held<'e>(e: &'e Expr, once: &'e Once) -> &'e Expr {
        match bare(e) {
            Expr::Var(v) => once.get(v).map_or(bare(e), bare),
            e => e,
        }
    }
    let of_object = |e: &Expr| {
        loaded(held(e, once)).is_some_and(|a| bare(a) == bare(object) || held(a, once) == held(object, once) && matches!(held(a, once), Expr::Var(_)))
    };
    let place = |e: &Expr| {
        let (table, k) = apart(loaded(held(e, once))?);
        (of_object(table) && k >= 0 && k % 4 == 0).then_some(k as u32)
    };
    if let Some(k) = place(at) {
        return Some((k, Entries::Whole));
    }
    let Expr::Bin(Bin::Add, a, b) = held(at, once) else { return None };
    let one = |x: &Expr, y: &Expr| place(x).filter(|_| of_object(y));
    one(a, b).or_else(|| one(b, a)).map(|k| (k, Entries::FromStart))
}

/// How the program's own tables say where a method is. Where some calls add the table's address, those
/// that don't go through tables something else made, as a system's interfaces in C are.
fn entries_of(sources: &[Source]) -> Entries {
    let mut from_start = false;
    for s in sources {
        let once = set_once(s);
        each_expr(&s.body, &mut |e| {
            if let Expr::Call(c) = e
                && let (Who::Pointer { at, .. }, Some(object)) = (&c.who, c.args.first())
            {
                from_start |= matches!(through_table(at, object, &once), Some((_, Entries::FromStart)));
            }
        });
    }
    if from_start { Entries::FromStart } else { Entries::Whole }
}

/// Write each call through its first argument's table as one.
fn virtual_calls(sources: &mut [Source], entries: Entries) {
    for s in sources {
        let once = set_once(s);
        let mut some = false;
        each_expr_mut(&mut s.body, &mut |e| {
            if let Expr::Call(c) = e
                && let Who::Pointer { at, .. } = &c.who
                && let Some(object) = c.args.first()
                && let Some((k, how)) = through_table(at, object, &once)
                && how == entries
            {
                c.who = Who::Virtual(k);
                some = true;
            }
        });
        // What only the call's place was worked out with is no longer needed.
        while some {
            let mut used: BTreeSet<Var> = BTreeSet::new();
            each_expr(&s.body, &mut |e| {
                if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
                    used.insert(*v);
                }
            });
            some = false;
            crate::tree::each_body_mut(&mut s.body, &mut |b| {
                b.retain(|x| {
                    let gone = matches!(x, Stmt::Set(v, e) if once.contains_key(v) && !used.contains(v) && no_calls(e));
                    some |= gone;
                    !gone
                });
            });
        }
    }
}

fn no_calls(e: &Expr) -> bool {
    let mut ok = true;
    e.each(&mut |x| ok &= !matches!(x, Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..)));
    ok
}

/// `if (!this) this = new; if (this) { … } return this;` as the other way the same is written:
/// `if (!this) { this = new; if (!this) return this; } … return this;`.
fn one_way(s: &mut Source) {
    let Some(Some(this)) = s.params.first().map(|q| q.1) else { return };
    let given = |x: &Stmt| matches!(x, Stmt::Return(Some(e)) if is_var(e, this));
    let [Stmt::If(none, ask, no), Stmt::If(some, body, other), last] = &mut s.body[..] else { return };
    let asks = tested(none) == Some((this, true)) && no.is_empty() && matches!(&ask[..], [Stmt::Set(v, _)] if *v == this);
    if !asks || tested(some) != Some((this, false)) || !other.is_empty() || !given(last) {
        return;
    }
    let nothing = Stmt::If(none.clone(), vec![last.clone()], Vec::new());
    ask.push(nothing);
    let (rest, last) = (std::mem::take(body), last.clone());
    s.body.truncate(1);
    s.body.extend(rest);
    s.body.push(last);
}

/// A constructor that's given no memory asks for it: the statements after that, how many bytes it
/// asks for, and what it asks.
fn asks_for_memory(body: &[Stmt], this: Var) -> Option<(usize, i32, u32)> {
    let Some(Stmt::If(c, yes, no)) = body.first() else { return None };
    if tested(c)? != (this, true) || !no.is_empty() {
        return None;
    }
    let [Stmt::Set(v, e), rest @ ..] = &yes[..] else { return None };
    let Expr::Call(call) = bare(e) else { return None };
    // What gives memory may be outside, where nothing says it takes only the size.
    let (Who::At { at, .. }, [size, ..]) = (&call.who, &call.args[..]) else { return None };
    let Expr::Num(size, _) = bare(size) else { return None };
    // Nothing there: nothing is made.
    let nothing =
        matches!(rest, [Stmt::If(c, gone, none)] if none.is_empty() && tested(c) == Some((this, true)) && matches!(gone.last(), Some(Stmt::Return(_))));
    // An object is whole words.
    (*v == this && nothing && (1..0x100_0000).contains(size) && size % 4 == 0).then_some((1, *size as i32, *at))
}

fn uses(body: &[Stmt], v: Var) -> bool {
    let mut found = sets(body, v);
    each_expr(body, &mut |e| found |= matches!(e, Expr::Var(w) if *w == v));
    found
}

/// Whether a function never says what it gives: the object, left where it came in, if anything.
fn says_nothing(body: &[Stmt], this: Var) -> bool {
    let mut ok = !sets(body, this);
    each_stmt(body, &mut |s| ok &= !matches!(s, Stmt::Return(Some(_))));
    ok
}

/// Whether all it gives back is the object, and it isn't put somewhere else on the way.
fn gives_object(body: &[Stmt], this: Var) -> bool {
    let (mut ok, mut some) = (true, false);
    each_stmt(body, &mut |s| match s {
        Stmt::Return(Some(e)) if is_var(e, this) => some = true,
        Stmt::Return(_) => ok = false,
        Stmt::Set(v, _) if *v == this => ok = false,
        _ => {}
    });
    each_expr(body, &mut |e| ok &= !matches!(e, Expr::Local(v, _) | Expr::Stepped(v, _) if *v == this));
    ok && some
}

fn sets(body: &[Stmt], v: Var) -> bool {
    let mut found = false;
    each_stmt(body, &mut |s| found |= matches!(s, Stmt::Set(w, _) if *w == v));
    each_expr(body, &mut |e| found |= matches!(e, Expr::Local(w, _) | Expr::Stepped(w, _) if *w == v));
    found
}

/// The table a statement gives the object.
fn gives_table(s: &Stmt, this: Var) -> Option<u32> {
    match s {
        Stmt::Store(t, a, e, _) if t.size() == 4 && is_var(a, this) => match bare(e) {
            Expr::Global(t) => Some(*t),
            _ => None,
        },
        _ => None,
    }
}

/// The function a statement calls on the object, before anything else of its arguments.
fn calls_on(s: &Stmt, this: Var) -> Option<&Call> {
    let e = match s {
        Stmt::Do(e) | Stmt::Set(_, e) | Stmt::Return(Some(e)) => e,
        _ => return None,
    };
    match bare(e) {
        Expr::Call(c) if matches!(c.who, Who::At { member: false, .. }) && c.args.first().is_some_and(|a| is_var(a, this)) => Some(c),
        _ => None,
    }
}

fn at_of(c: &Call) -> Option<u32> {
    if let Who::At { at, .. } = c.who { Some(at) } else { None }
}

/// How a destructor ends: the one it's built on, called with nothing to free, and the memory given
/// back when it's told to. Where that starts, and what each is.
struct Ending {
    from: usize,
    base: Option<u32>,
    frees: Option<u32>,
}

fn ending(body: &[Stmt], this: Var, flag: Option<Var>) -> Option<Ending> {
    let mut end = body.len();
    let mut result = None;
    if let Some(Stmt::Return(e)) = body.last() {
        result = e.as_ref().map(bare);
        end -= 1;
        // `return base(this, 0);`
        if let Some(c) = calls_on(&body[end], this)
            && let [_, zero] = &c.args[..]
            && matches!(bare(zero), Expr::Num(0, _))
        {
            return Some(Ending { from: end, base: at_of(c), frees: None });
        }
    }
    let mut frees = None;
    if let (Some(flag), Some(Stmt::If(c, yes, no))) = (flag, end.checked_sub(1).and_then(|k| body.get(k)))
        && tested(c) == Some((flag, false))
        && no.is_empty()
        && let [only] | [only, Stmt::Return(None)] = &yes[..]
        && let Some(c) = calls_on(only, this)
        && c.args.len() == 1
    {
        frees = at_of(c);
        end -= 1;
    }
    let mut base = None;
    if let Some(s) = end.checked_sub(1).and_then(|k| body.get(k))
        && let Some(c) = calls_on(s, this)
        && let [_, zero] = &c.args[..]
        && matches!(bare(zero), Expr::Num(0, _))
        && match s {
            Stmt::Set(v, _) => result.is_none_or(|r| is_var(r, *v)),
            _ => true,
        }
    {
        base = at_of(c);
        end -= 1;
    } else if result.is_some_and(|r| !is_var(r, this)) {
        return None;
    }
    (base.is_some() || frees.is_some()).then_some(Ending { from: end, base, frees })
}

struct Finder<'a> {
    p: &'a Program,
    /// What's outside the program, by name.
    outside: &'a BTreeMap<u32, String>,
    entries: Entries,
    /// What stands in tables for methods that are left to others, where it has no name.
    pure: BTreeSet<u32>,
}

/// Places in tables that one outside function has from which it's what stands for no method.
const PURE: usize = 3;

impl Finder<'_> {
    fn entry(&self, table: u32, k: u32) -> Option<u32> {
        let w = self.p.image.u32(table.wrapping_add(4 * k))?;
        Some(if self.entries == Entries::FromStart { table.wrapping_add(w) } else { w })
    }

    fn is_own(&self, a: u32) -> bool {
        self.p.functions.contains_key(&a) || self.p.open.contains(&a)
    }

    /// One function nobody wrote that's in several places of the tables is there for no method.
    fn find_pure(&mut self, starts: &BTreeSet<u32>) {
        let mut places: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for t in starts {
            for k in 0..SLOTS {
                if k > 0 && starts.contains(&t.wrapping_add(4 * k)) {
                    break;
                }
                match self.entry(*t, k) {
                    Some(a) if self.is_own(a) => {}
                    // The first is a destructor or a method, or this is no table.
                    Some(a) if k > 0 && self.p.image.is_code(a & !1) => _ = places.entry(a).or_default().insert(k),
                    _ => break,
                }
            }
        }
        self.pure = places.into_iter().filter(|p| p.1.len() >= PURE).map(|p| p.0).collect();
    }

    /// A table's methods, up to where another starts.
    fn table(&self, at: u32, starts: &BTreeSet<u32>) -> Vec<Option<u32>> {
        let pure = |a: u32| {
            let name = self.outside.get(&a).or_else(|| self.outside.get(&(a & !1)));
            name.is_some_and(|n| ["pvfn", "pure_virtual", "purecall", "pure_error"].iter().any(|p| n.contains(p)))
        };
        let mut out = Vec::new();
        for k in 0..SLOTS {
            let place = at.wrapping_add(4 * k);
            if k > 0 && starts.contains(&place) {
                break;
            }
            let Some(to) = self.entry(at, k) else { break };
            if self.pure.contains(&to) || pure(to) {
                out.push(None);
            } else if self.is_own(to) {
                out.push(Some(to));
            } else {
                break;
            }
        }
        out
    }
}

/// The classes of a program, by the first draft of every function; none when nothing says it has any.
/// Calls through tables are written as such in the sources.
pub fn find(p: &Program, outside: &BTreeMap<u32, String>, sources: &mut [Source]) -> Option<Classes> {
    sources.iter_mut().for_each(one_way);
    let entries = entries_of(sources);
    virtual_calls(sources, entries);
    let this = |s: &Source| if s.member || s.object { None } else { s.params.first().and_then(|q| q.1) };
    // What's put at an object's start and looks like a table is one.
    let mut starts: BTreeSet<u32> = BTreeSet::new();
    for s in sources.iter() {
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Store(t, a, e, _) = x
                && t.size() == 4
                && let (Expr::Global(g), (Expr::Var(_), 0)) = (bare(e), apart(a))
            {
                starts.insert(*g);
            }
        });
    }
    let mut finder = Finder { p, outside, entries, pure: BTreeSet::new() };
    finder.find_pure(&starts);
    let tables: BTreeMap<u32, Vec<Option<u32>>> = starts.iter().map(|t| (*t, finder.table(*t, &starts))).filter(|t| !t.1.is_empty()).collect();
    if tables.is_empty() {
        return None;
    }
    let in_tables: BTreeSet<u32> = tables.values().flatten().flatten().copied().collect();
    let mut out = Classes { entries, ..Classes::default() };
    let mut by_table: BTreeMap<u32, usize> = BTreeMap::new();
    for (t, slots) in tables {
        by_table.insert(t, out.list.len());
        out.list.push(Class { at: t, table: Some(t), slots, ..Class::default() });
    }
    // Constructors, and what each calls on the object before it has its own table.
    let mut bases: Vec<(usize, u32)> = Vec::new();
    let mut destroys: Vec<(u32, usize, Ending)> = Vec::new();
    for s in sources.iter() {
        let Some(v) = this(s) else { continue };
        let asked = asks_for_memory(&s.body, v);
        let body = &s.body[asked.map_or(0, |a| a.0)..];
        let table = body.iter().enumerate().filter_map(|(k, x)| Some((k, *by_table.get(&gives_table(x, v)?)?))).next_back();
        // One nothing makes by itself is only called by those built on it, which know their object.
        let quiet = table.is_some() && !in_tables.contains(&s.entry) && says_nothing(body, v);
        if (gives_object(body, v) || quiet) && (asked.is_some() || table.is_some()) {
            let class = table.map_or_else(
                || {
                    out.list.push(Class { at: s.entry, ..Class::default() });
                    out.list.len() - 1
                },
                |t| t.1,
            );
            out.list[class].whole |= asked.is_some();
            if let Some((_, size, from)) = asked {
                out.list[class].size = Some(size);
                out.allocates.insert(from);
            }
            // One constructor that asks is enough to say an object of its own can be made.
            out.list[class].bare = asked.is_none() && (out.list[class].constructors.is_empty() || out.list[class].bare);
            out.list[class].constructors.push(s.entry);
            out.of.insert(s.entry, (class, Is::Constructor));
            let before = &body[..table.map_or(body.len(), |t| t.0)];
            bases.extend(before.iter().find_map(|x| calls_on(x, v)).and_then(at_of).map(|b| (class, b)));
            continue;
        }
        let first = body.iter().position(|x| !matches!(x, Stmt::Set(..))).and_then(|k| Some((k, *by_table.get(&gives_table(&body[k], v)?)?)));
        if let Some((_, class)) = first
            && s.params.len() == 2
            && !sets(body, v)
            && let Some(e) = ending(body, v, s.params[1].1)
        {
            destroys.push((s.entry, class, e));
        }
    }
    // What gives memory back does it for every class.
    let mut frees: BTreeMap<u32, usize> = BTreeMap::new();
    for f in destroys.iter().filter_map(|d| d.2.frees) {
        *frees.entry(f).or_default() += 1;
    }
    if let Some((f, _)) = frees.iter().max_by_key(|f| *f.1) {
        out.frees.insert(*f);
    }
    for (entry, class, e) in &destroys {
        if e.frees.is_none_or(|f| out.frees.contains(&f)) && out.list[*class].destructor.is_none() {
            out.list[*class].destructor = Some(*entry);
            out.of.insert(*entry, (*class, Is::Destructor));
        }
    }
    // A destructor is where other classes have theirs: one that has little to do says less.
    let places: BTreeSet<usize> = out.list.iter().filter_map(|c| c.slots.iter().position(|f| f.is_some() && *f == c.destructor)).collect();
    {
        for s in sources.iter().filter(|s| s.params.len() <= 2) {
            let Some(v) = this(s) else { continue };
            let class = out.list.iter().position(|c| c.destructor.is_none() && places.iter().any(|k| c.slots.get(*k) == Some(&Some(s.entry))));
            let (Some(class), false, false) = (class, out.of.contains_key(&s.entry), sets(&s.body, v)) else { continue };
            let e = ending(&s.body, v, s.params.get(1).and_then(|q| q.1));
            let own = s.body.iter().find(|x| !matches!(x, Stmt::Set(..))).and_then(|x| gives_table(x, v)).is_some_and(|t| Some(t) == out.list[class].table);
            // What it seems to give is what the last call left.
            let flagged = s.params.get(1).and_then(|q| q.1).is_some_and(|f| uses(&s.body, f));
            if e.is_some() || own && !flagged {
                out.list[class].destructor = Some(s.entry);
                out.of.insert(s.entry, (class, Is::Destructor));
                destroys.push((s.entry, class, e.unwrap_or(Ending { from: s.body.len(), base: None, frees: None })));
            }
        }
    }
    for (entry, class, e) in &destroys {
        let stores = sources.iter().find(|s| s.entry == *entry).and_then(|s| Some((s, this(s)?))).is_none_or(|(s, v)| {
            let mut found = false;
            each_stmt(&s.body, &mut |x| found |= gives_table(x, v).is_some());
            found
        });
        // One made by none of its constructors says so here too: it never gives memory back.
        out.list[*class].bare |= e.frees.is_none() && out.list[*class].constructors.is_empty();
        out.list[*class].unwritten = !stores && e.base.is_some() && e.from == 0;
    }
    for (_, class, e) in &destroys {
        out.list[*class].whole |= e.frees.is_some();
    }
    for (entry, class, e) in &destroys {
        if let (Some(b), Some((_, Is::Destructor))) = (e.base, out.of.get(entry)) {
            bases.push((*class, b));
        }
    }
    for (class, b) in bases {
        if let Some((parent, Is::Constructor | Is::Destructor)) = out.of.get(&b).copied()
            && parent != class
            && !out.chain(parent).contains(&class)
            && out.list[class].parent.is_none()
        {
            out.list[class].parent = Some(parent);
        }
    }
    // One that calls another on its object that isn't known for a destructor would lose that call.
    loop {
        let lost: Vec<(u32, usize)> = destroys
            .iter()
            .filter(|(f, _, e)| out.of.contains_key(f) && e.base.is_some_and(|b| !matches!(out.of.get(&b), Some((_, Is::Destructor)))))
            .map(|(f, c, _)| (*f, *c))
            .collect();
        if lost.is_empty() {
            break;
        }
        for (f, c) in lost {
            out.of.remove(&f);
            out.list[c].destructor = None;
            out.list[c].unwritten = false;
        }
    }
    // A compiler that has the caller ask says nothing by it.
    if out.allocates.is_empty() {
        out.list.iter_mut().for_each(|c| c.bare = false);
    }
    out.in_place(sources);
    out.listed();
    out.follow(sources);
    out.methods(sources);
    out.sizes(sources);
    // With those known, a member of a parent is told from one of its own.
    out.follow(sources);
    out.shape(sources);
    Some(out)
}

impl Classes {
    /// Whether this can only be C++. A program in C may give a structure a table of functions too, and
    /// call through it; its compiler adds nothing of its own.
    pub fn certain(&self, outside: &BTreeMap<u32, String>) -> bool {
        const NAMES: &[&str] = &["__nw__", "__dl__", "__pvfn", "_Znw", "_Znaj", "_ZdlPv", "__cxa_pure_virtual", "__pure_virtual", "__builtin_new"];
        let made = self.list.iter().any(|c| c.table.is_some() && !c.constructors.is_empty());
        let named = || outside.values().any(|n| NAMES.iter().any(|m| n.trim_start_matches('_').starts_with(m.trim_start_matches('_'))));
        let ends = || self.list.iter().any(|c| c.parent.is_some() && c.destructor.is_some());
        made && (self.entries == Entries::FromStart || !self.allocates.is_empty() || ends() || named())
    }

    pub fn name(&self, class: usize) -> String {
        format!("Class_{:08x}", self.list[class].at)
    }

    /// A class and those it's built on, itself first.
    pub fn chain(&self, class: usize) -> Vec<usize> {
        let mut out = vec![class];
        while let Some(p) = out.last().and_then(|c| self.list[*c].parent)
            && !out.contains(&p)
        {
            out.push(p);
        }
        out
    }

    pub fn is_a(&self, class: usize, base: usize) -> bool {
        self.chain(class).contains(&base)
    }

    /// The nearest class all of these are.
    fn common(&self, all: impl IntoIterator<Item = usize>) -> Option<usize> {
        let mut all = all.into_iter();
        let mut left = self.chain(all.next()?);
        for c in all {
            let chain = self.chain(c);
            left.retain(|x| chain.contains(x));
        }
        left.first().copied()
    }

    /// The one class an address is the start of.
    fn one(&self, k: &Kinds) -> Option<usize> {
        if k.is_empty() || k.iter().any(|x| x.1 != 0) { None } else { self.common(k.iter().map(|x| x.0)) }
    }

    /// The first class of a chain that has a place in its table.
    pub fn first_with(&self, class: usize, slot: usize) -> usize {
        self.chain(class).into_iter().take_while(|c| self.list[*c].slots.len() > slot).last().unwrap_or(class)
    }

    /// One without a table that's made where there's memory already, on the stack or in another object,
    /// is made by a plain function: nothing says a constructor wasn't called that way, and the compiler
    /// doesn't make the same of a call of one.
    fn in_place(&mut self, sources: &[Source]) {
        let mut found: BTreeSet<u32> = BTreeSet::new();
        for s in sources {
            each_expr(&s.body, &mut |e| {
                if let Expr::Call(c) = e
                    && let (Some(f), Some(a)) = (at_of(c), c.args.first())
                    && matches!(self.of.get(&f), Some((k, Is::Constructor)) if self.list[*k].table.is_none())
                    && !matches!(bare(a), Expr::Num(0, _))
                {
                    found.insert(f);
                }
            });
        }
        for f in found {
            if let Some((c, _)) = self.of.remove(&f) {
                self.list[c].constructors.retain(|x| *x != f);
            }
        }
    }

    /// The methods in the tables: each is of the first class that has it there.
    fn listed(&mut self) {
        let mut at: BTreeMap<u32, BTreeSet<(usize, usize)>> = BTreeMap::new();
        for (c, class) in self.list.iter().enumerate() {
            for (k, f) in class.slots.iter().enumerate() {
                if let Some(f) = f {
                    at.entry(*f).or_default().insert((c, k));
                }
            }
        }
        for (f, places) in at {
            let slots: BTreeSet<usize> = places.iter().map(|p| p.1).collect();
            // One function for several places is one the linker found to be the same.
            if let (1, Some(slot), Some(c)) = (slots.len(), slots.first(), self.common(places.iter().map(|p| p.0)))
                && self.list[c].slots.get(*slot) == Some(&Some(f))
            {
                self.of.entry(f).or_insert((c, Is::Virtual(*slot)));
            }
        }
    }

    /// Whose a place in an object is: the first class of the chain that's big enough to have it.
    fn owner(&self, class: usize, at: i32) -> usize {
        self.chain(class).into_iter().rev().find(|c| self.list[*c].size.is_some_and(|s| at < s)).unwrap_or(class)
    }

    /// Which class each place that holds an address has one of.
    fn follow(&mut self, sources: &[Source]) {
        let mut flow = Flow::default();
        let vars: HashMap<u32, Vec<Option<Var>>> = sources.iter().filter(|s| !s.member).map(|s| (s.entry, s.params.iter().map(|q| q.1).collect())).collect();
        for (f, (c, _)) in &self.of {
            if let Some(Some(v)) = vars.get(f).and_then(|v| v.first()) {
                flow.add(Place::Var(*f, *v), &[(*c, 0)].into());
            }
        }
        let mut below: Vec<Vec<usize>> = vec![Vec::new(); self.list.len()];
        for c in 0..self.list.len() {
            for b in self.chain(c) {
                below[b].push(c);
            }
        }
        for _ in 0..ROUNDS {
            flow.changed = false;
            for s in sources {
                let mut walk = Walk { c: self, s, vars: &vars, below: &below, flow: &mut flow };
                each_stmt(&s.body, &mut |x| match x {
                    Stmt::Set(v, e) => {
                        let mut k = walk.kinds(e);
                        // One that goes on through what it points to is at no one place of it.
                        if matches!(apart(e), (Expr::Var(w), n) if w == v && n != 0) {
                            k.clear();
                        }
                        walk.flow.add(Place::Var(s.entry, *v), &k);
                    }
                    Stmt::Store(t, a, e, _) => {
                        let k = walk.kinds(e);
                        let _ = walk.kinds(a);
                        if t.size() == 4 && !t.is_float() && !k.is_empty() {
                            for p in walk.places(a) {
                                walk.flow.add(p, &k);
                            }
                        }
                    }
                    Stmt::Return(Some(e)) => {
                        let k = walk.kinds(e);
                        walk.flow.add(Place::Gives(s.entry), &k);
                    }
                    Stmt::Do(e) | Stmt::If(e, ..) | Stmt::Loop(_, e, _) | Stmt::Switch(e, _) => {
                        let _ = walk.kinds(e);
                    }
                    _ => {}
                });
            }
            if !flow.changed {
                break;
            }
        }
        self.flow = flow;
    }

    /// The functions always given an object of one class first, and never handed on by address.
    fn methods(&mut self, sources: &[Source]) {
        let mut handed: BTreeSet<u32> = BTreeSet::new();
        let mut calls: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
        for s in sources {
            each_expr(&s.body, &mut |e| match e {
                Expr::Func(f) => _ = handed.insert(*f),
                Expr::Call(c) => {
                    if let (Some(f), Some(a)) = (at_of(c), c.args.first()) {
                        let n = calls.entry(f).or_default();
                        n.0 += 1;
                        let known = match apart(a) {
                            (Expr::Var(v), _) => self.flow.held.get(&Place::Var(s.entry, *v)).is_some_and(|k| !k.is_empty()),
                            (Expr::Num(..), _) => false,
                            _ => true,
                        };
                        n.1 += usize::from(known);
                    }
                }
                _ => {}
            });
        }
        for s in sources {
            let f = s.entry;
            let Some(Some(v)) = s.params.first().map(|q| q.1) else { continue };
            if self.of.contains_key(&f) || s.member || s.object || s.chosen || s.gathered || handed.contains(&f) || sets(&s.body, v) {
                continue;
            }
            let (all, known) = calls.get(&f).copied().unwrap_or_default();
            if let Some(c) = self.one(&self.flow.at(Place::Var(f, v)))
                && all > 0
                && 4 * known >= 3 * all
            {
                self.of.insert(f, (c, Is::Method));
            }
        }
        // Those that can't be written as methods are the plain functions they also are.
        let fits: BTreeSet<u32> = sources
            .iter()
            .filter(|s| !s.member && !s.object && !s.chosen && !s.gathered)
            .filter(|s| match s.params.first() {
                Some(q) => q.0.size() == 4 && !q.0.is_float(),
                None => matches!(self.of.get(&s.entry), Some((_, Is::Virtual(_)))),
            })
            .filter(|s| match (self.of.get(&s.entry), s.params.first().and_then(|q| q.1)) {
                (Some((_, Is::Virtual(_))), Some(v)) => !sets(&s.body, v),
                _ => true,
            })
            .map(|s| s.entry)
            .collect();
        self.of.retain(|f, _| fits.contains(f));
        for c in &mut self.list {
            c.constructors.retain(|f| fits.contains(f));
        }
    }

    /// A class nothing makes by itself is as big as what its own methods use of it, and no bigger
    /// than one built on it.
    fn sizes(&mut self, sources: &[Source]) {
        let mut most: BTreeMap<usize, i32> = BTreeMap::new();
        for s in sources {
            let mut note = |t: Ty, a: &Expr| {
                if let (Expr::Var(v), k) = apart(a)
                    && let Some(c) = self.of_var(s.entry, *v)
                {
                    let m = most.entry(c).or_default();
                    *m = (*m).max(k + t.size() as i32);
                }
            };
            each_expr(&s.body, &mut |e| {
                if let Expr::At(t, a) = e {
                    note(*t, a);
                }
            });
            each_stmt(&s.body, &mut |x| {
                if let Stmt::Store(t, a, ..) = x {
                    note(*t, a);
                }
            });
        }
        for c in 0..self.list.len() {
            if self.list[c].size.is_none() {
                let below = (0..self.list.len()).filter(|d| *d != c && self.is_a(*d, c)).filter_map(|d| self.list[d].size).min();
                let has = most.get(&c).copied().unwrap_or(0).max(if self.list[c].table.is_some() { 4 } else { 0 });
                self.list[c].size = Some((has + 3) / 4 * 4).map(|h| below.map_or(h, |b| b.min(h))).filter(|s| *s > 0);
            }
        }
        // None is smaller than what it's built on.
        for c in 0..self.list.len() {
            let mut chain = self.chain(c);
            chain.reverse();
            let mut at = 0;
            for k in chain {
                if let Some(s) = &mut self.list[k].size {
                    *s = (*s).max(at);
                    at = *s;
                }
            }
        }
    }

    /// How each method in a table is declared, in every class alike.
    fn shape(&mut self, sources: &[Source]) {
        let by: HashMap<u32, &Source> = sources.iter().map(|s| (s.entry, s)).collect();
        let mut odd: BTreeSet<(usize, usize)> = BTreeSet::new();
        for c in 0..self.list.len() {
            for (k, f) in self.list[c].slots.iter().enumerate() {
                let family = (self.first_with(c, k), k);
                let Some(f) = f else { continue };
                if matches!(self.of.get(f), Some((_, Is::Destructor))) {
                    continue;
                }
                let Some(s) = by.get(f) else {
                    odd.insert(family);
                    continue;
                };
                let plain = |t: Ty| t.size() == 4 && !t.is_float() || t.size() < 4 && t != Ty::Void;
                let of = self.of.get(f).is_some_and(|o| matches!(o.1, Is::Virtual(n) if n == k));
                if !of || !s.params.iter().all(|q| plain(q.0)) || s.gives.is_some_and(|g| !plain(g)) || s.vars.iter().any(|v| v.role == Role::Rest) {
                    odd.insert(family);
                    continue;
                }
                let shape = self.shapes.entry(family).or_insert(Shape { takes: Vec::new(), gives: false });
                for (n, (t, v)) in s.params.iter().skip(1).enumerate() {
                    if shape.takes.len() <= n {
                        shape.takes.push(None);
                    }
                    let own = v.map(|_| *t);
                    shape.takes[n] = match (shape.takes[n], own) {
                        (Some(a), Some(b)) if a != b => Some(INT),
                        (a, b) => a.or(b),
                    };
                }
                shape.gives |= s.gives.is_some();
            }
        }
        for family in odd {
            self.shapes.remove(&family);
        }
        let shaped: BTreeSet<(usize, usize)> = self.shapes.keys().copied().collect();
        let first: Vec<(u32, (usize, usize))> =
            self.of.iter().filter_map(|(f, (c, is))| if let Is::Virtual(k) = is { Some((*f, (self.first_with(*c, *k), *k))) } else { None }).collect();
        // One whose class says nothing of how it's declared is a method like any other.
        for (f, family) in first {
            if !shaped.contains(&family)
                && let Some(o) = self.of.get_mut(&f)
            {
                o.1 = Is::Method;
            }
        }
    }

    /// Whether a place in a class's table is its destructor's: its own, or that of one built on it.
    pub fn ends_at(&self, class: usize, slot: usize) -> bool {
        let is = |c: &Class| c.slots.get(slot).copied().flatten().and_then(|f| self.of.get(&f)).filter(|o| o.1 == Is::Destructor).map(|o| o.0);
        is(&self.list[class]).is_some() || self.list.iter().any(|x| is(x).is_some_and(|d| self.is_a(d, class)))
    }

    /// The class a variable has the address of.
    pub fn of_var(&self, entry: u32, v: Var) -> Option<usize> {
        self.one(self.flow.held.get(&Place::Var(entry, v))?)
    }

    /// The class what a function gives is of.
    pub fn given(&self, entry: u32) -> Option<usize> {
        self.one(self.flow.held.get(&Place::Gives(entry))?)
    }

    /// The class whose address is so far into an object of another.
    pub fn of_field(&self, class: usize, at: i32) -> Option<usize> {
        self.one(self.flow.held.get(&Place::Field(self.owner(class, at), at))?)
    }

    /// The class of the program's data at an address.
    pub fn of_global(&self, a: u32) -> Option<usize> {
        self.one(self.flow.held.get(&Place::Global(a))?)
    }

    /// How the method in a place of a class's table is called.
    pub fn method(&self, class: usize, slot: usize) -> Option<(String, Shape)> {
        let family = (self.first_with(class, slot), slot);
        self.shapes.get(&family).map(|s| (format!("virtual_{:x}", 4 * slot), s.clone()))
    }

    /// The function a compiled name is of, when it says so by its class: a constructor's, a
    /// destructor's or a method's in a table. `there` is what's called there in the original, for a
    /// class with several constructors.
    pub fn function(&self, name: &str, there: Option<u32>) -> Option<u32> {
        // The program's own, where the source only says `new` and `delete`.
        let bare = name.trim_start_matches('_');
        if ["nw__F", "Znw"].iter().any(|n| bare.starts_with(n)) {
            return self.allocates.first().copied();
        }
        if ["dl__F", "ZdlPv"].iter().any(|n| bare.starts_with(n)) {
            return self.frees.first().copied();
        }
        let hex = name.find("Class_").and_then(|i| name.get(i + 6..i + 14))?;
        let at = u32::from_str_radix(hex, 16).ok()?;
        let class = self.list.iter().position(|c| c.at == at)?;
        let c = &self.list[class];
        if name.contains("__VTABLE__") || name.starts_with("_ZTV") || name.starts_with("??_7") {
            return c.table;
        }
        if let Some(k) = name.find("virtual_").and_then(|i| {
            let d: String = name[i + 8..].chars().take_while(char::is_ascii_hexdigit).collect();
            usize::from_str_radix(&d, 16).ok()
        }) {
            return self.chain(class).iter().find_map(|c| self.list[*c].slots.get(k / 4).copied().flatten());
        }
        // `__ct__14Class_…`, `_ZN14Class_…C1Ei`, `??0Class_…`
        let after = &name[name.find("Class_")? + 14..];
        let made = name.contains("__ct__") || name.starts_with("??0") || after.starts_with("C1") || after.starts_with("C2");
        let ended = name.contains("__dt__") || name.starts_with("??1") || after.starts_with("D0") || after.starts_with("D1") || after.starts_with("D2");
        if made {
            return there.filter(|t| c.constructors.contains(t)).or_else(|| c.constructors.first().copied());
        }
        c.destructor.filter(|_| ended)
    }

    /// Write every function as the method it is, and its calls as calls of methods. Where a
    /// constructor's first store may be its own or that of a class put inline in it, one way, or
    /// the `other`; that way, calls through tables are written out, as some compilers make other
    /// code of the short form than of what the author wrote.
    pub fn apply(&mut self, all: &mut [&mut Source], other: bool) {
        for s in all.iter_mut() {
            one_way(s);
            if !other || matches!(self.of.get(&s.entry), Some((_, Is::Constructor | Is::Destructor))) {
                virtual_calls(std::slice::from_mut(s), self.entries);
            }
            self.own(s);
        }
        // Calls are written by what each constructor turned out to take.
        self.takes = all.iter().filter(|s| matches!(s.whole, Whole::Constructor(_))).map(|s| (s.entry, s.params.len())).collect();
        for s in all.iter_mut() {
            self.calls(s);
            if other && s.table.is_some() {
                s.inherited = usize::from(s.inherited == 0 && s.body.len() > 1);
            }
        }
    }

    fn own(&self, s: &mut Source) {
        let own = self.of.get(&s.entry).copied();
        if let Some((class, is)) = own
            && let Some(Some(v)) = s.params.first().map(|q| q.1).or(Some(None))
        {
            self.as_method(s, v, class, is);
        } else if let Some((_, Is::Virtual(_) | Is::Method)) = own {
            // It doesn't look at the object.
            s.params.drain(..s.params.len().min(1));
            s.member = true;
            shift(s);
        }
    }

    fn calls(&self, s: &mut Source) {
        self.guarded_deletes(&mut s.body);
        each_expr_mut(&mut s.body, &mut |e| {
            let Expr::Call(c) = e else { return };
            let Who::At { at, member: false, fast, stdcall } = c.who else { return };
            let Some((class, is)) = self.of.get(&at).copied() else { return };
            if c.varargs || c.args.is_empty() {
                return;
            }
            match is {
                Is::Constructor if matches!(bare(&c.args[0]), Expr::Num(0, _)) => {
                    if let (Some(size), Some(from)) = (self.list[class].size, self.allocates.first()) {
                        c.args.remove(0);
                        c.args.truncate(self.takes.get(&at).copied().unwrap_or(usize::MAX));
                        c.who = Who::New { at, size: size as u32, from: *from };
                    }
                }
                Is::Destructor => {
                    if let [_, flag] = &c.args[..]
                        && matches!(bare(flag), Expr::Num(0, _))
                    {
                        c.args.truncate(1);
                        c.who = Who::At { at, member: true, fast, stdcall };
                    }
                }
                _ => c.who = Who::At { at, member: true, fast, stdcall },
            }
        });
    }

    fn as_method(&self, s: &mut Source, v: Var, class: usize, is: Is) {
        let table = self.list[class].table;
        match is {
            Is::Constructor => {
                let asked = asks_for_memory(&s.body, v).map_or(0, |a| a.0);
                // What gives memory may seem to take all there was, where nothing says otherwise.
                let mut handed = false;
                each_expr(&s.body[..asked], &mut |e| handed |= matches!(e, Expr::Call(c) if c.args.len() > 1));
                s.body.drain(..asked);
                let at = s.body.iter().rposition(|x| gives_table(x, v).is_some() && gives_table(x, v) == table);
                let before = at.unwrap_or(0);
                let base = s.body[..at.unwrap_or(s.body.len())].iter().position(|x| {
                    calls_on(x, v)
                        .and_then(at_of)
                        .and_then(|b| self.of.get(&b))
                        .is_some_and(|(c, i)| *i == Is::Constructor && self.list[class].parent == Some(*c))
                });
                // What's done before the base is made is worked out for its arguments.
                if let Some(at) = at {
                    s.body.remove(at);
                    s.table = table;
                }
                if let Some(b) = base
                    && let Some(call) = calls_on(&s.body[b], v).cloned()
                {
                    s.body.remove(b);
                    s.base = Some(call);
                }
                s.inherited = before.saturating_sub(usize::from(base.is_some()));
                // The compiler puts a store of what came in a register in front of others by itself.
                if s.body[..s.inherited].iter().all(|x| matches!(x, Stmt::Store(_, _, e, _) if matches!(bare(e), Expr::Var(_)))) {
                    s.inherited = 0;
                }
                // What was only handed on when asking for memory isn't an argument.
                while handed
                    && let Some((_, last)) = s.params.last()
                    && s.params.len() > 1
                    && last.is_none_or(|w| !uses(&s.body, w) && !s.base.as_ref().is_some_and(|b| uses(&[Stmt::Do(Expr::Call(Box::new(b.clone())))], w)))
                {
                    s.params.pop();
                }
                s.whole = Whole::Constructor(Vec::new());
                s.gives = None;
                without_result(&mut s.body);
            }
            Is::Destructor => {
                let flag = s.params.get(1).and_then(|q| q.1);
                s.body.truncate(ending(&s.body, v, flag).map_or(s.body.len(), |e| e.from));
                if let Some(k) = s.body.iter().position(|x| gives_table(x, v).is_some()) {
                    s.body.remove(k);
                    s.table = table;
                }
                s.params.truncate(1);
                s.whole = Whole::Destructor;
                s.gives = None;
                without_result(&mut s.body);
            }
            Is::Virtual(_) | Is::Method => {}
        }
        s.params.remove(0);
        s.member = true;
        let as_this = |e: &mut Expr| {
            if matches!(e, Expr::Var(w) if *w == v) {
                *e = Expr::This;
            }
        };
        each_expr_mut(&mut s.body, &mut { as_this });
        if let Some(b) = &mut s.base {
            for a in &mut b.args {
                a.each_mut(&mut { as_this });
            }
        }
        shift(s);
        same_object(s);
    }

    /// `delete x` looks whether there is an `x` first: the look is its own, unless more is done where
    /// there is one, and then the compiler knows.
    fn guarded_deletes(&self, body: &mut Vec<Stmt>) {
        crate::tree::each_body_mut(body, &mut |b| {
            for s in b {
                let Stmt::If(Expr::Bin(Bin::Ne, x, z), yes, no) = s else { continue };
                if !matches!(bare(z), Expr::Num(0, _)) {
                    continue;
                }
                let Some(Stmt::Do(Expr::Call(call))) = yes.first_mut() else { continue };
                if self.could_delete(call).is_none_or(|o| bare(o) != bare(x)) {
                    continue;
                }
                if let Some(Expr::Num(_, t)) = call.args.last_mut() {
                    *t = DELETED;
                }
                if yes.len() == 1
                    && no.is_empty()
                    && let Some(d) = yes.pop()
                {
                    *s = d;
                }
            }
        });
    }

    /// The object a call through its table may destroy and free: where some class has its destructor.
    fn could_delete<'c>(&self, c: &'c Call) -> Option<&'c Expr> {
        let (Who::Virtual(k), [object, one]) = (&c.who, &c.args[..]) else { return None };
        let is = |c: &Class| c.slots.get(*k as usize / 4).copied().flatten().is_some_and(|f| matches!(self.of.get(&f), Some((_, Is::Destructor))));
        (matches!(bare(one), Expr::Num(1, _)) && self.list.iter().any(is)).then_some(object)
    }
}

/// How the flag of a call that's a `delete` is told from a number that's handed on.
const DELETED: Ty = Ty::Bool;

/// The object a `delete` is of, and where its class has its destructor.
pub fn deleted(c: &Call) -> Option<(&Expr, usize)> {
    match (&c.who, &c.args[..]) {
        (Who::Virtual(k), [object, Expr::Num(1, t)]) if *t == DELETED => Some((object, *k as usize / 4)),
        _ => None,
    }
}

/// A variable that only ever holds the object is the object.
fn same_object(s: &mut Source) {
    let copies: BTreeSet<Var> = set_once(s).into_iter().filter(|(_, e)| matches!(bare(e), Expr::This)).map(|c| c.0).collect();
    let mut looked_into = false;
    each_expr(&s.body, &mut |e| {
        looked_into |= matches!(e, Expr::Local(v, _) | Expr::Stepped(v, _) if copies.contains(v));
        // The compiler makes a copy for a call through the table, and one that isn't written as such
        // needs it said.
        if let Expr::Call(c) = e
            && let Who::Pointer { at, .. } = &c.who
        {
            at.each(&mut |x| looked_into |= matches!(x, Expr::Var(v) if copies.contains(v)));
        }
    });
    if copies.is_empty() || looked_into {
        return;
    }
    each_expr_mut(&mut s.body, &mut |e| {
        if matches!(e, Expr::Var(v) if copies.contains(v)) {
            *e = Expr::This;
        }
    });
    crate::tree::each_body_mut(&mut s.body, &mut |b| b.retain(|x| !matches!(x, Stmt::Set(v, Expr::This | Expr::Cast(..)) if copies.contains(v))));
}

/// Arguments counted without the object.
fn shift(s: &mut Source) {
    for v in &mut s.vars {
        if let Role::Param(k) = &mut v.role {
            *k = k.saturating_sub(1);
        }
    }
}

fn without_result(body: &mut Vec<Stmt>) {
    crate::tree::each_body_mut(body, &mut |b| {
        let mut k = 0;
        while k < b.len() {
            if let Stmt::Return(e @ Some(_)) = &mut b[k]
                && let Some(e) = e.take()
                && !no_calls(&e)
            {
                b.insert(k, Stmt::Do(e));
                k += 1;
            }
            k += 1;
        }
    });
    if matches!(body.last(), Some(Stmt::Return(None))) {
        body.pop();
    }
}

struct Walk<'a> {
    c: &'a Classes,
    s: &'a Source,
    vars: &'a HashMap<u32, Vec<Option<Var>>>,
    /// Each class and those built on it.
    below: &'a [Vec<usize>],
    flow: &'a mut Flow,
}

impl Walk<'_> {
    /// Where an address may be that something's kept at.
    fn places(&mut self, a: &Expr) -> Vec<Place> {
        let (x, k) = apart(a);
        if let (Expr::Global(g), 0) = (x, k) {
            return vec![Place::Global(*g)];
        }
        self.kinds(x).into_iter().filter(|(_, at)| at + k >= 0).map(|(c, at)| Place::Field(self.c.owner(c, at + k), at + k)).collect()
    }

    /// What an expression may be the address of; the calls in it hand theirs on.
    fn kinds(&mut self, e: &Expr) -> Kinds {
        match bare(e) {
            Expr::Var(v) => self.flow.at(Place::Var(self.s.entry, *v)),
            Expr::At(t, a) => {
                let places = self.places(a);
                if t.size() != 4 || t.is_float() {
                    return Kinds::new();
                }
                places.into_iter().flat_map(|p| self.flow.at(p)).collect()
            }
            Expr::Bin(Bin::Add | Bin::Sub, a, b) => {
                let (x, k) = apart(e);
                if k == 0 {
                    let _ = (self.kinds(a), self.kinds(b));
                    return Kinds::new();
                }
                self.kinds(x).into_iter().map(|(c, at)| (c, at + k)).filter(|(c, at)| *at >= 0 && self.c.list[*c].size.is_none_or(|s| *at < s)).collect()
            }
            Expr::Choose(c, a, b) => {
                let _ = self.kinds(c);
                let mut out = self.kinds(a);
                out.extend(self.kinds(b));
                out
            }
            Expr::Call(c) => self.call(c),
            e => {
                for p in e.parts() {
                    let _ = self.kinds(p);
                }
                Kinds::new()
            }
        }
    }

    fn call(&mut self, c: &Call) -> Kinds {
        let given: Vec<Kinds> = c.args.iter().map(|a| self.kinds(a)).collect();
        let hand = |flow: &mut Flow, f: u32, from: usize| {
            for (v, k) in self.vars.get(&f).into_iter().flatten().zip(&given).skip(from) {
                if let Some(v) = v {
                    flow.add(Place::Var(f, *v), k);
                }
            }
        };
        match &c.who {
            Who::At { at, .. } => {
                let is = self.c.of.get(at).copied();
                // A constructor's own object is of its class, whatever is made around it.
                hand(self.flow, *at, usize::from(matches!(is, Some((_, Is::Constructor)))));
                match is {
                    Some((class, Is::Constructor)) => [(class, 0)].into(),
                    _ => self.flow.at(Place::Gives(*at)),
                }
            }
            Who::Virtual(k) => {
                let mut out = Kinds::new();
                let of: BTreeSet<usize> = given.first().into_iter().flatten().filter(|o| o.1 == 0).flat_map(|o| self.below[o.0].iter().copied()).collect();
                let methods: BTreeSet<u32> = of.iter().filter_map(|c| self.c.list[*c].slots.get(*k as usize / 4).copied().flatten()).collect();
                for f in methods {
                    hand(self.flow, f, 1);
                    out.extend(self.flow.at(Place::Gives(f)));
                }
                out
            }
            _ => Kinds::new(),
        }
    }
}

/// What a class is made of, as its members are used over the whole program.
pub fn uses_of(c: &Classes, sources: &[Source]) -> BTreeMap<usize, BTreeMap<(i32, Ty), u32>> {
    let mut out: BTreeMap<usize, BTreeMap<(i32, Ty), u32>> = BTreeMap::new();
    for s in sources {
        let class_of = |e: &Expr| match e {
            Expr::This => c.of.get(&s.entry).map(|o| o.0),
            Expr::Var(v) => c.of_var(s.entry, *v),
            Expr::At(t, a) if t.size() == 4 => {
                let (x, k) = apart(a);
                let class = match x {
                    Expr::This => c.of.get(&s.entry).map(|o| o.0),
                    Expr::Var(v) => c.of_var(s.entry, *v),
                    Expr::Global(g) if k == 0 => return c.of_global(*g),
                    _ => None,
                };
                c.of_field(class?, k)
            }
            Expr::Call(call) => at_of(call).and_then(|f| c.given(f)),
            _ => None,
        };
        let mut note = |t: Ty, a: &Expr| {
            let (x, k) = apart(a);
            if let Some(class) = class_of(x)
                && k >= 0
            {
                *out.entry(c.owner(class, k)).or_default().entry((k, t)).or_default() += 1;
            }
        };
        each_expr(&s.body, &mut |e| {
            if let Expr::At(t, a) = e {
                note(*t, a);
            }
        });
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Store(t, a, ..) = x {
                note(*t, a);
            }
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};
    use crate::program::Function;
    use crate::tree::Slot;

    const PARENT: u32 = 0x2000;
    const CHILD: u32 = 0x2100;
    const PURE: u32 = 0x9000;

    /// Tables of a parent (destructor, a method it leaves to others, one of its own) and of a child
    /// that has the first two.
    fn program(entries: Entries) -> (Program, BTreeMap<u32, String>) {
        let mut data = vec![0u8; 0x200];
        let mut put = |table: u32, k: u32, to: u32| {
            let at = (table - PARENT + 4 * k) as usize;
            let w = if entries == Entries::FromStart { to.wrapping_sub(table) } else { to };
            data[at..at + 4].copy_from_slice(&w.to_le_bytes());
        };
        for (k, f) in [0x1100, PURE, 0x1200].into_iter().enumerate() {
            put(PARENT, k as u32, f);
        }
        for (k, f) in [0x1300, 0x1400, 0x1200].into_iter().enumerate() {
            put(CHILD, k as u32, f);
        }
        let section = Section { name: "data".into(), va: PARENT, size: 0x200, offset: 0, raw: 0x200, code: false, writable: false };
        let functions = [0x1000, 0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600].map(|e| (e, Function { entry: e, end: e + 0x10, ..Function::default() }));
        let image = Image { data, sections: vec![section], ..Image::default() };
        (Program { image, functions: functions.into(), ..Program::default() }, [(PURE, "__pvfn".to_string())].into())
    }

    fn call(at: u32, args: Vec<Expr>) -> Expr {
        let who = Who::At { at, member: false, fast: false, stdcall: false };
        Expr::Call(Box::new(Call { who, args, gives: INT, varargs: false, returns: true, addr: 0 }))
    }

    fn field(object: Expr, at: i64) -> Expr {
        Expr::bin(Bin::Add, object, Expr::num(at))
    }

    /// A function with `params` arguments, which are its first variables.
    fn source(entry: u32, params: usize, locals: usize, body: Vec<Stmt>) -> Source {
        let role = |k: usize| if k < params { Role::Param(k as u32) } else { Role::Local };
        let vars = (0..params + locals).map(|k| Slot { role: role(k), ty: INT }).collect();
        Source { entry, vars, params: (0..params).map(|k| (INT, Some(k))).collect(), gives: Some(INT), body, ..Source::default() }
    }

    fn through(entries: Entries, object: Expr, k: i64, args: Vec<Expr>) -> Expr {
        let table = || Expr::At(INT, Box::new(object.clone()));
        let place = Expr::At(INT, Box::new(field(table(), k)));
        let at = if entries == Entries::FromStart { Expr::bin(Bin::Add, place, table()) } else { place };
        let mut c = call(0, std::iter::once(object.clone()).chain(args).collect());
        if let Expr::Call(c) = &mut c {
            c.who = Who::Pointer { at: Box::new(at), stdcall: false };
        }
        c
    }

    fn sources(entries: Entries) -> Vec<Source> {
        let this = || Expr::Var(0);
        let table = |t| Stmt::Store(INT, this(), Expr::Global(t), 0);
        let none = |v| Expr::bin(Bin::Eq, Expr::Var(v), Expr::num(0));
        let leave = || Stmt::Return(Some(Expr::Var(0)));
        let freed = || Stmt::If(Expr::bin(Bin::Ne, Expr::Var(1), Expr::num(0)), vec![Stmt::Return(Some(call(0x1700, vec![Expr::Var(0)])))], vec![]);
        vec![
            source(0x1000, 1, 0, vec![table(PARENT), Stmt::Store(INT, field(this(), 4), Expr::num(7), 0), leave()]),
            source(0x1100, 2, 0, vec![table(PARENT), freed(), leave()]),
            source(0x1200, 1, 0, vec![Stmt::Return(Some(Expr::At(INT, Box::new(field(this(), 4)))))]),
            source(0x1300, 2, 1, vec![table(CHILD), Stmt::Set(2, call(0x1100, vec![this(), Expr::num(0)])), freed(), Stmt::Return(Some(Expr::Var(2)))]),
            source(0x1400, 2, 0, vec![Stmt::Return(Some(Expr::Var(1)))]),
            // The child's constructor, which asks for its own memory.
            source(
                0x1500,
                1,
                0,
                vec![
                    Stmt::If(none(0), vec![Stmt::Set(0, call(0x1800, vec![Expr::num(12)])), Stmt::If(none(0), vec![leave()], vec![])], vec![]),
                    Stmt::Do(call(0x1000, vec![this()])),
                    table(CHILD),
                    Stmt::Store(INT, field(this(), 8), Expr::num(1), 0),
                    leave(),
                ],
            ),
            // Someone who makes one, asks it something and ends it.
            source(
                0x1600,
                0,
                1,
                vec![
                    Stmt::Set(0, call(0x1500, vec![Expr::num(0)])),
                    Stmt::Do(through(entries, Expr::Var(0), 4, vec![Expr::num(3)])),
                    Stmt::If(Expr::bin(Bin::Ne, Expr::Var(0), Expr::num(0)), vec![Stmt::Do(through(entries, Expr::Var(0), 0, vec![Expr::num(1)]))], vec![]),
                    Stmt::Return(None),
                ],
            ),
        ]
    }

    #[test]
    fn a_programs_classes_are_read_from_its_tables_and_constructors() {
        for entries in [Entries::FromStart, Entries::Whole] {
            let (p, outside) = program(entries);
            let mut all = sources(entries);
            let mut c = find(&p, &outside, &mut all).expect("it has classes");
            let class = |t| c.list.iter().position(|x| x.table == Some(t)).unwrap();
            let (parent, child) = (class(PARENT), class(CHILD));
            assert_eq!(c.list[child].parent, Some(parent), "its constructor makes the parent first");
            assert_eq!(c.list[parent].slots, [Some(0x1100), None, Some(0x1200)], "one is left to those built on it");
            assert_eq!(c.list[child].size, Some(12));
            let is = |f| c.of.get(&f).copied();
            assert_eq!([is(0x1000), is(0x1500)], [Some((parent, Is::Constructor)), Some((child, Is::Constructor))]);
            assert_eq!([is(0x1100), is(0x1300)], [Some((parent, Is::Destructor)), Some((child, Is::Destructor))]);
            assert_eq!([is(0x1200), is(0x1400)], [Some((parent, Is::Virtual(2))), Some((child, Is::Virtual(1)))], "one both have is the parent's");
            assert_eq!(c.of_var(0x1600, 0), Some(child));
            assert!(c.certain(&BTreeMap::new()));
            assert_eq!([c.function("__nw__FUi", None), c.function("__dl__FPv", None)], [Some(0x1800), Some(0x1700)], "the program's own");
            assert_eq!([c.function("__ct__14Class_00002100Fv", None), c.function("virtual_4__14Class_00002100Fi", None)], [Some(0x1500), Some(0x1400)]);

            c.apply(&mut all.iter_mut().collect::<Vec<_>>(), false);
            let made = all.iter().find(|s| s.entry == 0x1500).unwrap();
            assert!(made.base.is_some() && made.table == Some(CHILD) && made.body.len() == 1, "{made:?}");
            let ended = all.iter().find(|s| s.entry == 0x1300).unwrap();
            assert!(ended.body.is_empty() && ended.whole == Whole::Destructor, "the compiler does all of it: {ended:?}");
            let types = crate::types::Types::of(&p, &all).with_classes(c, &all);
            let text = |e| {
                crate::print::print_in(
                    &p,
                    &types,
                    all.iter().find(|s| s.entry == e).unwrap(),
                    &crate::language::Language { plus: true, ..crate::language::PLAIN },
                )
            };
            let t = text(0x1500);
            assert!(t.contains("struct Class_00002100 : Class_00002000 {") && t.contains("Class_00002100::Class_00002100() : Class_00002000()"), "{t}");
            let t = text(0x1600);
            assert!(t.contains("new Class_00002100()") && t.contains("->virtual_4(3)") && t.contains("delete i"), "{t}");
        }
    }

    #[test]
    fn a_constructor_that_makes_what_there_is_memory_for_is_one_too() {
        let none = |o| Expr::bin(o, Expr::Var(0), Expr::num(0));
        let made = Stmt::Store(INT, field(Expr::Var(0), 8), Expr::num(1), 0);
        let last = Stmt::Return(Some(Expr::Var(0)));
        let ask = Stmt::Set(0, call(0x1800, vec![Expr::num(12)]));
        let mut s = source(0x1500, 1, 0, vec![Stmt::If(none(Bin::Eq), vec![ask], vec![]), Stmt::If(none(Bin::Ne), vec![made.clone()], vec![]), last.clone()]);
        assert_eq!(asks_for_memory(&s.body, 0), None);
        one_way(&mut s);
        assert_eq!(asks_for_memory(&s.body, 0), Some((1, 12, 0x1800)));
        assert_eq!(s.body[1..], [made, last]);
    }

    /// C++ deletes an object of a class without a known destructor without a word, and doesn't call it.
    #[test]
    fn only_a_class_whose_destructor_is_known_is_deleted_as_one() {
        let (p, outside) = program(Entries::FromStart);
        let text = |all: &mut Vec<Source>| {
            let mut c = find(&p, &outside, all).expect("it has classes");
            c.apply(&mut all.iter_mut().collect::<Vec<_>>(), false);
            let types = crate::types::Types::of(&p, all).with_classes(c, all);
            let s = all.iter().find(|s| s.entry == 0x1600).unwrap();
            crate::print::print_in(&p, &types, s, &crate::language::Language { plus: true, ..crate::language::PLAIN })
        };
        let known = text(&mut sources(Entries::FromStart));
        assert!(known.contains("virtual ~Class_00002100()") && !known.contains("delete (E"), "{known}");
        // The parent's still says where one is; the child's was never read.
        let mut all = sources(Entries::FromStart);
        all.retain(|s| s.entry != 0x1300);
        let unknown = text(&mut all);
        assert!(unknown.contains("delete (E0 *)") && unknown.contains("struct E0 { virtual ~E0(); }"), "{unknown}");
    }

    #[test]
    fn a_table_of_functions_in_a_structure_can_be_c() {
        let (p, _) = program(Entries::Whole);
        let mut all = sources(Entries::Whole);
        // One structure gets its table, and nothing is built on it or asks for its own memory.
        all.retain(|s| [0x1000, 0x1200].contains(&s.entry));
        let c = find(&p, &BTreeMap::new(), &mut all).expect("it could be a class");
        assert!(!c.certain(&BTreeMap::new()) && c.certain(&[(0x9000, "__nw__FUi".to_string())].into()));
    }

    #[test]
    fn a_program_without_tables_of_methods_has_no_classes() {
        let (p, outside) = program(Entries::Whole);
        let mut all = vec![source(0x1000, 1, 0, vec![Stmt::Store(INT, Expr::Var(0), Expr::num(1), 0), Stmt::Return(Some(Expr::Var(0)))])];
        assert!(find(&p, &outside, &mut all).is_none());
    }
}

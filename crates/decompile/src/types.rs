//! Structures and classes, worked out over the whole program.
//!
//! Pointers that flow into each other (a variable set from another, an argument passed on, a field
//! read back) point to the same kind of thing. What's read and written through all of them are that
//! thing's fields, and the member functions called on them are its members.

mod called;
mod parts;

pub use called::Signature;
pub use parts::Objects;

use crate::classes::Classes;
use crate::language::Language;
use crate::program::Program;
use crate::tree::{Bin, Call, Expr, INT, PLAIN, Role, Source, Stmt, Ty, Var, Who, each_expr, each_stmt};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Something that can hold a pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Term {
    /// A function's argument, `this` being a member's first.
    Arg(u32, u32),
    Gives(u32),
    /// The program's data at an address, as a thing pointed to.
    Global(u32),
    Var(u32, Var),
    /// A local object, as a thing pointed to.
    Local(u32, Var),
    /// The object whose virtual functions are listed there.
    Table(u32),
}

#[derive(Debug, Default)]
struct Node {
    uses: BTreeMap<(i32, Ty), u32>,
    /// What the pointers kept in it point to.
    holds: BTreeMap<i32, usize>,
    /// Not a pointer: small numbers are put there.
    number: bool,
    /// Counted with: multiplied, compared with a number, set from a smaller one.
    counts: bool,
    /// Places in it whose address is worked out.
    marks: BTreeSet<i32>,
    /// Its table of virtual functions.
    table: Option<u32>,
    /// The most bytes one can have.
    room: Option<i32>,
    /// Objects of another class in it, by where.
    parts: BTreeMap<i32, usize>,
    /// Something is called on it: it's a class, whatever is known of its members.
    called: bool,
    /// A text goes there somewhere, so it's characters and no structure.
    text: bool,
}

#[derive(Debug, Default)]
struct Graph {
    word: u32,
    short: bool,
    /// What's counted with isn't joined with what points to something.
    apart: bool,
    ids: HashMap<Term, usize>,
    up: Vec<usize>,
    nodes: Vec<Node>,
}

impl Graph {
    fn new_node(&mut self) -> usize {
        self.up.push(self.up.len());
        self.nodes.push(Node::default());
        self.up.len() - 1
    }

    fn id(&mut self, t: Term) -> usize {
        if let Some(i) = self.ids.get(&t) {
            return *i;
        }
        let i = self.new_node();
        self.ids.insert(t, i);
        i
    }

    fn find(&self, mut i: usize) -> usize {
        while self.up[i] != i {
            i = self.up[i];
        }
        i
    }

    /// Whether two could be the same: one table, and the same sizes at the same places.
    fn agree(&self, a: usize, b: usize, depth: u32) -> bool {
        let (a, b) = (self.find(a), self.find(b));
        if a == b {
            return true;
        }
        let (x, y) = (&self.nodes[a], &self.nodes[b]);
        if matches!((x.table, y.table), (Some(s), Some(t)) if s != t) {
            return false;
        }
        if x.room.is_some_and(|n| y.far(self.short) > n) || y.room.is_some_and(|n| x.far(self.short) > n) {
            return false;
        }
        let structure = |n: &Node| n.called || n.table.is_some() || !n.holds.is_empty() || !n.parts.is_empty();
        if self.apart && (x.text && structure(y) || y.text && structure(x)) {
            return false;
        }
        let bare = |n: &Node| n.uses.is_empty() && n.holds.is_empty() && n.parts.is_empty();
        let counts = |n: &Node| self.apart && n.counts && bare(n);
        if (x.number || counts(x)) && !bare(y) || (y.number || counts(y)) && !bare(x) {
            return false;
        }
        let (x, y) = if x.uses.len() > y.uses.len() { (y, x) } else { (x, y) };
        for (k, t) in x.uses.keys() {
            let end = k + t.bytes(self.short) as i32;
            // As far as a field before it could reach.
            let near = y.uses.range((k - 7, Ty::Void)..(end, Ty::Void));
            if near.clone().any(|((j, u), _)| j + u.bytes(self.short) as i32 > *k && (j != k || u.size() != t.size()))
                && !y.uses.keys().any(|(j, u)| j == k && u.size() == t.size())
            {
                return false;
            }
        }
        depth == 0
            || self.nodes[a]
                .holds
                .iter()
                .all(|(k, p)| self.nodes[b].holds.get(k).is_none_or(|q| self.fraction(a, *k) || self.fraction(b, *k) || self.agree(*p, *q, depth - 1)))
    }

    /// Whether a word is used as a fraction, so that what it's copied to as a word points to nothing.
    fn fraction(&self, i: usize, at: i32) -> bool {
        self.apart && self.nodes[i].uses.get(&(at, Ty::Float(4))).is_some_and(|n| *n > 0)
    }

    /// The same if they can be.
    fn join(&mut self, a: usize, b: usize) {
        if self.agree(a, b, 2) {
            self.unify(a, b);
        }
    }

    fn unify(&mut self, a: usize, b: usize) {
        let mut todo = vec![(a, b)];
        while let Some((a, b)) = todo.pop() {
            let (a, b) = (self.find(a), self.find(b));
            if a == b {
                continue;
            }
            // The smaller into the larger, so chains stay short.
            let weight = |n: &Node| n.uses.len() + n.holds.len();
            let (a, b) = if weight(&self.nodes[a]) < weight(&self.nodes[b]) { (b, a) } else { (a, b) };
            if !self.agree(a, b, 0) {
                continue;
            }
            self.up[b] = a;
            let old = std::mem::take(&mut self.nodes[b]);
            self.nodes[a].table = self.nodes[a].table.or(old.table);
            self.nodes[a].number |= old.number;
            self.nodes[a].counts |= old.counts;
            self.nodes[a].marks.extend(old.marks);
            self.nodes[a].called |= old.called;
            self.nodes[a].text |= old.text;
            self.nodes[a].room = match (self.nodes[a].room, old.room) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            };
            for (k, x) in old.parts {
                match self.nodes[a].parts.get(&k) {
                    Some(y) => todo.push((*y, x)),
                    None => _ = self.nodes[a].parts.insert(k, x),
                }
            }
            for (k, n) in old.uses {
                *self.nodes[a].uses.entry(k).or_default() += n;
            }
            for (k, x) in old.holds {
                match self.nodes[a].holds.get(&k) {
                    Some(_) if self.fraction(a, k) => {}
                    // What's counted with somewhere is a number, whatever pointer once went there.
                    Some(y) if self.apart && self.is_count(x) != self.is_count(*y) => {
                        if self.is_count(x) {
                            self.nodes[a].holds.insert(k, x);
                        }
                    }
                    Some(y) => todo.push((*y, x)),
                    None => {
                        self.nodes[a].holds.insert(k, x);
                    }
                }
            }
        }
    }

    fn is_count(&self, i: usize) -> bool {
        let n = &self.nodes[self.find(i)];
        n.counts && n.uses.is_empty() && n.holds.is_empty() && n.parts.is_empty()
    }

    fn held(&mut self, i: usize, at: i32) -> usize {
        let (mut i, mut at) = (self.find(i), at);
        // What's in an object inside it is that object's. Joining can have put one in itself.
        let mut deep = 0;
        while deep < 16
            && !self.nodes[i].holds.contains_key(&at)
            && let Some((k, x)) = self.nodes[i].parts.range(..=at).next_back().map(|(k, x)| (*k, self.find(*x)))
            && at - k < self.size(x)
        {
            (i, at) = (x, at - k);
            deep += 1;
        }
        if let Some(x) = self.nodes[i].holds.get(&at) {
            return *x;
        }
        let x = self.new_node();
        self.nodes[i].holds.insert(at, x);
        x
    }

    /// What an expression points to, and how far into it.
    fn of(&mut self, e: &Expr, s: &Source, own: &BTreeSet<u32>) -> Option<(usize, i32)> {
        Some(match e {
            Expr::Var(v) => (self.id(Term::Var(s.entry, *v)), 0),
            Expr::This => (self.id(Term::Arg(s.entry, 0)), 0),
            Expr::Global(a) => (self.id(Term::Global(*a)), 0),
            Expr::Text(..) => {
                let n = self.new_node();
                self.nodes[n].uses.insert((0, Ty::Int(1, true)), 1);
                self.nodes[n].text = true;
                (n, 0)
            }
            Expr::Num(n, _) if *n != 0 && n.unsigned_abs() < 0x10000 => {
                let n = self.new_node();
                self.nodes[n].number = true;
                (n, 0)
            }
            Expr::Local(v, k) if matches!(s.vars.get(*v)?.role, Role::Object(_)) => (self.id(Term::Local(s.entry, *v)), *k),
            Expr::Cast(t, x) if t.size() == self.word && !t.is_float() => return self.of(x, s, own),
            Expr::At(t, a) if t.size() == self.word && !t.is_float() => {
                if let Some(v) = parameter(a, s) {
                    return Some((self.id(Term::Var(s.entry, v)), 0));
                }
                let (i, k) = self.of(a, s, own)?;
                (self.held(i, k), 0)
            }
            Expr::Call(c) => match &c.who {
                Who::At { at, .. } if own.contains(at) => (self.id(Term::Gives(*at)), 0),
                Who::Pointer { .. } => (self.called(c, s, own)?, 0),
                _ => return None,
            },
            // One of an array of them is what the array's start points to.
            Expr::Bin(Bin::Add, x, y) if scaled(y) => return self.of(x, s, own),
            Expr::Bin(..) => {
                if let Some((a, k)) = called::before(e) {
                    return Some((self.id(Term::Global(a.wrapping_add_signed(k))), 0));
                }
                let (x, k) = apart(e);
                if k == 0 {
                    return None;
                }
                let (i, j) = self.of(x, s, own)?;
                (i, j + k)
            }
            _ => return None,
        })
    }
}

/// The most bytes copied at once that are taken for one structure.
const WHOLE: u32 = 64;

/// Whether an expression is how far into an array something is: a number of whole elements.
pub fn scaled(e: &Expr) -> bool {
    match e {
        Expr::Cast(t, x) => !t.is_float() && scaled(x),
        Expr::Bin(Bin::Mul, _, n) => matches!(**n, Expr::Num(3.., _)),
        Expr::Bin(Bin::Shl, _, n) => matches!(**n, Expr::Num(2.., _)),
        _ => false,
    }
}

/// A parameter read from where it was passed.
fn parameter(a: &Expr, s: &Source) -> Option<Var> {
    if let Expr::Local(v, 0) = a { s.vars.get(*v).filter(|x| matches!(x.role, Role::Param(_))).map(|_| *v) } else { None }
}

fn same(out: &mut Vec<(usize, usize)>, a: Option<(usize, i32)>, b: Option<(usize, i32)>) {
    if let (Some((a, 0)), Some((b, 0))) = (a, b) {
        out.push((a, b));
    }
}

/// The functions of a table of virtual functions at an address.
pub fn slots(p: &Program, at: u32) -> Vec<u32> {
    let end = if p.object { p.image.section(at).map_or(at, |s| s.va + s.size) } else { u32::MAX };
    let is = |f: &u32| p.functions.contains_key(f) || p.open.contains(f);
    (0..512).map(|k| at.wrapping_add(4 * k)).take_while(|a| *a < end).map_while(|a| p.image.u32(a).filter(is)).collect()
}

/// An address as a place and a distance from it.
pub fn apart(e: &Expr) -> (&Expr, i32) {
    if let Expr::Bin(o @ (Bin::Add | Bin::Sub), a, b) = e
        && let Expr::Num(k, _) = &**b
    {
        let (x, j) = apart(a);
        let k = *k as i32;
        return (x, if *o == Bin::Add { j.wrapping_add(k) } else { j.wrapping_sub(k) });
    }
    (e, 0)
}

/// Whether all a member function gives back is its object, as a constructor does.
fn gives_itself(s: &Source) -> bool {
    let (mut some, mut all) = (false, true);
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Return(Some(e)) = x {
            some = true;
            all &= *e == Expr::This;
        }
    });
    some && all
}

/// The arguments of a function's own that a call's go to, numbered as [`Term::Arg`] does.
fn callee(c: &Call) -> Option<u32> {
    if let Who::At { at, .. } = c.who { Some(at) } else { None }
}

fn first(s: &Source) -> u32 {
    u32::from(s.member)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub ty: Ty,
    /// The layout it points to.
    pub to: Option<usize>,
    /// It's a function: what its calls say of it.
    pub call: Option<Box<Signature>>,
}

#[derive(Debug, Clone, Default)]
pub struct Layout {
    pub name: String,
    pub fields: BTreeMap<i32, Field>,
    /// Pointers to it are pointers to its one plain value.
    pub plain: Option<Ty>,
    /// Objects of other structures in it, by where: which, and how many bytes each has.
    pub parts: BTreeMap<i32, (usize, i32)>,
    /// How many bytes it has, where that's known.
    pub room: Option<i32>,
    /// See [`Ty::bytes`].
    short: bool,
    /// The class it is ([`crate::classes`]), whose parent's layout has what comes before.
    pub class: Option<usize>,
    base: Option<usize>,
}

impl Layout {
    /// What's at an address nothing looks at.
    fn bytes() -> Self {
        Self {
            name: String::new(),
            fields: BTreeMap::from([(0, Field { ty: Ty::Int(1, true), to: None, call: None })]),
            plain: Some(Ty::Int(1, true)),
            ..Self::default()
        }
    }

    /// How a pointer to it is declared.
    pub fn pointer(&self, l: &Language) -> String {
        self.plain.map_or_else(|| format!("{}*", self.name), |t| format!("{}*", l.name(t)))
    }

    pub fn size(&self) -> i32 {
        self.room.unwrap_or_else(|| self.fields.last_key_value().map_or(0, |(k, f)| k + f.ty.bytes(self.short) as i32))
    }

    /// Whether a copy of one is a copy of so many bytes. One with a number of eight bytes in it is a
    /// multiple of that, as the compiler has it.
    pub fn is_whole(&self, n: u32) -> bool {
        self.plain.is_none() && !self.name.is_empty() && self.size() == n as i32 && (n.is_multiple_of(8) || self.fields.values().all(|f| f.ty.size() < 8))
    }

    /// Its fields as members of a structure, `most` bytes of them when given.
    pub fn members(&self, layouts: &dyn Fn(usize) -> String, whole: &dyn Fn(usize) -> String, most: Option<i32>, l: &Language) -> String {
        self.members_from(0, layouts, whole, most, l)
    }

    /// The same for those from a place on: what comes before is a parent's.
    pub fn members_from(&self, from: i32, layouts: &dyn Fn(usize) -> String, whole: &dyn Fn(usize) -> String, most: Option<i32>, l: &Language) -> String {
        let mut out = String::new();
        let mut at = from;
        let gap = |from: i32, to: i32| {
            // No arrays of characters: one on the stack gets a check of the return address.
            let mut out = String::new();
            let mut at = from;
            while at < to {
                let int = l.int() as i32;
                if at % int == 0 && to - at >= int {
                    out.push_str(&format!("int unknown_{at:x}[{}]; ", (to - at) / int));
                    at += (to - at) / int * int;
                } else {
                    out.push_str(&format!("char unknown_{at:x}; "));
                    at += 1;
                }
            }
            out
        };
        let most = most.or(self.room);
        let one = |(t, to): &(Ty, Option<usize>)| to.map_or_else(|| l.named(*t), layouts);
        let declared = |k: i32, f: &Field| match &f.call {
            Some(c) => {
                // What's anything may be something that stays as it is.
                let takes: Vec<String> =
                    c.takes.iter().map(|t| if *t == (Ty::Far, None) && !self.short { "const void *".to_string() } else { one(t) }).collect();
                let takes = if takes.is_empty() && !l.plus { "void".to_string() } else { takes.join(", ") };
                format!("{} ({}*field_{k:x})({takes}); ", one(&c.gives), if c.stdcall { "__stdcall " } else { "" })
            }
            None => format!("{} field_{k:x}; ", f.to.map_or_else(|| l.name(f.ty).to_string(), layouts)),
        };
        let mut all: Vec<(i32, i32, String)> = self
            .fields
            .range(from..)
            .map(|(k, f)| (*k, k + f.ty.bytes(self.short) as i32, declared(*k, f)))
            .chain(self.parts.range(from..).map(|(k, (to, size))| (*k, k + size, format!("{} field_{k:x}; ", whole(*to)))))
            .collect();
        all.sort_by_key(|x| x.0);
        for (k, end, text) in &all {
            let end = *end;
            if most.is_some_and(|m| end > m) {
                break;
            }
            out.push_str(&gap(at, *k));
            out.push_str(text);
            at = end;
        }
        if let Some(m) = most {
            out.push_str(&gap(at, m));
        }
        out
    }

    /// One for what a class made here has done to its members.
    pub(crate) fn made(uses: &BTreeMap<(i32, Ty), u32>) -> Self {
        Self::of(String::new(), uses, true, false)
    }

    fn of(name: String, uses: &BTreeMap<(i32, Ty), u32>, keep: bool, short: bool) -> Self {
        // Compilers for DOS put a number at any address when they're told nothing about it.
        let round = |t: Ty| if short { 1 } else { t.size() as i32 };
        // The most used reading of each place wins; what overlaps it is written with a cast.
        let mut all: Vec<(u32, i32, Ty)> =
            uses.iter().map(|((k, t), n)| (*n, *k, *t)).filter(|x| x.1 >= 0 && x.1 < 0x10000 && x.2.size() > 0 && x.1 % round(x.2) == 0).collect();
        all.sort_by_key(|x| (std::cmp::Reverse(x.0), x.1));
        let mut fields: BTreeMap<i32, Field> = BTreeMap::new();
        for (_, k, ty) in all {
            let end = k + ty.bytes(short) as i32;
            let free = fields.range(..end).next_back().is_none_or(|(j, f)| j + f.ty.bytes(short) as i32 <= k);
            if free {
                fields.insert(k, Field { ty, to: None, call: None });
            }
        }
        let plain = match fields.first_key_value() {
            Some((0, f)) if fields.len() == 1 && !keep => Some(f.ty),
            _ => None,
        };
        Self { name, fields, plain, short, ..Self::default() }
    }
}

/// Among a function's variables: what `this` is, where that's another object than its own.
pub const THIS: Var = usize::MAX;

/// The program's structures and what points to them.
#[derive(Debug, Default)]
pub struct Types {
    pub layouts: Vec<Layout>,
    args: HashMap<(u32, u32), usize>,
    gives: HashMap<u32, usize>,
    /// Functions that give a byte that's only ever true or false.
    pub bools: BTreeSet<u32>,
    /// The arguments functions use as fractions, by how many come before each: not the object.
    pub fractions: BTreeSet<(u32, usize)>,
    /// Functions that give back a structure in room their caller made, and its size.
    pub handed: BTreeMap<u32, u32>,
    globals: HashMap<u32, usize>,
    /// What's given back by the functions kept in structures, by the structure and the place.
    given_by: BTreeMap<(usize, i32), usize>,
    /// What each variable that holds an address points to.
    plain: HashMap<(u32, Var), usize>,
    /// How many bytes an address has.
    word: u32,
    /// A place on the stack with one number in it is that number, not a structure.
    pub single: bool,
    /// See [`Ty::bytes`].
    short: bool,
    /// Members of a class, and the layout that is it.
    members: HashMap<u32, usize>,
    /// The program's classes, where they had to be worked out, and the layout each is.
    pub classes: Option<Classes>,
    of_class: Vec<usize>,
    /// How many arguments each function takes, without the object.
    pub takes: BTreeMap<u32, usize>,
    /// The classes of its objects with destructors.
    pub made: crate::print::made::Made,
}

impl Types {
    pub fn of(p: &Program, sources: &[Source]) -> Self {
        Self::with(p, sources, &Objects::default())
    }

    /// The same where objects say how big their classes are, and what's in them.
    pub fn with(p: &Program, sources: &[Source], objects: &Objects) -> Self {
        let own: BTreeSet<u32> = sources.iter().map(|s| s.entry).collect();
        let through = followed(sources, &own);
        let mut g = Graph { word: if p.wide { 8 } else { 4 }, short: p.image.short, apart: p.visual && !p.object, ..Graph::default() };
        // Within functions first, then along calls, `this` before other arguments, and what's
        // called least often first: what many call is the likeliest to take several kinds.
        let (mut inside, mut calls) = (Vec::new(), Vec::new());
        // Which part of a structure each argument that's one is.
        let mut inner: Vec<(usize, usize, i32)> = Vec::new();
        // Those only handed on: what's counted with is a number all the same.
        let mut given_on: Vec<(usize, usize, i32)> = Vec::new();
        let linked = p.visual && !p.object;
        // The same for what's copied whole.
        let mut whole: Vec<(usize, usize, i32)> = Vec::new();
        let mut callers: HashMap<u32, u32> = HashMap::new();
        let mut outside: BTreeSet<u32> = BTreeSet::new();
        let mut tables: BTreeSet<u32> = BTreeSet::new();
        for s in sources {
            let mut stores: Vec<(usize, u32)> = Vec::new();
            if let Some(t) = s.table
                && let Some((i, 0)) = g.of(&Expr::This, s, &own)
            {
                stores.push((i, t));
            }
            each_stmt(&s.body, &mut |x| {
                if let Stmt::Store(_, a, Expr::Global(t), _) = x
                    && !slots(p, *t).is_empty()
                    && let Some((i, 0)) = g.of(a, s, &own)
                {
                    stores.push((i, *t));
                }
            });
            // A constructor sets its bases' tables before its own, a destructor after.
            let mut made = false;
            each_stmt(&s.body, &mut |x| made |= matches!(x, Stmt::Return(Some(Expr::This))));
            let ends = !made && s.params.is_empty();
            let mut seen = BTreeSet::new();
            let order: Vec<(usize, u32)> = if ends { stores } else { stores.into_iter().rev().collect() };
            for (i, t) in order {
                if seen.insert(i) {
                    tables.insert(t);
                    let n = g.id(Term::Table(t));
                    g.nodes[n].table = Some(t);
                    inside.push((n, i));
                }
            }
        }
        // A function in one table alone belongs to its class; one in more, to a base of them.
        let mut listed: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for t in &tables {
            for f in slots(p, *t) {
                listed.entry(f).or_default().insert(*t);
            }
        }
        for (f, t) in &listed {
            if let (Some(t), 1, true) = (t.first(), t.len(), own.contains(f)) {
                inside.push((g.id(Term::Table(*t)), g.id(Term::Arg(*f, 0))));
            }
        }
        let mut whose: Vec<u32> = vec![0; inside.len()];
        for s in sources {
            for (k, (_, v)) in s.params.iter().enumerate() {
                if let Some(v) = v {
                    let (a, b) = (g.id(Term::Arg(s.entry, k as u32 + first(s))), g.id(Term::Var(s.entry, *v)));
                    inside.push((a, b));
                }
            }
            each_stmt(&s.body, &mut |x| match x {
                Stmt::Set(v, e) => {
                    let b = g.of(e, s, &own);
                    let a = g.of(&Expr::Var(*v), s, &own);
                    if let (true, Some((x, 0)), Some((y, off @ 1..))) = (linked, a, b) {
                        inner.push((x, y, off));
                    }
                    same(&mut inside, a, b);
                }
                Stmt::Store(t, a, e, _) => {
                    if let Some((i, k)) = g.of(a, s, &own) {
                        let i = g.find(i);
                        // Nothing is the same bytes whatever it's kept in, so all else says more.
                        let times = u32::from(!(linked && matches!(e, Expr::Real(0.0, 4))));
                        *g.nodes[i].uses.entry((k, *t)).or_default() += times;
                        if t.size() == g.word && !t.is_float() {
                            let (to, from) = (g.held(i, k), g.of(e, s, &own));
                            same(&mut inside, Some((to, 0)), from);
                        }
                    }
                }
                Stmt::Return(Some(e)) => {
                    let (a, b) = (g.id(Term::Gives(s.entry)), g.of(e, s, &own));
                    same(&mut inside, Some((a, 0)), b);
                }
                // What's copied whole is one thing on both sides, whatever each is in.
                Stmt::CopyAll(n, a, b) if linked && (8..=WHOLE).contains(n) => {
                    let sides = [g.of(a, s, &own), g.of(b, s, &own)];
                    if sides.iter().flatten().count() == 2 {
                        let one = g.new_node();
                        g.nodes[one].room = Some(*n as i32);
                        whole.extend(sides.into_iter().flatten().map(|(i, k)| (one, i, k)));
                    }
                }
                _ => {}
            });
            each_expr(&s.body, &mut |e| match e {
                Expr::At(t, a) => {
                    if let Some((i, k)) = g.of(a, s, &own) {
                        let i = g.find(i);
                        *g.nodes[i].uses.entry((k, *t)).or_default() += 1;
                    }
                }
                // What's compared with a pointer points to the same.
                Expr::Bin(o, a, b)
                    if p.plain
                        && (o.compares() || p.wide && *o == Bin::Sub)
                        && !matches!(**a, Expr::Num(..))
                        && !matches!(**b, Expr::Num(..))
                        && (!p.wide || a.ty(&s.vars).size() == g.word && b.ty(&s.vars).size() == g.word) =>
                {
                    let (x, y) = (g.of(a, s, &own), g.of(b, s, &own));
                    same(&mut inside, x, y);
                }
                Expr::Call(c) => {
                    g.taken(c, s, &own, &mut inside);
                    let Some(at) = callee(c) else { return };
                    if linked && matches!(c.who, Who::At { member: true, .. }) {
                        let i = g.id(Term::Arg(at, 0));
                        let i = g.find(i);
                        g.nodes[i].called = true;
                        if !own.contains(&at) {
                            outside.insert(at);
                        }
                    }
                    *callers.entry(at).or_default() += 1;
                    for (k, a) in c.args.iter().enumerate() {
                        if linked && matches!(a, Expr::Text(..)) {
                            let i = g.id(Term::Arg(at, k as u32));
                            let i = g.find(i);
                            g.nodes[i].text = true;
                        }
                        // A member function's object is of its class, whatever it does with it.
                        let object = k == 0 && linked && matches!(c.who, Who::At { member: true, .. });
                        if object || through.contains(&(at, k as u32)) || k == 0 && outside.contains(&at) {
                            let (x, y) = (g.id(Term::Arg(at, k as u32)), g.of(a, s, &own));
                            match y {
                                Some((y, 0)) => calls.push((at, k, x, y, s.entry)),
                                Some((y, off)) if linked => given_on.push((x, y, off)),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            });
            whose.resize(inside.len(), s.entry);
        }
        let mut again: Vec<(usize, usize, i32)> = Vec::new();
        let members: BTreeSet<usize> = sources.iter().filter(|s| linked && s.member).map(|s| g.id(Term::Arg(s.entry, 0))).collect();
        if linked {
            g.limit(objects);
            inner.extend(objects.parts.iter().map(|(of, at, by)| (g.id(Term::Arg(*by, 0)), g.id(Term::Arg(*of, 0)), *at)));
            let mut counted = Vec::new();
            for s in sources {
                counts(&mut g, p, s, &own, &mut counted);
            }
            for i in counted {
                let i = g.find(i);
                g.nodes[i].counts = true;
            }
        }
        if linked {
            // A variable that's set several times may have held one thing after another.
            let sure: BTreeSet<usize> = varied(&mut g, sources);
            let (first, last): (Vec<_>, Vec<_>) = inside.into_iter().zip(whose).partition(|((a, b), _)| !sure.contains(a) && !sure.contains(b));
            let mut doubtful = Vec::new();
            for ((a, b), by) in first.into_iter().chain(last) {
                g.join_alike(a, b, by, &mut doubtful);
            }
            // What makes an object where there is one says which class it is, whoever else is given it.
            let there: BTreeSet<usize> = g.ids.iter().filter(|t| matches!(t.0, Term::Global(..))).map(|t| *t.1).collect();
            let makes: BTreeSet<u32> = sources.iter().filter(|s| s.member && gives_itself(s)).map(|s| s.entry).collect();
            calls.sort_by_key(|(at, k, _, b, _)| {
                let sure = *k == 0 && there.contains(b) && (makes.contains(at) || objects.rooms.contains_key(&(*at, 0)));
                (*k > 0, !sure, callers.get(at).copied().unwrap_or_default(), *at)
            });
            let places: BTreeSet<usize> = g.ids.iter().filter(|t| matches!(t.0, Term::Local(..))).map(|t| *t.1).collect();
            let mut objects_of: Vec<(usize, usize, i32)> = Vec::new();
            for (_, k, a, b, by) in std::mem::take(&mut calls) {
                if k == 0 && !places.contains(&b) {
                    objects_of.push((a, b, 0));
                }
                g.join_alike(a, b, by, &mut doubtful);
                // What a function's object isn't all of is what it's in, but one place on the stack is
                // used for several objects after one another.
                if (k == 0 || g.nodes[g.find(a)].room.is_some()) && !places.contains(&b) {
                    inner.push((a, b, 0));
                }
            }
            g.settle_doubts(doubtful);
            again = objects_of;
            for (one, i, k) in whole {
                if k == 0 {
                    g.join(one, i);
                }
                inner.push((one, i, k));
            }
        } else {
            for (a, b) in inside {
                g.join(a, b);
            }
        }
        calls.sort_by_key(|(at, k, ..)| (*k > 0, callers.get(at).copied().unwrap_or_default(), *at));
        for (_, _, a, b, _) in calls {
            g.join(a, b);
        }
        if linked {
            again.extend(given_on.iter().filter(|x| members.contains(&x.0)).copied());
            inner.extend(given_on.into_iter().filter(|x| !g.is_count(x.1)));
            for (part, whole, at) in inner {
                let i = g.find(part);
                // A lone number is a member like any other.
                if g.nodes[i].uses.len() + g.nodes[i].holds.len() + g.nodes[i].parts.len() > 1 || g.nodes[i].room.is_some() || g.nodes[i].called {
                    g.put(whole, at, part);
                }
            }
            g.settle();
            // With each part's members its own, more can be seen to be the same.
            if g.join_objects(&again) {
                g.settle();
            }
        }
        if p.wide {
            let mut counted = Vec::new();
            for s in sources {
                counts(&mut g, p, s, &own, &mut counted);
            }
            for i in counted {
                let i = g.find(i);
                g.nodes[i].counts = true;
            }
            for s in sources {
                each_expr(&s.body, &mut |e| {
                    if let (x, k @ 1..0x1_0000) = apart(e)
                        && let Some((i, j @ 0..0x1_0000)) = g.of(x, s, &own)
                    {
                        let i = g.find(i);
                        g.nodes[i].marks.insert(j + k);
                    }
                });
                // One that moves on isn't looking at a place further in.
                each_stmt(&s.body, &mut |x| {
                    if let Stmt::Set(v, e) = x
                        && let (Expr::Var(w), k) = apart(e)
                        && w == v
                    {
                        let i = g.id(Term::Var(s.entry, *v));
                        let i = g.find(i);
                        g.nodes[i].marks.remove(&k);
                    }
                });
            }
        }
        let mut given: BTreeMap<(u32, u32), bool> = BTreeMap::new();
        if p.wide {
            // What functions outside take is only known from what they're given.
            for s in sources {
                let number = |e: &Expr| match e {
                    Expr::Num(n, _) => *n != 0,
                    Expr::Cast(_, x) => !x.is_address() && x.ty(&s.vars).size() < 8,
                    Expr::Un(..) => true,
                    Expr::Bin(o, ..) => !matches!(o, Bin::Add | Bin::Sub),
                    _ => false,
                };
                each_expr(&s.body, &mut |e| {
                    if let Expr::Call(c) = e
                        && let Some(at) = callee(c).filter(|a| !own.contains(a))
                    {
                        for (k, a) in c.args.iter().enumerate() {
                            let address = a.is_address() || a.ty(&s.vars).size() == 8 && !a.ty(&s.vars).is_float();
                            let counted = !address || number(a) || g.of(a, s, &own).is_some_and(|(i, _)| g.nodes[g.find(i)].counts);
                            *given.entry((at, k as u32)).or_insert(true) &= !counted;
                        }
                    }
                });
            }
        }
        let mut out = Self::frozen(&g, sources, p.wide, &outside);
        // The search for 32-bit Visual C++ types a function's own variables by itself.
        if !p.plain {
            out.plain.clear();
        }
        if p.visual && !p.object {
            out.passed(p, sources);
            out.members_hold(sources);
        }
        out.say_called(sources);
        if given.values().any(|g| *g) {
            let l = out.layouts.len();
            out.layouts.push(Layout::bytes());
            out.args.extend(given.into_iter().filter(|g| g.1).map(|(k, _)| (k, l)));
        }
        out
    }

    /// Arguments that calls give addresses, where nothing says of what: any address will do, or
    /// one of characters where some call gives it a text.
    fn passed(&mut self, p: &Program, sources: &[Source]) {
        #[derive(Default)]
        struct Given {
            text: bool,
            address: bool,
            number: bool,
        }
        let mut all: BTreeMap<(u32, u32), Given> = BTreeMap::new();
        for s in sources {
            let (vars, more) = self.locals(s);
            each_expr(&s.body, &mut |e| {
                let Expr::Call(c) = e else { return };
                let at = match c.who {
                    Who::At { at, .. } | Who::Import { at, .. } if !c.varargs => at,
                    _ => return,
                };
                for (k, a) in c.args.iter().enumerate() {
                    let g = all.entry((at, k as u32)).or_default();
                    match a {
                        Expr::Num(0, _) => {}
                        Expr::Text(..) => g.text = true,
                        a if a.is_address() || *a == Expr::This || self.points(a, s, &vars, &more).is_some() => g.address = true,
                        Expr::Bin(Bin::Add, x, _) if self.points(x, s, &vars, &more).is_some() || x.is_address() || **x == Expr::This => g.address = true,
                        a if a.ty(&s.vars) != Ty::Int(4, true) || !matches!(a, Expr::Var(_) | Expr::At(..) | Expr::Call(_)) => g.number = true,
                        _ => {}
                    }
                }
            });
        }
        // What a function counts with it wouldn't be written so.
        for s in sources {
            each_expr(&s.body, &mut |e| {
                if let Expr::Bin(o, a, b) = e
                    && !matches!(o, Bin::Eq | Bin::Ne)
                {
                    for x in [a, b] {
                        if let Expr::Var(v) = **x
                            && let Some(k) = s.params.iter().position(|p| p.1 == Some(v))
                        {
                            all.entry((s.entry, k as u32 + first(s))).or_default().number = true;
                        }
                    }
                }
            });
        }
        let any = self.layouts.len();
        for ty in [Ty::Void, Ty::Int(1, true)] {
            self.layouts.push(Layout { plain: Some(ty), ..Layout::bytes() });
        }
        // A library's says itself.
        let named: BTreeMap<u32, (u32, Vec<Option<bool>>)> =
            p.names.iter().filter_map(|(at, n)| Some((*at, (u32::from(crate::mangled::proto(n)?.ecx), crate::mangled::addresses(n)?)))).collect();
        for (k, g) in all {
            if let Some((object, takes)) = named.get(&k.0).filter(|n| k.1 >= n.0) {
                if let Some(Some(text)) = takes.get((k.1 - object) as usize) {
                    self.args.insert(k, any + usize::from(*text));
                }
            } else if (g.text || g.address) && !g.number {
                self.args.entry(k).or_insert(any + usize::from(g.text));
            }
        }
    }

    /// The structure a member is in, and where in it: itself, or a part of it.
    fn leaf(&self, l: usize, more: &[Layout], at: i32) -> (usize, i32) {
        let (mut l, mut at) = (l, at);
        while let Some(x) = self.layout(l, more) {
            match x.parts.range(..=at).next_back() {
                Some((k, (to, size))) if !x.fields.contains_key(&at) && at < k + size => (l, at) = (*to, at - k),
                _ => break,
            }
        }
        (l, at)
    }

    /// What each word of a structure holds, by what's done with it everywhere: one that's counted
    /// with more than it's gone through is a number, and one that's only ever given addresses is
    /// an address, though nothing says of what.
    fn members_hold(&mut self, sources: &[Source]) {
        #[derive(Default)]
        struct Held {
            number: u32,
            through: u32,
            text: u32,
            address: u32,
        }
        let mut all: BTreeMap<(usize, i32), Held> = BTreeMap::new();
        for s in sources {
            let (vars, more) = self.locals(s);
            let mut note = |e: &Expr, f: &dyn Fn(&mut Held)| {
                if let Expr::At(t, a) = e
                    && t.size() == self.word
                    && !t.is_float()
                    && let Some((l, k)) = self.within(a, s, &vars, &more)
                {
                    f(all.entry(self.leaf(l, &more, k)).or_default());
                }
            };
            each_expr(&s.body, &mut |e| match e {
                Expr::At(_, a) => note(apart(a).0, &|h| h.through += 1),
                Expr::Call(c) if matches!(c.who, Who::At { member: true, .. } | Who::Virtual(_)) => {
                    if let Some(x) = c.args.first() {
                        note(apart(x).0, &|h| h.through += 1);
                    }
                }
                Expr::Bin(o, a, b) => {
                    let ordered = matches!(o, Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge) && a.ty(&s.vars) == Ty::Int(self.word, true);
                    let worked = !(o.compares() || matches!(o, Bin::Add | Bin::Sub | Bin::Both | Bin::Either));
                    let against = |x: &Expr| o.compares() && matches!(x, Expr::Num(n, _) if *n != 0);
                    for (x, y) in [(a, b), (b, a)] {
                        if ordered || worked || against(y) {
                            note(x, &|h| h.number += 1);
                        }
                    }
                }
                _ => {}
            });
            each_stmt(&s.body, &mut |x| {
                let Stmt::Store(t, a, e, _) = x else { return };
                note(apart(a).0, &|h| h.through += 1);
                let there = Expr::At(*t, Box::new(a.clone()));
                match e {
                    Expr::Text(..) => note(&there, &|h| h.text += 1),
                    e if e.is_address() || *e == Expr::This => note(&there, &|h| h.address += 1),
                    Expr::Num(n, _) if *n != 0 => note(&there, &|h| h.number += 1),
                    Expr::Num(..) | Expr::Var(_) | Expr::At(..) | Expr::Call(_) => {}
                    Expr::Bin(Bin::Add | Bin::Sub, x, _) if **x != there => {}
                    _ => note(&there, &|h| h.number += 1),
                }
            });
        }
        let any = self.layouts.len();
        for ty in [Ty::Void, Ty::Int(1, true)] {
            self.layouts.push(Layout { plain: Some(ty), ..Layout::bytes() });
        }
        for ((l, k), h) in all {
            let Some(f) = self.layouts.get_mut(l).and_then(|l| l.fields.get_mut(&k)) else { continue };
            if h.text > h.through.max(h.number) && f.ty.size() == 4 && !f.ty.is_float() {
                f.to = Some(any + 1);
            } else if f.to.is_some() && h.number > h.through {
                f.to = None;
            } else if f.to.is_none() && matches!(f.ty, Ty::Int(4, _)) && h.number < h.text + h.address {
                f.to = Some(any + usize::from(h.text > 0));
            }
        }
    }

    /// `addresses`: what's as wide as an address and never counted with is taken to be one.
    fn frozen(g: &Graph, sources: &[Source], addresses: bool, outside: &BTreeSet<u32>) -> Self {
        let mut out = Self { word: g.word, short: g.short, ..Self::default() };
        // Each class goes by its first member's address, a structure by the first that points to it.
        let mut names: BTreeMap<usize, (bool, u32)> = BTreeMap::new();
        for entry in sources.iter().filter(|s| s.member).map(|s| s.entry).chain(outside.iter().copied()) {
            if let Some(i) = g.ids.get(&Term::Arg(entry, 0)) {
                let n = names.entry(g.find(*i)).or_insert((true, entry));
                n.1 = n.1.min(entry);
            }
        }
        let mut order: Vec<(&Term, usize)> = g.ids.iter().map(|(t, i)| (t, g.find(*i))).collect();
        order.sort_unstable();
        for (t, i) in &order {
            let (Term::Arg(a, _) | Term::Gives(a) | Term::Global(a) | Term::Var(a, _) | Term::Local(a, _) | Term::Table(a)) = t;
            names.entry(*i).or_insert((false, *a));
        }
        let mut index: HashMap<usize, usize> = HashMap::new();
        let mut taken: BTreeMap<String, u32> = BTreeMap::new();
        let bytes = Layout::bytes();
        let text = |i: usize| g.apart && g.nodes[i].text && !g.nodes[i].called;
        for i in 0..g.up.len() {
            if addresses && g.find(i) == i && g.nodes[i].uses.is_empty() && !g.nodes[i].number && !g.nodes[i].counts {
                index.insert(i, out.layouts.len());
                out.layouts.push(bytes.clone());
            }
            if text(i) && g.find(i) == i {
                index.insert(i, out.layouts.len());
                out.layouts.push(Layout { plain: Some(Ty::Int(1, true)), ..bytes.clone() });
                continue;
            }
            let known = g.apart && (g.nodes[i].called || names.get(&i).is_some_and(|n| n.0));
            if g.find(i) != i || g.nodes[i].uses.is_empty() && g.nodes[i].parts.is_empty() && !known {
                continue;
            }
            let (class, a) = names.get(&i).copied().unwrap_or((false, 0));
            let mut name = format!("{}_{a:08x}", if class { "Class" } else { "Data" });
            let n = taken.entry(name.clone()).or_default();
            *n += 1;
            if *n > 1 {
                name.push_str(&format!("_{n}"));
            }
            let mut uses = g.nodes[i].uses.clone();
            if g.apart {
                // A fraction by no more than having had nothing put there, where a pointer is kept too.
                let never: Vec<i32> =
                    uses.iter().filter(|(k, n)| k.1 == Ty::Float(4) && **n == 0 && g.nodes[i].holds.contains_key(&k.0)).map(|(k, _)| k.0).collect();
                for k in never {
                    uses.remove(&(k, Ty::Float(4)));
                    uses.entry((k, INT)).or_default();
                }
            }
            if addresses {
                // A place that only its address is used of has something in it all the same.
                let new = |k: &&i32| !uses.keys().any(|(j, t)| (*j..*j + t.size() as i32).contains(*k));
                let marks: Vec<i32> = g.nodes[i].marks.iter().filter(new).copied().collect();
                uses.extend(marks.into_iter().map(|k| ((k, Ty::Int(1, true)), 0)));
            }
            let mut l = Layout::of(name, &uses, class || g.nodes[i].room.is_some_and(|n| n > 4) || !g.nodes[i].parts.is_empty(), g.short);
            l.room = g.nodes[i].room.or_else(|| (!g.nodes[i].parts.is_empty()).then(|| g.size(i)));
            if !l.fields.is_empty() || !g.nodes[i].parts.is_empty() || known {
                index.insert(i, out.layouts.len());
                out.layouts.push(l);
            }
        }
        let mut inner: BTreeMap<usize, Vec<(i32, usize, i32)>> = BTreeMap::new();
        for (i, l) in &index {
            for (k, x) in &g.nodes[*i].parts {
                let x = g.find(*x);
                if let Some(to) = index.get(&x).copied() {
                    inner.entry(*l).or_default().push((*k, to, g.size(x)));
                }
            }
        }
        let texts: BTreeSet<usize> = index.iter().filter(|x| text(*x.0)).map(|x| *x.1).collect();
        for (l, parts) in inner.into_iter().filter(|x| !texts.contains(&x.0)) {
            for (k, to, size) in parts.into_iter().filter(|p| !texts.contains(&p.1)) {
                out.put_part(l, k, to, size);
            }
        }
        for (i, l) in index.iter().filter(|x| !text(*x.0)) {
            for (k, x) in &g.nodes[*i].holds {
                if let (Some(to), Some(f)) = (index.get(&g.find(*x)), out.layouts[*l].fields.get_mut(k))
                    && f.ty.size() == g.word
                    && !f.ty.is_float()
                {
                    f.to = Some(*to);
                    f.ty = Ty::Int(g.word, true);
                    out.layouts[*l].plain = None;
                }
            }
        }
        out.given_by = Self::given_by(g, &index);
        for (t, i) in order {
            let Some(l) = index.get(&i).copied() else { continue };
            match t {
                Term::Var(a, v) => {
                    out.plain.insert((*a, *v), l);
                }
                Term::Arg(a, k) => {
                    out.args.insert((*a, *k), l);
                }
                Term::Gives(a) => {
                    out.gives.insert(*a, l);
                }
                Term::Global(a) => {
                    out.globals.insert(*a, l);
                }
                _ => {}
            }
        }
        for s in sources.iter().filter(|s| s.member) {
            if let Some(l) = out.args.get(&(s.entry, 0)) {
                out.members.insert(s.entry, *l);
            }
        }
        for at in outside {
            if let Some(l) = out.args.get(&(*at, 0)) {
                out.members.insert(*at, *l);
            }
        }
        out
    }

    /// With the program's classes, each a layout of its own members: what points to an object of one
    /// goes by which class it is, not by all that anything reads through pointers like it.
    pub fn with_classes(mut self, c: Classes, sources: &[Source]) -> Self {
        // What's still only known by how it's used isn't one of them.
        for l in &mut self.layouts {
            if let Some(rest) = l.name.strip_prefix("Class_") {
                l.name = format!("Data_{rest}_");
            }
        }
        let first_of = self.layouts.len();
        self.of_class = (0..c.list.len()).map(|k| first_of + k).collect();
        let mut uses = crate::classes::uses_of(&c, sources);
        // What a member points to was worked out with the rest, where that isn't an object.
        let mut before: BTreeMap<usize, usize> = BTreeMap::new();
        for (f, (class, _)) in &c.of {
            if let Some(l) = self.args.get(&(*f, 0)) {
                before.entry(*class).or_insert(*l);
            }
        }
        for (k, class) in c.list.iter().enumerate() {
            let from = class.parent.and_then(|p| c.list[p].size).unwrap_or(if class.table.is_some() { self.word as i32 } else { 0 });
            let mut own = uses.remove(&k).unwrap_or_default();
            own.retain(|(at, t), _| *at >= from && class.size.is_none_or(|s| at + t.size() as i32 <= s));
            let mut l = Layout::of(c.name(k), &own, true, self.short);
            for (at, f) in &mut l.fields {
                if f.ty.size() != self.word || f.ty.is_float() {
                    continue;
                }
                let known = || self.layouts.get(*before.get(&k)?)?.fields.get(at)?.to;
                f.to = c.of_field(k, *at).map(|o| first_of + o).or_else(known);
            }
            l.class = Some(k);
            l.base = class.parent.map(|p| first_of + p);
            l.plain = None;
            self.layouts.push(l);
        }
        for s in sources {
            for v in 0..s.vars.len() {
                if let Some(k) = c.of_var(s.entry, v) {
                    self.plain.insert((s.entry, v), first_of + k);
                }
            }
            for (k, (_, v)) in s.params.iter().enumerate() {
                if let Some(o) = v.and_then(|v| c.of_var(s.entry, v)) {
                    self.args.insert((s.entry, k as u32 + first(s)), first_of + o);
                }
            }
            if let Some(o) = c.given(s.entry) {
                self.gives.insert(s.entry, first_of + o);
            }
            self.takes.insert(s.entry, s.params.len());
        }
        for (f, (class, is)) in &c.of {
            self.args.insert((*f, 0), first_of + class);
            self.members.insert(*f, first_of + class);
            // How those in a table are declared is the same in every class.
            if matches!(is, crate::classes::Is::Virtual(_)) {
                self.args.retain(|(at, k), _| at != f || *k == 0);
                self.gives.remove(f);
            }
        }
        self.classes = Some(c);
        self.say_called(sources);
        self
    }

    /// The layout a class is.
    pub fn layout_of(&self, class: usize) -> Option<usize> {
        self.of_class.get(class).copied()
    }

    /// A member of a structure, or of what it's built on.
    pub fn field<'a>(&'a self, l: usize, more: &'a [Layout], at: i32) -> Option<&'a Field> {
        let mut l = self.layout(l, more)?;
        loop {
            if let Some(f) = l.fields.get(&at) {
                return Some(f);
            }
            if let Some((k, (to, size))) = l.parts.range(..=at).next_back()
                && at < k + size
            {
                return self.field(*to, more, at - k);
            }
            l = self.layout(l.base?, more)?;
        }
    }

    /// How a member is reached by its name from the structure it's in, or in a part of.
    pub fn path(&self, l: usize, more: &[Layout], at: i32) -> String {
        let mut out = String::new();
        let (mut l, mut at) = (l, at);
        while let Some(x) = self.layout(l, more) {
            if !x.fields.contains_key(&at)
                && let Some((k, (to, size))) = x.parts.range(..=at).next_back()
                && at < k + size
            {
                out.push_str(&format!("field_{k:x}."));
                (l, at) = (*to, at - k);
                continue;
            }
            break;
        }
        out + &format!("field_{at:x}")
    }

    /// Where a pointer to one plain type points.
    pub fn plain_of(&self, t: Ty) -> Option<usize> {
        self.layouts.iter().rposition(|l| l.plain == Some(t))
    }

    /// How many bytes an object of a member function's class has, as far as anyone looks at it.
    pub fn size_of(&self, member: u32) -> i32 {
        self.members.get(&member).and_then(|l| self.layouts.get(*l)).map_or(0, Layout::size)
    }

    /// Whether all of the part a place is in, if it's in one, is among the first so many bytes.
    pub fn among(&self, l: usize, more: &[Layout], at: i32, bytes: i32) -> bool {
        let part = self.layout(l, more).and_then(|x| x.parts.range(..=at).next_back());
        part.is_none_or(|(k, (_, size))| at >= k + size || k + size <= bytes)
    }

    /// The part that starts at a place and is a given structure, as it's reached by name.
    pub fn part(&self, l: usize, more: &[Layout], at: i32, want: &dyn Fn(usize) -> bool) -> Option<String> {
        let mut out = String::new();
        let (mut l, mut at) = (l, at);
        loop {
            let (k, (to, size)) = self.layout(l, more)?.parts.range(..=at).next_back()?;
            if at >= k + size {
                return None;
            }
            out.push_str(&format!("field_{k:x}"));
            if at == *k && want(*to) {
                return Some(out);
            }
            out.push('.');
            (l, at) = (*to, at - k);
        }
    }

    /// What a function gives a pointer to.
    pub fn given(&self, at: u32) -> Option<usize> {
        self.gives.get(&at).copied()
    }

    pub fn arg(&self, at: u32, k: usize) -> Option<usize> {
        self.args.get(&(at, k as u32)).copied()
    }

    /// The class a function is a member of.
    pub fn class(&self, at: u32) -> Option<usize> {
        self.members.get(&at).copied()
    }

    /// What each variable of a function points to, with layouts of the function's own for those
    /// nothing outside it says anything about: numbered on from the program's.
    pub fn locals(&self, s: &Source) -> (BTreeMap<Var, usize>, Vec<Layout>) {
        let mut l = Locals { t: self, s, vars: BTreeMap::new() };
        for (k, (_, v)) in s.params.iter().enumerate() {
            if let (Some(v), Some(x)) = (v, self.arg(s.entry, k + first(s) as usize)) {
                l.vars.insert(*v, x);
            }
        }
        l.spread();
        for (v, x) in s.vars.iter().enumerate() {
            if x.role == Role::Local
                && x.ty.size() == self.word
                && !x.ty.is_float()
                && let Some(k) = self.plain.get(&(s.entry, v))
            {
                l.vars.entry(v).or_insert(*k);
            }
        }
        // Those left are known only by what's done through them here.
        let mut uses: BTreeMap<Var, BTreeMap<(i32, Ty), u32>> = BTreeMap::new();
        let mut note = |t: Ty, a: &Expr| {
            let (v, k) = match apart(a) {
                (Expr::Var(v), k) => (*v, k),
                (Expr::Local(v, j), k) => (*v, j + k),
                _ => return,
            };
            *uses.entry(v).or_default().entry((k, t)).or_default() += 1;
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
        let mut more = Vec::new();
        for (v, u) in uses {
            let object = s.vars.get(v).is_some_and(|s| matches!(s.role, Role::Object(_)));
            let pointer = s.vars.get(v).is_some_and(|s| s.role == Role::Local);
            if (object || pointer) && !l.vars.contains_key(&v) {
                let made = Layout::of(format!("Local_{:08x}_{v}", s.entry), &u, object && !self.single, self.short);
                if !made.fields.is_empty() {
                    l.vars.insert(v, self.layouts.len() + more.len());
                    more.push(made);
                }
            }
        }
        l.spread();
        (l.vars, more)
    }

    /// What an expression points to the start of, given what a function's variables do.
    pub fn points(&self, e: &Expr, s: &Source, vars: &BTreeMap<Var, usize>, more: &[Layout]) -> Option<usize> {
        match e {
            Expr::Var(v) => vars.get(v).copied(),
            Expr::Local(v, 0) if matches!(s.vars.get(*v)?.role, Role::Object(_)) => vars.get(v).copied(),
            Expr::This => vars.get(&THIS).map_or_else(|| self.class(s.entry), |l| Some(*l).filter(|l| *l != THIS)),
            Expr::Outer => self.class(s.entry),
            Expr::Global(a) => self.globals.get(a).copied(),
            Expr::Cast(t, x) if t.size() == self.word && !t.is_float() => self.points(x, s, vars, more),
            Expr::Bin(Bin::Add, x, y) if scaled(y) => self.points(x, s, vars, more),
            Expr::Bin(Bin::Add, _, y) if matches!(**y, Expr::Num(..)) => {
                let (l, k) = self.within(e, s, vars, more)?;
                let (at, (to, _)) = self.layout(l, more)?.parts.range(..=k).next_back()?;
                (at == &k).then_some(*to)
            }
            Expr::Made(k, c) => self.handed_by(*k, c),
            Expr::Call(c) if matches!(c.who, Who::Pointer { .. }) => self.signature(c, s, vars, more)?.gives.1,
            Expr::Call(c) => self.gives.get(&callee(c)?).copied().filter(|_| self.word == 4 || c.gives.size() == self.word),
            Expr::At(t, a) if t.size() == self.word && !t.is_float() => {
                if let Some(v) = parameter(a, s) {
                    return vars.get(&v).copied();
                }
                let (l, k) = self.within(a, s, vars, more)?;
                self.field(l, more, k)?.to
            }
            _ => None,
        }
    }

    /// The structure an address is in, and where in it.
    /// The structure a call gives back, where it's known to be one of that size.
    pub fn handed_by(&self, k: usize, c: &Call) -> Option<usize> {
        let n = k.checked_sub(PLAIN).filter(|n| *n < PLAIN)?;
        let Who::At { at, member, .. } = c.who else { return None };
        self.arg(at, usize::from(member)).filter(|l| self.layouts[*l].is_whole(n as u32))
    }

    /// The structure of so many bytes that an address is of.
    pub fn sized(&self, e: &Expr, s: &Source, vars: &BTreeMap<Var, usize>, more: &[Layout], n: u32) -> Option<usize> {
        let (mut l, mut k) = self.within(e, s, vars, more)?;
        loop {
            let x = self.layout(l, more)?;
            if k == 0 && x.size() == n as i32 {
                return x.is_whole(n).then_some(l);
            }
            let (at, (to, _)) = x.parts.range(..=k).next_back()?;
            (l, k) = (*to, k - at);
        }
    }

    pub fn within(&self, a: &Expr, s: &Source, vars: &BTreeMap<Var, usize>, more: &[Layout]) -> Option<(usize, i32)> {
        if let Some((a, k)) = called::before(a) {
            return Some((self.globals.get(&a.wrapping_add_signed(k)).copied()?, 0));
        }
        let (x, k) = apart(a);
        if let Expr::Local(v, j) = x {
            return Some((self.points(&Expr::Local(*v, 0), s, vars, more)?, j + k));
        }
        Some((self.points(x, s, vars, more)?, k))
    }

    /// A word that nothing's known of in a structure of so many bytes, by its name there.
    pub fn unknown(&self, l: usize, more: &[Layout], at: i32, most: Option<i32>) -> Option<String> {
        let x = self.layout(l, more).filter(|x| x.plain.is_none() && x.class.is_none())?;
        if let Some((k, (to, size))) = x.parts.range(..=at).next_back()
            && at < k + size
        {
            return Some(format!("field_{k:x}.{}", self.unknown(*to, more, at - k, Some(*size))?));
        }
        let ends = |k: &i32, f: &Field| k + f.ty.bytes(self.short) as i32;
        let before = x.fields.range(..=at).next_back().map_or(0, |(k, f)| ends(k, f)).max(x.parts.range(..=at).next_back().map_or(0, |(k, p)| k + p.1));
        let next = x.fields.range(at + 1..).next().map(|f| *f.0).into_iter().chain(x.parts.range(at + 1..).next().map(|p| *p.0)).min();
        let next = next.or(most.or(x.room))?;
        let from = (before + 3) / 4 * 4;
        (at % 4 == 0 && from <= at && at + 4 <= next && most.is_none_or(|m| at + 4 <= m)).then(|| format!("unknown_{from:x}[{}]", (at - from) / 4))
    }

    pub fn layout<'a>(&'a self, l: usize, more: &'a [Layout]) -> Option<&'a Layout> {
        self.layouts.get(l).or_else(|| more.get(l.checked_sub(self.layouts.len())?))
    }
}

/// The variables that are given more than one thing.
fn varied(g: &mut Graph, sources: &[Source]) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for s in sources {
        let mut times: HashMap<Var, u32> = HashMap::new();
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Set(v, e) = x
                && !matches!(e, Expr::Num(..))
                && !matches!(apart(e).0, Expr::Var(w) if w == v)
            {
                *times.entry(*v).or_default() += 1;
            }
        });
        let param = |v: &Var| matches!(s.vars.get(*v).map(|x| &x.role), Some(Role::Param(_)));
        out.extend(times.into_iter().filter(|(v, n)| *n > 1 || param(v)).map(|(v, _)| g.id(Term::Var(s.entry, v))));
    }
    out
}

/// What's counted with, so isn't an address, however many bytes it has.
fn counts(g: &mut Graph, p: &Program, s: &Source, own: &BTreeSet<u32>, out: &mut Vec<usize>) {
    let word = g.word;
    let library = |c: &Call| callee(c).and_then(|at| p.known.get(&at));
    // Something only a number is.
    let number = |e: &Expr| match e {
        Expr::Num(n, _) => *n != 0,
        Expr::Cast(t, x) => !t.is_float() && !x.is_address() && x.ty(&s.vars).size() < word,
        Expr::Un(..) => true,
        Expr::Bin(o, a, b) => {
            !matches!(o, Bin::Add | Bin::Sub) || matches!((&**a, &**b), (Expr::Cast(_, x), Expr::Cast(_, y)) if !x.is_address() && !y.is_address())
        }
        Expr::Call(c) => library(c).is_some_and(|k| !k.gives_pointer()),
        _ => false,
    };
    let mut note = |g: &mut Graph, e: &Expr| {
        if e.ty(&s.vars).size() == word
            && let Some((i, 0)) = g.of(e, s, own)
        {
            out.push(i);
        }
    };
    each_stmt(&s.body, &mut |x| match x {
        Stmt::Set(v, e) if number(e) => note(g, &Expr::Var(*v)),
        // Counted up, with nothing looked at there.
        Stmt::Set(v, Expr::Bin(Bin::Add | Bin::Sub, a, b)) if **a == Expr::Var(*v) && matches!(**b, Expr::Num(..)) => note(g, &Expr::Var(*v)),
        Stmt::Store(t, a, e, _) if t.size() == word && !t.is_float() => {
            let there = Expr::At(*t, Box::new(a.clone()));
            let up = matches!(e, Expr::Bin(Bin::Add | Bin::Sub, x, y) if **x == there && matches!(**y, Expr::Num(..)));
            if number(e) || up {
                note(g, &there);
            }
        }
        Stmt::Return(Some(e)) if number(e) => {
            let i = g.id(Term::Gives(s.entry));
            g.nodes[i].counts = true;
        }
        _ => {}
    });
    each_expr(&s.body, &mut |e| match e {
        Expr::Bin(o, a, b) => {
            let signed = matches!(o, Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge) && matches!(crate::tree::together(a.ty(&s.vars), b.ty(&s.vars)), Ty::Int(_, true));
            let counted = signed || !(o.compares() || matches!(o, Bin::Add | Bin::Sub | Bin::Both | Bin::Either));
            for (x, y) in [(a, b), (b, a)] {
                if counted || o.compares() && number(y) {
                    note(g, x);
                }
            }
        }
        Expr::Cast(t, a) if t.size() < word || t.is_float() => note(g, a),
        Expr::Un(o, a) if *o != crate::tree::Un::No => note(g, a),
        Expr::Call(c) => {
            let Some(known) = library(c) else { return };
            for (_, a) in c.args.iter().take(known.takes(word).len()).enumerate().filter(|(k, _)| known.pointer(*k).is_none()) {
                note(g, a);
            }
        }
        _ => {}
    });
}

/// The place an address starts from.
pub fn base(a: &Expr) -> &Expr {
    apart(a).0
}

struct Locals<'a> {
    t: &'a Types,
    s: &'a Source,
    vars: BTreeMap<Var, usize>,
}

impl Locals<'_> {
    /// Along assignments, both ways, and from what's passed on.
    fn spread(&mut self) {
        let kept: Vec<bool> = self
            .s
            .vars
            .iter()
            .map(|v| (v.role == Role::Local && v.ty.size() == self.t.word && !v.ty.is_float()) || matches!(v.role, Role::Object(_)))
            .collect();
        for _ in 0..6 {
            let mut found: Vec<(Var, usize)> = Vec::new();
            {
                let points = |e: &Expr| self.t.points(e, self.s, &self.vars, &[]);
                let mut learn = |e: &Expr, l: Option<usize>| {
                    if let (Expr::Var(v) | Expr::Local(v, 0), Some(l)) = (e, l)
                        && kept.get(*v) == Some(&true)
                        && !self.vars.contains_key(v)
                    {
                        found.push((*v, l));
                    }
                };
                each_stmt(&self.s.body, &mut |x| match x {
                    Stmt::Set(v, e) => {
                        learn(&Expr::Var(*v), points(e));
                        if matches!(e, Expr::Var(_)) {
                            learn(e, points(&Expr::Var(*v)));
                        }
                    }
                    Stmt::CopyAll(n, a, b) => {
                        for (x, y) in [(a, b), (b, a)] {
                            if let Expr::Local(v, 0) = x
                                && matches!(self.s.vars.get(*v).map(|v| &v.role), Some(Role::Object(b)) if b == n)
                            {
                                learn(x, self.t.sized(y, self.s, &self.vars, &[], *n));
                            }
                        }
                    }
                    Stmt::Store(t, a, e, _) if matches!(e, Expr::Var(_)) => learn(e, points(&Expr::At(*t, Box::new(a.clone())))),
                    _ => {}
                });
                each_expr(&self.s.body, &mut |e| {
                    if let Expr::Call(c) = e
                        && let Some(at) = callee(c)
                    {
                        for (k, a) in c.args.iter().enumerate() {
                            learn(a, self.t.arg(at, k));
                        }
                    }
                });
            }
            let before = self.vars.len();
            for (v, l) in found {
                self.vars.entry(v).or_insert(l);
            }
            if self.vars.len() == before {
                break;
            }
        }
    }
}

/// Arguments something is done through, in the function or in one it passes them on to. One that
/// takes any pointer at all, to free it or keep it, says nothing about what it points to.
fn followed(sources: &[Source], own: &BTreeSet<u32>) -> HashSet<(u32, u32)> {
    let mut out: HashSet<(u32, u32)> = HashSet::new();
    let mut passed: Vec<((u32, u32), (u32, u32))> = Vec::new();
    for s in sources {
        let which = |e: &Expr| match base(e) {
            Expr::This => Some(0),
            Expr::Var(v) => s.params.iter().position(|p| p.1 == Some(*v)).map(|k| k as u32 + first(s)),
            _ => None,
        };
        // Copies of an argument stand for it.
        let mut copies: HashMap<Var, u32> = HashMap::new();
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Set(v, e) = x
                && let Some(k) = which(e)
            {
                copies.insert(*v, k);
            }
        });
        let which = |e: &Expr| which(e).or_else(|| if let Expr::Var(v) = base(e) { copies.get(v).copied() } else { None });
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Store(_, a, ..) = x
                && let Some(k) = which(a)
            {
                out.insert((s.entry, k));
            }
        });
        each_expr(&s.body, &mut |e| match e {
            Expr::At(_, a) => {
                if let Some(k) = which(a) {
                    out.insert((s.entry, k));
                }
            }
            Expr::Call(c) => {
                if let Some(at) = callee(c).filter(|a| own.contains(a)) {
                    for (j, a) in c.args.iter().enumerate() {
                        if let Some(k) = which(a) {
                            passed.push(((s.entry, k), (at, j as u32)));
                        }
                    }
                }
            }
            _ => {}
        });
    }
    loop {
        let before = out.len();
        for (from, to) in &passed {
            if out.contains(to) {
                out.insert(*from);
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// The arguments functions use as fractions. A caller that only hands on what's in memory doesn't
/// show it.
pub fn fractions(sources: &[Source]) -> BTreeSet<(u32, usize)> {
    let of = |s: &Source| {
        let is = |p: &(Ty, Option<Var>)| p.1.map_or(p.0, |v| s.vars.get(v).map_or(p.0, |x| x.ty)) == Ty::Float(4);
        s.params.iter().enumerate().filter(|(_, p)| is(p)).map(|(k, _)| (s.entry, k)).collect::<Vec<_>>()
    };
    sources.iter().flat_map(of).collect()
}

/// The functions that give back what a comparison came to, or another such function, wherever they return.
///
/// Not one whose code shows the comparison made a byte and no more.
pub fn bools(sources: &[Source], bytes_only: &BTreeSet<u32>) -> BTreeSet<u32> {
    let bytes = |s: &&Source| matches!(s.gives, Some(Ty::Int(1, _) | Ty::Bool));
    let mut out: BTreeSet<u32> = sources.iter().filter(bytes).filter(|s| !bytes_only.contains(&s.entry)).map(|s| s.entry).collect();
    loop {
        let before = out.len();
        let kept: BTreeSet<u32> = sources.iter().filter(|s| out.contains(&s.entry) && truth(s, &out)).map(|s| s.entry).collect();
        out = kept;
        if out.len() == before {
            return out;
        }
    }
}

/// Whether all a function returns is true or false, and some of it can only be that.
fn truth(s: &Source, known: &BTreeSet<u32>) -> bool {
    let (mut all, mut sure) = (true, false);
    let mut sets: HashMap<Var, Vec<Expr>> = HashMap::new();
    let mut todo: Vec<Expr> = Vec::new();
    each_stmt(&s.body, &mut |x| match x {
        Stmt::Set(v, e) => sets.entry(*v).or_default().push(e.clone()),
        Stmt::Return(Some(e)) => todo.push(e.clone()),
        Stmt::Return(None) => all = false,
        _ => {}
    });
    let mut seen = HashSet::new();
    while let Some(e) = todo.pop() {
        match e {
            Expr::Cast(Ty::Int(1, _), x) => todo.push(*x),
            Expr::Num(0 | 1, _) => {}
            Expr::Choose(_, a, b) => todo.extend([*a, *b]),
            Expr::Var(v) if matches!(s.vars.get(v).map(|x| &x.role), Some(Role::Local)) => {
                if seen.insert(v) {
                    match sets.get(&v) {
                        Some(l) => todo.extend(l.iter().cloned()),
                        None => all = false,
                    }
                }
            }
            Expr::Call(c) if matches!(c.who, Who::At { at, .. } if known.contains(&at)) => sure = true,
            e if e.ty(&s.vars) == Ty::Bool => sure = true,
            _ => all = false,
        }
    }
    all && sure
}

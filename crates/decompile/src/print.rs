//! The source tree as C++ text, each function a file of its own with what it uses declared.

use crate::classes::Is;
use crate::language::{Language, Own, Places, VISUAL};
use crate::program::Program;
use crate::scope::{NEW, assigned};
use crate::tree::{Bin, Call, Expr, INT, Loop, PLAIN, RETURNED, Role, Source, Stmt, Thing, Ty, Un, Var, Where, Who, Whole, each_expr, each_stmt};
use crate::types::{Layout, THIS, Types, base, scaled};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

mod classes;
pub mod made;
mod short;

use short::own_change;

/// The program's class for an object, and what tells its constructor apart ([`made::Class`]).
type Shared = (String, Option<String>);

struct Printer<'a> {
    p: &'a Program,
    s: &'a Source,
    out: String,
    /// Each callee's parameter types, as the calls here agree on them.
    args: BTreeMap<(u32, usize), Vec<Ty>>,
    /// The same for calls that make objects.
    made: BTreeMap<u32, (Call, Vec<Ty>, String)>,
    /// Table slots called: offset, parameters and result, a class made for each.
    tables: Vec<(u32, Vec<Ty>, Ty)>,
    /// Those that hand back an object, with its class.
    handing: Vec<(u32, Vec<Ty>, String)>,
    /// Writing the constructor of the object that's handed back: `this` is the object, and the
    /// function's own object is `self`.
    inside: bool,
    /// Writing the constructor of an object in the function: `this` is that object.
    making: bool,
    /// The objects that are there only inside the constructor being written.
    within: BTreeSet<Var>,
    /// Which of the objects passed by value each variable was last.
    passing: BTreeMap<Var, usize>,
    /// Writing a destructor's body.
    ending: bool,
    l: &'a Language,
    t: &'a Types,
    /// What each source's variables point to.
    vars: BTreeMap<u32, (BTreeMap<Var, usize>, Vec<Layout>)>,
    /// Structures the file names, and the fields of those it looks into.
    named: RefCell<BTreeSet<String>>,
    /// Functions called several ways, where each way needs a name.
    several: BTreeSet<u32>,
    /// Those declared once for all of them, with no word on what most arguments are.
    loose: BTreeSet<u32>,
    /// Functions used by a name that isn't a class's.
    outside: BTreeSet<u32>,
    /// Variables that point to numbers one after another, and what each is ([`Language::short`]).
    elements: BTreeMap<Var, Ty>,
    /// See [`short::strides`].
    strides: BTreeMap<usize, i32>,
    /// Places on the stack that are arrays, and of what (the same).
    arrays: BTreeMap<Var, Ty>,
    used: RefCell<BTreeMap<String, String>>,
    /// Member functions declared, by class.
    members: BTreeMap<String, String>,
    /// Data declared as the number it is.
    scalars: BTreeMap<u32, Ty>,
    /// The constructor of a class between the function's and its parent, and where its members end.
    unseen: Option<(String, String, i32)>,
    /// That class's constructor is being written, where `this` is its own.
    in_unseen: bool,
    /// Library functions called here with fewer arguments than they take.
    unlike: BTreeSet<u32>,
    /// The structure that the class being written is built on.
    built: Option<usize>,
    /// Which stretches of an object being made or ended are written as its class's own members,
    /// between the parts that have constructors and destructors.
    own_members: Vec<(i32, i32)>,
    /// The argument that says where to put the structure given back, where it's written as given.
    back: Option<Var>,
    /// Where the destructors are of classes nobody knows, for a `delete` of one.
    ended: RefCell<BTreeSet<usize>>,
    /// How each object with a destructor is made and ended.
    notes: Vec<made::Note>,
    /// The program's class for such an object, by its state.
    shared: BTreeMap<usize, Shared>,
    classes: &'a made::Made,
    /// The constructors each has here.
    makes: BTreeMap<String, String>,
    /// Those written out, and their constructors.
    written: BTreeSet<String>,
    /// The same for each object passed by value, by its place among them.
    passed_as: BTreeMap<usize, Shared>,
    /// The members that do something with a value on the way, by its state, and of what structure.
    done_as: BTreeMap<usize, (String, usize)>,
    /// The function's own arguments that are such objects, and the structure each is.
    objects: BTreeMap<Var, usize>,
    /// The structure each part with a class of the program's is, by its state.
    parts_on: BTreeMap<usize, usize>,
    /// And for the arguments of functions called here that are one.
    passed_at: BTreeMap<(u32, usize), String>,
}

pub fn function_name(a: u32) -> String {
    format!("sub_{a:08x}")
}

/// The same for one of several functions that are in one place.
fn apart_name(a: u32, k: usize) -> String {
    format!("{}{}_{k}", crate::seen::OF, function_name(a))
}

/// The whole file.
pub fn print(p: &Program, t: &Types, s: &Source) -> String {
    print_in(p, t, s, &VISUAL)
}

/// The same in another compiler's language.
pub fn print_in(p: &Program, t: &Types, s: &Source, l: &Language) -> String {
    if t.made.is_empty() { printed(p, t, s, l, &t.made).out } else { printed(p, t, &t.made.fitted(p, t, s, l), l, &t.made).out }
}

fn printed<'a>(p: &'a Program, t: &'a Types, s: &'a Source, l: &'a Language, classes: &'a made::Made) -> Printer<'a> {
    let mut pr = Printer {
        l,
        p,
        s,
        out: String::new(),
        args: BTreeMap::new(),
        made: BTreeMap::new(),
        tables: Vec::new(),
        handing: Vec::new(),
        inside: false,
        making: false,
        within: BTreeSet::new(),
        passing: BTreeMap::new(),
        ending: false,
        t,
        vars: BTreeMap::new(),
        named: RefCell::default(),
        several: BTreeSet::new(),
        loose: BTreeSet::new(),
        outside: BTreeSet::new(),
        elements: BTreeMap::new(),
        strides: BTreeMap::new(),
        arrays: BTreeMap::new(),
        used: RefCell::default(),
        members: BTreeMap::new(),
        scalars: BTreeMap::new(),
        unseen: None,
        in_unseen: false,
        built: None,
        own_members: Vec::new(),
        back: None,
        unlike: BTreeSet::new(),
        ended: RefCell::default(),
        notes: Vec::new(),
        shared: BTreeMap::new(),
        classes,
        written: BTreeSet::new(),
        makes: BTreeMap::new(),
        passed_as: BTreeMap::new(),
        objects: BTreeMap::new(),
        parts_on: BTreeMap::new(),
        done_as: BTreeMap::new(),
        passed_at: BTreeMap::new(),
    };
    for s in pr.sources() {
        let mut vars = t.locals(s);
        // A string that a constructor takes.
        s.consts.keys().for_each(|v| _ = vars.0.remove(v));
        let texts = s.consts.iter().filter(|c| matches!(c.1.1, Expr::Text(..)));
        vars.0.extend(texts.filter_map(|c| Some((*c.0, t.plain_of(Ty::Int(1, true))?))));
        pr.vars.insert(s.entry, vars);
        if pr.linked() {
            each_expr(&s.body, &mut |e| {
                if let Expr::Call(c) = e
                    && let Who::At { at, .. } = &c.who
                    && p.known.get(at).is_some_and(|k| c.args.len() < k.takes(4).len())
                {
                    pr.unlike.insert(*at);
                }
            });
        }
    }
    if l.short {
        pr.strides = if !l.far { short::strides(s, t, &pr.vars) } else { BTreeMap::new() };
        pr.elements = if l.far { BTreeMap::new() } else { short::elements(s, &pr.vars) };
        pr.arrays = short::arrays(s);
    }
    pr.arrays.extend(s.buffer.map(|v| (v, Ty::Int(1, true))));
    if l.habits.places != Places::Unknown || l.short || pr.linked() {
        pr.scalars = scalars(p, s);
    }
    pr.file();
    pr
}

/// The program's data that this function only reads and writes whole, as numbers of one size.
fn scalars(p: &Program, s: &Source) -> BTreeMap<u32, Ty> {
    let mut seen: BTreeMap<u32, (usize, usize, Option<Ty>)> = BTreeMap::new();
    let mut whole = |a: u32, t: Ty| {
        let e = seen.entry(a).or_insert((0, 0, Some(t)));
        e.1 += 1;
        if e.2.is_some_and(|x| x.size() != t.size() || x.is_float() != t.is_float()) {
            e.2 = None;
        }
    };
    let mut every: Vec<u32> = Vec::new();
    each_expr(&s.body, &mut |e| match e {
        Expr::At(t, a) if let Expr::Global(a) = **a => whole(a, *t),
        Expr::Global(a) => every.push(*a),
        _ => {}
    });
    each_stmt(&s.body, &mut |x| {
        if let Stmt::Store(t, Expr::Global(a), ..) = x {
            whole(*a, *t);
        }
    });
    for a in every {
        if let Some(e) = seen.get_mut(&a) {
            e.0 += 1;
        }
    }
    // Where some data is known to be small, the rest is known not to be.
    let fits = |a: &u32| p.small.is_empty() || p.small.contains(a);
    seen.into_iter().filter(|(a, (all, own, _))| all == own && fits(a)).filter_map(|(a, (.., t))| Some((a, t?))).collect()
}

/// A constructor's arguments, with what tells it apart before them.
fn marked(mark: Option<&String>, args: String) -> String {
    match mark {
        Some(m) if args.is_empty() => format!("({m}*)0"),
        Some(m) => format!("({m}*)0, {args}"),
        None => args,
    }
}

/// A member's body from inside its class, a step further out. Its variables already are.
fn nearer(t: &str) -> String {
    let inner = |l: &str| l.starts_with("        ") || matches!(l.trim_start().chars().next(), Some('~' | '}'));
    t.lines().map(|l| format!("{}\n", l.strip_prefix("    ").filter(|_| inner(l)).unwrap_or(l))).collect()
}

/// The constants that a constructor takes, by their number.
fn make_consts(make: &[Stmt], s: &Source) -> Vec<(usize, Expr)> {
    let mut out: BTreeMap<Var, (usize, Expr)> = BTreeMap::new();
    each_expr(make, &mut |e| {
        if let Expr::Var(v) = e
            && let Some(c) = s.consts.get(v)
        {
            out.insert(*v, c.clone());
        }
    });
    out.into_values().collect()
}

/// A callee's declarations are told apart by how many arguments each takes, and by the classes
/// among them that have constructors of their own.
fn arity(types: &[Ty]) -> usize {
    let own = |(k, t): (usize, &Ty)| if let Ty::Class(_, by) = t { (*by as usize).wrapping_mul(k + 1) << 6 } else { 0 };
    types.iter().enumerate().map(own).fold(types.len(), usize::wrapping_add)
}

fn key(who: &Who) -> Option<u32> {
    match who {
        Who::At { at, .. } | Who::Import { at, .. } => Some(*at),
        // Not the constructor's own number: it's declared another way.
        Who::New { at, .. } => Some(*at | 1 << 31),
        _ => None,
    }
}

const KNOWN: &[(&str, &str)] = &[
    ("memset", "void *memset(void *, int, unsigned int)"),
    ("memcpy", "void *memcpy(void *, const void *, unsigned int)"),
    ("memcmp", "int memcmp(const void *, const void *, unsigned int)"),
    ("abs", "int abs(int)"),
    ("strlen", "unsigned int strlen(const char *)"),
    ("strcmp", "int strcmp(const char *, const char *)"),
    ("strcpy", "char *strcpy(char *, const char *)"),
    ("strcat", "char *strcat(char *, const char *)"),
];

/// Every list of statements of a function's own.
fn lists(s: &Source) -> Vec<&Vec<Stmt>> {
    let mut out = vec![&s.body];
    if let Whole::Constructor(parts) = &s.whole {
        out.extend(parts.iter().map(|p| &p.1));
    }
    out.extend(s.inner.values().map(|i| &i.make));
    out
}

fn steps<'s>(list: &'s [Stmt], out: &mut BTreeMap<usize, &'s Vec<Stmt>>) {
    for s in list {
        if let Stmt::Then(k, make) = s {
            out.insert(*k, make);
        }
        for b in s.bodies() {
            steps(b, out);
        }
    }
}

fn scopes<'s>(list: &'s [Stmt], out: &mut BTreeMap<usize, &'s Vec<Stmt>>) {
    for s in list {
        if let Stmt::Scope(k, make, _) = s {
            out.insert(*k, make);
        }
        for b in s.bodies() {
            scopes(b, out);
        }
    }
}

impl<'a> Printer<'a> {
    fn ty(&self, e: &Expr) -> Ty {
        e.ty(&self.s.vars)
    }

    fn arg_type(&self, e: &Expr) -> Ty {
        match self.ty(e) {
            t @ (Ty::Float(_) | Ty::Int(8, _) | Ty::Far | Ty::Class(..)) => t,
            t @ Ty::Int(1 | 2, _) if !matches!(e, Expr::Num(..)) => t,
            _ => INT,
        }
    }

    /// The same for what's called through a table or a pointer, whose types only the call says: a
    /// pointer to anything for an address.
    fn slot_type(&self, e: &Expr) -> Ty {
        let pointer = self.linked() && (e.is_address() || matches!(e, Expr::This) || matches!(e, Expr::Var(v) if self.declared(*v).is_some()));
        if pointer { Ty::Far } else { self.arg_type(e) }
    }

    fn slot_types(&self, c: &Call, from: usize) -> Vec<Ty> {
        c.args.iter().skip(from).map(|a| self.slot_type(a)).collect()
    }

    /// The function's source, and the destructors written out with it.
    fn sources(&self) -> Vec<&'a Source> {
        let s: &'a Source = self.s;
        let mut out = vec![s];
        for t in s.things.values() {
            if let Some(c) = &t.code
                && !out.iter().any(|o| o.entry == c.entry)
            {
                out.push(c);
            }
        }
        out
    }

    fn file(&mut self) {
        let mut calls: Vec<(Call, Vec<Ty>)> = Vec::new();
        let (mut data, mut code) = (BTreeSet::new(), BTreeSet::new());
        let mut named: BTreeSet<&'static str> = BTreeSet::new();
        let (mut copies, mut loose) = (BTreeSet::new(), BTreeSet::new());
        let mut made = BTreeMap::new();
        let main = self.s;
        for source in self.sources() {
            self.s = source;
            for list in lists(source) {
                each_expr(list, &mut |e| match e {
                    Expr::Call(c) => {
                        if let Who::Named(n) = c.who
                            && n != crate::raise::CAUGHT
                        {
                            named.insert(n);
                        }
                        calls.push(((**c).clone(), c.args.iter().map(|a| self.arg_type(a)).collect()));
                    }
                    Expr::Made(k, c) => {
                        let types: Vec<Ty> = c.args.iter().map(|a| self.arg_type(a)).collect();
                        if let Who::Virtual(slot) = c.who {
                            let t = (slot, types.get(1..).unwrap_or(&[]).to_vec(), self.class_of(*k, c));
                            if !self.handing.contains(&t) {
                                self.handing.push(t);
                            }
                        }
                        if let Some(at) = key(&c.who) {
                            made.entry(at).or_insert_with(|| ((**c).clone(), types, self.class_of(*k, c)));
                        }
                    }
                    Expr::Global(a) => {
                        data.insert(*a);
                    }
                    Expr::Func(a) => {
                        code.insert(*a);
                    }
                    _ => {}
                });
                each_stmt(list, &mut |s| {
                    if let Stmt::CopyAll(n, ..) = s {
                        copies.insert(*n);
                    }
                    if let Stmt::CopySteps(k, n, ..) = s {
                        loose.insert((*k, *n));
                    }
                });
            }
        }
        self.s = main;
        self.made = made;
        if let Some(c) = &self.s.base {
            each_expr(&[Stmt::Do(Expr::Call(Box::new(c.clone())))], &mut |e| match e {
                Expr::Global(a) => {
                    data.insert(*a);
                }
                Expr::Func(a) => {
                    code.insert(*a);
                }
                _ => {}
            });
            if let Some(k) = key(&c.who) {
                let types: Vec<Ty> = c.args.iter().map(|a| self.arg_type(a)).collect();
                self.args.insert((k, arity(&types)), types);
            }
        }
        for t in self.s.things.values().filter(|t| t.code.is_none() && t.by != 0) {
            let c = Call {
                who: Who::At { at: t.by, member: true, fast: false, stdcall: false },
                args: vec![Expr::This],
                gives: Ty::Void,
                varargs: false,
                returns: true,
                addr: 0,
            };
            calls.push((c, vec![INT]));
        }
        let mut decls: BTreeMap<(u32, usize), Call> = BTreeMap::new();
        // What's in memory, a variable or a number can be handed on as a fraction as it is.
        let as_is = |e: &Expr| match e {
            Expr::Num(v, _) => f32::from_bits(*v as u32).is_finite(),
            Expr::Real(..) => true,
            Expr::Var(v) if matches!(main.vars.get(*v).map(|x| &x.role), Some(Role::Param(_))) => true,
            Expr::At(t, _) => t.size() == 4,
            e => e.ty(&main.vars).is_float(),
        };
        let mut never: BTreeSet<(u32, usize)> = BTreeSet::new();
        for (c, _) in &calls {
            if let Who::At { at, member, .. } = &c.who {
                never.extend(c.args.iter().skip(usize::from(*member)).enumerate().filter(|(_, a)| !as_is(a)).map(|(k, _)| (*at, k)));
            }
        }
        // A number doesn't say how wide the parameter is when another call gives it a byte.
        let mut small: BTreeMap<((u32, usize), usize), Option<Ty>> = BTreeMap::new();
        for (c, types) in &calls {
            let Some(at) = key(&c.who).map(|k| (k, arity(types))).filter(|_| self.l.visual) else { continue };
            for (k, (_, t)) in c.args.iter().zip(types).enumerate().filter(|x| !matches!(x.1.0, Expr::Num(..))) {
                let size = Some(*t).filter(|t| matches!(t, Ty::Int(1 | 2, _)));
                small.entry((at, k)).and_modify(|h| *h = h.filter(|h| size.is_some_and(|t| t.size() == h.size()))).or_insert(size);
            }
        }
        for (c, types) in &calls {
            let mut types = types.clone();
            if let Some(at) = key(&c.who).map(|k| (k, arity(&types))) {
                for (k, (t, a)) in types.iter_mut().zip(&c.args).enumerate() {
                    if let (Expr::Num(..), Some(Some(s))) = (a, small.get(&(at, k))) {
                        *t = *s;
                    }
                }
            }
            if let Who::At { at, member, .. } = &c.who {
                for (k, t) in types.iter_mut().skip(usize::from(*member)).enumerate() {
                    if matches!(t, Ty::Int(4, _)) && self.t.fractions.contains(&(*at, k)) && !never.contains(&(*at, k)) {
                        *t = Ty::Float(4);
                    }
                }
            }
            // One called with different numbers of arguments is declared once for each.
            if let Some(k) = key(&c.who).map(|k| (k, arity(&types))) {
                let have = self.args.entry(k).or_insert_with(|| types.clone());
                for (h, t) in have.iter_mut().zip(&types) {
                    // A call that gives it more than another does has it whole.
                    let more = matches!((&*h, t), (Ty::Int(a, _), Ty::Int(b, _)) if a < b);
                    let object = matches!(t, Ty::Class(..));
                    if object || !matches!(h, Ty::Class(..)) && (more || t.is_float() && h.size() == t.size()) {
                        *h = *t;
                    }
                }
                let d = decls.entry(k).or_insert_with(|| c.clone());
                if d.gives == Ty::Void {
                    d.gives = c.gives;
                }
            }
            if let Who::Virtual(k) = c.who {
                let t = (k, self.slot_types(c, 1), c.gives);
                if !self.tables.contains(&t) {
                    self.tables.push(t);
                }
            }
        }
        self.known_objects();
        let from = self.out.len();
        self.passed_classes();
        let passed = self.out.split_off(from);
        let mut o = String::new();
        for (n, d) in KNOWN {
            if named.contains(n) {
                let d = d.replace("unsigned int", self.l.size);
                let _ = writeln!(o, "{}{d};{}", self.l.linkage(), if self.l.visual { format!("\n#pragma intrinsic({n})") } else { String::new() });
            }
        }
        if named.remove(crate::sums::SWAP) && !self.l.attributes {
            let _ = writeln!(o, "unsigned long _byteswap_ulong(unsigned long);\nunsigned {0} _byteswap_uint64(unsigned {0});", self.l.long);
        }
        let [high, whole] = crate::sums::HIGH;
        if (named.remove(high) | named.remove(whole)) && !self.l.attributes {
            let _ = writeln!(o, "{0} __mulh({0}, {0});\nunsigned {0} __umulh(unsigned {0}, unsigned {0});", self.l.long);
        }
        for b in named.iter().filter_map(|n| crate::built::named(n)) {
            let _ = writeln!(o, "{}{};\n#pragma intrinsic({})", self.l.linkage(), b.declared, b.name);
        }
        for n in named.iter().filter(|n| !KNOWN.iter().any(|k| k.0 == **n) && !n.starts_with("__builtin_") && crate::built::named(n).is_none()) {
            let two = matches!(*n, "pow" | "atan2" | "fmod");
            let _ = writeln!(o, "{}double {n}(double{});", self.l.linkage(), if two { ", double" } else { "" });
            if self.l.visual && !matches!(*n, "ceil" | "floor") {
                let _ = writeln!(o, "#pragma intrinsic({n})");
            }
        }
        for (k, n) in &loose {
            let (name, of) = if *k == 1 { (format!("B{n}"), "char") } else { (format!("D{n}"), self.l.long) };
            let _ = writeln!(o, "{}struct {name} {{ {of} w[{}]; }};", self.named_apart(&name), n / k);
        }
        for list in lists(self.s) {
            each_expr(list, &mut |e| {
                if let Expr::Bin(Bin::Shr, d, k) = e
                    && self.l.wide
                    && let Some((_, _, n)) = self.between(d, k)
                {
                    copies.insert(n as u32);
                }
            });
        }
        for n in &copies {
            let _ = writeln!(
                o,
                "{}struct S{n} {{ {} }};",
                self.named_apart(&format!("S{n}")),
                if n.is_multiple_of(self.l.int()) { format!("int w[{}];", n / self.l.int()) } else { format!("char b[{n}];") }
            );
        }
        // Those whose type is a structure come after it.
        let mut typed = String::new();
        // What a function puts something in can't be said to stay as it is.
        let mut put: BTreeSet<u32> = BTreeSet::new();
        each_stmt(&self.s.body, &mut |x| {
            if let Stmt::Store(_, Expr::Global(g), ..) = x {
                put.insert(*g);
            }
        });
        for g in &data {
            let ours = if self.p.near.contains(g) { self.l.ours } else { "" };
            let fixed = if self.l.moves && !put.contains(g) && self.p.image.section(*g).is_some_and(|s| !s.writable) { "const " } else { "" };
            if let Some(t) = self.scalars.get(g) {
                let own = self.kept_there(*g, *t).map_or_else(|| self.l.name(*t).to_string(), |l| self.star(l));
                let _ = writeln!(o, "extern {fixed}{own} DAT_{g:08x}{ours};");
                continue;
            }
            // Eight is the most any compiler takes for small unless it's told otherwise.
            if let Some(l) = self.data_type(*g) {
                typed.push_str(&format!("extern {fixed}{} DAT_{g:08x};\n", self.full(l)));
                continue;
            }
            let size = if self.p.small.contains(g) { "8" } else { "" };
            let align = 1u32 << g.trailing_zeros().min(3);
            let align = if self.l.aligns && align > 1 { format!(" __attribute__((aligned({align})))") } else { String::new() };
            let _ = writeln!(o, "extern {fixed}char DAT_{g:08x}[{size}]{align}{ours};");
        }
        self.named.borrow_mut().extend(self.made.values().map(|m| m.2.clone()));
        // What an object's class has besides its size and its end.
        let mut making: BTreeMap<String, String> = BTreeMap::new();
        let mut apart = Vec::new();
        for (k, (c, types, class)) in self.made.iter().filter(|d| *d.0 != self.s.entry) {
            match &c.who {
                Who::At { member: true, .. } => {
                    let types = self.taken_by(*k, c, types, 1);
                    let own = format!("C_{k:08x}");
                    if *class == own {
                        making.insert(own, format!("{class}({types}); "));
                    } else if decls.keys().any(|d| d.0 == *k) {
                        making.insert(own, format!("{class} {}({types}); ", function_name(*k)));
                    } else {
                        apart.push(format!("struct {own} {{ {class} {}({types}); }};", function_name(*k)));
                    }
                }
                Who::At { fast, stdcall, .. } => {
                    apart.push(format!("{}{class} {}{}({});", self.linkage(*k), how(*fast, *stdcall), function_name(*k), self.taken_by(*k, c, types, 0)))
                }
                _ => {}
            }
        }
        for a in &apart {
            let _ = writeln!(o, "{a}");
        }
        for k in decls.keys().map(|d| d.0).chain(code.iter().copied()).collect::<BTreeSet<_>>() {
            let Some(k) = self.known(&k).map(|n| (n, self.slotted(k))) else { continue };
            let (k, slotted) = k;
            if !KNOWN.iter().any(|n| n.0 == k.name && named.contains(n.0)) {
                // One that never comes back has to say so where the compiler doesn't know it.
                let never = decls.iter().any(|d| !d.1.returns && self.known(&d.0.0) == Some(k));
                let (before, after) = if never { self.l.never } else { ("", "") };
                // The library is C's, and says the same of what's thrown as a function of the program's.
                o.push_str(self.l.linkage());
                if self.linked() {
                    o.push_str(self.quiet());
                }
                let slotted = if slotted { "__declspec(dllimport) " } else { "" };
                let _ = writeln!(o, "{slotted}{before}{}{after};", k.declared(self.l.size, self.l.long, self.l.attributes));
            }
        }
        // A class declares those itself.
        decls.retain(|(k, _), c| !self.is_of(*k & !(1 << 31)).is_some_and(|o| o.1 != Is::Method && !matches!(c.who, Who::At { member: false, .. })));
        if self.known_classes().is_some() {
            let known = |c: &Call| self.class_call(c).is_some();
            let mut cast: Vec<(u32, Vec<Ty>, Ty)> = Vec::new();
            for (c, _) in calls.iter().filter(|(c, _)| matches!(c.who, Who::Virtual(_)) && !known(c)) {
                if let Who::Virtual(k) = c.who {
                    cast.push((k, self.slot_types(c, 1), c.gives));
                }
            }
            self.tables.retain(|t| cast.contains(t));
        }
        let several = |k: u32| decls.keys().filter(|d| d.0 == k).count() > 1;
        let library: BTreeSet<u32> = decls.keys().map(|d| d.0).filter(|a| self.known(a).is_some()).collect();
        for (key, c) in decls.iter().filter(|d| d.0.0 != self.s.entry && !library.contains(&d.0.0)) {
            let k = &key.0;
            if let Some(prefix) = self.l.habits.bare.filter(|_| several(*k)) {
                let types = self.args.get(key).cloned().unwrap_or_default();
                let takes = if types.is_empty() { "void".to_string() } else { self.takes(*k, &types, 0, c.varargs) };
                let (gives, name) = (self.l.named(c.gives), function_name(*k));
                let _ = writeln!(o, "{}{gives} {name}_{}({takes}) __asm__(\"{prefix}{name}\");", self.owned(*k), types.len());
                self.several.insert(*k);
                continue;
            }
            if !self.l.plus && several(*k) {
                if decls.keys().find(|d| d.0 == *k) == Some(key) {
                    // One that takes any number of arguments says so at every call.
                    let any = decls.iter().filter(|d| d.0.0 == *k).all(|d| d.1.varargs);
                    // One call that uses what it gives is enough.
                    let gives = decls.iter().filter(|d| d.0.0 == *k).map(|d| d.1.gives).find(|t| *t != Ty::Void).unwrap_or(Ty::Void);
                    let first = self.args.get(key).and_then(|a| a.first()).map_or(String::new(), |t| format!("{}, ...", self.l.name(*t)));
                    let _ = writeln!(o, "{}{} {}({});", self.owned(*k), self.given(*k, gives), function_name(*k), if any { &first } else { "" });
                    self.loose.insert(*k);
                }
                continue;
            }
            let types = self.args.get(key).cloned().unwrap_or_default();
            let (gives, name) = (self.given(*k, c.gives), function_name(*k));
            match &c.who {
                Who::At { member: true, .. } => {
                    let class = self.class(*k);
                    let member = format!("{}{gives} {name}({}); ", self.quiet(), self.takes(*k, &types, 1, c.varargs));
                    let all = self.members.entry(class).or_default();
                    if self.passed_at.is_empty() || !all.contains(&member) {
                        all.push_str(&member);
                    }
                }
                Who::At { fast, stdcall, .. } => {
                    let (never, after) = if c.returns { ("", "") } else { self.l.never };
                    let takes = self.takes(*k, &types, 0, c.varargs);
                    let takes = if takes.is_empty() && !self.l.plus { "void".to_string() } else { takes };
                    let _ = writeln!(o, "{}{}{never}{}{gives} {}{name}({takes}){after};", self.linkage(*k), self.owned(*k), self.quiet(), how(*fast, *stdcall));
                }
                Who::Import { fast, stdcall, .. } => {
                    let takes = if self.linked() { self.takes(*k, &types, 0, c.varargs) } else { self.l.list(&types, c.varargs) };
                    let _ = writeln!(o, "{}__declspec(dllimport) {gives} {}{}({takes});", self.l.linkage(), how(*fast, *stdcall), self.import(*k));
                }
                Who::New { at, size, .. } => {
                    let ways: Vec<Ty> = std::iter::once(INT).chain(types.iter().copied()).collect();
                    let member = format!("C_{at:08x}({}); ", self.takes(*at, &ways, 1, false));
                    let room = if size.is_multiple_of(4) { format!("int w[{}]; ", size / 4) } else { format!("char b[{size}]; ") };
                    let all = self.members.entry(format!("C_{at:08x}")).or_default();
                    if !all.contains(&room) {
                        all.push_str(&room);
                    }
                    all.push_str(&member);
                }
                _ => {}
            }
        }
        for (own, members) in &mut self.members {
            members.push_str(making.get(own).filter(|_| !self.made.values().any(|m| m.2 == *own)).map_or("", |m| m));
        }
        let plain = |f: u32| decls.iter().any(|d| d.0.0 == f && matches!(d.1, Call { who: Who::At { member: false, .. } | Who::Import { .. }, .. }));
        for f in code.iter().filter(|f| !plain(**f) && **f != self.s.entry && self.known(f).is_none()) {
            let ours = if self.p.near.contains(f) { self.l.ours } else { "" };
            let _ = writeln!(o, "{}{}void {}({}){ours};", self.linkage(*f), self.owned(*f), function_name(*f), if self.l.plus { "..." } else { "" });
        }
        let mut others = BTreeSet::new();
        for l in lists(self.s) {
            each_stmt(l, &mut |s| {
                if let Stmt::Store(_, _, Expr::Func(f), n) = s
                    && let Some(k) = self.s.apart.get(n)
                {
                    others.insert((*f, *k));
                }
            });
        }
        for (f, k) in others {
            let _ = writeln!(o, "void {}(...);", apart_name(f, k));
        }
        let tables = self.tables.iter().enumerate().map(|(n, (k, types, gives))| (format!("V{n}"), k, types, self.l.named(*gives)));
        let handing = self.handing.iter().enumerate().map(|(n, (k, types, gives))| (format!("W{n}"), k, types, gives.clone()));
        for (name, k, types, gives) in tables.chain(handing) {
            let _ = write!(o, "struct {name} {{ ");
            for j in 0..k / 4 {
                let _ = write!(o, "virtual void s{j}(); ");
            }
            let _ = writeln!(o, "virtual {gives} call({}); }};", self.l.list(types, false));
        }
        self.named.borrow_mut().extend(self.handing.iter().map(|t| t.2.clone()));
        self.outside = code.iter().copied().chain(decls.iter().filter(|d| matches!(d.1.who, Who::At { member: false, .. })).map(|d| d.0.0)).collect();
        self.named.borrow_mut().extend(crate::passed::classes(&self.s.body).into_iter().filter_map(Ty::class));
        for (k, why) in &self.s.left {
            let _ = writeln!(self.out, "// State {k}: {why}.");
        }
        self.out.push_str(&passed);
        self.by_value();
        self.steps();
        self.own_members = self.between_parts();
        self.classes();
        self.know_things();
        self.function();
        for name in self.written.iter().filter(|w| w.chars().all(|c| c.is_alphanumeric() || c == '_')) {
            self.out = self.out.replacen(&Self::made_here(name), self.makes.get(name).map_or("", |m| m), 1);
        }
        let used = std::mem::take(&mut *self.used.borrow_mut());
        let mut top = String::new();
        for n in self.named.borrow().iter() {
            let _ = writeln!(top, "{}struct {n};", self.named_apart(n));
        }
        let classes = self.class_texts(&used);
        for k in self.ended.borrow().iter() {
            let before: String = (0..*k).map(|j| format!("virtual void s{j}(); ")).collect();
            let _ = writeln!(top, "struct E{k} {{ {before}virtual ~E{k}(); }};");
        }
        // Those name others in turn.
        let more: String =
            self.named.borrow().iter().filter(|n| !top.contains(&format!("struct {n};"))).map(|n| format!("{}struct {n};\n", self.named_apart(n))).collect();
        top.push_str(&more);
        let own = |n: &&String| !self.known_classes().is_some_and(|c| (0..c.list.len()).any(|k| c.name(k) == **n));
        let all: Vec<&String> = used.keys().chain(self.members.keys().filter(|n| !used.contains_key(*n))).filter(own).filter(|n| !self.own_class(n)).collect();
        for n in parts_first(&all, &used) {
            let _ = writeln!(
                top,
                "{}struct {n} {{ {}{}}};",
                if self.named.borrow().contains(n) { String::new() } else { self.named_apart(n) },
                used.get(n).map_or("", |f| f),
                self.members.get(n).map_or("", |f| f)
            );
        }
        top.push_str(&classes);
        if self.s.gathered && !copies.contains(&(4 * self.s.params.len() as u32)) {
            top = format!("struct S{0} {{ int w[{1}]; }};\n{top}", 4 * self.s.params.len(), self.s.params.len());
        } else if self.s.gathered {
            top = format!("struct S{};\n{top}", 4 * self.s.params.len());
        }
        self.out = top + &typed + &o + &self.out;
    }

    /// A pointer without what makes it a number.
    fn unmade(&self, e: &Expr) -> String {
        match e {
            Expr::Cast(t, x) if t.size() == self.l.word().size() && !t.is_float() && (x.is_address() || self.points(x).is_some()) => self.unmade(x),
            Expr::Var(v) => self.var(*v),
            Expr::Text(s, _) => quoted(s, self.l.returns),
            Expr::Global(a) => format!("DAT_{a:08x}"),
            Expr::Func(a) => self.name_of(*a),
            e => self.tight(e),
        }
    }

    fn layout(&self, l: usize) -> Option<&Layout> {
        self.t.layout(l, self.vars.get(&self.s.entry).map_or(&[], |v| &v.1))
    }

    fn points(&self, e: &Expr) -> Option<usize> {
        if let Some((_, l)) = self.done_on(e) {
            return Some(*l);
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        self.t.points(e, self.s, vars, more)
    }

    /// The member that does something with a value on the way, where that's what an expression is and
    /// it gives the object back.
    fn done_on(&self, e: &Expr) -> Option<&(String, usize)> {
        let Expr::Call(c) = e else { return None };
        let Who::Then(k) = c.who else { return None };
        self.done_as.get(&k).filter(|_| c.gives.size() == 4 && !self.ended_by(k))
    }

    /// Whether what's done with a value gives something of its own.
    fn ended_by(&self, k: usize) -> bool {
        let mut all = BTreeMap::new();
        steps(&self.s.body, &mut all);
        all.get(&k).is_some_and(|m| crate::structure::ends(m))
    }

    /// What a function is called in the source.
    fn name_of(&self, a: u32) -> String {
        self.known(&a).map_or_else(|| function_name(a), |k| k.name.to_string())
    }

    /// Whether only `static` gives a function the convention it has.
    fn private(&self, a: u32) -> bool {
        self.l.habits.own == Own::Fastcall && self.p.own.get(&a).is_some_and(|o| o.1)
    }

    /// What's written before a function for the registers it takes arguments in.
    /// What's known of a library function, unless it's called here in a way that can't be.
    fn known(&self, a: &u32) -> Option<&crate::library::Known> {
        self.p.known.get(a).filter(|_| !self.unlike.contains(a))
    }

    /// Whether it's an import that's called by way of its slot.
    fn slotted(&self, a: u32) -> bool {
        self.p.image.holds(a) && self.l.never.0.contains("declspec") && self.p.names.contains_key(&a)
    }

    fn owned(&self, a: u32) -> String {
        if self.slotted(a) {
            return "__declspec(dllimport) ".into();
        }
        self.p.own.get(&a).map_or_else(String::new, |o| self.l.owned(o.0, o.1))
    }

    /// How a pointer to a structure is declared.
    /// C has no name for a structure without its keyword unless it's given one.
    fn named_apart(&self, n: &str) -> String {
        if self.l.plus { String::new() } else { format!("typedef struct {n} {n};\n") }
    }

    fn star(&self, l: usize) -> String {
        let Some(l) = self.layout(l) else { return "void*".to_string() };
        if l.plain.is_none() {
            self.named.borrow_mut().insert(l.name.clone());
        }
        l.pointer(self.l)
    }

    /// The structure's name where its fields are needed.
    fn full(&self, l: usize) -> String {
        let whole = self.strides.get(&l).copied();
        let Some(l) = self.layout(l).filter(|l| !l.name.is_empty()) else { return String::new() };
        if !self.used.borrow().contains_key(&l.name) {
            let fields = l.members(&|x| self.star(x), &|x| self.full(x), whole, self.l);
            self.used.borrow_mut().insert(l.name.clone(), fields);
        }
        l.name.clone()
    }

    /// The type of a local object that's a structure.
    fn object(&self, v: Var) -> Option<String> {
        if self.arrays.contains_key(&v) {
            return None;
        }
        let Role::Object(b) = self.s.vars.get(v)?.role else { return None };
        let k = self.points(&Expr::Local(v, 0))?;
        let l = self.layout(k)?;
        // One of a class declared as such would be made and ended by the compiler too.
        if self.making && !self.within.contains(&v) || b % self.l.int() != 0 || l.plain.is_some() || l.class.is_some() || self.thing(v).is_some() {
            return None;
        }
        if self.strides.get(&k).copied().unwrap_or_else(|| l.size()) == b as i32 {
            return Some(self.full(k));
        }
        let name = format!("{}_{b:x}", l.name);
        // One that nothing's known of takes no room there.
        if self.linked() && l.size() < b as i32 && l.size() % 4 == 0 {
            let fields = format!("int more[{}]; ", (b as i32 - l.size()) / 4);
            let on = self.full(k);
            self.used.borrow_mut().insert(format!("{name} : {on}"), fields);
            return Some(name);
        }
        let fields = l.members(&|x| self.star(x), &|x| self.full(x), Some(b as i32), self.l);
        self.used.borrow_mut().insert(name.clone(), fields);
        Some(name)
    }

    /// The structure that a local object with a destructor is written on.
    fn built_on(&self, v: Var) -> Option<usize> {
        let t = self.s.things.get(&self.thing(v)?).filter(|t| t.at == Where::Local(v))?;
        let Role::Object(b) = self.s.vars.get(v)?.role else { return None };
        self.structure_of(t, b).filter(|_| !self.making || self.within.contains(&v))
    }

    /// Whether a local object is written as a structure.
    fn is_object(&self, v: Var, l: usize) -> bool {
        self.object(v).is_some() || self.linked() && self.built_on(v) == Some(l) && !self.full(l).is_empty()
    }

    /// The structure that some of the program's data is declared as.
    fn data_type(&self, a: u32) -> Option<usize> {
        if !self.linked() || self.scalars.contains_key(&a) {
            return None;
        }
        self.points(&Expr::Global(a)).filter(|l| self.layout(*l).is_some_and(|l| l.plain.is_none() && l.class.is_none() && l.size() > 0))
    }

    /// What a member's name comes after.
    fn on(pointer: String) -> String {
        let object = pointer.strip_prefix("(&").and_then(|s| s.strip_suffix(')'));
        match object.filter(|s| s.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.')) || s.contains("->") && !s.contains(['(', ' ', '*'])) {
            Some(s) => format!("{s}."),
            None => format!("{pointer}->"),
        }
    }

    /// The type of a place on the stack that's one plain variable.
    fn single(&self, v: Var) -> Option<Ty> {
        let Role::Object(b) = self.s.vars.get(v)?.role else { return None };
        if self.l.visual || self.thing(v).is_some() || self.arrays.contains_key(&v) {
            return None;
        }
        let known = self.points(&Expr::Local(v, 0)).and_then(|k| self.layout(k)).and_then(|l| l.plain);
        known.or_else(|| (b == self.l.int() && self.object(v).is_none()).then_some(INT)).filter(|t| t.bytes(self.l.short) == b)
    }

    /// The layout a variable is declared as a pointer to.
    fn declared(&self, v: Var) -> Option<usize> {
        if self.l.far {
            return None;
        }
        let slot = self.s.vars.get(v)?;
        let pointer = slot.ty.size() == self.l.word().size()
            && !slot.ty.is_float()
            && match slot.role {
                Role::Param(k) => !(self.inside && k == 0),
                Role::Local => true,
                Role::Object(_) | Role::Rest => false,
            };
        self.points(&Expr::Var(v)).filter(|_| pointer && self.thing(v).is_none())
    }

    fn var_type(&self, v: Var) -> String {
        if self.s.far.contains(&v) {
            return "char far *".into();
        }
        if let Some(t) = self.elements.get(&v) {
            return format!("{} *", self.l.name(*t));
        }
        self.declared(v).map_or_else(|| self.l.name(self.s.vars.get(v).map_or(INT, |s| s.ty)).to_string(), |l| self.star(l))
    }

    /// What `this` is here, where it's written as a pointer to that.
    fn this(&self) -> Option<usize> {
        if self.making {
            return self.vars.get(&self.s.entry)?.0.get(&THIS).copied().filter(|l| *l != THIS);
        }
        if self.ending {
            return self.t.class(self.s.entry).filter(|l| self.linked() && self.built == Some(*l));
        }
        if let Some(l) = self.hands_back() {
            return Some(l);
        }
        self.plain().then(|| self.t.class(self.s.entry))?
    }

    /// What the class being made or ended is built on, where its members are known: they're the
    /// object's own.
    fn stands_on(&self) -> Option<usize> {
        if !self.linked() || self.s.whole == Whole::Plain || self.is_of(self.s.entry).is_some() {
            return None;
        }
        let own = self.layout(self.t.class(self.s.entry)?)?;
        let (on, size) = own.parts.get(&0).copied()?;
        let from = match &self.s.base {
            Some(c) => self.t.class(key(&c.who)?)?,
            None => {
                let (k, t) = self.s.things.iter().find(|t| self.s.table.is_some() && t.1.at == Where::Member(0))?;
                if self.s.inner.contains_key(k) || ended_part(t).is_some() {
                    return None;
                }
                self.structure_of(t, size as u32)?
            }
        };
        self.layout(on).filter(|x| from == on && x.plain.is_none() && x.class.is_none() && x.size() == size && size > 4 && !x.parts.contains_key(&0))?;
        Some(on)
    }

    /// A member by its path in a structure that an address is in.
    fn member(&self, from: &Expr, l: usize, at: i32, path: &str) -> String {
        if *from == Expr::This
            && !self.making
            && !self.ending
            && at >= 4
            && self.t.class(self.s.entry) == Some(l)
            && let Some(p) = path.strip_prefix("field_0.")
            && self.stands_on().and_then(|x| self.layout(x)).is_some_and(|x| at < x.size())
        {
            return format!("this->{p}");
        }
        format!("{}{path}", self.reach(from, l, at))
    }

    /// The class of a member function that hands an object back, where that's known.
    fn hands_back(&self) -> Option<usize> {
        let l = self.t.class(self.s.entry).filter(|_| self.linked() && self.s.member && self.s.object)?;
        self.layout(l).is_some_and(|x| x.plain.is_none() && x.class.is_none() && !x.name.is_empty()).then_some(l)
    }

    /// Say that such a function is one of its class's, and which that is.
    fn handing_class(&mut self, rest: &str) -> String {
        let name = function_name(self.s.entry);
        let member = format!("{} {name}({rest}); ", self.returned());
        if let Some(l) = self.hands_back() {
            let class = self.full(l);
            self.named.borrow_mut().extend([class.clone(), self.returned()]);
            self.members.entry(class.clone()).or_default().push_str(&member);
            return class;
        }
        let class = format!("C_{:08x}", self.s.entry);
        let _ = writeln!(self.out, "\nstruct {class} {{ {member}}};");
        class
    }

    /// How many bytes of an object one of its parts is written as, of those up to the next.
    fn part_size(&self, k: usize, t: &Thing, bytes: u32) -> u32 {
        // One nothing is known of but how it ends is no more than where it starts.
        let made = if let Whole::Constructor(all) = &self.s.whole { all.iter().find(|m| m.0 == k).map_or(4, |m| filled(&m.1)) } else { 4 };
        if self.linked() && t.many.is_none() && !self.s.inner.contains_key(&k) && ended_part(t).is_none() && self.structure_of(t, bytes).is_none() {
            return bytes.min(if t.at == Where::Member(0) && self.s.base.is_some() { bytes } else { made.next_multiple_of(4) });
        }
        let plain = !self.s.inner.contains_key(&k) && ended_part(t).is_none();
        let known = self.structure_of(t, bytes).filter(|_| plain).and_then(|l| self.layout(l)).map_or(bytes, |l| (l.size() as u32).next_multiple_of(4));
        if t.many.is_some() || t.at == Where::Member(0) && self.s.base.is_some() { bytes } else { known.min(bytes) }
    }

    /// The stretches of an object that are its class's own, where the class is known.
    fn between_parts(&self) -> Vec<(i32, i32)> {
        if self.s.whole == Whole::Plain || !self.linked() || self.is_of(self.s.entry).is_some() {
            return Vec::new();
        }
        let Some(size) = self.t.class(self.s.entry).and_then(|l| self.layout(l)).filter(|l| l.plain.is_none()).map(Layout::size) else { return Vec::new() };
        let parts: BTreeMap<i32, usize> = self.s.things.iter().filter_map(|(k, t)| if let Where::Member(o) = t.at { Some((o, *k)) } else { None }).collect();
        // What it's built on is no more than a table here.
        let base = self.stands_on().filter(|_| self.s.base.is_some()).and_then(|l| self.layout(l)).map_or(4, Layout::size);
        let mut at = if self.s.base.is_some() { base } else { 4 * i32::from(self.s.table.is_some()) };
        let mut out = Vec::new();
        for (n, (o, k)) in parts.iter().enumerate() {
            let next = parts.keys().nth(n + 1).copied();
            let t = &self.s.things[k];
            if *o > at {
                out.push((at, *o));
            }
            at = match (t.many, next) {
                (Some(m), _) => o + (m.size * m.count) as i32,
                (None, Some(n)) => o + self.part_size(*k, t, (n - o) as u32) as i32,
                // The last is as large as it's known to be.
                (None, None) => {
                    let room = (size - o).max(4) as u32;
                    o + self.part_size(*k, t, room) as i32
                }
            };
        }
        if size > at {
            out.push((at, size));
        }
        out
    }

    /// What the name of a member at a place in an object comes after.
    fn reach(&self, from: &Expr, l: usize, at: i32) -> String {
        if *from == Expr::This && !self.making && !self.ending && self.t.class(self.s.entry) == Some(l) && self.own(l, at) {
            return "this->".to_string();
        }
        Self::on(self.ptr(from, l, 20))
    }

    /// The part, with a class of its own, that a place in the object being made or ended is in: its
    /// name, its structure, and where in that it is.
    fn in_part(&self, l: usize, at: i32) -> Option<(String, usize, i32)> {
        if self.making || self.ending || self.s.whole == Whole::Plain || self.t.class(self.s.entry) != Some(l) {
            return None;
        }
        self.parts_on.iter().find_map(|(k, on)| {
            let (t, on) = (self.s.things.get(k)?, *on);
            let Where::Member(o) = t.at else { return None };
            (o <= at && at < o + self.layout(on)?.size()).then(|| (format!("m{k}."), on, at - o))
        })
    }

    /// Whether a member of the class is written in one of its own stretches.
    fn own(&self, l: usize, at: i32) -> bool {
        let Some(x) = self.layout(l) else { return false };
        let field = x.fields.range(..=at).next_back().map(|(k, f)| (*k, k + f.ty.bytes(self.l.short) as i32));
        let part = x.parts.range(..=at).next_back().map(|(k, p)| (*k, k + p.1));
        [field, part].into_iter().flatten().any(|(a, b)| at < b && self.own_members.iter().any(|(x, y)| *x <= a && b <= *y))
    }

    /// The structure an object with a destructor is, where all of it is known.
    fn structure_of(&self, t: &Thing, bytes: u32) -> Option<usize> {
        if !self.linked() || t.many.is_some() {
            return None;
        }
        let fits = |l: &usize| self.layout(*l).is_some_and(|x| x.plain.is_none() && x.size() <= bytes as i32 && !x.name.is_empty());
        let found = match t.at {
            // What only this function looks at says less than the class does.
            Where::Local(v) => {
                let own = self.vars.get(&self.s.entry)?.0.get(&v).copied();
                let class = self.t.class(t.by).filter(|c| fits(c) && self.layout(*c).is_some_and(|x| x.size() == bytes as i32));
                if own.is_none_or(|l| l >= self.t.layouts.len()) { class.or(own) } else { own }
            }
            Where::Member(off) => {
                let l = self.t.class(self.s.entry)?;
                self.layout(l)?.parts.get(&off).map(|p| p.0)
            }
            Where::Param(_) | Where::Placed(_) => None,
        };
        found.filter(fits).or_else(|| self.t.class(t.by).filter(fits))
    }

    /// The function's own class is the one its `this` points to here.
    fn plain(&self) -> bool {
        (self.s.whole == Whole::Plain || self.is_of(self.s.entry).is_some()) && self.s.member && !self.s.object && !self.inside && !self.making && !self.ending
    }

    /// What type something that's a pointer as it's written has.
    fn pointer_type(&self, e: &Expr) -> Option<String> {
        match e {
            Expr::Var(v) => self.declared(*v).map(|l| self.star(l)),
            Expr::At(_, a) => self.lvalue(a)?.2.map(|l| self.star(l)),
            Expr::This => self.this().map(|l| self.star(l)),
            Expr::Global(a) => self.data_type(*a).map(|l| self.star(l)),
            _ => None,
        }
    }

    /// What a pointer kept in the program's data points to.
    fn kept_there(&self, a: u32, t: Ty) -> Option<usize> {
        if !self.linked() || t != INT {
            return None;
        }
        self.points(&Expr::At(INT, Box::new(Expr::Global(a))))
            .filter(|l| self.layout(*l).is_some_and(|l| l.plain != Some(Ty::Void) && (l.plain.is_some() || !l.name.is_empty())))
    }

    /// An expression as a pointer to a structure.
    fn ptr(&self, e: &Expr, l: usize, rank: u8) -> String {
        if self.linked() && self.layout(l).is_some_and(|l| l.plain == Some(Ty::Void)) && !matches!(e, Expr::Num(0, _)) && !self.ty(e).is_float() {
            let s = self.any_pointer(e);
            return if rank > 11 && s.starts_with('(') { format!("({s})") } else { s };
        }
        match e {
            Expr::Num(0, _) if rank < 12 => return "0".to_string(),
            // What it was given last is given on.
            Expr::Cast(t, x) if t.size() == self.l.word().size() && !t.is_float() && self.points(x) == Some(l) => return self.ptr(x, l, rank),
            Expr::Var(v) if self.declared(*v) == Some(l) => return self.var(*v),
            Expr::Var(v) if self.l.wide && !self.inside && self.declared(*v).is_some_and(|k| self.star(k) == self.star(l)) => return self.var(*v),
            Expr::Cast(t, x) if self.l.wide && t.size() == 8 && x.is_address() => return self.ptr(x, l, rank),
            Expr::Call(c) if matches!(c.who, Who::At { at, .. } if self.gives(at, c.gives) == Some(l)) => return self.call(c),
            Expr::Call(c) if self.done_on(e).is_some_and(|s| s.1 == l) => return self.call(c),
            Expr::Call(c) if self.signature(c).is_some_and(|s| s.gives.1 == Some(l)) => return self.call(c),
            Expr::Call(c) if let Some(new) = self.new_object(c, l) => return new,
            Expr::Made(k, c) if self.linked() && self.t.handed_by(*k, c) == Some(l) => {
                let s = format!("&{}", self.calling(c, true));
                return if rank > 11 { format!("({s})") } else { s };
            }
            Expr::This if self.in_unseen => {
                let s = format!("({})this", self.star(l));
                return if rank > 11 { format!("({s})") } else { s };
            }
            Expr::This if self.this().is_some_and(|k| k == l || self.derives(k, l)) => return if self.inside { "self" } else { "this" }.to_string(),
            Expr::Outer if self.making && self.outer_this() == Some(l) => return "me".to_string(),
            Expr::Local(v, 0) if self.making && !self.within.contains(v) && self.outer_type(*v) == Some(l) => return format!("p{v}"),
            Expr::Var(v) if let Some(k) = self.declared(*v).filter(|k| self.derives(*k, l)) => {
                // The compiler has to see what it's built on.
                self.full(k);
                return self.var(*v);
            }
            Expr::Text(s, _) if self.star(l) == "char*" => return quoted(s, self.l.returns),
            Expr::At(t, a) if t.size() == self.l.word().size() && !t.is_float() => {
                if let Some((s, _, Some(to))) = self.lvalue(a) {
                    // Written once: what's in it may go on as deep again.
                    if to == l {
                        return s;
                    }
                    // No pointer to a function is made one to anything else at once.
                    let s = format!("({}){}{s}", self.star(l), if self.is_function(a) { "(int)" } else { "" });
                    return if rank > 11 { format!("({s})") } else { s };
                }
            }
            _ => {}
        }
        if let Some(part) = self.part(e, l) {
            return if rank > 11 { format!("(&{part})") } else { format!("&{part}") };
        }
        let s = match e {
            e if self.ty(e).is_float() => format!("({})({})", self.star(l), self.as_type(e, INT)),
            Expr::Text(s, _) if self.l.wide => format!("({}){}", self.star(l), quoted(s, self.l.returns)),
            Expr::Func(a) if self.l.wide => format!("({}){}", self.star(l), self.name_of(*a)),
            Expr::Bin(..) if let Some(f) = self.inside(e) => format!("({}){f}", self.star(l)),
            Expr::Cast(t, x)
                if self.l.wide
                    && t.size() == 8
                    && matches!(**x, Expr::Bin(..))
                    && let Some(f) = self.inside(x) =>
            {
                format!("({}){f}", self.star(l))
            }
            Expr::Local(v, 0) if self.linked() && (self.built_on(*v) == Some(l) || self.objects.get(v) == Some(&l)) => format!("&{}", self.var(*v)),
            Expr::Local(v, 0) if let Some(o) = self.object(*v) => {
                let own = format!("&{}", self.var(*v));
                let on = self.layout(l).is_some_and(|x| {
                    x.name == o
                        || self.points(e) == Some(l)
                            && self.linked()
                            && o.starts_with(&x.name)
                            && x.size() % 4 == 0
                            && matches!(self.s.vars[*v].role, Role::Object(b) if x.size() < b as i32)
                });
                if on { own } else { format!("({}){own}", self.star(l)) }
            }
            Expr::Global(a) if self.l.wide && self.scalars.contains_key(a) => format!("({})&DAT_{a:08x}", self.star(l)),
            Expr::Global(a) if let Some(own) = self.data_type(*a) => {
                let s = format!("&DAT_{a:08x}");
                if own == l { s } else { format!("({}){s}", self.star(l)) }
            }
            Expr::Global(a) => format!("({})DAT_{a:08x}", self.star(l)),
            Expr::Bin(Bin::Add, x, n) if let Some(by) = self.stride(x, n, l) => {
                let s = format!("{} + {by}", self.ptr(x, l, 9));
                return if rank > 9 { format!("({s})") } else { s };
            }
            Expr::Bin(Bin::Add | Bin::Sub, ..) if let Some(f) = self.address(e) => format!("({}){f}", self.star(l)),
            Expr::Var(v) if !self.inside => format!("({}){}", self.star(l), self.var(*v)),
            _ if self.l.wide => format!("({}){}", self.star(l), self.away(e).unwrap_or_else(|| self.tight(e))),
            _ => format!("({}){}", self.star(l), self.loose(e)),
        };
        if rank > 11 { format!("({s})") } else { s }
    }

    /// An object in another, as it's reached by name, where an expression is its address and a
    /// structure is what it is.
    fn part(&self, e: &Expr, want: usize) -> Option<String> {
        let from = base(e);
        if !self.linked() || self.hidden(from) || self.layout(want)?.plain.is_some() {
            return None;
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        let (l, k) = self.t.within(e, self.s, vars, more)?;
        let name = &self.layout(want)?.name;
        let path = self.t.part(l, more, k, &|x| self.layout(x).is_some_and(|x| x.name == *name))?;
        if let Expr::Local(v, _) = from {
            let Role::Object(b) = self.s.vars.get(*v)?.role else { return None };
            Some(()).filter(|()| self.is_object(*v, l) && k + self.layout(want).map_or(0, Layout::size) <= b as i32 && self.t.among(l, more, k, b as i32))?;
            return Some(format!("{}.{path}", self.var(*v)));
        }
        self.full(l);
        if *from == Expr::This
            && let Some((part, on, at)) = self.in_part(l, k)
        {
            if at == 0 && self.layout(on).map(|x| &x.name) == Some(name) {
                return Some(part.trim_end_matches('.').to_string());
            }
            if let Some(path) = self.t.part(on, more, at, &|x| self.layout(x).is_some_and(|x| x.name == *name)) {
                return Some(format!("{part}{path}"));
            }
        }
        Some(self.member(from, l, k, &path))
    }

    /// Both sides of a copy of a whole structure, where they're known to be of one.
    fn copied(&self, n: u32, a: &Expr, b: &Expr) -> Option<(String, String)> {
        let l = self.whole_at(a, n).or_else(|| self.whole_at(b, n))?;
        let (to, from) = (self.whole(a, l, n)?, self.whole(b, l, n)?);
        // One with room behind it isn't the structure itself: nothing puts that in the whole of it.
        let more = matches!(a, Expr::Local(v, 0) if self.object(*v).is_some_and(|o| self.layout(l).is_some_and(|x| x.name != o)));
        Some((if more && !to.starts_with('*') { format!("*({})&{to}", self.star(l)) } else { to }, from))
    }

    /// The structure of so many bytes that an address is of.
    fn whole_at(&self, e: &Expr, n: u32) -> Option<usize> {
        if !self.linked() {
            return None;
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        self.t.sized(e, self.s, vars, more, n)
    }

    /// The structure an address is of, as what's there and not where it is.
    fn whole(&self, e: &Expr, l: usize, n: u32) -> Option<String> {
        self.full(l);
        if self.hidden(base(e)) || self.whole_at(e, n).is_some_and(|x| x != l && self.layout(x).map(|x| &x.name) != self.layout(l).map(|x| &x.name)) {
            return None;
        }
        let s = self.ptr(e, l, 12);
        Some(match s.strip_prefix("(&").and_then(|s| s.strip_suffix(')')) {
            Some(s) if !s.contains(' ') || matches!(e, Expr::Made(..)) => s.to_string(),
            _ => format!("*{s}"),
        })
    }

    /// Whether something goes by another name in the constructor being written.
    fn hidden(&self, from: &Expr) -> bool {
        self.making
            && match from {
                Expr::This => self.this().is_none(),
                Expr::Outer => self.outer_this().is_none(),
                Expr::Local(v, _) => !self.within.contains(v),
                _ => true,
            }
    }

    /// How many of a structure, or of whatever a pointer is to, are added to one.
    fn stride(&self, x: &Expr, n: &Expr, l: usize) -> Option<String> {
        if !self.linked() || self.making || self.points(x) != Some(l) {
            return None;
        }
        let whole = self.layout(l)?;
        let size = i64::from(match whole.plain {
            Some(Ty::Void) => return None,
            Some(t) => t.bytes(self.l.short) as i32,
            None => {
                self.full(l);
                self.strides.get(&l).copied().unwrap_or_else(|| whole.size())
            }
        });
        // One nobody knows the inside of says nothing of its size.
        if size < 1 || whole.plain.is_none() && whole.fields.is_empty() {
            return None;
        }
        match n {
            Expr::Num(n, _) => (n % size == 0 && *n != 0).then(|| (n / size).to_string()),
            Expr::Bin(Bin::Mul, i, n) if matches!(**n, Expr::Num(n, _) if n == size) => Some(self.e(i, 10)),
            Expr::Bin(Bin::Shl, i, n) if matches!(**n, Expr::Num(n, _) if n < 31 && 1i64 << n == size) => Some(self.e(i, 10)),
            i if size == 1 && !self.ty(i).is_float() => Some(self.e(i, 10)),
            _ => None,
        }
    }

    /// The address of a member, by its name, where a sum is that.
    fn address(&self, e: &Expr) -> Option<String> {
        let from = base(e);
        if !self.linked() || from == e || matches!(from, Expr::Text(..)) || self.hidden(from) {
            return None;
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        let (l, k) = self.t.within(e, self.s, vars, more)?;
        let whole = self.layout(l).filter(|x| x.plain.is_none())?;
        if let Expr::Local(v, _) = from {
            let Role::Object(b) = self.s.vars.get(*v)?.role else { return None };
            Some(()).filter(|()| self.is_object(*v, l) && k < b as i32 && self.t.among(l, more, k, b as i32))?;
        }
        let path = match self.t.field(l, more, k) {
            Some(_) => self.t.path(l, more, k),
            None => {
                whole.parts.get(&k)?;
                format!("field_{k:x}")
            }
        };
        self.full(l);
        Some(if let Expr::Local(v, _) = from { format!("&{}.{path}", self.var(*v)) } else { format!("&{}", self.member(from, l, k, &path)) })
    }

    /// The address of a field, by its name.
    fn inside(&self, e: &Expr) -> Option<String> {
        let from = base(e);
        if !self.l.wide || from == e || matches!(from, Expr::Local(..)) {
            return None;
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        let (l, k) = self.t.within(e, self.s, vars, more)?;
        self.layout(l).filter(|x| x.plain.is_none())?;
        self.t.field(l, more, k).filter(|_| k > 0)?;
        self.full(l);
        Some(format!("&{}->field_{k:x}", self.ptr(from, l, 20)))
    }

    /// Whether a place is a member that's a function.
    fn is_function(&self, a: &Expr) -> bool {
        let Some((vars, more)) = self.vars.get(&self.s.entry) else { return false };
        self.t.within(a, self.s, vars, more).and_then(|(l, k)| self.t.field(l, more, k)).is_some_and(|f| f.call.is_some())
    }

    /// What a member points to: a function is an address of anything.
    fn kept_in(&self, f: &crate::types::Field) -> Option<usize> {
        f.to.or_else(|| f.call.as_ref().and_then(|_| self.t.plain_of(Ty::Void)))
    }

    /// Memory at an address as a field: how it's written, its type, and what it points to.
    fn lvalue(&self, a: &Expr) -> Option<(String, Ty, Option<usize>)> {
        // A structure's name says nothing of the segment, and an array has no fields.
        if self.l.short
            && (self.ty(a).size() == 8 || self.l.far && !matches!(a, Expr::Global(_)) || matches!(base(a), Expr::Local(v, _) if self.arrays.contains_key(v)))
        {
            return None;
        }
        if let Expr::Global(g) = a
            && let Some(t) = self.scalars.get(g)
        {
            return Some((format!("DAT_{g:08x}"), *t, self.kept_there(*g, *t)));
        }
        let from = base(a);
        if let Expr::Local(v, 0) = a
            && let Some(l) = self.objects.get(v)
            && !self.making
            && !self.ending
        {
            let f = self.t.field(*l, &[], 0)?;
            self.full(*l);
            return Some((format!("{}.{}", self.var(*v), self.t.path(*l, &[], 0)), f.ty, self.kept_in(f)));
        }
        if let Expr::Local(v, 0) = a
            && self.is_param(*v)
            && !self.making
        {
            return self.declared(*v).map(|l| (self.var(*v), self.l.word(), Some(l)));
        }
        if self.making && matches!(from, Expr::This) && self.this().is_none() {
            return None;
        }
        if let Some(s) = self.indexed(a, from) {
            return Some(s);
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        let (l, k) = self.t.within(a, self.s, vars, more)?;
        if let (Expr::Func(f), at @ ..=-1) = crate::types::apart(a) {
            let f = self.name_of(*f);
            let to = self.t.field(l, more, k)?.to.filter(|_| at % 4 == 0)?;
            return Some((format!("(({}*){f})[{}]", self.star(to), at / 4), self.l.word(), Some(to)));
        }
        let layout = self.layout(l)?;
        let f = match self.t.field(l, more, k).filter(|_| layout.plain != Some(Ty::Void)) {
            Some(f) => f,
            None if self.linked() => return self.unknown(from, l, k),
            None => return None,
        };
        if layout.plain.is_some() {
            return (from == a).then(|| (format!("*{}", self.ptr(from, l, 11)), f.ty, None));
        }
        if let Expr::Local(v, _) = from {
            if self.making && !(self.linked() && self.within.contains(v)) {
                self.outer_type(*v).filter(|x| *x == l)?;
                self.full(l);
                return Some((format!("p{v}->{}", self.t.path(l, more, k)), f.ty, self.kept_in(f)));
            }
            let Role::Object(b) = self.s.vars.get(*v)?.role else { return None };
            Some(()).filter(|()| self.is_object(*v, l) && k + f.ty.bytes(self.l.short) as i32 <= b as i32 && self.t.among(l, more, k, b as i32))?;
            return Some((format!("{}.{}", self.var(*v), self.t.path(l, more, k)), f.ty, self.kept_in(f)));
        }
        self.full(l);
        if *from == Expr::This
            && let Some((part, on, at)) = self.in_part(l, k)
            && let Some(f) = self.t.field(on, more, at)
        {
            return Some((format!("{part}{}", self.t.path(on, more, at)), f.ty, self.kept_in(f)));
        }
        Some((self.member(from, l, k, &self.t.path(l, more, k)), f.ty, self.kept_in(f)))
    }

    /// One of several values in a row, the first of which has a name.
    fn indexed(&self, a: &Expr, from: &Expr) -> Option<(String, Ty, Option<usize>)> {
        let Expr::Bin(Bin::Add, x, n) = from else { return None };
        if !self.linked() || self.making || !scaled(n) || self.ty(n).size() != 4 {
            return None;
        }
        let (index, size) = match &**n {
            Expr::Bin(Bin::Mul, i, n) if let Expr::Num(n, _) = **n => (i, n),
            Expr::Bin(Bin::Shl, i, n) if let Expr::Num(n @ 0..31, _) = **n => (i, 1i64 << n),
            _ => return None,
        };
        let k = i64::from(crate::types::apart(a).1);
        let first = if k == 0 { (**x).clone() } else { Expr::bin(Bin::Add, (**x).clone(), Expr::num(k)) };
        let (s, ty, to) = self.lvalue(&first)?;
        // An array in a structure is reached from the first of them on.
        (i64::from(ty.size()) == size && self.ty(index).size() == 4).then(|| (format!("(&{s})[{}]", self.e(index, 0)), ty, to))
    }

    /// A word of a structure that nothing's known of, by its place there.
    fn unknown(&self, from: &Expr, l: usize, k: i32) -> Option<(String, Ty, Option<usize>)> {
        let (_, more) = self.vars.get(&self.s.entry)?;
        if let Expr::Local(v, _) = from {
            let Role::Object(b) = self.s.vars.get(*v)?.role else { return None };
            if self.hidden(from) || self.thing(*v).is_some() || !self.is_object(*v, l) {
                return None;
            }
            let size = self.layout(l)?.size();
            if size % 4 == 0 && k >= size && k + 4 <= b as i32 {
                return (k % 4 == 0 && size > 0).then(|| (format!("{}.more[{}]", self.var(*v), (k - size) / 4), INT, None));
            }
            return Some((format!("{}.{}", self.var(*v), self.t.unknown(l, more, k, Some(size.min(b as i32)))?), INT, None));
        }
        let path = self.t.unknown(l, more, k, None)?;
        if self.hidden(from) || *from == Expr::This && self.s.whole != Whole::Plain {
            return None;
        }
        self.full(l);
        Some((format!("{}{path}", self.reach(from, l, k)), INT, None))
    }

    /// The structure an object of the function is, as a constructor that's given where it is says.
    fn outer_type(&self, v: Var) -> Option<usize> {
        if !self.linked() {
            return None;
        }
        let thing = self.thing(v).and_then(|k| self.s.things.get(&k)).filter(|t| t.at == Where::Local(v));
        let l = match (thing, self.s.vars.get(v)?.role.clone()) {
            (Some(t), Role::Object(b)) => self.structure_of(t, b),
            (None, Role::Object(b)) => self.points(&Expr::Local(v, 0)).filter(|l| self.layout(*l).is_some_and(|x| x.size() <= b as i32)),
            _ => self.objects.get(&v).copied(),
        };
        l.filter(|l| *l < self.t.layouts.len() && self.layout(*l).is_some_and(|x| x.plain.is_none() && !x.name.is_empty() && x.size() > 0))
    }

    /// The same for the function's own object.
    fn outer_this(&self) -> Option<usize> {
        let l = self.t.class(self.s.entry).filter(|_| self.linked())?;
        self.layout(l).is_some_and(|x| x.plain.is_none() && x.class.is_none() && x.size() > 0).then_some(l)
    }

    /// The class a member function is declared in.
    fn class(&self, at: u32) -> String {
        if let Some((_, l)) = self.is_of(at).zip(self.t.class(at)) {
            return self.full(l);
        }
        if !self.made.contains_key(&at)
            && (at != self.s.entry || self.plain())
            && let Some(l) = self.t.class(at)
        {
            return self.full(l);
        }
        format!("C_{at:08x}")
    }

    fn arg(&self, at: u32, k: usize, t: Ty) -> Option<usize> {
        self.t.arg(at, k).filter(|_| t.size() == self.l.word().size() && !t.is_float() && !matches!(t, Ty::Class(..)))
    }

    /// A function's parameters, from one on.
    fn takes(&self, at: u32, types: &[Ty], from: usize, varargs: bool) -> String {
        if varargs {
            return self.l.list(types.get(from..).unwrap_or(&[]), true);
        }
        types
            .iter()
            .enumerate()
            .skip(from)
            .map(|(k, t)| match (self.passed_at.get(&(at, k)), t) {
                (Some(class), Ty::Class(..)) => class.clone(),
                _ => self.arg(at, k, *t).map_or_else(|| t.class().unwrap_or_else(|| self.l.name(*t).to_string()), |l| self.star(l)),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The same for one whose call makes an object, which isn't among what it's given.
    fn taken_by(&self, at: u32, c: &Call, types: &[Ty], from: usize) -> String {
        if c.varargs || !self.linked() || self.loose.contains(&at) {
            return self.l.list(types.get(from..).unwrap_or(&[]), c.varargs);
        }
        let one = |(k, t): (usize, &Ty)| {
            let t = self.made_takes(at, c, k, *t);
            self.arg(at, Self::counted(c, k), t).map_or_else(|| self.l.name(t).to_string(), |l| self.star(l))
        };
        types.iter().enumerate().skip(from).map(one).collect::<Vec<_>>().join(", ")
    }

    /// The type of what a call that makes an object is given: a fraction may be handed on as a word.
    fn made_takes(&self, at: u32, c: &Call, k: usize, t: Ty) -> Ty {
        let member = matches!(c.who, Who::At { member: true, .. });
        let k = Self::counted(c, k);
        if self.linked() && t == INT && k >= usize::from(member) && self.t.fractions.contains(&(at, k - usize::from(member))) { Ty::Float(4) } else { t }
    }

    /// Which argument of the function one of a call that makes an object is: where the object goes
    /// isn't among the call's.
    fn counted(c: &Call, k: usize) -> usize {
        let Who::At { member, .. } = c.who else { return k };
        k + usize::from(c.args.first() != Some(&NEW) && k >= usize::from(member))
    }

    /// The compiler takes a C function never to throw, so only a library's are declared so.
    fn linkage(&self, at: u32) -> &'static str {
        if self.p.names.get(&at).is_some_and(|n| !n.starts_with('?')) { self.l.linkage() } else { "" }
    }

    /// A class for the objects passed by value, with a constructor for each: the first argument says
    /// which, and there's no code for it.
    fn by_value(&mut self) {
        let s: &'a Source = self.s;
        let mut all = Vec::new();
        crate::passed::all(&s.body, &mut all);
        for class in crate::passed::classes(&s.body) {
            let (Ty::Class(size, by), Some(name)) = (class, class.class()) else { continue };
            if !self.passed_at.is_empty() && !self.still_passed(class) {
                continue;
            }
            if by != 0 {
                let types = self.args.iter().find(|a| a.0.0 == by).map(|a| a.1.clone()).unwrap_or_default();
                let takes = self.takes(by, &types, 1, false);
                let _ = writeln!(self.out, "struct {name} {{ int w[{size}]; {name}({takes}); {name}(const {name}&); ~{name}(); }};");
                continue;
            }
            for k in 0..all.len() {
                let _ = writeln!(self.out, "struct {name}_{k};");
            }
            let makes: Vec<&[Stmt]> = all
                .iter()
                .filter_map(|x| match x {
                    Stmt::Pass(v, make) if self.words(*v) == size && crate::passed::handed_back(make).is_none() => Some(&make[..]),
                    _ => None,
                })
                .collect();
            let fields = self.members_made(&makes, Some(4 * size)).unwrap_or_else(|| format!("int w[{size}];"));
            let first = if self.built.is_some() { "*(int *)this" } else { "w[0]" };
            let _ = writeln!(
                self.out,
                "struct {name} {{\n    {fields}\n    {name}(const {name}&);\n    ~{name}();\n    __forceinline {name}(int a) {{ {first} = a; }}"
            );
            for (k, x) in all.iter().enumerate().filter(|x| !self.passed_as.contains_key(&x.0)).collect::<Vec<_>>() {
                let Stmt::Pass(v, make) = x else { continue };
                if self.words(*v) != size || crate::passed::handed_back(make).is_some() {
                    continue;
                }
                let takes: Vec<String> = self.taken(make).iter().map(|(t, n, _)| format!(", {t} {n}")).collect();
                let _ = writeln!(self.out, "    __forceinline {name}({name}_{k} *{}) {{", takes.concat());
                self.maker(make, false);
                self.line(1, "}");
            }
            self.built = None;
            self.out.push_str("};\n");
        }
    }

    /// The function's objects with destructors are of the structures their classes are built on.
    fn know_things(&mut self) {
        if !self.linked() {
            return;
        }
        let mut found = Vec::new();
        for (k, t) in &self.s.things {
            if let (Where::Local(v), Some(Role::Object(b))) = (t.at, if let Where::Local(v) = t.at { self.s.vars.get(v).map(|x| x.role.clone()) } else { None })
                && self.thing(v) == Some(*k)
                && let Some(l) = self.structure_of(t, b)
            {
                found.push((v, l));
            }
        }
        if let Some(vars) = self.vars.get_mut(&self.s.entry) {
            vars.0.extend(found);
        }
    }

    /// The function's own arguments that the program has a class for.
    fn known_objects(&mut self) {
        for t in self.s.things.values() {
            let Where::Param(v) = t.at else { continue };
            let Some(k) = self.s.params.iter().position(|p| p.1 == Some(v)) else { continue };
            if let Some((on, _)) = self.classes.passed(self.s.entry, k as u32 + u32::from(self.s.member)) {
                self.is_object_of(v, on);
            }
        }
    }

    /// An argument is an object of a structure.
    fn is_object_of(&mut self, v: Var, on: &str) {
        let Some(l) = self.t.layouts.iter().position(|l| l.name == *on) else { return };
        self.objects.insert(v, l);
        // What's read from it is what's at its start.
        if let Some(to) = self.t.field(l, &[], 0).and_then(|f| f.to)
            && let Some(vars) = self.vars.get_mut(&self.s.entry)
        {
            vars.0.insert(v, to);
        }
    }

    /// The program's classes for the objects passed by value here, where what's called says which
    /// they are.
    fn passed_classes(&mut self) {
        let s: &'a Source = self.s;
        if !self.linked() {
            return;
        }
        let mut to: BTreeMap<Var, (u32, usize, u32)> = BTreeMap::new();
        // Arguments given something else, too.
        let mut other: BTreeSet<(u32, usize)> = BTreeSet::new();
        each_expr(&s.body, &mut |e| {
            if let Expr::Call(c) = e
                && let Who::At { at, .. } = c.who
            {
                let mut word = 0;
                for (k, a) in c.args.iter().enumerate() {
                    if let Expr::Passed(v, n, _) = a {
                        to.insert(*v, (at, k, word));
                        word += n - 1;
                    } else {
                        other.insert((at, k));
                    }
                    word += 1;
                }
            }
        });
        let mut all = Vec::new();
        crate::passed::all(&s.body, &mut all);
        let (mut found, mut lost) = (Vec::new(), other);
        for (j, x) in all.iter().enumerate() {
            let Stmt::Pass(v, make) = x else { continue };
            let Some((at, k, word)) = to.get(v).copied() else { continue };
            let Some((on, end)) = self.classes.passed(at, word) else { continue };
            let l = self.t.layouts.iter().position(|l| l.name == *on);
            let bytes = 4 * self.words(*v) as i32;
            let l = l.filter(|l| self.t.layouts[*l].size() == bytes && crate::passed::handed_back(make).is_none());
            match l.and_then(|l| self.class_made(l, make, end)) {
                Some(class) => found.push((j, (at, k), class)),
                None => _ = lost.insert((at, k)),
            }
        }
        for (j, at, class) in found.into_iter().filter(|f| !lost.contains(&f.1)) {
            self.named.borrow_mut().insert(class.0.clone());
            self.passed_at.insert(at, class.0.clone());
            self.passed_as.insert(j, class);
        }
    }

    /// Whether an object of a class of the function's own is passed yet.
    fn still_passed(&self, class: Ty) -> bool {
        let mut found = false;
        each_expr(&self.s.body, &mut |e| {
            if let Expr::Call(c) = e {
                let shared = |k: usize| matches!(c.who, Who::At { at, .. } if self.passed_at.contains_key(&(at, k)));
                found |= c.args.iter().enumerate().any(|(k, a)| matches!(a, Expr::Passed(_, n, by) if Ty::Class(*n, *by) == class) && !shared(k));
            }
            found |= matches!(e, Expr::Call(c) if c.gives == class);
        });
        found
    }

    /// The program's class for an object made so, written out, where how it ends is known.
    fn class_made(&mut self, l: usize, make: &'a [Stmt], end: &str) -> Option<Shared> {
        self.built = Some(l);
        let on = self.full(l);
        let from = self.out.len();
        let takes = self.taken(make);
        self.maker(make, false);
        let body = self.out.split_off(from);
        self.built = None;
        // What's passed is ended by the function it's passed to.
        self.noted(&on, end.to_string(), &takes, Some(&body), make, None, false)
    }

    /// Classes for what's done with a value on the way: a member of each does it.
    fn steps(&mut self) {
        let s: &'a Source = self.s;
        let mut all = BTreeMap::new();
        steps(&s.body, &mut all);
        let of = self.stepped_on();
        for (k, make) in all {
            if let Some(l) = of.get(&k)
                && self.step_shared(k, make, *l)
            {
                continue;
            }
            let takes: Vec<String> = self.taken(make).iter().map(|(t, n, _)| format!("{t} {n}")).collect();
            self.built = of.get(&k).copied();
            let on = self.built.map_or_else(String::new, |l| format!(" : {}", self.full(l)));
            let own = if on.is_empty() { self.members_made(&[make], None).map_or_else(String::new, |f| format!("    {f}\n")) } else { String::new() };
            let _ = writeln!(self.out, "struct H{k}{on} {{\n{own}    __forceinline int then({}) {{", takes.join(", "));
            self.maker(make, false);
            self.built = None;
            self.out.push_str(if crate::structure::ends(make) { "    }\n};\n" } else { "        return (int)this;\n    }\n};\n" });
        }
    }

    /// Write what's done with a value on the way as a member of its structure, as the whole program
    /// has it.
    fn step_shared(&mut self, k: usize, make: &'a [Stmt], l: usize) -> bool {
        let from = self.out.len();
        self.built = Some(l);
        let on = self.full(l);
        let takes = self.taken(make);
        self.maker(make, false);
        self.built = None;
        let mut body = nearer(&self.out.split_off(from));
        let ends = crate::structure::ends(make);
        if !ends {
            body.push_str("    return this;\n");
        }
        let list = takes.iter().map(|(t, n, _)| format!("{t} {n}")).collect::<Vec<_>>().join(", ");
        let way = made::Way {
            on: on.clone(),
            end: made::STEP.to_string(),
            takes: takes.iter().map(|t| t.0.clone()).collect::<Vec<_>>().join(", "),
            make: made::settled(&format!("({list})\n{{\n{body}}}\n")),
        };
        if on.is_empty() || made::is_apart(&on) || made::is_apart(&way.takes) || made::is_apart(&way.make) {
            return false;
        }
        let given = make_consts(make, self.s);
        self.notes.push(made::Note { way: way.clone(), given: given.into_iter().map(|(k, e)| (k, format!("{e:?}"))).collect(), argument: None });
        let Some(name) = self.classes.step(&way) else { return false };
        let gives = if ends { "int".to_string() } else { format!("{on}*") };
        if self.written.insert(format!("{on}::{name}")) {
            self.name_types(&way.takes);
            self.members.entry(on.clone()).or_default().push_str(&format!("{gives} {name}({}); ", way.takes));
            let _ = write!(self.out, "__forceinline {gives} {on}::{name}{}", way.make);
        }
        self.done_as.insert(k, (name, l));
        true
    }

    /// What structure each value something's done with on the way is an address of.
    fn stepped_on(&self) -> BTreeMap<usize, usize> {
        let mut out: BTreeMap<usize, usize> = BTreeMap::new();
        if !self.linked() {
            return out;
        }
        let mut on: Vec<(usize, Expr)> = Vec::new();
        each_expr(&self.s.body, &mut |e| {
            if let Expr::Call(c) = e
                && let (Who::Then(k), Some(x)) = (&c.who, c.args.first())
            {
                on.push((*k, x.clone()));
            }
        });
        // One that's done to what another gives back is found once that one is.
        for _ in 0..on.len().min(16) {
            for (k, x) in &on {
                let l = match x {
                    Expr::Call(c) if let Who::Then(j) = c.who => out.get(&j).copied(),
                    Expr::Made(n, _) => self.s.things.get(n).and_then(|t| self.t.class(t.by)),
                    Expr::Local(v, 0) if let Some(l) = self.built_on(*v) => Some(l),
                    x => self.points(x),
                };
                if let Some(l) = l.filter(|l| self.layout(*l).is_some_and(|x| x.plain.is_none() && x.class.is_none() && x.size() > 0)) {
                    out.insert(*k, l);
                }
            }
        }
        out
    }

    fn arity(&self, c: &Call) -> usize {
        arity(&c.args.iter().map(|a| self.arg_type(a)).collect::<Vec<_>>())
    }

    fn words(&self, v: Var) -> u32 {
        if let Some(Role::Object(b)) = self.s.vars.get(v).map(|x| &x.role) { b / 4 } else { 0 }
    }

    /// An object passed by value, by what makes it.
    fn handed(&self, v: Var, size: u32, by: u32) -> String {
        let name = Ty::Class(size, by).class().unwrap_or_default();
        let mut all = Vec::new();
        crate::passed::all(&self.s.body, &mut all);
        if let Some((class, mark)) = self.passing.get(&v).and_then(|k| self.passed_as.get(k))
            && let Some(Stmt::Pass(_, make)) = self.passing.get(&v).and_then(|k| all.get(*k))
        {
            return format!("{class}({})", marked(mark.as_ref(), self.pass(make)));
        }
        match self.passing.get(&v).and_then(|k| Some((k, all.get(*k)?))) {
            Some((_, Stmt::Pass(_, make))) if let ([Stmt::Do(Expr::Call(c))], true) = (&make[..], by != 0) => format!("{name}({})", self.passed(c, false, 1)),
            Some((_, Stmt::Pass(_, make))) if let Some(c) = crate::passed::handed_back(make) => self.call(c),
            Some((k, Stmt::Pass(_, make))) => {
                let args: Vec<String> = self.taken(make).into_iter().map(|t| format!(", {}", t.2)).collect();
                format!("{name}(({name}_{k} *)0{})", args.concat())
            }
            _ => format!("{name}(0)"),
        }
    }

    /// The members of a class that's made here, by what's done to them here: written out, with the
    /// class being the one that `this` is until [`Self::built`] says otherwise.
    fn members_made(&mut self, makes: &[&[Stmt]], bytes: Option<u32>) -> Option<String> {
        if !self.linked() {
            return None;
        }
        let mut uses: BTreeMap<(i32, Ty), u32> = BTreeMap::new();
        let mut stores: Vec<(i32, Expr)> = Vec::new();
        let at = |a: &Expr| match a {
            Expr::This => Some(0),
            Expr::Bin(Bin::Add, x, n) => match (&**x, &**n) {
                (Expr::This, Expr::Num(n, _)) => i32::try_from(*n).ok().filter(|n| *n > 0),
                _ => None,
            },
            _ => None,
        };
        for make in makes {
            each_expr(make, &mut |e| {
                if let Expr::At(t, a) = e
                    && let Some(k) = at(a)
                {
                    *uses.entry((k, *t)).or_default() += 1;
                }
            });
            each_stmt(make, &mut |x| {
                if let Stmt::Store(t, a, e, _) = x
                    && let Some(k) = at(a)
                {
                    *uses.entry((k, *t)).or_default() += 1;
                    stores.push((k, e.clone()));
                }
            });
        }
        uses.retain(|(k, t), _| bytes.is_none_or(|b| k + t.bytes(self.l.short) as i32 <= b as i32));
        if uses.is_empty() {
            return None;
        }
        let mut l = Layout::made(&uses);
        for (k, f) in l.fields.iter_mut().filter(|(_, f)| matches!(f.ty, Ty::Int(4, _))) {
            let mut to = BTreeSet::new();
            for (_, e) in stores.iter().filter(|s| s.0 == *k && !matches!(s.1, Expr::Num(0, _))) {
                to.insert(match e {
                    Expr::Text(..) => self.t.plain_of(Ty::Int(1, true)),
                    e => self.points(e).or_else(|| if e.is_address() { self.t.plain_of(Ty::Void) } else { None }),
                });
            }
            f.to = if to.len() == 1 { to.pop_first().flatten() } else { None };
        }
        let fields = l.members(&|x| self.star(x), &|x| self.full(x), bytes.map(|b| b as i32), self.l);
        let more = &mut self.vars.get_mut(&self.s.entry)?.1;
        self.built = Some(self.t.layouts.len() + more.len());
        more.push(l);
        Some(fields)
    }

    /// The body of a constructor.
    fn maker(&mut self, make: &[Stmt], idle: bool) {
        self.making = true;
        let built = self.built.unwrap_or(THIS);
        if let Some(v) = self.vars.get_mut(&self.s.entry) {
            v.0.insert(THIS, built);
        }
        self.within = self.inside_of(make);
        self.variables(&assigned(make).union(&crate::checked::objects(make)).copied().collect());
        if idle {
            self.idle(true);
        }
        self.body(make, 2);
        self.within.clear();
        self.making = false;
        if let Some(v) = self.vars.get_mut(&self.s.entry) {
            v.0.remove(&THIS);
        }
    }

    /// The objects that are there only inside a constructor.
    fn inside_of(&self, make: &[Stmt]) -> BTreeSet<Var> {
        let mut out = crate::checked::objects(make);
        each_stmt(make, &mut |x| {
            if let Stmt::Scope(k, ..) = x
                && let Some(Where::Local(v)) = self.s.things.get(k).map(|t| t.at)
            {
                out.insert(v);
            }
        });
        out
    }

    /// Constructors that make what's handed back in different ways may take the same: a number
    /// for one that isn't the first of those.
    fn told_apart(&self, make: &[Stmt]) -> Option<usize> {
        let mut all: Vec<Vec<Stmt>> = Vec::new();
        each_stmt(&self.s.body, &mut |x| {
            if let Stmt::Give(m) = x
                && !all.contains(m)
            {
                all.push(m.clone());
            }
        });
        let types = |m: &[Stmt]| self.taken(m).into_iter().map(|t| t.0).collect::<Vec<_>>();
        let k = all.iter().position(|m| m[..] == *make)?;
        let own = types(make);
        all[..k].iter().any(|m| types(m) == own).then_some(k)
    }

    /// A class for each object with a destructor.
    fn classes(&mut self) {
        let s: &'a Source = self.s;
        let mut makes: BTreeMap<usize, &'a Vec<Stmt>> = BTreeMap::new();
        for l in lists(s) {
            scopes(l, &mut makes);
        }
        if let Whole::Constructor(parts) = &s.whole {
            makes.extend(parts.iter().map(|(k, m)| (*k, m)));
        }
        let mut named: BTreeMap<String, usize> = BTreeMap::new();
        for l in lists(s) {
            each_expr(l, &mut |e| {
                if let Expr::Made(k, c) = e
                    && *k != RETURNED
                {
                    named.entry(self.class_of(*k, c)).or_insert(*k);
                }
            });
        }
        for (class, k) in named {
            if (PLAIN..PLAIN << 1).contains(&k) {
                if !class.starts_with('K') {
                    // Without a constructor the compiler copies it once more.
                    let _ = write!(self.members.entry(class.clone()).or_default(), "{class}() {{}} ");
                    continue;
                }
                // That it has a constructor is what has it come back in memory, however small it is.
                let _ = writeln!(self.out, "struct {class} {{ int w[{}]; {class}(); }};", (k - PLAIN).div_ceil(4));
                continue;
            }
            let Some(t) = s.things.get(&k) else { continue };
            let own = self.made.iter().find(|m| m.1.2 == class && class == format!("C_{:08x}", m.0)).map(|m| self.taken_by(*m.0, &m.1.0, &m.1.1, 1));
            let make = own.map(|o| format!("{class}({o}); ")).unwrap_or_default();
            let more = self.members.get(&class).filter(|_| !make.is_empty()).cloned().unwrap_or_default();
            let _ = writeln!(self.out, "struct {class} {{\n    int w[{}];\n    {make}{more}int at() {{ return (int)this; }}", self.bytes(t).div_ceil(4).max(1));
            self.destructor(&class, t);
            self.out.push_str("};\n");
        }
        let offsets: Vec<i32> = s.things.values().filter_map(|t| if let Where::Member(o) = t.at { Some(o) } else { None }).collect();
        if s.things.values().any(|t| matches!(t.at, Where::Placed(_))) {
            self.out.push_str("inline void *operator new(unsigned int, void *p) { return p; }\ninline void operator delete(void *, void *) {}\n");
        }
        let many: BTreeMap<(u32, u32), u32> = s.things.values().filter_map(|t| t.many).map(|m| ((m.make, m.end), m.size)).collect();
        for ((make, end), size) in many {
            let name = format!("A_{make:08x}_{end:08x}");
            let _ = writeln!(self.out, "struct {name} {{\n    int w[{}];\n    {name}();\n    ~{name}();\n}};", size / 4);
        }
        for (k, t) in s.things.iter().filter(|t| t.1.many.is_none()) {
            let bytes = match t.at {
                Where::Local(_) if !makes.contains_key(k) => continue,
                Where::Local(_) => self.bytes(t),
                Where::Param(_) | Where::Placed(_) => 4,
                Where::Member(o) => offsets.iter().filter(|x| **x > o).min().map_or(4, |n| (n - o) as u32),
            };
            let bytes = match (t.at, self.t.class(s.entry).and_then(|l| self.layout(l)).map(Layout::size)) {
                (Where::Member(o), Some(size)) if !self.own_members.is_empty() => {
                    let last = offsets.iter().all(|x| *x <= o);
                    self.part_size(*k, t, if last { (size - o).max(4) as u32 } else { bytes })
                }
                _ => bytes,
            };
            if s.table.is_some() && t.at == Where::Member(0) {
                // The class it's built on has a table too, which the compiler needn't give it.
                let _ = writeln!(self.out, "struct __declspec(novtable) T{k} {{\n    virtual void slot_0();");
                if let Some(x) = self.stands_on().and_then(|l| self.layout(l)) {
                    let has = x.members_from(4, &|x| self.star(x), &|x| self.full(x), None, self.l);
                    let more = bytes as i32 - x.size();
                    let more = if more > 0 { format!(" int w[{}];", more / 4) } else { String::new() };
                    let _ = writeln!(self.out, "    {}{more}", has.trim_end());
                } else if bytes > 4 {
                    let _ = writeln!(self.out, "    int w[{}];", bytes / 4 - 1);
                }
            } else if let Some(i) = s.inner.get(k) {
                let _ = writeln!(self.out, "struct N{k} {{\n    int w[{}];\n    __forceinline N{k}() {{", i.size.div_euclid(4));
                self.maker(&i.make, false);
                let _ = writeln!(self.out, "    }}\n    ~N{k}();\n}};\nstruct T{k} {{");
                if i.table {
                    self.out.push_str("    virtual void slot_0();\n");
                }
                let room = i.off / 4 - i64::from(i.table);
                if room > 0 {
                    let _ = writeln!(self.out, "    int w[{room}];");
                }
                let _ = writeln!(self.out, "    N{k} n;");
                let rest = (i64::from(bytes) - i.off - i.size) / 4;
                if rest > 0 {
                    let _ = writeln!(self.out, "    int z[{rest}];");
                }
            } else if let Some(off) = ended_part(t).filter(|o| *o < bytes && self.l.visual && !self.p.object && !makes.contains_key(k)) {
                // All its end does is end a part of it, which has that end itself.
                let _ = writeln!(self.out, "struct E{k} {{\n    int w[1];");
                let from = self.out.len();
                self.destructor(&format!("E{k}"), t);
                let whole = format!("((int)this - {off})");
                let own = self.out.split_off(from).replace("(int)this", &whole).replace("*)this)", &format!("*){whole})"));
                let _ = writeln!(self.out, "{own}}};\nstruct T{k} {{\n    int w[{}];\n    E{k} e;", off / 4);
                if bytes / 4 > off / 4 + 1 {
                    let _ = writeln!(self.out, "    int z[{}];", bytes / 4 - off / 4 - 1);
                }
                self.out.push_str("};\n");
                continue;
            } else if let Some(l) = self.structure_of(t, bytes) {
                self.built = Some(l);
                let on = self.full(l);
                if self.shared_class(*k, t, makes.get(k).copied(), &on, bytes as i32 == self.layout(l).map_or(0, Layout::size)) {
                    self.built = None;
                    continue;
                }
                if matches!(t.at, Where::Member(_)) {
                    self.parts_on.insert(*k, l);
                }
                let _ = writeln!(self.out, "struct T{k} : {on} {{");
                let more = bytes as i32 - self.layout(l).map_or(0, Layout::size);
                if more > 0 {
                    let _ = writeln!(self.out, "    int w[{}];", more / 4);
                }
            } else if let Some(fields) = makes.get(k).and_then(|m| self.members_made(&[&m[..]], Some(bytes.next_multiple_of(4).max(4)))) {
                let _ = writeln!(self.out, "struct T{k} {{\n    {fields}");
            } else {
                let _ = writeln!(self.out, "struct T{k} {{\n    int w[{}];", bytes.div_ceil(4).max(1));
            }
            if let Some(make) = makes.get(k) {
                let takes: Vec<String> = self.taken(make).iter().map(|(t, n, _)| format!("{t} {n}")).collect();
                let _ = writeln!(self.out, "    __forceinline T{k}({}) {{", takes.join(", "));
                self.maker(make, matches!(t.at, Where::Placed(_)));
                self.line(1, "}");
            }
            if t.inline {
                self.line(1, "int at() { return (int)this; }");
            }
            if !matches!(t.at, Where::Placed(_)) {
                self.destructor(&format!("T{k}"), t);
            }
            self.built = None;
            self.out.push_str("};\n");
        }
    }

    /// Write an object's class as the program has it, when it has one that's made and ended so.
    fn shared_class(&mut self, k: usize, t: &'a Thing, make: Option<&'a Vec<Stmt>>, on: &str, whole: bool) -> bool {
        if !whole || matches!(t.at, Where::Placed(_)) || t.by == 0 && t.code.is_none() {
            return false;
        }
        let from = self.out.len();
        // One that's only ended here, or was made by a caller, is of whichever class ends so.
        let begun = matches!(t.at, Where::Local(_)) || matches!(t.at, Where::Member(_)) && matches!(self.s.whole, Whole::Constructor(_));
        let ended = make.is_none() && !begun;
        let make = make.map_or(&[][..], |m| m);
        let takes = self.taken(make);
        self.maker(make, false);
        let body = self.out.split_off(from);
        self.destructor("", t);
        let end = made::settled(&nearer(&self.out.split_off(from)));
        let argument = match t.at {
            Where::Param(v) => self.s.params.iter().position(|p| p.1 == Some(v)).map(|k| (self.s.entry, k as u32 + u32::from(self.s.member))),
            _ => None,
        };
        let Some(name) = self.noted(on, end, &takes, (!ended).then_some(&body), make, argument, true) else { return false };
        self.shared.insert(k, name);
        if let Where::Param(v) = t.at {
            self.is_object_of(v, on);
        }
        if let (Where::Member(_), Some(l)) = (t.at, self.t.layouts.iter().position(|l| l.name == *on)) {
            self.parts_on.insert(k, l);
        }
        true
    }

    /// Take down how an object is made and ended, and write the program's class for it out, if
    /// there is one.
    #[expect(clippy::too_many_arguments, reason = "each says another thing of the object")]
    fn noted(
        &mut self,
        on: &str,
        end: String,
        takes: &[(String, String, String)],
        body: Option<&String>,
        make: &[Stmt],
        argument: Option<(u32, u32)>,
        ends: bool,
    ) -> Option<Shared> {
        let list = takes.iter().map(|(t, n, _)| format!("{t} {n}")).collect::<Vec<_>>().join(", ");
        let way = made::Way {
            on: on.to_string(),
            end,
            takes: takes.iter().map(|t| t.0.clone()).collect::<Vec<_>>().join(", "),
            make: body.map_or_else(String::new, |b| made::settled(&format!("({list})\n{{\n{}}}\n", nearer(b)))),
        };
        if made::is_apart(on) || [&way.end, &way.takes, &way.make].iter().any(|t| made::is_apart(t)) {
            return None;
        }
        let given = make_consts(make, self.s);
        self.notes.push(made::Note { way: way.clone(), given: given.into_iter().map(|(k, e)| (k, format!("{e:?}"))).collect(), argument });
        let class = self.classes.class(&way)?;
        let name = &class.name;
        if !self.written.contains(name) {
            self.written.insert(name.clone());
            // The constructors that are used here go where that line is, once they're known.
            let _ = writeln!(self.out, "struct {name} : {on} {{\n{}    {name}(const {name}&);\n    ~{name}();\n}};", Self::made_here(name));
        }
        if ends && self.written.insert(format!("~{name}")) {
            let end = way.end.trim_start().replacen('~', &format!("~{name}"), 1);
            let _ = writeln!(self.out, "inline {name}::{}", end.trim_end());
        }
        let mark = class.marked(&way);
        let rest = match (&mark, way.make.strip_prefix('(')) {
            (Some(m), Some(rest)) => format!("({m}*{}{rest}", if rest.starts_with(')') { "" } else { ", " }),
            _ => way.make.clone(),
        };
        let definition = format!("__forceinline {name}::{name}{rest}");
        if body.is_some() && self.written.insert(definition.clone()) {
            let takes: Vec<String> = mark.iter().map(|m| format!("{m}*")).chain(Some(way.takes.clone()).filter(|t| !t.is_empty())).collect();
            let takes = takes.join(", ");
            self.name_types(&takes);
            self.makes.entry(name.clone()).or_default().push_str(&format!("    {name}({takes});\n"));
            self.out.push_str(&definition);
        }
        Some((name.clone(), mark))
    }

    fn made_here(name: &str) -> String {
        format!("// {name}'s\n")
    }

    /// What the class of an object with a destructor is called.
    fn thing_name(&self, k: usize) -> String {
        self.shared.get(&k).map_or_else(|| format!("T{k}"), |s| s.0.clone())
    }

    fn bytes(&self, t: &Thing) -> u32 {
        match t.at {
            Where::Local(v) => match self.s.vars.get(v).map(|v| &v.role) {
                Some(Role::Object(n)) => *n,
                _ => 4,
            },
            _ => 4,
        }
    }

    /// The class of the object the function hands back. Every function has its own: all that's known
    /// of it is its destructor, which two could have different ones of.
    fn returned(&self) -> String {
        format!("R_{:08x}", self.s.entry)
    }

    /// Whether a class is written out for an object that its constructor makes here.
    fn own_class(&self, class: &str) -> bool {
        let mut any = false;
        for l in lists(self.s) {
            each_expr(l, &mut |e| {
                any |= matches!(e, Expr::Made(k, c) if *k != RETURNED && self.s.things.contains_key(k) && self.class_of(*k, c) == class);
            });
        }
        any && self.made.iter().any(|m| m.1.2 == class && class == format!("C_{:08x}", m.0))
    }

    /// The class of an object a call makes: the constructor's own, or one for each destructor
    /// and size.
    fn class_of(&self, k: usize, c: &Call) -> String {
        if (PLAIN..PLAIN << 1).contains(&k) {
            if let Some(l) = self.t.handed_by(k, c).filter(|_| self.linked()) {
                return self.full(l);
            }
            return format!("K{}", k - PLAIN);
        }
        let Some(t) = self.s.things.get(&k) else { return self.returned() };
        if let Who::At { at, member: true, .. } = &c.who
            && c.args.first() == Some(&NEW)
        {
            return format!("C_{at:08x}");
        }
        format!("U_{:08x}_{}", t.by, self.bytes(t))
    }

    fn destructor(&mut self, name: &str, t: &'a Thing) {
        match &t.code {
            None if t.by == 0 => {}
            Some(d) => {
                let _ = writeln!(self.out, "    ~{name}() {{");
                let main = self.s;
                self.s = d;
                self.locals();
                self.ending = true;
                self.body(&d.body, 2);
                self.ending = false;
                self.s = main;
                self.line(1, "}");
            }
            None => {
                let on = if self.built.is_some() && self.built == self.t.class(t.by) { String::new() } else { format!("(({} *)this)->", self.class(t.by)) };
                let _ = writeln!(self.out, "    ~{name}() {{ {on}{}(); }}", function_name(t.by));
            }
        }
    }

    /// What a constructor needs from the function: a type, a name inside, and what to pass.
    fn taken(&self, make: &[Stmt]) -> Vec<(String, String, String)> {
        let (own, within) = (assigned(make), self.inside_of(make));
        let (mut vars, mut places, mut outer) = (BTreeSet::new(), BTreeSet::new(), false);
        each_expr(make, &mut |e| match e {
            Expr::Var(v) if !own.contains(v) => {
                vars.insert(*v);
            }
            Expr::Local(v, _) if !within.contains(v) => {
                places.insert(*v);
            }
            Expr::Outer => outer = true,
            _ => {}
        });
        let mut out = Vec::new();
        if outer {
            out.push(match self.outer_this() {
                Some(l) => {
                    let own = if self.inside { "self" } else { "this" };
                    let given = if self.this() == Some(l) { own.to_string() } else { format!("({}){own}", self.star(l)) };
                    (self.star(l), "me".to_string(), given)
                }
                None => ("int".to_string(), "me".to_string(), if self.inside { "(int)self" } else { "(int)this" }.to_string()),
            });
        }
        for v in vars {
            let given = match self.s.consts.get(&v) {
                Some((_, Expr::Text(s, _))) => quoted(s, self.l.returns),
                Some((_, e)) => self.e(e, 1),
                None => self.var(v),
            };
            out.push((self.var_type(v), self.own_name(v), given));
        }
        for v in places {
            if let Some(l) = self.outer_type(v) {
                out.push((self.star(l), format!("p{v}"), self.ptr(&Expr::Local(v, 0), l, 0)));
                continue;
            }
            out.push(("int".to_string(), format!("p{v}"), self.e(&Expr::Local(v, 0), 1)));
        }
        out
    }

    fn pass(&self, make: &[Stmt]) -> String {
        self.taken(make).into_iter().map(|t| t.2).collect::<Vec<_>>().join(", ")
    }

    /// The state that looks after a variable.
    fn thing(&self, v: Var) -> Option<usize> {
        self.s.things.iter().find(|(_, t)| matches!(t.at, Where::Local(x) | Where::Param(x) if x == v)).map(|t| *t.0)
    }

    fn import(&self, at: u32) -> String {
        match self.p.image.imports.get(&at) {
            Some(i) if i.name.starts_with('@') => i.name[1..].split('@').next().unwrap_or_default().to_string(),
            Some(i) if !i.name.starts_with(['#', '?']) => {
                let name = i.name.strip_prefix('_').filter(|n| n.contains('@')).unwrap_or(&i.name);
                name.split('@').next().unwrap_or_default().to_string()
            }
            _ => format!("DAT_{at:08x}"),
        }
    }

    /// A variable's number among those in the frame, the lowest first.
    fn place(&self, v: usize) -> Option<usize> {
        let own = self.s.places.get(&v).filter(|p| self.p.kept && **p < 0)?;
        Some(self.s.places.values().filter(|p| *p < own).count())
    }

    fn var(&self, v: usize) -> String {
        // Outside a constructor there's nothing that takes it.
        if let (Some((_, given)), false) = (self.s.consts.get(&v), self.making) {
            return self.e(given, 11);
        }
        self.own_name(v)
    }

    fn own_name(&self, v: usize) -> String {
        let Some(s) = self.s.vars.get(v) else { return format!("v{v}") };
        if let Some(n) = self.place(v).and_then(|k| self.l.habits.names.get(k)) {
            return format!("v{n}");
        }
        match s.role {
            Role::Param(k) if self.s.gathered && !self.inside => match (self.declared(v), s.ty) {
                (Some(l), _) => format!("(*({}*)&a.w[{k}])", self.star(l)),
                (_, Ty::Float(_)) => format!("(*(float *)&a.w[{k}])"),
                _ => format!("a.w[{k}]"),
            },
            Role::Param(k) => format!("a{}", k + 1),
            Role::Object(_) | Role::Rest => format!("o{v}"),
            Role::Local => match s.ty {
                Ty::Float(_) => format!("f{v}"),
                Ty::Int(1, _) | Ty::Bool => format!("c{v}"),
                _ => format!("i{v}"),
            },
        }
    }

    /// The two addresses whose distance is shifted down to a number of things of a size.
    fn between<'e>(&self, d: &'e Expr, k: &Expr) -> Option<(&'e Expr, &'e Expr, i64)> {
        let (Expr::Bin(Bin::Sub, a, b), Expr::Num(k @ 1..=12, _)) = (d, k) else { return None };
        let whole = |e: &Expr| matches!(self.ty(e), Ty::Int(8, true));
        (whole(a) && whole(b) && (self.pointed(a).is_some() || self.pointed(b).is_some())).then_some((a, b, 1 << k))
    }

    /// What a value written as a pointer points to.
    fn pointed(&self, e: &Expr) -> Option<usize> {
        match e {
            Expr::Var(v) => self.declared(*v),
            e if e.is_address() || self.ty(e).size() == self.l.word().size() && !self.ty(e).is_float() => self.points(e),
            _ => None,
        }
    }

    /// A whole program of 32-bit Visual C++'s, whose every pointer has its type written.
    fn linked(&self) -> bool {
        self.l.visual && self.p.visual && !self.p.object
    }

    /// Whether a pointer and a number are as big, so that one reads through the other by words.
    fn by_words(&self) -> bool {
        self.linked() || !self.l.visual && !self.l.wide && !self.l.short
    }

    /// What a function gives a pointer to, where that's written.
    fn gives(&self, at: u32, t: Ty) -> Option<usize> {
        self.t.given(at).filter(|_| (self.l.wide || self.linked()) && t.size() == self.l.word().size() && !t.is_float() && !matches!(t, Ty::Class(..)))
    }

    fn given(&self, at: u32, t: Ty) -> String {
        if self.t.bools.contains(&at) && t.size() == 1 {
            return self.l.named(Ty::Bool);
        }
        self.gives(at, t).map_or_else(|| self.l.named(t), |l| self.star(l))
    }

    /// The argument where a function puts what it gives back, when all it does there is put a whole
    /// structure right before it returns.
    fn gives_whole(&self) -> Option<Var> {
        fn all(b: &[Stmt], p: Var, n: u32, seen: &mut usize) -> bool {
            b.iter().enumerate().all(|(i, x)| match x {
                Stmt::Return(e) => {
                    *seen += 1;
                    let own = |e: &Expr| matches!(e, Expr::Var(v) if *v == p) || matches!(e, Expr::At(INT, a) if **a == Expr::Local(p, 0));
                    let put = i.checked_sub(1).map(|i| &b[i]);
                    e.as_ref().is_some_and(own) && matches!(put, Some(Stmt::CopyAll(m, to, _)) if *m == n && own(to))
                }
                x => x.bodies().iter().all(|b| all(b, p, n, seen)),
            })
        }
        let s = self.s;
        let n = *self.t.handed.get(&s.entry).filter(|_| self.linked() && !s.object && !s.gathered && s.whole == Whole::Plain)?;
        let p = s.params.first()?.1?;
        self.layout(self.arg(s.entry, usize::from(s.member), INT)?).filter(|l| l.is_whole(n))?;
        let mut returns = 0;
        let mut used = 0;
        each_expr(&s.body, &mut |e| used += usize::from(matches!(e, Expr::Var(v) | Expr::Local(v, _) if *v == p)));
        let mut set = false;
        each_stmt(&s.body, &mut |x| set |= matches!(x, Stmt::Set(v, _) if *v == p));
        (all(&s.body, p, n, &mut returns) && returns > 0 && used == 2 * returns && !set).then_some(p)
    }

    /// Whether a function called here is declared to give a byte.
    fn gives_byte(&self, c: &Call) -> bool {
        matches!(c.who, Who::At { at, .. } if c.gives.size() == 1 && self.known(&at).is_none())
    }

    fn function(&mut self) {
        let s = self.s;
        let mut gives = self.given(s.entry, s.gives.unwrap_or(Ty::Void));
        self.back = self.gives_whole();
        if self.back.is_some()
            && let Some(l) = self.arg(s.entry, usize::from(s.member), INT)
        {
            gives = self.full(l);
        }
        let name = function_name(s.entry);
        let params: Vec<String> = s
            .params
            .iter()
            .enumerate()
            .map(|(k, (t, v))| match v.and_then(|v| self.thing(v)) {
                Some(n) => {
                    let name = self.thing_name(n);
                    self.named.borrow_mut().insert(name.clone());
                    format!("{name} a{}", k + 1)
                }
                None => {
                    let far = v.is_some_and(|v| s.far.contains(&v));
                    if far {
                        return format!("char far *a{}", k + 1);
                    }
                    if let Some(t) = v.and_then(|v| self.elements.get(&v)) {
                        return format!("{} *a{}", self.l.name(*t), k + 1);
                    }
                    format!("{} a{}", self.arg(s.entry, k + usize::from(s.member), *t).map_or_else(|| self.l.name(*t).to_string(), |l| self.star(l)), k + 1)
                }
            })
            .collect();
        let params = if self.back.is_some() { params.into_iter().skip(1).collect() } else { params };
        let params = if s.gathered { vec![format!("S{} a", 4 * params.len())] } else { params };
        let mut whole = false;
        each_stmt(&s.body, &mut |x| whole |= matches!(x, Stmt::Give(_) | Stmt::Return(Some(Expr::Made(RETURNED, _)))));
        if s.object && whole {
            let mut makes = Vec::new();
            each_stmt(&s.body, &mut |x| {
                if let Stmt::Give(m) = x {
                    makes.push(m.clone());
                }
            });
            self.out.push('\n');
            for n in makes.iter().filter_map(|m| self.told_apart(m)).collect::<BTreeSet<_>>() {
                let _ = writeln!(self.out, "struct {}_{n};", self.returned());
            }
            let all: Vec<&[Stmt]> = makes.iter().map(|m| &m[..]).collect();
            let fields = self.members_made(&all, Some(4)).unwrap_or_else(|| "int w[1];".to_string());
            let _ = writeln!(self.out, "struct {0} {{\n    {fields}\n    ~{0}();", self.returned());
            for (_, m) in makes.iter().enumerate().filter(|(k, m)| !makes[..*k].contains(m)) {
                let tag = self.told_apart(m).map(|n| format!("{}_{n} *", self.returned()));
                let takes: Vec<String> = tag.into_iter().chain(self.taken(m).iter().map(|(t, n, _)| format!("{t} {n}"))).collect();
                let _ = writeln!(self.out, "    __forceinline {}({}) {{", self.returned(), takes.join(", "));
                self.maker(m, false);
                self.line(1, "}");
            }
            self.built = None;
            self.out.push_str("};\n");
            let rest = params.get(1..).unwrap_or(&[]).join(", ");
            let _ = if s.member {
                let class = self.handing_class(&rest);
                writeln!(self.out, "\n{0} {class}::{name}({rest})\n{{", self.returned())
            } else {
                writeln!(self.out, "\n{} {}{name}({rest})\n{{", self.returned(), how(s.fast, s.stdcall))
            };
            self.locals();
            self.body(&s.body, 1);
            self.out.push_str("}\n");
            return;
        }
        if s.object {
            self.handing_back(&params);
            return;
        }
        let rest = s.vars.iter().any(|v| v.role == Role::Rest);
        let params = params.join(", ") + if rest { ", ..." } else { "" };
        if self.class_function() {
            return;
        }
        if s.whole != Whole::Plain {
            let class = format!("C_{:08x}", s.entry);
            let base = s.base.as_ref().and_then(|c| Some((c, key(&c.who)?)));
            if let Some((c, k)) = &base {
                let types = self.args.get(&(*k, self.arity(c))).cloned().unwrap_or_default();
                let has = self.stands_on().and_then(|l| self.layout(l)).map(|x| x.members_from(4, &|x| self.star(x), &|x| self.full(x), None, self.l));
                let has = has.map_or_else(String::new, |h| format!("    {}\n", h.trim_end()));
                let _ = writeln!(self.out, "\nstruct C_{k:08x} {{\n    virtual void slot_0();\n{has}    C_{k:08x}({});\n}};", self.takes(*k, &types, 1, false));
            }
            let below = s.things.iter().find(|t| s.table.is_some() && t.1.at == Where::Member(0)).map(|t| *t.0);
            let on = base.as_ref().map(|b| format!(" : C_{:08x}", b.1)).or(below.map(|k| format!(" : {}", self.thing_name(k)))).unwrap_or_default();
            let _ = writeln!(self.out, "\nstruct {class}{on} {{");
            let mut parts: Vec<(i32, usize)> = s.things.iter().filter_map(|(k, t)| if let Where::Member(o) = t.at { Some((o, *k)) } else { None }).collect();
            parts.sort_unstable();
            let mut at = if base.is_some() { self.stands_on().and_then(|l| self.layout(l)).map_or(0, Layout::size) } else { 0 };
            if let Some(t) = s.table {
                // A name the body uses for the function itself would be this one.
                let mut seen = self.outside.clone();
                for (k, f) in crate::types::slots(self.p, t).into_iter().enumerate() {
                    // The first one takes the place of the base class's.
                    let _ = if !(k == 0 && !on.is_empty()) && seen.insert(f) {
                        writeln!(self.out, "    virtual void {}();", function_name(f))
                    } else {
                        // One function for several, as those with the same code are.
                        writeln!(self.out, "    virtual void slot_{k}();")
                    };
                }
                at = at.max(4);
            }
            let own = self.t.class(s.entry);
            let stretch = |pr: &mut Self, from: i32, to: i32| {
                let Some(x) = own.and_then(|l| pr.layout(l)) else { return };
                let fields = x.members_from(from, &|x| pr.star(x), &|x| pr.full(x), Some(to), pr.l);
                let _ = writeln!(pr.out, "    {}", fields.trim_end());
            };
            let mut left = self.own_members.clone();
            for (n, (o, k)) in parts.iter().enumerate() {
                if let Some(i) = left.iter().position(|x| x.1 == *o) {
                    let (from, to) = left.remove(i);
                    stretch(self, from, to);
                } else if *o > at {
                    let _ = writeln!(self.out, "    int x{at}[{}];", (o - at) / 4);
                }
                if let Some(m) = s.things[k].many {
                    let _ = writeln!(self.out, "    A_{:08x}_{:08x} m{k}[{}];", m.make, m.end, m.count);
                    at = o + (m.size * m.count) as i32;
                    continue;
                }
                if below != Some(*k) {
                    let _ = writeln!(self.out, "    {} m{k};", self.thing_name(*k));
                }
                at = parts.get(n + 1).map_or(o + 4, |p| p.0);
            }
            for (from, to) in left {
                stretch(self, from, to);
            }
            if let Whole::Constructor(made) = &s.whole {
                let first = base.as_ref().map(|(c, k)| format!("C_{k:08x}({})", self.passed(c, false, 1)));
                // Parts nothing's done to make still say which constructor that is.
                let bare = self.shared.iter().filter(|(k, s)| {
                    s.1.is_some() && matches!(self.s.things.get(*k).map(|t| t.at), Some(Where::Member(_))) && !made.iter().any(|m| m.0 == **k)
                });
                let bare: Vec<String> = bare.map(|(k, s)| format!("m{k}({})", marked(s.1.as_ref(), String::new()))).collect();
                let list: Vec<String> = first
                    .into_iter()
                    .chain(
                        made.iter()
                            .filter(|(k, _)| s.things.get(k).is_none_or(|t| t.many.is_none()))
                            .map(|(k, m)| (k, marked(self.shared.get(k).and_then(|s| s.1.as_ref()), self.pass(m))))
                            .filter(|m| !m.1.is_empty())
                            .map(|(k, m)| if below == Some(*k) { format!("{}({m})", self.thing_name(*k)) } else { format!("m{k}({m})") }),
                    )
                    .chain(bare)
                    .collect();
                let _ = writeln!(
                    self.out,
                    "    {class}({params});\n}};\n\n{class}::{class}({params}){}{}\n{{",
                    if list.is_empty() { "" } else { " : " },
                    list.join(", ")
                );
            } else {
                let _ = writeln!(self.out, "    ~{class}();\n}};\n\n{class}::~{class}()\n{{");
            }
            self.locals();
            self.idle(false);
            self.body(&s.body, 1);
            self.out.push_str("}\n");
            return;
        }
        if s.turned > 0 && gives != "void" {
            let gives = self.l.name(Ty::Int(s.turned, true));
            let passed: Vec<String> = (1..=s.params.len()).map(|k| format!("a{k}")).collect();
            let passed = passed.join(", ");
            let (of, class) = if s.member { (format!(" : {}", self.class(s.entry)), self.class(s.entry)) } else { Default::default() };
            let (within, on) = if s.member { (format!("{class}::"), "this") } else { (String::new(), "0") };
            if s.member {
                self.members.entry(class.clone()).or_default().push_str(&format!("bool {name}({params}); "));
            }
            let _ = writeln!(self.out, "\nstruct I_{name}{of} {{\n    __forceinline {gives} in({params}) {{");
            self.locals();
            self.body(&s.body, 2);
            let _ = writeln!(
                self.out,
                "    }}\n}};\n\nbool {}{within}{name}({params})\n{{\n    return !(char)((I_{name} *){on})->in({passed});\n}}",
                how(s.fast, s.stdcall)
            );
            return;
        }
        let _ = if s.member {
            let class = self.class(s.entry);
            let member = format!("{gives} {name}({params}); ");
            self.members.entry(class.clone()).or_default().push_str(&member);
            writeln!(self.out, "\n{gives} {class}::{name}({params})\n{{")
        } else {
            let never = if self.p.object && self.p.never.contains(&s.entry) { self.l.never.0 } else { "" };
            let own = if s.chosen && self.l.visual { format!("{}{never}static ", self.l.habits.apart) } else { never.to_string() };
            let private = self.private(s.entry);
            let own = format!("{own}{}{}", if private { "static __attribute__((noinline)) " } else { "" }, self.owned(s.entry));
            writeln!(self.out, "\n{own}{gives} {}{name}({params})\n{{", how(s.fast, s.stdcall))
        };
        self.locals();
        self.idle(false);
        self.body(&s.body, 1);
        self.out.push_str("}\n");
        // Someone else calls it too, with who knows what: seen with one caller alone, an argument
        // that's always the same would be put in the function.
        if self.l.habits.own == Own::Fastcall && self.p.own.contains_key(&s.entry) {
            let passed: Vec<String> = (1..=s.params.len()).map(|k| format!("a{k}")).collect();
            let back = if gives == "void" { "" } else { "return " };
            let _ = writeln!(self.out, "\n{gives} craft_calls_{name}({params})\n{{\n    {back}{name}({});\n}}", passed.join(", "));
        }
        // One nobody calls has no code. The function alone decides its registers, whoever does.
        if s.chosen && !s.member {
            let passed: Vec<String> = (1..=s.params.len()).map(|k| format!("a{k}")).collect();
            let _ = writeln!(self.out, "\nvoid craft_calls_{name}({params})\n{{\n    {name}({});\n}}", passed.join(", "));
        }
    }

    /// A function that hands back an object: the object's constructor does the work.
    fn handing_back(&mut self, params: &[String]) {
        let s = self.s;
        let rest = params.get(1..).unwrap_or(&[]);
        let names: Vec<&str> = rest.iter().filter_map(|p| p.rsplit_once(' ').map(|p| p.1)).collect();
        let name = function_name(s.entry);
        let class = if s.member { self.handing_class(&rest.join(", ")) } else { String::new() };
        let owner = if s.member { vec![format!("{class} *self")] } else { Vec::new() };
        let takes = owner.iter().chain(rest).cloned().collect::<Vec<_>>().join(", ");
        let _ = writeln!(self.out, "\nstruct {0} {{ int w; __forceinline {0}({takes}); ~{0}(); }};", self.returned());
        let _ = writeln!(self.out, "\n{0}::{0}({takes})\n{{", self.returned());
        self.inside = true;
        self.locals();
        self.body(&s.body, 1);
        self.inside = false;
        let me = if s.member { vec!["this"] } else { Vec::new() };
        let gives = me.into_iter().chain(names).collect::<Vec<_>>().join(", ");
        // With nothing to pass, parentheses would make it a declaration.
        let _ = writeln!(
            self.out,
            "}}\n\n{0} {1}{2}{name}({3})\n{{\n    return {0}({gives});\n}}",
            self.returned(),
            how(s.fast, s.stdcall),
            if s.member { format!("{class}::") } else { String::new() },
            rest.join(", ")
        );
    }

    /// The compiler knew that nothing such a function calls throws.
    fn quiet(&self) -> &'static str {
        if self.s.idle && !self.s.things.is_empty() { "__declspec(nothrow) " } else { "" }
    }

    /// Something thrown where that never gets: the compiler makes ready for it, and then has no
    /// code for it. It goes in the object made, where there is one.
    fn idle(&mut self, inside: bool) {
        let placed = self.s.things.values().any(|t| matches!(t.at, Where::Placed(_)));
        if self.s.idle && placed == inside {
            self.line(1 + usize::from(inside), "if (0) throw 0;");
        }
    }

    fn locals(&mut self) {
        let s = self.s;
        let mut used = BTreeSet::new();
        outside(&s.body, &mut used);
        crate::tree::each_stmt(&s.body, &mut |x| {
            if let Stmt::Give(make) = x {
                self.inside_of(make).iter().for_each(|v| _ = used.remove(v));
            }
        });
        crate::tree::each_stmt(&s.body, &mut |x| {
            if let Stmt::Here(v) = x {
                used.remove(v);
            }
        });
        self.variables(&used);
    }

    /// The variables in the order to declare them, with `None` for one that isn't known. Where each
    /// has a place on the stack, first to last from the top, that puts the objects where they were.
    fn in_order(&self, used: &BTreeSet<Var>) -> Vec<Option<Var>> {
        if self.p.kept {
            let mut all: Vec<Var> = used.iter().copied().collect();
            all.sort_by_key(|v| self.place(*v));
            return all.into_iter().map(Some).collect();
        }
        if self.l.short {
            return self.in_order_short(used);
        }
        let slot = |v: &Var| self.s.vars.get(*v);
        let size = |v: &Var| match slot(v).map(|s| &s.role) {
            Some(Role::Object(b)) => b.next_multiple_of(4) as i32,
            _ => slot(v).map_or(4, |s| s.ty.size() as i32).max(4),
        };
        let mut objects: Vec<(i32, Var)> = used.iter().filter_map(|v| Some((*self.s.places.get(v)?, *v))).filter(|o| o.0 < 0).collect();
        objects.sort_unstable();
        let mut rest = used.iter().copied().filter(|v| !objects.iter().any(|o| o.1 == *v)).peekable();
        match self.l.habits.places {
            Places::All if !objects.is_empty() => {}
            Places::Up if !objects.is_empty() => return objects.iter().map(|o| Some(o.1)).chain(rest.map(Some)).collect(),
            Places::Down if !objects.is_empty() => return objects.iter().rev().map(|o| Some(o.1)).chain(rest.map(Some)).collect(),
            _ => return used.iter().map(|v| Some(*v)).collect(),
        }
        let (mut out, mut at) = (Vec::new(), objects.last().map_or(0, |_| self.s.top));
        for (k, v) in objects.iter().copied().rev() {
            while at - k > size(&v) && out.len() < 64 {
                let next = rest.next_if(|r| at - size(r) - size(&v) >= k);
                at -= next.map_or(4, |r| if matches!(slot(&r).map(|s| &s.role), Some(Role::Param(_))) { 0 } else { size(&r) });
                out.push(next);
            }
            out.push(Some(v));
            at = k;
        }
        out.extend(rest.map(Some));
        out
    }

    fn variables(&mut self, used: &BTreeSet<Var>) {
        let mut pads = 0;
        let s = self.s;
        for v in self.in_order(used) {
            let Some(v) = v else {
                pads += 1;
                let _ = writeln!(self.out, "    int pad{pads};");
                continue;
            };
            if matches!(self.thing(v), Some(k) if matches!(s.things[&k].at, Where::Local(_))) {
                continue;
            }
            let Some(slot) = s.vars.get(v).filter(|_| !s.consts.contains_key(&v)) else { continue };
            let n = self.var(v);
            let _ = match slot.role {
                Role::Param(_) => continue,
                Role::Object(b) if let Some(t) = self.arrays.get(&v) => writeln!(self.out, "    {} {n}[{}];", self.l.name(*t), b / t.bytes(true)),
                Role::Object(_) if let Some(t) = self.object(v) => writeln!(self.out, "    {t} {n};"),
                Role::Object(_) if let Some(t) = self.single(v) => writeln!(self.out, "    {} {n};", self.l.name(t)),
                Role::Object(b) if b % self.l.int() == 0 => writeln!(self.out, "    int {n}[{}];", b / self.l.int()),
                Role::Object(b) => writeln!(self.out, "    char {n}[{b}];"),
                Role::Local => writeln!(self.out, "    {} {n};", self.var_type(v)),
                Role::Rest if self.p.visual => continue,
                Role::Rest => writeln!(self.out, "    {} {n};", if self.l.habits.next { "char *" } else { "__builtin_va_list" }),
            };
        }
        for v in used.iter().filter(|v| !self.p.visual && s.vars.get(**v).is_some_and(|x| x.role == Role::Rest)) {
            let (n, last) = (self.var(*v), s.params.len());
            let _ = if self.l.habits.next {
                writeln!(self.out, "    {n} = (char *)__builtin_next_arg(a{last});")
            } else {
                writeln!(self.out, "    __builtin_va_start({n}, a{last});")
            };
        }
    }

    fn line(&mut self, depth: usize, text: &str) {
        for _ in 0..depth {
            self.out.push_str("    ");
        }
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn body(&mut self, b: &[Stmt], depth: usize) {
        for s in b {
            self.stmt(s, depth);
        }
    }

    fn stored(&self, t: Ty, a: &Expr, e: &Expr) -> String {
        // A fraction moved as the word it is, and nothing put where no fraction is kept.
        if self.linked()
            && let Some((s, own, to)) = self.lvalue(a)
        {
            match e {
                Expr::At(INT, b) if t == INT && own == Ty::Float(4) => {
                    if let Some((from, Ty::Float(4), _)) = self.lvalue(b) {
                        return format!("{s} = {from}");
                    }
                }
                Expr::Real(0.0, 4) if own == INT || to.is_some() => return format!("{s} = 0"),
                _ => {}
            }
        }
        match self.lvalue(a) {
            Some((s, _, Some(to))) if t.size() == self.l.word().size() && !t.is_float() => format!("{s} = {}", self.ptr(e, to, 0)),
            _ => format!("{} = {}", self.at(t, a), self.as_type(e, t)),
        }
    }

    fn stmt(&mut self, s: &Stmt, depth: usize) {
        match s {
            Stmt::Set(..) => {
                let t = self.set(s).unwrap_or_default();
                self.line(depth, &format!("{t};"));
            }
            Stmt::Store(t, a, e, n)
                if self.l.short
                    && !self.s.anew.contains(n)
                    && let Some((o, by)) = own_change(e, &|x| matches!(x, Expr::At(u, b) if u.size() == t.size() && **b == *a)) =>
            {
                let t = match by {
                    Expr::Num(k @ 2.., _) if o == Bin::Sub && self.s.adds.contains(n) => format!("{} += -{k}", self.at(*t, a)),
                    by => self.changed(&self.at(*t, a), o, by),
                };
                self.line(depth, &format!("{t};"));
            }
            // The compiler leaves it out if it can.
            Stmt::Store(_, a, Expr::Global(g), n) if self.s.twice.contains(n) => {
                let t = format!("{{ extern char vt_{g:08x}[]; *(int volatile *){} = (int)vt_{g:08x}; }}", self.tight(a));
                self.line(depth, &t);
            }
            Stmt::Store(t, a, Expr::Func(f), n) if self.s.apart.contains_key(n) => {
                let t = format!("{} = (int){};", self.at(*t, a), apart_name(*f, self.s.apart[n]));
                self.line(depth, &t);
            }
            Stmt::Store(t, a, e, _) => {
                let same = |x: &Expr| {
                    matches!(x, Expr::At(u, b) if u.size() == t.size() && **b == *a)
                        || matches!(x, Expr::Cast(_, y) if matches!(&**y, Expr::At(u, b) if u.size() == t.size() && **b == *a))
                };
                // Less than a whole number is only changed as one by an assignment that says so.
                if let Expr::Bin(o @ (Bin::Add | Bin::Sub | Bin::And | Bin::Or | Bin::Xor), x, y) = e
                    && self.p.object
                    && t.size() < 4
                    && same(x)
                {
                    let t = format!("{} {}= {};", self.at(*t, a), o.text(), self.e(y, 0));
                    self.line(depth, &t);
                    return;
                }
                let t = self.stored(*t, a, e);
                self.line(depth, &format!("{t};"));
            }
            Stmt::CopySteps(k, n, a, b) => {
                let c = if *k == 1 { 'B' } else { 'D' };
                let t = format!("*({c}{n} *){} = *({c}{n} *){};", self.loose(a), self.loose(b));
                self.line(depth, &t);
            }
            Stmt::CopyAll(n, a, b)
                if let Some(p) = self.back.filter(|p| matches!(a, Expr::Var(v) if v == p) || matches!(a, Expr::At(_, a) if **a == Expr::Local(*p, 0))) =>
            {
                let l = self.points(&Expr::Var(p)).unwrap_or_default();
                let what = self.whole(b, l, *n).unwrap_or_else(|| format!("*({}*){}", self.star(l).trim_end_matches('*'), self.loose(b)));
                self.line(depth, &format!("return {what};"));
            }
            Stmt::Return(Some(_)) if self.back.is_some() => {}
            Stmt::CopyAll(n, a, b) => {
                let t = match self.copied(*n, a, b) {
                    Some((to, from)) => format!("{to} = {from};"),
                    None => format!("*(S{n} *){} = *(S{n} *){};", self.loose(a), self.loose(b)),
                };
                self.line(depth, &t);
            }
            Stmt::Do(e) => {
                let t = match e {
                    Expr::Choose(c, x, none) if self.l.short && **none == Expr::num(0) => format!("{} ? (void){} : (void)0;", self.e(c, 1), self.e(x, 11)),
                    Expr::Call(c) => self.call(c) + ";",
                    e => format!("{};", self.e(e, 0)),
                };
                self.line(depth, &t);
            }
            Stmt::If(c, yes, no) if crate::tries::caught(c).is_some() => {
                let (body, catch) = if crate::tries::caught(c) == Some(true) { (no, yes) } else { (yes, no) };
                self.line(depth, "try {");
                self.body(body, depth + 1);
                self.line(depth, "} catch (...) {");
                self.body(catch, depth + 1);
                self.line(depth, "}");
            }
            Stmt::If(c, yes, no) => {
                let t = format!("if ({}) {{", self.e(c, 0));
                self.line(depth, &t);
                self.body(yes, depth + 1);
                if !no.is_empty() {
                    self.line(depth, "} else {");
                    self.body(no, depth + 1);
                }
                self.line(depth, "}");
            }
            Stmt::Loop(Loop::Do, c, inner) => {
                self.line(depth, "do {");
                self.body(inner, depth + 1);
                let t = format!("}} while ({});", self.e(c, 0));
                self.line(depth, &t);
            }
            Stmt::Loop(Loop::For(n), c, inner) => {
                let (body, after) = inner.split_at(inner.len().saturating_sub(*n));
                let from = self.out.len();
                self.body(after, 0);
                let steps: Vec<String> = self.out.split_off(from).lines().map(|l| l.trim_end_matches(';').to_string()).collect();
                self.line(depth, &format!("for (; {}; {}) {{", self.e(c, 0), steps.join(", ")));
                self.body(body, depth + 1);
                self.line(depth, "}");
            }
            Stmt::Loop(kind, c, inner) => {
                let t = if *kind == Loop::Forever { "for (;;) {".to_string() } else { format!("while ({}) {{", self.e(c, 0)) };
                self.line(depth, &t);
                self.body(inner, depth + 1);
                self.line(depth, "}");
            }
            Stmt::Switch(v, cases) => {
                let t = format!("switch ({}) {{", self.e(v, 0));
                self.line(depth, &t);
                for c in cases {
                    for v in &c.values {
                        self.line(depth, &format!("case {v}:"));
                    }
                    if c.default {
                        self.line(depth, "default:");
                    }
                    let block = matches!(c.body.first(), Some(Stmt::Here(_)));
                    if block {
                        self.line(depth + 1, "{");
                    }
                    self.body(&c.body, depth + 1 + usize::from(block));
                    if block {
                        self.line(depth + 1, "}");
                    }
                    if c.body.is_empty() {
                        self.line(depth + 1, ";");
                    }
                }
                self.line(depth, "}");
            }
            // The compiler left what's in the register; a source has to give something.
            Stmt::Return(None) if self.p.object && !self.inside && !self.ending && self.s.gives.is_some() => self.line(depth, "return 0;"),
            Stmt::Return(None) => self.line(depth, "return;"),
            Stmt::Return(Some(_)) if self.inside || self.ending => self.line(depth, "return;"),
            Stmt::Return(Some(Expr::Made(RETURNED, c))) => {
                let c = self.calling(c, true);
                self.line(depth, &format!("return {c};"));
            }
            Stmt::Return(Some(e)) => {
                let gives = self.s.gives.unwrap_or(INT);
                let mut e = e;
                while let (Expr::Cast(Ty::Int(1, _), x), true) = (e, self.t.bools.contains(&self.s.entry)) {
                    e = x;
                }
                let value = self.gives(self.s.entry, gives).filter(|_| !self.making).map_or_else(|| self.as_type(e, gives), |l| self.ptr(e, l, 0));
                let t = format!("return {value};");
                self.line(depth, &t);
            }
            Stmt::Together(b) => {
                let from = self.out.len();
                self.body(b, depth);
                let lines = self.out.split_off(from);
                let all: Option<Vec<&str>> = lines.lines().map(|l| l.trim().strip_suffix(';').filter(|l| !l.starts_with("return"))).collect();
                match all {
                    Some(all) => self.line(depth, &format!("{};", all.join(", "))),
                    None => self.out.push_str(&lines),
                }
            }
            Stmt::Goto(l) => self.line(depth, &format!("goto L{l:x};")),
            Stmt::Here(v) => {
                let t = format!("{} {};", self.var_type(*v), self.var(*v));
                self.line(depth, &t);
            }
            Stmt::Label(l) => self.line(depth.saturating_sub(1), &format!("L{l:x}:;")),
            Stmt::Mark(k, up) => self.line(depth, &format!("// {} {k}", if *up { "+" } else { "-" })),
            Stmt::Pass(v, _) => {
                let mut all = Vec::new();
                crate::passed::all(&self.s.body, &mut all);
                // A list that's written differently from how it's kept has a copy.
                if let Some(k) = all.iter().position(|x| std::ptr::eq(*x, s)).or_else(|| all.iter().position(|x| *x == s)) {
                    self.passing.insert(*v, k);
                }
            }
            Stmt::Then(..) => {}
            Stmt::Give(make) => {
                let tag = self.told_apart(make).map(|n| format!("({}_{n} *)0", self.returned()));
                let args: Vec<String> = tag.into_iter().chain(self.taken(make).into_iter().map(|t| t.2)).collect();
                self.line(depth, &format!("return {}({});", self.returned(), args.join(", ")));
            }
            Stmt::Scope(k, make, _) if let Some(Where::Placed(v)) = self.s.things.get(k).map(|t| t.at) => {
                let t = format!("new ((void *){}) T{k}({});", self.var(v), self.pass(make));
                self.line(depth, &t);
            }
            Stmt::Scope(k, make, body) => {
                self.line(depth, "{");
                let object = match self.s.things.get(k).map(|t| t.at) {
                    Some(Where::Local(v)) => self.var(v),
                    _ => "o".to_string(),
                };
                let args = marked(self.shared.get(k).and_then(|s| s.1.as_ref()), self.pass(make));
                if self.s.things.get(k).is_some_and(|t| t.inline) {
                    let from = self.out.len();
                    self.body(body, depth + 1);
                    let text = self.out.split_off(from);
                    let name = format!("&{object}");
                    let whole = |i: &usize| !text[i + name.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '.');
                    // By its address, or a member of it.
                    let (alone, after) = (|c: char| c.is_ascii_alphanumeric() || c == '_', format!("{object}."));
                    if let Some(i) = text.match_indices(&after).map(|m| m.0).find(|i| !text[..*i].ends_with(alone)) {
                        self.out.push_str(&format!("{}{}({args}){}", &text[..i], self.thing_name(*k), &text[i + object.len()..]));
                        self.line(depth, "}");
                        return;
                    }
                    if let Some(i) = text.match_indices(&name).map(|m| m.0).find(whole) {
                        let made = match self.shared.get(k) {
                            Some((n, _)) => format!("&{n}({args})"),
                            None => format!("T{k}({args}).at()"),
                        };
                        self.out.push_str(&format!("{}{made}{}", &text[..i], &text[i + name.len()..]));
                        self.line(depth, "}");
                        return;
                    }
                }
                self.line(
                    depth + 1,
                    &if args.is_empty() { format!("{} {object};", self.thing_name(*k)) } else { format!("{} {object}({args});", self.thing_name(*k)) },
                );
                self.body(body, depth + 1);
                self.line(depth, "}");
            }
            Stmt::Break => self.line(depth, "break;"),
            Stmt::Continue => self.line(depth, "continue;"),
        }
    }

    /// A variable given a value, without the semicolon.
    fn set(&self, s: &Stmt) -> Option<String> {
        let Stmt::Set(v, e) = s else { return None };
        let t = self.s.vars.get(*v).map_or(INT, |s| s.ty);
        if self.s.far.contains(v) {
            return Some(self.set_far(*v, e));
        }
        if self.l.short
            && let Some(s) = self.set_short(*v, e)
        {
            return Some(s);
        }
        if self.linked()
            && let Expr::Call(c) = e
            && let Who::At { at, .. } = &c.who
            && self.known(at).is_some_and(|k| k.gives(4) == crate::shape::Gives::Nothing)
        {
            // What was left where a result goes is nobody's.
            return Some(self.call(c));
        }
        let value = self.declared(*v).map_or_else(|| self.as_type(e, t), |l| self.ptr(e, l, 0));
        Some(format!("{} = {value}", self.var(*v)))
    }

    /// An expression where a type is wanted: bits that are a number of the other kind are read so.
    fn as_type(&self, e: &Expr, t: Ty) -> String {
        match (e, t) {
            (Expr::Passed(..), _) => self.e(e, 0),
            (e, Ty::Class(..)) => format!("{}({})", t.class().unwrap_or_default(), self.as_type(e, INT)),
            (Expr::Num(v, _), Ty::Float(8)) if !self.l.visual => real(f64::from_bits(*v as u64), 8),
            (Expr::At(Ty::Int(8, _), a), Ty::Float(8)) => self.at(Ty::Float(8), a),
            (Expr::Real(v, 8), Ty::Int(8, _)) if !self.l.visual => self.l.number(v.to_bits() as i64, t),
            (Expr::At(Ty::Float(8), a), Ty::Int(8, _)) if !self.l.visual => self.at(t, a),
            (Expr::Var(_), Ty::Int(8, _)) if !self.l.visual && self.ty(e) == Ty::Float(8) => format!("*({} *)&{}", self.l.long, self.e(e, 20)),
            (Expr::Var(_), Ty::Float(8)) if matches!(self.ty(e), Ty::Int(8, _)) => format!("*(double *)&{}", self.e(e, 20)),
            (Expr::Num(v, _), Ty::Float(4)) => real(f64::from(f32::from_bits(*v as u32)), 4),
            (Expr::At(Ty::Int(4, _), a), Ty::Float(4)) => self.at(Ty::Float(4), a),
            (Expr::Real(v, 4), Ty::Int(..)) => format!("0x{:x}", (*v as f32).to_bits()),
            (Expr::At(Ty::Float(4), a), Ty::Int(4, _)) => self.at(INT, a),
            (Expr::Var(_), Ty::Int(4, _)) if self.ty(e) == Ty::Float(4) => format!("*(int *)&{}", self.e(e, 20)),
            (Expr::Var(v), Ty::Float(4)) if matches!(self.ty(e), Ty::Int(4, _)) => format!("*(float *)&{}", self.var(*v)),
            (e, Ty::Int(8, _)) if self.ty(e) == Ty::Far => format!("(long){}", self.tight(e)),
            (e, Ty::Int(8, _)) if self.l.wide && self.ty(e).is_float() => format!("({}){}", self.l.long, self.tight(e)),
            (e, Ty::Int(..)) if self.ty(e).is_float() => format!("(int){}", self.tight(e)),
            (e, Ty::Float(4)) if self.ty(e) == Ty::Float(8) && !matches!(e, Expr::Real(..)) => format!("(float){}", self.tight(e)),
            (e, _) => self.e(e, 0),
        }
    }

    fn tight(&self, e: &Expr) -> String {
        self.e(e, 12)
    }

    /// The same where a pointer is as good as a number: just before another cast, or beside nothing.
    fn loose(&self, e: &Expr) -> String {
        if matches!(e, Expr::Bin(..) | Expr::Local(_, 1..))
            && let Some(s) = self.address(e)
        {
            return s;
        }
        let s = self.tight(e);
        self.pointer_in(e, &s).map_or(s.clone(), str::to_string)
    }

    /// The pointer that an expression, as it's written, makes a number of.
    fn pointer_in<'s>(&self, e: &Expr, s: &'s str) -> Option<&'s str> {
        // A fraction made a whole number is no pointer.
        let whole = |x: &Expr| !self.ty(x).is_float() && !matches!(self.ty(x), Ty::Int(8, _));
        let fits = (self.l.visual || self.by_words()) && whole(e) && !matches!(e, Expr::Cast(_, x) if !whole(x));
        without_int(s).filter(|_| fits)
    }

    fn is_param(&self, v: usize) -> bool {
        self.s.vars.get(v).is_some_and(|s| matches!(s.role, Role::Param(_)))
    }

    fn at(&self, t: Ty, a: &Expr) -> String {
        self.at_known(t, a, self.lvalue(a))
    }

    /// The same where what's there is worked out already.
    fn at_known(&self, t: Ty, a: &Expr, there: Option<(String, Ty, Option<usize>)>) -> String {
        if let Expr::Local(v, 0) = a
            && self.is_param(*v)
            && t == if self.l.visual { INT } else { self.s.vars.get(*v).map_or(INT, |s| s.ty) }
            && !self.making
            && self.thing(*v).is_none()
        {
            let other = self.l.visual && self.s.vars.get(*v).is_some_and(|s| s.ty.is_float());
            return if self.declared(*v).is_some() || other { format!("*({} *)&{}", self.l.name(t), self.var(*v)) } else { self.var(*v) };
        }
        if let Expr::Local(v, 0) = a
            && self.single(*v) == Some(t)
        {
            return self.var(*v);
        }
        match there {
            Some((s, own, None)) if own == t => s,
            Some((s, ..)) => format!("*({} *)&{s}", self.l.name(t)),
            None if self.l.short => self.at_short(t, a),
            None if self.by_words()
                && let Some(s) = self.counted_off(t, a) =>
            {
                s
            }
            None if !self.l.wide => format!("*({} *){}", self.l.name(t), self.loose(a)),
            None => format!("*({} *){}", self.l.name(t), self.away(a).unwrap_or_else(|| self.tight(a))),
        }
    }

    /// Memory so many of its own size from where a pointer points.
    fn counted_off(&self, t: Ty, a: &Expr) -> Option<String> {
        let Expr::Bin(o @ (Bin::Add | Bin::Sub), x, n) = a else { return None };
        let size = i64::from(t.size());
        let index = match &**n {
            Expr::Num(n, _) if *o == Bin::Sub && !self.l.visual && *n > 0 && n % size == 0 => (-n / size).to_string(),
            _ if *o == Bin::Sub => return None,
            Expr::Num(n, _) if (*n > 0 || !self.l.visual) && *n != 0 && n % size == 0 => (n / size).to_string(),
            Expr::Bin(Bin::Mul, i, n) if **n == Expr::num(size) && self.ty(i).size() == 4 => self.e(i, 0),
            Expr::Bin(Bin::Shl, i, n) if matches!(**n, Expr::Num(n @ 0..31, _) if 1i64 << n == size) && self.ty(i).size() == 4 => self.e(i, 0),
            _ => return None,
        };
        if self.ty(x).size() != 4 || self.ty(x).is_float() {
            return None;
        }
        Some(format!("(({} *){})[{index}]", self.l.name(t), self.loose(x)))
    }

    /// The type something has as it's declared.
    fn shown(&self, e: &Expr) -> Ty {
        match e {
            Expr::At(t, a) => self.lvalue(a).map(|l| l.1).filter(|own| own.size() == t.size()).unwrap_or(*t),
            e => self.ty(e),
        }
    }

    /// Whether a sum starts from a pointer.
    fn leads(&self, e: &Expr) -> bool {
        match e {
            Expr::Var(v) => self.declared(*v).is_some(),
            Expr::Bin(Bin::Add, a, b) => self.leads(a) != self.leads(b),
            Expr::Bin(Bin::Sub, a, b) => self.leads(a) && !self.leads(b),
            _ => false,
        }
    }

    /// So many bytes from a pointer, which some compilers keep apart from a sum of numbers.
    fn away(&self, e: &Expr) -> Option<String> {
        let e = match e {
            Expr::Cast(Ty::Int(8, _), x) if self.ty(x).size() == 8 => x,
            e => e,
        };
        let Expr::Bin(o, a, b) = e else { return None };
        let from = |x: &Expr| match x {
            Expr::Var(v) => Some(format!("(char *){}", self.var(*v))),
            x => self.away(x),
        };
        let s = match (o, self.leads(a), self.leads(b)) {
            (Bin::Add | Bin::Sub, true, false) => format!("{} {} {}", from(a)?, o.text(), self.e(b, 10)),
            (Bin::Add, false, true) => format!("{} + {}", self.e(a, 9), from(b)?),
            _ => return None,
        };
        Some(format!("({s})"))
    }

    fn e(&self, e: &Expr, rank: u8) -> String {
        let wrap = |s: String, own: u8| if own < rank { format!("({s})") } else { s };
        let word = self.l.name(self.l.word());
        match e {
            Expr::Num(v, t) => wrap(self.l.number(*v, *t), if *v < 0 { 11 } else { 20 }),
            Expr::Real(v, n) => wrap(real(*v, *n), if *v < 0.0 { 11 } else { 20 }),
            Expr::Text(s, _) => wrap(format!("({word}){}", quoted(s, self.l.returns)), 11),
            Expr::Global(a) if self.l.wide && self.scalars.contains_key(a) => wrap(format!("({word})&DAT_{a:08x}"), 11),
            Expr::Global(a) if self.data_type(*a).is_some() => wrap(format!("({word})&DAT_{a:08x}"), 11),
            Expr::Global(a) => wrap(format!("({word})DAT_{a:08x}"), 11),
            Expr::Func(a) => wrap(format!("({word}){}", self.name_of(*a)), 11),
            Expr::Var(v) if self.inside && self.s.vars.get(*v).is_some_and(|s| s.role == Role::Param(0)) => wrap("(int)this".to_string(), 11),
            Expr::Var(v) if self.declared(*v).is_some() => {
                // A pointer that's a number without a sign is one still.
                let own = self.s.vars.get(*v).map_or(INT, |s| s.ty);
                let word = if own == Ty::Int(own.size(), false) { self.l.name(own) } else { word };
                wrap(format!("({word}){}", self.var(*v)), 11)
            }
            Expr::Var(v) if self.s.far.contains(v) => wrap(format!("(long){}", self.var(*v)), 11),
            Expr::Var(v) if self.elements.contains_key(v) => wrap(format!("({word}){}", self.var(*v)), 11),
            Expr::Var(v) => self.var(*v),
            Expr::Stepped(v, by) => self.stepped(*v, *by, rank),
            Expr::This => wrap(if self.inside { "(int)self" } else { "(int)this" }.to_string(), 11),
            // A function in place that gives its address would have it made before what's around it.
            Expr::Made(_, c) => wrap(format!("(int)&{}", self.calling(c, true)), 11),
            Expr::Outer if self.making && self.outer_this().is_some() => wrap("(int)me".to_string(), 11),
            Expr::Outer if self.making => "me".to_string(),
            Expr::Outer => wrap("(int)this".to_string(), 11),
            Expr::Passed(v, n, by) => self.handed(*v, *n, *by),
            Expr::Local(v, k) if self.making && !self.within.contains(v) => {
                if self.outer_type(*v).is_some() {
                    let n = format!("(int)p{v}");
                    return if *k == 0 { wrap(n, 11) } else { wrap(format!("{n} + {k}"), 9) };
                }
                if *k == 0 { format!("p{v}") } else { wrap(format!("p{v} + {k}"), 9) }
            }
            // Right after the last one that has a name.
            Expr::Local(v, k) if self.p.visual && self.s.vars.get(*v).is_some_and(|x| x.role == Role::Rest) => {
                wrap(format!("({word})(&a{} + 1) + {k}", self.s.params.len()), 9).replace(" + 0", "")
            }
            Expr::Local(v, k) if self.s.vars.get(*v).is_some_and(|x| x.role == Role::Rest) => {
                let n = format!("({word}){}", self.var(*v));
                if *k == 0 { wrap(n, 11) } else { wrap(format!("{n} + {k}"), 9) }
            }
            Expr::Local(v, k) => {
                let n = self.var(*v);
                let base = if self.is_param(*v)
                    || self.thing(*v).is_some()
                    || self.s.vars.get(*v).is_some_and(|s| s.role == Role::Local)
                    || self.object(*v).is_some()
                    || self.single(*v).is_some()
                {
                    format!("({word})&{n}")
                } else {
                    format!("({word}){n}")
                };
                if *k == 0 { wrap(base, 11) } else { wrap(format!("{base} + {k}"), 9) }
            }
            Expr::Un(o, a) => {
                let s = match o {
                    Un::Neg => "-",
                    Un::Not => "~",
                    Un::No => "!",
                    Un::Bits => "*(float *)&",
                };
                wrap(format!("{s}{}", self.tight(a)), 11)
            }
            // How many of something lie between two addresses.
            Expr::Bin(Bin::Shr, d, k)
                if self.l.wide
                    && let Some((a, b, size)) = self.between(d, k) =>
            {
                format!("((S{size} *){} - (S{size} *){})", self.unmade(a), self.unmade(b))
            }
            Expr::Bin(Bin::Add, _, k)
                if matches!(**k, Expr::Num(..))
                    && let Some(f) = self.inside(e) =>
            {
                wrap(format!("({word}){f}"), 11)
            }
            // Addresses are compared as what they are: a compiler takes two for seldom the same.
            Expr::Bin(o @ (Bin::Eq | Bin::Ne), a, b)
                if self.l.wide
                    && let Some(l) = self.pointed(a).or_else(|| self.pointed(b)) =>
            {
                let r = o.rank();
                // GCC compares memory with a register, but for what's made another type first.
                let one = |e: &Expr, first: bool, r: u8| match e {
                    Expr::At(_, a) if first && self.points(e) != Some(l) => format!("*({}*)({word} *){}", self.star(l), self.tight(a)),
                    Expr::At(_, a) if !first => format!("({})*({word} *){}", self.star(l), self.tight(a)),
                    e => self.ptr(e, l, r),
                };
                wrap(format!("{} {} {}", one(a, true, r), o.text(), one(b, false, r + 1)), r)
            }
            Expr::Bin(o, a, b) => {
                let r = o.rank();
                let (a, b) = if self.l.habits.turns && self.trades(*o, a, b) { (b, a) } else { (a, b) };
                // A floating-point side makes the other one that too.
                let (ta, tb) = (self.ty(a), self.ty(b));
                let whole = self.l.visual && matches!(o, Bin::And | Bin::Or | Bin::Xor | Bin::Shl | Bin::Shr | Bin::Rem);
                let side = |x: &Expr, own: Ty, other: Ty, r: u8| {
                    if whole && own == Ty::Float(4) && matches!(x, Expr::At(..) | Expr::Var(_)) {
                        // Those work on the bits.
                        self.as_type(x, INT)
                    } else if whole {
                        self.e(x, r)
                    } else if other.is_float() && !own.is_float() && matches!(x, Expr::Num(..) | Expr::At(..) | Expr::Var(_)) {
                        self.as_type(x, if self.l.visual { Ty::Float(4) } else { Ty::Float(own.size().max(4)) })
                    } else {
                        self.e(x, r)
                    }
                };
                // Which instruction compares two says whether they have a sign.
                if self.l.habits.signs && matches!(o, Bin::Eq | Bin::Ne) && [ta, tb].contains(&Ty::Int(4, false)) {
                    let plain = |s: String| s.strip_prefix("(int)").map_or(s.clone(), |x| format!("(unsigned int){x}"));
                    return wrap(format!("{} {} {}", plain(self.e(a, r)), o.text(), plain(self.e(b, r + 1))), r);
                }
                // As a number, being nothing is something these compilers work out with no jump
                // only where it's asked this way.
                if self.l.short
                    && matches!(o, Bin::Eq | Bin::Ne)
                    && matches!(**b, Expr::Num(0, _))
                    && let Expr::Var(v) = &**a
                    && self.var_type(*v).ends_with('*')
                {
                    return wrap(format!("{} {} 0", self.var(*v), o.text()), r);
                }
                let byte = matches!(&**a, Expr::Bin(Bin::And, x, _) if self.ty(x).size() == 1);
                if self.l.short && *o == Bin::Eq && !byte && matches!(ta, Ty::Int(4, _)) && matches!(**b, Expr::Num(0, _)) {
                    return wrap(format!("!{}", self.tight(a)), 11);
                }
                // A small number declared without a sign is never below zero.
                if self.l.wide
                    && matches!(o, Bin::Eq | Bin::Ne)
                    && let (Ty::Int(n @ (1 | 2), false), Expr::Num(v @ ..0, t)) = (self.shown(a), &**b)
                {
                    let v = Expr::Num(v & ((1 << (8 * n)) - 1), *t);
                    return wrap(format!("{} {} {}", side(a, ta, tb, r), o.text(), self.e(&v, r + 1)), r);
                }
                // Half a number of two words is sixteen bits, thirty-two here.
                if self.l.short && matches!(o, Bin::Shl | Bin::Shr) && ta.size() == 8 && **b == Expr::num(32) {
                    return wrap(format!("{} {} 16", self.e(a, r), o.text()), r);
                }
                if (self.l.visual || self.by_words()) && matches!(o, Bin::Eq | Bin::Ne) {
                    let (x, y) = (self.tight(a), self.tight(b));
                    match (self.pointer_in(a, &x), self.pointer_in(b, &y)) {
                        (Some(x), None) if y == "0" => return wrap(format!("{x} {} 0", o.text()), r),
                        // Which of two a compiler takes first can hang on their being pointers.
                        (Some(x), Some(y)) if self.l.visual => {
                            let same = self.pointer_type(a).is_some_and(|t| Some(t) == self.pointer_type(b));
                            return wrap(format!("{x} {} {}{y}", o.text(), if same { "" } else { "(void *)" }), r);
                        }
                        _ => {}
                    }
                }
                wrap(format!("{} {} {}", side(a, ta, tb, r), o.text(), side(b, tb, ta, r + 1)), r)
            }
            // It only says what the type is.
            Expr::Cast(t, a) if !self.l.visual && t.is_float() && self.ty(a) == *t => self.e(a, rank),
            // An address is written as this number anyway.
            Expr::Cast(t, a) if self.l.wide && *t == self.l.word() && a.is_address() => self.e(a, rank),
            Expr::Cast(Ty::Far, a) => wrap(self.made_far(a), 11),
            // One that's declared to give that needs no word on it.
            Expr::Cast(Ty::Int(1, _), a) if self.linked() && matches!(&**a, Expr::Call(c) if self.gives_byte(c)) => self.e(a, rank),
            Expr::Cast(t, a) => wrap(format!("({}){}", self.l.name(*t), self.tight(a)), 11),
            Expr::At(t, a) => {
                let there = self.lvalue(a);
                if t.size() == self.l.word().size()
                    && !t.is_float()
                    && let Some((s, _, Some(_))) = &there
                {
                    let word = if (!self.l.visual || self.linked()) && *t == Ty::Int(t.size(), false) { self.l.name(*t) } else { word };
                    return wrap(format!("({word}){s}"), 11);
                }
                let s = self.at_known(*t, a, there);
                let own = if s.starts_with('*') { 11 } else { 20 };
                wrap(s, own)
            }
            // An address in an object is never null, which the compiler knows of pointers only.
            Expr::Choose(c, a, b) if matches!(&**c, Expr::Cast(Ty::Bool, x) if *x == *a && matches!(&**a, Expr::Bin(Bin::Add, _, n) if matches!(**n, Expr::Num(..)))) =>
            {
                let Expr::Bin(_, x, n) = &**a else { return String::new() };
                wrap(format!("(char*){} + {} ? {} : {}", self.tight(x), self.e(n, 9), self.e(a, 1), self.e(b, 0)), 0)
            }
            Expr::Choose(c, a, b) => wrap(format!("{} ? {} : {}", self.e(c, 1), self.e(a, 1), self.e(b, 0)), 0),
            Expr::Step(v, by) => {
                if let (true, Expr::At(t, a)) = (self.l.short, &**v) {
                    return self.after(*t, a, *by, rank);
                }
                let place = match &**v {
                    Expr::Var(n) => self.var(*n),
                    Expr::At(t, a) => self.at(*t, a),
                    v => self.tight(v),
                };
                wrap(format!("({place}){}", if *by > 0 { "++" } else { "--" }), 11)
            }
            Expr::Assign(v, x) => match &**v {
                Expr::Var(n) if self.l.short => format!("({})", self.set(&Stmt::Set(*n, (**x).clone())).unwrap_or_default()),
                Expr::At(t, a) if self.l.short => format!("({})", self.stored(*t, a, x)),
                Expr::Var(n) => match self.declared(*n) {
                    Some(l) => wrap(format!("({word})({} = {})", self.var(*n), self.ptr(x, l, 0)), 11),
                    None => format!("({} = {})", self.var(*n), self.as_type(x, self.ty(v))),
                },
                Expr::At(t, a) => format!("({} = {})", self.at(*t, a), self.as_type(x, *t)),
                _ => self.e(x, rank),
            },
            Expr::Call(c) => match &c.who {
                Who::Then(_) if self.done_on(e).is_some() => wrap(format!("({word}){}", self.call(c)), 11),
                Who::At { at, .. } if self.known(at).is_some_and(|k| k.gives_pointer()) || self.gives(*at, c.gives).is_some() => {
                    wrap(format!("({word}){}", self.call(c)), 11)
                }
                Who::Pointer { .. } if self.signature(c).is_some_and(|s| s.gives.1.is_some() || s.gives.0 == Ty::Far) => {
                    wrap(format!("({word}){}", self.call(c)), 11)
                }
                // Used as a number, as everything is here.
                Who::Named("memcpy" | "memset") => wrap(format!("({word}){}", self.call(c)), 11),
                _ => self.call(c),
            },
        }
    }

    /// Whether the compiler turns the two sides round: see [`crate::language::Habits::turns`].
    fn trades(&self, o: Bin, a: &Expr, b: &Expr) -> bool {
        // Whether the first place read is a structure's member, as it's written.
        let member = |e: &Expr| {
            let mut found = None;
            e.each(&mut |x| {
                if let (None, Expr::At(t, p)) = (found, x)
                    && !matches!(**p, Expr::Global(_) | Expr::Local(..))
                {
                    let s = self.at(*t, p);
                    let words = s.starts_with("((") && s.ends_with(']');
                    found = Some(!s.starts_with('*') && !words || s.contains('&'));
                }
            });
            found
        };
        match (o, member(a), member(b)) {
            (Bin::Add | Bin::Mul | Bin::And | Bin::Or | Bin::Xor, Some(false), Some(false)) => true,
            (Bin::Eq | Bin::Ne, Some(true), Some(true)) => true,
            (Bin::Eq | Bin::Ne, Some(true), None) => b.is_address(),
            (Bin::Eq | Bin::Ne, None, Some(true)) => a.is_address(),
            _ => false,
        }
    }

    fn call(&self, c: &Call) -> String {
        self.calling(c, false)
    }

    /// What a call passes, from one argument on.
    fn passed(&self, c: &Call, made: bool, from: usize) -> String {
        let types = key(&c.who).and_then(|k| if made { self.made.get(&k).map(|m| &m.1) } else { self.args.get(&(k, self.arity(c))) });
        let one = |k: usize, a: &Expr| {
            if let Who::At { at, .. } = &c.who
                && let Some(known) = self.known(at)
            {
                // Where addresses are far, near data's become so by themselves.
                let a = if let (Expr::Cast(Ty::Far, x), true) = (a, self.l.far) { &**x } else { a };
                return match (known.pointer(k), a) {
                    (Some(_), Expr::Text(s, _)) => quoted(s, self.l.returns),
                    (Some(p), a) if self.linked() && !self.ty(a).is_float() => {
                        let own = self.points(a).map(|l| self.star(l));
                        match (p, own) {
                            ("void *" | "const void *", _) => self.any_pointer(a),
                            ("char *" | "const char *", Some(t)) if t == "char*" => self.ptr(a, self.points(a).unwrap_or(0), 0),
                            _ => format!("({p}){}", self.loose(a)),
                        }
                    }
                    (Some(p), a) if self.l.wide && !self.ty(a).is_float() => format!("({p}){}", self.unmade(a)),
                    (Some(p), a) => format!("({p}){}", self.tight(a)),
                    (None, a) => self.as_type(a, known.takes(self.l.word().size()).get(k).copied().unwrap_or_else(|| self.arg_type(a))),
                };
            }
            if let (Who::At { at, .. } | Who::Import { at, .. }, false) = (&c.who, c.varargs)
                && (!made || self.linked())
                && !self.loose.contains(at)
                && let Some(l) = self.arg(*at, if made { Self::counted(c, k) } else { k }, types.and_then(|t| t.get(k)).copied().unwrap_or(INT))
            {
                return self.ptr(a, l, 0);
            }
            // Those without a type go as what they are.
            if c.varargs && k > from && self.linked() && self.slot_type(a) == Ty::Far {
                return self.any_pointer(a);
            }
            if let Some(t) = types.and_then(|t| t.get(k)) {
                let t = if let (true, Who::At { at, .. }, false) = (made, &c.who, c.varargs) { self.made_takes(*at, c, k, *t) } else { *t };
                return self.as_type(a, t);
            }
            match &c.who {
                Who::Virtual(_) if made => self.as_type(a, self.arg_type(a)),
                Who::Virtual(_) | Who::Pointer { .. } => match self.slot_type(a) {
                    Ty::Far if !self.l.far => self.any_pointer(a),
                    t => self.as_type(a, t),
                },
                Who::Named("strlen" | "strcmp" | "strcpy" | "strcat") => match a {
                    Expr::Text(s, _) if self.l.visual => quoted(s, self.l.returns),
                    a if self.l.visual && self.points(a).is_some_and(|l| self.star(l) == "char*") => self.ptr(a, self.points(a).unwrap_or(0), 0),
                    a => format!("(char *){}", self.loose(a)),
                },
                Who::Named(n) if let Some(to) = crate::built::named(n).and_then(|b| b.pointer).filter(|_| k == 0) => format!("({to}){}", self.loose(a)),
                Who::Named("memcpy" | "memcmp") if k < 2 => self.any_pointer(a),
                Who::Named("memset") if k == 0 => self.any_pointer(a),
                _ => self.e(a, 0),
            }
        };
        c.args.iter().enumerate().skip(from).map(|(k, a)| one(k, a)).collect::<Vec<_>>().join(", ")
    }

    /// Where a pointer to anything is wanted.
    fn any_pointer(&self, a: &Expr) -> String {
        let s = self.tight(a);
        // One that's already a pointer needs no word on it.
        match self.pointer_in(a, &s) {
            Some(x) => x.to_string(),
            None => format!("(void *){s}"),
        }
    }

    /// How what's called through a structure's member is declared there.
    fn signature(&self, c: &Call) -> Option<&crate::types::Signature> {
        if self.making || self.ending || !matches!(c.who, Who::Pointer { .. }) {
            return None;
        }
        let (vars, more) = self.vars.get(&self.s.entry)?;
        self.t.signature(c, self.s, vars, more)
    }

    /// That member, as it's reached.
    fn function_at(&self, at: &Expr) -> Option<String> {
        let Expr::At(_, a) = at else { return None };
        self.lvalue(a).map(|l| l.0).filter(|s| s.contains("field_"))
    }

    fn calling(&self, c: &Call, made: bool) -> String {
        if let Some(text) = self.class_call(c).filter(|_| !made) {
            return text;
        }
        let types_of_new = key(&c.who).and_then(|k| self.args.get(&(k, self.arity(c)))).cloned();
        let args = |from: usize| self.passed(c, made, from);
        let me = |class: String| match c.args.first() {
            Some(Expr::This) if class == format!("C_{:08x}", self.s.entry) && self.s.member && !self.inside && !self.making && self.s.whole == Whole::Plain => {
                String::new()
            }
            Some(o) => format!("(({class} *){})->", self.loose(o)),
            None => String::new(),
        };
        match &c.who {
            Who::At { at, member: true, .. } if made && self.made.get(at).is_some_and(|m| m.2 == format!("C_{at:08x}")) => format!("C_{at:08x}({})", args(1)),
            Who::At { at, member: true, .. } => {
                let class = self.class(*at);
                let object = match (c.args.first(), self.t.class(*at)) {
                    (Some(o), Some(l)) if !class.starts_with("C_") => self.ptr(o, l, 20),
                    _ => return format!("{}{}({})", me(class), function_name(*at), args(1)),
                };
                let part = object.strip_prefix("(&").and_then(|o| o.strip_suffix(')')).filter(|o| self.linked() && !o.contains(' '));
                let on = match part {
                    _ if object == "this" => String::new(),
                    Some(o) => format!("{o}."),
                    None => format!("{object}->"),
                };
                format!("{on}{}({})", function_name(*at), args(1))
            }
            Who::At { at, .. } if self.several.contains(at) => format!("{}_{}({})", function_name(*at), c.args.len(), args(0)),
            Who::At { at, .. } => format!("{}({})", self.name_of(*at), args(0)),
            Who::Then(k) => {
                let mut all = BTreeMap::new();
                steps(&self.s.body, &mut all);
                if let (Some((name, l)), Some(o)) = (self.done_as.get(k), c.args.first()) {
                    return format!("{}{name}({})", Self::on(self.ptr(o, *l, 20)), all.get(k).map(|m| self.pass(m)).unwrap_or_default());
                }
                format!("{}then({})", me(format!("H{k}")), all.get(k).map(|m| self.pass(m)).unwrap_or_default())
            }
            Who::Import { at, .. } => format!("{}({})", self.import(*at), args(0)),
            Who::Virtual(k) if made => {
                let types: Vec<Ty> = c.args.iter().skip(1).map(|a| self.arg_type(a)).collect();
                let n = self.handing.iter().position(|t| t.0 == *k && t.1 == types).unwrap_or(0);
                format!("{}call({})", me(format!("W{n}")), args(1))
            }
            Who::Virtual(k) => {
                let types = self.slot_types(c, 1);
                let n = self.tables.iter().position(|t| *t == (*k, types.clone(), c.gives)).unwrap_or(0);
                format!("{}call({})", me(format!("V{n}")), args(1))
            }
            Who::Pointer { at, .. } if let Some((t, f)) = self.signature(c).zip(self.function_at(at)) => {
                let one = |(a, (t, to)): (&Expr, &(Ty, Option<usize>))| match to {
                    Some(l) => self.ptr(a, *l, 0),
                    None if *t == Ty::Far && !self.l.far => self.any_pointer(a),
                    None => self.as_type(a, *t),
                };
                format!("{f}({})", c.args.iter().zip(&t.takes).map(one).collect::<Vec<_>>().join(", "))
            }
            Who::Pointer { at, stdcall } => {
                let types = self.slot_types(c, 0);
                format!("(({} ({}*)({})){})({})", self.l.named(c.gives), how(false, *stdcall), self.l.list(&types, false), self.tight(at), args(0))
            }
            Who::Named(n) if crate::sums::HIGH.contains(n) => {
                let sign = if *n == crate::sums::HIGH[0] { "" } else { "unsigned " };
                match &c.args[..] {
                    [a, b] if self.l.attributes => {
                        let one = |x: &Expr| format!("({sign}__int128)({sign}{}){}", self.l.long, self.tight(x));
                        format!("({sign}{})({} * {} >> 64)", self.l.long, one(a), one(b))
                    }
                    _ => format!("__{n}({})", args(0)),
                }
            }
            Who::Named(crate::sums::SWAP) => {
                let name = match (self.l.attributes, c.gives.size()) {
                    (true, 8) => "__builtin_bswap64",
                    (true, _) => "__builtin_bswap32",
                    (false, 8) => "_byteswap_uint64",
                    (false, _) => "_byteswap_ulong",
                };
                format!("{name}({})", args(0))
            }
            Who::Named(n) => format!("{n}({})", args(0)),
            Who::New { at, .. } => {
                let given = c.args.iter().enumerate().map(|(k, a)| {
                    let t = types_of_new.as_ref().and_then(|t| t.get(k)).copied().unwrap_or(INT);
                    self.arg(*at, k + 1, t).map_or_else(|| self.as_type(a, t), |l| self.ptr(a, l, 0))
                });
                format!("(int)new C_{at:08x}({})", given.collect::<Vec<_>>().join(", "))
            }
            Who::Assembly(lines) => {
                let place = match c.args.first() {
                    Some(Expr::Local(v, _)) => self.var(*v),
                    _ => String::new(),
                };
                format!("__asm {{\n{}    }}", lines.iter().map(|l| format!("        {}\n", l.replace("{}", &place))).collect::<String>())
            }
        }
    }
}

/// Structures in the order to declare them: what's part of another before it.
/// How many bytes of its object what makes one is seen to fill.
fn filled(make: &[Stmt]) -> u32 {
    let mut most = 4i32;
    let mut note = |a: &Expr, n: u32| {
        if let (Expr::This, k) = crate::types::apart(a) {
            most = most.max(k + n as i32);
        }
    };
    each_stmt(make, &mut |x| match x {
        Stmt::Store(t, a, ..) => note(a, t.size()),
        Stmt::CopyAll(n, a, b) => [a, b].into_iter().for_each(|x| note(x, *n)),
        _ => {}
    });
    each_expr(make, &mut |e| match e {
        Expr::At(t, a) => note(a, t.size()),
        e => note(e, 4),
    });
    most as u32
}

fn parts_first<'n>(all: &[&'n String], text: &BTreeMap<String, String>) -> Vec<&'n String> {
    fn add<'n>(n: &'n String, all: &[&'n String], text: &BTreeMap<String, String>, out: &mut Vec<&'n String>) {
        if out.contains(&n) || out.len() > 1 << 16 {
            return;
        }
        if let Some(t) = text.get(n) {
            // `Class_00401000 field_4;`: the name with no star after it.
            for word in t.split("; ").filter_map(|m| m.trim().split_once(' ')).map(|m| m.0).filter(|w| !w.ends_with('*')) {
                if let Some(x) = all.iter().find(|x| x.as_str() == word) {
                    add(x, all, text, out);
                }
            }
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    let mut out = Vec::new();
    for n in all {
        add(n, all, text, &mut out);
    }
    out
}

/// How far into an object the part starts that's all its destructor looks at.
fn ended_part(t: &Thing) -> Option<u32> {
    let d = t.code.as_ref().filter(|_| !t.inline)?;
    let (mut all, mut whole) = (Vec::new(), 0);
    each_expr(&d.body, &mut |e| match e {
        Expr::This => whole += 1,
        Expr::Bin(Bin::Add, x, n) if **x == Expr::This => {
            if let Expr::Num(n, _) = **n {
                all.push(n);
            }
        }
        _ => {}
    });
    let first = *all.iter().min()?;
    // Each `this` is one of those.
    (all.len() == whole && first > 0 && first % 4 == 0).then(|| u32::try_from(first).ok())?
}

/// The variables a list needs declared: those a constructor in it has for itself aren't.
fn outside(list: &[Stmt], out: &mut BTreeSet<Var>) {
    for s in list {
        if let Stmt::Scope(_, make, _) | Stmt::Give(make) | Stmt::Pass(_, make) | Stmt::Then(_, make) = s {
            let own = assigned(make);
            let within = crate::checked::objects(make);
            each_expr(make, &mut |e| {
                if let Expr::Var(v) | Expr::Local(v, _) = e
                    && !own.contains(v)
                    && !within.contains(v)
                {
                    out.insert(*v);
                }
            });
            if let Stmt::Scope(_, _, body) = s {
                outside(body, out);
            }
            continue;
        }
        if let Stmt::Set(v, _) = s {
            out.insert(*v);
        }
        for e in s.exprs() {
            e.each(&mut |e| {
                if let Expr::Var(v) | Expr::Local(v, _) | Expr::Stepped(v, _) = e {
                    out.insert(*v);
                }
            });
        }
        for b in s.bodies() {
            outside(b, out);
        }
    }
}

/// What `((int)x)` makes a number of; none for anything else.
fn without_int(s: &str) -> Option<&str> {
    let x = s.strip_prefix("((int)")?.strip_suffix(')')?;
    // Nothing in it binds less than the number did: an operator has spaces around it.
    let (mut depth, mut text, mut after) = (0, false, false);
    let whole = x.strip_prefix("new ").unwrap_or(x).chars().all(|c| {
        if text {
            text = after || c != '"';
            after = !after && c == '\\';
            return true;
        }
        text = c == '"';
        depth += i32::from(c == '(' || c == '[') - i32::from(c == ')' || c == ']');
        depth > 0 || depth == 0 && c != ' '
    });
    whole.then_some(x)
}

fn how(fast: bool, stdcall: bool) -> &'static str {
    if fast {
        "__fastcall "
    } else if stdcall {
        "__stdcall "
    } else {
        ""
    }
}

fn real(v: f64, size: u32) -> String {
    if !v.is_finite() {
        // As a compiler's own headers have them: a product that's too large, and nothing times that.
        let whole = "(1e+300 * 1e+300)";
        let s = match (v.is_nan(), v.is_sign_negative()) {
            (false, false) => whole.to_string(),
            (false, true) => format!("-{whole}"),
            (true, true) => format!("({whole} * 0.0)"),
            (true, false) => format!("-({whole} * 0.0)"),
        };
        return if size == 4 { format!("(float)({s})") } else { format!("({s})") };
    }
    let mut s = if size == 4 { format!("{:?}", v as f32) } else { format!("{v:?}") };
    if !s.contains(['.', 'e']) {
        s.push_str(".0");
    }
    if size == 4 {
        s.push('f');
    }
    s
}

/// `returns`: see [`Language::returns`].
fn quoted(s: &[u8], returns: bool) -> String {
    let mut o = String::from("\"");
    for c in s {
        match c {
            b'\n' | b'\r' => o.push_str(if (*c == b'\n') == returns { "\\r" } else { "\\n" }),
            b'\t' => o.push_str("\\t"),
            b'"' => o.push_str("\\\""),
            b'\\' => o.push_str("\\\\"),
            b'?' => o.push_str("\\?"),
            c => o.push(char::from(*c)),
        }
    }
    o.push('"');
    o
}

/// Whether two operators may trade sides without changing what's computed.
pub fn commutes(o: Bin) -> bool {
    matches!(o, Bin::Add | Bin::Mul | Bin::And | Bin::Or | Bin::Xor | Bin::Eq | Bin::Ne)
}

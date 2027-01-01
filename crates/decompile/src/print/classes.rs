//! Classes as they're declared, for a program whose classes were worked out ([`crate::classes`]):
//! each built on its parent, with the methods its table has, and only its own members.

use super::{Printer, function_name};
use crate::classes::{Classes, Is, Shape};
use crate::tree::{Bin, Call, Expr, INT, Source, Ty, Who, Whole, each_expr};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

impl<'a> Printer<'a> {
    pub(super) fn known_classes(&self) -> Option<&'a Classes> {
        self.t.classes.as_ref()
    }

    /// What a function is to its class.
    pub(super) fn is_of(&self, at: u32) -> Option<(usize, Is)> {
        self.known_classes()?.of.get(&at).copied()
    }

    /// A method's name in its class.
    pub(super) fn method_name(&self, at: u32) -> String {
        match self.is_of(at) {
            Some((c, Is::Virtual(k))) => self.known_classes().and_then(|x| x.method(c, k)).map_or_else(|| function_name(at), |m| m.0),
            Some((c, Is::Constructor)) => self.known_classes().map_or_else(String::new, |x| x.name(c)),
            Some((c, Is::Destructor)) => format!("~{}", self.known_classes().map_or_else(String::new, |x| x.name(c))),
            _ => function_name(at),
        }
    }

    /// Whether what one structure is, another is too.
    pub(super) fn derives(&self, l: usize, from: usize) -> bool {
        let class = |l: usize| self.layout(l).and_then(|x| x.class);
        l != from && class(l).zip(class(from)).is_some_and(|(a, b)| self.known_classes().is_some_and(|c| c.is_a(a, b)))
    }

    /// The class an expression has the address of.
    fn class_at(&self, e: &Expr) -> Option<usize> {
        self.points(e).and_then(|l| self.layout(l)?.class)
    }

    /// A new object where a pointer to its class, or one it's built on, is wanted.
    pub(super) fn new_object(&self, c: &Call, l: usize) -> Option<String> {
        let Who::New { at, .. } = c.who else { return None };
        let own = self.t.layout_of(self.is_of(at)?.0)?;
        (own == l || self.derives(own, l)).then(|| self.class_call(c))?.map(|t| t.trim_start_matches("(int)").to_string())
    }

    /// A call that a class says how to write.
    pub(super) fn class_call(&self, c: &Call) -> Option<String> {
        let known = self.known_classes()?;
        // What's called on a class needs it declared: one that isn't is deleted without its destructor.
        let object = |class: usize, e: &Expr| {
            let l = self.t.layout_of(class).unwrap_or(0);
            self.full(l);
            self.ptr(e, l, 20)
        };
        match &c.who {
            Who::New { at, .. } => {
                let (class, _) = self.is_of(*at)?;
                self.full(self.t.layout_of(class)?);
                let args: Vec<String> = c.args.iter().enumerate().map(|(k, a)| self.given_to(*at, k + 1, a)).collect();
                Some(format!("(int)new {}({})", known.name(class), args.join(", ")))
            }
            Who::At { at, member: true, .. } => {
                let (class, is) = self.is_of(*at)?;
                let this = object(class, c.args.first()?);
                let name = known.name(class);
                self.full(self.t.layout_of(class)?);
                Some(match is {
                    Is::Virtual(k) => {
                        let shape = known.method(class, k)?.1;
                        format!("{this}->{name}::{}({})", self.method_name(*at), self.shaped(&shape, &c.args))
                    }
                    Is::Destructor => format!("{this}->{name}::~{name}()"),
                    Is::Constructor => {
                        let args: Vec<String> = c.args.iter().enumerate().skip(1).map(|(k, a)| self.given_to(*at, k, a)).collect();
                        format!("{this}->{name}::{name}({})", args.join(", "))
                    }
                    Is::Method => return None,
                })
            }
            Who::Virtual(k) => {
                if let Some((o, slot)) = crate::classes::deleted(c) {
                    let class = self.class_at(o).filter(|c| known.ends_at(*c, slot));
                    return Some(match class {
                        Some(class) => format!("delete {}", object(class, o)),
                        // One of a class nobody knows, with its destructor there.
                        None => {
                            self.ended.borrow_mut().insert(slot);
                            format!("delete (E{slot} *){}", self.tight(o))
                        }
                    });
                }
                let class = self.class_at(c.args.first()?)?;
                let (name, shape) = known.method(class, *k as usize / 4)?;
                let given = self.shaped(&shape, &c.args);
                let fits = shape.takes.len() + 1 == c.args.len() && (shape.gives || c.gives == Ty::Void);
                fits.then(|| format!("{}->{name}({given})", object(class, &c.args[0])))
            }
            _ => None,
        }
    }

    /// The arguments of a method in a table, as every class declares it.
    fn shape_takes(&self, s: &Shape) -> String {
        s.takes.iter().map(|t| self.l.name(t.unwrap_or(INT))).collect::<Vec<_>>().join(", ")
    }

    /// What a call gives such a method, the object left out.
    fn shaped(&self, s: &Shape, args: &[Expr]) -> String {
        let given = args.iter().skip(1).enumerate().map(|(k, a)| self.as_type(a, s.takes.get(k).copied().flatten().unwrap_or(INT)));
        // One it's not seen to be given is something all the same.
        let left = (args.len().saturating_sub(1)..s.takes.len()).map(|_| "0".to_string());
        given.chain(left).collect::<Vec<_>>().join(", ")
    }

    /// An argument as a function takes it.
    fn given_to(&self, at: u32, k: usize, a: &Expr) -> String {
        self.arg(at, k, INT).map_or_else(|| self.as_type(a, INT), |l| self.ptr(a, l, 0))
    }

    /// The parameters of a constructor, as its own source and its callers both declare them.
    fn constructor_takes(&self, at: u32) -> String {
        let n = self.t.takes.get(&at).copied().unwrap_or(0);
        let one = |k: usize| self.arg(at, k, INT).map_or_else(|| "int".to_string(), |l| self.star(l));
        (1..=n).map(one).collect::<Vec<_>>().join(", ")
    }

    /// Every class this file uses, those they're built on first, with the constructors it uses.
    pub(super) fn class_texts(&self, used: &BTreeMap<String, String>) -> String {
        let Some(known) = self.known_classes() else { return String::new() };
        let class_named = |n: &str| (0..known.list.len()).find(|c| known.name(*c) == *n);
        let mut need: BTreeSet<usize> = used.keys().chain(self.members.keys()).filter_map(|n| class_named(n)).collect();
        need.extend(self.is_of(self.s.entry).map(|o| o.0));
        let all: BTreeSet<usize> = need.iter().flat_map(|c| known.chain(*c)).collect();
        let mut order: Vec<usize> = all.into_iter().collect();
        order.sort_by_key(|c| (known.chain(*c).len(), *c));
        // Constructors called here, and those whose class's own does.
        let mut made: BTreeSet<u32> = BTreeSet::new();
        let mut note = |c: &Call| {
            if let Who::At { at, .. } | Who::New { at, .. } = c.who
                && matches!(self.is_of(at), Some((_, Is::Constructor)))
            {
                made.insert(at);
            }
        };
        self.s.base.iter().for_each(&mut note);
        each_expr(&self.s.body, &mut |e| {
            if let Expr::Call(c) = e {
                note(c);
            }
        });
        let own = matches!(self.s.whole, Whole::Constructor(_)).then_some(self.s.entry);
        made.extend(own);
        let mut out = String::new();
        for c in order {
            let (class, name) = (&known.list[c], known.name(c));
            let Some(l) = self.t.layout_of(c).and_then(|l| self.layout(l)) else { continue };
            let parent = class.parent.map(|p| known.name(p));
            let mut body = String::new();
            for k in 0..class.slots.len() {
                let theirs = class.parent.and_then(|p| known.list[p].slots.get(k));
                // One that's as it is in the parent says nothing new.
                if theirs.is_some_and(|t| *t == class.slots[k]) && !(class.whole && class.slots[k].is_none()) {
                    continue;
                }
                let end = known.ends_at(c, k);
                let left = if class.slots[k].is_none() && !class.whole { " = 0" } else { "" };
                let _ = match known.method(c, k) {
                    // The compiler writes it.
                    _ if end && class.unwritten => Ok(()),
                    _ if end => write!(body, "virtual ~{name}(){left}; "),
                    Some((n, s)) => write!(body, "virtual {} {n}({}){left}; ", if s.gives { "int" } else { "void" }, self.shape_takes(&s)),
                    None => write!(body, "virtual void slot_{:x}(){left}; ", 4 * k),
                };
            }
            // One that's only ever a part of another has something left to that other.
            if class.bare && class.slots.iter().all(Option::is_some) {
                body.push_str("virtual void left_to_others() = 0; ");
            } else if !class.bare
                && class.parent.is_some_and(|p| known.chain(p).iter().any(|c| known.list[*c].bare && known.list[*c].slots.iter().all(Option::is_some)))
            {
                body.push_str("virtual void left_to_others(); ");
            }
            if class.table.is_none() && class.destructor.is_some() {
                let _ = write!(body, "~{name}(); ");
            }
            for f in made.iter().filter(|f| self.is_of(**f).is_some_and(|o| o.0 == c)) {
                let _ = write!(body, "{name}({}); ", self.constructor_takes(*f));
            }
            // The compiler makes one's parent with what takes nothing.
            let makes = self.is_of(self.s.entry).filter(|o| o.1 == Is::Destructor && known.list[o.0].unwritten);
            if makes.is_some_and(|o| known.list[o.0].parent == Some(c)) {
                let _ = write!(body, "{name}(); ");
            }
            body.push_str(self.members.get(&name).map_or("", |m| m));
            let from = class.parent.and_then(|p| known.list[p].size).unwrap_or(if class.table.is_some() { 4 } else { 0 });
            let unseen = self.unseen.as_ref().filter(|_| own == self.is_of(self.s.entry).filter(|o| o.0 == c).and(own) && own.is_some());
            let split = unseen.as_ref().map_or(from, |u| u.2.max(from));
            let named = |x: usize| self.star(x);
            if let Some((takes, ..)) = unseen {
                let on = parent.as_ref().map_or(String::new(), |p| format!(" : {p}"));
                let table = if class.parent.is_none() && class.table.is_some() {
                    body.split_inclusive("; ").filter(|d| d.starts_with("virtual")).collect::<String>().replace(&name, &format!("{name}_base"))
                } else {
                    String::new()
                };
                let _ = writeln!(out, "struct {name}_base{on} {{ {table}{}{takes}; }};", l.members_from(from, &named, &named, Some(split), self.l));
                let _ = writeln!(out, "struct {name} : {name}_base {{ {body}{}}};", l.members_from(split, &named, &named, class.size, self.l));
                continue;
            }
            let on = parent.map_or(String::new(), |p| format!(" : {p}"));
            let _ = writeln!(out, "struct {name}{on} {{ {body}{}}};", l.members_from(from, &named, &named, class.size, self.l));
        }
        out
    }

    /// Where a constructor sets members before the object has its own table, a class between it and
    /// its parent did, whose constructor was put inline: that class's constructor, and where its
    /// members end.
    fn unseen_base(&mut self, class: usize) -> Option<(String, String, i32)> {
        let s = self.s;
        if s.inherited == 0 || self.is_of(s.entry) != Some((class, Is::Constructor)) {
            return None;
        }
        let (theirs, _) = s.body.split_at(s.inherited.min(s.body.len()));
        let mut end = 0;
        let mut reach = |t: Ty, a: &Expr| {
            if let (Expr::This, k) = split(a) {
                end = end.max(k + t.size() as i32);
            }
        };
        crate::tree::each_stmt(theirs, &mut |x| {
            if let crate::tree::Stmt::Store(t, a, ..) = x {
                reach(*t, a);
            }
        });
        let name = self.known_classes()?.name(class);
        let params = self.parameters();
        let out = std::mem::take(&mut self.out);
        self.variables(&crate::scope::assigned(theirs));
        self.in_unseen = true;
        self.body(theirs, 1);
        self.in_unseen = false;
        let text = std::mem::replace(&mut self.out, out);
        let on = s.base.as_ref().map_or(String::new(), |b| format!(" : {}", self.base_call(b)));
        let takes = format!("{name}_base({params})");
        Some((takes.clone(), format!("inline {name}_base::{takes}{on}\n{{\n{text}}}\n"), (end + 3) / 4 * 4))
    }

    fn base_call(&self, b: &Call) -> String {
        let Who::At { at, .. } = b.who else { return String::new() };
        let args: Vec<String> = b.args.iter().enumerate().skip(1).map(|(k, a)| self.given_to(at, k, a)).collect();
        format!("{}({})", self.is_of(at).and_then(|o| Some(self.known_classes()?.name(o.0))).unwrap_or_default(), args.join(", "))
    }

    /// The function's own parameters, with their names.
    fn parameters(&self) -> String {
        let one = |(k, (t, _)): (usize, &(Ty, Option<crate::tree::Var>))| {
            format!("{} a{}", self.arg(self.s.entry, k + 1, *t).map_or_else(|| self.l.name(*t).to_string(), |l| self.star(l)), k + 1)
        };
        self.s.params.iter().enumerate().map(one).collect::<Vec<_>>().join(", ")
    }

    /// Write a constructor or destructor, or a method that's in its class's table; `false` when it's
    /// none of these.
    pub(super) fn class_function(&mut self) -> bool {
        let s: &'a Source = self.s;
        let Some((class, is)) = self.is_of(s.entry).filter(|_| s.member) else { return false };
        let Some(name) = self.known_classes().map(|c| c.name(class)) else { return false };
        match is {
            Is::Constructor => {
                self.unseen = self.unseen_base(class);
                if let Some((_, text, _)) = &self.unseen {
                    let _ = writeln!(self.out, "\n{text}");
                }
                let params = self.parameters();
                let on = match &s.base {
                    _ if s.inherited > 0 => {
                        let passed: Vec<String> = (1..=s.params.len()).map(|k| format!("a{k}")).collect();
                        format!(" : {name}_base({})", passed.join(", "))
                    }
                    Some(b) => format!(" : {}", self.base_call(b)),
                    None => String::new(),
                };
                let _ = writeln!(self.out, "\n{name}::{name}({params}){on}\n{{");
            }
            Is::Destructor if self.known_classes().is_some_and(|c| c.list[class].unwritten) => {
                let _ = writeln!(
                    self.out,
                    "\n// Its source has no destructor: the compiler writes this one for whoever makes an object.\n{name} *craft_makes_{name}()\n{{\n    return new {name};\n}}"
                );
                return true;
            }
            Is::Destructor => {
                let _ = writeln!(self.out, "\n{name}::~{name}()\n{{");
            }
            Is::Virtual(k) => {
                let Some((method, shape)) = self.known_classes().and_then(|c| c.method(class, k)) else { return false };
                // One only another class's looks at has no name here.
                let one = |(k, t): (usize, &Option<Ty>)| {
                    let t = self.l.name(t.unwrap_or(INT));
                    if s.params.get(k).is_some_and(|p| p.1.is_some()) { format!("{t} a{}", k + 1) } else { t.to_string() }
                };
                let takes = shape.takes.iter().enumerate().map(one).collect::<Vec<_>>().join(", ");
                let _ = writeln!(self.out, "\n{} {name}::{method}({takes})\n{{", if shape.gives { "int" } else { "void" });
            }
            Is::Method => return false,
        }
        self.locals();
        let from = if is == Is::Constructor { s.inherited.min(s.body.len()) } else { 0 };
        self.body(&s.body[from..], 1);
        self.out.push_str("}\n");
        true
    }
}

fn split(e: &Expr) -> (&Expr, i32) {
    match e {
        Expr::Bin(Bin::Add, a, b) => match &**b {
            Expr::Num(k, _) => {
                let (x, j) = split(a);
                (x, j + *k as i32)
            }
            _ => (e, 0),
        },
        _ => (e, 0),
    }
}

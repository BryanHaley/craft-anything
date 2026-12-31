//! Classes of objects with destructors, one for the whole program.
//!
//! A function by itself only shows what's done to make its object and what's done to end it. Over
//! the program the same is done again and again to one structure, with other numbers and strings:
//! that's one class, whose constructors take those.

use super::Printer;
use crate::language::Language;
use crate::program::Program;
use crate::tree::{Call, Expr, Role, Slot, Source, Stmt, Ty, Whole};
use crate::types::Types;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The end of a way that's no object of its own, but something done with one.
pub(super) const STEP: &str = "then";

/// What a function does to make and end one object.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct Way {
    /// The structure it's one of.
    pub(super) on: String,
    /// Its destructor's body.
    pub(super) end: String,
    /// The types its constructor takes.
    pub(super) takes: String,
    /// The constructor, from its parameters on.
    pub(super) make: String,
}

/// An object as it's printed, with the numbers and strings its constructor is given.
#[derive(Debug, Clone)]
pub(super) struct Note {
    pub(super) way: Way,
    /// Which constant each is, counted over the function, and what it is.
    pub(super) given: Vec<(usize, String)>,
    /// The argument of the function it is, when a caller made it: the function, and which one.
    pub(super) argument: Option<(u32, u32)>,
}

/// One class, with each constructor's types and body. Several that take the same are told apart by
/// a pointer that's only there for that.
#[derive(Debug, Clone, Default)]
pub(super) struct Class {
    pub(super) name: String,
    makes: BTreeMap<String, Vec<String>>,
}

impl Class {
    /// What tells a constructor from those before it that take the same.
    fn mark(k: usize) -> Option<String> {
        (k > 0).then(|| format!("Way{}", k + 1))
    }

    /// The mark of a constructor, if it needs one.
    pub(super) fn marked(&self, w: &Way) -> Option<String> {
        Self::mark(self.makes.get(&w.takes)?.iter().position(|m| *m == w.make)?)
    }
}

/// The program's.
#[derive(Debug, Clone, Default)]
pub struct Made {
    /// For a way with every constant left open, those that aren't always the same.
    open: HashMap<Way, Vec<bool>>,
    /// By the structure and how it ends.
    classes: BTreeMap<(String, String), Class>,
    /// What's done with an object on the way, by its structure, those seen most first.
    steps: BTreeMap<String, Vec<Way>>,
    /// Arguments that are such objects, by function: what structure, and how it ends.
    passed: BTreeMap<(u32, u32), (String, String)>,
}

impl Made {
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty()
    }

    pub(super) fn class(&self, w: &Way) -> Option<&Class> {
        self.classes.get(&(w.on.clone(), w.end.clone())).filter(|c| w.make.is_empty() || c.makes.get(&w.takes).is_some_and(|m| m.contains(&w.make)))
    }

    /// The name of what's done with an object on the way: a member of its structure.
    pub(super) fn step(&self, w: &Way) -> Option<String> {
        self.steps.get(&w.on)?.iter().position(|x| x == w).map(|k| format!("then_{}", k + 1))
    }

    /// What an argument that's an object ends as, and is one of.
    pub(super) fn passed(&self, at: u32, k: u32) -> Option<&(String, String)> {
        self.passed.get(&(at, k))
    }

    /// `sources` are the functions as they'll be printed.
    pub fn of(p: &Program, t: &Types, sources: &[Source], l: &Language) -> Self {
        let mut out = Self::default();
        let mut notes: Vec<Note> = sources.par_iter().flat_map_iter(|s| super::printed(p, t, &opened(s, &|_| true), l, &out).notes).collect();
        out.passed = notes.iter().filter_map(|n| Some((n.argument?, (n.way.on.clone(), n.way.end.clone())))).collect();
        if !out.passed.is_empty() {
            notes = sources.par_iter().flat_map_iter(|s| super::printed(p, t, &opened(s, &|_| true), l, &out).notes).collect();
        }
        let mut values: HashMap<Way, Vec<(String, bool)>> = HashMap::new();
        for n in notes {
            let have = values.entry(n.way).or_insert_with(|| n.given.iter().map(|g| (g.1.clone(), false)).collect());
            for (h, g) in have.iter_mut().zip(&n.given) {
                h.1 |= h.0 != g.1;
            }
        }
        out.open = values.into_iter().map(|(w, v)| (w, v.into_iter().map(|x| x.1).collect())).collect();
        let mut times: HashMap<Way, usize> = HashMap::new();
        let all: Vec<Way> = sources
            .par_iter()
            .flat_map_iter(|s| super::printed(p, t, &out.fitted(p, t, s, l), l, &out).notes.into_iter().map(|n| n.way).collect::<Vec<_>>())
            .collect();
        for w in all {
            *times.entry(w).or_default() += 1;
        }
        let mut times: Vec<(Way, usize)> = times.into_iter().collect();
        times.sort_by(|a, b| a.0.make.is_empty().cmp(&b.0.make.is_empty()).then(b.1.cmp(&a.1)).then_with(|| a.0.cmp(&b.0)));
        // Those seen most come first, and have the plainest name.
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for (w, _) in times {
            if w.end == STEP {
                out.steps.entry(w.on.clone()).or_default().push(w);
                continue;
            }
            let class = out.classes.entry((w.on.clone(), w.end)).or_insert_with(|| {
                let n = counts.entry(w.on.clone()).or_default();
                *n += 1;
                let own = w.on.strip_prefix("Class_").map_or_else(|| format!("Made{}", w.on), |a| format!("Made_{a}"));
                Class { name: if *n == 1 { own } else { format!("{own}_v{n}") }, makes: BTreeMap::new() }
            });
            if !w.make.is_empty() {
                class.makes.entry(w.takes).or_default().push(w.make);
            }
        }
        out
    }

    /// A function with the constants that its constructors take taken out of them.
    pub(super) fn fitted(&self, p: &Program, t: &Types, s: &Source, l: &Language) -> Source {
        if self.open.is_empty() || !makes(s) {
            return s.clone();
        }
        let mut vary: BTreeSet<usize> = BTreeSet::new();
        for n in super::printed(p, t, &opened(s, &|_| true), l, self).notes {
            if let Some(open) = self.open.get(&n.way) {
                vary.extend(n.given.iter().zip(open).filter(|x| *x.1).map(|x| x.0.0));
            }
        }
        if vary.is_empty() { s.clone() } else { opened(s, &|k| vary.contains(&k)) }
    }
}

/// Whether a function makes objects.
fn makes(s: &Source) -> bool {
    let mut any = !s.things.is_empty();
    crate::tree::each_stmt(&s.body, &mut |x| any |= matches!(x, Stmt::Pass(..) | Stmt::Then(..)));
    any
}

/// The function with those constants taken out of its constructors that are asked for, by their
/// number: a variable stands for each, and the constructor takes it.
fn opened(s: &Source, which: &dyn Fn(usize) -> bool) -> Source {
    let mut out = s.clone();
    let (mut vars, mut consts, mut n) = (std::mem::take(&mut out.vars), BTreeMap::new(), 0);
    let mut take = |e: &mut Expr| {
        let ty = match e {
            Expr::Text(..) => crate::tree::INT,
            Expr::Num(_, t @ Ty::Int(4, _)) => *t,
            _ => return,
        };
        n += 1;
        if which(n - 1) {
            consts.insert(vars.len(), (n - 1, std::mem::replace(e, Expr::Var(vars.len()))));
            vars.push(Slot { role: Role::Local, ty });
        }
    };
    let mut lists: Vec<&mut Vec<Stmt>> = Vec::new();
    scopes(&mut out.body, &mut lists);
    if let Whole::Constructor(parts) = &mut out.whole {
        lists.extend(parts.iter_mut().map(|p| &mut p.1));
    }
    for l in lists {
        constants(l, &mut take);
    }
    out.vars = vars;
    out.consts = consts;
    out
}

/// What makes each object of a function.
fn scopes<'s>(body: &'s mut [Stmt], out: &mut Vec<&'s mut Vec<Stmt>>) {
    for s in body {
        match s {
            Stmt::Scope(_, make, rest) => {
                out.push(make);
                scopes(rest, out);
                continue;
            }
            Stmt::Pass(_, make) | Stmt::Then(_, make) => {
                out.push(make);
                continue;
            }
            _ => {}
        }
        for b in s.bodies_mut() {
            scopes(b, out);
        }
    }
}

/// The constants that are values by themselves: what's stored, and what a call is given.
fn constants(body: &mut [Stmt], f: &mut dyn FnMut(&mut Expr)) {
    let in_calls = |e: &mut Expr, f: &mut dyn FnMut(&mut Expr)| {
        e.each_mut(&mut |x| {
            if let Expr::Call(c) = x {
                let Call { args, .. } = &mut **c;
                args.iter_mut().for_each(&mut *f);
            }
        });
    };
    for s in body {
        s.exprs_mut().into_iter().for_each(|e| in_calls(e, f));
        if let Stmt::Store(_, _, e, _) = s {
            f(e);
        }
        for b in s.bodies_mut() {
            constants(b, f);
        }
    }
}

/// Text with a function's own names numbered from the first one on, so that two functions that do
/// the same say it with the same words.
pub(super) fn settled(text: &str) -> String {
    let own = |w: &str| w.len() > 1 && w.starts_with(['a', 'c', 'd', 'f', 'i', 'o', 'p']) && w[1..].bytes().all(|b| b.is_ascii_digit());
    let mut names: Vec<String> = Vec::new();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut quoted = false;
    while let Some(c) = rest.chars().next() {
        let n = rest.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(rest.len());
        if n == 0 || quoted {
            if c == '\\' {
                let n = 1 + rest[1..].chars().next().map_or(0, char::len_utf8);
                out.push_str(&rest[..n]);
                rest = &rest[n..];
                continue;
            }
            quoted ^= c == '"';
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let word = &rest[..n];
        if own(word) {
            let k = names.iter().position(|x| x == word).unwrap_or_else(|| {
                names.push(word.to_string());
                names.len() - 1
            });
            out.push_str(&format!("{}{k}", &word[..1]));
        } else {
            out.push_str(word);
        }
        rest = &rest[n..];
    }
    out
}

/// Whether text uses something that's only one function's: another helper, or a structure of its own.
pub(super) fn is_apart(text: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| {
        w.starts_with("Local_") || w.starts_with(['H', 'K', 'N', 'P', 'S', 'T', 'V', 'W']) && w.len() > 1 && w[1..].starts_with(|c: char| c.is_ascii_digit())
    })
}

impl Printer<'_> {
    /// Structures that a list of types names.
    pub(super) fn name_types(&self, takes: &str) {
        let types = takes.split(',').filter_map(|t| t.trim().strip_suffix('*')).filter(|t| t.contains('_') || t.trim().starts_with("Way"));
        self.named.borrow_mut().extend(types.map(|t| t.trim().to_string()));
    }
}

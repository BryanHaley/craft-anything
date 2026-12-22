//! The source tree as C++ text, each function a file of its own with what it uses declared.

use crate::program::Program;
use crate::tree::{Bin, Call, Expr, INT, Loop, Role, Source, Stmt, Ty, Un, Who, each_expr, each_stmt};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

struct Printer<'a> {
    p: &'a Program,
    s: &'a Source,
    out: String,
    /// Each callee's parameter types, as the calls here agree on them.
    args: BTreeMap<u32, Vec<Ty>>,
    /// Table slots called: offset, parameters and result, a class made for each.
    tables: Vec<(u32, Vec<Ty>, Ty)>,
    /// Writing the constructor of the object that's handed back: `this` is the object, and the
    /// function's own object is `self`.
    inside: bool,
}

pub fn function_name(a: u32) -> String {
    format!("sub_{a:08x}")
}

/// The whole file.
pub fn print(p: &Program, s: &Source) -> String {
    let mut pr = Printer { p, s, out: String::new(), args: BTreeMap::new(), tables: Vec::new(), inside: false };
    pr.file();
    pr.out
}

fn key(who: &Who) -> Option<u32> {
    match who {
        Who::At { at, .. } | Who::Import { at, .. } => Some(*at),
        _ => None,
    }
}

const KNOWN: &[(&str, &str)] = &[
    ("memset", "void *memset(void *, int, unsigned int)"),
    ("memcpy", "void *memcpy(void *, const void *, unsigned int)"),
    ("memcmp", "int memcmp(const void *, const void *, unsigned int)"),
    ("strlen", "unsigned int strlen(const char *)"),
];

impl Printer<'_> {
    fn ty(&self, e: &Expr) -> Ty {
        e.ty(&self.s.vars)
    }

    fn arg_type(&self, e: &Expr) -> Ty {
        match self.ty(e) {
            t @ (Ty::Float(_) | Ty::Int(8, _)) => t,
            t @ Ty::Int(1 | 2, _) if !matches!(e, Expr::Num(..)) => t,
            _ => INT,
        }
    }

    fn file(&mut self) {
        let mut calls: Vec<Call> = Vec::new();
        let (mut data, mut code) = (BTreeSet::new(), BTreeSet::new());
        let mut named: BTreeSet<&'static str> = BTreeSet::new();
        each_expr(&self.s.body, &mut |e| match e {
            Expr::Call(c) => {
                if let Who::Named(n) = c.who {
                    named.insert(n);
                }
                calls.push((**c).clone());
            }
            Expr::Global(a) => {
                data.insert(*a);
            }
            Expr::Func(a) => {
                code.insert(*a);
            }
            _ => {}
        });
        let mut copies = BTreeSet::new();
        each_stmt(&self.s.body, &mut |s| {
            if let Stmt::CopyAll(n, ..) = s {
                copies.insert(*n);
            }
        });
        let mut decls: BTreeMap<u32, Call> = BTreeMap::new();
        for c in &calls {
            let types: Vec<Ty> = c.args.iter().map(|a| self.arg_type(a)).collect();
            if let Some(k) = key(&c.who) {
                let have = self.args.entry(k).or_insert_with(|| types.clone());
                for (h, t) in have.iter_mut().zip(&types) {
                    if t.is_float() && h.size() == t.size() {
                        *h = *t;
                    }
                }
                let d = decls.entry(k).or_insert_with(|| c.clone());
                if d.gives == Ty::Void {
                    d.gives = c.gives;
                }
            }
            if let Who::Virtual(k) = c.who {
                let t = (k, types.get(1..).unwrap_or(&[]).to_vec(), c.gives);
                if !self.tables.contains(&t) {
                    self.tables.push(t);
                }
            }
        }
        let mut o = String::new();
        for (n, d) in KNOWN {
            if named.contains(n) {
                let _ = writeln!(o, "extern \"C\" {d};\n#pragma intrinsic({n})");
            }
        }
        for n in named.iter().filter(|n| !KNOWN.iter().any(|k| k.0 == **n)) {
            let two = matches!(*n, "pow" | "atan2" | "fmod");
            let _ = writeln!(o, "extern \"C\" double {n}(double{});", if two { ", double" } else { "" });
            if !matches!(*n, "ceil" | "floor") {
                let _ = writeln!(o, "#pragma intrinsic({n})");
            }
        }
        for n in &copies {
            let _ = writeln!(o, "struct S{n} {{ {} }};", if n.is_multiple_of(4) { format!("int w[{}];", n / 4) } else { format!("char b[{n}];") });
        }
        for g in &data {
            let _ = writeln!(o, "extern char g_{g:08x}[];");
        }
        for (k, c) in decls.iter().filter(|d| *d.0 != self.s.entry) {
            let types = self.args.get(k).cloned().unwrap_or_default();
            let (gives, name) = (c.gives.name(), function_name(*k));
            match &c.who {
                Who::At { member: true, .. } => {
                    let _ = writeln!(o, "struct C_{k:08x} {{ {gives} {name}({}); }};", list(types.get(1..).unwrap_or(&[]), c.varargs));
                }
                Who::At { fast, stdcall, .. } => {
                    let never = if c.returns { "" } else { "__declspec(noreturn) " };
                    let _ = writeln!(o, "extern \"C\" {never}{gives} {}{name}({});", how(*fast, *stdcall), list(&types, c.varargs));
                }
                Who::Import { fast, stdcall, .. } => {
                    let _ = writeln!(o, "extern \"C\" __declspec(dllimport) {gives} {}{}({});", how(*fast, *stdcall), self.import(*k), list(&types, c.varargs));
                }
                _ => {}
            }
        }
        for f in code.iter().filter(|f| !decls.contains_key(f) && **f != self.s.entry) {
            let _ = writeln!(o, "extern \"C\" void {}(...);", function_name(*f));
        }
        for (n, (k, types, gives)) in self.tables.iter().enumerate() {
            let _ = write!(o, "struct V{n} {{ ");
            for j in 0..k / 4 {
                let _ = write!(o, "virtual void s{j}(); ");
            }
            let _ = writeln!(o, "virtual {} call({}); }};", gives.name(), list(types, false));
        }
        self.out = o;
        self.function();
    }

    fn import(&self, at: u32) -> String {
        match self.p.image.imports.get(&at) {
            Some(i) if i.name.starts_with('@') => i.name[1..].split('@').next().unwrap_or_default().to_string(),
            Some(i) if !i.name.starts_with(['#', '?']) => i.name.clone(),
            _ => format!("g_{at:08x}"),
        }
    }

    fn var(&self, v: usize) -> String {
        let Some(s) = self.s.vars.get(v) else { return format!("v{v}") };
        match s.role {
            Role::Param(k) => format!("a{}", k + 1),
            Role::Object(_) => format!("o{v}"),
            Role::Local => match s.ty {
                Ty::Float(_) => format!("f{v}"),
                Ty::Int(1, _) | Ty::Bool => format!("c{v}"),
                _ => format!("i{v}"),
            },
        }
    }

    fn function(&mut self) {
        let s = self.s;
        let gives = s.gives.unwrap_or(Ty::Void).name();
        let name = function_name(s.entry);
        let params: Vec<String> = s.params.iter().enumerate().map(|(k, (t, _))| format!("{} a{}", t.name(), k + 1)).collect();
        if s.object {
            self.handing_back(&params);
            return;
        }
        let params = params.join(", ");
        let _ = if s.member {
            writeln!(self.out, "\nstruct C_{:08x} {{ {gives} {name}({params}); }};\n\n{gives} C_{:08x}::{name}({params})\n{{", s.entry, s.entry)
        } else {
            writeln!(self.out, "\nextern \"C\" {gives} {}{name}({params})\n{{", how(s.fast, s.stdcall))
        };
        self.locals();
        self.body(&s.body, 1);
        self.out.push_str("}\n");
    }

    /// A function that hands back an object: the object's constructor does the work.
    fn handing_back(&mut self, params: &[String]) {
        let s = self.s;
        let rest = params.get(1..).unwrap_or(&[]);
        let names: Vec<&str> = rest.iter().filter_map(|p| p.rsplit_once(' ').map(|p| p.1)).collect();
        let name = function_name(s.entry);
        let class = format!("C_{:08x}", s.entry);
        let owner = if s.member { vec![format!("{class} *self")] } else { Vec::new() };
        let takes = owner.iter().chain(rest).cloned().collect::<Vec<_>>().join(", ");
        let _ = writeln!(self.out, "\nstruct {class};\nstruct R {{ int w; __forceinline R({takes}); ~R(); }};");
        if s.member {
            let _ = writeln!(self.out, "struct {class} {{ R {name}({}); }};", rest.join(", "));
        }
        let _ = writeln!(self.out, "\nR::R({takes})\n{{");
        self.inside = true;
        self.locals();
        self.body(&s.body, 1);
        self.inside = false;
        let me = if s.member { vec!["this"] } else { Vec::new() };
        let gives = me.into_iter().chain(names).collect::<Vec<_>>().join(", ");
        // With nothing to pass, parentheses would make it a declaration.
        let _ = writeln!(self.out, "}}\n\nR {}{}{name}({})\n{{\n    return R({gives});\n}}", how(s.fast, s.stdcall), if s.member { format!("{class}::") } else { String::new() }, rest.join(", "));
    }

    fn locals(&mut self) {
        let s = self.s;
        let mut used = BTreeSet::new();
        each_expr(&s.body, &mut |e| {
            if let Expr::Var(v) | Expr::Local(v, _) = e {
                used.insert(*v);
            }
        });
        each_stmt(&s.body, &mut |x| {
            if let Stmt::Set(v, _) = x {
                used.insert(*v);
            }
        });
        for v in used {
            let Some(slot) = s.vars.get(v) else { continue };
            let n = self.var(v);
            let _ = match slot.role {
                Role::Param(_) => continue,
                Role::Object(b) if b % 4 == 0 => writeln!(self.out, "    int {n}[{}];", b / 4),
                Role::Object(b) => writeln!(self.out, "    char {n}[{b}];"),
                Role::Local => writeln!(self.out, "    {} {n};", slot.ty.name()),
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

    fn stmt(&mut self, s: &Stmt, depth: usize) {
        match s {
            Stmt::Set(v, e) => {
                let t = self.s.vars.get(*v).map_or(INT, |s| s.ty);
                let t = format!("{} = {};", self.var(*v), self.as_type(e, t));
                self.line(depth, &t);
            }
            Stmt::Store(t, a, e, _) => {
                let t = format!("{} = {};", self.at(*t, a), self.as_type(e, *t));
                self.line(depth, &t);
            }
            Stmt::CopyAll(n, a, b) => {
                let t = format!("*(S{n} *){} = *(S{n} *){};", self.tight(a), self.tight(b));
                self.line(depth, &t);
            }
            Stmt::Do(e) => {
                let t = format!("{};", self.e(e, 0));
                self.line(depth, &t);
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
                    self.body(&c.body, depth + 1);
                    if c.body.is_empty() {
                        self.line(depth + 1, ";");
                    }
                }
                self.line(depth, "}");
            }
            Stmt::Return(None) => self.line(depth, "return;"),
            Stmt::Return(Some(_)) if self.inside => self.line(depth, "return;"),
            Stmt::Return(Some(e)) => {
                let t = format!("return {};", self.as_type(e, self.s.gives.unwrap_or(INT)));
                self.line(depth, &t);
            }
            Stmt::Goto(l) => self.line(depth, &format!("goto L{l:x};")),
            Stmt::Label(l) => self.line(depth.saturating_sub(1), &format!("L{l:x}:;")),
            Stmt::Break => self.line(depth, "break;"),
            Stmt::Continue => self.line(depth, "continue;"),
        }
    }

    /// An expression where a type is wanted: bits that are a number of the other kind are read so.
    fn as_type(&self, e: &Expr, t: Ty) -> String {
        match (e, t) {
            (Expr::Num(v, _), Ty::Float(4)) => real(f64::from(f32::from_bits(*v as u32)), 4),
            (Expr::At(Ty::Int(4, _), a), Ty::Float(4)) => self.at(Ty::Float(4), a),
            (Expr::Real(v, 4), Ty::Int(..)) => format!("0x{:x}", (*v as f32).to_bits()),
            (Expr::At(Ty::Float(4), a), Ty::Int(4, _)) => self.at(INT, a),
            (Expr::Var(_), Ty::Int(4, _)) if self.ty(e) == Ty::Float(4) => format!("*(int *)&{}", self.e(e, 20)),
            (Expr::Var(_), Ty::Float(4)) if matches!(self.ty(e), Ty::Int(4, _)) => format!("*(float *)&{}", self.e(e, 20)),
            (e, Ty::Int(..)) if self.ty(e).is_float() => format!("(int){}", self.tight(e)),
            (e, Ty::Float(4)) if self.ty(e) == Ty::Float(8) && !matches!(e, Expr::Real(..)) => format!("(float){}", self.tight(e)),
            (e, _) => self.e(e, 0),
        }
    }

    fn tight(&self, e: &Expr) -> String {
        self.e(e, 12)
    }

    fn is_param(&self, v: usize) -> bool {
        self.s.vars.get(v).is_some_and(|s| matches!(s.role, Role::Param(_)))
    }

    fn at(&self, t: Ty, a: &Expr) -> String {
        if let Expr::Local(v, 0) = a
            && self.is_param(*v)
            && t == INT
        {
            return self.var(*v);
        }
        format!("*({} *){}", t.name(), self.tight(a))
    }

    fn e(&self, e: &Expr, rank: u8) -> String {
        let wrap = |s: String, own: u8| if own < rank { format!("({s})") } else { s };
        match e {
            Expr::Num(v, t) => wrap(number(*v, *t), if *v < 0 { 11 } else { 20 }),
            Expr::Real(v, n) => wrap(real(*v, *n), if *v < 0.0 { 11 } else { 20 }),
            Expr::Text(s, _) => wrap(format!("(int){}", quoted(s)), 11),
            Expr::Global(a) => wrap(format!("(int)g_{a:08x}"), 11),
            Expr::Func(a) => wrap(format!("(int){}", function_name(*a)), 11),
            Expr::Var(v) if self.inside && self.s.vars.get(*v).is_some_and(|s| s.role == Role::Param(0)) => wrap("(int)this".to_string(), 11),
            Expr::Var(v) => self.var(*v),
            Expr::This => wrap(if self.inside { "(int)self" } else { "(int)this" }.to_string(), 11),
            Expr::Local(v, k) => {
                let n = self.var(*v);
                let base = if self.is_param(*v) { format!("(int)&{n}") } else { format!("(int){n}") };
                if *k == 0 { wrap(base, 11) } else { wrap(format!("{base} + {k}"), 9) }
            }
            Expr::Un(o, a) => {
                let s = match o {
                    Un::Neg => "-",
                    Un::Not => "~",
                    Un::No => "!",
                };
                wrap(format!("{s}{}", self.tight(a)), 11)
            }
            Expr::Bin(o, a, b) => {
                let r = o.rank();
                // A floating-point side makes the other one that too.
                let (ta, tb) = (self.ty(a), self.ty(b));
                let side = |x: &Expr, own: Ty, other: Ty, r: u8| {
                    if other.is_float() && !own.is_float() && matches!(x, Expr::Num(..) | Expr::At(..) | Expr::Var(_)) { self.as_type(x, Ty::Float(4)) } else { self.e(x, r) }
                };
                wrap(format!("{} {} {}", side(a, ta, tb, r), o.text(), side(b, tb, ta, r + 1)), r)
            }
            Expr::Cast(t, a) => wrap(format!("({}){}", t.name(), self.tight(a)), 11),
            Expr::At(t, a) => wrap(self.at(*t, a), 11),
            Expr::Choose(c, a, b) => wrap(format!("{} ? {} : {}", self.e(c, 1), self.e(a, 1), self.e(b, 0)), 0),
            Expr::Call(c) => self.call(c),
        }
    }

    fn call(&self, c: &Call) -> String {
        let types = key(&c.who).and_then(|k| self.args.get(&k));
        let one = |k: usize, a: &Expr| {
            if let Some(t) = types.and_then(|t| t.get(k)) {
                return self.as_type(a, *t);
            }
            match &c.who {
                Who::Virtual(_) | Who::Pointer { .. } => self.as_type(a, self.arg_type(a)),
                Who::Named("strlen") => format!("(char *){}", self.tight(a)),
                Who::Named("memcpy" | "memcmp") if k < 2 => format!("(void *){}", self.tight(a)),
                Who::Named("memset") if k == 0 => format!("(void *){}", self.tight(a)),
                _ => self.e(a, 0),
            }
        };
        let args = |from: usize| c.args.iter().enumerate().skip(from).map(|(k, a)| one(k, a)).collect::<Vec<_>>().join(", ");
        let me = |class: String| match c.args.first() {
            Some(Expr::This) if class == format!("C_{:08x}", self.s.entry) && self.s.member && !self.inside => String::new(),
            Some(o) => format!("(({class} *){})->", self.tight(o)),
            None => String::new(),
        };
        match &c.who {
            Who::At { at, member: true, .. } => format!("{}{}({})", me(format!("C_{at:08x}")), function_name(*at), args(1)),
            Who::At { at, .. } => format!("{}({})", function_name(*at), args(0)),
            Who::Import { at, .. } => format!("{}({})", self.import(*at), args(0)),
            Who::Virtual(k) => {
                let types: Vec<Ty> = c.args.iter().skip(1).map(|a| self.arg_type(a)).collect();
                let n = self.tables.iter().position(|t| *t == (*k, types.clone(), c.gives)).unwrap_or(0);
                format!("{}call({})", me(format!("V{n}")), args(1))
            }
            Who::Pointer { at, stdcall } => {
                let types: Vec<&str> = c.args.iter().map(|a| self.arg_type(a).name()).collect();
                format!("(({} ({}*)({})){})({})", c.gives.name(), how(false, *stdcall), types.join(", "), self.tight(at), args(0))
            }
            Who::Named(n) => format!("{n}({})", args(0)),
        }
    }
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

fn list(types: &[Ty], varargs: bool) -> String {
    let mut out: Vec<&str> = types.iter().map(|t| t.name()).collect();
    if varargs {
        out.truncate(1);
        out.push("...");
    }
    out.join(", ")
}

fn number(v: i64, t: Ty) -> String {
    if t.size() == 8 {
        return format!("{v}i64");
    }
    if v == i64::from(i32::MIN) {
        return "0x80000000".to_string();
    }
    if v > 0xffff { format!("0x{v:x}") } else { v.to_string() }
}

fn real(v: f64, size: u32) -> String {
    let mut s = if size == 4 { format!("{:?}", v as f32) } else { format!("{v:?}") };
    if !s.contains(['.', 'e']) {
        s.push_str(".0");
    }
    if size == 4 {
        s.push('f');
    }
    s
}

fn quoted(s: &[u8]) -> String {
    let mut o = String::from("\"");
    for c in s {
        match c {
            b'\n' => o.push_str("\\n"),
            b'\r' => o.push_str("\\r"),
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

//! Mechanical rewrites of C and C++ text: two statements' order, a temporary, a cast, a type, an
//! early return against a wrapped body ([`Kind`]). They change how a function is written, not what
//! it says it does, apart from the types it is tried with and when a value kept in a local is
//! read, which the original's instructions decide. What the compiler puts into the function is
//! rewritten too: its helpers, and the functions written in the classes it uses.
//!
//! They need only the text, so they work on what a decompiler or anyone else wrote. [`Walk`] is the
//! search over them, for whoever compiles and scores what it proposes.

mod shapes;
mod walk;

pub use shapes::Types;
pub use walk::{Near, Step, Version, Walk};

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// One rewrite in this many is of the inline code a function uses, when it has some.
const INLINE_SHARE: usize = 3;

/// The kinds of rewrite, as the second session's brief groups them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Kind {
    /// The locals declared in another order, tried first where only registers or stack slots
    /// differ (small model mode tries the same orders, with native_match_shuffle).
    LocalsOrder,
    StatementOrder,
    Temporary,
    Cast,
    Signedness,
    OperandOrder,
    Type,
    /// A structure copied through a small inline function that hands back what it filled, as a
    /// class's `operator=` does: the compiler puts it in place but keeps the copy's own order.
    InlineHelper,
    /// The same choices and returns in another shape: branches swapped, an early return against a
    /// wrapped body, one way out, a `switch` for a chain of tests.
    Flow,
    /// A place or what a call returns kept in a local, or written out again.
    KeptValue,
    /// Assignments chained or apart, a structure copied whole, by its fields or with memcpy.
    Assignment,
    Comparison,
    /// Divisions as shifts, constants as float or double, a sum's terms in another order.
    Arithmetic,
}

impl Kind {
    /// The kinds a try picks from, each with how often: the ones that changed what Visual C++ 7
    /// made of small functions most, the locals' orders being a list of their own.
    pub const WEIGHTS: [(Kind, usize); 12] = [
        (Kind::Flow, 16),
        (Kind::KeptValue, 16),
        (Kind::Assignment, 10),
        (Kind::StatementOrder, 12),
        (Kind::Temporary, 4),
        (Kind::InlineHelper, 6),
        (Kind::Type, 8),
        (Kind::Signedness, 6),
        (Kind::Cast, 5),
        (Kind::OperandOrder, 6),
        (Kind::Comparison, 4),
        (Kind::Arithmetic, 5),
    ];

    fn any(rng: &mut Rng) -> Kind {
        let mut at = rng.below(Kind::WEIGHTS.iter().map(|(_, w)| w).sum());
        for (k, w) in Kind::WEIGHTS {
            if at < w {
                return k;
            }
            at -= w;
        }
        Kind::StatementOrder
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::LocalsOrder => "locals' order",
            Kind::StatementOrder => "statement order",
            Kind::Temporary => "temporaries",
            Kind::Cast => "casts",
            Kind::Signedness => "signedness",
            Kind::OperandOrder => "operand order",
            Kind::Type => "types",
            Kind::InlineHelper => "inline helpers",
            Kind::Flow => "control flow",
            Kind::KeptValue => "values kept in locals",
            Kind::Assignment => "assignments and copies",
            Kind::Comparison => "comparisons",
            Kind::Arithmetic => "arithmetic",
        }
    }
}

/// Another type for a local declared `w`.
fn another_type(w: &str, rng: &mut Rng) -> &'static str {
    let others: &[&str] = match w {
        "int" => &["long", "short", "char", "bool"],
        "long" => &["int"],
        "short" => &["int", "char"],
        "char" => &["bool", "int", "short"],
        "bool" => &["char", "int"],
        "float" => &["double"],
        _ => &["float"],
    };
    others[rng.below(others.len())]
}

/// A small, seeded random source: the same function and seed give the same run.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng((seed ^ 0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { usize::try_from(self.next() % n as u64).unwrap_or(0) }
    }
}

// --- The C it reads: tokens, and the definition's body ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Ident,
    Number,
    Text,
    Punct,
}

#[derive(Debug, Clone)]
pub struct Tok {
    /// The whitespace, comments and preprocessor lines before it.
    pub before: String,
    pub text: String,
    pub class: Class,
}

const PUNCT: &[&str] =
    &[">>=", "<<=", "...", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "::"];

pub fn lex(src: &str) -> (Vec<Tok>, String) {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut before = String::new();
    let mut line_start = true;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            if c == b'\n' {
                line_start = true;
            }
            before.push(c as char);
            i += 1;
            continue;
        }
        let rest = &src[i..];
        let start = i;
        if rest.starts_with("//") || (c == b'#' && line_start) {
            let end = rest.find('\n').map_or(b.len(), |e| i + e);
            before.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if let Some(inside) = rest.strip_prefix("/*") {
            let end = inside.find("*/").map_or(b.len(), |e| i + 2 + e + 2);
            before.push_str(&src[i..end]);
            i = end;
            continue;
        }
        line_start = false;
        let class = if c == b'_' || c.is_ascii_alphabetic() {
            while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            Class::Ident
        } else if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            while i < b.len() {
                let d = b[i];
                let exp = (d == b'+' || d == b'-') && matches!(b.get(i.wrapping_sub(1)), Some(b'e' | b'E')) && !src[start..i].starts_with("0x");
                if d.is_ascii_alphanumeric() || d == b'.' || exp {
                    i += 1;
                } else {
                    break;
                }
            }
            Class::Number
        } else if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(b.len());
            Class::Text
        } else {
            let p = PUNCT.iter().find(|p| rest.starts_with(**p)).map_or_else(|| rest.chars().next().map_or(1, char::len_utf8), |p| p.len());
            i += p;
            Class::Punct
        };
        out.push(Tok { before: std::mem::take(&mut before), text: src[start..i].to_string(), class });
    }
    (out, before)
}

pub fn join(toks: &[Tok], tail: &str) -> String {
    let mut s = String::new();
    for t in toks {
        s.push_str(&t.before);
        s.push_str(&t.text);
    }
    s.push_str(tail);
    s
}

pub fn close_of(toks: &[Tok], open: usize) -> Option<usize> {
    let (o, c) = match toks.get(open)?.text.as_str() {
        "(" => ("(", ")"),
        "[" => ("[", "]"),
        "{" => ("{", "}"),
        _ => return None,
    };
    let mut depth = 0i32;
    for (k, t) in toks.iter().enumerate().skip(open) {
        if t.class == Class::Punct {
            if t.text == o {
                depth += 1;
            } else if t.text == c {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
        }
    }
    None
}

pub fn open_of(toks: &[Tok], close: usize) -> Option<usize> {
    let (o, c) = match toks.get(close)?.text.as_str() {
        ")" => ("(", ")"),
        "]" => ("[", "]"),
        "}" => ("{", "}"),
        _ => return None,
    };
    let mut depth = 0i32;
    for k in (0..=close).rev() {
        let t = &toks[k];
        if t.class == Class::Punct {
            if t.text == c {
                depth += 1;
            } else if t.text == o {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
        }
    }
    None
}

/// The body of the definition of one of `names`: its `{` and `}`.
fn body(toks: &[Tok], names: &[String]) -> Option<(usize, usize)> {
    let mut depth = 0i32;
    let mut k = 0;
    while k < toks.len() {
        let t = &toks[k];
        match t.text.as_str() {
            "{" if t.class == Class::Punct => depth += 1,
            "}" if t.class == Class::Punct => depth -= 1,
            _ => {}
        }
        if depth == 0
            && t.class == Class::Ident
            && names.iter().any(|n| !n.is_empty() && (t.text == *n || n.rsplit("::").next() == Some(t.text.as_str())))
            && toks.get(k + 1).is_some_and(|n| n.text == "(")
            && let Some(close) = close_of(toks, k + 1)
            && let Some(at) = body_after(toks, close)
        {
            return Some((at, close_of(toks, at)?));
        }
        k += 1;
    }
    None
}

/// The `{` of the body of the function whose parameters end at `close`; None when it has none.
fn body_after(toks: &[Tok], close: usize) -> Option<usize> {
    let mut at = close + 1;
    while toks.get(at).is_some_and(|t| t.text == "const") {
        at += 1;
    }
    // A constructor's members before its body: `: Base(a), m_p(0)`.
    if toks.get(at).is_some_and(|t| t.text == ":") {
        while let Some(open) = (at + 1..toks.len()).find(|i| matches!(toks[*i].text.as_str(), "(" | "{" | ";")).filter(|i| toks[*i].text == "(") {
            at = close_of(toks, open)? + 1;
            if toks.get(at).is_none_or(|t| t.text != ",") {
                break;
            }
        }
    }
    toks.get(at).is_some_and(|t| t.text == "{").then_some(at)
}

/// The other functions `toks` defines, between `from` and `to`: helpers, and those written in a
/// class (`class`), which the compiler puts into the function that uses them. Each by its name and
/// its body's braces.
fn inlines(toks: &[Tok], from: usize, to: usize, class: Option<&str>, out: &mut Vec<(String, usize, usize)>) {
    let mut k = from;
    while k < to {
        match toks[k].text.as_str() {
            "struct" | "class" | "union" => {
                let open = (k + 1..to).take_while(|&i| !matches!(toks[i].text.as_str(), ";" | "(" | "*" | ")" | "=")).find(|&i| toks[i].text == "{");
                if let Some(open) = open
                    && let Some(close) = close_of(toks, open)
                {
                    let name = toks.get(k + 1).filter(|n| n.class == Class::Ident).map(|n| n.text.as_str());
                    inlines(toks, open + 1, close, name, out);
                    k = close;
                }
            }
            "(" => {
                let Some(close) = close_of(toks, k) else { return };
                let body = body_after(toks, close).filter(|&b| k > from && b < to).and_then(|b| Some((b, close_of(toks, b)?)));
                k = close;
                if let Some((open, end)) = body {
                    // `operator=(`: its sign is its name's end.
                    let paren = open_of(toks, close).unwrap_or(close);
                    let start = (from..paren).rev().find(|&i| toks[i].class == Class::Ident).unwrap_or(paren);
                    let tilde = start > from && toks[start - 1].text == "~";
                    let name: String = toks[start - usize::from(tilde)..paren].iter().map(|t| t.text.as_str()).collect();
                    out.push((class.map_or_else(|| name.clone(), |c| format!("{c}::{name}")), open, end));
                    k = end;
                }
            }
            // `extern "C" {` is no scope of its own.
            "{" if k == 0 || toks[k - 1].class != Class::Text => k = close_of(toks, k).unwrap_or(to),
            _ => {}
        }
        k += 1;
    }
}

/// One of the inline functions beside the definition whose body opens at `main`, of those that can
/// be in it: made without being named (a constructor, a destructor, an operator), or named elsewhere.
fn an_inline(toks: &[Tok], main: usize, rng: &mut Rng) -> Option<(String, usize, usize)> {
    let mut all = Vec::new();
    inlines(toks, 0, toks.len(), None, &mut all);
    all.retain(|(name, open, _)| {
        let own = name.rsplit("::").next().unwrap_or(name);
        let unsaid = own.starts_with(['~']) || own.starts_with("operator") || name.split("::").next() == Some(own) && name.contains("::");
        *open != main && own != COPY_NAME && (unsaid || toks.iter().filter(|t| t.text == own).count() > 1)
    });
    (!all.is_empty()).then(|| all.swap_remove(rng.below(all.len())))
}

pub const KEYWORDS: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "default",
    "return",
    "break",
    "continue",
    "goto",
    "sizeof",
    "struct",
    "union",
    "enum",
    "typedef",
    "static",
    "const",
    "volatile",
    "register",
    "extern",
    "unsigned",
    "signed",
    "int",
    "char",
    "short",
    "long",
    "float",
    "double",
    "void",
    "bool",
    "new",
    "delete",
    "this",
    "class",
    "operator",
    "try",
    "catch",
    "throw",
    "inline",
    "__inline",
    "__fastcall",
    "__stdcall",
    "__cdecl",
    "__int64",
];
pub const SCALARS: &[&str] = &["unsigned", "signed", "int", "char", "short", "long", "float", "double", "__int64"];
const INTEGERS: &[&str] = &["int", "char", "short", "long"];
/// Types a local is tried with others of.
const TYPED: &[&str] = &["int", "long", "short", "char", "bool", "float", "double"];

/// A statement of a block: its first and last token (its `;`), and whether it declares.
#[derive(Debug, Clone, Copy)]
pub struct Stmt {
    pub from: usize,
    pub to: usize,
    declares: bool,
}

/// The blocks inside `(open, close)`, each as its runs of adjacent simple statements.
fn runs(toks: &[Tok], open: usize, close: usize, out: &mut Vec<Vec<Stmt>>) {
    let mut run: Vec<Stmt> = Vec::new();
    let mut k = open + 1;
    let flush = |run: &mut Vec<Stmt>, out: &mut Vec<Vec<Stmt>>| {
        if run.len() > 1 {
            out.push(std::mem::take(run));
        } else {
            run.clear();
        }
    };
    while k < close {
        let t = &toks[k];
        match t.text.as_str() {
            "{" => {
                flush(&mut run, out);
                let Some(end) = close_of(toks, k) else { return };
                runs(toks, k, end, out);
                k = end + 1;
            }
            "if" | "for" | "while" | "switch" | "else" | "do" | "case" | "default" | "try" | "catch" => {
                flush(&mut run, out);
                // Past its condition; what it controls is read as statements of their own.
                k += 1;
                if toks.get(k).is_some_and(|t| t.text == "(")
                    && let Some(end) = close_of(toks, k)
                {
                    k = end + 1;
                }
                if matches!(t.text.as_str(), "case" | "default") {
                    while k < close && toks[k].text != ":" {
                        k += 1;
                    }
                    k += 1;
                }
                // A single controlled statement isn't adjacent to the ones after it.
                if k < close && toks[k].text != "{" {
                    let mut depth = 0;
                    while k < close {
                        match toks[k].text.as_str() {
                            "(" | "[" | "{" => depth += 1,
                            ")" | "]" | "}" => depth -= 1,
                            ";" if depth == 0 => break,
                            _ => {}
                        }
                        k += 1;
                    }
                    k += 1;
                }
            }
            _ if t.class == Class::Ident && toks.get(k + 1).is_some_and(|n| n.text == ":") => {
                flush(&mut run, out);
                k += 2;
            }
            _ => {
                let from = k;
                let mut depth = 0;
                while k < close {
                    match toks[k].text.as_str() {
                        "(" | "[" | "{" => depth += 1,
                        ")" | "]" | "}" => depth -= 1,
                        ";" if depth == 0 => break,
                        _ => {}
                    }
                    k += 1;
                }
                if k >= close {
                    break;
                }
                run.push(Stmt { from, to: k, declares: declares(toks, from) });
                k += 1;
            }
        }
    }
    flush(&mut run, out);
}

/// Whether the statement at `from` declares: it starts with a scalar or qualifier, or is
/// `Type name`, `Type *name` or `struct Type name`.
fn declares(toks: &[Tok], from: usize) -> bool {
    let t = &toks[from];
    if SCALARS.contains(&t.text.as_str()) || matches!(t.text.as_str(), "const" | "volatile" | "register" | "static" | "struct" | "union" | "enum") {
        return true;
    }
    if t.class != Class::Ident || KEYWORDS.contains(&t.text.as_str()) {
        return false;
    }
    let mut k = from + 1;
    while toks.get(k).is_some_and(|t| t.text == "*" || t.text == "&") {
        k += 1;
    }
    toks.get(k).is_some_and(|n| n.class == Class::Ident) && toks.get(k + 1).is_some_and(|n| matches!(n.text.as_str(), "=" | ";" | "," | "["))
}

/// The most versions [`moves`] makes.
const MOVES: usize = 200;

/// `code` with one statement of a run moved past two or more others, once for each place it can
/// go: neighbours are swapped at random, and FDNY's sub_100055d0, whose one counter was to be set
/// two statements sooner, wasn't finished by a thousand of those.
pub fn moves(code: &str, names: &[String]) -> Vec<(String, String)> {
    let (toks, tail) = lex(code);
    let Some((open, close)) = body(&toks, names) else { return Vec::new() };
    let mut blocks = Vec::new();
    runs(&toks, open, close, &mut blocks);
    let mut out = Vec::new();
    for run in &blocks {
        let of: Vec<_> = run.iter().map(|s| effects(&toks, *s)).collect();
        // Whether two may change places: as neighbours do.
        let free = |i: usize, j: usize| {
            let ((ua, wa, ca, la), (ub, wb, cb, lb)) = (&of[i], &of[j]);
            run[i].declares == run[j].declares && !la && !lb && !ca && !cb && wa.is_disjoint(ub) && wb.is_disjoint(ua)
        };
        for i in 0..run.len() {
            let up = (0..i).rev().take_while(|&j| free(j, i));
            let down = (i + 1..run.len()).take_while(|&j| free(i, j));
            for j in up.chain(down).filter(|j| j.abs_diff(i) > 1) {
                if out.len() == MOVES {
                    return out;
                }
                let mut order: Vec<usize> = (0..run.len()).collect();
                let moved = order.remove(i);
                order.insert(j, moved);
                let mut now = toks[..run[0].from].to_vec();
                for (place, &k) in order.iter().enumerate() {
                    let at = now.len();
                    now.extend_from_slice(&toks[run[k].from..=run[k].to]);
                    // Each place keeps its own blanks.
                    now[at].before.clone_from(&toks[run[place].from].before);
                }
                now.extend_from_slice(&toks[run[run.len() - 1].to + 1..]);
                let (side, by) = if j < i { ("before", j) } else { ("after", j) };
                let said = format!("put `{}` {side} `{}`", said_of(&toks, run[i].from, run[i].to), said_of(&toks, run[by].from, run[by].to));
                out.push((said, join(&now, &tail)));
            }
        }
    }
    out
}

/// What a statement uses, what it writes, and whether it calls or leaves.
fn effects(toks: &[Tok], s: Stmt) -> (BTreeSet<String>, BTreeSet<String>, bool, bool) {
    let mut uses = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut calls = false;
    let mut leaves = false;
    let assign = |t: &str| matches!(t, "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=");
    // The left of an assignment at depth 0, else the declared names.
    let mut depth = 0;
    let mut lhs_end = None;
    for (k, t) in toks.iter().enumerate().take(s.to + 1).skip(s.from) {
        match t.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            x if depth == 0 && assign(x) && lhs_end.is_none() => lhs_end = Some(k),
            _ => {}
        }
    }
    for k in s.from..=s.to {
        let t = &toks[k];
        if matches!(t.text.as_str(), "return" | "break" | "continue" | "goto" | "throw") {
            leaves = true;
        }
        if t.class != Class::Ident || KEYWORDS.contains(&t.text.as_str()) {
            continue;
        }
        uses.insert(t.text.clone());
        if toks.get(k + 1).is_some_and(|n| n.text == "(") && !(k > s.from && toks[k - 1].text == "(") {
            calls = true;
        }
        let stepped = |j: usize| toks.get(j).is_some_and(|n| n.text == "++" || n.text == "--");
        if lhs_end.is_some_and(|e| k < e)
            || stepped(k + 1)
            || (k > 0 && stepped(k - 1))
            || (s.declares && toks.get(k + 1).is_some_and(|n| matches!(n.text.as_str(), "=" | ";" | "," | "[")))
        {
            writes.insert(t.text.clone());
        }
    }
    (uses, writes, calls, leaves)
}

/// A body's local declarations: each statement that declares, its type's tokens (up to the
/// first name), and its names, each with whether it is a pointer.
pub type Local = (Stmt, Vec<usize>, Vec<(String, bool)>);

pub fn locals(toks: &[Tok], open: usize, close: usize) -> Vec<Local> {
    let mut singles = Vec::new();
    let mut k = open + 1;
    while k < close {
        if (k == open + 1 || matches!(toks[k - 1].text.as_str(), ";" | "{" | "}")) && declares(toks, k) {
            let mut e = k;
            let mut depth = 0;
            while e < close {
                match toks[e].text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    ";" if depth == 0 => break,
                    _ => {}
                }
                e += 1;
            }
            if e < close {
                singles.push(Stmt { from: k, to: e, declares: true });
            }
            k = e;
        }
        k += 1;
    }
    singles
        .into_iter()
        .filter_map(|s| {
            let mut ty = Vec::new();
            let mut k = s.from;
            while k < s.to
                && (SCALARS.contains(&toks[k].text.as_str()) || matches!(toks[k].text.as_str(), "const" | "volatile" | "register" | "static" | "struct"))
            {
                ty.push(k);
                k += 1;
            }
            if ty.is_empty() || ty.iter().all(|&i| matches!(toks[i].text.as_str(), "const" | "volatile" | "register" | "static" | "struct")) {
                // A named type: its name.
                if toks.get(k).is_some_and(|t| t.class == Class::Ident) {
                    ty.push(k);
                }
            }
            let mut names = Vec::new();
            let mut depth = 0;
            let after_type = ty.last().map_or(s.from, |l| l + 1);
            for j in after_type..s.to {
                match toks[j].text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    _ if depth == 0
                        && toks[j].class == Class::Ident
                        && matches!(toks.get(j + 1).map(|t| t.text.as_str()), Some("=" | ";" | "," | "["))
                        && (j == after_type || matches!(toks[j - 1].text.as_str(), "*" | "&" | ",") || toks[j - 1].class == Class::Ident) =>
                    {
                        names.push((toks[j].text.clone(), matches!(toks[j - 1].text.as_str(), "*" | "&")));
                    }
                    _ => {}
                }
            }
            (!ty.is_empty() && !names.is_empty()).then_some((s, ty, names))
        })
        .collect()
}

/// Precedence of a binary operator (higher binds tighter); `None` for anything else.
pub fn precedence(op: &str) -> Option<u8> {
    Some(match op {
        "*" | "/" | "%" => 13,
        "+" | "-" => 12,
        "<<" | ">>" => 11,
        "<" | ">" | "<=" | ">=" => 10,
        "==" | "!=" => 9,
        "&" => 8,
        "^" => 7,
        "|" => 6,
        "&&" => 5,
        "||" => 4,
        "?" | ":" => 3,
        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" => 2,
        "," => 1,
        _ => return None,
    })
}

/// The operand ending at `end`: an atom (a name, a number, a group) with what follows it
/// (`.x`, `->x`, `[i]`, `(args)`); `None` when a cast or unary operator is part of it.
pub fn operand_back(toks: &[Tok], end: usize) -> Option<usize> {
    let mut k = end;
    loop {
        let t = toks.get(k)?;
        if t.text == ")" || t.text == "]" {
            let o = open_of(toks, k)?;
            // `(void **) &x`: a cast, and what follows it no operator.
            if t.text == ")"
                && k > o + 1
                && toks[o + 1..k].iter().all(|t| t.text == "*" || t.class == Class::Ident)
                && (toks[k - 1].text == "*" || KEYWORDS.contains(&toks[k - 1].text.as_str()))
            {
                return None;
            }
            // A call or index: what it's on is part of it.
            if o > 0 && (toks[o - 1].class == Class::Ident || matches!(toks[o - 1].text.as_str(), ")" | "]")) && !KEYWORDS.contains(&toks[o - 1].text.as_str())
            {
                k = o - 1;
                continue;
            }
            k = o;
        } else if (t.class != Class::Ident && t.class != Class::Number) || (KEYWORDS.contains(&t.text.as_str()) && t.text != "this") {
            return None;
        }
        if k >= 2 && (toks[k - 1].text == "." || toks[k - 1].text == "->") {
            k -= 2;
            continue;
        }
        // A cast before it makes the cast part of the operand: left alone.
        if k > 0 && toks[k - 1].text == ")" {
            return None;
        }
        return Some(k);
    }
}

/// The operand starting at `from` (see [`operand_back`]): its last token.
pub fn operand_forward(toks: &[Tok], from: usize) -> Option<usize> {
    let t = toks.get(from)?;
    let mut k = if t.text == "(" {
        let c = close_of(toks, from)?;
        // `(type) x`: a cast.
        if toks.get(c + 1).is_some_and(|n| n.class == Class::Ident || n.class == Class::Number || n.text == "(") {
            return None;
        }
        c
    } else if (t.class == Class::Ident && (!KEYWORDS.contains(&t.text.as_str()) || t.text == "this")) || t.class == Class::Number {
        from
    } else {
        return None;
    };
    loop {
        match toks.get(k + 1).map(|n| n.text.as_str()) {
            Some("." | "->") if toks.get(k + 2).is_some_and(|n| n.class == Class::Ident) => k += 2,
            Some("(" | "[") => k = close_of(toks, k + 1)?,
            _ => return Some(k),
        }
    }
}

/// A token around an operand that leaves `op` binding only the two operands beside it.
fn bounds(t: Option<&Tok>, op: u8, left: bool) -> bool {
    let Some(t) = t else { return true };
    if let Some(p) = precedence(&t.text).filter(|_| t.class == Class::Punct) {
        return if left { p < op } else { p <= op };
    }
    if left { matches!(t.text.as_str(), "(" | "[" | "{" | ";" | "return") } else { matches!(t.text.as_str(), ")" | "]" | "}" | ";") }
}

pub fn said_of(toks: &[Tok], from: usize, to: usize) -> String {
    toks[from..=to].iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join(" ")
}

/// The inline function [`Kind::InlineHelper`] copies through. `void *` takes any type, in C too.
const COPY_NAME: &str = "CopyOver";
const COPY: &str = "static __inline void *CopyOver(void *to, const void *from, unsigned int size)\n{\n    memcpy(to, from, size);\n    return to;\n}\n\n";

/// Make the first inline helper before the function that returns nothing hand back its first
/// parameter, a pointer, as an `operator=` does.
fn helper_returning(toks: &mut Vec<Tok>, open: usize) -> Option<()> {
    let k = (0..open).find(|&k| {
        toks[k].text == "void" && toks[k + 1].class == Class::Ident && toks[k + 2].text == "(" && {
            let start = (0..k).rev().find(|&i| matches!(toks[i].text.as_str(), ";" | "}")).map_or(0, |i| i + 1);
            toks[start..k].iter().any(|t| matches!(t.text.as_str(), "inline" | "__inline" | "__forceinline" | "static"))
        }
    })?;
    // One with no parameters has nothing to hand back.
    let params = close_of(toks, k + 2).filter(|&c| c > k + 3)?;
    let body = params + 1;
    let end = close_of(toks, body).filter(|_| toks[body].text == "{" && body < open)?;
    let first = (k + 3..params).find(|&i| toks[i].text == ",").unwrap_or(params) - 1;
    let ty = &toks[k + 3..first];
    if toks[first].class != Class::Ident || ty.last().is_none_or(|t| t.text != "*") || ty.iter().any(|t| t.text == "const") {
        return None;
    }
    let (ty, name) = (join(ty, "").trim().to_string(), toks[first].text.clone());
    let (back, _) = lex(&format!(" return {name};"));
    toks.splice(end..end, back);
    toks[k].text = ty;
    Some(())
}

/// The assignments between two places in memory (`a->b = *c;`), each as its first token, its `=`
/// and its `;`: what may copy a structure. Which do isn't known here; one that copies a number
/// scores no better and isn't kept.
fn memory_copies(toks: &[Tok], open: usize, close: usize) -> Vec<(usize, usize, usize)> {
    let place = |from: usize, to: usize| {
        let t = &toks[from..to];
        t.iter().any(|t| matches!(t.text.as_str(), "->" | "." | "*"))
            && t.iter().enumerate().all(|(i, t)| match t.class {
                Class::Ident | Class::Number => !KEYWORDS.contains(&t.text.as_str()),
                // A `*` reads through a pointer only where nothing comes before it.
                Class::Punct => matches!(t.text.as_str(), "->" | "." | "[" | "]") || (t.text == "*" && i == 0),
                Class::Text => false,
            })
    };
    (open + 1..close)
        .filter(|&k| toks[k].text == "=")
        .filter_map(|k| {
            let from = (open..k).rev().find(|&i| matches!(toks[i].text.as_str(), ";" | "{" | "}"))? + 1;
            let end = (k..close).find(|&i| toks[i].text == ";")?;
            // What a call hands back is copied through the pointer it gives: `a->b = *f(x);`.
            let called = toks[k + 1].text == "*"
                && toks.get(k + 2).is_some_and(|t| t.class == Class::Ident)
                && toks.get(k + 3).is_some_and(|t| t.text == "(")
                && close_of(toks, k + 3) == Some(end - 1);
            (place(from, k) && (called || place(k + 1, end))).then_some((from, k, end))
        })
        .collect()
}

/// One rewrite of `code`'s definition of one of `names`, of `kind`: what it did and the new code.
/// One in [`INLINE_SHARE`] is of an inline function beside it instead.
pub fn rewrite(code: &str, names: &[String], kind: Kind, types: &Types, rng: &mut Rng) -> Option<(String, String)> {
    let (mut toks, tail) = lex(code);
    let (mut open, mut close) = body(&toks, names)?;
    let mut within = String::new();
    // A helper to copy through goes before a definition, which a class has no room for.
    if kind != Kind::InlineHelper
        && let Some(other) = an_inline(&toks, open, rng)
        && rng.below(INLINE_SHARE) == 0
    {
        within = format!("in {}: ", other.0);
        (open, close) = (other.1, other.2);
    }
    let said = match kind {
        // Tried from its own list, all at once ([`Locals`]).
        Kind::LocalsOrder => return None,
        Kind::Flow | Kind::KeptValue | Kind::Assignment | Kind::Comparison | Kind::Arithmetic => shapes::rewrite(&mut toks, (open, close), kind, types, rng)?,
        Kind::StatementOrder => {
            let mut blocks = Vec::new();
            runs(&toks, open, close, &mut blocks);
            let pairs: Vec<(Stmt, Stmt)> = blocks.iter().flat_map(|r| r.windows(2).map(|w| (w[0], w[1]))).collect();
            let candidates: Vec<&(Stmt, Stmt)> = pairs
                .iter()
                .filter(|(a, b)| {
                    if a.declares != b.declares {
                        return false;
                    }
                    let (ua, wa, ca, la) = effects(&toks, *a);
                    let (ub, wb, cb, lb) = effects(&toks, *b);
                    // A call may read or write anything, so it keeps its place.
                    !la && !lb && !ca && !cb && wa.is_disjoint(&ub) && wb.is_disjoint(&ua)
                })
                .collect();
            let (a, b) = **candidates.get(rng.below(candidates.len()))?;
            let first: Vec<Tok> = toks[a.from..=a.to].to_vec();
            let second: Vec<Tok> = toks[b.from..=b.to].to_vec();
            let said = format!("put `{}` before `{}`", said_of(&toks, b.from, b.to), said_of(&toks, a.from, a.to));
            let (ba, bb) = (first[0].before.clone(), second[0].before.clone());
            let mut swapped: Vec<Tok> = second;
            swapped[0].before = ba;
            let mut tail_part = toks[a.to + 1..b.from].to_vec();
            let mut moved = first;
            moved[0].before = bb;
            swapped.append(&mut tail_part);
            swapped.append(&mut moved);
            toks.splice(a.from..=b.to, swapped);
            said
        }
        Kind::OperandOrder => {
            let ops: Vec<usize> = (open + 1..close)
                .filter(|&k| {
                    toks[k].class == Class::Punct && matches!(toks[k].text.as_str(), "+" | "*" | "&" | "|" | "^" | "==" | "!=" | "<" | ">" | "<=" | ">=")
                })
                .collect();
            let mut order: Vec<usize> = ops;
            // From a random place, the first that can be swapped.
            let start = rng.below(order.len().max(1)).min(order.len());
            order.rotate_left(start);
            let (k, a0, b1) = order.into_iter().find_map(|k| {
                let p = precedence(&toks[k].text)?;
                let a0 = operand_back(&toks, k - 1)?;
                let b1 = operand_forward(&toks, k + 1)?;
                (bounds(a0.checked_sub(1).and_then(|i| toks.get(i)), p, true) && bounds(toks.get(b1 + 1), p, false)).then_some((k, a0, b1))
            })?;
            let flipped = match toks[k].text.as_str() {
                "<" => ">",
                ">" => "<",
                "<=" => ">=",
                ">=" => "<=",
                same => same,
            }
            .to_string();
            let said = format!("wrote `{}` as its operands swapped", said_of(&toks, a0, b1));
            let left: Vec<Tok> = toks[a0..k].to_vec();
            let right: Vec<Tok> = toks[k + 1..=b1].to_vec();
            let mut op = toks[k].clone();
            op.text = flipped;
            let mut new: Vec<Tok> = right;
            let lead = std::mem::take(&mut new[0].before);
            new[0].before = left[0].before.clone();
            op.before = toks[k].before.clone();
            new.push(op);
            let mut l = left;
            l[0].before = lead;
            new.append(&mut l);
            toks.splice(a0..=b1, new);
            said
        }
        Kind::Signedness | Kind::Type => {
            let decls = locals(&toks, open, close);
            let wanted: Vec<&Local> = decls
                .iter()
                .filter(|(_, ty, _)| {
                    let words: Vec<&str> = ty.iter().map(|&i| toks[i].text.as_str()).collect();
                    if kind == Kind::Signedness {
                        words.iter().any(|w| INTEGERS.contains(w) || *w == "unsigned")
                    } else {
                        words.iter().any(|w| TYPED.contains(w))
                    }
                })
                .collect();
            let (_, ty, names) = *wanted.get(rng.below(wanted.len()))?;
            let names: Vec<&str> = names.iter().map(|(n, _)| n.as_str()).collect();
            let words: Vec<String> = ty.iter().map(|&i| toks[i].text.clone()).collect();
            let was = words.join(" ");
            let mut now = words.clone();
            if kind == Kind::Signedness {
                match now.iter().position(|w| w == "unsigned") {
                    Some(u) if now.iter().any(|w| INTEGERS.contains(&w.as_str())) => {
                        now.remove(u);
                    }
                    Some(u) => now[u] = "int".into(),
                    None => {
                        let first = now.iter().position(|w| INTEGERS.contains(&w.as_str()))?;
                        now.insert(first, "unsigned".into());
                    }
                }
            } else if let Some(w) = now.iter_mut().find(|w| TYPED.contains(&w.as_str())) {
                *w = another_type(w, rng).into();
            }
            if kind == Kind::Signedness {
                if let Some(&u) = ty.iter().find(|&&i| toks[i].text == "unsigned") {
                    // `unsigned x` is `unsigned int x`: it becomes `int x`.
                    if ty.iter().any(|&i| INTEGERS.contains(&toks[i].text.as_str())) {
                        let before = toks[u].before.clone();
                        toks.remove(u);
                        if let Some(t) = toks.get_mut(u) {
                            t.before = before;
                        }
                    } else {
                        toks[u].text = "int".into();
                    }
                } else {
                    let &first = ty.iter().find(|&&i| INTEGERS.contains(&toks[i].text.as_str()))?;
                    let t = Tok { before: toks[first].before.clone(), text: "unsigned".into(), class: Class::Ident };
                    toks[first].before = " ".into();
                    toks.insert(first, t);
                }
            } else {
                let &at = ty.iter().find(|&&i| TYPED.contains(&toks[i].text.as_str()))?;
                let was = ty.iter().position(|&i| i == at)?;
                toks[at].text.clone_from(&now[was]);
            }
            format!("declared {} as `{}` instead of `{was}`", names.join(", "), now.join(" "))
        }
        Kind::Cast => {
            // Take one away: `(int)x` → `x`; or cast an integer local where it's read.
            let casts: Vec<(usize, usize)> = (open + 1..close)
                .filter(|&k| toks[k].text == "(")
                .filter_map(|k| {
                    let c = close_of(&toks, k)?;
                    let inner = &toks[k + 1..c];
                    let scalar = !inner.is_empty() && inner.iter().all(|t| SCALARS.contains(&t.text.as_str()) || t.text == "*");
                    (scalar && toks.get(c + 1).is_some_and(|n| n.class == Class::Ident || n.class == Class::Number || n.text == "(")).then_some((k, c))
                })
                .collect();
            let ints: BTreeSet<String> = locals(&toks, open, close)
                .into_iter()
                .filter(|(_, ty, _)| ty.iter().any(|&i| INTEGERS.contains(&toks[i].text.as_str())))
                .flat_map(|(_, _, n)| n.into_iter().filter(|(_, ptr)| !ptr).map(|(n, _)| n))
                .collect();
            let reads: Vec<usize> = (open + 1..close)
                .filter(|&k| {
                    ints.contains(&toks[k].text)
                        && !matches!(toks[k - 1].text.as_str(), "." | "->" | ")")
                        && !toks.get(k + 1).is_some_and(|n| matches!(n.text.as_str(), "=" | "(" | "[" | "++" | "--" | "+=" | "-=" | "," | ";"))
                        && precedence(&toks[k - 1].text).is_some_and(|p| p > 2)
                })
                .collect();
            if !casts.is_empty() && (reads.is_empty() || rng.below(2) == 0) {
                let (k, c) = casts[rng.below(casts.len())];
                let said = format!("took the cast `{}` away", said_of(&toks, k, c));
                let before = toks[k].before.clone();
                toks.drain(k..=c);
                toks[k].before = before;
                said
            } else {
                let &k = reads.get(rng.below(reads.len()))?;
                let ty = if rng.below(2) == 0 { "int" } else { "unsigned int" };
                let said = format!("cast `{}` to {ty} where it's read", toks[k].text);
                let before = std::mem::take(&mut toks[k].before);
                let mut cast = vec![Tok { before, text: "(".into(), class: Class::Punct }];
                for w in ty.split(' ') {
                    cast.push(Tok { before: if cast.len() > 1 { " ".into() } else { String::new() }, text: w.into(), class: Class::Ident });
                }
                cast.push(Tok { before: String::new(), text: ")".into(), class: Class::Punct });
                toks.splice(k..k, cast);
                said
            }
        }
        Kind::InlineHelper if rng.below(2) == 0 && helper_returning(&mut toks, open).is_some() => "made an inline helper return where it wrote to".to_string(),
        Kind::InlineHelper => {
            let calls: Vec<usize> =
                (open + 1..close).filter(|&k| toks[k].text == "memcpy" && toks[k].class == Class::Ident && toks[k + 1].text == "(").collect();
            let said = if calls.is_empty() {
                let copies = memory_copies(&toks, open, close);
                let &(from, eq, end) = copies.get(rng.below(copies.len()))?;
                let (to, of) = (join(&toks[from..eq], ""), join(&toks[eq + 1..end], ""));
                let (to, of) = (to.trim(), of.trim());
                let said = format!("copied `{of}` to `{to}` through an inline function that returns where it copied to");
                let (mut new, _) = lex(&format!("{COPY_NAME}(&{to}, &{of}, sizeof({to}));"));
                if let Some(f) = new.first_mut() {
                    f.before.clone_from(&toks[from].before);
                }
                toks.splice(from..=end, new);
                said
            } else {
                // An author's helper was used throughout, so all of them, or else one.
                let one = (rng.below(2) == 1).then(|| calls[rng.below(calls.len())]);
                for &k in calls.iter().filter(|&&k| one.is_none_or(|o| o == k)) {
                    toks[k].text = COPY_NAME.into();
                }
                format!(
                    "made {} through an inline function that returns where it copied to",
                    if one.is_some() { "one memcpy".to_string() } else { format!("its {} memcpy calls", calls.len()) }
                )
            };
            if !code.contains(COPY_NAME) {
                let mut depth = 0i32;
                let start = (0..open)
                    .rev()
                    .find(|&i| {
                        match toks[i].text.as_str() {
                            ")" => depth += 1,
                            "(" => depth -= 1,
                            _ => {}
                        }
                        depth == 0 && matches!(toks[i].text.as_str(), ";" | "}")
                    })
                    .map_or(0, |i| i + 1);
                let lead = &mut toks[start].before;
                if !lead.is_empty() && !lead.ends_with('\n') {
                    lead.push('\n');
                }
                if !code.contains("memcpy") {
                    lead.push_str("#include <string.h>\n");
                }
                lead.push_str(COPY);
            }
            said
        }
        Kind::Temporary => {
            let decls = locals(&toks, open, close);
            let mut blocks = Vec::new();
            runs(&toks, open, close, &mut blocks);
            let pairs: Vec<(Stmt, Stmt)> = blocks.iter().flat_map(|r| r.windows(2).map(|w| (w[0], w[1]))).collect();
            // Inline a temporary used once, in the very next statement: `T t = e; x = t;` → `x = (e);`.
            let inline: Vec<(Stmt, Stmt, String, usize)> = pairs
                .iter()
                .filter_map(|(a, b)| {
                    let (_, _, names) = decls.iter().find(|(s, _, _)| s.from == a.from)?;
                    let [(name, _)] = names.as_slice() else { return None };
                    let eq = (a.from..a.to).find(|&k| toks[k].text == "=")?;
                    let used: Vec<usize> = (open + 1..close).filter(|&k| toks[k].text == *name && toks[k].class == Class::Ident).collect();
                    // The declaration's own name, and one use in the next statement.
                    let [_, u] = used.as_slice() else { return None };
                    (*u > b.from && *u < b.to && eq > a.from).then_some((*a, *b, name.clone(), *u))
                })
                .collect();
            // Or give an assignment to a local its own temporary: `x = e;` → `{ T t = e; x = t; }`.
            // Not a pointer, whose type the declaration's words don't give.
            let typed: BTreeMap<String, String> = decls
                .iter()
                .flat_map(|(_, ty, names)| {
                    names.iter().filter(|(_, ptr)| !ptr).map(|(n, _)| (n.clone(), ty.iter().map(|&i| toks[i].text.as_str()).collect::<Vec<_>>().join(" ")))
                })
                .collect();
            let splits: Vec<(usize, usize, String)> = blocks
                .iter()
                .flatten()
                .filter(|s| !s.declares && toks[s.from].class == Class::Ident && toks.get(s.from + 1).is_some_and(|t| t.text == "=") && s.to > s.from + 3)
                .filter_map(|s| typed.get(&toks[s.from].text).map(|t| (s.from, s.to, t.clone())))
                .collect();
            if !inline.is_empty() && (splits.is_empty() || rng.below(2) == 0) {
                let (a, _, name, u) = inline[rng.below(inline.len())].clone();
                let eq = (a.from..a.to).find(|&k| toks[k].text == "=")?;
                let expr: Vec<Tok> = toks[eq + 1..a.to].to_vec();
                let said = format!("used `{}` in place of the temporary {name}", said_of(&toks, eq + 1, a.to - 1));
                let mut put = vec![Tok { before: toks[u].before.clone(), text: "(".into(), class: Class::Punct }];
                let mut e = expr;
                if let Some(f) = e.first_mut() {
                    f.before = String::new();
                }
                put.append(&mut e);
                put.push(Tok { before: String::new(), text: ")".into(), class: Class::Punct });
                toks.splice(u..=u, put);
                let next_before = toks.get(a.to + 1).map(|t| t.before.clone()).unwrap_or_default();
                let lead = toks[a.from].before.clone();
                toks.drain(a.from..=a.to);
                if let Some(t) = toks.get_mut(a.from) {
                    t.before = if next_before.trim().is_empty() { lead } else { next_before };
                }
                said
            } else {
                let (from, to, ty) = splits.get(rng.below(splits.len()))?.clone();
                let var = format!("t{}", rng.below(90) + 10);
                if toks.iter().any(|t| t.text == var) {
                    return None;
                }
                let target = toks[from].text.clone();
                let expr = join(&toks[from + 2..to], "");
                let text = format!("{{ {ty} {var} = {}; {target} = {var}; }}", expr.trim());
                let said = format!("put `{}` in a temporary first", said_of(&toks, from + 2, to - 1));
                let (new, _) = lex(&text);
                let mut new = new;
                if let Some(f) = new.first_mut() {
                    f.before = toks[from].before.clone();
                }
                toks.splice(from..=to, new);
                said
            }
        }
    };
    let out = join(&toks, &tail);
    (out != code).then_some((within + &said, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: &str = "struct S { int a; };\nint __fastcall F(struct S *s, int n)\n{\n    int i = n * 2;\n    unsigned k = 3;\n    float f = 1.0f;\n    s->a = n + 1;\n    k = k + (int)n;\n    return i + s->a;\n}\n";

    fn names() -> Vec<String> {
        vec!["F".to_string()]
    }

    /// Every kind of rewrite changes only the definition's body, and each changes it.
    #[test]
    fn each_rewrite_changes_only_the_body() {
        for kind in [Kind::StatementOrder, Kind::Temporary, Kind::Cast, Kind::Signedness, Kind::OperandOrder, Kind::Type] {
            let mut rng = Rng::new(7);
            let (said, out) =
                (0..50).find_map(|_| rewrite(F, &names(), kind, &Types::default(), &mut rng)).unwrap_or_else(|| panic!("no {} rewrite", kind.name()));
            assert_ne!(out, F, "{said}");
            // A type rewrite says the type it gives, so a second session reads what was tried.
            if matches!(kind, Kind::Type | Kind::Signedness) {
                let given = said.split('`').nth(1).unwrap_or_default();
                assert!(!given.is_empty() && out.contains(given) && said.contains("instead of"), "{said}");
            }
            assert!(out.starts_with("struct S { int a; };\nint __fastcall F(struct S *s, int n)\n{"), "{} changed the head:\n{out}", kind.name());
        }
    }

    /// A structure's copies go through one inline function, put before the definition and once;
    /// arithmetic and numbers' assignments to locals aren't copies.
    #[test]
    fn copies_go_through_an_inline_helper() {
        let mut rng = Rng::new(3);
        let mut go = |code: &str| rewrite(code, &names(), Kind::InlineHelper, &Types::default(), &mut rng);
        let code = "#include <string.h>\nstruct S { int a[3]; };\nstruct S *g(void);\nvoid F(struct S *s, struct S *t)\n{\n    memcpy(s, g(), 12);\n    memcpy(t, s, 12);\n}\n";
        let all = (1..50).find_map(|_| go(code).filter(|(said, _)| said.contains("its 2 memcpy"))).expect("all of them").1;
        assert!(all.contains("CopyOver(s, g(), 12);") && all.contains("CopyOver(t, s, 12);"), "{all}");
        assert!(all.find("struct S *g(void);") < all.find("*CopyOver(void") && all.find("*CopyOver(void") < all.find("void F("), "{all}");
        let code = "struct S { int a[3]; };\nstruct T { struct S x, y; };\nstruct S *g(int);\nvoid F(struct T *t, int n)\n{\n    n = n + 1;\n    t->x = *g(n);\n    if (n)\n        n = 2;\n    t->y = t->x;\n}\n";
        let (_, one) = go(code).expect("a copy");
        assert!(one.contains("#include <string.h>") && one.contains("n = n + 1;"), "{one}");
        // Then the other copy, the helper still there once.
        let (_, both) = go(&one).expect("the other");
        assert!(both.contains("CopyOver(&t->x, &*g(n), sizeof(t->x));") && both.contains("CopyOver(&t->y, &t->x, sizeof(t->y));"), "{both}");
        assert_eq!(both.matches("*CopyOver(void").count(), 1, "{both}");
        // One with nothing to return is left alone.
        let code = "static __inline void Log(void) { }\nstatic __inline void Tick() { }\nvoid F(struct S *s)\n{\n    Tick();\n}\n";
        assert!((0..50).all(|_| go(code).is_none()));
        // A helper of its own that returns nothing is made to.
        let code = "static __inline void Copy(struct S *d, const struct S *s) { *d = *s; }\nvoid F(struct S *s, struct S *t)\n{\n    Copy(s, t);\n}\n";
        let (_, now) = (1..50).find_map(|_| go(code)).expect("a returning helper");
        assert!(
            now.contains("struct S * Copy(struct S *d, const struct S *s) { *d = *s; return d; }")
                || now.contains("struct S * Copy(struct S *d, const struct S *s) { *d = *s; return d;}"),
            "{now}"
        );
        assert!(go("void F(int *p)\n{\n    int i = 1;\n    p[0] = i + 2;\n}\n").is_none());
    }

    /// A constructor's body is found past the members it starts with, which stay as they are.
    #[test]
    fn a_constructors_body_is_found_past_its_members() {
        let code = "class T { public: T(int a); int x; int y; };\nT::T(int a)\n\t: Base(a, (1 + 2)), x(0)\n{\n\tx = a;\n\ty = 2;\n}";
        let (said, now) =
            (1..200).find_map(|n| rewrite(code, &["T".to_string()], Kind::StatementOrder, &Types::default(), &mut Rng::new(n))).expect("a rewrite");
        assert!(now.contains(": Base(a, (1 + 2)), x(0)") && now.find("y = 2") < now.find("x = a"), "{said}: {now}");
    }

    /// The inline code a function uses is rewritten too, a class's constructors, destructor and
    /// operators and the functions it names, and never one it can't have in it.
    #[test]
    fn the_inline_code_beside_a_function_is_rewritten_too() {
        let code = "extern \"C\" { int z, y; }\nstruct D { int a, b; };\nclass Str : public D\n{\npublic:\n    D *p;\n    Str() : p(0) { a = 1; b = 2; }\n    ~Str() { a = 3; b = 4; }\n    Str &operator=(const Str &o) { a = o.a; b = o.b; return *this; }\n    void Used() const { z = 5; p->a = 6; }\n    void Unused() { a = 7; b = 8; }\n    void Declared(int);\n};\nstatic __inline void Help(D *d) { z = 9; y = 10; }\nvoid F(Str *s)\n{\n    s->Used();\n    Help(s->p);\n}\n";
        let said: BTreeSet<String> = (1..400)
            .filter_map(|n| rewrite(code, &names(), Kind::StatementOrder, &Types::default(), &mut Rng::new(n)))
            .map(|(said, out)| {
                assert!(out.contains("a = 7; b = 8;") && out.contains(": p(0) {"), "{out}");
                said.split(": put").next().unwrap_or_default().to_string()
            })
            .collect();
        assert_eq!(said.into_iter().collect::<Vec<_>>(), ["in Help", "in Str::Str", "in Str::Used", "in Str::operator=", "in Str::~Str"]);
    }

    /// Operands swap only where the operator binds them alone: `x - a + b` keeps its order.
    #[test]
    fn operands_swap_only_where_it_means_the_same() {
        let code = "int F(int x, int a, int b)\n{\n    return x - a + b;\n}\n";
        let mut rng = Rng::new(1);
        assert!((0..20).all(|_| rewrite(code, &names(), Kind::OperandOrder, &Types::default(), &mut rng).is_none()));
        // A cast's brackets are no operand of the `&` or `*` after them.
        let code = "int F(int *a)\n{\n    return f((void **) &a, (int *) *a);\n}\n";
        assert!((0..20).all(|_| rewrite(code, &names(), Kind::OperandOrder, &Types::default(), &mut rng).is_none()));
        let code = "int F(int a, int b)\n{\n    return a < b;\n}\n";
        let (_, out) = rewrite(code, &names(), Kind::OperandOrder, &Types::default(), &mut rng).expect("a swap");
        assert!(out.contains("return b > a;"), "{out}");
    }

    /// Statements swap only when neither uses what the other writes, and calls keep their place.
    #[test]
    fn statements_swap_only_when_independent() {
        let code = "void F(int *p)\n{\n    p[0] = 1;\n    p[1] = p[0];\n    g();\n    h();\n}\n";
        let mut rng = Rng::new(3);
        assert!((0..30).all(|_| rewrite(code, &names(), Kind::StatementOrder, &Types::default(), &mut rng).is_none()));
        let code = "void F(int *p, int *q)\n{\n    p[0] = 1;\n    q[0] = 2;\n}\n";
        let (_, out) = rewrite(code, &names(), Kind::StatementOrder, &Types::default(), &mut rng).expect("a swap");
        assert!(out.find("q[0] = 2;") < out.find("p[0] = 1;"), "{out}");
    }

    #[test]
    fn a_statement_is_moved_to_each_place_it_can_go() {
        let code = "int F(int *p)\n{\n    int a = 0;\n    int *q = p + 4;\n    int i = 9;\n    int b = 0;\n    int c = b;\n    g();\n    return a;\n}\n";
        let all = moves(code, &names());
        assert!(all.iter().any(|(_, c)| c.contains("int a = 0;\n    int b = 0;\n    int *q = p + 4;\n    int i = 9;\n    int c = b;")), "{all:?}");
        // Never past what it uses or what uses it, a call, or a return.
        for (_, c) in &all {
            assert!(c.find("int b = 0") < c.find("int c = b") && c.find("g();") < c.find("return a") && c.find("int a = 0") < c.find("g();"), "{c}");
        }
        assert!(moves("int F(int a)\n{\n    a = 1;\n    g(a);\n    a = 2;\n    return a;\n}\n", &names()).is_empty());
    }
}

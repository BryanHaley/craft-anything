//! Instruction matching's small model mode: the file work Craft Anything does for the model, so
//! the model only ever writes one function's C. FDNY's builder, on a small local model, spent an
//! evening on one function in a 2,800-line split file with 745 others still in assembly: it left
//! three copies of its struct and body there, sent edits for text it had never seen, and matched
//! nothing. Here the model answers with C and nothing else; this module
//!
//! - picks the next function ([`next_function`]) and gathers only what it needs ([`brief`]);
//! - takes an answer apart into the function's definition and the declarations it needs
//!   ([`parse_answer`]);
//! - splices the definition into the split's source file in place of the function's
//!   `INCLUDE_ASM` line, or of its earlier C, and keeps the declarations in a header of their own,
//!   `include/matched.h`, one of each by name ([`splice`]);
//! - records the function in hybrid.json ([`register`]);
//! - keeps the program's names: each function's and data's name, its declaration and where the
//!   name came from ([`name_table`]), so each session is told the names that link, and the C
//!   compiled is linked by the names its object really uses, C++'s mangled ones included
//!   ([`addresses_for`]); the model never writes hybrid.json's symbols;
//! - and learns the names and declarations each accepted answer brings ([`scrape`]), so the next
//!   function's session starts with them.

use super::hybrid::{Record, address_in_name, compiled_as_cpp, load_manifest, load_record, msvc_qualified, object_undefined, split_is_cpp};
use super::roadmap::{Row, State, calls_in_order, data_used, rows, split_file_of};
use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The declarations small model mode keeps, in the split's folder.
pub const HEADER: &str = "include/matched.h";
/// The line a split's source file includes it with, after context.h's.
const INCLUDE_LINE: &str = "#include \"../include/matched.h\"";
/// matched.h's guard.
const GUARD: &str = "CRAFT_MATCHED_H";
/// The most of the disassembly, and of the declarations, a brief quotes.
const ASM_BYTES: usize = 16 * 1024;
const DECLARATION_BYTES: usize = 8 * 1024;

/// What a top-level piece of C is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A function with its body.
    Definition,
    /// A type, a prototype, a variable.
    Declaration,
    /// A line of the preprocessor's.
    Directive,
    /// A split's `INCLUDE_ASM("…");` line for a function still in assembly.
    AsmStub,
}

/// One top-level piece of a C or C++ file: where it is (bytes, without the comments before it),
/// what it is, and its name (`struct TCamera`, `typedef geFloat`, `decl sub_422060`, the
/// function's name for a definition, the file for a stub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
    pub key: String,
    /// Inside an `extern "C" { … }` block.
    pub extern_c: bool,
}

fn skip_literal(b: &[u8], mut i: usize) -> usize {
    let quote = b[i];
    i += 1;
    while i < b.len() && b[i] != quote && b[i] != b'\n' {
        i += if b[i] == b'\\' { 2 } else { 1 };
    }
    i + 1
}

/// The top-level pieces of `text`, in order.
pub fn items(text: &str) -> Vec<Item> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut start, mut depth, mut parens, mut to_brace, mut open_extern) = (0usize, None::<usize>, 0i32, 0i32, false, 0usize);
    let push = |out: &mut Vec<Item>, s: usize, e: usize, braced: bool, open_extern: usize| {
        let piece = &text[s..e.min(text.len())];
        let (kind, key) = key_of(piece, braced);
        out.push(Item { start: s, end: e.min(text.len()), kind, key, extern_c: open_extern > 0 });
    };
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            i = text[i..].find('\n').map_or(b.len(), |n| i + n);
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i = text[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
            continue;
        }
        let Some(s) = start else {
            if c.is_ascii_whitespace() || c == b';' {
                i += 1;
                continue;
            }
            if c == b'#' {
                let mut e = i;
                loop {
                    e = text[e..].find('\n').map_or(b.len(), |n| e + n);
                    if e < b.len() && e > 0 && text[..e].trim_end_matches('\r').ends_with('\\') {
                        e += 1;
                        continue;
                    }
                    break;
                }
                let end = if text[..e].ends_with('\r') { e - 1 } else { e };
                push(&mut out, i, end, false, open_extern);
                i = e;
                continue;
            }
            if c == b'}' && open_extern > 0 {
                open_extern -= 1;
                i += 1;
                continue;
            }
            start = Some(i);
            (depth, parens, to_brace) = (0, 0, false);
            continue;
        };
        match c {
            b'"' | b'\'' => {
                i = skip_literal(b, i);
                continue;
            }
            b'(' => parens += 1,
            b')' => parens -= 1,
            b'{' => {
                if depth == 0 && parens == 0 {
                    let header = &text[s..i];
                    if header.split_whitespace().collect::<Vec<_>>() == ["extern", "\"C\""] {
                        open_extern += 1;
                        start = None;
                        i += 1;
                        continue;
                    }
                    to_brace = is_function_header(header) || first_word(header) == "namespace";
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 && to_brace {
                    push(&mut out, s, i + 1, true, open_extern);
                    start = None;
                }
            }
            b';' if depth <= 0 && parens <= 0 => {
                push(&mut out, s, i + 1, false, open_extern);
                start = None;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(s) = start {
        push(&mut out, s, text.len(), false, open_extern);
    }
    out
}

fn first_word(s: &str) -> &str {
    s.trim_start().split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default()
}

/// Whether the text before a `{` starts a function's body: a parameter list closes it (perhaps
/// followed by `const` and the like, or a constructor's initialisers), and it isn't a type, an
/// initialiser or a namespace.
fn is_function_header(header: &str) -> bool {
    let h = strip_comments(header);
    let h = h.trim();
    let word = first_word(h);
    // `struct T {` defines a type; `struct T *make(void) {` is a function returning a pointer to one.
    if ["typedef", "namespace"].contains(&word) || (["struct", "union", "enum", "class"].contains(&word) && !h.contains('(')) || assigns(h) {
        return false;
    }
    let Some(close) = h.rfind(')') else { return false };
    h[close + 1..].split_whitespace().all(|w| ["const", "noexcept", "override", "volatile"].contains(&w))
}

/// Whether `s` has an `=` outside parentheses (an initialiser, not a default argument).
fn assigns(s: &str) -> bool {
    let mut depth = 0i32;
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '=' if depth == 0 => return !s.contains("operator"),
            _ => {}
        }
    }
    false
}

/// `s` with everything inside braces left out.
fn without_bodies(s: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// The name a pointer declarator in parentheses gives (`(__cdecl *Handler)` gives `Handler`, and
/// so does `(Target::*Handler)`, a pointer to a class's function), when `s` has one right after
/// `open`.
fn pointer_name(s: &str, open: usize) -> Option<String> {
    let inner = &s[open + 1..];
    let star = inner.find('*')?;
    let close = inner.find(')')?;
    // A declarator is followed by its parameters or its size: `f(char *s)` is a parameter list.
    let follows = inner[close + 1..].trim_start();
    if star > close
        || !(follows.starts_with('(') || follows.starts_with('['))
        || !inner[..star].trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':' || c.is_whitespace())
    {
        return None;
    }
    // `(__cdecl **Handler)` and `(* const Handler)` are pointers too.
    let mut after = inner[star + 1..close].trim();
    while let Some(rest) = after.strip_prefix('*').or_else(|| after.strip_prefix("const ")).or_else(|| after.strip_prefix("volatile ")) {
        after = rest.trim_start();
    }
    let name: String = after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

fn strip_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        rest = rest[i + 2..].find("*/").map_or("", |j| &rest[i + 2 + j + 2..]);
    }
    for line in rest.split_inclusive('\n') {
        out.push_str(line.find("//").map_or(line, |i| &line[..i]));
    }
    out
}

/// The identifier (with any `::` qualification) that ends just before byte `at` of `s`.
fn name_before(s: &str, at: usize) -> String {
    let t = s[..at].trim_end();
    t.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '~')).next().unwrap_or_default().to_string()
}

/// The last identifier in `s`, after brackets and bodies are taken out.
fn last_identifier(s: &str) -> String {
    let mut flat = String::new();
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            _ if depth == 0 => flat.push(c),
            _ => {}
        }
    }
    let end = flat.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    name_before(end, end.len())
}

/// One `#pragma pack` line: push (with a packing or not), set (none is the default) or pop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pack {
    Push(Option<u32>),
    Set(Option<u32>),
    Pop,
}

/// The `#pragma pack` a directive is, in the forms Visual C++ and GCC both take: `pack(n)`,
/// `pack()`, `pack(push)`, `pack(push, n)` and `pack(pop)`. `None` for any other pragma, or a
/// pack form with an identifier or a packing that isn't 1, 2, 4, 8 or 16.
fn pragma_pack(directive: &str) -> Option<Pack> {
    let t = strip_comments(directive);
    let rest = t.trim().strip_prefix('#')?.trim_start().strip_prefix("pragma")?.trim_start().strip_prefix("pack")?.trim();
    let args = rest.strip_prefix('(')?.strip_suffix(')')?;
    let parts: Vec<&str> = args.split(',').map(str::trim).collect();
    let n = |s: &str| s.parse::<u32>().ok().filter(|n| [1, 2, 4, 8, 16].contains(n));
    match parts.as_slice() {
        [""] => Some(Pack::Set(None)),
        ["push"] => Some(Pack::Push(None)),
        ["pop"] => Some(Pack::Pop),
        ["push", k] => n(k).map(|k| Pack::Push(Some(k))),
        [k] => n(k).map(|k| Pack::Set(Some(k))),
        _ => None,
    }
}

/// `text` without its `__declspec(…)` and `__attribute__((…))`, whose brackets aren't a function's.
fn without_attributes(text: &str) -> String {
    let mut out = text.to_string();
    for word in ["__declspec", "__attribute__"] {
        while let Some(at) = out.find(word) {
            let after = at + word.len();
            let rest = &out[after..];
            let open = rest.len() - rest.trim_start().len();
            let mut depth = 0;
            let close = rest[open..].char_indices().find(|(_, c)| {
                depth += match c {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                depth <= 0
            });
            let end = close.filter(|(_, c)| *c == ')').map_or(after, |(i, _)| after + open + i + 1);
            out.replace_range(at..end, "");
        }
    }
    out
}

/// What a piece is and its name.
fn key_of(piece: &str, braced: bool) -> (Kind, String) {
    let text = without_attributes(&strip_comments(piece));
    let t = text.trim().trim_end_matches(';').trim();
    let t = t.strip_prefix("extern \"C\"").map_or(t, str::trim_start);
    if let Some(d) = t.strip_prefix('#') {
        let words: Vec<&str> = d.split_whitespace().collect();
        return match words.as_slice() {
            ["define", name, ..] => (Kind::Directive, format!("#define {}", name.split('(').next().unwrap_or(name))),
            _ => (Kind::Directive, format!("#{}", words.join(" "))),
        };
    }
    if let Some(rest) = t.strip_prefix(super::hybrid::SPLIT_ASM_MACRO) {
        return (Kind::AsmStub, rest.trim().trim_start_matches('(').trim_end_matches(')').trim().trim_matches('"').to_string());
    }
    let word = first_word(t);
    if braced {
        if word == "namespace" {
            return (Kind::Declaration, format!("namespace {}", first_word(&t[9..])));
        }
        let open = t.find('(').unwrap_or(t.len());
        return (Kind::Definition, name_before(t, open));
    }
    if word == "typedef" {
        let body = without_bodies(&t[7..]);
        // A pointer to a function: `typedef int (__cdecl *Handler)(int);`.
        if let Some(name) = body.find('(').and_then(|open| pointer_name(&body, open)) {
            return (Kind::Declaration, format!("typedef {name}"));
        }
        return (Kind::Declaration, format!("typedef {}", last_identifier(&body)));
    }
    let flat = without_bodies(t);
    if ["struct", "union", "enum", "class"].contains(&word) && !flat.contains('(') {
        let tag = first_word(&t[word.len()..]);
        let words = flat.split_whitespace().count();
        // `struct A { … } a;` declares a variable too: named by its tag, which is what's defined.
        if t.contains('{') {
            return (Kind::Declaration, format!("{word} {tag}"));
        }
        if words == 2 {
            return (Kind::Declaration, format!("fwd {word} {tag}"));
        }
    }
    let before_init = match flat.find('=') {
        Some(e) if assigns(&flat) => &flat[..e],
        _ => flat.as_str(),
    };
    if let Some(open) = before_init.find('(') {
        if let Some(name) = pointer_name(before_init, open) {
            return (Kind::Declaration, format!("decl {name}"));
        }
        let name = name_before(before_init, open);
        if !name.is_empty() {
            return (Kind::Declaration, format!("decl {}", name.rsplit("::").next().unwrap_or(&name)));
        }
    }
    (Kind::Declaration, format!("decl {}", last_identifier(before_init)))
}

/// Whether `definition` is a helper of the answer's own: a function written `inline` or `static`,
/// which the compiler puts into its callers, as the author's small functions were.
pub fn is_helper(definition: &str) -> bool {
    let head = strip_comments(definition.split('{').next().unwrap_or_default());
    let head = head.split('(').next().unwrap_or_default();
    identifiers(head).iter().any(|w| ["inline", "__inline", "__inline__", "__forceinline", "static"].contains(w))
}

/// One of the split's own files (`text`) with the functions other than those called `keep` declared
/// where they are defined, on as many lines: what the compiler sees of the program besides the one
/// it is compiled for. A split's file holds functions by address, not the files their authors had,
/// and a function defined above another tells the compiler which registers it leaves alone, or is
/// put in its place: FDNY's Create2DTHandle, CreateLightmapTHandle and Create3DTHandle matched
/// exactly until GetLog, of another file, was put into C above them. None for a file that isn't
/// the split's, whose functions its author did have together, or that includes ones beside it.
pub(super) fn by_itself(text: &str, keep: &[&str]) -> Option<String> {
    let mut quoted = text.lines().filter_map(|l| l.trim_start().strip_prefix("#include")).filter(|r| r.trim_start().starts_with('"'));
    if !text.contains(INCLUDE_LINE) || quoted.any(|r| !r.contains("\"../include/")) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    let found = items(text);
    // The types of the file's own with code in them, which are one function's helpers: those this
    // one uses keep all of theirs, and the others are only named, as an error in one would fail
    // every function of the file (760 of FDNY's, in one of 38,000 lines).
    let class = |k: &str| ["struct ", "class ", "union "].iter().find_map(|w| k.strip_prefix(w)).map(str::to_string);
    let with_code: BTreeMap<String, &str> = found
        .iter()
        .filter(|i| i.kind == Kind::Declaration)
        .filter_map(|i| Some((class(&i.key)?, &text[i.start..i.end])))
        .filter(|(n, t)| {
            t.split_once('{').is_some_and(|(_, b)| b.contains('{')) || found.iter().any(|d| d.kind == Kind::Definition && d.key.starts_with(&format!("{n}::")))
        })
        .collect();
    let own = |i: &Item| keep.contains(&i.key.rsplit("::").next().unwrap_or(&i.key));
    let mut todo: Vec<&str> = found
        .iter()
        .filter(|i| match i.kind {
            Kind::Definition => own(i) || is_helper(&text[i.start..i.end]) && !i.key.contains("::"),
            Kind::Declaration => class(&i.key).is_none_or(|n| !with_code.contains_key(&n)),
            _ => false,
        })
        .map(|i| &text[i.start..i.end])
        .collect();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    while let Some(t) = todo.pop() {
        for w in identifiers(t) {
            if let Some((n, code)) = with_code.get_key_value(w)
                && used.insert(n)
            {
                todo.push(code);
                todo.extend(found.iter().filter(|d| d.kind == Kind::Definition && d.key.starts_with(&format!("{n}::"))).map(|d| &text[d.start..d.end]));
            }
        }
    }
    for i in &found {
        let whole = &text[i.start..i.end];
        if i.kind == Kind::Declaration
            && let Some(n) = class(&i.key).filter(|n| with_code.contains_key(n) && !used.contains(n.as_str()))
            && i.start >= from
        {
            out.push_str(&text[from..i.start]);
            out.push_str(&format!("{} {n};", first_word(whole)));
            out.push_str(&"\n".repeat(whole.matches('\n').count()));
            from = i.end;
            continue;
        }
        let helper = i.key.split_once("::").is_some_and(|(c, _)| used.contains(c));
        if i.kind != Kind::Definition || own(i) || helper || is_helper(whole) && !i.key.contains("::") || i.start < from {
            continue;
        }
        out.push_str(&text[from..i.start]);
        // A class's own is declared in it.
        if !i.key.contains("::") {
            out.push_str(&prototype_of(whole));
        }
        out.push_str(&"\n".repeat(whole.matches('\n').count()));
        from = i.end;
    }
    out.push_str(&text[from..]);
    Some(out)
}

/// The names of the parameters a function's `head` (its definition up to the body) gives, and the
/// text between their parentheses; none where one has no name or they vary in number.
fn parameters(head: &str) -> Option<(Vec<String>, String)> {
    let head = strip_comments(head);
    let close = head.rfind(')')?;
    let mut depth = 0i32;
    let open = head[..=close].char_indices().rev().find(|(_, c)| {
        depth += match c {
            ')' => 1,
            '(' => -1,
            _ => 0,
        };
        depth == 0
    })?;
    let text = head[open.0 + 1..close].split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() || text == "void" {
        return Some((Vec::new(), "void".into()));
    }
    let (mut names, mut depth, mut from) = (Vec::new(), 0i32, 0usize);
    for (i, c) in text.char_indices().chain([(text.len(), ',')]) {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                let one = &text[from..i];
                from = (i + 1).min(text.len());
                // `int (*done)(void *)` is named where it is pointed to.
                let named = one.split_once("(*").and_then(|(_, r)| r.split_once(')')).map_or(one, |(n, _)| n);
                let words = identifiers(named.split('[').next().unwrap_or(named));
                if words.is_empty() || (named.len() == one.len() && words.len() < 2) {
                    return None;
                }
                names.push((*identifiers_in_order(named.split('[').next().unwrap_or(named)).last()?).to_string());
            }
            _ => {}
        }
    }
    Some((names, text))
}

/// The names in `text`, in order.
fn identifiers_in_order(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')).collect()
}

/// One of the split's own files (`text`) as it is compiled for its function called one of `own`:
/// without the others' bodies where it is `alone` ([`by_itself`]), and with those whose compiler
/// passed them arguments in registers it chose (itself where `is_static`, and `others`) `static`
/// and never put in their callers' place. A function alone decides which registers: one of ours
/// compiled the same with a caller that only passes its own parameters on as with its program's,
/// so where nothing else is sure to call it, it is given such a caller. None where that is the
/// file as it is.
pub(super) fn as_compiled(text: &str, own: &[&str], alone: bool, is_static: bool, others: &[&str]) -> Option<String> {
    if !text.contains(INCLUDE_LINE) {
        return None;
    }
    let keep: Vec<&str> = own.iter().chain(others).copied().collect();
    let shorter = if alone { by_itself(text, &keep) } else { None };
    let source = shorter.as_deref().unwrap_or(text);
    let (mut out, mut from, mut caller) = (String::with_capacity(source.len() + 256), 0, None);
    for i in items(source).into_iter().filter(|i| i.kind == Kind::Definition && !i.key.contains("::")) {
        let mine = is_static && own.contains(&i.key.as_str());
        if !mine && !others.contains(&i.key.as_str()) {
            continue;
        }
        let head = source[i.start..i.end].split('{').next().unwrap_or_default();
        // One without a caller has no code of its own.
        let Some((names, listed)) = parameters(head) else { continue };
        if mine {
            caller = Some(format!("\nvoid craft_calls_{}({listed}) {{ {}({}); }}\n", i.key, i.key, names.join(", ")));
        }
        out.push_str(&source[from..i.start]);
        out.push_str("__declspec(noinline) ");
        if !identifiers(head.split('(').next().unwrap_or_default()).contains("static") {
            out.push_str("static ");
        }
        from = i.start;
    }
    if from == 0 && caller.is_none() {
        return shorter;
    }
    out.push_str(&source[from..]);
    out.push_str(&caller.unwrap_or_default());
    Some(out)
}

/// Whether a type's text has a function with its body in it, which the compiler may put inline.
fn has_inline_bodies(text: &str) -> bool {
    let text = strip_comments(text);
    text.match_indices('{').skip(1).any(|(at, _)| {
        let before = text[..at].trim_end();
        before.strip_suffix("const").map_or(before, str::trim_end).ends_with(')')
    })
}

/// The pieces of `header` that `code` uses, by its words and theirs in turn, and has none of its
/// own of, in the header's order.
fn reached<'a>(header: &'a str, code: &str) -> Vec<(Item, &'a str)> {
    let word = |key: &str| key.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default().to_string();
    let own: BTreeSet<String> = items(code).iter().map(|i| word(&i.key)).collect();
    let mut all: Vec<(Item, &str, bool)> = items(header)
        .into_iter()
        .filter(|i| i.kind != Kind::Directive && !own.contains(&word(&i.key)))
        .map(|i| {
            let text = &header[i.start..i.end];
            (i, text, false)
        })
        .collect();
    let mut seen: BTreeSet<String> = identifiers(code).into_iter().map(str::to_string).collect();
    loop {
        let mut more = BTreeSet::new();
        for (i, text, used) in all.iter_mut().filter(|(_, _, used)| !used) {
            // A class's function defined after it comes with the class.
            let of = i.key.rsplit_once("::").map(|(c, _)| word(c));
            if seen.contains(&word(&i.key)) || of.is_some_and(|c| seen.contains(&c)) {
                *used = true;
                more.extend(identifiers(text).into_iter().map(str::to_string));
            }
        }
        if more.is_empty() {
            break;
        }
        seen.extend(more);
    }
    all.into_iter().filter(|(_, _, used)| *used).map(|(i, text, _)| (i, text)).collect()
}

/// `code` with the inline code of matched.h (`header`) that it uses and doesn't define before it:
/// the inline helpers, and the types with functions defined in them, theirs too. The compiler puts
/// them into the function, so they are as much its C as its own lines: most of FDNY's sub_424dc0
/// is its string class's.
pub fn with_inline(header: &str, code: &str) -> String {
    let mut out: String = reached(header, code)
        .into_iter()
        .filter(|(i, text)| if i.kind == Kind::Definition { is_helper(text) } else { type_named(&i.key).is_some() && has_inline_bodies(text) })
        .map(|(_, text)| format!("{text}\n\n"))
        .collect();
    out.push_str(code);
    out
}

/// `code` without the declarations that matched.h (`header`) has word for word: only what differs
/// is an answer's own.
pub fn without_given(header: &str, code: &str) -> String {
    let given: BTreeSet<&str> = items(header).iter().filter(|i| i.kind != Kind::Directive).map(|i| header[i.start..i.end].trim()).collect();
    let mut out = String::with_capacity(code.len());
    let mut at = 0;
    for i in items(code).iter().filter(|i| i.kind != Kind::Directive && given.contains(code[i.start..i.end].trim())) {
        out.push_str(&code[at..i.start]);
        at = i.end;
        while code[at..].starts_with(['\n', '\r']) {
            at += 1;
        }
    }
    out.push_str(&code[at..]);
    out
}

/// Whether `code` uses `name` as only an array or a pointer can be: cast as it is (`(int *)name`) or
/// indexed, and nowhere by a member of it or set as a whole.
fn used_as_array(code: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut array = false;
    for (at, _) in code.match_indices(name) {
        let (before, after) = (code[..at].trim_end(), code[at + name.len()..].trim_start());
        if code[..at].ends_with(part) || code[at + name.len()..].starts_with(part) {
            continue;
        }
        if after.starts_with('.') || (after.starts_with('=') && !after.starts_with("==") && !before.ends_with(')')) {
            return false;
        }
        array |= before.ends_with(')') || after.starts_with('[');
    }
    array
}

/// `code` with what it uses of matched.h as its brief showed it (`shown`) and neither it nor the
/// file it is put into (`given`) declares that way: a brief shows a function's best C in place, and
/// says its declarations are too, but an answer is built from the files without that C. FDNY's
/// model called the permuter's `CopyOver` and was told it was undeclared.
pub fn with_shown(shown: &str, given: &str, code: &str) -> String {
    let pieces = |text: &str| -> Vec<(String, String)> {
        items(text).iter().filter(|i| i.kind != Kind::Directive).map(|i| (kept_as(i, text), text[i.start..i.end].trim().to_string())).collect()
    };
    let word = |key: &str| key.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default().to_string();
    let (was, own) = (pieces(given), pieces(code));
    // A type by either of its words, and a name whatever it was declared as, is the answer's own. A
    // class's function isn't its class: a constructor goes by the class's name, and two answers of
    // FDNY's sub_430f00 that left the class out as shown had none.
    let named: BTreeSet<String> = own.iter().filter(|(k, _)| !k.contains("::")).map(|(k, _)| word(k)).collect();
    // One it writes, whatever it takes now, is its own: lent the version it was shown beside the new
    // one, 18 of 80 answers for FDNY's member functions were refused for defining it twice.
    let of_class = |key: &str| key.rsplit(' ').next().filter(|n| n.contains("::")).map(str::to_string);
    let written: BTreeSet<String> = own.iter().filter_map(|(k, _)| of_class(k)).collect();
    // By the address its name carries too, whatever class either was guessed to be of, or none.
    let at: BTreeSet<u64> = own.iter().filter_map(|(k, _)| address_in_name(&word(k))).collect();
    let is_own = |key: &str| {
        let word = word(key);
        named.contains(&word) || of_class(key).is_some_and(|n| written.contains(&n)) || address_in_name(&word).is_some_and(|a| at.contains(&a))
    };
    // An array of bytes in the decompiler's version is often a structure in matched.h, and the brief
    // shows both: which of them the answer means, its own use of it says. Lent the array whatever
    // it wrote, five answers of FDNY's that said `DAT_00501908.m_nLength = 0` didn't compile.
    let the_others = |(key, text): &(String, String)| {
        let array = key.starts_with("decl ") && text.contains('[') && !text.contains('(');
        array && was.iter().any(|(k, t)| k == key && !t.contains('[')) && !used_as_array(code, &word(key))
    };
    let new: Vec<(String, String)> = pieces(shown).into_iter().filter(|p| !was.contains(p) && !is_own(&p.0) && !the_others(p)).collect();
    let mut used = vec![false; new.len()];
    let mut look = vec![code.to_string()];
    while let Some(text) = look.pop() {
        let words = identifiers(&text);
        for (n, (key, piece)) in new.iter().enumerate() {
            if !used[n] && words.contains(word(key).as_str()) {
                used[n] = true;
                look.push(piece.clone());
            }
        }
    }
    let mut out: String = new.iter().zip(&used).filter(|(_, u)| **u).map(|((_, piece), _)| format!("{piece}\n\n")).collect();
    out.push_str(code);
    out
}

/// A piece of matched.h's or an answer's declarations by the name it is kept under: a helper goes
/// by its own, as its prototype would (`decl CopyVec`), so there is one of each. `text` is what
/// `i` is of. A class's functions of one name are told apart by the types they take: with one kept
/// of the three constructors FDNY's sub_470150 wrote, the build had no `CRefStr(const char *)`.
fn kept_as(i: &Item, text: &str) -> String {
    match i.kind {
        Kind::Definition if i.key.contains("::") => format!("inline {} {}", taken_types(&text[i.start..i.end]), i.key),
        Kind::Definition => format!("decl {}", i.key),
        _ => i.key.clone(),
    }
}

/// The types a definition's parameters have, without blanks or the parameters' names: `(constchar*,int)`.
fn taken_types(definition: &str) -> String {
    const TYPE_WORDS: &[&str] =
        &["const", "volatile", "struct", "class", "union", "enum", "unsigned", "signed", "void", "bool", "char", "short", "int", "long", "float", "double"];
    let text = strip_comments(definition);
    let Some(open) = text.find('(') else { return "()".into() };
    let mut depth = 0;
    let mut params = vec![String::new()];
    for c in text[open..].chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            break;
        }
        if c == ',' && depth == 1 {
            params.push(String::new());
        } else if let Some(p) = params.last_mut()
            && !(c == '(' && depth == 1)
        {
            p.push(c);
        }
    }
    let types = params.iter().map(|p| {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        // The last word is its name, unless it is the type itself.
        let end = p.rfind(word).map_or(0, |e| e + 1);
        let start = end - p[..end].rsplit(|c| !word(c)).next().map_or(0, str::len);
        let named = !TYPE_WORDS.contains(&&p[start..end]) && p[..start].contains(word);
        let kept = if named { format!("{}{}", &p[..start], &p[end..]) } else { p.clone() };
        kept.split_whitespace().collect::<String>()
    });
    format!("({})", types.collect::<Vec<_>>().join(","))
}

/// An answer taken apart: the function's definition and the declarations it brought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The definition, as written.
    pub definition: String,
    /// The function's name in it (the symbol hybrid.json gives it), without any class.
    pub symbol: String,
    /// Each declaration's name and text, in order.
    pub declarations: Vec<(String, String)>,
    /// Every name in the answer that carries an address (`sub_422060`, `DAT_004a1234`) or that a
    /// declaration gives one (`void Camera_Reset(struct TCamera *c); /* 0x43d300 */`), with it.
    pub addresses: BTreeMap<String, u64>,
    /// The names its declarations give addresses, with their declarations: the functions and data
    /// it renamed.
    pub renames: BTreeMap<String, (u64, String)>,
}

/// The decompiler's `source` in the split's names: a function or data it calls by its address
/// (`FUN_100058f0`, `DAT_1001f040`) goes by the name the split has for it, and data nothing
/// declares yet is declared as a whole number, which is what the decompiler takes unnamed data
/// for. Its own names of types (`types`) are written as the language's, unless matched.h declares
/// one, and its `code` (a function known only by its address: `(**(code **)(*p + 0x58))(p)`) is
/// declared. Without them hardly any of its source compiles, whatever its code is like.
pub fn in_split_names(folder: &Path, source: &str, language: &super::lookup::Language) -> String {
    let types = language.decompiled.unwrap_or_default();
    // Microsoft's of the time have no `long long`, and all of them have this.
    let msvc = load_record(folder).ok().flatten().is_some_and(|r| r.compiler.family == "msvc");
    let table = name_table(folder);
    let header = super::shared::text(folder);
    let declared: BTreeSet<String> = items(&header).into_iter().filter_map(|i| i.key.strip_prefix("decl ").map(str::to_string)).collect();
    let typed: BTreeSet<String> = items(&header).into_iter().filter_map(|i| i.key.strip_prefix("typedef ").map(str::to_string)).collect();
    let mut externs = String::new();
    let mut out = String::with_capacity(source.len());
    let mut said: BTreeSet<&str> = BTreeSet::new();
    let mut rest = source;
    while !rest.is_empty() {
        // A string's words are the program's own: a `byte` in a message isn't a type.
        if let Some(quoted) = quoted(rest) {
            out.push_str(&rest[..quoted]);
            rest = &rest[quoted..];
            continue;
        }
        let word = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
        if word == 0 {
            let c = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[..c]);
            rest = &rest[c..];
            continue;
        }
        // Ghidra puts a `_` before data it reads at another width than it is defined at.
        let name = rest[..word].strip_prefix('_').filter(|n| n.starts_with("DAT_")).unwrap_or(&rest[..word]);
        rest = &rest[word..];
        if name == "code" && !typed.contains(name) && rest.trim_start().starts_with('*') && said.insert(name) {
            externs.push_str(&format!("{}\n", language.decompiled_code));
        }
        let known = address_in_name(name).and_then(|a| table.get(&a)).filter(|n| n.from != NameFrom::Split && !n.name.starts_with(['_', '?', '@']));
        let ty = types.iter().find(|(n, _)| *n == name && !typed.contains(name)).map(|(_, t)| *t);
        match ty.filter(|t| msvc && known.is_none() && t.ends_with("long long")) {
            Some(t) => out.push_str(&t.replace("long long", "__int64")),
            // The program's own `new` is called by its operator's name: FDNY's sub_430f00 began with
            // `(Class_00435810*)new(916)`, which isn't C++.
            None if language.name == "C++" && known.is_some_and(|n| ["new", "delete"].contains(&n.name.as_str())) && rest.trim_start().starts_with('(') => {
                out.push_str("operator ");
                out.push_str(known.map_or(name, |n| n.name.as_str()));
            }
            None => out.push_str(known.map_or(ty.unwrap_or(name), |n| n.name.as_str())),
        }
        // The decompiler holds a pointer as a number, which C++ gives no `free`: three of FDNY's
        // first versions stopped on it. A call, not its declaration, which has a type before it.
        if language.name == "C++"
            && let Some(before) = out.strip_suffix("free")
            && before.trim_end().ends_with([';', '{', '}', ')', ':'])
            && rest.starts_with('(')
            && !rest.starts_with("((void")
        {
            out.push_str("((void *)");
            rest = &rest[1..];
        }
        let unnamed = ["DAT_", "UNK_", "PTR_"].iter().any(|p| name.starts_with(p)) || name.contains("Ram");
        let data = (unnamed || known.is_some_and(|n| n.kind == NameKind::Data)) && address_in_name(name).is_some();
        let ty = || if name.starts_with("PTR_") || through_pointer(source, name) { "int *" } else { "int " };
        if data && said.insert(name) {
            match known {
                Some(n) if declared.contains(&n.name) => {}
                Some(n) => match &n.declaration {
                    Some(d) => externs.push_str(&format!("{}\n", d.trim())),
                    None => externs.push_str(&format!("extern {}{};\n", ty(), n.name)),
                },
                None if declared.contains(name) => {}
                None => externs.push_str(&format!("extern {}{name};\n", ty())),
            }
        }
    }
    let headers = (language.name == "C").then(|| super::headers::headers_of(folder, load_record(folder).ok().flatten().as_ref(), std::iter::empty()));
    if let Some(h) = headers {
        out = tagged(&out, |name| h.members_of(name).is_some());
    }
    // The compiler declares those operators itself, and the decompiler's guess at one doesn't compile.
    if let Ok(guess) = regex::Regex::new(r"(?m)^[ \t]*[A-Za-z_][\w \t*]*[ \t*]operator (?:new|delete)\([^()]*\);[ \t]*$") {
        out = guess
            .replace_all(&out, |c: &regex::Captures<'_>| if c[0].trim_start().starts_with("return") { c[0].to_string() } else { String::new() })
            .into_owned();
    }
    format!("{externs}{out}")
}

/// `source` with `struct` before each of the system's structures it names by tag alone, as C needs:
/// Ghidra writes `_SYSTEMTIME local_10;`. `is_structure` knows them.
fn tagged(source: &str, is_structure: impl Fn(&str) -> bool) -> String {
    let Ok(re) = regex::Regex::new(r"(struct\s+|union\s+)?\b(_[A-Z][A-Z0-9_]{2,})\b") else { return source.to_string() };
    let known: BTreeSet<&str> = re.captures_iter(source).filter_map(|c| c.get(2)).map(|m| m.as_str()).collect();
    let known: BTreeSet<&str> = known.into_iter().filter(|n| is_structure(n)).collect();
    re.replace_all(source, |c: &regex::Captures<'_>| if known.contains(&c[2]) && c.get(1).is_none() { format!("struct {}", &c[2]) } else { c[0].to_string() })
        .into_owned()
}

/// The library functions the split at `folder` builds from C that doesn't match: taken for the
/// program's own before, when the original's code is what should run.
pub fn library_in_c(folder: &Path) -> Vec<u64> {
    let Ok(Some(record)) = load_record(folder) else { return Vec::new() };
    let library = super::library_entries(folder);
    let scores = super::roadmap::read_scores(folder);
    let matches = |e: u64| scores.get(&format!("{e:#x}")).is_some_and(|s| s.matches());
    record.functions.iter().filter(|f| f.from == "c" && library.contains(&f.entry) && !matches(f.entry)).map(|f| f.entry).collect()
}

/// Of the functions at `entries`, those that call another library: through an import, or through an
/// object's table that the system's headers name.
pub fn call_other_libraries(folder: &Path, entries: &[u64]) -> BTreeSet<u64> {
    let (Ok(manifest), false) = (load_manifest(folder), entries.is_empty()) else { return BTreeSet::new() };
    let slots = super::hybrid::imports_of(folder);
    let record = load_record(folder).ok().flatten();
    let headers = super::headers::headers_of(folder, record.as_ref(), slots.values().filter_map(|(_, l)| l.as_deref()));
    let calls = |file: &str| {
        let asm = std::fs::read_to_string(folder.join(file)).unwrap_or_default();
        let imports = data_used(&asm).iter().any(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).is_ok_and(|a| slots.contains_key(&a)));
        imports || !headers.table_calls(&asm).is_empty()
    };
    manifest.functions.iter().filter(|f| entries.contains(&f.entry) && calls(&f.file)).map(|f| f.entry).collect()
}

/// What puts /GS's check in a function, as Visual C++ .NET 2002 was seen to: `char a[4]`, `short
/// a[2]`, `int a[8]` and `_alloca` got none, `char a[5]`, `short a[3]` and a structure with
/// `char name[8]` did.
const CHECKED_FOR: &str = "It does so only in a function with a local array of more than 4 bytes whose elements are 1 or 2 bytes wide (a buffer of char or of wide characters), by itself or in a structure (later versions than Visual C++ .NET 2003 do for some others too)";

/// Whether `asm` names the place `at`, as a function or as data.
fn names_place(asm: &str, at: u64) -> bool {
    let (code, data) = (format!("L_{at:x}"), format!("A_{at:x}"));
    asm.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| w == code || w == data)
}

/// What a function whose instructions check the stack `cookie` is told of that; none for others.
fn stack_check(asm: &str, (cookie, check): (u64, u64)) -> Option<String> {
    names_place(asm, check).then(|| format!(
        "It checks its stack on the way out: under /GS the compiler itself puts in the read of A_{cookie:x} at the start and the call or jump to L_{check:x} before each return, so neither is in the source: don't declare or use them. {CHECKED_FOR}. So its source has such a local, and an answer without one comes out with neither."
    ))
}

/// Of the functions at `entries`, those that check their stack.
pub fn check_their_stack(folder: &Path, entries: &[u64]) -> BTreeSet<u64> {
    let (Ok(manifest), false) = (load_manifest(folder), entries.is_empty()) else { return BTreeSet::new() };
    let Some((_, check)) = super::hybrid::cookie_check(folder) else { return BTreeSet::new() };
    let checks = |file: &str| std::fs::read_to_string(folder.join(file)).is_ok_and(|asm| names_place(&asm, check));
    manifest.functions.iter().filter(|f| entries.contains(&f.entry) && checks(&f.file)).map(|f| f.entry).collect()
}

/// The functions `asm` (x86, as the split writes it) calls with differing numbers of arguments, and
/// the fewest: what is taken off the stack right after a call is the most it was given, and what is
/// pushed since the call before it the least. One given at most one here and at least two there
/// takes a variable number, whatever an earlier answer declared.
pub fn variable_arguments(asm: &str) -> BTreeMap<u64, usize> {
    let mut bounds: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    let mut pushed = 0usize;
    let mut last: Option<u64> = None;
    for line in asm.lines() {
        let code = line.split_once("*/").map_or(line, |(_, c)| c).split("/*").next().unwrap_or_default().trim();
        let (word, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        let rest = rest.trim();
        if code.is_empty() || code.ends_with(':') || code.starts_with(".globl") {
            continue;
        }
        let called = last.take();
        match word {
            "push" | "pushl" => pushed += 1,
            "call" | "calll" => {
                if let Some(at) = rest.strip_prefix("L_").and_then(|h| u64::from_str_radix(h, 16).ok()) {
                    let (_, least) = bounds.entry(at).or_insert((usize::MAX, 0));
                    *least = (*least).max(pushed);
                    last = Some(at);
                }
                pushed = 0;
            }
            "add" | "addl" => {
                let off = rest.strip_suffix(",%esp").and_then(|n| n.strip_prefix('$'));
                let off = off.and_then(|n| n.strip_prefix("0x").map_or_else(|| n.parse().ok(), |h| usize::from_str_radix(h, 16).ok()));
                if let (Some(at), Some(off)) = (called, off)
                    && let Some((most, _)) = bounds.get_mut(&at)
                {
                    *most = (*most).min(off / 4);
                }
            }
            _ => {}
        }
    }
    bounds.into_iter().filter(|(_, (most, least))| (1..*least).contains(most)).map(|(at, (most, _))| (at, most)).collect()
}

/// `prototype` with its first `fixed` parameters and `...` after them, when it says otherwise.
fn with_variable_arguments(prototype: &str, fixed: usize) -> Option<String> {
    let (head, rest) = prototype.split_once('(')?;
    let (inside, after) = rest.rsplit_once(')')?;
    // One that takes or gives a pointer to a function is left alone, and so is an operator: with
    // `operator new(unsigned int, ...)` beside the compiler's own, every `new` was ambiguous, and
    // nothing FDNY's sub_44b270 had for an answer compiled.
    if inside.contains(['(', ')', '.']) || head.contains('(') || identifiers(head).contains("operator") {
        return None;
    }
    let given: Vec<&str> = inside.split(',').map(str::trim).filter(|p| !p.is_empty() && *p != "void").collect();
    (given.len() >= fixed).then(|| format!("{head}({}, ...){after}", given[..fixed].join(", ")))
}

/// Declare anew, in an answer that doesn't, each function the original calls with differing numbers
/// of arguments that matched.h gives a fixed one: LogLastError, declared with two by an answer that
/// didn't match, cost FDNY's builder an answer in each of four sessions.
pub fn declare_variable(folder: &Path, asm_file: &str, answer: &mut Answer) {
    let asm = std::fs::read_to_string(folder.join(asm_file)).unwrap_or_default();
    let varied = variable_arguments(&asm);
    if varied.is_empty() {
        return;
    }
    let table = name_table(folder);
    let header = super::shared::text(folder);
    let declared = items(&header);
    for (at, fixed) in varied {
        let key = format!("decl {}", table.get(&at).map_or_else(|| format!("sub_{at:x}"), |n| n.name.clone()));
        if answer.declarations.iter().any(|(k, _)| *k == key) {
            continue;
        }
        let now = declared.iter().find(|i| i.kind == Kind::Declaration && i.key == key).map(|i| header[i.start..i.end].trim());
        if let Some(text) = now.and_then(|d| with_variable_arguments(d, fixed)) {
            answer.declarations.push((key, text));
        }
    }
}

/// The address a name made of nothing else has: `_10002040`, or `__imp__10002040`.
fn bare_address(name: &str) -> Option<u64> {
    let hex = name.strip_prefix("__imp_").unwrap_or(name).strip_prefix('_')?.trim_start_matches('_');
    (hex.len() == 8 && hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| u64::from_str_radix(hex, 16).ok()).flatten()
}

/// Call the program's functions by their names where an answer calls them by address alone: FDNY's
/// builder called LogLastError `_10002040`, then `__imp__10002040`, and neither linked. Its own
/// declarations of those go, as they are of a pointer there and not of the function.
pub fn call_by_name(folder: &Path, answer: &mut Answer) {
    declare_functions(folder, answer);
    let bare: Vec<(String, u64)> = identifiers(&answer.definition).into_iter().filter_map(|w| Some((w.to_string(), bare_address(w)?))).collect();
    if bare.is_empty() {
        return;
    }
    let table = name_table(folder);
    let header = super::shared::text(folder);
    let declared: BTreeSet<String> = items(&header).into_iter().map(|i| i.key).collect();
    for (word, at) in bare {
        let Some(known) = table.get(&at).filter(|n| n.kind == NameKind::Function) else { continue };
        answer.definition = with_word(&answer.definition, &word, &known.name);
        let key = format!("decl {word}");
        answer.declarations.retain(|(k, _)| *k != key);
        answer.addresses.remove(&word);
        answer.addresses.insert(known.name.clone(), at);
        let key = format!("decl {}", known.name);
        if !declared.contains(&key) && !answer.declarations.iter().any(|(k, _)| *k == key) {
            let text = known.declaration.clone().unwrap_or_else(|| format!("int {}();", known.name));
            answer.declarations.push((key, text));
        }
    }
}

/// Declare as functions those of the program an answer gives to another by address
/// (`DirectDrawEnumerateA(FUN_10003e60, 0)`): undeclared, C takes such a name only where it is
/// called, and declared as a variable, what is passed is what lies at the function. FDNY's answers
/// and the decompiler's drafts did both.
fn declare_functions(folder: &Path, answer: &mut Answer) {
    let at = |w: &str| w.strip_prefix("L_").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| address_in_name(w).filter(|_| !w.starts_with(['D', 'A'])));
    let named: Vec<(String, u64)> =
        identifiers(&answer.definition).into_iter().filter(|w| *w != answer.symbol).filter_map(|w| Some((w.to_string(), at(w)?))).collect();
    if named.is_empty() {
        return;
    }
    let Ok(manifest) = load_manifest(folder) else { return };
    let header = super::shared::text(folder);
    let declared = items(&header);
    for (name, at) in named {
        let Some(function) = manifest.functions.iter().find(|f| f.entry == at) else { continue };
        let Ok(called) = regex::Regex::new(&format!(r"\b{name}\s*\(")) else { continue };
        let Ok(any) = regex::Regex::new(&format!(r"\b{name}\b")) else { continue };
        let Ok(pointer) = regex::Regex::new(&format!(r"\*\s*(?:const\s+)?{name}\s*\)")) else { continue };
        let passed = any.find_iter(&answer.definition).count() > called.find_iter(&answer.definition).count();
        let key = format!("decl {name}");
        let given = answer.declarations.iter().find(|(k, _)| *k == key).map(|(_, t)| t.as_str());
        let now = given.or_else(|| declared.iter().find(|i| i.key == key).map(|i| &header[i.start..i.end]));
        if !passed || now.is_some_and(|t| !pointer.is_match(t)) {
            continue;
        }
        let convention = super::hybrid::calling_convention_of(&folder.join(&function.file));
        let convention = convention.as_deref().and_then(|c| c.split([':', ' ']).next()).filter(|c| c.starts_with("__")).unwrap_or("__cdecl").to_string();
        answer.declarations.retain(|(k, _)| *k != key);
        answer.declarations.push((key, format!("int {convention} {name}();")));
        answer.renames.remove(&name);
        answer.addresses.insert(name, at);
    }
}

/// `code` with a declaration of each object it calls methods on (`DAT_100307c4->lpVtbl`) and
/// doesn't declare, whose type the original's calls settle: matched.h has an earlier answer's
/// guess at it, which FDNY's answers were failed for twice in one session, having been told only
/// that `lpVtbl` isn't a member of that. Part of the answer, so where another function needs the
/// guess, this one has a copy of its own. None when there is nothing to add.
///
/// And one, as bytes, of what it casts where it stands (`(int *)DAT_00501908`), as the decompiler's
/// version does, and matched.h has as a structure, which has no such cast: nine of FDNY's answers.
pub fn with_settled(folder: &Path, next: &Next, code: &str) -> Option<String> {
    let objects = with_objects(folder, next, code);
    let header = super::shared::text(folder);
    with_bytes(&header, objects.as_deref().unwrap_or(code)).or(objects)
}

fn with_bytes(header: &str, code: &str) -> Option<String> {
    let own: BTreeSet<String> = items(code).into_iter().map(|i| i.key).collect();
    let added: String = items(header)
        .iter()
        .filter_map(|i| Some((i.key.strip_prefix("decl ").filter(|_| !own.contains(&i.key))?, strip_comments(&header[i.start..i.end]))))
        .filter(|(name, text)| name.starts_with("DAT_") && is_structure_variable(text) && used_as_array(code, name))
        .map(|(name, _)| format!("extern char {name}[];\n"))
        .collect();
    (!added.is_empty()).then(|| added + code)
}

/// Whether `declaration` is of a variable that is a structure itself (`extern CStr DAT_00501908;`),
/// not a number, a pointer or an array.
fn is_structure_variable(declaration: &str) -> bool {
    const PLAIN: &[&str] = &["char", "short", "int", "long", "float", "double", "bool", "unsigned", "signed", "void", "__int64"];
    let d = declaration.trim();
    d.starts_with("extern ") && !d.contains(['*', '[', '(', '&', '=']) && !identifiers(d).iter().any(|w| PLAIN.contains(w))
}

fn with_objects(folder: &Path, next: &Next, code: &str) -> Option<String> {
    if !code.contains("->lpVtbl") {
        return None;
    }
    let asm = std::fs::read_to_string(folder.join(&next.asm_file)).ok()?;
    let record = load_record(folder).ok().flatten();
    let slots = super::hybrid::imports_of(folder);
    let objects = super::headers::headers_of(folder, record.as_ref(), slots.values().filter_map(|(_, l)| l.as_deref())).objects(&asm);
    let table = name_table(folder);
    let mut settled = Vec::new();
    for (at, interface) in objects {
        settled.extend(table.get(&at).filter(|n| n.from != NameFrom::Split).map(|n| (n.name.clone(), interface.clone())));
        settled.extend(["DAT_", "A_"].map(|p| (format!("{p}{at:08x}"), interface.clone())));
    }
    settle(code, &settled)
}

/// [`with_settled`], from the names of the settled objects and their interfaces.
fn settle(code: &str, settled: &[(String, String)]) -> Option<String> {
    let declared: BTreeSet<String> = items(code).into_iter().map(|i| i.key).collect();
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut added = BTreeMap::new();
    for (name, interface) in settled {
        let used = code.match_indices(&format!("{name}->lpVtbl")).any(|(at, _)| !code[..at].ends_with(part));
        if used && !declared.contains(&format!("decl {name}")) {
            added.insert(name, format!("extern {interface} *{name};\n"));
        }
    }
    if added.is_empty() {
        return None;
    }
    // After the answer's own #include lines, which can be what defines the interface.
    let at = code.rfind("\n#include").map(|i| i + 1).or_else(|| code.starts_with("#include").then_some(0));
    let at = at.map_or(0, |i| code[i..].find('\n').map_or(code.len(), |e| i + e + 1));
    Some(format!("{}{}{}", &code[..at], added.into_values().collect::<String>(), &code[at..]))
}

/// `code` with the word `from` as `to`, except in comments and strings.
fn with_word(code: &str, from: &str, to: &str) -> String {
    const MARK: &str = "@renamed@";
    renamed(code, &BTreeSet::from([from.to_string()]), MARK).replace(&format!("{from}{MARK}"), to)
}

/// Put an answer's declarations that come after a statement at the start of a block of their own,
/// where its compiler takes them nowhere else (Microsoft's, of C): it means the same. FDNY's
/// builder, told the rule in the brief and with each error, still lost three answers to it.
pub fn declarations_first(folder: &Path, next: &Next, answer: &mut Answer) {
    if only_at_the_start(folder, next) {
        put_first(answer);
    }
}

/// Whether the compiler of `next`'s file takes declarations only at the start of a block.
pub(super) fn only_at_the_start(folder: &Path, next: &Next) -> bool {
    let source = next.source.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    let msvc = load_record(folder).ok().flatten().is_some_and(|r| r.compiler.family == "msvc");
    msvc && !compiled_as_cpp(&source, split_is_cpp(folder))
}

/// [`declarations_first`], for a compiler known to need it.
pub(super) fn put_first(answer: &mut Answer) {
    answer.definition = in_blocks(&before_loops(&answer.definition));
}

/// `code` with a variable a `for` declares (`for (int i = 0;`) declared before the loop: C had no
/// such thing until 1999. One in the place of a single statement (`if (x) for (int i`) is left.
fn before_loops(code: &str) -> String {
    let Ok(re) = regex::Regex::new(r"\bfor\s*\(\s*((?:(?:const|unsigned|signed|struct|long|short)\s+)*[A-Za-z_]\w*[\s*]+)([A-Za-z_]\w*)\s*=([^;]*);") else {
        return code.to_string();
    };
    let mut out = String::with_capacity(code.len() + 32);
    let mut from = 0;
    for c in re.captures_iter(code) {
        let (Some(whole), ty, name, first) = (c.get(0), &c[1], &c[2], &c[3]) else { continue };
        let own_place = code[..whole.start()].trim_end().ends_with([';', '{', '}', ':', '/']);
        let mut depth = 0;
        let several = first.chars().any(|ch| {
            depth += i32::from(ch == '(') - i32::from(ch == ')');
            ch == ',' && depth == 0
        });
        if own_place && !several {
            out.push_str(&code[from..whole.start()]);
            out.push_str(&format!("{}{name}; for ({name} ={first};", ty.split_whitespace().collect::<Vec<_>>().join(" ") + " "));
            from = whole.end();
        }
    }
    out.push_str(&code[from..]);
    out
}

/// Whether a statement's text, up to its `;`, declares something: a type's words, then a name.
fn is_declaration(statement: &str) -> bool {
    const NEVER: [&str; 13] = ["return", "goto", "else", "case", "default", "break", "continue", "if", "for", "while", "do", "switch", "sizeof"];
    let first = statement.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default();
    static SHAPE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        // `T name`, `T *name`, `T (*name)(`, each with more words before; or a type defined there.
        regex::Regex::new(
            r"^[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*?(?:\s+|\s*\*[\s*]*)[A-Za-z_]\w*\s*(?:\[|=[^=]|;|,)|^[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*[\s*]*\(\s*(?:\w+\s+)?\*+\s*\w+\s*\)\s*\(|^(?:struct|union|enum)\b[\s\w]*\{",
        )
        .ok()
    });
    !NEVER.contains(&first) && SHAPE.as_ref().is_some_and(|r| r.is_match(statement))
}

/// [`declarations_first`], of one definition.
fn in_blocks(code: &str) -> String {
    // What the preprocessor takes out isn't known here, and assembly has no statements.
    if code.lines().any(|l| l.trim_start().starts_with('#')) || code.contains("asm") {
        return code.to_string();
    }
    let b = code.as_bytes();
    // Past blanks and comments.
    let skip = |mut at: usize| {
        loop {
            while at < b.len() && b[at].is_ascii_whitespace() {
                at += 1;
            }
            let rest = &code[at..];
            at = if rest.starts_with("/*") {
                rest.find("*/").map_or(b.len(), |e| at + e + 2)
            } else if rest.starts_with("//") {
                rest.find('\n').map_or(b.len(), |e| at + e)
            } else {
                return at;
            };
        }
    };
    // Each open block: whether a statement was seen in it, and the blocks opened in it here.
    let mut open: Vec<(bool, usize)> = Vec::new();
    let mut out = String::with_capacity(code.len() + 16);
    let (mut from, mut at) = (0, code.find('{').unwrap_or(b.len()));
    while at < b.len() {
        match b[at] {
            b'{' => {
                if let Some(o) = open.last_mut() {
                    o.0 = true;
                }
                open.push((false, 0));
                at += 1;
            }
            b'}' => {
                let Some((_, opened)) = open.pop() else { break };
                out.push_str(&code[from..at]);
                out.push_str(&"}".repeat(opened));
                from = at;
                at += 1;
            }
            _ => {
                // To the statement's end, or the block it opens; a declaration's own braces are its.
                let start = at;
                let (mut parens, mut braces) = (0i32, 0i32);
                let declares = is_declaration(&code[start..]);
                while at < b.len() {
                    match b[at] {
                        b'"' | b'\'' => {
                            at = skip_literal(b, at).clamp(at + 1, b.len());
                            continue;
                        }
                        b'/' if code[at..].starts_with("/*") || code[at..].starts_with("//") => {
                            at = skip(at);
                            continue;
                        }
                        b'(' | b'[' => parens += 1,
                        b')' | b']' => parens -= 1,
                        b'{' if declares => braces += 1,
                        b'}' if declares && braces > 0 => braces -= 1,
                        b'{' | b'}' if parens == 0 => break,
                        b';' if parens == 0 && braces == 0 => {
                            at += 1;
                            break;
                        }
                        _ => {}
                    }
                    at += 1;
                }
                if let Some(o) = open.last_mut() {
                    if declares && o.0 {
                        out.push_str(&code[from..start]);
                        out.push_str("{ ");
                        from = start;
                        *o = (false, o.1 + 1);
                    } else if !declares {
                        o.0 = true;
                    }
                }
            }
        }
        at = skip(at);
    }
    // Braces that don't pair up are the compiler's to say.
    if !open.is_empty() {
        return code.to_string();
    }
    out.push_str(&code[from..]);
    out
}

/// `code` with an array named at one of its fields named at its start, when by `difference` (its
/// build's first) that is all that is wrong: FDNY's THandle_CheckCache stood at 61 of 62 on
/// `A_10124330`, with `A_10124320` declared as the array it is, and three more answers told where
/// it starts kept the name.
pub fn with_array_start(folder: &Path, difference: &Value, code: &str) -> Option<String> {
    let lines = |k: &str| -> Vec<String> { difference[k].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect() };
    let (field, start) = craft_anything_analysis::insn_match::array_start(&lines("original"), &lines("rebuild"))?;
    let table = name_table(folder);
    let header = super::shared::text(folder);
    let declared: BTreeSet<String> = items(&header).into_iter().filter_map(|i| i.key.strip_prefix("decl ").map(str::to_string)).collect();
    let names = |at: u64| table.get(&at).map(|n| n.name.clone()).into_iter().chain(["A_", "DAT_"].map(|p| format!("{p}{at:08x}")));
    let used = identifiers(code);
    let is = names(field).find(|n| used.contains(n.as_str()))?;
    let to = names(start).find(|n| declared.contains(n)).unwrap_or_else(|| format!("DAT_{start:08x}"));
    Some(with_word(code, &is, &to))
}

/// The type a declaration kept under `key` defines (`struct TCamera`), if it is one.
pub(super) fn type_named(key: &str) -> Option<&str> {
    let (kind, name) = key.split_once(' ')?;
    ["struct", "union", "enum", "class", "typedef"].contains(&kind).then_some(name)
}

/// Take out of an answer the types the system's headers in place already define: given again, even
/// alike, they don't compile, and FDNY's builder wrote `struct IDirectDrawSurface7` out for itself.
/// So with a header the compiler hasn't got: `d3d7.h`, included beside the D3D.h that is in place,
/// stopped every file of the split. So with their functions, declared as pointers to one, as `lstrcpyA` was; one given
/// an address (`/* 0x10009336 */`, where the program jumps to it) is linked there. Returns the keys they were kept under.
pub fn leave_to_headers(folder: &Path, answer: &mut Answer) -> BTreeSet<String> {
    let function = |k: &str| k.strip_prefix("decl ").filter(|n| *n != answer.symbol).map(str::to_string);
    let types: BTreeSet<String> = answer.declarations.iter().filter_map(|(k, _)| type_named(k).map(str::to_string)).collect();
    let functions: BTreeSet<String> = answer.declarations.iter().filter_map(|(k, _)| function(k)).collect();
    let included = |k: &str| k.strip_prefix("#include").map(|n| n.trim().trim_matches(['<', '>', '"']).to_string());
    if types.is_empty() && functions.is_empty() && !answer.declarations.iter().any(|(k, _)| included(k).is_some()) {
        return types;
    }
    let record = load_record(folder).ok().flatten();
    let headers = super::headers::headers_of(folder, record.as_ref(), std::iter::empty());
    let (types, functions) = (headers.types_defined(&types), headers.functions_declared(&functions));
    let theirs: BTreeSet<String> = answer
        .declarations
        .iter()
        .filter(|(k, _)| {
            type_named(k).is_some_and(|n| types.contains(n))
                || k.strip_prefix("decl ").is_some_and(|n| functions.contains(n))
                || included(k).is_some_and(|n| !headers.has(folder, &n))
        })
        .map(|(k, _)| k.clone())
        .collect();
    answer.declarations.retain(|(k, _)| !theirs.contains(k));
    answer.renames.retain(|n, _| !theirs.contains(&format!("decl {n}")));
    theirs
}

/// The members of each structure a build said has no such member, from matched.h or the system's
/// headers. FDNY's builder was told only that `dwPitch`, then `u`, isn't one of _DDSURFACEDESC2's,
/// and guessed again.
pub fn members_said(folder: &Path, errors: &str) -> String {
    /// The structures said, and how much of each one's members.
    const SAID: usize = 3;
    const MEMBERS_BYTES: usize = 1_600;
    let Ok(re) = regex::Regex::new(r"C2039: '\w+' : is not a member of '(\w+)'") else { return String::new() };
    let names: BTreeSet<&str> = re.captures_iter(errors).filter_map(|c| c.get(1)).map(|m| m.as_str()).collect();
    // A type or constant of the system's by a name it hasn't got (LPD3DENUMDESCA).
    let Ok(re) = regex::Regex::new(r"C20(?:65: '|61: syntax error : identifier ')([A-Z][A-Z0-9_]{5,})'") else { return String::new() };
    let unknown: BTreeSet<&str> = re.captures_iter(errors).filter_map(|c| c.get(1)).map(|m| m.as_str()).filter(|n| address_in_name(n).is_none()).collect();
    if names.is_empty() && unknown.is_empty() {
        return String::new();
    }
    let own = super::hybrid::strip_comments(&super::shared::text(folder));
    let record = load_record(folder).ok().flatten();
    let headers = super::headers::headers_of(folder, record.as_ref(), std::iter::empty());
    let mut out = String::new();
    let mut said = 0;
    for name in names {
        if said == SAID {
            break;
        }
        if let Some(members) = super::headers::members_in(&own, name).or_else(|| headers.members_of(name)) {
            // A union without a name has its members for the structure's own.
            let unnamed = if members.contains("};") { " (those in braces with no name after them are its own too: `x.member`)" } else { "" };
            out.push_str(&format!("The members of {name}{unnamed}: {}\n", cut(&members, MEMBERS_BYTES)));
            said += 1;
        } else if let Some(methods) = name.strip_suffix("Vtbl").and_then(|n| headers.methods_of(n)) {
            out.push_str(&format!("The methods of {}: {}\n", name.trim_end_matches("Vtbl"), cut(&methods.join(", "), MEMBERS_BYTES)));
            said += 1;
        }
    }
    for name in unknown.into_iter().take(SAID) {
        let like = headers.names_like(name);
        if !like.is_empty() {
            out.push_str(&format!("The headers have no {name}; they have {}.\n", like.join(", ")));
        }
    }
    out
}

/// Declare the program's data an answer uses by its address and nothing declares, as a whole number
/// or a pointer to one: three of FDNY's answers for one function failed on `DAT_100307b8` alone.
/// Returns the names declared.
pub fn declare_missing(folder: &Path, answer: &mut Answer) -> Vec<String> {
    let header = super::shared::text(folder);
    let mut known: BTreeSet<String> = items(&header).into_iter().filter_map(|i| i.key.strip_prefix("decl ").map(str::to_string)).collect();
    known.extend(answer.declarations.iter().filter_map(|(k, _)| k.strip_prefix("decl ").map(str::to_string)));
    let mut added = Vec::new();
    for name in identifiers(&answer.definition) {
        if name.starts_with("DAT_") && address_in_name(name).is_some() && known.insert(name.to_string()) {
            added.push(name.to_string());
        }
    }
    for name in &added {
        let ty = if through_pointer(&answer.definition, name) { "int *" } else { "int " };
        answer.declarations.push((format!("decl {name}"), format!("extern {ty}{name};")));
    }
    added
}

/// How long the string or character that `source` starts with is, quotes included.
fn quoted(source: &str) -> Option<usize> {
    let quote = source.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let mut escaped = false;
    for (i, c) in source.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '\n' => return None,
            c if c == quote => return Some(i + 1),
            _ => {}
        }
    }
    None
}

/// Whether `source` goes through `name` to what it points at (`*name`, `name[2]`), so it is
/// declared a pointer. A `*` after a value multiplies.
fn through_pointer(source: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    source.match_indices(name).any(|(at, _)| {
        let (before, after) = (&source[..at], &source[at + name.len()..]);
        // Ghidra's `_DAT_…` is the same data.
        let before = before.strip_suffix('_').unwrap_or(before);
        if before.ends_with(part) || after.starts_with(part) {
            return false;
        }
        if after.trim_start().starts_with('[') {
            return true;
        }
        let Some(left) = before.trim_end().strip_suffix('*') else { return false };
        let left = left.trim_end_matches(|c: char| c == '*' || c.is_whitespace());
        left.is_empty() || left.ends_with(['=', '(', ',', ';', '{', '}', '!', '<', '>', '+', '-', '/', '&', '|', '?', ':', '[']) || left.ends_with("return")
    })
}

/// `c` with the closing braces its end is short of, where it does end with some: told that it held
/// no function, FDNY's Qwen4 had written all of sub_100025c0, seven blocks deep, and closed six.
fn closed_at_its_end(mut c: String) -> String {
    let whole = |i: &Item| i.kind == Kind::Definition && !is_helper(&c[i.start..i.end]);
    if !c.trim_end().ends_with('}') || items(&c).iter().any(whole) {
        return c;
    }
    let text = strip_comments(&c);
    let (mut open, mut rest) = (0usize, text.as_str());
    while let Some(first) = rest.chars().next() {
        match first {
            '{' => open += 1,
            // One closed too often is told of as it is.
            '}' if open == 0 => return c,
            '}' => open -= 1,
            _ => {}
        }
        rest = &rest[quoted(rest).unwrap_or(first.len_utf8())..];
    }
    if open > 0 {
        c.truncate(c.trim_end().len());
        c.push_str(&"\n}".repeat(open));
        c.push('\n');
    }
    c
}

/// Take an answer's C apart. `wanted`: the function's names (its symbol, its split name); the
/// definition of one of them is the function. Its inline helpers go with its declarations, and any
/// other definition is refused, since the program's other functions stay as they are until their
/// turn.
pub fn parse_answer(c: &str, wanted: &[&str]) -> Result<Answer, String> {
    let closed = closed_at_its_end(unguarded(c));
    let c = closed.as_str();
    let all = items(c);
    let bare = |k: &str| k.rsplit("::").next().unwrap_or(k).to_string();
    // Left out without a word, FDNY's helpers came back as "undeclared identifier", and the models
    // gave up on what the author's own inline functions had made.
    // One its class says is inline is, though its body doesn't: the decompiler writes a returned
    // object's constructor so, and without it the first versions of FDNY's sub_483f20 and
    // sub_45d250 had an undefined `R_0045d250::R_0045d250`.
    let inline_in_class = |i: &Item| {
        let Some((class, name)) = i.key.rsplit_once("::") else { return false };
        let is_it = |k: &str| ["class ", "struct "].iter().any(|w| k.strip_prefix(w) == Some(class));
        let text = all.iter().find(|d| is_it(&d.key) && c[d.start..d.end].contains('{')).map(|d| &c[d.start..d.end]);
        text.is_some_and(|t| member_functions(t).iter().any(|m| m.name == name && is_helper(&m.text)))
    };
    let helper = |i: &Item| i.kind == Kind::Definition && !wanted.iter().any(|w| bare(&i.key) == *w) && (is_helper(&c[i.start..i.end]) || inline_in_class(i));
    let defined = || all.iter().filter(|i| i.kind == Kind::Definition);
    // A statement outside every function: told that it defined ten functions called `if`, FDNY's
    // builder gave the same answer again.
    let statement = |i: &&Item| {
        let first = c[i.start..].trim_start().split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default();
        ["if", "for", "while", "switch", "else", "do", "return", "goto", "break", "continue"].contains(&first)
    };
    if let Some(i) = all.iter().find(statement) {
        let line = c[i.start..].lines().next().unwrap_or_default().trim();
        // With no first line of the function's at all, it isn't a brace that is wrong.
        if !defined().any(|i| wanted.iter().any(|w| bare(&i.key) == *w)) {
            return Err(format!(
                "It starts in the middle of the function, at `{}`: the first line of {} is missing, with its variables. Answer with the whole function: its declarations, its first line and `{{`, its variables, then all of its statements to the last `}}`.",
                c.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or(line),
                wanted.first().copied().unwrap_or("this function")
            ));
        }
        return Err(format!(
            "Its braces don't pair up: a `}}` closes the function before its end, so what comes after it, from `{line}`, is outside every function. Answer with the whole function again, each block closed once."
        ));
    }
    let mut defs: Vec<&Item> = defined().filter(|i| !helper(i)).collect();
    if defs.is_empty() {
        defs = defined().collect();
    }
    // The program's other functions, by the addresses their names carry: it has them, so written
    // out beside the one asked for they are left out, and what is left is that one, under any name
    // of its own (a constructor's). FDNY's model gave sub_435510 with four it calls, again and
    // again, and was only told to declare them.
    let ours: BTreeSet<u64> = wanted.iter().filter_map(|w| address_in_name(w)).collect();
    let at = |i: &Item| address_in_name(&bare(&i.key));
    let others: BTreeSet<usize> = defs.iter().filter(|i| at(i).is_some_and(|a| !ours.is_empty() && !ours.contains(&a))).map(|i| i.start).collect();
    if defs.len() > others.len() {
        defs.retain(|i| !others.contains(&i.start));
    }
    let def = match defs.as_slice() {
        [] => return Err("It holds no function definition (a body in braces). Answer with the whole function: its declarations, then its definition.".into()),
        [one] => *one,
        many => {
            let named: Vec<&&Item> = many.iter().filter(|d| wanted.iter().any(|w| bare(&d.key) == *w) || at(d).is_some_and(|a| ours.contains(&a))).collect();
            let [one] = named.as_slice() else {
                let names: Vec<String> = many.iter().map(|d| d.key.clone()).collect();
                return Err(format!(
                    "It defines {} functions ({}). Define only {}: declare the functions it calls (a prototype, ending in ;), as they stay as they are. A small helper of your own that is to be inlined is marked static __inline.",
                    many.len(),
                    names.join(", "),
                    wanted.first().copied().unwrap_or("this function")
                ));
            };
            **one
        }
    };
    let symbol = bare(&def.key);
    if symbol.is_empty() || !super::hybrid::function_name_ok(&symbol) {
        return Err(format!("Its definition's name ({:?}) can't be read: write the function as `type name(parameters) {{ … }}`.", def.key));
    }
    let mut declarations = Vec::new();
    let mut renames = BTreeMap::new();
    // The packing in force, from `#pragma pack` lines, as a stack: a struct declared under one
    // keeps it, wrapped round its own declaration, since matched.h keeps declarations by name
    // and a pragma line of its own would lose its place.
    let mut packs: Vec<Option<u32>> = Vec::new();
    let mut pack: Option<u32> = None;
    // One left out is declared, unless its class does.
    let left_out = |i: &Item| others.contains(&i.start) && i.start != def.start;
    for i in all.iter().filter(|i| i.kind != Kind::Definition || (helper(i) && i.start != def.start) || left_out(i)) {
        let text = &c[i.start..i.end];
        if left_out(i) {
            if !i.key.contains("::") {
                declarations.push((format!("decl {}", i.key), prototype_of(text)));
            }
            continue;
        }
        if i.kind == Kind::Definition {
            if let Some((_, word)) = super::hybrid::assembly_in(text).into_iter().next() {
                return Err(format!("Its helper {} has {word}: answer with C only.", i.key));
            }
            declarations.push((kept_as(i, c), text.trim().to_string()));
            continue;
        }
        match i.kind {
            Kind::AsmStub => return Err("It has an INCLUDE_ASM line: answer with C only.".into()),
            Kind::Directive if i.key.starts_with("#pragma") => {
                match pragma_pack(text) {
                    Some(Pack::Push(n)) => {
                        packs.push(pack);
                        pack = n.or(pack);
                    }
                    Some(Pack::Set(n)) => pack = n,
                    Some(Pack::Pop) => pack = packs.pop().flatten(),
                    // Whether `memset` is written in place is the fixed flags' to say, so the line is
                    // left out: refused, it cost FDNY's models four answers.
                    None if text.trim_start_matches("#pragma").trim_start().starts_with("intrinsic") => {}
                    None => {
                        return Err(format!(
                            "It has `{}`: of the #pragma lines only #pragma pack is taken (a struct's layout); the compiler's flags are fixed.",
                            text.trim()
                        ));
                    }
                }
                continue;
            }
            Kind::Directive if !(i.key.starts_with("#define ") || i.key.starts_with("#include")) => {
                return Err(format!("It has `{}`: only #include, #define and #pragma pack lines are taken; the compiler's flags are fixed.", text.trim()));
            }
            _ => {}
        }
        let text = if i.extern_c && i.kind == Kind::Declaration && i.key.starts_with("decl ") {
            format!("extern \"C\" {}", text.trim())
        } else {
            own_name_by_tag(text.trim())
        };
        let laid_out = ["struct ", "union ", "class ", "typedef "].iter().any(|k| i.key.starts_with(k));
        let text = match pack {
            Some(n) if laid_out => format!("#pragma pack(push, {n})\n{text}\n#pragma pack(pop)"),
            _ => text,
        };
        if let Some(name) = i.key.strip_prefix("decl ")
            && let Some(at) = address_after(&c[i.end..])
            && super::hybrid::symbol_ok(name)
            && bare_address(name).is_none()
        {
            renames.insert(name.to_string(), (at, text.clone()));
        }
        // A function said to be `static` with no body here can't be compiled: a brief says so of one
        // given its arguments in registers, and FDNY's models declared it so (sub_437710, thrice).
        let bodiless = i.key.starts_with("decl ") && text.contains('(') && !text.contains(['{', '=']);
        let own = all.iter().any(|d| d.kind == Kind::Definition && helper(d) && format!("decl {}", d.key) == i.key);
        let text = match text.strip_prefix("static ") {
            Some(plain) if bodiless && !own => plain.trim_start().to_string(),
            _ => text,
        };
        declarations.push((i.key.clone(), text));
    }
    let mut addresses: BTreeMap<String, u64> = identifiers(c).into_iter().filter_map(|w| address_in_name(w).map(|a| (w.to_string(), a))).collect();
    addresses.extend(renames.iter().map(|(n, (a, _))| (n.clone(), *a)));
    Ok(Answer { definition: c[def.start..def.end].to_string(), symbol, declarations, addresses, renames })
}

/// `c` without the `#ifndef X` / `#if !defined(X)` and `#endif` round a block that holds only
/// `#define` and `#include` lines (and blanks and comments): the defines go to matched.h, one of
/// each name, so the guard has nothing to keep out. Small models write such guards often (FDNY's
/// THandle_Create answers had `#ifndef NULL` and `#ifndef DRIVERCC`), and refusing the answer
/// for them cost a whole answer each time.
fn unguarded(c: &str) -> String {
    let lines: Vec<&str> = c.split('\n').collect();
    let opens = |l: &str| {
        let t = l.trim();
        t.strip_prefix("#ifndef").is_some_and(|r| r.starts_with(char::is_whitespace)) || t.starts_with("#if !defined")
    };
    let plain = |l: &str| {
        let t = l.trim();
        t.is_empty() || t.starts_with("#define") || t.starts_with("#include") || t.starts_with("//") || (t.starts_with("/*") && t.ends_with("*/"))
    };
    let mut drop = vec![false; lines.len()];
    let mut i = 0;
    while i < lines.len() {
        if opens(lines[i])
            && let Some(len) = lines[i + 1..].iter().position(|l| !plain(l))
            && lines[i + 1 + len].trim().starts_with("#endif")
        {
            drop[i] = true;
            drop[i + 1 + len] = true;
            i += len + 2;
            continue;
        }
        i += 1;
    }
    lines.iter().zip(&drop).filter(|(_, d)| !**d).map(|(l, _)| *l).collect::<Vec<_>>().join("\n")
}

/// The address a comment on the rest of a declaration's line gives (`/* 0x43d300 */`, `// 43d300`).
fn address_after(rest: &str) -> Option<u64> {
    let line = rest.split('\n').next()?.trim();
    let comment = line.strip_prefix("/*").map(|c| c.split("*/").next().unwrap_or(c)).or_else(|| line.strip_prefix("//"))?;
    let word = comment.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').find(|w| !w.is_empty())?;
    let hex = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")).unwrap_or(word);
    (hex.len() >= 4 && hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| u64::from_str_radix(hex, 16).ok()).flatten().or_else(|| address_in_name(word))
}

/// The identifiers in `text`.
fn identifiers(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty() && !w.starts_with(|c: char| c.is_ascii_digit())).collect()
}

/// matched.h with `new` merged in: a declaration of a name it has is replaced, a new one is
/// added. Returns the text and the names whose declarations changed.
pub fn merge_header(old: &str, new: &[(String, String)]) -> (String, Vec<String>) {
    merge_named(old, new, None)
}

/// [`merge_header`] for another header of the program's own, which has a `guard` of its own.
pub(super) fn merge_named(old: &str, new: &[(String, String)], guard: Option<&str>) -> (String, Vec<String>) {
    let title = if guard.is_none() { "/* Declarations the functions written in C share, one of each. */\n" } else { "" };
    let guard = guard.unwrap_or(GUARD);
    let mut kept: Vec<(String, String)> = items(old)
        .into_iter()
        .filter(|i| !(i.kind == Kind::Directive && (i.key.contains(guard) || i.key == "#endif")))
        .map(|i| (kept_as(&i, old), old[i.start..i.end].trim().to_string()))
        .collect();
    // C++ has one type of a name, whether it is written `class` or `struct`: kept as two, FDNY's
    // CDebugStream was redefined and nothing that included matched.h compiled.
    let named = |k: &str| k.strip_prefix("class ").or_else(|| k.strip_prefix("struct ")).map(str::to_string);
    let mut changed = Vec::new();
    for (key, text) in new {
        let was = kept.iter().find(|(k, _)| k == key || named(k).is_some_and(|n| named(key) == Some(n)));
        let text = &match (named(key), was) {
            (Some(class), Some((_, was))) => with_members_of(&class, was, text),
            _ => text.clone(),
        };
        let same = |k: &str| k == key || named(k).is_some_and(|n| named(key) == Some(n));
        match kept.iter_mut().find(|(k, _)| same(k)) {
            Some((_, was)) if was == text => {}
            // Naming the type again takes nothing from it.
            Some((k, was)) if k != key && was.contains('{') && !text.contains('{') => {}
            Some((k, was)) => {
                k.clone_from(key);
                *was = text.clone();
                changed.push(key.clone());
            }
            None => kept.push((key.clone(), text.clone())),
        }
    }
    let kept = used_first(kept);
    let mut out = format!("{title}#ifndef {guard}\n#define {guard}\n\n");
    for (_, text) in &kept {
        out.push_str(text);
        out.push_str("\n\n");
    }
    out.push_str("#endif\n");
    (out, changed)
}

/// `items` (matched.h's declarations, by key) in their order, except that one comes after the
/// others whose names it uses: an answer that changes a struct to use a type it adds keeps the
/// struct where it was, before that type (FDNY's geRDriver_THandle came to use
/// geRDriver_PixelFormat, added after it, and nothing built). A type and a function that use each
/// other are parted by a line that names the type first (`struct SmartOwner;`, which FDNY's
/// sub_483f20 left out); others that do keep their order.
fn used_first(mut items: Vec<(String, String)>) -> Vec<(String, String)> {
    while let Err(first) = in_order_of_use(&items) {
        items.push(first);
    }
    in_order_of_use(&items).unwrap_or_default().into_iter().filter_map(|i| items.get(i).cloned()).collect()
}

/// The order [`used_first`] puts `items` in, or the line to add that breaks a circle in it.
fn in_order_of_use(items: &[(String, String)]) -> Result<Vec<usize>, (String, String)> {
    let named = |key: &str| {
        let word = key.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).find(|w| !w.is_empty()).unwrap_or("");
        // A constructor or destructor written outside its class isn't the class, which it needs:
        // by one name, FDNY's `ScriptStr::~ScriptStr()` was put 500 lines above ScriptStr.
        let full = key.rsplit(' ').next().unwrap_or(key);
        let class = full.rsplit_once("::").map(|(c, _)| c.rsplit("::").next().unwrap_or(c));
        if class == Some(word) { full.to_string() } else { word.to_string() }
    };
    let names: Vec<String> = items.iter().map(|(k, _)| named(k)).collect();
    // The names each one uses that others declare. A name counts as declared once any of its
    // declarations is in place: a forward `typedef struct X X;` is enough for a pointer to it, so
    // structs that point at each other through one (FDNY's geInterface and its vtable) don't hold
    // back what only uses the name. One that holds a whole value of it (`true`) needs its
    // definition: FDNY's Sub12C, which has a Vec3, came after `struct Vec3;` alone.
    let uses: Vec<BTreeSet<(&str, bool)>> = items
        .iter()
        .enumerate()
        .map(|(i, (_, text))| {
            let words = identifiers(text);
            names
                .iter()
                .enumerate()
                .filter(|(j, n)| *j != i && !n.is_empty() && n != &&names[i] && words.contains(n.as_str()) && needs_declared(text, n))
                .map(|(_, n)| (n.as_str(), holds_whole(text, n)))
                .collect()
        })
        .collect();
    // What one with a function's body uses it may look inside, and inside what a variable it uses
    // is: whole types, where the order allows. FDNY's `GetEmptyStr`, which sets `g_EmptyStr.ref`,
    // came after `struct CStrData;` and before what is in it, and no answer of sub_437890 built.
    let wants: Vec<BTreeSet<(&str, bool)>> = items
        .iter()
        .zip(&uses)
        .map(|((key, text), used)| {
            let body = text.contains('{') && (["decl ", "inline "].iter().any(|k| key.starts_with(k)) || has_inline_bodies(text));
            if !body {
                return used.clone();
            }
            let variable = |j: usize, n: &str| names[j] == n && items[j].0.starts_with("decl ") && !items[j].1.contains('(');
            let theirs = used.iter().flat_map(|(n, _)| (0..items.len()).filter(|&j| variable(j, n)).flat_map(|j| &uses[j]));
            used.iter().chain(theirs).map(|(n, _)| (*n, true)).collect()
        })
        .collect();
    // The definitions with a body, which a whole value needs where there is one.
    let whole: Vec<bool> =
        items.iter().map(|(k, text)| ["class ", "struct ", "union ", "typedef "].iter().any(|w| k.starts_with(w)) && text.contains('{')).collect();
    let mut placed = vec![false; items.len()];
    let mut order = Vec::with_capacity(items.len());
    // Headers first: what they declare is used by name, which the uses above can't see
    // (`extern const GUID g;` needs <windows.h>, however late an answer added it).
    for (i, (key, _)) in items.iter().enumerate() {
        if key.starts_with("#include") {
            placed[i] = true;
            order.push(i);
        }
    }
    let declared = |placed: &[bool], (name, value): (&str, bool)| {
        let of = || names.iter().zip(placed).zip(&whole).filter(|((n, _), _)| *n == name);
        let whole_only = value && of().any(|(_, w)| *w);
        of().any(|((_, p), w)| *p && (*w || !whole_only))
    };
    while order.len() < items.len() {
        let first = |need: &[BTreeSet<(&str, bool)>]| (0..items.len()).find(|&i| !placed[i] && need[i].iter().all(|n| declared(&placed, *n)));
        let ready = first(&wants).or_else(|| first(&uses));
        if ready.is_none()
            && let Some(i) = (0..items.len()).find(|&i| {
                let by_name = |j: usize| j != i && !placed[j] && uses[j].contains(&(names[i].as_str(), false));
                let named_first = names.iter().zip(&whole).any(|(n, w)| *n == names[i] && !w);
                !placed[i] && whole[i] && !items[i].0.starts_with("typedef ") && !named_first && (0..items.len()).any(by_name)
            })
        {
            let kind = items[i].0.split(' ').next().unwrap_or("struct");
            return Err((format!("fwd {kind} {}", names[i]), format!("{kind} {};", names[i])));
        }
        // Names that use each other with nothing to break the circle: the one with the fewest
        // names still to come goes next (the first of those).
        let next =
            ready.or_else(|| (0..items.len()).filter(|&i| !placed[i]).min_by_key(|&i| uses[i].iter().filter(|n| !declared(&placed, **n)).count())).unwrap_or(0);
        placed[next] = true;
        order.push(next);
    }
    Ok(order)
}

/// Whether the type `text` has a member or a base that is a whole `name` (`Vec3 at;`,
/// `: public CString`), not a pointer or reference to one, a parameter or what a function returns.
fn holds_whole(text: &str, name: &str) -> bool {
    let text = strip_comments(text);
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let Some(open) = text.find('{') else { return false };
    let (mut at, mut parens) = (0, 0i32);
    while at < b.len() {
        match b[at] {
            b'(' => parens += 1,
            b')' => parens -= 1,
            c if word(c) => {
                let from = at;
                while at < b.len() && word(b[at]) {
                    at += 1;
                }
                if &text[from..at] == name && parens == 0 {
                    let rest = text[at..].trim_start();
                    let member = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
                    let base = from < open && text[..from].contains(':');
                    if base || (from > open && member.len() < rest.len() && member.trim_start().starts_with([';', '[', ',', '='])) {
                        return true;
                    }
                }
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    false
}

/// Whether `text` uses `name` in a way C needs declared first: anything but a pointer to it by
/// its tag (`struct X *`), which C takes before X is declared. Structs that point at each other
/// that way (FDNY's geRDriver_THandleSurface and its vtable) are then placed first, not a third
/// that uses one of them by its typedef name (geRDriver_THandleMip, which nothing built).
fn needs_declared(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(at) = text[from..].find(name).map(|a| a + from) {
        let end = at + name.len();
        from = end;
        if text[..at].ends_with(word) || text[end..].starts_with(word) {
            continue;
        }
        let before = text[..at].trim_end();
        let tagged = ["struct", "union"].iter().any(|t| before.strip_suffix(t).is_some_and(|b| !b.ends_with(word)));
        if !(tagged && text[end..].trim_start().starts_with('*')) {
            return true;
        }
    }
    false
}

/// The function being matched, as the split has it.
#[derive(Debug, Clone, PartialEq)]
pub struct Next {
    pub entry: u64,
    /// Its name in the roadmap: the one hybrid.json gives it, else the split's.
    pub name: String,
    /// The split's own name for it (`sub_43d330`).
    pub split_name: String,
    pub insns: u32,
    /// Its disassembly, under the split's folder (`asm/0_text/0043d330_sub_43d330.s`).
    pub asm_file: String,
    /// The file its C goes in: the split's source file with its `INCLUDE_ASM` line, or the one
    /// hybrid.json says its C is in.
    pub source: Option<PathBuf>,
    /// Its C is already there (hybrid.json has it).
    pub in_c: bool,
    /// Its last score, matched of out of.
    pub score: Option<(u64, u64)>,
    /// The person's source that defines a function of its name (`supporting/x.c:12`).
    pub persons_source: Option<String>,
    /// Names earlier answers gave it, which its C in the file may still have.
    pub earlier: Vec<String>,
}

/// The next function for small model mode in the split at `folder`: one already in C and not
/// matching first, then those not started in the roadmap's order (small enough to finish first);
/// none that `done` says has had its turns. `None` when every function is matched or done.
pub fn next_function(folder: &Path, done: &dyn Fn(u64) -> bool) -> Result<Option<Next>, ToolError> {
    let rows = rows(folder)?;
    let record = load_record(folder)?;
    let manifest = load_manifest(folder)?;
    let open = |r: &&Row| r.state != State::Matched && !done(r.entry);
    let pick = rows
        .iter()
        .filter(open)
        .find(|r| matches!(r.state, State::InProgress | State::Waiting))
        .or_else(|| rows.iter().filter(open).find(|r| r.state == State::NotStarted));
    let Some(r) = pick else { return Ok(None) };
    let from_record = record.as_ref().and_then(|rec| rec.functions.iter().find(|f| f.entry == r.entry && f.from == "c")).map(|f| {
        let p = PathBuf::from(&f.source);
        if p.is_absolute() { p } else { folder.join(p) }
    });
    // A first draft in a file of its own is something to start from, not the function's place.
    let draft = from_record.as_deref().is_some_and(|p| super::first_pass::is_draft(folder, p));
    let source = split_file_of(folder, &r.file).map(|f| folder.join(f)).or(from_record);
    Ok(Some(Next {
        entry: r.entry,
        name: r.name.clone(),
        split_name: manifest.functions.iter().find(|f| f.entry == r.entry).map(|f| f.name.clone()).unwrap_or_else(|| r.name.clone()),
        insns: r.insns,
        asm_file: r.file.clone(),
        source,
        in_c: !draft && matches!(r.state, State::InProgress | State::Waiting),
        score: r.score.as_ref().map(|s| (s.matched, s.out_of)),
        persons_source: r.source.clone(),
        earlier: Vec::new(),
    }))
}

/// The names a function's C may go by: its symbol in hybrid.json, its roadmap name and the split's.
pub(super) fn names_of(folder: &Path, next: &Next) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(rec)) = load_record(folder)
        && let Some(f) = rec.functions.iter().find(|f| f.entry == next.entry)
    {
        names.push(f.symbol.clone());
    }
    for n in [&next.name, &next.split_name].into_iter().chain(&next.earlier) {
        if !names.contains(n) {
            names.push(n.clone());
        }
    }
    names
}

/// One function the brief's function calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callee {
    pub address: u64,
    /// The name to call it by, one the hybrid build links.
    pub name: String,
    /// "in C", "in assembly" or "library".
    pub state: &'static str,
    pub convention: Option<String>,
    /// Its declaration, when its C or matched.h gives one.
    pub prototype: Option<String>,
}

/// Data the brief's function reads or writes directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRef {
    pub address: u64,
    /// The name to declare it by, one the hybrid build links.
    pub name: String,
    /// Its declaration, when an earlier answer gave one, or the calls made on the object it holds
    /// settle it (`settled`).
    pub declaration: Option<String>,
    pub settled: bool,
    /// The text there, when it is a string the function takes the address of.
    pub text: Option<String>,
}

/// The strings `asm` takes the addresses of (`push $A_10017830`) in `data` (the original program).
/// Without them FDNY's builder guessed at what its messages said, and at the arguments they take.
pub fn strings_used(asm: &str, data: &[u8]) -> BTreeMap<u64, String> {
    let (Ok(bin), Ok(re)) = (craft_anything_formats::parse_binary(data), regex::Regex::new(r"\$A_([0-9a-f]{4,16})\b")) else { return BTreeMap::new() };
    let text = |address: u64| -> Option<String> {
        let s = bin.sections.iter().find(|s| !s.exec && address >= s.addr && address - s.addr < s.file_size)?;
        let at = usize::try_from(s.file_offset? + (address - s.addr)).ok()?;
        let bytes = data.get(at..)?;
        let bytes = bytes.get(..bytes.iter().take(STRING_BYTES).position(|b| *b == 0)?)?;
        let said = bytes.iter().all(|b| matches!(b, b'\t' | b'\n' | b'\r' | b' '..=b'~')) && bytes.iter().filter(|b| b.is_ascii_alphabetic()).count() >= 2;
        said.then(|| String::from_utf8_lossy(bytes).into_owned())
    };
    re.captures_iter(asm).filter_map(|c| u64::from_str_radix(&c[1], 16).ok()).filter_map(|a| Some((a, text(a)?))).collect()
}

/// The longest string given.
const STRING_BYTES: usize = 1024;

/// A function of another library's the brief's function calls, through the pointer the system puts
/// at `address` for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRef {
    pub address: u64,
    pub name: String,
    pub library: Option<String>,
}

/// A constant the function reads from the program's read-only data by its address.
#[derive(Debug, Clone, PartialEq)]
pub struct Constant {
    pub address: u64,
    /// "float" or "double", from the instruction that reads it.
    pub ty: &'static str,
    /// Its value, written as a C literal.
    pub value: String,
}

/// The floating-point constants `asm` reads from read-only data in `data` (the original program)
/// by a bare address (`fmull 0x4e3988`), each once, with its value. FDNY's answers loaded them
/// through casts of the address (`*(float *)0x4e3988`), the wrong width and a load that can alias
/// the function's stores; its compiler had folded a literal there.
pub fn constants_read(asm: &str, data: &[u8]) -> Vec<Constant> {
    let Ok(bin) = craft_anything_formats::parse_binary(data) else { return Vec::new() };
    constants_in(asm, |address, len| {
        let s = bin.sections.iter().find(|s| !s.write && !s.exec && address >= s.addr && address - s.addr < s.file_size)?;
        let at = usize::try_from(s.file_offset? + (address - s.addr)).ok()?;
        data.get(at..at.checked_add(len)?)
    })
}

/// [`constants_read`], with `read` giving the bytes at an address in read-only data.
fn constants_in<'a>(asm: &str, read: impl Fn(u64, usize) -> Option<&'a [u8]>) -> Vec<Constant> {
    let Ok(re) = regex::Regex::new(r"\t([a-z]+)\s+(?:%ds:)?(0x[0-9a-f]{4,16})\s*(?:,|$)") else { return Vec::new() };
    let mut out: Vec<Constant> = Vec::new();
    for line in asm.lines() {
        let Some(c) = re.captures(line) else { continue };
        let op = &c[1];
        let ty = match op {
            "flds" | "fadds" | "fsubs" | "fsubrs" | "fmuls" | "fdivs" | "fdivrs" | "fcoms" | "fcomps" => "float",
            "fldl" | "faddl" | "fsubl" | "fsubrl" | "fmull" | "fdivl" | "fdivrl" | "fcoml" | "fcompl" => "double",
            o if o.ends_with("ss") && o.len() > 3 => "float",
            o if o.ends_with("sd") && o.len() > 3 => "double",
            _ => continue,
        };
        let Ok(address) = u64::from_str_radix(c[2].trim_start_matches("0x"), 16) else { continue };
        if out.iter().any(|k| k.address == address) {
            continue;
        }
        let value = if ty == "float" {
            read(address, 4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(f32::from_le_bytes).filter(|v| v.is_finite()).map(|v| format!("{v:?}f"))
        } else {
            read(address, 8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(f64::from_le_bytes).filter(|v| v.is_finite()).map(|v| format!("{v:?}"))
        };
        if let Some(value) = value {
            out.push(Constant { address, ty, value });
        }
        if out.len() >= 32 {
            break;
        }
    }
    out
}

/// Everything one function's session starts with, and nothing else.
#[derive(Debug, Clone, PartialEq)]
pub struct Brief {
    pub next: Next,
    /// The name its definition is to have.
    pub symbol: String,
    pub asm: String,
    pub convention: Option<String>,
    pub calls: Vec<Callee>,
    /// The data it reads or writes directly, by the names to declare them with.
    pub data: Vec<DataRef>,
    /// The functions it calls that the system or another library has.
    pub imports: Vec<ImportRef>,
    /// The system's headers it can use the types of.
    pub headers: super::headers::Headers,
    /// Its calls through an object's table of functions that those headers name.
    pub table_calls: Vec<super::headers::TableCall>,
    /// How its compiler lays out the system's structures it uses.
    pub layouts: Vec<super::layouts::Layout>,
    /// What its instructions reach in one of those in its frame, by the instruction's number.
    pub reached: BTreeMap<u64, String>,
    /// Where it checks its stack, what puts that in.
    pub stack_check: Option<String>,
    /// The floating-point constants it reads from read-only data.
    pub constants: Vec<Constant>,
    /// The declarations already in place that name what it uses.
    pub declarations: String,
    /// The compiler and its flags, as hybrid.json has them.
    pub compiler: String,
    /// "C" or "C++".
    pub language: &'static str,
    /// Its C so far.
    pub current: Option<String>,
    pub first_difference: Option<Value>,
    /// Functions already matching that are most like it ([`similar_matched`]).
    pub references: Vec<Reference>,
    /// The next most like it, for a session that starts over to be shown another.
    pub spare_references: Vec<Reference>,
}

/// A function of the program's own already matching from source, shown as an example of how the
/// program's author wrote code that compiles to instructions like another function's.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reference {
    pub name: String,
    #[serde(with = "craft_anything_formats::hex_addr")]
    pub entry: u64,
    /// Of the longer one's instructions, the percentage the two have the same, in order
    /// (operation names only).
    pub percent: u32,
    /// The functions both call, by name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shared_calls: Vec<String>,
    /// Its instructions, cut to [`REFERENCE_ASM_BYTES`].
    pub assembly: String,
    pub source: String,
    /// The definitions of the types its source uses, cut to [`REFERENCE_TYPE_BYTES`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub types: String,
}

/// The most references given at once, and found.
pub const REFERENCES: usize = 2;
const REFERENCES_FOUND: usize = 6;
/// The least alike (percent) a reference's instructions are, and the least of one that calls at
/// least half the functions this one does.
const REFERENCE_PERCENT: usize = 60;
const CALLER_PERCENT: usize = 40;
/// How much calling the same functions counts beside instructions alike, in percent.
const CALLS_WEIGHT: usize = 30;
/// The most of its source, its assembly and its types shown.
const REFERENCE_BYTES: usize = 3000;
const REFERENCE_ASM_BYTES: usize = 2500;
const REFERENCE_TYPE_BYTES: usize = 1500;
/// Functions shorter than this get no references: a few instructions are alike by chance.
const REFERENCE_MIN_INSNS: usize = 8;

/// The operations of an assembly file's instructions, in order (`mov`, `cmp`, `jg`).
fn operations(asm: &str) -> Vec<String> {
    asm.lines()
        .filter_map(|l| {
            let l = l.split_once("*/").map_or(l, |(_, rest)| rest).trim_start();
            let mut l = l;
            while let Some(rest) = l.strip_prefix('{').and_then(|r| r.split_once('}')).map(|(_, r)| r.trim_start()) {
                l = rest;
            }
            let word = l.split_whitespace().next()?;
            (word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.') && word.starts_with(|c: char| c.is_ascii_lowercase()))
                .then(|| word.to_string())
        })
        .collect()
}

/// The functions of the split at `folder` already matching from source that are most like the
/// function at `entry` (its disassembly `asm_file`), best first ([`most_alike`]), each with its
/// source, its assembly and the types it uses, less those in `shown` (declarations the reader has
/// already). Matching projects that finished whole programs gave each function its
/// already-matched look-alikes as examples (Snowboard Kids' agent scheduler did, and found
/// similar functions what moved a stalled project on): an author writes alike code alike, and
/// the source that compiled to one gives the shape, types and idioms that compile to the other.
/// Beside its assembly it shows which of its lines made which instructions; one that calls the
/// same functions shows how the program calls them.
pub fn similar_matched(folder: &Path, entry: u64, asm_file: &str, shown: &str) -> Vec<Reference> {
    let Ok(text) = std::fs::read_to_string(folder.join(asm_file)) else { return Vec::new() };
    let mine = operations(&text);
    if mine.len() < REFERENCE_MIN_INSNS {
        return Vec::new();
    }
    let Ok(rows) = rows(folder) else { return Vec::new() };
    let record = load_record(folder).ok().flatten();
    let calls = calls_of(&text, &rows);
    let program_cpp = split_is_cpp(folder);
    let header = super::shared::text(folder);
    let matched = rows.iter().filter(|r| r.state == State::Matched && r.entry != entry).filter_map(|r| {
        if (r.insns as usize) * 2 < mine.len() || r.insns as usize > mine.len() * 2 {
            return None;
        }
        let f = record.as_ref()?.functions.iter().find(|f| f.entry == r.entry)?;
        let path = Path::new(&f.source);
        let path = if path.is_absolute() { path.to_path_buf() } else { folder.join(path) };
        let assembly = std::fs::read_to_string(folder.join(&r.file)).ok()?;
        let file = std::fs::read_to_string(&path).ok()?;
        // Only a language whose source can be taken apart gives one function's from its file.
        super::lookup::language_of(&f.source, program_cpp).filter(|l| l.taken_apart)?;
        let source = definition_in(&file, &[f.symbol.clone(), r.name.clone()])?;
        let types = types_used(&[&header, &file], source, shown);
        Some(Matched {
            operations: operations(&assembly),
            calls: calls_of(&assembly, &rows),
            reference: Reference {
                name: f.symbol.clone(),
                entry: r.entry,
                percent: 0,
                shared_calls: Vec::new(),
                assembly: cut(&instructions_only(&assembly), REFERENCE_ASM_BYTES),
                source: cut(source, REFERENCE_BYTES),
                types: cut(&types, REFERENCE_TYPE_BYTES),
            },
        })
    });
    most_alike(&mine, &calls, matched)
}

/// A matched function as [`most_alike`] weighs it: its operations, the functions it calls
/// (address and name), and what is shown of it.
struct Matched {
    operations: Vec<String>,
    calls: BTreeMap<String, String>,
    reference: Reference,
}

/// The functions `asm` calls directly, by address, with the roadmap's names.
fn calls_of(asm: &str, rows: &[Row]) -> BTreeMap<String, String> {
    calls_in_order(asm, rows).iter().filter_map(|c| Some((c["address"].as_str()?.to_string(), c["name"].as_str()?.to_string()))).collect()
}

/// An assembly file's instructions and local labels, without its directives and addresses.
fn instructions_only(asm: &str) -> String {
    asm.lines()
        .filter_map(|l| match l.trim_start().strip_prefix("/*").and_then(|r| r.split_once("*/")) {
            Some((address, insn)) if address.trim().chars().all(|c| c.is_ascii_hexdigit()) && !insn.trim().is_empty() => Some(insn.trim_end()),
            _ => l.starts_with(".L_").then(|| l.trim_end()),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The definitions of the types `source` uses, and of those they use, from the declarations in
/// `files`, one of each name, less those `shown` has.
fn types_used(files: &[&str], source: &str, shown: &str) -> String {
    let wanted: BTreeSet<String> = identifiers(source).into_iter().map(str::to_string).collect();
    let mut seen: BTreeSet<String> = items(shown).into_iter().map(|i| i.key).collect();
    let mut out = Vec::new();
    for file in files {
        for text in declarations_for(file, &wanted) {
            let Some(key) = items(&text).into_iter().find(|i| i.kind == Kind::Declaration).map(|i| i.key) else { continue };
            if ["struct ", "union ", "enum ", "class ", "typedef "].iter().any(|k| key.starts_with(k)) && seen.insert(key) {
                out.push(text);
            }
        }
    }
    out.join("\n")
}

/// Of `matched`, the [`REFERENCES_FOUND`] most like the function whose operations are `mine` and
/// calls `calls`: each with [`REFERENCE_PERCENT`] or more of the longer one's operations the same,
/// in order, or [`CALLER_PERCENT`] when the two call mostly the same functions. Those alike in
/// both come first.
fn most_alike(mine: &[String], calls: &BTreeMap<String, String>, matched: impl Iterator<Item = Matched>) -> Vec<Reference> {
    let mut found: Vec<(usize, Reference)> = matched
        .filter_map(|m| {
            let longer = m.operations.len().max(mine.len());
            let (common, whole) = craft_anything_analysis::insn_match::common_length(mine, &m.operations);
            if !whole || longer == 0 {
                return None;
            }
            let percent = common * 100 / longer;
            let shared: Vec<String> = calls.iter().filter(|(a, _)| m.calls.contains_key(*a)).map(|(_, n)| n.clone()).collect();
            let either = calls.len() + m.calls.len() - shared.len();
            let least = if shared.len() * 2 >= calls.len().max(1) { CALLER_PERCENT } else { REFERENCE_PERCENT };
            (percent >= least).then(|| {
                let weight = percent + (CALLS_WEIGHT * shared.len()).checked_div(either).unwrap_or(0);
                (weight, Reference { percent: u32::try_from(percent).unwrap_or(100), shared_calls: shared, ..m.reference })
            })
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.entry.cmp(&b.1.entry)));
    found.truncate(REFERENCES_FOUND);
    found.into_iter().map(|(_, r)| r).collect()
}

fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let end = text[..end].rfind('\n').unwrap_or(end);
    format!("{}\n… ({} more bytes not shown)", &text[..end], text.len() - end)
}

/// The definition of one of `names` in `text`, as written.
pub(super) fn definition_in<'a>(text: &'a str, names: &[String]) -> Option<&'a str> {
    items(text)
        .into_iter()
        .find(|i| i.kind == Kind::Definition && names.iter().any(|n| i.key == *n || i.key.rsplit("::").next() == Some(n.as_str())))
        .map(|i| &text[i.start..i.end])
}

/// A definition's declaration: its text up to its body, as a prototype.
fn prototype_of(definition: &str) -> String {
    let head = definition.split('{').next().unwrap_or(definition);
    format!("{};", strip_comments(head).split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The declarations of `header` (matched.h, or context.h's part a hybrid build reads) that name
/// something `wanted` has, and the ones those name in turn.
fn declarations_for(header: &str, wanted: &BTreeSet<String>) -> Vec<String> {
    let all = items(header);
    let name_of = |key: &str| key.rsplit(' ').next().unwrap_or(key).to_string();
    let mut want: BTreeSet<String> = wanted.clone();
    let mut chosen: BTreeSet<usize> = BTreeSet::new();
    for _ in 0..3 {
        let before = chosen.len();
        for (n, i) in all.iter().enumerate() {
            if (i.kind == Kind::Directive && i.key.contains(GUARD)) || i.key == "#endif" || i.key.starts_with("#if") {
                continue;
            }
            if want.contains(&name_of(&i.key)) && chosen.insert(n) {
                want.extend(identifiers(&header[i.start..i.end]).into_iter().map(str::to_string));
            }
        }
        if chosen.len() == before {
            break;
        }
    }
    chosen.into_iter().filter_map(|n| all.get(n)).map(|i| header[i.start..i.end].trim().to_string()).collect()
}

/// What the brief's function needs, gathered from the split at `folder`.
pub fn brief(folder: &Path, next: &Next) -> Result<Brief, ToolError> {
    let manifest = load_manifest(folder)?;
    let record = load_record(folder)?;
    let rows = rows(folder)?;
    let asm = std::fs::read_to_string(folder.join(&next.asm_file)).map_err(|e| ToolError::io(folder.join(&next.asm_file).display(), e))?;
    let library = super::read_library(folder).map(|l| l.functions).unwrap_or_default();
    let table = name_table(folder);
    let names = names_of(folder, next);
    let source_text = next.source.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
    let current = next.in_c.then(|| definition_in(&source_text, &names).map(str::to_string)).flatten();
    let matched_h = super::shared::text(folder);
    let context = std::fs::read_to_string(folder.join("include").join("context.h")).unwrap_or_default();
    // A hybrid build leaves out context.h's guessed declarations.
    let context = context.split("/* Guessed declarations").next().unwrap_or_default();
    let given: BTreeMap<u64, String> = record
        .as_ref()
        .map(|r| r.symbols.iter().filter(|(n, _)| !n.starts_with("sub_") && !n.starts_with(['_', '?', '@'])).map(|(n, a)| (*a, n.clone())).collect())
        .unwrap_or_default();
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let varied = variable_arguments(&asm);
    // /GS's cookie and check are the compiler's, not the source's.
    let cookie = super::hybrid::cookie_check(folder).filter(|(_, check)| names_place(&asm, *check));
    let compilers_own = |a: u64| cookie.is_some_and(|(at, check)| a == at || a == check);
    let mut calls = Vec::new();
    for c in calls_in_order(&asm, &rows) {
        let Some(address) = c["address"].as_str().and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok()) else { continue };
        if compilers_own(address) {
            continue;
        }
        let row = rows.iter().find(|r| r.entry == address);
        let lib = library.iter().find(|l| l.entry == address && !l.library_name.is_empty());
        let split_fn = manifest.functions.iter().find(|f| f.entry == address);
        let named = table.get(&address).filter(|n| n.from != NameFrom::Split);
        let name = match (row, lib, split_fn) {
            _ if named.is_some() => named.map(|n| n.name.clone()).unwrap_or_default(),
            (Some(r), _, _) => r.name.clone(),
            (None, Some(l), _) => l.library_name.clone(),
            (None, None, Some(f)) if !f.name.starts_with("L_") => f.name.clone(),
            _ => format!("sub_{address:x}"),
        };
        let in_c = record.as_ref().and_then(|r| r.functions.iter().find(|f| f.entry == address && f.from == "c"));
        let state = if lib.is_some() {
            "library"
        } else if in_c.is_some() {
            "in C"
        } else {
            "in assembly"
        };
        let mut prototype = named
            .and_then(|n| n.declaration.clone())
            .or_else(|| items(&matched_h).into_iter().find(|i| i.key == format!("decl {name}")).map(|i| matched_h[i.start..i.end].trim().to_string()));
        if prototype.is_none()
            && let Some(f) = in_c
        {
            let path = if Path::new(&f.source).is_absolute() { PathBuf::from(&f.source) } else { folder.join(&f.source) };
            let text = files.entry(path.display().to_string()).or_insert_with(|| std::fs::read_to_string(&path).unwrap_or_default());
            prototype = definition_in(text, std::slice::from_ref(&f.symbol)).map(prototype_of);
        }
        if let Some(text) = varied.get(&address).and_then(|fixed| with_variable_arguments(prototype.as_deref()?, *fixed)) {
            prototype = Some(text);
        }
        let convention = split_fn.and_then(|f| super::hybrid::calling_convention_of(&folder.join(&f.file)));
        calls.push(Callee { address, name, state, convention, prototype });
    }
    let used: Vec<u64> = data_used(&asm).iter().filter_map(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok()).collect();
    // A pointer the system fills in is a function with a name: listed as data, FDNY's builder
    // guessed at what `DAT_10015124` was for sixteen answers, and it was USER32's SetRect.
    let slots = super::hybrid::imports_of(folder);
    let imports: Vec<ImportRef> =
        used.iter().filter_map(|a| slots.get(a).map(|(name, library)| ImportRef { address: *a, name: name.clone(), library: library.clone() })).collect();
    let headers = super::headers::headers_of(folder, record.as_ref(), slots.values().filter_map(|(_, l)| l.as_deref()));
    let strings = std::fs::read(folder.join("original.bin")).map(|d| strings_used(&asm, &d)).unwrap_or_default();
    let objects = headers.objects(&asm);
    let mut data: Vec<DataRef> = used
        .into_iter()
        .filter(|a| !slots.contains_key(a) && !compilers_own(*a))
        .map(|a| match table.get(&a).filter(|n| n.from != NameFrom::Split) {
            Some(n) => DataRef { address: a, name: n.name.clone(), declaration: n.declaration.clone(), settled: false, text: strings.get(&a).cloned() },
            None => DataRef {
                address: a,
                name: given.get(&a).cloned().unwrap_or_else(|| format!("DAT_{a:08x}")),
                declaration: None,
                settled: false,
                text: strings.get(&a).cloned(),
            },
        })
        .collect();
    for d in &mut data {
        if let Some(interface) = objects.get(&d.address) {
            d.declaration = Some(format!("extern {interface} *{};", d.name));
            d.settled = true;
        }
    }
    // What it uses, and the types the declarations given for those name.
    let mut wanted: BTreeSet<String> = calls.iter().map(|c| c.name.clone()).chain(data.iter().map(|d| d.name.clone())).collect();
    for d in calls.iter().filter_map(|c| c.prototype.as_deref()).chain(data.iter().filter_map(|d| d.declaration.as_deref())) {
        wanted.extend(identifiers(d).into_iter().map(str::to_string));
    }
    if let Some(c) = &current {
        wanted.extend(identifiers(c).into_iter().map(str::to_string));
    }
    let mut declarations = declarations_for(&matched_h, &wanted);
    declarations.extend(declarations_for(context, &wanted).into_iter().filter(|d| d.starts_with("struct") || d.starts_with("typedef")));
    // An earlier answer's guess at data whose type is settled, or that is a string, isn't repeated.
    let mut known: BTreeSet<String> = data.iter().filter(|d| d.settled || d.text.is_some()).map(|d| format!("decl {}", d.name)).collect();
    known.extend(calls.iter().filter(|c| varied.contains_key(&c.address)).map(|c| format!("decl {}", c.name)));
    if let Some((at, check)) = cookie {
        known.extend([at, check].iter().filter_map(|a| table.get(a)).map(|n| format!("decl {}", n.name)));
        known.extend([format!("decl DAT_{at:08x}"), format!("decl A_{at:x}"), format!("decl sub_{check:x}")]);
    }
    declarations.retain(|d| !items(d).first().is_some_and(|i| known.contains(&i.key)));
    let program_cpp = split_is_cpp(folder);
    let source_name = next.source.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    let language = if compiled_as_cpp(&source_name, program_cpp) { "C++" } else { "C" };
    let compiler = match &record {
        Some(r) => compiler_line(r),
        None => "the original's compiler, as toolchain.json sets it up".to_string(),
    };
    let symbol =
        record.as_ref().and_then(|r| r.functions.iter().find(|f| f.entry == next.entry).map(|f| f.symbol.clone())).unwrap_or_else(|| next.name.clone());
    let mut first_difference = every_difference(folder, next.entry).map(super::roadmap::shown_difference);
    let declarations = cut(&declarations.join("\n\n"), DECLARATION_BYTES);
    let mut references = similar_matched(folder, next.entry, &next.asm_file, &declarations);
    let spare_references = references.split_off(references.len().min(REFERENCES));
    let table_calls = headers.table_calls(&asm);
    let cleaned = calls_clean(folder, &asm, &headers, &manifest);
    // Its C's; before it has any, those the methods it calls are given.
    let laid_out = |named: Vec<String>| super::layouts::layouts(folder, record.as_ref(), &headers, &named);
    let mut layouts = laid_out(super::layouts::types_named(current.as_deref().into_iter()));
    if layouts.is_empty() {
        layouts = laid_out(super::layouts::types_named(table_calls.iter().flat_map(|c| c.methods.iter().map(String::as_str))));
    }
    let mut frame = super::layouts::in_the_frame(&asm, &layouts, &|line| cleaned.get(&line).copied());
    if record.as_ref().is_some_and(|r| r.compiler.family == "msvc") {
        for (line, said) in super::inlined::library_calls(&asm) {
            frame.entry(line).and_modify(|s| *s = format!("{s}; {said}")).or_insert(said);
        }
    }
    let reached = by_instruction(&asm, &frame);
    if let Some(d) = &mut first_difference {
        say_reached(d, &reached);
    }
    Ok(Brief {
        next: next.clone(),
        symbol,
        asm: cut(&with_frame(&headers.annotated(&asm, &slots, &strings), &frame), ASM_BYTES),
        convention: super::hybrid::calling_convention_of(&folder.join(&next.asm_file)),
        calls,
        data,
        imports,
        table_calls,
        layouts,
        reached,
        headers,
        stack_check: cookie.and_then(|c| stack_check(&asm, c)),
        constants: std::fs::read(folder.join("original.bin")).map(|d| constants_read(&asm, &d)).unwrap_or_default(),
        declarations,
        compiler,
        language,
        current,
        first_difference,
        references,
        spare_references,
    })
}

/// How many bytes of arguments each call in `asm` takes off the stack itself, by its line: an
/// object's method all of its own, one of the program's functions what its `ret` says.
fn calls_clean(folder: &Path, asm: &str, headers: &super::headers::Headers, manifest: &super::Manifest) -> BTreeMap<usize, i64> {
    let mut out = headers.cleaned(asm);
    let mut known: BTreeMap<u64, Option<i64>> = BTreeMap::new();
    for (line, text) in asm.lines().enumerate() {
        let code = text.split_once("*/").map_or(text, |(_, c)| c).trim();
        let Some(at) = code.strip_prefix("call").and_then(|r| r.trim().strip_prefix("L_")).and_then(|h| u64::from_str_radix(h, 16).ok()) else { continue };
        let returns = known.entry(at).or_insert_with(|| {
            let file = &manifest.functions.iter().find(|f| f.entry == at)?.file;
            let text = std::fs::read_to_string(folder.join(file)).ok()?;
            let off = text.lines().find_map(|l| l.split_once("ret").and_then(|(_, r)| r.trim().strip_prefix('$')))?;
            off.strip_prefix("0x").map_or_else(|| off.parse().ok(), |h| i64::from_str_radix(h, 16).ok())
        });
        if let Some(n) = returns {
            out.insert(line, *n);
        }
    }
    out
}

/// What is said of `asm`'s lines, by the number of the instruction on each, as a difference counts
/// them.
fn by_instruction(asm: &str, said: &BTreeMap<usize, String>) -> BTreeMap<u64, String> {
    let is_one = |l: &str| {
        l.split_once("*/").is_some_and(|(at, code)| at.trim_start_matches("/*").trim().chars().all(|c| c.is_ascii_hexdigit()) && !code.trim().is_empty())
    };
    asm.lines().enumerate().filter(|(_, l)| is_one(l)).zip(0u64..).filter_map(|((line, _), n)| said.get(&line).map(|s| (n, s.clone()))).collect()
}

/// Put what the original's instructions in a difference reach (`reached`, by their numbers) beside
/// them, as `reached`: by each one's place in the ones shown. FDNY's builder had it on the assembly
/// at the head of its brief, and went on from the differences, which had offsets alone.
pub fn say_reached(difference: &mut Value, reached: &BTreeMap<u64, String>) {
    let say = |d: &mut Value| {
        // They are shown from the one before the first that differs.
        let (Some(index), Some(shown)) = (d["index"].as_u64(), d["original"].as_array().map(Vec::len)) else { return };
        let from = index.saturating_sub(1);
        let of: serde_json::Map<String, Value> =
            (0u64..).take(shown).filter_map(|n| reached.get(&(from + n)).map(|s| (n.to_string(), Value::String(s.clone())))).collect();
        if !of.is_empty() {
            d["reached"] = Value::Object(of);
        }
    };
    say(difference);
    difference["later"].as_array_mut().into_iter().flatten().for_each(say);
}

/// `asm` with what lies in the frame where a line reaches written after it.
fn with_frame(asm: &str, frame: &BTreeMap<usize, String>) -> String {
    let mut out = String::with_capacity(asm.len() + 512);
    for (i, line) in asm.lines().enumerate() {
        out.push_str(line);
        if let Some(said) = frame.get(&i) {
            out.push_str(&format!(" /* {said} */"));
        }
        out.push('\n');
    }
    out
}

/// The first difference of the function at `entry` in its latest score, with every one after it;
/// a brief has only the first few of those.
pub fn every_difference(folder: &Path, entry: u64) -> Option<Value> {
    let scores: Value = serde_json::from_slice(&std::fs::read(folder.join(super::roadmap::SCORES)).ok()?).ok()?;
    scores[format!("{entry:#x}")].get("first_difference").filter(|d| !d.is_null()).cloned()
}

/// The compiler hybrid.json builds with, its version and all its flags, in one line.
fn compiler_line(r: &Record) -> String {
    let flags: Vec<&str> = r.flags.iter().chain(&r.extra_flags).map(String::as_str).collect();
    format!("{}{} {}", r.compiler.family, r.compiler.version.as_ref().map(|v| format!(" {v}")).unwrap_or_default(), flags.join(" ")).trim().to_string()
}

/// The split's files a splice changes, as they were: put back to undo it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl Saved {
    /// The split's source file `source`, matched.h, hybrid.json and the scores they came to, as
    /// they are now. The scores go back with the files: left as a build of an undone answer made
    /// them, a function it broke had that lower score as the one to keep, and the next answer to
    /// break it wasn't noticed (FDNY's SetupCurrent3dDesc).
    pub fn take(folder: &Path, source: &Path) -> Saved {
        let shared = super::shared::Shared::open(folder);
        let own = [source.to_path_buf(), folder.join("hybrid.json"), folder.join(super::roadmap::SCORES)];
        let files = shared.files().iter().map(|(p, _)| folder.join(p)).chain(own).map(|p| {
            let bytes = std::fs::read(&p).ok();
            (p, bytes)
        });
        Saved { files: files.collect() }
    }

    /// Keep these files in `dir` (a copy of each and `saved.json` naming them), so a session the
    /// app was closed in the middle of can be put back when it next starts ([`Saved::kept`]).
    pub fn keep(&self, dir: &Path) -> Result<(), ToolError> {
        std::fs::create_dir_all(dir).map_err(|e| ToolError::io(dir.display(), e))?;
        let mut index = Vec::new();
        for (i, (path, bytes)) in self.files.iter().enumerate() {
            let copy = bytes.as_ref().map(|b| (format!("{i}.bin"), b));
            if let Some((name, b)) = &copy {
                craft_anything_platform::fs::write_atomic(&dir.join(name), b)?;
            }
            index.push(serde_json::json!({"path": path, "copy": copy.map(|(n, _)| n)}));
        }
        let text = serde_json::to_vec_pretty(&index).map_err(|e| ToolError::new(craft_anything_evidence::ErrorCode::Internal, e.to_string()))?;
        craft_anything_platform::fs::write_atomic(&dir.join(SAVED_INDEX), &text)
    }

    /// The files [`Saved::keep`] kept in `dir`, if it holds them all.
    pub fn kept(dir: &Path) -> Option<Saved> {
        let index: Vec<Value> = serde_json::from_slice(&std::fs::read(dir.join(SAVED_INDEX)).ok()?).ok()?;
        let mut files = Vec::new();
        for e in index {
            let path = PathBuf::from(e["path"].as_str()?);
            let bytes = match e["copy"].as_str() {
                Some(name) => Some(std::fs::read(dir.join(name)).ok()?),
                None => None,
            };
            files.push((path, bytes));
        }
        Some(Saved { files })
    }

    /// Put each file back as it was (one that wasn't there is removed).
    pub fn put_back(&self) -> Result<(), ToolError> {
        for (path, bytes) in &self.files {
            match bytes {
                Some(b) => craft_anything_platform::fs::write_atomic(path, b)?,
                None => {
                    if path.is_file() {
                        std::fs::remove_file(path).map_err(|e| ToolError::io(path.display(), e))?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// What of a split a hybrid build needs that an answer changes, and what it never does.
const CHANGING: &[&str] = &["src", "include", "hybrid.json", "reasm.json", "scores.json", "names.json", "first_pass", "tests"];
const NOT_COPIED: &[&str] = &["build", "build-skeleton", "build-hybrid", "decompiled", "context"];

/// Copy the split at `from` to `to` so that a hybrid build there touches nothing of `from`: its
/// records' paths into the split name the copy, and it has `toolchain` as its own. `again`: `to`
/// has an earlier copy, of which only what an answer changes is copied anew.
pub fn copy_split(from: &Path, to: &Path, toolchain: &Path, again: bool) -> Result<(), ToolError> {
    fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
        if from.is_dir() {
            std::fs::create_dir_all(to)?;
            for e in std::fs::read_dir(from)? {
                let e = e?;
                copy(&e.path(), &to.join(e.file_name()))?;
            }
            return Ok(());
        }
        std::fs::copy(from, to).map(|_| ())
    }
    std::fs::create_dir_all(to).map_err(|e| ToolError::io(to.display(), e))?;
    // What the copy has gained since and the split hasn't.
    for name in CHANGING.iter().filter(|n| again && !from.join(n).exists()) {
        let _ = std::fs::remove_file(to.join(name)).or_else(|_| std::fs::remove_dir_all(to.join(name)));
    }
    for e in std::fs::read_dir(from).map_err(|e| ToolError::io(from.display(), e))?.flatten() {
        let name = e.file_name();
        let named = |list: &[&str]| list.iter().any(|n| name == *n);
        if named(NOT_COPIED) || (again && !named(CHANGING)) {
            continue;
        }
        let at = to.join(&name);
        if at.is_dir() {
            std::fs::remove_dir_all(&at).map_err(|e| ToolError::io(at.display(), e))?;
        }
        copy(&e.path(), &at).map_err(|e| ToolError::io(at.display(), e))?;
    }
    if toolchain.is_file() {
        let at = to.join(crate::accuracy::TOOLCHAIN);
        std::fs::copy(toolchain, &at).map_err(|e| ToolError::io(at.display(), e))?;
    }
    let Some(mut rec) = load_record(to)? else { return Ok(()) };
    let own = |s: &mut String| *s = in_copy(s, from, to);
    rec.functions.iter_mut().for_each(|f| own(&mut f.source));
    rec.flags.iter_mut().chain(&mut rec.extra_flags).for_each(own);
    rec.env.values_mut().for_each(own);
    let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&to.join("hybrid.json"), &bytes)
}

/// `text` (a path, or a flag holding one) with `from` in it named as `to`, however its slashes
/// and, on Windows, its case are written.
pub(super) fn in_copy(text: &str, from: &Path, to: &Path) -> String {
    let plain = |s: &str| {
        let s = s.replace('\\', "/");
        if cfg!(windows) { s.to_ascii_lowercase() } else { s }
    };
    let (whole, part) = (plain(text), plain(&from.display().to_string()));
    match whole.find(&part) {
        Some(at) if !whole[at + part.len()..].starts_with(|c: char| c != '/' && c != '"') => {
            format!("{}{}{}", &text[..at], to.display(), &text[at + part.len()..])
        }
        _ => text.to_string(),
    }
}

/// Whether `path` is a file of the split at `folder` itself, with no way out of it (`..`).
pub fn own_file(folder: &Path, path: &Path) -> bool {
    path.starts_with(folder) && !path.components().any(|c| c == std::path::Component::ParentDir)
}

/// Whether the function in `answer` (called one of `names`) declares locals that
/// `native_match_shuffle` could put in another order.
pub fn has_orders(answer: &str, names: &[String]) -> bool {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    parse_answer(answer, &names).is_ok_and(|a| super::shuffle::locals(&a.definition).is_some())
}

/// `answer` with its function's definition as the split at `folder` now has it for `entry`: the
/// order of locals the shuffler kept there. `None` when either can't be found.
pub fn reordered(answer: &str, folder: &Path, entry: u64, names: &[String]) -> Option<String> {
    let rec = load_record(folder).ok()??;
    let f = rec.functions.iter().find(|f| f.entry == entry)?;
    let path = Path::new(&f.source);
    let text = std::fs::read_to_string(if path.is_absolute() { path.to_path_buf() } else { folder.join(path) }).ok()?;
    let now = definition_in(&text, std::slice::from_ref(&f.symbol))?;
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let was = parse_answer(answer, &names).ok()?.definition;
    answer.contains(was.trim()).then(|| answer.replacen(was.trim(), now.trim(), 1))
}

/// A function of the program's own that matches from source, as a benchmark takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub entry: u64,
    pub name: String,
    pub language: &'static str,
    pub insns: u32,
    /// Its jumps within itself, and the places they go to.
    pub branches: u32,
    pub labels: u32,
}

/// The functions of a split a benchmark can run on, by entry, and what it leaves out, with why.
#[derive(Debug, Clone, Default)]
pub struct KnownFunctions {
    pub functions: Vec<Known>,
    pub left_out: Vec<String>,
}

/// The functions of the split at `folder` that match from source this module can take apart.
pub fn known(folder: &Path) -> Result<KnownFunctions, ToolError> {
    let rec = load_record(folder)?.ok_or_else(|| ToolError::invalid("This split has no hybrid build (hybrid.json) yet, so nothing in it matches"))?;
    let program_cpp = split_is_cpp(folder);
    let mut out = KnownFunctions::default();
    for r in rows(folder)?.iter().filter(|r| r.state == State::Matched) {
        let Some(f) = rec.functions.iter().find(|f| f.entry == r.entry) else { continue };
        let language = match super::lookup::language_of(&f.source, program_cpp) {
            Some(l) if l.taken_apart => l.name,
            l => {
                out.left_out.push(format!("{} at {:#x}: {} isn't taken apart here", r.name, r.entry, l.map_or(f.source.as_str(), |l| l.name)));
                continue;
            }
        };
        let asm = std::fs::read_to_string(folder.join(&r.file)).unwrap_or_default();
        let lines = instructions_only(&asm);
        let labels = lines.lines().filter(|l| l.starts_with(".L_")).count();
        let branches = lines.lines().filter(|l| !l.starts_with(".L_") && l.contains(".L_")).count();
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        out.functions.push(Known { entry: r.entry, name: f.symbol.clone(), language, insns: r.insns, branches: count(branches), labels: count(labels) });
    }
    out.functions.sort_by_key(|k| k.entry);
    Ok(out)
}

/// Take `known`'s source out of the split at `folder`: its assembly line stands in its file's
/// place for it again, and hybrid.json builds it from its assembly. Its name keeps its address,
/// and its prototype and types stay in matched.h, as the source of others uses them.
pub fn hide(folder: &Path, known: &Known) -> Result<(), ToolError> {
    let mut rec = load_record(folder)?.ok_or_else(|| ToolError::invalid("This split has no hybrid build (hybrid.json) yet"))?;
    let at = rec.functions.iter().position(|f| f.entry == known.entry).ok_or_else(|| ToolError::invalid(format!("{:#x} isn't in hybrid.json", known.entry)))?;
    let f = rec.functions.remove(at);
    let asm = load_manifest(folder)?.functions.into_iter().find(|m| m.entry == known.entry).map(|m| m.file).unwrap_or_default();
    let path = if Path::new(&f.source).is_absolute() { PathBuf::from(&f.source) } else { folder.join(&f.source) };
    if !own_file(folder, &path) {
        return Err(ToolError::invalid(format!("{}'s source is {}, outside the split, so it isn't changed", f.symbol, path.display())));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| ToolError::io(path.display(), e))?;
    let definition = definition_in(&text, &[f.symbol.clone(), f.name.clone()])
        .ok_or_else(|| ToolError::invalid(format!("{} has no definition of {}", path.display(), f.symbol)))?;
    let line = format!("{}(\"{asm}\");", super::hybrid::SPLIT_ASM_MACRO);
    let text = text.replacen(definition, &line, 1);
    rec.symbols.entry(f.symbol).or_insert(known.entry);
    let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&path, text.as_bytes())?;
    craft_anything_platform::fs::write_atomic(&folder.join("hybrid.json"), &bytes)?;
    let mut scores = super::roadmap::read_scores(folder);
    scores.remove(&format!("{:#x}", known.entry));
    super::roadmap::write_scores(folder, &scores);
    Ok(())
}

/// Whether a function the split at `folder` builds from source has no score.
pub fn unscored(folder: &Path) -> bool {
    let Ok(Some(rec)) = load_record(folder) else { return false };
    let scores = super::roadmap::read_scores(folder);
    rec.functions.iter().any(|f| f.from == "c" && !scores.contains_key(&format!("{:#x}", f.entry)))
}

/// The index of the files [`Saved::keep`] keeps.
const SAVED_INDEX: &str = "saved.json";

/// A `typedef struct TAG { … } NAME;` whose members use NAME, which C hasn't declared yet inside
/// the braces, with those uses written `struct TAG`: the same type, and it compiles (FDNY's
/// geRDriver_THandle with its Prev and Next failed three answers in a row as the model wrote it).
fn own_name_by_tag(text: &str) -> String {
    let words = |s: &str| s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let (Some(open), Some(close)) = (text.find('{'), text.rfind('}')) else { return text.to_string() };
    let head = words(&text[..open]);
    let (kind, tag) = match head.as_slice() {
        [t, k, tag] if t == "typedef" && (k == "struct" || k == "union") => (k.clone(), tag.clone()),
        _ => return text.to_string(),
    };
    let Some(name) = words(&text[close..]).into_iter().next() else { return text.to_string() };
    let body = &text[open..close];
    let mut out = String::with_capacity(text.len() + 16);
    let mut last = 0;
    let b = body.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0;
    while let Some(at) = body[i..].find(name.as_str()).map(|a| a + i) {
        let end = at + name.len();
        let whole = (at == 0 || !ident(b[at - 1])) && (end == b.len() || !ident(b[end]));
        let tagged = body[..at].trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next() == Some(kind.as_str());
        if whole && !tagged {
            out.push_str(&body[last..at]);
            out.push_str(&format!("{kind} {tag}"));
            last = end;
        }
        i = end;
    }
    if last == 0 {
        return text.to_string();
    }
    out.push_str(&body[last..]);
    format!("{}{out}{}", &text[..open], &text[close..])
}

/// What a splice did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spliced {
    /// The split's source file the definition went in.
    pub source: PathBuf,
    /// Declarations in matched.h whose text changed.
    pub changed: Vec<String>,
}

/// Put `answer` in place for `next`: its definition into the split's source file, in place of the
/// function's `INCLUDE_ASM` line or of its earlier C (every copy of it), and its declarations into
/// matched.h (one of each name; a copy of one left in the source file is taken out, as matched.h
/// now has it). The source file includes matched.h after context.h.
pub fn splice(folder: &Path, next: &Next, answer: &Answer) -> Result<Spliced, String> {
    let source = next.source.clone().ok_or_else(|| {
        format!("No file in {}/src has {}'s INCLUDE_ASM line, and hybrid.json has no C for it, so there's nowhere to put its C.", folder.display(), next.name)
    })?;
    let text = std::fs::read_to_string(&source).map_err(|e| format!("{} can't be read: {e}", source.display()))?;
    let mut names = names_of(folder, next);
    // Another function's name would take its place: each function keeps a name of its own.
    let taken_in_record = load_record(folder).ok().flatten().is_some_and(|r| r.functions.iter().any(|f| f.entry != next.entry && f.symbol == answer.symbol));
    let taken_in_file = !names.contains(&answer.symbol) && definition_in(&text, std::slice::from_ref(&answer.symbol)).is_some();
    if taken_in_record || taken_in_file {
        return Err(format!("Another of the program's functions is already called {}: give this one a name of its own.", answer.symbol));
    }
    names.push(answer.symbol.clone());
    let old = super::shared::Shared::open(folder);
    let (out, header, changed) = splice_text(&text, &old, &names, &next.asm_file, answer)
        .ok_or_else(|| format!("{} has neither {}'s INCLUDE_ASM line nor its C.", source.display(), next.name))?;
    header.write(folder)?;
    craft_anything_platform::fs::write_atomic(&source, out.as_bytes()).map_err(|e| e.message)?;
    Ok(Spliced { source, changed })
}

/// `answer` put in place in a source file's `text` and matched.h's (`header`), as [`splice`] does:
/// both, and the declarations that changed. `names`: the function's, the answer's own among them.
/// None when the file has neither the function's stub nor its C.
pub(super) fn splice_text(
    text: &str,
    shared: &super::shared::Shared,
    names: &[String],
    asm_file: &str,
    answer: &Answer,
) -> Option<(String, super::shared::Shared, Vec<String>)> {
    let declared: BTreeSet<&str> = answer.declarations.iter().map(|(k, _)| k.as_str()).collect();
    let found = items(text);
    let ours = |i: &Item| match i.kind {
        Kind::Definition => names.iter().any(|n| i.key == *n || i.key.rsplit("::").next() == Some(n.as_str())),
        Kind::AsmStub => i.key == asm_file,
        Kind::Declaration => declared.contains(i.key.as_str()) && i.key != "decl ",
        Kind::Directive => false,
    };
    let gone: Vec<&Item> = found.iter().filter(|i| ours(i)).collect();
    let at = gone.iter().find(|i| i.kind == Kind::Definition).or_else(|| gone.iter().find(|i| i.kind == Kind::AsmStub)).map(|i| i.start)?;
    let mut out = String::with_capacity(text.len() + answer.definition.len());
    let mut pos = 0;
    for i in &gone {
        out.push_str(&text[pos..i.start]);
        if i.start == at {
            out.push_str(answer.definition.trim());
        }
        pos = i.end;
        // A piece taken out takes the rest of its line with it when nothing else is on it.
        if i.start != at {
            let rest = &text[pos..];
            if let Some(nl) = rest.find('\n')
                && rest[..nl].trim().is_empty()
            {
                pos += nl + 1;
            }
        }
    }
    out.push_str(&text[pos..]);
    if !out.contains(INCLUDE_LINE) {
        out = match out.find("include/context.h\"").and_then(|i| out[i..].find('\n').map(|n| i + n + 1)) {
            Some(after) => format!("{}{INCLUDE_LINE}\n{}", &out[..after], &out[after..]),
            None => format!("{INCLUDE_LINE}\n{out}"),
        };
    }
    let mut shared = shared.clone();
    shared.edit(|t| with_own_return(t, answer));
    let changed = shared.merge(&with_own_prototype(answer));
    Some((out, shared, changed))
}

/// An answer's declarations with the function's own prototype, as its definition gives it, in
/// place of any other: an earlier answer that called it guessed one, and that guess left in
/// matched.h clashed with the real definition (FDNY's Create3DTHandle).
fn with_own_prototype(answer: &Answer) -> Vec<(String, String)> {
    let key = format!("decl {}", answer.symbol);
    let mut decls: Vec<(String, String)> = answer.declarations.iter().filter(|(k, _)| *k != key).cloned().collect();
    let head = answer.definition.split('{').next().unwrap_or("").trim();
    let member = head.split('(').next().is_some_and(|n| n.contains("::"));
    if !head.is_empty() && head.contains('(') && !member {
        decls.push((key, format!("{};", head.trim_start_matches("static ").trim())));
    }
    decls
}

/// Declare a class's function in its class as the answer defines it, where the class (the answer's
/// or matched.h's) doesn't have it so. Only one named by its address: there is one of those, so what
/// it is declared to take is a guess the definition settles. One in twenty of FDNY's failed answers
/// was refused for this alone, and seven of its local models' first 23.
pub fn declare_in_class(folder: &Path, answer: &mut Answer) {
    let header = super::shared::text(folder);
    declared_in_class(&header, answer);
}

fn declared_in_class(header: &str, answer: &mut Answer) -> Option<()> {
    let head = strip_comments(answer.definition.split('{').next().unwrap_or_default()).split_whitespace().collect::<Vec<_>>().join(" ");
    // What a constructor starts its members with isn't its declaration; it has no address in its name.
    let (before, rest) = head.split_once('(')?;
    let (typed, name) = before.trim_end().rsplit_once("::")?;
    address_in_name(name)?;
    let class = typed.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
    let returns = typed[..typed.len() - class.len()].trim().trim_end_matches("__thiscall").trim();
    if returns.is_empty() {
        return None;
    }
    let is_it = |k: &str, text: &str| text.contains('{') && ["class ", "struct "].iter().any(|w| k.strip_prefix(w) == Some(class));
    let given = answer.declarations.iter().position(|(k, text)| is_it(k, text));
    let (key, text) = match given {
        Some(n) => answer.declarations[n].clone(),
        None => items(header).into_iter().map(|i| (i.key.clone(), header[i.start..i.end].to_string())).find(|(k, text)| is_it(k, text))?,
    };
    let members = member_functions(&text);
    let said = format!("{returns} {name}({rest}");
    if members.iter().any(|m| m.name == name && parameter_types(&m.text) == parameter_types(&said)) {
        return None;
    }
    let new = match members.iter().find(|m| m.name == name && text.matches(&m.text).count() == 1) {
        Some(m) => text.replacen(&m.text, &format!("{}{said}", if m.text.starts_with("virtual ") { "virtual " } else { "" }), 1),
        // Its body may be in the class.
        None if identifiers(&text).contains(name) => return None,
        None => {
            let end = text.rfind('}')?;
            format!("{}public: {said}; {}", &text[..end], &text[end..])
        }
    };
    match given {
        Some(n) => answer.declarations[n].1 = new,
        None => answer.declarations.push((key, new)),
    }
    Some(())
}

/// `header` with what the answer's function returns, when that is a class's, as its definition says:
/// the class came from an earlier answer's guess, and one that corrected it didn't compile (FDNY's
/// CRocRender::sub_494ad0, an `int` that two answers made a `char` and a `bool`). Where the answer
/// gives the class itself, that says it.
fn with_own_return(header: &str, answer: &Answer) -> String {
    let head = strip_comments(answer.definition.split('{').next().unwrap_or_default()).split_whitespace().collect::<Vec<_>>().join(" ");
    let own = || {
        let (before, _) = head.split_once('(')?;
        let (typed, name) = before.trim_end().rsplit_once("::")?;
        let class = typed.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
        let returns = typed[..typed.len() - class.len()].trim().trim_end_matches("__thiscall").trim();
        let is_it = |k: &str| ["class ", "struct "].iter().any(|w| k.strip_prefix(w) == Some(class));
        if returns.is_empty() || answer.declarations.iter().any(|(k, _)| is_it(k)) {
            return None;
        }
        let i = items(header).into_iter().find(|i| is_it(&i.key) && header[i.start..i.end].contains('{'))?;
        let text = &header[i.start..i.end];
        let m = member_functions(text).into_iter().find(|m| m.name == name && parameter_types(&m.text) == parameter_types(&head))?;
        let at = m.text.find(&format!("{name}("))?;
        let said = m.text[..at].trim();
        let kept = if said.starts_with("virtual ") { "virtual " } else { "" };
        if said.trim_start_matches("virtual ") == returns || !text.contains(&m.text) {
            return None;
        }
        let class = text.replacen(&m.text, &format!("{kept}{returns} {}", &m.text[at..]), 1);
        Some(format!("{}{class}{}", &header[..i.start], &header[i.end..]))
    };
    own().unwrap_or_else(|| header.to_string())
}

/// Whether `name` is a function's own copy of a shared one.
fn own_copy(name: &str) -> bool {
    super::hybrid::shared_name(name) != name
}

/// `code`, an answer for `next` whose declarations `changed` ones the split at `folder` has, with
/// copies of its own of those: each named after the function (`CString_in_sub_483f20`), as is
/// every one it repeats that uses them. Names say nothing to the compiler of what to make, so it
/// is the same function, and the others keep the declarations they were written with. For an answer
/// that doesn't hold up beside them: the shared ones are earlier answers' guesses, and FDNY's
/// functions each needed another CString. None when it changed nothing that can have a copy.
///
/// `itself`: the function goes by a name of its own too, where what it takes or returns is what
/// changed: FDNY's sub_450a70 calls sub_483f20 as an earlier answer guessed it, and every answer
/// that said what sub_483f20 really takes was undone for breaking it.
pub fn own_copies(folder: &Path, next: &Next, answer: &Answer, changed: &[String], code: &str, itself: bool) -> Option<String> {
    const COPIED: &[&str] = &["class", "struct", "union", "enum", "typedef", "decl", "#define", "fwd"];
    let named = |key: &str| -> Option<String> {
        let (kind, _) = key.split_once(' ')?;
        let name = key.rsplit(' ').next()?;
        // `operator new` is known by its last word, which is the language's.
        let its_own = !["new", "delete", "operator"].contains(&name);
        (COPIED.contains(&kind) && its_own && !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then(|| name.to_string())
    };
    let header = super::shared::text(folder);
    let shared: BTreeSet<String> = items(&header).iter().filter_map(|i| named(&kept_as(i, &header))).collect();
    // The function itself has one name.
    let mut its = names_of(folder, next);
    its.push(answer.symbol.clone());
    // One declared for the answer isn't in its C, so a copy's name would have no declaration there
    // (FDNY's answers were told LogLastError was undeclared, over what was wrong with them).
    let given: BTreeSet<String> = answer.declarations.iter().filter_map(|(k, _)| named(k)).collect();
    let mut own: BTreeSet<String> = changed.iter().filter_map(|k| named(k)).filter(|n| given.contains(n) && !its.contains(n)).collect();
    // What it uses and doesn't repeat: a class based on a changed one, or a function that takes
    // one, is no use to it unless it goes by the copy too.
    let unsaid: Vec<(String, &str)> = reached(&header, code).into_iter().filter_map(|(i, text)| Some((named(&kept_as(&i, &header))?, text))).collect();
    // A variable the answer gives another type: matched.h's own code is written for the one it has,
    // and stays with it. A draft's `char DAT_00501908[]` was put into FDNY's string class, which
    // no longer compiled. Unless its type has a copy: that code has one too, and takes the variable's.
    let variables: BTreeMap<String, &str> = answer
        .declarations
        .iter()
        .filter(|(k, text)| k.starts_with("decl ") && !text.contains('('))
        .filter_map(|(k, text)| Some((named(k)?, text.as_str())))
        .collect();
    let types_of = |own: &BTreeSet<String>| -> BTreeSet<String> {
        let stays = |n: &String| variables.get(n).is_some_and(|text| !identifiers(text).iter().any(|w| w != n && own.contains(*w)));
        own.iter().filter(|n| !stays(n)).cloned().collect()
    };
    loop {
        let types = types_of(&own);
        let uses = |text: &str| identifiers(text).iter().any(|w| own.contains(*w));
        let uses_type = |text: &str| identifiers(text).iter().any(|w| types.contains(*w));
        let more: Vec<String> = answer
            .declarations
            .iter()
            .filter_map(|(k, text)| named(k).map(|n| (n, text.as_str())))
            .filter(|(n, text)| shared.contains(n) && uses(text))
            .chain(unsaid.iter().map(|(n, text)| (n.clone(), *text)).filter(|(_, text)| uses_type(text)))
            .filter(|(n, _)| !own.contains(n) && !its.contains(n))
            .map(|(n, _)| n)
            .collect();
        if more.is_empty() {
            break;
        }
        own.extend(more);
    }
    let own_key = format!("decl {}", answer.symbol);
    if itself {
        // A class's function is called through its class, and one renamed already gains nothing.
        let plain = !answer.definition.split('(').next().unwrap_or_default().contains("::");
        if !plain || own_copy(&answer.symbol) || !changed.contains(&own_key) {
            return None;
        }
        own.insert(answer.symbol.clone());
    }
    if own.is_empty() {
        return None;
    }
    let suffix = format!("{}{:x}", super::hybrid::OWN_COPY, next.entry);
    let copied: String = unsaid.iter().filter(|(n, _)| own.contains(n)).map(|(_, text)| format!("{text}\n\n")).collect();
    Some(renamed(&copied, &types_of(&own), &suffix) + &renamed(code, &own, &suffix))
}

/// `code` with `suffix` after each of `names` in it, except in comments, strings and #includes.
fn renamed(code: &str, names: &BTreeSet<String>, suffix: &str) -> String {
    let b = code.as_bytes();
    let mut out = String::with_capacity(code.len() + 256);
    let mut at = 0;
    while at < b.len() {
        let start = at;
        if code[at..].starts_with("/*") {
            at = code[at + 2..].find("*/").map_or(b.len(), |e| at + e + 4);
        } else if code[at..].starts_with("//") || code[at..].starts_with("#include") {
            at = code[at..].find('\n').map_or(b.len(), |e| at + e);
        } else if b[at] == b'"' || b[at] == b'\'' {
            at = skip_literal(b, at).clamp(at + 1, b.len());
            while !code.is_char_boundary(at) {
                at += 1;
            }
        } else if b[at].is_ascii_alphanumeric() || b[at] == b'_' {
            while at < b.len() && (b[at].is_ascii_alphanumeric() || b[at] == b'_') {
                at += 1;
            }
        } else {
            at += code[at..].chars().next().map_or(1, char::len_utf8);
        }
        out.push_str(&code[start..at]);
        if names.contains(&code[start..at]) {
            out.push_str(suffix);
        }
    }
    out
}

/// A build's words for the model that wrote `code`, which knows its declarations by their own names.
pub fn without_own_copies(text: &str, entry: u64) -> String {
    text.replace(&format!("{}{entry:x}", super::hybrid::OWN_COPY), "")
}

/// The function's best C (`best`) by the names an answer written as `code` knows it by: its first
/// session was shown it before its declarations had copies of their own. By those, an answer that
/// left out `extern char DAT_00501908[]` as shown had matched.h's structure of that name instead,
/// and one for FDNY's sub_4758f0 didn't compile.
pub fn as_first_shown(best: &str, code: &str, entry: u64) -> String {
    if code.contains(&format!("{}{entry:x}", super::hybrid::OWN_COPY)) { best.to_string() } else { without_own_copies(best, entry) }
}

/// Record `next`'s C in hybrid.json: built from `source` under `symbol`, with `symbols` added.
/// `false` when the split has no hybrid.json yet (the first build makes it, from its call).
pub fn register(folder: &Path, next: &Next, source: &Path, symbol: &str, symbols: &BTreeMap<String, u64>) -> Result<bool, ToolError> {
    let Some(mut rec) = load_record(folder)? else { return Ok(false) };
    let alone = rec.functions.iter().any(|f| f.entry == next.entry && f.alone);
    rec.functions.retain(|f| f.entry != next.entry);
    rec.functions.push(super::hybrid::Function {
        alone,
        entry: next.entry,
        name: next.split_name.clone(),
        source: source.display().to_string(),
        symbol: symbol.to_string(),
        from: "c".into(),
        end: None,
        copies: BTreeMap::new(),
    });
    for (name, at) in symbols {
        if super::hybrid::symbol_ok(name) {
            rec.symbols.insert(name.clone(), *at);
        }
    }
    let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&folder.join("hybrid.json"), &bytes)?;
    Ok(true)
}

/// Have hybrid.json's functions at `entries` compiled `alone`, or with the split's others in sight.
/// Whether that changed any.
pub fn set_alone(folder: &Path, entries: &[u64], alone: bool) -> bool {
    let Ok(Some(mut rec)) = load_record(folder) else { return false };
    let mut changed = false;
    for f in rec.functions.iter_mut().filter(|f| entries.contains(&f.entry) && f.alone != alone) {
        (f.alone, changed) = (alone, true);
    }
    let bytes = serde_json::to_vec_pretty(&rec).ok();
    changed && bytes.is_some_and(|b| craft_anything_platform::fs::write_atomic(&folder.join("hybrid.json"), &b).is_ok())
}

/// Of the functions at `entries`, those whose instructions [`super::inlined`] says something of.
pub fn explained(folder: &Path, entries: &[u64]) -> BTreeSet<u64> {
    let (Ok(manifest), false) = (load_manifest(folder), entries.is_empty()) else { return BTreeSet::new() };
    let says = |file: &str| {
        std::fs::read_to_string(folder.join(file))
            .is_ok_and(|asm| !super::inlined::chosen_registers(&asm).is_empty() || !super::inlined::library_calls(&asm).is_empty())
    };
    manifest.functions.iter().filter(|f| entries.contains(&f.entry) && says(&f.file)).map(|f| f.entry).collect()
}

/// Whether `code` for `next` comes nearer compiled the other way ([`super::quick::Quick::other_way`]).
pub fn other_way(folder: &Path, next: &Next, code: &str) -> Option<bool> {
    let quick = super::quick::Quick::open(folder, next, 1, std::sync::Arc::new(|| false)).ok()?;
    quick.other_way(code)
}

/// The name C wrote for a name as an object has it: `_f`, `_f@12` and `@f@8` are `f`, and a
/// Microsoft C++ name (`?sub_43baa0@@YAXPAUTCamera@@PAIH@Z`, `?g_Camera@@3PAUTCamera@@A`) is its
/// function's or variable's own name, without classes.
pub fn bare_name(decorated: &str) -> String {
    if decorated.starts_with('?') {
        let q = msvc_qualified(decorated).unwrap_or_else(|| decorated.trim_start_matches('?').split('@').next().unwrap_or_default().to_string());
        return q.rsplit("::").next().unwrap_or(&q).to_string();
    }
    let d = decorated.strip_prefix("__imp_").unwrap_or(decorated);
    d.trim_start_matches(['_', '@']).split('@').next().unwrap_or(d).to_string()
}

/// The address the program's name `bare` stands for: one it carries (`sub_43d300`), or the name
/// table's.
fn address_of(table: &BTreeMap<u64, Named>, bare: &str) -> Option<u64> {
    // A library's names are its objects' (`_malloc`), and a call to one leaves the C name's own
    // decoration undefined (`__malloc`): both are compared bare (FDNY's Create3DTHandle and
    // Create2DTHandle failed to link on `__malloc`).
    let bare = super::hybrid::shared_name(bare);
    address_in_name(bare)
        .or_else(|| table.iter().find(|(_, n)| n.name == bare).map(|(a, _)| *a))
        .or_else(|| table.iter().find(|(_, n)| n.from == NameFrom::Library && bare_name(&n.name) == bare).map(|(a, _)| *a))
}

/// The addresses comments give the member functions declared in `header`'s classes
/// (`~CString(); /* 0x4011c0 */`), by qualified name (`CString::~CString`), where the program has a
/// function: a constructor or destructor can't carry its address in its name, and without this
/// FDNY's models had no way to call one, so their C failed to link answer after answer. Overloads
/// given different addresses keep them all, each with how its parameters end a decorated name.
fn member_addresses(header: &str, table: &BTreeMap<u64, Named>) -> BTreeMap<String, Vec<(u64, Option<String>)>> {
    let mut found: BTreeMap<String, Vec<(u64, Option<String>)>> = BTreeMap::new();
    for i in items(header) {
        let Some(class) = ["class ", "struct ", "union "].iter().find_map(|k| i.key.strip_prefix(k)) else { continue };
        for m in member_functions(&header[i.start..i.end]) {
            if let Some(a) = m.address.filter(|a| table.contains_key(a)) {
                // The call operator's own brackets aren't its parameters'.
                let takes = parameter_types(&m.text.replacen("operator()", "operator", 1));
                found.entry(format!("{class}::{}", m.name)).or_default().push((a, decorated_end(class, &takes)));
            }
        }
    }
    found
}

/// A member function a class declares without its body.
struct Member {
    name: String,
    /// Its declaration, without comments.
    text: String,
    /// The address a comment after it gives.
    address: Option<u64>,
}

/// The member functions the class `text` declares without their bodies.
fn member_functions(text: &str) -> Vec<Member> {
    let b = text.as_bytes();
    let mut found = Vec::new();
    // What a member's declaration has so far, without comments and bodies.
    let (mut at, mut depth, mut member) = (0, 0usize, String::new());
    while at < b.len() {
        match b[at] {
            b'/' if b.get(at + 1) == Some(&b'*') => {
                at = text[at + 2..].find("*/").map_or(b.len(), |e| at + e + 4);
                continue;
            }
            b'/' if b.get(at + 1) == Some(&b'/') => {
                at = text[at..].find('\n').map_or(b.len(), |e| at + e);
                continue;
            }
            b'"' | b'\'' => {
                at = skip_literal(b, at).max(at + 1);
                continue;
            }
            b'{' => {
                depth += 1;
                if depth == 1 {
                    member.clear();
                }
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    member.clear();
                }
            }
            b';' if depth == 1 => {
                // Past an access label, which isn't the declaration's.
                let own = ["public:", "protected:", "private:"].iter().filter_map(|l| member.rfind(l).map(|p| p + l.len())).max().unwrap_or(0);
                let own = member[own..].split_whitespace().collect::<Vec<_>>().join(" ");
                let name =
                    own.split_once('(').and_then(|(head, _)| head.trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '~')).next());
                if let Some(name) = operator_in(&own).or_else(|| name.filter(|n| !n.is_empty()).map(str::to_string)) {
                    found.push(Member { name, address: address_after(&text[at + 1..]), text: own });
                }
                member.clear();
            }
            c if depth == 1 => member.push(char::from(c)),
            _ => {}
        }
        at += 1;
    }
    found
}

/// The operators a class has as functions, by their code in a Microsoft C++ name (`??6X@@…` is
/// `X::operator<<`).
const OPERATORS: &[(char, &str)] = &[
    ('4', "="),
    ('5', ">>"),
    ('6', "<<"),
    ('7', "!"),
    ('8', "=="),
    ('9', "!="),
    ('A', "[]"),
    ('C', "->"),
    ('D', "*"),
    ('E', "++"),
    ('F', "--"),
    ('G', "-"),
    ('H', "+"),
    ('I', "&"),
    ('K', "/"),
    ('L', "%"),
    ('M', "<"),
    ('N', "<="),
    ('O', ">"),
    ('P', ">="),
    ('R', "()"),
    ('X', "*="),
    ('Y', "+="),
    ('Z', "-="),
];

/// The operator a member's declaration declares (`operator<<`), if it is one of [`OPERATORS`].
fn operator_in(declaration: &str) -> Option<String> {
    let (_, after) = declaration.split_once("operator")?;
    let after = after.trim_start();
    let sign = if after.starts_with("()") { "()" } else { after.split_once('(')?.0.trim_end() };
    OPERATORS.iter().any(|(_, o)| *o == sign).then(|| format!("operator{sign}"))
}

/// A decorated name's function with its class (`X::~X`, `X::operator<<`).
fn member_name(decorated: &str) -> Option<String> {
    if let Some(rest) = decorated.strip_prefix("??")
        && let Some((_, sign)) = OPERATORS.iter().find(|(c, _)| rest.starts_with(*c))
    {
        let class = super::hybrid::msvc_qualified(&format!("?{}", &rest[1..]))?;
        return Some(format!("{class}::operator{sign}"));
    }
    super::hybrid::msvc_qualified(decorated)
}

/// Where a decorated name has `U` for a struct and `V` for a class, which a parameter's text
/// doesn't tell.
const CLASS_OR_STRUCT: char = '\u{1}';

/// How the decorated name of a function of `class` ends when it takes `types` ([`parameter_types`]),
/// `constchar*,int` is `PBDH@Z`. None for a type it can't say.
fn decorated_end(class: &str, types: &str) -> Option<String> {
    fn one(class: &str, t: &str) -> Option<String> {
        const PLAIN: &[(&str, &str)] = &[
            ("bool", "_N"),
            ("char", "D"),
            ("signedchar", "C"),
            ("unsignedchar", "E"),
            ("short", "F"),
            ("unsignedshort", "G"),
            ("int", "H"),
            ("unsignedint", "I"),
            ("unsigned", "I"),
            ("long", "J"),
            ("unsignedlong", "K"),
            ("float", "M"),
            ("double", "N"),
            ("void", "X"),
        ];
        for (sign, code) in [('*', 'P'), ('&', 'A')] {
            if let Some(to) = t.strip_suffix(sign) {
                let bare = to.strip_prefix("const").filter(|b| !b.ends_with(['*', '&']));
                return Some(format!("{code}{}{}", if bare.is_some() { 'B' } else { 'A' }, one(class, bare.unwrap_or(to))?));
            }
        }
        let t = ["const", "struct", "class"].iter().fold(t, |t, k| t.strip_prefix(k).unwrap_or(t));
        if let Some((_, code)) = PLAIN.iter().find(|(p, _)| *p == t) {
            return Some((*code).to_string());
        }
        // The class's own name is already in the decorated one, which then says only which it was.
        let plain = !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        plain.then(|| if t == class { format!("{CLASS_OR_STRUCT}0@") } else { format!("{CLASS_OR_STRUCT}{t}@@") })
    }
    if types.is_empty() {
        return Some("XZ".into());
    }
    let codes: Option<String> = types.split(',').map(|t| one(class, t)).collect();
    codes.map(|c| c + "@Z")
}

/// A member function's parameters' types, as far as their text says them: names and defaults left
/// out, so the same function declared with other names is the same.
fn parameter_types(declaration: &str) -> String {
    let inside = declaration.split_once('(').map_or("", |(_, r)| r.rsplit_once(')').map_or(r, |(i, _)| i));
    let one = |p: &str| {
        let p = p.split('=').next().unwrap_or(p).trim();
        let head = p.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').trim_end();
        let kept = if head.is_empty() || matches!(head, "const" | "struct" | "class" | "union" | "enum" | "unsigned" | "signed") { p } else { head };
        kept.chars().filter(|c| !c.is_whitespace()).collect::<String>()
    };
    let types = inside.split(',').map(one).collect::<Vec<_>>().join(",");
    if types == "void" { String::new() } else { types }
}

/// The class `new` with the member functions `old`, the same class before it, declared and it
/// doesn't, which other functions' C calls or defines: FDNY's answers each wrote SArray and
/// CStringRef again with only what they used themselves, and the C that used the rest stopped
/// compiling. A declaration changes nothing of the class's layout or of what the compiler makes for
/// it, so only plain ones are kept: a constructor, destructor, operator or virtual one would.
fn with_members_of(class: &str, old: &str, new: &str) -> String {
    if !(old.contains('{') && new.contains('{')) {
        return new.to_string();
    }
    let has: BTreeSet<(String, String)> = member_functions(new).into_iter().map(|m| (m.name, parameter_types(&m.text))).collect();
    // One it defines in the class is there too, whatever its parameters.
    let defined = |name: &str| identifiers(new).contains(name) && !has.iter().any(|(n, _)| n == name);
    let missing: Vec<Member> = member_functions(old)
        .into_iter()
        .filter(|m| m.name != class && !m.name.starts_with('~') && !m.text.contains("operator") && !m.text.contains('='))
        .filter(|m| !["virtual ", "friend ", "typedef "].iter().any(|k| m.text.contains(k)) && !m.text.contains("(*"))
        .filter(|m| !has.contains(&(m.name.clone(), parameter_types(&m.text))) && !defined(&m.name))
        .collect();
    let Some(close) = new.rfind('}').filter(|_| !missing.is_empty()) else { return new.to_string() };
    let mut text = format!("{}\npublic:\n", new[..close].trim_end());
    for m in &missing {
        let address = m.address.map(|a| format!(" /* {a:#x} */")).unwrap_or_default();
        text.push_str(&format!("    {};{address}\n", m.text));
    }
    text + &new[close..]
}

/// The addresses matched.h's classes give the member function `decorated` names, if any: of
/// overloads, the one that takes what `decorated` says, where that tells them apart (FDNY's
/// ErrorReporter has two `operator<<` the program calls).
fn member_address(members: &BTreeMap<String, Vec<(u64, Option<String>)>>, decorated: &str) -> Option<BTreeSet<u64>> {
    let given = members.get(&member_name(decorated)?)?;
    let all: BTreeSet<u64> = given.iter().map(|(a, _)| *a).collect();
    if all.len() < 2 {
        return Some(all);
    }
    let fits = |end: &str| {
        let mut name = decorated.chars().rev();
        end.chars().rev().all(|e| name.next().is_some_and(|d| d == e || (e == CLASS_OR_STRUCT && matches!(d, 'U' | 'V'))))
    };
    let longest = given.iter().filter_map(|(_, e)| e.as_deref().filter(|e| fits(e))).map(str::len).max();
    let one: BTreeSet<u64> = given.iter().filter(|(_, e)| e.as_deref().is_some_and(|e| fits(e) && Some(e.len()) == longest)).map(|(a, _)| *a).collect();
    Some(if one.len() == 1 { one } else { all })
}

/// Linking by the names the C really uses, done by small model mode: each name a failed link
/// left undefined, and each the function at `entry`'s compiled object uses without defining
/// (however the compiler decorated or mangled it), that stands for one of the program's functions
/// or data, with its address for hybrid.json's symbols.
pub fn addresses_for(folder: &Path, entry: u64, undefined: &[String]) -> BTreeMap<String, u64> {
    let table = name_table(folder);
    let members = member_addresses(&super::shared::text(folder), &table);
    let mut out = BTreeMap::new();
    let mut names: BTreeSet<String> = undefined.iter().cloned().collect();
    names.extend(object_undefined(folder, entry));
    for name in names {
        let member = member_address(&members, &name).filter(|a| a.len() == 1).and_then(|a| a.first().copied());
        if let Some(at) = member.or_else(|| address_of(&table, &bare_name(&name)))
            && at != entry
            && super::hybrid::symbol_ok(&name)
        {
            out.insert(name, at);
        }
    }
    out
}

/// One line for each name a link left undefined that isn't one of the program's: what the model is
/// told, with the program's names nearest it.
pub fn unplaced(folder: &Path, undefined: &[String]) -> Vec<String> {
    let table = name_table(folder);
    let known: Vec<&str> = table.values().map(|n| n.name.as_str()).collect();
    let members = member_addresses(&super::shared::text(folder), &table);
    undefined
        .iter()
        .filter(|u| member_address(&members, u).map_or_else(|| address_of(&table, &bare_name(u)).is_none(), |a| a.len() != 1))
        .map(|u| {
            let bare = bare_name(u);
            if u.starts_with('?') && (bare == "new" || bare == "delete") {
                return format!(
                    "`operator {bare}` has no address. Declare it with the address of the program's own, the function called where the original does this, in a comment after it (`{}; /* 0x43d300 */`).",
                    if bare == "new" { "void *operator new(unsigned int n)" } else { "void operator delete(void *p)" }
                );
            }
            // A class's own function: names near it are no help, and how to say where it is.
            if let Some((class, name)) = member_name(u).as_deref().and_then(|q| q.rsplit_once("::")) {
                return if member_address(&members, u).is_some() {
                    format!("`{class}::{name}` has more than one address in its class, and overloads aren't told apart: give only the one this function calls.")
                } else {
                    format!("`{class}::{name}` has no address. If it is one of the program's functions, give its address in a comment after its declaration in the class (`{name}(); /* 0x43d300 */`); if the program has none, it was inline: define it in the class, or don't declare it.")
                };
            }
            let mut near: Vec<(usize, &str)> = known.iter().map(|k| (distance(&bare.to_ascii_lowercase(), &k.to_ascii_lowercase()), *k)).collect();
            near.sort();
            let near: Vec<&str> = near.into_iter().take(5).map(|(_, k)| k).collect();
            if near.is_empty() {
                format!("`{bare}` isn't a known function or data name.")
            } else {
                format!("`{bare}` isn't a known function or data name; the ones near it are {}.", near.join(", "))
            }
        })
        .collect()
}

/// How many single-letter changes make `a` into `b`.
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut last = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let was = row[j + 1];
            row[j + 1] = (was + 1).min(row[j] + 1).min(last + usize::from(ca != *cb));
            last = was;
        }
    }
    row[b.len()]
}

/// The program's names small model mode keeps, in the split's folder: the ones C gave.
pub const NAMES: &str = "names.json";

/// What a name is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameKind {
    Function,
    Data,
}

/// Where a name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameFrom {
    /// The split's own (`sub_43d300`).
    Split,
    /// The library function the split found there.
    Library,
    /// C gave it: an answer's, or an earlier builder's in hybrid.json.
    C,
}

/// One of the program's functions or data, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub kind: NameKind,
    /// Its prototype or declaration, when C gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
    pub from: NameFrom,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NamesFile {
    version: u32,
    /// By address (`0x43d300`).
    names: BTreeMap<String, Named>,
}

/// The names C gave, as kept in [`NAMES`].
fn kept_names(folder: &Path) -> BTreeMap<u64, Named> {
    let file: NamesFile = std::fs::read(folder.join(NAMES)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    file.names.into_iter().filter_map(|(a, n)| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok().map(|a| (a, n))).collect()
}

fn keep_names(folder: &Path, names: &BTreeMap<u64, Named>) -> Result<(), String> {
    let file = NamesFile { version: 1, names: names.iter().map(|(a, n)| (format!("{a:#x}"), n.clone())).collect() };
    let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
    craft_anything_platform::fs::write_atomic(&folder.join(NAMES), &bytes).map_err(|e| e.message)
}

/// Each of the program's functions and data with its current name: the split's, the library's
/// the split found, then the names C gave (hybrid.json's symbols and C functions, and those small
/// model mode kept, with their declarations).
pub fn name_table(folder: &Path) -> BTreeMap<u64, Named> {
    let mut table = BTreeMap::new();
    let manifest = load_manifest(folder).ok();
    let functions: BTreeSet<u64> = manifest.as_ref().map(|m| m.functions.iter().map(|f| f.entry).collect()).unwrap_or_default();
    if let Some(m) = &manifest {
        for f in m.functions.iter().filter(|f| !f.name.starts_with("L_")) {
            table.insert(f.entry, Named { name: f.name.clone(), kind: NameKind::Function, declaration: None, from: NameFrom::Split });
        }
    }
    for l in super::read_library(folder).map(|l| l.functions).unwrap_or_default().into_iter().filter(|l| !l.library_name.is_empty()) {
        table.insert(l.entry, Named { name: l.library_name, kind: NameKind::Function, declaration: None, from: NameFrom::Library });
    }
    if let Ok(Some(rec)) = load_record(folder) {
        for (name, at) in rec.symbols.iter().filter(|(n, _)| !n.starts_with(['_', '?', '@']) && address_in_name(n).is_none() && !own_copy(n)) {
            let kind = if functions.contains(at) { NameKind::Function } else { NameKind::Data };
            table.insert(*at, Named { name: name.clone(), kind, declaration: None, from: NameFrom::C });
        }
        for f in rec.functions.iter().filter(|f| f.from == "c") {
            table.insert(f.entry, Named { name: f.symbol.clone(), kind: NameKind::Function, declaration: None, from: NameFrom::C });
        }
    }
    table.extend(kept_names(folder));
    table
}

/// Learn what an accepted answer for `next` brings: the function's own name and prototype, the
/// names and declarations it gave functions and data (by the addresses its declarations' comments
/// give, or the names they already have), kept in [`NAMES`] for the sessions after it. Its types
/// are in matched.h already ([`splice`]). Returns the names learned.
pub fn scrape(folder: &Path, next: &Next, answer: &Answer) -> Result<Vec<String>, String> {
    let table = name_table(folder);
    let functions: BTreeSet<u64> = load_manifest(folder).map(|m| m.functions.iter().map(|f| f.entry).collect()).unwrap_or_default();
    let mut kept = kept_names(folder);
    let mut learned = Vec::new();
    let mut learn = |at: u64, named: Named, learned: &mut Vec<String>| {
        if kept.get(&at) != Some(&named) {
            learned.push(named.name.clone());
            kept.insert(at, named);
        }
    };
    let own = Named { name: answer.symbol.clone(), kind: NameKind::Function, declaration: Some(prototype_of(&answer.definition)), from: NameFrom::C };
    learn(next.entry, own, &mut learned);
    for (name, (at, declaration)) in &answer.renames {
        if *at == next.entry || own_copy(name) {
            continue;
        }
        let kind = if functions.contains(at) { NameKind::Function } else { NameKind::Data };
        learn(*at, Named { name: name.clone(), kind, declaration: Some(declaration.clone()), from: NameFrom::C }, &mut learned);
    }
    for (key, text) in &answer.declarations {
        let Some(name) = key.strip_prefix("decl ") else { continue };
        if answer.renames.contains_key(name) || own_copy(name) {
            continue;
        }
        let Some(at) = address_of(&table, name).filter(|a| *a != next.entry) else { continue };
        let was = table.get(&at);
        let kind = was.map_or(if functions.contains(&at) { NameKind::Function } else { NameKind::Data }, |n| n.kind);
        let from = was.map_or(NameFrom::C, |n| n.from);
        learn(at, Named { name: name.to_string(), kind, declaration: Some(text.clone()), from }, &mut learned);
    }
    keep_names(folder, &kept)?;
    Ok(learned)
}

/// The answer to a model's `LOOKUP: name`: a declaration of that name in matched.h or context.h,
/// else what the split has of a function by that name.
pub fn look_up(folder: &Path, name: &str) -> String {
    let name = name.trim().trim_matches(['`', '"', '\'', '(', ')', ';']);
    // Ahead of what an answer declared it: told to declare FDNY's sub_1000957f with the types its
    // callers pass, Qwen4 called the check by hand at each return.
    if let Some((cookie, check)) = super::hybrid::cookie_check(folder) {
        let table = name_table(folder);
        let hex = name.trim_start_matches('_').rsplit('_').next().and_then(|h| u64::from_str_radix(h, 16).ok());
        let at = address_of(&table, name).or(hex.filter(|_| name.contains('_')));
        if at == Some(cookie) || at == Some(check) || name.contains("security_c") {
            return format!(
                "{name} is the compiler's own, for the check /GS puts in a function (the cookie at {cookie:#x}, its check at {check:#x}): it isn't in the source, so don't declare, read or call it. {CHECKED_FOR}."
            );
        }
    }
    for file in [HEADER, "include/context.h"] {
        let text = std::fs::read_to_string(folder.join(file)).unwrap_or_default();
        let text = text.split("/* Guessed declarations").next().unwrap_or_default();
        let hits: Vec<String> =
            items(text).into_iter().filter(|i| i.key.rsplit(' ').next() == Some(name)).map(|i| text[i.start..i.end].trim().to_string()).collect();
        if !hits.is_empty() {
            return hits.join("\n\n");
        }
    }
    let Ok(m) = load_manifest(folder) else { return format!("Nothing is declared as {name}.") };
    let rec = load_record(folder).ok().flatten();
    let table = name_table(folder);
    if let Some((at, n)) = table.iter().find(|(_, n)| n.name == name)
        && let Some(d) = &n.declaration
    {
        return format!("{name} at {at:#x}: {d}");
    }
    let at = address_of(&table, name)
        .or_else(|| m.functions.iter().find(|f| f.name == name).map(|f| f.entry))
        .or_else(|| rec.as_ref().and_then(|r| r.functions.iter().find(|f| f.symbol == name).map(|f| f.entry).or_else(|| r.symbols.get(name).copied())));
    let Some(f) = at.and_then(|a| m.functions.iter().find(|f| f.entry == a)) else {
        return format!("Nothing is declared as {name}, and no function of the program goes by it.");
    };
    let convention = super::hybrid::calling_convention_of(&folder.join(&f.file)).map(|c| format!(", {c}")).unwrap_or_default();
    let c = rec.as_ref().and_then(|r| r.functions.iter().find(|x| x.entry == f.entry && x.from == "c")).and_then(|x| {
        let p = if Path::new(&x.source).is_absolute() { PathBuf::from(&x.source) } else { folder.join(&x.source) };
        definition_in(&std::fs::read_to_string(p).ok()?, std::slice::from_ref(&x.symbol)).map(prototype_of)
    });
    match c {
        Some(p) => format!("{name} at {:#x} ({} instructions{convention}) is in C: {p}", f.entry, f.insns),
        None => format!("{name} at {:#x} ({} instructions{convention}) is still in assembly: declare it with the types its callers pass.", f.entry, f.insns),
    }
}

#[cfg(test)]
mod tests {
    /// A function's references are the matched functions most like it, most alike first, and
    /// only those alike enough; the operations are read from the split's assembly lines.
    #[test]
    fn the_most_alike_matched_functions_are_its_references() {
        let asm = "/* 1000 */\tpush %ebp\n/* 1001 */\t{disp32} jg .L_1\n.L_1:\n\t.globl f\n/* 1003 */\tret\n";
        assert_eq!(operations(asm), ["push", "jg", "ret"]);
        let ops = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let mine = ops("push mov sub mov cmp jg mov add pop ret");
        let calls = |s: &[&str]| s.iter().map(|a| (a.to_string(), format!("f{a}"))).collect::<BTreeMap<_, _>>();
        let m = |name: &str, entry: u64, operations: Vec<String>, c: &[&str]| Matched {
            operations,
            calls: calls(c),
            reference: Reference {
                name: name.into(),
                entry,
                percent: 0,
                shared_calls: Vec::new(),
                assembly: String::new(),
                source: String::new(),
                types: String::new(),
            },
        };
        let matched = || {
            vec![
                m("Near", 0x10, ops("push mov sub mov cmp jg mov sub pop ret"), &[]),
                m("Same", 0x20, mine.clone(), &[]),
                m("Unlike", 0x30, ops("xor ret lea call lea call add ret nop nop"), &["1", "2"]),
                m("Caller", 0x40, ops("push mov sub mov cmp call call call nop nop"), &["1", "2"]),
            ]
        };
        let names = |c: &[&str]| most_alike(&mine, &calls(c), matched().into_iter()).into_iter().map(|r| r.name).collect::<Vec<_>>();
        assert_eq!(names(&[]), ["Same", "Near"], "most alike first, never the unlike one");
        // One less alike that calls the same functions counts too; calls alone don't.
        assert_eq!(names(&["1", "2"]), ["Same", "Near", "Caller"]);
        let caller = most_alike(&mine, &calls(&["1", "2"]), matched().into_iter()).pop().unwrap();
        assert_eq!(caller.shared_calls, ["f1", "f2"]);
    }

    /// A reference comes with its source, its instructions and the types its source uses that the
    /// brief doesn't show already; a matched function in a language that isn't taken apart is
    /// left out.
    #[test]
    fn a_reference_shows_its_assembly_and_the_types_it_uses() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        let asm = |entry: u64| {
            format!(
                "sub_{entry:x}:\n\t.globl L_{entry:x}\n/* {entry:x} */\tpush %esi\n{}/* {:x} */\tret\n",
                format!("/* {entry:x} */\tcall L_43d300\n").repeat(8),
                entry + 1
            )
        };
        for e in [0x43d330u64, 0x43d400] {
            std::fs::write(d.path().join(format!("asm/0_text/{e:08x}_sub_{e:x}.s")), asm(e)).unwrap();
        }
        let mut manifest: Value = serde_json::from_slice(&std::fs::read(d.path().join("reasm.json")).unwrap()).unwrap();
        manifest["functions"][1]["insns"] = 10.into();
        std::fs::write(d.path().join("reasm.json"), manifest.to_string()).unwrap();
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), "struct TCamera { int mode; };\nstruct TOther { int x; };\n").unwrap();
        let write = |file: &str, text: &str| {
            std::fs::write(d.path().join("src").join(file), text).unwrap();
            let f = |entry: u64| serde_json::json!({"entry": entry, "name": "", "source": format!("src/{file}"), "symbol": "Camera_Update", "from": "c"});
            let record = serde_json::json!({"version": 1, "compiler": {"family": "msvc", "program": "cl.exe", "runs_in": "host"}, "flags": [], "flags_from": "", "functions": [f(0x43d330)]});
            std::fs::write(d.path().join("hybrid.json"), record.to_string()).unwrap();
            std::fs::write(d.path().join("scores.json"), r#"{"0x43d330": {"matched": 10, "out_of": 10}}"#).unwrap();
        };
        let found = |shown: &str| similar_matched(d.path(), 0x43d400, "asm/0_text/0043d400_sub_43d400.s", shown);
        write("cam.c", "int Camera_Update(struct TCamera *c) { return c->mode; }\n");
        let [r] = &found("")[..] else { panic!("one reference") };
        assert!(r.source.contains("c->mode") && r.assembly.contains("call L_43d300") && !r.assembly.contains(".globl"), "{r:?}");
        assert!(r.types.contains("struct TCamera {") && !r.types.contains("TOther"), "{}", r.types);
        assert_eq!(r.shared_calls, ["sub_43d300"]);
        assert_eq!(found("struct TCamera { int mode; };")[0].types, "", "shown already");
        write("cam.pas", "function Camera_Update(c: PCamera): Integer; begin Result := c.mode; end;\n");
        assert!(found("").is_empty());
    }

    /// A constant is read at the width its instruction reads (FDNY's `fmull` a double, `fsubs` a
    /// float), once, and only from read-only data.
    #[test]
    fn constants_are_read_at_their_instructions_width() {
        let asm = "/* 1 */\tfmull 0x4e3988\n/* 2 */\tfsubs 0x4dfc24\n/* 3 */\tfmull 0x4e3988\n/* 4 */\tflds 0x500000\n/* 5 */\tmovl 0x4dfc24,%eax\n";
        let (d, f) = ((-0.0015625f64).to_le_bytes(), 1.0f32.to_le_bytes());
        let read = |a: u64, n: usize| -> Option<&[u8]> {
            match a {
                0x4e3988 => d.get(..n),
                0x4dfc24 => f.get(..n),
                _ => None,
            }
        };
        let found: Vec<(u64, &str, String)> = constants_in(asm, read).into_iter().map(|k| (k.address, k.ty, k.value)).collect();
        assert_eq!(found, [(0x4e3988, "double", "-0.0015625".to_string()), (0x4dfc24, "float", "1.0f".to_string())]);
    }

    use super::*;

    const SPLIT: &str = "/* SArray.h: the game's arrays */\n#include \"../include/context.h\"\n\n/* sub_43d300 */\nINCLUDE_ASM(\"asm/0_text/0043d300_sub_43d300.s\");\n\n/* sub_43d330 */\nINCLUDE_ASM(\"asm/0_text/0043d330_sub_43d330.s\");\n\n/* sub_43d400 */\nINCLUDE_ASM(\"asm/0_text/0043d400_sub_43d400.s\");\n";

    fn next(folder: &Path) -> Next {
        Next {
            entry: 0x43d330,
            name: "sub_43d330".into(),
            split_name: "sub_43d330".into(),
            insns: 12,
            asm_file: "asm/0_text/0043d330_sub_43d330.s".into(),
            source: Some(folder.join("src/SArray.h")),
            in_c: false,
            score: None,
            persons_source: None,
            earlier: Vec::new(),
        }
    }

    /// A file's top-level pieces: types, prototypes, a definition (comments, strings and braces in
    /// it included), extern "C" blocks and the split's stubs, each with its name.
    #[test]
    fn a_files_pieces_are_found_with_their_names() {
        let c = "#include <x.h>\n/* a } in a comment */\nstruct TCamera { int mode; struct { int a; } inner; };\ntypedef void (__cdecl *Handler)(int);\nextern \"C\" {\nint __stdcall sub_422060(int a);\n}\nextern int DAT_004a1234;\nvoid __fastcall Camera_Update(struct TCamera *c)\n{\n    const char *s = \"}{;\";\n    if (c->mode) { sub_422060(1); }\n}\nINCLUDE_ASM(\"asm/f.s\");\n";
        let keys: Vec<(Kind, String, bool)> = items(c).into_iter().map(|i| (i.kind, i.key, i.extern_c)).collect();
        assert_eq!(
            keys,
            vec![
                (Kind::Directive, "#include <x.h>".to_string(), false),
                (Kind::Declaration, "struct TCamera".into(), false),
                (Kind::Declaration, "typedef Handler".into(), false),
                (Kind::Declaration, "decl sub_422060".into(), true),
                (Kind::Declaration, "decl DAT_004a1234".into(), false),
                (Kind::Definition, "Camera_Update".into(), false),
                (Kind::AsmStub, "asm/f.s".into(), false),
            ]
        );
    }

    /// A function that sets what is inside a variable comes after what the variable is, not only
    /// after its type is named.
    #[test]
    fn a_function_comes_after_the_types_it_looks_inside() {
        let old = "struct S;\nextern S g; /* 0x3000 */\nstatic __inline S *Get() { g.ref = 2; return &g; }\nstruct S { int ref; };\n";
        let (h, _) = merge_header(old, &[]);
        assert!(h.find("struct S {") < h.find("*Get()"), "{h}");
        assert_eq!(merge_header(&h, &[]).0, h);
    }

    /// A class whose destructor calls a function that takes the class: it is named before both.
    #[test]
    fn a_class_and_a_function_that_use_each_other_are_told_of_first() {
        let c = "struct Own { int *p; ~Own() { sub_2000(this); } };\nvoid __fastcall sub_2000(Own *self); /* 0x2000 */\nint sub_1000() { Own o; return 1; }\n";
        let (h, _) = merge_header("", &parse_answer(c, &["sub_1000"]).unwrap().declarations);
        let at = |t: &str| h.find(t).unwrap_or_else(|| panic!("no {t} in {h}"));
        assert!(at("struct Own;") < at("void __fastcall sub_2000") && at("void __fastcall sub_2000") < at("struct Own {"), "{h}");
        assert_eq!(merge_header(&h, &[]).0, h, "once is enough");
    }

    /// A class's function named by its address is declared in its class as it is defined, whoever
    /// gave the class; one of a name of its own may have another that takes something else.
    #[test]
    fn a_classs_function_is_declared_as_its_definition_says() {
        let header = "class R {\n    int n;\npublic:\n    virtual int sub_1000(int a); /* 0x1000 */\n    int Get(int a);\n};\n";
        let class = |code: &str, name: &str| {
            let mut a = parse_answer(code, &[name]).unwrap();
            declared_in_class(header, &mut a);
            a.declarations.into_iter().find(|(k, _)| k == "class R").map(|(_, text)| text).unwrap_or_default()
        };
        let got = class("bool R::sub_1000(const char *text, int n)\n{\n    return text != 0;\n}\n", "sub_1000");
        assert!(got.contains("virtual bool sub_1000(const char *text, int n); /* 0x1000 */") && got.contains("int Get(int a);"), "{got}");
        let got = class("int R::sub_2000(R *other) { return other->n; }\n", "sub_2000");
        assert!(got.contains("public: int sub_2000(R *other); }"), "{got}");
        let got = class("class R { int n; };\nint R::sub_2000(R *other) { return other->n; }\n", "sub_2000");
        assert!(got.contains("public: int sub_2000(R *other); }") && !got.contains("Get"), "{got}");
        assert_eq!(class("int R::sub_1000(int b) { return b; }\n", "sub_1000"), "");
        assert_eq!(class("int R::Get(char *a) { return a != 0; }\n", "Get"), "");
    }

    /// A class's function that an answer gives another return type has it in the class too, unless
    /// the answer gives the class; one that takes something else is another function.
    #[test]
    fn a_classs_function_returns_what_its_definition_says() {
        let header = "class R {\npublic:\n    virtual int sub_1000(const char *a); /* 0x1000 */\n    int sub_2000(int n);\n};\n";
        let with = |c: &str| with_own_return(header, &parse_answer(c, &["sub_1000", "sub_2000"]).unwrap());
        let got = with("bool R::sub_1000(const char *text)\n{\n    return text != 0;\n}\n");
        assert!(got.contains("virtual bool sub_1000(const char *a); /* 0x1000 */") && got.contains("int sub_2000(int n);"), "{got}");
        assert_eq!(with("char R::sub_2000(char n) { return n; }\n"), header);
        assert_eq!(with("class R { public: bool sub_1000(const char *a); };\nbool R::sub_1000(const char *a) { return a != 0; }\n"), header);
    }

    /// A function imported from a library goes by its own name, not by its first parameter's type:
    /// four of FDNY's engine calls were each `decl int`, so one was kept, and `int` had a copy.
    #[test]
    fn an_imported_function_goes_by_its_name() {
        let c = "extern \"C\" __declspec(dllimport) void Add(int, ...);\nextern \"C\" __declspec(dllimport) int __fastcall Make(int);\n__declspec( dllimport ) int count;\n__declspec(noinline) static int Help(int a) { return a; }\nint odd __attribute__((aligned(4)));\n__declspec\n";
        let keys: Vec<String> = items(c).into_iter().map(|i| i.key).collect();
        assert_eq!(keys[..5], ["decl Add", "decl Make", "decl count", "Help", "decl odd"], "{keys:?}");
        let c = "typedef void (Target::*Method)(int, int);\nextern void (Target::*DAT_004dc038)(int);\n";
        let keys: Vec<String> = items(c).into_iter().map(|i| i.key).collect();
        assert_eq!(keys, ["typedef Method", "decl DAT_004dc038"]);
    }

    /// A list of declarations cut short ends in words that aren't C, and with a character of more
    /// than one byte before a bracket: reading a brief's stopped an FDNY run.
    #[test]
    fn a_list_cut_short_is_read_without_a_panic() {
        for tail in ["… (483 more bytes not shown)", "…(", "é::é(…é) { }", "S::S(…) { }"] {
            let text = format!("struct T {{ int a; }};\n{tail}\n");
            assert!(items(&text).iter().any(|i| i.key == "struct T"), "{tail}");
            let _ = merge_header(&text, &[]);
        }
    }

    /// A class's constructors written after it are each kept, and one written again, whatever its
    /// parameter is called, takes the place of the one before.
    #[test]
    fn a_classes_functions_of_one_name_are_each_kept() {
        let class = "class S { public: S(); S(const char *s); S(const S &s); char *p; };";
        let rest = "inline S::S() { p = 0; }\ninline S::S(const S &s) { p = s.p; }";
        let answer = |from: &str| format!("{class}\n{rest}\ninline S::S(const char *{from}) {{ p = (char *){from}; }}\nvoid sub_1000() {{ S s(\"a\"); }}\n");
        let one = parse_answer(&answer("s"), &["sub_1000"]).unwrap();
        let (h, _) = merge_header("", &one.declarations);
        assert_eq!(h.matches("inline S::S(").count(), 3, "{h}");
        let (again, _) = merge_header(&h, &parse_answer(&answer("text"), &["sub_1000"]).unwrap().declarations);
        assert!(again.matches("inline S::S(").count() == 3 && again.contains("(char *)text"), "{again}");
    }

    /// A destructor is a function like any other: FDNY's sub_42b9e0 is one, and each answer that
    /// wrote it so was refused for its name. Its object has it decorated.
    #[test]
    fn a_destructor_can_be_the_function() {
        let a = parse_answer("class Box { public: int *p; ~Box(); };\nBox::~Box()\n{\n    *p = 0;\n}\n", &["sub_1000"]).unwrap();
        assert_eq!(a.symbol, "~Box");
        let defined = ["??0Box@@QAE@XZ", "??1Box@@QAE@XZ", "??1Other@@QAE@XZ"].map(String::from);
        assert_eq!(super::super::hybrid::object_name("_~Box", "~Box", &defined), "??1Box@@QAE@XZ");
        assert!(definition_in("Box::Box() { }\nBox::~Box() { p = 0; }\n", &["~Box".to_string()]).is_some_and(|t| t.contains("p = 0")));
    }

    /// A function its class declares inline is a helper, though its body doesn't say so.
    #[test]
    fn a_function_inline_in_its_class_is_a_helper() {
        let c = "struct R { int w; __forceinline R(int a); };\nR::R(int a)\n{\n    w = a;\n}\nR sub_1000(int a)\n{\n    return R(a);\n}\n";
        let a = parse_answer(c, &["sub_1000"]).unwrap();
        assert_eq!(a.symbol, "sub_1000");
        assert!(a.declarations.iter().any(|(_, t)| t.starts_with("R::R(int a)") && t.contains("w = a;")), "{:?}", a.declarations);
    }

    /// A constructor that leaves out its class, which was shown, is lent it; one that gives it isn't.
    #[test]
    fn a_constructor_is_lent_the_class_it_leaves_out() {
        let shown = "class Box { public: int n; Box(int a); };\n";
        let lent = with_shown(shown, "", "Box::Box(int a)\n{\n    n = a;\n}\n");
        assert!(lent.contains("class Box {") && lent.contains("n = a;"), "{lent}");
        let whole = "class Box { public: int m; Box(int a); };\nBox::Box(int a) { m = a; }\n";
        assert_eq!(with_shown(shown, "", whole), whole);
        // The function itself, shown as it was, isn't lent beside the answer's, whatever it takes.
        let shown = "class Box { public: int n; int sub_1000(int a); };\nint Box::sub_1000(int a) { return n; }\n";
        let lent = with_shown(shown, "", "int Box::sub_1000(char a)\n{\n    return n + a;\n}\n");
        assert!(lent.contains("class Box {") && lent.matches("Box::sub_1000").count() == 1 && lent.contains("n + a"), "{lent}");
        assert!(parse_answer(&lent, &["sub_1000"]).is_ok(), "{lent}");
        let lent = with_shown(shown, "", "class Crate { public: int n; int sub_00001000(int a); };\nint Crate::sub_00001000(int a) { return a; }\n");
        assert!(!lent.contains("Box::sub_1000"), "{lent}");
        // Nor one that was of no class, or is of none now.
        let plain = "int sub_1000(int a) { return 7; }\n";
        let member = "class Crate { public: int sub_00001000(int a); };\nint Crate::sub_00001000(int a) { return a; }\n";
        for (shown, code) in [(plain, member), (member, plain)] {
            assert!(parse_answer(&with_shown(shown, "", code), &["sub_1000"]).is_ok_and(|a| code.contains(a.definition.trim())), "{code}");
        }
    }

    /// A function declared `static` without its body is declared plainly; one with a body in the
    /// answer, and a variable, stay as they are.
    #[test]
    fn a_static_declaration_without_a_body_is_a_plain_one() {
        let c = "static int sub_2000(int a, char *b);\nstatic int help(int a);\nstatic int count;\nstatic int help(int a) { return a; }\nint sub_1000(int a) { return sub_2000(help(a), 0) + count; }\n";
        let a = parse_answer(c, &["sub_1000"]).unwrap();
        let kept: Vec<&str> = a.declarations.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(kept[..3], ["int sub_2000(int a, char *b);", "static int help(int a);", "static int count;"], "{kept:?}");
    }

    /// The program's other functions written out beside the one asked for are left out, a plain one
    /// declared; without an address in its name another function is still refused.
    #[test]
    fn the_programs_other_functions_in_an_answer_are_left_out() {
        let class = "class R { public: void sub_2000(int a); R(int n); int n; };\n";
        let c = format!("{class}void R::sub_2000(int a) {{ n = a; }}\nint sub_00003000(int a) {{ return a; }}\nR::R(int a) {{ sub_2000(sub_00003000(a)); }}\n");
        let a = parse_answer(&c, &["sub_1000"]).unwrap();
        assert_eq!((a.symbol.as_str(), a.definition.contains("sub_2000(sub_00003000(a))")), ("R", true));
        let kept: Vec<&str> = a.declarations.iter().map(|(_, t)| t.as_str()).collect();
        assert!(kept.contains(&"int sub_00003000(int a);") && !kept.iter().any(|t| t.contains("n = a")), "{kept:?}");
        assert!(parse_answer("int help(int a) { return a; }\nint sub_1000(int a) { return help(a); }\n", &["f"]).is_err());
        // Its own address spelled in full is its own.
        assert_eq!(parse_answer("int f(void) { return 1; }\nint sub_00001000(void) { return 0; }", &["sub_1000"]).unwrap().symbol, "sub_00001000");
    }

    /// An answer is its function's definition and the declarations it needs; another function
    /// defined, an INCLUDE_ASM line, a #pragma or no body at all is refused with why.
    #[test]
    fn an_answer_is_taken_apart_or_refused_with_why() {
        let a = parse_answer("struct T { int m; };\nint sub_422060(int);\nextern int DAT_004a1234;\nint Camera_Update(struct T *t) { return sub_422060(t->m) + DAT_004a1234; }\n", &["sub_43d330"]).unwrap();
        assert_eq!(a.symbol, "Camera_Update");
        assert!(a.definition.starts_with("int Camera_Update") && a.definition.ends_with('}'));
        assert_eq!(a.declarations.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["struct T", "decl sub_422060", "decl DAT_004a1234"]);
        assert_eq!(a.addresses.get("DAT_004a1234"), Some(&0x4a1234));
        assert_eq!(a.addresses.get("sub_422060"), Some(&0x422060));
        let two = "int helper(void) { return 1; }\nint Camera_Update(void) { return helper(); }\n";
        assert!(parse_answer(two, &["sub_43d330"]).unwrap_err().contains("Define only"));
        assert_eq!(parse_answer(two, &["Camera_Update"]).unwrap().symbol, "Camera_Update", "the wanted one of two is taken");
        // A helper to be inlined goes with the declarations, after the types it uses, one of each.
        let with =
            "struct T { int m; };\nstatic __inline struct T *Copy(struct T *d, struct T *s) { *d = *s; return d; }\nvoid f(struct T *t) { Copy(t, t + 1); }\n";
        let helped = parse_answer(with, &["f"]).unwrap();
        assert!(helped.symbol == "f" && !helped.definition.contains("Copy(struct"), "{helped:?}");
        let (h, _) = merge_header("", &helped.declarations);
        let (again, changed) = merge_header(&h, &helped.declarations);
        assert!(again == h && changed.is_empty() && h.matches("return d;").count() == 1 && h.find("struct T {") < h.find("*Copy("), "{h}");
        assert!(
            with_inline(&h, &helped.definition).starts_with("static __inline struct T *Copy(") && with_inline(&h, "void g(void) { }") == "void g(void) { }"
        );
        // What a brief showed and the files lack goes with the answer that uses it, its types too;
        // what the answer declares itself, or the files have, doesn't.
        let shown = format!("{h}\nstruct Z {{ int z; }};\nint Same(void);\n");
        let lent = with_shown(&shown, "int Same(void);\n", "void f(struct T *t) { Copy(t, t); Same(); }");
        assert!(lent.contains("*Copy(") && lent.contains("struct T { int m; };") && !lent.contains("struct Z") && !lent.contains("int Same"), "{lent}");
        let own = "struct T { char c; };\nvoid f(struct T *t) { Copy(t, t); }";
        assert_eq!(with_shown(&shown, "", own).matches("struct T {").count(), 1);
        assert_eq!(merge_header(&h, &[(helped.declarations[1].0.clone(), "static __inline void Copy(void) { }".into())]).1, ["decl Copy"]);
        assert!(parse_answer(&with.replace("*d = *s;", "__asm { nop }"), &["f"]).unwrap_err().contains("__asm"));
        assert!(parse_answer("int x;", &["f"]).unwrap_err().contains("no function definition"));
        assert!(parse_answer("#pragma optimize(\"\", off)\nint f(void) { return 0; }", &["f"]).unwrap_err().contains("#pragma"));
        let plain = parse_answer("int g;\n#pragma intrinsic(memset)\nint f(void) { return g; }", &["f"]).unwrap();
        assert_eq!(plain.declarations.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(), ["int g;"]);
        // A struct declared under #pragma pack keeps its packing, wrapped round its own
        // declaration; one after the pop doesn't, and the pragma lines aren't declarations.
        let packed = parse_answer(
            "#pragma pack(push, 1)\nstruct Head { char k; int n; };\n#pragma pack(pop)\nstruct Body { int m; };\nint f(struct Head *h) { return h->n; }",
            &["f"],
        )
        .unwrap();
        let text = |k: &str| packed.declarations.iter().find(|(key, _)| key == k).map(|(_, t)| t.clone()).unwrap_or_default();
        assert!(text("struct Head").starts_with("#pragma pack(push, 1)\n") && text("struct Head").ends_with("\n#pragma pack(pop)"), "{packed:?}");
        assert!(!text("struct Body").contains("#pragma"), "{packed:?}");
        assert!(!packed.declarations.iter().any(|(k, _)| k.starts_with("#pragma")));
        assert!(parse_answer("#pragma pack(push, id, 3)\nint f(void) { return 0; }", &["f"]).is_err());
        assert!(parse_answer("INCLUDE_ASM(\"a.s\");\nint f(void) { return 0; }", &["f"]).is_err());
        // A guard round defines is taken apart, the defines kept; one round anything else isn't.
        let guarded = parse_answer("#ifndef NULL\n#define NULL 0\n#endif\nint f(void) { return NULL; }", &["f"]).unwrap();
        assert!(guarded.declarations.iter().any(|(_, t)| t == "#define NULL 0") && !guarded.declarations.iter().any(|(_, t)| t.contains("#if")));
        assert!(parse_answer("#ifndef X\nint x;\n#endif\nint f(void) { return 0; }", &["f"]).unwrap_err().contains("#ifndef"));
    }

    /// A declaration of a name matched.h has replaces it, word for word the same leaves it, and a
    /// new one is added: one of each name, whatever order they come in.
    #[test]
    fn matched_h_keeps_one_declaration_of_each_name() {
        let (h, changed) = merge_header("", &[("struct T".into(), "struct T { int a; };".into()), ("decl f".into(), "int f(void);".into())]);
        assert!(changed.is_empty());
        let (h2, changed) = merge_header(&h, &[("struct T".into(), "struct T { int a; int b; };".into()), ("decl f".into(), "int f(void);".into())]);
        assert_eq!(changed, ["struct T"]);
        // The same type written `class` takes its place; only naming it leaves it as it is.
        let (h3, _) = merge_header(&h2, &[("class T".into(), "class T { public: int c; };".into())]);
        assert!(h3.contains("class T {") && !h3.contains("struct T {"), "{h3}");
        assert!(merge_header(&h3, &[("struct T".into(), "struct T;".into())]).0.contains("class T {"));
        assert_eq!(h2.matches("struct T").count(), 1, "{h2}");
        assert!(h2.contains("int b;") && h2.contains("int f(void);") && h2.trim_end().ends_with("#endif"), "{h2}");
        assert_eq!(merge_header(&h2, &[]).0, h2, "read back as written");
    }

    /// A function given one argument here and two there takes a variable number; one whose fewer
    /// pushes are only another call's argument in between doesn't.
    #[test]
    fn calls_with_differing_arguments_are_of_a_variable_number() {
        let asm = "f:\n/* 1 */\tpush %eax\n/* 2 */\tcall L_1000\n/* 3 */\tpush %eax\n/* 4 */\tpush $A_2000 /* \"%s\" */\n/* 5 */\tcall L_3000\n/* 6 */\tadd $0xc,%esp\n.L_7:\n/* 7 */\tpush $A_2008\n/* 8 */\tcall L_3000\n/* 9 */\tadd $4,%esp\n";
        assert_eq!(variable_arguments(asm), BTreeMap::from([(0x3000, 1)]));
        // g(h(1), 2) and g(3, 4): one push, then two, but eight bytes and more come off for each.
        let nested = "/* 1 */\tpush $2\n/* 2 */\tpush $1\n/* 3 */\tcall L_1000\n/* 4 */\tpush %eax\n/* 5 */\tcall L_3000\n/* 6 */\tadd $0xc,%esp\n/* 7 */\tpush $4\n/* 8 */\tpush $3\n/* 9 */\tcall L_3000\n/* a */\tadd $8,%esp\n";
        assert!(variable_arguments(nested).is_empty());
        assert_eq!(with_variable_arguments("void Log(const char *, char *);", 1).as_deref(), Some("void Log(const char *, ...);"));
        assert_eq!(with_variable_arguments("void Log(const char *, ...);", 1), None);
        assert_eq!(with_variable_arguments("void Log(void);", 1), None);
        assert_eq!(with_variable_arguments("void *operator new(unsigned int);", 1), None);
    }

    /// An answer's own copies are named after its function wherever it uses them, with what it
    /// repeats that uses them; comments, text and the function's own name stay. They link to the
    /// shared one's address and are no name for the functions after it.
    #[test]
    fn an_answer_can_have_its_own_copies_of_what_it_changed() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), "class Str { int n; };\nvoid sub_43d300(Str *s);\nstruct Other { int o; };\n").unwrap();
        let code = "#include <Str.h>\nclass Str { char *p; ~Str(); /* 0x43d400 */ };\nvoid sub_43d300(Str *s);\nstruct Other { int o; };\nint sub_43d330(Str *s) { sub_43d300(s); return \"Str\"[0]; /* Str */ }\n";
        let n = next(d.path());
        let a = parse_answer(code, &["sub_43d330"]).unwrap();
        let own = own_copies(d.path(), &n, &a, &["class Str".into(), "decl sub_43d330".into()], code, false).unwrap();
        assert!(own.contains("class Str_in_sub_43d330 {") && own.contains("~Str_in_sub_43d330();") && own.contains("#include <Str.h>"), "{own}");
        assert!(own.contains("void sub_43d300_in_sub_43d330(Str_in_sub_43d330 *s);") && own.contains("{ sub_43d300_in_sub_43d330(s);"), "{own}");
        assert!(own.contains("struct Other {") && own.contains("int sub_43d330(") && own.contains("\"Str\"[0]; /* Str */"), "{own}");
        assert_eq!(without_own_copies(&own, 0x43d330), code);
        // An answer to that which leaves the type out has it as it was shown, not matched.h's.
        let header = std::fs::read_to_string(d.path().join(HEADER)).unwrap();
        let bare = "int sub_43d330(Str *s) { return s == 0; }\n";
        let class = "class Str { char *p; ~Str();";
        let lent = with_shown(&as_first_shown(&own, bare, 0x43d330), &header, bare);
        assert!(lent.contains(class), "{lent}");
        // Data shown as bytes that matched.h has as a structure is whichever the answer uses it as.
        let (given, shown) = ("struct Data { int n; };\nextern Data DAT_00501908;\n", "extern char DAT_00501908[];\n");
        let lends = |c: &str| with_shown(shown, given, c).contains("char DAT_00501908[]");
        // Shown only the structure, an answer that means the bytes has them too.
        let bytes = |c: &str| with_bytes(given, c).is_some_and(|c| c.starts_with("extern char DAT_00501908[];\n"));
        assert!(bytes("void f(void) { *(int *)DAT_00501908 = 2; }") && !bytes("void f(void) { DAT_00501908.n = 2; }"));
        assert!(!bytes("extern char DAT_00501908[];\nvoid f(void) { *(int *)DAT_00501908 = 2; }"));
        assert!(with_bytes("extern Data *DAT_00501908;\n", "void f(void) { *(int *)DAT_00501908 = 2; }").is_none());
        assert!(lends("void f(void) { *(int *)DAT_00501908 = 2; g((Data *)DAT_00501908); }"));
        assert!(!lends("void f(void) { DAT_00501908.n = 2; g((Data *)&DAT_00501908); }") && !lends("void f(void) { g(&DAT_00501908); }"));
        let a = parse_answer(&own, &["sub_43d330"]).unwrap();
        splice(d.path(), &n, &a).unwrap();
        let header = std::fs::read_to_string(d.path().join(HEADER)).unwrap();
        assert!(header.contains("class Str { int n; };") && header.contains("void sub_43d300(Str *s);"), "{header}");
        let link = addresses_for(d.path(), 0x43d330, &["?sub_43d300_in_sub_43d330@@YAXPAVStr_in_sub_43d330@@@Z".into(), "??1Str_in_sub_43d330@@QAE@XZ".into()]);
        assert_eq!(link.values().copied().collect::<Vec<_>>(), [0x43d400, 0x43d300]);
        scrape(d.path(), &n, &a).unwrap();
        assert!(name_table(d.path()).values().all(|n| !own_copy(&n.name)));
        assert!(own_copies(d.path(), &n, &a, &["decl sub_43d330".into()], code, false).is_none());
        let code = "class Str { char *p; };\nvoid *operator new(unsigned int n);\nint sub_43d330(void) { return new Str != 0; }\n";
        let a = parse_answer(code, &["sub_43d330"]).unwrap();
        let changed: Vec<String> = a.declarations.iter().map(|(k, _)| k.clone()).collect();
        let own = own_copies(d.path(), &n, &a, &changed, code, false).unwrap();
        assert!(own.contains("operator new(") && own.contains("return new Str_in_sub_43d330"), "{own}");
        // One the harness declared for it has no copy: nothing in its C would declare that.
        let code = "int sub_43d330(void) { sub_43d300(0); return 1; }\n";
        let a = parse_answer(code, &["sub_43d330"]).unwrap();
        assert!(own_copies(d.path(), &n, &a, &["decl sub_43d300".into()], code, false).is_none());
        // What the function itself takes is another's guess: it goes by its own name, and the guess
        // stays for the one that calls it so.
        std::fs::write(d.path().join(HEADER), "int sub_43d330(char *s);\n").unwrap();
        let code = "int sub_43d330(int a, int b) { return a ? b : sub_43d330(b, a); }\n";
        let a = parse_answer(code, &["sub_43d330"]).unwrap();
        assert!(own_copies(d.path(), &n, &a, &["decl sub_43d330".into()], code, false).is_none());
        let own = own_copies(d.path(), &n, &a, &["decl sub_43d330".into()], code, true).unwrap();
        assert_eq!(own.matches("sub_43d330_in_sub_43d330(").count(), 2, "{own}");
        let a = parse_answer(&own, &["sub_43d330"]).unwrap();
        splice(d.path(), &n, &a).unwrap();
        let header = std::fs::read_to_string(d.path().join(HEADER)).unwrap();
        assert!(header.contains("int sub_43d330(char *s);") && header.contains("int sub_43d330_in_sub_43d330(int a, int b);"), "{header}");
        assert!(own_copies(d.path(), &n, &a, &["decl sub_43d330_in_sub_43d330".into()], &own, true).is_none(), "once");
    }

    #[test]
    fn a_loops_own_variable_is_declared_before_it() {
        let to = |code: &str| in_blocks(&before_loops(code));
        assert_eq!(to("void f(void) { for (int i = 0; i < 9; i++) g(i); }"), "void f(void) { int i; for (i = 0; i < 9; i++) g(i); }");
        // A second of the same name has a block of its own.
        assert_eq!(
            to("void f(void) { for (int i = 0; i < 9; i++) g(i); for (int i = h(1, 2); i; i--) g(i); }"),
            "void f(void) { int i; for (i = 0; i < 9; i++) g(i); { int i; for (i = h(1, 2); i; i--) g(i); }}"
        );
        assert_eq!(to("void f(char *s) { for (char *p = s; *p; p++) g(p); }"), "void f(char *s) { char * p; for (p = s; *p; p++) g(p); }");
        for same in [
            "void f(void) { if (a) for (int i = 0; i < 9; i++) g(i); }",
            "void f(int i) { for (i = 0; i < 9; i++) g(i); }",
            "void f(void) { for (int i = 0, j = 1; i; i++) g(j); }",
        ] {
            assert_eq!(before_loops(same), same);
        }
    }

    #[test]
    fn a_function_closed_early_is_said_to_be() {
        let why = parse_answer("int f(int a)\n{\n  if (a) { g(); } }\n  if (a > 2) { h(); }\n  return 1;\n}\n", &["f"]).unwrap_err();
        assert!(why.contains("braces") && why.contains("if (a > 2)"), "{why}");
        // One without braces of its own would go among the declarations.
        let why = parse_answer("int f(int a)\n{\n  if (a) { g(); } }\n  if (a > 2) h();\n  return 1;\n}\n", &["f"]).unwrap_err();
        assert!(why.contains("braces") && why.contains("if (a > 2)"), "{why}");
        let why = parse_answer("    Log(\"on\");\n  a = 2;\n  if (a) { g(); }\n  return 1;\n}\n", &["f"]).unwrap_err();
        assert!(why.contains("in the middle") && why.contains("Log(") && !why.contains("braces"), "{why}");
        assert!(parse_answer("int f(int a)\n{\n  if (a) { g(); }\n  return 1;\n}\n", &["f"]).is_ok());
    }

    #[test]
    fn a_declaration_after_a_statement_has_a_block_of_its_own() {
        let same = [
            "int f(int a)\n{\n\tint b = a * 2, c[2] = { 1, 2 };\n\tstruct T *t;\n\n\tif (a) { int d; d = 1; }\n\tfor (b = 0; b < 2; b++) c[b] = 0;\n\treturn b;\n}",
            "void f(void) { int i; g(i); i *= 2; a.b = 1; if (x) return; else goto out; out: h(\"int x;\"); /* int y; */ }",
            "int f(void) { x = 1;",
            "void f(void) {\n#ifndef N\n\tg();\n#endif\n\tint a;\n}",
        ];
        for code in same {
            assert_eq!(in_blocks(code), code);
        }
        let fixed = |code: &str, to: &str| assert_eq!(in_blocks(code), to);
        fixed("void f(void) { g(); int a = 1; h(a); char *p; p = 0; }", "void f(void) { g(); { int a = 1; h(a); { char *p; p = 0; }}}");
        fixed("void f(void) { while (x) { g(); struct T t = { 0 }; h(&t); } k(); }", "void f(void) { while (x) { g(); { struct T t = { 0 }; h(&t); }} k(); }");
        fixed(
            "void f(void) { g(); int (__stdcall *p)(int); unsigned int n; p(n); }",
            "void f(void) { g(); { int (__stdcall *p)(int); unsigned int n; p(n); }}",
        );
    }

    #[test]
    fn a_function_given_by_address_is_declared_as_one() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), "int (__cdecl *FUN_0043d300)();\n").unwrap();
        let after = |code: &str| {
            let mut a = parse_answer(code, &["sub_43d330"]).unwrap();
            call_by_name(d.path(), &mut a);
            a.declarations.into_iter().map(|(_, t)| t).collect::<Vec<_>>()
        };
        for name in ["FUN_0043d300", "L_0043d300"] {
            let out = after(&format!("int sub_43d330(void) {{ return Each({name}, 0); }}\n"));
            assert!(out.len() == 1 && out[0].starts_with("int __") && out[0].ends_with(&format!(" {name}();")), "{out:?}");
        }
        assert!(after("int sub_43d330(void) { return FUN_0043d300(1); }\n").is_empty(), "only called");
        let own = "int __stdcall sub_43d300(int);";
        assert_eq!(after(&format!("{own}\nint sub_43d330(void) {{ return Each(sub_43d300); }}\n")), [own]);
        assert!(after("int sub_43d330(void) { return Each(DAT_0043d300); }\n").is_empty());
    }

    #[test]
    fn a_structure_named_by_its_tag_is_said_to_be_one() {
        let out = tagged("int f(void) { _SYSTEMTIME a; struct _SYSTEMTIME *b; b = (_SYSTEMTIME *)&a; return _DAT_1 + _OTHER; }", |n| n == "_SYSTEMTIME");
        assert_eq!(out, "int f(void) { struct _SYSTEMTIME a; struct _SYSTEMTIME *b; b = (struct _SYSTEMTIME *)&a; return _DAT_1 + _OTHER; }");
    }

    #[test]
    fn what_a_difference_reaches_is_put_by_its_place() {
        let asm = "/* f: 0x10 to 0x20 */\n\t.code32\nf:\n/* 10 */\tpush %edi\n/* 11 */\tlea 0x50(%esp),%edx\n.L_1:\n/* 15 */\t.byte 0x33, 0xc0 /* xor %eax,%eax */\n/* 17 */\tmov 8(%esp),%eax\n";
        let said = BTreeMap::from([(4, "pf".to_string()), (7, "size".to_string())]);
        let reached = by_instruction(asm, &said);
        assert_eq!(reached, BTreeMap::from([(1, "pf".to_string()), (3, "size".to_string())]));
        let mut d = serde_json::json!({"index": 1, "original": ["a", "b", "c"], "later": [{"index": 3, "original": ["c", "d"]}]});
        say_reached(&mut d, &reached);
        assert_eq!((&d["reached"], &d["later"][0]["reached"]), (&serde_json::json!({"1": "pf"}), &serde_json::json!({"1": "size"})));
        let mut none = serde_json::json!({"index": 0, "original": ["a"]});
        say_reached(&mut none, &reached);
        assert!(none.get("reached").is_none(), "{none}");
    }

    /// An answer short of its last braces is closed; one cut off before its end isn't.
    #[test]
    fn an_answer_short_of_its_last_brace_is_closed() {
        let c = "int f(int a)\n{\n    { int b = a;\n    if (b) { Log(\"}\"); }\n    return b;\n}\n";
        let whole = parse_answer(c, &["f"]).unwrap();
        assert!(whole.definition.trim_end().ends_with("return b;\n}\n}"), "{}", whole.definition);
        assert!(parse_answer("int f(int a)\n{\n    return a", &["f"]).is_err());
    }

    /// A helper class goes with the function that uses it, code and all, and not with the others.
    #[test]
    fn a_function_alone_has_its_own_helpers_only() {
        let text = format!(
            "{INCLUDE_LINE}\n\nstruct Mine {{\n    int w;\n    Mine(int a);\n}};\n\nMine::Mine(int a)\n{{\n    w = a;\n}}\n\nstruct Theirs {{\n    int w;\n    Theirs() {{ w = broken; }}\n}};\n\nint Make(int a)\n{{\n    return Mine(a).w;\n}}\n\nint Other(Theirs t)\n{{\n    return t.w;\n}}\n"
        );
        let out = by_itself(&text, &["Make"]).unwrap();
        assert!(out.contains("w = a;") && out.contains("return Mine(a).w;"), "{out}");
        assert!(out.contains("struct Theirs;") && out.contains("int Other(Theirs t);") && !out.contains("broken"), "{out}");
        assert_eq!(
            out.lines().position(|l| l.contains("int Make(")),
            text.lines().position(|l| l.contains("int Make(")),
            "errors are told by the file's own lines"
        );
    }

    /// A function that gets arguments in registers its compiler chose is compiled static, with a
    /// caller, on the same lines; one that it calls so is static too, and keeps its body.
    #[test]
    fn a_function_given_registers_is_compiled_static() {
        let text = format!(
            "{INCLUDE_LINE}\n\nint Log(int a) {{ return a; }}\n\nint Named(char *name)\n{{\n    return *name;\n}}\n\nint Make(char *name, int (*done)(void *), int sizes[4])\n{{\n    return Named(name);\n}}\n"
        );
        let out = as_compiled(&text, &["Make"], true, true, &["Named"]).unwrap();
        assert!(out.contains("__declspec(noinline) static int Make(") && out.contains("__declspec(noinline) static int Named(char *name)\n{"), "{out}");
        assert!(out.contains("{ Make(name, done, sizes); }") && !out.contains("return a;"), "{out}");
        let line = |t: &str| t.lines().position(|l| l.contains("int Make(")).unwrap();
        assert_eq!(line(&out), line(&text));
        assert_eq!(as_compiled(&text, &["Make"], false, false, &[]), None, "as it is");
        let unnamed = format!("{INCLUDE_LINE}\nint Make(char *)\n{{\n    return 1;\n}}\n");
        assert_eq!(as_compiled(&unnamed, &["Make"], false, true, &[]), None, "no caller can be made");
    }

    /// A stack check is told of where the function's instructions make it, and nowhere else.
    #[test]
    fn a_stack_check_is_told_as_the_compilers_own() {
        let asm = "/* 1000 */\tmov A_1001f10c,%eax\n/* 1005 */\t{disp32} jmp L_1000957f\n";
        let told = stack_check(asm, (0x1001_f10c, 0x1000_957f)).unwrap();
        assert!(told.contains("A_1001f10c") && told.contains("L_1000957f") && told.contains("local array"), "{told}");
        assert_eq!(stack_check("/* 1000 */\tcall L_1000957f0\n", (0x1001_f10c, 0x1000_957f)), None);
    }

    #[test]
    fn a_function_is_compiled_without_the_others_bodies() {
        let text = format!(
            "#include \"../include/context.h\"\n{INCLUDE_LINE}\n\nint GetLog(int a, int b)\n{{\n    return a > b;\n}}\n\nstatic int Twice(int a) {{ return a * 2; }}\n\nvoid T::Set(int a)\n{{\n    n = a;\n}}\n\nint Create(int w)\n{{\n    return GetLog(w, 1);\n}}\n"
        );
        let out = by_itself(&text, &["Create"]).unwrap();
        assert!(out.contains("int GetLog(int a, int b);\n") && !out.contains("a > b"), "{out}");
        assert!(out.contains("static int Twice(int a) { return a * 2; }") && !out.contains("T::Set"), "{out}");
        let line = |t: &str| t.lines().position(|l| l.starts_with("int Create(")).unwrap();
        assert_eq!(line(&out), line(&text), "an error's line is the file's");
        assert!(by_itself("#include <windows.h>\nint f(void) { return 1; }\n", &["f"]).is_none(), "an author's own file");
    }

    #[test]
    fn an_array_named_at_a_field_is_named_at_its_start() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), "extern struct T A_00480010[4];\n").unwrap();
        let shifted = |a: &str, b: &str| serde_json::json!({"original": ["push edi", format!("mov eax,{a}")], "rebuild": ["push edi", format!("mov eax,{b}")]});
        let code = "int f(void) { struct T *t = (struct T *)A_00480020; return t->n; /* A_00480020 */ }";
        let out = with_array_start(d.path(), &shifted("0x480020", "0x480030"), code).unwrap();
        assert!(out.contains("(struct T *)A_00480010;") && out.contains("/* A_00480020 */"), "{out}");
        assert!(with_array_start(d.path(), &shifted("0x490020", "0x490030"), code).is_none(), "one it doesn't name");
        assert!(with_array_start(d.path(), &shifted("0x480020", "0x480020"), code).is_none());
    }

    #[test]
    fn an_object_whose_type_is_settled_is_declared_for_the_answer() {
        let settled = [("DAT_10020000".to_string(), "ISurface7".to_string())];
        let code = "#include <surface.h>\nint f(void) { return DAT_10020000->lpVtbl->Release(DAT_10020000); }\n";
        let out = settle(code, &settled).unwrap();
        assert!(out.starts_with("#include <surface.h>\nextern ISurface7 *DAT_10020000;\nint f("), "{out}");
        assert_eq!(settle(&out, &settled), None, "the answer's own declaration stands");
        assert_eq!(settle("int f(void) { return *(int *)DAT_10020000; }", &settled), None);
    }

    #[test]
    fn a_function_called_by_its_address_alone_is_called_by_its_name() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), "void sub_43d300(int);\n").unwrap();
        for word in ["_0043d300", "__imp__0043d300"] {
            let code = format!("extern void (*const {word})(int); /* 0x43d300 */\nint sub_43d330(void) {{ {word}(1); return \"{word}\"[0]; }}\n");
            let mut a = parse_answer(&code, &["sub_43d330"]).unwrap();
            assert!(a.renames.is_empty(), "no name for the functions after it");
            call_by_name(d.path(), &mut a);
            assert!(a.definition.contains("{ sub_43d300(1);") && a.definition.contains(&format!("\"{word}\"")), "{}", a.definition);
            assert!(a.declarations.is_empty(), "matched.h has its own: {:?}", a.declarations);
            assert!(a.addresses.get("sub_43d300") == Some(&0x43d300) && !a.addresses.contains_key(word));
        }
        // An address that is no function's is left as it is.
        let mut a = parse_answer("int sub_43d330(void) { return _0043ffff(1); }\n", &["sub_43d330"]).unwrap();
        call_by_name(d.path(), &mut a);
        assert!(a.definition.contains("_0043ffff(1)"));
    }

    /// The classes a function uses come with their inline code, those they are based on too, and go
    /// again where nothing changed them; a changed one's own copy takes along what is based on it.
    #[test]
    fn inline_code_comes_with_a_function_and_its_copies_with_what_uses_them() {
        let header = "class Base { public: int n; Base() { n = 1; } };\nstruct Plain { int o; };\nclass Str : public Base { public: Str() { } };\nclass Else { int e; Else() { e = 2; } };\nvoid sub_43d300(Str *s);\n";
        let code = "int sub_43d330(Plain *p)\n{\n    Str s;\n    sub_43d300(&s);\n    return p->o;\n}\n";
        let whole = with_inline(header, code);
        assert!(
            whole.contains("class Base {") && whole.contains("class Str :") && !whole.contains("struct Plain {") && !whole.contains("class Else"),
            "{whole}"
        );
        assert_eq!(without_given(header, &whole), code);
        let changed = without_given(header, &whole.replace("n = 1;", "this->n = 1;"));
        assert!(changed.contains("class Base {") && !changed.contains("class Str :"), "{changed}");
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), header).unwrap();
        let a = parse_answer(&changed, &["sub_43d330"]).unwrap();
        let own = own_copies(d.path(), &next(d.path()), &a, &["class Base".into()], &changed, false).unwrap();
        assert!(own.contains("class Str_in_sub_43d330 : public Base_in_sub_43d330") && own.contains("    Str_in_sub_43d330 s;"), "{own}");
        assert!(own.contains("sub_43d300_in_sub_43d330(Str_in_sub_43d330 *s);") && !own.contains("Plain_in"), "{own}");
        // A variable of another type leaves the class whose code uses it alone; one whose type has
        // a copy takes the class along.
        let header = "struct Data { int n; };\nextern Data g_none;\nclass Str { Data *p; public: Str() { p = &g_none; } };\n";
        std::fs::write(d.path().join(HEADER), header).unwrap();
        let copies = |code: &str, changed: &[String]| {
            let a = parse_answer(code, &["sub_43d330"]).unwrap();
            own_copies(d.path(), &next(d.path()), &a, changed, code, false).unwrap()
        };
        let own = copies("extern char g_none[];\nint sub_43d330(void)\n{\n    Str s;\n    return g_none[0];\n}\n", &["decl g_none".into()]);
        assert!(own.contains("char g_none_in_sub_43d330[]") && !own.contains("Str_in"), "{own}");
        let code = "struct Data { int n; int m; };\nextern Data g_none;\nint sub_43d330(void)\n{\n    Str s;\n    return g_none.m;\n}\n";
        let own = copies(code, &["struct Data".into()]);
        assert!(own.contains("p = &g_none_in_sub_43d330;") && own.contains("    Str_in_sub_43d330 s;"), "{own}");
    }

    /// A destructor written outside its class comes after it, wherever an answer put the class.
    #[test]
    fn a_destructor_outside_its_class_comes_after_it() {
        let d = |k: &str, t: &str| (k.to_string(), t.to_string());
        let items = vec![
            d("inline () Str::~Str", "inline Str::~Str()\n{\n    if (p != 0) Free(p);\n}"),
            d("struct Str", "struct Str { Data *p; ~Str(); };"),
            d("struct Data", "struct Data { int n; };"),
            d("decl Free", "void Free(Data *d);"),
        ];
        let order: Vec<String> = used_first(items).into_iter().map(|(k, _)| k).collect();
        let at = |k: &str| order.iter().position(|o| o == k).unwrap();
        assert!(at("struct Str") < at("inline () Str::~Str") && at("struct Data") < at("inline () Str::~Str"), "{order:?}");
    }

    /// What holds a whole value of a type, or is based on it, comes after its definition, not only
    /// after its name; what points to it or takes one needs the name alone.
    #[test]
    fn a_type_that_holds_another_comes_after_its_definition() {
        let d = |k: &str, t: &str| (k.to_string(), t.to_string());
        let items = vec![
            d("struct Holder", "struct Holder { char pad[4]; Vec v; };"),
            d("class Based", "class Based : public Vec { int n; };"),
            d("struct Points", "struct Points { Vec *v; Vec Get(Vec a); };"),
            d("fwd struct Vec", "struct Vec;"),
            d("struct Vec", "struct Vec { Late l; float x; };"),
            d("struct Late", "struct Late { int i; };"),
        ];
        let keys: Vec<String> = used_first(items).into_iter().map(|(k, _)| k).collect();
        let place = |k: &str| keys.iter().position(|x| x == k).unwrap();
        assert!(place("struct Vec") < place("struct Holder") && place("struct Vec") < place("class Based"), "{keys:?}");
        assert!(place("struct Late") < place("struct Vec") && place("fwd struct Vec") < place("struct Points"), "{keys:?}");
        assert!(place("struct Points") < place("struct Vec"), "the name is enough: {keys:?}");
    }

    /// A class written again keeps the member functions it had that others call: not one it has
    /// under other parameter names, or with a body, nor one that would change what is made for it.
    #[test]
    fn a_class_written_again_keeps_its_other_functions() {
        let one = |t: &str| vec![("class T".to_string(), t.to_string())];
        let old = "class T {\npublic:\n\tT(int a);\n\t~T();\n\tvirtual int V();\n\tvoid Empty(); /* 0x43d300 */\n\tint Get(int i, const char *s);\n\tint Len();\n\tint Two(int a);\n\tint n;\n};";
        let (h, _) = merge_header("", &one(old));
        let (h, changed) = merge_header(&h, &one("class T {\n\tint n;\n\tint Get(int k, const char *);\n\tint Len() { return n; }\n\tint Two(char *p);\n};"));
        assert_eq!(changed, ["class T"]);
        assert!(h.contains("public:\n    void Empty(); /* 0x43d300 */\n") && h.contains("int Two(char *p)") && h.contains("int Two(int a);"), "{h}");
        assert!(
            h.matches("Get(").count() == 1 && h.matches("Len(").count() == 1 && !h.contains("~T") && !h.contains("virtual") && !h.contains("T(int a)"),
            "{h}"
        );
        // The same answer again changes nothing.
        let again = merge_header(&h, &one("class T {\n\tint n;\n\tint Get(int k, const char *);\n\tint Len() { return n; }\n\tint Two(char *p);\n};"));
        assert_eq!(again.1, Vec::<String>::new(), "{}", again.0);
    }

    /// A declaration changed to use a type the same answer adds goes after that type, and what
    /// uses it after it in turn.
    #[test]
    fn a_changed_declaration_goes_after_the_types_it_now_uses() {
        let decls = |c: &str| -> Vec<(String, String)> { items(c).into_iter().map(|i| (i.key.clone(), c[i.start..i.end].trim().to_string())).collect() };
        let (h, _) = merge_header("", &decls("typedef struct H { int a; } H;\nint f(H *h);\n"));
        let (h, changed) = merge_header(&h, &decls("typedef struct H { P p; } H;\ntypedef struct P { int x; } P;\n"));
        assert_eq!(changed.len(), 1, "{h}");
        let at = |s: &str| h.find(s).unwrap_or_else(|| panic!("{s} in {h}"));
        assert!(at("struct P {") < at("struct H {") && at("struct H {") < at("int f(H *h);"), "{h}");
        // A struct that only points at a name declared ahead (a forward typedef) isn't held back by
        // that name's full definition, which points back at its own vtable.
        let (g, _) = merge_header(
            "",
            &decls(
                "typedef struct I I;\ntypedef struct T { M *m; } T;\ntypedef struct V { void (*f)(I *i); } V;\nstruct I { V *v; };\ntypedef struct M { I *s; } M;\n",
            ),
        );
        let at_g = |s: &str| g.find(s).unwrap_or_else(|| panic!("{s} in {g}"));
        assert!(at_g("typedef struct M {") < at_g("typedef struct T {") && at_g("typedef struct V {") < at_g("struct I { V"), "{g}");
        // Structs that point at each other by tag go ahead of one that uses them by typedef name.
        let (m, _) = merge_header(
            "",
            &decls(
                "typedef struct Mip { Surf *s; } Mip;\ntypedef struct Surf { struct SurfV *v; } Surf;\ntypedef struct SurfV { int (*f)(Surf *t); } SurfV;\n",
            ),
        );
        let at_m = |s: &str| m.find(s).unwrap_or_else(|| panic!("{s} in {m}"));
        assert!(at_m("typedef struct Surf {") < at_m("typedef struct Mip {") && at_m("typedef struct Surf {") < at_m("typedef struct SurfV {"), "{m}");
        let (h, _) = merge_header(&h, &decls("#include <windows.h>\n"));
        assert!(h.find("#include <windows.h>").unwrap_or(usize::MAX) < h.find("typedef struct").unwrap_or(0), "headers come first: {h}");
    }

    /// The definition takes the function's INCLUDE_ASM line's place, the file's other functions
    /// stay in assembly, and the declarations go to matched.h, which the file includes. A second
    /// answer replaces the first, and copies of it or of its declarations left in the file go.
    /// A struct that points at its own typedef name inside its braces is given its tag there.
    #[test]
    fn a_struct_that_points_at_itself_by_its_typedef_name_uses_its_tag() {
        let a = parse_answer("typedef struct T_s {\n\tT *Prev;\n\tstruct T_s *Next;\n\tint Tx;\n} T;\nint F(T *t) { return t->Tx; }\n", &["F"]).unwrap();
        let text = &a.declarations.iter().find(|(k, _)| k.contains('T')).unwrap().1;
        assert!(text.contains("struct T_s *Prev") && text.contains("struct T_s *Next") && text.contains("int Tx") && text.ends_with("} T;"), "{text}");
        let plain = parse_answer("typedef struct U { int a; } U;\nint G(U *u) { return u->a; }\n", &["G"]).unwrap();
        assert!(plain.declarations.iter().any(|(_, t)| t == "typedef struct U { int a; } U;"));
    }

    #[test]
    fn a_splice_puts_the_function_in_place_of_its_line_and_its_declarations_in_matched_h() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/SArray.h"), SPLIT).unwrap();
        let mut n = next(d.path());
        let a = parse_answer("struct TCamera { int mode; };\nint Camera_Update(struct TCamera *c) { return c->mode; }\n", &["sub_43d330"]).unwrap();
        splice(d.path(), &n, &a).unwrap();
        let text = std::fs::read_to_string(d.path().join("src/SArray.h")).unwrap();
        assert!(text.contains("0043d300_sub_43d300.s") && text.contains("0043d400_sub_43d400.s"), "the others stay: {text}");
        assert!(!text.contains("0043d330_sub_43d330.s") && text.contains("int Camera_Update"), "{text}");
        assert!(text.find("context.h").unwrap() < text.find("matched.h").unwrap() && text.find("matched.h").unwrap() < text.find("Camera_Update").unwrap());
        assert!(
            text.find("sub_43d300").unwrap() < text.find("Camera_Update").unwrap() && text.find("Camera_Update").unwrap() < text.find("sub_43d400").unwrap()
        );
        assert!(std::fs::read_to_string(d.path().join(HEADER)).unwrap().contains("struct TCamera"));
        // The builder of the one conversation left a copy of the struct and of the function in the
        // file: a new answer leaves one function, and the struct only in matched.h.
        let messy = text.replace("int Camera_Update", "struct TCamera { int mode; };\nint Camera_Update(struct TCamera *c) { return 0; }\nint Camera_Update");
        std::fs::write(d.path().join("src/SArray.h"), messy).unwrap();
        n.in_c = true;
        n.earlier.push("Camera_Update".into());
        let b =
            parse_answer("struct TCamera { int mode; int zoom; };\nint Camera_Update(struct TCamera *c) { return c->zoom; }\n", &["Camera_Update"]).unwrap();
        let s = splice(d.path(), &n, &b).unwrap();
        assert_eq!(s.changed, ["struct TCamera"]);
        let text = std::fs::read_to_string(d.path().join("src/SArray.h")).unwrap();
        assert_eq!(text.matches("Camera_Update(").count(), 1, "{text}");
        assert!(!text.contains("struct TCamera {") && text.contains("c->zoom") && text.matches(INCLUDE_LINE).count() == 1, "{text}");
        assert_eq!(text.matches("INCLUDE_ASM(").count(), 2, "{text}");
        // A prototype an earlier answer guessed for it gives way to the one its definition gives.
        let guessed = merge_header(
            &std::fs::read_to_string(d.path().join(HEADER)).unwrap(),
            &[("decl Camera_Update".into(), "unsigned long Camera_Update(unsigned long c);".into())],
        )
        .0;
        std::fs::write(d.path().join(HEADER), guessed).unwrap();
        splice(d.path(), &n, &b).unwrap();
        let h = std::fs::read_to_string(d.path().join(HEADER)).unwrap();
        assert!(!h.contains("unsigned long Camera_Update") && h.contains("int Camera_Update(struct TCamera *c);"), "{h}");
        // Another function can't take a name the file already gives one.
        let other = Next { entry: 0x43d400, name: "sub_43d400".into(), split_name: "sub_43d400".into(), in_c: false, earlier: Vec::new(), ..n.clone() };
        let c = parse_answer("int Camera_Update(void) { return 1; }\n", &["sub_43d400"]).unwrap();
        assert!(splice(d.path(), &other, &c).unwrap_err().contains("already called Camera_Update"));
        assert_eq!(std::fs::read_to_string(d.path().join("src/SArray.h")).unwrap(), text, "a refused answer changes nothing");
    }

    /// A copy of a split for builds beside it holds what they need and names only itself: a path
    /// into the split, in a flag too, is one into the copy, and one that only starts alike isn't.
    #[test]
    fn a_copy_of_a_split_names_only_its_own_files() {
        let d = tempfile::tempdir().unwrap();
        let (from, to) = (d.path().join("A.dll"), d.path().join("copies").join("A.dll"));
        three_function_split(&from);
        for dir in ["build", "build-hybrid"] {
            std::fs::create_dir_all(from.join(dir)).unwrap();
        }
        let toolchain = d.path().join("tc.json");
        std::fs::write(&toolchain, "{}").unwrap();
        let slashed = from.display().to_string().replace('\\', "/");
        let write = |body: &str| {
            let source = from.join("src/a.c");
            std::fs::write(&source, body).unwrap();
            let record = serde_json::json!({"version": 1, "compiler": {"family": "msvc", "program": "D:/vc/cl.exe", "runs_in": "host"}, "flags": ["/O2"], "flags_from": "",
                "extra_flags": ["/I", format!("{slashed}/include"), format!("/I{slashed}2/include")],
                "functions": [{"entry": 0x43d330, "name": "", "source": source.display().to_string(), "symbol": "f", "from": "c"}]});
            std::fs::write(from.join("hybrid.json"), record.to_string()).unwrap();
        };
        write("int f(int a) { int i; int j; return a; }");
        copy_split(&from, &to, &toolchain, false).unwrap();
        let rec = load_record(&to).unwrap().unwrap();
        assert!(Path::new(&rec.functions[0].source).starts_with(&to), "{:?}", rec.functions);
        assert!(Path::new(&rec.extra_flags[1]).starts_with(&to) && rec.extra_flags[2].contains("A.dll2"), "{:?}", rec.extra_flags);
        assert!(to.join("toolchain.json").is_file() && to.join("asm").is_dir() && !to.join("build").exists());
        // The order kept in the copy comes back as the answer's; the split itself is as it was.
        std::fs::write(&rec.functions[0].source, "int f(int a) { int j; int i; return a; }").unwrap();
        let answer = "struct T { int x; };\nint f(int a) { int i; int j; return a; }\n";
        let names = ["f".to_string()];
        assert!(has_orders(answer, &names) && !has_orders("int f(void) { return 1; }", &names));
        let now = reordered(answer, &to, 0x43d330, &names).unwrap();
        assert!(now.starts_with("struct T") && now.contains("int j; int i;"), "{now}");
        assert!(std::fs::read_to_string(from.join("src/a.c")).unwrap().contains("int i; int j;"));
        // Copied again, a later answer replaces it.
        write("int f(int a) { return 0; }");
        copy_split(&from, &to, &toolchain, true).unwrap();
        assert!(std::fs::read_to_string(to.join("src/a.c")).unwrap().contains("return 0"));
    }

    /// A function that matches is known with its shape, and hidden is one still to do, its source
    /// gone from its file and its name kept; one in a language that isn't taken apart is left out
    /// and said.
    #[test]
    fn a_matched_function_is_known_and_hidden() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::write(
            d.path().join("asm/0_text/0043d330_sub_43d330.s"),
            "/* 43d330 */\tcall L_43d300\n/* 43d335 */\tje .L_43d339\n/* 43d337 */\tje .L_43d339\n.L_43d339:\n/* 43d339 */\tret\n",
        )
        .unwrap();
        std::fs::write(d.path().join("src/a.c"), "int g(void) { return 0; }\nint Cam(void) { return secret(); }\n").unwrap();
        std::fs::write(d.path().join("src/b.pas"), "function H: Integer; begin H := 1; end;\n").unwrap();
        let f = |entry: u64, source: &str, symbol: &str| serde_json::json!({"entry": entry, "name": "", "source": source, "symbol": symbol, "from": "c"});
        let record = serde_json::json!({"version": 1, "compiler": {"family": "msvc", "program": "cl.exe", "runs_in": "host"}, "flags": [], "flags_from": "",
            "functions": [f(0x43d330, "src/a.c", "Cam"), f(0x43d400, "src/b.pas", "H")]});
        std::fs::write(d.path().join("hybrid.json"), record.to_string()).unwrap();
        std::fs::write(d.path().join("scores.json"), r#"{"0x43d330": {"matched": 4, "out_of": 4}, "0x43d400": {"matched": 5, "out_of": 5}}"#).unwrap();
        assert!(!unscored(d.path()));
        let k = known(d.path()).unwrap();
        assert_eq!(k.functions, [Known { entry: 0x43d330, name: "Cam".into(), language: "C", insns: 4, branches: 2, labels: 1 }]);
        assert!(k.left_out.len() == 1 && k.left_out[0].contains("Pascal"), "{:?}", k.left_out);
        hide(d.path(), &k.functions[0]).unwrap();
        let text = std::fs::read_to_string(d.path().join("src/a.c")).unwrap();
        assert!(!text.contains("secret") && text.contains("int g(void)") && text.contains("INCLUDE_ASM(\"asm/0_text/0043d330_sub_43d330.s\")"), "{text}");
        let next = next_function(d.path(), &|e| e != 0x43d330).unwrap().unwrap();
        assert!(!next.in_c && next.score.is_none() && next.name == "Cam", "{next:?}");
        assert_eq!(name_table(d.path()).get(&0x43d330).map(|n| n.name.as_str()), Some("Cam"), "others still link to it by name");
        std::fs::remove_file(d.path().join("scores.json")).unwrap();
        assert!(unscored(d.path()), "one is still built from source");
        // Source outside the split is the person's: it is never written to.
        let outside = tempfile::tempdir().unwrap();
        let theirs = outside.path().join("a.c");
        std::fs::write(&theirs, "int Cam(void) { return 1; }\n").unwrap();
        let mut record = record;
        record["functions"][0]["source"] = theirs.display().to_string().into();
        std::fs::write(d.path().join("hybrid.json"), record.to_string()).unwrap();
        assert!(hide(d.path(), &k.functions[0]).is_err());
        assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "int Cam(void) { return 1; }\n");
    }

    /// Put back, the split's files are as they were before the splice, and a file that wasn't
    /// there is gone again.
    #[test]
    fn a_splice_is_undone_by_putting_the_files_back() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/SArray.h"), SPLIT).unwrap();
        let n = next(d.path());
        let scored =
            |matched: u64| super::super::roadmap::record_scores(d.path(), &[serde_json::json!({"entry": "0x43d300", "matched": matched, "out_of": 9})]);
        scored(9);
        let saved = Saved::take(d.path(), &d.path().join("src/SArray.h"));
        let a = parse_answer("struct T { int a; };\nint f(void) { return 0; }\n", &["sub_43d330"]).unwrap();
        splice(d.path(), &n, &a).unwrap();
        // The answer's build broke another function.
        scored(4);
        saved.put_back().unwrap();
        assert_eq!(super::super::roadmap::read_scores(d.path())["0x43d300"].matched, 9, "what it is held to is what it had");
        assert_eq!(std::fs::read_to_string(d.path().join("src/SArray.h")).unwrap(), SPLIT);
        assert!(!d.path().join(HEADER).exists());
    }

    /// A split of three functions: 43d330 and 43d400 both call 43d300, and 43d400 calls 43d330.
    fn three_function_split(folder: &Path) {
        std::fs::create_dir_all(folder.join("src")).unwrap();
        std::fs::create_dir_all(folder.join("asm/0_text")).unwrap();
        let f = |entry: u64, insns: u32| serde_json::json!({"name": format!("sub_{entry:x}"), "entry": entry, "file_offset": 0, "end": entry + 16, "file": format!("asm/0_text/{entry:08x}_sub_{entry:x}.s"), "insns": insns, "as_bytes": 0, "data_bytes": 0});
        let manifest = serde_json::json!({"version": 1, "program": "game.exe", "original_sha256": "", "processor": "x86", "file_len": 0,
            "assembler": {"kind": "clang", "program": "clang", "runs_in": "host", "args": []}, "linker": "ld.lld", "objcopy": "objcopy",
            "units": [], "moved_units": ["build-moved/all.o"], "functions": [f(0x43d300, 2), f(0x43d330, 4), f(0x43d400, 5)], "as_bytes": []});
        std::fs::write(folder.join("reasm.json"), manifest.to_string()).unwrap();
        std::fs::write(folder.join("asm/0_text/0043d300_sub_43d300.s"), "/* 43d300 */\tret\n").unwrap();
        std::fs::write(folder.join("asm/0_text/0043d330_sub_43d330.s"), "/* 43d330 */\tcall L_43d300\n/* 43d335 */\tret\n").unwrap();
        std::fs::write(
            folder.join("asm/0_text/0043d400_sub_43d400.s"),
            "/* 43d400 */\tcall L_43d300\n/* 43d405 */\tcall L_43d330\n/* 43d40a */\tmovl DAT_004a1234,%eax\n/* 43d40f */\tret\n",
        )
        .unwrap();
        std::fs::write(folder.join("src/SArray.h"), SPLIT).unwrap();
    }

    /// What an accepted answer names stays for the functions after it: a function that defines a
    /// struct, renames the function it calls and names a variable gives a later function that calls
    /// both and reads the variable their names, their declarations and the struct, without its
    /// repeating them.
    #[test]
    fn an_accepted_answers_names_and_types_reach_the_next_functions_context() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        let first = next(d.path());
        let answer = parse_answer(
            "struct TCamera { int mode; };\nvoid Camera_Reset(struct TCamera *c); /* 0x43d300 */\nextern struct TCamera *g_Camera; // 0x4a1234\nint Camera_Update(struct TCamera *c) { Camera_Reset(c); return c->mode; }\n",
            &["sub_43d330"],
        )
        .unwrap();
        assert_eq!(answer.addresses.get("Camera_Reset"), Some(&0x43d300), "a declaration's address comment links the name");
        splice(d.path(), &first, &answer).unwrap();
        let learned = scrape(d.path(), &first, &answer).unwrap();
        assert!(["Camera_Update", "Camera_Reset", "g_Camera"].iter().all(|n| learned.iter().any(|l| l == n)), "{learned:?}");
        let table = name_table(d.path());
        assert_eq!(table.get(&0x43d300).map(|n| (n.name.as_str(), n.from, n.kind)), Some(("Camera_Reset", NameFrom::C, NameKind::Function)));
        assert_eq!(table.get(&0x4a1234).map(|n| (n.name.as_str(), n.kind)), Some(("g_Camera", NameKind::Data)));
        let later = Next {
            entry: 0x43d400,
            name: "sub_43d400".into(),
            split_name: "sub_43d400".into(),
            asm_file: "asm/0_text/0043d400_sub_43d400.s".into(),
            ..first.clone()
        };
        let b = brief(d.path(), &later).unwrap();
        let calls: Vec<(&str, Option<&str>)> = b.calls.iter().map(|c| (c.name.as_str(), c.prototype.as_deref())).collect();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(calls[0].0 == "Camera_Reset" && calls[0].1.is_some_and(|p| p.contains("struct TCamera *c")), "the renamed callee: {calls:?}");
        assert!(calls[1].0 == "Camera_Update" && calls[1].1.is_some_and(|p| p.contains("Camera_Update(struct TCamera *c)")), "the first function: {calls:?}");
        assert!(b.data.iter().any(|x| x.name == "g_Camera" && x.declaration.as_deref().is_some_and(|t| t.contains("TCamera"))), "{:?}", b.data);
        assert!(b.declarations.contains("struct TCamera {"), "the struct it uses comes along: {}", b.declarations);
        // The decompiler's source goes by them too, and data nothing declares is declared.
        let c = super::super::lookup::language("C").unwrap();
        let named = in_split_names(d.path(), "uint f(void) { FUN_0043d300(DAT_004a1234); return DAT_004a9999 + DAT_004a9999; }", c);
        assert!(named.contains("unsigned int f(void)"), "{named}");
        let wider = in_split_names(d.path(), "int f(void) { return _DAT_004a9999 + _DAT_004a1234; }", c);
        // A call through an address needs the decompiler's own word for one declared, once.
        let through = in_split_names(d.path(), "int f(int *p) { code *g; g = *(code **)(*p + 0x58); return (*g)(p); }", c);
        assert_eq!(through.matches("typedef int code();").count(), 1, "{through}");
        assert!(!in_split_names(d.path(), "int f(int code) { return code; }", c).contains("typedef"), "a name of the program's own");
        let eight = in_split_names(d.path(), "int f(void) { undefined8 u; u = func_0x0043d300(); return (int)((ulonglong)u >> 0x20); }", c);
        assert!(!eight.contains("undefined8") && !eight.contains("ulonglong") && eight.contains("unsigned long long u;"), "{eight}");
        // A pointer to a pointer to a function is declared by its name, however it is written.
        let pointers = "extern int (__fastcall **DAT_004a7780)();\nextern int (__cdecl *const DAT_004a7784)(int);\n";
        assert_eq!(items(pointers).iter().map(|i| i.key.as_str()).collect::<Vec<_>>(), ["decl DAT_004a7780", "decl DAT_004a7784"]);
        // An answer's own data that nothing declares is declared, and what is declared left alone.
        let mut answer = parse_answer("int f(void) { return DAT_004a7770 + DAT_004a7774[2] + g_Camera; }", &["f"]).unwrap();
        assert_eq!(declare_missing(d.path(), &mut answer), ["DAT_004a7770", "DAT_004a7774"]);
        assert!(answer.declarations.iter().any(|(_, t)| t == "extern int *DAT_004a7774;"), "{:?}", answer.declarations);
        assert!(declare_missing(d.path(), &mut answer).is_empty());
        // Data read through is a pointer, a product isn't one, and a message's words are left alone.
        let read = in_split_names(
            d.path(),
            "int f(int n) { say(\"a byte\", '\"'); return *DAT_004a9990 + PTR_DAT_004a9994[1] + n * DAT_004a9998 + iRam004a999c; }",
            c,
        );
        for d in ["extern int *DAT_004a9990;", "extern int *PTR_DAT_004a9994;", "extern int DAT_004a9998;", "extern int iRam004a999c;", "\"a byte\", '\"'"] {
            assert!(read.contains(d), "{d}: {read}");
        }
        assert!(wider.contains("extern int DAT_004a9999;") && wider.contains("return DAT_004a9999 + g_Camera;"), "{wider}");
        assert!(named.contains("Camera_Reset(g_Camera)") && named.matches("extern int DAT_004a9999;").count() == 1, "{named}");
        assert!(!named.contains("extern int g_Camera") && !named.contains("DAT_004a1234"), "it has its own declaration: {named}");
        // A link by those names: plain ones from the table, before any build.
        let got = addresses_for(d.path(), 0x43d400, &["Camera_Reset".into(), "_g_Camera".into()]);
        assert_eq!((got.get("Camera_Reset"), got.get("_g_Camera")), (Some(&0x43d300), Some(&0x4a1234)));
    }

    /// The names a C++ function's object uses are linked by their mangled forms, read from the
    /// object itself: no link has to fail first, and nobody writes them by hand.
    #[test]
    fn a_cpp_objects_mangled_names_are_linked_to_their_addresses() {
        use object::write::{Object as WObject, Symbol, SymbolSection};
        use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        let first = next(d.path());
        let answer = parse_answer(
            "void Camera_Reset(struct TCamera *c); /* 0x43d300 */\nint Camera_Update(struct TCamera *c) { Camera_Reset(c); return 0; }\n",
            &["sub_43d330"],
        )
        .unwrap();
        scrape(d.path(), &first, &answer).unwrap();
        let mut o = WObject::new(BinaryFormat::Elf, Architecture::I386, Endianness::Little);
        for name in ["?Camera_Reset@@YAXPAUTCamera@@@Z", "?sub_43baa0@@YAXPAUTCamera@@PAIH@Z", "?g_Missing@@3HA"] {
            o.add_symbol(Symbol {
                name: name.as_bytes().to_vec(),
                value: 0,
                size: 0,
                kind: SymbolKind::Text,
                scope: SymbolScope::Linkage,
                weak: false,
                section: SymbolSection::Undefined,
                flags: SymbolFlags::None,
            });
        }
        std::fs::create_dir_all(d.path().join("build-hybrid")).unwrap();
        std::fs::write(d.path().join("build-hybrid/c_43d330.elf.o"), o.write().unwrap()).unwrap();
        let got = addresses_for(d.path(), 0x43d330, &[]);
        assert_eq!(got.get("?Camera_Reset@@YAXPAUTCamera@@@Z"), Some(&0x43d300), "renamed: {got:?}");
        assert_eq!(got.get("?sub_43baa0@@YAXPAUTCamera@@PAIH@Z"), Some(&0x43baa0), "{got:?}");
        assert!(!got.contains_key("?g_Missing@@3HA"));
        let told = unplaced(d.path(), &["?g_Missing@@3HA".into(), "?Camera_Rest@@YAXPAUTCamera@@@Z".into()]);
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[1].starts_with("`Camera_Rest` isn't a known function or data name; the ones near it are Camera_Reset"), "{told:?}");
    }

    /// A class's functions, constructors and destructors among them, are linked by the addresses
    /// comments give them in the class; an offset or an inline one's comment isn't one, and one
    /// with none is told how to give it.
    #[test]
    fn a_classs_functions_are_linked_by_the_addresses_in_it() {
        let d = tempfile::tempdir().unwrap();
        three_function_split(d.path());
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        let header = "class Text {\npublic:\n\tvoid *p; /* 0x43d300 */\n\tText(const char *s); /* 0x43d300 */\n\tvirtual ~Text(); // 0x43d400\n\tint Size() { return (1); } /* 0x43d300 */\n\tvirtual int At(int i); /* 0x0010 */\n\tvoid Set(int a); /* 0x43d300 */\n\tvoid Set(char a); /* 0x43d400 */\n\tText &operator<<(const char *s); /* 0x43d300 */\n\tvoid operator<<(Other o); /* 0x43d400 */\n\tvoid Pair(Text *a, Text *b); /* 0x43d300 */\n\tvoid Pair(Text &a, Text &b); /* 0x43d400 */\n};\n";
        std::fs::write(d.path().join(HEADER), header).unwrap();
        let (ctor, dtor, at, pair) = ("??0Text@@QAE@PBD@Z", "??1Text@@UAE@XZ", "?At@Text@@UAEHH@Z", "?Pair@Text@@QAEXPAV1@0@Z");
        // Overloads by what they take, where the name says it plainly: Pair's second repeats its first.
        let (set, words, other) = ("?Set@Text@@QAEXD@Z", "??6Text@@QAEAAV0@PBD@Z", "??6Text@@QAEXUOther@@@Z");
        let undefined: Vec<String> = [ctor, dtor, at, pair, set, words, other].iter().map(|s| s.to_string()).collect();
        let got = addresses_for(d.path(), 0x43d330, &undefined);
        assert_eq!((got.get(ctor), got.get(dtor), got.len()), (Some(&0x43d300), Some(&0x43d400), 5), "{got:?}");
        assert_eq!((got.get(set), got.get(words), got.get(other)), (Some(&0x43d400), Some(&0x43d300), Some(&0x43d400)), "{got:?}");
        let told = unplaced(d.path(), &undefined);
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[0].contains("`Text::At` has no address") && told[1].contains("more than one address"), "{told:?}");
        // The program's own delete is called by an operator, so its declaration says where it is.
        let delete = "??3@YAXPAX@Z".to_string();
        assert!(unplaced(d.path(), std::slice::from_ref(&delete))[0].contains("void operator delete(void *p); /* 0x"));
        let n = next(d.path());
        let a = parse_answer("void operator delete(void *p); /* 0x43d300 */\nint sub_43d330(char *p) { delete p; return 0; }\n", &["sub_43d330"]).unwrap();
        assert_eq!(a.addresses.get("delete"), Some(&0x43d300));
        scrape(d.path(), &n, &a).unwrap();
        assert_eq!(addresses_for(d.path(), 0x43d330, std::slice::from_ref(&delete)).get(&delete), Some(&0x43d300));
        // The decompiler's source calls it as the operator it is, and doesn't declare it.
        let cpp = super::super::lookup::language("C++").unwrap();
        let named = in_split_names(d.path(), "void FUN_0043d300(int);\nvoid f(char *p)\n{\n    FUN_0043d300(p);\n}\n", cpp);
        assert!(named.contains("    operator delete(p);") && named.matches("delete").count() == 1, "{named}");
        let freed = in_split_names(d.path(), "void free(int);\nvoid f(int p)\n{\n    if (p) free(p);\n    free((void *)p);\n    my_free(p);\n}\n", cpp);
        assert!(
            freed.contains("void free(int);")
                && freed.contains("if (p) free((void *)p);")
                && freed.contains("    free((void *)p);")
                && freed.contains("my_free(p)"),
            "{freed}"
        );
    }

    /// An undefined name a link reports, decorated or not, is given the address its name carries
    /// or the split's function of that name has.
    #[test]
    fn undefined_names_get_the_addresses_they_carry() {
        let d = tempfile::tempdir().unwrap();
        let got =
            addresses_for(d.path(), 0x43d330, &["_sub_422060@8".into(), "@sub_10@4".into(), "_strlen".into(), "?sub_43baa0@@YAXPAUTCamera@@PAIH@Z".into()]);
        assert_eq!(got.get("_sub_422060@8"), Some(&0x422060));
        assert_eq!(got.get("@sub_10@4"), Some(&0x10));
        assert_eq!(got.get("?sub_43baa0@@YAXPAUTCamera@@PAIH@Z"), Some(&0x43baa0), "a C++ file's mangled name");
        assert!(!got.contains_key("_strlen"), "nothing says where it is");
        let told = unplaced(d.path(), &["_strlen".into(), "_sub_422060@8".into()]);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with("`strlen` isn't a known function or data name"), "{told:?}");
        // A library function known by its object's name is found by the C name's decoration too.
        let lib = serde_json::json!({"version": 1, "compiler": "cl", "archives": [], "at_ms": 0,
            "functions": [{"entry": 0x40_1000, "name": "sub_401000", "library_name": "_strlen", "member": "strlen.obj", "archive": "LIBC.LIB", "insns": 9}]});
        std::fs::write(d.path().join(super::super::library::LIBRARY), lib.to_string()).unwrap();
        assert_eq!(addresses_for(d.path(), 0x43d330, &["__strlen".into()]).get("__strlen"), Some(&0x40_1000));
    }
}

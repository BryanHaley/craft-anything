//! Having a whole program agree on what its members, data, parameters and results are, with no model:
//! each cast says what its author's type for a thing would have been. Where a thing is mostly made
//! into something else, it's declared as that, and a type whose first member is a whole other type it
//! is used as is built on that type. Every use is first written so the compiler makes the same of it
//! as before, with the old type said; what that made needless is then dropped ([`plain`]). A change
//! stays when no function's code differs and the program has fewer casts with it.

use super::light::Light;
use super::plain::{closes, number_of, value_ends};
use super::small_model::{Item, Kind, items};
use super::stages::{self, Rough};
use super::{lookup, plain, reads, shared, tidy};
use craft_anything_evidence::ToolError;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::PathBuf;

/// Times the changes that hurt are left out and the rest tried again.
const TRIES: usize = 20;
/// Times the program is asked for more, as one thing's type tells others'.
const ROUNDS: usize = 6;

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// What a change is to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Thing {
    /// A type, to be built on its first member's.
    Built(String),
    Member(String, String),
    Data(String),
    /// What a function gives back.
    Gives(String),
    /// What it takes at a place.
    Takes(String, usize),
    /// What a type has where nobody said it has anything.
    Holds(String, u32),
}

impl Thing {
    /// The name that says it where it's used.
    fn name(&self) -> &str {
        match self {
            Thing::Built(n) | Thing::Holds(n, _) | Thing::Data(n) | Thing::Gives(n) | Thing::Takes(n, _) | Thing::Member(_, n) => n,
        }
    }
}

/// What a thing is and what it's to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub thing: Thing,
    pub was: String,
    pub is: String,
}

/// A type as text, in one way: `Fire*`.
fn kind(s: &str) -> String {
    let words: Vec<&str> = s.split_whitespace().filter(|w| *w != "struct").collect();
    words.join(" ").replace(" *", "*").replace("* ", "*")
}

/// Whether a value of the type is in one register, whatever else it is.
fn is_whole(k: &str) -> bool {
    k.ends_with('*') || matches!(k, "int" | "unsigned int" | "float" | "long" | "unsigned long")
}

/// A declaration without what it's called: `Fire* field_4` is `Fire*` and `field_4`. None for a list
/// or a function.
fn declared(s: &str) -> Option<(String, &str)> {
    let s = s.trim().trim_end_matches(';').trim();
    if s.contains(['(', '[', '=', ',', '{', ':']) {
        return None;
    }
    let from = s.rfind(|c: char| !is_word(c))? + 1;
    let k = kind(&s[..from]);
    (!k.is_empty() && from < s.len()).then(|| (k, &s[from..]))
}

/// A function's prototype or the head of its definition: what it gives, its name and what it takes.
struct Head {
    gives: Range<usize>,
    name: String,
    of: Option<String>,
    /// Each parameter's type, by its place in the text.
    takes: Vec<(Range<usize>, Option<String>)>,
}

/// `text` read as a function's head.
fn head(text: &str) -> Option<Head> {
    let open = text.find('(')?;
    let from = text[..open].rfind(|c: char| !(is_word(c) || c == ':' || c == '~')).map_or(0, |i| i + 1);
    let whole = &text[from..open];
    let (of, name) = whole.rsplit_once("::").map_or((None, whole), |(o, n)| (Some(o.to_string()), n));
    if name.is_empty() || !name.chars().all(is_word) {
        return None;
    }
    let close = closes(text, open)?;
    let mut gives = 0..from;
    for w in ["__declspec(noinline)", "__declspec(naked)", "virtual ", "static ", "inline ", "__forceinline ", "extern \"C\" ", "extern "] {
        while let Some(r) = text[gives.clone()].trim_start().strip_prefix(w) {
            gives.start = gives.end - r.len();
        }
    }
    for w in ["__stdcall", "__cdecl", "__fastcall"] {
        if let Some(r) = text[gives.clone()].trim_end().strip_suffix(w) {
            gives.end = gives.start + r.len();
        }
    }
    let mut takes = Vec::new();
    let mut at = open + 1;
    for p in text[open + 1..close].split(',') {
        let start = at + p.len() - p.trim_start().len();
        let t = p.trim();
        at += p.len() + 1;
        if t.is_empty() || t == "void" || t == "..." {
            continue;
        }
        // `Fire* a1` is a type and a name, `unsigned int` a type.
        let cut = t.rfind(|c: char| !is_word(c)).map_or(0, |i| i + 1);
        let last = &t[cut..];
        let named =
            cut > 0 && !last.is_empty() && !matches!(last, "int" | "char" | "short" | "long" | "float" | "double" | "void") && !kind(&t[..cut]).is_empty();
        let end = if named { t[..cut].trim_end().len() } else { t.len() };
        takes.push((start..start + end, named.then(|| last.to_string())));
    }
    Some(Head { gives, name: name.to_string(), of, takes })
}

/// A member that says where it is by its name: `char unknown_13d[19]` is a `char`, 0x13d and 19 of it.
fn placed(s: &str) -> Option<(String, u32, u32)> {
    let s = s.trim().trim_end_matches(';').trim();
    if s.contains(['(', '=', ',', '{', ':']) {
        return None;
    }
    let (s, many) = match s.split_once('[') {
        Some((s, n)) => (s, number_of(n.strip_suffix(']')?)?),
        None => (s, 1),
    };
    let from = s.rfind(|c: char| !is_word(c))? + 1;
    let name = s[from..].strip_prefix("field_").or_else(|| s[from..].strip_prefix("unknown_"))?;
    Some((kind(&s[..from]), u32::from_str_radix(name, 16).ok()?, many))
}

/// A member: what it is, where, and how many of it.
type Placed = (String, u32, u32);

/// What the program's headers say, to look changes up in and make them.
struct Headers {
    files: Vec<(PathBuf, String)>,
    /// Each type's text: which file, and where.
    types: BTreeMap<String, (usize, Range<usize>)>,
    /// A type's members that are no list, with their types.
    members: BTreeMap<String, BTreeMap<String, String>>,
    data: BTreeMap<String, String>,
    /// Functions there's one prototype of, that isn't virtual: what they give and take.
    functions: BTreeMap<String, (String, Vec<String>)>,
}

fn of_struct(i: &Item) -> Option<&str> {
    (i.kind == Kind::Declaration).then(|| i.key.strip_prefix("struct "))?
}

impl Headers {
    fn open(folder: &std::path::Path) -> Self {
        let files: Vec<(PathBuf, String)> = shared::Shared::open(folder).files().to_vec();
        let mut out = Self { files, types: BTreeMap::new(), members: BTreeMap::new(), data: BTreeMap::new(), functions: BTreeMap::new() };
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut heads = |text: &str, functions: &mut BTreeMap<String, (String, Vec<String>)>| {
            let Some(h) = head(text) else { return };
            let n = seen.entry(h.name.clone()).or_default();
            *n += 1;
            let fixed = text.trim_start().starts_with("virtual ")
                || text.trim_start().starts_with("template")
                || text.trim_start().starts_with("extern \"C\"")
                || text.contains("...")
                || text.contains('{');
            if *n > 1 || fixed {
                functions.remove(&h.name);
                *n += 1;
            } else {
                functions.insert(h.name.clone(), (kind(&text[h.gives.clone()]), h.takes.iter().map(|t| kind(&text[t.0.clone()])).collect()));
            }
        };
        for (f, (_, text)) in out.files.iter().enumerate() {
            for i in items(text) {
                let said = &text[i.start..i.end];
                if let Some(n) = of_struct(&i) {
                    out.types.insert(n.to_string(), (f, i.start..i.end));
                    let has = out.members.entry(n.to_string()).or_default();
                    for (_, s) in statements(said) {
                        if s.contains('(') {
                            heads(s, &mut out.functions);
                        } else if let Some((k, m)) = declared(s) {
                            has.insert(m.to_string(), k);
                        }
                    }
                } else if i.kind == Kind::Declaration && i.key.starts_with("decl ") {
                    if said.contains('(') {
                        heads(said.trim_end().trim_end_matches(';'), &mut out.functions);
                    } else if let Some((k, m)) = said.trim().strip_prefix("extern ").and_then(declared) {
                        out.data.insert(m.to_string(), k);
                    }
                }
            }
        }
        out
    }

    /// Whether a type is only a table of virtual functions, that's announced before anything uses it.
    fn calls_by(&self, name: &str) -> bool {
        self.types.get(name).is_some_and(|(f, at)| {
            let text = &self.files[*f].1;
            text[at.clone()].contains("virtual ") && text.contains(&format!("\nstruct {name};"))
        })
    }

    /// What a type says of itself: what it's built on, and its members that say where they are. None
    /// when one doesn't.
    fn layout(&self, name: &str) -> Option<(Option<&str>, bool, Vec<Placed>)> {
        let (f, at) = self.types.get(name)?;
        let said = &self.files[*f].1[at.clone()];
        let head = said.split('{').next()?;
        let base = head.split_once(':').map(|h| h.1.trim());
        let mut out = Vec::new();
        for (_, s) in statements(said).into_iter().filter(|s| !s.1.contains('(')) {
            out.push(placed(s)?);
        }
        Some((base, said.contains("virtual "), out))
    }

    /// How many bytes something takes, and what those have to start at.
    fn size(&self, k: &str, depth: u32) -> Option<(u32, u32)> {
        if k.ends_with('*') {
            return Some((4, 4));
        }
        match k {
            "char" | "unsigned char" | "bool" => return Some((1, 1)),
            "short" | "unsigned short" => return Some((2, 2)),
            "int" | "unsigned int" | "float" | "long" | "unsigned long" => return Some((4, 4)),
            "double" | "__int64" | "unsigned __int64" => return Some((8, 8)),
            _ if depth > 12 => return None,
            _ => {}
        }
        let (base, virtuals, members) = self.layout(k)?;
        let (mut size, mut whole) = match base {
            Some(b) => self.size(b, depth + 1)?,
            None if virtuals => (4, 4),
            None => (0, 1),
        };
        for (k, at, many) in &members {
            let (one, start) = self.size(k, depth + 1)?;
            size = size.max(at + one * many);
            whole = whole.max(start);
        }
        (size > 0).then(|| (size.next_multiple_of(whole), whole))
    }

    /// The type that has nothing named at a distance into `of`, going into the whole ones in it, and
    /// how far into that it is.
    fn nothing_at(&self, of: &str, by: u32) -> Option<(String, u32)> {
        let (mut of, mut by) = (of.to_string(), by);
        for _ in 0..12 {
            let (base, _, members) = self.layout(&of)?;
            let last = members.iter().rev().find(|m| m.1 <= by);
            match last {
                Some((k, at, many)) if self.types.contains_key(k) && *many == 1 => (of, by) = (k.clone(), by - at),
                Some((k, at, many)) if matches!(k.as_str(), "char" | "int") && *many > 1 && by < at + self.size(k, 0)?.0 * many => return Some((of, by)),
                Some(_) => return None,
                None => of = base?.to_string(),
            }
        }
        None
    }

    /// `said`, a type, with whole things where it had bytes nobody named.
    fn holding(&self, said: &str, things: &BTreeMap<u32, &str>) -> plain::Edit {
        let mut out = Vec::new();
        for (from, s) in statements(said) {
            let Some((k, at, many)) = placed(s).filter(|p| p.2 > 1 && s.contains("unknown_") && matches!(p.0.as_str(), "char" | "int")) else { continue };
            let end = at + many * if k == "int" { 4 } else { 1 };
            let (mut pos, mut new) = (at, Vec::new());
            for (by, what) in things.range(at..end) {
                let Some((size, start)) = self.size(what, 0) else { continue };
                if *by < pos || by + size > end || !by.is_multiple_of(start) {
                    continue;
                }
                if *by > pos {
                    new.push(format!("char unknown_{pos:x}[{}];", by - pos));
                }
                new.push(format!("{what} field_{by:x};"));
                pos = by + size;
            }
            if new.is_empty() {
                continue;
            }
            if pos < end {
                new.push(format!("char unknown_{pos:x}[{}];", end - pos));
            }
            out.push((from..from + s.len(), new.join(" ")));
        }
        out
    }

    fn is(&self, t: &Thing) -> Option<&String> {
        static NOTHING: String = String::new();
        match t {
            Thing::Holds(n, _) => self.types.contains_key(n).then_some(&NOTHING),
            Thing::Built(n) => self.members.get(n)?.get("field_0"),
            Thing::Member(of, m) => self.members.get(of)?.get(m),
            Thing::Data(n) => self.data.get(n),
            Thing::Gives(n) => self.functions.get(n).map(|f| &f.0),
            Thing::Takes(n, at) => self.functions.get(n)?.1.get(*at),
        }
    }

    /// The files with `changes` made.
    fn with(&self, changes: &[Change]) -> Vec<(PathBuf, String)> {
        let mut out = self.files.clone();
        let mut edits: Vec<Vec<(Range<usize>, String)>> = vec![Vec::new(); out.len()];
        let mut functions: BTreeMap<&str, Vec<&Change>> = BTreeMap::new();
        let mut holds: BTreeMap<&str, BTreeMap<u32, &str>> = BTreeMap::new();
        for c in changes {
            match &c.thing {
                Thing::Holds(of, by) => _ = holds.entry(of).or_default().insert(*by, &c.is),
                Thing::Built(n) => {
                    if let Some((f, at)) = self.types.get(n) {
                        let said = &self.files[*f].1[at.clone()];
                        if let (Some(open), Some((from, s))) =
                            (said.find('{'), statements(said).into_iter().find(|s| declared(s.1).is_some_and(|d| d.1 == "field_0")))
                        {
                            edits[*f].push((at.start + open..at.start + open, format!(": {} ", c.was)));
                            edits[*f].push((at.start + from..at.start + from + s.len(), String::new()));
                        }
                    }
                }
                Thing::Member(of, m) => {
                    if let Some((f, at)) = self.types.get(of) {
                        let said = &self.files[*f].1[at.clone()];
                        if let Some((from, s)) = statements(said).into_iter().find(|s| declared(s.1).is_some_and(|d| d.1 == m)) {
                            edits[*f].push((at.start + from..at.start + from + s.trim_end_matches(';').len(), format!("{} {m}", c.is)));
                        }
                    }
                }
                Thing::Data(_) | Thing::Gives(_) | Thing::Takes(..) => functions.entry(c.thing.name()).or_default().push(c),
            }
        }
        for (of, things) in &holds {
            if let Some((f, at)) = self.types.get(*of) {
                edits[*f].extend(self.holding(&self.files[*f].1[at.clone()], things).into_iter().map(|(r, t)| (at.start + r.start..at.start + r.end, t)));
            }
        }
        for (f, (_, text)) in self.files.iter().enumerate() {
            let one = |start: usize, said: &str| {
                let mut out: Vec<(Range<usize>, String)> = Vec::new();
                if let Some(h) = said.contains('(').then(|| head(said)).flatten() {
                    for c in functions.get(h.name.as_str()).into_iter().flatten() {
                        match &c.thing {
                            Thing::Gives(_) => out.push((start + h.gives.start..start + h.gives.end, format!("{} ", c.is))),
                            Thing::Takes(_, at) => {
                                if let Some((r, _)) = h.takes.get(*at) {
                                    out.push((start + r.start..start + r.end, c.is.clone()));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                out
            };
            for i in items(text).iter().filter(|i| i.kind == Kind::Declaration) {
                let said = &text[i.start..i.end];
                if of_struct(i).is_some() {
                    for (at, s) in statements(said).into_iter().filter(|s| s.1.contains('(') && !s.1.contains('{')) {
                        edits[f].extend(one(i.start + at, s));
                    }
                } else if let Some(n) = i.key.strip_prefix("decl ") {
                    edits[f].extend(one(i.start, said));
                    for c in functions.get(n).into_iter().flatten().filter(|c| matches!(c.thing, Thing::Data(_))) {
                        edits[f].push((i.start..i.end, format!("extern {} {n};", c.is)));
                    }
                }
            }
        }
        for ((_, text), e) in out.iter_mut().zip(edits) {
            *text = plain::edited(text, &e);
        }
        out
    }
}

/// The statements of a type's text, each with where it starts; its `;` is with it.
fn statements(text: &str) -> Vec<(usize, &str)> {
    let Some(open) = text.find('{') else { return Vec::new() };
    let end = text.rfind('}').unwrap_or(text.len());
    let (mut depth, mut from, mut out) = (0i32, open + 1, Vec::new());
    for (i, c) in text[open + 1..end].char_indices().map(|(i, c)| (i + open + 1, c)) {
        match c {
            '{' | '(' | '[' => depth += 1,
            '}' | ')' | ']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && (c == ';' || c == '}') {
            let s = &text[from..=i];
            let lead = s.len() - s.trim_start().len();
            out.push((from + lead, s.trim()));
            from = i + 1;
        }
    }
    out
}

/// Where the value a member at `at` is reached from starts: `a->b(c)->` before it.
fn value_starts(t: &str, at: usize) -> usize {
    let mut i = at;
    loop {
        let before = &t[..i];
        let Some(rest) = before.strip_suffix("->").or_else(|| before.strip_suffix('.')) else { return i };
        let mut j = rest.len();
        while rest[..j].ends_with([')', ']']) {
            let (open, close) = if rest[..j].ends_with(')') { ('(', ')') } else { ('[', ']') };
            let mut depth = 0i32;
            let Some(from) = rest[..j].char_indices().rev().find(|(_, c)| {
                depth += i32::from(*c == close) - i32::from(*c == open);
                depth == 0
            }) else {
                return i;
            };
            j = from.0;
            if open == '(' && !rest[..j].ends_with(|c: char| is_word(c) || c == ')' || c == ']') {
                return j;
            }
        }
        j = rest[..j].rfind(|c: char| !is_word(c)).map_or(0, |k| k + 1);
        // `return (x)->y`: the word before a bracket is no function's.
        i = j;
    }
}

/// The function `text` defines: what it's called, and its parameters.
fn own(text: &str) -> Option<(Head, usize)> {
    let open = text.find('{')?;
    Some((head(&text[..open])?, open))
}

/// Text put around or in place of parts of a function.
#[derive(Default)]
struct Wraps {
    around: Vec<(Range<usize>, String, String)>,
    instead: Vec<(Range<usize>, String)>,
}

impl Wraps {
    fn made(&self, text: &str) -> String {
        struct Put<'a> {
            at: usize,
            order: (u8, i64, i64),
            new: &'a str,
            to: usize,
        }
        let mut puts: Vec<Put<'_>> = Vec::new();
        for (k, (r, open, close)) in self.around.iter().enumerate() {
            // At one place: what ends there first, the inner ones before the outer, then what
            // starts. Of two around the same, the later is the outer.
            puts.push(Put { at: r.end, order: (0, -(r.start as i64), k as i64), new: close, to: r.end });
            puts.push(Put { at: r.start, order: (1, -(r.end as i64), -(k as i64)), new: open, to: r.start });
        }
        for (r, new) in &self.instead {
            puts.push(Put { at: r.start, order: (2, 0, 0), new, to: r.end });
        }
        puts.sort_by_key(|p| (p.at, p.order));
        let (mut out, mut pos) = (String::with_capacity(text.len() + 64), 0);
        for Put { at, new, to, .. } in puts {
            if at > pos {
                out.push_str(&text[pos..at]);
                pos = at;
            }
            out.push_str(new);
            pos = pos.max(to);
        }
        out.push_str(&text[pos.min(text.len())..]);
        out
    }
}

/// Where the value put in something ends: at the `;`, or the bracket or comma it's inside of.
fn put_ends(t: &str, from: usize) -> usize {
    let mut depth = 0i32;
    for (i, c) in t[from..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' if depth == 0 => return from + i,
            ')' | ']' => depth -= 1,
            ';' => return from + i,
            ',' if depth == 0 => return from + i,
            _ => {}
        }
    }
    t.len()
}

/// The parts between a call's brackets.
fn arguments(t: &str, open: usize) -> Vec<Range<usize>> {
    let Some(close) = closes(t, open) else { return Vec::new() };
    let (mut out, mut from) = (Vec::new(), open + 1);
    while from < close {
        let end = put_ends(t, from).min(close);
        let s = &t[from..end];
        out.push(from + s.len() - s.trim_start().len()..from + s.trim_end().len());
        from = end + 1;
    }
    out
}

/// One use of a thing in a text: from where what it's reached from starts to where it ends.
fn uses<'a>(t: &str, typed: &tidy::Typed<'_>, by_name: &BTreeMap<&str, Vec<&'a Change>>) -> Vec<(&'a Change, Range<usize>, usize)> {
    let mut out = Vec::new();
    let mine = own(t);
    for (at, w) in typed.words() {
        let end = at + w.len();
        let reached = t[..at].ends_with("->") || t[..at].ends_with('.');
        for c in by_name.get(w).into_iter().flatten() {
            match &c.thing {
                Thing::Member(of, _) | Thing::Built(of) => {
                    if typed.owner_at(at) == Some(of.as_str()) && !t[..at].ends_with("::") {
                        out.push((*c, value_starts(t, at)..end, at));
                    }
                }
                Thing::Data(_) if !reached => out.push((*c, at..end, at)),
                Thing::Gives(_) | Thing::Takes(..) if mine.as_ref().is_none_or(|m| at > m.1) && t[end..].starts_with('(') => {
                    if let Some(close) = closes(t, end) {
                        out.push((*c, value_starts(t, at)..close + 1, end));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// One function's `text` with every use of the changed things written so that it's as before, and
/// how many uses each has there. None when one is used in a way that can't be.
fn rewritten(text: &str, types: &tidy::Typing, by_name: &BTreeMap<&str, Vec<&Change>>) -> (String, BTreeMap<Thing, usize>) {
    let q = tidy::quiet(text);
    let typed = types.of(&q);
    let t = q.as_str();
    let mut w = Wraps::default();
    let mut count: BTreeMap<Thing, usize> = BTreeMap::new();
    let cast_ends: BTreeSet<usize> = reads::casts(t).into_iter().map(|c| c.1).collect();
    let value = |w: &mut Wraps, at: Range<usize>, c: &Change| {
        let after = t[at.end..].trim_start();
        let before = t[..at.start].trim_end();
        // `*x = 1` puts nothing in x.
        let put = after.starts_with('=') && !after.starts_with("==") && !before.ends_with('*');
        let real = c.was == "float" || c.is == "float";
        let changed = ["+=", "-=", "*=", "/=", "|=", "&=", "^=", "<<=", ">>=", "%=", "++", "--"].iter().any(|o| after.starts_with(o))
            || before.ends_with("++")
            || before.ends_with("--");
        let address = before.strip_suffix('&').filter(|b| {
            let b = b.trim_end();
            !b.ends_with('&') && (cast_ends.contains(&b.len()) || b.ends_with("return") || !b.ends_with(|c: char| is_word(c) || c == ')' || c == ']'))
        });
        if let Some(b) = address.filter(|_| !after.starts_with("->") && !after.starts_with('.') && !after.starts_with('[')) {
            w.around.push((b.len()..at.end, format!("(({}*)", c.was), ")".into()));
        } else if real || changed {
            w.around.push((at.clone(), format!("(*({}*)&", c.was), ")".into()));
        } else if put {
            let from = at.end + t[at.end..].find('=').unwrap_or(0) + 1;
            let from = from + t[from..].len() - t[from..].trim_start().len();
            w.around.push((from..put_ends(t, from), format!("({})(", c.is), ")".into()));
        } else {
            w.around.push((at.clone(), format!("(({})", c.was), ")".into()));
        }
    };
    for (c, at, place) in uses(t, &typed, by_name) {
        *count.entry(c.thing.clone()).or_default() += 1;
        match &c.thing {
            Thing::Holds(..) => {}
            Thing::Member(..) | Thing::Data(_) => value(&mut w, at, c),
            Thing::Gives(_) => w.around.push((at, format!("(({})", c.was), ")".into())),
            Thing::Takes(_, n) => {
                if let Some(a) = arguments(t, place).get(*n) {
                    w.around.push((a.clone(), format!("({})(", c.is), ")".into()));
                }
            }
            Thing::Built(_) => {
                let arrow = t[..place].ends_with("->");
                let sep = place - if arrow { 2 } else { 1 };
                if t[..place].ends_with("->") || t[..place].ends_with('.') {
                    if t[at.end..].starts_with('.') {
                        w.instead.push((sep..at.end, String::new()));
                        // What's reached is through a pointer when the whole was.
                        if arrow {
                            w.instead.push((at.end..at.end + 1, "->".into()));
                        }
                    } else {
                        w.instead.push((sep..at.end, String::new()));
                        w.around.push((at.start..at.end, format!("(*({}*){}", c.was, if arrow { "" } else { "&" }), ")".into()));
                    }
                }
            }
        }
    }
    // Its own parameters and result.
    if let Some((h, open)) = own(t) {
        for c in by_name.get(h.name.as_str()).into_iter().flatten() {
            match &c.thing {
                Thing::Takes(_, n) => {
                    let Some((r, Some(name))) = h.takes.get(*n) else { continue };
                    *count.entry(c.thing.clone()).or_default() += 1;
                    w.instead.push((r.clone(), c.is.clone()));
                    for (at, _) in typed.words().filter(|(at, x)| *at > open && x == name && !t[..*at].ends_with("->") && !t[..*at].ends_with('.')) {
                        value(&mut w, at..at + name.len(), c);
                    }
                }
                Thing::Gives(_) => {
                    *count.entry(c.thing.clone()).or_default() += 1;
                    w.instead.push((h.gives.clone(), format!("{} ", c.is)));
                    for (at, _) in typed.words().filter(|(at, x)| *at > open && *x == "return") {
                        let from = at + 6 + t[at + 6..].len() - t[at + 6..].trim_start().len();
                        let end = put_ends(t, from);
                        if end > from {
                            w.around.push((from..end, format!("({})(", c.is), ")".into()));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    (w.made(text), count)
}

/// What a value ending at `end` is, as something that can be changed.
fn thing_at(t: &str, typed: &tidy::Typed<'_>, h: &Headers, mine: Option<&(Head, usize)>, end: usize) -> Option<Thing> {
    if t[..end].ends_with(')') {
        let mut depth = 0i32;
        let open = t[..end].char_indices().rev().find(|(_, c)| {
            depth += i32::from(*c == ')') - i32::from(*c == '(');
            depth == 0
        })?;
        let name = t[..open.0].rsplit(|c: char| !is_word(c)).next().filter(|n| h.functions.contains_key(*n))?;
        return Some(Thing::Gives(name.to_string()));
    }
    let at = t[..end].rfind(|c: char| !is_word(c)).map_or(0, |i| i + 1);
    let w = &t[at..end];
    if t[..at].ends_with("->") || t[..at].ends_with('.') {
        let of = typed.owner_at(at)?;
        return h.members.get(of)?.contains_key(w).then(|| Thing::Member(of.to_string(), w.to_string()));
    }
    if let Some((head, _)) = mine
        && let Some(n) = head.takes.iter().position(|p| p.1.as_deref() == Some(w))
    {
        return h.functions.contains_key(&head.name).then(|| Thing::Takes(head.name.clone(), n));
    }
    h.data.contains_key(w).then(|| Thing::Data(w.to_string()))
}

/// What a name is declared as in a function: a parameter's or a variable's type.
fn kinds_in(t: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some((h, open)) = own(t) else { return out };
    for (r, n) in &h.takes {
        if let Some(n) = n {
            out.insert(n.clone(), kind(&t[r.clone()]));
        }
    }
    for l in t[open + 1..].lines() {
        if let Some((k, n)) = l.trim().strip_suffix(';').and_then(declared)
            && !matches!(k.as_str(), "return" | "goto" | "else")
        {
            out.entry(n.to_string()).or_insert(k);
        }
    }
    if let Some(of) = h.of {
        out.insert("this".into(), format!("{of}*"));
    }
    out
}

/// What each cast of `text` says something should have been.
fn votes(text: &str, types: &tidy::Typing, h: &Headers, out: &mut BTreeMap<Thing, BTreeMap<String, usize>>) {
    let q = tidy::quiet(text);
    let t = q.as_str();
    let typed = types.of(t);
    let mine = own(t);
    let kinds = kinds_in(t);
    let mut vote = |thing: Thing, is: &str| *out.entry(thing).or_default().entry(is.to_string()).or_default() += 1;
    // A pointer to `of` made one to the type of its first member, or of that one's.
    let built = |of: &str, to: &str| {
        let mut at = of.to_string();
        let mut chain = Vec::new();
        for _ in 0..8 {
            if at == to {
                return chain;
            }
            let Some(next) = h.members.get(&at).and_then(|m| m.get("field_0")).filter(|k| h.members.contains_key(*k)) else { break };
            chain.push((at.clone(), next.clone()));
            at.clone_from(next);
        }
        if at == to { chain } else { Vec::new() }
    };
    for (from, to) in reads::casts(t) {
        let is = kind(&t[from + 1..to - 1]);
        let after = to + t[to..].len() - t[to..].trim_start().len();
        let (at, address) = if t[after..].starts_with('&') { (after + 1, true) } else { (after, false) };
        // `(T*)((int)x + 320)`: x has a T there.
        if let Some(to) = is.strip_suffix('*').filter(|k| h.members.contains_key(*k))
            && t[after..].starts_with('(')
            && let Some(close) = closes(t, after)
            && let Some((base, by)) = t[after + 1..close].rsplit_once('+').and_then(|(b, n)| Some((b.trim_end(), number_of(n)?)))
            && let Some(of) = typed.type_at(after + 1 + base.len())
            && let Some((of, by)) = h.nothing_at(&of, by)
            && of != to
        {
            vote(Thing::Holds(of, by), to);
        }
        let Some(end) = value_ends(t, at) else { continue };
        if let Some(to) = is.strip_suffix('*').filter(|k| h.members.contains_key(*k))
            && let Some(of) = typed.type_at(end)
        {
            for (of, base) in built(&of, to) {
                vote(Thing::Built(of), &base);
            }
        }
        // What's in a place made something else by its address.
        let is = if address { is.strip_suffix('*').map(str::to_string).filter(|_| t[..from].trim_end().ends_with('*')) } else { Some(is) };
        if let Some(is) = is.filter(|k| is_whole(k))
            && let Some(thing) = thing_at(t, &typed, h, mine.as_ref(), end)
        {
            vote(thing, &is);
        }
        // What's made into what it's put in or handed to says what that should be.
        // An object's address is a pointer to its type.
        let own_kind = kinds.get(&t[at..end]).map(|k| if address { format!("{k}*") } else { k.clone() });
        let Some(k) = own_kind.filter(|k| is_whole(k)) else { continue };
        let k = k.as_str();
        let before = t[..from].trim_end();
        if let Some(b) = before.strip_suffix('=').filter(|b| !b.ends_with(['=', '!', '<', '>', '+', '-', '|', '&', '*', '/'])) {
            if let Some(thing) = thing_at(t, &typed, h, mine.as_ref(), b.trim_end().len()) {
                vote(thing, k);
            }
        } else if before.ends_with(['(', ',']) {
            // The bracket it's inside of, and how many commas come before it.
            let (mut depth, mut commas, mut i) = (0i32, 0, before.len());
            for (j, c) in before.char_indices().rev() {
                match c {
                    ')' | ']' => depth += 1,
                    '(' | '[' if depth == 0 => {
                        i = j;
                        break;
                    }
                    '(' | '[' => depth -= 1,
                    ',' if depth == 0 => commas += 1,
                    ';' | '{' | '}' => break,
                    _ => {}
                }
            }
            let name = t[..i].rsplit(|c: char| !is_word(c)).next().unwrap_or_default();
            if h.functions.contains_key(name) && put_ends(t, end) == end {
                vote(Thing::Takes(name.to_string(), commas), k);
            }
        }
    }
}

/// What came of asking the program.
#[derive(Debug, Default)]
pub struct Agreed {
    pub changes: usize,
    pub casts: (usize, usize),
    /// Functions that were given their own declarations again.
    pub apart: BTreeSet<u64>,
    /// For whoever wants to read it: each round.
    pub log: Vec<String>,
}

/// The casts a text has.
fn casts(text: &str) -> usize {
    lookup::language("C++").map_or(0, |l| reads::of(text, l).casts)
}

/// Declare what the whole program's casts say things are. `folder` is changed; the caller has the
/// means to put it back.
pub fn agree(l: &Light, stop: &dyn Fn() -> bool) -> Result<Agreed, ToolError> {
    let folder = l.folder().to_path_buf();
    let mut out = Agreed::default();
    let mut refused: BTreeSet<(Thing, String)> = BTreeSet::new();
    let began = std::time::Instant::now();
    for round in 0..ROUNDS {
        let headers = Headers::open(&folder);
        let all: Vec<Rough> = stages::written(&folder);
        let files: BTreeMap<&PathBuf, String> = all.iter().map(|r| (&r.source, std::fs::read_to_string(&r.source).unwrap_or_default())).collect();
        // Those with their own declarations go by those.
        let mine: Vec<&Rough> = all.iter().filter(|r| files[&r.source].contains(tidy::INCLUDE_LINE)).collect();
        let whole = headers.files.iter().map(|f| f.1.as_str()).collect::<Vec<_>>().join("\n");
        let types = tidy::Typing::new(&[&whole]);
        let mut said: BTreeMap<Thing, BTreeMap<String, usize>> = BTreeMap::new();
        // Nothing names what isn't there yet: who would use it is by who asked for it.
        let mut asked_by: BTreeMap<u64, Vec<Thing>> = BTreeMap::new();
        for r in &mine {
            let mut own = BTreeMap::new();
            votes(&r.text, &types, &headers, &mut own);
            asked_by.insert(r.entry, own.keys().filter(|t| matches!(t, Thing::Holds(..))).cloned().collect());
            for (thing, ways) in own {
                let all = said.entry(thing).or_default();
                ways.into_iter().for_each(|(k, n)| *all.entry(k).or_default() += n);
            }
        }
        let mut changes: Vec<Change> = Vec::new();
        for (thing, ways) in said {
            let Some(was) = headers.is(&thing).cloned() else { continue };
            let fits = |k: &str| {
                let of = k.trim_end_matches('*');
                // One the program shares, with something in it, or whose table of functions it calls by.
                let known = !k.ends_with('*')
                    || matches!(of, "int" | "char" | "short" | "float" | "unsigned char" | "unsigned int")
                    || headers.members.get(of).is_some_and(|m| !m.is_empty() || headers.calls_by(of));
                let real = k == "float" || was == "float";
                if !known || real && matches!(thing, Thing::Gives(_) | Thing::Takes(..)) {
                    return false;
                }
                if matches!(thing, Thing::Holds(..)) {
                    return headers.size(k, 0).is_some();
                }
                if matches!(thing, Thing::Built(_)) { k == was } else { k != was && is_whole(&was) && !(was.ends_with('*') && k == "int") && k != "void*" }
            };
            let best = ways.iter().filter(|(k, _)| fits(k) && !refused.contains(&(thing.clone(), (*k).clone()))).max_by_key(|w| w.1);
            if let Some((is, _)) = best {
                changes.push(Change { thing, was, is: is.clone() });
            }
        }
        // A first member that's to be built on is no member then.
        let built: BTreeSet<String> = changes.iter().filter_map(|c| if let Thing::Built(n) = &c.thing { Some(n.clone()) } else { None }).collect();
        changes.retain(|c| !matches!(&c.thing, Thing::Member(of, m) if m == "field_0" && built.contains(of)));
        if changes.is_empty() || stop() {
            break;
        }
        let before = l.grade()?;
        let asked = changes.len();
        let kept = tidy::Snapshot::take(&folder)?;
        let mut done = false;
        let mut settled = false;
        let mut again = false;
        let mut alone: BTreeSet<u64> = BTreeSet::new();
        for _ in 0..TRIES {
            // Only for whoever wants to read it.
            let _ = std::fs::write(folder.join("agree.log"), out.log.join("\n"));
            if stop() || changes.is_empty() {
                break;
            }
            // As before, with the old types said.
            kept.put_back()?;
            for (p, text) in headers.with(&changes) {
                super::write(&folder.join(p), text.as_bytes())?;
            }
            let by_name = by_name(&changes);
            let mut touched: BTreeMap<u64, (String, BTreeMap<Thing, usize>)> = BTreeMap::new();
            for r in &mine {
                let (text, mut uses) = rewritten(&r.text, &types, &by_name);
                uses.extend(asked_by.get(&r.entry).into_iter().flatten().filter(|t| changes.iter().any(|c| c.thing == **t)).map(|t| (t.clone(), 1)));
                if !uses.is_empty() {
                    touched.insert(r.entry, (text, uses));
                }
            }
            inline_too(&folder, &headers, &changes, &types)?;
            write_all(&mine, &touched.iter().map(|(e, t)| (*e, t.0.clone())).collect())?;
            let now = l.now()?;
            let mut bad: BTreeSet<Thing> = blamed(&now.mistakes, &changes);
            let mut hurt = now.mistakes.len();
            if bad.is_empty() {
                let after = l.grade()?;
                let mut why: BTreeMap<u64, String> = BTreeMap::new();
                for (e, b) in &before {
                    let Ok(b) = b else { continue };
                    match &after[e] {
                        Ok(a) if a.print == b.print => {}
                        // What it's told of but doesn't use can still turn it, for the better too.
                        Ok(a) if !touched.contains_key(e) && a.matched >= b.matched => {}
                        Ok(_) => _ = why.insert(*e, String::new()),
                        Err(w) => _ = why.insert(*e, w.clone()),
                    }
                }
                hurt += why.len();
                // How often a function with each change in it is hurt.
                let mut share: BTreeMap<&Thing, (usize, usize)> = BTreeMap::new();
                for (e, (_, uses)) in &touched {
                    for t in uses.keys() {
                        let s = share.entry(t).or_default();
                        s.0 += usize::from(why.contains_key(e));
                        s.1 += 1;
                    }
                }
                for (e, why) in &why {
                    let own = mine.iter().find(|r| r.entry == *e).map_or("", |r| r.text.as_str());
                    let (text, uses) = touched.get(e).map_or((own, None), |t| (t.0.as_str(), Some(&t.1)));
                    let above = mine.iter().find(|r| r.entry == *e).map_or(0, |r| r.lines_before());
                    let lines: Vec<String> = why.lines().map(|w| format!("{w} {}", line_of(w, text, above))).collect();
                    let mut named = blamed(&lines, &changes);
                    match uses {
                        Some(u) => named.retain(|t| u.contains_key(t)),
                        // One that isn't seen to be used: by the type the compiler can't take.
                        None => {
                            let kinds: BTreeSet<String> = why.split('\'').skip(1).step_by(2).map(kind).collect();
                            named.retain(|t| changes.iter().any(|c| c.thing == *t && (kinds.contains(&c.is) || matches!(c.thing, Thing::Built(_)))));
                        }
                    }
                    // A mistake in what everyone shares is its type's who has it, not everyone's.
                    let shared: BTreeSet<String> =
                        why.lines().filter(|w| !w.starts_with("line ") && w.contains('\'')).flat_map(|w| w.split('\'').skip(1).step_by(2)).map(kind).collect();
                    if !shared.is_empty() {
                        let by_type: BTreeSet<Thing> =
                            changes.iter().filter(|c| shared.contains(c.is.trim_end_matches('*'))).map(|c| c.thing.clone()).collect();
                        if !by_type.is_empty() {
                            named = by_type;
                        }
                    }
                    if named.is_empty() {
                        let of = |t: &Thing| share.get(t).map_or(0, |s| s.0 * 100 / s.1.max(1));
                        let most = uses.into_iter().flat_map(|u| u.keys()).map(of).max().unwrap_or(0);
                        named.extend(uses.into_iter().flat_map(|u| u.keys()).filter(|t| of(t) * 10 >= most * 9).cloned());
                    }
                    if named.is_empty() {
                        out.log.push(format!("{e:#x} is hurt by nothing it uses: {}", lines.first().map_or("it comes out otherwise", String::as_str)));
                        alone.insert(*e);
                    }
                    bad.extend(named);
                }
            }
            if bad.is_empty() && hurt > 0 && !alone.is_empty() && alone.len() <= mine.len() / 50 {
                // A few that nothing explains keep to themselves.
                kept.put_back()?;
                let own = tidy::own_again(&folder, &alone)?;
                if own.len() == alone.len() {
                    out.apart.extend(own);
                    again = true;
                    break;
                }
            }
            if !bad.is_empty() || hurt > 0 {
                out.log.push(format!("{} s, round {round}: {} changes, {hurt} hurt, {} left out", began.elapsed().as_secs(), changes.len(), bad.len()));
                refused.extend(changes.iter().filter(|c| bad.contains(&c.thing)).map(|c| (c.thing.clone(), c.is.clone())));
                if bad.is_empty() {
                    break;
                }
                changes.retain(|c| !bad.contains(&c.thing));
                continue;
            }
            // Then without what that made needless.
            let texts: Vec<Rough> = mine
                .iter()
                .filter_map(|r| {
                    let t = touched.get(&r.entry)?;
                    Some(Rough { entry: r.entry, symbol: r.symbol.clone(), source: r.source.clone(), text: t.0.clone() })
                })
                .collect();
            let types_now = tidy::Typing::new(&[&shared::text(&folder)]);
            let plainer = plain::plainer(l, &now, &texts, &types_now, stop)?;
            let mut worth: BTreeMap<Thing, i64> = changes.iter().map(|c| (c.thing.clone(), 0)).collect();
            let mut total = 0i64;
            for r in &mine {
                let Some((text, uses)) = touched.get(&r.entry) else { continue };
                let text = plainer.get(&r.entry).unwrap_or(text);
                // In hundredths, shared by all that are used there.
                let less = casts(text) as i64 - casts(&r.text) as i64;
                total += less;
                let of: usize = uses.values().sum();
                for (thing, n) in uses {
                    *worth.entry(thing.clone()).or_default() += less * 100 * *n as i64 / of.max(1) as i64;
                }
            }
            let poor: BTreeSet<Thing> = worth.iter().filter(|w| *w.1 >= 0 && !matches!(w.0, Thing::Built(_)) || *w.1 > 0).map(|w| w.0.clone()).collect();
            out.log.push(format!(
                "{} s, round {round}: {} of {asked} changes hurt nothing: {total} casts; {} of them make none fewer",
                began.elapsed().as_secs(),
                changes.len(),
                poor.len()
            ));
            if !poor.is_empty() && !settled {
                settled = true;
                refused.extend(changes.iter().filter(|c| poor.contains(&c.thing)).map(|c| (c.thing.clone(), c.is.clone())));
                changes.retain(|c| !poor.contains(&c.thing));
                continue;
            }
            if total < 0 {
                write_all(&mine, &plainer)?;
                out.changes += changes.len();
                done = true;
            }
            break;
        }
        if again {
            continue;
        }
        if !done {
            kept.put_back()?;
            if stop() || changes.is_empty() {
                break;
            }
        }
    }
    Ok(out)
}

fn by_name(changes: &[Change]) -> BTreeMap<&str, Vec<&Change>> {
    let mut out: BTreeMap<&str, Vec<&Change>> = BTreeMap::new();
    for c in changes {
        out.entry(if matches!(c.thing, Thing::Built(_)) { "field_0" } else { c.thing.name() }).or_default().push(c);
    }
    out
}

/// The line a compiler's message is about.
fn line_of<'a>(said: &str, text: &'a str, before: usize) -> &'a str {
    said.strip_prefix("line ")
        .and_then(|s| number_of(s.split(':').next()?))
        .and_then(|n| text.lines().nth((n as usize).checked_sub(1 + before)?))
        .unwrap_or_default()
}

/// The changes to things that `said` names.
fn blamed(said: &[String], changes: &[Change]) -> BTreeSet<Thing> {
    let words: BTreeSet<&str> = said.iter().flat_map(|s| s.split(|c: char| !is_word(c))).collect();
    changes.iter().filter(|c| words.contains(c.thing.name())).map(|c| c.thing.clone()).collect()
}

/// The functions the headers themselves define, written so they do as before.
fn inline_too(folder: &std::path::Path, headers: &Headers, changes: &[Change], types: &tidy::Typing) -> Result<(), ToolError> {
    let by_name = by_name(changes);
    for ((p, old), (_, new)) in headers.files.iter().zip(headers.with(changes)) {
        let (was, is) = (items(old), items(&new));
        let bodies = |all: &[Item], t: &str| -> Vec<(Range<usize>, String)> {
            all.iter().filter(|i| i.kind == Kind::Definition).map(|i| (i.start..i.end, t[i.start..i.end].to_string())).collect()
        };
        let (was, is) = (bodies(&was, old), bodies(&is, &new));
        if was.len() != is.len() {
            continue;
        }
        let edit: plain::Edit = was
            .iter()
            .zip(&is)
            .filter_map(|((_, t), (at, _))| {
                let (text, uses) = rewritten(t, types, &by_name);
                (!uses.is_empty()).then(|| (at.clone(), text))
            })
            .collect();
        if !edit.is_empty() {
            super::write(&folder.join(p), plain::edited(&new, &edit).as_bytes())?;
        }
    }
    Ok(())
}

/// Each function's new text in its file.
pub fn write_all(all: &[&Rough], new: &BTreeMap<u64, String>) -> Result<(), ToolError> {
    let mut files: BTreeMap<&PathBuf, Vec<&Rough>> = BTreeMap::new();
    for r in all.iter().filter(|r| new.contains_key(&r.entry)) {
        files.entry(&r.source).or_default().push(r);
    }
    for (p, some) in files {
        let mut text = std::fs::read_to_string(p).map_err(|e| ToolError::io(p.display(), e))?;
        for r in some {
            if let Some(own) = tidy::commented(&text, &r.symbol) {
                text.replace_range(own, new[&r.entry].trim());
            }
        }
        super::write(p, text.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "struct Fire { int field_0; int field_4; void Burn(); };\nstruct Hose {\n    Fire field_0;\n    int field_8;\n    int Aim(int a1, int);\n};\nextern int g_hose;\n";

    fn headers() -> Headers {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("include")).unwrap();
        std::fs::write(dir.path().join("include/matched.h"), HEADER).unwrap();
        Headers::open(dir.path())
    }

    fn change(thing: Thing, was: &str, is: &str) -> Change {
        Change { thing, was: was.into(), is: is.into() }
    }

    #[test]
    fn casts_say_what_things_should_have_been() {
        let (h, types) = (headers(), tidy::Typing::new(&[HEADER]));
        let mut said = BTreeMap::new();
        votes(
            "int Hose::Aim(int a1, int a2)\n{\n    Fire* i3;\n    ((Fire*)this)->Burn();\n    *(float*)&this->field_8 = 1.0f;\n    ((Hose*)g_hose)->field_8 = (int)i3;\n    return ((Fire*)a1)->field_4 + ((Hose*)a2)->Aim((int)i3, 2);\n}\n",
            &types,
            &h,
            &mut said,
        );
        let has = |t: Thing, k: &str| assert!(said.get(&t).is_some_and(|w| w.contains_key(k)), "{t:?} {k}: {said:?}");
        has(Thing::Built("Hose".into()), "Fire");
        has(Thing::Member("Hose".into(), "field_8".into()), "float");
        has(Thing::Member("Hose".into(), "field_8".into()), "Fire*");
        has(Thing::Data("g_hose".into()), "Hose*");
        has(Thing::Takes("Aim".into(), 0), "Fire*");
        has(Thing::Takes("Aim".into(), 1), "Hose*");
    }

    #[test]
    fn what_a_type_has_where_nobody_named_anything_gets_a_member() {
        let header = "struct Fire { int field_0; int field_4; void Burn(); };\nstruct Hose { int field_0; char unknown_4[24]; int field_1c; };\nstruct Truck { char field_0; Hose field_4; };\n";
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("include")).unwrap();
        std::fs::write(dir.path().join("include/matched.h"), header).unwrap();
        let (h, types) = (Headers::open(dir.path()), tidy::Typing::new(&[header]));
        let mut said = BTreeMap::new();
        votes("void f(Truck* a1)\n{\n    ((Fire*)((int)a1 + 16))->Burn();\n}\n", &types, &h, &mut said);
        let thing = Thing::Holds("Hose".into(), 12);
        assert!(said.contains_key(&thing), "{said:?}");
        let new = h.with(&[change(thing, "", "Fire")]).remove(0).1;
        assert!(new.contains("int field_0; char unknown_4[8]; Fire field_c; char unknown_14[8]; int field_1c;"), "{new}");
        assert_eq!((h.size("Truck", 0), h.size("Hose", 0)), (Some((36, 4)), Some((32, 4))));
    }

    #[test]
    fn a_changed_thing_is_declared_so_and_used_as_before() {
        let (h, types) = (headers(), tidy::Typing::new(&[HEADER]));
        let changes = [
            change(Thing::Built("Hose".into()), "Fire", "Fire"),
            change(Thing::Member("Hose".into(), "field_8".into()), "int", "Hose*"),
            change(Thing::Data("g_hose".into()), "int", "Hose*"),
            change(Thing::Takes("Aim".into(), 0), "int", "Fire*"),
            change(Thing::Gives("Aim".into()), "int", "Hose*"),
        ];
        let new = &h.with(&changes)[0].1;
        for w in ["struct Hose : Fire {", "Hose* field_8;", "Hose* Aim(Fire* a1, int);", "extern Hose* g_hose;"] {
            assert!(new.contains(w), "{w}: {new}");
        }
        assert!(!new.contains("Fire field_0;"));
        let text = "int Hose::Aim(int a1, int a2)\n{\n    this->field_0.field_4 = a1;\n    this->field_8 = g_hose + 1;\n    this->field_8 += 2;\n    f(&this->field_0);\n    return ((Hose*)g_hose)->Aim(a2, 3);\n}\n";
        let (now, uses) = rewritten(text, &types, &by_name(&changes));
        assert_eq!(uses.len(), 5, "{uses:?}");
        for w in [
            "Hose* Hose::Aim(Fire* a1, int a2)",
            "this->field_4 = ((int)a1);",
            "this->field_8 = (Hose*)(((int)g_hose) + 1);",
            "(*(int*)&this->field_8) += 2;",
            "f(&(*(Fire*)this));",
            "return (Hose*)(((int)((Hose*)((int)g_hose))->Aim((Fire*)(a2), 3)));",
        ] {
            assert!(now.contains(w), "{w}: {now}");
        }
    }
}

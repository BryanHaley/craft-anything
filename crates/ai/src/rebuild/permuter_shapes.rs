//! The permuter's larger rewrites, for C and C++: the ones that change a function's shape rather
//! than one expression. They are what people changed by hand to match programs of the same kind
//! of compiler (LEGO Island's history, Visual C++ 4.2) and what Visual C++ 7 was seen to compile
//! otherwise: an early return against a wrapped body, `if` chains against `switch`, a field kept
//! in a local, fields copied one by one or as a structure. A value kept in a local across a call
//! isn't always the same program; the original's instructions say which it was.

use super::permuter::{Class, KEYWORDS, Kind, Rng, SCALARS, Tok, close_of, join, lex, locals, operand_back, operand_forward, precedence, said_of};
use std::collections::BTreeMap;

/// What names the C uses are declared as, where every declaration of a name agrees.
#[derive(Debug, Default)]
pub(super) struct Types {
    /// A structure's member, to its type.
    members: BTreeMap<String, String>,
    /// A function, to what it returns.
    returns: BTreeMap<String, String>,
    /// A structure's members, in order; empty for one with more than plain members.
    structs: BTreeMap<String, Vec<String>>,
}

/// Words before a declaration's type that aren't part of it.
const NOT_TYPE: &[&str] = &[
    "extern",
    "static",
    "inline",
    "__inline",
    "__forceinline",
    "virtual",
    "register",
    "volatile",
    "__cdecl",
    "__stdcall",
    "__fastcall",
    "__thiscall",
    "WINAPI",
    "CALLBACK",
    "STDMETHODCALLTYPE",
];

impl Types {
    /// Read from `declarations` (matched.h's text) and the answer's own.
    pub(super) fn of(declarations: &str, code: &str) -> Types {
        let mut t = Types::default();
        for text in [declarations, code] {
            let (toks, _) = lex(text);
            t.read(&toks, 0, toks.len());
        }
        t.members.retain(|_, v| !v.is_empty());
        t.returns.retain(|_, v| !v.is_empty() && v != "void");
        t
    }

    fn put(map: &mut BTreeMap<String, String>, name: &str, ty: String) {
        // Two that differ leave the name without a type.
        map.entry(name.to_string())
            .and_modify(|was| {
                if *was != ty {
                    was.clear()
                }
            })
            .or_insert(ty);
    }

    fn read(&mut self, toks: &[Tok], from: usize, to: usize) {
        let mut k = from;
        while k < to {
            let t = toks[k].text.as_str();
            if matches!(t, "struct" | "class" | "union")
                && let Some(open) = (k + 1..to).take_while(|&i| !matches!(toks[i].text.as_str(), ";" | "(" | "*" | ")")).find(|&i| toks[i].text == "{")
                && let Some(close) = close_of(toks, open)
            {
                let name = toks.get(k + 1).filter(|n| n.class == Class::Ident).map(|n| n.text.clone());
                let members = self.body(toks, open + 1, close);
                if let Some(name) = name {
                    self.structs.insert(name, members);
                }
                k = close + 1;
                continue;
            }
            // A function's prototype or head: `type name(`.
            if t == "("
                && k > from + 1
                && toks[k - 1].class == Class::Ident
                && !KEYWORDS.contains(&toks[k - 1].text.as_str())
                && let Some(ty) = type_before(toks, from, k - 1)
            {
                Self::put(&mut self.returns, &toks[k - 1].text, ty);
            }
            k = if matches!(t, "(" | "{") { close_of(toks, k).map_or(to, |c| c + 1) } else { k + 1 };
        }
    }

    /// The members between `from` and `to`; none given back when some aren't plain.
    fn body(&mut self, toks: &[Tok], from: usize, to: usize) -> Vec<String> {
        let mut names = Vec::new();
        let mut plain = true;
        let mut k = from;
        while k < to {
            if matches!(toks[k].text.as_str(), "public" | "private" | "protected") {
                k += 2;
                continue;
            }
            let mut end = k;
            while end < to && toks[end].text != ";" {
                end = if matches!(toks[end].text.as_str(), "{" | "(" | "[") { close_of(toks, end).unwrap_or(to) + 1 } else { end + 1 };
            }
            let span = &toks[k..end.min(to)];
            if span.iter().any(|t| matches!(t.text.as_str(), "(" | "{" | ":")) {
                plain &= span.iter().any(|t| t.text == "(");
            } else {
                // `type a, *b, c[4]`: each with its own stars.
                let first = (k..end).find(|&i| toks.get(i + 1).is_none_or(|n| matches!(n.text.as_str(), ";" | "," | "["))).unwrap_or(k);
                let base: Vec<&str> = toks[k..first].iter().map(|t| t.text.as_str()).filter(|t| !matches!(*t, "*" | "&") && !NOT_TYPE.contains(t)).collect();
                for i in first..end {
                    if toks[i].class == Class::Ident && toks.get(i + 1).is_some_and(|n| matches!(n.text.as_str(), ";" | "," | "[")) && i > k {
                        let stars = toks[k..i].iter().rev().take_while(|t| t.text == "*").count();
                        let array = toks[i + 1].text == "[";
                        plain &= !array;
                        let ty = if array || base.is_empty() {
                            String::new()
                        } else {
                            format!("{}{}", base.join(" "), " *".repeat(stars.min(1)) + &"*".repeat(stars.saturating_sub(1)))
                        };
                        Self::put(&mut self.members, &toks[i].text, ty);
                        names.push(toks[i].text.clone());
                    }
                }
            }
            k = end + 1;
        }
        if plain { names } else { Vec::new() }
    }
}

/// The type written before the name at `name`, back to where the declaration starts.
fn type_before(toks: &[Tok], from: usize, name: usize) -> Option<String> {
    let start = (from..name)
        .rev()
        .find(|&i| matches!(toks[i].text.as_str(), ";" | "}" | "{" | ")" | "," | "(") || toks[i].class == Class::Text)
        .map_or(from, |i| i + 1);
    let words: Vec<&str> = toks[start..name].iter().map(|t| t.text.as_str()).filter(|w| !NOT_TYPE.contains(w)).collect();
    let good = !words.is_empty()
        && toks[start..name]
            .iter()
            .all(|t| t.class == Class::Ident && !matches!(t.text.as_str(), "return" | "else" | "typedef" | "new" | "delete") || t.text == "*");
    good.then(|| words.join(" "))
}

/// The last token of the statement at `k`, blocks and what an `if` or loop controls included.
fn end_of(toks: &[Tok], k: usize, close: usize) -> Option<usize> {
    if k >= close {
        return None;
    }
    match toks[k].text.as_str() {
        "{" => close_of(toks, k),
        "if" => {
            let end = end_of(toks, close_of(toks, k + 1)? + 1, close)?;
            if toks.get(end + 1).is_some_and(|t| t.text == "else") { end_of(toks, end + 2, close) } else { Some(end) }
        }
        "for" | "while" | "switch" => end_of(toks, close_of(toks, k + 1)? + 1, close),
        "do" => {
            let end = end_of(toks, k + 1, close)?;
            (toks.get(end + 1)?.text == "while").then(|| close_of(toks, end + 2))?.map(|c| c + 1)
        }
        "try" => {
            let mut end = close_of(toks, k + 1)?;
            while toks.get(end + 1).is_some_and(|t| t.text == "catch") {
                end = close_of(toks, close_of(toks, end + 2)? + 1)?;
            }
            Some(end)
        }
        "case" | "default" => {
            let colon = (k..close).find(|&i| toks[i].text == ":")?;
            if toks.get(colon + 1).is_some_and(|t| matches!(t.text.as_str(), "case" | "default" | "}")) { Some(colon) } else { end_of(toks, colon + 1, close) }
        }
        _ => {
            let mut i = k;
            while i < close {
                match toks[i].text.as_str() {
                    ";" => return Some(i),
                    "(" | "[" | "{" => i = close_of(toks, i)?,
                    ")" | "]" | "}" => return None,
                    _ => {}
                }
                i += 1;
            }
            None
        }
    }
}

/// A block's statements, each its first and last token.
fn statements(toks: &[Tok], open: usize, close: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut k = open + 1;
    while let Some(end) = end_of(toks, k, close) {
        out.push((k, end));
        k = end + 1;
    }
    out
}

/// Every block of statements in the body, itself first.
fn blocks(toks: &[Tok], open: usize, close: usize) -> Vec<(usize, usize)> {
    (open..close)
        .filter(|&k| toks[k].text == "{" && (k == open || matches!(toks[k - 1].text.as_str(), ")" | "else" | "do" | ";" | "{" | "}" | ":" | "try")))
        .filter_map(|k| Some((k, close_of(toks, k)?)))
        .collect()
}

fn text(toks: &[Tok], from: usize, to: usize) -> String {
    join(&toks[from..=to], "").trim().to_string()
}

/// A statement's text as one inside braces: a block's without its own.
fn inside(toks: &[Tok], from: usize, to: usize) -> String {
    if toks[from].text == "{" { if to > from + 1 { text(toks, from + 1, to - 1) } else { String::new() } } else { text(toks, from, to) }
}

fn put(toks: &mut Vec<Tok>, from: usize, to: usize, with: &str) {
    let (mut new, _) = lex(with);
    if let Some(f) = new.first_mut() {
        f.before.clone_from(&toks[from].before);
    }
    toks.splice(from..=to, new);
}

/// Where the operators of `from..=to` that aren't inside brackets are.
fn top_level<'a>(toks: &'a [Tok], from: usize, to: usize) -> impl Iterator<Item = usize> + 'a {
    let mut depth = 0i32;
    (from..=to).filter(move |&i| {
        match toks[i].text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        depth == 0 && toks[i].class == Class::Punct
    })
}

/// The condition `from..=to` the other way round.
fn negated(toks: &[Tok], from: usize, to: usize) -> String {
    let ops: Vec<usize> = top_level(toks, from, to).filter(|&i| precedence(&toks[i].text).is_some_and(|p| p < 13) && i > from).collect();
    let whole = text(toks, from, to);
    match ops.as_slice() {
        [] => whole.strip_prefix('!').map_or_else(|| format!("!{whole}"), str::to_string),
        [one] if matches!(toks[*one].text.as_str(), "==" | "!=") => {
            let other = if toks[*one].text == "==" { "!=" } else { "==" };
            format!("{} {other} {}", text(toks, from, one - 1), text(toks, one + 1, to))
        }
        _ => format!("!({whole})"),
    }
}

/// An `if`: its condition's span, what it controls, and its `else`'s.
type If = ((usize, usize), (usize, usize), Option<(usize, usize)>);

fn if_at(toks: &[Tok], k: usize, close: usize) -> Option<If> {
    if toks[k].text != "if" {
        return None;
    }
    let c = close_of(toks, k + 1)?;
    let then = (c + 1, end_of(toks, c + 1, close)?);
    let other = if toks.get(then.1 + 1).is_some_and(|t| t.text == "else") { Some((then.1 + 2, end_of(toks, then.1 + 2, close)?)) } else { None };
    (c > k + 2).then_some(((k + 2, c - 1), then, other))
}

fn pick<T>(rng: &mut Rng, list: Vec<T>) -> Option<T> {
    let n = rng.below(list.len());
    list.into_iter().nth(n)
}

/// A place in memory read by name: `s->a.b`, its tokens, and its last member's name.
#[derive(Debug, Clone)]
struct Place {
    from: usize,
    to: usize,
    text: String,
    member: String,
}

/// Every place the body reads or writes, the ones on the way to a longer one included.
fn places(toks: &[Tok], open: usize, close: usize) -> Vec<Place> {
    let mut out = Vec::new();
    for k in open + 1..close {
        let t = &toks[k];
        if t.class != Class::Ident || (KEYWORDS.contains(&t.text.as_str()) && t.text != "this") || matches!(toks[k - 1].text.as_str(), "." | "->" | "::") {
            continue;
        }
        let mut at = k;
        while matches!(toks[at + 1].text.as_str(), "." | "->") && toks[at + 2].class == Class::Ident {
            at += 2;
            // A member function is no place.
            if toks[at + 1].text == "(" {
                break;
            }
            out.push(Place { from: k, to: at, text: said_of(toks, k, at).replace(' ', ""), member: toks[at].text.clone() });
        }
    }
    out
}

fn assigns(t: &str) -> bool {
    matches!(t, "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" | "++" | "--")
}

/// A name nothing in the code has.
fn fresh(toks: &[Tok], stem: &str) -> String {
    (1..).map(|n| if n == 1 { stem.to_string() } else { format!("{stem}{n}") }).find(|w| !toks.iter().any(|t| t.text == *w)).unwrap_or_default()
}

/// Make one rewrite of `kind` in the body `(open, close)` of `toks`: what it did, or None when it
/// found nothing to do.
pub(super) fn rewrite(toks: &mut Vec<Tok>, (open, close): (usize, usize), kind: Kind, types: &Types, rng: &mut Rng) -> Option<String> {
    match kind {
        Kind::Flow => {
            let n = rng.below(5);
            (0..5).find_map(|i| match (n + i) % 5 {
                0 => swap_branches(toks, open, close, rng),
                1 => return_against_wrap(toks, open, close, rng),
                2 => one_exit(toks, open),
                3 => switch_of_ifs(toks, open, close, rng),
                _ => default_first(toks, open, close, rng),
            })
        }
        Kind::KeptValue => {
            let n = rng.below(4);
            (0..4).find_map(|i| match (n + i) % 4 {
                0 | 1 => keep_place(toks, open, close, types, rng),
                2 => keep_call(toks, open, close, types, rng),
                _ => drop_kept(toks, open, close, rng),
            })
        }
        Kind::Assignment => {
            let n = rng.below(3);
            (0..3).find_map(|i| match (n + i) % 3 {
                0 => chain(toks, open, close, rng),
                1 => whole_structure(toks, open, close, rng),
                _ => copy_forms(toks, open, close, types, rng),
            })
        }
        Kind::Comparison => compare(toks, open, close, rng),
        Kind::Arithmetic => arithmetic(toks, open, close, rng),
        _ => None,
    }
}

/// `if (c) a else b` as `if (!c) b else a`.
fn swap_branches(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let all: Vec<(usize, If)> = (open + 1..close).filter_map(|k| Some((k, if_at(toks, k, close)?))).filter(|(_, i)| i.2.is_some()).collect();
    let (k, (c, then, other)) = pick(rng, all)?;
    let other = other?;
    let not = negated(toks, c.0, c.1);
    let said = format!("tested `{not}` and swapped the two branches");
    let new = format!("if ({not}) {{ {} }} else {{ {} }}", inside(toks, other.0, other.1), inside(toks, then.0, then.1));
    put(toks, k, other.1, &new);
    Some(said)
}

/// `if (c) return x; rest` as `if (!c) { rest } return x;`, and back.
fn return_against_wrap(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let list = statements(toks, open, close);
    let returns = |(from, to): (usize, usize)| {
        let from = if toks[from].text == "{" { from + 1 } else { from };
        (toks[from].text == "return" && end_of(toks, from, close).is_some_and(|e| e == to || e + 1 == to)).then(|| inside(toks, from, to))
    };
    let last = *list.last()?;
    let mut found: Vec<(usize, usize, String, String)> = Vec::new();
    for (n, &(k, end)) in list.iter().enumerate() {
        let Some((c, then, None)) = if_at(toks, k, close) else { continue };
        let not = negated(toks, c.0, c.1);
        if let Some(r) = returns(then).filter(|_| end != last.1) {
            // The rest falls off the end of a function that returns nothing, or ends in a return.
            let rest = text(toks, end + 1, last.1);
            let nothing = r.trim() == "return;" || r.trim() == "return ;";
            if nothing || returns(last).is_some() {
                let after = if nothing { String::new() } else { format!(" {}", r.trim_end_matches('}').trim()) };
                found.push((
                    k,
                    last.1,
                    format!("if ({not}) {{ {rest} }}{after}"),
                    format!("put what follows `{}` inside `if ({not})`", said_of(toks, k, then.0 - 1)),
                ));
            }
        }
        // The last `if` of the body, alone or with only a return after it.
        let after = list.get(n + 1).copied();
        let tail = after.and_then(returns);
        if (n + 1 == list.len() || (n + 2 == list.len() && tail.is_some())) && returns(then).is_none() {
            let leave = tail.clone().unwrap_or_else(|| "return;".to_string());
            let again = tail.map(|t| {
                if inside(toks, then.0, then.1).trim_end().ends_with(';') && toks[..then.1].iter().rev().take(12).any(|t| t.text == "return") {
                    String::new()
                } else {
                    format!(" {t}")
                }
            });
            let new = format!("if ({not}) {{ {leave} }} {}{}", inside(toks, then.0, then.1), again.unwrap_or_default());
            found.push((k, after.map_or(end, |a| a.1), new, format!("left early on `{not}`")));
        }
    }
    let (from, to, new, said) = pick(rng, found)?;
    put(toks, from, to, &new);
    Some(said)
}

/// Every `return x;` as a result set and one way out.
fn one_exit(toks: &mut Vec<Tok>, open: usize) -> Option<String> {
    let close = close_of(toks, open)?;
    let at: Vec<usize> = (open + 1..close).filter(|&k| toks[k].text == "return" && toks[k + 1].text != ";").collect();
    if at.len() < 2 {
        return None;
    }
    // The type before the function's name.
    let params = (0..open).rev().find(|&k| toks[k].text == ")").and_then(|c| super::permuter::open_of(toks, c))?;
    let mut name = params.checked_sub(1)?;
    while name >= 2 && toks[name - 1].text == "::" {
        name -= 2;
    }
    let ty = type_before(toks, 0, name)?;
    if ty == "void" {
        return None;
    }
    let (result, done) = (fresh(toks, "result"), fresh(toks, "done"));
    for &k in at.iter().rev() {
        let end = end_of(toks, k, close)?;
        let value = text(toks, k + 1, end - 1);
        // The last one is already at the end.
        let new = if end + 1 == close_of(toks, open)? { format!("{result} = {value};") } else { format!("{{ {result} = {value}; goto {done}; }}") };
        put(toks, k, end, &new);
    }
    let close = close_of(toks, open)?;
    put(toks, close, close, &format!("{done}: return {result}; }}"));
    let first = toks[open + 1].clone();
    let decl = format!("{ty} {result};");
    let (mut new, _) = lex(&decl);
    if let Some(f) = new.first_mut() {
        f.before.clone_from(&first.before);
    }
    toks.splice(open + 1..open + 1, new);
    Some("returned from one place, through a result variable".into())
}

/// `if (x == 1) a else if (x == 2) b` as a `switch`.
fn switch_of_ifs(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let constant = |t: &Tok| {
        t.class == Class::Number
            || (t.class == Class::Text && t.text.starts_with('\''))
            || (t.class == Class::Ident && t.text.len() > 1 && !t.text.chars().any(|c| c.is_ascii_lowercase()))
    };
    let case = |c: (usize, usize)| -> Option<(String, String)> {
        let eq = top_level(toks, c.0, c.1).find(|&i| toks[i].text == "==")?;
        let (value, on) = if eq + 1 == c.1 && constant(&toks[c.1]) {
            (c.1, (c.0, eq - 1))
        } else if eq == c.0 + 1 && constant(&toks[c.0]) {
            (c.0, (eq + 1, c.1))
        } else {
            return None;
        };
        let on = (on.0..=on.1).all(|i| !matches!(toks[i].text.as_str(), "(" | "&&" | "||" | "==")).then(|| text(toks, on.0, on.1))?;
        Some((on, toks[value].text.clone()))
    };
    let mut found = Vec::new();
    for k in open + 1..close {
        if toks[k].text != "if" || toks[k - 1].text == "else" {
            continue;
        }
        let (mut at, mut on, mut cases, mut end, mut other) = (k, None::<String>, Vec::new(), k, None);
        while let Some((c, then, rest)) = if_at(toks, at, close) {
            let Some((x, v)) = case(c).filter(|(x, _)| on.as_ref().is_none_or(|o| o == x)) else {
                if at != k {
                    other = Some((at, end_of(toks, at, close)?));
                }
                break;
            };
            on = Some(x);
            cases.push((v, then));
            end = then.1;
            match rest {
                Some(r) if toks[r.0].text == "if" => {
                    at = r.0;
                    end = r.1;
                }
                Some(r) => {
                    other = Some(r);
                    end = r.1;
                    break;
                }
                // `if (x == 1) return …; if (x == 2) …` is the same chain.
                None => {
                    let body = inside(toks, then.0, then.1);
                    let leaves = body.trim_end().ends_with(';') && body.contains("return");
                    if leaves && toks.get(then.1 + 1).is_some_and(|t| t.text == "if") {
                        at = then.1 + 1;
                        continue;
                    }
                    break;
                }
            }
        }
        let loops = (k..=end).any(|i| matches!(toks[i].text.as_str(), "break" | "continue"));
        if cases.len() >= 2 && !loops {
            found.push((k, end, on?, cases, other));
        }
    }
    let (k, end, on, cases, other) = pick(rng, found)?;
    let mut new = format!("switch ({on}) {{ ");
    for (v, body) in &cases {
        new.push_str(&format!("case {v}: {{ {} }} break; ", inside(toks, body.0, body.1)));
    }
    if let Some(o) = other {
        new.push_str(&format!("default: {{ {} }} break; ", inside(toks, o.0, o.1)));
    }
    new.push('}');
    let said = format!("wrote the {} tests of `{on}` as a switch", cases.len());
    put(toks, k, end, &new);
    Some(said)
}

/// `if (c) x = a; else x = b;` as `x = b; if (c) x = a;`, and back.
fn default_first(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let set = |(from, to): (usize, usize)| -> Option<(String, String)> {
        let (from, to) = if toks[from].text == "{" { (from + 1, to.checked_sub(1)?) } else { (from, to) };
        let eq = top_level(toks, from, to).find(|&i| assigns(&toks[i].text))?;
        (toks[eq].text == "=" && eq > from && end_of(toks, from, close) == Some(to)).then(|| (text(toks, from, eq - 1), text(toks, eq + 1, to - 1)))
    };
    let quiet = |value: &str| !value.contains('(') && !value.contains("++") && !value.contains("--");
    let mut found = Vec::new();
    for b in blocks(toks, open, close) {
        let list = statements(toks, b.0, b.1);
        for (n, &(k, end)) in list.iter().enumerate() {
            let Some((c, then, other)) = if_at(toks, k, close) else { continue };
            let cond = text(toks, c.0, c.1);
            let Some((x, a)) = set(then).filter(|(x, _)| !cond.contains(x.as_str())) else { continue };
            if let Some((_, v)) = other.and_then(set).filter(|(y, v)| *y == x && quiet(v)) {
                found.push((k, end, format!("{x} = {v}; if ({cond}) {{ {x} = {a}; }}"), format!("set `{x}` to `{v}` before testing `{cond}`")));
            }
            if other.is_none()
                && n > 0
                && let Some((_, v)) = set(list[n - 1]).filter(|(y, v)| *y == x && quiet(v) && !a.contains(x.as_str()))
            {
                found.push((
                    list[n - 1].0,
                    end,
                    format!("if ({cond}) {{ {x} = {a}; }} else {{ {x} = {v}; }}"),
                    format!("set `{x}` in both branches of `{cond}`"),
                ));
            }
        }
    }
    let (from, to, new, said) = pick(rng, found)?;
    put(toks, from, to, &new);
    Some(said)
}

/// A place read more than once kept in a local, or its address for a structure's.
fn keep_place(toks: &mut Vec<Tok>, open: usize, close: usize, types: &Types, rng: &mut Rng) -> Option<String> {
    let all = places(toks, open, close);
    let mut found = Vec::new();
    for b in blocks(toks, open, close) {
        let list = statements(toks, b.0, b.1);
        let mut done: Vec<&str> = Vec::new();
        for p in all.iter().filter(|p| p.from > b.0 && p.to < b.1) {
            if done.contains(&p.text.as_str()) {
                continue;
            }
            done.push(&p.text);
            let Some(ty) = types.members.get(&p.member) else { continue };
            let Some(first) = list.iter().position(|s| s.0 <= p.from && p.to <= s.1) else { continue };
            // Declarations stay where they are.
            if locals(toks, b.0, b.1).iter().any(|(s, _, _)| s.from == list[first].0) {
                continue;
            }
            let whole = types.structs.contains_key(ty.trim_start_matches("struct ").trim_start_matches("class "));
            let same: Vec<&Place> = all.iter().filter(|q| q.text == p.text && q.from >= list[first].0 && q.to < b.1).collect();
            let root = &toks[p.from].text;
            let written = |q: &Place| assigns(&toks[q.to + 1].text) || matches!(toks[q.from - 1].text.as_str(), "&" | "++" | "--");
            // The value holds until something writes it, or what it is reached through.
            let until = if whole {
                b.1
            } else {
                let by_place = same.iter().filter(|q| written(q)).map(|q| q.from).min();
                let by_root =
                    (list[first].0..b.1).find(|&i| toks[i].text == *root && assigns(&toks[i + 1].text) && !matches!(toks[i - 1].text.as_str(), "." | "->"));
                let at = by_place.into_iter().chain(by_root).min().unwrap_or(b.1);
                list.iter().find(|s| s.0 <= at && at <= s.1).map_or(b.1, |s| s.0)
            };
            let uses: Vec<(usize, usize)> = same.iter().filter(|q| q.to < until && (!whole || toks[q.to + 1].text == ".")).map(|q| (q.from, q.to)).collect();
            if uses.len() >= 2 {
                found.push((list[first].0, uses, p.text.clone(), ty.clone(), whole));
            }
        }
    }
    let (at, uses, place, ty, whole) = pick(rng, found)?;
    let name = fresh(toks, if whole { "part" } else { "kept" });
    for &(from, to) in uses.iter().rev() {
        if whole {
            put(toks, from, to + 1, &format!("{name}->"));
        } else {
            put(toks, from, to, &name);
        }
    }
    let decl = if whole { format!("{ty} *{name} = &{place};") } else { format!("{ty} {name} = {place};") };
    let (mut new, _) = lex(&decl);
    new[0].before.clone_from(&toks[at].before);
    toks.splice(at..at, new);
    Some(if whole { format!("kept the address of `{place}` in a local") } else { format!("kept `{place}` in a local for its {} uses", uses.len()) })
}

/// A call inside a statement kept in a local before it.
fn keep_call(toks: &mut Vec<Tok>, open: usize, close: usize, types: &Types, rng: &mut Rng) -> Option<String> {
    let mut found = Vec::new();
    for b in blocks(toks, open, close) {
        for (from, to) in statements(toks, b.0, b.1) {
            // What an `if` tests, or a whole simple statement; a loop's test runs again each time.
            let (a, z) = match toks[from].text.as_str() {
                "if" => (from + 2, close_of(toks, from + 1)? - 1),
                "for" | "while" | "do" | "switch" | "case" | "default" | "{" | "try" | "goto" | "break" | "continue" => continue,
                _ => (from, to - 1),
            };
            if (a..=z).any(|i| matches!(toks[i].text.as_str(), "&&" | "||" | "?")) {
                continue;
            }
            for k in a..z {
                if toks[k].class == Class::Ident
                    && toks[k + 1].text == "("
                    && let Some(ty) = types.returns.get(&toks[k].text)
                    && let Some(end) = close_of(toks, k + 1)
                    && !matches!(toks[k - 1].text.as_str(), "." | "->" | "::" | "~" | "new")
                    && !(k == a && end == z)
                    && !(toks[k - 1].text == "=" && end == z)
                {
                    found.push((from, k, end, ty.clone()));
                }
            }
        }
    }
    let (at, k, end, ty) = pick(rng, found)?;
    let call = text(toks, k, end);
    let name = fresh(toks, "got");
    put(toks, k, end, &name);
    let (mut new, _) = lex(&format!("{ty} {name} = {call};"));
    new[0].before.clone_from(&toks[at].before);
    toks.splice(at..at, new);
    Some(format!("kept what `{}` returns in a local", call.split('(').next().unwrap_or_default()))
}

/// A local that only holds a place, written out wherever it's used.
fn drop_kept(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let mut found = Vec::new();
    for (s, _, names) in locals(toks, open, close) {
        let [(name, _)] = names.as_slice() else { continue };
        let Some(eq) = (s.from..s.to).find(|&k| toks[k].text == "=") else { continue };
        let value = &toks[eq + 1..s.to];
        let address = value.first().is_some_and(|t| t.text == "&");
        let place = value.iter().skip(usize::from(address)).all(|t| t.class == Class::Ident || matches!(t.text.as_str(), "." | "->"));
        let uses: Vec<usize> =
            (s.to + 1..close).filter(|&k| toks[k].text == *name && toks[k].class == Class::Ident && !matches!(toks[k - 1].text.as_str(), "." | "->")).collect();
        let written = uses.iter().any(|&k| assigns(&toks[k + 1].text) || matches!(toks[k - 1].text.as_str(), "&" | "++" | "--"));
        if place && value.len() > 1 + usize::from(address) && !uses.is_empty() && !written {
            found.push((s.from, s.to, text(toks, eq + 1, s.to - 1), name.clone(), uses, address));
        }
    }
    let (from, to, value, name, uses, address) = pick(rng, found)?;
    for &k in uses.iter().rev() {
        // `p->x` with `p = &s->q` is `s->q.x`.
        if address && toks[k + 1].text == "->" {
            put(toks, k, k + 1, &format!("{}.", value.trim_start_matches('&').trim()));
        } else {
            put(toks, k, k, &value);
        }
    }
    let lead = toks[from].before.clone();
    toks.drain(from..=to);
    if let Some(t) = toks.get_mut(from) {
        t.before = lead;
    }
    Some(format!("used `{value}` in place of the local {name}"))
}

/// The assignments a block has one after another: each its span and its two sides.
type Set = ((usize, usize), String, String);

fn runs_of_sets(toks: &[Tok], open: usize, close: usize) -> Vec<Vec<Set>> {
    let mut out = Vec::new();
    for b in blocks(toks, open, close) {
        let mut run: Vec<Set> = Vec::new();
        for (from, to) in statements(toks, b.0, b.1) {
            let eq = top_level(toks, from, to).find(|&i| assigns(&toks[i].text)).filter(|&i| toks[i].text == "=" && i > from);
            let declares = eq.is_some_and(|e| {
                e > from + 1 && toks[from + 1].class == Class::Ident || toks[from].class == Class::Ident && SCALARS.contains(&toks[from].text.as_str())
            });
            match eq.filter(|_| !declares && !matches!(toks[from].text.as_str(), "if" | "for" | "while" | "do" | "switch" | "return")) {
                Some(e) => run.push(((from, to), text(toks, from, e - 1), text(toks, e + 1, to - 1))),
                None => out.push(std::mem::take(&mut run)),
            }
        }
        out.push(run);
    }
    out.retain(|r| !r.is_empty());
    out
}

/// `a = 0; b = 0;` as `a = b = 0;`, and back.
fn chain(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let mut found = Vec::new();
    for run in runs_of_sets(toks, open, close) {
        for (n, (span, to, value)) in run.iter().enumerate() {
            let same = run[n..].iter().take_while(|s| s.2 == *value).count();
            if same >= 2 && !value.contains('(') && !value.contains('=') && (n == 0 || run[n - 1].2 != *value) {
                let count = 2 + rng.below(same - 1);
                let left: Vec<&str> = run[n..n + count].iter().map(|s| s.1.as_str()).collect();
                found.push((
                    span.0,
                    run[n + count - 1].0.1,
                    format!("{} = {value};", left.join(" = ")),
                    format!("set {count} places to `{value}` in one chain"),
                ));
            }
            let parts: Vec<&str> = value.split(" = ").collect();
            if parts.len() >= 2 && !value.contains("==") {
                let last = parts[parts.len() - 1];
                let mut all: Vec<String> = parts[..parts.len() - 1].iter().rev().map(|p| format!("{p} = {last};")).collect();
                all.push(format!("{to} = {last};"));
                found.push((span.0, span.1, all.join(" "), format!("set {} places to `{last}` one at a time", all.len())));
            }
        }
    }
    let (from, to, new, said) = pick(rng, found)?;
    put(toks, from, to, &new);
    Some(said)
}

/// `a.x = b.x; a.y = b.y;` as `a = b;`.
fn whole_structure(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let split = |s: &str| -> Option<(String, String)> {
        let at = s.rfind(['.', '>'])?;
        let (head, member) = (&s[..=at], &s[at + 1..]);
        // `p->x` is a member of `*p`, `a.x` of `a`.
        let whole = head.strip_suffix("->").map(|h| format!("*{h}")).or_else(|| head.strip_suffix('.').map(str::to_string))?;
        (!member.contains(['[', '(', ' '])).then(|| (whole, member.to_string()))
    };
    let mut found = Vec::new();
    for run in runs_of_sets(toks, open, close) {
        let mut n = 0;
        while n < run.len() {
            let pair = |s: &Set| -> Option<(String, String)> {
                let ((a, m), (b, k)) = (split(&s.1)?, split(&s.2)?);
                (m == k).then_some((a, b))
            };
            let Some(p) = pair(&run[n]) else {
                n += 1;
                continue;
            };
            let count = run[n..].iter().take_while(|s| pair(s).as_ref() == Some(&p)).count();
            if count >= 2 {
                found.push((
                    run[n].0.0,
                    run[n + count - 1].0.1,
                    format!("{} = {};", p.0, p.1),
                    format!("copied `{}` to `{}` whole, not by its {count} fields", p.1, p.0),
                ));
            }
            n += count.max(1);
        }
    }
    let (from, to, new, said) = pick(rng, found)?;
    put(toks, from, to, &new);
    Some(said)
}

/// A structure's copy as `memcpy`, an assignment, or its fields one by one.
fn copy_forms(toks: &mut Vec<Tok>, open: usize, close: usize, types: &Types, rng: &mut Rng) -> Option<String> {
    let mut found = Vec::new();
    // `memcpy(&a, &b, sizeof(T));` as `a = b;`.
    for k in open + 1..close {
        if toks[k].text == "memcpy"
            && toks[k + 1].text == "("
            && matches!(toks[k - 1].text.as_str(), ";" | "{" | "}")
            && let Some(end) = close_of(toks, k + 1)
        {
            let commas: Vec<usize> = top_level(toks, k + 2, end - 1).filter(|&i| toks[i].text == ",").collect();
            if let [a, b] = commas.as_slice()
                && toks[b + 1].text == "sizeof"
            {
                let whole = |from: usize, to: usize| if toks[from].text == "&" { text(toks, from + 1, to) } else { format!("*{}", text(toks, from, to)) };
                let (to, from) = (whole(k + 2, a - 1), whole(a + 1, b - 1));
                found.push((k, end + 1, format!("{to} = {from};"), format!("copied `{to}` by assignment, not memcpy")));
            }
        }
    }
    for ((from, to), a, b) in runs_of_sets(toks, open, close).into_iter().flatten() {
        let member = |s: &str| s.rsplit(['.', '>']).next().map(str::to_string).filter(|m| m.len() < s.len());
        let ty = member(&a).or_else(|| member(&b)).and_then(|m| types.members.get(&m)).map(|t| t.trim_start_matches("struct ").to_string());
        let Some(fields) = ty.and_then(|t| types.structs.get(&t)).filter(|f| (2..=6).contains(&f.len())) else { continue };
        if b.contains('(') && !b.starts_with('*') {
            continue;
        }
        let of = |s: &str, f: &str| s.strip_prefix('*').map_or_else(|| format!("{s}.{f}"), |p| format!("{p}->{f}"));
        // What a call hands back is reached once.
        if !b.contains('(') {
            let each: Vec<String> = fields.iter().map(|f| format!("{} = {};", of(&a, f), of(&b, f))).collect();
            found.push((from, to, each.join(" "), format!("copied `{a}` field by field")));
        }
        let address = |s: &str| s.strip_prefix('*').map_or_else(|| format!("&{s}"), str::to_string);
        if toks.iter().any(|t| t.text == "memcpy" || t.before.contains("string.h")) {
            found.push((from, to, format!("memcpy({}, {}, sizeof({a}));", address(&a), address(&b)), format!("copied `{a}` with memcpy")));
        }
    }
    let (from, to, new, said) = pick(rng, found)?;
    put(toks, from, to, &new);
    Some(said)
}

/// The number a token is, when it's a plain whole one.
fn whole_number(t: &Tok) -> Option<i64> {
    if t.class != Class::Number {
        return None;
    }
    t.text.strip_prefix("0x").map_or_else(|| t.text.parse().ok(), |h| i64::from_str_radix(h, 16).ok())
}

/// `x >= 5` as `x > 4`, `i < n` as `i != n` in a loop's test, and the like.
fn compare(toks: &mut [Tok], open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    let mut found = Vec::new();
    for k in open + 2..close - 1 {
        let op = toks[k].text.as_str();
        if toks[k].class == Class::Punct
            && matches!(op, "<" | ">" | "<=" | ">=")
            && let Some(n) = whole_number(&toks[k + 1])
            && !matches!(toks[k + 2].text.as_str(), "." | "*" | "/" | "+" | "-")
        {
            let (now, by) = match op {
                ">=" => (">", -1),
                ">" => (">=", 1),
                "<=" => ("<", 1),
                _ => ("<=", -1),
            };
            found.push((k, now, Some(n + by)));
        }
        // A loop's middle part.
        if matches!(op, "<" | "!=")
            && let Some(o) = (open..k).rev().take(40).find(|&i| toks[i].text == "for")
            && let Some(c) = close_of(toks, o + 1)
            && k < c
            && toks[o..k].iter().filter(|t| t.text == ";").count() == 1
        {
            found.push((k, if op == "<" { "!=" } else { "<" }, None));
        }
    }
    let (k, now, n) = pick(rng, found)?;
    let was = said_of(toks, k - 1, k + 1);
    toks[k].text = now.into();
    if let Some(n) = n {
        toks[k + 1].text = n.to_string();
    }
    Some(format!("wrote `{was}` as `{}`", said_of(toks, k - 1, k + 1)))
}

/// A division by a power of two as a shift, a remainder as a mask, a constant as float or double,
/// and two terms of a sum in the other order.
fn arithmetic(toks: &mut Vec<Tok>, open: usize, close: usize, rng: &mut Rng) -> Option<String> {
    enum To {
        Op(&'static str, i64),
        Text(String),
        Terms(usize, usize),
    }
    let mut found = Vec::new();
    for k in open + 2..close - 1 {
        let t = &toks[k];
        if t.class == Class::Number && t.text.contains('.') && !t.text.starts_with("0x") {
            found.push((k, To::Text(t.text.strip_suffix(['f', 'F']).map_or_else(|| format!("{}f", t.text), str::to_string))));
        }
        if t.class != Class::Punct {
            continue;
        }
        let bits = |n: i64| (n > 1 && n & (n - 1) == 0).then(|| i64::from(n.trailing_zeros()));
        match (t.text.as_str(), whole_number(&toks[k + 1])) {
            ("/", Some(n)) => found.extend(bits(n).map(|b| (k, To::Op(">>", b)))),
            (">>", Some(b)) if (1..31).contains(&b) => found.push((k, To::Op("/", 1 << b))),
            ("%", Some(n)) => found.extend(bits(n).map(|_| (k, To::Op("&", n - 1)))),
            ("&", Some(m)) if m > 0 && bits(m + 1).is_some() && operand_back(toks, k - 1).is_some() => found.push((k, To::Op("%", m + 1))),
            ("+" | "-", _) => {
                // `a + b - c` as `a - c + b`.
                let first = operand_back(toks, k - 1).filter(|&a| !precedence(&toks[a - 1].text).is_some_and(|p| p >= 12));
                if first.is_some()
                    && let Some(b) = product(toks, k + 1)
                    && toks.get(b + 1).is_some_and(|t| matches!(t.text.as_str(), "+" | "-"))
                    && let Some(c) = product(toks, b + 2)
                {
                    found.push((k, To::Terms(b, c)));
                }
            }
            _ => {}
        }
    }
    let (k, to) = pick(rng, found)?;
    Some(match to {
        To::Op(op, n) => {
            let was = said_of(toks, k, k + 1);
            // The new operator binds otherwise than the old, so the two go in brackets.
            let a = operand_back(toks, k - 1)?;
            let left = text(toks, a, k - 1);
            put(toks, a, k + 1, &format!("({left} {op} {n})"));
            format!("wrote `{left} {was}` as `{left} {op} {n}`")
        }
        To::Text(now) => {
            let said = format!("wrote the constant {} as {now}", toks[k].text);
            toks[k].text = now;
            said
        }
        To::Terms(b, c) => {
            let said = format!("added `{}` before `{}`", said_of(toks, b + 1, c), said_of(toks, k, b));
            let new = format!("{} {}", text(toks, b + 1, c), text(toks, k, b));
            put(toks, k, c, &new);
            said
        }
    })
}

/// The product starting at `from`: its last token.
fn product(toks: &[Tok], from: usize) -> Option<usize> {
    let mut end = operand_forward(toks, from)?;
    while toks.get(end + 1).is_some_and(|t| matches!(t.text.as_str(), "*" | "/")) {
        end = operand_forward(toks, end + 2)?;
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rebuild::permuter::rewrite as one;

    const HEAD: &str = "struct V { float x, y, z; };\nstruct N { struct N *next; int key; };\nstruct S { int a, b; struct V p; struct V q; struct N *list; int arr[4]; };\nint __cdecl g(int);\nvoid done(void);\ntypedef int (*Handler)(int);\n";

    /// Every rewrite of `kind` found of a function with this body, its spaces evened out.
    fn all(ty: &str, body: &str, kind: Kind) -> Vec<String> {
        let code = format!("{HEAD}{ty} F(struct S *s, int n)\n{{\n{body}\n}}\n");
        let types = Types::of(HEAD, &code);
        let mut rng = Rng::new(5);
        let mut out: Vec<String> = (0..400)
            .filter_map(|_| one(&code, &["F".to_string()], kind, &types, &mut rng))
            .map(|(said, c)| {
                assert!(c.starts_with(HEAD) && !said.is_empty(), "{said}: {c}");
                let (toks, _) = lex(&c[c.find(" F(").unwrap()..]);
                let open = toks.iter().position(|t| t.text == "{").unwrap();
                assert_eq!(close_of(&toks, open), Some(toks.len() - 1), "{said}: {c}");
                said_of(&toks, open + 1, toks.len() - 2)
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    fn has(found: &[String], want: &str) -> bool {
        let (toks, _) = lex(want);
        let want = said_of(&toks, 0, toks.len() - 1);
        found.iter().any(|f| f.contains(&want))
    }

    #[test]
    fn the_same_choices_are_written_in_other_shapes() {
        let f = all("void", "if (s->a == 0) g(1); else done();\ng(2);", Kind::Flow);
        assert!(has(&f, "if (s->a != 0) { done(); } else { g(1); } g(2);"), "{f:#?}");
        let f = all("void", "if (!s->a) return;\ng(1);\ng(2);", Kind::Flow);
        assert!(has(&f, "if (s->a) { g(1); g(2); }"), "{f:#?}");
        let f = all("void", "g(1);\nif (s->a && n) { g(1); g(2); }", Kind::Flow);
        assert!(has(&f, "g(1); if (!(s->a && n)) { return; } g(1); g(2);"), "{f:#?}");
        let f = all("int", "if (g(1)) return -1;\ndone();\nreturn 0;", Kind::Flow);
        assert!(has(&f, "if (!g(1)) { done(); return 0; } return -1;"), "{f:#?}");
        assert!(has(&f, "int result; if (g(1)) { result = -1; goto done2; } done(); result = 0; done2: return result;"), "{f:#?}");
        let f = all("void", "if (n == 1) g(1); else if (n == 2) g(5); else done();", Kind::Flow);
        assert!(has(&f, "switch (n) { case 1: { g(1); } break; case 2: { g(5); } break; default: { done(); } break; }"), "{f:#?}");
        let f = all("void", "int r;\nif (s->a) r = 1; else r = 5;\ng(r);", Kind::Flow);
        assert!(has(&f, "r = 5; if (s->a) { r = 1; } g(r);"), "{f:#?}");
        // A default the test reads, or one that calls, stays where it is.
        assert!(!has(&all("void", "if (n) n = 1; else n = 5;", Kind::Flow), "n = 5; if (n)"));
    }

    #[test]
    fn a_place_is_kept_only_until_it_is_written() {
        let f = all("void", "g(s->list->key);\ndone();\ng(s->list->key + 1);", Kind::KeptValue);
        assert!(has(&f, "struct N *kept = s->list; g(kept->key); done(); g(kept->key + 1);"), "{f:#?}");
        assert!(has(&f, "int kept = s->list->key; g(kept); done(); g(kept + 1);"), "{f:#?}");
        let f = all("void", "g(s->a);\ng(s->a);\ns->a = 2;\ng(s->a);", Kind::KeptValue);
        assert!(has(&f, "int kept = s->a; g(kept); g(kept); s->a = 2; g(s->a);"), "{f:#?}");
        let f = all("void", "s->p.x = 1;\ns->p.y = 2;", Kind::KeptValue);
        assert!(has(&f, "struct V *part = &s->p; part->x = 1; part->y = 2;"), "{f:#?}");
        let f = all("void", "if (g(n) > 3) done();", Kind::KeptValue);
        assert!(has(&f, "int got = g(n); if (got > 3) done();"), "{f:#?}");
        // What may not run isn't run first.
        assert!(!has(&all("void", "if (n && g(n) > 3) done();", Kind::KeptValue), "int got"));
        let f = all("void", "struct N *l = s->list;\ng(l->key);\ng(l->key);", Kind::KeptValue);
        assert!(has(&f, "g(s->list->key); g(s->list->key);"), "{f:#?}");
    }

    #[test]
    fn copies_and_assignments_take_their_other_forms() {
        let f = all("void", "s->a = 0;\ns->b = 0;", Kind::Assignment);
        assert!(has(&f, "s->a = s->b = 0;"), "{f:#?}");
        assert!(has(&all("void", "s->a = s->b = 0;", Kind::Assignment), "s->b = 0; s->a = 0;"));
        let f = all("void", "s->p.x = s->q.x;\ns->p.y = s->q.y;\ns->p.z = s->q.z;", Kind::Assignment);
        assert!(has(&f, "s->p = s->q;"), "{f:#?}");
        let f = all("void", "s->p = s->q;", Kind::Assignment);
        assert!(has(&f, "s->p.x = s->q.x; s->p.y = s->q.y; s->p.z = s->q.z;"), "{f:#?}");
        let f = all("void", "memcpy(&s->p, &s->q, sizeof(struct V));", Kind::Assignment);
        assert!(has(&f, "s->p = s->q;"), "{f:#?}");
    }

    #[test]
    fn numbers_and_tests_are_written_other_ways() {
        let f = all("void", "if (s->a >= 5) done();\nfor (n = 0; n < s->b; n++) done();", Kind::Comparison);
        assert!(has(&f, "s->a > 4") && has(&f, "n != s->b"), "{f:#?}");
        let f = all("int", "return s->a / 8 + n % 4 - s->b;", Kind::Arithmetic);
        assert!(has(&f, "(s->a >> 3)") && has(&f, "(n & 3)"), "{f:#?}");
        let f = all("int", "return n + s->a * 3 - s->b;", Kind::Arithmetic);
        assert!(has(&f, "return n - s->b + s->a * 3;"), "{f:#?}");
        assert!(has(&all("void", "if (s->p.x < 0.2) done();", Kind::Arithmetic), "0.2f"));
    }
}

//! Saying what recovered source does more plainly, with no model: casts that change nothing, memory
//! reached through a number where the type has a member there, and variables of another type than
//! they're used as. Each change is tried by itself, and stays when the compiler makes the very same
//! of the function with it; so nothing here has to know when one is right.

use super::light::{Light, Now};
use super::reads::{self, Reads};
use super::stages::Rough;
use super::{lookup, tidy};
use craft_anything_evidence::ToolError;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Times a function is gone over: one change makes another possible.
const ROUNDS: usize = 8;
/// Texts compiled at once, which keeps what's held of them small.
const AT_ONCE: usize = 3000;

/// A change to a text: what's put in place of what.
pub type Edit = Vec<(Range<usize>, String)>;

/// One of a function's edits, by its place among them.
type Numbered = (usize, Edit);

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The word that ends at `end`, and where it starts.
fn word_before(t: &str, end: usize) -> (usize, &str) {
    let from = t[..end].rfind(|c: char| !is_word(c)).map_or(0, |i| i + 1);
    (from, &t[from..end])
}

/// Where the bracket opened at `at` closes.
pub(super) fn closes(t: &str, at: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in t[at..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + i);
                }
            }
            ';' | '{' | '}' => return None,
            _ => {}
        }
    }
    None
}

/// Where the value that starts at `at` ends: a name or a bracket, and what's reached from it.
pub fn value_ends(t: &str, at: usize) -> Option<usize> {
    let mut i = at + t[at..].len() - t[at..].trim_start().len();
    let first = t[i..].chars().next()?;
    if first == '(' {
        i = closes(t, i)? + 1;
    } else if is_word(first) {
        i += t[i..].find(|c: char| !is_word(c)).unwrap_or(t.len() - i);
    } else {
        return None;
    }
    loop {
        let rest = &t[i..];
        if rest.starts_with(['(', '[']) {
            i = closes(t, i)? + 1;
        } else if let Some(r) = rest.strip_prefix("->").or_else(|| rest.strip_prefix('.')) {
            let n = r.find(|c: char| !is_word(c)).unwrap_or(r.len());
            if n == 0 {
                return Some(i);
            }
            i += rest.len() - r.len() + n;
        } else {
            return Some(i);
        }
    }
}

/// `text` with `edit` made.
pub fn edited(text: &str, edit: &Edit) -> String {
    let mut parts: Vec<&(Range<usize>, String)> = edit.iter().collect();
    parts.sort_by_key(|p| (p.0.start, p.0.end));
    let (mut out, mut pos) = (String::with_capacity(text.len()), 0);
    for (at, new) in parts {
        if at.start < pos {
            continue;
        }
        out.push_str(&text[pos..at.start]);
        // Two words don't become one.
        if out.ends_with(is_word) && new.starts_with(is_word) {
            out.push(' ');
        }
        out.push_str(new);
        pos = at.end;
        if out.ends_with(is_word) && text[pos..].starts_with(is_word) {
            out.push(' ');
        }
    }
    out.push_str(&text[pos..]);
    out
}

/// A number as source has it: `44` or `0x2c`.
pub(super) fn number_of(s: &str) -> Option<u32> {
    let s = s.trim();
    s.strip_prefix("0x").map_or_else(|| s.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
}

/// The changes worth trying in one function's `text`, those that take the most away first.
pub fn edits(text: &str, types: &tidy::Typing) -> Vec<Edit> {
    let t = &tidy::quiet(text);
    let typed = types.of(t);
    let casts = reads::casts(t);
    let mut out: Vec<Edit> = Vec::new();
    // A member of what `at` ends, at a distance.
    let members = |end: usize, by: u32| -> Vec<(String, Option<String>)> { typed.type_at(end).map(|of| types.at(&of, by)).unwrap_or_default() };
    let star = |from: usize| -> Option<usize> {
        let before = t[..from].trim_end();
        let s = before.strip_suffix('*')?;
        // `a * (int)b` multiplies.
        let value = s.trim_end().ends_with(|c: char| is_word(c) || c == ')' || c == ']') && !s.trim_end().ends_with("return");
        (!value).then_some(s.len())
    };
    for (from, to) in &casts {
        let (from, to) = (*from, *to);
        let inside = t[from + 1..to - 1].trim();
        let pointer = inside.ends_with('*');
        let after = to + t[to..].len() - t[to..].trim_start().len();
        let reached = star(from).filter(|_| pointer);
        // `*(T *)&x` is x.
        if let Some(s) = reached
            && t[after..].starts_with('&')
        {
            out.push(vec![(s..after + 1, String::new())]);
        }
        // `(T *)((int)x + 44)` is `&x->field_2c`, `*` of it the member itself, and so is `((int *)x)[11]`.
        if pointer
            && t[after..].starts_with('(')
            && let Some(end) = closes(t, after)
        {
            let sum = &t[after + 1..end];
            if let Some((base, by)) = sum.rsplit_once('+').and_then(|(b, n)| Some((b.trim_end(), number_of(n)?))) {
                let mut at = after + 1;
                let mut depth_ok = true;
                // Through any casts of the base.
                while let Some(c) = casts.iter().find(|c| c.0 == at + t[at..].len() - t[at..].trim_start().len()) {
                    at = c.1;
                }
                let stop = after + 1 + base.len();
                let address = t[at..].trim_start().starts_with('&');
                let from_value = at + t[at..].len() - t[at..].trim_start().len() + usize::from(address);
                depth_ok &= value_ends(t, from_value) == Some(stop);
                let found = if depth_ok { members(stop, by) } else { Vec::new() };
                for (m, _) in found {
                    let value = &text[from_value..stop];
                    let through = format!("{value}{}{m}", if address { "." } else { "->" });
                    if let Some(s) = reached {
                        out.push(vec![(s..end + 1, through.clone())]);
                    }
                    out.push(vec![(from..end + 1, format!("&{through}"))]);
                    out.push(vec![(after..end + 1, format!("&{through}"))]);
                }
            }
        }
        if pointer
            && t[..from].ends_with('(')
            && t[after..].starts_with(is_word)
            && let Some(end) = value_ends(t, after).filter(|e| t[*e..].starts_with(")["))
            && let Some(close) = closes(t, end + 1)
            && let Some(n) = number_of(&t[end + 2..close])
        {
            let size = match inside.trim_end_matches(['*', ' ']) {
                _ if inside.matches('*').count() > 1 => 4,
                "char" | "unsigned char" | "bool" => 1,
                "short" | "unsigned short" => 2,
                "double" => 8,
                _ => 4,
            };
            for (m, _) in members(end, n * size) {
                out.push(vec![(from - 1..close + 1, format!("{}->{m}", &text[after..end]))]);
            }
        }
        // `(T *)x` is `&x->field_0` when that's a T, and `(T *)&x` is `&x.field_0`.
        if pointer {
            let address = t[after..].starts_with('&');
            let start = after + usize::from(address);
            let to_type = inside.trim_end_matches('*').trim();
            if let Some(end) = value_ends(t, start) {
                for (m, _) in members(end, 0).into_iter().filter(|m| m.1.as_deref() == Some(to_type)) {
                    out.push(vec![(from..end, format!("&{}{}{m}", &text[start..end], if address { "." } else { "->" }))]);
                }
            }
        }
        out.push(vec![(from..to, String::new())]);
        // `(T)(x)` leaves brackets.
        if t[after..].starts_with('(')
            && let Some(end) = closes(t, after)
            && value_ends(t, after) == Some(end + 1)
        {
            out.push(vec![(from..after + 1, String::new()), (end..end + 1, String::new())]);
        }
        // `((T *)x)->m` as `x->m`.
        if t[..from].ends_with('(')
            && let Some(end) = value_ends(t, after).filter(|e| t[*e..].starts_with(')'))
        {
            let open = from - 1;
            if !t[..open].ends_with(is_word) {
                out.push(vec![(open..to, String::new()), (end..end + 1, String::new())]);
            }
            // `((T *)&x)->m` as `x.m`.
        } else if t[..from].ends_with('(')
            && t[after..].starts_with('&')
            && let Some(end) = value_ends(t, after + 1).filter(|e| t[*e..].starts_with(")->"))
            && !t[..from - 1].ends_with(is_word)
        {
            out.push(vec![(from - 1..after + 1, String::new()), (end..end + 3, ".".to_string())]);
        }
    }
    variables(t, &casts, &mut out);
    brackets(t, &casts, &mut out);
    out
}

/// A variable declared as what it's used as.
fn variables(t: &str, casts: &[(usize, usize)], out: &mut Vec<Edit>) {
    let Some(open) = t.find('{') else { return };
    let mut at = open + 1;
    for line in t[open + 1..].split_inclusive('\n') {
        let start = at;
        at += line.len();
        let said = line.trim();
        let Some(decl) = said.strip_suffix(';').filter(|d| !d.contains(['=', '(', '[', ','])) else { continue };
        let name = decl.rsplit(|c: char| !is_word(c)).next().unwrap_or_default();
        let old = decl[..decl.len() - name.len()].trim();
        if name.is_empty() || old.is_empty() || matches!(old, "return" | "goto" | "else") {
            continue;
        }
        let from = start + (line.len() - line.trim_start().len());
        // What it's cast to, and what's cast to be put in it.
        let mut used: BTreeMap<String, usize> = BTreeMap::new();
        let mut on = Vec::new();
        let mut put = Vec::new();
        for (a, b) in casts.iter().filter(|c| c.0 > at) {
            let kind = t[a + 1..b - 1].trim().to_string();
            let after = b + t[*b..].len() - t[*b..].trim_start().len();
            let word = &t[after..after + t[after..].find(|c: char| !is_word(c)).unwrap_or(0)];
            if word == name {
                *used.entry(kind.clone()).or_default() += 1;
                on.push((*a..*b, kind));
            } else {
                let before = t[..*a].trim_end();
                let assigned = before.strip_suffix('=').filter(|b| !b.ends_with(['=', '!', '<', '>'])).map(str::trim_end);
                if assigned.is_some_and(|b| word_before(b, b.len()).1 == name && !b[..b.len() - name.len()].ends_with(['.', '>'])) {
                    put.push((*a..*b, kind));
                }
            }
        }
        let mut most: Vec<(String, usize)> = used.into_iter().filter(|u| u.0 != old).collect();
        most.sort_by_key(|u| std::cmp::Reverse(u.1));
        for (kind, _) in most.into_iter().take(2) {
            let same = |k: &str| k.replace(' ', "") == kind.replace(' ', "");
            let mut edit: Edit = vec![(from..from + decl.len(), format!("{kind} {name}"))];
            edit.extend(on.iter().filter(|o| same(&o.1)).map(|o| (o.0.clone(), String::new())));
            // What was made into what it was is made into what it is, or needn't be.
            let kept: Edit = edit.iter().cloned().chain(put.iter().map(|p| (p.0.clone(), format!("({kind})")))).collect();
            if !put.is_empty() {
                edit.extend(put.iter().map(|p| (p.0.clone(), String::new())));
                out.push(edit);
            }
            out.push(kept);
        }
        // What's put in it is something else already.
        if !put.is_empty() {
            out.push(put.iter().map(|p| (p.0.clone(), String::new())).collect());
        }
    }
}

/// Brackets and addresses that say nothing.
fn brackets(t: &str, casts: &[(usize, usize)], out: &mut Vec<Edit>) {
    for (i, c) in t.char_indices() {
        let rest = &t[i..];
        if c == '(' && !t[..i].ends_with(|c: char| is_word(c) || c == ')' || c == ']') {
            let Some(end) = closes(t, i) else { continue };
            let inner = &t[i + 1..end];
            let cast = casts.iter().any(|c| c.0 == i);
            if inner.starts_with('(') && closes(t, i + 1) == Some(end - 1) || inner.chars().all(is_word) && !inner.is_empty() && !cast {
                out.push(vec![(i..i + 1, String::new()), (end..end + 1, String::new())]);
            }
            if let Some(v) = inner.strip_prefix('&').filter(|v| !v.is_empty())
                && value_ends(t, i + 2) == Some(i + 2 + v.len())
                && t[end + 1..].starts_with("->")
            {
                out.push(vec![(i..i + 2, String::new()), (end..end + 3, ".".to_string())]);
            }
            if inner.starts_with('&') && t[end + 1..].starts_with("[0]") {
                out.push(vec![(i..i + 2, String::new()), (end..end + 4, String::new())]);
            }
        }
        // `&(*x)` is x.
        if rest.starts_with("&(*")
            && let Some(end) = closes(t, i + 1)
        {
            out.push(vec![(i..i + 3, String::new()), (end..end + 1, String::new())]);
        }
        // `(*x).m` is `x->m`.
        if rest.starts_with("(*")
            && !t[..i].ends_with(|c: char| is_word(c) || c == ')' || c == ']')
            && let Some(end) = closes(t, i)
            && t[end + 1..].starts_with('.')
        {
            out.push(vec![(i..i + 2, String::new()), (end..end + 2, "->".to_string())]);
        }
        if rest.starts_with("&*") || rest.starts_with("*&") && !t[..i].trim_end().ends_with(|c: char| is_word(c) || c == ')') {
            out.push(vec![(i..i + 2, String::new())]);
        }
    }
}

/// One function being gone over.
struct Going {
    at: usize,
    text: String,
    print: String,
    reads: Reads,
    /// Lines of its file before it.
    above: usize,
}

/// Each function of `all` said more plainly: those whose text changed, with what it is now. The
/// compiler makes the same of each as before.
pub fn plainer(l: &Light, now: &Now, all: &[Rough], types: &tidy::Typing, stop: &dyn Fn() -> bool) -> Result<BTreeMap<u64, String>, ToolError> {
    let language = |r: &Rough| lookup::language_of(&r.source.to_string_lossy(), true).filter(|l| l.taken_apart);
    let mine: Vec<&Rough> = all.iter().filter(|r| language(r).is_some()).collect();
    let first: Vec<(u64, String)> = mine.iter().map(|r| (r.entry, r.text.clone())).collect();
    let count = |r: &Rough, t: &str| language(r).map(|l| reads::of(t, l)).unwrap_or_default();
    let mut open: Vec<Going> = l
        .grade_these(now, &first)?
        .into_iter()
        .enumerate()
        .filter_map(|(at, g)| {
            Some(Going { at, text: mine[at].text.clone(), print: g.ok()?.print, reads: count(mine[at], &mine[at].text), above: mine[at].lines_before() })
        })
        .collect();
    let mut out: BTreeMap<u64, String> = BTreeMap::new();
    for _ in 0..ROUNDS {
        if open.is_empty() || stop() {
            break;
        }
        // All that don't touch each other at once, then the halves of what doesn't go.
        let found = |(k, g): (usize, &Going)| {
            let mut groups: Vec<(usize, Vec<Numbered>)> = Vec::new();
            let better = |e: &Edit| {
                let new = edited(&g.text, e);
                let cost = count(mine[g.at], &new).cost();
                cost < g.reads.cost() || cost == g.reads.cost() && new.len() < g.text.len()
            };
            let mut left: Vec<Numbered> = edits(&g.text, types).into_iter().filter(better).enumerate().collect();
            while !left.is_empty() {
                let (some, rest) = apart(left);
                groups.push((k, some));
                left = rest;
            }
            groups
        };
        let mut groups: Vec<(usize, Vec<Numbered>)> = super::light::deep(|| open.par_iter().enumerate().flat_map_iter(found).collect());
        let mut fine: Vec<Vec<Numbered>> = open.iter().map(|_| Vec::new()).collect();
        while !groups.is_empty() && !stop() {
            let mut next = Vec::new();
            for some in groups.chunks(AT_ONCE) {
                if stop() {
                    break;
                }
                let texts: Vec<(u64, String)> = some.iter().map(|(k, e)| (mine[open[*k].at].entry, with(&open[*k].text, e))).collect();
                for (g, (k, e)) in l.grade_these(now, &texts)?.into_iter().zip(some) {
                    if g.as_ref().is_ok_and(|g| g.print == open[*k].print) {
                        fine[*k].extend(e.iter().cloned());
                        continue;
                    }
                    if e.len() == 1 {
                        continue;
                    }
                    // Where the compiler says which lines it can't take, those are apart from the rest.
                    let why = g.err().unwrap_or_default();
                    let lines: BTreeSet<usize> = why.lines().filter_map(|l| l.strip_prefix("line ")?.split(':').next()?.parse().ok()).collect();
                    let line = |e: &Edit| e.iter().map(|p| open[*k].text[..p.0.start].matches('\n').count() + 1 + open[*k].above).collect::<Vec<_>>();
                    let (at, rest): (Vec<_>, Vec<_>) = e.iter().cloned().partition(|e| line(&e.1).iter().any(|l| lines.contains(l)));
                    let (a, b) = if at.is_empty() || rest.is_empty() { (e[..e.len() / 2].to_vec(), e[e.len() / 2..].to_vec()) } else { (at, rest) };
                    next.extend([(*k, a), (*k, b)]);
                }
                l.forget_tries();
            }
            groups = next;
        }
        // Then as many of them together as go together: all, or half by half.
        let first = |mut e: Vec<Numbered>| {
            e.sort_by_key(|e| e.0);
            apart(e).0
        };
        let mut left: Vec<(usize, Vec<Numbered>)> = fine.into_iter().enumerate().filter(|f| !f.1.is_empty()).map(|(k, e)| (k, first(e))).collect();
        let mut changed: BTreeMap<usize, String> = BTreeMap::new();
        while !left.is_empty() && !stop() {
            let texts: Vec<(u64, String)> = left.iter().map(|(k, e)| (mine[open[*k].at].entry, with(&open[*k].text, e))).collect();
            let mut next = Vec::new();
            for (((k, e), g), (_, text)) in left.into_iter().zip(l.grade_these(now, &texts)?).zip(texts) {
                if g.is_ok_and(|g| g.print == open[k].print) {
                    changed.insert(k, text);
                } else if e.len() > 1 {
                    // The first half that goes; what's left of the others is found the next time round.
                    next.push((k, e[..e.len() / 2].to_vec()));
                }
            }
            left = next;
            l.forget_tries();
        }
        let mut going = Vec::new();
        for (k, mut g) in open.into_iter().enumerate() {
            let Some(text) = changed.remove(&k) else { continue };
            g.reads = count(mine[g.at], &text);
            out.insert(mine[g.at].entry, text.clone());
            g.text = text;
            going.push(g);
        }
        open = going;
    }
    Ok(out)
}

/// A text with several edits made, none of which touches another.
fn with(text: &str, edits: &[Numbered]) -> String {
    edited(text, &edits.iter().flat_map(|e| e.1.iter().cloned()).collect())
}

/// Those of `edits` that don't touch each other, the first of each that do; and the others.
fn apart(edits: Vec<Numbered>) -> (Vec<Numbered>, Vec<Numbered>) {
    let mut taken: Vec<Range<usize>> = Vec::new();
    let (mut out, mut rest) = (Vec::new(), Vec::new());
    for (n, e) in edits {
        let from = e.iter().map(|p| p.0.start).min().unwrap_or(0);
        let to = e.iter().map(|p| p.0.end).max().unwrap_or(0);
        // One with parts far from each other only has to leave those alone.
        let parts: Vec<Range<usize>> = if e.len() > 2 { e.iter().map(|p| p.0.clone()).collect() } else { std::iter::once(from..to).collect() };
        if parts.iter().all(|p| taken.iter().all(|t| p.end <= t.start || t.end <= p.start)) {
            taken.extend(parts);
            out.push((n, e));
        } else {
            rest.push((n, e));
        }
    }
    (out, rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str, header: &str) -> Vec<String> {
        edits(text, &tidy::Typing::new(&[header])).iter().map(|e| edited(text, e)).collect()
    }

    #[test]
    fn a_member_at_a_number_and_a_needless_cast_are_said_plainly() {
        let header = "struct Fire { int field_0; int field_4[3]; Fire* field_10; };\nstruct Hose : Fire { int field_2c; };\n";
        let text = "int f(Hose* a1)\n{\n    int i2;\n    i2 = *(int *)((int)a1 + 44) + ((int *)a1->field_10)[4];\n    *(int *)&a1->field_0 = (int)i2;\n    return ((Fire*)a1)->field_0;\n}\n";
        let got = all(text, header);
        let some = |w: &str| assert!(got.iter().any(|t| t.contains(w)), "{w}: {got:#?}");
        some("i2 = a1->field_2c + ");
        some("+ a1->field_10->field_10;");
        some("    a1->field_0 = (int)i2;");
        some("= i2;");
        some("return a1->field_0;");
        // Through what a type is made of.
        let header = "struct Fire { int field_0; int field_4; void Burn(); };\nstruct Hose { Fire field_0; int field_8; Fire field_c; };\n";
        let got = all("void f(Hose* a1)\n{\n    ((Fire*)a1)->Burn();\n    *(int *)((int)a1 + 16) = 3;\n    ((Fire*)((int)a1 + 12))->Burn();\n}\n", header);
        let some = |w: &str| assert!(got.iter().any(|t| t.contains(w)), "{w}: {got:#?}");
        some("(&a1->field_0)->Burn();");
        some("    a1->field_c.field_4 = 3;");
        some("((Fire*)&a1->field_c)->Burn();");
        assert!(got.iter().all(|t| !t.contains("inti2")));
    }

    #[test]
    fn a_variable_is_declared_as_it_is_used() {
        let text = "void f(int a1)\n{\n    int i2;\n    i2 = (int)g(a1);\n    ((Fire*)i2)->Burn();\n    h((Fire *)i2);\n}\n";
        let got = all(text, "struct Fire { void Burn(); };");
        assert!(got.iter().any(|t| t.contains("Fire* i2;") && t.contains("i2 = g(a1);") && t.contains("(i2)->Burn();") && t.contains("h(i2);")), "{got:#?}");
    }

    #[test]
    fn changes_to_one_place_are_not_made_together() {
        let e = |a: usize, b: usize| vec![(a..b, String::new())];
        let all = [e(0, 5), e(3, 8), e(8, 9)].into_iter().enumerate().collect();
        assert_eq!(apart(all), (vec![(0, e(0, 5)), (2, e(8, 9))], vec![(1, e(3, 8))]));
        assert_eq!(edited("return (int)x;", &e(7, 12)), "return x;");
        assert_eq!(edited("return(int)x;", &e(6, 11)), "return x;");
    }
}

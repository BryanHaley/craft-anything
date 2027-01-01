//! Jumps to a label said as a person would, with no model: one past the end of a loop as `break`, one
//! to its next round as `continue`, one to a function's last few lines as those lines, one past what
//! follows an `if` as that `if` the other way round. Compilers make
//! one of such copies again, so many come out the same. A change stays when the function's code is the
//! same or no further from the original's, and it doesn't do anything else.

use super::beside::Verdict;
use super::light::{Graded, Light, Now};
use super::stages::Rough;
use super::{lookup, tidy};
use craft_anything_evidence::ToolError;
use std::collections::BTreeMap;

/// Lines of a function's end that are as well read twice.
const TAIL_LINES: usize = 12;
/// Changes tried for one function.
const CHANGES: usize = 40;

fn word_at(q: &str, at: usize) -> &str {
    let t = &q[at..];
    &t[..t.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(t.len())]
}

fn blank(q: &str, at: usize) -> usize {
    at + q[at..].len() - q[at..].trim_start().len()
}

/// Past the bracket that closes the one at `at`.
fn past(q: &str, at: usize) -> Option<usize> {
    let mut depth = 0u32;
    for (i, c) in q[at..].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether a label is at `at`, and where what it's on starts.
fn labelled(q: &str, at: usize) -> Option<usize> {
    let w = word_at(q, at);
    let colon = blank(q, at + w.len());
    let named = !w.is_empty() && !w.starts_with(|c: char| c.is_ascii_digit()) && !matches!(w, "default" | "case" | "public" | "private" | "protected");
    (named && q[colon..].starts_with(':') && !q[colon..].starts_with("::")).then_some(colon + 1)
}

/// Where the statement at `at` ends.
fn statement_end(q: &str, at: usize) -> Option<usize> {
    let at = blank(q, at);
    if q[at..].starts_with('{') {
        return past(q, at);
    }
    if let Some(on) = labelled(q, at) {
        return Some(on);
    }
    let w = word_at(q, at);
    let after = at + w.len();
    match w {
        "if" | "for" | "while" | "switch" => {
            let body = statement_end(q, past(q, blank(q, after))?)?;
            let other = blank(q, body);
            if w == "if" && word_at(q, other) == "else" { statement_end(q, other + 4) } else { Some(body) }
        }
        "do" => statement_end(q, statement_end(q, after)?),
        _ => {
            let mut i = at;
            loop {
                match q[i..].chars().next()? {
                    ';' => return Some(i + 1),
                    '(' | '[' | '{' => i = past(q, i)?,
                    '}' => return None,
                    c => i += c.len_utf8(),
                }
            }
        }
    }
}

/// The word a block opened at `open` is of: `if`, `do`, or nothing for a bare one.
fn heads(q: &str, open: usize) -> &str {
    let before = q[..open].trim_end();
    let on = if before.ends_with(')') {
        let mut depth = 0u32;
        let at = before.char_indices().rev().find(|(_, c)| {
            match c {
                ')' => depth += 1,
                '(' => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        at.map_or("", |(i, _)| before[..i].trim_end())
    } else {
        before
    };
    &on[on.rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_').map_or(0, |i| i + 1)..]
}

/// What's done from `at` to the function's end, as it's written. None when a loop goes round again
/// first, or it's more than one wants to read twice.
fn tail(text: &str, q: &str, at: usize) -> Option<String> {
    let mut open: Vec<usize> = Vec::new();
    for (i, c) in q[..at].char_indices() {
        match c {
            '{' => open.push(i),
            '}' => _ = open.pop()?,
            _ => {}
        }
    }
    let (mut out, mut pos) = (String::new(), at);
    loop {
        pos = blank(q, pos);
        if q[pos..].starts_with('}') {
            let block = open.pop()?;
            if open.is_empty() {
                out.push_str("return;\n");
                break;
            }
            if !matches!(heads(q, block), "if" | "else" | "") {
                return None;
            }
            pos += 1;
            let other = blank(q, pos);
            if word_at(q, other) == "else" {
                pos = statement_end(q, other + 4)?;
            }
            continue;
        }
        let end = statement_end(q, pos)?;
        if labelled(q, pos).is_none() {
            out.push_str(text[pos..end].trim());
            out.push('\n');
        }
        if matches!(word_at(q, pos), "return" | "goto") {
            break;
        }
        pos = end;
    }
    let out = out.replace("\n;\n", "\n");
    let out = out.strip_prefix(";\n").unwrap_or(&out);
    // Another label in it would be there twice.
    (out.lines().count() <= TAIL_LINES && !out.lines().any(|l| labelled(l.trim(), 0).is_some())).then(|| out.trim_end().to_string())
}

/// The function without labels nothing jumps to.
fn without_idle(text: &str) -> String {
    let q = tidy::quiet(text);
    let used: Vec<&str> = q.match_indices("goto ").map(|(i, _)| word_at(&q, blank(&q, i + 5))).collect();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (line, own) in text.split_inclusive('\n').zip(q.split_inclusive('\n')) {
        let bare = own.trim();
        let idle = labelled(bare, 0).is_some_and(|on| matches!(bare[on..].trim(), "" | ";")) && !used.contains(&word_at(bare, 0));
        // A label on nothing but the end of a block is all there is there.
        if !idle {
            out.push_str(line);
        }
        at += line.len();
    }
    out.push_str(&text[at..]);
    out
}

/// `if (c) goto L; more; L:` as `if (!(c)) { more; }`, with the jump at `at`.
fn skipping(text: &str, q: &str, at: usize, name: &str) -> Option<String> {
    let before = q[..at].trim_end();
    let end = at + q[at..].find(';')? + 1;
    let (on, after) = match before.strip_suffix('{') {
        Some(b) => (b.trim_end(), q[blank(q, end)..].starts_with('}').then(|| blank(q, end) + 1)?),
        None => (before, end),
    };
    let open = on.char_indices().filter(|(_, c)| *c == '(').map(|(i, _)| i).find(|i| past(q, *i) == Some(on.len()) && q[..*i].trim_end().ends_with("if"))?;
    let word = q[..open].trim_end().len() - 2;
    if q[..word].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') || word_at(q, blank(q, after)) == "else" {
        return None;
    }
    let mut to = after;
    while labelled(q, blank(q, to)).is_none() {
        to = statement_end(q, to)?;
    }
    let label = blank(q, to);
    // With nothing between them there's nothing to skip.
    if word_at(q, label) != name || text[after..to].trim().is_empty() {
        return None;
    }
    let inner = blank(q, open + 1);
    let all = q[inner..].starts_with("!(").then(|| past(q, inner + 1)).flatten().is_some_and(|e| blank(q, e) == on.len() - 1);
    let when = if all { text[inner + 1..on.len() - 1].trim().to_string() } else { format!("(!{})", &text[open..on.len()]) };
    Some(format!("{}if {when} {{\n{}\n}}\n{}", &text[..word], text[after..to].trim(), &text[label..]))
}

/// The ways to say the jump at `at` another way.
fn ways(text: &str, q: &str, at: usize) -> Vec<String> {
    let name = word_at(q, blank(q, at + 5));
    let Some(end) = q[at..].find(';').map(|i| at + i + 1) else { return Vec::new() };
    let mut out: Vec<String> = skipping(text, q, at, name).map(|t| without_idle(&t)).into_iter().collect();
    let with = |s: &str| without_idle(&format!("{}{s}{}", &text[..at], &text[end..]));
    // A loop it's inside of.
    let mut open: Vec<usize> = Vec::new();
    for (i, c) in q[..at].char_indices() {
        match c {
            '{' => open.push(i),
            '}' => _ = open.pop(),
            _ => {}
        }
    }
    if open.iter().any(|o| matches!(heads(q, *o), "do" | "for" | "while" | "switch")) {
        out.extend([with("break;"), with("continue;")]);
    }
    let label = q.match_indices(name).map(|(i, _)| i).find(|i| {
        let before = q[..*i].trim_end();
        labelled(q, *i).is_some() && word_at(q, *i) == name && (before.ends_with([';', '{', '}', ':']) || before.is_empty())
    });
    if let Some(t) = label.and_then(|l| tail(text, q, labelled(q, l)?)) {
        out.push(with(&if t.lines().count() == 1 { t } else { format!("{{\n{t}\n}}") }));
    }
    out
}

/// Whether `new` may stand for `old`, the same function before.
fn holds(l: &Light, now: &Now, old: &Graded, new: &Graded, tried: &(u64, String)) -> Result<bool, ToolError> {
    if new.exact || new.print == old.print {
        return Ok(true);
    }
    if old.exact || new.matched < old.matched {
        return Ok(false);
    }
    Ok(l.these_behave(now, std::slice::from_ref(tried))?.get(&tried.0).is_some_and(|v| v.0 == Verdict::Same))
}

/// Those of `all` that have fewer jumps now, with what they are.
pub fn fewer(l: &Light, now: &Now, all: &[Rough], stop: &dyn Fn() -> bool) -> Result<BTreeMap<u64, String>, ToolError> {
    let mut out = BTreeMap::new();
    for r in all {
        if stop() {
            break;
        }
        if !r.text.contains("goto ") || !lookup::language_of(&r.source.to_string_lossy(), true).is_some_and(|l| l.taken_apart) {
            continue;
        }
        let Some(Ok(mut was)) = l.grade_these(now, &[(r.entry, r.text.clone())])?.pop() else { continue };
        let mut text = r.text.clone();
        let (mut skipped, mut left) = (0, CHANGES);
        while left > 0 && !stop() {
            let q = tidy::quiet(&text);
            let Some((at, _)) = q.match_indices("goto ").nth(skipped) else { break };
            let mut done = false;
            for new in ways(&text, &q, at) {
                left = left.saturating_sub(1);
                let tried = (r.entry, new);
                let Some(Ok(g)) = l.grade_these(now, std::slice::from_ref(&tried))?.pop() else { continue };
                if holds(l, now, &was, &g, &tried)? {
                    (text, was, done) = (tried.1, g, true);
                    break;
                }
            }
            skipped += usize::from(!done);
        }
        l.forget_tries();
        if text != r.text {
            out.insert(r.entry, text);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(text: &str) -> Vec<String> {
        let q = tidy::quiet(text);
        let at = q.find("goto ").unwrap();
        ways(text, &q, at).iter().map(|t| t.split_whitespace().collect::<Vec<_>>().join(" ")).collect()
    }

    #[test]
    fn a_jump_to_the_last_lines_is_those_lines() {
        let all = said(
            "int f(int a)\n{\n    if (a) {\n        g();\n    L1:;\n        h(\"}\");\n    } else {\n        if (k()) {\n            goto L1;\n        }\n        m();\n    }\n    return 0;\n}\n",
        );
        assert_eq!(all, ["int f(int a) { if (a) { g(); h(\"}\"); } else { if (k()) { { h(\"}\"); return 0; } } m(); } return 0; }"]);
    }

    #[test]
    fn a_jump_past_what_follows_is_the_test_the_other_way_round() {
        let all = said(
            "int f(int a)\n{\n    if (!(a < 1)) {\n        goto L1;\n    }\n    if (a > -1) {\n        return 0;\n    }\nL1:;\n    a = g(a);\n    return a;\n}\n",
        );
        assert!(all.contains(&"int f(int a) { if (a < 1) { if (a > -1) { return 0; } } a = g(a); return a; }".to_string()), "{all:?}");
        let all = said("void f(int a)\n{\n    if (a)\n        goto L1;\n    g();\nL1:\n    h();\n}\n");
        assert!(all.iter().any(|t| t.starts_with("void f(int a) { if (!(a)) { g(); }")), "{all:?}");
    }

    #[test]
    fn a_jump_back_into_a_loop_is_never_copied_out_of_it() {
        let all = said("void f()\n{\n    if (k()) {\n        goto L1;\n    }\n    while (m()) {\n    L1:;\n        g();\n    }\n}\n");
        assert!(all.is_empty(), "{all:?}");
    }
}

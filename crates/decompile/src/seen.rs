//! Putting a callee's own source in front of its caller.
//!
//! A compiler looks into a function it has already compiled in the same file: it knows what the
//! callee writes and whether it can throw, and keeps values in registers across calls to it. The
//! original's inline functions were in every file that used them, so to get a caller's
//! instructions back, the caller has to come after what it calls.

use std::collections::BTreeSet;

/// Words of C: names, and everything between them.
fn words(t: &str) -> impl Iterator<Item = (bool, &str)> {
    let mut rest = t;
    std::iter::from_fn(move || {
        let first = rest.chars().next()?;
        let name = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let is = name(first);
        let end = rest.find(|c| name(c) != is).unwrap_or(rest.len());
        let (word, left) = rest.split_at(end);
        rest = left;
        Some((is, word))
    })
}

/// Names a declaration line gives to C functions.
fn declared(line: &str) -> Option<&str> {
    let head = line.strip_prefix("extern \"C\" ")?.split('(').next()?;
    words(head).filter(|w| w.0).last().map(|w| w.1)
}

/// A function's source: its declarations, one a line, and its definition; `None` when it needs
/// more than that.
fn parts<'t>(text: &'t str, name: &str) -> Option<(Vec<&'t str>, &'t str)> {
    let (mut at, mut lines) = (0, Vec::new());
    for l in text.split_inclusive('\n') {
        let line = l.trim_end();
        if !line.starts_with(' ') && !line.ends_with(';') && line.contains(name) && line.ends_with(')') {
            return Some((lines, &text[at..]));
        }
        if !(line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.ends_with(';') && !line.starts_with(' ')) {
            return None;
        }
        if !line.is_empty() && !line.starts_with("//") {
            lines.push(line);
        }
        at += l.len();
    }
    None
}

/// The caller's source with each callee's in front. `None` when one can't go there.
pub fn with_callees(caller: &str, callees: &[(u32, &str)]) -> Option<String> {
    let mut out = String::new();
    let mut have: BTreeSet<String> = BTreeSet::new();
    let mut given: BTreeSet<String> = BTreeSet::new();
    for (e, text) in callees {
        let own = [format!("sub_{e:08x}"), format!("C_{e:08x}")];
        let (lines, body) = parts(text, &own[0])?;
        // Its other names may be declared another way in the caller, so they're made its own.
        let common = |n: &str| ["memset", "memcpy", "strlen", "strcpy", "strcmp", "strcat", "memcmp", "abs", "fabs"].contains(&n);
        let theirs: BTreeSet<&str> = lines.iter().filter_map(|l| declared(l)).filter(|n| !common(n)).collect();
        let renamed = |t: &str| -> String {
            words(t)
                .flat_map(|(is, w)| {
                    let other = is && !own.iter().any(|o| o == w) && (w.starts_with("sub_") || w.starts_with("C_") || theirs.contains(w));
                    [if other { "of_" } else { "" }, w, if other { own[0].get(3..).unwrap_or("") } else { "" }]
                })
                .collect()
        };
        for l in lines {
            let l = renamed(l);
            if have.insert(l.clone()) {
                out.push_str(&l);
                out.push('\n');
            }
        }
        out.push_str("__declspec(noinline) ");
        out.push_str(&renamed(body));
        out.push('\n');
        given.extend(own);
    }
    let mut before = true;
    for l in caller.split_inclusive('\n') {
        let line = l.trim_end();
        before &= !line.starts_with('{');
        // What the callee declares itself isn't declared again.
        let again = before
            && line.ends_with(';')
            && !line.starts_with(' ')
            && (have.contains(line) || {
                let first = if let Some(s) = line.strip_prefix("struct ") { words(s).next() } else { words(line.split('(').next().unwrap_or("")).filter(|w| w.0).last() };
                first.is_some_and(|w| given.contains(w.1))
            });
        if !again {
            out.push_str(l);
        }
    }
    Some(out)
}

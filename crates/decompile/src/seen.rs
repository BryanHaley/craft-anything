//! Putting a callee's own source in front of its caller.
//!
//! A compiler looks into a function it has already compiled in the same file: it knows what the
//! callee writes and whether it can throw, and keeps values in registers across calls to it. The
//! original's inline functions were in every file that used them, so to get a caller's
//! instructions back, the caller has to come after what it calls.

use std::collections::{BTreeMap, BTreeSet};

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
            let l = if shared(l) { l.to_string() } else { renamed(l) };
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
    let mut classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut top = String::new();
    let theirs = std::mem::take(&mut out);
    for l in theirs.lines() {
        if !gathered(l, &mut classes, &BTreeSet::new()) {
            out.push_str(l);
            out.push('\n');
        }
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
        if !again && !(before && gathered(line, &mut classes, &given)) {
            out.push_str(l);
        }
    }
    for name in classes.keys() {
        top.push_str(&format!("struct {name};\n"));
    }
    for (name, members) in &classes {
        top.push_str(&format!("struct {name} {{ {} }};\n", members.join(" ")));
    }
    Some(top + &out)
}

/// A structure of the program's, the same in every file but for the members each needs.
fn shared(l: &str) -> bool {
    l.starts_with("struct Class_") || l.starts_with("struct Data_") || l.starts_with("struct Local_")
}

/// Add a structure's members to those other files gave it; `given` functions are declared already.
fn gathered(l: &str, classes: &mut BTreeMap<String, Vec<String>>, given: &BTreeSet<String>) -> bool {
    if !shared(l) {
        return false;
    }
    let Some((name, rest)) = l.strip_prefix("struct ").and_then(|l| l.split_once(" { ")) else {
        // Only named: every one is, at the top.
        return l.ends_with(';');
    };
    let have = classes.entry(name.to_string()).or_default();
    for m in rest.trim_end_matches("};").split_inclusive(';').map(str::trim).filter(|m| !m.is_empty()) {
        let again = m.contains('(') && words(m).any(|w| w.0 && given.contains(w.1));
        if !again && !have.iter().any(|h| h == m) {
            have.push(m.to_string());
        }
    }
    true
}

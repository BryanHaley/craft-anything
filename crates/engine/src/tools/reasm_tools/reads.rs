//! How near a rebuilt program's source is to what a person writes, counted: casts, memory reached
//! through a number, names made up from addresses, jumps and lines, by file and by function.

use super::hybrid::{load_record, split_is_cpp, strip_comments};
use super::{lookup, tidy};
use craft_anything_evidence::ToolError;
use std::collections::BTreeMap;
use std::ops::AddAssign;
use std::path::Path;

/// What's counted of a text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct Reads {
    pub functions: usize,
    pub casts: usize,
    /// Memory reached through a number made a pointer.
    pub raw_offsets: usize,
    /// Names made up from an address, an offset or a number, once each.
    pub made_up_names: usize,
    pub jumps: usize,
    pub lines: usize,
}

impl AddAssign for Reads {
    fn add_assign(&mut self, o: Self) {
        self.functions += o.functions;
        self.casts += o.casts;
        self.raw_offsets += o.raw_offsets;
        self.made_up_names += o.made_up_names;
        self.jumps += o.jumps;
        self.lines += o.lines;
    }
}

impl Reads {
    /// What stands between it and a person's source: less is better.
    pub fn cost(&self) -> usize {
        self.casts + 2 * self.raw_offsets + 2 * self.made_up_names + 5 * self.jumps
    }
}

/// Whether what's between brackets can only be a type: one of the language's own, or a pointer.
fn is_type(inside: &str) -> bool {
    const OWN: [&str; 14] = ["int", "char", "short", "long", "float", "double", "bool", "void", "unsigned", "signed", "size_t", "DWORD", "WORD", "BYTE"];
    let t = inside.trim();
    let stars = t.trim_end_matches(['*', '&', ' ']);
    let words: Vec<&str> = stars.split_whitespace().filter(|w| !matches!(*w, "const" | "volatile" | "struct" | "class")).collect();
    let word = |w: &&str| w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && w.chars().all(|c| c.is_ascii_alphanumeric() || "_:".contains(c));
    if words.is_empty() || !words.iter().all(word) {
        return false;
    }
    words.iter().all(|w| OWN.contains(w)) || words.len() == 1 && (stars.len() < t.len() || false)
}

/// Where each cast of a text without comments starts and ends.
pub(super) fn casts(code: &str) -> Vec<(usize, usize)> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut quote = None;
    let mut i = 0;
    while i < b.len() {
        match (quote, b[i]) {
            (Some(_), b'\\') => i += 1,
            (Some(q), c) if c == q || c == b'\n' => quote = None,
            (Some(_), _) => {}
            (None, c @ (b'"' | b'\'')) => quote = Some(c),
            (None, b'(') => {
                if let Some(end) = code[i + 1..].find([')', '(', ';']).map(|n| i + 1 + n).filter(|e| b[*e] == b')') {
                    // What it's put before is a value; before a bracket, `sizeof` or a function's name is no cast.
                    let next = code[end + 1..].trim_start().chars().next();
                    let value = next.is_some_and(|c| c.is_ascii_alphanumeric() || "_(&*~-!\"'".contains(c));
                    let before = code[..i].trim_end();
                    let after_name = before.ends_with(|c: char| c.is_ascii_alphanumeric() || "_)]>".contains(c)) && !before.ends_with("return");
                    if value && !after_name && is_type(&code[i + 1..end]) {
                        out.push((i, end + 1));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.extend(["static_cast<", "reinterpret_cast<", "const_cast<"].iter().flat_map(|w| code.match_indices(w)).map(|(i, w)| (i, i + w.len())));
    out
}

/// What a text comes to.
pub fn of(text: &str, language: &lookup::Language) -> Reads {
    let code = strip_comments(text);
    let casts = casts(&code);
    let through = casts
        .iter()
        .filter(|(from, to)| {
            let (inside, rest) = (&code[*from..*to], code[*to..].trim_start());
            inside.contains('*') && ["(int)", "((int)", "(unsigned", "((unsigned", "(*(int", "(char *)", "((char *)"].iter().any(|n| rest.starts_with(n))
                || inside.contains('*') && rest.starts_with("(*(")
        })
        .count();
    Reads {
        functions: 0,
        casts: casts.len(),
        raw_offsets: through,
        made_up_names: tidy::made_up(text, language).len(),
        jumps: code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|w| *w == "goto").count(),
        lines: text.lines().filter(|l| !l.trim().is_empty()).count(),
    }
}

/// Each source file's, by the functions of the original in it.
pub fn files(folder: &Path) -> Result<BTreeMap<String, Reads>, ToolError> {
    let Some(rec) = load_record(folder)? else { return Ok(BTreeMap::new()) };
    let cpp = split_is_cpp(folder);
    let mut out: BTreeMap<String, Reads> = BTreeMap::new();
    for f in rec.functions.iter().filter(|f| f.from == "c") {
        let p = tidy::source_of(folder, f);
        let Some(language) = lookup::language_of(&p.to_string_lossy(), cpp) else { continue };
        let name = p.strip_prefix(folder).unwrap_or(&p).to_string_lossy().replace('\\', "/");
        let e = match out.entry(name) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => e.insert(of(&std::fs::read_to_string(&p).unwrap_or_default(), language)),
        };
        e.functions += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_person_would_not_write_is_counted() {
        let l = lookup::language("C++").unwrap();
        let rough = "int sub_00401000(int a1)\n{\n    // (int)x is no cast here\n    if (*(int *)((int)a1 + 8) == (int)f(\"(int)a1\")) goto L1;\n    return sizeof(int) + g(a1);\nL1:\n    return 1;\n}\n";
        let r = of(rough, l);
        assert_eq!((r.casts, r.raw_offsets, r.jumps), (3, 1, 1), "{r:?}");
        assert!(r.made_up_names >= 2);
        let fine = "int Heat(const Fire *fire)\n{\n    return fire->heat * (fire->size) + Scale(fire);\n}\n";
        assert_eq!(of(fine, l), Reads { lines: 4, ..Reads::default() });
        assert!(of(fine, l).cost() < r.cost());
    }
}

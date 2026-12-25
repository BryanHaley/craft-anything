//! A callee's own source in front of its caller, in C.
//!
//! GCC looks at a function of the same file before it compiles a call of it: it keeps values in
//! registers the callee leaves alone and doesn't align the stack for one that doesn't need it. A
//! caller compiled by itself gets neither, so where the original did, the callee goes with it.

use crate::seen::{OF, words};
use std::collections::BTreeSet;

/// The name a line at the start of a file declares, and whether it's a type.
fn declares(line: &str) -> Option<(&str, bool)> {
    let last = |t| words(t).filter(|w| w.0).last().map(|w| w.1);
    if let Some(l) = line.strip_prefix("typedef struct ") {
        return Some((words(l).next()?.1, true));
    }
    if let Some(l) = line.strip_prefix("struct ") {
        return Some((words(l).next()?.1, true));
    }
    let l = line.strip_suffix(';')?;
    Some((last(l.split(['(', '[']).next()?)?, false))
}

/// The caller's source with those callees in front, each by its address.
pub fn with(caller: &str, callees: &[(u32, &str)]) -> String {
    let mut out = String::new();
    for (e, text) in callees {
        let own = crate::print::function_name(*e);
        let (mut names, mut start) = (BTreeSet::from([own.as_str()]), 0);
        for l in text.split_inclusive('\n') {
            let line = l.trim_end();
            if !(line.is_empty() || line.ends_with(';') && !line.starts_with(' ')) {
                break;
            }
            // The compiler knows the library's own and has them the same everywhere.
            if let Some((n, _)) = declares(line).filter(|(n, _)| crate::known::known(n, 8, 8).is_none()) {
                names.insert(n);
            }
            start += l.len();
        }
        let renamed = |t: &str| -> String {
            words(t).map(|(is, w)| if is && names.contains(w) { format!("{OF}{w}_{e:08x}") } else { w.to_string() }).collect()
        };
        for line in text[..start].lines().filter(|l| !l.is_empty()) {
            let label = match declares(line) {
                Some((n, false)) if names.contains(n) => format!(" __asm__(\"{n}\")"),
                _ => String::new(),
            };
            let line = renamed(line);
            // What's said of the function goes after its label.
            let at = line.find(" __attribute__").unwrap_or(line.len() - 1);
            out.push_str(&format!("{}{label}{}\n", &line[..at], &line[at..]));
        }
        out.push_str(&format!("static __attribute__((noinline, noclone)) {}\n", renamed(&text[start..])));
    }
    for l in caller.split_inclusive('\n') {
        let line = l.trim_end();
        let here = |e: &u32| !line.starts_with([' ', '}']) && line.ends_with(';') && declares(line) == Some((&crate::print::function_name(*e), false));
        match callees.iter().find(|c| here(&c.0)) {
            Some((e, _)) => {
                let name = crate::print::function_name(*e);
                out.push_str(&format!("static {} __attribute__((alias(\"{OF}{name}_{e:08x}\")));\n", line.trim_end_matches(';')));
            }
            None => out.push_str(l),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_callee_keeps_its_names_to_itself() {
        let callee = "typedef struct D D;\nstruct D { int a; };\nint other(D*);\n\nint sub_00000010(D* a1)\n{\n    return other(a1);\n}\n";
        let caller = "int sub_00000010(int);\n\nint sub_00000020(int a1)\n{\n    return sub_00000010(a1);\n}\n";
        let s = super::with(caller, &[(0x10, callee)]);
        assert!(s.contains("int of_other_00000010(of_D_00000010*) __asm__(\"other\");"), "{s}");
        assert!(s.contains("static int sub_00000010(int) __attribute__((alias(\"of_sub_00000010_00000010\")));"), "{s}");
        assert!(s.contains("    return sub_00000010(a1);"), "{s}");
    }
}

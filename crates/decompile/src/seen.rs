//! Putting a callee's own source in front of its caller.
//!
//! A compiler looks into a function it has already compiled in the same file: it knows what the
//! callee writes and whether it can throw, and keeps values in registers across calls to it. The
//! original's inline functions were in every file that used them, so to get a caller's
//! instructions back, the caller has to come after what it calls.

use std::collections::{BTreeMap, BTreeSet};

/// What a name a callee's source declares starts with once it's made the callee's own; the
/// callee's address follows it.
pub(crate) const OF: &str = "of_";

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
    let line = line.strip_prefix("extern \"C\" ")?;
    let head = line.strip_prefix("__declspec(dllimport) ").unwrap_or(line).split('(').next()?;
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

/// Which of a function's parameters are fractions, where a text first has it.
fn fractions(text: &str, name: &str) -> Option<Vec<bool>> {
    let at = text.find(&format!("{name}("))? + name.len() + 1;
    let list = text.get(at..)?.split(')').next()?;
    Some(list.split(',').map(|p| words(p).find(|w| w.0).is_some_and(|w| w.1 == "float") && !p.contains('*')).collect())
}

/// The caller's source with each callee's in front. `None` when one can't go there.
pub fn with_callees(caller: &str, callees: &[(u32, &str)]) -> Option<String> {
    let mut out = String::new();
    let mut have: BTreeSet<String> = BTreeSet::new();
    let mut given: BTreeSet<String> = BTreeSet::new();
    let mut classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (e, text) in callees {
        let own = [format!("sub_{e:08x}"), format!("C_{e:08x}")];
        let (lines, body) = parts(text, &own[0])?;
        // The caller hands on each argument the way it takes the callee to be declared.
        if let (Some(a), Some(b)) = (fractions(body, &own[0]), fractions(caller, &own[0]))
            && a.len() == b.len()
            && a != b
        {
            return None;
        }
        // Its other names may be declared another way in the caller, so they're made its own.
        // What the compiler writes itself, it knows by name.
        let inline: BTreeSet<&str> = lines.iter().filter_map(|l| l.strip_prefix("#pragma intrinsic(")?.strip_suffix(')')).collect();
        let common = |n: &str| inline.contains(n);
        let theirs: BTreeSet<&str> = lines.iter().filter_map(|l| declared(l)).filter(|n| !common(n)).collect();
        // Members of the program's structures go by the same name in every file.
        let members: BTreeSet<&str> =
            lines.iter().filter(|l| shared(l)).flat_map(|l| words(l)).filter(|w| w.0 && w.1.starts_with("sub_")).map(|w| w.1).collect();
        let helper = |w: &str| w.strip_prefix(['T', 'V']).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        let renamed = |t: &str| -> String {
            words(t)
                .flat_map(|(is, w)| {
                    let other = is
                        && !own.iter().any(|o| o == w)
                        && !members.contains(w)
                        && (w.starts_with("sub_") || helper(w) || w.starts_with("C_") || theirs.contains(w));
                    [if other { OF } else { "" }, w, if other { own[0].get(3..).unwrap_or("") } else { "" }]
                })
                .collect()
        };
        for l in lines {
            let l = renamed(l);
            if gathered(&l, &mut classes, &BTreeSet::new(), &own[0]) {
                continue;
            }
            if have.insert(l.clone()) {
                out.push_str(&l);
                out.push('\n');
            }
        }
        if !body.trim_start().starts_with("__declspec(noinline)") {
            out.push_str("__declspec(noinline) ");
        }
        out.push_str(&renamed(body));
        out.push('\n');
        given.extend(own);
    }
    let mut top = String::new();
    // C's short names for structures come before any use of them.
    let named = |t: &str| t.lines().filter(|l| l.starts_with("typedef struct ")).map(str::to_string).collect::<Vec<_>>();
    for l in named(&out).into_iter().chain(named(caller)).collect::<BTreeSet<_>>() {
        top.push_str(&l);
        top.push('\n');
    }
    let without = |t: &str| t.split_inclusive('\n').filter(|l| !l.starts_with("typedef struct ")).collect::<String>();
    out = without(&out);
    let caller = &without(caller);
    // The caller's own definition is the first line that isn't a declaration.
    let defined = caller
        .lines()
        .find(|l| !l.is_empty() && !l.starts_with([' ', '#', '/', '{']) && !l.ends_with(';'))
        .and_then(|l| words(l).find(|w| w.0 && w.1.starts_with("sub_")))
        .map_or("", |w| w.1);
    let mut before = true;
    for l in caller.split_inclusive('\n') {
        let line = l.trim_end();
        before &= !line.starts_with('{');
        // What the callee declares itself isn't declared again.
        let again = before
            && line.ends_with(';')
            && !line.starts_with(' ')
            && (have.contains(line) || {
                let first = if let Some(s) = line.strip_prefix("struct ") {
                    words(s).next()
                } else {
                    words(line.split('(').next().unwrap_or("")).filter(|w| w.0).last()
                };
                first.is_some_and(|w| given.contains(w.1))
            });
        if !again && !(before && gathered(line, &mut classes, &given, defined)) {
            out.push_str(l);
        }
    }
    for name in classes.keys() {
        top.push_str(&format!("struct {name};\n"));
    }
    // A member can take a structure that's only named so far.
    let plain = |l: &str| l.strip_prefix("struct ").and_then(|l| l.strip_suffix(';')).is_some_and(|n| words(n).count() == 1);
    for l in out.lines().filter(|l| plain(l)) {
        top.push_str(l);
        top.push('\n');
    }
    out = out.split_inclusive('\n').filter(|l| !plain(l.trim_end())).collect();
    for (name, members) in classes.iter().filter(|c| !c.1.is_empty()) {
        top.push_str(&format!("struct {name} {{ {} }};\n", members.join(" ")));
    }
    Some(top + &out)
}

/// A structure of the program's, the same in every file but for the members each needs.
fn shared(l: &str) -> bool {
    l.starts_with("struct Class_") || l.starts_with("struct Data_") || l.starts_with("struct Local_")
}

/// Add a structure's members to those other files gave it; `given` functions are declared already.
/// Where two files declare a function differently, the one that defines it (`defined`) is right.
fn gathered(l: &str, classes: &mut BTreeMap<String, Vec<String>>, given: &BTreeSet<String>, defined: &str) -> bool {
    if !shared(l) {
        return false;
    }
    let Some((name, rest)) = l.strip_prefix("struct ").and_then(|l| l.split_once(" { ")) else {
        // Only named, which every one is at the top.
        let name = l.strip_prefix("struct ").and_then(|l| l.strip_suffix(';')).filter(|n| words(n).count() == 1);
        if let Some(n) = name {
            classes.entry(n.to_string()).or_default();
        }
        return name.is_some();
    };
    let have = classes.entry(name.to_string()).or_default();
    for m in rest.trim_end_matches("};").split_inclusive(';').map(str::trim).filter(|m| !m.is_empty()) {
        let name = |m: &str| m.split_once('(').and_then(|(head, _)| words(head).filter(|w| w.0).last()).map(|w| w.1.to_string());
        let Some(n) = name(m) else {
            if !have.iter().any(|h| h == m) {
                have.push(m.to_string());
            }
            continue;
        };
        if given.contains(&n) {
            continue;
        }
        match have.iter().position(|h| name(h).as_ref() == Some(&n)) {
            Some(k) if n == defined => have[k] = m.to_string(),
            Some(_) => {}
            None => have.push(m.to_string()),
        }
    }
    true
}

/// The lines before a C function's definition, and the definition.
fn halved(text: &str) -> Option<(Vec<&str>, &str)> {
    let (mut at, mut lines) = (0, Vec::new());
    for l in text.split_inclusive('\n') {
        let line = l.trim_end();
        if !line.is_empty() && !line.ends_with(';') {
            return Some((lines, &text[at..]));
        }
        if !line.is_empty() {
            lines.push(line);
        }
        at += l.len();
    }
    None
}

/// The same in C, for functions only their own file calls: the compiler knows of each how it uses
/// the stack and the registers. `before` goes before each callee's definition.
pub fn in_front(caller: &str, callees: &[(u32, &str)], before: &str) -> Option<String> {
    let (own_lines, body) = halved(caller)?;
    let named = |l: &str, n: &str| words(l).any(|w| w.0 && w.1 == n);
    let given: Vec<String> = callees.iter().map(|c| format!("sub_{:08x}", c.0)).collect();
    let mut structs: BTreeMap<String, String> = BTreeMap::new();
    let (mut names, mut rest, mut bodies): (Vec<String>, Vec<String>, String) = (Vec::new(), Vec::new(), String::new());
    let mut put = |l: String, structs: &mut BTreeMap<String, String>| -> Option<()> {
        if l.starts_with("typedef ") {
            if !names.contains(&l) {
                names.push(l);
            }
            return Some(());
        }
        if let Some((n, _)) = l.strip_prefix("struct ").and_then(|x| x.split_once(" {")) {
            // Two that aren't the same can't be in one file.
            return match structs.insert(n.to_string(), l.clone()) {
                Some(old) if old != l => None,
                _ => Some(()),
            };
        }
        if !rest.contains(&l) {
            rest.push(l);
        }
        Some(())
    };
    for ((e, text), me) in callees.iter().zip(&given) {
        let (lines, body) = halved(text)?;
        // What it calls may be declared another way in the caller.
        let own = |t: &str| -> String {
            words(t)
                .flat_map(|(is, w)| {
                    let other = is && w.starts_with("sub_") && w != me;
                    [if other { OF.to_string() } else { String::new() }, w.to_string(), if other { format!("_{e:08x}") } else { String::new() }]
                })
                .collect()
        };
        for l in lines {
            put(own(l), &mut structs)?;
        }
        if !body.starts_with("static ") {
            bodies.push_str(before);
        }
        bodies.push_str(&own(body));
        bodies.push('\n');
    }
    for l in own_lines.iter().filter(|l| l.starts_with("typedef ") || l.starts_with("struct ") || !given.iter().any(|g| named(l, g))) {
        put((*l).to_string(), &mut structs)?;
    }
    let lines: Vec<String> = names.into_iter().chain(structs.into_values()).chain(rest).collect();
    Some(format!("{}\n\n{bodies}{body}", lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::with_callees;

    /// Once every combined file failed to compile on this, and a search that drops what doesn't
    /// compile only looked as if callees were no use.
    #[test]
    fn a_structure_only_one_file_names_is_still_declared() {
        let callee = "struct Class_1;\nstruct Class_2;\nstruct Class_1 { Class_2* field_0; int sub_00000001(); int sub_00000003(int); };\nint Class_1::sub_00000001()\n{\n    return sub_00000003(1);\n}\n";
        let caller = "struct Class_1;\nstruct Class_1 { char field_4; void sub_00000001(); };\nvoid sub_00000002(Class_1* a1)\n{\n    a1->sub_00000001();\n}\n";
        let both = with_callees(caller, &[(1, callee)]).unwrap_or_default();
        let at = |t: &str| both.find(t).unwrap_or_else(|| panic!("no {t} in\n{both}"));
        assert!(at("struct Class_2;") < at("Class_2* field_0;"), "named before it's used");
        assert!(at("field_0;") < at("char field_4;"), "one structure, with both files' members");
        assert_eq!(both.matches("sub_00000001();").count(), 2, "the member declared once and called once:\n{both}");
        assert!(!both.contains("of_sub"), "a member keeps its name in the callee's body");
        assert!(at("Class_1::sub_00000001") < at("void sub_00000002"), "the callee comes first");
    }

    /// FDNYFirefighter.exe's hybrid didn't link: nothing said where the renamed ones are.
    #[test]
    fn a_renamed_function_keeps_its_place_and_an_intrinsic_its_name() {
        let callee = "extern \"C\" double sin(double);\n#pragma intrinsic(sin)\nextern \"C\" int sub_00000003(int);\nint sub_00000001(double a1)\n{\n    return sub_00000003((int)sin(a1));\n}\n";
        let both = with_callees("int sub_00000002()\n{\n    return 1;\n}\n", &[(1, callee)]).unwrap_or_default();
        assert!(both.contains("intrinsic(sin)") && both.contains("(int)sin(a1)"), "{both}");
        let renamed = both.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').find(|w| w.starts_with(super::OF)).unwrap_or_default();
        assert_eq!(crate::score::address_in(&format!("_{renamed}")), Some(3));
        assert_eq!(crate::score::address_in(&format!("?{renamed}@@YAHH@Z")), Some(3));
    }
}

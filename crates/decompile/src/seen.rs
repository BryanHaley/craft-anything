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
    let told = line.strip_prefix("__declspec(").and_then(|l| l.split_once(") "));
    let head = told.map_or(line, |t| t.1).split('(').next()?;
    words(head).filter(|w| w.0).last().map(|w| w.1)
}

/// A function's source: its declarations, a line each or a structure's whole text, and its
/// definition; `None` when it needs more than that.
fn parts<'t>(text: &'t str, name: &str) -> Option<(Vec<&'t str>, &'t str)> {
    let (mut at, mut lines, mut open) = (0, Vec::new(), None);
    for l in text.split_inclusive('\n') {
        let line = l.trim_end();
        if let Some(from) = open {
            at += l.len();
            if line == "};" || line == "}" {
                lines.push(text[from..at].trim_end());
                open = None;
            }
            continue;
        }
        // What makes the object it hands back is written before it.
        let maker = !line.starts_with(' ') && line.ends_with(')') && !line.contains(name) && line.contains("::");
        if opens(line) || maker {
            open = Some(at);
            at += l.len();
            continue;
        }
        if !line.starts_with(' ') && !line.ends_with(';') && line.contains(name) && line.ends_with(')') && Def::of(line).is_some() {
            return Some((lines, &text[at..]));
        }
        if line.starts_with("inline ") {
            lines.push(line);
            at += l.len();
            continue;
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

/// The line that defines a function: what it gives back (nothing for a constructor or destructor),
/// the class it's of, its name there, and the types it takes.
struct Def<'t> {
    gives: &'t str,
    class: Option<&'t str>,
    name: &'t str,
    takes: Vec<&'t str>,
}

impl<'t> Def<'t> {
    fn of(line: &'t str) -> Option<Self> {
        let line = line.trim_start_matches("__declspec(noinline) ");
        let (head, list) = line.strip_suffix(')')?.split_once('(')?;
        let (gives, whole) = head.rsplit_once(' ').unwrap_or(("", head));
        let (class, name) = whole.rsplit_once("::").map_or((None, whole), |(c, n)| (Some(c), n));
        let takes =
            list.split(", ").filter(|p| !p.is_empty()).map(|p| p.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').trim_end()).collect();
        Some(Self { gives, class, name, takes })
    }

    /// Whether it hands back an object, which it makes where its caller says.
    fn object(&self) -> bool {
        self.gives.trim_start_matches(OF).starts_with("R_")
    }

    /// Functions in place that hand what they're given on to this one, whatever the caller has it
    /// for: none when it can't be.
    fn over(&self, name: &str) -> String {
        let any = self.takes.last() == Some(&"...");
        let plain = |t: &str| {
            t.ends_with('*')
                || t == "..."
                || words(t).filter(|w| w.0).all(|w| matches!(w.1, "int" | "unsigned" | "char" | "short" | "float" | "double" | "bool"))
        };
        if !self.takes.iter().all(|t| plain(t)) || !(plain(self.gives) || self.gives == "void" || self.object()) {
            return String::new();
        }
        if any {
            // As many as a call is likely to have.
            let fixed = self.takes.len() - 1;
            let each = |n: usize| {
                (0..n)
                    .map(|k| self.takes.get(k).filter(|_| k < fixed).map_or(format!("a{}", k + 1), |t| format!("({t})a{}", k + 1)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let back = if self.gives == "void" { "" } else { "return " };
            return (fixed.max(1)..fixed + 9).map(|n| hand(self.gives, name, 1..n + 1, &format!("{back}{name}({});", each(n)))).collect();
        }
        let n = self.takes.len();
        let given = self.takes.iter().enumerate().map(|(k, t)| format!("({t})a{}", k + 1)).collect::<Vec<_>>().join(", ");
        let itself = self.class.filter(|c| self.name.trim_start_matches('~') == *c);
        let (gives, back) = match self.gives {
            _ if itself.is_some() => ("int", format!("this->{}::{}({given}); return (int)this;", itself.unwrap_or(""), self.name)),
            "void" => ("void", format!("{name}({given});")),
            other => (other, format!("return {name}({given});")),
        };
        let mut out = String::new();
        if n > 0 || itself.is_some() {
            out = hand(gives, name, 1..n + 1, &back);
        }
        if self.object() {
            out.push_str(&hand("int", name, 0..n + 1, &format!("new ((void *)a0) {}({name}({given})); return (int)a0;", self.gives)));
        }
        out
    }
}

/// A function in place that takes anything.
fn hand(gives: &str, name: &str, takes: std::ops::Range<usize>, body: &str) -> String {
    let each = |f: &dyn Fn(usize) -> String| takes.clone().map(f).collect::<Vec<_>>().join(", ");
    let types = if takes.is_empty() { String::new() } else { format!("template<{}> ", each(&|k| format!("class A{k}"))) };
    format!("{types}__forceinline {gives} {name}({}) {{ {body} }} ", each(&|k| format!("A{k} a{k}")))
}

/// Whether a line begins a structure that's written over several.
fn opens(line: &str) -> bool {
    line.starts_with("struct ") && line.ends_with('{')
}

/// Whether a name is one the printer made up for one function's source.
fn helper(w: &str) -> bool {
    let count = |n: &str| n.starts_with(|c: char| c.is_ascii_digit()) && n.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    w.strip_prefix(['T', 'V', 'H', 'P', 'I']).is_some_and(count) || w.starts_with("C_") || w.starts_with("R_") || w.starts_with("U_")
}

/// The name of the structure a line declares.
fn structure(l: &str) -> Option<&str> {
    let l = l.strip_prefix("struct ")?;
    words(l.strip_prefix("__declspec(novtable) ").unwrap_or(l)).find(|w| w.0).map(|w| w.1)
}

/// What a text that calls a function takes from it, where that isn't nothing.
fn used_as<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    text.match_indices(&format!(" {name}(")).find_map(|(at, _)| {
        let gives = text[..at].rsplit([' ', ';', '{', '\n']).next()?;
        let plain = matches!(gives, "int" | "char" | "short") || gives.ends_with('*') && gives.starts_with(|c: char| c.is_ascii_alphabetic());
        plain.then_some(gives)
    })
}

/// What ends an object that a function hands back, as its caller has it.
fn ended<'t>(caller: &'t str, name: &str) -> Option<&'t str> {
    let decl = caller.lines().filter(|l| l.ends_with(';')).find_map(|l| l.split([';', '{']).find(|m| m.contains(&format!(" {name}("))))?;
    let gives = decl.split_whitespace().next()?;
    let from = caller.find(&format!("struct {gives} {{\n"))?;
    let start = from + caller[from..].find(&format!("    ~{gives}() {{"))? + gives.len() + 8;
    let end = start + caller[start..].find("\n    }\n")? + 6;
    caller.get(start - 1..end).map(str::trim)
}

/// Which of a function's parameters are fractions, where a text first has it.
fn fractions(text: &str, name: &str) -> Option<Vec<bool>> {
    let at = text.find(&format!("{name}("))? + name.len() + 1;
    let list = text.get(at..)?.split(')').next()?;
    Some(list.split(',').map(|p| words(p).find(|w| w.0).is_some_and(|w| w.1 == "float") && !p.contains('*')).collect())
}

/// The caller's source with each callee's in front. `None` when one can't go there.
pub fn with_callees(caller: &str, callees: &[(u32, &str)]) -> Option<String> {
    let mut have: BTreeSet<String> = BTreeSet::new();
    let mut given: BTreeSet<String> = BTreeSet::new();
    let mut classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Functions that hand on to those that are declared another way, and which are constructors or
    // destructors, that the caller has as functions of another class.
    let mut over: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut made: BTreeMap<String, (String, usize, bool)> = BTreeMap::new();
    let within: BTreeSet<String> = callees.iter().map(|c| format!("sub_{:08x}", c.0)).collect();
    // What's declared, what each callee is, the structures with code in them, and the callees.
    let (mut lone, mut heads, mut blocks, mut bodies) = (String::new(), String::new(), String::new(), String::new());
    for (e, text) in callees {
        let own = [format!("sub_{e:08x}"), format!("C_{e:08x}")];
        // Where it's written as giving nothing back but is used for what it leaves in the register.
        let told = parts(text, &own[0]).filter(|p| p.1.trim_start_matches("__declspec(noinline) ").starts_with("void ") && !p.1.contains("return;"));
        let used = told.and_then(|_| std::iter::once(caller).chain(callees.iter().filter(|c| c.0 != *e).map(|c| c.1)).find_map(|t| used_as(t, &own[0])));
        let text = &used.map_or_else(
            || (*text).to_string(),
            |u| {
                let class = |c: &str| c.starts_with("Class_") || c.starts_with("Data_") || c.starts_with("C_");
                let mut t = text.replace(&format!("void {}(", own[0]), &format!("{u} {}(", own[0]));
                for c in words(text).filter(|w| w.0 && class(w.1)).map(|w| w.1).collect::<BTreeSet<_>>() {
                    t = t.replace(&format!("void {c}::{}(", own[0]), &format!("{u} {c}::{}(", own[0]));
                }
                let known = u.trim_end_matches('*');
                format!("#pragma warning(disable : 4716)\n{}{t}", if class(known) { format!("struct {known};\n") } else { String::new() })
            },
        );
        let (lines, body) = parts(text, &own[0]).or_else(|| parts(text, &own[1]))?;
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
        let renamed = |t: &str| -> String {
            words(t)
                .flat_map(|(is, w)| {
                    let other = is
                        && !own.iter().any(|o| o == w)
                        && !members.contains(w)
                        && !within.contains(w)
                        && (w.starts_with("sub_") || helper(w) || theirs.contains(w));
                    [if other { OF } else { "" }, w, if other { own[0].get(3..).unwrap_or("") } else { "" }]
                })
                .collect()
        };
        for l in lines {
            // One that's in front as well is declared as it's defined.
            let there = !l.starts_with("struct ")
                && declared(l).or_else(|| words(l.split('(').next()?).filter(|w| w.0).last().map(|w| w.1)).is_some_and(|w| within.contains(w));
            let l = renamed(l);
            if there || gathered(&l, &mut classes, &within, &BTreeMap::new(), &own[0]) {
                continue;
            }
            if have.insert(l.clone()) {
                let to = if l.contains('\n') { &mut blocks } else { &mut lone };
                to.push_str(&l);
                to.push('\n');
            }
        }
        let body = renamed(body);
        let head = body.lines().next().unwrap_or("").trim_start_matches("__declspec(noinline) ");
        let def = Def::of(head)?;
        let more = def.over(&own[0]);
        if def.object() {
            // The caller's own word for what ends it, and where it is.
            let start = format!("struct {} {{", def.gives);
            let own = format!("~{}();", def.gives);
            for to in [&mut lone, &mut blocks] {
                let Some(at) = to.find(&start) else { continue };
                if let Some(k) = to[at..].find(&own)
                    && let Some(end) = ended(caller, &format!("sub_{e:08x}"))
                {
                    to.replace_range(at + k..at + k + own.len(), &format!("~{}() {end}", def.gives));
                }
                to.insert_str(at + start.len(), " int at() { return (int)this; }");
            }
            let new = "inline void *operator new(unsigned int, void *p) { return p; }";
            if !caller.contains(new) && have.insert(new.to_string()) {
                lone.push_str(&format!("{new}\n"));
            }
        }
        if let Some(c) = def.class {
            made.insert(own[0].clone(), (c.to_string(), def.takes.len(), def.object()));
        }
        match def.class {
            None => heads.push_str(&format!("{head};\n{more}\n")),
            Some(c) if c == own[1] => {
                let start = format!("struct {c} ");
                for to in [&mut lone, &mut blocks] {
                    if let Some(at) = to.find(&start)
                        && let Some(k) = to[at..].find('{')
                    {
                        to.insert_str(at + k + 1, &format!(" {more}"));
                    }
                }
            }
            Some(c) => over.entry(c.to_string()).or_default().push(more),
        }
        if !body.trim_start().starts_with("__declspec(noinline)") {
            bodies.push_str("__declspec(noinline) ");
        }
        bodies.push_str(&body);
        bodies.push('\n');
        given.extend(own);
    }
    // Structures are only named where a declaration has them.
    let whole = |l: &&str| l.starts_with("struct ") && l.contains('{');
    let named: String = lone.lines().chain(blocks.lines()).filter(whole).filter_map(structure).map(|w| format!("struct {w};\n")).collect();
    let mut out = [lone, heads, blocks].concat();
    let mut top = named;
    // C's short names for structures come before any use of them.
    let named = |t: &str| t.lines().filter(|l| l.starts_with("typedef struct ")).map(str::to_string).collect::<Vec<_>>();
    for l in named(&out).into_iter().chain(named(caller)).collect::<BTreeSet<_>>() {
        top.push_str(&l);
        top.push('\n');
    }
    let without = |t: &str| t.split_inclusive('\n').filter(|l| !l.starts_with("typedef struct ")).collect::<String>();
    out = without(&out);
    let mark = out.len();
    out.push_str(&bodies);
    let caller = &without(caller);
    // The caller's own definition is the first line that isn't a declaration.
    let defined = caller
        .lines()
        .find(|l| !l.is_empty() && !l.starts_with([' ', '#', '/', '{']) && !l.ends_with(';') && !opens(l))
        .and_then(|l| words(l).find(|w| w.0 && w.1.starts_with("sub_")))
        .map_or("", |w| w.1);
    let (mut before, mut open, mut at) = (true, None, 0);
    for l in caller.split_inclusive('\n') {
        let line = l.trim_end();
        at += l.len();
        if before && (open.is_some() || opens(line)) {
            let from = open.unwrap_or(at - l.len());
            open = (line != "};").then_some(from);
            let there = structure(&caller[from..at]).is_some_and(|w| given.contains(w));
            if open.is_none() && !there && !have.contains(caller[from..at].trim_end()) {
                out.push_str(&caller[from..at]);
            }
            continue;
        }
        before &= !line.starts_with('{');
        // What the callee declares itself isn't declared again.
        let again = before
            && line.ends_with(';')
            && !line.starts_with(' ')
            && (have.contains(line) || {
                let first = structure(line).or_else(|| words(line.split('(').next().unwrap_or("")).filter(|w| w.0).last().map(|w| w.1));
                first.is_some_and(|w| given.contains(w))
            });
        if !again && !(before && gathered(line, &mut classes, &within, &made, defined)) {
            out.push_str(l);
        }
    }
    for name in classes.keys() {
        top.push_str(&format!("struct {name};\n"));
    }
    let mut later = String::new();
    for (class, members) in &mut classes {
        for m in members.iter_mut() {
            let Some(d) = m.strip_suffix(';').and_then(Def::of) else { continue };
            let Some((of, takes, object)) = made.get(d.name).filter(|m| *class != m.0) else { continue };
            let n = d.takes.len();
            if n != *takes && !(*object && n == takes + 1) {
                return None;
            }
            let from = usize::from(n == *takes);
            let given = (from..from + n).map(|k| format!("a{k}")).collect::<Vec<_>>().join(", ");
            let back = if d.gives == "void" { String::new() } else { format!("return ({})", d.gives) };
            let body = format!("{back}(({of}*)this)->{}({given});", d.name);
            if n == 0 {
                later.push_str(&format!("__forceinline {} {class}::{}() {{ {body} }}\n", d.gives, d.name));
                *m = format!("__forceinline {m}");
            } else {
                *m = hand(d.gives, d.name, from..from + n, &body);
            }
        }
        members.extend(over.remove(class).unwrap_or_default());
    }
    out.insert_str(mark, &later);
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

/// Add a structure's members to those other files gave it; those of `made` that are of this
/// structure are declared already. Where two files declare one of the functions `within` this one
/// differently, the one that defines it (`defined`) is right; others can be had both ways.
fn gathered(
    l: &str,
    classes: &mut BTreeMap<String, Vec<String>>,
    within: &BTreeSet<String>,
    made: &BTreeMap<String, (String, usize, bool)>,
    defined: &str,
) -> bool {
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
    let class = name;
    let have = classes.entry(name.to_string()).or_default();
    for m in rest.trim_end_matches("};").split_inclusive(';').map(str::trim).filter(|m| !m.is_empty()) {
        let name = |m: &str| m.split_once('(').and_then(|(head, _)| words(head).filter(|w| w.0).last()).map(|w| w.1.to_string());
        let Some(n) = name(m) else {
            if !have.iter().any(|h| h == m) {
                have.push(m.to_string());
            }
            continue;
        };
        if made.get(&n).is_some_and(|d| d.0 == class) {
            continue;
        }
        let takes = |m: &str| m.split_once('(').map(|(_, t)| t.to_string());
        let same = |h: &str| {
            name(h).as_ref() == Some(&n) && (n == defined || within.contains(&n) || m.contains("virtual ") || h.contains("virtual ") || takes(h) == takes(m))
        };
        match have.iter().position(|h| same(h)) {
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

    /// Callees with a structure of their own, or that are constructors, once kept every caller of
    /// theirs from having them in front.
    #[test]
    fn a_callee_with_its_own_structures_goes_in_front() {
        let made = "struct Class_1 { int field_0; };\nstruct T0 {\n    int w[1];\n    ~T0();\n};\nstruct C_00000001 { int x0[1]; T0 m0; C_00000001(Class_1* a1); };\n\nC_00000001::C_00000001(Class_1* a1)\n{\n    ((Class_1*)this)->field_0 = 1;\n}\n";
        let caller = "struct Class_1 { int field_0; int sub_00000001(int); };\nstruct T0 { int w[2]; };\nvoid sub_00000002(Class_1* a1)\n{\n    a1->sub_00000001(3);\n}\n";
        let both = with_callees(caller, &[(1, made)]).unwrap_or_default();
        let at = |t: &str| both.find(t).unwrap_or_else(|| panic!("no {t} in\n{both}"));
        assert!(at("C_00000001::C_00000001(Class_1* a1)") < at("void sub_00000002"), "the callee comes first");
        assert!(both.contains("struct of_T0_00000001 {") && both.contains("struct T0 {"), "each has a structure of its own:\n{both}");
        // What the caller calls is the constructor, whatever it has it as.
        let hands = both.lines().find(|l| l.starts_with("struct Class_1 {")).unwrap_or_default();
        assert!(hands.contains("((C_00000001*)this)->sub_00000001("), "{both}");
        assert!(both.contains("this->C_00000001::C_00000001((Class_1*)a1)"), "{both}");
    }

    /// What's written as giving nothing back leaves something in the register that a caller uses.
    #[test]
    fn a_callee_gives_what_its_caller_uses() {
        let callee = "void sub_00000001(int a1)\n{\n    a1 = 2;\n}\n";
        let both = with_callees("int sub_00000001(int);\nint sub_00000002()\n{\n    return sub_00000001(3);\n}\n", &[(1, callee)]).unwrap_or_default();
        assert!(both.contains("int sub_00000001(int a1)\n") && !both.contains("void sub_00000001"), "{both}");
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

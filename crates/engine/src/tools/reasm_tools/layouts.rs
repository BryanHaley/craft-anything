//! How the original's compiler lays out the system's structures a function uses: each member's
//! offset, for reading what an address in the frame or past a pointer is.
//!
//! FDNY's sub_10003be0 stood at 117 of 125 for passing a whole DDSURFACEDESC2 where the original
//! passes the address of a member of it: its builder saw only `lea 0x50(%esp)`, with nothing to
//! say what lies there.

use super::headers::{Headers, members_in};
use super::hybrid::{Function, Record, Steps, compile_steps};
use super::run_env;
use object::{Object, ObjectSection, ObjectSymbol};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where the source that asks the compiler is made, under the split's folder.
const DIR: &str = "build-layout";
/// How long its compile may take.
const STEP: Duration = Duration::from_secs(30);
/// The most structures laid out for one function, members said of each, and structures deep.
const STRUCTURES: usize = 3;
const MEMBERS: usize = 80;
const DEEPEST: usize = 3;

/// A structure as the compiler lays it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub name: String,
    pub size: u64,
    /// Each member's offset and name, those of a structure in it by their path (`a.b`).
    pub members: Vec<(u64, String)>,
}

/// A member as its structure's text declares it: its name, and its type when it is a value of one.
#[derive(Debug, PartialEq, Eq)]
struct Member {
    name: String,
    ty: Option<String>,
}

/// The members in a structure's `body` (on one line, as [`members_in`] gives it), those of its
/// unnamed unions and structures among them.
fn members(body: &str) -> Vec<Member> {
    let mut out = Vec::new();
    let mut rest = body.trim();
    while !rest.is_empty() {
        let end = rest.find([';', '{']).unwrap_or(rest.len());
        if rest[end..].starts_with('{') {
            let mut depth = 0;
            let Some(close) = rest.char_indices().skip_while(|(i, _)| *i < end).find_map(|(i, c)| {
                depth += match c {
                    '{' => 1,
                    '}' => -1,
                    _ => 0,
                };
                (depth == 0).then_some(i)
            }) else {
                return out;
            };
            let after = &rest[close + 1..];
            let name = after[..after.find(';').unwrap_or(after.len())].trim();
            let inside = members(&rest[end + 1..close]);
            if name.is_empty() {
                out.extend(inside);
            } else if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.extend(inside.into_iter().map(|m| Member { name: format!("{name}.{}", m.name), ty: m.ty }));
            }
            rest = after[after.find(';').map_or(after.len(), |i| i + 1)..].trim_start();
            continue;
        }
        let one = rest[..end].trim();
        rest = rest.get(end + 1..).unwrap_or_default().trim_start();
        // A bit field has no address, and a pointer to a function no type to look into.
        if one.contains([':', '(', '#']) {
            continue;
        }
        let mut names = one.split(',');
        let Some(first) = names.next() else { continue };
        let words: Vec<&str> = first.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
        let bare = first.split('[').next().unwrap_or(first).trim_end();
        let Some(name) = bare.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().filter(|n| !n.is_empty()) else { continue };
        let value = !first.contains(['*', '[']) && !first.contains(" FAR ");
        let ty = words.iter().rev().nth(1).filter(|_| value && words.len() > 1).map(|t| (*t).to_string());
        out.push(Member { name: name.to_string(), ty: ty.clone() });
        for more in names {
            let name = more.split('[').next().unwrap_or(more).trim_matches(|c: char| c.is_whitespace() || c == '*');
            if !name.is_empty() {
                out.push(Member { name: name.to_string(), ty: ty.clone().filter(|_| !more.contains(['*', '['])) });
            }
        }
    }
    out
}

/// The members of the structure called `name` in the headers' `texts`, by its tag or as Microsoft's
/// headers tag it.
fn of_type(texts: &[String], name: &str) -> Option<Vec<Member>> {
    let tags = [name.to_string(), format!("_{name}"), format!("tag{name}")];
    let body = tags.iter().find_map(|tag| texts.iter().find_map(|t| members_in(t, tag)));
    body.map(|b| members(&b)).filter(|m| !m.is_empty())
}

/// Every member of `name` to ask of, by its path.
fn paths(texts: &[String], name: &str, before: &str, deep: usize, out: &mut Vec<String>) {
    for m in of_type(texts, name).unwrap_or_default() {
        if out.len() >= MEMBERS {
            return;
        }
        let path = format!("{before}{}", m.name);
        let had = out.len();
        if let Some(ty) = m.ty.filter(|t| deep < DEEPEST && t.chars().any(|c| c.is_ascii_uppercase())) {
            paths(texts, &ty, &format!("{path}."), deep + 1, out);
        }
        // One whose own members are said begins where the first of those does.
        if out.len() == had {
            out.push(path);
        }
    }
}

/// The layouts of the system's structures among `names` (types, and pointers to them as `LPX`),
/// the first of them first, as the split's compiler has them with the headers in place. Empty when
/// it can't be asked.
pub fn layouts(folder: &Path, record: Option<&Record>, headers: &Headers, names: &[String]) -> Vec<Layout> {
    let Some(record) = record else { return Vec::new() };
    let mut wanted: Vec<(String, Vec<String>)> = Vec::new();
    let names: Vec<&String> = names.iter().filter(|n| n.len() > 3 && !n.chars().any(|c| c.is_ascii_lowercase())).collect();
    if names.is_empty() || headers.in_place.is_empty() {
        return Vec::new();
    }
    let texts = headers.texts();
    for name in names {
        let pointed = ["LPC", "LP", "PC", "P"].iter().filter_map(|p| name.strip_prefix(p));
        for of in std::iter::once(name.as_str()).chain(pointed) {
            if wanted.len() == STRUCTURES || wanted.iter().any(|(n, _)| n == of) {
                break;
            }
            let mut all = Vec::new();
            paths(&texts, of, "", 1, &mut all);
            // One member is a wrapper, which has nothing to find a way in.
            if all.len() > 1 {
                wanted.push((of.to_string(), all));
                break;
            }
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }
    let all = ask(folder, record, headers, &wanted);
    if all.len() == wanted.len() || wanted.len() == 1 {
        return all;
    }
    // One the compiler won't have fails them all: each by itself.
    wanted.iter().flat_map(|one| ask(folder, record, headers, std::slice::from_ref(one))).collect()
}

/// Compiles a source that holds the sizes and offsets of `wanted`, and reads them from its object.
fn ask(folder: &Path, record: &Record, headers: &Headers, wanted: &[(String, Vec<String>)]) -> Vec<Layout> {
    let mut text: String = headers.in_place.iter().map(|h| format!("#include <{h}>\n")).collect();
    text.push_str("#include <stddef.h>\n");
    for (n, (name, members)) in wanted.iter().enumerate() {
        let each: String = members.iter().map(|m| format!(", offsetof({name}, {m})")).collect();
        text.push_str(&format!("unsigned int craft_layout_{n}[] = {{ sizeof({name}){each} }};\n"));
    }
    let dir = folder.join(DIR);
    let source = dir.join("layout.c");
    let read = || -> Option<Vec<Layout>> {
        std::fs::create_dir_all(&dir).ok()?;
        std::fs::write(&source, &text).ok()?;
        let f = Function { entry: 0, name: "layout".into(), source: source.display().to_string(), symbol: "layout".into(), from: "c".into() };
        let Steps { steps, object, env } = compile_steps(folder, record, &f, &format!("{DIR}/layout"), &[]).ok()?;
        let cancel: craft_anything_platform::process::Cancel = Arc::new(|| false);
        for (argv, runs, _) in &steps {
            if run_env(argv, runs, folder, &env, Instant::now() + STEP, &cancel).ok()?.failed.is_some() {
                return None;
            }
        }
        offsets(&std::fs::read(folder.join(object)).ok()?, wanted)
    };
    let out = read().unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

/// The numbers `craft_layout_<n>` hold in `object`, put to the members they are of.
fn offsets(object: &[u8], wanted: &[(String, Vec<String>)]) -> Option<Vec<Layout>> {
    let file = object::File::parse(object).ok()?;
    let number = |b: &[u8; 4]| u64::from(if file.is_little_endian() { u32::from_le_bytes(*b) } else { u32::from_be_bytes(*b) });
    let mut out = Vec::new();
    for (n, (name, members)) in wanted.iter().enumerate() {
        let of = format!("craft_layout_{n}");
        let symbol = file.symbols().find(|s| s.is_definition() && s.name().is_ok_and(|s| s.trim_start_matches('_') == of))?;
        let section = file.section_by_index(symbol.section_index()?).ok()?;
        let at = usize::try_from(symbol.address().checked_sub(section.address())?).ok()?;
        let data = section.data().ok()?.get(at..)?;
        let numbers: Vec<u64> = data.as_chunks::<4>().0.iter().take(members.len() + 1).map(number).collect();
        let (size, of) = numbers.split_first().filter(|(_, of)| of.len() == members.len())?;
        out.push(Layout { name: name.clone(), size: *size, members: of.iter().copied().zip(members.iter().cloned()).collect() });
    }
    Some(out)
}

/// The types `texts` name, each once, in the order they are named.
pub fn types_named<'a>(texts: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in texts.flat_map(|t| t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))) {
        if w.starts_with(|c: char| c.is_ascii_uppercase()) && !out.iter().any(|o| o == w) {
            out.push(w.to_string());
        }
    }
    out
}

impl Layout {
    /// The layout in a line: those at one offset together, the later ones without what they share.
    pub fn said(&self) -> String {
        let mut at: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
        for (offset, member) in &self.members {
            at.entry(*offset).or_default().push(member);
        }
        let each: Vec<String> = at
            .iter()
            .map(|(offset, names)| {
                let mut said = format!("{offset:#x} {}", names[0]);
                let before = names[0].rfind('.').map_or("", |i| &names[0][..=i]);
                for more in &names[1..] {
                    said.push('/');
                    said.push_str(more.strip_prefix(before).unwrap_or(more));
                }
                said
            })
            .collect();
        format!("{}, {:#x} bytes: {}", self.name, self.size, each.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_structures_members_are_named_with_those_of_its_unnamed_unions() {
        let text = "struct _D { DWORD a, *b; union { LONG c; struct { WORD lo; WORD hi; } parts; } DUMMYUNIONNAMEN(1); BYTE d[4]; int bit : 3; void (*f)(int); PF pf; };";
        let of = members(&members_in(text, "_D").unwrap());
        assert_eq!(of.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["a", "b", "c", "parts.lo", "parts.hi", "d", "pf"]);
        let l = Layout { name: "D".into(), size: 12, members: vec![(0, "a".into()), (4, "p.x".into()), (4, "p.y".into()), (4, "z".into())] };
        assert_eq!(l.said(), "D, 0xc bytes: 0x0 a, 0x4 p.x/y/z");
        assert_eq!(types_named(["RECT r; f(LPRECT)", "HWND w; RECT q"].into_iter()), ["RECT", "LPRECT", "HWND"]);
        let ty = |n: &str| of.iter().find(|m| m.name == n).and_then(|m| m.ty.as_deref());
        assert_eq!((ty("pf"), ty("b"), ty("d")), (Some("PF"), None, None));
    }
}

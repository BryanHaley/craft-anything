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
/// The most other members of a union said at one place.
const SAID: usize = 3;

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
        let f = Function {
            entry: 0,
            name: "layout".into(),
            source: source.display().to_string(),
            symbol: "layout".into(),
            from: "c".into(),
            alone: false,
            end: None,
            copies: BTreeMap::new(),
        };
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

/// A number as the assembly writes it (`0x7c`, `-8`).
fn number(text: &str) -> Option<i64> {
    let (sign, digits) = text.trim().strip_prefix('-').map_or((1, text.trim()), |d| (-1, d));
    let n = digits.strip_prefix("0x").map_or_else(|| digits.parse().ok(), |h| i64::from_str_radix(h, 16).ok())?;
    Some(sign * n)
}

/// Where in the frame an operand is: whether from %ebp, and how far, with `pushed` bytes on the
/// stack since the function began.
fn slot(operand: &str, pushed: i64) -> Option<(bool, i64)> {
    let (far, register) = operand.trim().split_once('(')?;
    let far = if far.trim().is_empty() { 0 } else { number(far)? };
    match register.trim_end_matches(')') {
        "%esp" => Some((false, far - pushed)),
        "%ebp" => Some((true, far)),
        _ => None,
    }
}

/// What a function's `asm` reaches in the frame that lies in one of the system's structures there,
/// by its line. A structure is where a block of its size is cleared (`rep stos`), or its size put
/// in its first member, as Windows has it. `cleaned` says how many bytes of arguments the call on
/// a line takes off the stack itself.
///
/// FDNY's builder, given a DDSURFACEDESC2's layout, took 0x50(%esp) for the member at 0x50 in
/// eight answers of eight: the structure is at 8(%esp).
pub fn in_the_frame(asm: &str, layouts: &[Layout], cleaned: &dyn Fn(usize) -> Option<i64>) -> BTreeMap<usize, String> {
    let mut pushed = 0i64;
    // How much is pushed where a jump goes, for a label after code that doesn't run on into it.
    let mut at_label: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut runs_on = true;
    let (mut edi, mut ecx) = (None, None);
    let mut places: Vec<(bool, i64, &Layout)> = Vec::new();
    let mut reached: Vec<(usize, (bool, i64))> = Vec::new();
    let codes: Vec<&str> = asm.lines().map(|text| text.split_once("*/").map_or(text, |(_, c)| c).split("/*").next().unwrap_or_default().trim()).collect();
    // What was pushed since the last call: the next one's arguments.
    let mut arguments = 0;
    for (line, code) in codes.iter().copied().enumerate() {
        if let Some(label) = code.strip_suffix(':') {
            match at_label.get(label.trim_start_matches('.')) {
                // What the code before it pushed is on another way through.
                Some((at, given)) if !runs_on => (pushed, arguments, runs_on) = (*at, *given, true),
                _ => {}
            }
            continue;
        }
        if code.is_empty() || code.starts_with('.') || !runs_on {
            continue;
        }
        let (word, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        let rest = rest.trim();
        // A comma inside brackets is an address's own.
        let cut = rest.char_indices().scan(0, |depth, (i, c)| {
            *depth += i32::from(c == '(') - i32::from(c == ')');
            Some((i, c, *depth))
        });
        let comma = cut.filter(|(_, c, depth)| *c == ',' && *depth == 0).map(|(i, _, _)| i).last();
        let (from, to) = comma.map_or((rest, ""), |i| (&rest[..i], &rest[i + 1..]));
        for operand in [from, to] {
            if let Some(place) = slot(operand.trim_start_matches('*'), pushed) {
                reached.push((line, place));
            }
        }
        let given = from.strip_prefix('$').and_then(number);
        match word {
            "push" | "pushl" => (pushed, arguments) = (pushed + 4, arguments + 4),
            "pop" | "popl" => pushed -= 4,
            "sub" | "subl" if to == "%esp" => pushed += given.unwrap_or(0),
            "add" | "addl" if to == "%esp" => pushed -= given.unwrap_or(0),
            "call" | "calll" => {
                // One through a pointer that nothing is known of is the system's or an object's,
                // which take off their own, unless the caller does so next.
                let caller_does = || codes[line + 1..].iter().find(|c| !c.is_empty()).is_some_and(|c| c.starts_with("add") && c.ends_with(",%esp"));
                let own = cleaned(line).or_else(|| (rest.starts_with('*') && !caller_does()).then_some(arguments));
                pushed -= own.unwrap_or(0);
                arguments = 0;
            }
            "ret" | "retl" => runs_on = false,
            _ if word.starts_with('j') => {
                at_label.entry(rest.trim_start_matches('.').to_string()).or_insert((pushed, arguments));
                runs_on = !word.starts_with("jmp");
            }
            "lea" if to == "%edi" => edi = slot(from, pushed),
            "mov" | "movl" if to == "%ecx" => ecx = given,
            "rep" => {
                if let (Some((ebp, at)), Some(n)) = (edi, ecx) {
                    // The first of it may be cleared by itself.
                    for l in layouts {
                        let size = i64::try_from(l.size).unwrap_or(i64::MAX);
                        if let Some(before) = [0, 4].into_iter().find(|b| n * 4 + b == size) {
                            places.push((ebp, at - before, l));
                        }
                    }
                }
            }
            "mov" | "movl" => {
                if let (Some(n), Some((ebp, at))) = (given, slot(to, pushed)) {
                    let sized = |l: &&Layout| i64::try_from(l.size) == Ok(n) && l.members.first().is_some_and(|(at, m)| *at == 0 && m.ends_with("Size"));
                    places.extend(layouts.iter().filter(sized).map(|l| (ebp, at, l)));
                }
            }
            _ => {}
        }
    }
    places.sort_by_key(|(ebp, at, l)| (*ebp, *at, l.name.clone()));
    places.dedup_by_key(|(ebp, at, l)| (*ebp, *at, l.name.clone()));
    let mut out = BTreeMap::new();
    for (line, (ebp, at)) in reached {
        let within: Vec<(i64, &Layout)> = places
            .iter()
            .filter(|(e, start, l)| *e == ebp && (*start..*start + i64::try_from(l.size).unwrap_or(0)).contains(&at))
            .map(|(_, start, l)| (at - start, *l))
            .collect();
        // Two that lie over one another say nothing.
        if let [(far, l)] = within.as_slice() {
            let members: Vec<&str> = l.members.iter().filter(|(o, _)| i64::try_from(*o) == Ok(*far)).map(|(_, m)| m.as_str()).collect();
            if let Some(first) = members.first() {
                let whole = if *far == 0 { format!("the {} itself, or its ", l.name) } else { format!("{:#x} into the {}: ", far, l.name) };
                let more = if members.len() > 1 + SAID { "…" } else { "" };
                let others = if members.len() > 1 {
                    format!(" (or {}{more})", members[1..].iter().take(SAID).copied().collect::<Vec<_>>().join(", "))
                } else {
                    String::new()
                };
                out.insert(line, format!("{whole}{first}{others}"));
            }
        }
    }
    out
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
    fn a_frames_places_are_named_by_the_structure_there() {
        let l = Layout {
            name: "DESC".into(),
            size: 0x20,
            members: vec![(0, "dwSize".into()), (4, "dwFlags".into()), (0x18, "pf.dwSize".into()), (0x18, "dwFVF".into())],
        };
        let asm = "f:\n/* 1 */\tsub $0x84,%esp\n/* 2 */\tpush %edi\n/* 3 */\tmov $8,%ecx\n/* 4 */\tlea 8(%esp),%edi\n/* 5 */\trep stos %eax,(%edi)\n/* 6 */\tlea 0x20(%esp),%edx\n/* 7 */\tpush %edx\n/* 8 */\tmovl $1,0x10(%esp)\n/* 9 */\tcalll *8(%ecx)\n/* a */\tcmpl $0x20,0x20(%esp)\n/* b */\tje .L_1\n/* c */\tpush %eax\n/* d */\tret\n.L_1:\n/* e */\tlea 8(%esp),%eax\n/* f */\tmov 0x40(%esp),%eax\n";
        let said = in_the_frame(asm, std::slice::from_ref(&l), &|line| (line == 9).then_some(4));
        let expected = [
            (4, "the DESC itself, or its dwSize"),
            (6, "0x18 into the DESC: pf.dwSize (or dwFVF)"),
            (8, "0x4 into the DESC: dwFlags"),
            (10, "0x18 into the DESC: pf.dwSize (or dwFVF)"),
            (15, "the DESC itself, or its dwSize"),
        ];
        assert_eq!(said.iter().map(|(l, s)| (*l, s.as_str())).collect::<Vec<_>>(), expected);
        // A call nothing is known of takes off its own, unless the caller does next.
        let after = |next: &str| {
            let asm = format!("\tmovl $0x20,8(%esp)\n\tpush %eax\n\tpush %ecx\n\tcalll *0x58(%edx)\n{next}\tmov 0xc(%esp),%eax\n");
            in_the_frame(&asm, std::slice::from_ref(&l), &|_| None).into_iter().next_back().map(|(_, s)| s)
        };
        assert_eq!(after("").as_deref(), Some("0x4 into the DESC: dwFlags"));
        assert_eq!(after("\tadd $8,%esp\n").as_deref(), Some("0x4 into the DESC: dwFlags"));
        // What was pushed on a way that jumped off isn't the next call's.
        let asm =
            "\tmovl $0x20,8(%esp)\n\tje .L_2\n\tpush %eax\n\tpush %ecx\n\tjmp .L_3\n.L_2:\n\tpush %eax\n\tcalll *0x58(%edx)\n\tmov 0xc(%esp),%eax\n\tret\n";
        assert_eq!(in_the_frame(asm, std::slice::from_ref(&l), &|_| None).get(&8).map(String::as_str), Some("0x4 into the DESC: dwFlags"));
        // Its size put in its first member says where one is too, from %ebp as well.
        let said = in_the_frame("/* 1 */\tmovl $0x20,-0x40(%ebp)\n/* 2 */\tmov -0x3c(%ebp),%eax\n", std::slice::from_ref(&l), &|_| None);
        assert_eq!(said.get(&1).map(String::as_str), Some("0x4 into the DESC: dwFlags"));
        assert!(in_the_frame("/* 2 */\tmov 4(%esp),%eax\n", &[l], &|_| None).is_empty());
    }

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

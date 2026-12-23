//! What the compiler's own headers say of a function's calls. A program that calls an object of
//! another library's (a Direct3D surface) does it through the object's table of functions, so its
//! code has only an offset: `call *0x58(%eax)`. The library's header lists that table in order,
//! each method with its parameters, so the offset and how many arguments are pushed name it.
//!
//! FDNY's builder had `Windows.h`, `DDraw.h` and `D3D.h` in place from the start and wasn't told:
//! it made up a type for the surface and failed on calls through it for four sessions.

use super::hybrid::{Record, compiler_env};
use super::small_model::HEADER;
use crate::compilers::Runs;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The biggest header read, and the most methods named for one call.
const HEADER_BYTES: u64 = 8 << 20;
const METHODS: usize = 6;

/// The headers that declare what a Windows library gives, in the order they are included. One is
/// named only when the compiler has it.
const LIBRARY_HEADERS: &[(&str, &[&str])] = &[
    ("kernel32.dll", &["windows.h"]),
    ("user32.dll", &["windows.h"]),
    ("gdi32.dll", &["windows.h"]),
    ("advapi32.dll", &["windows.h"]),
    ("shell32.dll", &["windows.h", "shellapi.h"]),
    ("comctl32.dll", &["windows.h", "commctrl.h"]),
    ("comdlg32.dll", &["windows.h", "commdlg.h"]),
    ("ole32.dll", &["windows.h", "objbase.h"]),
    ("winmm.dll", &["windows.h", "mmsystem.h"]),
    ("wsock32.dll", &["windows.h", "winsock.h"]),
    ("ws2_32.dll", &["winsock2.h", "windows.h"]),
    ("ddraw.dll", &["windows.h", "ddraw.h", "d3d.h"]),
    ("d3d8.dll", &["windows.h", "d3d8.h"]),
    ("d3d9.dll", &["windows.h", "d3d9.h"]),
    ("dsound.dll", &["windows.h", "dsound.h"]),
    ("dinput.dll", &["windows.h", "dinput.h"]),
    ("dinput8.dll", &["windows.h", "dinput.h"]),
    ("dplayx.dll", &["windows.h", "dplay.h"]),
    ("opengl32.dll", &["windows.h", "gl/gl.h"]),
];

/// The system's headers for a split: those its shared header includes, and others the libraries it
/// imports from have, on the compiler's path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    pub in_place: Vec<String>,
    pub more: Vec<String>,
    files: Vec<PathBuf>,
    /// Where the compiler looks for them.
    folders: Vec<PathBuf>,
}

/// The most files read for what a header and those it includes define.
const FILES: usize = 300;

/// A call through an object's table: the offset in it, the arguments pushed (the object among
/// them), and the methods the headers have there with as many, each as the call C makes of it:
/// `IDirectDrawSurface7 *object: object->lpVtbl->GetSurfaceDesc(object, LPDDSURFACEDESC2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCall {
    pub offset: u64,
    pub arguments: usize,
    pub methods: Vec<String>,
    /// The methods' names alone.
    names: Vec<String>,
    /// Every interface that has one of them there, each version its own.
    interfaces: BTreeSet<String>,
}

/// The folders the split's compiler looks for `<…>` headers in, when it runs here.
fn include_folders(record: &Record) -> Vec<PathBuf> {
    let Some(runs @ Runs::Host) = Runs::parse(&record.compiler.runs_in) else { return Vec::new() };
    let env = compiler_env(&record.compiler.program, &runs, &record.env);
    let listed = env.iter().find(|(k, _)| k.eq_ignore_ascii_case("INCLUDE")).map(|(_, v)| v.as_str()).unwrap_or_default();
    // Those of its flags too (`/I dir`, `-Idir`).
    let flags: Vec<&str> = record.flags.iter().chain(&record.extra_flags).map(String::as_str).collect();
    let given = flags.iter().enumerate().filter_map(|(i, f)| match f.strip_prefix("/I").or_else(|| f.strip_prefix("-I"))? {
        "" => flags.get(i + 1).copied(),
        dir => Some(dir),
    });
    std::env::split_paths(listed).chain(given.map(PathBuf::from)).filter(|p| !p.as_os_str().is_empty()).collect()
}

/// The system's headers for the split at `folder`, whose imports are from `libraries`.
pub fn headers_of<'a>(folder: &Path, record: Option<&Record>, libraries: impl Iterator<Item = &'a str>) -> Headers {
    let Some(record) = record else { return Headers::default() };
    let folders = include_folders(record);
    let find = |name: &str| folders.iter().map(|d| d.join(name)).find(|p| p.is_file());
    let text = std::fs::read_to_string(folder.join(HEADER)).unwrap_or_default();
    let mut out = Headers { folders: folders.clone(), ..Headers::default() };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let included = text.lines().filter_map(|l| l.trim().strip_prefix("#include")?.trim().strip_prefix('<')?.split('>').next());
    for name in included {
        if seen.insert(name.to_ascii_lowercase()) {
            out.in_place.push(name.to_string());
            out.files.extend(find(name));
        }
    }
    let wanted: BTreeSet<String> = libraries.map(str::to_ascii_lowercase).collect();
    for name in LIBRARY_HEADERS.iter().filter(|(l, _)| wanted.contains(*l)).flat_map(|(_, h)| h.iter()) {
        if !seen.contains(*name)
            && let Some(file) = find(name)
        {
            seen.insert((*name).to_string());
            out.more.push((*name).to_string());
            out.files.push(file);
        }
    }
    out
}

/// What is between the braces of `struct name { … }` (or a union or class) in `text`, on one line.
pub(super) fn members_in(text: &str, name: &str) -> Option<String> {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).find_map(|(at, _)| {
        let before = text[..at].trim_end();
        if !["struct", "union", "class"].iter().any(|k| before.strip_suffix(k).is_some_and(|b| !b.ends_with(part))) || text[..at].ends_with(part) {
            return None;
        }
        let body = text[at + name.len()..].trim_start().strip_prefix('{')?;
        let mut depth = 1;
        let (end, _) = body.char_indices().find(|(_, c)| {
            depth += match c {
                '{' => 1,
                '}' => -1,
                _ => 0,
            };
            depth == 0
        })?;
        // The names Microsoft's headers give an unnamed union or structure only where a compiler
        // can't do without: FDNY's builder read `DUMMYUNIONNAMEN(1)` as a member `u1`, three times.
        let unnamed = regex::Regex::new(r"\s*\bDUMMY(?:UNION|STRUCT)NAME(?:N?\(\d+\)|\d*)").ok()?;
        let one_line = body[..end].split_whitespace().collect::<Vec<_>>().join(" ");
        Some(unnamed.replace_all(&one_line, "").into_owned())
    })
}

/// Whether a header's `text` declares a function `name`: its type before it, and only a `;` after
/// its parameters. A call of it, in a macro or an inline function, isn't that.
fn declares_function(text: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        let (before, after) = (&text[..at], text[at + name.len()..].trim_start());
        let typed = before.trim_end();
        let line = text[..at].rsplit('\n').next().unwrap_or_default().trim_start();
        let is_type = typed.ends_with(|c: char| part(c) || c == '*') && !typed.ends_with("return") && typed.len() < before.len();
        let after_type = is_type || (typed.ends_with('*') && !before.ends_with(part));
        let closed = after.strip_prefix('(').and_then(|a| {
            let mut depth = 1;
            let end = a.char_indices().find(|(_, c)| {
                depth += match c {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                depth == 0
            })?;
            Some(a[end.0 + 1..].trim_start().starts_with(';'))
        });
        after_type && !line.starts_with('#') && closed == Some(true)
    })
}

impl Headers {
    /// Of `names`, the types those in place define, in themselves or in a header they include.
    pub fn types_defined(&self, names: &BTreeSet<String>) -> BTreeSet<String> {
        self.found(names, defines_type)
    }

    /// Of `names`, the functions those in place declare, in themselves or in a header they include.
    pub fn functions_declared(&self, names: &BTreeSet<String>) -> BTreeSet<String> {
        self.found(names, declares_function)
    }

    /// Of `names`, those `is_in` finds in the text of a header in place or one it includes.
    fn found(&self, names: &BTreeSet<String>, is_in: fn(&str, &str) -> bool) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        self.read(|text| {
            out.extend(names.iter().filter(|n| !out.contains(*n) && is_in(text, n)).cloned().collect::<Vec<_>>());
            out.len() == names.len()
        });
        out
    }

    /// The names in the headers in place nearest to one they haven't got: those that begin most like
    /// it, no fewer than half of it, the shortest of them first.
    pub fn names_like(&self, name: &str) -> Vec<String> {
        const SHOWN: usize = 6;
        let mut found: BTreeSet<(std::cmp::Reverse<usize>, usize, String)> = BTreeSet::new();
        self.read(|text| {
            for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                let alike = word.bytes().zip(name.bytes()).take_while(|(a, b)| a == b).count();
                if alike * 2 >= name.len() && word != name {
                    found.insert((std::cmp::Reverse(alike), word.len(), word.to_string()));
                }
            }
            false
        });
        found.into_iter().take(SHOWN).map(|(_, _, w)| w).collect()
    }

    /// The methods of the interface `name`, in the order of its table.
    pub fn methods_of(&self, name: &str) -> Option<Vec<String>> {
        self.interfaces().remove(name).map(|m| m.into_iter().map(|m| m.name).collect())
    }

    /// Whether the compiler has a header of that name, in a folder of its own or the split's.
    pub fn has(&self, split: &Path, name: &str) -> bool {
        // With no folders known, there is nothing to say it by.
        self.folders.is_empty() || split.join("include").join(name).is_file() || self.folders.iter().any(|d| d.join(name).is_file())
    }

    /// The members of the structure `name`, as a header in place or one it includes defines it.
    pub fn members_of(&self, name: &str) -> Option<String> {
        let mut out = None;
        self.read(|text| {
            out = members_in(text, name);
            out.is_some()
        });
        out
    }

    /// The text, without comments, of every header in place and each they include.
    pub fn texts(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.read(|text| {
            out.push(text.to_string());
            false
        });
        out
    }

    /// Gives `see` the text, without comments, of each header in place and each they include,
    /// until it has what it wants.
    fn read(&self, mut see: impl FnMut(&str) -> bool) {
        // Those in place are found first in `files`.
        let mut next: Vec<PathBuf> = self.files.iter().take(self.in_place.len()).rev().cloned().collect();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(file) = next.pop() {
            let name = file.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if seen.len() >= FILES || !seen.insert(name) || !std::fs::metadata(&file).is_ok_and(|m| m.len() <= HEADER_BYTES) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&file) else { continue };
            let text = super::hybrid::strip_comments(&String::from_utf8_lossy(&bytes));
            if see(&text) {
                return;
            }
            for line in text.lines() {
                let Some(rest) = line.trim_start().strip_prefix('#').and_then(|l| l.trim_start().strip_prefix("include")) else { continue };
                let included = rest.trim().trim_start_matches(['<', '"']).split(['>', '"']).next().unwrap_or_default();
                let beside = file.parent().map(|d| d.join(included));
                next.extend(beside.into_iter().chain(self.folders.iter().map(|d| d.join(included))).find(|p| p.is_file()));
            }
        }
    }

    /// The interfaces they declare: each one's methods in the order of its table.
    fn interfaces(&self) -> BTreeMap<String, Vec<Method>> {
        let mut out = BTreeMap::new();
        for f in &self.files {
            if std::fs::metadata(f).is_ok_and(|m| m.len() <= HEADER_BYTES)
                && let Ok(bytes) = std::fs::read(f)
            {
                out.extend(interfaces(&String::from_utf8_lossy(&bytes)));
            }
        }
        out
    }

    /// The calls through an object's table in a function's disassembly that these headers have a
    /// method for.
    pub fn table_calls(&self, asm: &str) -> Vec<TableCall> {
        let mut out: Vec<TableCall> = Vec::new();
        for (_, call) in self.named_calls(asm) {
            if !out.contains(&call) {
                out.push(call);
            }
        }
        out
    }

    /// `asm` with what these headers and the import `slots` say of a line written after it: the
    /// method a call through a table is, the function a slot's address is of, and the one a register
    /// loaded from a slot calls. Said apart from the assembly, FDNY's builder didn't connect them.
    pub fn annotated(&self, asm: &str, slots: &BTreeMap<u64, (String, Option<String>)>, strings: &BTreeMap<u64, String>) -> String {
        let named: BTreeMap<usize, TableCall> = self.named_calls(asm).into_iter().collect();
        let slot = |code: &str| -> Option<&str> {
            let hex: String = code.split_once("A_")?.1.chars().take_while(char::is_ascii_hexdigit).collect();
            slots.get(&u64::from_str_radix(&hex, 16).ok()?).map(|(n, _)| n.as_str())
        };
        let mut held: BTreeMap<&str, &str> = BTreeMap::new();
        let mut out = String::with_capacity(asm.len() + 512);
        for (i, line) in asm.lines().enumerate() {
            out.push_str(line);
            let code = line.split_once("*/").map_or(line, |(_, c)| c).trim();
            let (word, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
            let to = rest.rsplit(',').next().unwrap_or_default().trim();
            let said = if let Some(call) = named.get(&i) {
                Some(call.names.join(" or "))
            } else if word.starts_with("call") {
                slot(rest).or_else(|| held.get(rest.trim().trim_start_matches('*')).copied()).map(str::to_string)
            } else {
                let text = address_given(rest).and_then(|a| strings.get(&a)).map(|s| shortened(s));
                slot(rest).map(|n| format!("the address of {n}")).or(text)
            };
            if !word.starts_with(['c', 't']) && !word.starts_with("push") && to.starts_with('%') {
                match slot(rest).filter(|_| word.starts_with("mov")) {
                    Some(n) => held.insert(to, n),
                    None => held.remove(to),
                };
            }
            if let Some(said) = said {
                out.push_str(&format!(" /* {said} */"));
            }
            out.push('\n');
        }
        out
    }

    /// How many bytes of arguments each call through an object's table takes off the stack, by its
    /// line: all of them, as every method of these interfaces does.
    pub fn cleaned(&self, asm: &str) -> BTreeMap<usize, i64> {
        self.named_calls(asm).into_iter().map(|(line, c)| (line, i64::try_from(c.arguments * 4).unwrap_or(0))).collect()
    }

    /// The interface of each object the function keeps a pointer to in the program's data, by the
    /// pointer's address: the newest that has every method called through it, when they are all of
    /// one interface and its versions. FDNY's builder kept to an earlier answer's made-up type for
    /// its surfaces, which the calls made on them settle.
    pub fn objects(&self, asm: &str) -> BTreeMap<u64, String> {
        /// What a register holds: the object at an address in the data, or that object's table.
        #[derive(Clone, Copy)]
        enum Held {
            Object(u64),
            Table(u64),
        }
        let named: BTreeMap<usize, TableCall> = self.named_calls(asm).into_iter().collect();
        let mut held: BTreeMap<&str, Held> = BTreeMap::new();
        let mut fits: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
        for (i, line) in asm.lines().enumerate() {
            let code = line.split_once("*/").map_or(line, |(_, c)| c).trim();
            let (word, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
            if word.starts_with("call") {
                let through = rest.split_once('(').and_then(|(_, r)| r.trim().strip_suffix(')'));
                if let (Some(call), Some(Held::Table(at))) = (named.get(&i), through.and_then(|r| held.get(r)).copied()) {
                    fits.entry(at).and_modify(|f| f.retain(|n| call.interfaces.contains(n))).or_insert_with(|| call.interfaces.clone());
                }
                // What a call leaves in these is its own.
                for r in ["%eax", "%ecx", "%edx"] {
                    held.remove(r);
                }
                continue;
            }
            let Some((from, to)) = rest.rsplit_once(',').map(|(f, t)| (f.trim(), t.trim())).filter(|(_, t)| t.starts_with('%')) else { continue };
            if ["cmp", "test", "push"].iter().any(|w| word.starts_with(w)) {
                continue;
            }
            let moved = ["mov", "movl", "mov.s"].contains(&word);
            let now = match from {
                _ if !moved => None,
                f if f.starts_with("A_") => u64::from_str_radix(&f[2..], 16).ok().map(Held::Object),
                f if f.starts_with('%') => held.get(f).copied(),
                f => match f.strip_prefix('(').and_then(|r| r.strip_suffix(')')).and_then(|r| held.get(r)) {
                    Some(Held::Object(at)) => Some(Held::Table(*at)),
                    _ => None,
                },
            };
            match now {
                Some(h) => held.insert(to, h),
                None => held.remove(to),
            };
        }
        let version = |n: &str| n[n.trim_end_matches(|c: char| c.is_ascii_digit()).len()..].parse::<u32>().unwrap_or(1);
        fits.into_iter()
            .filter(|(_, f)| f.iter().map(|n| n.trim_end_matches(|c: char| c.is_ascii_digit())).collect::<BTreeSet<_>>().len() == 1)
            .filter_map(|(at, f)| Some((at, f.into_iter().max_by_key(|n| version(n))?)))
            .collect()
    }

    /// Each line that calls through an object's table, with its call.
    fn named_calls(&self, asm: &str) -> Vec<(usize, TableCall)> {
        let calls = calls_through_tables(asm);
        if calls.is_empty() {
            return Vec::new();
        }
        let interfaces = self.interfaces();
        let mut out: Vec<(usize, TableCall)> = Vec::new();
        for (line, offset, least, most) in calls {
            let Ok(slot) = usize::try_from(offset / 4) else { continue };
            let there = interfaces.iter().filter_map(|(i, methods)| methods.get(slot).map(|m| (i, m, m.parameters.len() + 1)));
            let fit: Vec<(&String, &Method, usize)> = there.filter(|(_, _, n)| (least..=most).contains(n)).collect();
            // The registers saved aren't arguments, unless no method fits without them.
            let arguments = fit.iter().map(|(_, _, n)| *n).min().unwrap_or(least);
            // An interface's versions together (`ISurface`, `ISurface4`, `ISurface7`), by the newest.
            let mut families: BTreeMap<(&str, &str), Vec<(u32, &Method)>> = BTreeMap::new();
            for (interface, method, _) in fit.iter().filter(|(_, _, n)| *n == arguments) {
                let family = interface.trim_end_matches(|c: char| c.is_ascii_digit());
                families.entry((family, &method.name)).or_default().push((interface[family.len()..].parse().unwrap_or(1), method));
            }
            let having: BTreeSet<String> = fit.iter().filter(|(_, _, n)| *n == arguments).map(|(i, _, _)| (*i).clone()).collect();
            let names: BTreeSet<String> = families.keys().take(METHODS).map(|(_, m)| (*m).to_string()).collect();
            let methods = families.into_iter().take(METHODS).map(|((family, method), mut versions)| {
                versions.sort_unstable_by_key(|(v, _)| std::cmp::Reverse(*v));
                let of = |v: u32| if v == 1 { family.to_string() } else { format!("{family}{v}") };
                let newest = versions.first().map(|(v, _)| of(*v)).unwrap_or_default();
                let parameters: String = versions.first().map(|(_, m)| m.parameters.iter().map(|p| format!(", {p}")).collect()).unwrap_or_default();
                let older: Vec<String> = versions.iter().skip(1).map(|(v, _)| of(*v)).collect();
                let older = if older.is_empty() { String::new() } else { format!(" (or {} *)", older.join(" *, ")) };
                format!("{newest} *object{older}: object->lpVtbl->{method}(object{parameters})")
            });
            let call = TableCall { offset, arguments, methods: methods.collect(), names: names.into_iter().collect(), interfaces: having };
            if !call.methods.is_empty() {
                out.push((line, call));
            }
        }
        out
    }
}

/// Each `call *0x58(%eax)` in x86 assembly as the split writes it: its line, the offset, and the least and
/// most arguments it can have: what is pushed since the call before it, less the registers a
/// function saves before its first call.
fn calls_through_tables(asm: &str) -> Vec<(usize, u64, usize, usize)> {
    let mut out = Vec::new();
    let (mut pushed, mut saves) = (0usize, 0usize);
    let mut saved: BTreeSet<&str> = BTreeSet::new();
    let mut called = false;
    for (i, line) in asm.lines().enumerate() {
        // `/* 1000424f */	calll *0x58(%eax)`
        let code = line.split_once("*/").map_or(line, |(_, c)| c).trim();
        let (word, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        let rest = rest.trim();
        match word {
            "push" | "pushl" => {
                pushed += 1;
                saves += usize::from(!called && ["%ebx", "%esi", "%edi", "%ebp"].contains(&rest) && saved.insert(rest));
            }
            "call" | "calll" => {
                if let Some(offset) = table_offset(rest) {
                    out.push((i, offset, pushed.saturating_sub(saves).max(1), pushed));
                }
                (pushed, saves) = (0, 0);
                called = true;
            }
            _ => {}
        }
    }
    out
}

/// The address an operand gives as itself, not what is there: `$A_10017830`.
fn address_given(operands: &str) -> Option<u64> {
    let hex: String = operands.split_once("$A_")?.1.chars().take_while(char::is_ascii_hexdigit).collect();
    u64::from_str_radix(&hex, 16).ok()
}

/// A string as C writes it, its beginning when it is long.
fn shortened(text: &str) -> String {
    let short: String = text.chars().take(60).collect();
    format!("{:?}{}", short, if short.len() < text.len() { "…" } else { "" }).replace("*/", "* /")
}

/// The offset in `*0x58(%eax)`: through a register and nothing else.
fn table_offset(operand: &str) -> Option<u64> {
    let (offset, register) = operand.strip_prefix('*')?.split_once('(')?;
    let register = register.strip_suffix(')')?;
    if !register.starts_with('%') || register.contains(',') || ["%esp", "%ebp"].contains(&register) {
        return None;
    }
    match offset {
        "" => Some(0),
        o => o.strip_prefix("0x").map_or_else(|| o.parse().ok(), |h| u64::from_str_radix(h, 16).ok()).filter(|o| o.is_multiple_of(4)),
    }
}

/// Whether a header's `text` defines a type called `name`: a structure with its body, an interface,
/// or the name a typedef gives.
fn defines_type(text: &str, name: &str) -> bool {
    if !text.contains(name) {
        return false;
    }
    let n = regex::escape(name);
    regex::Regex::new(&format!(
        r"\b(?:struct|union|enum|class)\s+{n}\s*\{{|\bDECLARE_INTERFACE_?\s*\(\s*{n}\b|\}}[^;{{}}]*\b{n}\b[^;{{}}]*;|\btypedef\b[^;{{}}]*\b{n}\s*;"
    ))
    .is_ok_and(|r| r.is_match(text))
}

/// A method as its interface's header declares it: the parameters after the object, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Method {
    name: String,
    parameters: Vec<String>,
}

/// The interfaces a header declares with `DECLARE_INTERFACE`, the way Microsoft's headers of the
/// time do for C and C++ alike.
fn interfaces(text: &str) -> BTreeMap<String, Vec<Method>> {
    let mut out = BTreeMap::new();
    let (Ok(start), Ok(method)) = (
        regex::Regex::new(r"\bDECLARE_INTERFACE_?\s*\(\s*(\w+)\s*(?:,\s*\w+\s*)?\)\s*\{"),
        regex::Regex::new(r"\bSTDMETHOD(?:_\s*\([^,()]*(?:\([^()]*\))?[^,()]*,\s*(\w+)\s*\)|\s*\(\s*(\w+)\s*\))\s*\(\s*THIS(_?)\b([^;]*?)\)\s*PURE"),
    ) else {
        return out;
    };
    let text = super::hybrid::strip_comments(text);
    for c in start.captures_iter(&text) {
        let (Some(all), Some(name)) = (c.get(0), c.get(1)) else { continue };
        let body = text.get(all.end()..).unwrap_or_default();
        let body = body.get(..body.find('}').unwrap_or(body.len())).unwrap_or_default();
        let methods: Vec<Method> = method
            .captures_iter(body)
            .filter_map(|m| {
                let name = m.get(1).or(m.get(2))?.as_str().to_string();
                // THIS alone, or THIS_ and the parameters after it.
                let after = m.get(3).filter(|u| !u.is_empty()).and(m.get(4)).map(|p| p.as_str());
                let parameters = after.map(|p| p.split(',').map(|x| x.split_whitespace().collect::<Vec<_>>().join(" ")).collect()).unwrap_or_default();
                Some(Method { name, parameters })
            })
            .collect();
        if !methods.is_empty() {
            out.insert(name.as_str().to_string(), methods);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SURFACE: &str = "/* a surface */\n#undef INTERFACE\nDECLARE_INTERFACE_( ISurface7, IUnknown )\n{\n    STDMETHOD(QueryInterface) (THIS_ REFIID riid, LPVOID FAR * ppv) PURE;\n    STDMETHOD_(ULONG,AddRef) (THIS)  PURE;\n    STDMETHOD_(ULONG,Release) (THIS) PURE;\n    // STDMETHOD(Gone)(THIS) PURE;\n    STDMETHOD(Blt)(THIS_ LPRECT,LPSURFACE7, LPRECT,DWORD, LPFX) PURE;\n};\nDECLARE_INTERFACE_( ISurface, IUnknown )\n{\n    STDMETHOD(QueryInterface) (THIS_ REFIID riid, LPVOID FAR * ppv) PURE;\n    STDMETHOD_(ULONG,AddRef) (THIS)  PURE;\n    STDMETHOD_(ULONG,Release) (THIS) PURE;\n    STDMETHOD(Blt)(THIS_ LPRECT,LPSURFACE, LPRECT,DWORD, LPFX) PURE;\n};\nDECLARE_INTERFACE_(IOther, IUnknown)\n{\n    STDMETHOD(QueryInterface)(THIS_ REFIID, LPVOID*) PURE;\n    STDMETHOD_(ULONG,AddRef)(THIS) PURE;\n    STDMETHOD_(ULONG,Release)(THIS) PURE;\n    STDMETHOD(Next)(THIS_ DWORD) PURE;\n};\n";

    /// A call through an object's table is named by its place and how many arguments are pushed:
    /// the registers a function saves first aren't arguments, and another interface's method at
    /// the same place with other parameters isn't it.
    #[test]
    fn a_call_through_a_table_is_named_from_the_header() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("surface.h"), SURFACE).unwrap();
        let h = Headers { files: vec![d.path().join("surface.h")], ..Headers::default() };
        let asm = "f:\n/* 1 */\tpush %esi\n/* 2 */\tpush %edi\n/* 3 */\tpush $0\n/* 4 */\tpush $1\n/* 5 */\tpush $0\n/* 6 */\tpush $0\n/* 7 */\tpush %ecx\n/* 8 */\tpush %eax\n/* 9 */\tcalll *0xc(%edx)\n/* a */\tpush %eax\n/* b */\tcall *0x8(%ecx)\n/* c */\tcall L_1000\n/* d */\tcalll *0x8(%esp)\n/* e */\tcall *%esi\n";
        let named: Vec<(u64, usize, Vec<String>)> = h.table_calls(asm).into_iter().map(|c| (c.offset, c.arguments, c.methods)).collect();
        assert_eq!(
            named,
            vec![
                (0xc, 6, vec!["ISurface7 *object (or ISurface *): object->lpVtbl->Blt(object, LPRECT, LPSURFACE7, LPRECT, DWORD, LPFX)".to_string()]),
                (
                    0x8,
                    1,
                    vec![
                        "IOther *object: object->lpVtbl->Release(object)".to_string(),
                        "ISurface7 *object (or ISurface *): object->lpVtbl->Release(object)".to_string()
                    ]
                )
            ]
        );
    }

    /// What a line calls is written after it: a method, an import, and an import held in a register
    /// until something else is put there.
    #[test]
    fn calls_are_named_where_they_are_made() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("surface.h"), SURFACE).unwrap();
        let h = Headers { files: vec![d.path().join("surface.h")], ..Headers::default() };
        let slots = BTreeMap::from([(0x1001_5124, ("SetRect".to_string(), None))]);
        let asm = "f:\n/* 1 */\tmov A_10015124,%esi\n/* 2 */\tcall *%esi\n/* 3 */\tpush %eax\n/* 4 */\tcalll *0x8(%ecx)\n/* 5 */\tcalll *A_10015124\n/* 6 */\tmov %eax,%esi\n/* 7 */\tcall *%esi\n/* 8 */\tmov A_10020000,%eax\n/* 9 */\tpush $A_10020000\n";
        let strings = BTreeMap::from([(0x1002_0000, "Lost.\n".to_string())]);
        let said: Vec<Option<String>> = h.annotated(asm, &slots, &strings).lines().map(|l| l.rsplit_once(" /* ").map(|(_, s)| s.to_string())).collect();
        let expected = [
            None,
            Some("the address of SetRect */"),
            Some("SetRect */"),
            None,
            Some("Release */"),
            Some("SetRect */"),
            None,
            None,
            None,
            Some("\"Lost.\\n\" */"),
        ];
        assert_eq!(said.iter().map(Option::as_deref).collect::<Vec<_>>(), expected);
    }

    /// An object kept in the data has the interface that every call made on it fits; one whose
    /// calls several unrelated ones fit has none said.
    #[test]
    fn an_objects_interface_is_the_one_its_calls_fit() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("surface.h"), SURFACE).unwrap();
        let h = Headers { files: vec![d.path().join("surface.h")], ..Headers::default() };
        let release = "/* 2 */\tmov (%eax),%ecx\n/* 3 */\tpush %eax\n/* 4 */\tcalll *0x8(%ecx)\n";
        let blt = "/* 5 */\tmov A_10020000,%edx\n/* 6 */\tmov (%edx),%eax\n/* 7 */\tpush $0\n/* 8 */\tpush $0\n/* 9 */\tpush $0\n/* a */\tpush $0\n/* b */\tpush $0\n/* c */\tpush %edx\n/* d */\tcalll *0xc(%eax)\n";
        let asm = format!("f:\n/* 1 */\tmov A_10020000,%eax\n{release}{blt}/* e */\tmov A_10030000,%eax\n{release}");
        assert_eq!(h.objects(&asm), BTreeMap::from([(0x1002_0000, "ISurface7".to_string())]));
    }

    /// A type is found in a header in place or one it includes, however it is defined; a use of the
    /// name isn't a definition.
    #[test]
    fn the_types_the_headers_define_are_known() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("Top.h"),
            "#include \"base.h\"\ntypedef struct _FX {\n  int size;\n} FX, *LPFX;\nDECLARE_INTERFACE_( ISurface7, IUnknown )\n{\n};\nvoid Take(Mine *m);\n",
        )
        .unwrap();
        std::fs::write(d.path().join("base.h"), "# include <Top.h>\ntypedef long HRESULT;\nstruct tagRECT { long left; };\n").unwrap();
        let h = Headers { in_place: vec!["Top.h".into()], files: vec![d.path().join("Top.h")], folders: vec![d.path().to_path_buf()], ..Headers::default() };
        let names = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        let all = names(&["FX", "_FX", "LPFX", "ISurface7", "HRESULT", "tagRECT", "Mine", "Other"]);
        assert_eq!(h.types_defined(&all), names(&["FX", "_FX", "LPFX", "ISurface7", "HRESULT", "tagRECT"]));
    }

    #[test]
    fn a_structures_members_are_read_from_the_header_that_has_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Top.h"), "#include \"base.h\"\nvoid Take(struct _DESC2 *d);\nstruct _DESC { int old; };\n").unwrap();
        std::fs::write(
            d.path().join("base.h"),
            "typedef struct _DESC2 {\n  int dwSize; /* its size */\n  union { int lPitch; int dwLinear; } DUMMYUNIONNAMEN(1);\n} DESC2;\n",
        )
        .unwrap();
        let h = Headers { in_place: vec!["Top.h".into()], files: vec![d.path().join("Top.h")], folders: vec![d.path().to_path_buf()], ..Headers::default() };
        assert_eq!(h.members_of("_DESC2").as_deref(), Some("int dwSize; union { int lPitch; int dwLinear; };"));
        assert_eq!(h.members_of("_DES"), None);
        assert_eq!(h.names_like("DESC3"), ["DESC2"]);
        assert!(h.names_like("Nothing").is_empty());
    }

    #[test]
    fn the_functions_the_headers_declare_are_known() {
        let d = tempfile::tempdir().unwrap();
        let text = "WINBASEAPI\nLPSTR\nWINAPI\nlstrcpyA(\n    LPSTR to,\n    int (*f)(int)\n    );\n#define Twice(x) Called(x);\n__inline int In(int a) { Called(a); return Called(a); }\nchar *Gives(void);\ntypedef int (*Taken)(int);\n";
        std::fs::write(d.path().join("Top.h"), text).unwrap();
        let h = Headers { in_place: vec!["Top.h".into()], files: vec![d.path().join("Top.h")], folders: vec![d.path().to_path_buf()], ..Headers::default() };
        let names = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        assert_eq!(h.functions_declared(&names(&["lstrcpyA", "Gives", "Called", "Taken", "strcpyA", "In"])), names(&["lstrcpyA", "Gives"]));
    }

    /// The headers in place are listed once however they are spelled, and one the imports call for
    /// only when the compiler has it.
    #[test]
    fn the_headers_the_compiler_has_are_listed() {
        let d = tempfile::tempdir().unwrap();
        let (split, inc) = (d.path().join("split"), d.path().join("inc"));
        std::fs::create_dir_all(split.join("include")).unwrap();
        std::fs::create_dir_all(&inc).unwrap();
        for h in ["windows.h", "dsound.h"] {
            std::fs::write(inc.join(h), "").unwrap();
        }
        std::fs::write(split.join(HEADER), "#include <Windows.h>\n#include <windows.h>\n#include \"own.h\"\n").unwrap();
        let record: Record = serde_json::from_value(
            serde_json::json!({"version": 1, "compiler": {"family": "msvc", "program": "cl.exe", "runs_in": "host"}, "flags": [], "flags_from": "",
            "env": {"INCLUDE": inc.display().to_string()}, "functions": []}),
        )
        .unwrap();
        let h = headers_of(&split, Some(&record), ["DSOUND.dll", "DINPUT.dll", "KERNEL32.dll"].into_iter());
        std::fs::write(split.join("include/own.h"), "").unwrap();
        assert!(h.has(&split, "dsound.h") && h.has(&split, "own.h") && !h.has(&split, "d3d7.h"));
        assert_eq!((h.in_place, h.more), (vec!["Windows.h".to_string()], vec!["dsound.h".to_string()]));
    }
}

//! High accuracy mode's files in `app/accuracy/`: what the original's important interfaces look
//! like, byte for byte (`interfaces.json`), and cases for its important routines with the outputs
//! the original gives (`routines.json`). The build proves it matches by running its own program
//! with `--interfaces <file>` (it writes its layouts in the same shape) and `--routine-tests
//! <file>` (it runs every case and reports each). Schemas are published in `docs/schemas/`
//! (`cargo xtask schemas`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The files' current version; a file without one is read as this version.
pub const ACCURACY_VERSION: u32 = 1;
/// The folder inside `app/` that holds them.
pub const DIR: &str = "accuracy";
/// The symbol analysis phase's output: the names, structs and globals that matter, for people.
pub const SYMBOLS: &str = "symbols.md";
/// The interface analysis phase's output.
pub const INTERFACES: &str = "interfaces.json";
/// The routine analysis phase's output.
pub const ROUTINES: &str = "routines.json";
/// A bigger file isn't read.
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;

fn current_version() -> u32 {
    ACCURACY_VERSION
}

/// The original's important interfaces, or the rebuild's (the same shape, written by its program).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Interfaces {
    #[serde(default = "current_version")]
    pub version: u32,
    pub interfaces: Vec<Interface>,
}

/// One interface: a file format, saved data, a network message, a struct passed between modules,
/// a function's signature, the controls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Interface {
    pub name: String,
    /// `file`, `save`, `message`, `struct`, `signature`, `controls` or another word.
    #[serde(default)]
    pub kind: String,
    /// Its size in bytes, when it has one.
    #[serde(default)]
    pub size: Option<u64>,
    /// Its fields in order: for a signature its parameters, for the controls each key.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// Where in the original it was read (a function or address, a file); the rebuild's may leave it out.
    #[serde(default)]
    pub source: String,
}

/// One field of an [`Interface`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Field {
    pub name: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub size: Option<u64>,
    /// `u8`, `i16`, `f32`, `char[16]`, a key name… as the original has it.
    #[serde(rename = "type", default)]
    pub kind: String,
}

/// The original's important routines, each with cases: inputs and the output the original gives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Routines {
    #[serde(default = "current_version")]
    pub version: u32,
    pub routines: Vec<Routine>,
    /// A .NET rebuild's compiled assembly (relative to app/): its routines' cases are called on
    /// the methods they name (`method`), without the program's --routine-tests option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_assembly: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Routine {
    pub name: String,
    /// Its function in the original (an address or a decompiler's name).
    pub address: String,
    /// What it does, in a sentence.
    #[serde(default)]
    pub summary: String,
    /// The .NET method that is this routine in the rebuild, for `build_assembly`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ManagedMethod>,
    pub cases: Vec<Case>,
}

/// A .NET method by type and name; a case's input is its arguments (an array), or
/// `{"args": [..], "fields": {..}, "statics": {..}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedMethod {
    #[serde(rename = "type")]
    pub type_name: String,
    pub method: String,
}

/// The ways a case's output may have been taken from the original.
pub const HOW: &[&str] = &["ran", "emulated", "read"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Case {
    pub input: Value,
    /// What the original gives for `input`.
    pub output: Value,
    /// `ran` (the original was run with it: Frida, or managed_method_run on its .NET assembly),
    /// `emulated` (its code run on an emulated CPU: native_function_emulate) or `read` (worked out
    /// from its code).
    pub how: String,
}

/// What the rebuild's program reports for `--routine-tests <file>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RoutineReport {
    #[serde(default = "current_version")]
    pub version: u32,
    pub results: Vec<CaseResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaseResult {
    pub routine: String,
    /// The case's index in its routine's `cases`.
    pub case: usize,
    pub passed: bool,
    /// What the rebuild gave, when it differs.
    #[serde(default)]
    pub detail: String,
}

/// Read one of these files: `Err` says why it can't be used.
pub fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let len = std::fs::metadata(path).map_err(|_| format!("there's no {}", shown(path)))?.len();
    if len > MAX_BYTES {
        return Err(format!("{} is over {} MB", shown(path), MAX_BYTES / (1024 * 1024)));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{} can't be read: {e}", shown(path)))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{} isn't valid JSON: {e}", shown(path)))?;
    if v.get("version").and_then(Value::as_u64).is_some_and(|n| n > u64::from(ACCURACY_VERSION)) {
        return Err(format!("{} is a newer version than this Craft Anything reads", shown(path)));
    }
    serde_json::from_value(v).map_err(|e| format!("{} doesn't have the expected shape: {e}", shown(path)))
}

fn shown(path: &Path) -> String {
    path.file_name().map_or_else(|| path.display().to_string(), |n| format!("app/{DIR}/{}", n.to_string_lossy()))
}

/// Every way the rebuild's interfaces differ from the original's, exactly: an interface missing,
/// a size, or a field's name, offset, size or type, in order. Empty when they match.
pub fn compare_interfaces(original: &Interfaces, rebuild: &Interfaces) -> Vec<String> {
    let mut out = Vec::new();
    for o in &original.interfaces {
        let Some(r) = rebuild.interfaces.iter().find(|r| r.name == o.name) else {
            out.push(format!("{}: missing from the rebuild", o.name));
            continue;
        };
        if o.size.is_some() && o.size != r.size {
            out.push(format!("{}: size {} in the original, {} in the rebuild", o.name, opt(o.size), opt(r.size)));
        }
        if o.fields.len() != r.fields.len() {
            out.push(format!("{}: {} fields in the original, {} in the rebuild", o.name, o.fields.len(), r.fields.len()));
        }
        for (i, (of, rf)) in o.fields.iter().zip(r.fields.iter()).enumerate() {
            let mut diff = Vec::new();
            if of.name != rf.name {
                diff.push(format!("named {:?} not {:?}", rf.name, of.name));
            }
            if of.offset.is_some() && of.offset != rf.offset {
                diff.push(format!("at offset {} not {}", opt(rf.offset), opt(of.offset)));
            }
            if of.size.is_some() && of.size != rf.size {
                diff.push(format!("{} bytes not {}", opt(rf.size), opt(of.size)));
            }
            if !of.kind.is_empty() && of.kind != rf.kind {
                diff.push(format!("type {:?} not {:?}", rf.kind, of.kind));
            }
            if !diff.is_empty() {
                out.push(format!("{} field {} ({}): {}", o.name, i + 1, of.name, diff.join(", ")));
            }
        }
    }
    out
}

fn opt(n: Option<u64>) -> String {
    n.map_or_else(|| "none".into(), |n| n.to_string())
}

/// The rebuild's map from its functions to the original's (`app/accuracy/map.json`): every function
/// it writes says which of the original's routines it translates, or why it's glue.
pub const MAP: &str = "map.json";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FunctionMap {
    #[serde(default = "current_version")]
    pub version: u32,
    pub functions: Vec<MappedFunction>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MappedFunction {
    /// The rebuild's function, as named in its source.
    pub name: String,
    /// Its file, relative to app/.
    #[serde(default)]
    pub file: String,
    /// The original's routine it translates: its address or name in symbols.md (`FUN_00401000`,
    /// `0x401000`, `hash_xxh32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original: Option<String>,
    /// For a function with no counterpart: why it's glue (argument parsing, I/O, the entry point).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glue: Option<String>,
}

/// The routines symbols.md lists: lines written `fn <address or name>: <name> …` (a bullet before
/// is fine). Each comes back as its line as written (after `fn `) and the words that could name it.
pub fn symbol_routines(symbols: &str) -> Vec<(String, Vec<String>)> {
    symbols
        .lines()
        .filter_map(|l| {
            let l = l.trim().trim_start_matches(['-', '*', ' ']);
            let rest = l.strip_prefix("fn ")?;
            // What names the routine: its address and name, before a note on it ("(confirmed…",
            // "— what it does"). Words from the note could match an unrelated translation.
            let head = [" (", " —", " –", " - "].iter().filter_map(|cut| rest.find(cut)).min().map_or(rest, |at| rest.get(..at).unwrap_or(rest));
            let words = idents(head);
            (!words.is_empty()).then(|| (rest.trim().to_string(), words))
        })
        .collect()
}

/// The functions a source file defines, by the usual keywords (`fn`, `func`, `def`, `function`);
/// Rust and Go tests (after `#[test]`, or named `test…`) aren't the rebuild's routines.
pub fn defined_functions(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_test = false;
    for line in source.lines() {
        let t = line.trim_start();
        if t.starts_with("#[test]") || t.starts_with("#[cfg(test)]") {
            after_test = true;
            continue;
        }
        // An assembly routine a kernel or runtime defines (in `global_asm!`, or a `.S` file).
        if let Some(label) = asm_global(t) {
            out.push(label.to_string());
            continue;
        }
        // An attribute never defines a function: `reason = "each unsafe fn carries…"` was read
        // as one named `carries`.
        if t.starts_with("#[") || t.starts_with("#![") {
            continue;
        }
        let Some(t) = code_of(t) else { continue };
        let unquoted = without_strings(t);
        let t = unquoted.as_str();
        let words: Vec<&str> = t.split(|c: char| c.is_whitespace() || c == '(' || c == '<').filter(|w| !w.is_empty()).collect();
        let at = words.iter().position(|w| matches!(*w, "fn" | "func" | "def" | "function"));
        if let Some(name) = at.and_then(|i| words.get(i + 1)) {
            let name = name.trim_end_matches([':', '{']);
            if !after_test && !name.starts_with("test") && name.chars().all(|c| c.is_alphanumeric() || c == '_') && !name.is_empty() {
                out.push(name.to_string());
            }
            after_test = false;
        }
    }
    out
}

/// The code on a trimmed line, without a trailing `//` comment; None for a comment line (`//`,
/// `/*`, a block comment's `*` line, Python's `#`). A comment saying "a function of the size"
/// was read as a function named `of`, and failed the xv6 build's map check.
fn code_of(t: &str) -> Option<&str> {
    if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || (t.starts_with('#') && !t.starts_with("#[") && !t.starts_with("#!")) {
        return None;
    }
    Some(t.find("//").and_then(|i| t.get(..i)).unwrap_or(t))
}

/// The symbol a `.globl`/`.global` line exports, in assembly or in an assembly string.
fn asm_global(t: &str) -> Option<&str> {
    let t = t.trim().trim_start_matches(['"', '\'']).trim_start();
    let rest = t.strip_prefix(".globl").or_else(|| t.strip_prefix(".global"))?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let name = rest.trim_start();
    let end = name.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '$')).unwrap_or(name.len());
    name.get(..end).filter(|n| !n.is_empty())
}

/// `line` with what's inside its string literals taken out (the quotes stay).
fn without_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        match (in_str, c) {
            (true, '\\') => {
                chars.next();
            }
            (true, '"') => {
                in_str = false;
                out.push(c);
            }
            (true, _) => {}
            (false, '"') => {
                in_str = true;
                out.push(c);
            }
            (false, _) => out.push(c),
        }
    }
    out
}

/// A map name's own name: `new` for `Proc::new`. A file can define many methods called `new`, so
/// a map tells them apart as `Type::method`; the source has the bare name.
pub fn plain_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// The names and addresses in a piece of text, lower case, without `0x` or `fun_`: `start
/// (0x80000058)` gives `start` and `80000058`.
fn idents(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| w.len() >= 2 && w.chars().any(|c| c.is_alphanumeric()))
        .map(|w| {
            let w = w.to_lowercase();
            let w = w.strip_prefix("0x").map(str::to_string).unwrap_or(w);
            w.strip_prefix("fun_").map(str::to_string).unwrap_or(w)
        })
        .collect()
}

/// What to ask the decompiler for, from a map's `original`: its address when it gives one
/// (`start (0x80000058)` gives `0x80000058`), else its first name, else the text as it is.
pub fn original_ref(original: &str) -> String {
    let words: Vec<&str> = original.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
    if let Some(a) = words.iter().find(|w| {
        w.len() > 2 && w.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x")) && w.get(2..).is_some_and(|h| h.chars().all(|c| c.is_ascii_hexdigit()))
    }) {
        return (*a).to_string();
    }
    words.first().map_or_else(|| original.trim().to_string(), |w| (*w).to_string())
}

/// The most lines of one function an audit is given.
pub const MAX_FUNCTION_LINES: usize = 2000;

/// The source of the function `name` in `source`: from the line that defines it (as
/// [`defined_functions`] finds it) to its closing brace, counted outside strings, characters and
/// comments; or, for Python, to where the indentation goes back. None when it isn't there.
pub fn function_source(source: &str, name: &str) -> Option<String> {
    let lines: Vec<&str> = source.lines().collect();
    // `Type::method`: the method in that type's `impl` block.
    if let Some((ty, method)) = name.rsplit_once("::") {
        let ty = plain_name(ty);
        for (i, l) in lines.iter().enumerate() {
            if impl_type(l).is_some_and(|t| t == ty)
                && let Some(block) = body_from(&lines, i)
                && let Some(found) = function_source(&block, method)
            {
                return Some(found);
            }
        }
        return None;
    }
    if let Some(found) = fn_source(&lines, name) {
        return Some(found);
    }
    asm_source(&lines, name)
}

/// The type an `impl` line is for: `Proc` for `impl Proc {`, `impl<T> Default for Proc {` and
/// `unsafe impl Sync for Proc {}`.
fn impl_type(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let t = t.strip_prefix("unsafe ").unwrap_or(t);
    let rest = t.strip_prefix("impl")?;
    if !rest.starts_with([' ', '<']) {
        return None;
    }
    let rest = rest.split_once(" for ").map_or(rest, |(_, after)| after);
    // Skip `<…>` generics right after `impl`.
    let rest = if rest.starts_with('<') { rest.find('>').and_then(|at| rest.get(at + 1..)).unwrap_or(rest) } else { rest };
    let rest = rest.trim_start();
    let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')).unwrap_or(rest.len());
    rest.get(..end).map(plain_name).filter(|n| !n.is_empty())
}

/// An assembly routine's text: from its label to the next exported symbol or the end of the
/// assembly block.
fn asm_source(lines: &[&str], name: &str) -> Option<String> {
    let label = format!("{name}:");
    let start = lines.iter().position(|l| l.trim().trim_start_matches(['"', '\'']).trim_start().starts_with(&label))?;
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, l)| {
            let t = l.trim();
            asm_global(t).is_some() || t == "}" || t.starts_with("\"#") || t.starts_with(");")
        })
        .map_or(lines.len(), |(i, _)| i);
    Some(lines.get(start..end.min(start + MAX_FUNCTION_LINES))?.join("\n"))
}

/// The function `name` defined with a keyword (`fn`, `def`…): its whole source.
fn fn_source(lines: &[&str], name: &str) -> Option<String> {
    let start = lines.iter().position(|l| {
        let Some(code) = code_of(l.trim_start()) else { return false };
        let words: Vec<&str> = code.split(|c: char| c.is_whitespace() || c == '(' || c == '<').filter(|w| !w.is_empty()).collect();
        words
            .iter()
            .position(|w| matches!(*w, "fn" | "func" | "def" | "function"))
            .and_then(|i| words.get(i + 1))
            .is_some_and(|w| w.trim_end_matches([':', '{']) == name)
    })?;
    let first = lines.get(start)?;
    // Python: the body is what's indented further than the `def`.
    if first.trim_start().starts_with("def ") || first.trim_start().starts_with("async def ") {
        let indent = first.len() - first.trim_start().len();
        let end = lines
            .iter()
            .enumerate()
            .skip(start + 1)
            .find(|(_, l)| !l.trim().is_empty() && l.len() - l.trim_start().len() <= indent)
            .map_or(lines.len(), |(i, _)| i);
        return Some(lines.get(start..end.min(start + MAX_FUNCTION_LINES))?.join("\n"));
    }
    body_from(lines, start)
}

/// From line `start` to the brace that closes what it opens, braces counted outside strings,
/// characters and comments.
fn body_from(lines: &[&str], start: usize) -> Option<String> {
    let mut depth = 0i64;
    let mut opened = false;
    let mut block_comment = false;
    for (i, line) in lines.iter().enumerate().skip(start).take(MAX_FUNCTION_LINES) {
        let mut chars = line.chars().peekable();
        let mut in_str: Option<char> = None;
        while let Some(c) = chars.next() {
            if block_comment {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    block_comment = false;
                }
                continue;
            }
            match (in_str, c) {
                (Some(_), '\\') => {
                    chars.next();
                }
                (Some(q), c) if c == q => in_str = None,
                (Some(_), _) => {}
                // A Rust lifetime ('a) isn't a character: only `'x'` and `'\n'` are skipped.
                (None, '\'') => {
                    let rest: String = chars.clone().take(3).collect();
                    if rest.chars().nth(1) == Some('\'') || rest.starts_with('\\') {
                        in_str = Some('\'');
                    }
                }
                (None, '"') | (None, '`') => in_str = Some(c),
                (None, '/') if chars.peek() == Some(&'/') => break,
                (None, '/') if chars.peek() == Some(&'*') => {
                    chars.next();
                    block_comment = true;
                }
                (None, '{') => {
                    depth += 1;
                    opened = true;
                }
                (None, '}') => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            return Some(lines.get(start..=i)?.join("\n"));
        }
    }
    None
}

/// What doesn't hold between the rebuild's functions (`defined`, name and file), its map and the
/// routines symbols.md lists: functions with no counterpart and no glue reason, mapped functions
/// that aren't in the source, and routines nothing translates. Each line names one.
pub fn compare_map(defined: &[(String, String)], map: &FunctionMap, routines: &[(String, Vec<String>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, file) in defined {
        match map.functions.iter().find(|m| &m.name == name || plain_name(&m.name) == name) {
            None => out.push(format!("{name} ({file}) isn't in map.json: say which of the original's routines it translates, or why it's glue")),
            Some(m) if m.original.as_deref().is_none_or(|o| o.trim().is_empty()) && m.glue.as_deref().is_none_or(|g| g.trim().is_empty()) => {
                out.push(format!("{name} ({file}) has no counterpart in the original and no glue reason"))
            }
            Some(_) => {}
        }
    }
    for m in &map.functions {
        if !defined.iter().any(|(n, _)| n == &m.name || n == plain_name(&m.name)) {
            out.push(format!(
                "{} is in map.json but isn't a function in the source (the check reads definitions by `fn`, `func`, `def` or `function` in .rs, .go, .py, .js, .ts and .gd files, a method as Type::method, and assembly routines by their .globl)",
                m.name
            ));
        }
    }
    // An original may be written with its address ("start (0x80000058)"): its name or its address
    // names the routine. The whole text was compared with one word, so none of 119 matched.
    for (line, words) in routines {
        let translated = map.functions.iter().filter_map(|m| m.original.as_deref()).any(|o| idents(o).iter().any(|i| words.contains(i)));
        if !translated {
            out.push(format!("the original's routine {line} has no translation in map.json"));
        }
    }
    out
}

/// Instruction matching's record of the original's compiler (`app/accuracy/toolchain.json`),
/// written by `native_toolchain_identify` with `save`.
pub const TOOLCHAIN: &str = "toolchain.json";
/// `toolchain.json`'s own version: 2 added the flags, 3 the compiler set up for the build. Older
/// files are read as the current version with what they lack not yet done ([`read_toolchain`]).
pub const TOOLCHAIN_VERSION: u32 = 3;

/// Where a build of many modules keeps each module's matching folder: `app/match/<module>`.
pub const MATCH_DIR: &str = "match";
/// Longest module name kept as a folder.
const MAX_MODULE_NAME: usize = 200;

/// A module's name as its folder under `app/match`: a file name, nothing that leaves the folder.
pub fn module_dir(module: &str) -> Result<&str, String> {
    let m = module.trim();
    if m.is_empty() || m.len() > MAX_MODULE_NAME || m == "." || m == ".." || m.contains(['/', '\\', ':']) || m.chars().any(char::is_control) {
        return Err(format!("{module:?} isn't a module's file name (like sort.exe or msvcrt.dll)"));
    }
    Ok(m)
}

/// `toolchain.json`, relative to the app folder: the program's (`accuracy/toolchain.json`), or in
/// a build of many modules one module's (`match/<module>/toolchain.json`).
pub fn toolchain_rel(module: Option<&str>) -> Result<String, String> {
    Ok(match module {
        None => format!("{DIR}/{TOOLCHAIN}"),
        Some(m) => format!("{MATCH_DIR}/{}/{TOOLCHAIN}", module_dir(m)?),
    })
}

/// [`toolchain_rel`] under the app folder `app`.
pub fn toolchain_path(app: &Path, module: Option<&str>) -> Result<PathBuf, String> {
    Ok(app.join(toolchain_rel(module)?))
}

/// The `toolchain.json` a split in `folder` builds with: the folder's own when it has one (a
/// module of a build of many), else the program's.
pub fn toolchain_for_folder(app: &Path, folder: &Path) -> PathBuf {
    let own = folder.join(TOOLCHAIN);
    if own.is_file() { own } else { app.join(DIR).join(TOOLCHAIN) }
}

fn toolchain_version() -> u32 {
    TOOLCHAIN_VERSION
}

/// Read `toolchain.json`, taking an older version forward: `Err` says why it can't be used.
pub fn read_toolchain(path: &Path) -> Result<ToolchainRecord, String> {
    let len = std::fs::metadata(path).map_err(|_| format!("there's no {}", shown(path)))?.len();
    if len > MAX_BYTES {
        return Err(format!("{} is over {} MB", shown(path), MAX_BYTES / (1024 * 1024)));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{} can't be read: {e}", shown(path)))?;
    let mut v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{} isn't valid JSON: {e}", shown(path)))?;
    let version = v.get("version").and_then(Value::as_u64).unwrap_or(1);
    if version > u64::from(TOOLCHAIN_VERSION) {
        return Err(format!("{} is a newer version than this Craft Anything reads", shown(path)));
    }
    // Version 1 had no flags and 2 no setup: they read as not yet found.
    if let Value::Object(m) = &mut v {
        m.insert("version".into(), Value::from(TOOLCHAIN_VERSION));
    }
    serde_json::from_value(v).map_err(|e| format!("{} doesn't have the expected shape: {e}", shown(path)))
}

/// What built the original, and the tells that say so.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ToolchainRecord {
    #[serde(default = "toolchain_version")]
    pub version: u32,
    /// The original's file name.
    pub original: String,
    /// Its SHA-256, so a record for another build of it is noticed.
    pub sha256: String,
    /// The processor its code is for (`x86_64`, `mips`), so the compiler set up targets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    /// The compiler, when a tell names one.
    #[serde(default)]
    pub compiler: Option<NamedTool>,
    #[serde(default)]
    pub linker: Option<NamedTool>,
    /// Every tell found.
    #[serde(default)]
    pub tells: Vec<ToolchainTell>,
    /// Other compilers the tells point to (a library built with another, a borrowed string).
    #[serde(default)]
    pub others: Vec<NamedTool>,
    /// When no compiler is named, why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_because: Option<String>,
    /// The flags its tells point to (version 2 on); `None` when they weren't looked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<FlagsRecord>,
    /// The build flags the person states for the original (with a stated compiler), as given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stated_flags: Vec<String>,
    /// What the original's own debug information records about how it was built (a PDB's
    /// per-object compiler and command line): used over guesses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded: Option<RecordedBuild>,
    /// The flags trial and error chose (`native_flags_trial`), with every candidate's score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial: Option<TrialRecord>,
    /// The compiler on this computer the build uses, and how it was got (version 3 on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<SetupRecord>,
}

impl ToolchainRecord {
    /// The compiler the build uses: the program a passed probe ran (it compiled like the
    /// original), else the one set up (`setup.compiler`), else the program the last probe ran; a
    /// probe's is of the family it named (or the original's). The FDNY builder gave
    /// native_compiler_probe the program itself, so only the probe named it, and the trial, the
    /// library pass and the hybrid build each refused for want of a compiler set up; then a save
    /// set up Visual Studio 2022 beside the probe that passed with Visual C++ 13.00.9466, and the
    /// library pass read 2022's libraries.
    pub fn set_up_compiler(&self) -> Option<FoundCompiler> {
        let setup = self.setup.as_ref()?;
        let probe = setup.probe.as_ref();
        let passed = probe.filter(|p| p.result == "passed");
        match (&setup.compiler, passed) {
            (Some(c), Some(p)) if c.program != p.program || c.runs_in != p.runs_in => {}
            (Some(c), _) => return Some(c.clone()),
            (None, _) => {}
        }
        let probe = probe?;
        let named = probe.named.as_ref();
        let family = named.map(|n| n.family.clone()).or_else(|| self.compiler.as_ref().map(|c| c.family.clone()))?;
        Some(FoundCompiler {
            family,
            program: probe.program.clone(),
            runs_in: probe.runs_in.clone(),
            found_by: "given".into(),
            target: None,
            version: named.and_then(|n| n.version.clone()),
            product: named.and_then(|n| n.product.clone()),
            banner: String::new(),
            sameness: None,
        })
    }
}

/// How the original's debug information says it was built: the flags most of the program's own
/// objects were compiled with, and the compiler that recorded them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecordedBuild {
    /// Where it was read (the PDB's path).
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The code-shaping flags (include folders, macros, output names and warnings left out).
    pub flags: Vec<String>,
    /// How many of the program's own objects were compiled with them, of how many recorded.
    pub objects: usize,
    pub of: usize,
    /// Other flag sets some of its objects were compiled with, most used first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub others: Vec<RecordedFlags>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecordedFlags {
    pub flags: Vec<String>,
    pub objects: usize,
}

/// The compiler set up for the build.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SetupRecord {
    /// The compiler chosen: found on this computer, installed or given by the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<FoundCompiler>,
    /// How it was got, when it wasn't already here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub got: Option<GotRecord>,
    /// The last probe of it (`native_compiler_probe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeRecord>,
}

/// A probe: a small function compiled with the compiler set up, and what the result names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProbeRecord {
    /// passed (it names the original's compiler and version), failed (another), unconfirmed (none,
    /// or one that can't be compared) or could_not_run.
    pub result: String,
    /// Why, in words.
    pub why: String,
    /// The compiler probed, and where it ran (`host`, `wsl:<distribution>`).
    pub program: String,
    pub runs_in: String,
    /// The flags compiled with, and where they came from.
    pub flags: Vec<String>,
    pub flags_from: String,
    /// Every command run, in order.
    pub commands: Vec<String>,
    /// What the result names, and the original's compiler it was compared with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<NamedTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original: Option<NamedTool>,
    /// The tells found in the result (`named.because` indexes them).
    #[serde(default)]
    pub tells: Vec<ToolchainTell>,
    /// The processor the result is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    /// When (milliseconds since 1970).
    pub at_ms: u64,
}

/// A compiler found on this computer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FoundCompiler {
    /// `msvc`, `gcc`, `clang`, `codewarrior`, `ido`, `agbcc`.
    pub family: String,
    /// The program, as the system that runs it names it (a Linux path for WSL).
    pub program: String,
    /// `host`, or `wsl:<distribution>`.
    pub runs_in: String,
    /// path, msys2, vswhere, wsl, store (installed by Craft Anything) or given (a folder the
    /// person gave).
    pub found_by: String,
    /// The target its name carries (`mips-linux-gnu`), or the folder's (`x86`, `x64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The version it says it is, when it says one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The release that version ships in, when the catalogue knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// What it printed when asked its version (the first lines).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub banner: String,
    /// Against the original's compiler: same, other_version, unclear (only compiling with it can
    /// tell) or other_family; left out when the original's isn't known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sameness: Option<String>,
}

/// How a compiler that wasn't here was got.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GotRecord {
    /// download (installed with the person's OK) or steps (the person got it and gave its folder).
    pub how: String,
    /// The catalogue's name for it.
    pub name: String,
    /// For a download: what was downloaded and the SHA-256 it was checked against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// For steps: what the person was asked, and the folder they gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// When (milliseconds since 1970).
    pub at_ms: u64,
}

/// Trial and error's answer: the flag set that reproduced the functions best.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TrialRecord {
    /// The chosen flags.
    pub flags: Vec<String>,
    /// The chosen command line, as run.
    pub command: String,
    /// Its score: the share of the functions' instructions that match, in percent.
    pub percent: f64,
    /// The original's functions compared.
    pub functions: Vec<String>,
    /// Every candidate tried, in order.
    pub candidates: Vec<TrialCandidate>,
}

/// One candidate flag set and what became of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TrialCandidate {
    pub flags: Vec<String>,
    /// The command line run.
    pub command: String,
    /// scored, compile_failed, timed_out, compiler_missing, could_not_run, no_object,
    /// object_unreadable
    pub status: String,
    /// Scored only: the percent, and instructions matched out of how many.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_of: Option<u64>,
    /// The compiler's output when it failed, or what was missing.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// The flags a program's tells point to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FlagsRecord {
    pub findings: Vec<FlagFinding>,
    /// The switches the findings suggest, for a first build to try.
    #[serde(default)]
    pub suggested: Vec<String>,
    /// The code shape measured (counts of functions and instructions), when the code was decoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<Value>,
    /// The reading of the tells that suggested them (`toolchain::flags::READING`); 0 for one
    /// saved before readings were counted.
    #[serde(default)]
    pub reading: u32,
}

/// One flag, or one aspect of how the program was compiled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FlagFinding {
    /// recorded_switches, optimisation, frame_pointer, stack_protector, control_flow_protection,
    /// alignment, calling_convention, position_independence, exceptions, instruction_set,
    /// isa_level, linker
    pub aspect: String,
    /// In words.
    pub answer: String,
    /// The switch it means for this compiler, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
    /// high (written in the file), medium (the code's shape, clearly), low (a lean), unknown.
    pub confidence: String,
    /// What was measured or found.
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// A compiler or linker, as the tells name it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NamedTool {
    /// `msvc`, `gcc`, `clang`, `agbcc`, `codewarrior`, `ido`, `rustc`, `lld`, …
    pub family: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The release it ships in (`Visual Studio 2019 16.11`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// high, medium or low; stated for the person's word (`native_toolchain_identify`'s stated).
    pub confidence: String,
    /// Indexes into `tells`.
    #[serde(default)]
    pub because: Vec<usize>,
}

/// One thing in the original that points at a toolchain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ToolchainTell {
    /// rich_header, linker_version, comment, dwarf_producer, ident_string, runtime_string,
    /// codewarrior_comment, section, prologue, stated, program_ident (the probe's compiler names its release)
    pub kind: String,
    /// What was found, as found.
    pub found: String,
    pub points_to: String,
    /// strong or weak.
    pub strength: String,
}

/// The JSON schemas, for `cargo xtask schemas`.
pub fn map_schema() -> String {
    schema::<FunctionMap>()
}
pub fn toolchain_schema() -> String {
    schema::<ToolchainRecord>()
}
pub fn interfaces_schema() -> String {
    schema::<Interfaces>()
}
pub fn routines_schema() -> String {
    schema::<Routines>()
}
pub fn routine_report_schema() -> String {
    schema::<RoutineReport>()
}

fn schema<T: JsonSchema>() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12().into_generator().into_root_schema_for::<T>();
    serde_json::to_string_pretty(&schema).map(|s| s + "\n").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compiler a passed probe ran is the build's, over another set up beside it; a probe
    /// that didn't pass leaves the one set up (FDNY: a save set up Visual Studio 2022 beside a
    /// probe that passed with Visual C++ 13.00.9466).
    #[test]
    fn the_build_uses_the_compiler_its_probe_passed_with() {
        let rec = |result: &str| -> ToolchainRecord {
            serde_json::from_value(serde_json::json!({
                "version": 3, "original": "D3DDrv.dll", "sha256": "",
                "compiler": {"family": "msvc", "name": "Microsoft Visual C++", "version": "13.00.9466", "confidence": "high", "because": []},
                "setup": {
                    "compiler": {"family": "msvc", "program": "C:/VS2022/cl.exe", "runs_in": "host", "found_by": "vswhere", "version": "19.38.33134"},
                    "probe": {"result": result, "why": "", "program": "D:/fdny/tools/VC7/bin/CL.EXE", "runs_in": "host", "flags": [], "flags_from": "", "commands": [], "at_ms": 0},
                },
            }))
            .unwrap()
        };
        assert_eq!(rec("passed").set_up_compiler().unwrap().program, "D:/fdny/tools/VC7/bin/CL.EXE");
        assert_eq!(rec("failed").set_up_compiler().unwrap().program, "C:/VS2022/cl.exe");
    }
    use serde_json::json;

    /// An audit reads one function at a time: its whole body, braces in strings, characters and
    /// comments not counted; a Python function to where its indentation ends.
    #[test]
    fn one_functions_source_is_taken_whole() {
        let rust = "use std::io;\n\nfn helper() -> u8 { 1 }\n\npub fn xxh32(data: &[u8], seed: u32) -> u32 {\n    let s = \"}{\"; // a } in a comment\n    let c = '}';\n    /* { */\n    if seed > 0 {\n        return seed;\n    }\n    data.len() as u32\n}\n\nfn after() {}\n";
        let f = function_source(rust, "xxh32").unwrap();
        assert!(f.starts_with("pub fn xxh32(") && f.ends_with("    data.len() as u32\n}"), "{f}");
        assert_eq!(function_source(rust, "helper").as_deref(), Some("fn helper() -> u8 { 1 }"));
        assert!(function_source(rust, "missing").is_none());
        let lifetimes = "fn view<'a>(s: &'a str) -> &'a str {\n    s\n}\nfn next() {}";
        assert_eq!(function_source(lifetimes, "view").as_deref(), Some("fn view<'a>(s: &'a str) -> &'a str {\n    s\n}"));
        let py = "def a(x):\n    if x:\n        return 1\n\n    return 2\n\ndef b():\n    pass\n";
        assert_eq!(function_source(py, "a").as_deref(), Some("def a(x):\n    if x:\n        return 1\n\n    return 2\n"));
    }

    /// Every function the rebuild writes is a translation of one of the original's routines, or
    /// glue with a reason; every routine symbols.md lists is translated. Each gap is named.
    #[test]
    fn the_rebuilds_functions_map_to_the_originals_routines() {
        let source = "fn main() {}\nfn compress_block(src: &[u8]) -> Vec<u8> {}\npub fn xxh32(d: &[u8]) -> u32 {}\nfn guessed_helper() {}\n#[cfg(test)]\nmod t {\n#[test]\nfn round_trips() {}\n}\n";
        let defined: Vec<(String, String)> = defined_functions(source).into_iter().map(|n| (n, "src/main.rs".to_string())).collect();
        assert_eq!(defined.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["main", "compress_block", "xxh32", "guessed_helper"], "tests aren't routines");
        assert_eq!(defined_functions("def parse(x):\nfunc Hash(b []byte) uint32 {\nasync function load() {"), ["parse", "Hash", "load"]);
        // Comments are words, not definitions (the xv6 map check failed on "a function of").
        let commented = "/// Size as a function of the block count.\n// fn old_way() was here\n/* def nothing */\n * function inside a block\n# def python_comment\nfn real() {} // fn trailing\n#[inline]\nfn kept() {}";
        assert_eq!(defined_functions(commented), ["real", "kept"]);
        assert!(function_source(commented, "old_way").is_none() && function_source(commented, "real").is_some());
        let routines = symbol_routines(
            "# Symbols\n- fn FUN_1400295e0: compress_block (confirmed)\n- fn 0x140003d20: xxh32 (likely)\n- fn FUN_140009000: level_table (guess)\n- g_state at 0x14003a000: struct State\n",
        );
        assert_eq!(routines.len(), 3, "globals aren't routines: {routines:?}");
        let map: FunctionMap = serde_json::from_value(json!({"functions": [
            {"name": "main", "file": "src/main.rs", "glue": "argument parsing and I/O"},
            {"name": "compress_block", "file": "src/main.rs", "original": "FUN_1400295e0"},
            {"name": "xxh32", "file": "src/main.rs", "original": "0x140003d20"},
            {"name": "gone", "original": "FUN_140001000"}
        ]}))
        .unwrap();
        let gaps = compare_map(&defined, &map, &routines);
        assert_eq!(gaps.len(), 3, "{gaps:#?}");
        assert!(gaps.iter().any(|g| g.starts_with("guessed_helper") && g.contains("isn't in map.json")));
        assert!(gaps.iter().any(|g| g.starts_with("gone is in map.json but isn't a function in the source")));
        assert!(gaps.iter().any(|g| g.contains("routine FUN_140009000: level_table (guess) has no translation")), "{gaps:?}");
        let full: FunctionMap = serde_json::from_value(json!({"functions": [
            {"name": "main", "glue": "entry point"}, {"name": "compress_block", "original": "fun_1400295e0"},
            {"name": "xxh32", "original": "xxh32"}, {"name": "guessed_helper", "original": "level_table"}
        ]}))
        .unwrap();
        assert!(compare_map(&defined, &full, &routines).is_empty(), "{:?}", compare_map(&defined, &full, &routines));
        let bare: FunctionMap = serde_json::from_value(json!({"functions": [{"name": "main"}]})).unwrap();
        assert!(compare_map(&defined[..1], &bare, &[]).iter().any(|g| g.contains("no glue reason")));
    }

    fn interfaces(v: Value) -> Interfaces {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn interfaces_are_compared_exactly_and_each_difference_is_named() {
        let original = interfaces(json!({"interfaces": [
            {"name": "save header", "kind": "save", "size": 16, "source": "FUN_00439400", "fields": [
                {"name": "magic", "offset": 0, "size": 4, "type": "char[4]"},
                {"name": "slot", "offset": 4, "size": 2, "type": "i16"},
                {"name": "cash", "offset": 6, "size": 4, "type": "i32"}]},
            {"name": "controls", "kind": "controls", "fields": [{"name": "fire", "type": "Ctrl"}]}
        ]}));
        assert!(compare_interfaces(&original, &original).is_empty());
        let rebuild = interfaces(json!({"interfaces": [
            {"name": "save header", "size": 16, "fields": [
                {"name": "magic", "offset": 0, "size": 4, "type": "char[4]"},
                {"name": "slot", "offset": 4, "size": 4, "type": "i32"},
                {"name": "money", "offset": 8, "size": 4, "type": "i32"}]}
        ]}));
        let diff = compare_interfaces(&original, &rebuild);
        assert_eq!(diff.len(), 3, "{diff:?}");
        assert!(diff[0].contains("slot") && diff[0].contains("4 bytes not 2") && diff[0].contains("\"i32\" not \"i16\""), "{diff:?}");
        assert!(diff[1].contains("named \"money\" not \"cash\"") && diff[1].contains("offset 8 not 6"), "{diff:?}");
        assert_eq!(diff[2], "controls: missing from the rebuild");
    }

    #[test]
    fn files_are_read_with_their_version_checked() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(ROUTINES);
        assert!(read::<Routines>(&p).unwrap_err().contains("there's no"));
        std::fs::write(
            &p,
            r#"{"routines": [{"name": "grab damage", "address": "0x487432", "cases": [{"input": {"rnd": 0.5}, "output": 15, "how": "read"}]}]}"#,
        )
        .unwrap();
        let r: Routines = read(&p).unwrap();
        assert_eq!((r.version, r.routines[0].cases[0].output.clone()), (ACCURACY_VERSION, json!(15)));
        std::fs::write(&p, r#"{"version": 9, "routines": []}"#).unwrap();
        assert!(read::<Routines>(&p).unwrap_err().contains("newer"));
        std::fs::write(&p, "{").unwrap();
        assert!(read::<Routines>(&p).unwrap_err().contains("valid JSON"));
    }

    /// A module's toolchain.json stays in its own folder under app/match, a name can't leave it,
    /// and a split folder without one builds with the program's.
    #[test]
    fn a_modules_toolchain_is_kept_in_its_own_folder() {
        let app = tempfile::tempdir().unwrap();
        let own = toolchain_path(app.path(), Some("cmd.dll")).unwrap();
        assert!(own.starts_with(app.path().join(MATCH_DIR).join("cmd.dll")));
        assert_ne!(own, toolchain_path(app.path(), None).unwrap());
        for bad in ["..", "a/b", r"a\b", "c:x", "", " "] {
            assert!(toolchain_path(app.path(), Some(bad)).is_err(), "{bad:?}");
        }
        let folder = app.path().join(MATCH_DIR).join("cmd.dll");
        assert_eq!(toolchain_for_folder(app.path(), &folder), toolchain_path(app.path(), None).unwrap());
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(&own, "{}").unwrap();
        assert_eq!(toolchain_for_folder(app.path(), &folder), own);
    }
}

/// The xv6 kernel's map failed 177 times on three shapes the check didn't read: methods named
/// `Type::method` (fifteen types had a `new`), assembly routines in `global_asm!`, and originals
/// written with their address; an attribute's `reason = "… fn carries …"` was read as a function.
#[cfg(test)]
mod kernel_map {
    use super::*;
    use serde_json::json;

    const SOURCE: &str = concat!(
        "#![allow(clippy::missing_safety_doc, reason = \"each unsafe fn carries its own section\")]\n",
        "pub struct Proc { pid: i32 }\n",
        "impl Proc {\n    pub const fn new() -> Proc {\n        Proc { pid: 0 }\n    }\n}\n",
        "pub struct Buf { n: u32 }\n",
        "impl Default for Buf {\n    fn default() -> Buf {\n        Buf { n: 1 }\n    }\n}\n",
        "impl Buf {\n    pub fn new() -> Buf {\n        Buf { n: 2 }\n    }\n}\n",
        "global_asm! {\n    r#\"\n    .globl uservec\nuservec:\n    csrw sscratch, a0\n    sret\n    .globl kernelvec\nkernelvec:\n    addi sp, sp, -256\n\"#\n}\n",
        "pub fn walk(pt: u64) -> u64 {\n    pt\n}\n",
    );

    #[test]
    fn methods_assembly_and_addresses_in_a_kernel_map_are_read() {
        let defined: Vec<(String, String)> = defined_functions(SOURCE).into_iter().map(|n| (n, "kernel/src/proc.rs".into())).collect();
        let names: Vec<&str> = defined.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["new", "default", "new", "uservec", "kernelvec", "walk"], "no `carries`, and the assembly routines");
        let map: FunctionMap = serde_json::from_value(json!({"functions": [
            {"name": "Proc::new", "file": "kernel/src/proc.rs", "original": "procinit (0x80001a3e)"},
            {"name": "Buf::new", "file": "kernel/src/proc.rs", "glue": "an empty buffer"},
            {"name": "Buf::default", "file": "kernel/src/proc.rs", "glue": "the same"},
            {"name": "uservec", "file": "kernel/src/proc.rs", "original": "uservec (0x80006000)"},
            {"name": "kernelvec", "file": "kernel/src/proc.rs", "original": "0x80005550"},
            {"name": "walk", "file": "kernel/src/proc.rs", "original": "walk"},
            {"name": "bcache", "file": "kernel/src/proc.rs", "glue": "a static, not a function"}
        ]}))
        .unwrap();
        let routines = symbol_routines(concat!(
            "- fn 0x80001a3e: procinit (confirmed, ev_1) \u{2014} sets up the process table, walk its locks\n",
            "- fn 0x80006000: uservec (confirmed) \u{2014} saves the user registers\n",
            "- fn kernelvec at 0x80005550 (likely)\n",
            "- fn 0x80000f9a: walk (confirmed)\n",
            "- fn 0x80000c00: freerange (guess) \u{2014} calls kfree on each page, like walk\n",
        ));
        let gaps = compare_map(&defined, &map, &routines);
        assert_eq!(gaps.len(), 2, "{gaps:#?}");
        assert!(gaps.iter().any(|g| g.starts_with("bcache is in map.json but isn't a function in the source")), "{gaps:?}");
        assert!(gaps.iter().any(|g| g.contains("freerange") && g.contains("has no translation")), "a word in a routine's note isn't its name: {gaps:?}");
        // The audit takes each body from the right place.
        assert!(function_source(SOURCE, "Proc::new").is_some_and(|b| b.contains("pid: 0")));
        assert!(function_source(SOURCE, "Buf::new").is_some_and(|b| b.contains("n: 2") && !b.contains("pid")));
        assert!(function_source(SOURCE, "Buf::default").is_some_and(|b| b.contains("n: 1")));
        let vec = function_source(SOURCE, "uservec").unwrap_or_default();
        assert!(vec.contains("sscratch") && vec.contains("sret") && !vec.contains("addi sp"), "{vec}");
        assert!(function_source(SOURCE, "Nope::new").is_none());
        assert_eq!(original_ref("start (0x80000058)"), "0x80000058");
        assert_eq!(original_ref("swtch"), "swtch");
        assert_eq!(original_ref("FUN_80001000"), "FUN_80001000");
    }
}

#[cfg(test)]
mod live_map {
    use super::*;

    /// Every map gap of a real app, grouped: set CRAFT_ANYTHING_MAP_APP to its app/ folder.
    #[test]
    #[ignore = "set CRAFT_ANYTHING_MAP_APP"]
    fn live_map_gaps() {
        let app = std::path::PathBuf::from(std::env::var("CRAFT_ANYTHING_MAP_APP").expect("an app folder"));
        let mut defined = Vec::new();
        let mut stack = vec![app.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n != "target" && n != "accuracy") {
                        stack.push(p);
                    }
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let rel = p.strip_prefix(&app).unwrap().to_string_lossy().replace('\\', "/");
                    for n in defined_functions(&std::fs::read_to_string(&p).unwrap()) {
                        defined.push((n, rel.clone()));
                    }
                }
            }
        }
        let map: FunctionMap = read(&app.join(DIR).join(MAP)).unwrap();
        let symbols = std::fs::read_to_string(app.join(DIR).join(SYMBOLS)).unwrap_or_default();
        let gaps = compare_map(&defined, &map, &symbol_routines(&symbols));
        println!("{} defined, {} mapped, {} gaps", defined.len(), map.functions.len(), gaps.len());
        for g in &gaps {
            println!("{g}");
        }
    }
}

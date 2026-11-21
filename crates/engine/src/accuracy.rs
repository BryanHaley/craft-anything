//! High accuracy mode's files in `app/accuracy/`: what the original's important interfaces look
//! like, byte for byte (`interfaces.json`), and cases for its important routines with the outputs
//! the original gives (`routines.json`). The build proves it matches by running its own program
//! with `--interfaces <file>` (it writes its layouts in the same shape) and `--routine-tests
//! <file>` (it runs every case and reports each). Schemas are published in `docs/schemas/`
//! (`cargo xtask schemas`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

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
            let words: Vec<String> = rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|w| w.len() >= 2 && w.chars().any(|c| c.is_alphabetic() || c.is_ascii_digit()))
                .map(str::to_lowercase)
                .collect();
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
        let Some(t) = code_of(t) else { continue };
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

/// The most lines of one function an audit is given.
pub const MAX_FUNCTION_LINES: usize = 2000;

/// The source of the function `name` in `source`: from the line that defines it (as
/// [`defined_functions`] finds it) to its closing brace, counted outside strings, characters and
/// comments; or, for Python, to where the indentation goes back. None when it isn't there.
pub fn function_source(source: &str, name: &str) -> Option<String> {
    let lines: Vec<&str> = source.lines().collect();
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
    // Brace languages: count braces outside strings, characters and comments.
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
        match map.functions.iter().find(|m| &m.name == name) {
            None => out.push(format!("{name} ({file}) isn't in map.json: say which of the original's routines it translates, or why it's glue")),
            Some(m) if m.original.as_deref().is_none_or(|o| o.trim().is_empty()) && m.glue.as_deref().is_none_or(|g| g.trim().is_empty()) => {
                out.push(format!("{name} ({file}) has no counterpart in the original and no glue reason"))
            }
            Some(_) => {}
        }
    }
    for m in &map.functions {
        if !defined.iter().any(|(n, _)| n == &m.name) {
            out.push(format!("{} is in map.json but not in the source", m.name));
        }
    }
    for (line, words) in routines {
        let translated = map.functions.iter().filter_map(|m| m.original.as_deref()).any(|o| {
            let o = o.trim().to_lowercase();
            let o = o.trim_start_matches("0x").trim_start_matches("fun_");
            words.iter().any(|w| w == o || w.trim_start_matches("0x").trim_start_matches("fun_") == o)
        });
        if !translated {
            out.push(format!("the original's routine {line} has no translation in map.json"));
        }
    }
    out
}

/// The JSON schemas, for `cargo xtask schemas`.
pub fn map_schema() -> String {
    schema::<FunctionMap>()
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
        assert!(gaps.iter().any(|g| g.starts_with("gone is in map.json but not in the source")));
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
}

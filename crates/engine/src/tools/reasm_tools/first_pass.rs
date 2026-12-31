//! `native_match_first_pass`: source for every function of the program's own, written by the
//! matching decompiler ([`craft_anything_decompile`]) with no AI, before a builder starts. Those
//! that come out exact go into the hybrid build; the rest are where the builder starts from.

use super::hybrid::{self, Record, symbol_ok};
use super::hybrid::{RECORD, load_manifest};
use super::roadmap::{self, Score};
use super::write;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_decompile::first::{self, Kind, Report};
use craft_anything_decompile::split::Split;
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The tool's id.
pub const FIRST_PASS_TOOL: &str = "native_match_first_pass";
/// Where its sources and scores go, in the split's folder.
pub const FOLDER: &str = "first_pass";
/// The longest it may look for better source: four hours.
const MAX_SECONDS: u64 = 4 * 3600;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: FIRST_PASS_TOOL,
        title: "Write first source for every function",
        summary: "In instruction matching, write C++ for every function of the program's own with no AI: a split (native_reasm_split, native_reasm_library) of a 32-bit x86 Windows program made by Visual C++, with its compiler set up and probed. Each function is decompiled, compiled with the original's own compiler and scored; then other ways of writing it are tried until its instructions are the original's or the time is up. Writes first_pass/ in the folder: a source file for each function and first_pass.json with each one's score. Those that match exactly are added to hybrid.json, so the next native_reasm_hybrid builds and scores them, and native_match_next gives the rest with their source to start from. Functions already from C are left as they are. Flags that make more functions match are added to extra_flags, unless the hybrid already has functions from C, which were written under its flags. seconds is how long to look (at most 14400, default 1800; 0 writes each function one way only). Runs the compiler (Deep mode).",
        beginner: "Writes a first version of the whole program's code by itself, much of it already exact, for the AI to finish.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<FirstPassParams>,
        run: native_match_first_pass,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirstPassParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// How long to look for better source, in seconds (at most 14400, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
    /// Put every function whose source compiles in the hybrid build, not only those that match
    /// exactly: a whole rebuilt program to check and improve (default true).
    #[serde(default = "default_every")]
    pub every: bool,
}

fn default_every() -> bool {
    true
}

fn default_seconds() -> u64 {
    1800
}

fn native_match_first_pass(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FirstPassParams = parse_params(params)?;
    if p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be at most {MAX_SECONDS}")));
    }
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let m = load_manifest(&folder)?;
    let mut rec = hybrid::record_or_new(ctx, &folder)?;
    if rec.compiler.family != "msvc" || !m.processor.eq_ignore_ascii_case("x86") {
        return Err(ToolError::invalid(format!(
            "a first pass is only written for 32-bit x86 programs made by Visual C++; this one is {} code made by {}",
            m.processor, rec.compiler.family
        ))
        .with_remediation("Start each function from its decompiled C (native_function_pseudocode)."));
    }
    // The decompiler reads the compiler and flags from it.
    save(&folder, &rec)?;
    let mut split = Split::open(&folder).map_err(ToolError::invalid)?;
    let have: BTreeSet<u64> = rec.functions.iter().map(|f| f.entry).collect();
    let entries: Vec<u32> = split.own().into_iter().filter(|e| !have.contains(&u64::from(*e))).collect();
    if entries.is_empty() {
        return Ok(ToolOutput::Value(
            json!({"summary": "Every function of the program's own is from C already, so there was nothing to write.", "functions": 0}),
        ));
    }
    ctx.report(None, format!("Writing source for {} functions", entries.len()));
    let (start, all) = (Instant::now(), entries.len());
    let tell = |exact: usize, open: usize, compiled: usize| {
        let done = if p.seconds == 0 { 1.0 } else { (start.elapsed().as_secs_f32() / p.seconds as f32).min(1.0) };
        ctx.report(Some(done), format!("{exact} of {all} functions match exactly; {open} still being tried ({compiled} files compiled)"));
        ctx.cancel.check().is_ok()
    };
    let r =
        first::first_pass(&mut split, &entries, &folder.join(FOLDER), Duration::from_secs(p.seconds), !have.is_empty(), &tell).map_err(ToolError::invalid)?;
    ctx.cancel.check()?;
    let added = add(&folder, &mut rec, &r, p.every);
    save(&folder, &rec)?;
    roadmap::write_roadmap(&folder)?;
    Ok(ToolOutput::Value(told(&folder, &r, added, p.every)))
}

fn save(folder: &Path, rec: &Record) -> Result<(), ToolError> {
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(rec).map_err(|e| ToolError::invalid(e.to_string()))?)
}

/// Put the exact functions in the hybrid's record, or `every` one whose source compiles, with what
/// they name; how many.
fn add(folder: &Path, rec: &mut Record, r: &Report, every: bool) -> usize {
    rec.extra_flags.extend(r.flags.iter().cloned());
    let mut scores = roadmap::read_scores(folder);
    let mut added = 0;
    // One that another function runs into has no place of its own in the split to be built at.
    let places: Option<BTreeSet<u64>> = load_manifest(folder).ok().map(|m| m.functions.iter().map(|f| f.entry).collect());
    for f in r.functions.iter().filter(|f| symbol_ok(&f.symbol) && places.as_ref().is_none_or(|p| p.contains(&u64::from(f.entry)))) {
        if !(f.kind == Kind::Exact || every && !matches!(f.kind, Kind::Failed | Kind::Assembly)) {
            continue;
        }
        let entry = u64::from(f.entry);
        if rec.functions.iter().any(|x| x.entry == entry) {
            continue;
        }
        // What an earlier draft of it was before the types were shared is of no use now.
        let _ = std::fs::remove_file(folder.join(super::tidy::OWN).join(&f.source));
        rec.functions.push(hybrid::Function {
            entry,
            name: format!("sub_{entry:x}"),
            source: folder.join(FOLDER).join(&f.source).display().to_string(),
            symbol: f.symbol.clone(),
            from: "c".into(),
            alone: false,
            end: Some(u64::from(f.end)).filter(|e| *e > entry),
            copies: f.copies.iter().map(|(n, a)| (n.clone(), u64::from(*a))).collect(),
        });
        let out_of = u64::from(f.out_of);
        let matched = if f.kind == Kind::Exact { out_of } else { u64::from(f.matched).min(out_of.saturating_sub(1)) };
        scores.insert(format!("{entry:#x}"), Score { matched, out_of, first_difference: None, flat: 0, best: matched });
        added += 1;
    }
    for (name, at) in r.symbols.iter().filter(|(n, _)| symbol_ok(n)) {
        rec.symbols.entry(name.clone()).or_insert(u64::from(*at));
    }
    roadmap::write_scores(folder, &scores);
    added
}

fn told(folder: &Path, r: &Report, added: usize, every: bool) -> Value {
    let t = &r.totals;
    let share = |a: usize, b: usize| if b == 0 { 0.0 } else { (1000.0 * a as f64 / b as f64).round() / 10.0 };
    json!({
        "summary": format!(
            "{} of {} functions match exactly ({}% of the instructions); {} match 80% or more. {added} {} were added to the hybrid: build it (native_reasm_hybrid) to confirm them.",
            t.exact, t.functions, share(t.exact_instructions, t.instructions), t.mostly,
            if every { "that compile" } else { "exact ones" }
        ),
        "functions": t.functions,
        "exact": t.exact,
        "exact_instructions_percent": share(t.exact_instructions, t.instructions),
        "mostly_matching": t.mostly,
        "with_assembly": r.functions.iter().filter(|f| f.kind == Kind::Assembly).map(|f| format!("{:#x}", f.entry)).collect::<Vec<_>>(),
        "not_compiling": t.failed,
        "flags_added": r.flags,
        "sources": folder.join(FOLDER).display().to_string(),
        "seconds": r.seconds,
    })
}

/// Whether the split has had its first pass, to its end.
pub fn first_pass_done(folder: &Path) -> bool {
    folder.join(FOLDER).join(first::REPORT).is_file()
}

/// Whether a function's source is still the file the first pass wrote for it alone.
pub fn is_draft(folder: &Path, source: &Path) -> bool {
    source.starts_with(folder.join(FOLDER))
}

/// How a source from [`first_source`] starts.
pub const FIRST_SOURCE: &str = "/* Written by Craft Anything's matching decompiler";

/// A first pass's source without what has its function compiled static: whoever goes on from it
/// writes an ordinary function, and a build has it static by itself. A callee put in front stays
/// static, or its caller passes it arguments another way.
pub(super) fn as_written(text: &str) -> String {
    const OWN: &str = "__declspec(noinline) ";
    const STATIC: &str = "static ";
    const CALLER: &str = "\nvoid craft_calls_";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(CALLER) {
        out.push_str(&rest[..at]);
        let mut depth = 0;
        let end = rest[at..].char_indices().find(|(_, c)| {
            depth += i32::from(*c == '{') - i32::from(*c == '}');
            *c == '}' && depth == 0
        });
        rest = end.map_or("", |(end, _)| rest[at + end + 1..].strip_prefix('\n').unwrap_or(&rest[at + end + 1..]));
    }
    out.push_str(rest);
    // A callee in front has the first of these twice.
    out.split_inclusive('\n')
        .map(|l| match l.strip_prefix(OWN) {
            Some(l) if l.starts_with(OWN) => l,
            Some(l) => l.strip_prefix(STATIC).unwrap_or(l),
            None => l,
        })
        .collect()
}

/// The source the first pass wrote for a function, when it compiles, under what it scored. It is
/// C++; for a split in C, without what C hasn't got.
pub fn first_source(folder: &Path, entry: u64) -> Option<String> {
    let draft = draft_of(folder, entry)?;
    let mut text = as_written(&std::fs::read_to_string(draft["source"].as_str()?).ok()?);
    if !hybrid::split_is_cpp(folder) {
        text = text.replace("extern \"C\" ", "extern ");
        if text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w == "bool") {
            text.insert_str(0, "typedef unsigned char bool;\n");
        }
    }
    Some(format!("{FIRST_SOURCE} and compiled with the original's compiler: {} of {} instructions match. */\n{text}", draft["matched"], draft["out_of"]))
}

/// What the first pass wrote for a function, for a builder to start from.
pub(super) fn draft_of(folder: &Path, entry: u64) -> Option<Value> {
    let dir = folder.join(FOLDER);
    let r: Report = serde_json::from_slice(&std::fs::read(dir.join(first::REPORT)).ok()?).ok()?;
    let f = r.functions.iter().find(|f| u64::from(f.entry) == entry && f.kind != Kind::Failed)?;
    Some(json!({
        "source": dir.join(&f.source).display().to_string(),
        "matched": f.matched,
        "out_of": f.out_of,
        "note": "C++ written by the matching decompiler, scored with the original's compiler. Start from it: its control flow and expressions are close to the original's. Give its functions, structures and variables real names, and change what still differs.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_is_an_ordinary_function() {
        let text = "extern int g;\n\n__declspec(noinline) static int sub_10(int a1)\n{\n    return a1 + g;\n}\n\nvoid craft_calls_sub_10(int a1)\n{\n    sub_10(a1);\n}\n";
        assert_eq!(as_written(text), "extern int g;\n\nint sub_10(int a1)\n{\n    return a1 + g;\n}\n");
        // Laid out by a formatter, short ones are on one line.
        let laid = "extern int g;\n\n__declspec(noinline) static int sub_10(int a1) { return a1 + g; }\n\nvoid craft_calls_sub_10(int a1) { sub_10(a1); }\nint after;\n";
        assert_eq!(as_written(laid), "extern int g;\n\nint sub_10(int a1) { return a1 + g; }\nint after;\n");
        // One with a callee in front keeps its own code after it, and the callee static.
        let two = "__declspec(noinline) __declspec(noinline) static int sub_10(int a1)\n{\n    return a1;\n}\n\nvoid craft_calls_sub_10(int a1)\n{\n    sub_10(a1);\n}\n\nint sub_20(int a1)\n{\n    return sub_10(a1);\n}\n";
        assert_eq!(
            as_written(two),
            "__declspec(noinline) static int sub_10(int a1)\n{\n    return a1;\n}\n\nint sub_20(int a1)\n{\n    return sub_10(a1);\n}\n"
        );
    }

    fn function(entry: u32, kind: Kind, matched: u32) -> first::Function {
        first::Function {
            entry,
            source: format!("{entry:08x}.cpp"),
            symbol: format!("sub_{entry:08x}"),
            kind,
            end: entry + 1,
            copies: std::collections::BTreeMap::new(),
            matched,
            alike: matched,
            out_of: 10,
            instructions: 10,
            error: String::new(),
        }
    }

    /// Only what matches exactly goes into the hybrid, and a builder's own C stays.
    #[test]
    fn exact_functions_join_the_hybrid_and_a_builders_own_stay() {
        let d = tempfile::tempdir().unwrap();
        let functions =
            vec![function(0x1000, Kind::Exact, 10), function(0x2000, Kind::Near, 9), function(0x3000, Kind::Assembly, 10), function(0x4000, Kind::Exact, 10)];
        let r = Report { totals: first::Totals::of(&functions), functions, symbols: [("shared".to_string(), 7u32)].into(), ..Report::default() };
        let mut rec: Record = serde_json::from_value(json!({
            "version": 1, "compiler": {"family": "msvc", "program": "cl", "runs_in": "host"}, "flags": [], "flags_from": "",
            "symbols": {"shared": 9}, "functions": [{"entry": 0x4000, "name": "Mine", "source": "mine.cpp", "symbol": "Mine", "from": "c"}]
        }))
        .unwrap();
        let mut whole = rec.clone();
        assert_eq!(add(d.path(), &mut rec, &r, false), 1);
        assert_eq!(rec.functions.iter().map(|f| (f.entry, f.symbol.as_str())).collect::<Vec<_>>(), [(0x4000, "Mine"), (0x1000, "sub_00001000")]);
        assert_eq!(rec.symbols["shared"], 9, "an address the builder gave stands");
        // A whole rebuild has what doesn't match too, and it isn't scored as if it did.
        std::fs::remove_file(d.path().join(roadmap::SCORES)).unwrap();
        assert_eq!(add(d.path(), &mut whole, &r, true), 2, "what is assembly stays the original's");
        let scores = roadmap::read_scores(d.path());
        assert!(scores["0x1000"].matches() && !scores["0x2000"].matches());
        assert_eq!((r.totals.exact, r.totals.mostly), (2, 4), "assembly isn't exact");
        std::fs::create_dir_all(d.path().join(FOLDER)).unwrap();
        std::fs::write(d.path().join(FOLDER).join(first::REPORT), serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(draft_of(d.path(), 0x2000).unwrap()["matched"], 9);
        assert!(draft_of(d.path(), 0x5000).is_none());
    }
}

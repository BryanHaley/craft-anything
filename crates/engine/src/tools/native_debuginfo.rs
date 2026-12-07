//! A program's types from its debug information, with the built-in readers: DWARF inside ELF,
//! Mach-O and MinGW PE files, and the Microsoft PDB an MSVC-built program names (found beside the
//! program, at the path it names, or given). List them, or show one's layout: size, each field's
//! offset, type and size, enum values, what a typedef names.

use super::native_common::spec;
use super::native_formats::{builder, input};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, ErrorCode, Limitation, Location, ToolError};
use craft_anything_formats::debuginfo::{self, DebugTypes, TypeDef};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The largest program or PDB read.
const MAX_FILE: u64 = 2 << 30;
/// The most types one page lists.
const MAX_PAGE: usize = 500;
/// A PDB file starts with this.
const PDB_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00";

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "native_types_list",
            "Types from debug info",
            "List the structs, classes, unions, enums and typedefs a program's debug information describes, with each one's size and field count: DWARF inside ELF, Mach-O or MinGW files, or the PDB an MSVC-built program names (looked for at the path it names and beside the program; give pdb to point at it). filter keeps names containing it; kind keeps one kind; paged with offset and limit. Uses the active target unless path is given (a program or a .pdb).",
            "Lists the data types a program's debug information describes.",
            Toolset::Native,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<ListParams>,
            native_types_list,
        ),
        spec(
            "native_type_show",
            "Type layout",
            "Show one type from a program's debug information by its name (exact, as native_types_list gives it): its size and kind; for a struct, class or union each field's offset, type, size and bitfield bits; for an enum each value; for a typedef what it names. A name that isn't there is answered with the closest names.",
            "Shows how one data type is laid out in memory.",
            Toolset::Native,
            Effects::EVIDENCE,
            Requires::Nothing,
            schema_of::<ShowParams>,
            native_type_show,
        ),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// A program or .pdb (absolute path); the active target when left out.
    #[serde(default)]
    pub path: Option<String>,
    /// The PDB to read for a Windows program (absolute path), when it isn't where the program says.
    #[serde(default)]
    pub pdb: Option<String>,
    /// Keep names containing this (any case).
    #[serde(default)]
    pub filter: Option<String>,
    /// Keep one kind: struct, class, union, enum or typedef.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub offset: usize,
    /// How many to list (100 unless set; at most 500).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShowParams {
    /// The type's name, e.g. `proc` or `alloc::string::String`.
    pub name: String,
    /// A program or .pdb (absolute path); the active target when left out.
    #[serde(default)]
    pub path: Option<String>,
    /// The PDB to read for a Windows program (absolute path), when it isn't where the program says.
    #[serde(default)]
    pub pdb: Option<String>,
}

/// The active target's types, read once.
struct TypesCache {
    types: Arc<DebugTypes>,
    source: Value,
    notes: Vec<Limitation>,
}

/// Where the types came from and what to say about them.
struct Loaded {
    types: Arc<DebugTypes>,
    source: Value,
    notes: Vec<Limitation>,
    subject: craft_anything_evidence::Subject,
}

fn read_capped(path: &Path) -> Result<Vec<u8>, ToolError> {
    let meta = std::fs::metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
    if meta.len() > MAX_FILE {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("{} is {} bytes; the limit is {MAX_FILE}", path.display(), meta.len())));
    }
    std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))
}

/// The places to look for the PDB a program names: the path itself, its file name beside the
/// program, and the program's own name with `.pdb`.
pub(crate) fn pdb_candidates(program: Option<&Path>, named: &str) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from(named)];
    if let Some(dir) = program.and_then(Path::parent) {
        if let Some(file) = named.rsplit(['\\', '/']).next().filter(|f| !f.is_empty()) {
            out.push(dir.join(file));
        }
        if let Some(stem) = program.and_then(Path::file_stem) {
            out.push(dir.join(format!("{}.pdb", stem.to_string_lossy())));
        }
    }
    out
}

fn load(ctx: &mut Ctx<'_>, path: &Option<String>, pdb: &Option<String>) -> Result<Loaded, ToolError> {
    let cached = path.is_none() && pdb.is_none();
    if cached && let Some(c) = ctx.session.active()?.ext.get::<TypesCache>() {
        let subject = ctx.session.active()?.target.subject();
        return Ok(Loaded { types: c.types.clone(), source: c.source.clone(), notes: c.notes.clone(), subject });
    }
    let (bytes, subject) = input(ctx, path, MAX_FILE)?;
    let program: Option<PathBuf> = match path {
        Some(p) => Some(PathBuf::from(p)),
        None => Some(ctx.session.active()?.target.path.clone()),
    };
    let unreadable = |what: &str, why: String| ToolError::unsupported(format!("The {what} can't be read: {why}"));
    let mut notes = Vec::new();
    let (types, source) = if bytes.starts_with(PDB_MAGIC) {
        let (t, id) = debuginfo::pdb_types(&bytes).map_err(|e| unreadable("PDB", e))?;
        (t, json!({"format": "PDB", "file": program, "guid": id.guid, "age": id.age}))
    } else if pdb.is_none() && debuginfo::has_dwarf(&bytes) {
        (debuginfo::dwarf_types(&bytes).map_err(|e| unreadable("DWARF", e))?, json!({"format": "DWARF", "file": program}))
    } else {
        let named = debuginfo::pdb_reference(&bytes);
        let candidates: Vec<PathBuf> = match (pdb, &named) {
            (Some(p), _) => vec![PathBuf::from(p)],
            (None, Some(r)) => pdb_candidates(program.as_deref(), &r.path),
            (None, None) => {
                return Err(ToolError::new(ErrorCode::NotFound, "It has no debug information: no DWARF sections, and it names no PDB.").with_remediation(
                    "A build with debug information (-g for GCC and Clang, /Zi or /DEBUG for MSVC) has it; give pdb if its PDB is elsewhere.",
                ));
            }
        };
        let Some(found) = candidates.iter().find(|c| c.is_file()) else {
            let looked: Vec<String> = candidates.iter().map(|c| c.display().to_string()).collect();
            return Err(ToolError::new(ErrorCode::NotFound, format!("Its PDB wasn't found (looked at {}).", looked.join(", ")))
                .with_remediation("Put the PDB beside the program, or give its path as pdb.")
                .with_details(json!({"pdb_named": named, "looked_at": looked})));
        };
        let pdb_bytes = read_capped(found)?;
        let (t, id) = debuginfo::pdb_types(&pdb_bytes).map_err(|e| unreadable("PDB", e))?;
        if let Some(r) = &named
            && (r.guid != id.guid || r.age != id.age)
        {
            notes.push(Limitation::new(
                "pdb_mismatch",
                format!(
                    "{} isn't the PDB this program was built with (it is {} age {}; the program names {} age {}): its layouts may differ",
                    found.display(),
                    id.guid,
                    id.age,
                    r.guid,
                    r.age
                ),
            ));
        }
        (t, json!({"format": "PDB", "file": found, "guid": id.guid, "age": id.age, "program_names": named}))
    };
    if types.truncated {
        notes.push(Limitation::new("debug_info_capped", "a limit was reached reading the debug information: some types are left out"));
    }
    let types = Arc::new(types);
    if cached {
        ctx.session.active_mut()?.ext.insert(Arc::new(TypesCache { types: types.clone(), source: source.clone(), notes: notes.clone() }));
    }
    Ok(Loaded { types, source, notes, subject })
}

fn brief(t: &TypeDef) -> Value {
    json!({"name": t.name, "kind": t.kind, "size": t.size, "fields": t.members.len() + t.enumerators.len(), "target": t.target})
}

fn native_types_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListParams = parse_params(params.clone())?;
    let limit = p.limit.unwrap_or(100).clamp(1, MAX_PAGE);
    let l = load(ctx, &p.path, &p.pdb)?;
    let filter = p.filter.as_deref().map(str::to_lowercase);
    let kept: Vec<&TypeDef> = l
        .types
        .types
        .iter()
        .filter(|t| filter.as_deref().is_none_or(|f| t.name.to_lowercase().contains(f)))
        .filter(|t| p.kind.as_deref().is_none_or(|k| t.kind.eq_ignore_ascii_case(k)))
        .collect();
    let page: Vec<Value> = kept.iter().skip(p.offset).take(limit).map(|t| brief(t)).collect();
    let next = (p.offset + page.len() < kept.len()).then_some(p.offset + page.len());
    let counts = |k: &str| l.types.types.iter().filter(|t| t.kind == k).count();
    let summary = format!(
        "{} types from {} ({} structs, {} classes, {} unions, {} enums, {} typedefs); {} match, showing {} from {}.",
        l.types.types.len(),
        l.types.format,
        counts("struct"),
        counts("class"),
        counts("union"),
        counts("enum"),
        counts("typedef"),
        kept.len(),
        page.len(),
        p.offset
    );
    let result = json!({"source": l.source, "total": l.types.types.len(), "matching": kept.len(), "offset": p.offset, "next_offset": next, "types": page, "duplicates_merged": l.types.duplicates});
    let ev = builder(ctx, "native_types_list", l.subject, params)
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .limitations(l.notes)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn native_type_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ShowParams = parse_params(params.clone())?;
    let l = load(ctx, &p.path, &p.pdb)?;
    let wanted = p.name.trim().trim_start_matches("struct ").trim_start_matches("union ").trim_start_matches("enum ").trim_start_matches("class ");
    let all: Vec<&TypeDef> = l.types.types.iter().filter(|t| t.name == wanted).collect();
    if all.is_empty() {
        let lower = wanted.to_lowercase();
        let mut near: Vec<&str> =
            l.types.types.iter().map(|t| t.name.as_str()).filter(|n| n.to_lowercase().contains(&lower) || lower.contains(&n.to_lowercase())).collect();
        near.sort_by_key(|n| n.len());
        near.truncate(10);
        return Err(ToolError::new(ErrorCode::NotFound, format!("No type named {wanted} in the debug information ({} types).", l.types.types.len()))
            .with_remediation("Use a name as native_types_list gives it (filter finds them).")
            .with_details(json!({"similar": near})));
    }
    let shown: Vec<Value> = all.iter().map(|t| serde_json::to_value(t).unwrap_or(Value::Null)).collect();
    let first = all.first().copied();
    let summary = match first {
        Some(t) if t.kind == "typedef" => {
            format!("typedef {} {}{}.", t.target.as_deref().unwrap_or("?"), t.name, t.size.map(|s| format!(" ({s} bytes)")).unwrap_or_default())
        }
        Some(t) => {
            let fields: Vec<String> = t
                .members
                .iter()
                .take(12)
                .map(|m| format!("{}@{}", m.name, m.offset.map(|o| o.to_string()).unwrap_or_else(|| "?".into())))
                .chain(t.enumerators.iter().take(12).map(|e| format!("{}={}", e.name, e.value)))
                .collect();
            format!("{} {}: {} bytes, {}.", t.kind, t.name, t.size.map(|s| s.to_string()).unwrap_or_else(|| "?".into()), fields.join(", "))
        }
        None => String::new(),
    };
    let mut notes = l.notes;
    if all.len() > 1 {
        notes.push(Limitation::new(
            "several_definitions",
            format!("{} different types share this name (different compile units or templates); all are listed", all.len()),
        ));
    }
    let result = json!({"source": l.source, "types": shown});
    let ev = builder(ctx, "native_type_show", l.subject, params)
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .limitations(notes)
        .coverage(Coverage::complete(1))
        .location(Location::new("type", wanted))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, ToolError> {
        e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone())
    }

    /// The engine's own test program: its PDB on Windows (MSVC), its DWARF on Linux.
    #[test]
    fn a_programs_types_are_listed_and_shown_from_its_own_debug_info() {
        let Ok(exe) = std::env::current_exe() else { return };
        let Ok(bytes) = std::fs::read(&exe) else { return };
        if !debuginfo::has_dwarf(&bytes) && debuginfo::pdb_reference(&bytes).is_none() {
            return;
        }
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        let e = Engine::new(s);
        let path = exe.display().to_string();
        let listed = call(&e, "native_types_list", json!({"path": path, "filter": "string::String", "kind": "struct"})).unwrap();
        // Development builds carry line tables only (#1584): types are there with
        // CARGO_PROFILE_DEV_DEBUG=2, which is when this test checks them.
        if listed["matching"].as_u64() == Some(0) && std::env::var("CARGO_PROFILE_DEV_DEBUG").as_deref() != Ok("2") {
            eprintln!("this build has no type information (line tables only): run with CARGO_PROFILE_DEV_DEBUG=2 to test it");
            return;
        }
        assert!(listed["matching"].as_u64().unwrap() >= 1, "{listed}");
        let shown = call(&e, "native_type_show", json!({"path": path, "name": "alloc::string::String"})).unwrap();
        let t = &shown["types"][0];
        assert_eq!((t["kind"].as_str(), t["size"].as_u64()), (Some("struct"), Some(24)), "{shown}");
        let err = e.call("native_type_show", json!({"path": path, "name": "alloc::string::Strin"}), CallOptions::new(Caller::Cli)).unwrap_err();
        assert!(err.details.unwrap()["similar"].as_array().unwrap().iter().any(|n| n == "alloc::string::String"));
    }

    #[test]
    fn a_file_without_debug_info_says_what_would_have_it() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("plain.bin");
        std::fs::write(&f, b"\x7fELF not really").unwrap();
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        let e = Engine::new(s);
        let err = e.call("native_types_list", json!({"path": f.display().to_string()}), CallOptions::new(Caller::Cli)).unwrap_err();
        assert!(err.message.contains("no debug information") || err.message.contains("can't be read"), "{err:?}");
        // A PE that names a PDB nobody has.
        assert_eq!(pdb_candidates(Some(Path::new("C:/apps/game/game.exe")), r"D:\build\out\game.pdb").len(), 3);
        assert!(pdb_candidates(Some(Path::new("C:/apps/game/game.exe")), r"D:\build\out\game.pdb")[1].ends_with("game.pdb"));
    }
}

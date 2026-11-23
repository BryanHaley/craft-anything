//! Annotations (names, comments, bookmarks) and navigation (cursor, next/previous address).
//! Annotations live on the open target and are saved to the project when one is open; every
//! write is read back and returned.

use super::native_common::{address_or_cursor, hex, image, name_of, native, resolve_function, select_document, spec, user_names};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::native as an;
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Longest name we keep (in UTF-16 units, like common disassembler limits).
pub const MAX_NAME_UNITS: usize = 1024;
pub const MAX_COMMENT_CHARS: usize = 16_384;

pub fn specs() -> Vec<ToolSpec> {
    use Toolset::Native;
    let t = Requires::Target;
    let edit = Effects::MUTATES_TARGET.union(Effects::MUTATES_SESSION).union(Effects::MAY_DISCARD_DATA);
    let nav = Effects::MUTATES_SESSION.union(Effects::CHANGES_UI_STATE);
    vec![
        spec(
            "native_name_set",
            "Name an address",
            "Give an address a name (an empty name clears yours), with how sure it is (confirmed, likely or guess) and what it rests on. Names show everywhere: listings, assembly, pseudo-C (Ghidra's too: they go into its analysis, so what calls or uses the address reads with the name), call graphs; a guess is marked as one. Saved with the project.",
            "Give a place in the program a meaningful name.",
            Native,
            edit,
            t,
            schema_of::<SetNameParams>,
            native_name_set,
        ),
        spec(
            "native_struct_define",
            "Define a struct",
            "Define (or redefine) a struct or class by name: its size and its members (name, offset, type: byte, char, short, int, long, float, double, pointer or another struct's name, and count for an array). Apply it to an address with native_type_apply; Ghidra then decompiles uses of it as members (`player.health`). Saved with the project.",
            "Describe the layout of a piece of data.",
            Native,
            edit,
            t,
            schema_of::<StructParams>,
            native_struct_define,
        ),
        spec(
            "native_type_apply",
            "Set the type at an address",
            "Say what type the data at an address is (a struct from native_struct_define, or byte, char, short, int, long, float, double, pointer); an empty type clears it. Ghidra decompiles code that uses the address with that type. Saved with the project.",
            "Say what kind of data is at a place in the program.",
            Native,
            edit,
            t,
            schema_of::<TypeParams>,
            native_type_apply,
        ),
        spec(
            "native_variable_rename",
            "Name a local",
            "Rename a local variable or parameter in one function's pseudo-C (`from` as the decompiler names it, `to` yours; an empty `to` clears yours). Saved with the project and given to Ghidra's analysis.",
            "Give a variable in a function a meaningful name.",
            Native,
            edit,
            t,
            schema_of::<RenameLocalParams>,
            native_variable_rename,
        ),
        spec(
            "native_names_set",
            "Name many addresses",
            "Name several addresses at once; reports success per address.",
            "Rename several things at once.",
            Native,
            edit,
            t,
            schema_of::<SetNamesParams>,
            native_names_set,
        ),
        spec(
            "native_names_import",
            "Import names",
            "Name addresses from a symbol map you have: Apple's MPW ROM maps (`ROM.List`), `name 0xADDRESS` or `ADDRESS name` lists, `nm` output or CSV. A map whose addresses don't fall in the target (a ROM map that says its ROM sat at $400000, or gives offsets from its start) is moved to where the target is, unless you give an offset. Names you set yourself are kept. Saved with the project and given to Ghidra.",
            "Bring in names for a program from a map file.",
            Native,
            edit,
            t,
            schema_of::<ImportNamesParams>,
            native_names_import,
        ),
        spec(
            "native_comment_write",
            "Write comment",
            "Set the comment at an address (empty clears it) and read it back.",
            "Leave a note at an address.",
            Native,
            edit,
            t,
            schema_of::<SetCommentParams>,
            native_comment_write,
        ),
        spec(
            "native_inline_comment_write",
            "Write inline comment",
            "Set the inline (end-of-line) comment at an address (empty clears it) and read it back.",
            "Leave a short note on a line.",
            Native,
            edit,
            t,
            schema_of::<SetCommentParams>,
            native_inline_comment_write,
        ),
        spec(
            "native_bookmark_add",
            "Bookmark",
            "Bookmark an address with an optional name.",
            "Bookmark a place to come back to.",
            Native,
            edit,
            t,
            schema_of::<BookmarkParams>,
            native_bookmark_add,
        ),
        spec(
            "native_bookmark_remove",
            "Remove bookmark",
            "Remove the bookmark at an address.",
            "Remove a bookmark.",
            Native,
            edit,
            t,
            schema_of::<AddrParams>,
            native_bookmark_remove,
        ),
        spec(
            "native_function_label",
            "Annotate function",
            "Rename a function and/or set its entry comment and inline comment in one step (empty strings clear), read them back, and return the refreshed function facts.",
            "Rename a function and note what it does.",
            Native,
            edit,
            t,
            schema_of::<AnnotateParams>,
            native_function_label,
        ),
        spec(
            "native_cursor_address_show",
            "Cursor address",
            "The cursor address in the active document (set with native_cursor_goto or in the app).",
            "Where am I looking?",
            Native,
            Effects::READ_ONLY,
            t,
            schema_of::<DocParams>,
            native_cursor_address_show,
        ),
        spec(
            "native_cursor_function_show",
            "Cursor function",
            "The function containing the cursor.",
            "Which function am I looking at?",
            Native,
            Effects::EVIDENCE,
            t,
            schema_of::<DocParams>,
            native_cursor_function_show,
        ),
        spec(
            "native_document_show",
            "Current document",
            "The active document (open target).",
            "Which file am I looking at?",
            Native,
            Effects::READ_ONLY,
            t,
            schema_of::<NoParams>,
            native_document_show,
        ),
        spec(
            "native_cursor_goto",
            "Go to address",
            "Move the cursor to an address (must be mapped in the program).",
            "Jump to a place in the program.",
            Native,
            nav,
            t,
            schema_of::<AddrParams>,
            native_cursor_goto,
        ),
        spec(
            "native_cursor_forward",
            "Next address",
            "The address of the next instruction (in code) or next byte (in data) after an address (the cursor by default). Doesn't move the cursor.",
            "Step forward one instruction.",
            Native,
            Effects::READ_ONLY,
            t,
            schema_of::<OptAddrParams>,
            native_cursor_forward,
        ),
        spec(
            "native_cursor_back",
            "Previous address",
            "The address of the previous instruction (in code) or previous byte (in data) before an address (the cursor by default). Doesn't move the cursor.",
            "Step back one instruction.",
            Native,
            Effects::READ_ONLY,
            t,
            schema_of::<OptAddrParams>,
            native_cursor_back,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddrParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Virtual address (0x-hex).
    pub address: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OptAddrParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Virtual address (0x-hex); the cursor when omitted.
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetNameParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Virtual address (0x-hex).
    pub address: String,
    /// New name; empty clears your name.
    pub name: String,
    /// How sure the name is: confirmed (read in the code), likely, or guess. A guess is marked as
    /// one wherever it's shown. Leave out for your own name.
    #[serde(default)]
    pub confidence: Option<crate::session::NameConfidence>,
    /// What the name rests on (an evidence id, a function, a string).
    #[serde(default)]
    pub evidence: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StructParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// The struct's name.
    pub name: String,
    /// Its size in bytes.
    pub size: u32,
    pub fields: Vec<crate::session::StructField>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Virtual address (0x-hex).
    pub address: String,
    /// A struct's name or a basic type; empty clears it.
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameLocalParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// The function (name or address).
    #[serde(alias = "address")]
    pub function: String,
    /// The local's name as the decompiler gives it (`local_38`, `param_1`, `iVar20`).
    pub from: String,
    /// Your name for it; empty clears yours.
    pub to: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetNamesParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Map of address (0x-hex) → name; empty names clear.
    pub names: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportNamesParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// The symbol map (an absolute path).
    pub path: String,
    /// Added to every address in the map (0x-hex; `-0x400000` moves it down). Leave out to place
    /// the map where most of its names land in the target.
    #[serde(default)]
    pub offset: Option<String>,
    /// How sure the names are: confirmed (the default: a map from the program's makers), likely
    /// or guess.
    #[serde(default)]
    pub confidence: Option<crate::session::NameConfidence>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetCommentParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Virtual address (0x-hex).
    pub address: String,
    /// Comment text; empty clears it.
    pub comment: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BookmarkParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Virtual address (0x-hex).
    pub address: String,
    /// Bookmark label.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnotateParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Function name or address.
    #[serde(alias = "address")]
    pub function: String,
    /// New name (empty clears your name).
    #[serde(default)]
    pub name: Option<String>,
    /// Comment at the entry (empty clears).
    #[serde(default)]
    pub comment: Option<String>,
    /// Inline comment at the entry (empty clears).
    #[serde(default)]
    pub inline_comment: Option<String>,
}

fn check_name(name: &str) -> Result<(), ToolError> {
    if name.encode_utf16().count() > MAX_NAME_UNITS {
        return Err(ToolError::invalid(format!("names are limited to {MAX_NAME_UNITS} characters")));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(ToolError::invalid("names can't contain control characters or newlines"));
    }
    Ok(())
}

fn check_comment(c: &str) -> Result<(), ToolError> {
    if c.chars().count() > MAX_COMMENT_CHARS {
        return Err(ToolError::invalid(format!("comments are limited to {MAX_COMMENT_CHARS} characters")));
    }
    if c.contains('\0') {
        return Err(ToolError::invalid("comments can't contain NUL"));
    }
    Ok(())
}

/// Addresses must lie in the program (or be a known name target).
fn check_mapped(ctx: &mut Ctx<'_>, a: u64) -> Result<(), ToolError> {
    let img = image(ctx)?;
    if img.0.is_mapped(a) {
        Ok(())
    } else {
        Err(ToolError::invalid(format!("{a:#x} isn't inside the program")).with_remediation("Pick an address inside a segment (native_sections_list)."))
    }
}

fn put(map: &mut BTreeMap<u64, String>, a: u64, v: &str) -> Option<String> {
    if v.is_empty() {
        map.remove(&a);
        None
    } else {
        map.insert(a, v.to_string());
        Some(v.to_string())
    }
}

fn native_name_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SetNameParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    check_name(&p.name)?;
    check_mapped(ctx, a)?;
    let t = ctx.session.active_mut()?;
    let previous = t.annotations.names.get(&a).cloned();
    let now = put(&mut t.annotations.names, a, p.name.trim());
    match (&now, p.confidence) {
        (Some(_), Some(confidence)) => {
            t.annotations.name_notes.insert(a, crate::session::NameNote { confidence, evidence: p.evidence.clone().unwrap_or_default() });
        }
        _ => {
            t.annotations.name_notes.remove(&a);
        }
    }
    ctx.session.save_annotations()?;
    let ghidra = super::deep::push_symbols(ctx);
    Ok(ToolOutput::Value(
        json!({"address": hex(a), "name": now, "previous": previous, "confidence": p.confidence, "persisted": ctx.session.project.is_some(), "ghidra": ghidra}),
    ))
}

/// The types a struct member or an address may have besides another struct.
const BASIC_TYPES: [&str; 8] = ["byte", "char", "short", "int", "long", "float", "double", "pointer"];

fn native_struct_define(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StructParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let name = p.name.trim().to_string();
    check_name(&name)?;
    if name.is_empty() || p.size == 0 || p.size > 1 << 20 || p.fields.len() > 4096 {
        return Err(ToolError::invalid("A struct needs a name, a size of 1 byte to 1 MiB and at most 4096 members."));
    }
    let t = ctx.session.active_mut()?;
    for f in &p.fields {
        check_name(&f.name)?;
        let known = BASIC_TYPES.contains(&f.kind.as_str()) || t.annotations.structs.contains_key(&f.kind);
        if f.name.trim().is_empty() || !known || f.count == 0 || f.offset >= p.size {
            return Err(ToolError::invalid(format!(
                "Member {:?} needs a name, an offset inside the struct, a count of 1 or more and a type: one of {} or a struct defined first.",
                f.name,
                BASIC_TYPES.join(", ")
            )));
        }
    }
    t.annotations.structs.insert(name.clone(), crate::session::StructDef { size: p.size, fields: p.fields });
    ctx.session.save_annotations()?;
    let ghidra = super::deep::push_symbols(ctx);
    Ok(ToolOutput::Value(json!({"struct": name, "size": p.size, "persisted": ctx.session.project.is_some(), "ghidra": ghidra})))
}

fn native_type_apply(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TypeParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    check_mapped(ctx, a)?;
    let kind = p.kind.trim().to_string();
    let t = ctx.session.active_mut()?;
    if kind.is_empty() {
        t.annotations.types.remove(&a);
    } else if BASIC_TYPES.contains(&kind.as_str()) || t.annotations.structs.contains_key(&kind) {
        t.annotations.types.insert(a, kind.clone());
    } else {
        return Err(ToolError::invalid(format!("There's no type {kind:?}.")).with_remediation("Define it with native_struct_define, or use a basic type."));
    }
    ctx.session.save_annotations()?;
    let ghidra = super::deep::push_symbols(ctx);
    Ok(ToolOutput::Value(json!({"address": hex(a), "type": (!kind.is_empty()).then_some(kind), "ghidra": ghidra})))
}

fn native_variable_rename(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RenameLocalParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let entry = {
        let st = native(ctx)?;
        let t = ctx.session.active()?;
        resolve_function(t, &st.prog, &p.function)?.entry
    };
    let (from, to) = (p.from.trim().to_string(), p.to.trim().to_string());
    check_name(&to)?;
    let is_ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_') && !s.starts_with(|c: char| c.is_ascii_digit());
    if !is_ident(&from) || (!to.is_empty() && !is_ident(&to)) {
        return Err(ToolError::invalid("Local names are letters, digits and _, not starting with a digit."));
    }
    let t = ctx.session.active_mut()?;
    let names = t.annotations.locals.entry(entry).or_default();
    if to.is_empty() {
        names.remove(&from);
    } else {
        names.insert(from.clone(), to.clone());
    }
    if names.is_empty() {
        t.annotations.locals.remove(&entry);
    }
    ctx.session.save_annotations()?;
    let ghidra = super::deep::push_symbols(ctx);
    Ok(ToolOutput::Value(json!({"function": hex(entry), "from": from, "to": (!to.is_empty()).then_some(to), "ghidra": ghidra})))
}

/// The largest symbol map read (Apple's biggest ROM map is under 300 KB).
const MAX_MAP_BYTES: u64 = 64 << 20;

/// A signed hex offset: `0x1000` or `-0x400000`.
fn signed_offset(s: &str) -> Result<i64, ToolError> {
    let t = s.trim();
    let (neg, digits) = t.strip_prefix('-').map_or((false, t), |d| (true, d));
    let v = super::parse_address(digits)?;
    let v = i64::try_from(v).map_err(|_| ToolError::invalid(format!("offset {s} is too large")))?;
    Ok(if neg { -v } else { v })
}

fn native_names_import(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ImportNamesParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let path = super::artifact_tools::abs_path(&p.path, "path")?;
    let bytes = super::artifact_tools::read_capped(&path, MAX_MAP_BYTES)?;
    let map = craft_anything_formats::symbol_map::parse(&String::from_utf8_lossy(&bytes));
    if map.entries.is_empty() {
        return Err(ToolError::invalid(format!("no names with addresses in {}", path.display()))
            .with_remediation("A map has a name and an address on each line (`name 0x1234`, `1234 name`, `0x1234,name`), or is an MPW ROM map."));
    }
    let img = image(ctx)?;
    let moved = |off: i64| move |a: u64| a.checked_add_signed(off);
    let landing = |off: i64| map.entries.iter().filter(|e| moved(off)(e.addr).is_some_and(|a| img.0.is_mapped(a))).count();
    let offset = match &p.offset {
        Some(o) => signed_offset(o)?,
        None => {
            // Where the target starts, against where the map says its code is (or 0: offsets).
            let start = img.0.bin.sections.iter().filter(|s| s.file_offset.is_some()).map(|s| s.addr).min().unwrap_or(0);
            let mut candidates = vec![0i64];
            for from in [map.base.unwrap_or(0), 0] {
                if let (Ok(s), Ok(f)) = (i64::try_from(start), i64::try_from(from)) {
                    candidates.push(s - f);
                }
            }
            candidates.into_iter().max_by_key(|&o| (landing(o), o == 0)).unwrap_or(0)
        }
    };
    let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let confidence = p.confidence.unwrap_or(crate::session::NameConfidence::Confirmed);
    let (mut imported, mut outside, mut kept, mut refused) = (0usize, 0usize, 0usize, 0usize);
    let t = ctx.session.active_mut()?;
    for e in &map.entries {
        let Some(a) = moved(offset)(e.addr).filter(|a| img.0.is_mapped(*a)) else {
            outside += 1;
            continue;
        };
        if check_name(&e.name).is_err() {
            refused += 1;
            continue;
        }
        // A name the person gave themselves stays.
        if t.annotations.names.get(&a).is_some_and(|n| n != &e.name)
            && !t.annotations.name_notes.get(&a).is_some_and(|n| n.evidence.starts_with("imported from "))
        {
            kept += 1;
            continue;
        }
        put(&mut t.annotations.names, a, &e.name);
        t.annotations.name_notes.insert(a, crate::session::NameNote { confidence, evidence: format!("imported from {file}") });
        imported += 1;
    }
    ctx.session.save_annotations()?;
    let ghidra = super::deep::push_symbols(ctx);
    Ok(ToolOutput::Value(json!({
        "format": map.format,
        "names": map.entries.len(),
        "imported": imported,
        "outside_target": outside,
        "kept_yours": kept,
        "refused": refused,
        "offset": if offset < 0 { format!("-{:#x}", offset.unsigned_abs()) } else { format!("{offset:#x}") },
        "map_base": map.base.map(hex),
        "lines_not_read": map.skipped,
        "lines_not_read_examples": map.skipped_examples,
        "persisted": ctx.session.project.is_some(),
        "ghidra": ghidra,
    })))
}

fn native_names_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SetNamesParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    if p.names.len() > 10_000 {
        return Err(ToolError::invalid("at most 10000 names per call"));
    }
    let img = image(ctx)?;
    let mut results = Vec::new();
    let mut ok = 0usize;
    for (addr, name) in &p.names {
        let r = super::parse_address(addr).and_then(|a| {
            check_name(name)?;
            if !img.0.is_mapped(a) {
                return Err(ToolError::invalid(format!("{a:#x} isn't inside the program")));
            }
            Ok(a)
        });
        match r {
            Ok(a) => {
                let t = ctx.session.active_mut()?;
                let now = put(&mut t.annotations.names, a, name.trim());
                ok += 1;
                results.push(json!({"address": hex(a), "ok": true, "name": now}));
            }
            Err(e) => results.push(json!({"address": addr, "ok": false, "error": e.message})),
        }
    }
    ctx.session.save_annotations()?;
    let ghidra = super::deep::push_symbols(ctx);
    Ok(ToolOutput::Value(json!({"results": results, "succeeded": ok, "failed": p.names.len() - ok, "ghidra": ghidra})))
}

fn set_comment_kind(ctx: &mut Ctx<'_>, params: Value, inline: bool) -> Result<ToolOutput, ToolError> {
    let p: SetCommentParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    check_comment(&p.comment)?;
    check_mapped(ctx, a)?;
    let t = ctx.session.active_mut()?;
    let map = if inline { &mut t.annotations.inline_comments } else { &mut t.annotations.comments };
    put(map, a, &p.comment);
    let readback = map.get(&a).cloned();
    ctx.session.save_annotations()?;
    Ok(ToolOutput::Value(json!({"address": hex(a), "comment": readback, "inline": inline})))
}

fn native_comment_write(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    set_comment_kind(ctx, params, false)
}

fn native_inline_comment_write(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    set_comment_kind(ctx, params, true)
}

fn native_bookmark_add(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BookmarkParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    let name = p.name.unwrap_or_default();
    check_name(&name)?;
    check_mapped(ctx, a)?;
    let t = ctx.session.active_mut()?;
    t.annotations.bookmarks.insert(a, name.clone());
    ctx.session.save_annotations()?;
    Ok(ToolOutput::Value(json!({"address": hex(a), "bookmark": name})))
}

fn native_bookmark_remove(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AddrParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    let t = ctx.session.active_mut()?;
    let removed = t.annotations.bookmarks.remove(&a);
    ctx.session.save_annotations()?;
    Ok(ToolOutput::Value(json!({"address": hex(a), "removed": removed.is_some()})))
}

fn native_function_label(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AnnotateParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    if p.name.is_none() && p.comment.is_none() && p.inline_comment.is_none() {
        return Err(ToolError::invalid("give at least one of name, comment, native_inline_comment_read"));
    }
    if let Some(n) = &p.name {
        check_name(n)?;
    }
    for c in [&p.comment, &p.inline_comment].into_iter().flatten() {
        check_comment(c)?;
    }
    let st = native(ctx)?;
    let entry = resolve_function(ctx.session.active()?, &st.prog, &p.function)?.entry;
    let t = ctx.session.active_mut()?;
    if let Some(n) = &p.name {
        put(&mut t.annotations.names, entry, n.trim());
    }
    if let Some(c) = &p.comment {
        put(&mut t.annotations.comments, entry, c);
    }
    if let Some(c) = &p.inline_comment {
        put(&mut t.annotations.inline_comments, entry, c);
    }
    ctx.session.save_annotations()?;
    let t = ctx.session.active()?;
    let f = st.prog.functions.get(&entry).ok_or_else(|| ToolError::internal("function vanished"))?;
    let user = user_names(t);
    let names = |a: u64| user.get(&a).cloned();
    let info = an::function_info(&st.prog, f, &names);
    Ok(ToolOutput::Value(json!({
        "entry": hex(entry),
        "name": name_of(t, &st.prog, entry),
        "comment": t.annotations.comments.get(&entry),
        "inline_comment": t.annotations.inline_comments.get(&entry),
        "function": info,
        "persisted": ctx.session.project.is_some(),
    })))
}

fn native_cursor_address_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DocParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let t = ctx.session.active()?;
    Ok(ToolOutput::Value(json!({"document": t.target.id, "address": t.cursor.address.map(hex)})))
}

fn native_cursor_function_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DocParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let Some(a) = ctx.session.active()?.cursor.address else {
        return Ok(ToolOutput::Value(json!({"address": null, "function": null, "reason": "the cursor isn't set; use native_cursor_goto"})));
    };
    let st = native(ctx)?;
    let t = ctx.session.active()?;
    let f = st.prog.function_containing(a);
    Ok(ToolOutput::Value(json!({"address": hex(a), "function": f.map(|f| name_of(t, &st.prog, f.entry)), "entry": f.map(|f| hex(f.entry))})))
}

fn native_document_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let _: NoParams = parse_params(params)?;
    let t = ctx.session.active()?;
    Ok(ToolOutput::Value(json!({"document": t.target.id, "name": t.target.name, "path": t.target.path, "kind": t.target.kind, "sha256": t.target.sha256})))
}

fn native_cursor_goto(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AddrParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    check_mapped(ctx, a)?;
    let t = ctx.session.active_mut()?;
    let previous = t.cursor.address;
    t.cursor.address = Some(a);
    Ok(ToolOutput::Value(json!({"address": hex(a), "previous": previous.map(hex)})))
}

fn step(ctx: &mut Ctx<'_>, params: Value, forward: bool) -> Result<ToolOutput, ToolError> {
    let p: OptAddrParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = address_or_cursor(ctx.session, &p.address)?;
    let st = native(ctx)?;
    let (next, unit) = if let Some(f) = st.prog.function_containing(a) {
        let insns = st.prog.instructions(&st.img, f, false);
        let addrs: Vec<u64> = insns.iter().map(|i| i.addr).collect();
        let n = if forward {
            addrs.iter().find(|x| **x > a).copied().or_else(|| insns.last().map(|i| i.end()))
        } else {
            addrs.iter().rev().find(|x| **x < a).copied()
        };
        (n, "instruction")
    } else if forward {
        (st.img.decode(a, false).filter(|_| st.img.is_exec(a)).map(|i| i.end()).or(a.checked_add(1)), "byte")
    } else {
        (a.checked_sub(1), "byte")
    };
    let next = next.filter(|n| st.img.is_mapped(*n) || st.prog.function_containing(a).is_some());
    Ok(ToolOutput::Value(json!({"from": hex(a), "address": next.map(hex), "unit": unit})))
}

fn native_cursor_forward(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    step(ctx, params, true)
}

fn native_cursor_back(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    step(ctx, params, false)
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::*;
    use craft_anything_testkit as tk;
    use serde_json::json;

    /// A ROM image opened raw at 0 takes names from Apple's map of it, which says the ROM sat at
    /// $400000: the map moves to the target, a name past its end is counted, and a name the
    /// person gave stays theirs.
    #[test]
    fn a_rom_map_names_a_rom_opened_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let rom = dir.path().join("rom.bin");
        std::fs::write(&rom, [0x4e, 0x71].repeat(0x100)).unwrap(); // 512 bytes of nop
        let map = dir.path().join("Plus.lst");
        std::fs::write(&map, " seg Main 75\r loc 400000\rStartBoot\tMain\t$75,$10\tE\rInitSCC\tMain\t$75,$100\r__Beyond\tMain\t$75,$4000\t#\r").unwrap();
        let e = crate::Engine::new(crate::testing::session());
        call(&e, "core_target_open", json!({"path": rom, "format": "raw-binary", "architecture": "m68k", "entry_point": "0x0"}));
        call(&e, "native_name_set", json!({"address": "0x100", "name": "mine"}));
        let r = call(&e, "native_names_import", json!({"path": map}));
        let got = &r["result"];
        assert_eq!(
            (got["format"].as_str(), got["offset"].as_str(), got["map_base"].as_str()),
            (Some("MPW ROM map"), Some("-0x400000"), Some("0x400000")),
            "{r}"
        );
        assert_eq!((got["imported"].as_u64(), got["outside_target"].as_u64(), got["kept_yours"].as_u64()), (Some(1), Some(1), Some(1)), "{r}");
        assert_eq!(call(&e, "native_name_show", json!({"address": "0x10"}))["result"]["name"], "StartBoot");
        assert_eq!(call(&e, "native_name_show", json!({"address": "0x100"}))["result"]["name"], "mine");
        // An offset the person gives is used as it is: here nothing lands.
        let r = call(&e, "native_names_import", json!({"path": map, "offset": "0x10"}));
        assert_eq!((r["result"]["imported"].as_u64(), r["result"]["outside_target"].as_u64()), (Some(0), Some(3)), "{r}");
        assert!(call_err(&e, "native_names_import", json!({"path": "Plus.lst"})).message.contains("absolute"));
        let empty = dir.path().join("empty.txt");
        std::fs::write(&empty, "just words\n").unwrap();
        assert!(call_err(&e, "native_names_import", json!({"path": empty})).message.contains("no names"));
    }

    /// A real ROM and Apple's map of it: `CRAFT_ANYTHING_ROM` (opened raw at `CRAFT_ANYTHING_ROM_BASE`,
    /// 0x400000 when unset) and `CRAFT_ANYTHING_ROM_MAP`; prints the start-up routine's pseudo-C.
    #[test]
    #[ignore = "needs a ROM image and its map"]
    fn live_import_a_rom_map() {
        let rom = std::env::var("CRAFT_ANYTHING_ROM").expect("CRAFT_ANYTHING_ROM");
        let map = std::env::var("CRAFT_ANYTHING_ROM_MAP").expect("CRAFT_ANYTHING_ROM_MAP");
        let base = std::env::var("CRAFT_ANYTHING_ROM_BASE").unwrap_or_else(|_| "0x400000".into());
        let e = crate::Engine::new(crate::testing::session());
        call(&e, "core_target_open", json!({"path": rom, "format": "raw-binary", "architecture": "m68k", "entry_point": base}));
        let r = call(&e, "native_names_import", json!({"path": map}));
        println!("{}", serde_json::to_string_pretty(&r["result"]).unwrap());
        let start = call(&e, "native_function_pseudocode", json!({"function": "STARTINIT1"}));
        println!("{}", start["result"]["pseudo_code"].as_str().unwrap_or_default());
    }

    #[test]
    fn names_comments_bookmarks_and_navigation() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        let helper = format!("{:#x}", l.code_va + tk::x64::HELPER);
        let r = call(&e, "native_name_set", json!({"address": helper, "name": "sum_to"}));
        assert_eq!(r["result"]["name"], "sum_to");
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert!(r["result"]["pseudo_code"].as_str().unwrap().contains("sum_to(5)"));
        let r = call(&e, "native_function_show", json!({"function": "sum_to"}));
        assert_eq!(r["result"]["name"], "sum_to");
        let r = call(&e, "native_names_set", json!({"names": {format!("{:#x}", l.code_va): "start_here", "0x1": "bad", "zz": "worse"}}));
        assert_eq!(r["result"]["succeeded"], 1);
        assert_eq!(r["result"]["failed"], 2);
        assert!(call_err(&e, "native_name_set", json!({"address": helper, "name": "x".repeat(1025)})).message.contains("1024"));
        call(&e, "native_comment_write", json!({"address": helper, "comment": "adds 1..n"}));
        let r = call(&e, "native_comment_read", json!({"address": helper}));
        assert_eq!(r["result"]["comment"], "adds 1..n");
        call(&e, "native_comment_write", json!({"address": helper, "comment": ""}));
        assert!(call(&e, "native_comment_read", json!({"address": helper}))["result"]["comment"].is_null());
        call(&e, "native_inline_comment_write", json!({"address": helper, "comment": "loop"}));
        assert_eq!(call(&e, "native_inline_comment_read", json!({"address": helper}))["result"]["comment"], "loop");
        call(&e, "native_bookmark_add", json!({"address": helper, "name": "look here"}));
        assert_eq!(call(&e, "native_bookmarks_show", json!({}))["result"]["bookmarks"][0]["name"], "look here");
        assert_eq!(call(&e, "native_bookmark_remove", json!({"address": helper}))["result"]["removed"], true);
        let r = call(&e, "native_function_label", json!({"function": "dispatch", "name": "pick_value", "comment": "switch on 0..2"}));
        assert_eq!(r["result"]["name"], "pick_value");
        assert_eq!(r["result"]["function"]["name"], "pick_value");
        assert!(call_err(&e, "native_function_label", json!({"function": "main"})).message.contains("at least one"));
        // navigation
        assert!(call(&e, "native_cursor_address_show", json!({}))["result"]["address"].is_null());
        call(&e, "native_cursor_goto", json!({"address": helper}));
        assert_eq!(call(&e, "native_cursor_address_show", json!({}))["result"]["address"], helper);
        assert_eq!(call(&e, "native_cursor_function_show", json!({}))["result"]["function"], "sum_to");
        let n = call(&e, "native_cursor_forward", json!({}));
        assert_eq!(n["result"]["address"], format!("{:#x}", l.code_va + tk::x64::HELPER + 1));
        let p = call(&e, "native_cursor_back", json!({"address": format!("{:#x}", l.code_va + tk::x64::HELPER + 4)}));
        assert_eq!(p["result"]["address"], format!("{:#x}", l.code_va + tk::x64::HELPER + 1));
        assert_eq!(call(&e, "native_document_show", json!({}))["result"]["name"], "prog");
        assert!(call_err(&e, "native_cursor_goto", json!({"address": "0x5"})).remediation.is_some());
    }
}

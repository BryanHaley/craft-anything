//! Per-function tools: info, assembly, callers, callees, references, pseudo-C, instructions,
//! the containing function of an address, one instruction in detail, call-target resolution,
//! and best-effort data typing.

use super::native_common::{ev, hex, name_of, native, needs_decoder, params_json, resolve_function, select_document, spec, user_names};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::native as an;
use craft_anything_disasm::pseudo::lift;
use craft_anything_disasm::{Flow, XrefKind};
use craft_anything_evidence::{Confidence, Coverage, Limitation, Location, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The decompile tool's id, for code that decides on whether a function was decompiled.
pub const PSEUDOCODE_TOOL: &str = "native_function_pseudocode";

pub fn specs() -> Vec<ToolSpec> {
    use Toolset::Native;
    let e = Effects::EVIDENCE;
    let t = Requires::Target;
    vec![
        spec(
            "native_function_show",
            "Function info",
            "Entry, end, size, basic blocks, body ranges, call counts, jump tables and how the function was found.",
            "Basic facts about one function.",
            Native,
            e,
            t,
            schema_of::<ProcParams>,
            native_function_show,
        ),
        spec(
            "native_function_disassemble",
            "Function assembly",
            "The function's assembly as text (address, bytes, instruction, names), a page at a time: offset/limit in instructions (400 a page), or from/to addresses for a range.",
            "See the machine instructions of a function.",
            Native,
            e,
            t,
            schema_of::<DisasmParams>,
            native_function_disassemble,
        ),
        spec(
            "native_function_callees_list",
            "What it calls",
            "Direct callees of a function, with resolved names and imports.",
            "See which functions this one calls.",
            Native,
            e,
            t,
            schema_of::<ProcParams>,
            native_function_callees_list,
        ),
        spec(
            "native_function_callers_list",
            "Who calls it",
            "Call sites that call (or tail-jump to) this function.",
            "See which functions call this one.",
            Native,
            e,
            t,
            schema_of::<ProcParams>,
            native_function_callers_list,
        ),
        spec(
            "native_function_references_list",
            "Function references",
            "Raw reference edges of a function: incoming (to its entry) or outgoing (from its code).",
            "See everything that points into or out of a function.",
            Native,
            e,
            t,
            schema_of::<RefParams>,
            native_function_references_list,
        ),
        spec(
            PSEUDOCODE_TOOL,
            "Decompile",
            "Structured pseudo-C from the built-in clean-room lifter: register-level variables, if/else and loops from the control-flow graph, resolved call names, inline string literals. Honest about its limits. A long function comes in pages of lines (offset, limit; 250 unless set): `more` and `next_offset` say how to read on.",
            "Read a function as C-like code.",
            Native,
            e | Effects::CARRIES_TARGET_CONTENT,
            t,
            schema_of::<PseudoParams>,
            native_function_pseudocode,
        ),
        spec(
            "native_function_address_show",
            "Function address",
            "Resolve a function name to its canonical entry address.",
            "Find where a function starts.",
            Native,
            e,
            t,
            schema_of::<ProcParams>,
            native_function_address_show,
        ),
        spec(
            "native_function_instructions_list",
            "Function instructions",
            "Every instruction of a function with bytes, mnemonic, operands, flow and referenced addresses.",
            "List every instruction of a function.",
            Native,
            e,
            t,
            schema_of::<ProcParams>,
            native_function_instructions_list,
        ),
        spec(
            "native_function_find",
            "Which function is this in",
            "The function whose code contains an address.",
            "Find the function an address belongs to.",
            Native,
            e,
            t,
            schema_of::<AddrParams>,
            native_function_find,
        ),
        spec(
            "native_instruction_show",
            "Inspect instruction",
            "The instruction (or data) at an address: operands, flow, registers read and written, references, containing function.",
            "Look closely at one instruction.",
            Native,
            e,
            t,
            schema_of::<AddrParams>,
            native_instruction_show,
        ),
        spec(
            "native_call_site_resolve",
            "Resolve a call",
            "Resolve the target(s) of one call or jump site: direct target, import, jump-table candidates, or unresolved.",
            "Find out what a call actually calls.",
            Native,
            e,
            t,
            schema_of::<AddrParams>,
            native_call_site_resolve,
        ),
        spec(
            "native_data_show",
            "Inspect data",
            "Best-effort typing of data at an address: string, pointer (to a function, string or data), pointer table, integer, or a requested type (u8…u64, i32, i64, f32, f64, pointer, cstring, utf16).",
            "Work out what kind of data is stored somewhere.",
            Native,
            e,
            t,
            schema_of::<DataTypeParams>,
            native_data_show,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Function name or address (0x-hex; any address inside it works).
    #[serde(alias = "address")]
    pub function: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PseudoParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Function name or address (0x-hex; any address inside it works).
    #[serde(alias = "address")]
    pub function: String,
    /// First line of the page (0-based).
    #[serde(default)]
    pub offset: Option<usize>,
    /// Lines in the page (250 unless set; 5000 at most).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// The lines of pseudo-C a page shows unless asked for more: in the lz4 run a 637-line function
/// went into a 120k-token context whole, and every call after it slowed from 40 s to minutes.
pub const PSEUDO_PAGE: usize = 250;
/// The most lines one page may show.
pub const PSEUDO_MAX_PAGE: usize = 5000;

/// One page of `text` by lines, with what says where it is: total_lines, offset, lines, more, and
/// next_offset when there's more.
pub fn page_lines(text: &str, offset: Option<usize>, limit: Option<usize>) -> (String, serde_json::Map<String, Value>) {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let offset = offset.unwrap_or(0).min(total);
    let limit = limit.unwrap_or(PSEUDO_PAGE).clamp(1, PSEUDO_MAX_PAGE);
    let end = offset.saturating_add(limit).min(total);
    let mut page = lines.get(offset..end).unwrap_or_default().join("\n");
    if (end > offset && text.ends_with('\n')) || end < total {
        page.push('\n');
    }
    let mut meta = serde_json::Map::new();
    meta.insert("total_lines".into(), json!(total));
    meta.insert("offset".into(), json!(offset));
    meta.insert("lines".into(), json!(end - offset));
    meta.insert("more".into(), json!(end < total));
    if end < total {
        meta.insert("next_offset".into(), json!(end));
    }
    (page, meta)
}

/// The instructions a page of [`native_function_disassemble`] shows unless asked for more.
pub const DISASM_PAGE: usize = 400;
/// The most instructions one page may show.
pub const DISASM_MAX_PAGE: usize = 4000;

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DisasmParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Function name or address (0x-hex; any address inside it works).
    #[serde(alias = "address")]
    pub function: String,
    /// Skip this many instructions (for the next page).
    #[serde(default)]
    pub offset: Option<usize>,
    /// Instructions per page (400 unless set; 4000 at most).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Only instructions at or after this address (0x-hex).
    #[serde(default)]
    pub from: Option<String>,
    /// Only instructions before this address (0x-hex).
    #[serde(default)]
    pub to: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Incoming,
    #[default]
    Outgoing,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RefParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Function name or address.
    #[serde(alias = "address")]
    pub function: String,
    /// incoming or outgoing (default).
    #[serde(default)]
    pub direction: Direction,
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
pub struct DataTypeParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// Address of the data (0x-hex).
    #[serde(default)]
    pub address: Option<String>,
    /// Type to read it as: u8, u16, u32, u64, i32, i64, f32, f64, pointer, cstring, utf16. Inferred when omitted.
    #[serde(rename = "type", default)]
    pub ty: Option<String>,
}

macro_rules! with_proc {
    ($ctx:ident, $params:ident, $P:ty, |$p:ident, $st:ident, $t:ident, $f:ident| $body:block) => {{
        let $p: $P = parse_params($params)?;
        select_document($ctx, &$p.document)?;
        let $st = native($ctx)?;
        let $t = $ctx.session.active()?;
        let $f = resolve_function($t, &$st.prog, &$p.function)?;
        $body
    }};
}

fn native_function_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    with_proc!(ctx, params, ProcParams, |p, st, t, f| {
        let user = user_names(t);
        let names = |a: u64| user.get(&a).cloned();
        let info = an::function_info(&st.prog, f, &names);
        let sig = lift(&st.img, &st.prog, f, &names).signature;
        let mut info = info;
        info["signature"] = json!(sig);
        let summary = format!("{} at {:#x}: {} bytes in {} blocks.", info["name"].as_str().unwrap_or(""), f.entry, f.size(), f.blocks.len());
        let e = ev(ctx, "native_function_show", params_json(&p))?
            .result(info)
            .summary(summary)
            .confidence(Confidence::Derived)
            .location(Location::address(f.entry))
            .build()?;
        Ok(ToolOutput::evidence(e))
    })
}

fn native_function_disassemble(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    // Code the built-in decoder doesn't read (RISC-V) is disassembled by the deep engine.
    if !native(ctx)?.prog.decoded {
        return disassemble_deep(ctx, params);
    }
    if let Some(out) = disassemble_straight(ctx, &params)? {
        return Ok(out);
    }
    with_proc!(ctx, params, DisasmParams, |p, st, t, f| {
        needs_decoder(&st)?;
        let all = st.prog.instructions(&st.img, f, true);
        // A big function was one 190 KB string: it comes a page at a time, within an address range
        // when one is given.
        let from = p.from.as_deref().map(super::parse_address).transpose()?;
        let to = p.to.as_deref().map(super::parse_address).transpose()?;
        let in_range: Vec<_> = all.iter().filter(|i| from.is_none_or(|a| i.addr >= a) && to.is_none_or(|b| i.addr < b)).collect();
        let offset = p.offset.unwrap_or(0).min(in_range.len());
        let limit = p.limit.unwrap_or(DISASM_PAGE).clamp(1, DISASM_MAX_PAGE);
        let insns: Vec<_> = in_range.iter().skip(offset).take(limit).copied().collect();
        let next = offset.saturating_add(insns.len());
        let more = next < in_range.len();
        let mut text = String::new();
        let mut last_block = None;
        for i in insns.iter().copied() {
            let block = f.block_at(i.addr).map(|b| b.start);
            if block != last_block {
                if let Some(n) = name_of(t, &st.prog, i.addr) {
                    text.push_str(&format!("{n}:\n"));
                } else if block == Some(i.addr) && i.addr != f.entry {
                    text.push_str(&format!("loc_{:x}:\n", i.addr));
                }
                last_block = block;
            }
            let bytes = st.img.read(i.addr, usize::from(i.len)).map(hex::encode).unwrap_or_default();
            let mut line = format!("  {:#x}  {:<20} {}", i.addr, bytes, i.text());
            let note = match i.flow {
                Flow::Call { target } | Flow::Jump { target } | Flow::Cond { target } => name_of(t, &st.prog, target),
                Flow::IndirectCall { slot: Some(s) } | Flow::IndirectJump { slot: Some(s) } => name_of(t, &st.prog, s),
                _ => i.refs.iter().find_map(|r| {
                    st.prog.string_at(*r).map(|s| format!("\"{}\"", s.text.chars().take(60).collect::<String>())).or_else(|| name_of(t, &st.prog, *r))
                }),
            };
            if let Some(c) = t.annotations.inline_comments.get(&i.addr) {
                line.push_str(&format!("  ; {c}"));
            } else if let Some(n) = note {
                line.push_str(&format!("  ; {n}"));
            }
            if let Some(c) = t.annotations.comments.get(&i.addr) {
                text.push_str(&format!("  ; {c}\n"));
            }
            text.push_str(&line);
            text.push('\n');
        }
        let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
        let mut result = json!({
            "function": f.name, "entry": hex(f.entry), "assembly": text, "instructions": insns.len(),
            "offset": offset, "total": in_range.len(), "more": more,
        });
        if more {
            result["next_offset"] = json!(next);
        }
        let coverage =
            if more || offset > 0 { Coverage::page(insns.len() as u64, in_range.len() as u64, offset as u64) } else { Coverage::complete(insns.len() as u64) };
        let e = ev(ctx, "native_function_disassemble", params_json(&p))?
            .result(result)
            .summary(if more || offset > 0 {
                format!("Instructions {}-{} of {} in {name}.", offset.saturating_add(1), next, in_range.len())
            } else {
                format!("{} instructions of {name}.", insns.len())
            })
            .coverage(coverage)
            .location(Location::address(f.entry))
            .build()?;
        Ok(ToolOutput::evidence(e))
    })
}

/// How far past the start a branch read straight from an address may reach and still be followed
/// over a return: farther is another function's code (a tail call).
const STRAIGHT_REACH: u64 = 0x4000;

/// An address in code that no function the analysis found contains, disassembled straight from
/// there, one instruction after the next: to `to` when given, else to the first return or jump
/// that no earlier branch in the read jumps past. FDNY's D3DDrv `SnapToPower2` (57 instructions,
/// in no function the analysis found) read as its first 7, to a `ret` its own `jle` and `jg` skip.
/// None when the address is in a function, isn't an address, or doesn't decode (those are answered
/// as before). The System 6 builder asked for `{"function": "0x40812346", "to": "0x408123a0"}`, a
/// stretch of ROM the analysis hadn't made a function of, was told there was no function there, and
/// read such stretches with a script of its own 62 times in a day instead.
fn disassemble_straight(ctx: &mut Ctx<'_>, params: &Value) -> Result<Option<ToolOutput>, ToolError> {
    let Ok(p) = parse_params::<DisasmParams>(params.clone()) else {
        return Ok(None);
    };
    let Ok(at) = super::parse_address(&p.function) else {
        return Ok(None);
    };
    select_document(ctx, &p.document)?;
    let st = native(ctx)?;
    let t = ctx.session.active()?;
    if resolve_function(t, &st.prog, &p.function).is_ok() || st.img.mode.is_none() || st.img.decode(at, true).is_none() {
        return Ok(None);
    }
    let start = p.from.as_deref().map(super::parse_address).transpose()?.map_or(at, |f| f.max(at));
    let to = p.to.as_deref().map(super::parse_address).transpose()?;
    let offset = p.offset.unwrap_or(0);
    let limit = p.limit.unwrap_or(DISASM_PAGE).clamp(1, DISASM_MAX_PAGE);
    let (mut text, mut shown, mut seen, mut va) = (String::new(), 0usize, 0usize, start);
    // The farthest address a branch read so far goes to: the code goes on at least that far.
    let mut reach = start;
    // Why it stopped: the end asked for, a return or jump, bytes that aren't an instruction, or the page.
    let mut ended = "end";
    loop {
        if to.is_some_and(|end| va >= end) {
            break;
        }
        let Some(i) = st.img.decode(va, true) else {
            ended = "undecodable";
            break;
        };
        if shown == limit {
            ended = "page";
            break;
        }
        if seen >= offset {
            if let Some(n) = name_of(t, &st.prog, i.addr) {
                text.push_str(&format!("{n}:\n"));
            }
            let bytes = st.img.read(i.addr, usize::from(i.len)).map(hex::encode).unwrap_or_default();
            text.push_str(&format!("  {:#x}  {:<20} {}\n", i.addr, bytes, i.text()));
            shown += 1;
        }
        seen += 1;
        va = i.addr.saturating_add(u64::from(i.len.max(1)));
        if let Flow::Cond { target } | Flow::Jump { target } = i.flow
            && target > reach
            && target <= start.saturating_add(STRAIGHT_REACH)
        {
            reach = target;
        }
        if to.is_none() && va > reach && matches!(i.flow, Flow::Return | Flow::Stop | Flow::Jump { .. } | Flow::IndirectJump { .. }) {
            break;
        }
    }
    let more = ended == "page";
    let mut result = json!({
        "function": null, "entry": hex(at), "assembly": text, "instructions": shown, "offset": offset, "more": more,
        "straight_from_address": true,
    });
    if more {
        result["next_offset"] = json!(seen);
    }
    if ended == "undecodable" {
        result["stopped_at"] = json!(hex(va));
    }
    let coverage = if more { Coverage::page(shown as u64, seen as u64 + 1, offset as u64) } else { Coverage::complete(shown as u64) };
    let e = ev(ctx, "native_function_disassemble", params_json(&p))?
        .result(result)
        .summary(format!(
            "{shown} instructions from {at:#x}, which is in no function the analysis found, read one after the next{}.",
            if ended == "undecodable" { format!(" up to {va:#x}, where the bytes aren't an instruction") } else { String::new() }
        ))
        .confidence(Confidence::Derived)
        .limitation(Limitation::new(
            "straight_from_address",
            "read straight from the address, not along a function's branches: data placed between instructions reads as instructions too",
        ))
        .coverage(coverage)
        .location(Location::address(at))
        .build()?;
    Ok(Some(ToolOutput::evidence(e)))
}

fn native_function_callees_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    with_proc!(ctx, params, ProcParams, |p, st, t, f| {
        let user = user_names(t);
        let names = |a: u64| user.get(&a).cloned();
        let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
        let list = an::callees(&st.prog, f, &names);
        let unresolved = list.iter().filter(|c| c["indirect"] == true).count();
        let mut b = ev(ctx, "native_function_callees_list", params_json(&p))?
            .result(json!({"function": f.name, "entry": hex(f.entry), "callees": list}))
            .summary(format!("{name} makes {} calls ({unresolved} unresolved).", list.len()))
            .confidence(Confidence::Derived)
            .coverage(Coverage::complete(list.len() as u64))
            .location(Location::address(f.entry));
        if unresolved > 0 {
            b = b.limitation(Limitation::new("indirect_calls_unresolved", "calls through registers are listed without a target"));
        }
        Ok(ToolOutput::evidence(b.build()?))
    })
}

fn native_function_callers_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    // Code the built-in decoder doesn't read: its callers come from Ghidra's references.
    let p: ProcParams = parse_params(params.clone())?;
    select_document(ctx, &p.document)?;
    if !native(ctx)?.prog.decoded {
        let entry = {
            let st = native(ctx)?;
            let t = ctx.session.active()?;
            match resolve_function(t, &st.prog, &p.function) {
                Ok(f) => f.entry,
                Err(e) => ghidra_address(&p.function).filter(|_| !is_ghidra_name(&p.function) && !ctx.session.clean_room()).ok_or(e)?,
            }
        };
        let (tool, ask) = ("native_function_callers_list", super::native_listing::DeepAsk::Callers);
        return super::native_listing::deep_references(ctx, tool, params_json(&p), entry, None, ask, (0, 5000, None));
    }
    with_proc!(ctx, params, ProcParams, |p, st, t, f| {
        let user = user_names(t);
        let names = |a: u64| user.get(&a).cloned();
        let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
        let list = an::callers(&st.prog, f, &names);
        let pointers =
            st.prog.xrefs_to.get(&f.entry).map(|v| v.iter().filter(|x| x.kind == XrefKind::Pointer || x.kind == XrefKind::Data).count()).unwrap_or(0);
        let mut b = ev(ctx, "native_function_callers_list", params_json(&p))?
            .result(json!({"function": f.name, "entry": hex(f.entry), "callers": list, "address_taken": pointers}))
            .summary(format!(
                "{name} is called from {} places{}.",
                list.len(),
                if pointers > 0 { format!(" and its address is taken {pointers} times") } else { String::new() }
            ))
            .confidence(Confidence::Derived)
            .coverage(Coverage::complete(list.len() as u64))
            .location(Location::address(f.entry))
            .limitation(Limitation::new("direct_calls_only", "callers that reach it through function pointers are not listed (see address_taken)"));
        if list.is_empty() {
            b = b.limitation(Limitation::new("no_static_callers", "no direct callers found; it may be an entry point, a callback or only reached indirectly"));
        }
        Ok(ToolOutput::evidence(b.build()?))
    })
}

fn native_function_references_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    with_proc!(ctx, params, RefParams, |p, st, t, f| {
        let mut rows = Vec::new();
        match p.direction {
            Direction::Incoming => {
                for x in st.prog.xrefs_to.get(&f.entry).map(Vec::as_slice).unwrap_or(&[]) {
                    if st.prog.function_containing(x.from).is_some_and(|c| c.entry == f.entry) && x.kind == XrefKind::Jump {
                        continue;
                    }
                    rows.push(json!({"from": hex(x.from), "to": hex(x.to), "kind": x.kind, "function": st.prog.function_containing(x.from).map(|c| name_of(t, &st.prog, c.entry))}));
                }
            }
            Direction::Outgoing => {
                for (from, xs) in f.address_bounds().into_iter().flat_map(|range| st.prog.xrefs_from.range(range)) {
                    if !f.contains(*from) {
                        continue;
                    }
                    for x in xs {
                        if x.kind == XrefKind::Jump && f.contains(x.to) {
                            continue;
                        }
                        rows.push(json!({"from": hex(x.from), "to": hex(x.to), "kind": x.kind, "name": name_of(t, &st.prog, x.to)}));
                    }
                }
            }
        }
        let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
        let dir = match p.direction {
            Direction::Incoming => "incoming",
            Direction::Outgoing => "outgoing",
        };
        let e = ev(ctx, "native_function_references_list", params_json(&p))?
            .result(json!({"function": f.name, "entry": hex(f.entry), "direction": p.direction, "references": rows}))
            .summary(format!("{} {dir} references for {name}.", rows.len()))
            .confidence(Confidence::Derived)
            .coverage(Coverage::complete(rows.len() as u64))
            .location(Location::address(f.entry))
            .build()?;
        Ok(ToolOutput::evidence(e))
    })
}

/// [`native_function_disassemble`] for code the built-in decoder doesn't read: Ghidra decodes it,
/// paged the same way. The xv6 builder wrote its RISC-V entry and trap code from memory, as no tool
/// would show it the original's instructions, and got the details wrong (`tp`, `sstatus`, stacks).
fn disassemble_deep(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DisasmParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    // An address the built-in engine has no function for (it doesn't decode this code, so a
    // hand-written stub with no symbol, like xv6's kernelvec, isn't one) goes to Ghidra as it is,
    // as for pseudocode: Ghidra makes a function there. Before, the stub was refused unread.
    let (at, entry, our_base, arch) = {
        let st = native(ctx)?;
        let t = ctx.session.active()?;
        let (our_base, arch) = (st.img.bin.image_base, st.img.bin.arch_name.clone());
        match resolve_function(t, &st.prog, &p.function) {
            Ok(f) => (super::deep::At::Ours(f.entry), f.entry, our_base, arch),
            Err(e) => match ghidra_address(&p.function).filter(|_| !ctx.session.clean_room()) {
                Some(a) if is_ghidra_name(&p.function) => (super::deep::At::Engine(a), a, our_base, arch),
                Some(a) => (super::deep::At::Ours(a), a, our_base, arch),
                None => return Err(e),
            },
        }
    };
    let (name, all, truncated) = match super::deep::disassembly(ctx, at, our_base) {
        Ok(Ok(found)) => found,
        Ok(Err(e)) => return Err(e),
        Err(why) => {
            return Err(ToolError::unsupported(format!("The built-in decoder doesn't read {arch} code, and the deep engine couldn't list it: {why}"))
                .with_remediation("Turn on Deep mode with Ghidra installed: Ghidra disassembles it."));
        }
    };
    let from = p.from.as_deref().map(super::parse_address).transpose()?;
    let to = p.to.as_deref().map(super::parse_address).transpose()?;
    let in_range: Vec<_> = all.iter().filter(|i| from.is_none_or(|a| i.addr >= a) && to.is_none_or(|b| i.addr < b)).collect();
    let offset = p.offset.unwrap_or(0).min(in_range.len());
    let limit = p.limit.unwrap_or(DISASM_PAGE).clamp(1, DISASM_MAX_PAGE);
    let insns: Vec<_> = in_range.iter().skip(offset).take(limit).copied().collect();
    let next = offset.saturating_add(insns.len());
    let more = next < in_range.len();
    let mut text = String::new();
    for i in &insns {
        if let Some(l) = &i.label {
            text.push_str(&format!(
                "{l}:
"
            ));
        }
        text.push_str(&format!(
            "  {:#x}  {:<20} {}
",
            i.addr, i.bytes, i.text
        ));
    }
    let mut result = json!({
        "function": name, "entry": hex(entry), "assembly": text, "instructions": insns.len(),
        "offset": offset, "total": in_range.len(), "more": more, "engine": "ghidra",
    });
    if more {
        result["next_offset"] = json!(next);
    }
    let coverage =
        if more || offset > 0 { Coverage::page(insns.len() as u64, in_range.len() as u64, offset as u64) } else { Coverage::complete(insns.len() as u64) };
    let mut e = ev(ctx, "native_function_disassemble", params_json(&p))?
        .result(result)
        .summary(if more || offset > 0 {
            format!("Instructions {}-{} of {} in {name} (decoded by Ghidra).", offset.saturating_add(1), next, in_range.len())
        } else {
            format!("{} instructions of {name} (decoded by Ghidra).", insns.len())
        })
        .confidence(Confidence::Observed)
        .coverage(coverage)
        .location(Location::address(entry))
        .limitation(Limitation::new("deep_engine", format!("The built-in decoder doesn't read {arch} code: Ghidra decoded these instructions.")));
    if truncated {
        e = e.limitation(Limitation::new("instructions_capped", "Ghidra listed the first 20,000 instructions of this function"));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

/// One function's pseudo-C, as native_function_pseudocode gives it (the whole function), for tools
/// that decompile several.
pub(crate) fn pseudocode_for(ctx: &mut Ctx<'_>, function: &str) -> Result<ToolOutput, ToolError> {
    native_function_pseudocode(ctx, serde_json::json!({"function": function, "limit": PSEUDO_MAX_PAGE}))
}

fn native_function_pseudocode(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PseudoParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    // Resolve the function entry in a scoped borrow so the deep hook can take `&mut ctx`. The
    // built-in analysis stops short on a huge program (a 200 MB game has far more functions than
    // it maps), so in Deep mode an address it can't place (0x…, FUN_…, sub_…) goes to Ghidra,
    // which analysed the whole program and finds the function containing it.
    // Ghidra may load the program somewhere else (a position-independent ELF goes to 0x100000),
    // so the deep hook is told whose address this is: ours, or one from a name Ghidra made.
    let (at, our_base, unknown, cases) = {
        let st = native(ctx)?;
        let t = ctx.session.active()?;
        let our_base = st.img.bin.image_base;
        match resolve_function(t, &st.prog, &p.function) {
            Ok(f) => (super::deep::At::Ours(f.entry), our_base, None, (switch_strings(&st.img, &st.prog, f), vb6_hints(&st.img, &st.prog, f))),
            Err(e) => match ghidra_address(&p.function).filter(|_| !ctx.session.clean_room()) {
                Some(a) if is_ghidra_name(&p.function) => (super::deep::At::Engine(a), our_base, Some(e), Default::default()),
                Some(a) => (super::deep::At::Ours(a), our_base, Some(e), Default::default()),
                None => return Err(e),
            },
        }
    };
    // The strings each switch case loads, which a decompiler may print as an empty case.
    let (cases, vb6) = cases;
    let mut extra = vb6.clone();
    if !cases.is_empty() {
        extra.insert("switch_cases".into(), Value::Array(cases.clone()));
    }
    // Deep mode (Ghidra) is preferred through this same tool id when it is on and available;
    // otherwise, and whenever anything about it fails, we use the built-in clean-room lifter.
    let why_not_deep = match super::deep::pseudo_code(ctx, at, our_base, params_json(&p), extra) {
        Ok(result) => return result,
        Err(why) => why,
    };
    if let Some(e) = unknown {
        return Err(match why_not_deep {
            Some(why) => no_function_after_deep(e, &p.function, &why),
            None => e,
        });
    }
    // Built-in clean-room lifter.
    let st = native(ctx)?;
    if !st.prog.decoded {
        let why = why_not_deep.as_ref().map_or_else(|| "Deep mode is off".to_string(), |w| w.message.clone());
        return Err(ToolError::unsupported(format!("The built-in decompiler doesn't read {} code, and the deep engine couldn't: {why}", st.img.bin.arch_name))
            .with_remediation("Turn on Deep mode with Ghidra installed: Ghidra decompiles it."));
    }
    let t = ctx.session.active()?;
    let f = resolve_function(t, &st.prog, &p.function)?;
    let user = user_names(t);
    let names = |a: u64| user.get(&a).cloned();
    let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
    let ps = lift(&st.img, &st.prog, f, &names);
    let (text, guesses) = super::deep::with_names(&ps.text, f.entry, &t.annotations);
    let (text, page) = page_lines(&text, p.offset, p.limit);
    let e = ev(ctx, "native_function_pseudocode", params_json(&p))?
        .result({
            let engine = why_not_deep.as_ref().map_or_else(|| "clean-room lifter".to_string(), |w| w.engine_label());
            let mut r = json!({"function": name_of(t, &st.prog, f.entry), "entry": hex(f.entry), "signature": ps.signature, "pseudo_code": text, "guessed_names": guesses, "calls": ps.calls, "strings": ps.strings, "structured": ps.structured, "gotos": ps.gotos, "inline_asm": ps.asm_fallbacks, "engine": engine});
            if !cases.is_empty() {
                r["switch_cases"] = Value::Array(cases);
            }
            if let Some(o) = r.as_object_mut() {
                o.extend(vb6);
                o.extend(page);
            }
            if let (Some(w), Some(m)) = (&why_not_deep, r.as_object_mut()) {
                m.insert(super::deep::NotUsed::CODE.into(), w.to_json());
            }
            r
        })
        .summary({
            let lines = format!("Pseudo-C for {name} ({} lines{}).", ps.text.lines().count(), if ps.structured { "" } else { ", partly unstructured" });
            match &why_not_deep {
                // Said where every reader looks, the CLI's text output included (#2209).
                Some(w) => format!("{lines} Deep mode was on but Ghidra wasn't used ({}), so this is the built-in decompiler's answer.", w.reason.short()),
                None => lines,
            }
        })
        .confidence(Confidence::Inferred)
        .target_content(true)
        .limitations(ps.limitations.iter().map(|(c, m)| Limitation::new(c.clone(), m.clone())))
        .limitations(why_not_deep.map(|w| Limitation::new(super::deep::NotUsed::CODE, format!("{} So this came from the built-in decompiler, which is less exact.", w.message))))
        .location(Location::address(f.entry))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

/// A string literal at `a` that the string list left out: VB6 keeps its literals as UTF-16 in the
/// code section, which the list doesn't scan. Three printable characters at least, ending at a NUL.
fn literal_at(img: &craft_anything_disasm::Image, a: u64) -> Option<String> {
    let bytes = img.read(a, 512).or_else(|| img.read(a, 64))?;
    let printable = |c: char| !c.is_control() || c == '\t';
    let utf16: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect();
    let wide = String::from_utf16(&utf16).ok().filter(|s| s.chars().count() >= 3 && s.chars().all(printable) && s.is_ascii());
    wide.or_else(|| {
        let end = bytes.iter().position(|b| *b == 0)?;
        std::str::from_utf8(bytes.get(..end)?).ok().filter(|s| s.chars().count() >= 3 && s.chars().all(printable)).map(str::to_string)
    })
}

/// The most VB6 calls described for one function.
const MAX_VB6_CALLS: usize = 512;
/// The most x87 instructions kept before one call.
const MAX_X87: usize = 24;

/// What a VB6 program's decompiled code leaves out ([`vb6_hints`] adds it to the pseudocode result):
/// where each `Input #` read (`__vbaInputFile`) puts its value, from the data addresses pushed
/// before the call, and the x87 maths that feeds `__vbaFpI2`/`__vbaFpI4`/`__vbaFpR4` and the
/// runtime's `_CIcos`/`_CIsin`, with each constant read from the program. Ghidra drops both: a
/// mission loader's intro line showed as a bare `__vbaInputFile()`, and layouts built with
/// `cos`/`sin` had to be read from the disassembly by hand. Empty for other programs.
pub fn vb6_hints(
    img: &craft_anything_disasm::Image,
    prog: &craft_anything_disasm::Program,
    f: &craft_anything_disasm::Function,
) -> serde_json::Map<String, Value> {
    use craft_anything_disasm::decode::{Kind, Op};
    let mut out = serde_json::Map::new();
    let vb6 = prog.import_slots.values().any(|s| s.name.starts_with("__vba") || s.name.starts_with("rtc"));
    if !vb6 {
        return out;
    }
    let mut insns = prog.instructions(img, f, true);
    insns.sort_by_key(|i| i.addr);
    let slot_name = |a: u64| prog.import_slots.get(&a).map(|s| s.name.clone());
    // A register loaded from an import slot (`mov ebx, [__vbaFpI2]` … `call ebx`).
    let mut reg_import: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut pushed: Vec<u64> = Vec::new();
    let mut x87: Vec<String> = Vec::new();
    let (mut reads, mut maths) = (Vec::new(), Vec::new());
    for i in &insns {
        let callee = match i.flow {
            Flow::Call { target } => Some(slot_name(target).or_else(|| prog.name_at(target)).unwrap_or_default()),
            Flow::IndirectCall { slot: Some(s) } => Some(slot_name(s).unwrap_or_default()),
            Flow::IndirectCall { slot: None } => Some(match i.ops.first() {
                Some(Op::Reg(r)) => reg_import.get(r).cloned().unwrap_or_default(),
                _ => String::new(),
            }),
            _ => None,
        };
        if let Some(name) = callee {
            if name.contains("__vbaInputFile") && reads.len() < MAX_VB6_CALLS {
                reads.push(json!({"call": hex(i.addr), "into": pushed.iter().map(|a| hex(*a)).collect::<Vec<_>>()}));
            }
            let fpu = ["__vbaFp", "_CIcos", "_CIsin", "_CIsqrt", "_CIatan", "_CIpow", "__vbaPower"];
            if !x87.is_empty() && fpu.iter().any(|p| name.contains(p)) && maths.len() < MAX_VB6_CALLS {
                maths.push(json!({"call": hex(i.addr), "callee": name, "x87": x87.clone()}));
            }
            pushed.clear();
            x87.clear();
            continue;
        }
        // Registers written by anything but a load from an import slot lose what they held.
        let from_slot = match (i.kind, i.ops.first()) {
            (Kind::Mov, Some(Op::Reg(r))) => i.refs.iter().find_map(|&a| slot_name(a)).map(|n| (r.clone(), n)),
            _ => None,
        };
        for w in &i.writes {
            reg_import.remove(w);
        }
        if let Some((r, n)) = from_slot {
            reg_import.insert(r, n);
        }
        if i.kind == Kind::Push
            && let Some(Op::Imm(v)) = i.ops.first()
            && let Ok(a) = u64::try_from(*v)
            && img.is_mapped(a)
            && !img.is_exec(a)
        {
            pushed.push(a);
        }
        if i.mnemonic.starts_with('f') && x87.len() < MAX_X87 {
            let mut line = format!("{:#x}  {} {}", i.addr, i.mnemonic, i.operands);
            let size = if i.operands.contains("qword") {
                8
            } else if i.operands.contains("dword") {
                4
            } else {
                0
            };
            if size > 0
                && let Some(bytes) = i.refs.first().and_then(|&a| img.read(a, size))
            {
                let value = match size {
                    8 => bytes.try_into().ok().map(f64::from_le_bytes),
                    _ => bytes.try_into().ok().map(f32::from_le_bytes).map(f64::from),
                };
                if let Some(v) = value.filter(|v| v.is_finite()) {
                    line.push_str(&format!("  ; {v}"));
                }
            }
            x87.push(line);
        }
    }
    if !reads.is_empty() {
        out.insert("vb6_input_reads".into(), Value::Array(reads));
    }
    if !maths.is_empty() {
        out.insert("vb6_float_maths".into(), Value::Array(maths));
    }
    out
}

/// The most switch cases listed for one function, and strings for one case.
const MAX_CASES: usize = 512;
const MAX_CASE_STRINGS: usize = 4;

/// For each jump table in `f` (a `switch`): each case's index, where it goes, and the strings the
/// block there refers to. Ghidra prints a case that only loads a string as an empty `case n:
/// break;` (the string is in a register its output drops), so a VB6 game's item, skill and
/// description names had to be read from the tables by hand.
pub fn switch_strings(img: &craft_anything_disasm::Image, prog: &craft_anything_disasm::Program, f: &craft_anything_disasm::Function) -> Vec<Value> {
    let mut out = Vec::new();
    for jt in &f.jump_tables {
        let mut cases = Vec::new();
        for (i, &target) in jt.targets.iter().enumerate().take(MAX_CASES) {
            let end = f.block_at(target).map_or(target, |b| b.end);
            let strings: Vec<String> = prog
                .xrefs_from
                .range(target..end.max(target.saturating_add(1)))
                .flat_map(|(_, xs)| xs.iter())
                .filter_map(|x| prog.string_at(x.to).map(|s| s.text.clone()).or_else(|| literal_at(img, x.to)).map(|t| t.chars().take(120).collect::<String>()))
                .take(MAX_CASE_STRINGS)
                .collect();
            if !strings.is_empty() {
                cases.push(json!({"case": i, "target": hex(target), "strings": strings}));
            }
        }
        if !cases.is_empty() {
            out.push(json!({"site": hex(jt.site), "table": hex(jt.table), "cases": cases}));
        }
    }
    out
}

/// The error for a function only Ghidra could have found, when Deep mode didn't give an answer.
/// When Ghidra itself failed (not installed, couldn't open the program, …), that failure is the
/// main cause and leads the message (#2209); when Ghidra answered that there is no function there,
/// it stays a "no function" error with Ghidra's answer as the hint. Either way the details carry
/// the typed reason.
fn no_function_after_deep(e: ToolError, function: &str, why: &super::deep::NotUsed) -> ToolError {
    let hint = "The built-in analysis has no function there either: it may be data, or code reached only through a table of pointers. Try native_function_find, or xrefs to the address to find the code that uses it.";
    let details = json!({"reason": super::deep::NotUsed::CODE, "function": function.trim(), super::deep::NotUsed::CODE: why.to_json()});
    if why.reason.is_failure() {
        let message = why.message.trim();
        ToolError::new(
            why.reason.error_code(),
            format!("{message} So Deep mode couldn't look up {}, and the built-in analysis has no function named or at it.", function.trim()),
        )
        .with_remediation(hint)
        .with_details(details)
    } else {
        e.with_remediation(format!("{} {hint}", why.message)).with_details(details)
    }
}

/// An address Ghidra can look up: `0x…`, a bare hex address, or a generated name like `FUN_…`.
/// Whether `function` is a name Ghidra made from an address (`FUN_00101160`), so the address in it
/// is Ghidra's rather than ours.
fn is_ghidra_name(function: &str) -> bool {
    let s = function.trim();
    ["FUN_", "SUB_", "sub_", "LAB_"].iter().any(|p| s.starts_with(p))
}

fn ghidra_address(function: &str) -> Option<u64> {
    let s = function.trim();
    if let Some(hex) = ["FUN_", "SUB_", "sub_", "LAB_"].iter().find_map(|p| s.strip_prefix(p)) {
        let hex = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X")).unwrap_or(hex);
        return u64::from_str_radix(hex, 16).ok();
    }
    super::parse_address(s).ok()
}

fn native_function_address_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    with_proc!(ctx, params, ProcParams, |p, st, t, f| {
        let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
        let e = ev(ctx, "native_function_address_show", params_json(&p))?
            .result(json!({"function": name, "address": hex(f.entry)}))
            .summary(format!("{name} starts at {:#x}.", f.entry))
            .location(Location::address(f.entry))
            .build()?;
        Ok(ToolOutput::evidence(e))
    })
}

fn insn_json(st: &super::native_common::NativeState, t: &crate::session::OpenTarget, i: &craft_anything_disasm::Insn) -> Value {
    json!({
        "address": hex(i.addr),
        "bytes": st.img.read(i.addr, usize::from(i.len)).map(hex::encode).unwrap_or_default(),
        "length": i.len,
        "mnemonic": i.mnemonic,
        "operands": i.operands,
        "text": i.text(),
        "flow": i.flow,
        "condition": i.cond,
        "references": i.refs.iter().filter(|r| st.img.is_mapped(**r)).map(|r| json!({"address": hex(*r), "name": name_of(t, &st.prog, *r), "string": st.prog.string_at(*r).map(|s| s.text.clone())})).collect::<Vec<_>>(),
        "reads": i.reads,
        "writes": i.writes,
    })
}

fn native_function_instructions_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    with_proc!(ctx, params, ProcParams, |p, st, t, f| {
        let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
        let insns = st.prog.instructions(&st.img, f, true);
        let rows: Vec<Value> = insns.iter().map(|i| insn_json(&st, t, i)).collect();
        let e = ev(ctx, "native_function_instructions_list", params_json(&p))?
            .result(json!({"function": f.name, "entry": hex(f.entry), "instructions": rows}))
            .summary(format!("{} instructions in {name}.", rows.len()))
            .coverage(Coverage::complete(rows.len() as u64))
            .location(Location::address(f.entry))
            .build()?;
        Ok(ToolOutput::evidence(e))
    })
}

/// How far `a` is from a function's entry. A function's blocks can lie below its entry (a cold
/// part, or code reached by a jump back), so the offset can be negative.
fn signed_offset(a: u64, entry: u64) -> i128 {
    i128::from(a) - i128::from(entry)
}

/// An offset as a JSON number. JSON numbers here are 64-bit, and an offset can be anything from
/// -(2^64 - 1) to 2^64 - 1, so one more than 2^63 below the entry is given as signed hex text.
fn offset_json(off: i128) -> Value {
    if let Ok(n) = i64::try_from(off) {
        Value::from(n)
    } else if let Ok(n) = u64::try_from(off) {
        Value::from(n)
    } else {
        Value::from(format!("-{:#x}", off.unsigned_abs()))
    }
}

fn native_function_find(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AddrParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    let st = native(ctx)?;
    let t = ctx.session.active()?;
    let f = st.prog.function_containing(a);
    let result = match f {
        Some(f) => {
            json!({"address": hex(a), "function": name_of(t, &st.prog, f.entry), "entry": hex(f.entry), "offset": offset_json(signed_offset(a, f.entry))})
        }
        None => {
            json!({"address": hex(a), "function": null, "reason": if st.img.is_exec(a) { "not inside any discovered function" } else { "not in executable code" }})
        }
    };
    let summary = match f {
        Some(f) => {
            let name = name_of(t, &st.prog, f.entry).unwrap_or_else(|| f.name.clone());
            let off = signed_offset(a, f.entry);
            let sign = if off < 0 { "-" } else { "+" };
            format!("{a:#x} is inside {name} ({sign}{:#x}).", off.unsigned_abs())
        }
        None => format!("{a:#x} isn't inside a known function."),
    };
    let mut b =
        ev(ctx, "native_function_find", params_json(&p))?.result(result).summary(summary).confidence(Confidence::Derived).location(Location::address(a));
    if f.is_none() {
        b = b.limitation(Limitation::new("not_found", "the address may be in code the engine didn't discover (absence is not proof)"));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

fn native_instruction_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AddrParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    let st = native(ctx)?;
    let t = ctx.session.active()?;
    let f = st.prog.function_containing(a);
    let (result, summary, conf) = if st.img.is_exec(a) {
        // Decode with the address tracker (AArch64, RISC-V) primed from the block start.
        let insn = match f.and_then(|f| f.block_at(a)) {
            Some(b) if st.prog.mode.builds_addresses() => {
                let mut consts = craft_anything_disasm::ArmConsts::for_mode(st.prog.mode);
                let mut cur = b.start;
                let mut found = None;
                while cur <= a {
                    let Some(mut i) = st.img.decode(cur, true) else { break };
                    consts.apply(&mut i);
                    cur = i.end();
                    if i.addr == a {
                        found = Some(i);
                        break;
                    }
                }
                found
            }
            _ => st.img.decode(a, true),
        };
        match insn {
            Some(i) => {
                let mut v = insn_json(&st, t, &i);
                v["kind"] = json!("instruction");
                v["function"] = json!(f.map(|f| name_of(t, &st.prog, f.entry)));
                v["xrefs_from"] = json!(st.prog.xrefs_from.get(&a));
                v["xrefs_to"] = json!(st.prog.xrefs_to.get(&a).map(Vec::len).unwrap_or(0));
                (v, format!("{a:#x}: {}", i.text()), Confidence::Observed)
            }
            None => (
                json!({"address": hex(a), "kind": "invalid", "bytes": st.img.read(a, 8).map(hex::encode)}),
                format!("{a:#x} doesn't decode as an instruction."),
                Confidence::Observed,
            ),
        }
    } else {
        let bytes = st.img.read(a, 16).map(hex::encode);
        (
            json!({"address": hex(a), "kind": "data", "bytes": bytes, "string": st.prog.string_at(a).map(|s| s.text.clone()), "name": name_of(t, &st.prog, a)}),
            format!("{a:#x} is data, not code."),
            Confidence::Observed,
        )
    };
    let e = ev(ctx, "native_instruction_show", params_json(&p))?.result(result).summary(summary).confidence(conf).location(Location::address(a)).build()?;
    Ok(ToolOutput::evidence(e))
}

fn native_call_site_resolve(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AddrParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::parse_address(&p.address)?;
    let st = native(ctx)?;
    let t = ctx.session.active()?;
    let f = st.prog.function_containing(a);
    let call = f.and_then(|f| f.calls.iter().find(|c| c.site == a));
    let jt = f.and_then(|f| f.jump_tables.iter().find(|j| j.site == a));
    let insn = st.img.decode(a, true);
    let (status, targets, mut lims): (&str, Vec<Value>, Vec<Limitation>) = match (call, jt, insn.as_ref().map(|i| i.flow)) {
        (Some(c), _, flow) if c.import.is_some() => {
            let slot = match flow {
                Some(Flow::IndirectCall { slot: Some(s) } | Flow::IndirectJump { slot: Some(s) }) => Some(s),
                _ => c.target.or_else(|| c.import.as_ref().and_then(|imp| st.prog.import_slots.iter().find(|(_, s)| s.name == *imp).map(|(s, _)| *s))),
            };
            ("resolved", vec![json!({"import": c.import, "slot": slot.map(hex)})], vec![])
        }
        (Some(c), _, _) if c.target.is_some() => {
            ("resolved", vec![json!({"address": c.target.map(hex), "name": c.target.and_then(|x| name_of(t, &st.prog, x))})], vec![])
        }
        (_, Some(j), _) => (
            if j.targets.len() == 1 { "resolved" } else { "ambiguous" },
            j.targets.iter().map(|x| json!({"address": hex(*x), "via": "jump table", "table": hex(j.table)})).collect(),
            vec![Limitation::new("jump_table_bounds", "jump-table size is inferred from a bounds check or from where valid entries stop")],
        ),
        (_, _, Some(Flow::Call { target } | Flow::Jump { target } | Flow::Cond { target })) => {
            ("resolved", vec![json!({"address": hex(target), "name": name_of(t, &st.prog, target)})], vec![])
        }
        (_, _, Some(Flow::IndirectCall { slot: Some(s) } | Flow::IndirectJump { slot: Some(s) })) => {
            ("resolved", vec![json!({"slot": hex(s), "name": name_of(t, &st.prog, s), "pointer_value": st.img.bin.read_ptr(&st.img.data, s).map(hex)})], vec![])
        }
        (_, _, Some(Flow::IndirectCall { slot: None } | Flow::IndirectJump { slot: None })) => (
            "unresolved",
            vec![],
            vec![Limitation::new("indirect_target_unknown", "the target is computed at run time (register or table); static analysis can't pin it")],
        ),
        (_, _, Some(_)) => ("not_a_call", vec![], vec![]),
        (_, _, None) => ("not_code", vec![], vec![]),
    };
    if f.is_none() && status != "not_code" {
        lims.push(Limitation::new("outside_function", "the site isn't inside a discovered function"));
    }
    let summary = format!("Call site {a:#x}: {status} ({} candidate targets).", targets.len());
    let e = ev(ctx, "native_call_site_resolve", params_json(&p))?
        .result(json!({"site": hex(a), "instruction": insn.map(|i| i.text()), "status": status, "targets": targets}))
        .summary(summary)
        .confidence(Confidence::Derived)
        .limitations(lims)
        .location(Location::address(a))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

/// The most entries of a pointer table [`native_data_show`] lists.
const MAX_TABLE_ENTRIES: usize = 64;

fn native_data_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DataTypeParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let a = super::native_common::address_or_cursor(ctx.session, &p.address)?;
    let st = native(ctx)?;
    let t = ctx.session.active()?;
    let img = &st.img;
    let le = img.bin.little_endian;
    let rd = |n: usize| -> Option<u64> {
        let b = img.read(a, n)?;
        if b.len() < n {
            return None;
        }
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            let sh = if le { i * 8 } else { (n - 1 - i) * 8 };
            v |= u64::from(*x) << sh;
        }
        Some(v)
    };
    let ptr = img.pointer_size() as usize;
    let describe = |v: u64| -> Value {
        if let Some(f) = st.prog.functions.get(&v) {
            json!({"points_to": "function", "address": hex(v), "name": name_of(t, &st.prog, f.entry)})
        } else if let Some(s) = st.prog.string_at(v) {
            json!({"points_to": "string", "address": hex(v), "text": s.text})
        } else if img.is_mapped(v) {
            json!({"points_to": if img.is_exec(v) { "code" } else { "data" }, "address": hex(v), "name": name_of(t, &st.prog, v)})
        } else {
            Value::Null
        }
    };
    let (ty, value, conf) = match p.ty.as_deref() {
        Some(ty) => {
            let v = match ty {
                "u8" => rd(1).map(|v| json!(v)),
                "u16" => rd(2).map(|v| json!(v)),
                "u32" => rd(4).map(|v| json!(v)),
                "u64" => rd(8).map(|v| json!(v)),
                "i32" => rd(4).map(|v| json!(v as u32 as i32)),
                "i64" => rd(8).map(|v| json!(v as i64)),
                "f32" => rd(4).map(|v| json!(f32::from_bits(v as u32)).to_string().into()),
                "f64" => rd(8).map(|v| json!(f64::from_bits(v)).to_string().into()),
                "pointer" => rd(ptr).map(|v| json!({"value": hex(v), "target": describe(v)})),
                "cstring" => img.read(a, 4096).map(|b| json!(String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or(&[])))),
                "utf16" => img.read(a, 8192).map(|b| {
                    let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect();
                    json!(String::from_utf16_lossy(&units))
                }),
                other => return Err(ToolError::invalid(format!("unknown type {other}; use u8, u16, u32, u64, i32, i64, f32, f64, pointer, cstring or utf16"))),
            };
            (ty.to_string(), v.ok_or_else(|| ToolError::invalid(format!("{a:#x} isn't backed by enough bytes for {ty}")))?, Confidence::Observed)
        }
        None => {
            if let Some(s) = st.prog.string_at(a) {
                ("string".into(), json!({"text": s.text, "encoding": s.encoding, "starts_at": hex(s.addr)}), Confidence::Derived)
            } else if let Some(v) = rd(ptr).filter(|v| *v != 0 && img.is_mapped(*v)) {
                // A run of pointers is a table (vtable, callback list, string table).
                let mut n = 1;
                while n < 512
                    && img
                        .bin
                        .read(&img.data, a + (n * ptr) as u64, ptr)
                        .and_then(|_| img.bin.read_ptr(&img.data, a + (n * ptr) as u64))
                        .is_some_and(|v| img.is_mapped(v))
                {
                    n += 1;
                }
                // A symbol's own size bounds the table (the next object may start with pointers too).
                if let Some(size) = img.bin.symbols.iter().find(|s| s.addr == a && s.size > 0).map(|s| s.size as usize) {
                    n = n.min((size / ptr).max(1));
                }
                // Each entry with what it points to, so a table of strings reads as its strings.
                let entries: Vec<Value> = (0..n.min(MAX_TABLE_ENTRIES))
                    .filter_map(|i| {
                        let at = a + (i * ptr) as u64;
                        let v = img.bin.read_ptr(&img.data, at)?;
                        Some(json!({"at": hex(at), "value": hex(v), "target": describe(v)}))
                    })
                    .collect();
                let ty = if n > 1 { format!("pointer[{n}]") } else { "pointer".into() };
                (ty, json!({"value": hex(v), "target": describe(v), "table_length": n, "entries": entries}), Confidence::Inferred)
            } else if let Some(v) = rd(4) {
                (
                    "u32".into(),
                    json!({"value": v, "hex": hex(v), "as_i32": v as u32 as i32, "as_f32": f32::from_bits(v as u32).to_string()}),
                    Confidence::Inferred,
                )
            } else {
                return Err(ToolError::invalid(format!("{a:#x} isn't backed by bytes in the file")));
            }
        }
    };
    let e = ev(ctx, "native_data_show", params_json(&p))?
        .result(json!({"address": hex(a), "type": ty, "value": value, "name": name_of(t, &st.prog, a), "section": img.bin.section_at(a).map(|s| s.name.clone()), "references_to": st.prog.xrefs_to.get(&a).map(Vec::len).unwrap_or(0)}))
        .summary(format!("{a:#x} looks like {ty}."))
        .confidence(conf)
        .limitation(Limitation::new("no_type_recovery", "the clean-room engine doesn't recover declared types; this reads the bytes and infers what they look like"))
        .location(Location::address(a))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::*;
    use craft_anything_testkit as tk;
    use serde_json::json;

    /// Code no function the analysis found contains is read straight from the address asked for:
    /// the System 6 builder was told there was no function at a ROM address and read such stretches
    /// with a script of its own instead.
    #[test]
    fn an_address_in_no_function_is_disassembled_straight_from_there() {
        // 0x1000 rts (the entry); 0x1002 moveq #1,d0 / addq.l #1,d0 / rts, called by nothing; 0x1008 moveq #2,d0 / rts.
        let code = [0x4e, 0x75, 0x70, 0x01, 0x52, 0x80, 0x4e, 0x75, 0x70, 0x02, 0x4e, 0x75];
        let blob = tk::temp_file("rom.bin", &code);
        let e = crate::Engine::new(crate::testing::session());
        call(&e, "core_target_open", json!({"path": blob.to_string_lossy(), "format": "raw-binary", "architecture": "m68k", "entry_point": "0x1000"}));
        let r = call(&e, "native_function_disassemble", json!({"function": "0x1002"}));
        assert_eq!(r["result"]["straight_from_address"], true, "{r}");
        assert_eq!(r["result"]["instructions"], 3, "stops at its rts: {r}");
        let asm = r["result"]["assembly"].as_str().unwrap();
        assert!(asm.contains("0x1002") && asm.contains("0x1006") && !asm.contains("0x1008"), "{asm}");
        // To an end asked for, past the rts.
        let r = call(&e, "native_function_disassemble", json!({"function": "0x1002", "to": "0x100a"}));
        assert_eq!(r["result"]["instructions"], 4, "{r}");
        // A page at a time.
        let r = call(&e, "native_function_disassemble", json!({"function": "0x1002", "to": "0x100c", "limit": 2}));
        assert!(r["result"]["more"] == true && r["result"]["next_offset"] == 2, "{r}");
        // A function the analysis found is read as before.
        let r = call(&e, "native_function_disassemble", json!({"function": "0x1000"}));
        assert!(r["result"].get("straight_from_address").is_none(), "{r}");
    }

    /// A straight read goes on past a return that an earlier branch in it jumps over, to the end of
    /// the code those branches reach.
    #[test]
    fn a_straight_read_goes_past_a_return_its_branches_skip() {
        // 0x1000 rts (the entry); 0x1002 beq.s 0x1008 / rts / nop / 0x1008 moveq #2,d0 / rts / 0x100c moveq #3,d0.
        let code = [0x4e, 0x75, 0x67, 0x04, 0x4e, 0x75, 0x4e, 0x71, 0x70, 0x02, 0x4e, 0x75, 0x70, 0x03];
        let blob = tk::temp_file("rom.bin", &code);
        let e = crate::Engine::new(crate::testing::session());
        call(&e, "core_target_open", json!({"path": blob.to_string_lossy(), "format": "raw-binary", "architecture": "m68k", "entry_point": "0x1000"}));
        let r = call(&e, "native_function_disassemble", json!({"function": "0x1002"}));
        let asm = r["result"]["assembly"].as_str().unwrap();
        assert!(asm.contains("0x1008") && asm.contains("0x100a"), "on to the branch's target and its rts: {asm}");
        assert!(!asm.contains("0x100c"), "not past the last rts no branch skips: {asm}");
    }

    /// A table of pointers reads as every entry with what it points to (a table of names reads as
    /// its names), so an audit can compare a lookup function with the table it stands in for.
    #[test]
    fn a_pointer_table_lists_each_entry() {
        let mut b = vec![0u8; 0x40];
        b[0..8].copy_from_slice(&0x1020u64.to_le_bytes());
        b[8..16].copy_from_slice(&0x1028u64.to_le_bytes());
        b[0x20..0x26].copy_from_slice(b"alpha\0");
        b[0x28..0x2e].copy_from_slice(b"bravo\0");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("table.bin");
        std::fs::write(&f, &b).unwrap();
        let e = crate::Engine::new(crate::testing::session());
        call(&e, "core_target_open", json!({"path": f, "format": "raw-binary", "architecture": "x86_64", "entry_point": "0x1000"}));
        let r = call(&e, "native_data_show", json!({"address": "0x1000"}));
        assert_eq!(r["result"]["type"], "pointer[2]", "{r}");
        let entries = r["result"]["value"]["entries"].as_array().expect("entries");
        let texts: Vec<&str> = entries.iter().filter_map(|e| e["target"]["text"].as_str()).collect();
        assert_eq!(texts, ["alpha", "bravo"], "{r}");
        assert_eq!(entries[1]["at"], "0x1008");
    }

    /// Code the built-in decoder can't read (here the fixture with a machine number no architecture uses)
    /// is listed from its symbols; disassembling it is refused, and the batch decompiler says per
    /// function why it couldn't, never four empty bodies (the xv6 run took those for Ghidra gone).
    #[test]
    fn undecoded_code_is_listed_from_symbols_and_never_read_as_empty() {
        let (mut elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        elf[18..20].copy_from_slice(&0x7fffu16.to_le_bytes());
        let e = engine_with("kernel", &elf);
        let listed = call(&e, "native_functions_list", json!({}));
        let names: Vec<String> = listed["result"]["functions"].as_array().unwrap().iter().filter_map(|f| f["name"].as_str().map(String::from)).collect();
        assert!(names.contains(&"helper".to_string()) && names.contains(&"main".to_string()), "{names:?}");
        let err = call_err(&e, "native_function_disassemble", json!({"function": "helper"}));
        assert!(err.message.contains("doesn't read"), "{}", err.message);
        // Clean room has no deep engine: each function fails and says why.
        let r = call(&e, "native_functions_decompile", json!({"addresses": ["helper", "main"]}));
        assert_eq!(r["result"]["succeeded"], 0, "{r}");
        let item = &r["result"]["items"][0];
        assert!(item["ok"] == false && item["error"].as_str().unwrap().contains("doesn't read"), "{item}");
    }

    /// The xv6 build asked for `fork` in a kernel that names it `kfork`, twice: a miss names the
    /// functions it may have meant.
    #[test]
    fn an_unknown_function_name_suggests_similar_ones() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        let err = call_err(&e, "native_function_pseudocode", json!({"function": "helpr"}));
        assert!(err.message.contains("Similar names here: helper"), "{}", err.message);
        assert_eq!(err.details.as_ref().unwrap()["similar"][0], "helper");
        let err = call_err(&e, "native_function_pseudocode", json!({"function": "elp"}));
        assert!(err.message.contains("helper"), "{}", err.message);
        let err = call_err(&e, "native_function_pseudocode", json!({"function": "zzzzzz"}));
        assert!(!err.message.contains("Similar"), "{}", err.message);
        assert_eq!(crate::tools::native_common::edit_distance("kfork", "fork"), 1);
    }

    /// A long function's pseudo-C comes in pages (the lz4 run put 637 lines into a 120k-token
    /// context at once); each page says where it is and how to read on.
    #[test]
    fn pseudo_c_comes_in_pages() {
        use super::{PSEUDO_PAGE, page_lines};
        let text: String = (0..600).map(|i| format!("line {i};\n")).collect();
        let (page, meta) = page_lines(&text, None, None);
        assert_eq!(page.lines().count(), PSEUDO_PAGE);
        assert_eq!((meta["total_lines"].as_u64(), meta["more"].as_bool(), meta["next_offset"].as_u64()), (Some(600), Some(true), Some(250)));
        let (last, meta) = page_lines(&text, Some(500), Some(400));
        assert!(last.starts_with("line 500;") && last.ends_with("line 599;\n"));
        assert_eq!((meta["lines"].as_u64(), meta["more"].as_bool(), meta.get("next_offset")), (Some(100), Some(false), None));
        assert_eq!(page_lines("a\nb", None, None).0, "a\nb", "a short one is whole");
        assert_eq!(page_lines(&text, Some(9999), None).1["lines"], 0);
        // Through the tool.
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        let whole = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        let total = whole["result"]["total_lines"].as_u64().unwrap();
        let first = call(&e, "native_function_pseudocode", json!({"function": "main", "limit": 2}));
        assert_eq!(first["result"]["pseudo_code"].as_str().unwrap().lines().count(), 2);
        assert_eq!(first["result"]["more"], total > 2);
    }

    #[test]
    fn every_offset_fits_its_json() {
        use super::{offset_json, signed_offset};
        assert_eq!(offset_json(signed_offset(0x1010, 0x1020)), json!(-16));
        assert_eq!(offset_json(signed_offset(u64::MAX, 0)), json!(u64::MAX));
        assert_eq!(offset_json(signed_offset(1 << 63, 0)), json!(1u64 << 63));
        assert_eq!(offset_json(signed_offset(0, 1 << 63)), json!(i64::MIN));
        assert_eq!(offset_json(signed_offset(0, u64::MAX)), json!("-0xffffffffffffffff"));
    }

    #[test]
    fn function_find_gives_a_negative_offset_for_a_block_below_the_entry() {
        // `hot` at 0x1020 branches back to an unnamed block at 0x1010 (`mov eax, 1; ret`), which
        // becomes part of `hot`: the address is inside it, 0x10 bytes before its entry. `start`
        // is only there to be the program's entry point.
        let below = vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        let hot = vec![0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x0f, 0x84, 0xe4, 0xff, 0xff, 0xff, 0x5d, 0xc3];
        let elf = tk::program_facts::elf_with_functions(&[("start", vec![0xc3]), ("", below), ("hot", hot)]);
        let e = engine_with("prog", &elf);
        let r = call(&e, "native_function_find", json!({"address": "0x1010"}));
        assert_eq!(r["result"]["function"], "hot", "{r}");
        assert_eq!(r["result"]["offset"], -0x10, "{r}");
        assert_eq!(r["summary"], "0x1010 is inside hot (-0x10).");
        let r = call(&e, "native_function_find", json!({"address": "0x1024"}));
        assert_eq!(r["result"]["offset"], 4);
        assert_eq!(r["summary"], "0x1024 is inside hot (+0x4).");
    }

    #[test]
    fn a_switch_names_the_strings_its_cases_load() {
        use craft_anything_disasm::{Image, Limits, NoControl, Program};
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let img = Image::parse(std::sync::Arc::from(elf)).unwrap();
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        let dispatch = prog.function_by_name("dispatch").unwrap().clone();
        assert!(!dispatch.jump_tables.is_empty(), "the fixture's dispatch is a switch");
        assert!(super::switch_strings(&img, &prog, &dispatch).is_empty(), "its cases return numbers: nothing to say");
        // A case that loads a string, as a VB6 game's item names do: point a case at main's load.
        let loads_hello = prog
            .xrefs_from
            .iter()
            .find(|(_, xs)| xs.iter().any(|x| prog.string_at(x.to).is_some_and(|s| s.text.contains("Hello, Craft!"))))
            .map(|(a, _)| *a)
            .unwrap();
        assert!(super::vb6_hints(&img, &prog, &dispatch).is_empty(), "not a VB6 program: nothing added");
        let mut switch = dispatch;
        switch.jump_tables[0].targets = vec![0x0, loads_hello];
        let cases = super::switch_strings(&img, &prog, &switch);
        assert_eq!(cases.len(), 1, "{cases:?}");
        assert_eq!(cases[0]["cases"][0]["case"], 1, "{cases:?}");
        assert!(cases[0]["cases"][0]["strings"][0].as_str().unwrap().contains("Hello, Craft!"));
    }

    #[test]
    fn function_tools() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        let r = call(&e, "native_function_show", json!({"function": "helper"}));
        assert_eq!(r["result"]["basic_blocks"], 3);
        assert_eq!(r["confidence"], "derived");
        let r = call(&e, "native_function_disassemble", json!({"function": "main"}));
        assert!(r["result"]["assembly"].as_str().unwrap().contains("; \"Hello, Craft!\""));
        // A page at a time (one function was a 190 KB string), and within an address range.
        let total = r["result"]["total"].as_u64().unwrap();
        assert!(total >= 3 && r["result"]["more"] == false, "{r}");
        let page = call(&e, "native_function_disassemble", json!({"function": "main", "limit": 2}));
        assert_eq!(
            (page["result"]["instructions"].as_u64(), page["result"]["more"].as_bool(), page["result"]["next_offset"].as_u64()),
            (Some(2), Some(true), Some(2))
        );
        let rest = call(&e, "native_function_disassemble", json!({"function": "main", "offset": 2, "limit": 4000}));
        assert_eq!(rest["result"]["instructions"].as_u64().unwrap(), total - 2);
        assert!(rest["result"].get("next_offset").is_none());
        let first_line =
            |v: &serde_json::Value| v["result"]["assembly"].as_str().unwrap().lines().find(|l| l.trim_start().starts_with("0x")).unwrap().trim().to_string();
        let second = first_line(&rest).split_whitespace().next().unwrap().to_string();
        let ranged = call(&e, "native_function_disassemble", json!({"function": "main", "from": second}));
        assert_eq!(ranged["result"]["total"].as_u64().unwrap(), total - 2, "from the third instruction on: {ranged}");
        let r = call(&e, "native_function_callees_list", json!({"function": "main"}));
        assert_eq!(r["result"]["callees"].as_array().unwrap().len(), 3);
        let r = call(&e, "native_function_callers_list", json!({"function": "dispatch"}));
        assert_eq!(r["result"]["callers"][0]["name"], "main");
        let r = call(&e, "native_function_references_list", json!({"function": "main", "direction": "outgoing"}));
        assert!(r["result"]["references"].as_array().unwrap().iter().any(|x| x["kind"] == "string"));
        let r = call(&e, "native_function_references_list", json!({"function": "helper", "direction": "incoming"}));
        assert_eq!(r["result"]["references"].as_array().unwrap().len(), 1);
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["confidence"], "inferred");
        assert!(r["result"]["pseudo_code"].as_str().unwrap().contains("puts(\"Hello, Craft!\")"));
        assert!(!r["limitations"].as_array().unwrap().is_empty());
        // Deep mode without Ghidra: the built-in answer says so, instead of passing as Ghidra's.
        let store = tempfile::tempdir().unwrap();
        {
            let mut s = e.session();
            s.settings.deep_mode = true;
            s.settings.engines.store_dir = Some(store.path().to_path_buf());
        }
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["environment"]["engine"], "builtin");
        let why = r["limitations"].as_array().unwrap().iter().find(|l| l["code"] == "deep_engine_unavailable").expect("says why Ghidra wasn't used");
        assert!(why.to_string().contains("isn't installed") && why.to_string().contains("came from the built-in decompiler"), "{why}");
        // A function the built-in analysis never mapped goes to Ghidra in Deep mode; without
        // Ghidra the error says why rather than just "not found".
        assert_eq!(r["result"]["engine"], "clean-room lifter (Deep mode fallback: Ghidra isn't installed)");
        assert_eq!(r["result"]["deep_engine_unavailable"]["reason"], "not_installed");
        assert!(r["summary"].as_str().unwrap().contains("Deep mode was on but Ghidra wasn't used"), "{}", r["summary"]);
        let err = call_err(&e, "native_function_pseudocode", json!({"function": "FUN_7fff0000"}));
        // Ghidra's absence is the cause, so it leads the message (#2209).
        assert!(err.message.starts_with("Deep mode is on, but Ghidra isn't installed"), "{}", err.message);
        assert_eq!(err.code, craft_anything_evidence::ErrorCode::EngineMissing);
        assert_eq!(err.details.as_ref().unwrap()["deep_engine_unavailable"]["reason"], "not_installed");
        let hint = err.remediation.unwrap_or_default();
        assert!(hint.contains("native_function_find"), "{hint}");
        assert!(!hint.contains("came from the built-in decompiler"), "nothing was decompiled: {hint}");
        // Clean room never decompiles: the tool is refused, saying how to turn Deep mode on.
        e.session().settings.deep_mode = false;
        let err = call_err(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert!(crate::clean_room::is_refusal(&err) && err.remediation.unwrap_or_default().contains("Deep mode"), "{}", err.message);
        e.session().settings.deep_mode = true;
        for (input, expected) in [
            ("FUN_145f7f5b0", Some(0x145f7f5b0)),
            ("FUN_00401000", Some(0x401000)),
            ("FUN_140001000", Some(0x140001000)),
            ("SUB_00401000", Some(0x401000)),
            ("sub_00401000", Some(0x401000)),
            ("LAB_00401000", Some(0x401000)),
            ("0x10", Some(0x10)),
            ("401000h", Some(0x401000)),
            ("4096", Some(4096)),
            ("main", None),
        ] {
            assert_eq!(super::ghidra_address(input), expected, "{input}");
        }
        let r = call(&e, "native_function_address_show", json!({"function": "dispatch"}));
        assert_eq!(r["result"]["address"], format!("{:#x}", l.code_va + tk::x64::DISPATCH));
        let r = call(&e, "native_function_instructions_list", json!({"function": "helper"}));
        assert_eq!(r["result"]["instructions"][0]["text"], "push rbp");
        let inside = format!("{:#x}", l.code_va + tk::x64::HELPER + 4);
        let r = call(&e, "native_function_find", json!({"address": inside}));
        assert_eq!(r["result"]["function"], "helper");
        let r = call(&e, "native_instruction_show", json!({"address": format!("{:#x}", l.code_va + 8)}));
        assert_eq!(r["result"]["references"][0]["string"], tk::HELLO);
        let r = call(&e, "native_call_site_resolve", json!({"address": format!("{:#x}", l.code_va + 15)}));
        assert_eq!(r["result"]["targets"][0]["import"], "puts");
        assert_eq!(r["result"]["targets"][0]["slot"], format!("{:#x}", l.got_va));
        let jmp = format!("{:#x}", l.code_va + tk::x64::DISPATCH + 0x15);
        let r = call(&e, "native_call_site_resolve", json!({"address": jmp}));
        assert_eq!(r["result"]["status"], "ambiguous");
        assert_eq!(r["result"]["targets"].as_array().unwrap().len(), 3);
        let r = call(&e, "native_data_show", json!({"address": format!("{:#x}", l.rodata_va)}));
        assert_eq!(r["result"]["type"], "string");
        let r = call(&e, "native_data_show", json!({"address": format!("{:#x}", l.rodata_va + tk::rodata::TABLE), "type": "i32"}));
        assert!(r["result"]["value"].is_number());
        let err = call_err(&e, "native_function_show", json!({"function": "nope"}));
        assert!(err.remediation.unwrap().contains("native_functions_search"));
        // by address works too
        let r = call(&e, "native_function_show", json!({"function": format!("{:#x}", l.code_va)}));
        assert_eq!(r["result"]["name"], "main");
    }

    /// #350: Function summaries use the annotated name after a rename.
    #[test]
    fn function_summaries_use_annotated_name_after_rename() {
        let (bytes, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &bytes);
        call(&e, "native_function_label", json!({"function": "main", "name": "RenamedEntry"}));

        let dis = call(&e, "native_function_disassemble", json!({"function": "RenamedEntry"}));
        assert!(dis["summary"].as_str().unwrap().contains("instructions of RenamedEntry."));

        let callees = call(&e, "native_function_callees_list", json!({"function": "RenamedEntry"}));
        assert!(callees["summary"].as_str().unwrap().starts_with("RenamedEntry makes "));

        let callers = call(&e, "native_function_callers_list", json!({"function": "RenamedEntry"}));
        assert!(callers["summary"].as_str().unwrap().starts_with("RenamedEntry is called from "));

        let refs = call(&e, "native_function_references_list", json!({"function": "RenamedEntry"}));
        assert!(refs["summary"].as_str().unwrap().contains("references for RenamedEntry."));

        let insns = call(&e, "native_function_instructions_list", json!({"function": "RenamedEntry"}));
        assert!(insns["summary"].as_str().unwrap().contains("instructions in RenamedEntry."));

        let inside = format!("{:#x}", l.code_va + 4);
        let find = call(&e, "native_function_find", json!({"address": inside}));
        assert!(find["summary"].as_str().unwrap().contains("is inside RenamedEntry "));
    }

    #[test]
    fn call_site_resolve_preserves_indirect_import_slot() {
        let (bytes, layout) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &bytes);
        let site = layout.code_va + 15;
        let r = call(&e, "native_call_site_resolve", json!({"address": format!("{site:#x}")}));
        assert_eq!(r["result"]["status"], "resolved");
        assert_eq!(r["result"]["targets"][0]["import"], "puts");
        assert_eq!(r["result"]["targets"][0]["slot"], format!("{:#x}", layout.got_va));

        // Control 1: non-import indirect memory call retains slot
        let mut nonimport = bytes.clone();
        let off = (tk::ELF_TEXT_OFF as usize) + 15;
        let disp = (layout.rodata_va as i64 - (site + 6) as i64) as i32;
        nonimport[off + 2..off + 6].copy_from_slice(&disp.to_le_bytes());
        let e_nonimport = engine_with("nonimport", &nonimport);
        let r_nonimport = call(&e_nonimport, "native_call_site_resolve", json!({"address": format!("{site:#x}")}));
        assert_eq!(r_nonimport["result"]["status"], "resolved");
        assert_eq!(r_nonimport["result"]["targets"][0]["slot"], format!("{:#x}", layout.rodata_va));

        // Control 2: register call (call rax) is unresolved
        let mut register = bytes;
        register[off..off + 6].copy_from_slice(&[0xff, 0xd0, 0x90, 0x90, 0x90, 0x90]);
        let e_reg = engine_with("reg", &register);
        let r_reg = call(&e_reg, "native_call_site_resolve", json!({"address": format!("{site:#x}")}));
        assert_eq!(r_reg["result"]["status"], "unresolved");
        assert_eq!(r_reg["result"]["targets"], json!([]));
    }
}

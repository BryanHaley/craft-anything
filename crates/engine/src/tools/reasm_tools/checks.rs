//! `native_match_check`: what the scores don't show about a rebuilt program. A name that stands for
//! two things, another constant or call in a function that isn't exact, a sum worked out in another
//! order, a function that does something else on made-up inputs, and code that no recording of the
//! project's own check ever runs. And the program linked with nothing of the original's code in it,
//! for that check: in one built around the original, exact functions hide what the others get wrong.

use super::beside::Verdict;
use super::{light, reads, tidy};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_decompile::things;
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const CHECK_TOOL: &str = "native_match_check";
/// The most of each kind listed.
const LISTED: usize = 200;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: CHECK_TOOL,
        title: "Check what scores don't show",
        summary: "In instruction matching, for a split of a 32-bit Windows program built with Visual C++, or a project started from a compiler's description (native_match_start): find what a function's score can't show. Lists names that stand for more than one address across the program; calls, data and constants that differ in functions that aren't exact; floating-point sums added or rounded in another order; functions that do something else than the original's when both are run in an emulator from the same made-up inputs; and each source file's casts, raw offsets, made-up names, jumps and lines. link writes a program with none of the original's code in it, made by the toolchain's own linker and libraries: run the project's check on that one too, as exact functions beside it hide a wrong name elsewhere. watch writes the same with each function noting that it ran; run the check on it, then give the craft-seen.bin it leaves as seen, to list the functions no recording reaches. Compiles every function by itself, so nothing has to be built first.",
        beginner: "Looks for mistakes in the rebuilt program that a high matching score would hide.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM).union(Effects::LAUNCHES_PROCESS),
        requires: Requires::Nothing,
        input_schema: schema_of::<CheckParams>,
        run: native_match_check,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckParams {
    /// Absolute path of a split's folder with functions built from source.
    pub folder: String,
    /// Run each function that isn't exact beside the original's (default true).
    #[serde(default = "yes")]
    pub beside: bool,
    /// Only run these beside the original's (0x…), exact ones too, and say what came of each.
    #[serde(default)]
    pub functions: Vec<String>,
    /// Absolute path of a program to write: the original with every function taken from the source,
    /// exact or not. What plays in it and not in the linked one is wrong outside the functions.
    #[serde(default)]
    pub joined: Option<PathBuf>,
    /// Absolute path of a program to write, linked with none of the original's code.
    #[serde(default)]
    pub link: Option<PathBuf>,
    /// Absolute path of the same with each function noting that it ran.
    #[serde(default)]
    pub watch: Option<PathBuf>,
    /// What runs of a watched program left (craft-seen.bin), each by its absolute path.
    #[serde(default)]
    pub seen: Vec<PathBuf>,
}

fn yes() -> bool {
    true
}

fn native_match_check(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CheckParams = parse_params(params)?;
    let folder = tidy::folder_of(&p.folder)?;
    let l = light::of(&folder).ok_or_else(|| {
        ToolError::invalid(
            "This project can't be checked this way: it takes a hybrid record and its compiler here, for a 32-bit Windows program built with Visual C++ or one started from a compiler's description (native_match_start).",
        )
    })?;
    let graded = l.grade()?;
    let exact: BTreeSet<u64> = graded.iter().filter(|g| g.1.as_ref().is_ok_and(|g| g.exact)).map(|g| *g.0).collect();
    let checked = l.check()?;
    let hex = |a: u32| format!("{a:#x}");
    let clashes: Vec<Value> = checked
        .clashes
        .iter()
        .map(|c| json!({"name": c.name, "places": c.places.iter().map(|(a, f)| (hex(*a), f.iter().take(5).map(|f| hex(*f)).collect::<Vec<_>>())).collect::<BTreeMap<_, _>>()}))
        .collect();
    let other: Vec<Value> = checked.other.iter().map(|(e, o)| uses(*e, o)).collect();
    let sums: Vec<Value> = checked.sums.iter().map(|(e, (a, b))| json!({"entry": hex(*e), "original": a, "source": b})).collect();
    let mut different: Vec<Value> = Vec::new();
    let mut ran = BTreeMap::new();
    let mut not: Vec<Value> = Vec::new();
    let asked: Vec<u64> = p
        .functions
        .iter()
        .map(|f| u64::from_str_radix(f.trim().trim_start_matches("0x"), 16).map_err(|_| ToolError::invalid(format!("{f:?} isn't an address (0x…)"))))
        .collect::<Result<_, _>>()?;
    let mut each = serde_json::Map::new();
    if p.beside {
        let open: BTreeSet<u64> = graded.keys().filter(|e| if asked.is_empty() { !exact.contains(e) } else { asked.contains(e) }).copied().collect();
        for (e, (v, why)) in l.behaves(&open)? {
            if !asked.is_empty() {
                each.insert(format!("{e:#x}"), json!([said(v), why]));
            }
            *ran.entry(said(v)).or_insert(0usize) += 1;
            if v == Verdict::Unknown {
                not.push(
                    json!({"entry": format!("{e:#x}"), "why": if why.is_empty() { "the original gets nowhere on made-up numbers" } else { why.as_str() }}),
                );
            }
            if v == Verdict::Different {
                different.push(json!({"entry": format!("{e:#x}"), "why": why}));
            }
        }
    }
    let files = reads::files(&folder)?;
    let mut all = reads::Reads::default();
    files.values().for_each(|r| all += *r);
    let mut out = json!({
        "functions": graded.len(),
        "exact": exact.len(),
        // Each one's instructions that match, of how many.
        "scores": graded.iter().filter_map(|(e, g)| Some((format!("{e:#x}"), json!([g.as_ref().ok()?.matched, g.as_ref().ok()?.out_of])))).collect::<BTreeMap<_, _>>(),
        "not_compiling": graded.iter().filter_map(|(e, g)| Some(json!({"entry": format!("{e:#x}"), "why": g.as_ref().err()?}))).take(LISTED).collect::<Vec<_>>(),
        "mistakes_in_shared_declarations": l.now()?.mistakes.iter().take(LISTED).collect::<Vec<_>>(),
        "names_for_several_places": cut(&clashes),
        "other_things_used": cut(&other),
        "sums_in_another_order": cut(&sums),
        "beside_the_original": ran,
        "do_something_else": cut(&different),
        "could_not_be_run": cut(&not),
        "reads": all,
        "files": files,
    });
    if !each.is_empty() {
        out["each"] = Value::Object(each);
    }
    if let Some(at) = &p.joined {
        if !at.is_absolute() {
            return Err(ToolError::invalid("The program to write needs an absolute path."));
        }
        let (n, left) = l.joined(at)?;
        out["joined"] = json!({
            "program": at.display().to_string(),
            "functions": n,
            "still_the_original's": left.iter().map(|(e, why)| (hex(*e), why)).collect::<BTreeMap<_, _>>(),
        });
    }
    if let Some(at) = &p.link {
        out["linked"] = linked(&l, at, false)?;
    }
    if let Some(at) = &p.watch {
        out["watched"] = linked(&l, at, true)?;
    }
    if !p.seen.is_empty() {
        out["never_reached"] = unseen(&folder, &p.seen)?;
    }
    out["summary"] = json!(format!(
        "{} of {} functions are exact. Of the others, {} use other things, {} work a sum out in another order and {} do something else when run beside the original; {} names stand for more than one place.",
        exact.len(),
        graded.len(),
        other.len(),
        sums.len(),
        different.len(),
        clashes.len()
    ));
    let missing = ["linked", "watched"].iter().filter_map(|k| out[*k]["nothing_there"].as_u64()).max().unwrap_or(0);
    if missing > 0 {
        let s = format!(
            "{} The linked program uses {missing} places that nothing was written for: whatever calls them does nothing.",
            out["summary"].as_str().unwrap_or_default()
        );
        out["summary"] = json!(s);
    }
    Ok(ToolOutput::Value(out))
}

fn said(v: Verdict) -> &'static str {
    match v {
        Verdict::Unknown => "couldn't be run",
        Verdict::Same => "do the same",
        Verdict::Doubt => "may do something else",
        Verdict::Different => "do something else",
    }
}

fn cut(all: &[Value]) -> Value {
    json!({"count": all.len(), "first": all.iter().take(LISTED).collect::<Vec<_>>()})
}

fn uses(e: u32, o: &things::Other) -> Value {
    let hex = |a: &u32| format!("{a:#x}");
    let all = |n: &BTreeSet<u32>| n.iter().map(hex).collect::<Vec<_>>();
    json!({
        "entry": hex(&e),
        "named_wrong": o.wrong.iter().map(|(n, at, its)| json!({"name": n, "is": hex(at), "original_uses": hex(its)})).collect::<Vec<_>>(),
        // More than nothing: the original calls it that much oftener.
        "calls": o.calls.iter().map(|(a, n)| (hex(a), *n)).collect::<BTreeMap<_, _>>(),
        "variables_only_in_the_original": all(&o.data.0),
        "variables_only_in_the_source": all(&o.data.1),
        "numbers_only_in_the_original": all(&o.numbers.0),
        "numbers_only_in_the_source": all(&o.numbers.1),
    })
}

/// Where the list of a watched program's functions is kept: in the order its notes have them.
fn list_of(folder: &Path) -> PathBuf {
    folder.join("watched.json")
}

fn linked(l: &light::Light, at: &Path, watch: bool) -> Result<Value, ToolError> {
    if !at.is_absolute() {
        return Err(ToolError::invalid("The program to write needs an absolute path."));
    }
    let made = l.link(at, watch)?;
    if watch {
        super::write(&list_of(l.folder()), json!(made.watched).to_string().as_bytes())?;
    }
    Ok(json!({
        "program": at.display().to_string(),
        "written": made.done,
        "where_things_went": at.with_extension("places").display().to_string(),
        "left_out": made.kit.left.iter().map(|(e, why)| (format!("{e:#x}"), why)).collect::<BTreeMap<_, _>>(),
        "nothing_defines": made.kit.nothing,
        "nothing_there": made.kit.unnamed.len(),
        "nothing_names": made.kit.unnamed.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
        "linker": made.said.lines().take(40).collect::<Vec<_>>(),
    }))
}

/// The functions that ran in none of the runs `seen` are of.
fn unseen(folder: &Path, seen: &[PathBuf]) -> Result<Value, ToolError> {
    let list: Vec<u32> = std::fs::read(list_of(folder))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| ToolError::invalid("No watched program has been written yet: give watch first, run it, then give what it left."))?;
    let mut ran = vec![false; list.len()];
    for p in seen {
        let b = std::fs::read(p).map_err(|e| ToolError::io(p.display(), e))?;
        if b.len() != list.len() {
            return Err(ToolError::invalid(format!(
                "{} is of another watched program: it notes {} functions, and the last one has {}.",
                p.display(),
                b.len(),
                list.len()
            )));
        }
        ran.iter_mut().zip(b).for_each(|(r, b)| *r |= b != 0);
    }
    let not: Vec<String> = list.iter().zip(&ran).filter(|x| !x.1).map(|x| format!("{:#x}", x.0)).collect();
    Ok(json!({"count": not.len(), "of": list.len(), "functions": not}))
}

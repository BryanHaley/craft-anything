//! Choosing the tools an agent is offered, for models that take only some of them.
//!
//! A Deep build lists every tool (300 and more); some models take at most 128 (GitHub Copilot),
//! and a small local model reads each tool's description in every request. With `pick_tools` on,
//! a build offers at most `tool_limit` of them: the tools the build always keeps (the
//! [`ALWAYS_OFFERED`] ones, its kind's, the person's and its mode's kit), then the ones builders
//! have used most ([`BY_USE`]), within any `tool_budget_tokens`. The list is the same for every
//! message of the run, so a server that reuses what it read for a prompt that starts the same
//! (llama.cpp, vLLM) doesn't read the whole conversation again because the tools, which come
//! first, changed; and no request is spent choosing. The tools left out stay in reach through
//! search_tools and call_tool. It's handed over through a selection file our MCP server lists
//! ([`FileSink`]), or a set the API loop reads ([`SharedSink`]).

use craft_anything_engine::tool_selection::ToolSelection;
use craft_anything_engine::{Registry, Toolset};
use craft_anything_evidence::ToolError;
use craft_anything_platform::sync::Mutex;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

/// The limit when `pick_tools` is on and `tool_limit` isn't set: GitHub Copilot's models take 128.
pub const DEFAULT_TOOL_LIMIT: usize = 128;

/// The tools builders used, most first ([`by_use`]), from `tool_use_rank.txt`.
pub const BY_USE: &str = include_str!("tool_use_rank.txt");
/// Tools a builder is always offered when they exist: its brief names them, and an agent app asks
/// for approvals through one of them.
pub const ALWAYS_OFFERED: &[&str] = &[
    craft_anything_engine::tools::interaction_tools::APPROVE_TOOL,
    "core_person_ask",
    "rebuild_check",
    "build_file_write",
    "build_file_read",
    "build_command_run",
    // Several edits at once (instead of a patch script) and the record of what was ruled out.
    "build_files_edit",
    "build_hypothesis_note",
    // The code standards' lint rulesets, which the lint check requires after each build.
    "build_lint_run",
];

/// The tools a Deep build of a program reads the original with: its brief sends it to these, so a
/// limited offer never leaves them out ([`kit_for`]).
pub const DEEP_PROGRAM_KIT: &[&str] = &[
    "core_target_open",
    "native_function_pseudocode",
    "native_function_disassemble",
    "native_strings_find",
    "native_xrefs_list",
    "native_function_callers_list",
    "native_function_find",
    "native_bytes_show",
    "native_bytes_find",
    "native_name_set",
    // Struct layouts from the program's own debug information (DWARF or its PDB): the xv6 builder
    // spent hours parsing readelf output by hand.
    "native_types_list",
    "native_type_show",
    // Running the original with exact arguments: in the lz4 run quoting cost 25 minutes.
    "build_program_run",
];

/// What a High accuracy build of a program adds to its kit: the emulator its routine cases come
/// from (the lz4 run's Qwen wasn't offered it, so it rewrote XXH32 from memory to check a checksum
/// the original's own function would have given).
pub const HIGH_ACCURACY_KIT: &[&str] = &["native_function_emulate"];
/// What an instruction matching build of a program adds: the tools its brief's phases name, so a
/// local model that takes only some of them is never without one.
pub const MATCHING_KIT: &[&str] = &[
    "native_modules_inventory",
    "native_toolchain_identify",
    "engines_compilers_list",
    "native_compiler_probe",
    "native_flags_trial",
    "native_reasm_split",
    "native_reasm_library",
    "native_match_first_pass",
    "native_match_test",
    "native_match_share",
    "native_match_rename",
    "native_match_format",
    "native_match_group",
    "native_match_files",
    "native_match_document",
    "native_reasm_hybrid",
    "native_reasm_swap",
    "native_instructions_compare",
    "core_person_ask",
];
/// What an instruction matching build of a program is always offered, however small its tool
/// budget: the decompiler each function's C starts from, opening the module it decompiles, the
/// roadmap that gives the next function to match, the hybrid build that scores it and the naming
/// tool (FDNY's builder had to search for those two), and the ones that look in the compiler, which
/// a builder that doesn't see them doesn't think to look for.
pub const MATCHING_REQUIRED: &[&str] = &[
    "core_target_open",
    "native_function_pseudocode",
    "native_match_next",
    "native_reasm_hybrid",
    "native_name_set",
    "native_match_shuffle",
    "native_match_note",
    "native_compiler_compare",
    "native_compiler_explore",
    "native_compiler_watch",
];
/// What a High accuracy build of a .NET program adds too: its methods called by reflection.
pub const DOTNET_ACCURACY_KIT: &[&str] = &["managed_method_run"];

/// What a build always keeps when its tools are limited, besides [`ALWAYS_OFFERED`]: the reading
/// kit for a Deep build of a program (not a website, which has its own tools for that), with
/// High accuracy mode's own tools when it's on (`accurate`), the .NET ones for a .NET program.
pub fn kit_for(deep: bool, program: bool, accurate: bool, dotnet: bool) -> Vec<String> {
    if !(deep && program) {
        return Vec::new();
    }
    let mut kit: Vec<String> = DEEP_PROGRAM_KIT.iter().map(|s| s.to_string()).collect();
    if accurate {
        kit.extend(HIGH_ACCURACY_KIT.iter().map(|s| s.to_string()));
        if dotnet {
            kit.extend(DOTNET_ACCURACY_KIT.iter().map(|s| s.to_string()));
        }
    }
    kit
}

/// Whether the program at `path` is a .NET assembly (its PE header says so); unreadable or very
/// large files aren't.
pub fn is_dotnet(path: &std::path::Path) -> bool {
    let small = std::fs::metadata(path).is_ok_and(|m| m.len() <= 256 * 1024 * 1024);
    small && std::fs::read(path).is_ok_and(|b| craft_anything_formats::dotnet::pe::parse_pe(&b).is_ok())
}

/// One tool that could be offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolBrief {
    pub id: String,
    pub summary: String,
    /// About how many tokens offering it takes: its name, description and input schema, as
    /// characters / 4 (as [`crate::context`] estimates).
    pub tokens: usize,
}

impl ToolBrief {
    /// A tool whose offer is its id, `description` and `schema`.
    pub fn new(id: &str, summary: &str, description: &str, schema: &Value) -> Self {
        let chars = id.len().saturating_add(description.len()).saturating_add(schema.to_string().len());
        ToolBrief { id: id.to_string(), summary: summary.to_string(), tokens: chars / 4 }
    }
}

/// The tools the agent could be offered: those in `toolsets` (every toolset when `None`) that the
/// run's mode allows, in the registry's order, each sized by its real input schema.
pub fn catalog(registry: &Registry, clean_room: bool, toolsets: Option<&BTreeSet<Toolset>>) -> Vec<ToolBrief> {
    registry
        .all()
        .iter()
        .filter(|s| toolsets.is_none_or(|t| t.contains(&s.toolset)))
        .filter(|s| !clean_room || craft_anything_engine::clean_room::allows(s.id))
        .map(|s| ToolBrief::new(s.id, s.summary, s.summary, &registry.input_schema(s)))
        .collect()
}

/// The limit a backend's options ask for, when they turn `pick_tools` on.
pub fn limit_for(options: &crate::config::BackendOptions) -> Option<usize> {
    if options.pick_tools != Some(true) {
        return None;
    }
    Some(set_limit(options).unwrap_or(DEFAULT_TOOL_LIMIT))
}

fn set_limit(options: &crate::config::BackendOptions) -> Option<usize> {
    options.tool_limit.filter(|n| *n > 0).and_then(|n| usize::try_from(n).ok())
}

/// Whether a backend is offered only some tools, and what the feed should say about it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PickPlan {
    /// The most tools offered for each step; `None` offers them all.
    pub limit: Option<usize>,
    /// Said once in the feed: why only some tools are offered, or that a model which takes them
    /// all is offered only some because `pick_tools` is on.
    pub note: Option<String>,
    /// The most tokens the offered tools may take (`tool_budget_tokens`), when set.
    pub budget: Option<usize>,
}

/// Decide the limit for `entry` when there are `catalog_len` tools. `pick_tools` set by the person
/// wins; unset, a model the table ([`crate::model_caps`]) says takes at most N tools is offered N
/// when there are more, and every other model is offered them all. A model that takes every tool
/// but has `pick_tools` on is still limited (the person asked), and the feed says what it costs.
pub fn plan_for(entry: &crate::BackendEntry, catalog_len: usize) -> PickPlan {
    let name = &entry.config.name;
    let caps = crate::model_caps::caps(entry.config.kind, &entry.config.model);
    match entry.options.pick_tools {
        Some(false) => PickPlan::default(),
        Some(true) => {
            let limit = set_limit(&entry.options).or(caps.and_then(|c| c.max_tools)).unwrap_or(DEFAULT_TOOL_LIMIT);
            let note = (caps.is_some_and(|c| c.all_tools) && catalog_len > limit).then(|| {
                format!(
                    "{name} can take every tool, but pick_tools is on for it, so it's offered the {} most used of {catalog_len}. Turn pick_tools off for {name} to offer them all.",
                    pick_size(limit)
                )
            });
            let budget = entry.options.tool_budget_tokens.filter(|n| *n > 0).and_then(|n| usize::try_from(n).ok());
            PickPlan { limit: Some(limit), note, budget }
        }
        None => match caps.and_then(|c| c.max_tools) {
            Some(max) if catalog_len > max => PickPlan {
                limit: Some(max),
                note: Some(format!(
                    "{name} takes at most {max} tools and there are {catalog_len}, so it's offered the {max} most used. Set pick_tools = false for {name} to offer them as they are."
                )),
                budget: None,
            },
            _ => PickPlan::default(),
        },
    }
}

/// How many tools an offer names under `limit`: the rest of the limit holds search_tools and
/// call_tool, offered beside it so the agent can reach the tools left out
/// ([`craft_anything_engine::tool_selection`]).
pub fn pick_size(limit: usize) -> usize {
    limit.saturating_sub(craft_anything_engine::tool_selection::RESERVED_SLOTS).max(1)
}

/// Where the offer goes: what the agent reads its tools from.
pub trait SelectionSink: Send + Sync {
    fn apply(&self, tools: &[String]) -> Result<(), ToolError>;
}

/// The selection file our MCP server lists from (`mcp --tool-selection <file>`).
pub struct FileSink(pub PathBuf);

impl SelectionSink for FileSink {
    fn apply(&self, tools: &[String]) -> Result<(), ToolError> {
        ToolSelection::new(tools.to_vec()).save(&self.0)
    }
}

/// The set the API loop offers its model (`LoopConfig::picked_tools`); `None` until it's set.
pub type SharedSelection = Arc<Mutex<Option<BTreeSet<String>>>>;

/// Tools a build requires in every offer (its kind's [`crate::rebuild::kinds::TargetKind::builder_tools`]),
/// shared with the agent loop so a server's tool limit keeps them too ([`trim_to`]).
pub type RequiredTools = Arc<Mutex<Vec<String>>>;

/// A [`SharedSelection`] as a sink.
pub struct SharedSink(pub SharedSelection);

impl SelectionSink for SharedSink {
    fn apply(&self, tools: &[String]) -> Result<(), ToolError> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(tools.iter().cloned().collect());
        Ok(())
    }
}

/// Words too common to tell tools apart.
const COMMON: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "what", "when", "your", "you", "are", "was", "but", "not", "all", "can", "its", "has", "have",
    "use", "make", "like", "one", "out", "get", "any", "how", "now", "then", "them", "they", "will", "please", "should",
];

fn words(text: &str) -> HashSet<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| w.chars().count() >= 3).map(str::to_lowercase).filter(|w| !COMMON.contains(&w.as_str())).collect()
}

/// The tools ranked by how many words of `text` they share (an id's words count three times its
/// summary's), ties in catalogue order.
pub fn rank_by_words(text: &str, catalog: &[ToolBrief]) -> Vec<String> {
    let wanted = words(text);
    let mut scored: Vec<(usize, usize, &str)> = catalog
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let in_id = words(&t.id.replace('_', " ")).intersection(&wanted).count();
            let in_summary = words(&t.summary).intersection(&wanted).count();
            (in_id.saturating_mul(3).saturating_add(in_summary), i, t.id.as_str())
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, id)| id.to_string()).collect()
}

/// The groups' ids in order (earlier groups first), keeping only ids in the catalogue, once each,
/// at most `limit`.
pub fn assemble(groups: &[&[String]], catalog: &[ToolBrief], limit: usize) -> Vec<String> {
    let known: HashSet<&str> = catalog.iter().map(|t| t.id.as_str()).collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for id in groups.iter().flat_map(|g| g.iter()) {
        if out.len() >= limit {
            break;
        }
        if known.contains(id.as_str()) && seen.insert(id.as_str()) {
            out.push(id.clone());
        }
    }
    out
}

/// `ids` in order while their tokens fit in `budget`: the always-offered and `required` tools are
/// counted but always kept; any other that would go over is left out, and smaller ones after it
/// still fit.
pub fn within_budget(ids: Vec<String>, catalog: &[ToolBrief], budget: usize, required: &[String]) -> Vec<String> {
    let size = |id: &str| catalog.iter().find(|t| t.id == id).map(|t| t.tokens).unwrap_or(0);
    let mut used = 0usize;
    ids.into_iter()
        .filter(|id| {
            let t = size(id);
            if ALWAYS_OFFERED.contains(&id.as_str()) || required.contains(id) || used.saturating_add(t) <= budget {
                used = used.saturating_add(t);
                true
            } else {
                false
            }
        })
        .collect()
}

/// The ids in [`BY_USE`], most used first.
pub fn by_use() -> Vec<String> {
    BY_USE.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect()
}

/// The tools a build whose tools are limited is offered for its whole run: the always-offered
/// ones, its kind's `required` ones, its `kit`, then the most used ([`by_use`]), then the rest of
/// the catalogue in order, at most `limit` and within `budget` tokens when set.
pub fn offer(catalog: &[ToolBrief], limit: usize, required: &[String], kit: &[String], budget: Option<usize>) -> Vec<String> {
    let always: Vec<String> = ALWAYS_OFFERED.iter().map(|s| s.to_string()).collect();
    let rest: Vec<String> = catalog.iter().map(|t| t.id.clone()).collect();
    let ids = assemble(&[&always, required, kit, &by_use(), &rest], catalog, limit);
    match budget {
        Some(budget) => within_budget(ids, catalog, budget, required),
        None => ids,
    }
}

/// At most `limit` of `tools`: the always-offered ones first, then the build's `required` ones,
/// then those sharing the most words with `text`, in their original order. For a server that
/// refused a request with more (it said how many it takes) when they aren't limited already.
pub fn trim_to(tools: Vec<crate::model::ToolDef>, text: &str, limit: usize, required: &[String]) -> Vec<crate::model::ToolDef> {
    if tools.len() <= limit {
        return tools;
    }
    let catalog: Vec<ToolBrief> = tools.iter().map(|t| ToolBrief::new(&t.name, &t.description, &t.description, &t.schema)).collect();
    let always: Vec<String> = ALWAYS_OFFERED.iter().map(|s| s.to_string()).collect();
    let keep: HashSet<String> = assemble(&[&always, required, &rank_by_words(text, &catalog)], &catalog, limit).into_iter().collect();
    tools.into_iter().filter(|t| keep.contains(&t.name)).collect()
}

#[cfg(test)]
#[path = "tool_pick_tests.rs"]
mod tests;

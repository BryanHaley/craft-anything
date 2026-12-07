//! Which compiler and linker built a program, and which versions, from the tells it carries (the
//! catalogue is `craft_anything_formats::toolchain`), with each tell as evidence and an honest
//! confidence; saved, it is instruction matching's `app/accuracy/toolchain.json`.

use super::build_tools::{workspace, write_checked};
use super::native_common::spec;
use super::native_formats::{builder, input};
use crate::accuracy::{self, NamedTool, ToolchainRecord, ToolchainTell};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, Limitation, ToolError};
use craft_anything_formats::{binary, debuginfo, toolchain};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

/// The tool's id.
pub const TOOLCHAIN_TOOL: &str = "native_toolchain_identify";
/// The largest program read.
const MAX_FILE: u64 = 512 << 20;
/// The most DWARF compile units whose producer is read.
const MAX_UNITS: usize = 4_096;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        TOOLCHAIN_TOOL,
        "Which compiler built it",
        "Name the compiler and linker that built a program, with their versions, from the tells it carries: a PE's Rich header (each tool's product id and build) and linker version, an ELF's .comment, DWARF's producer, CodeWarrior's object comment, GCC/clang/rustc ident strings, runtime library strings, sections only one compiler writes and how functions start. Each tell is listed as found, with what it points to; confidence is high when a structure names the exact build, medium when the family is sure and the version comes from a weaker tell, low for a habit or a borrowed string. Other compilers the tells point to (a library built with another) are listed apart. Nothing named is unknown, with the reason: a stripped program often carries no tell. save writes the answer to app/accuracy/toolchain.json while a build is running (instruction matching's record). Uses the active target unless path is given. Nothing is executed.",
        "Find out which compiler, and which version, built a program.",
        Toolset::Native,
        Effects::EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        Requires::Nothing,
        schema_of::<Params>,
        native_toolchain_identify,
    )]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// A program or object file (absolute path); the active target when left out.
    #[serde(default)]
    pub path: Option<String>,
    /// Also write the answer to app/accuracy/toolchain.json (while a build is running).
    #[serde(default)]
    pub save: bool,
}

fn named(n: &toolchain::Named) -> NamedTool {
    NamedTool {
        family: n.family.clone(),
        name: n.name.clone(),
        version: n.version.clone(),
        product: n.product.clone(),
        confidence: n.confidence.to_string(),
        because: n.because.clone(),
    }
}

/// The record `toolchain.json` holds, from what [`toolchain::identify`] found.
pub fn record(file: &str, sha256: &str, t: &toolchain::Toolchain) -> ToolchainRecord {
    ToolchainRecord {
        version: accuracy::ACCURACY_VERSION,
        original: file.to_string(),
        sha256: sha256.to_string(),
        compiler: t.compiler.as_ref().map(named),
        linker: t.linker.as_ref().map(named),
        tells: t
            .tells
            .iter()
            .map(|x| ToolchainTell { kind: x.kind.to_string(), found: x.found.clone(), points_to: x.points_to.clone(), strength: x.strength.to_string() })
            .collect(),
        others: t.others.iter().map(named).collect(),
        unknown_because: t.unknown_because.clone(),
    }
}

fn shown(n: &toolchain::Named) -> String {
    let mut s = n.name.clone();
    if let Some(v) = &n.version {
        s.push(' ');
        s.push_str(v);
    }
    if let Some(p) = &n.product {
        s.push_str(&format!(" ({p})"));
    }
    s
}

fn native_toolchain_identify(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params.clone())?;
    let (data, subject) = input(ctx, &p.path, MAX_FILE)?;
    let bin = binary::parse_binary(&data).map_err(|e| ToolError::unsupported(format!("Not a program or object file this reader knows: {e}")))?;
    let producers = if debuginfo::has_dwarf(&data) { debuginfo::dwarf_producers(&data, MAX_UNITS) } else { Vec::new() };
    let found = toolchain::identify(&bin, &data, &producers).map_err(ToolError::internal)?;
    let file = p
        .path
        .as_deref()
        .and_then(|x| std::path::Path::new(x).file_name())
        .map_or_else(|| subject.name.clone().unwrap_or_default(), |n| n.to_string_lossy().into_owned());
    let rec = record(&file, subject.sha256.as_deref().unwrap_or_default(), &found);

    let summary = match (&found.compiler, &found.linker) {
        (Some(c), Some(l)) => format!("Compiled with {} ({} confidence), linked with {}.", shown(c), c.confidence, shown(l)),
        (Some(c), None) => format!("Compiled with {} ({} confidence).", shown(c), c.confidence),
        (None, Some(l)) => format!("Linked with {}; the compiler is unknown: {}.", shown(l), found.unknown_because.as_deref().unwrap_or("no tell names it")),
        (None, None) => format!("Unknown: {}.", found.unknown_because.as_deref().unwrap_or("no tell names a compiler")),
    };
    let mut result = serde_json::to_value(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    let mut limits = vec![Limitation::new(
        "tells_can_be_borrowed",
        "A tell says what wrote that part of the file: a library built with another compiler, a string copied in, or a header edited afterwards points elsewhere. Every tell is listed so the answer can be checked.",
    )];
    if found.compiler.is_none() {
        limits.push(Limitation::new("unknown", found.unknown_because.clone().unwrap_or_default()));
    }
    if p.save {
        let ws = workspace(ctx)?;
        let path = ws.app_dir().join(accuracy::DIR).join(accuracy::TOOLCHAIN);
        let text = serde_json::to_string_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
        write_checked(ctx, &path, &text)?;
        if let Value::Object(m) = &mut result {
            m.insert("saved".into(), json!(format!("app/{}/{}", accuracy::DIR, accuracy::TOOLCHAIN)));
        }
    }
    let confidence = match found.compiler.as_ref().map(|c| c.confidence) {
        Some("high") => Confidence::Observed,
        _ => Confidence::Inferred,
    };
    let ev = builder(ctx, TOOLCHAIN_TOOL, subject, params)
        .result(result)
        .summary(summary)
        .confidence(confidence)
        .limitations(limits)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the tool saves is what `accuracy::read` takes back: every field of the answer kept.
    #[test]
    fn a_saved_answer_reads_back_whole() {
        let n = toolchain::Named {
            family: "msvc".into(),
            name: "Microsoft Visual C++".into(),
            version: Some("19.38.33134".into()),
            product: Some("Visual Studio 2022 17.8".into()),
            confidence: "high",
            because: vec![0],
        };
        let t = toolchain::Toolchain {
            compiler: Some(n.clone()),
            linker: Some(n.clone()),
            tells: vec![toolchain::Tell { kind: "rich_header", found: "Rich header".into(), points_to: "msvc".into(), strength: "strong" }],
            others: vec![n],
            unknown_because: None,
        };
        let rec = record("tiny.exe", "ab", &t);
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(accuracy::TOOLCHAIN);
        std::fs::write(&p, serde_json::to_string_pretty(&rec).unwrap()).unwrap();
        let back: ToolchainRecord = accuracy::read(&p).unwrap();
        assert_eq!(back, rec);
        assert_eq!(back.compiler.unwrap().product.as_deref(), Some("Visual Studio 2022 17.8"));
    }
}

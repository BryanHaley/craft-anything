//! Projects of programs whose compiler is known by a description
//! ([`craft_anything_decompile::maker::Maker`]): any processor and format the decompiler reads. Such
//! a project has the original, its functions and what its compiler's libraries brought, like a
//! split's, without a split's assembly.

use super::hybrid::{Compiler, Record};
use super::{Assembler, MANIFEST, MANIFEST_VERSION, Manifest, ManifestFunction};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_decompile::bench::Bench;
use craft_anything_decompile::brought::{self, Brought};
use craft_anything_decompile::maker::Maker;
use craft_anything_decompile::{any, linked};
use craft_anything_evidence::{ToolError, sha256_hex};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const START_TOOL: &str = "native_match_start";

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: START_TOOL,
        title: "Start a matching project from a compiler's description",
        summary: "In instruction matching, for a program that isn't 32-bit Visual C++'s: start a project from the program and a JSON description of the compiler that made it (how to run its C, C++ and linker, its processor and its usual flags). Reads the program, whatever its processor and format the decompiler knows, finds its functions and which of them the compiler's own libraries brought, and writes original.bin, compiler.json, library.json and reasm.json in the folder. Then native_match_first_pass writes source for every function, and native_match_check says how it compares.",
        beginner: "Gets a program ready to be rebuilt as source with the compiler that made it.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<StartParams>,
        run: native_match_start,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartParams {
    /// Absolute path of a folder for the project: a new one, or one with no project in it.
    pub folder: String,
    /// Absolute path of the program.
    pub program: PathBuf,
    /// Absolute path of the compiler's description.
    pub compiler: PathBuf,
    /// The flags the program was made with; the description's usual ones when left out.
    #[serde(default)]
    pub flags: Option<Vec<String>>,
}

fn native_match_start(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StartParams = parse_params(params)?;
    let folder = super::tidy::folder_of(&p.folder)?;
    if folder.join(MANIFEST).is_file() {
        return Err(ToolError::invalid(format!("{} has a project in it already.", folder.display())));
    }
    let bytes = std::fs::read(&p.program).map_err(|e| ToolError::io(p.program.display(), e))?;
    let name = p.program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    ctx.report(None, format!("Looking for {name}'s functions"));
    let b = super::light::deep(|| start(&folder, &name, &bytes, &p.compiler, p.flags.clone()))?;
    let (own, theirs) = (b.any.program.functions.len(), b.library.iter().map(|l| l.functions.len()).sum::<usize>());
    Ok(ToolOutput::Value(json!({
        "summary": format!("{name} has {own} functions of its own; {theirs} are from {}'s libraries.", b.maker.id),
        "folder": folder.display().to_string(),
        "processor": b.any.laid.processor,
        "compiler": b.maker.id,
        "flags": b.flags,
        "functions": own,
        "library_functions": theirs,
    })))
}

/// The compiler's description and the flags the program was made with.
pub(super) const COMPILER: &str = "compiler.json";
const LIBRARY: &str = "library.json";
const WORK: &str = "compiling";

pub(super) fn is(folder: &Path) -> bool {
    folder.join(COMPILER).is_file()
}

fn read(folder: &Path, name: &str) -> Result<Value, String> {
    let at = folder.join(name);
    let b = std::fs::read(&at).map_err(|e| format!("{}: {e}", at.display()))?;
    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", at.display()))
}

fn put(folder: &Path, name: &str, v: &Value) -> Result<(), ToolError> {
    super::write(&folder.join(name), &serde_json::to_vec_pretty(v).map_err(|e| ToolError::invalid(e.to_string()))?)
}

/// The description, and the flags.
fn compiler(folder: &Path) -> Result<(Maker, Vec<String>), String> {
    let v = read(folder, COMPILER)?;
    let maker = serde_json::from_value(v["compiler"].clone()).map_err(|e| format!("{COMPILER}: {e}"))?;
    let flags = serde_json::from_value(v["flags"].clone()).map_err(|e| format!("{COMPILER}: {e}"))?;
    Ok((maker, flags))
}

pub(super) fn open(folder: &Path) -> Result<Bench, String> {
    let (maker, flags) = compiler(folder)?;
    let library: Vec<Brought> = serde_json::from_value(read(folder, LIBRARY)?["pieces"].clone()).map_err(|e| format!("{LIBRARY}: {e}"))?;
    let bytes = std::fs::read(folder.join("original.bin")).map_err(|e| format!("original.bin: {e}"))?;
    Bench::open(&bytes, maker, flags, library, folder.join(WORK))
}

/// Start a project for the program in `bytes` at `folder`: what its functions are, and which its
/// compiler's libraries brought.
pub(super) fn start(folder: &Path, program: &str, bytes: &[u8], description: &Path, flags: Option<Vec<String>>) -> Result<Bench, ToolError> {
    let v: Value = std::fs::read(description)
        .map_err(|e| ToolError::io(description.display(), e))
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| ToolError::invalid(format!("{} isn't a compiler's description: {e}", description.display()))))?;
    let maker: Maker = serde_json::from_value(v.clone()).map_err(|e| ToolError::invalid(format!("{}: {e}", description.display())))?;
    let flags = flags.unwrap_or_else(|| maker.common_flags.clone());
    let laid = linked::read(bytes, true).map_err(ToolError::invalid)?.laid;
    let library = brought::find(&laid, &brought::archives(Path::new(&maker.root)));
    std::fs::create_dir_all(folder).map_err(|e| ToolError::io(folder.display(), e))?;
    let bench = Bench::open(bytes, maker.clone(), flags.clone(), library, folder.join(WORK)).map_err(ToolError::invalid)?;
    super::write(&folder.join("original.bin"), bytes)?;
    put(folder, COMPILER, &json!({"compiler": v, "flags": flags}))?;
    let theirs: Vec<Value> = bench
        .library
        .iter()
        .flat_map(|b| b.functions.iter().map(move |f| json!({"entry": f.at, "library_name": f.name, "member": b.member, "archive": b.archive})))
        .collect();
    put(folder, LIBRARY, &json!({"functions": theirs, "pieces": bench.library}))?;
    let l = &bench.any.laid;
    let place = |a: u32| l.image.section(a).map_or(0, |s| u64::from(a - s.va + s.offset));
    let function = |at: u32, end: u32| ManifestFunction {
        name: format!("sub_{at:x}"),
        entry: u64::from(at),
        file_offset: place(at),
        end: u64::from(end),
        file: String::new(),
        insns: 0,
        as_bytes: 0,
        data_bytes: 0,
        runs_into: None,
    };
    let mut functions: Vec<ManifestFunction> = bench.any.program.functions.values().map(|f| function(f.entry, f.end)).collect();
    functions.extend(bench.library.iter().flat_map(|b| &b.functions).map(|f| function(f.at, f.at + f.size)));
    functions.sort_by_key(|f| f.entry);
    functions.dedup_by_key(|f| f.entry);
    let none = || Assembler { kind: String::new(), program: String::new(), runs_in: "host".into(), args: Vec::new() };
    let m = Manifest {
        version: MANIFEST_VERSION,
        program: program.to_string(),
        original_sha256: sha256_hex(bytes),
        processor: any::mode(l).to_string(),
        file_len: bytes.len() as u64,
        assembler: none(),
        linker: String::new(),
        objcopy: String::new(),
        sections: Vec::new(),
        units: Vec::new(),
        moved_units: Vec::new(),
        skeleton: None,
        hybrid_units: Vec::new(),
        hybrid_objects: Vec::new(),
        functions,
        as_bytes: Vec::new(),
        moved_layout: 0,
        runs_on_read: true,
    };
    put(folder, MANIFEST, &serde_json::to_value(&m).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    Ok(bench)
}

/// A record with nothing built yet.
pub(super) fn record(folder: &Path) -> Result<Record, ToolError> {
    let (maker, flags) = compiler(folder).map_err(ToolError::invalid)?;
    let program = maker.cpp.as_ref().or(maker.c.as_ref()).and_then(|c| c.first()).map(|p| p.replace("{root}", &maker.root)).unwrap_or_default();
    let compiler = Compiler { family: maker.family, program, runs_in: "host".into(), version: Some(maker.version).filter(|v| !v.is_empty()) };
    Ok(Record { flags, flags_from: COMPILER.into(), ..Record::new(compiler) })
}

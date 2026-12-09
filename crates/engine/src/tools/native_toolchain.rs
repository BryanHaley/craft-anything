//! Which compiler and linker built a program, and which versions, from the tells it carries (the
//! catalogue is `craft_anything_formats::toolchain`), with each tell as evidence and an honest
//! confidence; saved, it is instruction matching's `app/accuracy/toolchain.json`.

use super::build_tools::{workspace, write_checked};
use super::native_common::spec;
use super::native_common::{CtxControl, disasm_err};
use super::native_formats::{builder, input};
use super::program_facts_tools::RawLoad;
use super::program_facts_tools::matching_pdb;
use crate::accuracy::{self, FlagFinding, FlagsRecord, NamedTool, ToolchainRecord, ToolchainTell};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::flag_shape;
use craft_anything_disasm::{Image, Limits, Mode, Program};
use craft_anything_evidence::{Confidence, Coverage, Limitation, ToolError};
use craft_anything_formats::{binary, debuginfo, toolchain};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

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
        "Name the compiler and linker that built a program, with their versions, from the tells it carries: a PE's Rich header (each tool's product id and build) and linker version, an ELF's .comment, DWARF's producer, CodeWarrior's object comment, GCC/clang/rustc ident strings, runtime library strings, sections only one compiler writes and how functions start. Each tell is listed as found, with what it points to; confidence is high when a structure names the exact build, medium when the family is sure and the version comes from a weaker tell, low for a habit or a borrowed string. Other compilers the tells point to (a library built with another) are listed apart. Nothing named is unknown, with the reason: a stripped program often carries no tell; stated then records the compiler the person knows built it (a decompilation project's build says so), as their word, with confidence stated, so a probe can be checked against it. A file that names its compiler keeps its own answer. save writes the answer to app/accuracy/toolchain.json while a build is running (instruction matching's record). Uses the active target unless path is given. Nothing is executed.",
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
    /// Read the file as raw code for this processor at this address (a cartridge or console
    /// image with no container the readers know).
    #[serde(default)]
    pub raw: Option<RawLoad>,
    /// The original's compiler as the person knows it, for a file that names none (a ROM).
    #[serde(default)]
    pub stated: Option<Stated>,
}

/// A compiler the person says built the original.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Stated {
    /// The catalogue's family: `msvc`, `gcc`, `clang`, `agbcc`, `codewarrior`, `ido`, …
    pub family: String,
    /// The version as the compiler writes it (`2.9-arm-000512`), when known.
    #[serde(default)]
    pub version: Option<String>,
    /// Where the person knows it from (a project's Makefile, its README).
    pub because: String,
}

/// Records a stated compiler where the file named none; with one named, says why it was kept.
fn apply_stated(rec: &mut ToolchainRecord, s: &Stated) -> Option<String> {
    if let Some(c) = &rec.compiler {
        return Some(format!(
            "The file names {} {}, so its own answer is kept over the one stated.",
            c.name,
            c.version.as_deref().unwrap_or("(version not named)")
        ));
    }
    let family = s.family.trim().to_ascii_lowercase();
    rec.tells.push(ToolchainTell {
        kind: "stated".into(),
        found: format!("the person says {} {}: {}", family, s.version.as_deref().unwrap_or("(version not said)"), s.because),
        points_to: family.clone(),
        strength: "strong".into(),
    });
    rec.compiler = Some(NamedTool {
        family: family.clone(),
        name: family,
        version: s.version.clone().filter(|v| !v.trim().is_empty()),
        product: None,
        confidence: "stated".into(),
        because: vec![rec.tells.len() - 1],
    });
    rec.unknown_because = None;
    None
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
pub fn record(file: &str, sha256: &str, t: &toolchain::Toolchain, flags: Option<&toolchain::flags::Flags>) -> ToolchainRecord {
    ToolchainRecord {
        version: accuracy::TOOLCHAIN_VERSION,
        original: file.to_string(),
        sha256: sha256.to_string(),
        processor: None,
        compiler: t.compiler.as_ref().map(named),
        linker: t.linker.as_ref().map(named),
        tells: t
            .tells
            .iter()
            .map(|x| ToolchainTell { kind: x.kind.to_string(), found: x.found.clone(), points_to: x.points_to.clone(), strength: x.strength.to_string() })
            .collect(),
        others: t.others.iter().map(named).collect(),
        unknown_because: t.unknown_because.clone(),
        flags: flags.map(flags_record),
        trial: None,
        setup: None,
    }
}

/// The processor's name as records keep it; none for one the reader doesn't know.
pub fn processor_of(arch: craft_anything_formats::binary::Arch) -> Option<String> {
    (arch != craft_anything_formats::binary::Arch::Other).then(|| arch.name().to_string())
}

/// A new answer for the same original keeps what later steps recorded (the flags trial, the
/// compiler set up); an answer for another original starts afresh.
pub fn keep_later_steps(mut new: ToolchainRecord, old: Option<ToolchainRecord>) -> ToolchainRecord {
    if let Some(old) = old.filter(|o| o.sha256 == new.sha256 && !new.sha256.is_empty()) {
        new.trial = new.trial.or(old.trial);
        new.setup = new.setup.or(old.setup);
    }
    new
}

fn flags_record(f: &toolchain::flags::Flags) -> FlagsRecord {
    FlagsRecord {
        findings: f
            .findings
            .iter()
            .map(|x| FlagFinding {
                aspect: x.aspect.clone(),
                answer: x.answer.clone(),
                flag: x.flag.clone(),
                confidence: x.confidence.clone(),
                evidence: x.evidence.clone(),
            })
            .collect(),
        suggested: f.suggested.clone(),
        shape: f.shape.as_ref().and_then(|s| serde_json::to_value(s).ok()),
    }
}

/// An address written `0x80000400` or in decimal.
pub(super) fn address(text: &str) -> Option<u64> {
    let t = text.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    }
}

/// The program as the decoder sees it: parsed, or raw code for a processor at an address.
pub(super) fn image_of(data: &std::sync::Arc<[u8]>, raw: Option<&RawLoad>) -> Result<Image, ToolError> {
    match raw {
        Some(r) => {
            let mode =
                Mode::named(&r.processor).ok_or_else(|| ToolError::invalid(format!("{:?} isn't a processor the built-in decoder knows", r.processor)))?;
            let base = address(&r.base).ok_or_else(|| ToolError::invalid(format!("{:?} isn't an address", r.base)))?;
            Ok(Image::raw_as(data.clone(), mode, base))
        }
        None => {
            let bin = binary::parse_binary(data).map_err(|e| ToolError::unsupported(format!("Not a program or object file this reader knows: {e}")))?;
            Ok(Image::from_binary(data.clone(), bin))
        }
    }
}

/// The code's shape, when it can be decoded; else why not. A PE's own PDB, when it is beside
/// `program` and matches, says which functions the program's own objects hold (a module whose
/// object is an `.obj`, not a library's `.lib`): only those are measured, so a statically linked
/// runtime doesn't hide how the program's own code was built. Also any note about the PDB.
pub(super) fn shape_of(ctx: &Ctx<'_>, img: &Image, data: &[u8], program: Option<&Path>) -> Result<(toolchain::flags::CodeShape, Option<Limitation>), String> {
    if img.mode.is_none() {
        return Err(format!("the built-in decoder doesn't read {} code", img.bin.arch.name()));
    }
    let prog = Program::analyze(img, &Limits::default(), &CtxControl::of(ctx)).map_err(|e| disasm_err(e).message)?;
    let cookie = toolchain::flags::security_cookie(&img.bin, data);
    let (left_out, note) = match program.map(|p| matching_pdb(img, p, MAX_FILE, "original")) {
        Some(Ok(Some((functions, _)))) => {
            let own = own_functions(img.bin.image_base, &functions);
            let others = if own.is_empty() { BTreeSet::new() } else { prog.functions.keys().map(|a| a & !1).filter(|a| !own.contains(a)).collect() };
            (others, None)
        }
        Some(Err(l)) => (BTreeSet::new(), Some(l)),
        _ => (BTreeSet::new(), None),
    };
    Ok((flag_shape::measure(img, &prog, cookie, &left_out), note))
}

/// The addresses of the PDB's functions the program's own objects hold: a module named by its
/// object, not a library's (`….lib`), and not a public symbol alone.
pub fn own_functions(base: u64, functions: &[debuginfo::PdbFunction]) -> BTreeSet<u64> {
    functions
        .iter()
        .filter(|f| !f.object.is_empty() && !f.object.to_ascii_lowercase().ends_with(".lib"))
        .map(|f| base.saturating_add(u64::from(f.rva)))
        .collect()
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
    let img = image_of(&data, p.raw.as_ref())?;
    let bin = &img.bin;
    let producers = if p.raw.is_none() && debuginfo::has_dwarf(&data) { debuginfo::dwarf_producers(&data, MAX_UNITS) } else { Vec::new() };
    let found = toolchain::identify(bin, &data, &producers).map_err(ToolError::internal)?;
    ctx.report(None, "Measuring the code's shape for its flags".to_string());
    let shape = shape_of(ctx, &img, &data, p.path.as_deref().map(Path::new));
    ctx.cancel.check()?;
    // The flags are judged for the compiler named, else the one the person states.
    let stated_family = p.stated.as_ref().map(|s| s.family.trim().to_ascii_lowercase());
    let family = found.compiler.as_ref().map(|c| c.family.as_str()).or(stated_family.as_deref());
    let flags = toolchain::flags::judge(bin, &data, &producers, family, shape.as_ref().ok().map(|s| &s.0)).map_err(ToolError::internal)?;
    let file = p
        .path
        .as_deref()
        .and_then(|x| std::path::Path::new(x).file_name())
        .map_or_else(|| subject.name.clone().unwrap_or_default(), |n| n.to_string_lossy().into_owned());
    let mut rec = record(&file, subject.sha256.as_deref().unwrap_or_default(), &found, Some(&flags));
    rec.processor = processor_of(bin.arch);
    let kept_own = p.stated.as_ref().and_then(|s| apply_stated(&mut rec, s));

    let said = |a: &str| flags.finding(a).map(|f| format!("{} ({})", f.answer, f.confidence));
    let flag_words: Vec<String> = [("optimisation", "optimisation"), ("frame_pointer", "frame pointer"), ("stack_protector", "stack protector")]
        .iter()
        .filter_map(|(a, w)| said(a).map(|s| format!("{w} {s}")))
        .collect();
    let summary = match (&found.compiler, &found.linker) {
        (Some(c), Some(l)) => format!("Compiled with {} ({} confidence), linked with {}.", shown(c), c.confidence, shown(l)),
        (Some(c), None) => format!("Compiled with {} ({} confidence).", shown(c), c.confidence),
        (None, Some(l)) => format!("Linked with {}; the compiler is unknown: {}.", shown(l), found.unknown_because.as_deref().unwrap_or("no tell names it")),
        (None, None) => format!("Unknown: {}.", found.unknown_because.as_deref().unwrap_or("no tell names a compiler")),
    } + &rec
        .compiler
        .as_ref()
        .filter(|c| c.confidence == "stated")
        .map_or_else(String::new, |c| format!(" Stated by the person: {} {}.", c.name, c.version.as_deref().unwrap_or("(version not said)")))
        + &format!(" Flags: {}.", flag_words.join("; "));
    let mut result = serde_json::to_value(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    let mut limits = vec![Limitation::new(
        "tells_can_be_borrowed",
        "A tell says what wrote that part of the file: a library built with another compiler, a string copied in, or a header edited afterwards points elsewhere. Every tell is listed so the answer can be checked.",
    )];
    if let Some(note) = kept_own {
        limits.push(Limitation::new("stated_not_used", note));
    }
    if found.compiler.is_none() {
        match (&rec.compiler, &p.stated) {
            (Some(c), Some(_)) => limits.push(Limitation::new(
                "compiler_stated",
                format!(
                    "The file names no compiler ({}); {} {} is the person's word, not something read from the file.",
                    found.unknown_because.clone().unwrap_or_default(),
                    c.name,
                    c.version.as_deref().unwrap_or("(version not said)")
                ),
            )),
            _ => limits.push(Limitation::new("unknown", found.unknown_because.clone().unwrap_or_default())),
        }
    }
    if let Ok((_, Some(note))) = &shape {
        limits.push(note.clone());
    }
    match &shape {
        Ok(_) => limits.push(Limitation::new(
            "shape_is_the_whole_program",
            "The code's shape is measured over every function decoded, less those a matching PDB places in runtime libraries; without one a statically linked runtime is measured too, so a program built one way and linked with a library built another shows a blend. Each finding gives its counts.",
        )),
        Err(why) => limits.push(Limitation::new("code_not_decoded", format!("The code's shape wasn't measured ({why}), so flags rest on the headers alone."))),
    }
    if p.save {
        let ws = workspace(ctx)?;
        let path = ws.app_dir().join(accuracy::DIR).join(accuracy::TOOLCHAIN);
        rec = keep_later_steps(rec, accuracy::read_toolchain(&path).ok());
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
    fn a_stated_compiler_fills_only_an_unknown_one() {
        let s = Stated { family: "AGBCC".into(), version: Some("2.9-arm-000512".into()), because: "the project's Makefile".into() };
        let t = toolchain::Toolchain { compiler: None, linker: None, tells: Vec::new(), others: Vec::new(), unknown_because: Some("no tell".into()) };
        let mut rec = record("rom.gba", "ab", &t, None);
        assert_eq!(apply_stated(&mut rec, &s), None);
        let c = rec.compiler.clone().unwrap_or_else(|| panic!("no compiler recorded"));
        assert_eq!((c.family.as_str(), c.version.as_deref(), c.confidence.as_str()), ("agbcc", Some("2.9-arm-000512"), "stated"));
        assert!(rec.tells.get(c.because[0]).is_some_and(|t| t.kind == "stated" && t.found.contains("Makefile")));
        // A file that names its own compiler keeps it.
        let gcc =
            toolchain::Named { family: "gcc".into(), name: "GCC".into(), version: Some("13.3.0".into()), product: None, confidence: "high", because: vec![] };
        let mut named = record("lua", "cd", &toolchain::Toolchain { compiler: Some(gcc), ..t }, None);
        assert!(apply_stated(&mut named, &s).is_some());
        assert_eq!(named.compiler.map(|c| c.family), Some("gcc".to_string()));
    }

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
        let flags = toolchain::flags::Flags {
            findings: vec![toolchain::flags::Finding {
                aspect: "optimisation".into(),
                answer: "/O2".into(),
                flag: Some("/O2".into()),
                confidence: "low".into(),
                evidence: vec!["unrolled".into()],
            }],
            suggested: vec!["/O2".into()],
            shape: Some(toolchain::flags::CodeShape { functions: 3, ..Default::default() }),
        };
        let mut rec = record("tiny.exe", "ab", &t, Some(&flags));
        let tried = |flags: &str, status: &str, percent: Option<f64>| accuracy::TrialCandidate {
            flags: vec![flags.into()],
            command: format!("cl /c {flags} a.c"),
            status: status.into(),
            percent,
            matched: percent.map(|p| p as u64),
            out_of: percent.map(|_| 100),
            detail: if percent.is_none() { "exit 2\nerror C1083".into() } else { String::new() },
        };
        rec.trial = Some(accuracy::TrialRecord {
            flags: vec!["/O2".into()],
            command: "cl /c /O2 a.c".into(),
            percent: 100.0,
            functions: vec!["adler32".into()],
            candidates: vec![tried("/O2", "scored", Some(100.0)), tried("/Od", "compile_failed", None)],
        });
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(accuracy::TOOLCHAIN);
        std::fs::write(&p, serde_json::to_string_pretty(&rec).unwrap()).unwrap();
        let back = accuracy::read_toolchain(&p).unwrap();
        assert_eq!(back, rec);
        assert_eq!(back.flags.unwrap().findings[0].flag.as_deref(), Some("/O2"));
        assert_eq!(back.compiler.unwrap().product.as_deref(), Some("Visual Studio 2022 17.8"));
        assert_eq!(back.trial.unwrap().candidates[1].status, "compile_failed");
    }

    /// Functions whose PDB module is the program's own object are its own; a library's (whatever
    /// the case) and those only a public symbol names are not.
    #[test]
    fn an_objs_functions_are_the_programs_and_a_libs_or_a_public_are_not() {
        let f = |rva: u32, object: &str| craft_anything_formats::debuginfo::PdbFunction { name: format!("f{rva}"), rva, size: 4, object: object.into() };
        let fs = [f(0x10, r"D:\a\VC\lib\x64\LIBCMT.LIB"), f(0x20, r"D:\tier1\obj\lua.obj"), f(0x30, ""), f(0x40, r"C:\x\libucrt.lib")];
        assert_eq!(own_functions(0x1000, &fs).into_iter().collect::<Vec<_>>(), vec![0x1020]);
    }

    /// Saving the answer again for the same original keeps the trial and the setup; for another
    /// original they go.
    #[test]
    fn a_new_answer_keeps_what_later_steps_recorded_for_the_same_original() {
        let t = toolchain::Toolchain::default();
        let mut old = record("a.exe", "ab", &t, None);
        old.setup = Some(accuracy::SetupRecord::default());
        old.trial = Some(accuracy::TrialRecord { flags: vec!["/O2".into()], command: "cl".into(), percent: 100.0, functions: vec![], candidates: vec![] });
        let kept = keep_later_steps(record("a.exe", "ab", &t, None), Some(old.clone()));
        assert!(kept.setup.is_some() && kept.trial.is_some());
        let other = keep_later_steps(record("b.exe", "cd", &t, None), Some(old));
        assert!(other.setup.is_none() && other.trial.is_none());
    }

    /// A version 1 file (before flags) reads as version 2 with no flags; a newer one is refused.
    #[test]
    fn a_version_1_record_reads_forward_and_a_newer_one_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(accuracy::TOOLCHAIN);
        let v1 = r#"{"version": 1, "original": "a.exe", "sha256": "ab", "compiler": {"family": "msvc", "name": "Microsoft Visual C++", "confidence": "high", "because": [0]}, "tells": [{"kind": "rich_header", "found": "Rich", "points_to": "msvc", "strength": "strong"}]}"#;
        std::fs::write(&p, v1).unwrap();
        let r = accuracy::read_toolchain(&p).unwrap();
        assert_eq!((r.version, r.flags.is_none(), r.compiler.unwrap().family.as_str()), (accuracy::TOOLCHAIN_VERSION, true, "msvc"));
        // Version 2 (before the setup) reads forward with no compiler set up.
        let v2 = r#"{"version": 2, "original": "a.exe", "sha256": "ab", "trial": {"flags": ["/O2"], "command": "cl /O2", "percent": 100.0, "functions": ["f"], "candidates": []}}"#;
        std::fs::write(&p, v2).unwrap();
        let r = accuracy::read_toolchain(&p).unwrap();
        assert_eq!((r.version, r.setup.is_none(), r.trial.map(|t| t.flags)), (accuracy::TOOLCHAIN_VERSION, true, Some(vec!["/O2".to_string()])));
        std::fs::write(&p, r#"{"version": 99, "original": "a", "sha256": "b"}"#).unwrap();
        assert!(accuracy::read_toolchain(&p).unwrap_err().contains("newer"));
    }
}

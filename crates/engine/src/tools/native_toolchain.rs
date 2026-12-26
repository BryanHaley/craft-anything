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
use craft_anything_decompile::report::When;
use craft_anything_disasm::{Image, Limits, Mode, Program};
use craft_anything_evidence::{Confidence, Coverage, Limitation, ToolError};
use craft_anything_formats::{binary, debuginfo, toolchain};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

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
        "Name the compiler and linker that built a program, with their versions, from the tells it carries: a PE's Rich header (each tool's product id and build) and linker version, an ELF's .comment, DWARF's producer, CodeWarrior's object comment, GCC/clang/rustc ident strings, runtime library strings, sections only one compiler writes and how functions start. Each tell is listed as found, with what it points to; confidence is high when a structure names the exact build, medium when the family is sure and the version comes from a weaker tell, low for a habit or a borrowed string. Other compilers the tells point to (a library built with another) are listed apart. Nothing named is unknown, with the reason: a stripped program often carries no tell. Then, or when only a weak tell names one, guess gives the best guess (what is usual for the processor, or the weak tell), its confidence, and a question for the person (core_person_ask). stated records their answer (compiler, version, build flags), even approximate, as their word with confidence stated: the setup, probe and build go ahead on it as best effort. A file that names its compiler surely keeps its own answer. known_compilers, a folder of learned compilers, adds by_code for a file with no tell: the compilers and flags its instructions are most like, and the functions that look written by hand, protected or packed (native_flags_trial with the same folder tries them). save writes the answer to app/accuracy/toolchain.json while a build is running (instruction matching's record). Uses the active target unless path is given. Nothing is executed.",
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
    /// In a build of many modules, the module (its file name) whose toolchain.json this reads and
    /// saves (app/match/<module>/toolchain.json); the program's (app/accuracy/toolchain.json) when
    /// left out.
    #[serde(default)]
    pub module: Option<String>,
    /// Read the file as raw code for this processor at this address (a cartridge or console
    /// image with no container the readers know).
    #[serde(default)]
    pub raw: Option<RawLoad>,
    /// The original's compiler as the person knows it, for a file that names none (a ROM).
    #[serde(default)]
    pub stated: Option<Stated>,
    /// A folder of compilers whose way of writing code was learned (absolute; its styles,
    /// manifest and settings.json): the code itself then says which compiler and flags it's most
    /// like, and which functions look written by hand or protected. None of them is started.
    #[serde(default)]
    pub known_compilers: Option<String>,
    /// With known_compilers: when the program was made, if that's known better than the file says
    /// it (`1998`, `1998-06` or `1998-06-17`). Compilers that came out later are ruled out. Left
    /// out, the linker's date in the file is used, or else the file's own times.
    #[serde(default)]
    pub made: Option<String>,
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
    /// Where the person knows it from (a project's Makefile, its README), or that it is their
    /// best guess.
    pub because: String,
    /// The build flags as the person knows them (`-O2`, `-mips2`), when they do: used as given.
    #[serde(default)]
    pub flags: Vec<String>,
}

/// The most build flags a person can state.
const MAX_STATED_FLAGS: usize = 64;

/// Records a stated compiler where the file named none, or named one only by a weak tell (a habit
/// or a borrowed string); with one named surely, says why it was kept. `said` is the person's own
/// answer to the compiler question, when they gave one: only then is it written as theirs.
fn apply_stated(rec: &mut ToolchainRecord, s: &Stated, said: Option<&str>) -> Option<String> {
    if let Some(c) = rec.compiler.as_ref().filter(|c| c.confidence != "low") {
        return Some(format!(
            "The file names {} {}, so its own answer is kept over the one stated.",
            c.name,
            c.version.as_deref().unwrap_or("(version not named)")
        ));
    }
    if let Some(weak) = rec.compiler.take() {
        rec.others.insert(0, weak);
    }
    rec.stated_flags = s.flags.iter().map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect();
    let family = s.family.trim().to_ascii_lowercase();
    rec.tells.push(ToolchainTell {
        kind: "stated".into(),
        found: match said {
            Some(said) => format!("the person says {said:?}; recorded as {} {}: {}", family, s.version.as_deref().unwrap_or("(version not said)"), s.because),
            None => format!(
                "stated without an answer from the person on record, {} {}: {}",
                family,
                s.version.as_deref().unwrap_or("(version not said)"),
                s.because
            ),
        },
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

/// The catalogue's name for a compiler family, else the family.
fn family_name(cat: &toolchain::Catalogue, family: &str) -> String {
    cat.get.iter().find(|g| g.family == family).map_or_else(|| family.to_string(), |g| g.name.clone())
}

/// For a file whose compiler is unknown or named only by a weak tell: the best guess, how sure it
/// is and why, and the question to put to the person, whose answer (even approximate) is then
/// stated. `None` when the compiler is named surely or stated.
fn guess(rec: &ToolchainRecord, file: &str, format: Option<binary::Format>, base: Option<u64>) -> Option<Value> {
    let weak = match &rec.compiler {
        None => None,
        Some(c) if c.confidence == "low" => Some(c),
        Some(_) => return None,
    };
    let cat = toolchain::catalogue().ok()?;
    let usual = rec.processor.as_deref().and_then(|p| toolchain::usual(cat, p, format, base));
    let mut families: Vec<(String, String)> = Vec::new();
    if let Some(c) = weak {
        let tells: Vec<&str> = c.because.iter().filter_map(|&i| rec.tells.get(i)).map(|t| t.found.as_str()).collect();
        families.push((c.family.clone(), format!("a weak tell: {}", tells.join("; "))));
    }
    for f in usual.map(|u| u.families.as_slice()).unwrap_or_default() {
        if !families.iter().any(|(g, _)| g == f) {
            families.push((f.clone(), usual.map(|u| u.why.clone()).unwrap_or_default()));
        }
    }
    let Some((best, why)) = families.first().cloned() else {
        return Some(json!({
            "best": null,
            "confidence": "none",
            "why": "nothing in the file names a compiler, and the catalogue has no usual compiler for its processor",
            "ask": ask(file, None, &[]),
        }));
    };
    let others: Vec<String> = families.iter().skip(1).map(|(f, _)| f.clone()).collect();
    let best_name = family_name(cat, &best);
    Some(json!({
        "best": best,
        "name": best_name,
        "confidence": "low",
        "why": why,
        "others": others,
        "ask": ask(file, Some((&best, &best_name, &why)), &others),
    }))
}

/// The question for the person, with likely answers, and what to do with what they say.
fn ask(file: &str, best: Option<(&str, &str, &str)>, others: &[String]) -> Value {
    let guess = best.map_or_else(String::new, |(_, name, why)| format!(" My best guess is {name}, with low confidence ({why})."));
    let mut answers: Vec<String> = best.map(|(f, _, _)| format!("{f} (the guess)")).into_iter().collect();
    answers.extend(others.iter().cloned());
    answers.push("I don't know: go with the best guess".into());
    json!({
        "question": format!(
            "Nothing in {file} names the compiler that built it.{guess} Which compiler built it, which version, and with what build flags, if you know? An approximate answer is fine; it will be used as you give it."
        ),
        "answers": answers,
        "then": format!(
            "Ask with core_person_ask and compiler: true. Run {TOOLCHAIN_TOOL} again with save and stated {{family, version, flags, because}} from the answer, as given, even if approximate. If the person doesn't know or no one answers, state the best guess with because saying it is a guess. The build then goes ahead on it as best effort."
        ),
    })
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
        stated_flags: Vec::new(),
        recorded: None,
        trial: None,
        setup: None,
    }
}

/// How the program's own PDB says it was built, when one sits beside it (or where the program
/// names it) and is the program's: the flags most of the program's own objects (not a library's)
/// were compiled with. `Err` says why a PDB that was found wasn't used.
pub(super) fn recorded_build(img: &Image, program: &Path) -> Result<Option<accuracy::RecordedBuild>, Limitation> {
    if img.bin.format != binary::Format::Pe {
        return Ok(None);
    }
    let Some(named) = debuginfo::pdb_reference(&img.data) else { return Ok(None) };
    let Some(found) = super::native_debuginfo::pdb_candidates(Some(program), &named.path).into_iter().find(|c| c.is_file()) else { return Ok(None) };
    let bytes = craft_anything_platform::fs::read_file_capped(&found, MAX_FILE)
        .map_err(|e| Limitation::new("pdb_unread", format!("The PDB ({}) wasn't read: {e}", found.display())))?;
    if bytes.starts_with(b"BSJB") {
        let (options, id) =
            debuginfo::portable_pdb_options(&bytes).map_err(|e| Limitation::new("pdb_unread", format!("The PDB ({}) can't be read: {e}", found.display())))?;
        if !id.guid.eq_ignore_ascii_case(&named.guid) {
            return Err(Limitation::new(
                "pdb_mismatch",
                format!("{} isn't the PDB the program was built with, so what it records wasn't used.", found.display()),
            ));
        }
        if options.is_empty() {
            return Ok(None);
        }
        let get = |k: &str| options.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        return Ok(Some(accuracy::RecordedBuild {
            from: found.display().to_string(),
            compiler: get("language").map(|l| format!("{l} compiler")),
            version: get("compiler-version"),
            flags: debuginfo::dotnet_option_flags(&options),
            objects: 1,
            of: 1,
            others: Vec::new(),
        }));
    }
    let (all, id) =
        debuginfo::pdb_compilands(&bytes).map_err(|e| Limitation::new("pdb_unread", format!("The PDB ({}) can't be read: {e}", found.display())))?;
    if id.guid != named.guid || id.age < named.age {
        return Err(Limitation::new("pdb_mismatch", format!("{} isn't the PDB the program was linked with, so what it records wasn't used.", found.display())));
    }
    // The program's own objects: compiled from C or C++ into an .obj, not taken from a .lib.
    let own: Vec<&debuginfo::PdbCompiland> = all
        .iter()
        .filter(|c| matches!(c.language.as_str(), "C" | "Cpp") && !c.object.to_ascii_lowercase().contains(".lib") && c.command_line.is_some())
        .collect();
    if own.is_empty() {
        return Ok(None);
    }
    let mut sets: Vec<(Vec<String>, usize)> = Vec::new();
    for c in &own {
        let f = debuginfo::codegen_flags(c.command_line.as_deref().unwrap_or_default());
        match sets.iter_mut().find(|(s, _)| *s == f) {
            Some(e) => e.1 += 1,
            None => sets.push((f, 1)),
        }
    }
    sets.sort_by_key(|a| std::cmp::Reverse(a.1));
    let (flags, objects) = sets.remove(0);
    let most = |pick: fn(&debuginfo::PdbCompiland) -> Option<&String>| {
        let mut counts: Vec<(&String, usize)> = Vec::new();
        for v in own.iter().filter_map(|c| pick(c)) {
            match counts.iter_mut().find(|(x, _)| *x == v) {
                Some(e) => e.1 += 1,
                None => counts.push((v, 1)),
            }
        }
        counts.into_iter().max_by_key(|e| e.1).map(|e| e.0.clone())
    };
    Ok(Some(accuracy::RecordedBuild {
        from: found.display().to_string(),
        compiler: most(|c| c.compiler.as_ref()),
        version: most(|c| c.version.as_ref()),
        flags,
        objects,
        of: own.len(),
        others: sets.into_iter().take(5).map(|(flags, objects)| accuracy::RecordedFlags { flags, objects }).collect(),
    }))
}

/// What a program's DWARF records about how it was built: the code-shaping switches most of its
/// compile units' producers name (GCC writes them after its version), and that producer.
pub(super) fn dwarf_recorded(producers: &[String]) -> Option<accuracy::RecordedBuild> {
    let mut sets: Vec<(Vec<String>, usize, &String)> = Vec::new();
    for p in producers.iter().take(4096) {
        let s = toolchain::flags::codegen_switches(&toolchain::flags::recorded_switches(p));
        if s.is_empty() {
            continue;
        }
        match sets.iter_mut().find(|(x, _, _)| *x == s) {
            Some(e) => e.1 += 1,
            None => sets.push((s, 1, p)),
        }
    }
    sets.sort_by_key(|e| std::cmp::Reverse(e.1));
    let mut it = sets.into_iter();
    let (flags, objects, producer) = it.next()?;
    // The producer's words before its switches: `GNU C17 13.3.0`.
    let named: Vec<&str> = producer.split_whitespace().take_while(|w| !w.starts_with('-')).collect();
    Some(accuracy::RecordedBuild {
        from: "the DWARF compile units' producers".into(),
        compiler: (!named.is_empty()).then(|| named[..named.len().saturating_sub(1)].join(" ")).filter(|s| !s.is_empty()),
        version: named.last().map(|v| (*v).to_string()),
        flags,
        objects,
        of: producers.len(),
        others: it.take(5).map(|(flags, objects, _)| accuracy::RecordedFlags { flags, objects }).collect(),
    })
}

/// What a Go program's build information records about its build: the go command's flags
/// (`-trimpath`, `-ldflags=…`, `-gcflags=…`, `-tags=…`, `-buildmode=…`) and the environment that
/// shapes code (`CGO_ENABLED`, `GOOS`, `GOARCH` and its level, `GOEXPERIMENT`), written `NAME=value`.
pub(super) fn go_recorded(data: &[u8]) -> Option<accuracy::RecordedBuild> {
    let info = craft_anything_formats::go::inspect(data, None).ok()?.buildinfo?;
    let flags = go_build_flags(&info.settings);
    if flags.is_empty() && info.go_version.is_none() {
        return None;
    }
    Some(accuracy::RecordedBuild {
        from: "the Go build information".into(),
        compiler: Some("go".into()),
        version: info.go_version.clone(),
        flags,
        objects: 1,
        of: 1,
        others: Vec::new(),
    })
}

/// The settings of Go's build information that shape the build, as `go build` flags and
/// `NAME=value` environment; version control stamps and the like are left out.
fn go_build_flags(settings: &[craft_anything_formats::go::GoSetting]) -> Vec<String> {
    const FLAGS: &[&str] = &["-buildmode", "-compiler", "-trimpath", "-ldflags", "-gcflags", "-asmflags", "-tags", "-race", "-msan", "-asan", "-pgo"];
    const ENV: &[&str] =
        &["CGO_ENABLED", "GOOS", "GOARCH", "GOAMD64", "GO386", "GOARM", "GOARM64", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM", "GOEXPERIMENT"];
    let mut out = Vec::new();
    for s in settings.iter().take(256) {
        if FLAGS.contains(&s.key.as_str()) {
            // `-trimpath=true` is the flag itself; `-compiler=gc` is the default.
            match (s.key.as_str(), s.value.as_str()) {
                (_, "false") | ("-compiler", "gc") | ("-buildmode", "exe") => {}
                (k, "true") => out.push(k.to_string()),
                (k, v) => out.push(format!("{k}={v}")),
            }
        } else if ENV.contains(&s.key.as_str()) {
            out.push(format!("{}={}", s.key, s.value));
        }
    }
    out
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
        reading: craft_anything_formats::toolchain::flags::READING,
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
    // A raw-binary target opened with its processor and address is read that way: it has no
    // header to parse (a cartridge ROM).
    let from_target = match (&p.raw, &p.path) {
        (None, None) => ctx
            .session
            .active()
            .ok()
            .and_then(|t| t.target.raw.as_ref())
            .map(|r| RawLoad { processor: r.architecture.clone(), base: format!("{:#x}", r.entry_point) }),
        _ => None,
    };
    let raw = p.raw.as_ref().or(from_target.as_ref());
    let img = image_of(&data, raw)?;
    let bin = &img.bin;
    let producers = if raw.is_none() && debuginfo::has_dwarf(&data) { debuginfo::dwarf_producers(&data, MAX_UNITS) } else { Vec::new() };
    let found = toolchain::identify(bin, &data, &producers).map_err(ToolError::internal)?;
    ctx.report(None, "Measuring the code's shape for its flags".to_string());
    let shape = shape_of(ctx, &img, &data, p.path.as_deref().map(Path::new));
    ctx.cancel.check()?;
    if p.stated.as_ref().is_some_and(|s| s.flags.len() > MAX_STATED_FLAGS) {
        return Err(ToolError::invalid(format!("at most {MAX_STATED_FLAGS} stated flags")));
    }
    // The flags are judged for the compiler named surely, else the one the person states, else
    // the one a weak tell names.
    let stated_family = p.stated.as_ref().map(|s| s.family.trim().to_ascii_lowercase());
    let sure = found.compiler.as_ref().filter(|c| c.confidence != "low").map(|c| c.family.as_str());
    let family = sure.or(stated_family.as_deref()).or(found.compiler.as_ref().map(|c| c.family.as_str()));
    let flags = toolchain::flags::judge(bin, &data, &producers, family, shape.as_ref().ok().map(|s| &s.0)).map_err(ToolError::internal)?;
    let file = p
        .path
        .as_deref()
        .and_then(|x| std::path::Path::new(x).file_name())
        .map_or_else(|| subject.name.clone().unwrap_or_default(), |n| n.to_string_lossy().into_owned());
    let mut rec = record(&file, subject.sha256.as_deref().unwrap_or_default(), &found, Some(&flags));
    rec.processor = processor_of(bin.arch);
    let recorded = match p.path.as_deref().filter(|_| raw.is_none()) {
        Some(path) => recorded_build(&img, Path::new(path)),
        None => Ok(None),
    };
    let recorded_note = recorded.as_ref().err().cloned();
    rec.recorded = recorded.ok().flatten().or_else(|| dwarf_recorded(&producers)).or_else(|| go_recorded(&data));
    let said = crate::tools::interaction_tools::inbox(ctx).and_then(|i| crate::tools::interaction_tools::compiler_answer(i.dir()));
    let kept_own = p.stated.as_ref().and_then(|s| apply_stated(&mut rec, s, said.as_deref()));
    let base = raw.and_then(|r| address(&r.base));
    let guessed = guess(&rec, &file, raw.is_none().then_some(bin.format), base);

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
        + &format!(" Flags: {}.", flag_words.join("; "))
        + &rec.recorded.as_ref().map_or_else(String::new, |r| {
            format!(
                " Its debug information ({}) records how {} of its {} compile units were compiled{}: {} (recorded, so used over the guesses).",
                r.from,
                r.objects,
                r.of,
                r.compiler.as_ref().map_or_else(String::new, |c| format!(", by {c} {}", r.version.as_deref().unwrap_or_default())),
                r.flags.join(" ")
            )
        })
        + &guessed.as_ref().map_or_else(String::new, |g| match g["name"].as_str() {
            Some(name) => format!(
                " Best guess: {name} (low confidence: {}). Ask the person what built it (core_person_ask with guess.ask) and run again with stated: their answer is used as given.",
                g["why"].as_str().unwrap_or_default()
            ),
            None => " No guess for this processor: ask the person what built it (core_person_ask with guess.ask) and run again with stated.".into(),
        });
    let mut result = serde_json::to_value(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    let mut limits = vec![Limitation::new(
        "tells_can_be_borrowed",
        "A tell says what wrote that part of the file: a library built with another compiler, a string copied in, or a header edited afterwards points elsewhere. Every tell is listed so the answer can be checked.",
    )];
    if let Some(note) = kept_own {
        limits.push(Limitation::new("stated_not_used", note));
    }
    if let Some(note) = recorded_note {
        limits.push(note);
    }
    if found.compiler.as_ref().is_none_or(|c| c.confidence == "low") {
        match (&rec.compiler, &p.stated) {
            (Some(c), Some(_)) if c.confidence == "stated" => limits.push(Limitation::new(
                "compiler_stated",
                format!(
                    "The file names no compiler surely ({}); {} {} is the person's word, not something read from the file, so a build on it is best effort.",
                    found.unknown_because.clone().unwrap_or_else(|| "only a weak tell".into()),
                    c.name,
                    c.version.as_deref().unwrap_or("(version not said)")
                ),
            )),
            _ if found.compiler.is_none() => limits.push(Limitation::new("unknown", found.unknown_because.clone().unwrap_or_default())),
            _ => {}
        }
    }
    // How a matching build rebuilds it: the compiler's catalogue entry, or why it can't yet.
    let matched_family = rec.compiler.as_ref().map(|c| c.family.clone());
    if let Value::Object(m) = &mut result {
        if let Some(code) = found.code {
            m.insert("code".into(), json!(code));
        }
        match toolchain::entry::matchable(matched_family.as_deref()) {
            Ok(e) => {
                m.insert(
                    "matching".into(),
                    json!({"toolchain": e.name, "unit": e.unit, "rebuild": e.rebuild, "writes": e.writes, "library": e.library, "debug": e.debug, "trial": e.trial}),
                );
            }
            Err(why) => {
                limits.push(Limitation::new("not_matched_yet", format!("A matching build can't rebuild this module yet: {why}.")));
                m.insert("not_matched_yet".into(), json!(why));
            }
        }
    }
    if let (Some(g), Value::Object(m)) = (&guessed, &mut result) {
        limits.push(Limitation::new(
            "compiler_guessed",
            "The guess is what is usual for this kind of code, not something the file says; the person's answer, even approximate, is used over it.",
        ));
        m.insert("guess".into(), g.clone());
    }
    if let Ok((_, Some(note))) = &shape {
        limits.push(note.clone());
    }
    if p.known_compilers.is_some() && raw.is_some() {
        limits.push(Limitation::new(
            "code_not_compared",
            "Raw code isn't compared with known compilers: that needs a program, library or object whose functions can be found.",
        ));
    }
    if let Some(folder) = p.known_compilers.as_ref().filter(|_| raw.is_none()) {
        ctx.report(None, "Comparing the code with compilers it could be from".to_string());
        let cancel = ctx.cancel.clone();
        let on_disk = p.path.as_deref().map(PathBuf::from).or_else(|| ctx.session.active().ok().map(|t| t.target.path.clone()));
        let when = When { stated: p.made.clone(), ..on_disk.map(|f| When::of(&f)).unwrap_or_default() };
        let looked = super::known_compilers::look(&data, folder, &when, None, &move || cancel.is_cancelled())?;
        ctx.cancel.check()?;
        limits.push(Limitation::new(
            "likeness_is_not_proof",
            "by_code ranks compilers by how the code is written. Neighbouring versions of one compiler write nearly the same, so only trying them (native_flags_trial with known_compilers) tells which it was.",
        ));
        if let Value::Object(m) = &mut result {
            m.insert("by_code".into(), json!(looked));
        }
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
        let path = accuracy::toolchain_path(&ws.app_dir(), p.module.as_deref()).map_err(ToolError::invalid)?;
        rec = keep_later_steps(rec, accuracy::read_toolchain(&path).ok());
        let text = serde_json::to_string_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
        write_checked(ctx, &path, &text)?;
        if let Value::Object(m) = &mut result {
            m.insert("saved".into(), json!(format!("app/{}", accuracy::toolchain_rel(p.module.as_deref()).map_err(ToolError::invalid)?)));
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
mod recorded_tests {
    use super::*;

    /// Go's build settings become the go command's flags and environment; version-control stamps
    /// and defaults don't.
    #[test]
    fn a_go_programs_build_settings_become_its_flags() {
        let s = |k: &str, v: &str| craft_anything_formats::go::GoSetting { key: k.into(), value: v.into() };
        let settings = [
            s("-buildmode", "exe"),
            s("-compiler", "gc"),
            s("-trimpath", "true"),
            s("-race", "false"),
            s("-ldflags", "-s -w"),
            s("CGO_ENABLED", "0"),
            s("GOARCH", "amd64"),
            s("GOAMD64", "v1"),
            s("vcs.revision", "abc123"),
            s("vcs.modified", "true"),
        ];
        assert_eq!(go_build_flags(&settings), ["-trimpath", "-ldflags=-s -w", "CGO_ENABLED=0", "GOARCH=amd64", "GOAMD64=v1"]);
        assert!(go_recorded(b"not a program").is_none());
    }

    /// DWARF producers' switches, the most used set first, with the compiler that recorded them.
    #[test]
    fn the_switches_most_compile_units_record_are_the_recorded_build() {
        let p = |s: &str| s.to_string();
        let producers = [p("GNU C17 13.3.0 -O2 -g"), p("GNU C17 13.3.0 -O2 -g -fPIC"), p("GNU C17 13.3.0 -O2 -g"), p("GNU AS 2.42")];
        let r = dwarf_recorded(&producers).unwrap();
        assert_eq!((r.flags.clone(), r.objects, r.of), (vec![p("-O2")], 2, 4));
        assert_eq!((r.compiler.as_deref(), r.version.as_deref()), (Some("GNU C17"), Some("13.3.0")));
        assert_eq!(r.others[0].flags, [p("-O2"), p("-fPIC")]);
        assert!(dwarf_recorded(&[p("GNU AS 2.42")]).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cartridge opened as raw code has no header: identify read it as a file and said
    /// "Unknown file magic", so a ROM's compiler couldn't be stated (TMC's agbcc).
    #[test]
    fn an_opened_raw_rom_is_read_as_its_processor() {
        use crate::{CallOptions, Caller, Engine};
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("game.gba");
        std::fs::write(&f, [0x70, 0x47, 0x00, 0x00]).unwrap(); // thumb `bx lr`
        let e = Engine::new(crate::testing::session());
        let call = |id: &str, p: serde_json::Value| e.call(id, p, CallOptions::new(Caller::Mcp)).map(|o| o.to_json());
        call("core_target_open", json!({"path": f, "format": "raw-binary", "architecture": "thumb", "entry_point": "0x8000000"})).unwrap();
        let stated = json!({"family": "agbcc", "version": "2.9-arm-000512", "because": "the decomp's Makefile"});
        let out = call(TOOLCHAIN_TOOL, json!({"stated": stated})).unwrap();
        assert_eq!(out["result"]["compiler"]["family"], "agbcc", "{out}");
        assert_eq!(out["result"]["processor"], "arm", "{out}");
    }

    /// What the tool saves is what `accuracy::read` takes back: every field of the answer kept.
    #[test]
    fn a_stated_compiler_fills_only_an_unknown_one() {
        let s = Stated {
            family: "AGBCC".into(),
            version: Some("2.9-arm-000512".into()),
            because: "the project's Makefile".into(),
            flags: vec![" -O2 ".into(), String::new()],
        };
        let t = toolchain::Toolchain { unknown_because: Some("no tell".into()), ..Default::default() };
        let mut rec = record("rom.gba", "ab", &t, None);
        assert_eq!(apply_stated(&mut rec, &s, Some("agbcc, from the Makefile")), None);
        let c = rec.compiler.clone().unwrap_or_else(|| panic!("no compiler recorded"));
        assert_eq!((c.family.as_str(), c.version.as_deref(), c.confidence.as_str()), ("agbcc", Some("2.9-arm-000512"), "stated"));
        assert!(rec.tells.get(c.because[0]).is_some_and(|t| t.kind == "stated" && t.found.contains("Makefile")));
        assert_eq!(rec.stated_flags, vec!["-O2".to_string()]);
        // A file that names its own compiler surely keeps it; one named by a weak tell yields to
        // the person's word, and is kept among the others.
        let gcc = |confidence| toolchain::Named {
            family: "gcc".into(),
            name: "GCC".into(),
            version: Some("13.3.0".into()),
            product: None,
            confidence,
            because: vec![],
        };
        let mut named = record("lua", "cd", &toolchain::Toolchain { compiler: Some(gcc("high")), ..t.clone() }, None);
        assert!(apply_stated(&mut named, &s, None).is_some());
        assert_eq!(named.compiler.map(|c| c.family), Some("gcc".to_string()));
        let mut weak = record("lua", "cd", &toolchain::Toolchain { compiler: Some(gcc("low")), ..t }, None);
        assert_eq!(apply_stated(&mut weak, &s, None), None);
        assert_eq!(weak.compiler.map(|c| c.confidence), Some("stated".to_string()));
        assert!(weak.others.iter().any(|o| o.family == "gcc"));
    }

    /// A compiler is written down as the person's word only when they answered: live, a builder
    /// left to decide stated its own guess, and the record said "the person says".
    #[test]
    fn a_stated_compiler_is_the_persons_only_when_they_answered() {
        let s = Stated { family: "msvc".into(), version: Some("14.29".into()), because: "my best guess".into(), flags: vec![] };
        let t = toolchain::Toolchain { unknown_because: Some("no tell".into()), ..Default::default() };
        let found = |said: Option<&str>| {
            let mut rec = record("a.exe", "ab", &t, None);
            apply_stated(&mut rec, &s, said);
            rec.tells.last().map(|t| t.found.clone()).unwrap_or_default()
        };
        assert!(!found(None).contains("the person says"), "{}", found(None));
        assert!(found(Some("gcc 13.3, -O2")).contains("the person says \"gcc 13.3, -O2\""));
    }

    /// A file that names no compiler gets the usual one for its code as a low-confidence guess,
    /// with a question for the person; one named by a weak tell is the guess; one named surely
    /// or stated gets no question.
    #[test]
    fn an_unknown_compiler_gets_a_guess_and_a_question() {
        let t = toolchain::Toolchain { unknown_because: Some("no tell".into()), ..Default::default() };
        let mut rom = record("game.z64", "ab", &t, None);
        rom.processor = Some("mips".into());
        let g = guess(&rom, "game.z64", None, Some(0x8000_0400)).unwrap_or_else(|| panic!("no guess"));
        assert_eq!(g["confidence"], "low");
        assert!(g["best"].is_string() && g["why"].as_str().is_some_and(|w| !w.is_empty()));
        assert!(g["ask"]["question"].as_str().is_some_and(|q| q.contains("game.z64") && q.contains("approximate")));
        assert!(g["ask"]["answers"].as_array().is_some_and(|a| a.len() >= 2));
        // Nothing usual for the processor: still a question, with no guess.
        let mut odd = rom.clone();
        odd.processor = Some("m68k".into());
        let g = guess(&odd, "x", None, None).unwrap_or_else(|| panic!("no question"));
        assert!(g["best"].is_null() && g["ask"]["question"].is_string());
        // A weak tell is the best guess.
        let mut weak = rom.clone();
        weak.compiler = Some(NamedTool { family: "gcc".into(), name: "GCC".into(), version: None, product: None, confidence: "low".into(), because: vec![] });
        assert_eq!(guess(&weak, "x", None, None).map(|g| g["best"].clone()), Some(json!("gcc")));
        for confidence in ["high", "medium", "stated"] {
            let mut sure = weak.clone();
            if let Some(c) = &mut sure.compiler {
                c.confidence = confidence.into();
            }
            assert!(guess(&sure, "x", None, None).is_none(), "{confidence}");
        }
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
            ..Default::default()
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

//! Trial and error for the flags: compile a few of the original's functions from their source
//! with each candidate flag set, score each object against the original instruction by
//! instruction (`analysis::insn_match`), and keep the best. The candidates come from the
//! original's tells (`formats::toolchain::flags`) unless the caller gives them. Every try is
//! bounded in time, and a compiler that is missing or fails is said in words, never scored.

use super::build_tools::{workspace, write_checked};
use super::native_common::{CtxControl, disasm_err, spec};
use super::native_toolchain::{self, image_of};
use super::program_facts_tools::{RawLoad, analyse_side};
use crate::accuracy::{self, TrialCandidate, TrialRecord};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::{flag_shape, insn_match};
use craft_anything_decompile::report::When;
use craft_anything_evidence::{Confidence, Coverage, ErrorCode, Limitation, Subject, ToolError};
use craft_anything_formats::{debuginfo, toolchain};
use craft_anything_platform::process::{Process, printable_command};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "native_flags_trial_units.rs"]
mod units;

/// The tool's id.
pub const TRIAL_TOOL: &str = "native_flags_trial";
/// The largest program or source read.
const MAX_FILE: u64 = 512 << 20;
/// Most functions compared.
const MAX_FUNCTIONS: usize = 64;
/// Most arguments in a command, and flags in one candidate.
const MAX_ARGS: usize = 128;
/// Compile time limits, in seconds.
const DEFAULT_COMPILE: u64 = 120;
const MAX_COMPILE: u64 = 600;
const DEFAULT_TOTAL: u64 = 900;
const MAX_TOTAL: u64 = 3_600;
/// The most of a compiler's output kept for one try.
const MAX_DETAIL: usize = 1_500;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        TRIAL_TOOL,
        "Find the flags by trial",
        "Find the compile flags that reproduce a program's own instructions by trial and error: compile a source file holding a few of its functions with each candidate flag set, score each object against the original instruction by instruction (the same score native_instructions_compare gives), and keep the best. command is the compiler's program and arguments with {flags} (each flag as its own argument; put after the program when left out), {source} and {output} placeholders (path_style wsl writes those paths /mnt/d/… for a compiler run through wsl). candidates are flag sets; left out, they come from the original's tells (its compiler's optimisation levels, the frame pointer each way). Each compile has compile_seconds and all of them total_seconds; at most max_candidates (16) are tried. A compiler that is missing, fails or runs out of time is reported in words with its output, never scored. known_compilers, a folder of learned compilers, needs neither functions nor a source: the original's own functions are decompiled without AI and compiled with each compiler and flags they are most like, and the best, its ties and the confidence are given. The result lists every candidate's command line and score, the best, and the other flag sets that give the same instructions. save writes the chosen command line and every score into app/accuracy/toolchain.json (while a build is running). Runs the compiler you name; reads the original's code (Deep mode).",
        "Find which compiler flags reproduce the original's instructions, by compiling and scoring each candidate.",
        Toolset::Native,
        Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        Requires::Nothing,
        schema_of::<Params>,
        native_flags_trial,
    )]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// The original program or object (absolute path).
    pub original: String,
    /// Read the original as raw code for this processor at this address.
    #[serde(default)]
    pub original_raw: Option<RawLoad>,
    /// The functions compared: the original's (an address or a name), and the build's name when it differs.
    #[serde(default)]
    pub functions: Vec<TrialFunction>,
    /// The source file that defines them (absolute, or in the project folder).
    #[serde(default)]
    pub source: String,
    /// Instead of functions and a source: a folder of learned compilers (absolute; its styles,
    /// manifest and settings.json). The original's own code is decompiled without AI and compiled
    /// with those it's most like, for total_seconds at most.
    #[serde(default)]
    pub known_compilers: Option<String>,
    /// With known_compilers: when the program was made, if that's known better than the file says
    /// it (`1998`, `1998-06` or `1998-06-17`). Compilers that came out later are ruled out. Left
    /// out, the linker's date in the file is used, or else the file's own times.
    #[serde(default)]
    pub made: Option<String>,
    /// The compiler's program and arguments, with {flags}, {source} and {output}. Left out: the
    /// compiler set up for the build (toolchain.json, or the program native_compiler_probe saved),
    /// with its usual compile arguments.
    #[serde(default)]
    pub command: Vec<String>,
    /// Environment the compiler needs (INCLUDE for Microsoft's, a PATH).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The folder the compiler runs in (absolute); the source's folder when left out.
    #[serde(default)]
    pub cwd: Option<String>,
    /// How {source} and {output} are written: windows (the default) or wsl (/mnt/d/…).
    #[serde(default)]
    pub path_style: Option<String>,
    /// The flag sets to try, best guess first; from the original's tells when left out.
    #[serde(default)]
    pub candidates: Vec<Vec<String>>,
    /// At most this many candidates are tried (at most 16).
    #[serde(default = "default_candidates")]
    pub max_candidates: usize,
    /// Each compile's time limit (at most 600).
    #[serde(default = "default_compile")]
    pub compile_seconds: u64,
    /// The time limit for all of them (at most 3600).
    #[serde(default = "default_total")]
    pub total_seconds: u64,
    /// The object's extension: .obj or .o (.obj when the command names /Fo, else .o).
    #[serde(default)]
    pub object_extension: Option<String>,
    /// Also write the trial to app/accuracy/toolchain.json (while a build is running).
    #[serde(default)]
    pub save: bool,
    /// In a build of many modules, the module (its file name) whose toolchain.json this reads and
    /// saves (app/match/<module>/toolchain.json); the program's (app/accuracy/toolchain.json) when
    /// left out.
    #[serde(default)]
    pub module: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrialFunction {
    pub original: String,
    /// The name in the compiled object; the original's when left out.
    #[serde(default)]
    pub rebuild: Option<String>,
}

fn default_candidates() -> usize {
    8
}
fn default_compile() -> u64 {
    DEFAULT_COMPILE
}
fn default_total() -> u64 {
    DEFAULT_TOTAL
}

/// `D:\x\y.c` as WSL sees it: `/mnt/d/x/y.c`.
pub fn wsl_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    match s.as_bytes() {
        [d, b':', rest @ ..] if d.is_ascii_alphabetic() => format!("/mnt/{}{}", (*d as char).to_ascii_lowercase(), String::from_utf8_lossy(rest)),
        _ => s,
    }
}

/// The command for one candidate: {flags} becomes the flags (after the program when absent),
/// {source} and {output} the paths.
pub fn command_for(command: &[String], flags: &[String], source: &str, output: &str) -> Vec<String> {
    let mut out = Vec::new();
    let has_flags = command.iter().any(|a| a == "{flags}");
    for (k, a) in command.iter().enumerate() {
        if a == "{flags}" {
            out.extend(flags.iter().cloned());
            continue;
        }
        out.push(a.replace("{source}", source).replace("{output}", output));
        if k == 0 && !has_flags {
            out.extend(flags.iter().cloned());
        }
    }
    out
}

fn excerpt(text: &str) -> String {
    let t = text.trim();
    if t.len() <= MAX_DETAIL {
        return t.to_string();
    }
    let mut cut = t.len() - MAX_DETAIL;
    while !t.is_char_boundary(cut) {
        cut += 1;
    }
    format!("…{}", &t[cut..])
}

/// Whether a compile wrote its output: a file, or a folder with something in it (javac -d).
fn wrote(out: &Path) -> bool {
    out.is_file() || std::fs::read_dir(out).is_ok_and(|mut d| d.next().is_some())
}

/// Run one compile: `None` when it wrote `out_path`, else the status and what it printed. Only a
/// cancel is an error.
fn compile_one(ctx: &Ctx<'_>, p: &Params, argv: &[String], cwd: &Path, left: Duration, out_path: &Path) -> Result<Option<(&'static str, String)>, ToolError> {
    let Some((program, args)) = argv.split_first() else { return Ok(Some(("could_not_run", "an empty command".into()))) };
    let mut proc = Process::new(program)
        .args(args)
        .cwd(cwd.to_path_buf())
        .timeout(left.min(Duration::from_secs(p.compile_seconds)))
        .stdout_cap(64 << 10)
        .stderr_cap(64 << 10);
    for (key, v) in &p.env {
        proc = proc.env(key, v);
    }
    let cancel = ctx.cancel.clone();
    proc = proc.cancel_when(move || cancel.is_cancelled());
    Ok(match proc.run() {
        Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
        Err(e) => Some((
            match e.code {
                ErrorCode::TimedOut => "timed_out",
                ErrorCode::EngineMissing => "compiler_missing",
                _ => "could_not_run",
            },
            excerpt(&e.message),
        )),
        Ok(out) if !out.success => Some((
            "compile_failed",
            excerpt(&format!(
                "exit {:?}
{}
{}",
                out.code,
                out.stdout_text(),
                out.stderr_text()
            )),
        )),
        Ok(_) if !wrote(out_path) => Some(("no_object", format!("the compiler succeeded but wrote no {}", out_path.display()))),
        Ok(_) => None,
    })
}

/// Which of `scored` (flags, matched, out of) tie the best: the best first, then the others. A
/// candidate that matched nothing is no answer, so none is best when none matched anything.
pub fn best_and_ties(scored: &[(usize, u64, u64)]) -> Option<(usize, Vec<usize>)> {
    let scored: Vec<(usize, u64, u64)> = scored.iter().copied().filter(|s| s.1 > 0).collect();
    let &(best, bm, bo) = scored.iter().max_by(|a, b| (a.1 * b.2.max(1)).cmp(&(b.1 * a.2.max(1))).then(b.0.cmp(&a.0)))?;
    let ties = scored.iter().filter(|&&(k, m, o)| k != best && m * bo.max(1) == bm * o.max(1)).map(|&(k, _, _)| k).collect();
    Some((best, ties))
}

/// The compile command for the compiler set up for the build (`module`'s toolchain.json): its
/// chosen compiler, else the program its last probe ran, with the catalogue's compile arguments,
/// and its own folder first on PATH (as the probe runs it) unless `env` names a PATH. The FDNY
/// builder left `command` out twice after its probes had passed, as the probe takes the set-up
/// compiler when it isn't given.
fn set_up_command(ctx: &Ctx<'_>, module: Option<&str>, env: &mut BTreeMap<String, String>) -> Result<Vec<String>, ToolError> {
    let none = || {
        ToolError::invalid("give command: no compiler is set up for the build")
            .with_remediation("Give command (the compiler and its arguments, with {flags}, {source} and {output}), or set one up with engines_compilers_list or native_compiler_probe with save.")
    };
    let ws = workspace(ctx).map_err(|_| none())?;
    let rec = accuracy::read_toolchain(&accuracy::toolchain_path(&ws.app_dir(), module).map_err(ToolError::invalid)?).map_err(|_| none())?;
    let found = rec.set_up_compiler().ok_or_else(none)?;
    let (program, family, runs_in) = (found.program, found.family, found.runs_in);
    if runs_in != "host" {
        return Err(ToolError::invalid(format!("give command: the compiler set up runs in {runs_in}, and only one on this computer is filled in")));
    }
    let prog =
        toolchain::setup::program(&family).ok_or_else(|| ToolError::invalid(format!("give command: the catalogue has no compile arguments for {family}")))?;
    if !env.keys().any(|k| k.eq_ignore_ascii_case("PATH"))
        && let Some(dir) = Path::new(&program).parent().filter(|d| !d.as_os_str().is_empty())
    {
        let rest = std::env::var_os("PATH").unwrap_or_default();
        if let Ok(j) = std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&rest))) {
            env.insert("PATH".into(), j.to_string_lossy().into_owned());
        }
    }
    Ok(std::iter::once(program).chain(prog.compile.iter().cloned()).collect())
}

/// Try the compilers of a folder on what the decompiler makes of the original's own code.
fn trial_of_known(ctx: &mut Ctx<'_>, p: &Params, params: Value, folder: &str) -> Result<ToolOutput, ToolError> {
    if p.total_seconds == 0 || p.total_seconds > MAX_TOTAL {
        return Err(ToolError::invalid(format!("total_seconds can be 1 to {MAX_TOTAL}")));
    }
    let orig = super::static_input::load_path(&p.original, MAX_FILE)?;
    ctx.report(None, "Trying the compilers the code is most like".to_string());
    let cancel = ctx.cancel.clone();
    let when = When { stated: p.made.clone(), ..When::of(Path::new(&p.original)) };
    let r = super::known_compilers::look(&orig.bytes, folder, &when, Some(p.total_seconds), &move || cancel.is_cancelled())?;
    ctx.cancel.check()?;
    let summary = match r.tried.first() {
        Some(b) => format!(
            "Most likely {} {} (confidence {:.0}%): {} of the {} functions tried came back exactly, and {} other choices did as well.",
            b.compiler,
            b.flags.join(" "),
            100.0 * r.confidence,
            b.exact,
            b.functions,
            r.ties.saturating_sub(1)
        ),
        None if !r.packed.is_empty() => format!("Nothing was tried: the program looks packed ({}).", r.packed.join("; ")),
        None => "Nothing was tried: no compiler in the folder is known to write this processor's code and can be started.".into(),
    };
    let limit = Limitation::new(
        "tried_by_decompiling",
        "Each compiler is judged by what it makes of source this tool wrote for the original's code without AI. Where little comes back exactly, the confidence is low and a neighbouring version may be the right one; ties lists how many did equally well.",
    );
    let ev = super::native_formats::builder(ctx, TRIAL_TOOL, orig.subject, params)
        .result(json!(r))
        .summary(summary)
        .confidence(Confidence::Inferred)
        .limitations(vec![limit])
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn native_flags_trial(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: Params = parse_params(params.clone())?;
    if let Some(folder) = p.known_compilers.clone() {
        return trial_of_known(ctx, &p, params, &folder);
    }
    if p.functions.is_empty() || p.functions.len() > MAX_FUNCTIONS {
        return Err(ToolError::invalid(format!("give between 1 and {MAX_FUNCTIONS} functions")));
    }
    if p.command.is_empty() {
        p.command = set_up_command(ctx, p.module.as_deref(), &mut p.env)?;
    }
    // A source in the project folder, named as the build's own tools name files.
    if Path::new(&p.source).is_relative()
        && let Ok(ws) = workspace(ctx)
    {
        p.source = ws.root.join(&p.source).display().to_string();
    }
    if p.command.is_empty() || p.command.len() > MAX_ARGS || p.candidates.iter().any(|c| c.len() > MAX_ARGS) {
        return Err(ToolError::invalid(format!("command needs a program, and it and each candidate at most {MAX_ARGS} arguments")));
    }
    if p.compile_seconds == 0 || p.compile_seconds > MAX_COMPILE || p.total_seconds == 0 || p.total_seconds > MAX_TOTAL {
        return Err(ToolError::invalid(format!("compile_seconds can be 1 to {MAX_COMPILE}, total_seconds 1 to {MAX_TOTAL}")));
    }
    let wsl = match p.path_style.as_deref() {
        None | Some("windows") => false,
        Some("wsl") => true,
        Some(o) => return Err(ToolError::invalid(format!("path_style is windows or wsl, not {o:?}"))),
    };
    let source = PathBuf::from(&p.source);
    if !source.is_absolute() || !source.is_file() {
        return Err(ToolError::invalid(format!("{} isn't a source file (an absolute path)", p.source)));
    }
    let max_candidates = p.max_candidates.clamp(1, toolchain::flags::MAX_CANDIDATES);
    // Code that isn't machine code: the whole module is compiled and its units scored.
    if p.original_raw.is_none() {
        let orig = super::static_input::load_path(&p.original, MAX_FILE)?;
        if let Some(code) = super::unit_compare::bytecode_of(&orig.bytes) {
            return units::trial(ctx, &p, params, orig, code);
        }
    }

    // The original, analysed once.
    let seeds: Vec<u64> = p.functions.iter().filter_map(|f| native_toolchain::address(&f.original)).collect();
    let (orig, oimg, oprog, mut limits) = analyse_side(ctx, &p.original, MAX_FILE, "original", &seeds, p.original_raw.as_ref())?;
    ctx.cancel.check()?;
    let mut wanted_entries = BTreeSet::new();
    let mut unresolved = Vec::new();
    for f in &p.functions {
        match insn_match::resolve(&oprog, &f.original) {
            Some(x) => {
                wanted_entries.insert(x.entry);
            }
            None => unresolved.push(f.original.clone()),
        }
    }
    if wanted_entries.is_empty() {
        return Err(ToolError::invalid(format!("none of the functions is in the original: {}", unresolved.join(", "))));
    }

    // The candidates: given, or from the tells.
    let mut from_tells = None;
    let candidates: Vec<Vec<String>> = if p.candidates.is_empty() {
        let data = std::sync::Arc::from(orig.bytes.to_vec());
        let img = image_of(&data, p.original_raw.as_ref())?;
        let producers = if p.original_raw.is_none() && debuginfo::has_dwarf(&data) { debuginfo::dwarf_producers(&data, 4_096) } else { Vec::new() };
        let found = toolchain::identify(&img.bin, &data, &producers).map_err(ToolError::internal)?;
        // A ROM names no compiler: the project's toolchain.json may (the person's word, with
        // the flags they gave, which are tried first), for this original.
        let recorded = || {
            let ws = workspace(ctx).ok()?;
            let r = accuracy::read_toolchain(&accuracy::toolchain_path(&ws.app_dir(), p.module.as_deref()).ok()?).ok()?;
            let same = r.sha256.is_empty() || orig.subject.sha256.as_deref().is_none_or(|s| s.eq_ignore_ascii_case(&r.sha256));
            let c = r.compiler.filter(|_| same)?;
            Some((c.family.clone(), c.confidence, r.stated_flags))
        };
        let (family, said, first) = match found.compiler.as_ref() {
            Some(c) => (c.family.clone(), format!("the original's tells ({})", c.family), Vec::new()),
            None => match recorded() {
                Some((f, confidence, stated)) => {
                    let whose = if confidence == "stated" { "the person's word" } else { "found" };
                    (f.clone(), format!("toolchain.json's compiler ({f}, {whose}), as the original's tells name none"), stated)
                }
                None => {
                    return Err(ToolError::invalid(
                        "the original's compiler isn't known from its tells or the project's toolchain.json, so there are no candidates to take from it: give candidates, or state the compiler with native_toolchain_identify".to_string(),
                    ));
                }
            },
        };
        let shape = flag_shape::measure(&oimg, &oprog, toolchain::flags::security_cookie(&oimg.bin, &data), &BTreeSet::new());
        let flags = toolchain::flags::judge(&img.bin, &data, &producers, Some(&family), Some(&shape)).map_err(ToolError::internal)?;
        let mut c = toolchain::flags::candidates(&family, &flags, max_candidates);
        if !first.is_empty() {
            c.retain(|x| *x != first);
            c.insert(0, first);
            c.truncate(max_candidates);
        }
        // What the original's own debug information records goes first of all: it is how it was
        // built (a PDB's command lines, else DWARF producers' switches).
        let mut said = said;
        if let Some(r) = native_toolchain::recorded_build(&oimg, Path::new(&p.original)).ok().flatten().or_else(|| native_toolchain::dwarf_recorded(&producers))
            && !r.flags.is_empty()
        {
            c.retain(|x| *x != r.flags);
            c.insert(0, r.flags.clone());
            c.truncate(max_candidates.max(1));
            said = format!("{said}; first, the flags {} record for {} of its {} compile units", r.from, r.objects, r.of);
        }
        if c.is_empty() {
            return Err(ToolError::invalid(format!("the catalogue has no optimisation levels for {family}: give candidates")));
        }
        from_tells = Some(said);
        c
    } else {
        p.candidates.iter().take(max_candidates).cloned().collect()
    };
    let skipped = p.candidates.len().saturating_sub(max_candidates);

    // A folder for the objects, removed at the end.
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("craft-anything-trial-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display().to_string(), e))?;
    let ext = p.object_extension.clone().unwrap_or_else(|| if p.command.iter().any(|a| a.contains("/Fo")) { ".obj".into() } else { ".o".into() });
    let cwd = p.cwd.as_ref().map(PathBuf::from).or_else(|| source.parent().map(Path::to_path_buf)).unwrap_or_else(|| dir.clone());
    let src_arg = if wsl { wsl_path(&source) } else { source.display().to_string() };

    let started = Instant::now();
    let total = Duration::from_secs(p.total_seconds);
    let mut tried: Vec<TrialCandidate> = Vec::new();
    let mut scored: Vec<(usize, u64, u64)> = Vec::new();
    let mut per_function: Vec<Value> = Vec::new();
    let mut stop_reason: Option<String> = None;
    for (k, flags) in candidates.iter().enumerate() {
        ctx.cancel.check()?;
        let left = total.saturating_sub(started.elapsed());
        if left.is_zero() {
            stop_reason = Some(format!("the {} s total ran out before candidate {}", p.total_seconds, k + 1));
            break;
        }
        ctx.report(Some(k as f32 / candidates.len() as f32), format!("Compiling with {}", flags.join(" ")));
        let out_path = dir.join(format!("try{k}{ext}"));
        let out_arg = if wsl { wsl_path(&out_path) } else { out_path.display().to_string() };
        let argv = command_for(&p.command, flags, &src_arg, &out_arg);
        let line = printable_command(std::ffi::OsStr::new(&argv[0]), &argv[1..]);
        let mut cand =
            TrialCandidate { flags: flags.clone(), command: line, status: String::new(), percent: None, matched: None, out_of: None, detail: String::new() };
        if let Some((status, detail)) = compile_one(ctx, &p, &argv, &cwd, left, &out_path)? {
            let stop = status == "compiler_missing";
            cand.status = status.into();
            cand.detail = detail;
            tried.push(cand);
            if stop {
                stop_reason = Some(format!("the compiler {:?} couldn't be started, so no candidate can be tried", argv[0]));
                break;
            }
            continue;
        }
        let side = analyse_side(ctx, &out_path.display().to_string(), MAX_FILE, "candidate", &[], None);
        let (_, rimg, rprog, _) = match side {
            Ok(x) => x,
            Err(e) => {
                cand.status = "object_unreadable".into();
                cand.detail = excerpt(&e.message);
                tried.push(cand);
                continue;
            }
        };
        let wanted: Vec<insn_match::Wanted> = p
            .functions
            .iter()
            .map(|f| insn_match::Wanted { original: f.original.clone(), rebuild: f.rebuild.clone().unwrap_or_else(|| f.original.clone()) })
            .collect();
        let score = insn_match::score_programs((&oimg, &oprog), (&rimg, &rprog), &wanted, &CtxControl::of(ctx)).map_err(disasm_err)?;
        let ours: Vec<&insn_match::FunctionScore> = score.functions.iter().filter(|f| wanted_entries.contains(&f.original.entry)).collect();
        let matched: u64 = ours.iter().map(|f| f.matched as u64).sum();
        let out_of: u64 = ours.iter().map(|f| f.out_of as u64).sum();
        cand.status = "scored".into();
        cand.matched = Some(matched);
        cand.out_of = Some(out_of);
        cand.percent = Some(if out_of == 0 { 0.0 } else { (matched as f64 * 10_000.0 / out_of as f64).round() / 100.0 });
        let missing: Vec<&str> = ours.iter().filter(|f| f.rebuild.is_none()).map(|f| f.original.name.as_str()).collect();
        if !missing.is_empty() {
            cand.detail = format!("not in the object: {}", missing.join(", "));
        }
        per_function.push(json!({
            "candidate": k,
            "functions": ours.iter().map(|f| json!({"original": f.original.name, "rebuild": f.rebuild.as_ref().map(|r| &r.name), "matched": f.matched, "out_of": f.out_of, "first_difference": f.first_difference})).collect::<Vec<_>>(),
        }));
        scored.push((k, matched, out_of));
        tried.push(cand);
    }
    let _ = std::fs::remove_dir_all(&dir);

    let best = best_and_ties(&scored);
    let trial = best.as_ref().map(|(b, _)| TrialRecord {
        flags: candidates[*b].clone(),
        command: tried.iter().find(|c| c.flags == candidates[*b]).map(|c| c.command.clone()).unwrap_or_default(),
        percent: tried.iter().find(|c| c.flags == candidates[*b]).and_then(|c| c.percent).unwrap_or(0.0),
        functions: p.functions.iter().map(|f| f.original.clone()).collect(),
        candidates: tried.clone(),
    });
    let summary = match (&best, &trial) {
        (Some((_, ties)), Some(t)) => {
            let same = if ties.is_empty() {
                String::new()
            } else {
                format!(" {} other flag sets give the same: {}.", ties.len(), ties.iter().map(|k| candidates[*k].join(" ")).collect::<Vec<_>>().join("; "))
            };
            format!(
                "Best: {} at {}% of {} functions' instructions, of {} candidates tried.{same}",
                t.flags.join(" "),
                t.percent,
                wanted_entries.len(),
                tried.len()
            )
        }
        _ if !scored.is_empty() => format!(
            "No candidate matched any of the functions' instructions ({} scored at 0%){}.",
            scored.len(),
            tried.iter().find(|c| c.detail.starts_with("not in the object")).map(|c| format!("; {}", c.detail)).unwrap_or_default()
        ),
        _ => format!(
            "No candidate could be scored: {}.",
            stop_reason.clone().unwrap_or_else(|| tried.iter().map(|c| format!("{} {}", c.flags.join(" "), c.status)).collect::<Vec<_>>().join("; "))
        ),
    };
    if !unresolved.is_empty() {
        limits.push(Limitation::new("functions_not_found", format!("Not in the original: {}", unresolved.join(", "))));
    }
    if let Some(r) = &stop_reason {
        limits.push(Limitation::new("stopped", r.clone()));
    }
    if skipped > 0 {
        limits.push(Limitation::new("candidates_capped", format!("{skipped} candidates beyond max_candidates weren't tried")));
    }
    limits.push(Limitation::new(
        "same_instructions_not_same_flags",
        "Flag sets that give the same instructions for these functions may differ on others; the trial names the flags that reproduce these functions, not every switch the original's build used.",
    ));
    let mut result = json!({
        "original": {"path": orig.path, "sha256": orig.subject.sha256, "processor": oprog.mode.name()},
        "source": p.source,
        "candidates_from": from_tells.unwrap_or_else(|| "given".to_string()),
        "tried": tried,
        "best": best.as_ref().map(|(b, _)| json!({"flags": candidates[*b], "percent": trial.as_ref().map(|t| t.percent)})),
        "same_instructions": best.as_ref().map(|(_, ties)| ties.iter().map(|k| candidates[*k].clone()).collect::<Vec<_>>()).unwrap_or_default(),
        "functions": per_function,
        "unresolved": unresolved,
    });
    if p.save {
        let ws = workspace(ctx)?;
        let path = accuracy::toolchain_path(&ws.app_dir(), p.module.as_deref()).map_err(ToolError::invalid)?;
        let mut rec = match accuracy::read_toolchain(&path) {
            Ok(r) => r,
            Err(_) => {
                let data = orig.bytes.to_vec();
                let found = toolchain::identify(&oimg.bin, &data, &[]).map_err(ToolError::internal)?;
                native_toolchain::record(&orig.name, orig.subject.sha256.as_deref().unwrap_or_default(), &found, None)
            }
        };
        rec.trial = trial.clone();
        let text = serde_json::to_string_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
        write_checked(ctx, &path, &text)?;
        if let Value::Object(m) = &mut result {
            m.insert("saved".into(), json!(format!("app/{}", accuracy::toolchain_rel(p.module.as_deref()).map_err(ToolError::invalid)?)));
        }
    }
    let confidence = if best.is_some() { Confidence::Observed } else { Confidence::Inferred };
    let subject: Subject = orig.subject.clone();
    let ev = super::native_formats::builder(ctx, TRIAL_TOOL, subject, params)
        .result(result)
        .summary(summary)
        .confidence(confidence)
        .limitations(limits)
        .coverage(Coverage::page(tried.len() as u64, candidates.len() as u64, 0))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_takes_the_flags_where_it_says_and_after_the_program_otherwise() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let flags = s(&["-O2", "-g"]);
        assert_eq!(
            command_for(&s(&["gcc", "-c", "{flags}", "{source}", "-o", "{output}"]), &flags, "a.c", "a.o"),
            s(&["gcc", "-c", "-O2", "-g", "a.c", "-o", "a.o"])
        );
        assert_eq!(command_for(&s(&["cl", "/c", "{source}", "/Fo{output}"]), &flags, "a.c", "a.obj"), s(&["cl", "-O2", "-g", "/c", "a.c", "/Foa.obj"]));
        assert_eq!(wsl_path(Path::new(r"D:\Projects\x y\a.c")), "/mnt/d/Projects/x y/a.c");
    }

    #[test]
    fn the_best_is_the_highest_share_and_equal_shares_are_ties() {
        assert_eq!(best_and_ties(&[(0, 50, 100), (1, 100, 100), (2, 3, 3), (3, 10, 20)]), Some((1, vec![2])));
        assert_eq!(best_and_ties(&[]), None);
        // An empty score is not a tie with a real one.
        assert_eq!(best_and_ties(&[(0, 0, 0), (1, 5, 10)]), Some((1, vec![])));
        // Nothing matched anywhere (the functions weren't in the objects): no best, no ties.
        assert_eq!(best_and_ties(&[(0, 0, 100), (1, 0, 100)]), None);
    }

    fn trial(command: Vec<&str>, candidates: Vec<Vec<&str>>) -> Value {
        let dir = crate::testing::temp_dir();
        let (elf, _) = craft_anything_testkit::elf64(craft_anything_testkit::ElfArch::X86_64, true);
        let original = dir.join("original");
        std::fs::write(&original, elf).unwrap();
        let source = dir.join("helper.c");
        std::fs::write(&source, "int helper(int x) { return x + 1; }\n").unwrap();
        let e = crate::Engine::new(crate::testing::session());
        let p = json!({
            "original": original, "functions": [{"original": "helper"}], "source": source,
            "command": command, "candidates": candidates, "compile_seconds": 1, "total_seconds": 30,
        });
        e.call(TRIAL_TOOL, p, crate::CallOptions::new(crate::Caller::Agent)).unwrap().to_json()
    }

    fn statuses(v: &Value) -> Vec<String> {
        v["result"]["tried"].as_array().unwrap().iter().map(|c| c["status"].as_str().unwrap().to_string()).collect()
    }

    /// A ROM names no compiler: with none in the tells, the candidates come from the compiler the
    /// project's toolchain.json records (here the person's word), their stated flags first; and
    /// with neither, the trial asks for candidates.
    #[test]
    fn a_stated_compiler_gives_the_candidates_when_the_tells_name_none() {
        let dir = crate::testing::temp_dir();
        let ws = crate::workspace::Workspace::create(&dir, "rom", "r", crate::workspace::TargetRef::None).unwrap();
        // push rbp; mov rbp, rsp; lea eax, [rdi+1]; pop rbp; ret: raw bytes, no headers.
        let rom = dir.join("game.bin");
        std::fs::write(&rom, [0x55, 0x48, 0x89, 0xe5, 0x8d, 0x47, 0x01, 0x5d, 0xc3]).unwrap();
        let source = dir.join("f.c");
        std::fs::write(&source, "int f(int x) { return x + 1; }\n").unwrap();
        let e = crate::Engine::new(crate::testing::session());
        e.session().ext.insert(std::sync::Arc::new(crate::inbox::InboxDir(ws.inbox_dir())));
        let p = json!({
            "original": rom, "original_raw": {"processor": "x86_64", "base": "0x1000"}, "functions": [{"original": "0x1000", "rebuild": "f"}],
            "source": source, "command": ["craft-anything-no-such-compiler", "{source}", "{output}"], "compile_seconds": 1, "total_seconds": 30,
        });
        let call = || e.call(TRIAL_TOOL, p.clone(), crate::CallOptions::new(crate::Caller::Agent));
        let refused = call().unwrap_err();
        assert!(refused.message.contains("give candidates"), "{refused:?}");
        let tc = ws.app_dir().join(accuracy::DIR);
        std::fs::create_dir_all(&tc).unwrap();
        std::fs::write(
            tc.join(accuracy::TOOLCHAIN),
            json!({"version": 3, "original": "game.bin", "sha256": "", "compiler": {"family": "gcc", "name": "GCC", "confidence": "stated", "because": []}, "tells": [], "stated_flags": ["-O1"]}).to_string(),
        )
        .unwrap();
        let v = call().unwrap_or_else(|e| panic!("{e:?}")).to_json();
        let from = v["result"]["candidates_from"].as_str().unwrap_or_default();
        assert!(from.contains("toolchain.json") && from.contains("gcc") && from.contains("the person's word"), "{v}");
        assert_eq!(v["result"]["tried"][0]["flags"], json!(["-O1"]), "the stated flags first: {v}");
    }

    /// The FDNY builder left command out after its probe had passed, as the probe takes the
    /// set-up compiler: the trial runs the program the probe saved, with the catalogue's compile
    /// arguments, and finds a source named as the build's tools name files, in the project.
    #[test]
    fn a_trial_without_a_command_runs_the_compiler_set_up_for_the_build() {
        let dir = crate::testing::temp_dir();
        let ws = crate::workspace::Workspace::create(&dir, "rom", "r", crate::workspace::TargetRef::None).unwrap();
        let rom = dir.join("game.bin");
        std::fs::write(&rom, [0x55, 0x48, 0x89, 0xe5, 0x8d, 0x47, 0x01, 0x5d, 0xc3]).unwrap();
        std::fs::write(ws.root.join("f.c"), "int f(int x) { return x + 1; }\n").unwrap();
        let e = crate::Engine::new(crate::testing::session());
        e.session().ext.insert(std::sync::Arc::new(crate::inbox::InboxDir(ws.inbox_dir())));
        let p = json!({
            "original": rom, "original_raw": {"processor": "x86_64", "base": "0x1000"}, "functions": [{"original": "0x1000", "rebuild": "f"}],
            "source": "f.c", "candidates": [["-O1"]], "compile_seconds": 1, "total_seconds": 30,
        });
        let call = || e.call(TRIAL_TOOL, p.clone(), crate::CallOptions::new(crate::Caller::Agent));
        let refused = call().unwrap_err();
        assert!(refused.message.contains("give command"), "nothing set up yet: {refused:?}");
        let tc = ws.app_dir().join(accuracy::DIR);
        std::fs::create_dir_all(&tc).unwrap();
        let probe = json!({"result": "passed", "why": "", "program": "craft-anything-no-such-compiler", "runs_in": "host", "flags": [], "flags_from": "", "commands": [], "at_ms": 0});
        std::fs::write(
            tc.join(accuracy::TOOLCHAIN),
            json!({"version": 3, "original": "game.bin", "sha256": "", "compiler": {"family": "gcc", "name": "GCC", "confidence": "high", "because": []}, "tells": [], "setup": {"probe": probe}}).to_string(),
        )
        .unwrap();
        let v = call().unwrap_or_else(|e| panic!("{e:?}")).to_json();
        assert_eq!(statuses(&v), ["compiler_missing"], "the probe's program was run: {v}");
    }

    /// A compiler that isn't there is said in words, and stops the trial; nothing is scored.
    #[test]
    fn a_missing_compiler_is_reported_in_words_not_scored() {
        let v = trial(vec!["craft-anything-no-such-compiler", "{source}", "{output}"], vec![vec!["-O2"], vec!["-O0"]]);
        assert_eq!(statuses(&v), ["compiler_missing"], "{v}");
        assert!(v["result"]["best"].is_null() && v["result"]["tried"][0].get("percent").is_none(), "{v}");
        assert!(v["summary"].as_str().unwrap().contains("couldn't be started"), "{v}");
    }

    /// A compile that fails or runs past its time is reported with its status, never scored,
    /// and the next candidate is still tried.
    #[test]
    fn a_failing_or_slow_compile_is_reported_and_the_trial_goes_on() {
        let (command, fail, slow) = if cfg!(windows) {
            (vec!["cmd", "/c", "{flags}"], vec!["exit", "3"], vec!["ping", "-n", "30", "127.0.0.1"])
        } else {
            (vec!["sh", "-c", "{flags}"], vec!["exit 3"], vec!["sleep 30"])
        };
        let started = Instant::now();
        let v = trial(command, vec![fail, slow]);
        assert_eq!(statuses(&v), ["compile_failed", "timed_out"], "{v}");
        assert!(v["result"]["best"].is_null(), "{v}");
        assert!(started.elapsed() < Duration::from_secs(25), "the slow compile was stopped at its limit");
    }
}

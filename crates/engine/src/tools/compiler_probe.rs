//! The probe: before a build, compile a small function with the compiler set up for it and the
//! flags chosen, then name what made the result the way `native_toolchain_identify` names the
//! original's compiler. The compiler and version it names must be the original's as
//! `app/accuracy/toolchain.json` records it; the result, passed or not, is recorded there with the
//! evidence. A probe that names another compiler, or nothing, is never recorded as passing.

use super::build_tools::{workspace, write_checked};
use super::native_flags_trial::{command_for, wsl_path};
use super::native_toolchain::image_of;
use crate::accuracy::{self, FoundCompiler, NamedTool, ProbeRecord, ToolchainRecord, ToolchainTell};
use crate::compilers::Runs;
use crate::inbox::now_ms;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_formats::debuginfo;
use craft_anything_formats::toolchain::{
    self,
    setup::{self, CompilerProgram, Sameness, Which},
};
use craft_anything_platform::process::{Process, printable_command};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PROBE_TOOL: &str = "native_compiler_probe";

const DEFAULT_SECONDS: u64 = 60;
const MAX_SECONDS: u64 = 600;
/// Most flags, and most arguments in a step.
const MAX_ARGS: usize = 128;
/// The largest result read.
const MAX_RESULT: u64 = 64 << 20;
/// The most of a step's output kept.
const MAX_DETAIL: usize = 1_500;
/// Most debug-info units read for producers.
const MAX_UNITS: usize = 256;

/// The function compiled: plain C every compiler takes (C89: no declarations after statements).
const PROBE_SOURCE: &str = "int craft_probe(int a, int b)\n{\n    int i, s = 0;\n    for (i = 0; i < a; i++)\n        s += i * b;\n    return s;\n}\n";

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: PROBE_TOOL,
        title: "Check the compiler",
        summary: "Before a build, check the compiler set up for it (instruction matching): compile a small C function with it and the flags chosen, link it when the objects name nothing (Microsoft's: the linker names its version), then name what made the result the way native_toolchain_identify names the original's compiler. passed: it names the compiler and version app/accuracy/toolchain.json records for the original. failed: it names another compiler or version. unconfirmed: it names none, or one written another way. could_not_run: a step failed or ran out of time (its output is given). When the original's compiler is the person's word (stated), failed or unconfirmed for the original's processor still lets a build go ahead as best effort (best_effort says so). The compiler is toolchain.json's setup (engines_compilers_list, engines_compiler_install or engines_compiler_ask with save) unless program and family are given; the flags are flags, else the trial's (native_flags_trial), else the ones the tells suggest. Each step has seconds. save records the result, with every command and the tells found, in toolchain.json. Runs the compiler (Deep mode).",
        beginner: "Compiles a tiny test with the build's compiler and checks it is the original's.",
        toolset: Toolset::Setup,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<Params>,
        run: native_compiler_probe,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// The compiler to probe (its program; a Linux path for WSL); toolchain.json's setup when left out.
    #[serde(default)]
    pub program: Option<String>,
    /// Its family, with program (msvc, gcc, clang, codewarrior, ido, agbcc).
    #[serde(default)]
    pub family: Option<String>,
    /// Where it runs, with program: host (the default) or wsl:<distribution>.
    #[serde(default)]
    pub runs_in: Option<String>,
    /// The flags; the trial's, else the tells' suggestion, when left out.
    #[serde(default)]
    pub flags: Option<Vec<String>>,
    /// Environment the compiler needs.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Each step's time limit (at most 600).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
    /// Record the result in toolchain.json (while a build is running).
    #[serde(default = "yes")]
    pub save: bool,
    /// In a build of many modules, the module (its file name) whose toolchain.json this reads and
    /// saves (app/match/<module>/toolchain.json); the program's (app/accuracy/toolchain.json) when
    /// left out.
    #[serde(default)]
    pub module: Option<String>,
}

fn default_seconds() -> u64 {
    DEFAULT_SECONDS
}
fn yes() -> bool {
    true
}

/// The probe's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Passed,
    Failed,
    Unconfirmed,
    CouldNotRun,
}

impl Verdict {
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Passed => "passed",
            Verdict::Failed => "failed",
            Verdict::Unconfirmed => "unconfirmed",
            Verdict::CouldNotRun => "could_not_run",
        }
    }
}

fn which(t: &NamedTool) -> Which<'_> {
    Which { family: &t.family, version: t.version.as_deref(), product: t.product.as_deref() }
}

fn shown(t: &NamedTool) -> String {
    let mut s = format!("{} {}", t.name, t.version.as_deref().unwrap_or("(version not named)"));
    if let Some(p) = &t.product {
        s.push_str(&format!(" ({p})"));
    }
    s
}

/// Whether what the probe's result names is the original's compiler. Only the same compiler and
/// version, for the original's processor, passes; another compiler, version or processor fails;
/// nothing named, or a version that can't be compared, is unconfirmed, never passed.
pub fn verdict(original: Option<&NamedTool>, named: Option<&NamedTool>, processors: (Option<&str>, Option<&str>)) -> (Verdict, String) {
    if let (Some(o), Some(r)) = processors
        && o != r
    {
        return (Verdict::Failed, format!("the probe's result is {r} code, and the original's is {o}: this compiler builds for another processor"));
    }
    let Some(n) = named else {
        return (Verdict::Unconfirmed, "the probe's result names no compiler, so it can't say whether this is the original's".into());
    };
    let Some(o) = original else {
        return (Verdict::Unconfirmed, format!("the probe names {}, but toolchain.json names no compiler for the original to match", shown(n)));
    };
    match setup::same_compiler(which(o), which(n)) {
        Sameness::Same => (Verdict::Passed, format!("the probe names {}, the original's {}", shown(n), shown(o))),
        Sameness::OtherVersion => (Verdict::Failed, format!("the probe names {}, another version than the original's {}", shown(n), shown(o))),
        Sameness::OtherFamily => (Verdict::Failed, format!("the probe names {}, another compiler than the original's {}", shown(n), shown(o))),
        Sameness::Unclear => (
            Verdict::Unconfirmed,
            format!("the probe names {}, and whether that is the original's {} can't be told from how each is written", shown(n), shown(o)),
        ),
    }
}

/// When a probe that didn't pass still lets a build go ahead: the original's compiler is the
/// person's word (stated), so a compiler that can't be shown to be it is their answer taken as
/// given. Never when the probe couldn't run or built for another processor. Says so in words.
pub fn best_effort(probe: &ProbeRecord, original: Option<&NamedTool>, original_processor: Option<&str>) -> Option<String> {
    let stated = original.is_some_and(|o| o.confidence == "stated");
    let arch = |p: Option<&str>| p.and_then(craft_anything_formats::binary::Arch::from_name);
    let other_processor = matches!((arch(original_processor), arch(probe.processor.as_deref())), (Some(a), Some(b)) if a != b);
    (stated && !other_processor && (probe.result == "failed" || probe.result == "unconfirmed"))
        .then(|| "The original's compiler is the person's word, so a build goes ahead with this one as best effort: its scores show how close it gets.".into())
}

fn excerpt(text: &str) -> String {
    let t = text.trim();
    if t.len() <= MAX_DETAIL {
        return t.to_string();
    }
    let mut cut = MAX_DETAIL;
    while !t.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &t[..cut])
}

/// A step's program: one named without a folder is the one beside the compiler, for `link`.
fn beside(compiler: &str, name: &str, runs: &Runs) -> String {
    if name.contains(['/', '\\']) {
        return name.to_string();
    }
    match runs {
        Runs::Host => Path::new(compiler).parent().map_or_else(|| name.to_string(), |d| d.join(name).display().to_string()),
        Runs::Wsl(_) => compiler.rsplit_once('/').map_or_else(|| name.to_string(), |(d, _)| format!("{d}/{name}")),
    }
}

/// The environment for a compiler run here: its own folder first on PATH, as its installation
/// expects (MinGW's cc1 loads the DLLs beside gcc.exe), unless PATH is given.
fn with_own_folder(program: &str, runs: &Runs, mut env: BTreeMap<String, String>) -> BTreeMap<String, String> {
    if matches!(runs, Runs::Host)
        && !env.keys().any(|k| k.eq_ignore_ascii_case("PATH"))
        && let Some(dir) = Path::new(program).parent().filter(|d| !d.as_os_str().is_empty())
    {
        let rest = std::env::var_os("PATH").unwrap_or_default();
        let joined = std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&rest)));
        if let Ok(j) = joined {
            env.insert("PATH".into(), j.to_string_lossy().into_owned());
        }
    }
    env
}

/// One step run, as recorded.
struct Step {
    line: String,
    failed: Option<String>,
}

struct Run<'a> {
    runs: &'a Runs,
    env: &'a BTreeMap<String, String>,
    cwd: PathBuf,
    timeout: Duration,
    cancel: craft_anything_platform::process::Cancel,
}

impl Run<'_> {
    /// Run `argv` (its program, as the place it runs names it) and say whether `out` was written.
    fn step(&self, argv: &[String], out: &Path) -> Result<Step, ToolError> {
        let full = self.runs.command(&argv[0], &argv[1..]);
        let line = printable_command(std::ffi::OsStr::new(&full[0]), &full[1..]);
        let cancel = self.cancel.clone();
        let mut proc = Process::new(&full[0])
            .args(&full[1..])
            .cwd(self.cwd.clone())
            .timeout(self.timeout)
            .stdout_cap(64 << 10)
            .stderr_cap(64 << 10)
            .cancel_when(move || cancel());
        for (k, v) in self.env {
            proc = proc.env(k, v);
        }
        let failed = match proc.run() {
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) if e.code == ErrorCode::TimedOut => Some(format!("it ran out of time ({} s)", self.timeout.as_secs())),
            Err(e) => Some(format!("it couldn't be run: {}", excerpt(&e.message))),
            Ok(o) if !o.success => Some(format!("it failed (exit {:?}): {}", o.code, excerpt(&format!("{}\n{}", o.stdout_text(), o.stderr_text())))),
            Ok(_) if !out.is_file() => Some(format!("it succeeded but wrote no {}", out.display())),
            Ok(_) => None,
        };
        Ok(Step { line, failed })
    }
}

/// What the result names, the tells found in it, and the processor it is for.
fn name_result(path: &Path) -> Result<Named, String> {
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len > MAX_RESULT {
        return Err(format!("the result is over {} MB", MAX_RESULT >> 20));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let data: std::sync::Arc<[u8]> = std::sync::Arc::from(bytes);
    let img = image_of(&data, None).map_err(|e| e.message)?;
    let producers = if debuginfo::has_dwarf(&data) { debuginfo::dwarf_producers(&data, MAX_UNITS) } else { Vec::new() };
    let t = toolchain::identify(&img.bin, &data, &producers)?;
    let rec = super::native_toolchain::record("probe", "", &t, None);
    Ok((rec.compiler, rec.tells, super::native_toolchain::processor_of(img.bin.arch)))
}

type Named = (Option<NamedTool>, Vec<ToolchainTell>, Option<String>);

/// The largest compiler program read for its ident.
const MAX_PROGRAM: u64 = 64 << 20;

/// The compiler program as a file here: a WSL program by its `\\wsl.localhost` path.
fn program_file(program: &str, runs: &Runs) -> Option<PathBuf> {
    match runs {
        Runs::Host => Some(PathBuf::from(program)),
        Runs::Wsl(d) => program.starts_with('/').then(|| PathBuf::from(format!(r"\\wsl.localhost\{d}{}", program.replace('/', "\\")))),
    }
}

/// When the probe's result names the compiler's family but no version, and the program the
/// probe ran names its own release in an ident (IDO's have no version switch), that release is
/// the version, with the ident as its tell.
fn own_ident(compiler: &FoundCompiler, runs: &Runs, named: &mut Option<NamedTool>, tells: &mut Vec<ToolchainTell>) {
    let Some(n) = named.as_mut().filter(|n| n.version.is_none() && n.family == compiler.family) else {
        return;
    };
    let Some(file) = program_file(&compiler.program, runs) else {
        return;
    };
    if std::fs::metadata(&file).map_or(true, |m| m.len() > MAX_PROGRAM) {
        return;
    }
    let Some((version, ident)) = std::fs::read(&file).ok().and_then(|b| setup::ident_version(&compiler.family, &b)) else {
        return;
    };
    tells.push(ToolchainTell {
        kind: "program_ident".into(),
        found: format!("the compiler program the probe ran ({}) carries the ident {ident:?}", compiler.program),
        points_to: format!("{} {version}", compiler.family),
        strength: "strong".into(),
    });
    n.because.push(tells.len() - 1);
    n.version = Some(version);
}

/// Where a probe's flags came from when they are the tells' suggestion.
pub const FROM_TELLS: &str = "the tells' suggestion";

/// The flags: given, else the trial's, else the tells' suggestion.
/// The tells' suggestion is written for the original's compiler, so it is used only for a
/// compiler of that family (another's switches, or GCC's guessed for an unknown one, it may refuse).
fn flags_of(given: Option<Vec<String>>, rec: Option<&ToolchainRecord>, family: &str) -> (Vec<String>, &'static str) {
    if let Some(f) = given {
        return (f, "given");
    }
    if let Some(t) = rec.and_then(|r| r.trial.as_ref()) {
        return (t.flags.clone(), "the trial's (native_flags_trial)");
    }
    let same_family = rec.and_then(|r| r.compiler.as_ref()).is_some_and(|c| c.family == family);
    if let Some(r) = rec.filter(|r| same_family && !r.stated_flags.is_empty()) {
        return (r.stated_flags.clone(), "the person's (stated with the compiler)");
    }
    match rec.and_then(|r| r.flags.as_ref()).filter(|f| same_family && !f.suggested.is_empty()) {
        Some(f) => (f.suggested.clone(), FROM_TELLS),
        None if same_family => (Vec::new(), "none (the compiler's defaults)"),
        None => (Vec::new(), "none (the compiler's defaults: the tells' suggestion isn't for this compiler)"),
    }
}

fn native_compiler_probe(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds can be 1 to {MAX_SECONDS}")));
    }
    if p.flags.as_ref().is_some_and(|f| f.len() > MAX_ARGS) {
        return Err(ToolError::invalid(format!("at most {MAX_ARGS} flags")));
    }
    let path = match workspace(ctx) {
        Ok(ws) => Some(accuracy::toolchain_path(&ws.app_dir(), p.module.as_deref()).map_err(ToolError::invalid)?),
        Err(_) => None,
    };
    let rec = path.as_ref().and_then(|p| accuracy::read_toolchain(p).ok());

    // The compiler: given, else the one set up.
    let compiler: FoundCompiler = match (&p.program, &p.family) {
        (Some(prog), Some(fam)) => {
            let fam = fam.trim().to_ascii_lowercase();
            FoundCompiler {
                family: fam,
                program: prog.clone(),
                runs_in: p.runs_in.clone().unwrap_or_else(|| "host".into()),
                found_by: "given".into(),
                target: None,
                version: None,
                product: None,
                banner: String::new(),
                sameness: None,
            }
        }
        (Some(_), None) | (None, Some(_)) => return Err(ToolError::invalid("give program and family together, or neither")),
        (None, None) => rec.as_ref().and_then(|r| r.setup.as_ref()).and_then(|s| s.compiler.clone()).ok_or_else(|| {
            ToolError::new(ErrorCode::FeatureMissing, "No compiler is set up for the build, so there's nothing to probe.")
                .with_remediation("Run engines_compilers_list, engines_compiler_install or engines_compiler_ask with save, or give program and family.")
        })?,
    };
    let Some(prog) = setup::program(&compiler.family) else {
        return Err(ToolError::invalid(format!("{:?} isn't a family the catalogue can probe: {}", compiler.family, setup::families().join(", "))));
    };
    let runs =
        Runs::parse(&compiler.runs_in).ok_or_else(|| ToolError::invalid(format!("runs_in is host or wsl:<distribution>, not {:?}", compiler.runs_in)))?;
    let (flags, flags_from) = flags_of(p.flags, rec.as_ref(), &compiler.family);
    let original = rec.as_ref().and_then(|r| r.compiler.clone());

    // A folder for the probe, removed at the end.
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("craft-anything-probe-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display().to_string(), e))?;
    let env = with_own_folder(&compiler.program, &runs, p.env);
    let c = ctx.cancel.clone();
    let run = Run { runs: &runs, env: &env, cwd: dir.clone(), timeout: Duration::from_secs(p.seconds), cancel: std::sync::Arc::new(move || c.is_cancelled()) };
    let outcome = probe(ctx, &run, &compiler, prog, &flags);
    let _ = std::fs::remove_dir_all(&dir);
    let (commands, failed, (mut named, mut tells, processor)) = outcome?;
    if failed.is_none() {
        own_ident(&compiler, &runs, &mut named, &mut tells);
    }
    let original_processor = rec.as_ref().and_then(|r| r.processor.clone());

    let (v, mut why) = match &failed {
        Some(f) => (Verdict::CouldNotRun, f.clone()),
        None => verdict(original.as_ref(), named.as_ref(), (original_processor.as_deref(), processor.as_deref())),
    };
    // Outside a build nothing names the project, so its toolchain.json wasn't read at all: an
    // agent that wrote one was told it named no compiler.
    if path.is_none() && original.is_none() {
        why.push_str(" (no project is attached, so no toolchain.json was read: start `craft-anything-cli mcp` with `--inbox <project>/scratch/craft/inbox`, or use the builder of a running build)");
    }
    let record = ProbeRecord {
        result: v.word().into(),
        why: why.clone(),
        program: compiler.program.clone(),
        runs_in: compiler.runs_in.clone(),
        flags: flags.clone(),
        flags_from: flags_from.into(),
        commands: commands.clone(),
        named: named.clone(),
        original: original.clone(),
        tells: tells.clone(),
        processor: processor.clone(),
        at_ms: now_ms(),
    };
    let best_effort = best_effort(&record, original.as_ref(), original_processor.as_deref());
    let mut result = json!({
        "best_effort": best_effort,
        "result": v.word(),
        "summary": format!("{}: {why}.", match v {
            Verdict::Passed => "Passed",
            Verdict::Failed => "Failed",
            Verdict::Unconfirmed => "Unconfirmed",
            Verdict::CouldNotRun => "Couldn't run the probe",
        }) + &best_effort.as_ref().map_or_else(String::new, |b| format!(" {b}")),
        "compiler": compiler,
        "flags": flags,
        "flags_from": flags_from,
        "commands": commands,
        "named": named,
        "original": original,
        "tells": tells,
        "processor": processor,
        "original_processor": original_processor,
    });
    if p.save {
        let (Some(path), Some(mut rec)) = (path, rec) else {
            return Err(ToolError::new(
                ErrorCode::FeatureMissing,
                "The probe is recorded in toolchain.json beside the original's compiler, and there's no toolchain.json.",
            )
            .with_remediation("Run native_toolchain_identify with save first (while a build is running).")
            .with_details(result));
        };
        let mut s = rec.setup.take().unwrap_or_default();
        s.probe = Some(record);
        rec.setup = Some(s);
        let text = serde_json::to_string_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
        write_checked(ctx, &path, &text)?;
        result["saved"] = json!(format!("app/{}", accuracy::toolchain_rel(p.module.as_deref()).map_err(ToolError::invalid)?));
    }
    Ok(ToolOutput::Value(result))
}

type Probed = (Vec<String>, Option<String>, Named);

/// Compile (then assemble or link, as the catalogue says) in `run`'s folder and name the result.
fn probe(ctx: &mut Ctx<'_>, run: &Run<'_>, compiler: &FoundCompiler, prog: &CompilerProgram, flags: &[String]) -> Result<Probed, ToolError> {
    let dir = run.cwd.as_path();
    let runs = run.runs;
    let source = dir.join("probe.c");
    std::fs::write(&source, PROBE_SOURCE).map_err(|e| ToolError::io(source.display().to_string(), e))?;
    let shown_path = |p: &Path| if matches!(runs, Runs::Wsl(_)) { wsl_path(p) } else { p.display().to_string() };
    let mut commands = Vec::new();

    // Compile, with the probe's own arguments after the flags.
    let mut all_flags = flags.to_vec();
    all_flags.extend(prog.probe_args.iter().cloned());
    let compiled = dir.join(format!("probe{}", prog.output));
    let mut template = vec![compiler.program.clone()];
    template.extend(prog.compile.iter().cloned());
    let argv = command_for(&template, &all_flags, &shown_path(&source), &shown_path(&compiled));
    ctx.report(None, "Compiling the probe");
    let s = run.step(&argv, &compiled)?;
    commands.push(s.line);
    if let Some(f) = s.failed {
        return Ok((commands, Some(format!("compiling the probe failed: {f}")), (None, Vec::new(), None)));
    }
    let mut result = compiled;

    // Assembly to an object.
    if let Some(asm) = prog.assemble.as_ref().filter(|a| !a.is_empty()) {
        let object = dir.join("probe.o");
        let argv = command_for(asm, &[], &shown_path(&result), &shown_path(&object));
        let s = run.step(&argv, &object)?;
        commands.push(s.line);
        if let Some(f) = s.failed {
            return Ok((commands, Some(format!("assembling the probe failed: {f}")), (None, Vec::new(), None)));
        }
        result = object;
    }
    ctx.cancel.check()?;
    let mut named = match name_result(&result) {
        Ok(x) => x,
        Err(e) => return Ok((commands, Some(format!("the probe's result can't be read: {e}")), (None, Vec::new(), None))),
    };

    // Objects that name nothing: link them, and name the linked file.
    if named.0.is_none()
        && let Some(link) = prog.link.as_ref().filter(|l| !l.is_empty())
    {
        let linked = dir.join("probe.dll");
        let mut argv = command_for(link, &[], &shown_path(&result), &shown_path(&linked));
        argv[0] = beside(&compiler.program, &argv[0], runs);
        ctx.report(None, "Linking the probe");
        let s = run.step(&argv, &linked)?;
        commands.push(s.line);
        if let Some(f) = s.failed {
            return Ok((commands, Some(format!("linking the probe failed: {f}")), named));
        }
        named = match name_result(&linked) {
            Ok(x) => x,
            Err(e) => return Ok((commands, Some(format!("the linked probe can't be read: {e}")), named)),
        };
    }
    Ok((commands, None, named))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A result that names IDO without a version takes the release the program it ran names in
    /// its ident, and then passes against that release; another family's program is not read.
    #[test]
    fn the_probed_programs_own_ident_names_a_version_its_output_doesnt() {
        let dir = std::env::temp_dir().join(format!("craft-anything-ident-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("cc");
        std::fs::write(&program, b"ELF....@(#)$Header: IRIX 5.3:1 built 11/03/94 at h:/r $ ").unwrap();
        let found = |family: &str| FoundCompiler {
            family: family.into(),
            program: program.display().to_string(),
            runs_in: "host".into(),
            found_by: "given".into(),
            target: None,
            version: None,
            product: None,
            banner: String::new(),
            sameness: None,
        };
        let mut named = Some(tool("ido", None, None));
        let mut tells = Vec::new();
        own_ident(&found("ido"), &Runs::Host, &mut named, &mut tells);
        let n = named.unwrap();
        assert_eq!(n.version.as_deref(), Some("5.3"));
        assert!(tells[*n.because.last().unwrap()].found.contains("IRIX 5.3"));
        let any = (None, None);
        assert_eq!(verdict(Some(&tool("ido", Some("5.3"), None)), Some(&n), any).0, Verdict::Passed);
        assert_eq!(verdict(Some(&tool("ido", Some("7.1"), None)), Some(&n), any).0, Verdict::Failed);
        let mut other = Some(tool("gcc", None, None));
        own_ident(&found("gcc"), &Runs::Host, &mut other, &mut Vec::new());
        assert_eq!(other.unwrap().version, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tool(family: &str, version: Option<&str>, product: Option<&str>) -> NamedTool {
        NamedTool {
            family: family.into(),
            name: family.into(),
            version: version.map(Into::into),
            product: product.map(Into::into),
            confidence: "high".into(),
            because: Vec::new(),
        }
    }

    /// Only the original's compiler and version passes: another version or family fails, and a
    /// result that names nothing (or a version that can't be compared) is never a pass.
    #[test]
    fn only_the_originals_compiler_and_version_passes() {
        let orig = tool("msvc", Some("19.29.30139"), Some("Visual Studio 2019 16.11"));
        let any = (None, None);
        assert_eq!(verdict(Some(&orig), Some(&orig.clone()), any).0, Verdict::Passed);
        assert_eq!(verdict(Some(&orig), Some(&tool("msvc", Some("19.38.33134"), Some("Visual Studio 2022 17.8"))), any).0, Verdict::Failed);
        assert_eq!(verdict(Some(&orig), Some(&tool("clang", Some("19.29.30139"), None)), any).0, Verdict::Failed);
        assert_eq!(verdict(Some(&orig), None, any).0, Verdict::Unconfirmed);
        assert_eq!(verdict(None, Some(&orig), any).0, Verdict::Unconfirmed);
        assert_eq!(verdict(Some(&tool("codewarrior", Some("2.3.0.1"), None)), Some(&tool("codewarrior", None, None)), any).0, Verdict::Unconfirmed);
    }

    /// The right compiler and version building for another processor than the original's (x86
    /// cl for an x64 program) fails.
    #[test]
    fn the_originals_compiler_for_another_processor_fails() {
        let orig = tool("msvc", Some("19.29.30139"), Some("Visual Studio 2019 16.11"));
        assert_eq!(verdict(Some(&orig), Some(&orig.clone()), (Some("x86_64"), Some("x86"))).0, Verdict::Failed);
        assert_eq!(verdict(Some(&orig), Some(&orig.clone()), (Some("x86_64"), Some("x86_64"))).0, Verdict::Passed);
    }

    /// The tells' flags go only to a compiler of the family they were written for: SM64's are
    /// GCC's guess for an unknown compiler, and IDO refuses -mips3.
    #[test]
    fn the_tells_flags_go_only_to_their_own_family() {
        let rec = |compiler: Value| -> ToolchainRecord {
            serde_json::from_value(json!({"original": "x", "sha256": "y", "compiler": compiler, "flags": {"findings": [], "suggested": ["-mips3"]}})).unwrap()
        };
        let unknown = rec(Value::Null);
        assert!(flags_of(None, Some(&unknown), "ido").0.is_empty());
        let gcc = rec(json!({"family": "gcc", "name": "GCC", "confidence": "high"}));
        assert!(flags_of(None, Some(&gcc), "ido").0.is_empty());
        assert_eq!(flags_of(None, Some(&gcc), "gcc").0, vec!["-mips3".to_string()]);
        assert_eq!(flags_of(Some(vec!["-O1".into()]), Some(&gcc), "ido").0, vec!["-O1".to_string()]);
        // The person's flags, stated with the compiler, come before the tells' guess.
        let mut stated = gcc.clone();
        stated.stated_flags = vec!["-O1".into()];
        assert_eq!(flags_of(None, Some(&stated), "gcc").0, vec!["-O1".to_string()]);
        assert!(flags_of(None, Some(&stated), "ido").0.is_empty());
    }

    /// A probe that didn't pass lets a build go ahead only when the original's compiler is the
    /// person's word, and only for the original's processor.
    #[test]
    fn a_stated_compiler_builds_as_best_effort_for_its_own_processor_only() {
        let probe = |result: &str, processor: &str| ProbeRecord {
            result: result.into(),
            why: "the probe names IDO 7.1, another version".into(),
            program: "cc".into(),
            runs_in: "host".into(),
            flags: Vec::new(),
            flags_from: String::new(),
            commands: Vec::new(),
            named: None,
            original: None,
            tells: Vec::new(),
            processor: Some(processor.into()),
            at_ms: 0,
        };
        let original = |confidence: &str| NamedTool {
            family: "ido".into(),
            name: "IDO".into(),
            version: Some("5.3".into()),
            product: None,
            confidence: confidence.into(),
            because: vec![],
        };
        let stated = original("stated");
        for r in ["failed", "unconfirmed"] {
            assert!(best_effort(&probe(r, "mips"), Some(&stated), Some("mips")).is_some_and(|b| b.contains("person")), "{r}");
        }
        assert!(best_effort(&probe("could_not_run", "mips"), Some(&stated), Some("mips")).is_none());
        assert!(best_effort(&probe("failed", "x86_64"), Some(&stated), Some("mips")).is_none());
        assert!(best_effort(&probe("failed", "mips"), Some(&original("high")), Some("mips")).is_none());
    }

    #[test]
    fn a_host_compiler_runs_with_its_own_folder_first_on_path() {
        let env = with_own_folder(r"C:\msys64\mingw64\bin\gcc.exe", &Runs::Host, BTreeMap::new());
        let first = std::env::split_paths(env.get("PATH").unwrap()).next().unwrap();
        assert_eq!(first, PathBuf::from(r"C:\msys64\mingw64\bin"));
        let given = BTreeMap::from([("Path".to_string(), "x".to_string())]);
        assert_eq!(with_own_folder(r"C:\a\gcc.exe", &Runs::Host, given.clone()), given);
        assert!(with_own_folder("/usr/bin/gcc", &Runs::Wsl("U".into()), BTreeMap::new()).is_empty());
    }

    #[test]
    fn a_step_named_without_a_folder_runs_beside_the_compiler() {
        let host = beside(r"C:\vc\bin\CL.EXE", "link.exe", &Runs::Host);
        assert_eq!(Path::new(&host).parent(), Path::new(r"C:\vc\bin\CL.EXE").parent());
        assert_eq!(beside("/opt/ido/cc", "ld", &Runs::Wsl("U".into())), "/opt/ido/ld");
        assert_eq!(beside("/opt/ido/cc", "/usr/bin/ld", &Runs::Wsl("U".into())), "/usr/bin/ld");
    }
}

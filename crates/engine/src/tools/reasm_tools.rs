//! Partial re-assembly (instruction matching): take a program apart into one assembly file per
//! function and put it back together, checking that assembling and linking the files gives the
//! original back byte for byte. The text is `analysis::reasm`'s; this runs the assembler (Clang
//! from the engine store, or GNU binutils in WSL for MIPS), the store's `ld.lld` and
//! `llvm-objcopy`, and writes an instruction whose text doesn't assemble back to its bytes as those
//! bytes, saying how many per function.

use super::program_facts_tools::{RawLoad, analyse_side_with};
use crate::compilers::{self, Runs};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::reasm::{self, Options, Split};
use craft_anything_disasm::Mode;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Cancel, Process, printable_command};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const SPLIT_TOOL: &str = "native_reasm_split";
pub const BUILD_TOOL: &str = "native_reasm_build";

/// The split's own record in its folder.
const MANIFEST: &str = "reasm.json";
const MANIFEST_VERSION: u32 = 1;
/// The original's copy, which `.incbin` reads.
const ORIGINAL: &str = "original.bin";
/// Most files assembled in one run of the assembler.
const FILES_PER_UNIT: usize = 400;
/// Assembler runs at once.
const WORKERS: usize = 8;
const DEFAULT_SECONDS: u64 = 1_800;
const MAX_SECONDS: u64 = 7_200;
/// One program run's longest time.
const STEP_SECONDS: u64 = 900;
const DEFAULT_ROUNDS: u32 = 8;
/// Analyses again with the gaps' starts, at most.
const SEED_ROUNDS: usize = 8;
/// Most gap starts taken in one round.
const MAX_SEEDS: usize = 100_000;
const MAX_ROUNDS: u32 = 30;
const MAX_PROGRAM: u64 = 1 << 30;
/// The most of a program's output kept in an answer.
const EXCERPT: usize = 1_500;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: SPLIT_TOOL,
            title: "Split into assembly",
            summary: "Take a program apart into assembly that builds back into it (instruction matching, partial re-assembly): one GNU assembler file per function found, every other byte (headers, data, padding) copied from the original with .incbin, a linker script that puts each piece back at its address and file offset, and build.cmd/build.sh. Then builds it (Clang from the engine store for x86, x86_64, ARM and Thumb; GNU as in WSL for MIPS; the store's ld.lld and llvm-objcopy) and checks the result is byte-identical to the original (SHA-256). An instruction whose text doesn't assemble back to its own bytes is written as those bytes, and each function says how many it has. raw loads a file with no headers (a cartridge) as code at an address, with entries to start finding functions from. Writes into folder (empty, or a previous split's); runs the assembler and linker (Deep mode).",
            beginner: "Turns a program into assembly files that build back into exactly the same program.",
            toolset: Toolset::Native,
            effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<SplitParams>,
            run: native_reasm_split,
        },
        ToolSpec {
            id: BUILD_TOOL,
            title: "Build the assembly",
            summary: "Build a folder native_reasm_split wrote (after its files were changed, say) with the commands it recorded, and compare the result with the original: byte-identical or not, with the first differing offset and the function it falls in. Runs the assembler and linker (Deep mode).",
            beginner: "Builds the split program again and checks it is still the same as the original.",
            toolset: Toolset::Native,
            effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<BuildParams>,
            run: native_reasm_build,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SplitParams {
    /// Absolute path of the program.
    pub program: String,
    /// Absolute path of the folder to write (created; must be empty or hold an earlier split, whose
    /// asm and build folders are replaced).
    pub folder: String,
    /// Read a file with no headers as code (processor and the address its first byte loads at).
    #[serde(default)]
    pub raw: Option<RawLoad>,
    /// Addresses to start finding functions from (a cartridge's entry point), as 0x… hex.
    #[serde(default)]
    pub entries: Vec<String>,
    /// Name functions from the program's PDB when it is found (default true).
    #[serde(default = "yes")]
    pub debug_names: bool,
    /// Most build rounds spent finding instructions that don't assemble back (1 to 30, default 8).
    #[serde(default = "default_rounds")]
    pub rounds: u32,
    /// Time for the whole split, building included (at most 7200 seconds, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildParams {
    /// Absolute path of a folder native_reasm_split wrote.
    pub folder: String,
    /// Time for the build (at most 7200 seconds, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
}

fn yes() -> bool {
    true
}
fn default_rounds() -> u32 {
    DEFAULT_ROUNDS
}
fn default_seconds() -> u64 {
    DEFAULT_SECONDS
}

/// How a split's files are assembled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Assembler {
    /// clang or gnu-as.
    pub kind: String,
    /// The program, as the place it runs names it.
    pub program: String,
    /// host or wsl:<distribution>.
    pub runs_in: String,
    /// Arguments before `-o <object> <source>`.
    pub args: Vec<String>,
}

/// The split's record: what it came from, how it builds, and what it found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub program: String,
    pub original_sha256: String,
    pub processor: String,
    pub file_len: u64,
    pub assembler: Assembler,
    pub linker: String,
    pub objcopy: String,
    /// The output sections that make the file, in order: only these are written out, as a linker
    /// adds sections of its own (a MIPS GOT header, say).
    #[serde(default)]
    pub sections: Vec<String>,
    /// The assembler runs: each a source in build/ and its object.
    pub units: Vec<String>,
    pub functions: Vec<ManifestFunction>,
    /// Instructions written as bytes, by address.
    pub as_bytes: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestFunction {
    pub name: String,
    pub entry: u64,
    /// Where it starts in the file.
    pub file_offset: u64,
    pub end: u64,
    pub file: String,
    pub insns: u32,
    pub as_bytes: u32,
    pub data_bytes: u64,
}

fn cancel_of(ctx: &Ctx<'_>) -> Cancel {
    let c = ctx.cancel.clone();
    Arc::new(move || c.is_cancelled())
}

fn excerpt(s: &str) -> String {
    let t = s.trim();
    if t.len() <= EXCERPT {
        return t.to_string();
    }
    let mut end = EXCERPT;
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &t[..end])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The engine store's LLVM (llvm-mingw): its bin folder, with clang, ld.lld and llvm-objcopy.
fn store_llvm(store: &Path) -> Option<PathBuf> {
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let mut found: Vec<PathBuf> = std::fs::read_dir(store)
        .ok()?
        .flatten()
        .map(|e| e.path().join("bin"))
        .filter(|b| ["clang", "ld.lld", "llvm-objcopy"].iter().all(|n| b.join(format!("{n}{exe}")).is_file()))
        .collect();
    found.sort();
    found.pop()
}

/// The assembler for `mode`, and the linker and objcopy.
fn toolchain(ctx: &Ctx<'_>, mode: Mode, deadline: Instant) -> Result<Tools, ToolError> {
    let store = ctx.session.settings.engine_store_dir();
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let bin = store_llvm(&store).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, format!("Craft Anything's engine store ({}) has no LLVM with clang, ld.lld and llvm-objcopy", store.display()))
            .with_remediation("Install it with engines_compiler_install (llvmmingw2315), with the person's OK.")
    })?;
    let linker = bin.join(format!("ld.lld{exe}")).display().to_string();
    let objcopy = bin.join(format!("llvm-objcopy{exe}")).display().to_string();
    let clang = |target: &str, extra: &[&str]| Assembler {
        kind: "clang".into(),
        program: bin.join(format!("clang{exe}")).display().to_string(),
        runs_in: "host".into(),
        args: [format!("--target={target}"), "-c".into()].into_iter().chain(extra.iter().map(|s| s.to_string())).collect(),
    };
    let asm = match mode {
        Mode::X32 => clang("i686-elf", &[]),
        Mode::X64 => clang("x86_64-elf", &[]),
        Mode::T32 | Mode::A32 => clang("armv4t-none-eabi", &["-mcpu=arm7tdmi"]),
        m if m.is_mips() => {
            let (name, endian) = match m {
                Mode::Mips32 | Mode::Mips64 => ("mips-linux-gnu-as", "-EB"),
                _ => ("mipsel-linux-gnu-as", "-EL"),
            };
            let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(120));
            let (distro, path) = compilers::wsl_program(name, left, &cancel_of(ctx)).ok_or_else(|| {
                ToolError::new(ErrorCode::NotFound, format!("No WSL distribution here has {name}, which assembles MIPS"))
                    .with_remediation("Install GNU binutils for MIPS in WSL (Ubuntu: binutils-mips-linux-gnu).")
            })?;
            Assembler {
                kind: "gnu-as".into(),
                program: path,
                runs_in: format!("wsl:{distro}"),
                args: vec!["-march=vr4300".into(), "-mabi=32".into(), endian.into(), "-mno-shared".into(), "-no-pad-sections".into()],
            }
        }
        m => return Err(ToolError::invalid(format!("{} instructions can't be split into assembly yet", m.name()))),
    };
    Ok((asm, linker, objcopy))
}

/// The folder to write: absolute, and empty or an earlier split's.
fn checked_folder(folder: &str) -> Result<PathBuf, ToolError> {
    let f = PathBuf::from(folder);
    if !f.is_absolute() {
        return Err(ToolError::invalid(format!("{folder:?} is not an absolute path")).with_remediation("Pass the full path of a folder."));
    }
    if f.exists() {
        let mut entries = std::fs::read_dir(&f).map_err(|e| ToolError::io(f.display(), e))?;
        if entries.next().is_some() && !f.join(MANIFEST).is_file() {
            return Err(ToolError::invalid(format!("{} isn't empty and isn't a split's folder", f.display())).with_remediation("Pass an empty or new folder."));
        }
    }
    Ok(f)
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| ToolError::io(d.display(), e))?;
    }
    std::fs::write(path, bytes).map_err(|e| ToolError::io(path.display(), e))
}

/// One program run in the folder: its command line, and what went wrong.
struct Ran {
    line: String,
    output: String,
    failed: Option<String>,
}

fn run(argv: &[String], runs: &Runs, cwd: &Path, deadline: Instant, cancel: &Cancel) -> Result<Ran, ToolError> {
    let full = runs.command(&argv[0], &argv[1..]);
    let line = printable_command(std::ffi::OsStr::new(&full[0]), &full[1..]);
    let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(STEP_SECONDS));
    if left.is_zero() {
        return Ok(Ran { line, output: String::new(), failed: Some("there was no time left".into()) });
    }
    let c = cancel.clone();
    let res =
        Process::new(&full[0]).args(&full[1..]).cwd(cwd.to_path_buf()).timeout(left).stdout_cap(256 << 10).stderr_cap(1 << 20).cancel_when(move || c()).run();
    Ok(match res {
        Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
        Err(e) if e.code == ErrorCode::TimedOut => Ran { line, output: String::new(), failed: Some(format!("it ran out of time ({} s)", left.as_secs())) },
        Err(e) => Ran { line, output: String::new(), failed: Some(format!("it couldn't be run: {}", e.message)) },
        Ok(o) => {
            let output = format!("{}\n{}", o.stdout_text(), o.stderr_text());
            let failed = (!o.success).then(|| format!("it failed (exit {:?})", o.code));
            Ran { line, output, failed }
        }
    })
}

/// The units: assembler sources in build/ that include the split's files, a few hundred each.
fn write_units(folder: &Path, split: &Split) -> Result<Vec<String>, ToolError> {
    let files: Vec<&String> = split.files.iter().map(|(n, _)| n).collect();
    let mut units = Vec::new();
    for (i, chunk) in files.chunks(FILES_PER_UNIT).enumerate() {
        let name = format!("build/u{i:03}");
        let mut text = String::from("/* Assembles these files together */\n");
        for f in chunk {
            text.push_str(&format!("\t.include \"{f}\"\n"));
        }
        write(&folder.join(format!("{name}.s")), text.as_bytes())?;
        units.push(name);
    }
    Ok(units)
}

fn assemble_argv(asm: &Assembler, unit: &str) -> Vec<String> {
    std::iter::once(asm.program.clone()).chain(asm.args.iter().cloned()).chain(["-o".to_string(), format!("{unit}.o"), format!("{unit}.s")]).collect()
}

fn link_argv(m: &Manifest) -> Vec<String> {
    let mut v = vec![m.linker.clone(), "-T".into(), "link.ld".into(), "--no-check-sections".into(), "-o".into(), "build/out.elf".into()];
    v.extend(m.units.iter().map(|u| format!("{u}.o")));
    v
}

fn objcopy_argv(m: &Manifest) -> Vec<String> {
    let mut v = vec![m.objcopy.clone(), "-O".into(), "binary".into()];
    for s in &m.sections {
        v.push("-j".into());
        v.push(s.clone());
    }
    v.extend(["build/out.elf".into(), "build/out.bin".into()]);
    v
}

/// What an assembler said was wrong where: (file, line).
fn error_lines(output: &str) -> Vec<(String, usize)> {
    let mut v = Vec::new();
    for l in output.lines() {
        let lower = l.to_ascii_lowercase();
        if !lower.contains("error") {
            continue;
        }
        // file:line: or file:line:col:
        let mut parts = l.splitn(4, ':');
        let (Some(a), Some(b)) = (parts.next(), parts.next()) else { continue };
        // A Windows drive letter would split first; the files are relative here.
        if let Ok(n) = b.trim().parse::<usize>() {
            v.push((a.trim().replace('\\', "/"), n));
        }
    }
    v
}

/// One build: assemble every unit (several at once), link, copy out the flat file.
struct Built {
    /// Errors the assembler gave, by (file, line).
    errors: Vec<(String, usize)>,
    /// The first failing step and its output, when a step failed without line errors.
    failed: Option<(String, String)>,
    commands: Vec<String>,
}

fn build(folder: &Path, m: &Manifest, deadline: Instant, cancel: &Cancel) -> Result<Built, ToolError> {
    let runs = Runs::parse(&m.assembler.runs_in).ok_or_else(|| ToolError::invalid(format!("{:?} isn't a place to run", m.assembler.runs_in)))?;
    for u in &m.units {
        let _ = std::fs::remove_file(folder.join(format!("{u}.o")));
    }
    let _ = std::fs::remove_file(folder.join("build/out.elf"));
    let _ = std::fs::remove_file(folder.join("build/out.bin"));
    let next = AtomicUsize::new(0);
    let results: Vec<Result<Ran, ToolError>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..WORKERS.min(m.units.len().max(1)))
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some(u) = m.units.get(i) else { break };
                        mine.push((i, run(&assemble_argv(&m.assembler, u), &runs, folder, deadline, cancel)));
                    }
                    mine
                })
            })
            .collect();
        let mut all: Vec<(usize, Result<Ran, ToolError>)> = workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect();
        all.sort_by_key(|(i, _)| *i);
        all.into_iter().map(|(_, r)| r).collect()
    });
    let mut out = Built { errors: Vec::new(), failed: None, commands: Vec::new() };
    for r in results {
        let r = r?;
        out.commands.push(r.line.clone());
        let errs = error_lines(&r.output);
        if r.failed.is_some() && errs.is_empty() && out.failed.is_none() {
            out.failed = Some((r.line.clone(), format!("{}: {}", r.failed.unwrap_or_default(), excerpt(&r.output))));
        }
        out.errors.extend(errs);
    }
    if !out.errors.is_empty() || out.failed.is_some() {
        return Ok(out);
    }
    for argv in [link_argv(m), objcopy_argv(m)] {
        let r = run(&argv, &Runs::Host, folder, deadline, cancel)?;
        out.commands.push(r.line.clone());
        if let Some(f) = r.failed {
            out.failed = Some((r.line, format!("{f}: {}", excerpt(&r.output))));
            return Ok(out);
        }
    }
    Ok(out)
}

/// The instructions a linked build shows came out wrong: those that landed at their own address
/// with other bytes, or another length (the next one moved).
fn wrong_instructions(folder: &Path, split: &Split, base_img: &craft_anything_disasm::Image) -> Result<BTreeSet<u64>, ToolError> {
    let path = folder.join("build/out.elf");
    let data = std::fs::read(&path).map_err(|e| ToolError::io(path.display(), e))?;
    let bin = craft_anything_formats::parse_binary(&data).map_err(|e| ToolError::invalid(format!("the linked build can't be read: {e}")))?;
    let landed: BTreeMap<u64, u64> = bin.symbols.iter().filter_map(|s| Some((u64::from_str_radix(s.name.strip_prefix("i_")?, 16).ok()?, s.addr))).collect();
    Ok(wrong_where_landed(split, &landed, |a, l| base_img.read(a, usize::from(l)).unwrap_or(&[]) == bin.read(&data, a, usize::from(l)).unwrap_or(&[])))
}

/// The instructions that assembled wrong, from where each landed in the build (`landed`: the
/// original address to the built one) and whether its bytes there are the original's (`same`).
fn wrong_where_landed(split: &Split, landed: &BTreeMap<u64, u64>, same: impl Fn(u64, u8) -> bool) -> BTreeSet<u64> {
    let mut wrong = BTreeSet::new();
    let insns: Vec<(u64, u8)> = split.insns.iter().map(|(&a, &l)| (a, l)).collect();
    // The output section each instruction is in: within one, what lies between two instructions
    // (bytes, copied data) keeps its length, so a changed distance is the first one's length.
    let code: BTreeMap<u64, (u64, usize)> =
        split.pieces.iter().filter(|p| !matches!(p.kind, reasm::PieceKind::Copied)).map(|p| (p.vma, (p.vma + p.len, p.out))).collect();
    let out_of = |a: u64| code.range(..=a).next_back().filter(|(_, (end, _))| a < *end).map(|(_, (_, o))| *o);
    let outs: Vec<Option<usize>> = insns.iter().map(|&(a, _)| out_of(a)).collect();
    for (i, &(a, l)) in insns.iter().enumerate() {
        let Some(&at) = landed.get(&a) else { continue };
        // Another length: the next instruction in the same output section isn't as far from it
        // as in the original, wherever the two landed.
        let longer_or_shorter = insns.get(i + 1).is_some_and(|&(n, _)| {
            outs.get(i + 1).copied().flatten() == outs[i] && outs[i].is_some() && landed.get(&n).is_some_and(|&p| p.wrapping_sub(at) != n - a)
        });
        // Other bytes: only where it landed at its own address, as a moved instruction's
        // relative operands differ by design.
        let other_bytes = at == a && !same(a, l);
        if longer_or_shorter || other_bytes {
            wrong.insert(a);
        }
    }
    wrong
}

/// Where the build first differs from the original, and the function there.
fn first_difference(built: &[u8], original: &[u8], split: &Split) -> Option<Value> {
    let at = built.iter().zip(original).position(|(a, b)| a != b).or_else(|| (built.len() != original.len()).then(|| built.len().min(original.len())))?;
    let off = at as u64;
    let piece = split.pieces.iter().find(|p| off >= p.lma && off < p.lma + p.len);
    Some(json!({
        "file_offset": format!("{off:#x}"),
        "address": piece.map(|p| format!("{:#x}", p.vma + (off - p.lma))),
        "file": piece.map(|p| p.file.clone()),
        "built_len": built.len(),
        "original_len": original.len(),
    }))
}

/// The assembler, linker and objcopy a split builds with.
type Tools = (Assembler, String, String);

fn manifest_of(split: &Split, program: &str, sha: &str, tools: &Tools, units: Vec<String>, as_bytes: &BTreeSet<u64>) -> Manifest {
    let (asm, linker, objcopy) = tools;
    Manifest {
        version: MANIFEST_VERSION,
        program: program.to_string(),
        original_sha256: sha.to_string(),
        processor: split.mode.name().to_string(),
        file_len: split.file_len,
        assembler: asm.clone(),
        linker: linker.to_string(),
        objcopy: objcopy.to_string(),
        sections: split.sections.iter().map(|s| s.name.clone()).collect(),
        units,
        functions: split
            .functions
            .iter()
            .map(|f| ManifestFunction {
                name: f.name.clone(),
                entry: f.entry,
                file_offset: f.file_offset,
                end: f.end,
                file: f.file.clone(),
                insns: f.insns,
                as_bytes: f.as_bytes,
                data_bytes: f.data_bytes,
            })
            .collect(),
        as_bytes: as_bytes.iter().copied().collect(),
    }
}

/// A script that runs the recorded commands, for building without Craft Anything.
fn script(m: &Manifest) -> (String, String) {
    let runs = Runs::parse(&m.assembler.runs_in).unwrap_or(Runs::Host);
    let mut lines: Vec<Vec<String>> = m.units.iter().map(|u| runs.command(&assemble_argv(&m.assembler, u)[0], &assemble_argv(&m.assembler, u)[1..])).collect();
    lines.push(link_argv(m));
    lines.push(objcopy_argv(m));
    let quote = |a: &String| if a.contains([' ', '"', '&', '(', ')']) { format!("\"{a}\"") } else { a.clone() };
    if cfg!(windows) {
        let mut s = String::from("@echo off\r\nrem Builds the split back into the program: build\\out.bin\r\ncd /d \"%~dp0\"\r\n");
        for l in lines {
            s.push_str(&l.iter().map(quote).collect::<Vec<_>>().join(" "));
            s.push_str(" || exit /b 1\r\n");
        }
        ("build.cmd".into(), s)
    } else {
        let mut s = String::from("#!/bin/sh\n# Builds the split back into the program: build/out.bin\nset -e\ncd \"$(dirname \"$0\")\"\n");
        for l in lines {
            s.push_str(&l.iter().map(|a| format!("'{}'", a.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" "));
            s.push('\n');
        }
        ("build.sh".into(), s)
    }
}

fn write_split(folder: &Path, split: &Split) -> Result<(), ToolError> {
    for (name, text) in &split.files {
        write(&folder.join(name), text.as_bytes())?;
    }
    write(&folder.join("link.ld"), split.link_script.as_bytes())
}

fn native_reasm_split(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SplitParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be between 1 and {MAX_SECONDS}")));
    }
    if !(1..=MAX_ROUNDS).contains(&p.rounds) {
        return Err(ToolError::invalid(format!("rounds must be between 1 and {MAX_ROUNDS}")));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(p.seconds);
    let folder = checked_folder(&p.folder)?;
    let seeds: Vec<u64> = p
        .entries
        .iter()
        .map(|e| u64::from_str_radix(e.trim_start_matches("0x"), 16).map_err(|_| ToolError::invalid(format!("{e:?} isn't a hex address"))))
        .collect::<Result<_, _>>()?;
    let (mut input, mut img, mut prog, mut notes) = analyse_side_with(ctx, &p.program, MAX_PROGRAM, "original", &seeds, p.raw.as_ref(), p.debug_names)?;
    // An ELF program's unwind records name every function's range, stripped or not. Code nothing
    // calls (a library's unused functions) is found by starting where gaps in the code begin,
    // again until no gap gives a new start.
    let extents = craft_anything_formats::eh_frame::fde_ranges(&img.bin, &img.data);
    let mut all: BTreeSet<u64> = seeds.iter().copied().collect();
    let mut pending: Vec<u64> = extents.iter().map(|&(s, _)| s).collect();
    for _ in 0..SEED_ROUNDS {
        let before = all.len();
        all.extend(pending.drain(..));
        all.extend(reasm::gap_seeds(&img, &prog, &extents, MAX_SEEDS));
        if all.len() == before || Instant::now() >= deadline {
            break;
        }
        let list: Vec<u64> = all.iter().copied().collect();
        (input, img, prog, notes) = analyse_side_with(ctx, &p.program, MAX_PROGRAM, "original", &list, p.raw.as_ref(), p.debug_names)?;
    }
    let mode = img.mode.ok_or_else(|| ToolError::invalid(format!("{} code can't be decoded here", img.bin.arch_name)))?;
    // ARM and Thumb code mix in one program (a cartridge starts in ARM and runs mostly Thumb):
    // Thumb is analysed too, from the Thumb pointers the code found loads, again until no new
    // one turns up.
    let other = match (p.raw.as_ref(), mode) {
        (Some(raw), Mode::A32) => {
            let load = RawLoad { processor: "thumb".into(), base: raw.base.clone() };
            let mut from: BTreeSet<u64> = reasm::loaded_thumb_pointers(&img, &prog, MAX_SEEDS).into_iter().collect();
            let mut found = None;
            for _ in 0..SEED_ROUNDS {
                let list: Vec<u64> = from.iter().copied().collect();
                let (_, timg, tprog, _) = analyse_side_with(ctx, &p.program, MAX_PROGRAM, "original", &list, Some(&load), p.debug_names)?;
                let before = from.len();
                from.extend(reasm::loaded_thumb_pointers(&timg, &tprog, MAX_SEEDS));
                found = Some((timg, tprog));
                if from.len() == before || Instant::now() >= deadline {
                    break;
                }
            }
            found
        }
        _ => None,
    };
    let mut analyses: Vec<(&craft_anything_disasm::Image, &craft_anything_disasm::Program)> = vec![(&img, &prog)];
    if let Some((oimg, oprog)) = &other {
        analyses.push((oimg, oprog));
    }
    let tools = toolchain(ctx, mode, deadline)?;
    let cancel = cancel_of(ctx);
    std::fs::create_dir_all(&folder).map_err(|e| ToolError::io(folder.display(), e))?;
    // What an earlier split wrote goes, so no stale file is left among the new ones.
    for sub in ["asm", "build"] {
        let d = folder.join(sub);
        if d.is_dir() {
            std::fs::remove_dir_all(&d).map_err(|e| ToolError::io(d.display(), e))?;
        }
    }
    write(&folder.join(ORIGINAL), &input.bytes)?;
    let sha = hex(&Sha256::digest(&input.bytes));
    let mut opts = Options { as_bytes: BTreeSet::new(), labels: true, original: ORIGINAL.into(), extents: extents.clone() };
    let mut rounds = Vec::new();
    let mut identical = false;
    let mut stopped: Option<String> = None;
    for round in 1..=p.rounds {
        ctx.report(Some(round as f32 / (p.rounds + 1) as f32), format!("Building round {round}"));
        let split = reasm::split_modes(&analyses, &opts).map_err(ToolError::invalid)?;
        write_split(&folder, &split)?;
        let units = write_units(&folder, &split)?;
        let m = manifest_of(&split, &input.name, &sha, &tools, units, &opts.as_bytes);
        let built = build(&folder, &m, deadline, &cancel)?;
        let mut new: BTreeSet<u64> = built.errors.iter().filter_map(|k| split.lines.get(k).copied()).collect();
        if !built.errors.is_empty() && new.is_empty() {
            stopped = Some(format!("the assembler reported errors on lines that hold no instruction: {:?}", built.errors.iter().take(5).collect::<Vec<_>>()));
            break;
        }
        if new.is_empty()
            && let Some((line, why)) = &built.failed
        {
            stopped = Some(format!("{line}: {why}"));
            break;
        }
        if new.is_empty() {
            new = wrong_instructions(&folder, &split, &img)?;
            let out = std::fs::read(folder.join("build/out.bin")).unwrap_or_default();
            identical = out == *input.bytes;
            if new.is_empty() {
                rounds.push(json!({"round": round, "assembler_errors": 0, "wrong": 0, "identical": identical}));
                break;
            }
        }
        rounds.push(json!({"round": round, "assembler_errors": built.errors.len(), "written_as_bytes": new.len()}));
        let before = opts.as_bytes.len();
        opts.as_bytes.extend(new);
        if opts.as_bytes.len() == before {
            stopped = Some("a round found nothing new to write as bytes".into());
            break;
        }
        if Instant::now() >= deadline {
            stopped = Some("the time ran out".into());
            break;
        }
    }
    // The final files: without the per-instruction symbols, built once more.
    opts.labels = false;
    let split = reasm::split_modes(&analyses, &opts).map_err(ToolError::invalid)?;
    write_split(&folder, &split)?;
    let units = write_units(&folder, &split)?;
    let m = manifest_of(&split, &input.name, &sha, &tools, units, &opts.as_bytes);
    write(&folder.join(MANIFEST), &serde_json::to_vec_pretty(&m).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    let (sname, stext) = script(&m);
    write(&folder.join(sname), stext.as_bytes())?;
    let mut result = json!({});
    if stopped.is_none() {
        let built = build(&folder, &m, deadline, &cancel)?;
        result = compare(&folder, &input.bytes, &split, &built);
        identical = result["byte_identical"].as_bool().unwrap_or(false);
    }
    let total_insns: u64 = split.functions.iter().map(|f| u64::from(f.insns)).sum();
    let total_bytes: u64 = split.functions.iter().map(|f| u64::from(f.as_bytes)).sum();
    let mut worst: Vec<&reasm::SplitFunction> = split.functions.iter().filter(|f| f.as_bytes > 0).collect();
    worst.sort_by_key(|f| std::cmp::Reverse(f.as_bytes));
    let code_bytes: u64 = split.pieces.iter().filter(|p| !matches!(p.kind, reasm::PieceKind::Copied)).map(|p| p.len).sum();
    let insn_bytes: u64 = split.insns.values().map(|&l| u64::from(l)).sum();
    let summary = match (&stopped, identical) {
        (Some(why), _) => format!("Split {} into {} functions, but the build stopped: {why}", input.name, split.functions.len()),
        (None, true) => format!(
            "Split {} into {} functions; the build is byte-identical to the original. {total_bytes} of {} instructions are written as bytes.",
            input.name,
            split.functions.len(),
            total_insns + total_bytes
        ),
        (None, false) => format!("Split {} into {} functions, but the build differs from the original", input.name, split.functions.len()),
    };
    Ok(ToolOutput::Value(json!({
        "summary": summary,
        "byte_identical": identical,
        "folder": folder.display().to_string(),
        "original_sha256": sha,
        "processor": mode.name(),
        "functions": split.functions.len(),
        "instructions_as_text": total_insns,
        "instructions_as_bytes": total_bytes,
        "code_bytes": code_bytes,
        "code_bytes_in_instructions": insn_bytes,
        "worst": worst.iter().take(20).map(|f| json!({"name": f.name, "entry": format!("{:#x}", f.entry), "as_bytes": f.as_bytes, "insns": f.insns, "file": f.file})).collect::<Vec<_>>(),
        "rounds": rounds,
        "build": result,
        "assembler": m.assembler,
        "notes": split.notes.iter().cloned().chain(notes.iter().map(|n| n.message.clone())).collect::<Vec<_>>(),
        "seconds": started.elapsed().as_secs(),
    })))
}

/// The build's result against the original.
fn compare(folder: &Path, original: &[u8], split: &Split, built: &Built) -> Value {
    if let Some((line, why)) = &built.failed {
        return json!({"byte_identical": false, "failed": line, "why": why, "commands": built.commands.len()});
    }
    if !built.errors.is_empty() {
        return json!({"byte_identical": false, "assembler_errors": built.errors.iter().take(20).map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>()});
    }
    let out = std::fs::read(folder.join("build/out.bin")).unwrap_or_default();
    let same = out == original;
    json!({
        "byte_identical": same,
        "built_sha256": hex(&Sha256::digest(&out)),
        "first_difference": if same { None } else { first_difference(&out, original, split) },
        "commands": built.commands.len(),
    })
}

fn native_reasm_build(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BuildParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be between 1 and {MAX_SECONDS}")));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(p.seconds);
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid(format!("{:?} is not an absolute path", p.folder)));
    }
    let mpath = folder.join(MANIFEST);
    let raw = std::fs::read(&mpath).map_err(|e| ToolError::io(mpath.display(), e))?;
    let m: Manifest = serde_json::from_slice(&raw).map_err(|e| ToolError::invalid(format!("{} isn't a split's record: {e}", mpath.display())))?;
    if m.version != MANIFEST_VERSION {
        return Err(ToolError::invalid(format!("{} is version {}, not {MANIFEST_VERSION}", mpath.display(), m.version)));
    }
    let original = std::fs::read(folder.join(ORIGINAL)).map_err(|e| ToolError::io(folder.join(ORIGINAL).display(), e))?;
    if hex(&Sha256::digest(&original)) != m.original_sha256 {
        return Err(ToolError::invalid(format!("{} isn't the original the split was made from (its SHA-256 differs)", folder.join(ORIGINAL).display())));
    }
    let built = build(&folder, &m, deadline, &cancel_of(ctx))?;
    let out = std::fs::read(folder.join("build/out.bin")).unwrap_or_default();
    let ok = built.failed.is_none() && built.errors.is_empty();
    let same = ok && out == original;
    let first = if same || !ok {
        None
    } else {
        let at = out.iter().zip(&original).position(|(a, b)| a != b).unwrap_or(out.len().min(original.len())) as u64;
        let f = m.functions.iter().find(|f| f.file_offset <= at && at < f.file_offset + (f.end - f.entry));
        Some(json!({"file_offset": format!("{at:#x}"), "function": f.map(|f| f.name.clone())}))
    };
    let summary = if same {
        "The build is byte-identical to the original".to_string()
    } else if let Some((line, why)) = &built.failed {
        format!("The build failed at {line}: {why}")
    } else if !built.errors.is_empty() {
        format!("The assembler reported {} errors", built.errors.len())
    } else {
        "The build differs from the original".to_string()
    };
    Ok(ToolOutput::Value(json!({
        "summary": summary,
        "byte_identical": same,
        "built_sha256": hex(&Sha256::digest(&out)),
        "original_sha256": m.original_sha256,
        "assembler_errors": built.errors.iter().take(50).map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>(),
        "first_difference": first,
        "seconds": started.elapsed().as_secs(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split_of(code: Vec<u8>) -> Split {
        let img = craft_anything_disasm::Image::raw_as(std::sync::Arc::from(code), Mode::X32, 0x1000);
        let prog = craft_anything_disasm::Program::analyze(&img, &craft_anything_disasm::Limits::default(), &craft_anything_disasm::NoControl);
        match prog.map_err(|e| e.to_string()).and_then(|p| reasm::split(&img, &p, &Options { original: "o".into(), ..Options::default() })) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn only_the_instruction_that_changed_length_is_wrong() {
        // push ebp; mov ebp, esp; xor eax, eax; nop; ret
        let s = split_of(vec![0x55, 0x89, 0xE5, 0x31, 0xC0, 0x90, 0xC3]);
        // mov came out a byte longer: everything after it moved by one.
        let landed = BTreeMap::from([(0x1000, 0x1000), (0x1001, 0x1001), (0x1003, 0x1004), (0x1005, 0x1006), (0x1006, 0x1007)]);
        assert_eq!(wrong_where_landed(&s, &landed, |_, _| true), BTreeSet::from([0x1001]));
        // The moved ones' bytes differ (a relative operand would), and still only mov is wrong.
        assert_eq!(wrong_where_landed(&s, &landed, |a, _| a < 0x1003), BTreeSet::from([0x1001]));
        // In place with other bytes: that one.
        let home: BTreeMap<u64, u64> = landed.keys().map(|&a| (a, a)).collect();
        assert_eq!(wrong_where_landed(&s, &home, |a, _| a != 0x1005), BTreeSet::from([0x1005]));
    }

    #[test]
    fn assembler_errors_name_their_file_and_line() {
        let llvm = "asm/0_text/00401000_f.s:12:9: error: invalid operand\n        foo\n        ^\n";
        let gnu = "asm/0_text/00401000_f.s: Assembler messages:\nasm/0_text/00401000_f.s:7: Error: unrecognized opcode `foo'\n";
        assert_eq!(error_lines(llvm), vec![("asm/0_text/00401000_f.s".to_string(), 12)]);
        assert_eq!(error_lines(gnu), vec![("asm/0_text/00401000_f.s".to_string(), 7)]);
        assert!(error_lines("ld.lld: error: undefined symbol: x").is_empty());
    }
}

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
use craft_anything_analysis::reasm_context;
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
/// How the moved build is made, raised when a split made before can't be trusted to run: 1, code
/// only a pointer reaches is relinked too (before, a moved Windows DLL failed to start).
pub(crate) const MOVED_LAYOUT: u32 = 1;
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
/// Padding after every function in the moved build, by default and at most.
const DEFAULT_PAD: u64 = 16;
const MAX_PAD: u64 = 4096;
/// Analyses again with the gaps' starts, at most.
const SEED_ROUNDS: usize = 8;
/// Most gap starts taken in one round.
const MAX_SEEDS: usize = 100_000;
const MAX_ROUNDS: u32 = 30;
const MAX_PROGRAM: u64 = 1 << 30;
/// The most of a program's output kept in an answer.
const EXCERPT: usize = 1_500;

pub mod agree;
pub mod beside;
mod checks;
mod described;
pub mod documents;
mod first_pass;
pub mod format;
pub mod function_tests;
pub mod headers;
pub(crate) mod hybrid;
mod inlined;
pub mod inside;
pub mod jumps;
pub mod layouts;
mod library;
pub mod light;
pub mod lookup;
pub mod plain;
pub mod quick;
pub mod reads;
pub mod roadmap;
pub mod shared;
pub mod shuffle;
mod sides;
pub mod small_model;
pub mod stages;
pub mod tidy;
pub mod whole;
pub mod whole_files;
pub use first_pass::{FIRST_PASS_TOOL, FIRST_SOURCE, FOLDER as FIRST_PASS_FOLDER, first_pass_done, first_source, is_draft};
pub use library::{LIBRARY, LIBRARY_TOOL, LIBRARY_VERSION, LibraryRecord, library_entries, read_library};

pub fn specs() -> Vec<ToolSpec> {
    let mut v = vec![
        ToolSpec {
            id: SPLIT_TOOL,
            title: "Split into assembly",
            summary: "Take a program apart into assembly that builds back into it (instruction matching, partial re-assembly): one GNU assembler file per function found, every other byte (headers, data, padding) copied from the original with .incbin, a linker script that puts each piece back at its address and file offset, and build.cmd/build.sh. Then builds it (Clang from the engine store for x86, x86_64, ARM and Thumb; GNU as in WSL for MIPS; the store's ld.lld and llvm-objcopy) and checks the result is byte-identical to the original (SHA-256). An instruction whose text doesn't assemble back to its own bytes is written as those bytes, and each function says how many it has. A function whose last instruction isn't a return, a jump or a call that never returns, right before the next one, is listed as running on into it (run_on_into_the_next): it can't be built from source alone, so native_match_next leaves it in assembly. raw loads a file with no headers (a cartridge) as code at an address, with entries to start finding functions from. Writes into folder (empty, or a previous split's); runs the assembler and linker (Deep mode).",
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
    ];
    v.extend(hybrid::specs());
    v.extend(library::specs());
    v.extend(described::specs());
    v.extend(first_pass::specs());
    v.extend(function_tests::specs());
    v.extend(tidy::specs());
    v.extend(format::specs());
    v.extend(whole_files::specs());
    v.extend(documents::specs());
    v.extend(roadmap::specs());
    v.extend(shuffle::specs());
    v.extend(inside::specs());
    v.extend(whole::specs());
    v.extend(checks::specs());
    v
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
    /// Write every proven address as a symbol, so the code can move, and build the program
    /// once more with its code moved and padded (default true).
    #[serde(default = "yes", alias = "moved")]
    pub portable: bool,
    /// Bytes of padding after every function in the moved build (at most 4096, default 16).
    #[serde(default = "default_pad")]
    pub pad: u64,
    /// Write what the program says about names and types (context/context.json) and C source
    /// skeletons (include/, src/) in which every function is its assembly, and build them
    /// (default true).
    #[serde(default = "yes")]
    pub context: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildParams {
    /// Absolute path of a folder native_reasm_split wrote.
    pub folder: String,
    /// Which build: "original" (every piece at its address, compared with the original), "moved"
    /// (the code in a new place, padded after every function; portable splits of PE and ELF
    /// programs) or "skeleton" (the C skeletons compiled, then assembled and linked like the
    /// original, and compared with it). Default "original".
    #[serde(default)]
    pub layout: Option<String>,
    /// Time for the build (at most 7200 seconds, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
}

fn yes() -> bool {
    true
}
fn default_pad() -> u64 {
    DEFAULT_PAD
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

/// The functions a split of the program with this sha256 found, from the project's match folder:
/// in a cartridge most are reached only through tables, which a fresh look from its entry doesn't
/// follow (The Minish Cap's gave Ghidra 25 of the split's 8615).
pub(super) fn split_functions(ctx: &Ctx<'_>, sha256: &str) -> Vec<(u64, String)> {
    let Ok(ws) = super::build_tools::workspace(ctx) else { return Vec::new() };
    let Ok(dirs) = std::fs::read_dir(ws.app_dir().join(crate::accuracy::MATCH_DIR)) else { return Vec::new() };
    for d in dirs.flatten() {
        let Ok(text) = std::fs::read(d.path().join(MANIFEST)) else { continue };
        let Ok(m) = serde_json::from_slice::<Manifest>(&text) else { continue };
        if m.original_sha256.eq_ignore_ascii_case(sha256) {
            return m.functions.into_iter().map(|f| (f.entry, f.name)).collect();
        }
    }
    Vec::new()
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
    /// The moved build's assembler runs (in build-moved/); empty when there is none.
    #[serde(default)]
    pub moved_units: Vec<String>,
    /// How the C skeletons build, when there are some.
    #[serde(default)]
    pub skeleton: Option<SkeletonBuild>,
    /// The hybrid build's assembler runs (in build-hybrid/: the moved build's, less the functions
    /// built from C) and the C objects it links (native_reasm_hybrid).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hybrid_units: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hybrid_objects: Vec<String>,
    pub functions: Vec<ManifestFunction>,
    /// Instructions written as bytes, by address.
    pub as_bytes: Vec<u64>,
    /// The [`MOVED_LAYOUT`] the split was made with (0 before it was recorded).
    #[serde(default)]
    pub moved_layout: u32,
    /// Whether the split looked for functions that run on into the next (those made before it did
    /// are looked at when read: [`roadmap`]).
    #[serde(default)]
    pub runs_on_read: bool,
}

/// The C skeletons' build: each source compiled to assembly (`<compiler> <args> -o <unit>.s
/// <source>`), then assembled and linked like the original.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkeletonBuild {
    pub compiler: Assembler,
    pub sources: Vec<String>,
    /// build-skeleton/<name>, one per source.
    pub units: Vec<String>,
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
    /// The function it runs on into, when its end isn't a way out: it can't be built from source
    /// alone, so matching leaves it in assembly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_into: Option<u64>,
}

fn cancel_of(ctx: &Ctx<'_>) -> Cancel {
    let c = ctx.cancel.clone();
    Arc::new(move || c.is_cancelled())
}

/// The names a linker's output says are undefined, each once (ld.lld's `undefined symbol: `), as
/// the C names them: a Microsoft C++ name's `@`s are written `~` for the link.
fn undefined_in(output: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for l in output.lines() {
        if let Some(n) = l.split("undefined symbol: ").nth(1) {
            let n = n.trim().replace('~', "@");
            if !v.contains(&n) {
                v.push(n);
            }
        }
    }
    v
}

/// A compiler's output with its errors before its warnings, for an excerpt to hold them: an answer
/// of FDNY's builder made so many warnings that it was told only that it failed.
fn errors_first(output: &str) -> String {
    // All of it is shown: as the compiler wrote it, each error with what it says beside it.
    if output.trim().len() <= EXCERPT {
        return output.to_string();
    }
    let is_error = |l: &&str| [": error", ": fatal error", " error:"].iter().any(|e| l.contains(e));
    let (errors, rest): (Vec<&str>, Vec<&str>) = output.lines().partition(is_error);
    errors.into_iter().chain(rest).collect::<Vec<_>>().join("\n")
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
        Mode::Ppc32 | Mode::M68k => {
            let (names, args, package): (&[&str], &[&str], &str) = if mode == Mode::Ppc32 {
                (&["powerpc-linux-gnu-as", "powerpc-eabi-as"], &["-mgekko", "-mbig", "-no-pad-sections"], "binutils-powerpc-linux-gnu")
            } else {
                (&["m68k-linux-gnu-as", "m68k-elf-as", "m68k-apple-macos-as"], &["-m68000", "--no-pad-sections"], "binutils-m68k-linux-gnu, or Retro68")
            };
            let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(120));
            let (distro, path) = names.iter().find_map(|n| compilers::wsl_program(n, left, &cancel_of(ctx))).ok_or_else(|| {
                ToolError::new(ErrorCode::NotFound, format!("No WSL distribution here has {}, which assembles {}", names.join(" or "), mode.name()))
                    .with_remediation(format!("Install GNU binutils for it in WSL (Ubuntu: {package})."))
            })?;
            Assembler { kind: "gnu-as".into(), program: path, runs_in: format!("wsl:{distro}"), args: args.iter().map(|s| s.to_string()).collect() }
        }
        m => return Err(ToolError::invalid(format!("{} instructions can't be split into assembly yet", m.name()))),
    };
    Ok((asm, linker, objcopy))
}

/// The compiler that turns a skeleton's C into assembly for `mode`: the store's clang where it
/// has the target, else GCC for it in WSL.
fn skeleton_compiler(ctx: &Ctx<'_>, mode: Mode, deadline: Instant) -> Result<Assembler, ToolError> {
    const C_ARGS: [&str; 7] = ["-S", "-O0", "-ffreestanding", "-nostdinc", "-fno-asynchronous-unwind-tables", "-fno-ident", "-w"];
    let store = ctx.session.settings.engine_store_dir();
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let clang = |target: &str, extra: &[&str]| -> Result<Assembler, ToolError> {
        let bin = store_llvm(&store)
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Craft Anything's engine store ({}) has no LLVM with clang", store.display())))?;
        Ok(Assembler {
            kind: "clang".into(),
            program: bin.join(format!("clang{exe}")).display().to_string(),
            runs_in: "host".into(),
            // Its inline assembly passes through as written: clang would otherwise parse it and
            // print it back in its own form, with other encodings.
            args: [format!("--target={target}"), "-fno-integrated-as".into()]
                .into_iter()
                .chain(extra.iter().chain(C_ARGS.iter()).map(|s| s.to_string()))
                .collect(),
        })
    };
    match mode {
        Mode::X32 => clang("i686-elf", &[]),
        Mode::X64 => clang("x86_64-elf", &[]),
        Mode::T32 | Mode::A32 => clang("armv4t-none-eabi", &["-mcpu=arm7tdmi"]),
        m if m.is_mips() => {
            let (name, endian) = match m {
                Mode::Mips32 | Mode::Mips64 => ("mips-linux-gnu-gcc", "-EB"),
                _ => ("mipsel-linux-gnu-gcc", "-EL"),
            };
            let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(120));
            let (distro, path) = compilers::wsl_program(name, left, &cancel_of(ctx)).ok_or_else(|| {
                ToolError::new(ErrorCode::NotFound, format!("No WSL distribution here has {name}, which compiles the MIPS skeletons"))
                    .with_remediation("Install GCC for MIPS in WSL (Ubuntu: gcc-mips-linux-gnu).")
            })?;
            Ok(Assembler {
                kind: "gcc".into(),
                program: path,
                runs_in: format!("wsl:{distro}"),
                args: C_ARGS
                    .iter()
                    .map(|s| s.to_string())
                    .chain(["-mno-abicalls", "-fno-pic", "-G0", "-march=vr4300", "-mabi=32", "-mfp32", endian].map(String::from))
                    .collect(),
            })
        }
        Mode::Ppc32 | Mode::M68k => {
            let (names, args, package): (&[&str], &[&str], &str) = if mode == Mode::Ppc32 {
                (&["powerpc-linux-gnu-gcc", "powerpc-eabi-gcc"], &["-mcpu=750", "-fno-pic", "-msdata=none", "-G0"], "gcc-powerpc-linux-gnu")
            } else {
                (&["m68k-linux-gnu-gcc", "m68k-elf-gcc", "m68k-apple-macos-gcc"], &["-m68000", "-fno-pic"], "gcc-m68k-linux-gnu, or Retro68")
            };
            let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(120));
            let (distro, path) = names.iter().find_map(|n| compilers::wsl_program(n, left, &cancel_of(ctx))).ok_or_else(|| {
                ToolError::new(
                    ErrorCode::NotFound,
                    format!("No WSL distribution here has {}, which compiles the {} skeletons", names.join(" or "), mode.name()),
                )
                .with_remediation(format!("Install GCC for it in WSL (Ubuntu: {package})."))
            })?;
            Ok(Assembler {
                kind: "gcc".into(),
                program: path,
                runs_in: format!("wsl:{distro}"),
                args: C_ARGS.iter().chain(args.iter()).map(|s| s.to_string()).collect(),
            })
        }
        m => Err(ToolError::invalid(format!("no compiler for {} skeletons", m.name()))),
    }
}

/// What a module's folder holds before its split (a matching build of many modules writes them
/// first): its toolchain record, export list, library list and measured size.
const MODULE_RECORDS: &[&str] = &["toolchain.json", "exports.def", "library.json", "size.json"];

/// The folder to write: absolute, and empty, an earlier split's, or holding only its module's
/// records.
fn checked_folder(folder: &str) -> Result<PathBuf, ToolError> {
    let f = PathBuf::from(folder);
    if !f.is_absolute() {
        return Err(ToolError::invalid(format!("{folder:?} is not an absolute path")).with_remediation("Pass the full path of a folder."));
    }
    if f.exists() {
        let entries = std::fs::read_dir(&f).map_err(|e| ToolError::io(f.display(), e))?;
        let mut others = entries.filter_map(Result::ok).filter(|e| !(e.path().is_file() && MODULE_RECORDS.iter().any(|r| e.file_name() == *r)));
        if others.next().is_some() && !f.join(MANIFEST).is_file() {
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
    run_env(argv, runs, cwd, &BTreeMap::new(), deadline, cancel)
}

/// [`run`] with environment variables set for the program.
fn run_env(argv: &[String], runs: &Runs, cwd: &Path, env: &BTreeMap<String, String>, deadline: Instant, cancel: &Cancel) -> Result<Ran, ToolError> {
    let full = runs.command(&argv[0], &argv[1..]);
    let line = printable_command(std::ffi::OsStr::new(&full[0]), &full[1..]);
    let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(STEP_SECONDS));
    if left.is_zero() {
        return Ok(Ran { line, output: String::new(), failed: Some("there was no time left".into()) });
    }
    let c = cancel.clone();
    let mut proc =
        Process::new(&full[0]).args(&full[1..]).cwd(cwd.to_path_buf()).timeout(left).stdout_cap(256 << 10).stderr_cap(1 << 20).cancel_when(move || c());
    for (k, v) in env {
        proc = proc.env(k, v);
    }
    let res = proc.run();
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
fn write_units(folder: &Path, split: &Split, layout: Layout) -> Result<Vec<String>, ToolError> {
    // In the moved build the addresses outside the code are a unit of their own: assembled with
    // the code they'd be constants, and the linker would keep no relocation for a moved library's
    // base relocations to name.
    let apart = |n: &str| layout == Layout::Moved && n == reasm::ABS_FILE;
    let files: Vec<&String> =
        split.files.iter().map(|(n, _)| n).filter(|n| (layout == Layout::Moved || n.as_str() != reasm::MOVED_FILE) && !apart(n)).collect();
    let mut chunks: Vec<Vec<&String>> = files.chunks(FILES_PER_UNIT).map(<[&String]>::to_vec).collect();
    chunks.extend(split.files.iter().map(|(n, _)| n).filter(|n| apart(n)).map(|n| vec![n]));
    let mut units = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let name = format!("{}/u{i:03}", layout.dir());
        let mut text = String::from("/* Assembles these files together */\n");
        for f in chunk {
            text.push_str(&format!("\t.include \"{f}\"\n"));
        }
        write(&folder.join(format!("{name}.s")), text.as_bytes())?;
        units.push(name);
    }
    Ok(units)
}

fn assemble_argv(asm: &Assembler, unit: &str, layout: Layout) -> Vec<String> {
    // The moved build's files say what differs with `.ifdef MOVED`.
    let moved: Vec<String> = match (layout, asm.kind.as_str()) {
        (Layout::Original | Layout::Skeleton, _) => Vec::new(),
        (Layout::Moved | Layout::Hybrid, "clang") => vec!["-Wa,--defsym,MOVED=1".into()],
        (Layout::Moved | Layout::Hybrid, _) => vec!["--defsym".into(), "MOVED=1".into()],
    };
    std::iter::once(asm.program.clone())
        .chain(asm.args.iter().cloned())
        .chain(moved)
        .chain(["-o".to_string(), format!("{unit}.o"), format!("{unit}.s")])
        .collect()
}

/// `lenient`: write the output even when a reference doesn't fit (a branch out of range), as
/// the rounds that find instructions assembled to another length need it to see where each landed.
fn compile_argv(c: &Assembler, source: &str, unit: &str) -> Vec<String> {
    std::iter::once(c.program.clone()).chain(c.args.iter().cloned()).chain(["-o".to_string(), format!("{unit}.s"), source.to_string()]).collect()
}

fn link_argv(m: &Manifest, layout: Layout, lenient: bool) -> Vec<String> {
    let mut v = vec![m.linker.clone(), "-T".into(), layout.script().into(), "--no-check-sections".into(), "-o".into(), format!("{}/out.elf", layout.dir())];
    if lenient {
        v.push("--noinhibit-exec".into());
    }
    // LLVM's linker stops at twenty errors, and the names it leaves undefined are given their
    // addresses from what it says: FDNY's sub_42f280 failed on two imports that came after them.
    if Path::new(&m.linker).file_name().is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().contains("lld")) {
        v.push("--error-limit=0".into());
    }
    // The relocations it applied, kept: a moved library's base relocations are written from them.
    if matches!(layout, Layout::Moved | Layout::Hybrid) {
        v.push("--emit-relocs".into());
    }
    v.extend(layout.units(m).iter().map(|u| format!("{u}.o")));
    if layout == Layout::Hybrid {
        v.extend(m.hybrid_objects.iter().cloned());
    }
    v
}

/// The most a link's command line is given: Windows takes 32,767 characters, and one with 1,375
/// objects of FDNYFirefighter.exe's functions couldn't be started.
const LONGEST_COMMAND: usize = 24_000;

/// The link's command, with its objects in a file the linker reads (`@file`) when they'd make it
/// too long. Their names are ours: no spaces or quotes.
fn link_argv_that_fits(folder: &Path, m: &Manifest, layout: Layout, lenient: bool) -> Result<Vec<String>, ToolError> {
    let argv = link_argv(m, layout, lenient);
    if argv.iter().map(|a| a.len() + 3).sum::<usize>() <= LONGEST_COMMAND {
        return Ok(argv);
    }
    let (objects, mut rest): (Vec<String>, Vec<String>) = argv.into_iter().partition(|a| a.ends_with(".o") && a.starts_with(layout.dir()));
    let list = format!("{}/objects.txt", layout.dir());
    write(&folder.join(&list), objects.join("\n").as_bytes())?;
    rest.push(format!("@{list}"));
    Ok(rest)
}

fn objcopy_argv(m: &Manifest, layout: Layout) -> Vec<String> {
    let mut v = vec![m.objcopy.clone(), "-O".into(), "binary".into()];
    for s in m.sections.iter().map(String::as_str).chain(matches!(layout, Layout::Moved | Layout::Hybrid).then_some(".moved")) {
        v.push("-j".into());
        v.push(s.to_string());
    }
    v.extend([format!("{}/out.elf", layout.dir()), format!("{}/out.bin", layout.dir())]);
    v
}

/// Which build: every piece where it was, the code moved, the C skeletons, or the code moved with
/// some functions built from C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    Original,
    Moved,
    Skeleton,
    Hybrid,
}

impl Layout {
    fn dir(self) -> &'static str {
        match self {
            Layout::Original => "build",
            Layout::Moved => "build-moved",
            Layout::Skeleton => "build-skeleton",
            Layout::Hybrid => "build-hybrid",
        }
    }

    fn script(self) -> &'static str {
        match self {
            Layout::Original | Layout::Skeleton => "link.ld",
            Layout::Moved => "link-moved.ld",
            Layout::Hybrid => "link-hybrid.ld",
        }
    }

    fn units(self, m: &Manifest) -> &[String] {
        match self {
            Layout::Original => &m.units,
            Layout::Moved => &m.moved_units,
            Layout::Skeleton => m.skeleton.as_ref().map_or(&[], |k| &k.units),
            Layout::Hybrid => &m.hybrid_units,
        }
    }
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
    /// The names a failed link said were undefined, from its whole output: `failed` keeps only
    /// the start, and FDNY's C built with /GS never had `@__security_check_cookie@4` given, as the
    /// references to the names before it filled the excerpt.
    undefined: Vec<String>,
}

fn build(folder: &Path, m: &Manifest, layout: Layout, lenient: bool, deadline: Instant, cancel: &Cancel) -> Result<Built, ToolError> {
    let runs = Runs::parse(&m.assembler.runs_in).ok_or_else(|| ToolError::invalid(format!("{:?} isn't a place to run", m.assembler.runs_in)))?;
    let units = layout.units(m);
    for u in units {
        let _ = std::fs::remove_file(folder.join(format!("{u}.o")));
    }
    let _ = std::fs::remove_file(folder.join(format!("{}/out.elf", layout.dir())));
    let _ = std::fs::remove_file(folder.join(format!("{}/out.bin", layout.dir())));
    // The skeletons: each C file compiled to the assembly the units assemble.
    if let (Layout::Skeleton, Some(k)) = (layout, &m.skeleton) {
        let cruns = Runs::parse(&k.compiler.runs_in).ok_or_else(|| ToolError::invalid(format!("{:?} isn't a place to run", k.compiler.runs_in)))?;
        let mut out = Built { errors: Vec::new(), failed: None, commands: Vec::new(), undefined: Vec::new() };
        std::fs::create_dir_all(folder.join(layout.dir())).map_err(|e| ToolError::io(folder.join(layout.dir()).display(), e))?;
        for (src, u) in k.sources.iter().zip(&k.units) {
            let _ = std::fs::remove_file(folder.join(format!("{u}.s")));
            let r = run(&compile_argv(&k.compiler, src, u), &cruns, folder, deadline, cancel)?;
            out.commands.push(r.line.clone());
            if let Some(why) = r.failed {
                out.failed = Some((r.line, format!("{why}: {}", excerpt(&r.output))));
                return Ok(out);
            }
        }
    }
    let next = AtomicUsize::new(0);
    let results: Vec<Result<Ran, ToolError>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..WORKERS.min(units.len().max(1)))
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some(u) = units.get(i) else { break };
                        mine.push((i, run(&assemble_argv(&m.assembler, u, layout), &runs, folder, deadline, cancel)));
                    }
                    mine
                })
            })
            .collect();
        let mut all: Vec<(usize, Result<Ran, ToolError>)> = workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect();
        all.sort_by_key(|(i, _)| *i);
        all.into_iter().map(|(_, r)| r).collect()
    });
    let mut out = Built { errors: Vec::new(), failed: None, commands: Vec::new(), undefined: Vec::new() };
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
    for argv in [link_argv_that_fits(folder, m, layout, lenient)?, objcopy_argv(m, layout)] {
        let r = run(&argv, &Runs::Host, folder, deadline, cancel)?;
        out.commands.push(r.line.clone());
        if let Some(f) = r.failed {
            out.undefined = undefined_in(&r.output);
            out.failed = Some((r.line, format!("{f}: {}", excerpt(&r.output))));
            return Ok(out);
        }
    }
    if matches!(layout, Layout::Moved | Layout::Hybrid)
        && let Err(why) = moved_relocations(folder, layout)
    {
        out.failed = Some(("writing the moved code's base relocations".into(), why));
    }
    Ok(out)
}

/// A moved or hybrid PE's base relocations, rewritten to name its code where it now is: a library
/// is loaded wherever there's room, and the loader fixes only the fields its table names.
fn moved_relocations(folder: &Path, layout: Layout) -> Result<(), String> {
    let Ok(original) = std::fs::read(folder.join("original.bin")) else { return Ok(()) };
    let dir = folder.join(layout.dir());
    let elf = std::fs::read(dir.join("out.elf")).map_err(|e| format!("{}: {e}", dir.join("out.elf").display()))?;
    let mut bin = std::fs::read(dir.join("out.bin")).map_err(|e| format!("{}: {e}", dir.join("out.bin").display()))?;
    if craft_anything_analysis::reasm_pe_relocs::rewrite(&original, &elf, &mut bin)?.is_some() {
        std::fs::write(dir.join("out.bin"), &bin).map_err(|e| format!("{}: {e}", dir.join("out.bin").display()))?;
    }
    Ok(())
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

/// The most differing bytes [`differing_instructions`] looks at.
const MAX_DIFFERING: usize = 100_000;

/// The instructions holding the bytes in which a build differs from the original, by the pieces'
/// places in the file.
fn differing_instructions(built: &[u8], original: &[u8], pieces: &[reasm::Piece], insns: &BTreeMap<u64, u8>) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let by_lma: BTreeMap<u64, &reasm::Piece> = pieces.iter().map(|p| (p.lma, p)).collect();
    for off in built.iter().zip(original).enumerate().filter(|(_, (a, b))| a != b).map(|(i, _)| i as u64).take(MAX_DIFFERING) {
        let Some((_, p)) = by_lma.range(..=off).next_back().filter(|(_, p)| off < p.lma + p.len) else { continue };
        let a = p.vma + (off - p.lma);
        if let Some((&at, _)) = insns.range(..=a).next_back().filter(|(at, l)| a < **at + u64::from(**l)) {
            out.insert(at);
        }
    }
    out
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
        moved_units: Vec::new(),
        skeleton: None,
        hybrid_units: Vec::new(),
        hybrid_objects: Vec::new(),
        moved_layout: MOVED_LAYOUT,
        runs_on_read: true,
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
                runs_into: f.runs_into,
            })
            .collect(),
        as_bytes: as_bytes.iter().copied().collect(),
    }
}

/// A script that runs the recorded commands, for building without Craft Anything.
fn script(m: &Manifest, layout: Layout) -> (String, String) {
    script_with(m, layout, Vec::new())
}

/// [`script`], with `first` run before the build's own steps.
fn script_with(m: &Manifest, layout: Layout, first: Vec<Vec<String>>) -> (String, String) {
    let runs = Runs::parse(&m.assembler.runs_in).unwrap_or(Runs::Host);
    let mut lines: Vec<Vec<String>> = first;
    if let (Layout::Skeleton, Some(k)) = (layout, &m.skeleton) {
        let cruns = Runs::parse(&k.compiler.runs_in).unwrap_or(Runs::Host);
        for (src, u) in k.sources.iter().zip(&k.units) {
            let argv = compile_argv(&k.compiler, src, u);
            lines.push(cruns.command(&argv[0], &argv[1..]));
        }
    }
    lines.extend(layout.units(m).iter().map(|u| {
        let argv = assemble_argv(&m.assembler, u, layout);
        runs.command(&argv[0], &argv[1..])
    }));
    lines.push(link_argv(m, layout, false));
    lines.push(objcopy_argv(m, layout));
    let quote = |a: &String| if a.contains([' ', '"', '&', '(', ')']) { format!("\"{a}\"") } else { a.clone() };
    if cfg!(windows) {
        let mut s = format!("@echo off\r\nrem Builds the split back into the program: {}\\out.bin\r\ncd /d \"%~dp0\"\r\n", layout.dir());
        for l in lines {
            s.push_str(&l.iter().map(quote).collect::<Vec<_>>().join(" "));
            s.push_str(" || exit /b 1\r\n");
        }
        (format!("{}.cmd", layout.dir()), s)
    } else {
        let mut s = format!("#!/bin/sh\n# Builds the split back into the program: {}/out.bin\nset -e\ncd \"$(dirname \"$0\")\"\n", layout.dir());
        for l in lines {
            s.push_str(&l.iter().map(|a| format!("'{}'", a.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" "));
            s.push('\n');
        }
        (format!("{}.sh", layout.dir()), s)
    }
}

/// Removes the files an earlier split wrote in `src/` and `include/` (its skeletons, by the names
/// its record lists and the names a split gives them) and keeps the rest, such as a hybrid's C.
/// Returns what was kept, as paths under the folder.
fn clear_own_sources(folder: &Path) -> Result<Vec<String>, ToolError> {
    let old_sources: BTreeSet<String> = std::fs::read(folder.join(MANIFEST))
        .ok()
        .and_then(|raw| serde_json::from_slice::<Manifest>(&raw).ok())
        .and_then(|m| m.skeleton)
        .map(|s| s.sources.into_iter().collect())
        .unwrap_or_default();
    let mut kept = Vec::new();
    let mut dirs = vec![folder.join("src"), folder.join("include")];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let rel = path.strip_prefix(folder).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
            let skeleton_only = std::fs::read_to_string(&path).is_ok_and(|t| reasm_context::is_skeleton_text(&t));
            // Only what is still the split's own goes: a file the person has written in stays.
            if rel == "include/context.h" || skeleton_only && (split_source(&rel) || old_sources.contains(&rel) || rel.starts_with("src/")) {
                std::fs::remove_file(&path).map_err(|err| ToolError::io(path.display(), err))?;
            } else {
                kept.push(rel);
            }
        }
    }
    kept.sort();
    Ok(kept)
}

/// Whether a path under a split's folder is a name the split gives its own skeleton files.
fn split_source(rel: &str) -> bool {
    rel == "src/data.c" || rel == "include/context.h" || rel.strip_prefix("src/unit_").is_some_and(|r| r.ends_with(".c") && !r.contains('/'))
}

fn write_split(folder: &Path, split: &Split) -> Result<(), ToolError> {
    for (name, text) in &split.files {
        write(&folder.join(name), text.as_bytes())?;
    }
    if let Some(moved) = &split.moved_script {
        write(&folder.join(Layout::Moved.script()), moved.as_bytes())?;
    }
    write(&folder.join("link.ld"), split.link_script.as_bytes())
}

/// Where a code symbol's first byte is: an ARM symbol for Thumb code has bit 0 set, which only
/// says the code is Thumb.
fn code_address(mode: Mode, value: u64) -> u64 {
    if matches!(mode.name(), "arm" | "thumb") { value & !1 } else { value }
}

/// The moved build against the original: where each function went, whether every byte that
/// differs in moved code is an address field written as a symbol, whether the code's old place
/// is filled, and what else differs (only the fields the moved build rewrites should).
fn moved_check(folder: &Path, split: &Split, original: &[u8], port: &reasm::Portable) -> Result<Value, ToolError> {
    let Some((mvma, mlma)) = port.facts.moved_at else { return Ok(json!({"built": false})) };
    let dir = folder.join(Layout::Moved.dir());
    let elf = std::fs::read(dir.join("out.elf")).map_err(|e| ToolError::io(dir.join("out.elf").display(), e))?;
    let bin = craft_anything_formats::parse_binary(&elf).map_err(|e| ToolError::invalid(format!("the moved build can't be read: {e}")))?;
    let syms: BTreeMap<&str, u64> = bin.symbols.iter().map(|s| (s.name.as_str(), s.addr)).collect();
    let built = std::fs::read(dir.join("out.bin")).map_err(|e| ToolError::io(dir.join("out.bin").display(), e))?;
    let in_field = |a: u64| split.address_fields.range(..=a).next_back().is_some_and(|(&s, &w)| a < s + u64::from(w));
    let (mut moved, mut differing, mut outside) = (0usize, 0u64, 0u64);
    let mut first_outside: Option<u64> = None;
    let mut old: Vec<(u64, u64)> = Vec::new();
    for p in split.pieces.iter().filter(|p| !matches!(p.kind, reasm::PieceKind::Copied)) {
        let Some(&at) = syms.get(format!("L_{:x}", p.vma).as_str()) else { continue };
        let at = code_address(split.mode, at);
        if at == p.vma {
            continue;
        }
        moved += 1;
        old.push((p.lma, p.len));
        let off = mlma + at.wrapping_sub(mvma);
        for k in 0..p.len {
            let o = original.get((p.lma + k) as usize);
            let b = built.get((off + k) as usize);
            if o != b {
                differing += 1;
                if !in_field(p.vma + k) {
                    outside += 1;
                    first_outside.get_or_insert(p.vma + k);
                }
            }
        }
    }
    let rewritten: Vec<(u64, u64)> = port.facts.fields.iter().filter(|(_, f)| f.moved.is_some()).map(|(&o, f)| (o, u64::from(f.width))).collect();
    let in_any = |v: &[(u64, u64)], i: u64| {
        let k = v.partition_point(|&(s, _)| s <= i);
        k > 0 && i < v[k - 1].0 + v[k - 1].1
    };
    let in_data_field = |i: u64| split.data_fields.range(..=i).next_back().is_some_and(|(&s, &w)| i < s + u64::from(w));
    old.sort_unstable();
    let fill = if split.mode.is_x86() { 0xCC } else { 0 };
    let (mut not_filled, mut other) = (0u64, 0u64);
    let mut first_other: Option<u64> = None;
    for (i, &o) in original.iter().enumerate() {
        let i = i as u64;
        let b = built.get(i as usize).copied();
        if in_any(&old, i) {
            // The old place is filled, or kept as the original's code (`Facts::keep_old`).
            if b != Some(if port.facts.keep_old { o } else { fill }) {
                not_filled += 1;
            }
        } else if !in_any(&rewritten, i) && !in_data_field(i) && b != Some(o) {
            other += 1;
            first_other.get_or_insert(i);
        }
    }
    Ok(json!({
        "built": true,
        "built_sha256": hex(&Sha256::digest(&built)),
        "built_len": built.len(),
        "pad": port.pad,
        "function_ends_unpadded": split.unpadded,
        "functions_moved": moved,
        "moved_to": format!("{mvma:#x}"),
        "bytes_differing_in_moved_code": differing,
        "outside_address_fields": outside,
        "first_outside": first_outside.map(|a| format!("{a:#x}")),
        "old_place_bytes_not_filled": not_filled,
        "other_bytes_differing": other,
        "first_other_file_offset": first_other.map(|a| format!("{a:#x}")),
        "fields_rewritten": rewritten.len(),
    }))
}

fn native_reasm_split(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SplitParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be between 1 and {MAX_SECONDS}")));
    }
    if !(1..=MAX_ROUNDS).contains(&p.rounds) {
        return Err(ToolError::invalid(format!("rounds must be between 1 and {MAX_ROUNDS}")));
    }
    if p.pad > MAX_PAD {
        return Err(ToolError::invalid(format!("pad must be at most {MAX_PAD}")));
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
    // Code the container's relocated fields point to (a function only called through a pointer)
    // is a start too: left as bytes, its relative calls would keep their old distances when the
    // moved build moves what they call.
    let pointed: BTreeSet<u64> = {
        let spans = reasm::code_spans(&img);
        let in_code = |a: u64| {
            let i = spans.partition_point(|&(s, _)| s <= a);
            i > 0 && a < spans[i - 1].1
        };
        let facts = craft_anything_analysis::reasm_portable::facts(&img, &in_code);
        // The values the proven fields hold (a relocated pointer's target), and the code the
        // header's fields name.
        let mut v: BTreeSet<u64> = facts
            .sites
            .iter()
            .filter_map(|(&at, &width)| {
                let b = img.read(at, usize::from(width))?;
                match *b {
                    [b0, b1, b2, b3] => Some(u64::from(u32::from_le_bytes([b0, b1, b2, b3]))),
                    [b0, b1, b2, b3, b4, b5, b6, b7] => Some(u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])),
                    _ => None,
                }
            })
            .filter(|&a| in_code(a))
            .collect();
        v.extend(facts.names);
        v
    };
    let mut sure = all.clone();
    for _ in 0..SEED_ROUNDS {
        let before = all.len();
        all.extend(pending.drain(..));
        all.extend(reasm::gap_seeds(&img, &prog, &extents, MAX_SEEDS));
        all.extend(reasm::pointer_seeds(&img, &prog, &extents, &pointed, MAX_SEEDS));
        // Neither knows a compiler's own tables from code: the decompiler accounts for every byte.
        if p.raw.is_none() && img.mode == Some(Mode::X32) {
            let known = prog.functions.keys().filter_map(|f| u32::try_from(*f).ok()).collect();
            let missed = craft_anything_decompile::split::missed(input.bytes.to_vec(), &known);
            sure.extend(missed.iter().map(|a| u64::from(*a)));
            all.extend(missed.into_iter().map(u64::from));
        }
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
    for sub in ["asm", "build", "build-moved", "build-skeleton", "build-hybrid", "context"] {
        let d = folder.join(sub);
        if d.is_dir() {
            std::fs::remove_dir_all(&d).map_err(|e| ToolError::io(d.display(), e))?;
        }
    }
    // In src/ and include/ only the split's own files go: C written there since (a hybrid's
    // functions) stays, as a split made again would otherwise delete the work.
    let kept = clear_own_sources(&folder)?;
    write(&folder.join(ORIGINAL), &input.bytes)?;
    let sha = hex(&Sha256::digest(&input.bytes));
    // Portable: what the container proves about its addresses, for the symbols and the moved build.
    let portable = p.portable.then(|| {
        let spans = reasm::code_spans(&img);
        let in_code = |a: u64| {
            let i = spans.partition_point(|&(s, _)| s <= a);
            i > 0 && a < spans[i - 1].1
        };
        reasm::Portable { facts: craft_anything_analysis::reasm_portable::facts(&img, &in_code), pad: p.pad }
    });
    let mut opts = Options { as_bytes: BTreeSet::new(), labels: true, original: ORIGINAL.into(), extents: extents.clone(), sure, portable: portable.clone() };
    let mut rounds = Vec::new();
    let mut identical = false;
    let mut stopped: Option<String> = None;
    for round in 1..=p.rounds {
        ctx.report(Some(round as f32 / (p.rounds + 1) as f32), format!("Building round {round}"));
        let split = reasm::split_modes(&analyses, &opts).map_err(ToolError::invalid)?;
        write_split(&folder, &split)?;
        let units = write_units(&folder, &split, Layout::Original)?;
        let m = manifest_of(&split, &input.name, &sha, &tools, units, &opts.as_bytes);
        let built = build(&folder, &m, Layout::Original, true, deadline, &cancel)?;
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
            // What the labels didn't show (an instruction whose bytes the assembler writes
            // otherwise in the build without its labels): the instructions at each differing byte.
            if new.is_empty() && !identical {
                new = differing_instructions(&out, &input.bytes, &split.pieces, &split.insns);
            }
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
    let units = write_units(&folder, &split, Layout::Original)?;
    let mut m = manifest_of(&split, &input.name, &sha, &tools, units, &opts.as_bytes);
    if split.moved_script.is_some() {
        m.moved_units = write_units(&folder, &split, Layout::Moved)?;
    }
    // Context: names and types with their evidence, and skeletons in which every function is its
    // assembly.
    let mut context = Value::Null;
    if p.context {
        let cx = reasm_context::context(&analyses, &split);
        write(&folder.join("context/context.json"), &serde_json::to_vec_pretty(&cx).map_err(|e| ToolError::invalid(e.to_string()))?)?;
        let files = reasm_context::skeleton(&cx, &split, mode, &[reasm::MOVED_FILE]);
        let mut sources = Vec::new();
        let skeleton_dir = format!("{}/", reasm_context::SKELETON_DIR);
        for (name, text) in &files {
            // A file in src/ the person has written in is theirs: a split again doesn't
            // overwrite it.
            let at = folder.join(name);
            if name.starts_with("src/") && std::fs::read_to_string(&at).is_ok_and(|t| !reasm_context::is_skeleton_text(&t)) {
                continue;
            }
            write(&at, text.as_bytes())?;
            if let Some(stem) = name.strip_prefix(&skeleton_dir).and_then(|n| n.strip_suffix(".c")) {
                sources.push((name.clone(), stem.to_string()));
            }
        }
        let units: Vec<String> = sources.iter().map(|(_, stem)| format!("{}/{stem}", Layout::Skeleton.dir())).collect();
        let sources: Vec<String> = sources.into_iter().map(|(s, _)| s).collect();
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        for n in &cx.functions {
            *by_source.entry(n.source.split(" at 0x").next().unwrap_or(&n.source).split(" (").next().unwrap_or("").to_string()).or_default() += 1;
        }
        let compiler = skeleton_compiler(ctx, mode, deadline);
        context = json!({
            "written": ["context/context.json", "include/context.h", "src/"],
            "functions_named": cx.functions.len(),
            "named_by": by_source,
            "globals_named": cx.globals.len(),
            "prototypes": cx.prototypes.len(),
            "prototypes_with_arguments": cx.prototypes.iter().filter(|p| !p.params.is_empty()).count(),
            "structures": cx.structures.len(),
            "units": cx.units.len(),
            "units_named_by_evidence": cx.units.iter().filter(|u| !u.name.starts_with("unit_")).count(),
            "notes": cx.notes,
        });
        match compiler {
            Ok(c) => m.skeleton = Some(SkeletonBuild { compiler: c, sources, units }),
            Err(e) => context["skeleton"] = json!({"built": false, "why": e.to_string()}),
        }
    }
    write(&folder.join(MANIFEST), &serde_json::to_vec_pretty(&m).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    for layout in [Layout::Original, Layout::Moved, Layout::Skeleton] {
        if !layout.units(&m).is_empty() {
            let (sname, stext) = script(&m, layout);
            write(&folder.join(sname), stext.as_bytes())?;
        }
    }
    // What stays a number, for the person to check.
    let mut listed = String::from("# Numbers that may be addresses with nothing proving it, and instructions the moved build can't follow\n");
    for (a, why) in
        split.unproven.iter().map(|(a, w)| (a, format!("unproven: {w}"))).chain(split.unportable.iter().map(|(a, w)| (a, format!("not portable: {w}"))))
    {
        listed.push_str(&format!("{a:#x}\t{why}\n"));
    }
    write(&folder.join("unproven.txt"), listed.as_bytes())?;
    let mut result = json!({});
    let mut moved = Value::Null;
    if stopped.is_none() {
        let built = build(&folder, &m, Layout::Original, false, deadline, &cancel)?;
        result = compare(&folder, Layout::Original, &input.bytes, &split, &built);
        identical = result["byte_identical"].as_bool().unwrap_or(false);
        if m.skeleton.is_some() {
            let built = build(&folder, &m, Layout::Skeleton, false, deadline, &cancel)?;
            context["skeleton"] = compare(&folder, Layout::Skeleton, &input.bytes, &split, &built);
        }
        if let Some(port) = &opts.portable
            && !m.moved_units.is_empty()
        {
            let built = build(&folder, &m, Layout::Moved, false, deadline, &cancel)?;
            moved = match (&built.failed, built.errors.is_empty()) {
                (Some((line, why)), _) => json!({"built": false, "failed": line, "why": why}),
                (None, false) => json!({"built": false, "assembler_errors": built.errors.iter().take(20).map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>()}),
                (None, true) => {
                    // The moved program under the original's name, ready to run.
                    let dir = folder.join(Layout::Moved.dir());
                    let _ = std::fs::copy(dir.join("out.bin"), dir.join(&input.name));
                    moved_check(&folder, &split, &input.bytes, port)?
                }
            };
        }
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
        "run_on_into_the_next": split.functions.iter().filter_map(|f| Some(json!({"name": f.name, "entry": format!("{:#x}", f.entry), "into": format!("{:#x}", f.runs_into?)}))).collect::<Vec<_>>(),
        "instructions_as_text": total_insns,
        "instructions_as_bytes": total_bytes,
        "code_bytes": code_bytes,
        "code_bytes_in_instructions": insn_bytes,
        "worst": worst.iter().take(20).map(|f| json!({"name": f.name, "entry": format!("{:#x}", f.entry), "as_bytes": f.as_bytes, "insns": f.insns, "file": f.file})).collect::<Vec<_>>(),
        "rounds": rounds,
        "build": result,
        "context": context,
        "kept_sources": kept,
        "portable": opts.portable.as_ref().map(|_| json!({
            "labels": split.files.iter().map(|(_, t)| t.matches("\n\t.globl L_").count()).sum::<usize>(),
            "address_fields": split.address_fields.len(),
            "absolute_symbols": split.absolutes.len(),
            "unproven": split.unproven.len(),
            "not_portable": split.unportable.len(),
            "listed_in": "unproven.txt",
            "moved": moved,
        })),
        "assembler": m.assembler,
        "notes": split.notes.iter().cloned().chain(notes.iter().map(|n| n.message.clone())).collect::<Vec<_>>(),
        "seconds": started.elapsed().as_secs(),
    })))
}

/// The build's result against the original.
fn compare(folder: &Path, layout: Layout, original: &[u8], split: &Split, built: &Built) -> Value {
    if let Some((line, why)) = &built.failed {
        return json!({"byte_identical": false, "failed": line, "why": why, "commands": built.commands.len()});
    }
    if !built.errors.is_empty() {
        return json!({"byte_identical": false, "assembler_errors": built.errors.iter().take(20).map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>()});
    }
    let out = std::fs::read(folder.join(layout.dir()).join("out.bin")).unwrap_or_default();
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
    let layout = match p.layout.as_deref() {
        None | Some("original") => Layout::Original,
        Some("moved") if !m.moved_units.is_empty() => Layout::Moved,
        Some("moved") => return Err(ToolError::invalid("this split has no moved build (it isn't portable, or its program's container gets none)")),
        Some("skeleton") if m.skeleton.is_some() => Layout::Skeleton,
        Some("skeleton") => return Err(ToolError::invalid("this split has no skeletons (it was made without context, or no compiler for them was found)")),
        Some(other) => return Err(ToolError::invalid(format!("layout must be \"original\", \"moved\" or \"skeleton\", not {other:?}"))),
    };
    let built = build(&folder, &m, layout, false, deadline, &cancel_of(ctx))?;
    let out = std::fs::read(folder.join(format!("{}/out.bin", layout.dir()))).unwrap_or_default();
    let ok = built.failed.is_none() && built.errors.is_empty();
    if layout == Layout::Moved {
        // A moved build isn't the original by design: say whether it built, and where.
        let summary = if ok { format!("The moved build is {}/out.bin", layout.dir()) } else { "The moved build failed".to_string() };
        return Ok(ToolOutput::Value(json!({
            "summary": summary,
            "built": ok,
            "built_sha256": hex(&Sha256::digest(&out)),
            "failed": built.failed.map(|(l, w)| format!("{l}: {w}")),
            "assembler_errors": built.errors.iter().take(50).map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>(),
            "seconds": started.elapsed().as_secs(),
        })));
    }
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

    /// A split made again removes its own skeletons but keeps C written beside them (a hybrid's
    /// functions), which deleting all of src/ lost.
    #[test]
    fn a_split_made_again_keeps_c_that_isnt_its_own() {
        let Ok(dir) = tempfile::tempdir() else { panic!("no temporary folder") };
        let f = dir.path();
        let skeleton = "/* Camera.c: x */\n#include \"../include/context.h\"\n\n/* f */\nINCLUDE_ASM(\"asm/f.s\");\n";
        for (name, text) in [
            ("src/unit_1000.c", skeleton),
            ("src/data.c", skeleton),
            ("src/Camera.c", skeleton),
            ("src/evergame.cpp", skeleton),
            ("src/Reader.cpp", "/* Reader.cpp */\nint Reader::Read() { return 0; }\n"),
            ("src/mine.c", "int f;"),
            ("include/context.h", "x"),
            ("include/mine.h", "x"),
        ] {
            if let Err(e) = write(&f.join(name), text.as_bytes()) {
                panic!("{e}");
            }
        }
        // The record names an evidence-named skeleton.
        let record = r#"{"version":1,"program":"p","original_sha256":"","processor":"x86","file_len":0,"assembler":{"kind":"clang","program":"","runs_in":"host","args":[]},"linker":"","objcopy":"","units":[],"skeleton":{"compiler":{"kind":"clang","program":"","runs_in":"host","args":[]},"sources":["src/Camera.c"],"units":[]},"functions":[],"as_bytes":[]}"#;
        if let Err(e) = write(&f.join(MANIFEST), record.as_bytes()) {
            panic!("{e}");
        }
        let kept = match clear_own_sources(f) {
            Ok(k) => k,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(kept, ["include/mine.h", "src/Reader.cpp", "src/mine.c"], "a skeleton file written in is the person's");
        assert!(f.join("src/mine.c").is_file() && !f.join("src/Camera.c").exists() && !f.join("src/unit_1000.c").exists());
        assert!(!f.join("src/evergame.cpp").exists(), "a skeleton still only the split's goes");
    }

    /// A module's folder that holds only the records a matching build of many modules writes
    /// before its split (toolchain.json, exports.def) is split into; one holding anything else
    /// isn't.
    #[test]
    fn a_modules_folder_with_only_its_records_is_split_into() {
        let dir = crate::testing::temp_dir().join("fmifs.dll");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.display().to_string();
        assert!(checked_folder(&path).is_ok(), "empty");
        std::fs::write(dir.join("toolchain.json"), "{}").unwrap();
        std::fs::write(dir.join("exports.def"), "EXPORTS\n").unwrap();
        assert!(checked_folder(&path).is_ok(), "only its records");
        std::fs::write(dir.join("notes.txt"), "mine").unwrap();
        assert!(checked_folder(&path).is_err(), "something else");
        std::fs::remove_file(dir.join("notes.txt")).unwrap();
        std::fs::create_dir_all(dir.join("toolchain.json.d")).unwrap();
        assert!(checked_folder(&path).is_err(), "a folder isn't a record");
    }

    /// A byte the per-instruction labels didn't show still finds its instruction, by its place in
    /// the file; a byte outside any instruction finds none.
    #[test]
    fn a_differing_byte_finds_the_instruction_it_is_in() {
        let piece = reasm::Piece { lma: 0x100, vma: 0x8000_0000, len: 0x10, kind: reasm::PieceKind::Head, file: "f.s".into(), section: ".p".into(), out: 0 };
        let insns = BTreeMap::from([(0x8000_0000, 2), (0x8000_0002, 2), (0x8000_0004, 4)]);
        let original = vec![0u8; 0x120];
        let mut built = original.clone();
        built[0x103] = 1;
        built[0x10c] = 1;
        built[0x118] = 1;
        assert_eq!(differing_instructions(&built, &original, &[piece], &insns), BTreeSet::from([0x8000_0002]));
    }

    #[test]
    fn a_thumb_functions_place_is_its_first_byte() {
        let thumb = Mode::named("thumb").unwrap_or(Mode::X32);
        assert_eq!(code_address(thumb, 0x0900_03a5), 0x0900_03a4);
        assert_eq!(code_address(Mode::X32, 0x0040_1001), 0x0040_1001);
    }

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

//! Which of a split's functions are its toolchain's own library code (instruction matching): a
//! statically linked C runtime is most of a small program (minigzip is 3,139 functions, about 150
//! of them its own), and nobody rewrites it in C. A function is library code only when its
//! instructions are exactly a function's in one of the set-up compiler's own libraries (its
//! archives and start-up objects), compared as `native_instructions_compare` compares an object
//! with a linked program; `library.json` in the split's folder lists each with the library
//! function and object it equals. Nothing is taken on a name or a guess.

use super::super::build_tools::workspace;
use super::super::native_common::CtxControl;
use super::super::program_facts_tools::analyse_side_with;
use super::{Layout, MANIFEST, MAX_PROGRAM, Manifest, cancel_of};
use crate::accuracy;
use crate::compilers::Runs;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::insn_match::{self, Callees, Which};
use craft_anything_disasm::{Image, Limits, Program};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Cancel, Process};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The tool's id.
pub const LIBRARY_TOOL: &str = "native_reasm_library";
/// What it writes in the split's folder.
pub const LIBRARY: &str = "library.json";
/// 2: near versions of library functions ([`near_versions`]) are found too, with `common`. A
/// record of an older version is still read; small model mode's setup makes it again. 3: libraries
/// given have the other kind of the same runtime beside them read too ([`with_both_runtimes`]), and
/// what several have the same is the one's that has the most of the program. 4: what one library
/// has the same more than once is told apart by what is around it ([`told_apart`]).
pub const LIBRARY_VERSION: u32 = 4;
/// The most libraries read, and the largest.
const MAX_ARCHIVES: usize = 32;
const MAX_ARCHIVE: u64 = 512 << 20;
/// The most objects read across them.
const MAX_MEMBERS: usize = 60_000;
/// Shorter functions are never called library code: a few instructions (`xor eax,eax; ret`)
/// look the same whoever wrote them.
pub const MIN_INSNS: usize = 6;
/// A function found as a near version of a library one ([`near_versions`]) has at least this many
/// instructions, and at least [`NEAR_SHARE`] of them (in tenths) are the library one's, in order.
const NEAR_MIN_INSNS: usize = 24;
const NEAR_SHARE: usize = 9;
/// Functions of one library with the same instructions that are told apart, at most, and how many
/// of the program's on each side are looked at for it.
const MAX_RIVALS: usize = 64;
const AROUND: usize = 4;
/// Time for one question to the compiler (where its libraries are).
const ASK_SECONDS: u64 = 30;
const MAX_SECONDS: u64 = 7200;

fn default_seconds() -> u64 {
    1800
}

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: LIBRARY_TOOL,
        title: "Find the toolchain's library code",
        summary: "In a split (native_reasm_split), find the functions that are the toolchain's own library code (a statically linked C runtime, start-up code), so instruction matching scores the program's own code: each function whose instructions are exactly a function's in one of the set-up compiler's libraries (toolchain.json's setup; Microsoft's libcmt, libvcruntime and the Windows SDK's libucrt beside cl.exe; what gcc or clang prints for -print-file-name; agbcc's lib folder), compared as native_instructions_compare compares an object with a linked program. Functions under 6 instructions are never counted, as short ones look alike whoever wrote them. archives replaces the libraries read (any .a, .lib or .o). Writes library.json in the folder: each function with the library function and object it equals, and the libraries read. Reads files only, and asks gcc or clang where its libraries are (Deep mode).",
        beginner: "Finds which parts of a program are the compiler's own library code rather than the program's.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<LibraryParams>,
        run: native_reasm_library,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LibraryParams {
    /// Absolute path of a split's folder (with its moved build).
    pub folder: String,
    /// Libraries to read instead of the set-up compiler's: absolute paths of .a, .lib or .o files.
    #[serde(default)]
    pub archives: Option<Vec<String>>,
    /// Time for the whole search (at most 7200 seconds, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
}

/// library.json.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LibraryRecord {
    pub version: u32,
    /// The compiler whose libraries were read (its program), or `given`.
    pub compiler: String,
    pub archives: Vec<ArchiveRead>,
    /// The split's functions that are library code.
    pub functions: Vec<LibraryFunction>,
    pub at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArchiveRead {
    pub path: String,
    /// Objects read in it, and functions of at least 6 instructions found in them.
    pub members: usize,
    pub functions: usize,
    /// Why it wasn't read, when it wasn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LibraryFunction {
    /// The split's function (its entry in the original) and its name there.
    pub entry: u64,
    pub name: String,
    /// The library function it equals, the object holding it and the library.
    pub library_name: String,
    pub member: String,
    pub archive: String,
    pub insns: u32,
    /// For a near version of the library function (another build of the same library): how many
    /// of its instructions the library's has, in order. None when they are all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common: Option<u32>,
}

/// A split's library.json, when it has one this version reads.
pub fn read_library(folder: &Path) -> Option<LibraryRecord> {
    let text = std::fs::read_to_string(folder.join(LIBRARY)).ok()?;
    serde_json::from_str::<LibraryRecord>(&text).ok().filter(|r| (1..=LIBRARY_VERSION).contains(&r.version))
}

/// Of [`NEAR`] functions in a row, how many recognised ones make the start of a library's block,
/// and the most in a row not recognised that one still has: `memcpy`'s jump targets are thirty.
const NEAR: usize = 20;
const DENSE: usize = 8;
const GAP: usize = 40;

/// The functions of the split at `folder` that are library code: those recognised, and those among
/// them. A linker puts a library's objects one after another, after the program's own, so what lies
/// between recognised library functions is the library's too, in a version or shape that wasn't
/// recognised. FDNY's builder spent sessions on two of the C runtime's functions in D3DDrv.dll,
/// where half of the runtime's 370 went unrecognised.
pub fn library_entries(folder: &Path) -> BTreeSet<u64> {
    let recognised: BTreeSet<u64> = read_library(folder).map(|l| l.functions.iter().map(|f| f.entry).collect()).unwrap_or_default();
    let Ok(m) = super::hybrid::load_manifest(folder) else { return recognised };
    let mut functions: Vec<(u64, bool)> = m.functions.iter().map(|f| (f.entry, recognised.contains(&f.entry))).collect();
    functions.sort_unstable();
    let named: BTreeSet<u64> = m.functions.iter().filter(|f| !f.name.starts_with("sub_") && !f.name.starts_with("L_")).map(|f| f.entry).collect();
    let mut out = recognised;
    // One the original itself names (an export) is the program's.
    out.extend(among_library(&functions).into_iter().filter(|e| !named.contains(e)));
    out
}

/// Of `functions` in order, each recognised as library code or not, those not recognised in a block
/// of ones that are.
fn among_library(functions: &[(u64, bool)]) -> Vec<u64> {
    let known = |r: std::ops::Range<usize>| functions.get(r).unwrap_or_default().iter().filter(|(_, k)| *k).count();
    let mut out = Vec::new();
    let mut i = 0;
    while i < functions.len() {
        if !functions[i].1 || known(i..(i + NEAR).min(functions.len())) < DENSE {
            i += 1;
            continue;
        }
        // To the last recognised one before too many that aren't, or before they thin out.
        let mut last = i;
        for (j, (_, k)) in functions.iter().enumerate().skip(i + 1) {
            if j - last > GAP {
                break;
            }
            if *k && (j - last < NEAR || known(j..(j + NEAR).min(functions.len())) >= DENSE) {
                last = j;
            }
        }
        out.extend(functions[i..=last].iter().filter(|(_, k)| !k).map(|(e, _)| *e));
        i = last + 1;
    }
    out
}

/// A library function as found: its name, object and library.
/// Each object (archive, member) with its short functions: instructions and name.
type ShortOnes = HashMap<(String, String), Vec<(Vec<String>, String)>>;

#[derive(Debug, Clone)]
struct Found {
    name: String,
    member: String,
    archive: String,
}

fn native_reasm_library(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LibraryParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be between 1 and {MAX_SECONDS}")));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(p.seconds);
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid(format!("{:?} is not an absolute path", p.folder)));
    }
    let text = std::fs::read_to_string(folder.join(MANIFEST)).map_err(|e| ToolError::io(folder.join(MANIFEST).display(), e))?;
    let m: Manifest = serde_json::from_str(&text).map_err(|e| ToolError::invalid(format!("{MANIFEST} can't be read: {e}")))?;
    let moved = folder.join(Layout::Moved.dir()).join("out.elf");
    if !moved.is_file() {
        return Err(ToolError::new(ErrorCode::FeatureMissing, "This split has no moved build to compare with libraries")
            .with_remediation("Run native_reasm_split with moved (or portable) first."));
    }
    let cancel = cancel_of(ctx);
    let (compiler, archives, mut notes) = match &p.archives {
        Some(given) => {
            if given.len() > MAX_ARCHIVES {
                return Err(ToolError::invalid(format!("at most {MAX_ARCHIVES} archives")));
            }
            ("given".to_string(), with_both_runtimes(given.iter().map(PathBuf::from).collect()), Vec::new())
        }
        None => {
            let ws = workspace(ctx)?;
            let rec = accuracy::read_toolchain(&accuracy::toolchain_for_folder(&ws.app_dir(), &folder)).map_err(|e| {
                ToolError::new(ErrorCode::FeatureMissing, format!("The libraries are the set-up compiler's, and there's no toolchain.json ({e})"))
                    .with_remediation("Set a compiler up first (engines_compilers_list with save), or give archives.")
            })?;
            let found = rec.set_up_compiler().ok_or_else(|| {
                ToolError::new(ErrorCode::FeatureMissing, "toolchain.json sets up no compiler, so its libraries aren't known")
                    .with_remediation("Set one up (engines_compilers_list with save), or give archives.")
            })?;
            let runs = Runs::parse(&found.runs_in).ok_or_else(|| ToolError::invalid(format!("{:?} isn't a place to run", found.runs_in)))?;
            let (a, n) = archives_for(&found.family, &found.program, &runs, &cancel);
            (found.program, a, n)
        }
    };
    if archives.is_empty() {
        notes.push("No library of the compiler was found, so no function is counted as library code.".into());
    }

    // The library functions, by their instructions as compared.
    let ctl = CtxControl::of(ctx);
    let mixed = Callees { mixed: true, ..Callees::default() };
    // Each with the first of every library that has it.
    let mut all: HashMap<Vec<String>, Vec<Found>> = HashMap::new();
    // Runs of instructions each object has, for telling apart what several have the same.
    let mut runs: HashMap<(String, String), BTreeSet<u64>> = HashMap::new();
    // Each object's functions too short to tell apart alone, found beside one that isn't.
    let mut short: ShortOnes = HashMap::new();
    let mut read = Vec::new();
    let mut members_left = MAX_MEMBERS;
    for path in archives.iter().take(MAX_ARCHIVES) {
        ctx.cancel.check()?;
        let shown = path.display().to_string();
        if Instant::now() >= deadline || members_left == 0 {
            read.push(ArchiveRead { path: shown, members: 0, functions: 0, skipped: Some("out of time or objects".into()) });
            continue;
        }
        ctx.report(None, format!("Reading {shown}"));
        let data = match std::fs::metadata(path) {
            Ok(md) if md.len() > MAX_ARCHIVE => Err(format!("it is over {} MB", MAX_ARCHIVE >> 20)),
            Ok(_) => std::fs::read(path).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        let data = match data {
            Ok(d) => d,
            Err(why) => {
                read.push(ArchiveRead { path: shown, members: 0, functions: 0, skipped: Some(why) });
                continue;
            }
        };
        let objects = members_of(&data, members_left);
        members_left = members_left.saturating_sub(objects.len());
        let (mut members, mut functions) = (0, 0);
        for (member, bytes) in objects {
            if Instant::now() >= deadline {
                break;
            }
            ctx.cancel.check()?;
            members += 1;
            for (name, toks) in functions_of(bytes, &ctl, &mixed, 1) {
                runs.entry((shown.clone(), member.clone())).or_default().extend(runs_in(&toks));
                if toks.len() < MIN_INSNS {
                    short.entry((shown.clone(), member.clone())).or_default().push((toks, name));
                    continue;
                }
                functions += 1;
                let same = all.entry(toks).or_default();
                if same.iter().filter(|f| f.archive == shown).count() < MAX_RIVALS {
                    same.push(Found { name, member: member.clone(), archive: shown.clone() });
                }
            }
        }
        read.push(ArchiveRead { path: shown, members, functions, skipped: None });
    }

    // The split's functions, in its moved build (the original's code with labels at their starts).
    let labels = labels_in(&moved)?;
    let thumb_bit = {
        let p = m.processor.to_ascii_lowercase();
        p.contains("arm") || p.contains("thumb")
    };
    let even = |a: u64| {
        if thumb_bit { a & !1 } else { a }
    };
    let seeds: Vec<u64> = m.functions.iter().filter_map(|f| labels.get(&format!("L_{:x}", f.entry)).copied()).collect();
    let mut proven = Vec::new();
    // The split's functions not found exactly, long enough to be found as a near version.
    let mut unproven: HashMap<u64, Vec<String>> = HashMap::new();
    let mut exact: Vec<(&super::ManifestFunction, Vec<String>)> = Vec::new();
    if !all.is_empty() {
        let (_, img, prog, _) = analyse_side_with(ctx, &moved.display().to_string(), MAX_PROGRAM, "moved", &seeds, None, false)?;
        for f in &m.functions {
            ctx.cancel.check()?;
            if (f.insns as usize) < MIN_INSNS {
                continue;
            }
            let Some(at) = labels.get(&format!("L_{:x}", f.entry)).map(|a| even(*a)) else { continue };
            let Some(func) = prog.functions.get(&at) else { continue };
            let toks = insn_match::tokens(&img, &prog, func, &mixed, Which::Original);
            if toks.len() < MIN_INSNS {
                continue;
            }
            if all.contains_key(&toks) {
                exact.push((f, toks));
            } else if toks.len() >= NEAR_MIN_INSNS {
                unproven.insert(f.entry, toks);
            }
        }
        exact.sort_by_key(|(f, _)| f.entry);
        let rivals: HashMap<Vec<String>, Vec<Found>> = exact.iter().filter_map(|(_, t)| Some((t.clone(), all.get(t)?.clone()))).collect();
        let known = of_the_likeliest(all, exact.iter().map(|(_, t)| t));
        let mut near: Vec<(u64, Vec<u64>)> = Vec::new();
        for f in &m.functions {
            let func = labels.get(&format!("L_{:x}", f.entry)).and_then(|a| prog.functions.get(&even(*a)));
            near.push((f.entry, func.map(|x| runs_in(&insn_match::tokens(&img, &prog, x, &mixed, Which::Original))).unwrap_or_default()));
        }
        near.sort_by_key(|n| n.0);
        let apart = told_apart(&exact.iter().map(|(f, t)| (f.entry, t)).collect::<Vec<_>>(), &rivals, &known, &runs, &near);
        for (f, toks) in exact {
            if let Some(found) = apart.get(&f.entry).or_else(|| known.get(&toks)) {
                proven.push(LibraryFunction {
                    entry: f.entry,
                    name: f.name.clone(),
                    library_name: found.name.clone(),
                    member: found.member.clone(),
                    archive: found.archive.clone(),
                    insns: f.insns,
                    common: None,
                });
            }
        }
        // A short function beside one found, and the same as a short one of that object.
        let mut order: Vec<&super::ManifestFunction> = m.functions.iter().collect();
        order.sort_by_key(|f| f.entry);
        let side: Vec<(u64, Option<Vec<String>>)> = order
            .iter()
            .map(|f| {
                let toks = ((f.insns as usize) < MIN_INSNS)
                    .then(|| labels.get(&format!("L_{:x}", f.entry)).map(|a| even(*a)))
                    .flatten()
                    .and_then(|at| prog.functions.get(&at))
                    .map(|func| insn_match::tokens(&img, &prog, func, &mixed, Which::Original))
                    .filter(|t| !t.is_empty());
                (f.entry, toks)
            })
            .collect();
        let found: HashMap<u64, (String, String)> = proven.iter().map(|p| (p.entry, (p.archive.clone(), p.member.clone()))).collect();
        for (entry, name, (archive, member)) in by_neighbour(&side, &found, &short) {
            if let Some(f) = order.iter().find(|f| f.entry == entry) {
                proven.push(LibraryFunction { entry, name: f.name.clone(), library_name: name, member, archive, insns: f.insns, common: None });
            }
        }
        // A near version of a library function beside library code: the same library, built again.
        let entries: Vec<u64> = order.iter().map(|f| f.entry).collect();
        let lib: BTreeSet<u64> = proven.iter().map(|p| p.entry).collect();
        for (entry, found, common) in near_versions(&entries, &unproven, lib, &known) {
            if let Some(f) = order.iter().find(|f| f.entry == entry) {
                proven.push(LibraryFunction {
                    entry,
                    name: f.name.clone(),
                    library_name: found.name,
                    member: found.member,
                    archive: found.archive,
                    insns: f.insns,
                    common: Some(u32::try_from(common).unwrap_or(u32::MAX)),
                });
            }
        }
        proven.sort_by_key(|p| p.entry);
    }
    let rec = LibraryRecord { version: LIBRARY_VERSION, compiler, archives: read, functions: proven, at_ms: now_ms() };
    let text = serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    super::write(&folder.join(LIBRARY), &text)?;
    let total: u64 = m.functions.iter().map(|f| u64::from(f.insns)).sum();
    let lib: u64 = rec.functions.iter().map(|f| u64::from(f.insns)).sum();
    let summary = format!(
        "{} of {} functions are the toolchain's library code ({lib} of {total} instructions), from {} libraries read.",
        rec.functions.len(),
        m.functions.len(),
        rec.archives.iter().filter(|a| a.skipped.is_none()).count()
    );
    Ok(ToolOutput::Value(json!({
        "summary": summary,
        "library_functions": rec.functions.len(),
        "library_instructions": lib,
        "instructions": total,
        "archives": rec.archives,
        "notes": notes,
        "written": folder.join(LIBRARY).display().to_string(),
        "seconds": started.elapsed().as_secs(),
    })))
}

/// `given`, with the other kind of each of Microsoft's static runtimes among them that is beside
/// it: single-threaded and multi-threaded are two libraries, and a program is linked with one.
fn with_both_runtimes(given: Vec<PathBuf>) -> Vec<PathBuf> {
    const KINDS: [[&str; 2]; 2] = [["LIBC.LIB", "LIBCMT.LIB"], ["LIBCP.LIB", "LIBCPMT.LIB"]];
    let is = |p: &Path, name: &str| p.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(name));
    let mut out = given.clone();
    for path in &given {
        for [a, b] in KINDS {
            let other = if is(path, a) {
                b
            } else if is(path, b) {
                a
            } else {
                continue;
            };
            let beside = path.with_file_name(other);
            if beside.is_file() && !out.iter().any(|p| is(p, other)) {
                out.push(beside);
            }
        }
    }
    out
}

/// One library function for each of `all`, by its instructions: where several libraries have the
/// same, that of the one with the most of those `found` in the program. FDNY's D3DDrv.dll was
/// linked with LIBC, and compared with LIBCMT alone its fwrite was called `__fwrite_lk`, the same
/// code there, and its fclose nothing, so C that called either didn't link.
fn of_the_likeliest<'a>(all: HashMap<Vec<String>, Vec<Found>>, found: impl Iterator<Item = &'a Vec<String>>) -> HashMap<Vec<String>, Found> {
    let mut has: HashMap<String, usize> = HashMap::new();
    for same in found.filter_map(|t| all.get(t)) {
        for archive in same.iter().map(|f| &f.archive).collect::<BTreeSet<_>>() {
            *has.entry(archive.clone()).or_default() += 1;
        }
    }
    let many = |f: &Found| has.get(&f.archive).copied().unwrap_or(0);
    // The first of those with as many, so what was found before is found again.
    all.into_iter().filter_map(|(t, same)| same.into_iter().reduce(|a, b| if many(&b) > many(&a) { b } else { a }).map(|f| (t, f))).collect()
}

/// Every three instructions in a row of a function, as numbers.
fn runs_in(toks: &[String]) -> Vec<u64> {
    use std::hash::{Hash, Hasher};
    let number = |w: &[String]| {
        let mut h = std::hash::DefaultHasher::new();
        w.hash(&mut h);
        h.finish()
    };
    shape(toks).windows(3).map(number).collect()
}

/// Which library function each of `exact` (in address order, with its instructions) is, where the
/// library chosen for it (`known`) has several the same (`rivals`): the one whose object has the most
/// of what is around it in the program (`near`, every function's runs in address order), as a linker
/// keeps an object together; and of several in one object, by their order, when the program has
/// them all. Genesis.dll's acos was called `__CIasin` too, whose first six instructions are the
/// same, and C that called asin was linked to it.
fn told_apart(
    exact: &[(u64, &Vec<String>)],
    rivals: &HashMap<Vec<String>, Vec<Found>>,
    known: &HashMap<Vec<String>, Found>,
    runs: &HashMap<(String, String), BTreeSet<u64>>,
    near: &[(u64, Vec<u64>)],
) -> HashMap<u64, Found> {
    let mut out = HashMap::new();
    let mut together: BTreeMap<(&Vec<String>, String), Vec<u64>> = BTreeMap::new();
    for (entry, toks) in exact {
        let (Some(first), Some(all)) = (known.get(*toks), rivals.get(*toks)) else { continue };
        let same: Vec<&Found> = all.iter().filter(|f| f.archive == first.archive).collect();
        if same.len() < 2 {
            continue;
        }
        let at = near.partition_point(|n| n.0 < *entry);
        let around: Vec<u64> =
            near.iter().take(at + 1 + AROUND).skip(at.saturating_sub(AROUND)).filter(|n| n.0 != *entry).flat_map(|n| n.1.iter().copied()).collect();
        let has = |f: &Found| runs.get(&(f.archive.clone(), f.member.clone())).map_or(0, |r| around.iter().filter(|n| r.contains(n)).count());
        // The first of those with as many.
        let Some((_, best)) = same.iter().map(|f| (has(f), *f)).reduce(|a, b| if b.0 > a.0 { b } else { a }) else { continue };
        out.insert(*entry, best.clone());
        together.entry((*toks, best.member.clone())).or_default().push(*entry);
    }
    for ((toks, member), entries) in together {
        let own: Vec<&Found> =
            rivals.get(toks).into_iter().flatten().filter(|f| f.member == member && known.get(toks).is_some_and(|k| k.archive == f.archive)).collect();
        if own.len() == entries.len() {
            out.extend(entries.into_iter().zip(own.into_iter().cloned()));
        }
    }
    out
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The moved build's `L_<entry>` labels and where they are.
fn labels_in(elf: &Path) -> Result<BTreeMap<String, u64>, ToolError> {
    let data = std::fs::read(elf).map_err(|e| ToolError::io(elf.display(), e))?;
    let bin = craft_anything_formats::parse_binary(&data).map_err(|e| ToolError::invalid(format!("{} can't be read: {e}", elf.display())))?;
    Ok(bin.symbols.into_iter().filter(|s| s.name.starts_with("L_")).map(|s| (s.name, s.addr)).collect())
}

/// The objects in a library (an `ar` archive, Microsoft's .lib included), with their names; a
/// file that isn't an archive is one object. At most `max`.
pub(super) fn members_of(data: &[u8], max: usize) -> Vec<(String, Arc<[u8]>)> {
    use object::read::archive::ArchiveFile;
    let Ok(archive) = ArchiveFile::parse(data) else {
        return vec![("(the file)".to_string(), Arc::from(data))];
    };
    let mut out = Vec::new();
    for member in archive.members().flatten() {
        if out.len() >= max {
            break;
        }
        let name = String::from_utf8_lossy(member.name()).into_owned();
        if let Ok(bytes) = member.data(data) {
            out.push((name, Arc::from(bytes)));
        }
    }
    out
}

/// The short functions ([`MIN_INSNS`] or fewer instructions) of `side` (each function in address
/// order, with its instructions when it is short) that are library code because a neighbour is
/// (`found`: its archive and object) and that object has a short function the same: a linker keeps
/// an object's functions together. FDNY's `strstream` destructors, four instructions each, sat
/// between its recognised constructors, and C calling one failed to link.
fn by_neighbour(side: &[(u64, Option<Vec<String>>)], found: &HashMap<u64, (String, String)>, short: &ShortOnes) -> Vec<(u64, String, (String, String))> {
    let mut out = Vec::new();
    for (i, (entry, toks)) in side.iter().enumerate() {
        let Some(toks) = toks else { continue };
        let neighbours = [i.checked_sub(1), Some(i + 1)].into_iter().flatten().filter_map(|j| side.get(j)).filter_map(|(e, _)| found.get(e));
        for key in neighbours {
            if let Some((_, name)) = short.get(key).and_then(|v| v.iter().find(|(t, _)| t == toks)) {
                out.push((*entry, name.clone(), key.clone()));
                break;
            }
        }
    }
    out
}

/// The functions of `unproven` (each one's instructions) that are a near version of a library
/// function in `known`: another build of the same library, as when a program was linked with an
/// older or newer service pack of its compiler's runtime. FDNY's D3DDrv.dll has LIBCMT's
/// `___libm_error_support` two instructions shorter than the LIBCMT beside its compiler, every jump
/// after that place a byte or two nearer, so no exact comparison found it, and small model mode
/// gave a small model hours on the runtime's code. Each one found is next to library code (in
/// `entries`, the split's functions in address order, with `lib` those found already, near
/// versions included as they are found: a linker puts a library's objects together), has
/// [`NEAR_MIN_INSNS`] instructions or more, and shares [`NEAR_SHARE`] tenths of the longer one's
/// instructions with the library function, in order. Returns each with the library function and
/// how many instructions they share.
fn near_versions(
    entries: &[u64],
    unproven: &HashMap<u64, Vec<String>>,
    mut lib: BTreeSet<u64>,
    known: &HashMap<Vec<String>, Found>,
) -> Vec<(u64, Found, usize)> {
    let mut out = Vec::new();
    let mut tried: BTreeSet<u64> = BTreeSet::new();
    loop {
        let mut more = false;
        for (i, entry) in entries.iter().enumerate() {
            let Some(toks) = unproven.get(entry) else { continue };
            if lib.contains(entry) || tried.contains(entry) {
                continue;
            }
            let beside = [i.checked_sub(1), Some(i + 1)].into_iter().flatten().filter_map(|j| entries.get(j)).any(|e| lib.contains(e));
            if !beside {
                continue;
            }
            tried.insert(*entry);
            let mut best: Option<(usize, &Found)> = None;
            for (k, found) in known {
                let longer = k.len().max(toks.len());
                if k.len().abs_diff(toks.len()) * 10 > longer * (10 - NEAR_SHARE) {
                    continue;
                }
                let (common, whole) = insn_match::common_length(&shape(toks), &shape(k));
                let better = best.is_none_or(|(c, f)| common > c || (common == c && found.name < f.name));
                if whole && common * 10 >= longer * NEAR_SHARE && better {
                    best = Some((common, found));
                }
            }
            if let Some((common, found)) = best {
                lib.insert(*entry);
                out.push((*entry, found.clone(), common));
                more = true;
            }
        }
        if !more {
            return out;
        }
    }
}

/// Instructions without where their jumps go (`jne @41` is `jne @`): the comparison names a jump's
/// target by its instruction's index, so in a near version with an instruction more or fewer every
/// jump past that place differs. ___libm_error_support, mostly a chain of compares and jumps, had
/// too few the same to be found with them.
fn shape(toks: &[String]) -> Vec<String> {
    toks.iter()
        .map(|t| {
            let mut out = String::with_capacity(t.len());
            let mut after_at = false;
            for c in t.chars() {
                if after_at && c.is_ascii_digit() {
                    continue;
                }
                after_at = c == '@';
                out.push(c);
            }
            out
        })
        .collect()
}

/// An object's functions of at least `min` instructions, as compared with a linked program.
/// Anything that isn't an object the readers know (an import entry) has none.
pub(super) fn functions_of(bytes: Arc<[u8]>, ctl: &dyn craft_anything_disasm::Control, mixed: &Callees, min: usize) -> Vec<(String, Vec<String>)> {
    let Ok(bin) = craft_anything_formats::parse_binary(&bytes) else { return Vec::new() };
    let img = Image::from_binary(bytes, bin);
    if img.mode.is_none() {
        return Vec::new();
    }
    let Ok(prog) = Program::analyze(&img, &Limits::default(), ctl) else { return Vec::new() };
    prog.functions
        .values()
        .filter(|f| f.thunk_of.is_none())
        .filter_map(|f| {
            let t = insn_match::tokens(&img, &prog, f, mixed, Which::Rebuild);
            (t.len() >= min.max(1)).then(|| (f.name.clone(), t))
        })
        .collect()
}

/// The libraries a compiler links a program with by default, where they can be found, and notes.
fn archives_for(family: &str, program: &str, runs: &Runs, cancel: &Cancel) -> (Vec<PathBuf>, Vec<String>) {
    match family {
        "msvc" => msvc_archives(Path::new(program)),
        "gcc" | "clang" => gnu_archives(program, runs, cancel),
        "agbcc" => {
            let dir = host_path(program, runs).and_then(|p| p.parent().map(Path::to_path_buf));
            let found: Vec<PathBuf> = dir.iter().flat_map(|d| [d.join("lib"), d.join("..").join("lib")]).flat_map(|l| files_with(&l, &["a"])).collect();
            let note = if found.is_empty() { vec!["agbcc's lib folder (libgcc.a, libc.a) wasn't found beside it.".to_string()] } else { Vec::new() };
            (found, note)
        }
        other => (Vec::new(), vec![format!("Where {other}'s libraries are isn't known; give them as archives.")]),
    }
}

/// Microsoft's static C runtime beside cl.exe (`…\MSVC\<version>\bin\Host<h>\<target>\cl.exe`
/// has `…\MSVC\<version>\lib\<target>`), and the Windows SDK's static UCRT for the same target;
/// for an old Visual C++ (`<root>\BIN\CL.EXE`), every library in `<root>\LIB`.
fn msvc_archives(cl: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let target = cl.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let version_root = cl.parent().and_then(Path::parent).and_then(Path::parent).and_then(Path::parent);
    let modern = version_root.map(|r| r.join("lib").join(&target)).filter(|d| d.is_dir());
    if let Some(lib) = modern {
        for n in ["libcmt.lib", "libvcruntime.lib", "libcpmt.lib", "libconcrt.lib", "oldnames.lib", "legacy_stdio_definitions.lib"] {
            let p = lib.join(n);
            if p.is_file() {
                out.push(p);
            }
        }
        match newest_ucrt(&target) {
            Some(u) => out.push(u),
            None => notes.push(format!("The Windows SDK's libucrt.lib for {target} wasn't found, so the UCRT's functions aren't counted as library code.")),
        }
    } else if let Some(root) = cl.parent().filter(|b| b.file_name().is_some_and(|n| n.eq_ignore_ascii_case("bin"))).and_then(Path::parent) {
        out.extend(files_with(&root.join("lib"), &["lib"]));
        out.extend(files_with(&root.join("LIB"), &["lib"]));
        out.dedup();
    }
    if out.is_empty() {
        notes.push(format!("No library was found beside {}.", cl.display()));
    }
    (out, notes)
}

/// The newest Windows SDK's static UCRT for `target` (x86, x64, arm64).
fn newest_ucrt(target: &str) -> Option<PathBuf> {
    let base = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let lib = base.join("Windows Kits").join("10").join("Lib");
    let mut versions: Vec<(Vec<u32>, PathBuf)> = std::fs::read_dir(&lib)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let v: Vec<u32> = name.split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u32>>>()?;
            let p = e.path().join("ucrt").join(target).join("libucrt.lib");
            p.is_file().then_some((v, p))
        })
        .collect();
    versions.sort();
    versions.pop().map(|(_, p)| p)
}

/// What gcc or clang links by default: each of its libraries and start-up objects it names for
/// `-print-file-name`.
fn gnu_archives(program: &str, runs: &Runs, cancel: &Cancel) -> (Vec<PathBuf>, Vec<String>) {
    const NAMES: &[&str] = &[
        "libc.a",
        "libc_nonshared.a",
        "libm.a",
        "libgcc.a",
        "libgcc_eh.a",
        "crt1.o",
        "Scrt1.o",
        "crti.o",
        "crtn.o",
        "crtbegin.o",
        "crtbeginS.o",
        "crtend.o",
        "crtendS.o",
        "crt2.o",
        "libmingw32.a",
        "libmingwex.a",
        "libmsvcrt.a",
        "libucrt.a",
    ];
    let mut out = Vec::new();
    let mut notes = Vec::new();
    for n in NAMES {
        let argv = runs.command(program, &[format!("-print-file-name={n}")]);
        let c = cancel.clone();
        let res = Process::new(&argv[0]).args(&argv[1..]).timeout(Duration::from_secs(ASK_SECONDS)).stdout_cap(64 << 10).cancel_when(move || c()).run();
        let Ok(o) = res else {
            notes.push(format!("{program} couldn't be asked where {n} is."));
            break;
        };
        let said = o.stdout_text().trim().to_string();
        // A name it doesn't have comes back as itself.
        if said.is_empty() || said == *n {
            continue;
        }
        if let Some(p) = host_path(&said, runs).filter(|p| p.is_file())
            && !out.contains(&p)
        {
            out.push(p);
        }
    }
    (out, notes)
}

/// A path a compiler printed, as this computer opens it (a WSL path through `\\wsl.localhost`).
fn host_path(p: &str, runs: &Runs) -> Option<PathBuf> {
    match runs {
        Runs::Host => Some(PathBuf::from(p)),
        Runs::Wsl(d) => p.starts_with('/').then(|| PathBuf::from(format!(r"\\wsl.localhost\{d}{}", p.replace('/', "\\")))),
    }
}

/// The files in `dir` with one of these extensions (any case), sorted.
fn files_with(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| exts.iter().any(|e| x.eq_ignore_ascii_case(e))))
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::write::{Object as WObject, StandardSection, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};

    /// An x86-64 ELF object with one function of these bytes.
    fn object_with(name: &str, code: &[u8]) -> Vec<u8> {
        let mut o = WObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
        let text = o.section_id(StandardSection::Text);
        let at = o.append_section_data(text, code, 16);
        o.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: at,
            size: code.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        o.write().unwrap_or_default()
    }

    /// A GNU archive of these members.
    fn archive(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", format!("{name}/"), 0, 0, 0, 644, data.len());
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    /// Each object of an archive is read with its name, its functions of six or more
    /// instructions come out, and the same code in two objects compares the same; a short one
    /// doesn't count, and a file that isn't an archive is one object.
    #[test]
    fn a_librarys_objects_give_their_functions_as_compared() {
        // push rbp; mov rbp,rsp; mov eax,1; add eax,2; imul eax,eax,3; pop rbp; ret
        let long = [0x55, 0x48, 0x89, 0xe5, 0xb8, 1, 0, 0, 0, 0x83, 0xc0, 2, 0x6b, 0xc0, 3, 0x5d, 0xc3];
        let short = [0x31, 0xc0, 0xc3];
        let a = archive(&[("a.o", object_with("adder", &long)), ("b.o", object_with("zero", &short)), ("c.o", object_with("again", &long))]);
        let members = members_of(&a, 100);
        assert_eq!(members.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["a.o", "b.o", "c.o"]);
        let ctl = craft_anything_disasm::NoControl;
        let mixed = Callees { mixed: true, ..Callees::default() };
        let fns: Vec<Vec<(String, Vec<String>)>> = members.into_iter().map(|(_, b)| functions_of(b, &ctl, &mixed, MIN_INSNS)).collect();
        assert_eq!(fns[0].len(), 1, "{:?}", fns[0]);
        assert!(fns[1].is_empty(), "under six instructions");
        assert_eq!(fns[0][0].1, fns[2][0].1, "the same code compares the same");
        assert_eq!(members_of(&a, 2).len(), 2, "bounded");
        assert_eq!(members_of(&object_with("adder", &long), 10).len(), 1, "a lone object");
        assert!(functions_of(Arc::from(&b"not an object"[..]), &ctl, &mixed, MIN_INSNS).is_empty());
    }

    /// Microsoft's libraries are found beside cl.exe's version folder, for its target.
    /// A short function is library code only beside one that is, and only when that one's object
    /// has a short function the same.
    #[test]
    fn what_two_runtimes_share_is_the_likelier_ones() {
        let toks = |s: &str| vec![s.to_string()];
        let of = |name: &str, archive: &str| Found { name: name.into(), member: "m.obj".into(), archive: archive.into() };
        let all = HashMap::from([
            (toks("write"), vec![of("__fwrite_lk", "LIBCMT.LIB"), of("_fwrite", "LIBC.LIB")]),
            (toks("close"), vec![of("_fclose", "LIBC.LIB")]),
            (toks("lock"), vec![of("__lock", "LIBCMT.LIB")]),
        ]);
        let (write, close) = (toks("write"), toks("close"));
        assert_eq!(of_the_likeliest(all.clone(), [&write, &close].into_iter())[&write].name, "_fwrite");
        assert_eq!(of_the_likeliest(all, [&write].into_iter())[&write].name, "__fwrite_lk", "nothing says which: the first");
        let d = tempfile::tempdir().unwrap();
        for n in ["LIBC.LIB", "LIBCMT.LIB", "MSVCRT.LIB"] {
            std::fs::write(d.path().join(n), "").unwrap();
        }
        let p = |n: &str| d.path().join(n);
        assert_eq!(with_both_runtimes(vec![p("libcmt.lib"), p("MSVCRT.LIB")]), [p("libcmt.lib"), p("MSVCRT.LIB"), p("LIBC.LIB")]);
        assert_eq!(with_both_runtimes(vec![p("LIBC.LIB"), p("LIBCMT.LIB")]).len(), 2);
    }

    #[test]
    fn functions_a_library_has_the_same_are_told_apart_by_what_is_around_them() {
        let t = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let of = |name: &str, member: &str| Found { name: name.into(), member: member.into(), archive: "LIBC.LIB".into() };
        let (wrapper, twin) = (t("sub fst call call add ret"), t("push call mov pop ret nop"));
        let (sine, cosine) = (t("fld fabs fsub fpatan"), t("fld fchs fadd fsqrt"));
        let rivals = HashMap::from([
            (wrapper.clone(), vec![of("__CIasin", "asin.obj"), of("__CIacos", "acos.obj")]),
            (twin.clone(), vec![of("__ld12tod", "x.obj"), of("__ld12tof", "x.obj")]),
        ]);
        let known: HashMap<_, _> = rivals.iter().map(|(k, v)| (k.clone(), v[0].clone())).collect();
        let key = |m: &str| ("LIBC.LIB".to_string(), m.to_string());
        let runs = HashMap::from([(key("asin.obj"), runs_in(&sine).into_iter().collect()), (key("acos.obj"), runs_in(&cosine).into_iter().collect())]);
        let far = |from: u64| (0..6).map(move |k| (from + k, Vec::new()));
        let near: Vec<(u64, Vec<u64>)> = [(0x10, Vec::new()), (0x11, runs_in(&sine))]
            .into_iter()
            .chain(far(0x12))
            .chain([(0x20, Vec::new()), (0x21, runs_in(&cosine))])
            .chain(far(0x22))
            .collect();
        let exact = [(0x10, &wrapper), (0x20, &wrapper), (0x24, &twin), (0x25, &twin)];
        let out = told_apart(&exact, &rivals, &known, &runs, &near);
        let names: Vec<&str> = exact.iter().map(|(e, _)| out[e].name.as_str()).collect();
        assert_eq!(names, ["__CIasin", "__CIacos", "__ld12tod", "__ld12tof"]);
        // With only one of two in one object, nothing says which.
        let out = told_apart(&exact[..3], &rivals, &known, &runs, &near);
        assert_eq!(out[&0x24].name, "__ld12tod");
    }

    #[test]
    fn a_short_function_is_known_by_its_neighbour() {
        let t = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let key = ("LIBCI.LIB".to_string(), "strstrea.obj".to_string());
        let found = HashMap::from([(0x10, key.clone())]);
        let short = HashMap::from([(key.clone(), vec![(t("lea jmp"), "??1strstream@@UAE@XZ".to_string())])]);
        let side = vec![(0x10, None), (0x20, Some(t("lea jmp"))), (0x30, Some(t("lea jmp"))), (0x40, Some(t("xor ret")))];
        let out = by_neighbour(&side, &found, &short);
        assert_eq!(out, [(0x20, "??1strstream@@UAE@XZ".to_string(), key)], "only the one beside it, and only the same");
    }

    /// A function most of whose instructions are a library function's, in order, is a near version
    /// of it when it sits beside library code, whether that was found exactly or as a near version
    /// itself; one with too few of them, or nowhere near library code, isn't.
    #[test]
    fn a_near_version_of_a_library_function_is_found_beside_library_code() {
        // Every fourth instruction a jump three on, by its index.
        let body = |n: usize, tag: &str| (0..n).map(|i| if i % 4 == 0 { format!("jmp @{}", i + 3) } else { format!("{tag} {i}") }).collect::<Vec<String>>();
        let found = |name: &str| Found { name: name.into(), member: "m.obj".into(), archive: "LIBCMT.LIB".into() };
        let (a, b) = (body(40, "a"), body(40, "b"));
        let known = HashMap::from([(a.clone(), found("_a")), (b.clone(), found("_b"))]);
        // Two instructions fewer, so every jump past them goes to an index two less.
        let mut a2 = a.clone();
        a2.drain(10..12);
        for t in &mut a2 {
            if let Some(k) = t.strip_prefix("jmp @").and_then(|k| k.parse::<usize>().ok()).filter(|k| *k >= 12) {
                *t = format!("jmp @{}", k - 2);
            }
        }
        let mut b2 = b.clone();
        b2.truncate(30);
        let entries = [0x10, 0x20, 0x30, 0x40, 0x50];
        // 0x20 is beside 0x10 (found exactly); 0x30, the same as b at 0x20's place, only after it.
        let unproven = HashMap::from([(0x20, a2.clone()), (0x30, b.clone()), (0x50, a2)]);
        let out = near_versions(&entries, &unproven, BTreeSet::from([0x10]), &known);
        let got: Vec<(u64, &str)> = out.iter().map(|(e, f, _)| (*e, f.name.as_str())).collect();
        assert_eq!(got, [(0x20, "_a"), (0x30, "_b")], "0x50 is nowhere near library code");
        assert!(out.first().is_some_and(|(_, _, c)| *c < a.len()), "a near version says it isn't all the same");
        // Too little in common: not found.
        let unproven = HashMap::from([(0x20, b2)]);
        assert!(near_versions(&entries, &unproven, BTreeSet::from([0x10]), &known).is_empty());
    }

    #[test]
    fn msvcs_libraries_are_found_beside_its_compiler() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let ver = d.path().join("MSVC").join("14.29.30133");
        let bin = ver.join("bin").join("Hostx64").join("x86");
        let lib = ver.join("lib").join("x86");
        std::fs::create_dir_all(&bin).unwrap_or_default();
        std::fs::create_dir_all(&lib).unwrap_or_default();
        for n in ["libcmt.lib", "libvcruntime.lib", "msvcrt.lib"] {
            std::fs::write(lib.join(n), b"!<arch>\n").unwrap_or_default();
        }
        let (found, _) = msvc_archives(&bin.join("cl.exe"));
        let names: Vec<String> = found.iter().filter_map(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).filter(|n| n != "libucrt.lib").collect();
        assert_eq!(names, ["libcmt.lib", "libvcruntime.lib"], "the static runtime, not the DLL's import library");
        // An old Visual C++: every library in its LIB folder.
        let old = d.path().join("MSVC42");
        std::fs::create_dir_all(old.join("BIN")).unwrap_or_default();
        std::fs::create_dir_all(old.join("LIB")).unwrap_or_default();
        std::fs::write(old.join("LIB").join("LIBC.LIB"), b"!<arch>\n").unwrap_or_default();
        let (found, _) = msvc_archives(&old.join("BIN").join("CL.EXE"));
        assert!(found.iter().any(|p| p.ends_with("LIBC.LIB")), "{found:?}");
    }

    /// What lies among recognised library functions is the library's; the program's own code before
    /// them isn't, nor a template's few copies in it, nor what comes long after the last.
    #[test]
    fn functions_among_the_librarys_are_its_own() {
        // 100 of the program's with three recognised copies, 90 of a library every other one
        // recognised but for thirty in a row, then 60 of the program's again.
        let known = |i: u64| [20, 21, 50].contains(&i) || ((100..190).contains(&i) && i.is_multiple_of(2) && !(130..160).contains(&i));
        let functions: Vec<(u64, bool)> = (0..250).map(|i| (i, known(i))).collect();
        let among = among_library(&functions);
        assert_eq!((among.first(), among.last()), (Some(&101), Some(&187)));
        assert!(among.contains(&145) && among.iter().all(|e| !known(*e)));
        assert!(among_library(&functions[..100]).is_empty());
    }
}

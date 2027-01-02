//! Hybrid builds (instruction matching, partial re-assembly): chosen functions built from C with
//! the compiler and flags app/accuracy/toolchain.json sets up (once its probe has passed), every
//! other function assembled from a portable split, all linked once in the moved layout, where
//! each function has room to be another size. `hybrid.json` in the split's folder records which
//! function is built from what; `native_reasm_swap` moves functions between their C and their
//! assembly. Each C function is scored against its assembly in the moved build.

use super::super::build_tools::workspace;
use super::super::native_common::CtxControl;
use super::super::native_flags_trial::{command_for, wsl_path};
use super::super::program_facts_tools::analyse_side_with;
use super::{
    Layout, MANIFEST, MANIFEST_VERSION, MAX_PROGRAM, MAX_SECONDS, Manifest, build, cancel_of, default_seconds, errors_first, excerpt, run_env, script_with,
    write,
};
use crate::accuracy;
use crate::compilers::{self, Runs};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::insn_match::{self, Wanted};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_formats::toolchain::setup;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const HYBRID_TOOL: &str = "native_reasm_hybrid";
pub const SWAP_TOOL: &str = "native_reasm_swap";

/// The hybrid build's record in the split's folder.
pub(super) const RECORD: &str = "hybrid.json";
const RECORD_VERSION: u32 = 1;
const MAX_FUNCTIONS: usize = 4096;
const MAX_SYMBOLS: usize = 1 << 20;
const MAX_FLAGS: usize = 128;
/// Bytes of assembly read to find who uses a function's labels, at most.
const MAX_SCAN: u64 = 1 << 30;
/// A C object's sections that take its assembly's place: code and read-only data.
const KEPT: &str =
    ".text .text.* .text$* .rodata .rodata.* .rodata1 .rdata .rdata$* .srodata .srodata.* .sdata2 .sdata2.* .lit4 .lit8 .data.rel.ro .data.rel.ro.*";
/// Its sections the build leaves out: writable data (a second copy of the original's, so the C
/// must declare it extern), unwind tables, debug information and notes.
const DROPPED: &str = ".data .data.* .data$* .sdata .sdata.* .bss .bss.* .bss$* .sbss .sbss.* COMMON .scommon .eh_frame .debug* .comment .note* .mdebug* .reginfo .options .MIPS.* .pdr .gnu.attributes .ARM.* .llvm_addrsig .drectve .chks64 .xdata .pdata .rtc$*";

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: HYBRID_TOOL,
            title: "Build some functions from C",
            summary: "Build a portable split (native_reasm_split) with chosen functions compiled from C instead of assembled (instruction matching, partial re-assembly): each with app/accuracy/toolchain.json's compiler and the flags its probe passed with (native_compiler_probe must have passed; when the original's compiler is the person's word, a probe that failed or was unconfirmed for the original's processor is enough, and the build says it is best effort), plus flags the C needs (include folders, defines). Everything else is assembled as in the moved build, and all is linked once: the C function goes where its assembly was in the moved code, and calls to it go to it. A function qualifies only when no other code uses a label inside it (a jump table, a branch into it). The C's names for the original's functions and data come from symbols (a function's name becomes its moved label; anything else stays its address); its writable data is left out, so it must be declared extern. Writes hybrid.json (the functions, their sources and the commands), build-hybrid/ with the program under its own name and build-hybrid.cmd/.sh, and scores each C function against its assembly in the moved build (matching instructions, as native_instructions_compare counts them). Runs the compiler, assembler and linker (Deep mode).",
            beginner: "Rebuilds the program with some functions made from your C code and the rest from assembly, and says how close each C function is.",
            toolset: Toolset::Native,
            effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<HybridParams>,
            run: native_reasm_hybrid,
        },
        ToolSpec {
            id: SWAP_TOOL,
            title: "Swap functions between C and assembly",
            summary: "In a hybrid build (native_reasm_hybrid), build the functions given from their assembly instead of their C, or from their C again, then build and score as native_reasm_hybrid does. A broken C function swapped back to its assembly shows whether it was the one at fault. Runs the compiler, assembler and linker (Deep mode).",
            beginner: "Switches functions in the rebuilt program between your C code and the original's assembly.",
            toolset: Toolset::Native,
            effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<SwapParams>,
            run: native_reasm_swap,
        },
    ]
}

/// An address given as `"0x10006020"` or as the number 268460064, as hex text: FDNY's builder sent
/// a function's entry as a JSON number and the build refused it. (A number in a string stays hex.)
fn hex_or_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Given {
        Text(String),
        Number(u64),
    }
    Ok(match Given::deserialize(d)? {
        Given::Text(t) => t,
        Given::Number(n) => format!("{n:#x}"),
    })
}

/// An address in hybrid.json, as a number or a hex string (`"0x1002c240"`): FDNY's builder,
/// editing the file by hand, wrote hex and was refused, and converting to decimal by hand it got
/// geEngine_EndFrame's entry wrong.
fn address_in_record<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let text = hex_or_number(d)?;
    address(&text).ok_or_else(|| serde::de::Error::custom(format!("{text:?} isn't an address (a number, or hex like \"0x1002c240\")")))
}

/// hybrid.json's symbols, each address a number or a hex string.
fn symbols_in_record<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, u64>, D::Error> {
    #[derive(Deserialize)]
    struct At(#[serde(deserialize_with = "address_in_record")] u64);
    Ok(BTreeMap::<String, At>::deserialize(d)?.into_iter().map(|(k, At(v))| (k, v)).collect())
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HybridParams {
    /// Absolute path of a portable split's folder.
    pub folder: String,
    /// Functions to build from C, added to those hybrid.json has (one already there is replaced).
    #[serde(default)]
    pub functions: Vec<FunctionParam>,
    /// Entry addresses (0x…) of functions to take out of hybrid.json, so they're assembled again:
    /// one registered earlier whose C has moved or gone.
    #[serde(default)]
    pub remove: Vec<String>,
    /// Names the C uses for the original's functions and data: name to address (0x…). Added to
    /// those hybrid.json has.
    #[serde(default)]
    pub symbols: BTreeMap<String, String>,
    /// Flags the C needs besides toolchain.json's (include folders, defines); replaces the
    /// earlier ones when given.
    #[serde(default)]
    pub flags: Option<Vec<String>>,
    /// Environment for the compiler (INCLUDE for Microsoft's); replaces the earlier one when given.
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    /// Time for the whole build, scoring included (at most 7200 seconds, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FunctionParam {
    /// The split's function: its entry address (0x…).
    #[serde(deserialize_with = "hex_or_number")]
    pub entry: String,
    /// Absolute path of the C file that defines it.
    pub source: String,
    /// The name the C file gives the function (not static), e.g. `THandle_Create`: not the
    /// split's name for it (`sub_10008990`) unless the C uses that name.
    pub symbol: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SwapParams {
    /// Absolute path of a split's folder with a hybrid build.
    pub folder: String,
    /// The functions to swap: entry addresses (0x…) hybrid.json has.
    pub entries: Vec<String>,
    /// What to build them from: "assembly" or "c".
    pub to: String,
    /// Time for the whole build, scoring included (at most 7200 seconds, default 1800).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
}

/// hybrid.json.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    pub version: u32,
    pub compiler: Compiler,
    /// toolchain.json's flags (those its probe passed with), then the C's own.
    pub flags: Vec<String>,
    pub flags_from: String,
    /// Why the compiler is used though its probe didn't pass: the original's is the person's
    /// word, so this is their answer taken as given (best effort).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_effort: Option<String>,
    #[serde(default)]
    pub extra_flags: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The C's names for the original's functions and data, by address.
    #[serde(default, deserialize_with = "symbols_in_record")]
    pub symbols: BTreeMap<String, u64>,
    pub functions: Vec<Function>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Compiler {
    pub family: String,
    pub program: String,
    pub runs_in: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Function {
    #[serde(deserialize_with = "address_in_record")]
    pub entry: u64,
    /// The split's name for it.
    pub name: String,
    pub source: String,
    pub symbol: String,
    /// "c" or "assembly".
    pub from: String,
    /// Compiled without the bodies of the split's other functions ([`by_itself`]): whichever way
    /// comes nearer, as whether its author had them in its file is nowhere said.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub alone: bool,
    /// Where its code ends, when known: what the split has under its name after that is other code,
    /// and stays assembly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    /// Functions its source has a copy of, by the name each has in the object, and where the
    /// original has them. The first pass puts callees in front of a caller for the compiler to
    /// look into; the program still has one of each, which is the one to call.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub copies: BTreeMap<String, u64>,
}

impl Function {
    /// What the link calls each copy, its name in the object and the original's address.
    fn copied(&self) -> impl Iterator<Item = (String, &str, u64)> {
        self.copies.iter().enumerate().map(|(k, (n, a))| (format!("copy_{k}_{a:x}"), n.as_str(), *a))
    }
}

fn address(s: &str) -> Option<u64> {
    let t = s.trim();
    u64::from_str_radix(t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t), 16).ok()
}

/// The address in a name that carries one (`A_10018650`, `sub_10008990`, `FUN_10008990`,
/// `DAT_1001f040`): such a symbol's address is its name's, whatever value was given for it (FDNY's
/// builder sent every value as `": 268535376"` and the build failed on the first).
pub(super) fn address_in_name(name: &str) -> Option<u64> {
    let name = shared_name(name);
    // `PTR_DAT_1001f29c` is a pointer at that address, and `iRam10114470` a number there.
    let name = name.strip_prefix("PTR_").filter(|n| n.contains('_')).unwrap_or(name);
    let ram = || name.split_once("Ram").filter(|(kind, hex)| kind.len() <= 3 && hex.len() >= 8).map(|(_, hex)| hex);
    let hex = ["A_", "sub_", "FUN_", "func_0x", "DAT_", "LAB_", "PTR_", "UNK_"].iter().find_map(|p| name.strip_prefix(p)).or_else(ram)?;
    (!hex.is_empty() && hex.len() <= 16 && hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| u64::from_str_radix(hex, 16).ok()).flatten()
}

/// What a function's own copy of a declaration is called after: `CString_in_sub_483f20` is
/// sub_483f20's own `CString` (see [`super::small_model::own_copies`]).
pub(super) const OWN_COPY: &str = "_in_sub_";

/// The name shared by the program's functions that `name` is a function's own copy of, or `name`.
pub(super) fn shared_name(name: &str) -> &str {
    match name.rsplit_once(OWN_COPY) {
        Some((shared, at)) if !shared.is_empty() && !at.is_empty() && at.chars().all(|c| c.is_ascii_hexdigit()) => shared,
        _ => name,
    }
}

/// A name a function in C may have: one a linker script can assign, or a destructor's (`~Class`),
/// which the object has under its decorated name.
pub(super) fn function_name_ok(s: &str) -> bool {
    symbol_ok(s.strip_prefix('~').unwrap_or(s))
}

/// A name a linker script can assign: C's, with the decorations Microsoft's compilers add.
pub(super) fn symbol_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "_$@?.".contains(c))
}

pub(super) fn load_manifest(folder: &Path) -> Result<Manifest, ToolError> {
    let mpath = folder.join(MANIFEST);
    let raw = std::fs::read(&mpath).map_err(|e| ToolError::io(mpath.display(), e))?;
    let m: Manifest = serde_json::from_slice(&raw).map_err(|e| ToolError::invalid(format!("{} isn't a split's record: {e}", mpath.display())))?;
    if m.version != MANIFEST_VERSION {
        return Err(ToolError::invalid(format!("{} is version {}, not {MANIFEST_VERSION}", mpath.display(), m.version)));
    }
    if m.moved_units.is_empty() && !super::described::is(folder) {
        return Err(ToolError::invalid("This split has no moved build, which a hybrid build is made from")
            .with_remediation("Split again with portable on (the default)."));
    }
    Ok(m)
}

/// hybrid.json as it is, or a new one with the compiler and flags toolchain.json sets up.
pub(super) fn record_or_new(ctx: &Ctx<'_>, folder: &Path) -> Result<Record, ToolError> {
    if let Some(r) = load_record(folder)? {
        return Ok(r);
    }
    if super::described::is(folder) {
        return super::described::record(folder);
    }
    let (compiler, flags, flags_from, best_effort) = set_up(ctx, folder)?;
    Ok(Record { flags, flags_from, best_effort, ..Record::new(compiler) })
}

impl Record {
    pub(super) fn new(compiler: Compiler) -> Self {
        Self {
            version: RECORD_VERSION,
            compiler,
            flags: Vec::new(),
            flags_from: String::new(),
            best_effort: None,
            extra_flags: Vec::new(),
            env: BTreeMap::new(),
            symbols: BTreeMap::new(),
            functions: Vec::new(),
        }
    }
}

pub(super) fn load_record(folder: &Path) -> Result<Option<Record>, ToolError> {
    let path = folder.join(RECORD);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read(&path).map_err(|e| ToolError::io(path.display(), e))?;
    let r: Record = serde_json::from_slice(&raw).map_err(|e| ToolError::invalid(format!("{} isn't a hybrid build's record: {e}", path.display())))?;
    if r.version != RECORD_VERSION {
        return Err(ToolError::invalid(format!("{} is version {}, not {RECORD_VERSION}", path.display(), r.version)));
    }
    Ok(Some(r))
}

fn folder_of(s: &str) -> Result<PathBuf, ToolError> {
    let f = PathBuf::from(s);
    if !f.is_absolute() {
        return Err(ToolError::invalid(format!("{s:?} is not an absolute path")));
    }
    Ok(f)
}

/// ARM code addresses carry the Thumb bit in symbols; the split's entries don't.
fn entry_of(m: &Manifest, s: &str) -> Result<u64, ToolError> {
    let a = address(s).ok_or_else(|| ToolError::invalid(format!("{s:?} isn't an address")))?;
    let a = if is_arm(m) { a & !1 } else { a };
    if m.functions.iter().any(|f| f.entry == a) { Ok(a) } else { Err(ToolError::invalid(format!("{a:#x} isn't the start of a function in this split"))) }
}

fn is_arm(m: &Manifest) -> bool {
    let p = m.processor.to_ascii_lowercase();
    p.contains("arm") || p.contains("thumb")
}

/// The compiler toolchain.json sets up, its flags and where they came from, once its probe passed
/// (or, for an original's compiler the person stated, didn't but may go ahead as best effort,
/// with why).
fn set_up(ctx: &Ctx<'_>, folder: &Path) -> Result<(Compiler, Vec<String>, String, Option<String>), ToolError> {
    let ws = workspace(ctx)?;
    let path = accuracy::toolchain_for_folder(&ws.app_dir(), folder);
    let rec = accuracy::read_toolchain(&path).map_err(|e| {
        ToolError::new(ErrorCode::FeatureMissing, format!("There's no toolchain.json to build C with ({e})")).with_remediation(
            "Run native_toolchain_identify with save, set a compiler up (engines_compilers_list with save) and probe it (native_compiler_probe).",
        )
    })?;
    let setup_rec = rec.setup.as_ref();
    let found = rec.set_up_compiler().ok_or_else(|| {
        ToolError::new(ErrorCode::FeatureMissing, "toolchain.json sets up no compiler")
            .with_remediation("Set one up: engines_compilers_list, engines_compiler_install or engines_compiler_ask, with save.")
    })?;
    let probe = setup_rec.and_then(|s| s.probe.clone()).ok_or_else(|| {
        ToolError::new(ErrorCode::FeatureMissing, "The compiler set up hasn't been probed").with_remediation("Run native_compiler_probe first.")
    })?;
    let best_effort = super::super::compiler_probe::best_effort(&probe, rec.compiler.as_ref(), rec.processor.as_deref())
        .map(|b| format!("{b} The probe {}: {}.", probe.result, probe.why));
    if (probe.result != "passed" && best_effort.is_none()) || probe.program != found.program {
        let why = if probe.program == found.program {
            format!("its probe {}: {}", probe.result, probe.why)
        } else {
            "the last probe was of another compiler".to_string()
        };
        return Err(ToolError::new(ErrorCode::FeatureMissing, format!("The compiler set up isn't proven to be the original's: {why}"))
            .with_remediation("Set up the original's compiler and run native_compiler_probe until it passes."));
    }
    let compiler = Compiler { family: found.family, program: found.program, runs_in: found.runs_in, version: found.version };
    let from = if best_effort.is_some() { "the flags it was probed with" } else { "the flags its probe passed with" };
    Ok((compiler, probe.flags, format!("toolchain.json ({from}: {})", probe.flags_from), best_effort))
}

pub(super) fn native_reasm_hybrid(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: HybridParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be between 1 and {MAX_SECONDS}")));
    }
    if p.functions.len() > MAX_FUNCTIONS || p.symbols.len() > MAX_SYMBOLS || p.flags.as_ref().is_some_and(|f| f.len() > MAX_FLAGS) {
        return Err(ToolError::invalid(format!("at most {MAX_FUNCTIONS} functions, {MAX_SYMBOLS} symbols and {MAX_FLAGS} flags")));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(p.seconds);
    let folder = folder_of(&p.folder)?;
    let mut m = load_manifest(&folder)?;
    let (compiler, flags, flags_from, best_effort) = set_up(ctx, &folder)?;
    context_for_hybrid(&folder)?;
    let mut rec = load_record(&folder)?.unwrap_or_else(|| Record::new(compiler.clone()));
    rec.compiler = compiler;
    // Flags written into hybrid.json's "flags" by hand would be replaced by toolchain.json's
    // without a word (FDNY's builder put the game's /GS /G5 /MT /GX /Ob2 there): they're kept, as
    // extra_flags, and the result says so.
    let moved = hand_flags(&rec.flags, &flags, &rec.extra_flags);
    rec.extra_flags.extend(moved.iter().cloned());
    rec.flags = flags;
    rec.flags_from = flags_from;
    rec.best_effort = best_effort;
    if let Some(f) = p.flags {
        rec.extra_flags = f;
    }
    rec.extra_flags = one_flag_each(&rec.extra_flags);
    let not_pentium = rec.compiler.family == "msvc" && rec.extra_flags.iter().any(|f| pentium_flag(f)) && not_tuned_for_pentium(&folder, &m);
    if not_pentium {
        rec.extra_flags.retain(|f| !pentium_flag(f));
    }
    // Checked on every run, so a flag written into hybrid.json by hand is caught too.
    if let Some(why) = linker_flag(&rec.compiler.family, rec.flags.iter().chain(&rec.extra_flags)) {
        return Err(ToolError::invalid(why).with_remediation("Take it out of hybrid.json's extra_flags (or pass flags without it): each function's C is only compiled here, and the hybrid links the program itself at the original's addresses."));
    }
    if let Some(e) = p.env {
        rec.env = e;
    }
    for (name, a) in &p.symbols {
        if !symbol_ok(name) {
            return Err(ToolError::invalid(format!("{name:?} isn't a name a linker can use")));
        }
        let v = address_in_name(name)
            .or_else(|| address(a))
            .ok_or_else(|| ToolError::invalid(format!("{a:?} (for {name}) isn't an address: give it in hex, as \"0x10018650\"")))?;
        rec.symbols.insert(name.clone(), v);
    }
    for a in p.remove.iter().take(MAX_FUNCTIONS) {
        let entry = entry_of(&m, a)?;
        rec.functions.retain(|x| x.entry != entry);
    }
    for f in &p.functions {
        let entry = entry_of(&m, &f.entry)?;
        if !Path::new(&f.source).is_absolute() || !Path::new(&f.source).is_file() {
            return Err(ToolError::invalid(format!("{:?} isn't an absolute path to a C file", f.source)));
        }
        if !function_name_ok(&f.symbol) {
            return Err(ToolError::invalid(format!("{:?} isn't a C function's name", f.symbol)));
        }
        let name = m.functions.iter().find(|x| x.entry == entry).map(|x| x.name.clone()).unwrap_or_default();
        let alone = rec.functions.iter().any(|x| x.entry == entry && x.alone);
        rec.functions.retain(|x| x.entry != entry);
        rec.functions.push(Function {
            entry,
            name,
            source: f.source.clone(),
            symbol: f.symbol.clone(),
            from: "c".into(),
            alone,
            end: None,
            copies: BTreeMap::new(),
        });
    }
    if rec.functions.len() > MAX_FUNCTIONS {
        return Err(ToolError::invalid(format!("at most {MAX_FUNCTIONS} functions")));
    }
    let mut out = make(ctx, &folder, &mut m, &rec, deadline)?;
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    if !moved.is_empty()
        && let Value::Object(o) = &mut out
    {
        o.insert(
            "flags_note".into(),
            json!(format!(
                "hybrid.json's \"flags\" are toolchain.json's and are set again on every run, so {} written there were moved to extra_flags, where flags of your own stay.",
                moved.join(" ")
            )),
        );
    }
    if not_pentium && let Value::Object(o) = &mut out {
        o.insert("processor_flag_note".into(), json!(NOT_PENTIUM));
    }
    Ok(ToolOutput::Value(with_seconds(out, started)))
}

/// Said when `/G5` was taken out of a build's flags.
const NOT_PENTIUM: &str = "/G5 was taken out of extra_flags: the original widens bytes with movzx, which this compiler doesn't use when it tunes for the Pentium, so it was built with /G6 or no /G flag.";

fn pentium_flag(flag: &str) -> bool {
    matches!(flag.trim(), "/G5" | "-G5" | "/G4" | "-G4" | "/G3" | "-G3")
}

/// Whether the original's own code (its libraries' was built apart) wasn't tuned for the Pentium:
/// an unsigned byte argument is widened by `movzx eax, byte ptr [esp+4]`, where `/G5` loads four
/// bytes and masks them. FDNY's builder gave its exe `/G5`, and of 384 functions compiled both
/// ways 37 more matched without it, and none fewer.
fn not_tuned_for_pentium(folder: &Path, m: &Manifest) -> bool {
    let library = super::library_entries(folder);
    let (mut widened, mut masked) = (0usize, 0usize);
    for f in m.functions.iter().filter(|f| !library.contains(&f.entry)) {
        let (w, a) = widenings(&std::fs::read_to_string(folder.join(&f.file)).unwrap_or_default());
        (widened, masked) = (widened + w, masked + a);
    }
    widened >= WIDENED && widened > 2 * masked
}

/// The fewest widened arguments that say how the original was tuned.
const WIDENED: usize = 5;

/// How many bytes on the stack `asm` widens with movzx, and how many values it masks to a byte.
fn widenings(asm: &str) -> (usize, usize) {
    let on = |line: &&str, op: &str, from: &dyn Fn(&str) -> bool| {
        line.split_once("*/").is_some_and(|(_, c)| c.trim().strip_prefix(op).is_some_and(|r| from(r.trim())))
    };
    let widened = asm.lines().filter(|l| on(l, "movzbl", &|r| r.contains("(%esp)"))).count();
    let masked = asm.lines().filter(|l| on(l, "and", &|r| r.starts_with("$0xff,%e") || r.starts_with("$255,%e"))).count();
    (widened, masked)
}

fn native_reasm_swap(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SwapParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds must be between 1 and {MAX_SECONDS}")));
    }
    let to = match p.to.trim().to_ascii_lowercase().as_str() {
        "assembly" | "asm" => "assembly",
        "c" => "c",
        other => return Err(ToolError::invalid(format!("to must be \"assembly\" or \"c\", not {other:?}"))),
    };
    if p.entries.is_empty() || p.entries.len() > MAX_FUNCTIONS {
        return Err(ToolError::invalid(format!("give 1 to {MAX_FUNCTIONS} entries")));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(p.seconds);
    let folder = folder_of(&p.folder)?;
    let mut m = load_manifest(&folder)?;
    let mut rec = load_record(&folder)?
        .ok_or_else(|| ToolError::invalid(format!("{} has no hybrid build", folder.display())).with_remediation("Make one with native_reasm_hybrid."))?;
    for e in &p.entries {
        let entry = entry_of(&m, e)?;
        let f = rec.functions.iter_mut().find(|f| f.entry == entry).ok_or_else(|| ToolError::invalid(format!("{entry:#x} has no C in hybrid.json")))?;
        f.from = to.into();
    }
    // The compiler may have been set up again since: the build uses what toolchain.json says now.
    if rec.functions.iter().any(|f| f.from == "c") {
        let (compiler, flags, flags_from, best_effort) = set_up(ctx, &folder)?;
        rec.compiler = compiler;
        rec.flags = flags;
        rec.flags_from = flags_from;
        rec.best_effort = best_effort;
    }
    let out = make(ctx, &folder, &mut m, &rec, deadline)?;
    write(&folder.join(RECORD), &serde_json::to_vec_pretty(&rec).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    Ok(ToolOutput::Value(with_seconds(out, started)))
}

fn with_seconds(mut v: Value, started: Instant) -> Value {
    if let Value::Object(o) = &mut v {
        o.insert("seconds".into(), json!(started.elapsed().as_secs()));
    }
    v
}

/// A C function in the build: where its assembly was and what replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Placed {
    pub entry: u64,
    /// The sections its assembly file declares (the first holds its code).
    pub sections: Vec<String>,
    /// The C object, as the link names it.
    pub object: String,
    /// Its name in the object.
    pub symbol: String,
    /// Its assembly file still has code after it ([`rest_of`]).
    pub rest: bool,
}

/// The sections an assembly file declares, in order.
fn sections_of(text: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for l in text.lines() {
        if let Some(rest) = l.trim_start().strip_prefix(".section ") {
            let name = rest.split(',').next().unwrap_or("").trim().to_string();
            if !name.is_empty() && !v.contains(&name) {
                v.push(name);
            }
        }
    }
    v
}

/// Names the linker defines in every output.
const LINKER_MADE: &[&str] = &["_GLOBAL_OFFSET_TABLE_", "_DYNAMIC", "__ehdr_start", "__executable_start"];

/// The hybrid build's linker script, from the moved build's: each C object's code where its
/// function's assembly was, its label assigned to the C function, the C's other names
/// (`provide`: name and value) where nothing defines them, and the C objects' writable data,
/// unwind and debug sections left out.
/// `provide` names are defined only where nothing else defines them (PROVIDE); `assigned` names,
/// ones a link said nothing defines, are defined outright: ld.lld leaves a PROVIDE of a C++ name
/// (`?BreakBarrel@@YIXHHHHH@Z`) undefined, and Diablo's C++ BreakObject didn't link.
pub(super) fn hybrid_script(moved: &str, placed: &[Placed], provide: &[(String, String)], assigned: &[(String, String)]) -> Result<String, String> {
    let lines: Vec<&str> = moved.lines().collect();
    let start = lines.iter().position(|l| l.starts_with("  .moved ")).ok_or("the moved build's script has no .moved section")?;
    let end = lines.iter().skip(start).position(|l| *l == "  }").map(|k| start + k).ok_or("the moved build's script's .moved section has no end")?;
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + placed.len() + provide.len() + 4);
    let mut found: BTreeSet<u64> = BTreeSet::new();
    for (i, l) in lines.iter().enumerate() {
        let inside = i > start && i < end;
        let mut replaced = false;
        if inside {
            for p in placed {
                if let Some(first) = p.sections.first()
                    && *l == format!("    *({first})")
                {
                    out.push(format!("    *{}({KEPT})", p.object));
                    if p.rest {
                        out.push((*l).to_string());
                    }
                    found.insert(p.entry);
                    replaced = true;
                    break;
                }
                if p.sections.iter().skip(1).any(|s| *l == format!("    *({s})")) {
                    replaced = true;
                    break;
                }
            }
        }
        if replaced {
            continue;
        }
        if l.starts_with("  __moved_vma = ") {
            for p in placed {
                out.push(format!("  L_{:x} = {};", p.entry, script_name(&p.symbol)));
            }
            for (name, value) in provide {
                out.push(format!("  PROVIDE({} = {value});", script_name(name)));
            }
            for (name, value) in assigned {
                out.push(format!("  {} = {value};", script_name(name)));
            }
        }
        if let Some(rest) = l.strip_prefix("  /DISCARD/ : { ") {
            out.push(format!("  /DISCARD/ : {{ *c_*.o({DROPPED}) {rest}"));
            continue;
        }
        out.push((*l).to_string());
    }
    if let Some(p) = placed.iter().find(|p| !found.contains(&p.entry)) {
        return Err(format!("the function at {:#x} isn't in the moved code", p.entry));
    }
    let mut s = out.join("\n");
    s.push('\n');
    Ok(s)
}

/// A name as a linker script writes it: quoted when it has characters outside C's (a Microsoft
/// decorated name's `?` and `@`).
fn script_name(name: &str) -> String {
    let name = &link_name(name);
    if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') { name.to_string() } else { format!("\"{name}\"") }
}

/// One flag per entry: "/O2 /GS" as one would reach the compiler as one argument. An entry that
/// isn't a flag is an option's value and stays whole: CodeWarrior's `-pragma "cats off"` reached
/// mwcceppc as `cats` and a file `off`.
fn one_flag_each(flags: &[String]) -> Vec<String> {
    flags
        .iter()
        .flat_map(|f| match f.trim_start().starts_with(['-', '/']) {
            true => f.split_whitespace().map(str::to_string).collect::<Vec<_>>(),
            false => vec![f.clone()],
        })
        .collect()
}

/// What a C name stands for in the hybrid build: a function's moved label, or the address of
/// anything that stays where it was. An address inside a moved function's code has nothing to
/// stand for.
fn symbol_value(m: &Manifest, addr: u64) -> Result<String, String> {
    let a = if is_arm(m) { addr & !1 } else { addr };
    if m.functions.iter().any(|f| f.entry == a) {
        return Ok(format!("L_{a:x}"));
    }
    if let Some(f) = m.functions.iter().find(|f| a > f.entry && a < f.end) {
        return Err(format!("{addr:#x} is inside {}, whose code moves", f.name));
    }
    Ok(format!("{addr:#x}"))
}

/// The split's own label at an address inside a function, when it has one other files can use and
/// the function is built from its assembly: a run of import stubs is one function to the split
/// (FDNYFirefighter.exe's at 0x4a29c0), and calls go to each.
fn label_inside(folder: &Path, m: &Manifest, addr: u64, replaced: &BTreeMap<String, u64>, rests: &BTreeMap<String, Rest>) -> Option<String> {
    let kept = |file: &str| rests.get(file).map_or(!replaced.contains_key(file), |r| addr >= r.start);
    let f = m.functions.iter().find(|f| addr > f.entry && addr < f.end && kept(&f.file))?;
    let label = format!("L_{addr:x}");
    let text = std::fs::read_to_string(folder.join(&f.file)).ok()?;
    text.lines().any(|l| l.strip_prefix("\t.globl ").is_some_and(|n| n.trim() == label)).then_some(label)
}

/// The assembly after a function's own code, where the split has more under its name: two routines
/// with nothing calling the second, or a run of import stubs.
struct Rest {
    start: u64,
    text: String,
}

/// What follows `end` in a function's assembly, from the first label there; `None` when it can't
/// stand by itself.
fn rest_of(assembly: &str, end: u64) -> Option<Rest> {
    let label = |l: &str| l.strip_prefix("\t.globl L_").and_then(|a| u64::from_str_radix(a.trim(), 16).ok());
    let at = assembly.lines().position(|l| label(l).is_some_and(|a| a >= end))?;
    let start = assembly.lines().nth(at).and_then(label)?;
    let own = |l: &&str| l.starts_with("\t.code") || l.starts_with("\t.section");
    let head: Vec<&str> = assembly.lines().take(at).filter(own).collect();
    let body: Vec<&str> = assembly.lines().skip(at).collect();
    let defined: BTreeSet<&str> = body.iter().filter_map(|l| l.strip_suffix(':')).collect();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    let near = |l: &&str| l.split(|c| !word(c)).any(|w| w.starts_with(".L_") && !defined.contains(w));
    if head.iter().filter(|l| l.starts_with("\t.section")).count() != 1 || body.iter().any(|l| l.starts_with("\t.section") || near(l)) {
        return None;
    }
    Some(Rest { start, text: head.into_iter().chain(body).collect::<Vec<_>>().join("\n") + "\n" })
}

/// The labels inside each function (not its entry's) that other files use: such a function can't
/// be replaced, as its C has none of them.
fn used_labels(folder: &Path, files: &BTreeMap<String, u64>) -> Result<BTreeMap<u64, BTreeSet<String>>, ToolError> {
    let mut inner: BTreeMap<String, u64> = BTreeMap::new();
    for (file, &entry) in files {
        let text = std::fs::read_to_string(folder.join(file)).map_err(|e| ToolError::io(folder.join(file).display(), e))?;
        let own = format!("L_{entry:x}");
        for l in text.lines() {
            if let Some(name) = l.strip_prefix("\t.globl ").map(str::trim).filter(|n| n.starts_with("L_") && *n != own) {
                inner.insert(name.to_string(), entry);
            }
        }
    }
    let mut used: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    if inner.is_empty() {
        return Ok(used);
    }
    let mut stack = vec![folder.join("asm")];
    let mut read = 0u64;
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path.strip_prefix(folder).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
            if files.contains_key(&rel) {
                continue;
            }
            read += e.metadata().map(|m| m.len()).unwrap_or(0);
            if read > MAX_SCAN {
                return Err(ToolError::invalid("The split's assembly is too big to check who uses each function's labels"));
            }
            let text = std::fs::read_to_string(&path).map_err(|e| ToolError::io(path.display(), e))?;
            for name in label_uses(&text) {
                if let Some(&entry) = inner.get(name) {
                    used.entry(entry).or_default().insert(name.to_string());
                }
            }
        }
    }
    Ok(used)
}

/// Every global label (`L_` and hex digits) a file names; `.L_` labels are the file's own.
fn label_uses(text: &str) -> impl Iterator<Item = &str> {
    let b = text.as_bytes();
    text.match_indices("L_").filter_map(move |(i, _)| {
        let before = i.checked_sub(1).map(|k| b[k]);
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.') {
            return None;
        }
        let hex = b[i + 2..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
        let after = b.get(i + 2 + hex).copied();
        (hex > 0 && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')).then(|| &text[i..i + 2 + hex])
    })
}

/// The header and library folders of a compiler installed as `<root>\\bin\\cl.exe`, as its own
/// setup script would set INCLUDE and LIB: `<root>\\include` first, then each `<root>\\*\\include`
/// (the SDKs installed beside it), and the same for `lib`. FDNY's Visual C++ .NET 2002 was run
/// with neither set and couldn't find windows.h.
fn install_folders(program: &str) -> Option<(String, String)> {
    let root = Path::new(program).parent()?.parent()?;
    root.join("include").is_dir().then_some(())?;
    let mut subs: Vec<PathBuf> = std::fs::read_dir(root).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    subs.sort();
    let list = |leaf: &str| {
        let found = std::iter::once(root.join(leaf)).chain(subs.iter().map(|s| s.join(leaf))).filter(|p| p.is_dir());
        std::env::join_paths(found).map(|j| j.to_string_lossy().into_owned()).unwrap_or_default()
    };
    Some((list("include"), list("lib")))
}

/// The environment for a compiler run here: its own folder first on PATH (its DLLs are there),
/// and, when not given, INCLUDE and LIB from its install (`install_folders`).
pub(super) fn compiler_env(program: &str, runs: &Runs, given: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = given.clone();
    if matches!(runs, Runs::Host)
        && !env.keys().any(|k| k.eq_ignore_ascii_case("PATH"))
        && let Some(dir) = Path::new(program).parent().filter(|d| !d.as_os_str().is_empty())
    {
        let rest = std::env::var_os("PATH").unwrap_or_default();
        if let Ok(j) = std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&rest))) {
            env.insert("PATH".into(), j.to_string_lossy().into_owned());
        }
    }
    if matches!(runs, Runs::Host)
        && !env.keys().any(|k| k.eq_ignore_ascii_case("INCLUDE"))
        && let Some((include, lib)) = install_folders(program)
    {
        env.insert("INCLUDE".into(), include);
        if !env.keys().any(|k| k.eq_ignore_ascii_case("LIB")) {
            env.insert("LIB".into(), lib);
        }
    }
    env
}

/// One C function compiled to an ELF object the linker takes: its path, or why not.
struct Compiled {
    object: Option<String>,
    /// The function's name as the object defines it.
    symbol: String,
    commands: Vec<Vec<String>>,
    lines: Vec<String>,
    failed: Option<String>,
}

/// Words that put assembly, or bytes, where a compiler's own code should be: inline assembly in
/// either compiler's spelling, emitted bytes, functions with no compiler-made prologue, and code
/// placed in a section by hand.
const ASSEMBLY_WORDS: &[&str] = &["asm", "_asm", "__asm", "__asm__", "_emit", "__emit", "naked", "code_seg", "allocate"];

/// Where a C file, or a header it includes with quotes, first uses inline assembly ("file:line:
/// word"), if it does. A macro whose definition holds assembly counts only where it is used, so a
/// header that merely defines one (the split's `INCLUDE_ASM`) is fine to include.
/// A line as compared with the person's source: its words, single-spaced.
fn same_line(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// C and C++ files, where inline assembly could be written.
pub(crate) const C_FAMILY: &[&str] = &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx", "inl"];

/// Folders in the rebuild that Craft Anything's own tools write, not the person.
const OWN_FOLDERS: &[&str] = &["match", "accuracy"];

/// The lines of the person's own source in `rebuild` (outside Craft Anything's folders) that use
/// inline assembly, as [`same_line`] gives them. The person's assembly is theirs to keep: kept or
/// adapted where it is, or brought with its function into the matching build, it isn't the
/// builder writing assembly, and C built around it still counts as C.
pub(crate) fn persons_assembly(rebuild: &Path) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut dirs = vec![rebuild.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            seen += 1;
            if seen > 50_000 {
                return found;
            }
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                if !name.starts_with('.') && !(dir == rebuild && OWN_FOLDERS.contains(&name.as_str())) {
                    dirs.push(path);
                }
                continue;
            }
            let c_family = path.extension().and_then(|x| x.to_str()).is_some_and(|x| C_FAMILY.contains(&x.to_ascii_lowercase().as_str()));
            if !c_family || e.metadata().map_or(true, |m| m.len() > 4 * 1024 * 1024) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else { continue };
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text.lines().collect();
            for (n, _) in assembly_in(&text) {
                if let Some(line) = n.checked_sub(1).and_then(|i| lines.get(i)) {
                    found.insert(same_line(line));
                }
            }
        }
    }
    found
}

/// The rebuild folder a matching build's `folder` is in (`<rebuild>/match/<module>`).
fn rebuild_of(folder: &Path) -> Option<&Path> {
    folder.ancestors().find(|a| a.file_name().is_some_and(|n| n == "match")).and_then(Path::parent)
}

fn inline_assembly(source: &Path, persons: &BTreeSet<String>) -> Option<String> {
    let mut files = vec![source.to_path_buf()];
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut macros: BTreeSet<String> = BTreeSet::new();
    let mut uses: Vec<(String, String, String)> = Vec::new();
    let include = regex::Regex::new(r#"^\s*#\s*include\s*"([^"]+)""#).ok()?;
    let define = regex::Regex::new(r"^\s*#\s*define\s+([A-Za-z_]\w*)").ok()?;
    let word = regex::Regex::new(r"[A-Za-z_]\w*").ok()?;
    while let Some(file) = files.pop() {
        if seen.len() >= 64 || !seen.insert(file.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        let raw: Vec<&str> = text.lines().collect();
        for (n, line) in strip_comments(&text).lines().enumerate() {
            if let Some(c) = include.captures(line) {
                if let Some(dir) = file.parent() {
                    files.push(dir.join(&c[1]));
                }
                continue;
            }
            let at = format!("{}:{}", file.display(), n + 1);
            if let Some(c) = define.captures(line) {
                if word.find_iter(&line[c.get(0).map_or(0, |m| m.end())..]).any(|w| ASSEMBLY_WORDS.contains(&w.as_str())) {
                    macros.insert(c[1].to_string());
                }
                continue;
            }
            let whole = same_line(raw.get(n).copied().unwrap_or(line));
            for w in word.find_iter(&without_strings(line)) {
                uses.push((w.as_str().to_string(), at.clone(), whole.clone()));
            }
        }
    }
    // The split's INCLUDE_ASM is nothing in a hybrid build (CRAFT_HYBRID): the function it names is
    // linked from its assembly, so a file of the split's still holding other functions' lines builds.
    uses.into_iter()
        .find(|(w, _, whole)| w != SPLIT_ASM_MACRO && (ASSEMBLY_WORDS.contains(&w.as_str()) || macros.contains(w)) && !persons.contains(whole))
        .map(|(w, at, _)| format!("{at}: {w}"))
}

/// The `INCLUDE_ASM` line of a split made before hybrid builds left it out.
const OLD_ASM_MACRO: &str =
    "/* A function still in assembly: its file, assembled where the C file is. */\n#define INCLUDE_ASM(file) __asm__(\".include \\\"\" file \"\\\"\")\n";

/// A split's `include/context.h` from before hybrid builds left its `INCLUDE_ASM` and guessed
/// declarations out, brought up to the split's layout now, so a file of the split that still
/// holds other functions' `INCLUDE_ASM` lines compiles with the original's compiler (VC7 can't
/// read GNU `__asm__`: FDNY's D3DDrv.dll split failed every small-model answer this way).
fn context_for_hybrid(folder: &Path) -> Result<(), ToolError> {
    let path = folder.join("include").join("context.h");
    let Ok(text) = std::fs::read_to_string(&path) else { return Ok(()) };
    let Some(updated) = context_updated(&text) else { return Ok(()) };
    write(&path, updated.as_bytes())
}

/// [`context_for_hybrid`]'s text, or `None` when it's already of the new layout (or not the split's own).
fn context_updated(text: &str) -> Option<String> {
    let text = text.replace("\r\n", "\n");
    if text.contains(HYBRID_DEFINE) || !text.contains(OLD_ASM_MACRO) || !text.trim_end().ends_with("#endif") {
        return None;
    }
    let new_macro = "/* A function still in assembly: its file, assembled where the C file is. A hybrid build (CRAFT_HYBRID) links it from its assembly instead, so there it is nothing. */\n#ifdef CRAFT_HYBRID\n#define INCLUDE_ASM(file)\n#else\n#define INCLUDE_ASM(file) __asm__(\".include \\\"\" file \"\\\"\")\n#endif\n/* Guessed declarations, for the skeleton build only: in C, declare a function you call with its real types. */\n#ifndef CRAFT_HYBRID\n";
    let body = text.replacen(OLD_ASM_MACRO, new_macro, 1);
    let end = body.trim_end().len() - "#endif".len();
    Some(format!("{}#endif\n#endif\n", &body[..end]))
}

/// The split's macro for a function still in assembly (`include/context.h`).
pub(crate) const SPLIT_ASM_MACRO: &str = "INCLUDE_ASM";

/// Defined in every hybrid compile, where the split's `INCLUDE_ASM` is nothing.
const HYBRID_DEFINE: &str = "CRAFT_HYBRID";

/// The processor's register names, which name nothing in a program's own source.
const REGISTER_NAMES: &[&str] = &["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "st0"];

/// The short ones, which programs use for themselves too: `cx` and `cy` are a width and a height to
/// Windows, `dx` a distance, `ch` a character. This many different ones in a function are registers.
/// FDNY's first answer to call SetWindowLongA and SetWindowPos by name was refused for its `cx`.
const SHORT_REGISTER_NAMES: &[&str] = &["ax", "bx", "cx", "dx", "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"];
const SHORT_NAMES_ARE_REGISTERS: usize = 3;

/// How many reads or writes through a raw offset (`*(int *)(p + 0x14)`, `*((int *)p + 5)`) one
/// function may make before it counts as the machine's memory rather than the program's types.
const RAW_OFFSETS_ALLOWED: usize = 2;

/// Where `symbol`'s body in `source` reads as the disassembly put into C rather than C as its
/// author wrote it, if it does: a variable or parameter named after a register (`edi`, `esi`), or
/// more than [`RAW_OFFSETS_ALLOWED`] reads and writes through a cast pointer plus a number instead
/// of a structure's field. Such a function may compile to the original's instructions, but it
/// isn't the program's code rebuilt; the decompiler's C or the person's source, given names and
/// types, is. `None` when the body can't be found (the compiler then says what's wrong).
fn machine_shaped(source: &Path, symbol: &str) -> Option<String> {
    let text = std::fs::read_to_string(source).ok()?;
    let clean: String = strip_comments(&text).lines().map(without_strings).collect::<Vec<_>>().join("\n");
    // The symbol as the source spells it: `_name`, `@name@8` and `_name@8` are cdecl, fastcall
    // and stdcall decorations of `name`.
    let bare = symbol.trim_start_matches(['_', '@']).split('@').next().unwrap_or(symbol);
    let word = regex::Regex::new(&format!(r"\b(?:{}|{})\s*\(", regex::escape(symbol), regex::escape(bare))).ok()?;
    let bytes = clean.as_bytes();
    let (start, end) = word.find_iter(&clean).find_map(|m| {
        // Past the parameter list: a body follows a definition, a `;` a declaration or a call.
        let mut depth = 0usize;
        let mut i = m.end() - 1;
        while i < bytes.len() {
            match bytes.get(i) {
                Some(b'(') => depth += 1,
                Some(b')') => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let open = i + 1 + clean.get(i + 1..)?.find(|c: char| !c.is_whitespace())?;
        if bytes.get(open) != Some(&b'{') {
            return None;
        }
        let mut depth = 0usize;
        for (j, b) in bytes.iter().enumerate().skip(open) {
            match b {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((m.start(), j + 1));
                    }
                }
                _ => {}
            }
        }
        None
    })?;
    let body = clean.get(start..end)?;
    let first_line = clean.get(..start).map_or(1, |b| b.matches('\n').count() + 1);
    let line_of = |at: usize| first_line + body.get(..at).map_or(0, |b| b.matches('\n').count());
    let name = regex::Regex::new(r"[A-Za-z_]\w*").ok()?;
    let block = regex::Regex::new(r"(?s)\b(?:__asm__|__asm|_asm|asm)\b\s*(?:volatile\s*)?(?:\{.*?\}|\(.*?\)\s*;|[^\n]*)").ok()?;
    let body = &block.replace_all(body, |c: &regex::Captures| c[0].chars().map(|ch| if ch == '\n' { '\n' } else { ' ' }).collect::<String>()).into_owned();
    let short: BTreeSet<&str> = name.find_iter(body).map(|w| w.as_str()).filter(|w| SHORT_REGISTER_NAMES.contains(w)).collect();
    let short = if short.len() >= SHORT_NAMES_ARE_REGISTERS { SHORT_REGISTER_NAMES } else { &[] };
    if let Some(w) = name.find_iter(body).find(|w| REGISTER_NAMES.contains(&w.as_str()) || short.contains(&w.as_str())) {
        return Some(format!("{}:{} names a value `{}`, after a register", source.display(), line_of(w.start()), w.as_str()));
    }
    // A dereference of a cast pointer with a number added, either side of the cast.
    let raw = regex::Regex::new(r"\*\s*\(\s*\(?\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?\s*\*+\s*\)\s*\(?\s*[A-Za-z_][\w.>-]*\s*\)?\s*[+-]\s*(?:0x[0-9A-Fa-f]+|\d+)").ok()?;
    let found: Vec<usize> = raw.find_iter(body).map(|m| m.start()).collect();
    // A cast to a pointer to a function, or to a pointer to one: `(int (__stdcall *)(int))(…)`,
    // `*(int (__stdcall **)(int))(…)`.
    let through_table = regex::Regex::new(r"\(\s*(?:\w+\s+)*\w*\s*\*?\s*\(\s*(?:\w+\s+)?\*\s*\*?\s*\)\s*\(").ok()?;
    if found.len() > RAW_OFFSETS_ALLOWED {
        return Some(format!(
            "{}:{} and {} more places read or write memory at a raw offset from a cast pointer{}",
            source.display(),
            line_of(found.first().copied().unwrap_or(0)),
            found.len() - 1,
            // Two of FDNY's answers in a row were refused for calls through a Direct3D object, told
            // only that memory is reached through structures.
            if through_table.is_match(body) { format!("; where one of those is called, {}", super::lookup::NOT_A_FUNCTION) } else { String::new() }
        ));
    }
    None
}

/// Words that write assembly into C or C++ text itself: inline assembly in either compiler's
/// spelling, and bytes emitted as instructions.
const INLINE_ASSEMBLY: &[&str] = &["asm", "_asm", "__asm", "__asm__", "_emit", "__emit"];

/// Each use of inline assembly in C or C++ `text` (outside comments and strings): its line
/// (counted from 1) and the word.
pub(crate) fn assembly_in(text: &str) -> Vec<(usize, String)> {
    let Ok(word) = regex::Regex::new(r"[A-Za-z_]\w*") else { return Vec::new() };
    strip_comments(text)
        .lines()
        .enumerate()
        .flat_map(|(n, line)| {
            let line = without_strings(line);
            word.find_iter(&line).filter(|w| INLINE_ASSEMBLY.contains(&w.as_str())).map(|w| (n + 1, w.as_str().to_string())).collect::<Vec<_>>()
        })
        .collect()
}

/// C text with its comments blanked (line breaks kept, so line numbers hold).
pub(super) fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('/', Some('/')) => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push('\n');
                    }
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// A line with its string and character literals blanked.
fn without_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
                out.push(' ');
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                out.push(' ');
            }
            None => out.push(c),
        }
    }
    out
}

/// The global names an ELF object defines; none when it can't be read.
/// The names the C function at `entry` uses and doesn't define, read from its compiled object's
/// symbol table (the compiler's own object, or the ELF made from it): decorated as the compiler
/// wrote them, so a C++ file's are Microsoft's mangled names.
pub(super) fn object_undefined(folder: &Path, entry: u64) -> Vec<String> {
    use object::{Object, ObjectSymbol};
    let dir = folder.join(Layout::Hybrid.dir());
    let stem = format!("c_{entry:x}.");
    let Ok(list) = std::fs::read_dir(&dir) else { return Vec::new() };
    let mut out = BTreeSet::new();
    for e in list.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&stem) || name.ends_with(".kept.o") || name.ends_with(".reached.o") {
            continue;
        }
        let Ok(data) = std::fs::read(e.path()) else { continue };
        let Ok(file) = object::File::parse(&*data) else { continue };
        out.extend(
            file.symbols()
                .filter(|s| s.is_undefined() && s.is_global())
                .filter_map(|s| s.name().ok().filter(|n| !n.is_empty()).map(str::to_string))
                .take(10_000),
        );
    }
    out.into_iter().collect()
}

fn defined_globals(path: &Path) -> Vec<String> {
    std::fs::read(path).map(|d| defined_in(&d)).unwrap_or_default()
}

/// The global names the object `data` defines; none when it can't be read.
pub(super) fn defined_in(data: &[u8]) -> Vec<String> {
    use object::{Object, ObjectSymbol};
    let Ok(file) = object::File::parse(data) else { return Vec::new() };
    file.symbols().filter(|s| s.is_global() && s.is_definition()).filter_map(|s| s.name().ok().map(str::to_string)).take(100_000).collect()
}

/// The name an object defines for a function called `want`: `want` itself, else its stdcall
/// (`_f@12`, from `_f`) or fastcall (`@f@8`) decoration.
fn decorated_name(want: &str, defined: &[String]) -> Option<String> {
    if defined.iter().any(|d| d == want) {
        return Some(want.to_string());
    }
    let bare = want.strip_prefix('_').unwrap_or(want);
    let sized =
        |d: &str, head: &str| d.strip_prefix(head).and_then(|r| r.strip_prefix('@')).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    defined.iter().find(|d| sized(d, want) || d.strip_prefix('@').is_some_and(|r| sized(r, bare))).cloned()
}

/// The name to keep and place: the expected one (`_f` for a 32-bit Microsoft cdecl `f`) or its
/// decoration, else the name as given (which may already be `_f` or `_f@12`) or its decoration;
/// the expected one when the object defines neither.
pub(super) fn object_name(expected: &str, given: &str, defined: &[String]) -> String {
    decorated_name(expected, defined)
        .or_else(|| decorated_name(given, defined))
        .or_else(|| mangled_name(given, defined))
        .unwrap_or_else(|| expected.to_string())
}

/// The name Microsoft's C++ compiler gave a function the C++ names `given` (`ByteStream::Read`,
/// or `Read` when only one function is called that): a C++ function's name in the object carries
/// its class and its types (`?Read@ByteStream@@QAEHXZ`), which nobody writes by hand.
fn mangled_name(given: &str, defined: &[String]) -> Option<String> {
    let given = given.trim();
    let tail = format!("::{given}");
    let found: Vec<&String> = defined.iter().filter(|d| msvc_qualified(d).is_some_and(|q| q == given || q.ends_with(&tail))).collect();
    match found.as_slice() {
        [one] => Some((*one).clone()),
        _ => None,
    }
}

/// A Microsoft C++ name's function with its classes and namespaces (`?Read@ByteStream@@QAEHXZ`
/// is `ByteStream::Read`; `??0X@@…` and `??1X@@…` are `X::X` and `X::~X`); `None` for other names,
/// and for templates and operators but the program's own `new` and `delete`, which go by those words.
pub(super) fn msvc_qualified(decorated: &str) -> Option<String> {
    for (code, word) in [("??2@Y", "new"), ("??3@Y", "delete")] {
        if decorated.starts_with(code) {
            return Some(word.to_string());
        }
    }
    let rest = decorated.strip_prefix('?')?;
    let (special, rest) = match rest.get(..2) {
        Some("?0") => (Some(false), &rest[2..]),
        Some("?1") => (Some(true), &rest[2..]),
        _ => (None, rest),
    };
    let names = rest.split("@@").next()?;
    let parts: Vec<&str> = names.split('@').collect();
    if parts.iter().any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        return None;
    }
    let mut q: Vec<String> = parts.iter().rev().map(|p| p.to_string()).collect();
    match special {
        Some(false) => q.push(parts[0].to_string()),
        Some(true) => q.push(format!("~{}", parts[0])),
        None => {}
    }
    Some(q.join("::"))
}

/// Whether a split's own source is C++: its files in `src/` are named for the program's source
/// files, so one of them `.cpp` (or `.cc`, `.cxx`) says the program was written in C++.
pub(super) fn split_is_cpp(folder: &Path) -> bool {
    std::fs::read_dir(folder.join("src"))
        .map(|d| d.flatten().any(|e| craft_anything_analysis::reasm_context::is_cpp_file(&e.file_name().to_string_lossy())))
        .unwrap_or(false)
}

/// Whether a source file is compiled as C++: a C++ file's, and a header's in a C++ program.
pub(super) fn compiled_as_cpp(source: &str, program_cpp: bool) -> bool {
    let ext = Path::new(source).extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "inl" => true,
        "h" => program_cpp,
        _ => false,
    }
}

/// The flags that say a source file's language where its name doesn't (a header, or C++ in a
/// `.h`): Microsoft's compiler takes anything but `.c` and `.cpp` as a file to link.
/// The flags in a record's `"flags"` that toolchain.json's `now` doesn't give and extra_flags
/// doesn't hold, one flag each: flags written there by hand.
fn hand_flags(was: &[String], now: &[String], extra: &[String]) -> Vec<String> {
    let have = |f: &str| now.iter().chain(extra).flat_map(|x| x.split_whitespace()).any(|x| x == f);
    let mut out: Vec<String> = Vec::new();
    for f in was.iter().flat_map(|x| x.split_whitespace()) {
        if !have(f) && !out.iter().any(|o| o == f) {
            out.push(f.to_string());
        }
    }
    out
}

/// Why a compile flag is a linker option, if one is: Microsoft's compiler takes everything after
/// `/link` for the linker, the source file too, and says only "missing source filename" (FDNY's
/// builder gave the hybrid `/link /BASE:0x400000 /INCREMENTAL:NO` and no function compiled).
fn linker_flag<'a>(family: &str, flags: impl IntoIterator<Item = &'a String>) -> Option<String> {
    let flags: Vec<&String> = flags.into_iter().collect();
    if family == "msvc" {
        let f = flags.iter().find(|f| {
            let t = f.trim().to_ascii_lowercase();
            t == "/link" || t == "-link" || t.starts_with("/link ") || t.starts_with("-link ")
        })?;
        return Some(format!(
            "{f:?} is for the linker: the compiler would take everything after /link, the C file too, for the linker, so nothing would compile."
        ));
    }
    None
}

fn language_flags(family: &str, source: &str, program_cpp: bool) -> Vec<String> {
    let cpp = compiled_as_cpp(source, program_cpp);
    let ext = Path::new(source).extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if family == "msvc" {
        return vec![if cpp { "/TP" } else { "/TC" }.to_string()];
    }
    let gnu = family.starts_with("gcc") || family.starts_with("clang") || family.starts_with("mingw");
    if gnu && !matches!(ext.as_str(), "c" | "cpp" | "cc" | "cxx") {
        return vec!["-x".to_string(), if cpp { "c++" } else { "c" }.to_string()];
    }
    Vec::new()
}

/// `symbol`: the function's name in the object, kept global. The hybrid's other C functions stay
/// global but weak where the object defines them too, so a call to one reaches its own object's.
/// The object's other definitions (constants, inline helpers, string literals) are its own, as
/// another C function's object may define the same.
/// A preprocess step with `{compiler_home}` filled in: the folder above the compiler's own `bin`
/// (tmc's `AGBCC_PATH`, tools/agbcc), whose headers its C includes (`<string.h>` from
/// tools/agbcc/include). An argument naming it is left out when the compiler has no such folder.
fn with_compiler_home(step: &[String], program: &str) -> Vec<String> {
    let parent = |p: &str| p.trim_end_matches(['/', '\\']).rsplit_once(['/', '\\']).map(|(a, _)| a.to_string());
    let home = parent(program).and_then(|bin| parent(&bin)).filter(|h| !h.is_empty());
    step.iter()
        .filter_map(|a| match (&home, a.contains("{compiler_home}")) {
            (_, false) => Some(a.clone()),
            (Some(h), true) => Some(a.replace("{compiler_home}", h)),
            (None, true) => None,
        })
        .collect()
}

/// `flags` parted into the preprocessor's (includes, defines, undefines, forced includes, each
/// with its value when that is the next flag) and the rest.
fn preprocessor_flags(flags: &[String]) -> (Vec<String>, Vec<String>) {
    const TAKES: [&str; 6] = ["-I", "-D", "-U", "-include", "-iquote", "-isystem"];
    let (mut pre, mut rest) = (Vec::new(), Vec::new());
    let mut it = flags.iter();
    while let Some(f) = it.next() {
        if TAKES.contains(&f.as_str()) {
            pre.push(f.clone());
            pre.extend(it.next().cloned());
        } else if ["-I", "-D", "-U"].iter().any(|p| f.starts_with(p)) {
            pre.push(f.clone());
        } else {
            rest.push(f.clone());
        }
    }
    (pre, rest)
}

/// The program runs that compile one function's source: each command, where it runs and the file
/// it writes; and the object they come to.
pub(super) struct Steps {
    pub(super) steps: Vec<(Vec<String>, Runs, String)>,
    pub(super) object: String,
    pub(super) env: BTreeMap<String, String>,
}

/// How `f`'s source is compiled to an object named from `stem`, with `more` flags after the
/// record's.
pub(super) fn compile_steps(folder: &Path, rec: &Record, f: &Function, stem: &str, more: &[String]) -> Result<Steps, ToolError> {
    let prog = setup::program(&rec.compiler.family)
        .ok_or_else(|| ToolError::invalid(format!("{:?} isn't a compiler family the catalogue knows", rec.compiler.family)))?;
    let runs = Runs::parse(&rec.compiler.runs_in).ok_or_else(|| ToolError::invalid(format!("{:?} isn't a place to run", rec.compiler.runs_in)))?;
    let wsl = matches!(runs, Runs::Wsl(_));
    let env = compiler_env(&rec.compiler.program, &runs, &rec.env);
    let compiled = format!("{stem}{}", prog.output);
    let source = if wsl { wsl_path(Path::new(&f.source)) } else { f.source.clone() };
    let mut flags: Vec<String> = rec.flags.iter().chain(&rec.extra_flags).cloned().collect();
    // Its language, from its name: FDNY's game is C++, and its files are named as its authors
    // named them (`evergame.cpp`, `SArray.h`).
    flags.extend(language_flags(&rec.compiler.family, &f.source, split_is_cpp(folder)));
    flags.push(if rec.compiler.family == "msvc" { format!("/D{HYBRID_DEFINE}") } else { format!("-D{HYBRID_DEFINE}") });
    flags.extend(more.iter().cloned());
    let mut template = vec![rec.compiler.program.clone()];
    template.extend(prog.compile.iter().cloned());
    let mut steps: Vec<(Vec<String>, Runs, String)> = Vec::new();
    // agbcc has no preprocessor: tmc runs cpp first, and agbcc refused `-I`.
    let source = match prog.preprocess.as_ref().filter(|p| !p.is_empty()) {
        Some(pre) => {
            let (pre_flags, rest) = preprocessor_flags(&flags);
            flags = rest;
            let i = format!("{stem}.i");
            let pre = with_compiler_home(pre, &rec.compiler.program);
            steps.push((command_for(&pre, &pre_flags, &source, &i), runs.clone(), i.clone()));
            i
        }
        None => source,
    };
    steps.push((command_for(&template, &flags, &source, &compiled), runs.clone(), compiled.clone()));
    let mut object = compiled.clone();
    if let Some(asm) = prog.assemble.as_ref().filter(|a| !a.is_empty()) {
        object = format!("{stem}.o");
        steps.push((command_for(asm, &[], &compiled, &object), runs.clone(), object.clone()));
    }
    Ok(Steps { steps, object, env })
}

/// The functions of `rec` built from C whose compiler passed them arguments in registers it chose
/// ([`super::inlined::chosen_registers`]), by entry, with their names in the C: each is compiled
/// `static`. Only Visual C++ for x86 was seen to. Those of the first pass are left out: each is in
/// a file of its own, as it was scored. Reads every one's assembly, so a build asks once.
pub(super) fn static_ones(folder: &Path, rec: &Record) -> BTreeMap<u64, String> {
    if rec.compiler.family != "msvc" {
        return BTreeMap::new();
    }
    let Ok(m) = load_manifest(folder) else { return BTreeMap::new() };
    if !m.processor.eq_ignore_ascii_case("x86") {
        return BTreeMap::new();
    }
    let chosen = |e: u64| {
        let file = m.functions.iter().find(|x| x.entry == e).map(|x| folder.join(&x.file));
        file.and_then(|p| std::fs::read_to_string(p).ok()).is_some_and(|asm| !super::inlined::chosen_registers(&asm).is_empty())
    };
    rec.functions.iter().filter(|f| f.from == "c" && !first_pass(folder, f) && chosen(f.entry)).map(|f| (f.entry, f.symbol.clone())).collect()
}

/// Make the `static` functions a COFF object (`data`) defines under `names` external, as the
/// linker and the score need them. How many were.
pub(super) fn make_external(data: &mut [u8], names: &[&str]) -> usize {
    const RECORD: usize = 18;
    const STATIC: u8 = 3;
    const EXTERNAL: u8 = 2;
    let word = |d: &[u8], at: usize| d.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes).and_then(|v| usize::try_from(v).ok());
    if data.get(..2) != Some(&[0x4c, 0x01]) {
        return 0;
    }
    let (Some(table), Some(count)) = (word(data, 8), word(data, 12)) else { return 0 };
    let Some(strings) = count.checked_mul(RECORD).and_then(|n| n.checked_add(table)) else { return 0 };
    let (mut n, mut made) = (0, 0);
    while n < count {
        let at = table + n * RECORD;
        let Some(symbol) = data.get(at..at + RECORD) else { break };
        let long = symbol.starts_with(&[0; 4]).then(|| word(symbol, 4)).flatten();
        let text = match long {
            Some(off) => strings.checked_add(off).and_then(|s| data.get(s..)).unwrap_or_default(),
            None => &symbol[..8],
        };
        let name = String::from_utf8_lossy(text.split(|b| *b == 0).next().unwrap_or_default()).into_owned();
        let in_section = i16::from_le_bytes([symbol[12], symbol[13]]) > 0;
        let auxiliary = usize::from(symbol[17]);
        if symbol[16] == STATIC && in_section && names.contains(&super::small_model::bare_name(&name).as_str()) {
            data[at + 16] = EXTERNAL;
            made += 1;
        }
        n += 1 + auxiliary;
    }
    made
}

/// `f` with a source of its own under `stem`, as [`super::small_model::as_compiled`] makes it, with
/// errors and lines told as its file's; `f` as it is where that changes nothing.
fn by_itself(folder: &Path, statics: &BTreeMap<u64, String>, f: &Function, symbol: &str, stem: &str) -> Result<Function, ToolError> {
    if first_pass(folder, f) || !f.alone && statics.is_empty() {
        return Ok(f.clone());
    }
    let bare = symbol.trim_start_matches(['_', '@']).split('@').next().unwrap_or(symbol);
    let others: Vec<&str> = statics.iter().filter(|(e, _)| **e != f.entry).map(|(_, n)| n.as_str()).collect();
    let own = [f.symbol.as_str(), symbol, bare];
    let made =
        std::fs::read_to_string(&f.source).ok().and_then(|t| super::small_model::as_compiled(&t, &own, f.alone, statics.contains_key(&f.entry), &others));
    let Some(text) = made else { return Ok(f.clone()) };
    let extension = Path::new(&f.source).extension().map_or_else(|| "c".into(), |e| e.to_string_lossy().into_owned());
    let own = folder.join(format!("{stem}.{extension}"));
    let named = f.source.replace('\\', "\\\\");
    write(&own, format!("#line 1 \"{named}\"\n{text}").as_bytes())?;
    Ok(Function { source: own.display().to_string(), ..f.clone() })
}

/// The most functions a build finds source lines for, each a compile more: those whose source was
/// given last, as they are the ones being worked on.
const LINED: usize = 4;

/// Add to each scored function that differs the line of its source that made its first differing
/// instruction (`first_difference.source_line`: file, line, text), where the compiler can say it:
/// its file is compiled once more with the compiler's own line information asked for, which is
/// used only if the code comes out the same. Says why not in the build's `source_lines` otherwise.
fn add_source_lines(
    folder: &Path,
    rec: &Record,
    compiled: &[(&Function, String)],
    scores: &mut [Value],
    deadline: Instant,
    cancel: &craft_anything_platform::process::Cancel,
) -> Result<Option<String>, ToolError> {
    use craft_anything_formats::source_lines::{dwarf_line, msvc_listing_line};
    let differs = |s: &Value| s["first_difference"]["rebuild_offset"].as_u64();
    if !scores.iter().any(|s| differs(s).is_some()) {
        return Ok(None);
    }
    let family = rec.compiler.family.as_str();
    let Some(info) = super::lookup::compiler(family).and_then(|c| c.lines) else {
        return Ok(Some(format!("not given: which source line made an instruction isn't read from {family}'s compiler here")));
    };
    let statics = &static_ones(folder, rec);
    let wanted: Vec<(&Function, &String, usize, u64)> = compiled
        .iter()
        .rev()
        .filter_map(|(f, symbol)| {
            let at = scores.iter().position(|s| s["entry"] == json!(format!("{:#x}", f.entry)))?;
            Some((*f, symbol, at, differs(scores.get(at)?)?))
        })
        .take(LINED)
        .collect();
    for (f, symbol, at, offset) in wanted {
        let usual = compile_steps(folder, rec, f, &format!("{}/c_{:x}", Layout::Hybrid.dir(), f.entry), &[])?.object;
        let stem = format!("{}/lines_{:x}", Layout::Hybrid.dir(), f.entry);
        let listing = format!("{stem}.cod");
        let (super::lookup::LineInfo::Listing(flags) | super::lookup::LineInfo::Dwarf(flags)) = info;
        let more: Vec<String> = flags.iter().map(|x| x.replace("{listing}", &listing)).collect();
        let Steps { steps, object, env } = compile_steps(folder, rec, &by_itself(folder, statics, f, symbol, &stem)?, &stem, &more)?;
        let mut made = true;
        for (argv, r, _) in steps {
            made = made && run_env(&argv, &r, folder, &env, deadline, cancel)?.failed.is_none();
        }
        let (Ok(as_built), Ok(with_lines)) = (std::fs::read(folder.join(&usual)), std::fs::read(folder.join(&object))) else { continue };
        if !made || code_of(&as_built).is_none_or(|c| Some(c) != code_of(&with_lines)) {
            continue;
        }
        let line = match info {
            super::lookup::LineInfo::Listing(_) => {
                std::fs::read(folder.join(&listing)).ok().and_then(|b| msvc_listing_line(&String::from_utf8_lossy(&b), symbol, offset))
            }
            super::lookup::LineInfo::Dwarf(_) => dwarf_line(&with_lines, symbol, offset),
        };
        let Some(line) = line else { continue };
        // The file as compiled, when it is the function's own; a header's name otherwise.
        let name = |p: &str| p.rsplit(['/', '\\']).next().unwrap_or(p).to_ascii_lowercase();
        let own = line.file.as_deref().is_none_or(|x| name(x) == name(&f.source));
        let path = match line.file.as_deref().filter(|_| !own) {
            Some(x) => PathBuf::from(x),
            None => PathBuf::from(&f.source),
        };
        let text = std::fs::read(&path)
            .ok()
            .and_then(|b| String::from_utf8_lossy(&b).lines().nth(usize::try_from(line.line).ok()?.checked_sub(1)?).map(|l| l.trim().to_string()));
        if let Some(score) = scores.get_mut(at) {
            score["first_difference"]["source_line"] = json!({"file": path.display().to_string(), "line": line.line, "text": text});
        }
    }
    Ok(None)
}

/// The code an object holds: its code sections' bytes, in order.
pub(super) fn code_of(object: &[u8]) -> Option<Vec<Vec<u8>>> {
    use object::{Object, ObjectSection};
    let file = object::File::parse(object).ok()?;
    let code: Vec<Vec<u8>> = file.sections().filter(|s| s.kind() == object::SectionKind::Text).filter_map(|s| Some(s.data().ok()?.to_vec())).collect();
    (!code.is_empty()).then_some(code)
}

/// Where a first pass's objects are kept between builds, and what [`Kept`] was made of.
const FIRST_OBJECTS: &str = "build-first-pass";
/// Raised when what's done to an object after compiling changes.
/// Functions set aside with all the compiler said; the rest have its first error (FDNY's 2,500 came
/// to 11 MB).
const WHOLE_REASONS: usize = 40;
const KEPT_VERSION: u32 = 5;

/// Whether a function's source is as the first pass wrote it ([`super::first_pass`]).
fn first_pass(folder: &Path, f: &Function) -> bool {
    Path::new(&f.source).starts_with(folder.join(super::first_pass::FOLDER))
}

/// The object of a function the first pass wrote, kept from an earlier build of the same source: a
/// builder's hybrid has over a thousand of them, and compiling each takes most of a second.
struct Kept(String);

/// What the split's shared headers declare, by the names each declares.
pub(super) struct Declared {
    items: Vec<String>,
    named: BTreeMap<String, Vec<usize>>,
    /// The declarations each one uses.
    uses: Vec<Vec<usize>>,
    /// Each one's own print.
    prints: Vec<String>,
    /// Those that count whatever a function uses: directives, and enumerations, whose names are
    /// inside them.
    always: String,
}

fn words_of(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|w| !w.is_empty()).collect()
}

impl Declared {
    pub(super) fn open(folder: &Path) -> Declared {
        use super::small_model::{Kind, items};
        let shared = super::shared::text(folder);
        let mut out = Declared {
            items: Vec::new(),
            named: BTreeMap::new(),
            uses: Vec::new(),
            prints: Vec::new(),
            always: std::fs::read_to_string(folder.join("include/context.h")).unwrap_or_default(),
        };
        for i in items(&shared) {
            let text = &shared[i.start..i.end];
            if i.kind == Kind::Directive || words_of(text).contains("enum") {
                out.always.push_str(text);
                continue;
            }
            let name = i.key.rsplit([' ', ':']).next().unwrap_or(&i.key).to_string();
            out.named.entry(name).or_default().push(out.items.len());
            out.items.push(text.to_string());
        }
        // Once for all functions: a program's shared declarations are thousands, and each function
        // that uses one uses what that one does.
        out.uses = out.items.iter().map(|t| out.used_in(t)).collect();
        out.prints = out.items.iter().map(|t| craft_anything_evidence::sha256_hex(t.as_bytes())).collect();
        out
    }

    fn used_in(&self, text: &str) -> Vec<usize> {
        words_of(text).into_iter().filter_map(|w| self.named.get(w)).flatten().copied().collect()
    }

    /// What tells one set of what `text` uses from another.
    pub(super) fn print_of(&self, text: &str) -> String {
        let used: Vec<&str> = self.reached(text).into_iter().map(|k| self.prints[k].as_str()).collect();
        craft_anything_evidence::sha256_hex(used.concat().as_bytes())
    }

    /// Every declaration `text` uses, and what those use.
    pub(super) fn used_by(&self, text: &str) -> String {
        self.reached(text).into_iter().map(|k| self.items[k].as_str()).collect::<Vec<_>>().join("\n")
    }

    /// What someone who reads `text` needs of them, in at most so many bytes: what it names, and
    /// what the members it uses are, nearest first. Member functions it doesn't call are left out.
    pub(super) fn shown_for(&self, text: &str, most: usize) -> String {
        let words = words_of(text);
        let mut out: BTreeMap<usize, String> = BTreeMap::new();
        let mut seen: BTreeSet<usize> = BTreeSet::new();
        let (mut level, mut bytes) = (self.used_in(text), 0);
        while !level.is_empty() {
            let mut next = Vec::new();
            for k in std::mem::take(&mut level) {
                let item = &self.items[k];
                // That there is such a type is plain from its use.
                if !seen.insert(k) || !item.contains(['{', '(', '=']) && item.split_whitespace().count() == 2 {
                    continue;
                }
                let (said, reaches) = self.said_of(item, &words);
                if bytes + said.len() > most {
                    continue;
                }
                bytes += said.len() + 1;
                out.insert(k, said);
                next.extend(reaches);
            }
            level = next;
        }
        out.into_values().collect::<Vec<_>>().join("\n")
    }

    /// A declaration without the member functions `words` don't name, and the declarations that
    /// the members they do name use.
    fn said_of(&self, item: &str, words: &BTreeSet<&str>) -> (String, Vec<usize>) {
        let (mut said, mut reaches) = (String::new(), Vec::new());
        let whole = !item.contains('{');
        for (i, line) in item.lines().enumerate() {
            let called = line
                .trim_end()
                .strip_suffix(");")
                .and_then(|l| l.split('(').next())
                .and_then(|l| l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next_back());
            if let Some(f) = called
                && !whole
                && i > 0
                && !words.contains(f)
            {
                continue;
            }
            said.push_str(line);
            said.push('\n');
            if whole || i == 0 || words_of(line).into_iter().any(|w| words.contains(w) && !self.named.contains_key(w)) {
                reaches.extend(self.used_in(line));
            }
        }
        (said.trim_end().to_string(), reaches)
    }

    fn reached(&self, text: &str) -> BTreeSet<usize> {
        let mut seen: BTreeSet<usize> = BTreeSet::new();
        let mut todo = self.used_in(text);
        while let Some(k) = todo.pop() {
            if seen.insert(k) {
                todo.extend(self.uses[k].iter().filter(|u| !seen.contains(u)));
            }
        }
        seen
    }
}

/// Where the object of `f` is kept, by everything it is made of. `None` for a source that includes
/// a file of the person's or a builder's own, which can change unseen.
fn kept_object(folder: &Path, m: &Manifest, rec: &Record, statics: &BTreeMap<u64, String>, declared: &Declared, f: &Function, symbol: &str) -> Option<Kept> {
    let text = std::fs::read_to_string(&f.source).ok()?;
    let mut shares = false;
    for l in text.lines().filter_map(|l| l.trim().strip_prefix('#')).filter(|l| l.trim_start().starts_with("include")) {
        if l.contains('<') {
            continue;
        }
        if !l.contains("../include/matched.h\"") && !l.contains("../include/context.h\"") {
            return None;
        }
        shares = true;
    }
    // As it's compiled: another function's code in its file is no part of one compiled alone.
    let bare = symbol.trim_start_matches(['_', '@']).split('@').next().unwrap_or(symbol);
    let given: Vec<&str> = statics.iter().filter(|(e, _)| **e != f.entry).map(|(_, n)| n.as_str()).collect();
    let text = if first_pass(folder, f) {
        text
    } else {
        super::small_model::as_compiled(&text, &[f.symbol.as_str(), symbol, bare], f.alone, statics.contains_key(&f.entry), &given).unwrap_or(text)
    };
    let uses = if shares { format!("{}{}", declared.always, declared.used_by(&text)) } else { String::new() };
    // Other functions of the hybrid it defines too are kept weak, so which they are matters.
    let words = words_of(&text);
    let others: BTreeSet<&str> =
        rec.functions.iter().filter(|g| g.entry != f.entry && g.from == "c" && words.contains(g.symbol.as_str())).map(|g| g.symbol.as_str()).collect();
    // A copy of the split (a small model's tries are built in one) has the same objects.
    let flags: Vec<String> = rec.flags.iter().chain(&rec.extra_flags).map(|s| super::small_model::in_copy(s, folder, Path::new("split"))).collect();
    // As it's laid out, too: a compiler can make other code of the same words on other lines
    // (`__LINE__` and `assert` are only the plainest way), and nobody would see it here.
    let made_of = json!([KEPT_VERSION, rec.compiler.program, flags, rec.env, m.objcopy, m.linker, symbol, others, f.copies, text, uses]);
    Some(Kept(format!("{FIRST_OBJECTS}/{:x}_{}", f.entry, craft_anything_evidence::sha256_hex(made_of.to_string().as_bytes()))))
}

impl Kept {
    fn take(&self, folder: &Path, f: &Function) -> Option<Compiled> {
        let symbol = std::fs::read_to_string(folder.join(format!("{}.txt", self.0))).ok()?;
        let stem = format!("{}/c_{:x}", Layout::Hybrid.dir(), f.entry);
        let object = format!("{stem}.kept.o");
        std::fs::copy(folder.join(format!("{}.kept.o", self.0)), folder.join(&object)).ok()?;
        let reached = folder.join(format!("{}.reached.o", self.0));
        if reached.is_file() {
            std::fs::copy(reached, folder.join(format!("{stem}.reached.o"))).ok()?;
        }
        Some(Compiled { object: Some(object), symbol, commands: Vec::new(), lines: Vec::new(), failed: None })
    }

    /// Only to save time, so a copy that fails is let be; the name goes in last, and marks it whole.
    fn keep(&self, folder: &Path, f: &Function, c: &Compiled) {
        let (Some(object), None) = (&c.object, &c.failed) else { return };
        if c.commands.is_empty() || std::fs::create_dir_all(folder.join(FIRST_OBJECTS)).is_err() {
            return;
        }
        let copied = std::fs::copy(folder.join(object), folder.join(format!("{}.kept.o", self.0))).is_ok();
        let reached = folder.join(format!("{}/c_{:x}.reached.o", Layout::Hybrid.dir(), f.entry));
        let copied = copied && (!reached.is_file() || std::fs::copy(reached, folder.join(format!("{}.reached.o", self.0))).is_ok());
        if copied {
            let _ = std::fs::write(folder.join(format!("{}.txt", self.0)), &c.symbol);
        }
    }
}

/// Compile each function, several at once: each has files of its own, and most of the time goes on
/// starting programs. (1,375 functions of FDNYFirefighter.exe took over an hour one by one.)
fn compile_all(
    folder: &Path,
    m: &Manifest,
    rec: &Record,
    from_c: &[&Function],
    symbol_of: &(dyn Fn(&Function) -> String + Sync),
    deadline: Instant,
    cancel: &craft_anything_platform::process::Cancel,
) -> Vec<Result<Compiled, ToolError>> {
    let statics = static_ones(folder, rec);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(4, usize::from).min(from_c.len());
    let declared = Declared::open(folder);
    let work = || {
        let mut done = Vec::new();
        while let Some((k, f)) = {
            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            from_c.get(k).map(|f| (k, f))
        } {
            let symbol = symbol_of(f);
            let kept = kept_object(folder, m, rec, &statics, &declared, f, &symbol);
            let c = match kept.as_ref().and_then(|k| k.take(folder, f)) {
                Some(c) => Ok(c),
                None => compile(folder, m, (rec, &statics), f, &symbol, deadline, cancel),
            };
            if let (Some(k), Ok(c)) = (&kept, &c) {
                k.keep(folder, f, c);
            }
            // Nothing is built after an error like this one, so the others needn't be compiled.
            if c.is_err() {
                next.store(from_c.len(), std::sync::atomic::Ordering::Relaxed);
            }
            done.push((k, c));
        }
        done
    };
    let mut all: Vec<(usize, Result<Compiled, ToolError>)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_else(|_| vec![(0, Err(ToolError::invalid("compiling a function stopped unexpectedly")))])).collect()
    });
    // An error comes first, as a function after it may never have been started.
    all.sort_by_key(|(k, c)| (c.is_ok(), *k));
    all.into_iter().map(|(_, c)| c).collect()
}

fn compile(
    folder: &Path,
    m: &Manifest,
    (rec, statics): (&Record, &BTreeMap<u64, String>),
    f: &Function,
    symbol: &str,
    deadline: Instant,
    cancel: &craft_anything_platform::process::Cancel,
) -> Result<Compiled, ToolError> {
    let stem = format!("{}/c_{:x}", Layout::Hybrid.dir(), f.entry);
    let mut out = Compiled { object: None, symbol: symbol.to_string(), commands: Vec::new(), lines: Vec::new(), failed: None };
    let persons = rebuild_of(folder).map(persons_assembly).unwrap_or_default();
    if let Some(at) = inline_assembly(Path::new(&f.source), &persons) {
        out.failed = Some(format!(
            "{} ({:#x}) is in the hybrid from {}, which uses inline assembly ({at}): a function built from C counts toward the match only when it is C the compiler translated, so a file with assembly in it isn't built",
            f.name, f.entry, f.source
        ));
        return Ok(out);
    }
    if let Some(at) = machine_shaped(Path::new(&f.source), symbol) {
        out.failed = Some(format!(
            "{} ({:#x}) is in the hybrid from {}, but its C is the disassembly written out in C ({at}): a function counts toward the match only when it's the program's own code rebuilt, with its values named for what they hold and its memory reached through the program's types (structures and their fields), as its author wrote it. Start from the person's source or the decompiled C, give it real names and types, and adapt it until it matches",
            f.name, f.entry, f.source
        ));
        return Ok(out);
    }
    let Steps { steps, object, env } = compile_steps(folder, rec, &by_itself(folder, statics, f, symbol, &stem)?, &stem, &[])?;
    let mut object = object;
    for (argv, r, made) in steps {
        let _ = std::fs::remove_file(folder.join(&made));
        let ran = run_env(&argv, &r, folder, &env, deadline, cancel)?;
        out.commands.push(r.command(&argv[0], &argv[1..]));
        out.lines.push(ran.line.clone());
        let missing = !folder.join(&made).is_file();
        if ran.failed.is_some() || missing {
            let mut why = format!("{}: {}", ran.failed.unwrap_or_else(|| format!("it wrote no {made}")), excerpt(&errors_first(&ran.output)));
            if let Some(note) = std::fs::read_to_string(&f.source).ok().and_then(|t| keyword_before_type(&t)) {
                why.push_str(&format!(" ({note})"));
            }
            let language = super::lookup::language_of(&f.source, split_is_cpp(folder));
            for note in super::lookup::error_notes(&rec.compiler.family, language, &ran.output) {
                why.push_str(&format!("\n({note})"));
            }
            if let Some(note) = missing_header_note(folder, &ran.output) {
                why.push_str(&format!(" ({note})"));
            }
            out.failed = Some(why);
            return Ok(out);
        }
    }
    // The first pass writes such a function static itself, and its copy in front of a caller too,
    // which a call would stay with instead of going to the program's own.
    let made: Vec<String> = if first_pass(folder, f) {
        std::iter::once(f.symbol.clone()).chain(f.copies.keys().map(|n| super::small_model::bare_name(n))).collect()
    } else {
        statics.values().cloned().collect()
    };
    if !made.is_empty()
        && let Ok(mut data) = std::fs::read(folder.join(&object))
        && make_external(&mut data, &made.iter().map(String::as_str).collect::<Vec<_>>()) > 0
    {
        write(&folder.join(&object), &data)?;
    }
    // Microsoft's objects are COFF: GNU objcopy turns them into ELF for the linker.
    let head = std::fs::read(folder.join(&object)).map(|b| b.get(..4).map(<[u8]>::to_vec).unwrap_or_default()).unwrap_or_default();
    if head != b"\x7fELF" {
        let formats = match head.get(..2) {
            Some([0x4c, 0x01]) => ("pe-i386", "elf32-i386"),
            _ => {
                out.failed = Some(format!("{object} is neither ELF nor a 32-bit x86 COFF object, which the hybrid build can take"));
                return Ok(out);
            }
        };
        let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(120));
        let Some((distro, objcopy)) = compilers::wsl_program("objcopy", left, cancel) else {
            out.failed = Some(format!("{object} is a COFF object, and turning it into ELF needs GNU objcopy in WSL, which isn't here"));
            return Ok(out);
        };
        let elf = format!("{stem}.elf.o");
        let r = Runs::Wsl(distro);
        let argv: Vec<String> = [objcopy.as_str(), "-I", formats.0, "-O", formats.1, "-w", "-R", ".debug*", "-R", ".drectve", "-R", ".chks64", &object, &elf]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let _ = std::fs::remove_file(folder.join(&elf));
        let ran = run_env(&argv, &r, folder, &BTreeMap::new(), deadline, cancel)?;
        out.commands.push(r.command(&argv[0], &argv[1..]));
        out.lines.push(ran.line.clone());
        if ran.failed.is_some() || !folder.join(&elf).is_file() {
            out.failed = Some(format!("turning {object} into ELF failed: {}", excerpt(&ran.output)));
            return Ok(out);
        }
        if let Err(why) = fix_pc_relative(&folder.join(&elf)).and_then(|_| literals_read_only(&folder.join(&elf))) {
            out.failed = Some(format!("{elf} can't be corrected: {why}"));
            return Ok(out);
        }
        object = elf;
    }
    if let Err(why) = undefine_common(&folder.join(&object)) {
        out.failed = Some(format!("{object} can't be read as an ELF object: {why}"));
        return Ok(out);
    }
    // A 32-bit Microsoft compiler decorates a stdcall or fastcall function's name with its
    // arguments' size (`_f@12`, `@f@8`): the name the object really defines is the one kept.
    let defined = defined_globals(&folder.join(&object));
    let symbol = object_name(symbol, &f.symbol, &defined);
    let symbol = symbol.as_str();
    out.symbol = symbol.to_string();
    // A function registered earlier whose source no longer defines it: say so, rather than leave
    // the linker to report a symbol the link script names as not found.
    if !defined.is_empty() && !defined.iter().any(|d| d == symbol) {
        let mut names: Vec<&str> = defined.iter().map(String::as_str).take(12).collect();
        names.sort_unstable();
        out.failed = Some(format!(
            "{} ({:#x}) is in the hybrid from {}, but compiled, that file doesn't define {}: it defines {}. A function's `symbol` is the name its C gives it (one of those, without a leading _ or @), not the split's name for it. Give the entry, the file and that name again, or, if this function's C has moved or gone, take it out with remove: [\"{:#x}\"]",
            f.name,
            f.entry,
            f.source,
            f.symbol,
            names.join(", "),
            f.entry
        ));
        return Ok(out);
    }
    // Another C function of the hybrid that this object defines too is kept global but weak: a
    // file that defines several of the program's functions gives each one's object a copy of the
    // others, and made local, a call to one went to that copy, beside the caller, instead of to the
    // function's own place (FDNY's THandle_Create, 105 of 105, fell to 103 when Create3DTHandle
    // joined its file). Weak, it yields to the object compiled for its own entry.
    let kept = format!("{stem}.kept.o");
    let msvc_x86 = rec.compiler.family == "msvc" && m.processor.eq_ignore_ascii_case("x86");
    let shared: Vec<String> = rec
        .functions
        .iter()
        .filter(|g| g.entry != f.entry && g.from == "c")
        .map(|g| object_name(&if msvc_x86 { format!("_{}", g.symbol) } else { g.symbol.clone() }, &g.symbol, &defined))
        .filter(|n| n.as_str() != symbol && defined.contains(n) && !f.copies.contains_key(n))
        .collect();
    let mut argv = vec![m.objcopy.clone(), format!("--keep-global-symbol={symbol}")];
    for n in &shared {
        argv.push(format!("--keep-global-symbol={n}"));
        argv.push(format!("--weaken-symbol={n}"));
    }
    // A copy goes by a name the link script gives the original's address, which stands over it.
    for (name, own, _) in f.copied().filter(|c| c.1 != symbol) {
        argv.extend([format!("--keep-global-symbol={own}"), format!("--weaken-symbol={own}"), format!("--redefine-sym={own}={name}")]);
    }
    argv.extend([object.clone(), kept.clone()]);
    let _ = std::fs::remove_file(folder.join(&kept));
    let ran = run_env(&argv, &Runs::Host, folder, &BTreeMap::new(), deadline, cancel)?;
    out.commands.push(argv.clone());
    out.lines.push(ran.line.clone());
    if ran.failed.is_some() || !folder.join(&kept).is_file() {
        out.failed = Some(format!("keeping only {symbol} global in {object} failed: {}", excerpt(&ran.output)));
        return Ok(out);
    }
    if let Some((argv, failed)) = rename_for_link(folder, &m.objcopy, &kept, deadline, cancel)? {
        out.commands.push(argv);
        if !failed.is_empty() {
            out.failed = Some(format!("renaming the names ld.lld misreads in {kept} failed: {failed}"));
            return Ok(out);
        }
    }
    // An x86 file compiled a function to a section (MSVC's /Gy) brings the functions the chosen
    // one doesn't reach too, and with them names nothing defines: LEGO Island's whole
    // mxtransitionmanager.cpp, for DissolveTransition, failed to link on its constructor's
    // `__except_list`. A copy holding only the sections the function reaches is made beside it,
    // for a link that fails with the whole object; one that links stays as it is, as the cut
    // copy lays its data out anew (FDNY's SetupCurrent3dDesc, 27 of 27, fell to 26 when its
    // string moved).
    if m.processor.eq_ignore_ascii_case("x86") {
        let reached = format!("{stem}.reached.o");
        let _ = std::fs::remove_file(folder.join(&reached));
        let argv = vec![m.linker.clone(), "-r".into(), "--gc-sections".into(), "-u".into(), link_name(symbol), "-o".into(), reached.clone(), kept.clone()];
        let ran = run_env(&argv, &Runs::Host, folder, &BTreeMap::new(), deadline, cancel)?;
        if ran.failed.is_some() {
            let _ = std::fs::remove_file(folder.join(&reached));
        }
    }
    out.object = Some(kept);
    Ok(out)
}

/// Visual C++ 6 puts each string literal (`??_C@…`) in a writable `.data` section of its own, and
/// the hybrid drops a C object's writable data (the original's is used): Funk-Flitzer's functions
/// failed to link on their own strings. Such a section is renamed `.rdata` and made read-only, so
/// it goes with the function like any constant. Returns how many were.
fn literals_read_only(path: &Path) -> Result<usize, String> {
    use object::{Object, ObjectSymbol};
    let mut d = std::fs::read(path).map_err(|e| e.to_string())?;
    let marked: BTreeSet<usize> = {
        let file = object::File::parse(&*d).map_err(|e| e.to_string())?;
        file.symbols().filter(|s| s.name().is_ok_and(|n| n.starts_with("??_C@"))).filter_map(|s| s.section_index()).map(|i| i.0).collect()
    };
    if marked.is_empty() {
        return Ok(0);
    }
    let u16_at = |d: &[u8], at: usize| d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |d: &[u8], at: usize| d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    if d.get(..6) != Some(b"\x7fELF\x01\x01".as_slice()) {
        return Err("it isn't a little-endian 32-bit ELF object".into());
    }
    let (shoff, shent, shnum, names_at) = (
        u32_at(&d, 0x20).ok_or("no section table")?,
        u16_at(&d, 0x2E).ok_or("no section table")?,
        u16_at(&d, 0x30).ok_or("no section table")?,
        u16_at(&d, 0x32).ok_or("no section table")?,
    );
    let header = |i: usize| shoff.checked_add(i.checked_mul(shent)?).filter(|h| h + 40 <= d.len() && shent >= 40 && i < shnum);
    let names_header = header(names_at).ok_or("no section names")?;
    let (off, size) = (u32_at(&d, names_header + 16).ok_or("no section names")?, u32_at(&d, names_header + 20).ok_or("no section names")?);
    let mut names = d.get(off..off.saturating_add(size)).ok_or("the section names are cut short")?.to_vec();
    let rdata = names.len();
    names.extend_from_slice(b".rdata\0");
    let put = |d: &mut Vec<u8>, at: usize, v: usize| -> Result<(), String> {
        let v = u32::try_from(v).map_err(|_| "the object is too big".to_string())?;
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
        Ok(())
    };
    let mut done = 0;
    let targets: Vec<usize> = marked.iter().filter_map(|&i| header(i)).collect();
    let at = d.len();
    d.extend_from_slice(&names);
    put(&mut d, names_header + 16, at)?;
    put(&mut d, names_header + 20, names.len())?;
    for h in targets {
        // PROGBITS only: a literal's bytes.
        if u32_at(&d, h + 4) != Some(1) {
            continue;
        }
        put(&mut d, h, rdata)?;
        let flags = u32_at(&d, h + 8).ok_or("a section header is cut short")?;
        put(&mut d, h + 8, flags & !1)?;
        done += 1;
    }
    std::fs::write(path, d).map_err(|e| e.to_string())?;
    Ok(done)
}

/// A COFF REL32 reaches `S + A - (P + 4)`, an ELF R_386_PC32 `S + A - P`, and GNU objcopy keeps
/// the stored addend as it was: each PC-relative field of a converted 32-bit object needs 4 less,
/// or every call lands 4 bytes past its target. Returns how many were corrected.
fn fix_pc_relative(path: &Path) -> Result<usize, String> {
    let mut d = std::fs::read(path).map_err(|e| e.to_string())?;
    let u16_at = |d: &[u8], at: usize| d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |d: &[u8], at: usize| d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    if d.get(..6) != Some(b"ELF".as_slice()) || u16_at(&d, 0x12) != Some(3) {
        return Err("it isn't a little-endian 32-bit x86 ELF object".into());
    }
    let (shoff, shent, shnum) =
        (u32_at(&d, 0x20).ok_or("no section table")?, u16_at(&d, 0x2E).ok_or("no section table")?, u16_at(&d, 0x30).ok_or("no section table")?);
    if shent < 40 {
        return Err("its section headers are too small".into());
    }
    let header = |d: &[u8], i: usize| -> Option<(usize, usize, usize, usize)> {
        let h = shoff.checked_add(i.checked_mul(shent)?)?;
        Some((u32_at(d, h + 4)?, u32_at(d, h + 16)?, u32_at(d, h + 20)?, u32_at(d, h + 28)?))
    };
    let mut fixed = 0;
    for i in 0..shnum {
        let Some((kind, off, size, info)) = header(&d, i) else { return Err("its section table is cut short".into()) };
        // SHT_REL: entries of (offset, info) against section `info`.
        if kind != 9 {
            continue;
        }
        let (_, toff, tsize, _) = header(&d, info).ok_or("a relocation section names no section")?;
        for k in 0..size / 8 {
            let e = off + k * 8;
            let (Some(r_offset), Some(r_info)) = (u32_at(&d, e), u32_at(&d, e + 4)) else { return Err("a relocation section is cut short".into()) };
            // R_386_PC32
            if r_info & 0xff != 2 {
                continue;
            }
            if r_offset + 4 > tsize {
                return Err(format!("a relocation at {r_offset:#x} is outside its section"));
            }
            let at = toff + r_offset;
            let v = u32_at(&d, at).ok_or("a relocated field is outside the file")? as u32;
            d[at..at + 4].copy_from_slice(&v.wrapping_sub(4).to_le_bytes());
            fixed += 1;
        }
    }
    std::fs::write(path, &d).map_err(|e| e.to_string())?;
    Ok(fixed)
}

/// Turns each common symbol of an ELF object (storage the compiler leaves for the linker to
/// place, such as an inline function's static) into a reference: the program's own copy is the
/// one the rest of its code uses, and the build names it or says it's missing. So is each global
/// the object defines in data the hybrid drops ([`DROPPED`]): a C++ file defines its own globals
/// and template statics, and the link failed on a definition in a discarded section (LEGO
/// Island's `g_fullScreenRect`). Returns how many.
fn undefine_common(path: &Path) -> Result<usize, String> {
    let mut d = std::fs::read(path).map_err(|e| e.to_string())?;
    let n = undefine_common_in(&mut d)?;
    let marked = mark_o32_in(&mut d);
    if n > 0 || marked {
        std::fs::write(path, &d).map_err(|e| e.to_string())?;
    }
    Ok(n)
}

/// A 32-bit MIPS object whose header names no ABI is o32, the ABI that came before the field
/// (IDO writes none); lld reads an empty field as n64 and won't link it with o32 objects, so the
/// field is set. Returns whether it was.
fn mark_o32_in(d: &mut [u8]) -> bool {
    const EM_MIPS: u64 = 8;
    const EF_MIPS_ABI: u64 = 0xF000;
    const EF_MIPS_ABI2: u64 = 0x20;
    const EF_MIPS_ABI_O32: u64 = 0x1000;
    let (big, flags) = {
        let Some(e) = ElfView::of(d) else { return false };
        if e.wide || e.get(0x12, 2) != Some(EM_MIPS) {
            return false;
        }
        let Some(f) = e.get(0x24, 4) else { return false };
        if f & (EF_MIPS_ABI | EF_MIPS_ABI2) != 0 {
            return false;
        }
        (e.big, f | EF_MIPS_ABI_O32)
    };
    let v = u32::try_from(flags).unwrap_or_default();
    let bytes = if big { v.to_be_bytes() } else { v.to_le_bytes() };
    match d.get_mut(0x24..0x28) {
        Some(b) => {
            b.copy_from_slice(&bytes);
            true
        }
        None => false,
    }
}

fn undefine_common_in(d: &mut [u8]) -> Result<usize, String> {
    const SHT_SYMTAB: u64 = 2;
    const SHN_COMMON: u64 = 0xFFF2;
    // Where each common symbol's (st_shndx, st_value, st_size) are; zero is zero in either order.
    let mut common: Vec<(u64, u64, u64, usize)> = Vec::new();
    {
        let e = ElfView::of(d).ok_or("it isn't ELF")?;
        let w = e.word();
        let sections = e.sections().ok_or("its section table is cut short")?;
        let dropped: BTreeSet<u64> =
            (0u64..).zip(&sections).filter(|(i, s)| *i > 0 && e.name(&sections, s.0).is_some_and(|n| named_in(DROPPED, &n))).map(|(i, _)| i).collect();
        for &(_, kind, off, size, _, ent) in &sections {
            if kind != SHT_SYMTAB {
                continue;
            }
            if ent < if e.wide { 24 } else { 16 } {
                return Err("its symbols are too small".into());
            }
            for k in 0..size / ent {
                let at = off.checked_add(k * ent).ok_or("a symbol is out of range")?;
                let (shndx, value, sz) = if e.wide { (at + 6, at + 8, at + 16) } else { (at + 14, at + 4, at + 8) };
                if e.get(at + ent - 1, 1).is_none() {
                    return Err("its symbol table is cut short".into());
                }
                let global = e.get(if e.wide { at + 4 } else { at + 12 }, 1).is_some_and(|info| info >> 4 != 0);
                if e.get(shndx, 2).is_some_and(|i| i == SHN_COMMON || (global && dropped.contains(&i))) {
                    common.push((shndx, value, sz, w));
                }
            }
        }
    }
    for &(shndx, value, sz, w) in &common {
        for (at, n) in [(shndx, 2), (value, w), (sz, w)] {
            let at = usize::try_from(at).map_err(|x| x.to_string())?;
            if let Some(b) = d.get_mut(at..at + n) {
                b.fill(0);
            }
        }
    }
    Ok(common.len())
}

/// An ELF file's header facts and section table, read without trusting any of it.
struct ElfView<'a> {
    d: &'a [u8],
    wide: bool,
    big: bool,
}

/// One section header: (name offset, type, file offset, size, info, entry size).
type SectionHeader = (u64, u64, u64, u64, u64, u64);

impl<'a> ElfView<'a> {
    fn of(d: &'a [u8]) -> Option<ElfView<'a>> {
        if d.get(..4) != Some(b"\x7fELF".as_slice()) {
            return None;
        }
        let wide = match d.get(4)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let big = match d.get(5)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        Some(ElfView { d, wide, big })
    }

    fn get(&self, at: u64, n: usize) -> Option<u64> {
        let at = usize::try_from(at).ok()?;
        let b = self.d.get(at..at.checked_add(n)?)?;
        Some(if self.big { b.iter().fold(0u64, |a, &x| a << 8 | u64::from(x)) } else { b.iter().rev().fold(0u64, |a, &x| a << 8 | u64::from(x)) })
    }

    fn word(&self) -> usize {
        if self.wide { 8 } else { 4 }
    }

    fn sections(&self) -> Option<Vec<SectionHeader>> {
        let (shoff, shent, shnum) =
            if self.wide { (self.get(0x28, 8)?, self.get(0x3A, 2)?, self.get(0x3C, 2)?) } else { (self.get(0x20, 4)?, self.get(0x2E, 2)?, self.get(0x30, 2)?) };
        if shent < if self.wide { 64 } else { 40 } {
            return None;
        }
        let w = self.word();
        let mut v = Vec::with_capacity(shnum as usize);
        for i in 0..shnum {
            let h = shoff.checked_add(i * shent)?;
            let at = |k: u64| h + k;
            // sh_name, sh_type, then sh_offset, sh_size, sh_info, sh_entsize after the word-sized
            // sh_flags and sh_addr.
            let off = at(8 + 2 * w as u64);
            v.push((
                self.get(at(0), 4)?,
                self.get(at(4), 4)?,
                self.get(off, w)?,
                self.get(off + w as u64, w)?,
                self.get(off + 2 * w as u64 + 4, 4)?,
                self.get(off + 2 * w as u64 + 8 + w as u64, w)?,
            ));
        }
        Some(v)
    }

    fn name(&self, sections: &[SectionHeader], at: u64) -> Option<String> {
        let strtab = sections.get(usize::try_from(self.get(if self.wide { 0x3E } else { 0x32 }, 2)?).ok()?)?;
        let start = usize::try_from(strtab.2.checked_add(at)?).ok()?;
        let rest = self.d.get(start..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

/// Whether an ELF program is position-independent (loads at an address chosen when it runs).
fn loads_anywhere(original: &[u8]) -> bool {
    ElfView::of(original).and_then(|e| e.get(0x10, 2)) == Some(3)
}

/// Whether a section name is one of the patterns in a list such as [`KEPT`].
fn named_in(list: &str, name: &str) -> bool {
    list.split_whitespace().any(|p| match p.strip_suffix('*') {
        Some(stem) => name.starts_with(stem) && name.len() > stem.len(),
        None => p == name,
    })
}

/// How many pointer-sized absolute relocations an ELF object's kept sections (code and constants)
/// have: each is an address its bytes hold whole, which moves when the program loads elsewhere.
fn absolute_pointers(object: &[u8]) -> Result<usize, String> {
    let e = ElfView::of(object).ok_or("it isn't ELF")?;
    let machine = e.get(0x12, 2).ok_or("its header is cut short")?;
    // x86-64: R_X86_64_64, _32, _32S; x86: R_386_32; ARM: R_ARM_ABS32; AArch64: ABS64, ABS32;
    // RISC-V: R_RISCV_32, _64.
    let absolute: &[u64] = match machine {
        62 => &[1, 10, 11],
        3 => &[1],
        40 => &[2],
        183 => &[257, 258],
        243 => &[1, 2],
        _ => return Err(format!("its machine ({machine}) isn't one this check knows")),
    };
    let sections = e.sections().ok_or("its section table is cut short")?;
    let mut n = 0;
    for &(_, kind, off, size, info, ent) in &sections {
        // SHT_RELA 4, SHT_REL 9
        if kind != 4 && kind != 9 {
            continue;
        }
        let target = sections.get(usize::try_from(info).map_err(|x| x.to_string())?).ok_or("a relocation section names no section")?;
        let name = e.name(&sections, target.0).ok_or("a section's name is unreadable")?;
        if !named_in(KEPT, &name) || ent == 0 {
            continue;
        }
        for k in 0..size / ent {
            let r_info = e.get(off + k * ent + e.word() as u64, e.word()).ok_or("a relocation section is cut short")?;
            let kind = if e.wide { r_info & 0xffff_ffff } else { r_info & 0xff };
            if absolute.contains(&kind) {
                n += 1;
            }
        }
    }
    Ok(n)
}

/// The moved build's assembler runs less the files of the functions built from C.
fn hybrid_units(folder: &Path, m: &Manifest, dropped: &BTreeSet<&str>, rests: &BTreeMap<String, Rest>) -> Result<Vec<String>, ToolError> {
    let mut units = Vec::new();
    let rest_file = |r: &Rest| format!("{}/rest_{:x}.s", Layout::Hybrid.dir(), r.start);
    for r in rests.values() {
        write(&folder.join(rest_file(r)), r.text.as_bytes())?;
    }
    for u in &m.moved_units {
        let src = folder.join(format!("{u}.s"));
        let text = std::fs::read_to_string(&src).map_err(|e| ToolError::io(src.display(), e))?;
        let kept: Vec<String> = text
            .lines()
            .filter_map(|l| match l.trim().strip_prefix(".include \"").and_then(|r| r.strip_suffix('"')) {
                Some(f) if dropped.contains(f) => rests.get(f).map(|r| format!(".include \"{}\"", rest_file(r))),
                _ => Some(l.to_string()),
            })
            .collect();
        let name = format!("{}/{}", Layout::Hybrid.dir(), u.rsplit('/').next().unwrap_or(u));
        write(&folder.join(format!("{name}.s")), (kept.join("\n") + "\n").as_bytes())?;
        units.push(name);
    }
    Ok(units)
}

/// The functions built from source that code built from assembly jumps into, before where their own
/// code ends: a first draft is set aside for it, and anything else stops the build.
pub(super) fn jumped_into(folder: &Path, m: &Manifest, rec: &Record) -> Result<BTreeSet<u64>, ToolError> {
    let ends: BTreeMap<u64, u64> = rec.functions.iter().filter(|f| f.from == "c").map(|f| (f.entry, f.end.unwrap_or(u64::MAX))).collect();
    let files = m.functions.iter().filter(|f| ends.contains_key(&f.entry)).map(|f| (f.file.clone(), f.entry)).collect();
    let used = used_labels(folder, &files)?;
    let within = |e: &u64, l: &String| address(l.trim_start_matches("L_")).is_none_or(|a| a < ends[e]);
    Ok(used.iter().filter(|(e, l)| l.iter().any(|l| within(e, l))).map(|(e, _)| *e).collect())
}

/// The functions (0x…) that keep a build from linking for names found `undefined`: all whose objects
/// use one, where the linker's own message is cut to an excerpt, and those built from source that
/// a label asked for is inside of.
fn users_of(folder: &Path, m: &Manifest, from_c: &[&Function], objects: &[String], undefined: &[String]) -> Vec<String> {
    use object::{Object, ObjectSymbol};
    let wanted: BTreeSet<String> = undefined.iter().map(|n| link_name(n)).collect();
    let labels: Vec<u64> = undefined.iter().filter_map(|n| address(n.strip_prefix("L_")?)).collect();
    let uses = |o: &String| {
        let Ok(data) = std::fs::read(folder.join(o)) else { return false };
        object::File::parse(&*data).is_ok_and(|f| f.symbols().any(|s| s.is_undefined() && s.name().is_ok_and(|n| wanted.contains(&link_name(n)))))
    };
    let ends: BTreeMap<u64, u64> = m.functions.iter().map(|f| (f.entry, f.end)).collect();
    let holds = |f: &Function| labels.iter().any(|a| (f.entry..ends.get(&f.entry).copied().unwrap_or(0)).contains(a));
    from_c.iter().zip(objects).filter(|(f, o)| holds(f) || uses(o)).map(|(f, _)| format!("{:#x}", f.entry)).collect()
}

fn make(ctx: &mut Ctx<'_>, folder: &Path, m: &mut Manifest, rec: &Record, deadline: Instant) -> Result<Value, ToolError> {
    let cancel = cancel_of(ctx);
    let dir = folder.join(Layout::Hybrid.dir());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let mut from_c: Vec<&Function> = rec.functions.iter().filter(|f| f.from == "c").collect();
    let by_entry: BTreeMap<u64, &super::ManifestFunction> = m.functions.iter().map(|f| (f.entry, f)).collect();
    // A draft of what the split has inside another function can only be built with all the others.
    let (from_here, no_place): (Vec<&Function>, Vec<&Function>) = from_c.into_iter().partition(|f| by_entry.contains_key(&f.entry) || !first_pass(folder, f));
    from_c = from_here;
    let mut files: BTreeMap<String, u64> = BTreeMap::new();
    for f in &from_c {
        let mf = by_entry.get(&f.entry).ok_or_else(|| ToolError::invalid(not_a_function(m, f)))?;
        files.insert(mf.file.clone(), f.entry);
    }
    let mut used = used_labels(folder, &files)?;
    // The first pass doesn't choose what it writes, so one of its functions is set aside, not a
    // reason to build nothing.
    let mut early: Vec<&Function> = Vec::new();
    // Other C can call an address inside one too: what the split has as one function can be a run
    // of import stubs (FDNYFirefighter.exe's at 0x4a29c0), each called.
    let given: BTreeSet<u64> = rec.symbols.values().copied().collect();
    // Code of its own after the function's stays assembly, with its labels.
    let mut rests: BTreeMap<String, Rest> = BTreeMap::new();
    from_c.retain(|f| {
        if first_pass(folder, f)
            && let Some(mf) = by_entry.get(&f.entry)
        {
            let inside: BTreeSet<String> = given.range(f.entry + 1..mf.end.max(f.entry + 1)).map(|a| format!("L_{a:x}")).collect();
            if !inside.is_empty() {
                used.entry(f.entry).or_default().extend(inside);
            }
        }
        if let (Some(labels), Some(end), Some(mf)) = (used.get(&f.entry), f.end, by_entry.get(&f.entry))
            && labels.iter().all(|l| l.strip_prefix("L_").and_then(|a| u64::from_str_radix(a, 16).ok()).is_some_and(|a| a >= end))
            && let Some(r) = std::fs::read_to_string(folder.join(&mf.file)).ok().and_then(|t| rest_of(&t, end))
        {
            rests.insert(mf.file.clone(), r);
            used.remove(&f.entry);
        }
        let aside = first_pass(folder, f) && used.contains_key(&f.entry);
        if aside {
            early.push(f);
        }
        !aside
    });
    files.retain(|_, e| !early.iter().any(|f| f.entry == *e));
    let mut set_aside: Vec<Value> =
        early.iter().map(|f| json!({"entry": format!("{:#x}", f.entry), "symbol": f.symbol, "source": f.source, "why": "other code uses labels inside it, which its C has none of", "labels_used_elsewhere": used.remove(&f.entry).unwrap_or_default().iter().take(10).collect::<Vec<_>>()})).collect();
    set_aside.extend(no_place.iter().map(|f| {
        json!({"entry": format!("{:#x}", f.entry), "symbol": f.symbol, "source": f.source, "why": "the split has it as part of another function: only a program linked whole (native_match_check with link) has it"})
    }));
    if !used.is_empty() {
        let cant: Vec<Value> =
            used.iter().map(|(e, labels)| json!({"entry": format!("{e:#x}"), "labels_used_elsewhere": labels.iter().take(10).collect::<Vec<_>>()})).collect();
        return Ok(json!({
            "summary": format!("{} of the functions can't be built from C: other code uses labels inside them (a jump table, a branch into the middle), which their C has none of", cant.len()),
            "built": false,
            "cant_be_c": cant,
        }));
    }
    // Compile.
    ctx.report(None, format!("Compiling {} functions", from_c.len()));
    let mut objects = Vec::new();
    let mut first: Vec<Vec<String>> = Vec::new();
    let mut compile_lines = Vec::new();
    let msvc_x86 = rec.compiler.family == "msvc" && m.processor.eq_ignore_ascii_case("x86");
    // A cdecl function's name in a 32-bit Microsoft object starts with _.
    let symbol_of = |f: &Function| if msvc_x86 { format!("_{}", f.symbol) } else { f.symbol.clone() };
    let mut symbols = Vec::new();
    // A function whose C doesn't compile, or isn't the program's own code, is set aside: built
    // from its assembly this time and listed with why, so the others still link and are scored
    // (FDNY's builder went an hour without a score while one function at a time stopped the build).
    let mut compiled: Vec<&Function> = Vec::new();
    let mut aside: Vec<&Function> = early;
    for (f, c) in from_c.iter().zip(compile_all(folder, m, rec, &from_c, &symbol_of, deadline, &cancel)) {
        ctx.cancel.check()?;
        let c = c?;
        first.extend(c.commands);
        compile_lines.extend(c.lines);
        match (c.object, c.failed) {
            (Some(o), None) => {
                objects.push(o);
                symbols.push(c.symbol.clone());
                compiled.push(f);
            }
            (_, why) => {
                aside.push(f);
                // A shared header with an error in it fails them all, and once says it.
                let why = why.unwrap_or_default();
                let why =
                    if set_aside.len() < WHOLE_REASONS { why } else { why.lines().find(|l| l.contains("error")).unwrap_or(&why).chars().take(300).collect() };
                set_aside.push(json!({
                    "entry": format!("{:#x}", f.entry),
                    "symbol": f.symbol,
                    "source": f.source,
                    "why": why,
                }));
            }
        }
    }
    if compiled.is_empty() {
        return Ok(json!({
            "summary": format!("None of the {} functions from C compiled, so nothing was built", from_c.len()),
            "built": false,
            "set_aside": set_aside,
            "commands": compile_lines,
        }));
    }
    let mut from_c = compiled;
    // A program that loads anywhere has load-time fixes only for its own pointers: a C object's
    // constant pointer (a table of functions or names) would keep its link-time value.
    let original = std::fs::read(folder.join(super::ORIGINAL)).map_err(|e| ToolError::io(folder.join(super::ORIGINAL).display(), e))?;
    if loads_anywhere(&original) {
        let mut cant = Vec::new();
        let mut early = BTreeSet::new();
        for (f, o) in from_c.iter().zip(&objects) {
            let data = std::fs::read(folder.join(o)).map_err(|e| ToolError::io(folder.join(o).display(), e))?;
            match absolute_pointers(&data) {
                Ok(0) => {}
                Ok(_) if first_pass(folder, f) => {
                    early.insert(f.entry);
                }
                Ok(n) => cant.push(json!({"entry": format!("{:#x}", f.entry), "symbol": f.symbol, "absolute_pointers": n})),
                Err(why) => cant.push(json!({"entry": format!("{:#x}", f.entry), "symbol": f.symbol, "unreadable": why})),
            }
        }
        if !cant.is_empty() {
            return Ok(json!({
                "summary": format!("{} of the functions can't be built from C: the program loads at any address, and their C keeps constant pointers (a table of functions or names) that only the program's own load-time fixes would correct", cant.len()),
                "built": false,
                "cant_be_c": cant,
                "commands": compile_lines,
            }));
        }
        if !early.is_empty() {
            let keep: Vec<bool> = from_c.iter().map(|f| !early.contains(&f.entry)).collect();
            for f in from_c.iter().filter(|f| early.contains(&f.entry)) {
                aside.push(f);
                set_aside.push(json!({"entry": format!("{:#x}", f.entry), "symbol": f.symbol, "source": f.source, "why": "the program loads at any address, and its C keeps constant pointers"}));
            }
            let mut k = keep.iter();
            from_c.retain(|_| k.next().is_some_and(|k| *k));
            let mut k = keep.iter();
            objects.retain(|_| k.next().is_some_and(|k| *k));
            let mut k = keep.iter();
            symbols.retain(|_| k.next().is_some_and(|k| *k));
        }
    }
    files.retain(|_, e| from_c.iter().any(|f| f.entry == *e));
    // One set aside is assembly again, and may use labels inside one from source: a first draft
    // then goes the same way (FDNY's sub_409570 jumps into sub_40974a), until none does.
    while !aside.is_empty() {
        let used = used_labels(folder, &files)?;
        let ends = |f: &Function| f.end.unwrap_or(u64::MAX);
        let inside = |f: &Function| used.get(&f.entry).is_some_and(|l| l.iter().any(|l| address(l.trim_start_matches("L_")).is_none_or(|a| a < ends(f))));
        let gone: Vec<usize> = (0..from_c.len()).filter(|k| first_pass(folder, from_c[*k]) && inside(from_c[*k])).collect();
        if gone.is_empty() {
            break;
        }
        for k in gone.into_iter().rev() {
            let f = from_c.remove(k);
            objects.remove(k);
            symbols.remove(k);
            files.retain(|_, e| *e != f.entry);
            aside.push(f);
            set_aside.push(
                json!({"entry": format!("{:#x}", f.entry), "symbol": f.symbol, "source": f.source, "why": "a function built from assembly jumps into it"}),
            );
        }
    }
    rests.retain(|f, _| files.contains_key(f));
    // Assemble the rest, link once.
    let dropped: BTreeSet<&str> = files.keys().map(String::as_str).collect();
    m.hybrid_units = hybrid_units(folder, m, &dropped, &rests)?;
    m.hybrid_objects = objects.clone();
    write(&folder.join(MANIFEST), &serde_json::to_vec_pretty(&*m).map_err(|e| ToolError::invalid(e.to_string()))?)?;
    let mut placed = Vec::new();
    for ((f, object), symbol) in from_c.iter().zip(&objects).zip(&symbols) {
        let file = files.iter().find(|(_, e)| **e == f.entry).map(|(n, _)| n.clone()).unwrap_or_default();
        let text = std::fs::read_to_string(folder.join(&file)).map_err(|e| ToolError::io(folder.join(&file).display(), e))?;
        let name = object.rsplit('/').next().unwrap_or(object).to_string();
        placed.push(Placed {
            entry: f.entry,
            sections: sections_of(&text),
            object: format!("*{name}"),
            symbol: symbol.clone(),
            rest: rests.contains_key(&file),
        });
    }
    let mut provide = Vec::new();
    let mut unnamed = Vec::new();
    let mut unnamed_count = 0usize;
    // A cartridge has no header saying what is code: SM64's whole ROM is read from 0x80245000,
    // so its RAM globals (gCurrentObject at 0x80361160) fell inside "functions" made of other
    // segments' bytes, and the names given for them were left undefined. Its moved build is for
    // comparing, so a name given there stands for its address, as in the original's code.
    let headerless = craft_anything_formats::binary::parse_binary(&original).is_err();
    for (name, &a) in &rec.symbols {
        // The linker makes these itself and refuses another definition.
        if LINKER_MADE.contains(&name.as_str()) {
            continue;
        }
        match symbol_value(m, a).or_else(|why| label_inside(folder, m, a, &files, &rests).ok_or(why)) {
            Ok(v) => {
                if msvc_x86 && !name.starts_with(['_', '@', '?']) {
                    provide.push((format!("_{name}"), v.clone()));
                }
                provide.push((name.clone(), v));
            }
            Err(_) if headerless => provide.push((name.clone(), format!("{a:#x}"))),
            Err(why) => {
                unnamed_count += 1;
                if unnamed.len() < 20 {
                    unnamed.push(json!({"name": name, "why": why}));
                }
            }
        }
    }
    // A function set aside is its assembly again, under its label: the C that calls it by the
    // name its own C gave it (FDNY's sub_10008740 calling _sub_100086c0) is given that label.
    for f in &aside {
        let name = symbol_of(f);
        if provide.iter().any(|(n, _)| *n == name) {
            continue;
        }
        if let Ok(v) = symbol_value(m, f.entry) {
            provide.push((name, v));
        }
    }
    // The toolchain's library code the split found (library.json) is there under the library's
    // name: FDNY's D3DDrv C calling malloc failed to link (`undefined symbol: _malloc`) though
    // LIBCMT's malloc is in the original at 0x10009c35.
    for f in super::library::read_library(folder).map(|r| r.functions).unwrap_or_default() {
        if f.library_name.is_empty() || provide.iter().any(|(n, _)| *n == f.library_name) {
            continue;
        }
        if let Ok(v) = symbol_value(m, f.entry) {
            provide.push((f.library_name, v));
        }
    }
    // A function the split knows by a real name (an export, or a name the binary carries) is there
    // under that name for the C too, without a symbol for it: FDNY's Genesis C calling
    // geErrorLog_AddExplicit, one of the DLL's exports, failed to link (`_geErrorLog_AddExplicit`,
    // "did you mean: geErrorLog_AddExplicit"). PROVIDE only defines what the C leaves undefined.
    for f in m.functions.iter().filter(|f| has_own_name(&f.name)) {
        let name = if msvc_x86 { format!("_{}", f.name) } else { f.name.clone() };
        if provide.iter().any(|(n, _)| *n == name) {
            continue;
        }
        if let Ok(v) = symbol_value(m, f.entry) {
            provide.push((name, v));
        }
    }
    let mut copies: Vec<(String, String)> = Vec::new();
    for (name, _, a) in from_c.iter().flat_map(|f| f.copied()) {
        let at = symbol_value(m, a).map_err(ToolError::invalid)?;
        if !copies.iter().any(|c| c.0 == name) {
            copies.push((name, at));
        }
    }
    let moved = std::fs::read_to_string(folder.join(Layout::Moved.script())).map_err(|e| ToolError::io(folder.join(Layout::Moved.script()).display(), e))?;
    let script = hybrid_script(&moved, &placed, &provide, &copies).map_err(ToolError::invalid)?;
    write(&folder.join(Layout::Hybrid.script()), script.as_bytes())?;
    ctx.report(None, "Assembling and linking the hybrid build");
    let mut built = build(folder, m, Layout::Hybrid, false, deadline, &cancel)?;
    // C that calls the system through a declaration with dllimport (any Windows header's) reads the
    // function from the original's import slot, `__imp__Name@N`: FDNY's Genesis C calling
    // QueryPerformanceCounter failed to link on it. The import table gives each slot; the name's
    // decoration is the C's own, so the slots are named after the link says which it wants.
    if built.failed.is_some() {
        let undefined = built.undefined.clone();
        let mut slots = import_slots(folder, m, &undefined);
        slots.extend(decorated_slots(&undefined, &provide));
        slots.extend(runtime_slots(folder, m, &undefined, &provide));
        // MSVC reads the exception chain's head at fs:[0] through this name: an absolute 0
        // (LEGO Island's C++ constructors).
        if undefined.iter().any(|u| u == "__except_list") {
            slots.push(("__except_list".into(), "0".into()));
        }
        if !slots.is_empty() {
            slots.extend(copies.iter().cloned());
            let script = hybrid_script(&moved, &placed, &provide, &slots).map_err(ToolError::invalid)?;
            write(&folder.join(Layout::Hybrid.script()), script.as_bytes())?;
            built = build(folder, m, Layout::Hybrid, false, deadline, &cancel)?;
        }
    }
    // Still failing: each C object cut to the sections its function reaches, where one was made.
    let cut: Vec<String> = m.hybrid_objects.iter().map(|o| o.replace(".kept.o", ".reached.o")).collect();
    let cut: Vec<String> = cut.into_iter().zip(&m.hybrid_objects).map(|(c, o)| if folder.join(&c).is_file() { c } else { o.clone() }).collect();
    if built.failed.is_some() && cut != m.hybrid_objects {
        m.hybrid_objects = cut;
        write(&folder.join(MANIFEST), &serde_json::to_vec_pretty(&*m).map_err(|e| ToolError::invalid(e.to_string()))?)?;
        for p in &mut placed {
            let reached = p.object.replace(".kept.o", ".reached.o");
            if m.hybrid_objects.iter().any(|o| o.ends_with(reached.trim_start_matches('*'))) {
                p.object = reached;
            }
        }
        let mut slots = copies.clone();
        for _ in 0..LINK_ROUNDS {
            let script = hybrid_script(&moved, &placed, &provide, &slots).map_err(ToolError::invalid)?;
            write(&folder.join(Layout::Hybrid.script()), script.as_bytes())?;
            built = build(folder, m, Layout::Hybrid, false, deadline, &cancel)?;
            if built.failed.is_none() {
                break;
            }
            let undefined = built.undefined.clone();
            let mut found = import_slots(folder, m, &undefined);
            found.extend(decorated_slots(&undefined, &provide));
            found.extend(runtime_slots(folder, m, &undefined, &provide));
            if undefined.iter().any(|u| u == "__except_list") {
                found.push(("__except_list".into(), "0".into()));
            }
            // What a round found stays for the next, which may only then come to more.
            found.retain(|(n, _)| !slots.iter().any(|(s, _)| s == n));
            if found.is_empty() {
                break;
            }
            slots.extend(found);
        }
    }
    let (sname, stext) = script_with(m, Layout::Hybrid, first);
    write(&folder.join(sname), stext.as_bytes())?;
    let compiler = json!({"family": rec.compiler.family, "program": rec.compiler.program, "version": rec.compiler.version, "flags": rec.flags, "flags_from": rec.flags_from, "extra_flags": rec.extra_flags, "best_effort": rec.best_effort});
    if let Some((line, why)) = &built.failed {
        let undefined = built.undefined.clone();
        // FDNY's builder renamed calls in its C (FreeAllCaches) to functions still in assembly
        // under the split's names, and the link failed with nothing said of how to name them.
        let undefined_fix = (!undefined.is_empty()).then_some({
            "Each undefined name is one the C uses that nothing in the hybrid defines: usually a function still in assembly under the split's name (sub_…), renamed only in the C. Give each its address in hybrid.json's `symbols` (\"FreeAllCaches\": \"0x10008180\": the name without its leading _), or this call's `symbols`; native_functions_search finds an address. A library function the split didn't find (native_reasm_library) is given the same way."
        });
        return Ok(json!({
            "summary": "The hybrid build failed".to_string(),
            "built": false,
            "failed": line,
            "why": why,
            "undefined": undefined,
            "unlinked": users_of(folder, m, &from_c, &m.hybrid_objects, &undefined),
            "undefined_fix": undefined_fix,
            "set_aside": set_aside,
            "names_without_a_place": unnamed,
            "names_without_a_place_count": unnamed_count,
            "compiler": compiler,
        }));
    }
    if !built.errors.is_empty() {
        return Ok(
            json!({"summary": "The hybrid build's assembly failed", "built": false, "assembler_errors": built.errors.iter().take(20).map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>()}),
        );
    }
    // The program under its own name, ready to run.
    let name = Path::new(&m.program).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "program".into());
    let _ = std::fs::copy(dir.join("out.bin"), dir.join(&name));
    ctx.report(None, "Scoring the C functions against their assembly");
    let mut scores = score(ctx, folder, m, &from_c)?;
    let named: Vec<(&Function, String)> = from_c.iter().copied().zip(symbols.iter().cloned()).collect();
    let source_lines = add_source_lines(folder, rec, &named, &mut scores, deadline, &cancel)?;
    // Each function's score and the roadmap the builder works through one function at a time.
    // The record keeps every difference; the result shows the first few.
    super::roadmap::record_scores(folder, &scores);
    for s in &mut scores {
        s["first_difference"] = super::roadmap::shown_difference(s["first_difference"].take());
    }
    let _ = super::roadmap::write_roadmap(folder);
    let total_c = from_c.len();
    let aside = if set_aside.is_empty() {
        String::new()
    } else {
        format!(". {} set aside and built from assembly this time, each with why (fix its C and build again)", set_aside.len())
    };
    let mut v = json!({
        "summary": format!("Built {}/{name} with {total_c} functions from C and the rest from assembly (the match counts only those from C; one from assembly counts as none matched)", Layout::Hybrid.dir())
            + &aside
            + &rec.best_effort.as_ref().map_or_else(String::new, |b| format!(". Best effort: {b}"))
            + if m.moved_layout < super::MOVED_LAYOUT {
                ". The split was made by an older native_reasm_split whose moved layout can leave code only a pointer reaches unmoved, so the program may not start (a Windows DLL fails with 0xc0000142) whatever its C; native_reasm_split made again gives the current layout and keeps the C files in src/ and include/ that aren't its own"
            } else {
                ""
            },
        "built": true,
        "program": format!("{}/{name}", Layout::Hybrid.dir()),
        "from_c": total_c,
        "from_assembly": rec.functions.len() - total_c,
        "functions": scores,
        "set_aside": set_aside,
        "names_without_a_place": unnamed,
        "names_without_a_place_count": unnamed_count,
        "compiler": compiler,
        "commands": compile_lines.len() + built.commands.len(),
    });
    if let Some(why) = source_lines {
        v["source_lines"] = json!(why);
    }
    if let Some(why) = super::roadmap::look_inside(folder) {
        v["look_inside_the_compiler"] = json!(why);
    }
    // The first pass has only placeholder names to give; a builder's own C is told of its.
    let own: Vec<&Function> = from_c.iter().copied().filter(|f| !first_pass(folder, f)).collect();
    let placeholders = placeholder_calls(&own);
    if !placeholders.is_empty() {
        v["placeholder_names"] = json!(placeholders);
        v["placeholder_fix"] = json!(PLACEHOLDER_FIX);
    }
    Ok(v)
}

/// Said when C calls a function by the split's placeholder name.
const PLACEHOLDER_FIX: &str = "These C files call functions by the split's placeholder names (sub_ and the address), which say nothing of what they do. Name each for what it does (its decompiled C shows it), give that name its address in hybrid.json's `symbols` (\"D3DCache_TypeCreate\": \"0x10005bd0\"), and call it by that name.";

/// The split's placeholder names (`sub_10005bd0`) each C file uses outside its comments, by file:
/// FDNY's builder called `sub_10005bd0` and `sub_10002040` from its C rather than name them.
fn placeholder_calls(from_c: &[&Function]) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for f in from_c {
        if !seen.insert(f.source.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f.source) else { continue };
        let names = placeholders_in(&text);
        if !names.is_empty() {
            let file = Path::new(&f.source).file_name().map_or_else(|| f.source.clone(), |n| n.to_string_lossy().into_owned());
            out.push(json!({"file": file, "names": names}));
        }
    }
    out
}

/// `sub_` followed by hex digits, as a word of its own, in C with its comments left out.
fn placeholders_in(text: &str) -> Vec<String> {
    let mut code = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("/*") {
            rest = after.find("*/").map_or("", |e| &after[e + 2..]);
        } else if let Some(after) = rest.strip_prefix("//") {
            rest = after.find('\n').map_or("", |e| &after[e..]);
        } else {
            let c = rest.chars().next().unwrap_or(' ');
            code.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    let mut names = Vec::new();
    for word in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if let Some(hex) = word.strip_prefix("sub_")
            && !hex.is_empty()
            && hex.chars().all(|c| c.is_ascii_hexdigit())
            && !names.iter().any(|n| n == word)
        {
            names.push(word.to_string());
        }
    }
    names
}

/// The names a link error says nothing defines.
/// The original's import slots for the undefined `__imp_` names a link asked for: each name's
/// function (without its decoration) looked up in the original's import table.
/// The most times a link is tried again with addresses for the names the one before left undefined.
const LINK_ROUNDS: usize = 4;

/// The names an undefined `__imp_` name can have in the import table: as decorated (a DLL that
/// exports `__fastcall` functions by their decoration: FDNY's exe imports `@gePath_Sample@12` from
/// Genesis.dll, and its C failed to link on `__imp_@gePath_Sample@12`), else plain (`__imp__Sleep@4`
/// is KERNEL32's `Sleep`).
fn import_names(undefined: &str) -> Option<[&str; 2]> {
    let full = undefined.strip_prefix("__imp_")?;
    let plain = full.strip_prefix(['_', '@']).unwrap_or(full);
    Some([full, plain.split('@').next().unwrap_or(plain)])
}

/// The functions the original of the split at `folder` imports, by the slot each is called through:
/// its name and the library it is from. One imported by number has none to give.
pub(super) fn imports_of(folder: &Path) -> BTreeMap<u64, (String, Option<String>)> {
    let Ok(data) = std::fs::read(folder.join("original.bin")) else { return BTreeMap::new() };
    let Ok(b) = craft_anything_formats::parse_binary(&data) else { return BTreeMap::new() };
    b.imports.into_iter().filter(|i| i.ordinal.is_none() && !i.name.is_empty()).filter_map(|i| Some((i.slot?, (i.name, i.library)))).collect()
}

fn import_slots(folder: &Path, m: &Manifest, undefined: &[String]) -> Vec<(String, String)> {
    let wanted: Vec<(&String, [&str; 2])> = undefined.iter().filter_map(|u| Some((u, import_names(u)?))).collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    let Ok(data) = std::fs::read(folder.join("original.bin")) else { return Vec::new() };
    let Ok(h) = craft_anything_formats::pe::headers(&data) else { return Vec::new() };
    let imports = craft_anything_formats::pe::imports(&data, &h);
    wanted
        .into_iter()
        .filter_map(|(u, names)| {
            let slot = names.iter().find_map(|n| imports.iter().find(|i| i.name.as_deref() == Some(*n)))?;
            symbol_value(m, slot.slot_va).ok().map(|v| (u.clone(), v))
        })
        .collect()
}

/// One runtime object's other names: `chkstk.obj` defines `__alloca_probe` at `__chkstk`, which
/// is the one the split's library list names.
/// Microsoft's operator delete only frees, and the array forms only call the plain ones; the
/// compiler calls delete by itself in the code it makes for a virtual destructor, whether or not
/// the source does, so FDNY's C with such a class in its header never linked.
const RUNTIME_ALIASES: &[(&str, &str)] = &[
    ("__alloca_probe", "__chkstk"),
    ("__chkstk", "__alloca_probe"),
    ("??3@YAXPAX@Z", "_free"),
    ("??_V@YAXPAX@Z", "??3@YAXPAX@Z"),
    ("??_V@YAXPAX@Z", "_free"),
    ("??_U@YAPAXI@Z", "??2@YAPAXI@Z"),
];

/// The original's stack cookie and the function that checks it, where it was built with /GS.
pub(super) fn cookie_check(folder: &Path) -> Option<(u64, u64)> {
    let data = std::fs::read(folder.join(super::ORIGINAL)).ok()?;
    let b = craft_anything_formats::parse_binary(&data).ok()?;
    craft_anything_formats::toolchain::flags::cookie_check(&b, &data)
}

/// The runtime's names a link asked for that the split names otherwise or not at all: another name
/// of a library function it gives ([`RUNTIME_ALIASES`]), and /GS's cookie and check, which are
/// data and a function too short to be found as library code. FDNY's D3DDrv C built with /GS
/// failed to link on `___security_cookie` with both in the original.
fn runtime_slots(folder: &Path, m: &Manifest, undefined: &[String], provide: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = alias_slots(undefined, provide);
    let wanted = |n: &str| undefined.iter().any(|u| u == n) && !provide.iter().any(|(p, _)| p == n);
    let names = [("___security_cookie", true), ("@__security_check_cookie@4", false)];
    if !names.iter().any(|(n, _)| wanted(n)) {
        return out;
    }
    let Some((cookie, check)) = cookie_check(folder) else { return out };
    for (name, is_cookie) in names {
        if wanted(name)
            && let Ok(v) = symbol_value(m, if is_cookie { cookie } else { check })
        {
            out.push((name.to_string(), v));
        }
    }
    out
}

/// The undefined names that are another name of a runtime function the hybrid gives.
fn alias_slots(undefined: &[String], provide: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (a, b) in RUNTIME_ALIASES {
        // One given its own address, under any decoration, keeps it.
        let given = provide.iter().any(|(n, _)| n == a || msvc_qualified(a).is_some_and(|q| q == *n)) || out.iter().any(|(n, _)| n == a);
        if undefined.iter().any(|u| u == a)
            && !given
            && let Some((_, v)) = provide.iter().find(|(n, _)| n == b)
        {
            out.push((a.to_string(), v.clone()));
        }
    }
    out
}

/// The undefined names a link asked for that decorate a name the hybrid already gives: a call
/// leaves its own decoration undefined (`@M_GetDir@4` under /Gr, `_f@8` for __stdcall, or a C++
/// name `?M_GetDir@@YIHH@Z`), while symbols name the function plainly. Diablo's C calling
/// M_GetDir failed to link on `@M_GetDir@4` with M_GetDir in symbols.
fn decorated_slots(undefined: &[String], provide: &[(String, String)]) -> Vec<(String, String)> {
    undefined
        .iter()
        .filter(|u| !u.starts_with("__imp_") && !provide.iter().any(|(n, _)| n == *u))
        .filter_map(|u| {
            let bare = if u.starts_with('?') { msvc_qualified(u)? } else { c_decorated(u)? };
            // Symbols may carry one decoration while the call wants another (`@BreakBarrel@20`
            // given, a C++ call's `?BreakBarrel@@YIXHHHHH@Z` undefined): the plain name decides.
            if let Some((_, v)) = provide.iter().find(|(n, _)| *n == bare || c_decorated(n).is_some_and(|p| p == bare)) {
                return Some((u.clone(), v.clone()));
            }
            // A C++ name says what a function gives back too, so a call through a corrected
            // declaration asks for another name: one function of the plain name is the one.
            let mut same = provide.iter().filter(|(n, _)| n.starts_with('?') && msvc_qualified(n).is_some_and(|q| q == bare)).map(|(_, v)| v);
            let value = same.next()?;
            same.all(|v| v == value).then(|| (u.clone(), value.clone()))
        })
        .collect()
}

/// The plain name a C decoration (`@f@4`, `_f@8`) stands for.
fn c_decorated(name: &str) -> Option<String> {
    let d = name.strip_prefix(['_', '@']).unwrap_or(name);
    let (plain, size) = d.rsplit_once('@')?;
    (!plain.is_empty() && !size.is_empty() && size.chars().all(|c| c.is_ascii_digit())).then(|| plain.to_string())
}

/// A name as the hybrid's link holds it. ld.lld reads an ELF name with an `@` as `name@version`
/// and keeps only what comes before it: a C++ free function (`?OnHeatResults@@YIHHH@Z`) or a
/// constructor (`??0C@@QAE@XZ`) wasn't found by the script, nor its calls by PROVIDE (Funk-Flitzer's
/// /Gr functions), and a member function came out as `?Add`. A Microsoft C++ name (it holds `@@`)
/// has its `@`s written `~`, which those names never hold, in the object and in the script alike;
/// a C decoration (`_f@8`, `@f@4`) links as it is.
fn link_name(name: &str) -> String {
    if name.contains("@@") { name.replace('@', "~") } else { name.to_string() }
}

/// Renames the symbols of `object` that ld.lld would misread ([`link_name`]), in place. The names go
/// in a file beside it: on the command line, a header shared by 1,700 functions came to more than
/// the 32,767 characters Windows starts a program with, and none of its functions linked.
fn rename_for_link(
    folder: &Path,
    objcopy: &str,
    object: &str,
    deadline: Instant,
    cancel: &craft_anything_platform::process::Cancel,
) -> Result<Option<(Vec<String>, String)>, ToolError> {
    use object::{Object, ObjectSymbol};
    let Ok(data) = std::fs::read(folder.join(object)) else { return Ok(None) };
    let Ok(file) = object::File::parse(&*data) else { return Ok(None) };
    let mut renames: BTreeSet<String> = BTreeSet::new();
    for sym in file.symbols().take(100_000) {
        if let Ok(n) = sym.name()
            && link_name(n) != n
        {
            renames.insert(format!("{n} {}\n", link_name(n)));
        }
    }
    if renames.is_empty() {
        return Ok(None);
    }
    let names = format!("{object}.names");
    write(&folder.join(&names), renames.into_iter().collect::<String>().as_bytes())?;
    let argv = vec![objcopy.to_string(), format!("--redefine-syms={names}"), object.to_string()];
    let ran = run_env(&argv, &Runs::Host, folder, &BTreeMap::new(), deadline, cancel)?;
    // One that couldn't be started has no output: why goes first, or it would look like it worked.
    Ok(Some((argv, ran.failed.map(|why| format!("{why} {}", excerpt(&ran.output))).unwrap_or_default())))
}

/// Each C function against its assembly in the moved build: the instructions that match.
fn score(ctx: &mut Ctx<'_>, folder: &Path, m: &Manifest, from_c: &[&Function]) -> Result<Vec<Value>, ToolError> {
    let at = |layout: Layout| -> Result<BTreeMap<String, u64>, ToolError> {
        let path = folder.join(layout.dir()).join("out.elf");
        let data = std::fs::read(&path).map_err(|e| ToolError::io(path.display(), e))?;
        let bin = craft_anything_formats::parse_binary(&data).map_err(|e| ToolError::invalid(format!("{} can't be read: {e}", path.display())))?;
        Ok(bin.symbols.into_iter().filter(|s| s.name.starts_with("L_")).map(|s| (s.name, s.addr)).collect())
    };
    let (moved, hybrid) = (at(Layout::Moved)?, at(Layout::Hybrid)?);
    let mut pairs: Vec<(&Function, u64, u64)> = from_c
        .iter()
        .filter_map(|f| {
            let label = format!("L_{:x}", f.entry);
            Some((*f, *moved.get(&label)?, *hybrid.get(&label)?))
        })
        .collect();
    let arm = is_arm(m);
    let even = |a: u64| if arm { a & !1 } else { a };
    // One with data in it (a switch's table) is read where it was too, below. A table has four
    // places or more; what's shorter is the padding up to the next function.
    let tables: BTreeSet<u64> = m.functions.iter().filter(|f| f.data_bytes >= 16).map(|f| f.entry).collect();
    // One that does little but jump to another function reads as going on into it, unless that is
    // known to be a function on both sides (Genesis.dll's 0x1002c610, a jump to printf;
    // FDNYFirefighter.exe's 0x464a90, which moves `this` first).
    let led: Vec<u64> = pairs
        .iter()
        .filter_map(|p| m.functions.iter().find(|f| f.entry == p.0.entry && f.insns <= STUB_INSNS))
        .filter_map(|f| last_jump(&std::fs::read_to_string(folder.join(&f.file)).ok()?))
        .filter(|a| m.functions.iter().any(|f| f.entry == *a))
        .collect();
    let to = |at: &BTreeMap<String, u64>| led.iter().filter_map(|a| at.get(&format!("L_{a:x}")).copied()).collect::<Vec<u64>>();
    // Where it was too: 0x464a90 has another function's bytes after it, so it's in `tables`.
    let was = pairs.iter().map(|p| p.0.entry).filter(|e| tables.contains(e)).chain(led.iter().copied());
    let seeds_m: Vec<u64> = pairs.iter().map(|p| p.1).chain(was).chain(to(&moved)).collect();
    let seeds_h: Vec<u64> = pairs.iter().map(|p| p.2).chain(to(&hybrid)).collect();
    let path = |l: Layout| folder.join(l.dir()).join("out.elf").display().to_string();
    let (_, mi, mp, _) = analyse_side_with(ctx, &path(Layout::Moved), MAX_PROGRAM, "moved", &seeds_m, None, false)?;
    let (_, hi, hp, _) = analyse_side_with(ctx, &path(Layout::Hybrid), MAX_PROGRAM, "hybrid", &seeds_h, None, false)?;
    // A switch's table stays where it was and leads back into the original's own code there, so the
    // copy that was moved reads as ending at its first case (FDNYFirefighter.exe's sub_402930, 16
    // of 120 instructions). The original's own code is the same function, whole.
    for p in pairs.iter_mut().filter(|p| tables.contains(&p.0.entry)) {
        let read = |a: u64| mp.functions.get(&a).map_or(0, |f| f.insn_count);
        if read(p.0.entry) > read(p.1) {
            p.1 = p.0.entry;
        }
    }
    let wanted: Vec<Wanted> = pairs.iter().map(|p| Wanted { original: format!("{:#x}", even(p.1)), rebuild: format!("{:#x}", even(p.2)) }).collect();
    // The assembly keeps the original's number for a function whose address it takes, and the C
    // has the function's name: FDNYFirefighter.exe's sub_43c630 pushes 0x470c40, which is
    // L_470c40.
    let places: Vec<insn_match::Moved> = m
        .functions
        .iter()
        .filter_map(|f| {
            let label = format!("L_{:x}", f.entry);
            Some(insn_match::Moved { was: f.entry, original: even(*moved.get(&label)?), rebuild: even(*hybrid.get(&label)?) })
        })
        .collect();
    let s = insn_match::score_programs_moved((&mi, &mp), (&hi, &hp), &wanted, &places, &CtxControl::of(ctx))
        .map_err(|e| ToolError::invalid(format!("scoring failed: {e}")))?;
    let mut out = Vec::new();
    for f in from_c {
        let p = pairs.iter().find(|p| p.0.entry == f.entry);
        let fs = p.and_then(|p| s.functions.iter().find(|x| x.original.entry == even(p.1)));
        let elsewhere = fs.map(|x| x.elsewhere.as_slice()).unwrap_or_default();
        let first = fs.and_then(|x| x.first_difference.as_ref()).and_then(|d| {
            let mut v = serde_json::to_value(d).ok()?;
            if !d.later.is_empty() {
                v["later"] = serde_json::to_value(&d.later).ok()?;
            }
            Some(v)
        });
        let in_prologue = first.as_ref().and_then(|d| d["index"].as_u64()).is_some_and(|i| i < PROLOGUE);
        let convention =
            if in_prologue { m.functions.iter().find(|x| x.entry == f.entry).and_then(|x| calling_convention_of(&folder.join(&x.file))) } else { None };
        out.push(json!({
            "entry": format!("{:#x}", f.entry),
            "name": f.name,
            "symbol": f.symbol,
            "source": f.source,
            "moved_to": p.map(|p| format!("{:#x}", p.2)),
            "percent": fs.map(|x| x.percent),
            "matched": fs.map(|x| x.matched),
            "out_of": fs.map(|x| x.out_of),
            "instructions_assembly": fs.map(|x| x.original.insns),
            "instructions_c": fs.and_then(|x| x.rebuild.as_ref().map(|r| r.insns)),
            "first_difference": first,
            // The same for two builds whose code for it, and what that refers to, is the same.
            "print": fs.map(|x| &x.print),
            // Instructions that match and refer to other data than the original's do.
            "elsewhere": elsewhere.iter().take(4).collect::<Vec<_>>(),
            "elsewhere_count": elsewhere.len(),
            "calling_convention": convention,
        }));
    }
    Ok(out)
}

/// Most instructions in a function that only passes a call on.
const STUB_INSNS: u32 = 3;

/// Where an x86 function's assembly goes when a jump is the last thing it does.
fn last_jump(assembly: &str) -> Option<u64> {
    let code = |l: &&str| l.starts_with("/* ") && l.split_once("*/\t").is_some_and(|(_, i)| !i.starts_with('.'));
    let (what, to) = assembly.lines().rfind(code)?.split_once("*/\t")?.1.rsplit_once(' ')?;
    what.ends_with("jmp").then(|| u64::from_str_radix(to.strip_prefix("L_")?, 16).ok())?
}

/// Why a hybrid.json function's entry isn't the split's, and where the split has a function of its
/// name: FDNY's builder gave geEngine_EndFrame 268580320 (0x100235e0), a wrong decimal for
/// 0x100260e0, and was told only that the address isn't a function.
fn not_a_function(m: &Manifest, f: &Function) -> String {
    let mut why = format!("{:#x} (in hybrid.json, for {}) isn't a function of this split", f.entry, f.symbol);
    let named = m.functions.iter().find(|x| x.name == f.symbol || x.name == f.name);
    match named {
        Some(x) => why.push_str(&format!(": the split has {} at {:#x}", x.name, x.entry)),
        None => {
            if let Some(x) = m.functions.iter().filter(|x| x.entry < f.entry).max_by_key(|x| x.entry) {
                why.push_str(&format!(": it falls after {} at {:#x}", x.name, x.entry));
            }
        }
    }
    why.push_str(". Give entries as hex strings (\"0x100260e0\") from the split's asm/ file names or reasm.json, not converted to decimal by hand.");
    why
}

/// Where the person's source has the headers a compile couldn't open (MSVC's C1083, gcc's and
/// clang's "file not found"), so the folders go on the include path at once: FDNY's builder found
/// Genesis3D's Basetype.h, then vfile.h, one failed build at a time.
fn missing_header_note(folder: &Path, output: &str) -> Option<String> {
    let re = regex::Regex::new(
        r#"(?:Cannot open include file: '([^']+)'|fatal error: '?([^':\s]+)'?:? (?:'[^']*' )?file not found|fatal error: ([^:\s]+): No such file)"#,
    )
    .ok()?;
    let wanted: BTreeSet<String> =
        re.captures_iter(output).filter_map(|c| c.get(1).or(c.get(2)).or(c.get(3)).map(|m| m.as_str().replace('\\', "/").to_ascii_lowercase())).collect();
    if wanted.is_empty() {
        return None;
    }
    let (project, trees) = super::roadmap::persons_trees(folder)?;
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    let mut dirs: Vec<PathBuf> = trees;
    let mut seen = 0usize;
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            seen += 1;
            if seen > 50_000 {
                break;
            }
            let path = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with('.') && !(dir.file_name().is_some_and(|n| n == "rebuild") && ["match", "accuracy"].contains(&name.as_str())) {
                    dirs.push(path);
                }
                continue;
            }
            let rel = path.strip_prefix(&project).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            for w in &wanted {
                if !found.contains_key(w) && rel.to_ascii_lowercase().ends_with(&format!("/{w}")) {
                    let dir_of = project.join(&rel[..rel.len() - w.len()]).display().to_string();
                    found.insert(w.clone(), dir_of.trim_end_matches(['/', '\\']).to_string());
                }
            }
        }
    }
    if found.is_empty() {
        return None;
    }
    let list = found.iter().map(|(h, d)| format!("{h} is in {d}")).collect::<Vec<_>>().join("; ");
    Some(format!("{list}: put the folder on the include path (flags /I). The person's project file names every include folder it builds with"))
}

/// Whether a split's function name is the program's own (an export's, or one it carries), not one
/// the split made up from its address.
fn has_own_name(name: &str) -> bool {
    !(name.is_empty() || name.starts_with("sub_") || name.starts_with("L_") || name.starts_with("FUN_") || name.starts_with("thunk_"))
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// How many of a function's first instructions are its prologue: a first difference there gets
/// the original's calling convention beside it.
const PROLOGUE: u64 = 8;

/// The calling convention of a 32-bit x86 function, read from its disassembly in the split (AT&T,
/// as native_reasm_split writes it): which of ecx and edx it reads before setting them, and how
/// many bytes its `ret` pops. FDNY's builder wrote THandle_GetInfo, which takes its arguments in
/// ecx and edx, as cdecl and its prologue never matched; it had concluded from a compile error
/// that C can't declare `__fastcall`.
pub(super) fn calling_convention(asm: &str) -> Option<String> {
    if !asm.contains(".code32") {
        return None;
    }
    let insns: Vec<(String, Vec<String>)> = asm
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("/*").and_then(|r| r.split_once("*/")).map(|(_, i)| i.trim().to_string()))
        .filter(|i| !i.is_empty())
        .map(|i| {
            let i = i.strip_prefix('{').and_then(|r| r.split_once('}')).map_or(i.as_str(), |(_, r)| r.trim());
            let (op, rest) = i.split_once(char::is_whitespace).unwrap_or((i, ""));
            let op = op.trim_end_matches(".s").to_string();
            (op, operands(rest.trim()))
        })
        // What only fills space before a loop reads nothing: told by `lea (%ecx),%ecx` that it was
        // __fastcall, FDNY's builder wrote sub_10005a40 so in seven of its eight answers.
        .filter(|(op, a)| {
            let same = a.len() == 2 && (a[0] == a[1] || a[0].trim_start_matches("0x0").trim_start_matches('0') == format!("({})", a[1]));
            !(same && (op.starts_with("mov") || op.starts_with("lea")))
        })
        .collect();
    let pops = insns.iter().find(|(op, _)| op == "ret" || op == "retl").map(|(_, a)| {
        a.first()
            .and_then(|n| n.strip_prefix('$'))
            .and_then(|n| n.strip_prefix("0x").map_or_else(|| n.parse().ok(), |h| u64::from_str_radix(h, 16).ok()))
            .unwrap_or(0)
    })?;
    // Whether ecx (c) and edx (d) are read before anything sets them, along the straight path.
    let mut input = [None::<bool>; 2];
    let mut entering = true;
    for (op, args) in &insns {
        // Pushed on the way in, before anything else is done, ecx only makes room for a local.
        entering &= op.starts_with("push");
        if entering && args.first().is_some_and(|a| a == "%ecx") {
            continue;
        }
        let mut reads = [false; 2];
        let mut writes = [false; 2];
        let pure_write =
            ["mov", "lea", "pop", "set"].iter().any(|w| op.starts_with(w)) && !op.starts_with("movs") || op.starts_with("movs") && !args.is_empty();
        let zeroing = (op.starts_with("xor") || op.starts_with("sub")) && args.len() == 2 && args[0] == args[1];
        for (k, a) in args.iter().enumerate() {
            let dest = k + 1 == args.len() && args.len() > 1;
            for r in 0..2 {
                if !names_register(a, r) {
                    continue;
                }
                let in_memory = a.contains('(');
                if dest && !in_memory {
                    writes[r] = true;
                    if !(pure_write || zeroing) {
                        reads[r] = true;
                    }
                } else if !zeroing || in_memory {
                    reads[r] = true;
                }
            }
        }
        if op.starts_with("rep") || op.starts_with("loop") || op == "jecxz" {
            reads[0] = true;
        }
        if op.starts_with("div") || op.starts_with("idiv") {
            reads[1] = true;
        }
        if op == "cdq" || op == "cltd" || (op.starts_with("mul") || op.starts_with("imul")) && args.len() == 1 {
            writes[1] = true;
        }
        for r in 0..2 {
            if input[r].is_none() && (reads[r] || writes[r]) {
                input[r] = Some(reads[r]);
            }
        }
        if op.starts_with("call") || op.starts_with("jmp") || op.starts_with("ret") {
            break;
        }
    }
    let (c, d) = (input[0] == Some(true), input[1] == Some(true));
    let chosen = super::inlined::chosen_registers(asm);
    if !chosen.is_empty() {
        let mut regs: Vec<String> = [(c, "ecx"), (d, "edx")].iter().filter(|(r, _)| *r).map(|(_, n)| format!("%{n}")).collect();
        regs.extend(chosen.iter().map(|r| format!("%{r}")));
        return Some(format!(
            "static in its author's file, where the compiler saw every call to it and passes arguments in registers it chose: it reads {} before anything sets {}, so each of those holds one of its parameters, besides any it reads from the stack. Write it as an ordinary function with a parameter for each, without a calling convention's keyword: Craft Anything has it compiled as static, and the compiler chooses the same way",
            regs.join(" and "),
            if regs.len() == 1 { "it" } else { "them" }
        ));
    }
    let stack =
        if pops > 0 { format!(", and pops {pops} bytes of stack arguments (`ret ${pops:#x}`)") } else { ", and has no stack arguments to pop".to_string() };
    let syntax = "In Microsoft's C the keyword goes after the return type and before the name, `int __fastcall f(int a, int b)`, in .c files as in .cpp.";
    Some(match (c, d) {
        (true, true) => format!("__fastcall: the original takes its first two arguments in ecx and edx, reading both before it sets them{stack}. {syntax}"),
        // FDNY's C++ answers wrote the __thiscall keyword, which Visual C++ .NET 2002 refuses
        // (C4234) and a member function doesn't need.
        (true, false) => format!(
            "__fastcall with one register argument (ecx), or a C++ member function (`this` in ecx){stack}. {syntax} A member function takes no keyword: it is declared in its class and defined as `int C::f(int a)`, and `__thiscall` written out is refused by older compilers."
        ),
        (false, true) => format!("__fastcall: it reads edx, the second register argument, before setting it (its first, in ecx, unused){stack}. {syntax}"),
        (false, false) if pops > 0 => format!(
            "__stdcall: its arguments are on the stack and it pops them itself ({pops} bytes, `ret ${pops:#x}`). {}",
            syntax.replace("__fastcall", "__stdcall")
        ),
        (false, false) => "__cdecl: its arguments are on the stack and the caller pops them.".to_string(),
    })
}

/// [`calling_convention`] of the disassembly file at `path`.
pub(super) fn calling_convention_of(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().and_then(|t| calling_convention(&t))
}

/// An instruction's operands, split at the commas outside parentheses.
pub(super) fn operands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut cur) = (0i32, String::new());
    for ch in text.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur).trim().to_string());
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Whether an operand names ecx (`r` 0) or edx (1), whole or in part.
fn names_register(operand: &str, r: usize) -> bool {
    let names: &[&str] = if r == 0 { &["%ecx", "%cx", "%cl", "%ch"] } else { &["%edx", "%dx", "%dl", "%dh"] };
    names.iter().any(|n| operand.match_indices(n).any(|(i, _)| !operand[i + n.len()..].starts_with(|c: char| c.is_ascii_alphanumeric())))
}

/// A note for C that puts a calling convention before a function's return type, which Microsoft's
/// compiler refuses (C2059, "syntax error : 'type'"): FDNY's builder wrote
/// `__fastcall unsigned long THandle_GetInfo(...)`, and took the error to mean C has no __fastcall.
fn keyword_before_type(text: &str) -> Option<String> {
    let re = regex::Regex::new(r"^\s*(?:(?:static|extern|inline|__inline)\s+)*(__fastcall|_fastcall|__stdcall|_stdcall|__cdecl|_cdecl|__thiscall)\s+[A-Za-z_][\w\s\*]*?\b[A-Za-z_]\w*\s*\(").ok()?;
    text.lines().enumerate().find_map(|(n, l)| {
        re.captures(l).map(|c| {
            let k = &c[1];
            format!(
                "line {} puts {k} before the return type; Microsoft's compiler takes a calling convention after the return type and before the name, `unsigned long {k} f(int a)`, in C as in C++",
                n + 1
            )
        })
    })
}

#[cfg(test)]
mod tests {
    /// A compiler whose line information isn't read says so once a function differs, and runs
    /// nothing; with every function matching there is nothing to say.
    #[test]
    fn source_lines_are_left_out_and_said_for_a_compiler_that_gives_none() {
        let d = tempfile::tempdir().unwrap();
        let rec: Record = serde_json::from_value(json!({"version": 1, "compiler": {"family": "ido", "program": "no-such-cc", "runs_in": "host"},
            "flags": [], "flags_from": "", "functions": [{"entry": 16, "name": "f", "source": "f.c", "symbol": "f", "from": "c"}]}))
        .unwrap();
        let compiled = vec![(&rec.functions[0], "f".to_string())];
        let deadline = Instant::now() + Duration::from_secs(5);
        let cancel: craft_anything_platform::process::Cancel = std::sync::Arc::new(|| false);
        let ask = |first: Value| {
            let mut scores = vec![json!({"entry": "0x10", "first_difference": first})];
            add_source_lines(d.path(), &rec, &compiled, &mut scores, deadline, &cancel).unwrap()
        };
        assert!(ask(json!({"index": 0, "rebuild_offset": 0})).is_some_and(|w| w.contains("ido")));
        assert_eq!(ask(Value::Null), None);
    }

    /// Who reads a function is shown the types it reaches, however many more the program has.
    #[test]
    fn what_a_function_reaches_is_shown_before_what_it_doesnt() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        let other: String = (0..200).map(|k| format!("struct A{k} {{\n    A{}* next;\n    int heat;\n}};\n", (k + 1) % 200)).collect();
        let header = format!(
            "struct Hose;\n{other}struct Hose {{\n    A0* first;\n    Truck truck;\n    void Spray(int);\n    void Coil(int);\n}};\nstruct Truck {{\n    int wheels;\n}};\n"
        );
        std::fs::write(d.path().join(super::super::small_model::HEADER), header).unwrap();
        let shown = Declared::open(d.path()).shown_for("void Hose::Spray(int n) { truck.wheels = n; }", 400);
        assert!(shown.contains("int wheels;") && shown.contains("void Spray(int);"), "{shown}");
        assert!(!shown.contains("Coil") && !shown.contains("struct A7 ") && shown.len() <= 400, "{shown}");
    }

    /// A shared header's names go to objcopy in a file, as they can be more than a command line
    /// holds, and an objcopy that can't be started is a failure though it printed nothing.
    #[test]
    fn many_names_to_rename_stay_off_the_command_line() {
        use object::write::{Object, Symbol, SymbolSection};
        let d = tempfile::tempdir().unwrap();
        let mut o = Object::new(object::BinaryFormat::Elf, object::Architecture::I386, object::Endianness::Little);
        for i in 0..1000 {
            o.add_symbol(Symbol {
                name: format!("?sub_{i:08x}@Class_{i:08x}@@QAEXPAH@Z").into_bytes(),
                value: 0,
                size: 0,
                kind: object::SymbolKind::Text,
                scope: object::SymbolScope::Dynamic,
                weak: false,
                section: SymbolSection::Undefined,
                flags: object::SymbolFlags::None,
            });
        }
        std::fs::write(d.path().join("a.o"), o.write().unwrap()).unwrap();
        let cancel: craft_anything_platform::process::Cancel = std::sync::Arc::new(|| false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (argv, failed) = rename_for_link(d.path(), "no-such-objcopy", "a.o", deadline, &cancel).unwrap().unwrap();
        assert!(argv.iter().map(String::len).sum::<usize>() < 1000, "{argv:?}");
        assert!(!failed.trim().is_empty());
        let names = std::fs::read_to_string(d.path().join("a.o.names")).unwrap();
        assert_eq!(names.lines().filter(|l| l.split_once(' ').is_some_and(|(a, b)| link_name(a) == b && !b.contains('@'))).count(), 1000);
    }

    /// A call's own decoration of a name symbols give plainly is given the same place; names
    /// nothing gives, and import slots, are left to their own handling.
    /// FDNY's shared header says Do_00401360 gives a number back, where a draft had it give nothing.
    #[test]
    fn a_cpp_call_finds_the_one_function_of_its_name() {
        let provide = |v: &[(&str, &str)]| v.iter().map(|(a, b)| ((*a).to_string(), (*b).to_string())).collect::<Vec<_>>();
        let asked = ["?Do@Fire@@QAEHH@Z".to_string()];
        assert_eq!(decorated_slots(&asked, &provide(&[("?Do@Fire@@QAEXH@Z", "L_401360")])), provide(&[("?Do@Fire@@QAEHH@Z", "L_401360")]));
        assert!(
            decorated_slots(&asked, &provide(&[("?Do@Fire@@QAEXH@Z", "L_1"), ("?Do@Fire@@QAEXPAD@Z", "L_2")])).is_empty(),
            "two of the name are not told apart"
        );
    }

    #[test]
    fn a_decorated_call_finds_the_plain_name_symbols_give() {
        let provide = vec![("M_GetDir".to_string(), "L_401000".to_string()), ("_M_GetDir".to_string(), "L_401000".to_string())];
        let undefined: Vec<String> =
            ["@M_GetDir@4", "_M_GetDir@4", "?M_GetDir@@YIHH@Z", "@Other@4", "__imp__Sleep@4", "_M_GetDir"].iter().map(|s| s.to_string()).collect();
        let got = decorated_slots(&undefined, &provide);
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["@M_GetDir@4", "_M_GetDir@4", "?M_GetDir@@YIHH@Z"], "{got:?}");
        assert!(got.iter().all(|(_, v)| v == "L_401000"));
        // Symbols that carry the C decoration serve a C++ call of the same name.
        let given = vec![("@BreakBarrel@20".to_string(), "L_447cef".to_string())];
        let got = decorated_slots(&["?BreakBarrel@@YIXHHHHH@Z".to_string()], &given);
        assert_eq!(got, [("?BreakBarrel@@YIXHHHHH@Z".to_string(), "L_447cef".to_string())]);
    }

    /// An older split's context.h gets the hybrid guard round its INCLUDE_ASM and its guessed
    /// declarations, and is left alone once it has it.
    #[test]
    fn an_older_splits_context_is_brought_up_to_the_hybrid_layout() {
        let old =
            format!("#ifndef CONTEXT_H\n#define CONTEXT_H\ntypedef unsigned int reg_t;\n{OLD_ASM_MACRO}\n/* 0x10: no name */\nreg_t sub_10(void);\n#endif\n");
        let new = super::context_updated(&old).expect("updated");
        let guard = new.find("#ifdef CRAFT_HYBRID\n#define INCLUDE_ASM(file)\n#else").expect("INCLUDE_ASM is nothing in a hybrid build");
        let hidden = new.find("#ifndef CRAFT_HYBRID").expect("guessed declarations are kept out of it");
        assert!(guard < hidden && hidden < new.find("reg_t sub_10").unwrap_or(0));
        assert_eq!(new.matches("#endif").count(), old.matches("#endif").count() + 2);
        assert_eq!(super::context_updated(&new), None);
    }

    use super::*;

    /// A header a compile couldn't open is found in the person's source, whatever its case.
    #[test]
    fn a_missing_header_is_found_in_the_persons_source() {
        let d = tempfile::tempdir().unwrap();
        let split = d.path().join("rebuild/match/G.dll");
        std::fs::create_dir_all(&split).unwrap();
        std::fs::create_dir_all(d.path().join("supporting/genesis3d/Support")).unwrap();
        std::fs::write(d.path().join("supporting/genesis3d/Support/Basetype.h"), "").unwrap();
        let out = "Genesis.h(28) : fatal error C1083: Cannot open include file: 'BaseType.h': No such file or directory";
        let note = missing_header_note(&split, out).unwrap_or_default();
        assert!(note.starts_with("basetype.h is in ") && note.contains("Support"), "{note}");
        assert_eq!(missing_header_note(&split, "error C2059: syntax error"), None);
    }

    /// An export's name is the program's own; the split's address names aren't.
    #[test]
    fn a_functions_own_name_is_told_from_a_made_up_one() {
        assert!(has_own_name("geErrorLog_AddExplicit"));
        assert!(!has_own_name("sub_10028240") && !has_own_name("L_1002c240") && !has_own_name(""));
        assert!(!has_own_name("geTClip_Triangle@8"), "not a plain C name");
    }

    /// A C++ function is found in its object by the name its C++ gives it, and each file is
    /// compiled in its own language.
    #[test]
    fn an_options_value_with_a_space_stays_one_argument() {
        let given: Vec<String> = ["/O2 /GS", "-pragma", "cats off", "-RTTI off"].map(String::from).to_vec();
        assert_eq!(one_flag_each(&given), ["/O2", "/GS", "-pragma", "cats off", "-RTTI", "off"]);
    }

    #[test]
    fn a_preprocess_step_reads_the_compilers_own_headers() {
        let step: Vec<String> = ["cpp", "-I{compiler_home}", "-I{compiler_home}/include", "{source}"].map(String::from).to_vec();
        let filled = with_compiler_home(&step, "/mnt/d/Craft/TMC/tools/agbcc/bin/agbcc");
        assert_eq!(filled[1..3], ["-I/mnt/d/Craft/TMC/tools/agbcc", "-I/mnt/d/Craft/TMC/tools/agbcc/include"]);
        assert_eq!(with_compiler_home(&step, "agbcc"), ["cpp", "{source}"], "a compiler on PATH has no folder of its own");
    }

    #[test]
    fn a_compiler_without_a_preprocessor_gets_only_its_own_flags() {
        let given: Vec<String> = ["-O2", "-I", "include", "-Isrc", "-DNDEBUG", "-include", "global.h", "-mthumb-interwork"].map(String::from).to_vec();
        let (pre, rest) = preprocessor_flags(&given);
        assert_eq!(pre, ["-I", "include", "-Isrc", "-DNDEBUG", "-include", "global.h"]);
        assert_eq!(rest, ["-O2", "-mthumb-interwork"], "agbcc refused -I: none reach it");
    }

    #[test]
    fn a_cpp_function_is_found_by_its_cpp_name_and_compiled_as_cpp() {
        let defined: Vec<String> = ["?Read@ByteStream@@QAEHXZ", "??0ByteStream@@QAE@XZ", "??1ByteStream@@QAE@XZ", "?Read@Reader@@QAEHXZ", "_helper"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(object_name("_ByteStream::Read", "ByteStream::Read", &defined), "?Read@ByteStream@@QAEHXZ");
        assert_eq!(object_name("_ByteStream::ByteStream", "ByteStream::ByteStream", &defined), "??0ByteStream@@QAE@XZ");
        assert_eq!(object_name("_ByteStream::~ByteStream", "ByteStream::~ByteStream", &defined), "??1ByteStream@@QAE@XZ");
        assert_eq!(object_name("_Read", "Read", &defined), "_Read", "two functions called Read: neither is guessed");
        assert_eq!(object_name("_helper", "helper", &defined), "_helper");
        assert_eq!(language_flags("msvc", "src/evergame.cpp", true), ["/TP"]);
        assert_eq!(language_flags("msvc", "src/SArray.h", true), ["/TP"]);
        assert_eq!(language_flags("msvc", "src/drv.c", false), ["/TC"]);
        assert_eq!(language_flags("gcc", "src/a.h", true), ["-x", "c++"]);
        assert!(language_flags("gcc", "src/a.c", false).is_empty());
    }

    /// hybrid.json read back takes addresses as numbers or hex strings alike.
    #[test]
    fn a_records_addresses_may_be_hex() {
        let text = r#"{"version":1,"compiler":{"family":"msvc","program":"cl","runs_in":"host"},"flags":[],"flags_from":"",
            "symbols":{"SubLarge":"0x1002c240","Engine_Tick":268582128},
            "functions":[{"entry":"0x100260e0","name":"geEngine_EndFrame","source":"a.c","symbol":"geEngine_EndFrame","from":"c"}]}"#;
        let r: Record = serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.functions[0].entry, 0x100260e0);
        assert_eq!(r.symbols.get("SubLarge"), Some(&0x1002c240));
        assert_eq!(r.symbols.get("Engine_Tick"), Some(&268582128));
        assert!(serde_json::from_str::<Record>(&text.replace("0x1002c240", "nope")).is_err());
    }

    /// A function that reads ecx and edx before setting them and pops its stack arguments is
    /// __fastcall; one that sets ecx first and pops nothing is __cdecl; popping alone is __stdcall.
    #[test]
    fn a_functions_calling_convention_is_read_from_its_disassembly() {
        let f = |body: &str| format!("\t.code32\nf:\n{}", body.lines().map(|l| format!("/* 1000 */\t{}\n", l.trim())).collect::<String>());
        // FDNY's THandle_GetInfo.
        let fast = f("push %esi\nmov 8(%esp),%esi\npush %edi\nmov.s %ecx,%edi\nmov 4(%edi),%eax\nmov.s %edx,%ecx\nsar %cl,%eax\npop %edi\npop %esi\nret $0x4");
        let c = calling_convention(&fast).unwrap_or_default();
        assert!(c.starts_with("__fastcall:") && c.contains("4 bytes"), "{c}");
        let cdecl = f("xor %ecx,%ecx\nmov 4(%esp),%edx\nmov (%edx),%eax\nadd %ecx,%eax\nret");
        assert!(calling_convention(&cdecl).unwrap_or_default().starts_with("__cdecl"));
        let filled = f("push %ebp\nmov 8(%esp),%ebp\n{disp8} lea (%ecx),%ecx\nmov.s %edx,%edx\nmov 0x14(%ebp),%ecx\nmov %ecx,%edx\npop %ebp\nret");
        assert!(calling_convention(&filled).unwrap_or_default().starts_with("__cdecl"), "padding reads nothing");
        let room = f("push %ecx\nlea (%esp),%edx\npush %edx\ncall L_1\npop %ecx\nret");
        assert!(calling_convention(&room).unwrap_or_default().starts_with("__cdecl"), "room for a local");
        let std = f("mov 4(%esp),%eax\nret $0x8");
        assert!(calling_convention(&std).unwrap_or_default().starts_with("__stdcall"));
        let this = f("mov (%ecx),%eax\nret");
        assert!(calling_convention(&this).unwrap_or_default().contains("__thiscall"));
        assert_eq!(calling_convention("\t.code64\n/* 1 */\tret"), None, "not 32-bit x86");
    }

    /// A calling convention before the return type is pointed out; one in its place isn't.
    #[test]
    fn a_calling_convention_before_the_return_type_is_pointed_out() {
        let wrong = "#include \"t.h\"\n__fastcall unsigned long THandle_GetInfo(T *t, int32 m, I *i)\n{\n}\n";
        assert!(keyword_before_type(wrong).is_some_and(|n| n.starts_with("line 2 ")));
        assert_eq!(keyword_before_type("unsigned long __fastcall THandle_GetInfo(T *t)\n{\n}\n"), None);
        assert_eq!(keyword_before_type("geBoolean DRIVERCC THandle_Destroy(T *t)\n"), None);
    }

    /// A compiler installed as `<root>/bin/cl` gets its root's headers first, then those of the
    /// SDKs installed beside it; one without an include folder gets none.
    #[test]
    fn a_compilers_install_gives_its_headers() {
        let d = tempfile::tempdir().unwrap();
        for f in ["bin", "include", "PlatformSDK/include", "PlatformSDK/lib", "lib"] {
            std::fs::create_dir_all(d.path().join(f)).unwrap();
        }
        let cl = d.path().join("bin").join("cl.exe");
        let (include, lib) = install_folders(&cl.to_string_lossy()).unwrap();
        let inc: Vec<PathBuf> = std::env::split_paths(&include).collect();
        assert_eq!(inc.first(), Some(&d.path().join("include")));
        assert!(inc.contains(&d.path().join("PlatformSDK").join("include")));
        assert!(std::env::split_paths(&lib).count() == 2);
        assert!(install_folders(&d.path().join("bin").join("x").join("cl.exe").to_string_lossy()).is_none());
    }

    /// A function's entry may come as a number as well as hex text.
    #[test]
    fn an_entry_given_as_a_number_is_its_address() {
        let f: FunctionParam = serde_json::from_value(serde_json::json!({"entry": 268460064u64, "source": "a.c", "symbol": "f"})).unwrap();
        assert_eq!(address(&f.entry), Some(0x1000_6020));
    }

    /// A name that carries its address gives it; other names don't.
    #[test]
    fn an_address_named_symbol_takes_its_address_from_its_name() {
        assert_eq!(address_in_name("A_10018650"), Some(0x1001_8650));
        assert_eq!(address_in_name("sub_10008990"), Some(0x1000_8990));
        assert_eq!(address_in_name("func_0x10006510"), Some(0x1000_6510));
        let warned = "a.c(1) : warning C4047: '=' : differs in levels of indirection\n".repeat(40);
        let said = super::super::excerpt(&errors_first(&format!("a.c\n{warned}a.c(9) : error C2065: 'next' : undeclared identifier\n")));
        assert!(said.starts_with("a.c(9) : error C2065") && said.contains("C4047"), "{said}");
        assert_eq!(address_in_name("THandle_Create"), None);
        assert_eq!(address_in_name("A_"), None);
    }

    /// How the original widens bytes says whether it was tuned for the Pentium; other widenings and
    /// masks don't count.
    #[test]
    fn how_bytes_are_widened_is_counted() {
        let asm =
            "f:\n/* 1 */\tmovzbl 0x4(%esp),%eax\n/* 2 */\tmovzbl (%ecx),%edx\n/* 3 */\tand $0xff,%eax\n/* 4 */\tand $0xff00,%eax\n/* 5 */\tmovzbl %al,%eax\n";
        assert_eq!(widenings(asm), (1, 1));
        assert!(pentium_flag("/G5") && !pentium_flag("/G6") && !pentium_flag("/GS"));
    }

    /// Flags written by hand into "flags" are kept as extra_flags, one each; toolchain.json's own
    /// and those already kept aren't repeated.
    #[test]
    fn flags_written_by_hand_are_kept() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(hand_flags(&v(&["/O2 /GS /G5 /MT"]), &v(&["/O2"]), &v(&["/G5"])), v(&["/GS", "/MT"]));
        assert!(hand_flags(&v(&["/O2"]), &v(&["/O2"]), &[]).is_empty());
    }

    /// A linker option among the compile flags is refused with why; compile options aren't.
    #[test]
    fn a_linker_option_isnt_taken_as_a_compile_flag() {
        let flags = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(linker_flag("msvc", &flags(&["/O2", "/link /BASE:0x400000 /INCREMENTAL:NO"])).is_some_and(|w| w.contains("/BASE")));
        assert!(linker_flag("msvc", &flags(&["/O2", "/link"])).is_some());
        assert_eq!(linker_flag("msvc", &flags(&["/O2", "/GS", "/linkerish"])), None);
        assert_eq!(linker_flag("gnu", &flags(&["-O2"])), None);
    }

    /// C with assembly in it, directly or through a macro from a header it includes, isn't built
    /// as C (it would match by being the original's instructions); a header that only defines
    /// such a macro, comments and strings that name assembly, are fine.
    #[test]
    fn c_with_inline_assembly_is_found_and_c_without_it_isnt() {
        let Ok(dir) = tempfile::tempdir() else { panic!("no temporary folder") };
        let f = dir.path();
        let put = |name: &str, text: &str| {
            if let Err(e) = std::fs::write(f.join(name), text) {
                panic!("{e}");
            }
        };
        put("ctx.h", "#define INCLUDE_ASM(file) __asm__(\".include \" file)\n#define RAW(x) __asm__(x)\nint g;\n");
        put("clean.c", "#include \"ctx.h\"\n/* __asm here is a comment */\nconst char *s = \"_emit\";\nint f(void) { return g; }\n");
        put("direct.c", "int f(void) {\n  __asm { mov eax, 1 }\n}\n");
        put("macro.c", "#include \"ctx.h\"\nRAW(\"nop\");\n");
        // The split's own file, one function in C among others still in assembly, builds.
        put("split.cpp", "#include \"ctx.h\"\nINCLUDE_ASM(\"asm/f.s\");\nint h(void) { return g; }\n");
        let none = BTreeSet::new();
        assert_eq!(inline_assembly(&f.join("clean.c"), &none), None);
        assert!(inline_assembly(&f.join("direct.c"), &none).is_some_and(|w| w.ends_with(":2: __asm")));
        assert!(inline_assembly(&f.join("macro.c"), &none).is_some_and(|w| w.ends_with("RAW")));
        assert_eq!(inline_assembly(&f.join("split.cpp"), &none), None);
    }

    const MOVED: &str = "SECTIONS\n{\n  .o0 0x1000 : AT(0x0) {\n    *(.f_0)\n  }\n  .moved 0x9000 : AT(0x8000) {\n    __moved_start = .;\n    *(.p_0)\n    . += 0x10;\n    *(.p_40)\n    *(.p_48)\n    . += 0x10;\n    __moved_end = .;\n  }\n  __moved_vma = ADDR(.moved);\n  /DISCARD/ : { *(.comment) }\n}\n";

    /// A 32-bit Microsoft stdcall or fastcall function is defined under its decorated name, and
    /// that is the name placed; a plain cdecl name, or another function's, isn't mistaken for it.
    #[test]
    fn a_decorated_function_is_found_under_its_decorated_name() {
        let defined = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(decorated_name("_Len", &defined(&["_LenW@12", "_Len@12", "_Other"])).as_deref(), Some("_Len@12"));
        assert_eq!(decorated_name("_Len", &defined(&["@Len@8"])).as_deref(), Some("@Len@8"));
        assert_eq!(decorated_name("_Len", &defined(&["_Len", "_Len@4"])).as_deref(), Some("_Len"));
        assert_eq!(decorated_name("_Len", &defined(&["_Len@", "_Len@x4", "_LenW@4"])), None);
        assert_eq!(decorated_name("len", &defined(&["len@4"])).as_deref(), Some("len@4"));
        // A name given already decorated isn't decorated twice.
        assert_eq!(object_name("__List", "_List", &defined(&["_List"])), "_List");
        assert_eq!(object_name("__List", "_List", &defined(&["_List@4"])), "_List@4");
        assert_eq!(object_name("_Len@12", "Len@12", &defined(&["_Len@12"])), "_Len@12");
        assert_eq!(object_name("_f", "f", &defined(&["_g"])), "_f");
    }

    /// /RTC1 objects carry entries for the runtime checks' start and end (`.rtc$IMZ`, `.rtc$TMZ`)
    /// that the original's own table already runs: the hybrid drops them from C objects.
    #[test]
    fn a_c_objects_runtime_check_table_entries_are_dropped() {
        let p = Placed { entry: 0x1040, sections: vec![".p_40".into()], object: "*c_1040.o".into(), symbol: "_f@4".into(), rest: false };
        let s = hybrid_script(MOVED, &[p], &[], &[]).unwrap();
        let discard = s.lines().find(|l| l.contains("/DISCARD/")).unwrap();
        assert!(discard.contains("*c_*.o(") && discard.contains(".rtc$*"), "{discard}");
        assert!(s.contains("L_1040 = \"_f@4\";"), "{s}");
    }

    /// The C object takes the place of its function's first section, the function's other
    /// sections go, its label becomes the C function, and nothing else moves.
    #[test]
    fn a_c_function_takes_its_assemblys_place_in_the_moved_code() {
        let p =
            Placed { entry: 0x1040, sections: vec![".p_40".into(), ".p_48".into()], object: "*c_1040.o".into(), symbol: "inflate_fast".into(), rest: false };
        let s = match hybrid_script(MOVED, &[p], &[("crc32".into(), "L_1000".into())], &[("?F@@YIXH@Z".into(), "L_1000".into())]) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle} missing from\n{s}"));
        assert!(at("*(.p_0)") < at("*c_1040.o(.text") && at("*c_1040.o(.text") < at("__moved_end"));
        assert!(!s.contains("*(.p_40)") && !s.contains("*(.p_48)"));
        assert!(
            s.contains("L_1040 = inflate_fast;") && s.contains("PROVIDE(crc32 = L_1000);") && s.contains("  \"?F~~YIXH~Z\" = L_1000;"),
            "a name the link asked for is defined outright, as ld.lld can read it: {s}"
        );
        // And the link's word for it is read back as the C's.
        assert_eq!(super::super::undefined_in("ld.lld: error: undefined symbol: ?F~~YIXH~Z"), ["?F@@YIXH@Z"]);
        // A name past the excerpt a failure keeps is still found: FDNY's /GS check was not.
        let refs = ">>> referenced by D:/a/long/path/to/the/split/src/unit_49a5f0.cpp\n".repeat(40);
        let out = format!("ld.lld: error: undefined symbol: ___security_cookie\n{refs}ld.lld: error: undefined symbol: @__security_check_cookie@4\n");
        assert!(out.len() > super::super::EXCERPT);
        assert_eq!(super::super::undefined_in(&out), ["___security_cookie", "@__security_check_cookie@4"]);
        // The compiler's own calls to delete go to the program's free, unless delete was given.
        let undefined: Vec<String> = ["??3@YAXPAX@Z", "??_V@YAXPAX@Z", "_other"].map(String::from).to_vec();
        let given = |names: &[(&str, &str)]| names.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
        assert_eq!(alias_slots(&undefined, &given(&[("_free", "0x10")])), given(&[("??3@YAXPAX@Z", "0x10"), ("??_V@YAXPAX@Z", "0x10")]));
        assert_eq!(alias_slots(&undefined, &given(&[("_free", "0x10"), ("delete", "0x20")])), given(&[("??_V@YAXPAX@Z", "0x10")]));
        // An import is looked up as decorated, then plain.
        assert_eq!(import_names("__imp_@gePath_Sample@12"), Some(["@gePath_Sample@12", "gePath_Sample"]));
        assert_eq!(import_names("__imp__Sleep@4"), Some(["_Sleep@4", "Sleep"]));
        assert_eq!(import_names("_Sleep@4"), None);
        // C built with /GS asks for __chkstk by its other name; the library list gives the first.
        let given = vec![("__chkstk".to_string(), "0x1000e530".to_string())];
        assert_eq!(alias_slots(&["__alloca_probe".to_string()], &given), [("__alloca_probe".to_string(), "0x1000e530".to_string())]);
        assert!(alias_slots(&["__chkstk".to_string()], &given).is_empty(), "a name given isn't given twice");
        // A decorated name is quoted, or the script doesn't parse.
        let p = Placed { entry: 0x1040, sections: vec![".p_40".into()], object: "*c_1040.o".into(), symbol: "f".into(), rest: false };
        let s = hybrid_script(MOVED, &[p], &[("@__security_check_cookie@4".into(), "L_1000".into())], &[]).unwrap_or_default();
        assert!(s.contains("PROVIDE(\"@__security_check_cookie@4\" = L_1000);"));
        assert!(s.contains("*c_*.o(.data"));
        // A function the moved code doesn't hold is refused.
        let lost = Placed { entry: 0x2000, sections: vec![".p_1000".into()], object: "*c_2000.o".into(), symbol: "f".into(), rest: false };
        assert!(hybrid_script(MOVED, &[lost], &[], &[]).is_err());
    }

    /// FDNYFirefighter.exe's sub_41f4f0 is two routines to the split, and other code calls the second.
    #[test]
    fn code_after_a_functions_own_stays_assembly() {
        let two = "/* f */\n\t.code32\n\t.section .p_40,\"ax\"\n\t.globl sub_1040\nsub_1040:\n\t.globl L_1040\nL_1040:\n/* 1040 */\tret\n\t.globl L_1050\nL_1050:\n/* 1050 */\tjmp .L_1052\n.L_1052:\n/* 1052 */\tret\n";
        let r = rest_of(two, 0x1041).expect("the second");
        assert_eq!(r.start, 0x1050);
        assert!(r.text.contains(".section .p_40") && r.text.contains("L_1050:") && !r.text.contains("1040"), "{}", r.text);
        assert!(rest_of(two, 0x1051).is_none(), "nothing starts after that");
        // One that goes back into the function can't stand without it.
        assert!(rest_of(&two.replace("jmp .L_1052", "jmp .L_1040"), 0x1041).is_none());
        let p = Placed { entry: 0x1040, sections: vec![".p_40".into()], object: "*c_1040.o".into(), symbol: "f".into(), rest: true };
        let s = hybrid_script(MOVED, &[p], &[], &[]).unwrap_or_default();
        assert!(s.find("*c_1040.o(").is_some_and(|c| s.find("    *(.p_40)").is_some_and(|r| c < r)), "{s}");
    }

    #[test]
    fn a_function_that_ends_in_a_jump_says_where_to() {
        let head = "/* f: 0x1000 to 0x1010 (file offset 0x0) */\n\t.code32\nL_1000:\n";
        assert_eq!(last_jump(&format!("{head}/* 1000 */\t{{disp32}} jmp L_100453b2\n")), Some(0x1004_53b2));
        let stub = format!("{head}/* 1000 */\tadd $0x28,%ecx\n/* 1003 */\tjmp L_481a50\n/* 1008 */\t.byte 0x90, 0x90\n");
        assert_eq!(last_jump(&stub), Some(0x48_1a50), "padding isn't code");
        assert_eq!(last_jump(&format!("{head}/* 1000 */\tjmp *L_100453b2\n")), None, "through a pointer");
        assert_eq!(last_jump(&format!("{head}/* 1000 */\tcall L_100453b2\n")), None);
    }

    /// A minimal 32-bit x86 ELF object: a .text holding `call 0` and a .rel.text with one
    /// R_386_PC32 and one R_386_32 against it.
    fn object_with_a_call() -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[..6].copy_from_slice(b"ELF");
        d[0x12] = 3;
        d[0x20..0x24].copy_from_slice(&0x100u32.to_le_bytes());
        d[0x2E] = 40;
        d[0x30] = 3;
        // .text at 0x40: e8 00 00 00 00, then a 4-byte absolute field.
        d[0x40] = 0xE8;
        // .rel.text at 0x60: (1, PC32), (5, 32).
        d[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());
        d[0x64] = 2;
        d[0x68..0x6C].copy_from_slice(&5u32.to_le_bytes());
        d[0x6C] = 1;
        let mut sh = |i: usize, kind: u32, off: u32, size: u32, info: u32| {
            let h = 0x100 + i * 40;
            d[h + 4..h + 8].copy_from_slice(&kind.to_le_bytes());
            d[h + 16..h + 20].copy_from_slice(&off.to_le_bytes());
            d[h + 20..h + 24].copy_from_slice(&size.to_le_bytes());
            d[h + 28..h + 32].copy_from_slice(&info.to_le_bytes());
        };
        sh(1, 1, 0x40, 9, 0);
        sh(2, 9, 0x60, 16, 1);
        d
    }

    #[test]
    fn a_converted_call_reaches_its_target_not_four_past_it() {
        let dir = std::env::temp_dir().join(format!("craft-hybrid-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("c.o");
        let _ = std::fs::write(&path, object_with_a_call());
        assert_eq!(fix_pc_relative(&path), Ok(1));
        let d = std::fs::read(&path).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        // The call's addend is -4; the absolute field is untouched.
        assert_eq!(d.get(0x41..0x45), Some((-4i32).to_le_bytes().as_slice()));
        assert_eq!(d.get(0x45..0x49), Some([0u8; 4].as_slice()));
    }

    /// An ELF object holding a symbol table of one null symbol and one common symbol.
    fn object_with_a_common(wide: bool, big: bool) -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = if wide { 2 } else { 1 };
        d[5] = if big { 2 } else { 1 };
        let put = |d: &mut Vec<u8>, at: usize, n: usize, v: u64| {
            for k in 0..n {
                d[at + k] = (v >> if big { 8 * (n - 1 - k) } else { 8 * k }) as u8;
            }
        };
        let (shent, ent) = if wide { (64, 24) } else { (40, 16) };
        if wide {
            put(&mut d, 0x28, 8, 0x100);
            put(&mut d, 0x3A, 2, shent);
            put(&mut d, 0x3C, 2, 2);
        } else {
            put(&mut d, 0x20, 4, 0x100);
            put(&mut d, 0x2E, 2, shent);
            put(&mut d, 0x30, 2, 2);
        }
        let h = 0x100 + shent as usize;
        put(&mut d, h + 4, 4, 2);
        if wide {
            put(&mut d, h + 24, 8, 0x40);
            put(&mut d, h + 32, 8, 2 * ent);
            put(&mut d, h + 56, 8, ent);
        } else {
            put(&mut d, h + 16, 4, 0x40);
            put(&mut d, h + 20, 4, 2 * ent);
            put(&mut d, h + 36, 4, ent);
        }
        let e = 0x40 + ent as usize;
        if wide {
            put(&mut d, e + 6, 2, 0xFFF2);
            put(&mut d, e + 8, 8, 8);
            put(&mut d, e + 16, 8, 8);
        } else {
            put(&mut d, e + 14, 2, 0xFFF2);
            put(&mut d, e + 4, 4, 8);
            put(&mut d, e + 8, 4, 8);
        }
        d
    }

    /// Placeholder names called from C are found, once each; ones only in comments, and names
    /// that only start like one, are not.
    #[test]
    fn placeholder_names_in_c_are_found_outside_comments() {
        let c = "/* 0x10008540 = sub_10008540 */\nextern unsigned long sub_10005bd0(int);\n// sub_10002040 later\nint f(void) { return sub_10005bd0(1) + sub_10002040x(2) + my_sub_10(3) + sub_10002040(4); }\n";
        assert_eq!(super::placeholders_in(c), ["sub_10005bd0", "sub_10002040"]);
        assert!(super::placeholders_in("int f(void) { return D3DCache_TypeCreate(1); }").is_empty());
    }

    /// A 32-bit MIPS object with no ABI in its header is marked o32; one that names its ABI, and
    /// other processors, are left alone.
    #[test]
    fn a_mips_object_naming_no_abi_is_marked_o32() {
        let header = |class: u8, machine: u16, flags: u32| {
            let mut d = vec![0u8; 0x34];
            d[..4].copy_from_slice(b"ELF");
            (d[4], d[5]) = (class, 2);
            d[0x12..0x14].copy_from_slice(&machine.to_be_bytes());
            d[0x24..0x28].copy_from_slice(&flags.to_be_bytes());
            d
        };
        let flags = |d: &[u8]| u32::from_be_bytes([d[0x24], d[0x25], d[0x26], d[0x27]]);
        let mut ido = header(1, 8, 0x1000_0000);
        assert!(mark_o32_in(&mut ido));
        assert_eq!(flags(&ido), 0x1000_1000);
        for (class, machine, f) in [(1, 8, 0x1000_1000), (1, 8, 0x20), (2, 8, 0), (1, 40, 0)] {
            let mut d = header(class, machine, f);
            assert!(!mark_o32_in(&mut d), "{class} {machine} {f:#x}");
            assert_eq!(flags(&d), f);
        }
    }

    #[test]
    fn a_common_symbol_becomes_a_reference_to_the_programs_own() {
        for (wide, big) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut d = object_with_a_common(wide, big);
            assert_eq!(undefine_common_in(&mut d), Ok(1), "wide {wide} big {big}");
            // The symbol is undefined now, with no value: the linker takes the program's.
            assert!(d.iter().all(|&b| b != 0xF2), "wide {wide} big {big}");
            assert_eq!(undefine_common_in(&mut d), Ok(0));
        }
        assert!(undefine_common_in(&mut [0u8; 3]).is_err());
    }

    /// A little-endian ELF64 x86-64 object: sections .data.rel.ro and .eh_frame, each with a
    /// .rela section holding one R_X86_64_64, and the names' string table.
    fn object_with_pointers() -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[..6].copy_from_slice(b"\x7fELF\x02\x01");
        let mut put = |at: usize, n: usize, v: u64| d[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
        put(0x10, 2, 1);
        put(0x12, 2, 62);
        put(0x28, 8, 0x200);
        put(0x3A, 2, 64);
        put(0x3C, 2, 6);
        put(0x3E, 2, 5);
        // section: (name, type, offset, size, info, entsize)
        let names = b"\0.data.rel.ro\0.rela.data.rel.ro\0.eh_frame\0.rela.eh_frame\0.shstrtab\0";
        let sections: [(u64, u64, u64, u64, u64, u64); 5] =
            [(1, 1, 0x40, 8, 0, 0), (14, 4, 0x80, 24, 1, 24), (33, 1, 0x48, 8, 0, 0), (43, 4, 0x98, 24, 3, 24), (58, 3, 0x100, names.len() as u64, 0, 0)];
        for (i, (name, kind, off, size, info, ent)) in sections.into_iter().enumerate() {
            let h = 0x200 + (i + 1) * 64;
            put(h, 4, name);
            put(h + 4, 4, kind);
            put(h + 24, 8, off);
            put(h + 32, 8, size);
            put(h + 44, 4, info);
            put(h + 56, 8, ent);
        }
        // Each rela: offset 0, info = R_X86_64_64.
        put(0x80 + 8, 8, 1);
        put(0x98 + 8, 8, 1);
        d[0x100..0x100 + names.len()].copy_from_slice(names);
        d
    }

    #[test]
    fn a_constant_pointer_in_kept_data_is_counted_and_unwind_data_is_not() {
        let d = object_with_pointers();
        assert_eq!(absolute_pointers(&d), Ok(1));
        // A PC-relative relocation there is no pointer: R_X86_64_PC32.
        let mut pc = d.clone();
        pc[0x88] = 2;
        assert_eq!(absolute_pointers(&pc), Ok(0));
        assert!(absolute_pointers(&d[..0x100]).is_err());
        let mut exe = d;
        exe[0x10] = 3;
        assert!(loads_anywhere(&exe));
        exe[0x10] = 2;
        assert!(!loads_anywhere(&exe));
    }

    #[test]
    fn only_global_labels_count_as_uses() {
        let text = "\tjmp .L_401066\n\tcall L_401000\n\t.long L_40a0+4, SL_5, L_77x\n";
        assert_eq!(label_uses(text).collect::<Vec<_>>(), vec!["L_401000", "L_40a0"]);
    }

    /// C that names registers, or reaches memory by casts and offsets, is the disassembly written
    /// out and is refused; the same function with names and a structure isn't.
    #[test]
    fn c_that_is_the_disassembly_written_out_is_told_apart_from_real_c() {
        let d = tempfile::tempdir().unwrap();
        let shaped = d.path().join("shaped.c");
        std::fs::write(&shaped, "/* edi is the driver */\nint __cdecl f(int edi)\n{\n    return *((int *)edi + 0x14);\n}\n").unwrap();
        assert!(machine_shaped(&shaped, "_f").is_some_and(|w| w.contains(":2") && w.contains("edi")));
        let offsets = d.path().join("offsets.c");
        std::fs::write(&offsets, "int g(char *p)\n{\n    *(int *)(p + 0x10) = 1;\n    *(int *)(p + 0x14) = 2;\n    return *(int *)(p + 0x18);\n}\n").unwrap();
        assert!(machine_shaped(&offsets, "g").is_some_and(|w| w.contains("raw offset") && !w.contains("table")));
        // A call through an object's table by offset is told how one is written.
        let calls = d.path().join("calls.c");
        let call = |at: &str| format!("    v6 = (*(int (__fastcall **)(int))(*(_DWORD *)v5 + {at}))(v5, 8);\n");
        std::fs::write(&calls, format!("int g(int v5)\n{{\n    int v6;\n{}{}{}    return v6;\n}}\n", call("0x50"), call("0x54"), call("0x58"))).unwrap();
        assert!(machine_shaped(&calls, "g").is_some_and(|w| w.contains("raw offset") && w.contains("table->Method")));
        let real = d.path().join("real.c");
        std::fs::write(&real, "typedef struct Driver { int a, b, width; } Driver;\nint g(Driver *drv);\nint g(Driver *drv)\n{\n    drv->a = 1;\n    drv->b = 2;\n    return drv->width; /* was edi + 0x18 */\n}\n").unwrap();
        assert_eq!(machine_shaped(&real, "g"), None);
        let call = |at: &str| format!("    v6 = ((HRESULT (__stdcall *)(int, DWORD))(*((unsigned int *)v5) + {at}))(v5, 8);\n");
        std::fs::write(&calls, format!("int g(int v5)\n{{\n    int v6;\n{}{}{}    return v6;\n}}\n", call("0x50"), call("0x54"), call("0x58"))).unwrap();
        assert!(machine_shaped(&calls, "g").is_some_and(|w| w.contains("table->Method")));
        // A width called `cx` is Windows' own word for it; `al`, `cl` and `dx` together aren't names.
        let sizes = d.path().join("sizes.c");
        std::fs::write(
            &sizes,
            "int g(int full)\n{\n    int cx = GetSystemMetrics(0), cy = GetSystemMetrics(1);\n    char ch = 0;\n    return full ? cx * cy : ch;\n}\n",
        )
        .unwrap();
        assert_eq!(machine_shaped(&sizes, "g"), None);
        let bytes = d.path().join("bytes.c");
        std::fs::write(&bytes, "int g(int n)\n{\n    char al = n, cl = 2;\n    short dx = al + cl;\n    return dx;\n}\n").unwrap();
        assert!(machine_shaped(&bytes, "g").is_some_and(|w| w.contains("after a register")));
        // Registers inside an assembly block are the block's own.
        let block = d.path().join("block.c");
        std::fs::write(&block, "int h(int n)\n{\n    __asm {\n        mov eax, n\n    }\n    return n;\n}\n").unwrap();
        assert_eq!(machine_shaped(&block, "h"), None);
        assert_eq!(assembly_in("int x; /* __asm */\nvoid f(void) { __asm { int 3 } }\n"), vec![(2, "__asm".to_string())]);
    }
}

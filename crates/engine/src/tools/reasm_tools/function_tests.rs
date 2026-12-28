//! `native_match_test`: a function's unit tests, run on the original and on the rebuilt function.
//!
//! A test is only inputs: arguments, registers, memory and what the calls it makes answer. What it
//! should come to is what the original does with them, so a test can't be written to suit the
//! rebuild. Both run in the CPU emulator, the original from the moved build and the rebuild from the
//! hybrid build, which have the same data at the same addresses. What each gives back, leaves
//! changed in memory and calls is compared. Nothing here reads source, so it is the same for every
//! language.
//!
//! Functions that are built from source and don't match or pass their own tests answer instead of
//! running, on both sides alike: a function is held to what it does itself, not to its callees.

use super::hybrid::{Function, load_manifest, load_record};
use super::{Layout, Manifest, write};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::emulate::{Answer, Call, Cpu, Outcome, Region, Stub, Trace, Traced, run_traced};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const TEST_TOOL: &str = "native_match_test";
/// Where a split's tests are kept: one file for each function, and what they came to.
pub const FOLDER: &str = "tests";
const RESULTS: &str = "results.json";
const MAX_CASES: usize = 64;
const MAX_BYTES: usize = 1 << 20;
const STEPS: usize = 2_000_000;
const TIME: Duration = Duration::from_secs(5);
/// The emulator's stack, where the same thing may lie at another place in each.
const STACK: std::ops::Range<u32> = 0x7fe0_0000..0x7ff0_0000;
/// How much of what a pointer to a constant points to is compared.
const POINTED: usize = 64;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: TEST_TOOL,
        title: "Test a rebuilt function against the original",
        summary: "In instruction matching, unit tests for a function: `cases` give inputs only (args, registers, memory, what the calls it makes answer), each is run on the original function and on the rebuilt one in the CPU emulator, and what they return, change in memory and call is compared. What a case should come to is always what the original does. A case the original doesn't return from is refused with why (an import with no answer, a bad pointer). With all cases run on the original, they are saved in the split's tests/ folder, with how much of the original's code they ran (`covers_percent`). Without `cases` the saved ones are run again; `all: true` runs every function's. Values: a number or 0x-hex (32-bit), {\"f32\": 1.5}, {\"f64\": 1.5}, {\"u8\": 1}, {\"u16\": 1}, {\"function\": \"0x401000\"} (its address, by the original's), {\"text\": \"abc\"}, {\"zeros\": 16}. Put test objects at 0x20000000 and up. Needs a hybrid build with the function from source (native_reasm_hybrid). 32-bit x86 programs.",
        beginner: "Checks that a rebuilt function does the same as the original with the inputs you give it.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<TestParams>,
        run: native_match_test,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TestParams {
    /// Absolute path of a split's folder.
    pub folder: String,
    /// The function's address in the original (0x-hex).
    #[serde(default)]
    pub entry: Option<String>,
    /// What it returns, for new tests: "nothing", "int32" (pointers too), "int16", "int8" or "float".
    #[serde(default)]
    pub returns: Option<Returns>,
    /// The tests, in place of those it has; left out, the saved ones are run.
    #[serde(default)]
    pub cases: Vec<Case>,
    /// Run the saved tests of every function.
    #[serde(default)]
    pub all: bool,
}

/// What a function gives back, which says how much of the return register counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Returns {
    Nothing,
    Int32,
    Int16,
    Int8,
    Float,
}

/// One test's inputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// What it tests, in a few words.
    pub name: String,
    /// Its stack arguments, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<Value>,
    /// Registers it reads (`ecx` for a member function's object).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registers: BTreeMap<String, Value>,
    /// Memory set first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<Memory>,
    /// What imports answer, by name, and functions by address (0x…), which then don't run.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub calls: BTreeMap<String, Answers>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Memory {
    /// Where (0x-hex): the program's own data, or anywhere from 0x20000000 for a test's objects.
    pub address: String,
    /// What is there, one after the other.
    pub values: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    /// What it returns (0 when left out).
    #[serde(default, rename = "return", skip_serializing_if = "Option::is_none")]
    pub ret: Option<Value>,
    /// Bytes of arguments an import takes off the stack (stdcall: four for each). A function's are
    /// read from its own code.
    #[serde(default)]
    pub pops: u32,
}

/// A function's tests, as tests/<address>.json keeps them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tests {
    pub entry: String,
    pub returns: Returns,
    pub cases: Vec<Case>,
}

/// What a function's tests came to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestResult {
    pub passed: bool,
    pub cases: usize,
    pub covers_percent: u32,
}

/// One build as the emulator is given it.
struct Side {
    regions: Vec<Region>,
    imports: Vec<(u64, String)>,
    /// Where each function of the original's is in it.
    places: BTreeMap<u64, u32>,
    /// And back.
    entries: BTreeMap<u32, u64>,
}

impl Side {
    fn open(folder: &Path, m: &Manifest, layout: Layout) -> Result<Side, ToolError> {
        let dir = folder.join(layout.dir());
        let missing = |what: &Path| {
            ToolError::invalid(format!("There's no {} yet.", what.display()))
                .with_remediation("Build it first: native_reasm_split with moved makes the original's, native_reasm_hybrid the rebuild's.")
        };
        let read = |p: &Path| std::fs::read(p).map_err(|_| missing(p));
        let elf = craft_anything_formats::binary::parse_binary(&read(&dir.join("out.elf"))?).map_err(|e| ToolError::invalid(e.to_string()))?;
        let entry = |n: &str| n.strip_prefix("L_").and_then(|h| u64::from_str_radix(h, 16).ok());
        let own: BTreeSet<u64> = m.functions.iter().map(|f| f.entry).collect();
        let places: BTreeMap<u64, u32> =
            elf.symbols.iter().filter_map(|s| Some((entry(&s.name).filter(|e| own.contains(e))?, u32::try_from(s.addr).ok()?))).collect();
        let bytes = read(&dir.join("out.bin"))?;
        let bin = craft_anything_formats::binary::parse_binary(&bytes).map_err(|e| ToolError::invalid(e.to_string()))?;
        let mut regions = vec![Region { addr: bin.image_base, size: 0x1000, bytes: bytes.iter().take(0x1000).copied().collect() }];
        for s in bin.sections.iter().filter(|s| s.size > 0 || s.file_size > 0) {
            let size = s.size.max(s.file_size);
            let from = s.file_offset.and_then(|o| usize::try_from(o).ok()).unwrap_or(usize::MAX);
            let len = usize::try_from(s.file_size.min(size)).unwrap_or(0);
            let given = bytes.get(from..from.saturating_add(len).min(bytes.len())).unwrap_or_default().to_vec();
            regions.push(Region { addr: s.addr, size, bytes: given });
        }
        let imports = bin.import_slots.iter().filter(|s| s.kind == "slot").map(|s| (s.addr, s.name.clone())).collect();
        let entries = places.iter().map(|(e, a)| (*a, *e)).collect();
        Ok(Side { regions, imports, places, entries })
    }

    fn at(&self, addr: u32, len: usize) -> Option<&[u8]> {
        self.regions.iter().find_map(|r| {
            let from = usize::try_from(u64::from(addr).checked_sub(r.addr)?).ok()?;
            r.bytes.get(from..).filter(|b| !b.is_empty()).map(|b| &b[..len.min(b.len())])
        })
    }
}

fn address(s: &str) -> Result<u64, ToolError> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).map_err(|_| ToolError::invalid(format!("{s:?} isn't an address (0x-hex).")))
}

fn whole(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_i64().map(|i| i as u64)),
        Value::String(s) => {
            let (minus, t) = s.trim().strip_prefix('-').map_or((false, s.trim()), |t| (true, t));
            let n = t.strip_prefix("0x").map_or_else(|| t.parse().ok(), |h| u64::from_str_radix(h, 16).ok())?;
            Some(if minus { n.wrapping_neg() } else { n })
        }
        _ => None,
    }
}

/// A value's bytes as they are in memory on `side`.
fn bytes_of(v: &Value, side: &Side) -> Result<Vec<u8>, ToolError> {
    let bad = || {
        ToolError::invalid(format!(
            "{v} isn't a value: give a number or 0x-hex, or one of {{\"f32\"}}, {{\"f64\"}}, {{\"u8\"}}, {{\"u16\"}}, {{\"function\"}}, {{\"text\"}}, {{\"zeros\"}}"
        ))
    };
    if let Some(n) = whole(v) {
        return Ok((n as u32).to_le_bytes().to_vec());
    }
    let (kind, x) = v.as_object().filter(|o| o.len() == 1).and_then(|o| o.iter().next()).ok_or_else(bad)?;
    Ok(match kind.as_str() {
        "f32" => (x.as_f64().ok_or_else(bad)? as f32).to_le_bytes().to_vec(),
        "f64" => x.as_f64().ok_or_else(bad)?.to_le_bytes().to_vec(),
        "u8" => vec![whole(x).ok_or_else(bad)? as u8],
        "u16" => (whole(x).ok_or_else(bad)? as u16).to_le_bytes().to_vec(),
        "function" => {
            let entry = address(x.as_str().ok_or_else(bad)?)?;
            side.places.get(&entry).ok_or_else(|| ToolError::invalid(format!("No function of the program starts at {entry:#x}.")))?.to_le_bytes().to_vec()
        }
        "text" => x.as_str().ok_or_else(bad)?.bytes().chain([0]).collect(),
        "zeros" => vec![0; usize::try_from(whole(x).ok_or_else(bad)?).ok().filter(|n| *n <= MAX_BYTES).ok_or_else(bad)?],
        _ => return Err(bad()),
    })
}

fn word_of(v: &Value, side: &Side) -> Result<u64, ToolError> {
    let mut b = bytes_of(v, side)?;
    b.resize(4, 0);
    Ok(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
}

/// How a function is called, from its own assembly: whether it takes ecx, and the bytes it pops.
fn called_with(folder: &Path, file: &str) -> (bool, u32) {
    let said = super::hybrid::calling_convention_of(&folder.join(file)).unwrap_or_default();
    let pops = regex::Regex::new(r"(\d+) bytes").ok().and_then(|r| r.captures(&said)?[1].parse().ok()).unwrap_or(0);
    (said.starts_with("__fastcall"), pops)
}

/// The functions that answer instead of running: from source, not matching, their own tests not
/// passed.
fn unproven(folder: &Path, functions: &[Function]) -> BTreeSet<u64> {
    let scores = super::roadmap::read_scores(folder);
    let results = results(folder);
    let proven = |e: u64| {
        let key = format!("{e:#x}");
        scores.get(&key).is_some_and(super::roadmap::Score::matches) || results.get(&key).is_some_and(|r| r.passed)
    };
    functions.iter().filter(|f| f.from == "c" && !proven(f.entry)).map(|f| f.entry).collect()
}

struct Bench {
    folder: PathBuf,
    manifest: Manifest,
    original: Side,
    rebuilt: Side,
    stubbed: BTreeSet<u64>,
}

/// What one side of a case came to.
struct Ran {
    out: Outcome,
    traced: Traced,
}

impl Bench {
    fn open(folder: &Path) -> Result<Bench, ToolError> {
        let manifest = load_manifest(folder)?;
        if !manifest.processor.eq_ignore_ascii_case("x86") {
            return Err(ToolError::unsupported(format!("Function tests run 32-bit x86 programs; this one is {}.", manifest.processor)));
        }
        let rec = load_record(folder)?.ok_or_else(|| ToolError::invalid("There's no hybrid build yet (native_reasm_hybrid)."))?;
        Ok(Bench {
            folder: folder.to_path_buf(),
            original: Side::open(folder, &manifest, Layout::Moved)?,
            rebuilt: Side::open(folder, &manifest, Layout::Hybrid)?,
            stubbed: unproven(folder, &rec.functions),
            manifest,
        })
    }

    fn run(&self, side: &Side, entry: u64, case: &Case, cover: bool) -> Result<Ran, ToolError> {
        let at = *side.places.get(&entry).ok_or_else(|| ToolError::invalid(format!("The build has no function for {entry:#x}.")))?;
        let own = self.manifest.functions.iter().find(|f| f.entry == entry);
        let mut args = Vec::new();
        for v in &case.args {
            let mut b = bytes_of(v, side)?;
            b.resize(b.len().next_multiple_of(4), 0);
            args.extend(b.chunks_exact(4).map(|w| u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]))));
        }
        let registers = case.registers.iter().map(|(n, v)| Ok((n.clone(), word_of(v, side)?))).collect::<Result<Vec<_>, ToolError>>()?;
        let mut memory = Vec::new();
        for m in &case.memory {
            let mut bytes = Vec::new();
            for v in &m.values {
                bytes.extend(bytes_of(v, side)?);
            }
            memory.push((address(&m.address)?, bytes));
        }
        let mut answers = BTreeMap::new();
        let mut given: BTreeMap<u64, u64> = BTreeMap::new();
        for (name, a) in &case.calls {
            let ret = a.ret.as_ref().map_or(Ok(0), |v| word_of(v, side))?;
            if name.starts_with("0x") {
                given.insert(address(name)?, ret);
            } else {
                answers.insert(name.clone(), Answer { ret, pops: a.pops });
            }
        }
        let mut stubs = Vec::new();
        for f in self.manifest.functions.iter().filter(|f| f.entry != entry && (self.stubbed.contains(&f.entry) || given.contains_key(&f.entry))) {
            let Some(addr) = side.places.get(&f.entry) else { continue };
            let (this, pops) = called_with(&self.folder, &f.file);
            let ret = given.get(&f.entry).copied().unwrap_or(0);
            stubs.push(Stub { addr: u64::from(*addr), name: format!("{:#x}", f.entry), answer: Answer { ret, pops }, this });
        }
        let len = own.map_or(0, |f| f.end.saturating_sub(f.entry));
        let trace = Trace { stubs, cover: (cover && len > 0).then_some((u64::from(at), u64::from(at) + len - 1)) };
        let call = Call {
            cpu: Cpu::X86,
            regions: side.regions.clone(),
            entry: u64::from(at),
            args,
            registers,
            memory,
            imports: side.imports.clone(),
            answers,
            max_steps: STEPS,
            timeout: TIME,
            watch: Vec::new(),
        };
        let (out, traced) = run_traced(&call, &trace).map_err(|why| ToolError::invalid(format!("Case {:?} couldn't be set up: {why}.", case.name)))?;
        Ok(Ran { out, traced })
    }

    /// Whether a word is the same thing in both: the same number, the same function, a place on
    /// the stack, or a constant that reads the same.
    fn same(&self, a: u32, b: u32) -> bool {
        if a == b || (STACK.contains(&a) && STACK.contains(&b)) {
            return true;
        }
        match (self.original.entries.get(&a), self.rebuilt.entries.get(&b)) {
            (Some(x), Some(y)) => return x == y,
            (None, None) => {}
            _ => return false,
        }
        // The rebuild has its own copy of a constant, past the original's data.
        let own = self.rebuilt.at(b, POINTED).filter(|_| self.original.at(b, 1).is_none_or(|x| self.rebuilt.at(b, 1) != Some(x)));
        let (Some(x), Some(y)) = (self.original.at(a, POINTED), own) else { return false };
        let text = |s: &[u8]| s.iter().position(|c| *c == 0).filter(|n| *n > 0).map(|n| s[..n].to_vec());
        match (text(x), text(y)) {
            (Some(x), Some(y)) => x == y,
            _ => x.get(..4) == y.get(..4),
        }
    }

    fn shown(&self, side: &Side, v: u32) -> String {
        side.entries.get(&v).map_or_else(|| format!("{v:#x}"), |e| format!("the function {e:#x}"))
    }

    /// The first thing the rebuild did otherwise, in words.
    fn difference(&self, returns: Returns, a: &Ran, b: &Ran) -> Option<String> {
        if !b.out.returned {
            return Some(format!("the original returned; the rebuild didn't: {}", b.out.stop.clone().unwrap_or_default()));
        }
        let calls = |r: &Ran| r.traced.calls.iter().map(|c| c.0.clone()).collect::<Vec<_>>();
        for (i, (x, y)) in a.traced.calls.iter().zip(&b.traced.calls).enumerate() {
            if x.0 != y.0 {
                return Some(format!("call {} was to {} in the original and {} in the rebuild", i + 1, x.0, y.0));
            }
            if let Some(k) = (0..x.1.len().max(y.1.len())).find(|k| !matches!((x.1.get(*k), y.1.get(*k)), (Some(p), Some(q)) if self.same(*p, *q))) {
                let word = |r: &Side, v: Option<&u32>| v.map_or_else(|| "nothing".to_string(), |v| self.shown(r, *v));
                return Some(format!(
                    "call {} to {}: argument {} (its object first, when it has one) was {} in the original and {} in the rebuild",
                    i + 1,
                    x.0,
                    k + 1,
                    word(&self.original, x.1.get(k)),
                    word(&self.rebuilt, y.1.get(k))
                ));
            }
        }
        if a.traced.calls.len() != b.traced.calls.len() {
            return Some(format!("the original called {:?}; the rebuild called {:?}", calls(a), calls(b)));
        }
        let places: BTreeSet<u64> = a.traced.words.keys().chain(b.traced.words.keys()).copied().collect();
        for at in places {
            let (x, y) = (a.traced.words.get(&at), b.traced.words.get(&at));
            // A side that didn't change it still has what the other found there.
            let was = x.or(y).map_or(0, |w| w.0);
            let (now_a, now_b) = (x.map_or(was, |w| w.1), y.map_or(was, |w| w.1));
            if !self.same(now_a, now_b) {
                return Some(format!(
                    "memory at {at:#x} was {was:#x}, and is {} after the original and {} after the rebuild",
                    self.shown(&self.original, now_a),
                    self.shown(&self.rebuilt, now_b)
                ));
            }
        }
        let (ra, rb) = (a.out.return_value as u32, b.out.return_value as u32);
        let same = match returns {
            Returns::Nothing => true,
            Returns::Int32 => self.same(ra, rb),
            Returns::Int16 => ra as u16 == rb as u16,
            Returns::Int8 => ra as u8 == rb as u8,
            Returns::Float => match (a.out.st0, b.out.st0) {
                (Some(x), Some(y)) => x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()),
                (x, y) => x.is_none() && y.is_none(),
            },
        };
        (!same).then(|| match returns {
            Returns::Float => format!("the original returned {:?} and the rebuild {:?}", a.out.st0, b.out.st0),
            _ => format!("the original returned {} and the rebuild {}", self.shown(&self.original, ra), self.shown(&self.rebuilt, rb)),
        })
    }

    /// Run a function's tests: what each came to, and the result; an error for a case the original
    /// itself doesn't get through.
    fn check(&self, entry: u64, tests: &Tests) -> Result<(Vec<Value>, TestResult), ToolError> {
        let mut ran: BTreeSet<u64> = BTreeSet::new();
        let mut said = Vec::new();
        let mut passed = true;
        for case in &tests.cases {
            let a = self.run(&self.original, entry, case, true)?;
            if !a.out.returned {
                return Err(ToolError::invalid(format!(
                    "Case {:?} can't be a test: the original doesn't return from it: {}.",
                    case.name,
                    a.out.stop.unwrap_or_default()
                ))
                .with_remediation("Give the memory its pointers lead to, and in calls what the imports and functions it stops at answer."));
            }
            for (at, size) in &a.traced.ran {
                ran.extend(*at..at + u64::from(*size));
            }
            let b = self.run(&self.rebuilt, entry, case, false)?;
            let difference = self.difference(tests.returns, &a, &b);
            passed &= difference.is_none();
            said.push(json!({"name": case.name, "passed": difference.is_none(), "difference": difference, "calls": a.traced.calls.len(), "words_changed": a.traced.words.len()}));
        }
        let len = self.manifest.functions.iter().find(|f| f.entry == entry).map_or(1, |f| f.end.saturating_sub(f.entry).max(1));
        let from = self.original.places.get(&entry).map_or(0, |a| u64::from(*a));
        let covered = ran.range(from..from + len).count() as u64;
        // Where in the original the first stretches that didn't run are.
        let mut missed: Vec<String> = Vec::new();
        let mut at = 0;
        while at < len && missed.len() < 12 {
            let start = at;
            while at < len && !ran.contains(&(from + at)) {
                at += 1;
            }
            if at > start {
                missed.push(format!("{:#x}-{:#x}", entry + start, entry + at));
            }
            at += 1;
        }
        let covers_percent = u32::try_from((100 * covered / len).min(100)).unwrap_or(100);
        said.push(json!({"not_run": missed}));
        Ok((said, TestResult { passed: passed && !tests.cases.is_empty(), cases: tests.cases.len(), covers_percent }))
    }
}

fn file_of(folder: &Path, entry: u64) -> PathBuf {
    folder.join(FOLDER).join(format!("{entry:08x}.json"))
}

/// A function's saved tests.
pub fn tests_of(folder: &Path, entry: u64) -> Option<Tests> {
    serde_json::from_slice(&std::fs::read(file_of(folder, entry)).ok()?).ok()
}

/// What every function's tests last came to, by address (0x…).
pub fn results(folder: &Path) -> BTreeMap<String, TestResult> {
    std::fs::read(folder.join(FOLDER).join(RESULTS)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Drop a function's tests and what they came to.
pub fn forget(folder: &Path, entry: u64) -> Result<(), ToolError> {
    let _ = std::fs::remove_file(file_of(folder, entry));
    let mut all = results(folder);
    if all.remove(&format!("{entry:#x}")).is_some() {
        save(folder, &folder.join(FOLDER).join(RESULTS), &all)?;
    }
    Ok(())
}

fn save(folder: &Path, name: &Path, v: &impl Serialize) -> Result<(), ToolError> {
    let dir = folder.join(FOLDER);
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    write(name, &serde_json::to_vec_pretty(v).map_err(|e| ToolError::invalid(e.to_string()))?)
}

fn native_match_test(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TestParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    if p.cases.len() > MAX_CASES {
        return Err(ToolError::invalid(format!("Give at most {MAX_CASES} cases.")));
    }
    let bench = Bench::open(&folder)?;
    let mut all = results(&folder);
    if p.all {
        let mut failed = Vec::new();
        let mut names: Vec<PathBuf> = std::fs::read_dir(folder.join(FOLDER)).into_iter().flatten().flatten().map(|e| e.path()).collect();
        names.sort();
        let mut n = 0;
        for f in names {
            ctx.cancel.check()?;
            let Some(entry) = f.file_stem().and_then(|s| u64::from_str_radix(&s.to_string_lossy(), 16).ok()) else { continue };
            let Some(tests) = tests_of(&folder, entry) else { continue };
            n += 1;
            let (said, result) = match bench.check(entry, &tests) {
                Ok(r) => r,
                Err(e) => (vec![json!({"difference": e.message})], TestResult { passed: false, cases: tests.cases.len(), covers_percent: 0 }),
            };
            if !result.passed {
                failed.push(json!({"entry": format!("{entry:#x}"), "difference": said.iter().find_map(|c| c["difference"].as_str())}));
            }
            all.insert(format!("{entry:#x}"), result);
        }
        save(&folder, &folder.join(FOLDER).join(RESULTS), &all)?;
        return Ok(ToolOutput::Value(
            json!({"summary": format!("{} of {n} functions pass their tests.", n - failed.len()), "functions": n, "passed": failed.is_empty(), "failed": failed}),
        ));
    }
    let entry = address(p.entry.as_deref().ok_or_else(|| ToolError::invalid("Give the function's entry, or all: true."))?)?;
    let tests = if p.cases.is_empty() {
        tests_of(&folder, entry).ok_or_else(|| ToolError::invalid(format!("{entry:#x} has no tests yet: give cases.")))?
    } else {
        let returns = p.returns.ok_or_else(|| ToolError::invalid("Say what the function returns (returns), so the comparison knows what counts."))?;
        Tests { entry: format!("{entry:#x}"), returns, cases: p.cases }
    };
    let (mut said, result) = bench.check(entry, &tests)?;
    let not_run = said.pop().map(|v| v["not_run"].clone()).unwrap_or_default();
    save(&folder, &file_of(&folder, entry), &tests)?;
    all.insert(format!("{entry:#x}"), result.clone());
    save(&folder, &folder.join(FOLDER).join(RESULTS), &all)?;
    let failing = said.iter().filter(|c| c["passed"] == false).count();
    Ok(ToolOutput::Value(json!({
        "summary": if failing == 0 {
            format!("The rebuild does as the original in all {} cases, which run {}% of its code.", result.cases, result.covers_percent)
        } else {
            format!("The rebuild differs from the original in {failing} of {} cases, which run {}% of its code.", result.cases, result.covers_percent)
        },
        "passed": result.passed,
        "covers_percent": result.covers_percent,
        "not_run": not_run,
        "cases": said,
        "answer_instead_of_running": bench.stubbed.len(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A build with `code` at 0x501000, after data at 0x402000 that both have.
    fn side(code: &[u8], constants: &[u8], at: u32) -> Side {
        let region = |addr, bytes: &[u8]| Region { addr, size: 0x1000, bytes: bytes.to_vec() };
        let regions = vec![region(0x40_2000, b"hello\0"), region(u64::from(at), code), region(0x60_0000, constants)];
        let places: BTreeMap<u64, u32> = [(0x40_1000, at)].into();
        Side { regions, imports: Vec::new(), entries: places.iter().map(|(e, a)| (*a, *e)).collect(), places }
    }

    fn bench(rebuilt: &[u8]) -> Bench {
        // cmp dword [esp+4], 0; je +5; mov eax, 0x402000; ret; xor eax, eax; ret
        let original = [0x83, 0x7c, 0x24, 0x04, 0x00, 0x74, 0x06, 0xb8, 0x00, 0x20, 0x40, 0x00, 0xc3, 0x31, 0xc0, 0xc3];
        let manifest: Manifest = serde_json::from_value(json!({
            "version": 1, "program": "game.exe", "original_sha256": "", "processor": "x86", "file_len": 0,
            "assembler": {"kind": "clang", "program": "clang", "runs_in": "host", "args": []}, "linker": "", "objcopy": "", "units": [], "as_bytes": [],
            "functions": [{"name": "sub_401000", "entry": 0x40_1000, "file_offset": 0, "end": 0x40_1010, "file": "none.s", "insns": 6, "as_bytes": 0, "data_bytes": 0}]
        }))
        .unwrap();
        Bench {
            folder: PathBuf::new(),
            manifest,
            original: side(&original, &[], 0x50_1000),
            rebuilt: side(rebuilt, b"hello\0", 0x50_3000),
            stubbed: BTreeSet::new(),
        }
    }

    fn tests(args: &[u32]) -> Tests {
        let cases = args.iter().map(|a| Case {
            name: format!("with {a}"),
            args: vec![json!(a)],
            registers: BTreeMap::new(),
            memory: Vec::new(),
            calls: BTreeMap::new(),
        });
        Tests { entry: "0x401000".into(), returns: Returns::Int32, cases: cases.collect() }
    }

    #[test]
    fn a_rebuild_passes_when_it_does_the_same_another_way() {
        // Its own copy of the text, and the branches the other way round.
        let same = [0x83, 0x7c, 0x24, 0x04, 0x00, 0x75, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x00, 0x00, 0x60, 0x00, 0xc3];
        let b = bench(&same);
        let (_, half) = b.check(0x40_1000, &tests(&[1])).unwrap();
        let (said, both) = b.check(0x40_1000, &tests(&[1, 0])).unwrap();
        assert!(both.passed, "{said:?}");
        assert_eq!(both.covers_percent, 100);
        assert!(half.covers_percent < 100, "one branch isn't all of it");
        // Always null: only the case that takes the other branch shows it.
        let wrong = bench(&[0x31, 0xc0, 0xc3]);
        assert!(wrong.check(0x40_1000, &tests(&[0])).unwrap().1.passed);
        let (said, r) = wrong.check(0x40_1000, &tests(&[0, 1])).unwrap();
        assert!(!r.passed && said[1]["difference"].as_str().unwrap().contains("returned 0x402000 and the rebuild 0x0"), "{said:?}");
    }

    #[test]
    fn a_case_the_original_doesnt_return_from_is_no_test() {
        let mut b = bench(&[0xc3]);
        // mov eax, [0]; ret
        b.original = side(&[0xa1, 0, 0, 0, 0, 0xc3], &[], 0x50_1000);
        let e = b.check(0x40_1000, &tests(&[0])).unwrap_err();
        assert!(e.message.contains("the original doesn't return"), "{}", e.message);
    }

    #[test]
    fn values_are_read_as_memory_has_them() {
        let s = side(&[], &[], 0x50_1000);
        let b = |v: Value| bytes_of(&v, &s).unwrap();
        assert_eq!(b(json!({"function": "0x401000"})), 0x50_1000u32.to_le_bytes(), "where the function is in that build");
        assert_eq!(b(json!({"text": "ab"})), b"ab\0");
        assert_eq!(b(json!(-1)), [0xff; 4]);
        assert!(bytes_of(&json!({"f33": 1}), &s).is_err());
    }
}

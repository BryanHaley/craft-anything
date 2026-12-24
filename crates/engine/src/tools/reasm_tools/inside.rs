//! Looking inside the original's compiler: why it chose the instructions it did. Matching treats
//! a compiler as a box to feed sources to until one comes out right; but it is a program like any
//! other, it is on this computer, and which code it runs for a source can be followed.
//!
//! - `native_compiler_compare` compiles two versions of a source that come out differently and
//!   reports why: where in the compiler the two part ways (of the 90,000 blocks in Visual C++
//!   13.00's optimiser, one branch in one function for a call it expanded in one and not the
//!   other), the values each had there, and that function's pseudo-code.
//! - `native_compiler_explore` looks anywhere in the compiler: what it says and which functions
//!   say it, any function as pseudo-code (Ghidra's), what calls it and what it calls, and the data
//!   it decides by. Its analysis is made once, as a matching build learns its compiler
//!   ([`compilers_of`]).
//! - `native_compiler_watch` shows what is in registers and memory there as a source is compiled:
//!   the cost it worked out, the limit it held it to.
//!
//! The first rule read so (what that compiler expands by itself) predicted 190 of 200 functions it
//! hadn't been read from, and showed three of FDNY's functions could match only with a function
//! they call in another source file, which no change to their own source would have.

use super::hybrid::{Function, Record, code_of, compile_steps, load_record};
use super::{cancel_of, excerpt, run_env, write};
use crate::compilers::Runs;
use crate::target::Target;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::tools::native_common::{NativeState, native};
use craft_anything_disasm::{Block, Flow, Function as Code, Image, Insn, Limits, NoControl, Op, Program};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::debug::{Hit, Term, Trace, Traced, Watch, trace};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const COMPARE_TOOL: &str = "native_compiler_compare";
pub const EXPLORE_TOOL: &str = "native_compiler_explore";
pub const WATCH_TOOL: &str = "native_compiler_watch";

/// Where the sources compared and watched are compiled, in the split's folder.
const DIR: &str = "compiler";
/// The most versions a side of a comparison has, and the longest one.
const VERSIONS: usize = 4;
const SOURCE_BYTES: usize = 64 * 1024;
/// Time for one compile that is followed.
const SECONDS: u64 = 120;
/// The most places listed where two compiles part, and functions only one of them ran.
const PARTINGS: usize = 12;
const LISTED: usize = 10;
/// Of the places listed, those whose values are read, and the values given for each version.
const VALUED: usize = 6;
const VALUES: usize = 8;
/// The most texts, callers and callees given by a look.
const FOUND: usize = 30;
/// The most times those places are read in one compile.
const MOST_READ: usize = 4000;
/// The most hits of watched places given, and by default.
const MOST_HITS: usize = 1000;
const HITS: usize = 60;
const MOST_POINTS: usize = 16;
/// Lines of a listing given at once.
const LINES: usize = 250;
/// The biggest compiler followed: every block of it is given a breakpoint.
const MOST_BYTES: u64 = 24 << 20;

pub fn specs() -> Vec<ToolSpec> {
    let spec = |id, title, summary, beginner, input_schema, run| ToolSpec {
        id,
        title,
        summary,
        beginner,
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema,
        run,
    };
    vec![
        spec(
            COMPARE_TOOL,
            "Where the compiler chose differently",
            "In instruction matching, report why the original's compiler makes different instructions of two versions of a source: compiles each with the split's compiler and flags (hybrid.json) while following which of the compiler's own code runs, and gives the places where the two part ways, first to last: the function of the compiler's, its source file or message where it has one, the branch each version took, the values it tested there that only one version had, and whether it only passes on what another function answered. The one that decided it comes with its pseudo-code. Also shows the instructions that came out differently. Keep the two sources small and alike but for the one thing in question (a statement more, an operand's order): everything else that differs is listed too. Give two or more versions a side to leave out what isn't common to them. Go on from there with native_compiler_explore, see more values with native_compiler_watch, and once a rule you found holds for sources you hadn't tried, keep it with native_match_note. Compiles in the split's folder (compiler/). Works for compilers that run on 64-bit Windows (Deep mode).",
            "Shows the exact point inside the compiler where two versions of some code start being treated differently.",
            schema_of::<CompareParams>,
            native_compiler_compare,
        ),
        spec(
            EXPLORE_TOOL,
            "Explore the compiler's own code",
            "In instruction matching, look anywhere in the original's compiler (the optimiser's part, for one in parts) with Ghidra, to learn how it makes its decisions. Alone it says what is there to start from: the compiler's own source files its messages name, with their functions. find: a word gives the messages and source files with it, and the functions that use them (inline, register, spill). at: an address gives the function there as pseudo-code (assembly: true for its instructions with their addresses), with the functions that call it, those it calls, and the fixed addresses it reads, each with its value in the file and what writes it; an address of data gives its value and the functions that read and write it (a limit that is 0 in the file is set as the compiler starts: native_compiler_watch reads it then). Follow calls from there as far as the question needs. The target being rebuilt stays the active one. Reads the compiler only (Deep mode).",
            "Lets you look around inside the compiler itself, as readable code.",
            schema_of::<ExploreParams>,
            native_compiler_explore,
        ),
        spec(
            WATCH_TOOL,
            "See the compiler decide",
            "In instruction matching, compile a source with the split's compiler and flags and show what is in its registers and memory each time it reaches given instructions of its own (addresses from native_compiler_explore with assembly: true): the cost it worked out, the limit it compares it with, which of several candidates it is looking at. show takes registers (al and ax too, on their own), numbers, +, -, * and [address] for the memory there (4 bytes unless :1, :2 or :8 follows): eax, [esp+4], [[esp+4]+0x78]:2, [0x1086f5a8] for a fixed address as native_compiler_explore gives it. Compiles in the split's folder (compiler/). Works for compilers that run on 64-bit Windows (Deep mode).",
            "Watches the numbers the compiler is working with while it compiles some code.",
            schema_of::<WatchParams>,
            native_compiler_watch,
        ),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompareParams {
    /// Absolute path of a split's folder with a hybrid build (its compiler and flags are used).
    pub folder: String,
    /// One version of the source, or up to 4 that come out alike: each a whole file's text.
    pub a: Vec<String>,
    /// The other version, or up to 4.
    pub b: Vec<String>,
    /// The sources' file extension, which says their language (default c).
    #[serde(default)]
    pub extension: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExploreParams {
    /// Absolute path of a split's folder with a hybrid build.
    pub folder: String,
    /// An address in the compiler (0x…): a function's, any in it, or data's.
    #[serde(default)]
    pub at: Option<String>,
    /// Text to look for in the compiler's messages and source files' names, any case.
    #[serde(default)]
    pub find: Option<String>,
    /// Its instructions with their addresses in place of pseudo-code.
    #[serde(default)]
    pub assembly: bool,
    /// The first line given (default 0); a long function comes in pages of 250 lines.
    #[serde(default)]
    pub offset: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchParams {
    /// Absolute path of a split's folder with a hybrid build.
    pub folder: String,
    /// The source to compile: a whole file's text.
    pub source: String,
    /// Its file extension, which says its language (default c).
    #[serde(default)]
    pub extension: Option<String>,
    /// The instructions to stop at, at most 16.
    pub points: Vec<Point>,
    /// The most times given (default 60, at most 1000); later ones are counted.
    #[serde(default)]
    pub hits: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Point {
    /// An instruction's address in the compiler (0x…).
    pub at: String,
    /// What to show there: `eax`, `[esp+4]`, `[[esp+4]+0x78]:2`.
    pub show: Vec<String>,
}

/// The compiler of a split, opened to look inside.
struct Inside {
    folder: PathBuf,
    rec: Record,
    /// The program or library its choices are made in, and its analysis.
    path: PathBuf,
    state: Arc<NativeState>,
}

/// One compile to follow: the sources' name and text, the places to note and the ones to watch.
#[derive(Clone, Copy)]
struct Follow<'a> {
    name: &'a str,
    extension: &'a str,
    text: &'a str,
    places: &'a [u64],
    watches: &'a [Watch],
    max_hits: usize,
}

/// Run `f` with the compiler's `path` as the active target, and the one that was active put back
/// after: its analysis is kept with the session, so later calls don't do it again.
fn as_target<T>(ctx: &mut Ctx<'_>, path: &Path, f: impl FnOnce(&mut Ctx<'_>) -> Result<T, ToolError>) -> Result<T, ToolError> {
    let before = ctx.session.active_id().cloned();
    let target = Target::load(path)?;
    let open = ctx.session.targets().find(|t| t.target.sha256 == target.sha256).map(|t| t.target.id.clone());
    let id = match open {
        Some(id) => id,
        None => ctx.session.add_target(target),
    };
    let result = ctx.session.set_active(&id).and_then(|()| f(ctx));
    match before {
        Some(b) => ctx.session.set_active(&b)?,
        // Nothing was open: the compiler isn't left as what the person is working on.
        None => {
            ctx.session.close_target(&id);
        }
    }
    result
}

fn open(ctx: &mut Ctx<'_>, folder: &str) -> Result<Inside, ToolError> {
    let folder = PathBuf::from(folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let rec = load_record(&folder)?.ok_or_else(|| {
        ToolError::invalid("This split has no hybrid build (hybrid.json) yet, which says its compiler and flags")
            .with_remediation("Build one function with native_reasm_hybrid first.")
    })?;
    if !matches!(Runs::parse(&rec.compiler.runs_in), Some(Runs::Host)) {
        return Err(ToolError::new(
            ErrorCode::NotSupported,
            format!("{} runs in {}, and a compiler can be followed only where it runs on Windows itself so far.", rec.compiler.program, rec.compiler.runs_in),
        ));
    }
    let path = deciding_part(&rec.compiler.family, Path::new(&rec.compiler.program));
    let len = std::fs::metadata(&path).map_err(|e| ToolError::io(path.display(), e))?.len();
    if len > MOST_BYTES {
        return Err(ToolError::new(
            ErrorCode::NotSupported,
            format!("{} is {} MB, too big to follow every part of (at most {} MB).", path.display(), len >> 20, MOST_BYTES >> 20),
        ));
    }
    let state = as_target(ctx, &path, native)?;
    Ok(Inside { folder, rec, path, state })
}

/// The most places found to be data in one call before it gives up.
const MOST_DATA: usize = 24;

/// The one of `places` that `changes` what comes out, found by halves; `None` when no half alone
/// does.
fn the_one(places: &[u64], changes: &dyn Fn(&[u64]) -> Result<bool, ToolError>) -> Result<Option<u64>, ToolError> {
    let mut left = places;
    while left.len() > 1 {
        let (a, b) = left.split_at(left.len() / 2);
        left = if changes(a)? {
            a
        } else if changes(b)? {
            b
        } else {
            return Ok(None);
        };
    }
    Ok(left.first().copied())
}

/// The places of a compiler found to be data where the analysis has code, kept beside the sources
/// compiled so each is found once.
struct NotCode {
    path: PathBuf,
    /// Whose they are: the file's size and hash, so another compiler's aren't taken for its.
    of: String,
    places: BTreeSet<u64>,
    /// How many this call found.
    found: usize,
}

impl NotCode {
    fn read(inside: &Inside) -> NotCode {
        let path = inside.folder.join(DIR).join("not-code.json");
        let of = craft_anything_evidence::sha256_hex(&inside.state.img.data);
        let kept: Option<(String, BTreeSet<u64>)> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        NotCode { places: kept.filter(|(o, _)| *o == of).map(|(_, p)| p).unwrap_or_default(), path, of, found: 0 }
    }

    fn add(&mut self, place: u64) {
        self.places.insert(place);
        self.found += 1;
        if let Ok(b) = serde_json::to_vec(&(&self.of, &self.places)) {
            let _ = craft_anything_platform::fs::write_atomic(&self.path, &b);
        }
    }
}

/// How the refusal starts when a followed compile came out otherwise than a plain one.
const CHANGED: &str = "Following the compile changed";

/// The part of a compiler that chooses its instructions: the one the lookup names for its family,
/// beside the program, or the program itself.
fn deciding_part(family: &str, program: &Path) -> PathBuf {
    let part = super::lookup::compiler(family).and_then(|c| c.optimiser).and_then(|n| {
        let dir = std::fs::read_dir(program.parent()?).ok()?;
        dir.flatten().map(|e| e.path()).find(|p| p.file_name().is_some_and(|f| f.to_string_lossy().eq_ignore_ascii_case(n)))
    });
    part.unwrap_or_else(|| program.to_path_buf())
}

/// Whether the compiler of the split at `folder` can be looked in: it has one, and it runs here.
pub(super) fn can_look(folder: &Path) -> bool {
    load_record(folder).ok().flatten().is_some_and(|r| matches!(Runs::parse(&r.compiler.runs_in), Some(Runs::Host)))
}

/// The deciding part of each compiler a matching build in `app` has set up, for those that run on
/// this computer: what [`EXPLORE_TOOL`] and [`COMPARE_TOOL`] look in, so its analysis can be made
/// before they are asked.
pub fn compilers_of(app: &Path) -> Vec<PathBuf> {
    use crate::accuracy as acc;
    let modules = crate::tools::native_modules::read_inventory(app);
    let own = modules.iter().flat_map(|i| i.own()).filter_map(|m| acc::toolchain_path(app, Some(&m.name)).ok());
    let found: BTreeSet<PathBuf> = std::iter::once(app.join(acc::DIR).join(acc::TOOLCHAIN))
        .chain(own)
        .filter_map(|p| acc::read_toolchain(&p).ok()?.setup?.compiler)
        .filter(|c| matches!(Runs::parse(&c.runs_in), Some(Runs::Host)))
        .map(|c| deciding_part(&c.family, Path::new(&c.program)))
        .filter(|p| p.is_file())
        .collect();
    found.into_iter().collect()
}

impl Inside {
    fn base(&self) -> u64 {
        self.state.img.bin.image_base
    }

    /// The extent of the module in memory, from its base.
    fn size(&self) -> u64 {
        let end = self.state.img.bin.sections.iter().map(|s| s.addr.saturating_add(s.size)).max().unwrap_or(0);
        end.saturating_sub(self.base())
    }

    /// The starts of its functions, from its base.
    fn entries(&self) -> Vec<u64> {
        self.state.prog.functions.values().filter_map(|f| f.entry.checked_sub(self.base())).collect()
    }

    /// The starts of the blocks of the functions that start at `entries`, from its base.
    fn blocks_of(&self, entries: &BTreeSet<u64>) -> Vec<u64> {
        let base = self.base();
        let functions = entries.iter().filter_map(|e| self.state.prog.functions.get(&(e + base)));
        let starts: BTreeSet<u64> = functions.flat_map(|f| f.blocks.iter().map(|b| b.start)).filter_map(|a| a.checked_sub(base)).collect();
        starts.into_iter().collect()
    }

    /// Its file's name, for messages.
    fn module(&self) -> String {
        self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// Compile a source plainly, then followed: what was seen, and the object. Following it is
    /// refused if it changed what came out.
    fn follow(&self, ctx: &Ctx<'_>, w: &Follow<'_>) -> Result<(Traced, Vec<u8>), ToolError> {
        let (name, extension) = (w.name, w.extension);
        let source = self.folder.join(DIR).join(format!("{name}.{extension}"));
        write(&source, w.text.as_bytes())?;
        let f = Function {
            entry: 0,
            name: name.into(),
            source: source.display().to_string(),
            symbol: name.into(),
            from: "c".into(),
            alone: false,
            end: None,
            copies: BTreeMap::new(),
        };
        let steps = compile_steps(&self.folder, &self.rec, &f, &format!("{DIR}/{name}"), &[])?;
        let deadline = Instant::now() + Duration::from_secs(SECONDS);
        let cancel = cancel_of(ctx);
        let object = self.folder.join(&steps.object);
        let _ = std::fs::remove_file(&object);
        for (argv, runs, _) in &steps.steps {
            let ran = run_env(argv, runs, &self.folder, &steps.env, deadline, &cancel)?;
            if let Some(why) = ran.failed {
                let language = super::lookup::language_of(&f.source, false);
                let notes: String = super::lookup::error_notes(&self.rec.compiler.family, language, &ran.output).iter().map(|n| format!("\n({n})")).collect();
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{name}.{extension} doesn't compile: {why}: {}{notes}", excerpt(&ran.output))));
            }
        }
        let plain = std::fs::read(&object).map_err(|e| ToolError::io(object.display(), e))?;
        // The compile proper, again, followed; what comes before it (a preprocessor) stands.
        let Some((argv, _, made)) = steps.steps.iter().find(|(argv, _, _)| argv.first() == Some(&self.rec.compiler.program)) else {
            return Err(ToolError::internal("the compile has no step that runs the compiler"));
        };
        let output = self.folder.join(made);
        let before = std::fs::read(&output).ok();
        let module = self.module();
        let seen = trace(&Trace {
            argv,
            cwd: &self.folder,
            env: &steps.env,
            module: &module,
            base: self.base(),
            size: self.size(),
            wide: self.state.img.mode == Some(craft_anything_disasm::Mode::X64),
            places: w.places,
            watches: w.watches,
            max_hits: w.max_hits,
            timeout: Duration::from_secs(SECONDS),
            cancel: &|| cancel(),
        })?;
        if !seen.loaded {
            return Err(ToolError::new(
                ErrorCode::ProgramFailed,
                format!("The compile never loaded {module}, where this compiler's choices were to be followed."),
            ));
        }
        // An object says when it was made, so its code is compared; assembly is, whole.
        let after = std::fs::read(&output).ok();
        let same = match (&before, &after) {
            (Some(x), Some(y)) => x == y || code_of(x).is_some_and(|c| Some(c) == code_of(y)),
            _ => false,
        };
        if seen.exit != 0 || !same {
            return Err(ToolError::new(
                ErrorCode::ProgramFailed,
                format!("{CHANGED} what it made of {name}.{extension} (exit {}), so what was seen can't be trusted.", seen.exit),
            ));
        }
        Ok((seen, plain))
    }

    /// [`Inside::follow`], for places the analysis takes for code. A few are data it read as code (a
    /// table inside a function): a breakpoint there changes what the compiler does. When the
    /// compile comes out otherwise, the place that does it is found by halves and left out, from
    /// then on for this compiler.
    fn follow_code(&self, ctx: &Ctx<'_>, w: &Follow<'_>, data: &mut NotCode) -> Result<(Traced, Vec<u8>), ToolError> {
        loop {
            let places: Vec<u64> = w.places.iter().copied().filter(|p| !data.places.contains(p)).collect();
            let changes = |places: &[u64]| -> Result<bool, ToolError> {
                ctx.cancel.check()?;
                match self.follow(ctx, &Follow { places, ..*w }) {
                    Ok(_) => Ok(false),
                    Err(e) if e.message.starts_with(CHANGED) => Ok(true),
                    Err(e) => Err(e),
                }
            };
            let refused = match self.follow(ctx, &Follow { places: &places, ..*w }) {
                Err(e) if e.message.starts_with(CHANGED) && data.found < MOST_DATA => e,
                other => return other,
            };
            let Some(place) = the_one(&places, &changes)? else { return Err(refused) };
            data.add(place);
        }
    }

    /// The function of the compiler's at `address`.
    fn function_at(&self, address: u64) -> Option<&Code> {
        self.state.prog.function_containing(address)
    }

    /// What each function can be known by, for those that refer to a message: the source file the
    /// message is the path of, else the message.
    fn known_by(&self) -> BTreeMap<u64, String> {
        let prog = &self.state.prog;
        let mut files: BTreeMap<u64, String> = BTreeMap::new();
        let mut messages: BTreeMap<u64, String> = BTreeMap::new();
        for s in &prog.strings {
            let file = source_file_in(&s.text);
            if file.is_none() && !is_message(&s.text) {
                continue;
            }
            for f in prog.xrefs_to.get(&s.addr).into_iter().flatten().filter_map(|x| prog.function_containing(x.from)) {
                match file {
                    Some(name) => files.entry(f.entry).or_insert_with(|| name.to_string()),
                    None => messages.entry(f.entry).or_insert_with(|| format!("says {:?}", s.text.trim().chars().take(70).collect::<String>())),
                };
            }
        }
        messages.extend(files);
        messages
    }
}

/// A function in a list: its address, and what it is known by.
fn listed(known: &BTreeMap<u64, String>, entry: u64) -> String {
    known.get(&entry).map_or_else(|| format!("{entry:#x}"), |k| format!("{entry:#x} ({k})"))
}

/// Whether a string is something a program says: a few words, not a name or a table.
fn is_message(text: &str) -> bool {
    let words = text.split_whitespace().filter(|w| w.chars().filter(char::is_ascii_alphabetic).count() >= 2).count();
    words >= 3 && text.is_ascii()
}

/// The source file's name in a message that is one's path (`f:\…\P2\inline.c`).
fn source_file_in(text: &str) -> Option<&str> {
    let t = text.trim();
    let name = t.rsplit(['/', '\\']).next()?;
    let (stem, ext) = name.rsplit_once('.')?;
    let plain = !stem.is_empty() && stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    (t.len() > name.len() && plain && ["c", "cc", "cpp", "cxx", "h", "hpp", "y", "inl"].contains(&ext.to_ascii_lowercase().as_str())).then_some(name)
}

fn sources(given: &[String], side: &str) -> Result<(), ToolError> {
    if given.is_empty() || given.len() > VERSIONS || given.iter().any(|s| s.trim().is_empty() || s.len() > SOURCE_BYTES) {
        return Err(ToolError::invalid(format!("{side} takes 1 to {VERSIONS} sources, each a whole file's text of at most {SOURCE_BYTES} bytes")));
    }
    Ok(())
}

fn extension_of(given: Option<&String>) -> Result<String, ToolError> {
    let e = given.map_or("c", |e| e.trim().trim_start_matches('.')).to_ascii_lowercase();
    if e.is_empty() || e.len() > 8 || !e.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(ToolError::invalid(format!("{e:?} isn't a file extension")));
    }
    Ok(e)
}

/// One side's sources, as whole files: a list where one has no function in it is one file given in
/// pieces (its types, then its function), which Qwen4 did in comparison after comparison.
fn whole_files(texts: &[String]) -> Vec<String> {
    let bare = |t: &String| !super::small_model::items(t).iter().any(|i| i.kind == super::small_model::Kind::Definition);
    if texts.len() > 1 && texts.iter().any(bare) { vec![texts.join("\n")] } else { texts.to_vec() }
}

/// The places any of `runs` ran.
fn any_ran(runs: &[Traced]) -> BTreeSet<u64> {
    runs.iter().flat_map(|r| r.ran.iter().copied()).collect()
}

/// Where two sets of runs part: the places all of `a`'s ran and none of `b`'s, and the other way.
fn parted(a: &[Traced], b: &[Traced]) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let every = |runs: &[Traced]| -> BTreeSet<u64> {
        let mut sets = runs.iter().map(|r| r.ran.iter().copied().collect::<BTreeSet<u64>>());
        let first = sets.next().unwrap_or_default();
        sets.fold(first, |x, y| x.intersection(&y).copied().collect())
    };
    (every(a).difference(&any_ran(b)).copied().collect(), every(b).difference(&any_ran(a)).copied().collect())
}

/// The places in one function of the compiler's that only one side ran: `a`'s, `b`'s.
type Sides = (BTreeSet<u64>, BTreeSet<u64>);

fn native_compiler_compare(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: CompareParams = parse_params(params)?;
    (p.a, p.b) = (whole_files(&p.a), whole_files(&p.b));
    sources(&p.a, "a")?;
    sources(&p.b, "b")?;
    let extension = extension_of(p.extension.as_ref())?;
    let inside = open(ctx, &p.folder)?;
    // The functions that run are found first, then followed block by block: nothing is written
    // where no code ran.
    let mut data = NotCode::read(&inside);
    let mut ran: BTreeSet<u64> = BTreeSet::new();
    let entries = inside.entries();
    let texts = || [("a", &p.a), ("b", &p.b)].into_iter().flat_map(|(side, texts)| texts.iter().enumerate().map(move |(i, t)| (format!("{side}{}", i + 1), t)));
    for (name, text) in texts() {
        ctx.report(None, format!("Finding what the compile of {name} runs"));
        let follow = Follow { name: &name, extension: &extension, text, places: &entries, watches: &[], max_hits: 0 };
        ran.extend(inside.follow_code(ctx, &follow, &mut data)?.0.ran);
    }
    let places = inside.blocks_of(&ran);
    let mut run = |ctx: &Ctx<'_>, side: &str, texts: &[String]| -> Result<(Vec<Traced>, Vec<Vec<u8>>), ToolError> {
        let mut out = (Vec::new(), Vec::new());
        for (i, text) in texts.iter().enumerate() {
            ctx.cancel.check()?;
            let name = format!("{side}{}", i + 1);
            ctx.report(None, format!("Following the compile of {name}"));
            let follow = Follow { name: &name, extension: &extension, text, places: &places, watches: &[], max_hits: 0 };
            let (seen, object) = inside.follow_code(ctx, &follow, &mut data)?;
            out.0.push(seen);
            out.1.push(object);
        }
        Ok(out)
    };
    let (a, objects_a) = run(ctx, "a", &p.a)?;
    let (b, objects_b) = run(ctx, "b", &p.b)?;
    let made = match (objects_a.first(), objects_b.first()) {
        (Some(x), Some(y)) => instructions_apart(x, y),
        _ => Vec::new(),
    };
    let (only_a, only_b) = parted(&a, &b);
    let known = inside.known_by();
    let base = inside.base();
    // Where each place comes in the runs, the earliest of them.
    let mut order: BTreeMap<u64, usize> = BTreeMap::new();
    for r in a.iter().chain(&b) {
        for (i, place) in r.ran.iter().enumerate() {
            order.entry(*place).and_modify(|o| *o = (*o).min(i)).or_insert(i);
        }
    }
    let common: BTreeSet<u64> = any_ran(&a).intersection(&any_ran(&b)).copied().collect();
    // A function both ran, by more than one way through it, is where they part; one only one of
    // them ran is what came of it.
    let mut by_function: BTreeMap<u64, Sides> = BTreeMap::new();
    for place in &only_a {
        if let Some(f) = inside.function_at(place + base) {
            by_function.entry(f.entry).or_default().0.insert(*place);
        }
    }
    for place in &only_b {
        if let Some(f) = inside.function_at(place + base) {
            by_function.entry(f.entry).or_default().1.insert(*place);
        }
    }
    let first_of = |s: &Sides| s.0.iter().chain(&s.1).filter_map(|p| order.get(p)).min().copied().unwrap_or(usize::MAX);
    type Parting<'a> = (&'a u64, &'a Sides);
    let (mut partings, mut after): (Vec<Parting<'_>>, Vec<Parting<'_>>) = by_function.iter().partition(|(entry, _)| common.contains(&entry.wrapping_sub(base)));
    partings.sort_by_key(|(_, s)| first_of(s));
    after.sort_by_key(|(_, s)| first_of(s));
    let total = partings.len();
    let branches: Vec<Option<Parted>> = partings
        .iter()
        .take(PARTINGS)
        .map(|(entry, sides)| inside.state.prog.functions.get(*entry).and_then(|f| branch_between(&inside, f, &common, sides)))
        .collect();
    // What each version had at the first of them, read from a compile of each side's first.
    let size = inside.size();
    let mut tests: Vec<(usize, u64, Vec<Tested>)> = Vec::new();
    for (n, test) in branches.iter().enumerate().filter_map(|(n, b)| Some((n, b.as_ref()?.test.as_ref()?))) {
        let values = values_tested(test);
        if tests.len() < VALUED && !values.is_empty() && !tests.iter().any(|(_, at, _)| *at == test.addr - base) {
            tests.push((n, test.addr - base, values));
        }
    }
    let mut had: BTreeMap<usize, Value> = BTreeMap::new();
    if !tests.is_empty() {
        let watches = tests
            .iter()
            .map(|(_, at, values)| Ok(Watch { at: *at, show: values.iter().map(|v| expression(&v.read, base, size)).collect::<Result<_, _>>()? }))
            .collect::<Result<Vec<_>, String>>()
            .map_err(ToolError::internal)?;
        let read = |name: &str, text: &str| {
            ctx.report(None, format!("Reading what the compile of {name} decided by"));
            inside.follow(ctx, &Follow { name, extension: &extension, text, places: &[], watches: &watches, max_hits: MOST_READ })
        };
        let (x, y) = (read("a1", &p.a[0])?.0, read("b1", &p.b[0])?.0);
        for (n, at, values) in &tests {
            let of = |t: &'_ Traced| -> Vec<Hit> { t.hits.iter().filter(|h| h.at == *at).cloned().collect() };
            let (x, y) = (of(&x), of(&y));
            had.insert(*n, values_apart(values, &x.iter().collect::<Vec<_>>(), &y.iter().collect::<Vec<_>>()));
        }
    }
    // The first that goes by something of its own, not by what another function answered.
    let decided = branches.iter().position(|b| b.as_ref().is_some_and(|b| b.answer_of.is_none()));
    let list: Vec<Value> = partings
        .iter()
        .zip(&branches)
        .enumerate()
        .map(|(n, ((entry, sides), branch))| {
            json!({
                "function": format!("{entry:#x}"),
                "known_by": known.get(*entry),
                "branch": branch.as_ref().map(|b| &b.said),
                "values_tested": had.get(&n),
                "goes_by_the_answer_of": branch.as_ref().and_then(|b| b.answer_of).map(|f| listed(&known, f)),
                "blocks_only_a_ran": sides.0.len(),
                "blocks_only_b_ran": sides.1.len(),
            })
        })
        .collect();
    // Its pseudo-code, which without it the report still stands.
    let code = decided.and_then(|n| partings.get(n)).map(|(entry, _)| {
        ctx.report(None, "Decompiling the function that decided");
        match decompiled(ctx, &inside, **entry) {
            Ok(lines) => {
                let more =
                    if lines.len() > LINES { format!("\n(the first {LINES} lines of {}; {EXPLORE_TOOL} has the rest)", lines.len()) } else { String::new() };
                json!(format!("{}{more}", lines.iter().take(LINES).map(String::as_str).collect::<Vec<_>>().join("\n")))
            }
            Err(e) => json!(format!("It couldn't be decompiled: {}", e.message)),
        }
    });
    let only = |of: &dyn Fn(&Sides) -> bool| -> Vec<Value> {
        after.iter().filter(|(_, s)| of(s)).take(LISTED).map(|(entry, _)| json!(listed(&known, **entry))).collect()
    };
    let module = inside.module();
    let summary = match list.first() {
        None => {
            format!("The two ran the same {} blocks of {module}: the compiler told them apart by values only, not by the way it went.", common.len())
        }
        Some(first) => {
            let n = decided.unwrap_or(0);
            let place = list.get(n).unwrap_or(first);
            let values = |side: &str| -> Option<String> {
                let v = place["values_tested"][side].as_array().filter(|v| !v.is_empty())?;
                Some(v.iter().take(3).filter_map(Value::as_str).collect::<Vec<_>>().join("; "))
            };
            let had = match (values("only_a_had"), values("only_b_had")) {
                (None, None) => String::new(),
                (x, y) => {
                    let or = |v: Option<String>| v.unwrap_or_else(|| "nothing b didn't".into());
                    format!(" There a had {}, and b had {}.", or(x), y.unwrap_or_else(|| "nothing a didn't".into()))
                }
            };
            format!(
                "The two part in {total} functions of {module}. The first to go by something of its own is {}{}{}.{had} {} blocks ran in both.{}",
                place["function"].as_str().unwrap_or(""),
                place["known_by"].as_str().map(|f| format!(" ({f})")).unwrap_or_default(),
                branches.get(n).and_then(Option::as_ref).map(|b| format!(", at the branch {}", b.at)).unwrap_or_default(),
                common.len(),
                if made.is_empty() { " The instructions they came to are the same." } else { "" }
            )
        }
    };
    Ok(ToolOutput::Value(json!({
        "summary": summary,
        "compiler": {"program": inside.rec.compiler.program, "looked_in": inside.path.display().to_string(), "flags": inside.rec.flags},
        "instructions_differ": made,
        "parts_at": list,
        "parts_at_count": total,
        "deciding_function": code,
        "functions_only_a_ran": only(&|s| !s.0.is_empty()),
        "functions_only_b_ran": only(&|s| !s.1.is_empty()),
        "note": "A place counts once, however often it ran: a function that went both ways in both compiles (for another call or statement) isn't listed, so sources with little else in them show more.",
    })))
}

/// The branch two compiles part at.
struct Parted {
    /// The block it ends, its last instructions and where each side went.
    said: Value,
    at: String,
    /// The instruction that tests what it goes by.
    test: Option<Insn>,
    /// The function whose answer it goes by, when it only passes that on.
    answer_of: Option<u64>,
}

/// The branch in `f` where the two sides went different ways: one of a block both ran.
fn branch_between(inside: &Inside, f: &Code, common: &BTreeSet<u64>, sides: &Sides) -> Option<Parted> {
    let base = inside.base();
    let went = |s: &BTreeSet<u64>, block: &Block| block.succs.iter().find(|x| s.contains(&x.wrapping_sub(base))).copied();
    let ways = || f.blocks.iter().filter(|x| common.contains(&x.start.wrapping_sub(base)) && x.succs.len() > 1);
    // One each side left by a way the other never went says it plainest.
    let both = ways().find(|x| went(&sides.0, x).is_some() && went(&sides.1, x).is_some());
    let block = both.or_else(|| ways().find(|x| went(&sides.0, x).is_some() || went(&sides.1, x).is_some()))?;
    let insns: Vec<Insn> =
        inside.state.prog.instructions(&inside.state.img, f, true).into_iter().filter(|i| i.addr >= block.start && i.addr < block.end).collect();
    let last = insns.last()?;
    let shown: Vec<String> = insns.iter().skip(insns.len().saturating_sub(4)).map(|i| format!("{:#x}  {}", i.addr, i.text())).collect();
    let to = |s: &BTreeSet<u64>| went(s, block).map(|x| format!("{x:#x}"));
    let (test, answer_of) = tested(&insns);
    Some(Parted {
        said: json!({"at": format!("{:#x}", last.addr), "instructions": shown, "a_went_to": to(&sides.0), "b_went_to": to(&sides.1)}),
        at: format!("{:#x}", last.addr),
        test,
        answer_of,
    })
}

/// What the branch that ends `insns` goes by: the instruction before it that sets the flags, and
/// the function called just before when that only tests its answer.
fn tested(insns: &[Insn]) -> (Option<Insn>, Option<u64>) {
    let Some((last, before)) = insns.split_last() else { return (None, None) };
    if last.cond.is_none() {
        return (None, None);
    }
    let Some(at) = before.iter().rposition(|i| i.sets_flags) else { return (None, None) };
    let test = &before[at];
    let answer = matches!(test.ops.first(), Some(Op::Reg(r)) if matches!(r.as_str(), "al" | "ax" | "eax" | "rax"));
    let called = match at.checked_sub(1).map(|i| before[i].flow) {
        Some(Flow::Call { target }) if answer => Some(target),
        _ => None,
    };
    (Some(test.clone()), called)
}

/// A value an instruction tests: how it is written, how the tracer reads it, and the bits of that
/// which are it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tested {
    name: String,
    read: String,
    shift: u32,
    bits: u32,
}

/// The registers and memory an instruction tests; its numbers are in its text.
fn values_tested(i: &Insn) -> Vec<Tested> {
    let whole = |r: &str| REGISTERS.contains(&r).then(|| r.to_string());
    let mut out: Vec<Tested> = Vec::new();
    for op in &i.ops {
        let one = match op {
            Op::Reg(r) => part_of(r).map(|(read, shift, bits)| Tested { name: r.clone(), read, shift, bits }),
            Op::Mem(m) if m.seg.is_none() && m.index_shift.is_none() && matches!(m.size, 1 | 2 | 4 | 8) => {
                let place = match m.addr {
                    Some(a) => Some(format!("{a:#x}")),
                    None => (|| {
                        let mut parts: Vec<String> = Vec::new();
                        if let Some(b) = &m.base {
                            parts.push(whole(b)?);
                        }
                        if let Some(x) = &m.index {
                            parts.push(format!("{}*{}", whole(x)?, m.scale.max(1)));
                        }
                        let sum = parts.join("+");
                        (!sum.is_empty()).then(|| match m.disp {
                            0 => sum,
                            d if d < 0 => format!("{sum}-{:#x}", d.unsigned_abs()),
                            d => format!("{sum}+{d:#x}"),
                        })
                    })(),
                };
                place.map(|p| {
                    let read = format!("[{p}]:{}", m.size);
                    Tested { name: if m.size == 4 { format!("[{p}]") } else { read.clone() }, read, shift: 0, bits: u32::from(m.size) * 8 }
                })
            }
            _ => None,
        };
        // `test eax, eax` tests one value.
        out.extend(one.filter(|v| !out.contains(v)));
    }
    out
}

/// The register the tracer reads that `name` is (part of), and which bits of it.
fn part_of(name: &str) -> Option<(String, u32, u32)> {
    if REGISTERS.contains(&name) {
        return Some((name.to_string(), 0, if name.starts_with('e') { 32 } else { 64 }));
    }
    let low = |l: &str| ["a", "b", "c", "d"].contains(&l).then(|| format!("e{l}x"));
    match name.strip_suffix(['l', 'h', 'x']) {
        Some(l) if low(l).is_some() => low(l).map(|r| if name.ends_with('h') { (r, 8, 8) } else { (r, 0, if name.ends_with('x') { 16 } else { 8 }) }),
        _ => ["si", "di", "bp", "sp"].contains(&name).then(|| (format!("e{name}"), 0, 16)),
    }
}

/// The values two compiles had each time they came to a test, as `name = value`, for those only
/// one of them had; and how often each came to it.
fn values_apart(tested: &[Tested], a: &[&Hit], b: &[&Hit]) -> Value {
    let said_at = |h: &Hit| -> String {
        let one = |(v, got): (&Tested, &Option<u64>)| {
            let value = said_part(*got, v.shift, v.bits);
            format!("{} = {}", v.name, value.as_str().map_or_else(|| value.to_string(), str::to_string))
        };
        tested.iter().zip(&h.values).map(one).collect::<Vec<_>>().join(", ")
    };
    let all = |hits: &[&Hit]| -> Vec<String> { hits.iter().map(|h| said_at(h)).collect() };
    let (x, y) = (all(a), all(b));
    let only = |of: &[String], not: &[String]| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for v in of {
            if !not.contains(v) && !out.contains(v) && out.len() < VALUES {
                out.push(v.clone());
            }
        }
        out
    };
    json!({"only_a_had": only(&x, &y), "only_b_had": only(&y, &x), "a_came_here": x.len(), "b_came_here": y.len()})
}

/// The functions two objects have both of whose instructions differ, each from the first that does.
fn instructions_apart(a: &[u8], b: &[u8]) -> Vec<Value> {
    // An address differs with everything before it; the instructions are what is compared.
    let Ok(far) = regex::Regex::new(r"0x[0-9a-f]{3,}") else { return Vec::new() };
    let read = |bytes: &[u8]| -> Option<BTreeMap<String, Vec<String>>> {
        let img = Image::parse(bytes.to_vec().into()).ok()?;
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).ok()?;
        let text = |f: &Code| prog.instructions(&img, f, true).iter().map(|i| far.replace_all(&i.text(), "addr").into_owned()).collect();
        Some(prog.functions.values().map(|f| (f.name.clone(), text(f))).collect())
    };
    let (Some(x), Some(y)) = (read(a), read(b)) else { return Vec::new() };
    let mut out = Vec::new();
    for (name, ia) in &x {
        let Some(ib) = y.get(name).filter(|ib| *ib != ia) else { continue };
        let at = ia.iter().zip(ib).take_while(|(p, q)| p == q).count();
        let show = |v: &[String]| v.iter().skip(at.saturating_sub(1)).take(8).cloned().collect::<Vec<_>>();
        out.push(json!({"function": name, "from_instruction": at, "a_has": ia.len(), "b_has": ib.len(), "a": show(ia), "b": show(ib)}));
    }
    out.truncate(LISTED);
    out
}

fn address(s: &str) -> Result<u64, ToolError> {
    u64::from_str_radix(s.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).map_err(|_| ToolError::invalid(format!("{s:?} isn't an address (0x…)")))
}

fn native_compiler_explore(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ExploreParams = parse_params(params)?;
    let inside = open(ctx, &p.folder)?;
    match (&p.at, p.find.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
        (Some(_), Some(_)) => Err(ToolError::invalid("Give at or find, not both")),
        (Some(at), None) => explore_at(ctx, &inside, address(at)?, &p),
        (None, Some(word)) => Ok(ToolOutput::Value(explore_find(&inside, word))),
        (None, None) => Ok(ToolOutput::Value(explore_start(&inside))),
    }
}

/// What there is to start from: the source files the compiler's messages name.
fn explore_start(inside: &Inside) -> Value {
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (entry, by) in inside.known_by() {
        if !by.starts_with("says ") {
            files.entry(by).or_default().push(format!("{entry:#x}"));
        }
    }
    let files: BTreeMap<String, String> = files
        .into_iter()
        .map(|(file, of)| {
            let more = if of.len() > LISTED { format!(" and {} more", of.len() - LISTED) } else { String::new() };
            (file, format!("{}{more}", of.iter().take(LISTED).map(String::as_str).collect::<Vec<_>>().join(", ")))
        })
        .collect();
    json!({
        "summary": format!("{} of {}: {} functions.", inside.module(), inside.rec.compiler.program, inside.state.prog.functions.len()),
        "looked_in": inside.path.display().to_string(),
        "source_files": files,
        "next": "find gives the messages and files with a word in them; at a function's address, its pseudo-code. native_compiler_compare finds the functions that decide something for you.",
    })
}

/// The compiler's messages with `word` in them, and the functions that use them.
fn explore_find(inside: &Inside, word: &str) -> Value {
    let prog = &inside.state.prog;
    let known = inside.known_by();
    let word = word.to_lowercase();
    let with: Vec<_> = prog.strings.iter().filter(|s| s.text.to_lowercase().contains(&word)).collect();
    let found: Vec<Value> = with
        .iter()
        .take(FOUND)
        .map(|s| {
            let by: BTreeSet<u64> =
                prog.xrefs_to.get(&s.addr).into_iter().flatten().filter_map(|x| prog.function_containing(x.from)).map(|f| f.entry).collect();
            json!({
                "at": format!("{:#x}", s.addr),
                "text": s.text.trim().chars().take(200).collect::<String>(),
                "used_by": by.into_iter().take(LISTED).map(|e| listed(&known, e)).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({"summary": format!("{} of {}'s texts have it.", with.len(), inside.module()), "found": found, "shown": found.len()})
}

/// A function's pseudo-code, whole, line by line.
fn decompiled(ctx: &mut Ctx<'_>, inside: &Inside, entry: u64) -> Result<Vec<String>, ToolError> {
    let out = as_target(ctx, &inside.path, |ctx| crate::tools::native_function::pseudocode_for(ctx, &format!("{entry:#x}")))?.to_json();
    Ok(out["result"]["pseudo_code"].as_str().unwrap_or_default().trim().lines().map(str::to_string).collect())
}

fn explore_at(ctx: &mut Ctx<'_>, inside: &Inside, at: u64, p: &ExploreParams) -> Result<ToolOutput, ToolError> {
    let prog = &inside.state.prog;
    let img = &inside.state.img;
    let known = inside.known_by();
    // Whether the instruction at `at` stores to `to`: its first operand is that memory, and it isn't
    // one that only reads it.
    let stores = |at: u64, to: u64| {
        img.decode(at, true).is_some_and(|i| {
            matches!(i.ops.first(), Some(Op::Mem(m)) if m.addr == Some(to)) && !["cmp", "test", "push", "call", "jmp"].contains(&i.mnemonic.as_str())
        })
    };
    let users = |to: u64, wanted: &dyn Fn(u64) -> bool| -> Vec<String> {
        let refs = prog.xrefs_to.get(&to).into_iter().flatten().filter(|x| wanted(x.from));
        let of: BTreeSet<u64> = refs.filter_map(|x| prog.function_containing(x.from)).map(|g| g.entry).collect();
        of.into_iter().take(FOUND).map(|e| listed(&known, e)).collect()
    };
    let is_data = |a: u64| img.bin.sections.iter().any(|s| !s.exec && a >= s.addr && a - s.addr < s.size);
    let value = |a: u64| img.read(a, 4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map_or(0, i32::from_le_bytes);
    let Some(f) = inside.function_at(at) else {
        if is_data(at) {
            return Ok(ToolOutput::Value(json!({
                "data": format!("{at:#x}"),
                "text": prog.strings.iter().find(|s| s.addr == at).map(|s| s.text.as_str()),
                "values_in_the_file": (0..8).map(|n| value(at + n * 4)).collect::<Vec<_>>(),
                "written_by": users(at, &|x| stores(x, at)),
                "read_by": users(at, &|x| !stores(x, at)),
            })));
        }
        return Err(ToolError::invalid(format!("{at:#x} is in no function or data of {}. This looks inside the compiler, not the program you are matching: that program's addresses mean nothing here", inside.path.display()))
            .with_remediation("Pass an address this tool or native_compiler_compare gave, or find to look for one."));
    };
    let insns = prog.instructions(img, f, true);
    let text: Vec<String> = if p.assembly { insns.iter().map(|i| format!("{:#x}  {}", i.addr, i.text())).collect() } else { decompiled(ctx, inside, f.entry)? };
    let shown: Vec<&str> = text.iter().skip(p.offset).take(LINES).map(String::as_str).collect();
    let end = p.offset + shown.len();
    let calls: BTreeSet<u64> = insns.iter().filter_map(|i| if let Flow::Call { target } = i.flow { Some(target) } else { None }).collect();
    // The data it reads at fixed addresses: the limits and switches it decides by.
    let fixed: BTreeSet<u64> = insns.iter().flat_map(|i| i.refs.iter().copied()).filter(|a| is_data(*a)).collect();
    let data: Vec<String> = fixed
        .into_iter()
        .take(60)
        .map(|a| {
            let writers = users(a, &|x| stores(x, a));
            let set =
                if writers.is_empty() { String::new() } else { format!(", written by {}", writers.iter().take(6).cloned().collect::<Vec<_>>().join(", ")) };
            format!("{a:#x}: {} in the file{set}", value(a))
        })
        .collect();
    Ok(ToolOutput::Value(json!({
        "function": format!("{:#x}", f.entry),
        "known_by": known.get(&f.entry),
        "instructions": insns.len(),
        "text": shown.join("\n"),
        "lines": text.len(),
        "next_offset": (end < text.len()).then_some(end),
        "called_by": users(f.entry, &|_| true),
        "calls": calls.into_iter().take(FOUND).map(|e| listed(&known, e)).collect::<Vec<_>>(),
        "reads_fixed_addresses": data,
    })))
}

fn native_compiler_watch(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WatchParams = parse_params(params)?;
    sources(std::slice::from_ref(&p.source), "source")?;
    let extension = extension_of(p.extension.as_ref())?;
    let max = p.hits.unwrap_or(HITS);
    if p.points.is_empty() || p.points.len() > MOST_POINTS || p.points.iter().any(|x| x.show.len() > MOST_POINTS) || max == 0 || max > MOST_HITS {
        return Err(ToolError::invalid(format!("points takes 1 to {MOST_POINTS}, each showing at most {MOST_POINTS} values, and hits 1 to {MOST_HITS}")));
    }
    let inside = open(ctx, &p.folder)?;
    let (base, size) = (inside.base(), inside.size());
    let mut watches: Vec<Watch> = Vec::new();
    for point in &p.points {
        let at = address(&point.at)?;
        let starts = inside.function_at(at).is_some_and(|f| inside.state.prog.instructions(&inside.state.img, f, false).iter().any(|i| i.addr == at));
        if !starts {
            return Err(ToolError::invalid(format!(
                "No instruction of {} starts at {at:#x}. The points are places in the compiler, not in the program you are matching",
                inside.path.display()
            ))
            .with_remediation("Take the address from native_compiler_explore with assembly: true."));
        }
        if watches.iter().any(|w| w.at == at - base) {
            return Err(ToolError::invalid(format!("{at:#x} is given twice: put everything to show there in one point")));
        }
        // Part of a register (`al`) is read as the whole of it.
        let whole = |e: &str| part_of(&e.trim().to_ascii_lowercase()).map_or_else(|| e.to_string(), |(r, _, _)| r);
        let show = point.show.iter().map(|e| expression(&whole(e), base, size)).collect::<Result<Vec<_>, _>>().map_err(ToolError::invalid)?;
        watches.push(Watch { at: at - base, show });
    }
    ctx.report(None, "Following the compile");
    let follow = Follow { name: "watched", extension: &extension, text: &p.source, places: &[], watches: &watches, max_hits: max };
    let (seen, _) = inside.follow(ctx, &follow)?;
    let hits: Vec<Value> = seen
        .hits
        .iter()
        .map(|h| {
            let shown = p.points.iter().zip(&watches).find(|(_, w)| w.at == h.at).map(|(x, _)| x.show.as_slice()).unwrap_or_default();
            let values: serde_json::Map<String, Value> = shown
                .iter()
                .zip(&h.values)
                .map(|(e, v)| {
                    let (shift, bits) = part_of(&e.trim().to_ascii_lowercase()).map_or((0, 64), |(_, shift, bits)| (shift, bits));
                    (e.clone(), said_part(*v, shift, bits))
                })
                .collect();
            json!({"at": format!("{:#x}", h.at + base), "values": values})
        })
        .collect();
    Ok(ToolOutput::Value(json!({
        "summary": match seen.hits_total {
            0 => "The compile never reached these places.".to_string(),
            n if n > hits.len() => format!("Reached {n} times; the first {} are given.", hits.len()),
            n => format!("Reached {n} times."),
        },
        "hits": hits,
        "reached": seen.hits_total,
    })))
}

/// A value as a number, signed as a compiler's own counts are, with its hex when it is more than
/// a few digits.
/// [`said`] of the `bits` of a value from `shift` on.
fn said_part(v: Option<u64>, shift: u32, bits: u32) -> Value {
    match v {
        Some(x) if bits < 32 => json!((x >> shift) & ((1 << bits) - 1)),
        other => said(other),
    }
}

fn said(v: Option<u64>) -> Value {
    let Some(v) = v else { return json!("unreadable") };
    let n = u32::try_from(v).map_or(v as i64, |x| i64::from(x as i32));
    if n.unsigned_abs() < 0x1000 { json!(n) } else { json!(format!("{n} ({v:#x})")) }
}

const REGISTERS: &[&str] = &[
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// `text` (`[[esp+4]+0x78]:2 - 1`) as the steps the tracer works out. A number in the module's
/// range is one of its addresses, which moves with it.
fn expression(text: &str, base: u64, size: u64) -> Result<Vec<Term>, String> {
    let mut r = Reader { rest: text, out: Vec::new(), base, size, depth: 0 };
    let read = r.sum().and_then(|()| if r.next().is_some() { Err(format!("{:?} is left over", r.rest)) } else { Ok(()) });
    read.map_err(|e| format!("{text:?} can't be read: {e}"))?;
    Ok(r.out)
}

/// Reads an [`expression`].
struct Reader<'a> {
    rest: &'a str,
    out: Vec<Term>,
    base: u64,
    size: u64,
    depth: u32,
}

impl Reader<'_> {
    fn next(&mut self) -> Option<char> {
        self.rest = self.rest.trim_start();
        self.rest.chars().next()
    }

    fn take(&mut self, c: char) -> bool {
        self.next();
        match self.rest.strip_prefix(c) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn sum(&mut self) -> Result<(), String> {
        self.product()?;
        loop {
            let op = if self.take('+') {
                Term::Add
            } else if self.take('-') {
                Term::Sub
            } else {
                return Ok(());
            };
            self.product()?;
            self.out.push(op);
        }
    }

    fn product(&mut self) -> Result<(), String> {
        self.one()?;
        while self.take('*') {
            self.one()?;
            self.out.push(Term::Mul);
        }
        Ok(())
    }

    fn one(&mut self) -> Result<(), String> {
        if self.take('[') {
            self.depth += 1;
            if self.depth > 8 {
                return Err("it is nested too deep".into());
            }
            self.sum()?;
            if !self.take(']') {
                return Err("a [ isn't closed".into());
            }
            self.depth -= 1;
            let mut width = 4;
            if self.take(':') {
                width = [1u8, 2, 4, 8].into_iter().find(|w| self.take(char::from(b'0' + w))).ok_or("after a : comes 1, 2, 4 or 8")?;
            }
            self.out.push(Term::Load(width));
            return Ok(());
        }
        let len = self.rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at(len);
        self.rest = rest;
        let word = word.to_ascii_lowercase();
        let number = match word.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => word.parse().ok(),
        };
        self.out.push(match number {
            Some(n) if n >= self.base && n - self.base < self.size => Term::Address(n),
            Some(n) => Term::Number(n),
            None if REGISTERS.contains(&word.as_str()) => Term::Register(word),
            None => return Err(format!("{word:?} isn't a register or a number")),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file given in pieces is put together; whole files stay apart.
    #[test]
    fn a_source_given_in_pieces_is_one_file() {
        let list = |t: &[&str]| whole_files(&t.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(list(&["struct V { int x; };", "void f(V *v) { v->x = 1; }"]), ["struct V { int x; };\nvoid f(V *v) { v->x = 1; }"]);
        assert_eq!(list(&["void f() { }", "void f() { return; }"]).len(), 2);
    }

    /// A value to show is read as written: memory within memory, its width, and an address of the
    /// module's told from a number.
    #[test]
    fn what_to_show_is_read_as_written() {
        use Term::{Add, Address, Load, Mul, Number, Sub};
        let e = |s: &str| expression(s, 0x1070_0000, 0x10_0000);
        let r = |s: &str| Term::Register(s.into());
        assert_eq!(e("eax"), Ok(vec![r("eax")]));
        assert_eq!(e("[[esp+4]+0x78]:2 - 1"), Ok(vec![r("esp"), Number(4), Add, Load(4), Number(0x78), Add, Load(2), Number(1), Sub]));
        assert_eq!(e("[0x1070f5a8]"), Ok(vec![Address(0x1070_f5a8), Load(4)]));
        assert_eq!(e("eax + ecx*4"), Ok(vec![r("eax"), r("ecx"), Number(4), Mul, Add]));
        for bad in ["", "[eax", "eax]", "[eax]:3", "foo", "eax 4", "[[[[[[[[[eax]]]]]]]]]", "é"] {
            assert!(e(bad).is_err(), "{bad}");
        }
    }

    /// Two compiles part at the places every run of one side ran and none of the other: a place
    /// one version alone ran says nothing of what its side has in common.
    #[test]
    fn compiles_part_where_only_one_side_went() {
        let t = |ran: &[u64]| Traced { ran: ran.to_vec(), ..Traced::default() };
        let (a, b) = parted(&[t(&[1, 2, 3, 9]), t(&[1, 2, 3])], &[t(&[1, 4, 5]), t(&[1, 4, 6])]);
        assert_eq!((a.into_iter().collect::<Vec<_>>(), b.into_iter().collect::<Vec<_>>()), (vec![2, 3], vec![4]));
    }

    /// The place that changes what comes out is found among the rest, whichever it is; when only
    /// several together do, none is blamed.
    #[test]
    fn the_place_that_changes_the_compile_is_found() {
        let places: Vec<u64> = (0..1000).collect();
        for bad in [0, 499, 500, 999] {
            assert_eq!(the_one(&places, &|p| Ok(p.contains(&bad))).unwrap(), Some(bad));
        }
        assert_eq!(the_one(&places, &|p| Ok(p.contains(&1) && p.contains(&900))).unwrap(), None);
        assert!(the_one(&places, &|_| Err(ToolError::cancelled())).is_err());
    }

    /// A function's source file is one its own messages give the path of; a file name in running
    /// text isn't one.
    #[test]
    fn functions_go_by_the_compilers_own_source_files() {
        assert_eq!(source_file_in(r"f:\vs70builds\9466\vc\Compiler\Utc\src\P2\inline.c"), Some("inline.c"));
        assert_eq!(source_file_in("INF: main.c won't be inlined"), None);
        assert_eq!(source_file_in("../a/b.txt"), None);
        assert!(is_message("INF: %s won't be inlined (too big)") && !is_message("__security_cookie") && !is_message("%s %d %x"));
    }

    /// A test's values are read whole and told as the part it tests, and what both compiles had is
    /// left out: what is left is what they were told apart by.
    #[test]
    fn a_tests_values_are_the_ones_the_compiles_dont_share() {
        let v = |name: &str, read: &str, shift, bits| Tested { name: name.into(), read: read.into(), shift, bits };
        assert_eq!(part_of("ch"), Some(("ecx".into(), 8, 8)));
        assert_eq!(part_of("si"), Some(("esi".into(), 0, 16)));
        assert_eq!(part_of("xmm0"), None);
        assert_eq!((said_part(Some(0x1ff), 0, 8), said_part(Some(0xffff_ffff), 0, 32)), (json!(255), json!(-1)));
        let tested = [v("ch", "ecx", 8, 8), v("[0x10]", "[0x10]:4", 0, 32)];
        let hit = |x, y| Hit { at: 0, values: vec![Some(x), Some(y)] };
        let (a, b) = ([hit(0x1234, 74), hit(0x2034, 74)], [hit(0x12ff, 74), hit(0x2134, 74)]);
        let got = values_apart(&tested, &a.iter().collect::<Vec<_>>(), &b.iter().collect::<Vec<_>>());
        assert_eq!((&got["only_a_had"], &got["only_b_had"]), (&json!(["ch = 32, [0x10] = 74"]), &json!(["ch = 33, [0x10] = 74"])));
    }

    /// The part of a compiler looked in is the one its family makes its choices in, when it is
    /// there, else the program.
    #[test]
    fn a_compilers_choices_are_looked_for_where_they_are_made() {
        let d = tempfile::tempdir().unwrap();
        let cl = d.path().join("cl.exe");
        assert_eq!(deciding_part("msvc", &cl), cl);
        std::fs::write(d.path().join("C2.DLL"), "").unwrap();
        assert_eq!(deciding_part("msvc", &cl), d.path().join("C2.DLL"));
        assert_eq!(deciding_part("codewarrior", &d.path().join("mwcceppc.exe")), d.path().join("mwcceppc.exe"));
    }

    /// A compiler that runs somewhere it can't be followed is refused with why, before anything
    /// is compiled.
    #[test]
    fn a_compiler_that_doesnt_run_on_windows_is_refused_with_why() {
        let d = tempfile::tempdir().unwrap();
        let record = json!({"version": 1, "compiler": {"family": "gcc", "program": "/usr/bin/gcc", "runs_in": "wsl:Ubuntu"}, "flags": [], "flags_from": "", "functions": []});
        std::fs::write(d.path().join("hybrid.json"), record.to_string()).unwrap();
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        let opts = crate::CallOptions::new(crate::Caller::Cli).with_consent(crate::Consent::Granted);
        let params = json!({"folder": d.path().display().to_string(), "a": ["int a;"], "b": ["int b;"]});
        let e = crate::Engine::new(s).call(COMPARE_TOOL, params, opts).unwrap_err();
        assert!(e.message.contains("wsl:Ubuntu") && !d.path().join(DIR).exists(), "{e:?}");
    }
}

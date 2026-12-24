//! A function's C scored from its own object: only its file is compiled, in a copy of the few files
//! that takes, and the object's instructions are compared with the original's in the moved build.
//! A hybrid build compiles every C function, links the program and reads it back, about a minute
//! on FDNY; this is a compile. It is a guide for the permuter's search: what a function comes to
//! counts only from the hybrid build, which also shows what it does to the others.

use super::hybrid::{Function, Steps, compile_steps, defined_in, load_manifest, load_record, make_external, object_name, static_ones};
use super::small_model::{
    Next, as_compiled, call_by_name, declare_missing, declare_variable, leave_to_headers, names_of, only_at_the_start, parse_answer, put_first, splice_text,
};
use super::{Layout, Runs, run_env};
use crate::tools::native_common::disasm_err;
use craft_anything_analysis::insn_match::{self, Callees, Which};
use craft_anything_disasm::{Image, Limits, NoControl, Program};
use craft_anything_evidence::ToolError;
use craft_anything_formats::{Symbol, SymbolKind};
use craft_anything_platform::process::Cancel;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Where the copies are, in the split's folder.
const DIR: &str = "build-quick";
/// Time for one compile.
const STEP: Duration = Duration::from_secs(60);

/// How near one version came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Near {
    /// Instructions that match, and out of how many, counted as the hybrid build's score is.
    pub matched: u64,
    pub out_of: u64,
    /// Instructions that match with registers left out: which of two equal scores is nearer.
    pub alike: u64,
    /// The instructions themselves: two versions with the same are the same to the compiler.
    pub code: u64,
}

/// One worker's copy of the files a compile reads.
struct Bench {
    source: PathBuf,
    header: PathBuf,
    steps: Vec<(Vec<String>, Runs, String)>,
    object: PathBuf,
    env: BTreeMap<String, String>,
}

/// The quick scorer for one function.
pub struct Quick {
    folder: PathBuf,
    dir: PathBuf,
    copies: Vec<Bench>,
    names: Vec<String>,
    asm_file: String,
    /// The split's own source and matched.h, which each version is put into.
    source: String,
    header: String,
    /// The original's instructions, as compared with an object's, and with registers left out.
    original: Vec<String>,
    shapes: Vec<String>,
    /// A cdecl name in this compiler's objects starts with `_`.
    underscored: bool,
    /// The types of the first version that the system's headers define, left to them in every one.
    theirs: OnceLock<BTreeSet<String>>,
    /// Its compiler takes declarations only at the start of a block.
    declarations_first: bool,
    /// It is compiled without the split's other functions' bodies.
    alone: bool,
    /// It is compiled static, and the others that are.
    is_static: bool,
    statics: Vec<String>,
    cancel: Cancel,
}

fn within<'a>(prog: &'a Program, img: &Image, name: &str) -> Option<&'a craft_anything_disasm::Function> {
    let at = img.bin.symbols.iter().find(|s| s.defined && s.name == name).map(|s| s.addr);
    at.and_then(|a| prog.functions.get(&a)).or_else(|| insn_match::resolve(prog, name))
}

impl Quick {
    /// Set up for `next` in the split at `folder`, whose files are as a version is to be put into
    /// them, with a copy for each of `workers`.
    pub fn open(folder: &Path, next: &Next, workers: usize, cancel: Cancel) -> Result<Quick, ToolError> {
        let rec = load_record(folder)?.ok_or_else(|| ToolError::invalid("There's no hybrid build yet."))?;
        let manifest = load_manifest(folder)?;
        let source = next.source.clone().ok_or_else(|| ToolError::invalid("No file of the split has the function."))?;
        let within_split =
            source.strip_prefix(folder).map(Path::to_path_buf).map_err(|_| ToolError::invalid("The function's file isn't in the split's folder."))?;
        let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| ToolError::io(p.display(), e));
        let mut statics = static_ones(folder, &rec);
        let own_asm = std::fs::read_to_string(folder.join(&next.asm_file)).unwrap_or_default();
        // One without C yet isn't among those.
        let is_static = rec.compiler.family == "msvc" && !super::inlined::chosen_registers(&own_asm).is_empty();
        statics.remove(&next.entry);
        // The original's side: the function as assembled in the moved build.
        let moved = folder.join(Layout::Moved.dir()).join("out.elf");
        let bytes = std::fs::read(&moved).map_err(|e| ToolError::io(moved.display(), e))?;
        let mut img = Image::parse(bytes.into()).map_err(disasm_err)?;
        let label = format!("L_{:x}", next.entry);
        let at = img
            .bin
            .symbols
            .iter()
            .find(|s| s.name == label)
            .map(|s| s.addr & if manifest.processor.to_ascii_lowercase().contains("arm") { !1 } else { !0 })
            .ok_or_else(|| ToolError::invalid(format!("The moved build has no {label}.")))?;
        if !img.bin.symbols.iter().any(|s| s.kind == SymbolKind::Function && s.addr == at) {
            img.bin.symbols.push(Symbol {
                name: format!("sub_{at:x}"),
                demangled: None,
                addr: at,
                size: 0,
                kind: SymbolKind::Function,
                global: false,
                weak: false,
                defined: true,
                dynamic: false,
            });
        }
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).map_err(disasm_err)?;
        let f = prog.functions.get(&at).ok_or_else(|| ToolError::invalid(format!("Nothing was read at {label} in the moved build.")))?;
        let original = insn_match::tokens(&img, &prog, f, &Callees { mixed: true, ..Callees::default() }, Which::Original);
        // The copies: the split's include folder and the function's file, laid out as in the split.
        let dir = folder.join(DIR);
        let _ = std::fs::remove_dir_all(&dir);
        let mut quick = Quick {
            folder: folder.to_path_buf(),
            dir: dir.clone(),
            copies: Vec::new(),
            names: names_of(folder, next),
            asm_file: next.asm_file.clone(),
            source: read(&source)?,
            header: std::fs::read_to_string(folder.join(super::small_model::HEADER)).unwrap_or_default(),
            shapes: original.iter().map(|t| insn_match::without_registers(t)).collect(),
            original,
            underscored: rec.compiler.family == "msvc" && manifest.processor.eq_ignore_ascii_case("x86"),
            theirs: OnceLock::new(),
            declarations_first: only_at_the_start(folder, next),
            alone: rec.functions.iter().any(|f| f.entry == next.entry && f.alone),
            is_static,
            statics: statics.into_values().collect(),
            cancel,
        };
        for n in 0..workers.max(1) {
            let own = dir.join(n.to_string());
            let copy_source = own.join(&within_split);
            let include = own.join("include");
            for d in [copy_source.parent().unwrap_or(&own), include.as_path()] {
                std::fs::create_dir_all(d).map_err(|e| ToolError::io(d.display(), e))?;
            }
            for e in std::fs::read_dir(folder.join("include")).into_iter().flatten().flatten().filter(|e| e.path().is_file()) {
                std::fs::copy(e.path(), include.join(e.file_name())).map_err(|x| ToolError::io(e.path().display(), x))?;
            }
            let f = Function {
                entry: next.entry,
                name: next.name.clone(),
                source: copy_source.display().to_string(),
                symbol: next.name.clone(),
                from: "c".into(),
                alone: false,
                end: None,
                copies: BTreeMap::new(),
            };
            let Steps { steps, object, env } = compile_steps(folder, &rec, &f, &format!("{DIR}/{n}/out"), &[])?;
            quick.copies.push(Bench { source: copy_source, header: own.join(super::small_model::HEADER), steps, object: folder.join(object), env });
        }
        Ok(quick)
    }

    /// The copies there are to compile in at once.
    pub fn workers(&self) -> usize {
        self.copies.len()
    }

    /// How near `code` comes, compiled in `worker`'s copy; None when it doesn't compile or the
    /// function isn't in what it compiled to. One version at a time in each copy.
    pub fn score(&self, code: &str, worker: usize) -> Option<Near> {
        self.score_as(code, worker, self.alone)
    }

    /// Whether `code` comes nearer compiled the other way than it is, without the bodies of the
    /// split's other functions or with them: then which way that is.
    pub fn other_way(&self, code: &str) -> Option<bool> {
        let rank = |n: Near| (n.matched * u64::from(u32::MAX) / n.out_of.max(1), n.alike);
        let (now, other) = (self.score_as(code, 0, self.alone).map(rank), self.score_as(code, 0, !self.alone).map(rank));
        (other > now).then_some(!self.alone)
    }

    /// [`Quick::score`], `alone` or not.
    fn score_as(&self, code: &str, worker: usize, alone: bool) -> Option<Near> {
        let c = self.copies.get(worker)?;
        let wanted: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let mut answer = parse_answer(code, &wanted).ok()?;
        let theirs = self.theirs.get_or_init(|| leave_to_headers(&self.folder, &mut answer.clone()));
        answer.declarations.retain(|(k, _)| !theirs.contains(k));
        call_by_name(&self.folder, &mut answer);
        declare_missing(&self.folder, &mut answer);
        declare_variable(&self.folder, &self.asm_file, &mut answer);
        if self.declarations_first {
            put_first(&mut answer);
        }
        let mut names = self.names.clone();
        names.push(answer.symbol.clone());
        let (source, header, _) = splice_text(&self.source, &self.header, &names, &self.asm_file, &answer)?;
        // As the build compiles it.
        let own: Vec<&str> = names.iter().map(String::as_str).collect();
        let others: Vec<&str> = self.statics.iter().map(String::as_str).collect();
        std::fs::write(&c.source, as_compiled(&source, &own, alone, self.is_static, &others).unwrap_or(source)).ok()?;
        std::fs::write(&c.header, header).ok()?;
        for (argv, runs, made) in &c.steps {
            let _ = std::fs::remove_file(self.folder.join(made));
            let ran = run_env(argv, runs, &self.folder, &c.env, Instant::now() + STEP, &self.cancel).ok()?;
            if ran.failed.is_some() {
                return None;
            }
        }
        let mut bytes = std::fs::read(&c.object).ok()?;
        if self.is_static || !others.is_empty() {
            make_external(&mut bytes, &own.iter().chain(&others).copied().collect::<Vec<_>>());
        }
        let defined = defined_in(&bytes);
        let expected = if self.underscored { format!("_{}", answer.symbol) } else { answer.symbol.clone() };
        let symbol = object_name(&expected, &answer.symbol, &defined);
        let img = Image::parse(bytes.into()).ok()?;
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).ok()?;
        let f = within(&prog, &img, &symbol)?;
        let tokens = insn_match::tokens(&img, &prog, f, &Callees { mixed: true, ..Callees::default() }, Which::Rebuild);
        let mut h = std::hash::DefaultHasher::new();
        tokens.hash(&mut h);
        let tokens = insn_match::jumps_as_in(&self.original, &tokens);
        let shapes: Vec<String> = tokens.iter().map(|t| insn_match::without_registers(t)).collect();
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        Some(Near {
            matched: count(insn_match::common_length(&self.original, &tokens).0),
            out_of: count(self.original.len().max(tokens.len())),
            alike: count(insn_match::common_length(&self.shapes, &shapes).0),
            code: h.finish(),
        })
    }
}

impl Drop for Quick {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::reasm_tools::small_model as sm;

    /// The quick score of every function from C in a real split is the hybrid build's, or close.
    #[test]
    #[ignore = "live: needs a split with a hybrid build and its compiler; set CRAFT_ANYTHING_QUICK_SPLIT to its folder"]
    fn live_quick_scores_are_the_builds() {
        let folder = PathBuf::from(std::env::var("CRAFT_ANYTHING_QUICK_SPLIT").unwrap());
        let scores: serde_json::Value = serde_json::from_slice(&std::fs::read(folder.join("scores.json")).unwrap()).unwrap();
        let rec = load_record(&folder).unwrap().unwrap();
        for f in rec.functions.iter().filter(|f| f.from == "c") {
            // One that matches already has nothing next.
            let Some(next) = sm::next_function(&folder, &|e| e != f.entry).unwrap() else { continue };
            let code = sm::brief(&folder, &next).unwrap().current.unwrap();
            let t = Instant::now();
            let quick = Quick::open(&folder, &next, 1, std::sync::Arc::new(|| false)).unwrap_or_else(|e| panic!("{}", e.message));
            let opened = t.elapsed();
            let t = Instant::now();
            let near = quick.score(&code, 0);
            let key = format!("{:#x}", f.entry);
            println!("{key} built {}/{} quick {:?} opened {opened:?} scored {:?}", scores[&key]["matched"], scores[&key]["out_of"], near, t.elapsed());
        }
    }
}

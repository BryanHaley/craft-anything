//! `native_match_files`: the split's source files compiled whole, as the program's own build does,
//! and each function in them compared with itself compiled alone, which is how a hybrid build
//! ([`super::hybrid`]) scores it.
//!
//! Functions moved into one file are not always the code they were apart: a compiler that has seen
//! a callee's body goes by which registers it uses, puts a small one inline, or orders what it
//! shares otherwise. (54 of BioShock's 2,597 functions changed when they were grouped into 70 files,
//! and no score showed it.) What this finds goes in another file, or its file's flags are at fault.

use super::hybrid::{Function, Steps, compile_steps, defined_in, load_manifest, load_record, make_external, object_name};
use super::{Layout, run_env};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::insn_match::{self, Callees, Which};
use craft_anything_disasm::{Image, Limits, NoControl, Program};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const FILES_TOOL: &str = "native_match_files";
/// Where the files' objects are built, in the split's folder.
const DIR: &str = "build-files";
/// Time for one file: it has many functions.
const STEP: Duration = Duration::from_secs(600);

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: FILES_TOOL,
        title: "Compile the source files whole",
        summary: "In instruction matching, compile each of a split's source files whole, as the program's own build does, and compare every function in it with the same function compiled alone, which is what native_reasm_hybrid scores. Says which functions are other code in their file (the compiler goes by what else is there: a callee's body it can see, one it puts inline) and which files don't compile whole, with the first error. Run it after grouping functions into files; move a function it names to another file, or keep a small callee out of its callers' file.",
        beginner: "Checks that the tidied files still give the same program when built normally.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<FilesParams>,
        run: native_match_files,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilesParams {
    /// Absolute path of a split's folder with a hybrid build.
    pub folder: String,
}

/// What a file came to.
#[derive(Debug, Default)]
struct File {
    compared: usize,
    changed: Vec<u64>,
    failed: Option<String>,
}

/// An object's functions as compared: `names` as the C has them, each with its instructions.
fn functions(mut bytes: Vec<u8>, names: &[&str], underscored: bool) -> BTreeMap<String, Vec<String>> {
    make_external(&mut bytes, names);
    let defined = defined_in(&bytes);
    let mut out = BTreeMap::new();
    let Ok(img) = Image::parse(bytes.into()) else { return out };
    let Ok(prog) = Program::analyze(&img, &Limits::default(), &NoControl) else { return out };
    // Both are objects of the same compiler, so what a call or a constant is of has one name in both.
    let pairs = Callees::default();
    for n in names {
        let symbol = object_name(&if underscored { format!("_{n}") } else { (*n).to_string() }, n, &defined);
        if let Some(f) = super::quick::within(&prog, &img, &symbol) {
            out.insert((*n).to_string(), insn_match::tokens(&img, &prog, f, &pairs, Which::Rebuild));
        }
    }
    out
}

/// Whether two compilations of a function are the same code. A name only one of them has (a string's
/// label is numbered through the file) says nothing.
fn same(a: &[String], b: &[String]) -> bool {
    let masked = |t: &str| {
        t.split_once("sym:").map_or_else(
            || t.to_string(),
            |(head, tail)| {
                let end = tail.find(|c: char| ",]+-) ".contains(c)).unwrap_or(tail.len());
                // A function or a global keeps its name; what a compiler numbers doesn't.
                let name = &tail[..end];
                let own = name.starts_with(['$', '.', '@', 'L']) || name.starts_with("??_C") || name.contains("$SG");
                if own { format!("{head}far{}", &tail[end..]) } else { t.to_string() }
            },
        )
    };
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y || masked(x) == masked(y))
}

fn one(folder: &Path, source: &Path, has: &[&Function], k: usize, ctx: &Shared<'_>) -> Result<File, ToolError> {
    let mut out = File::default();
    let f = Function { source: source.display().to_string(), alone: false, ..has[0].clone() };
    let Steps { steps, object, env } = compile_steps(folder, ctx.rec, &f, &format!("{DIR}/{k}"), &[])?;
    for (argv, runs, made) in steps {
        let _ = std::fs::remove_file(folder.join(&made));
        let ran = run_env(&argv, &runs, folder, &env, Instant::now() + STEP, ctx.cancel)?;
        if ran.failed.is_some() || !folder.join(&made).is_file() {
            let said = super::errors_first(&ran.output);
            out.failed = Some(super::excerpt(&said).lines().take(3).collect::<Vec<_>>().join("\n"));
            return Ok(out);
        }
    }
    let read = |p: PathBuf| std::fs::read(&p).map_err(|e| ToolError::io(p.display(), e));
    let names: Vec<&str> = has.iter().map(|f| f.symbol.as_str()).collect();
    let whole = functions(read(folder.join(object))?, &names, ctx.underscored);
    for f in has {
        let alone = Layout::Hybrid.dir().to_string() + &format!("/c_{:x}.kept.o", f.entry);
        let Ok(bytes) = std::fs::read(folder.join(alone)) else { continue };
        let alone = functions(bytes, &[f.symbol.as_str()], ctx.underscored);
        let (Some(a), Some(b)) = (alone.get(&f.symbol), whole.get(&f.symbol)) else { continue };
        out.compared += 1;
        if !same(a, b) {
            out.changed.push(f.entry);
        }
    }
    Ok(out)
}

struct Shared<'a> {
    rec: &'a super::hybrid::Record,
    underscored: bool,
    cancel: &'a craft_anything_platform::process::Cancel,
}

fn native_match_files(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FilesParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let rec = load_record(&folder)?.ok_or_else(|| ToolError::invalid("There's no hybrid build yet (native_reasm_hybrid)."))?;
    let manifest = load_manifest(&folder)?;
    let mut files: BTreeMap<PathBuf, Vec<&Function>> = BTreeMap::new();
    for f in rec.functions.iter().filter(|f| f.from == "c") {
        files.entry(super::tidy::source_of(&folder, f)).or_default().push(f);
    }
    // One function to a file is compiled alone as it is.
    files.retain(|_, f| f.len() > 1);
    let dir = folder.join(DIR);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let cancel = super::cancel_of(ctx);
    let shared = Shared { rec: &rec, underscored: rec.compiler.family == "msvc" && manifest.processor.eq_ignore_ascii_case("x86"), cancel: &cancel };
    let list: Vec<(&PathBuf, &Vec<&Function>)> = files.iter().collect();
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(4, usize::from).min(list.len());
    let work = || {
        let mut done = Vec::new();
        while let Some((k, (source, has))) = {
            let k = next.fetch_add(1, Ordering::Relaxed);
            list.get(k).map(|l| (k, l))
        } {
            done.push((k, one(&folder, source, has, k, &shared)));
        }
        done
    };
    let mut all: Vec<(usize, Result<File, ToolError>)> = std::thread::scope(|s| {
        let running: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        running.into_iter().flat_map(|h| h.join().unwrap_or_else(|_| vec![(0, Err(ToolError::invalid("comparing a file stopped unexpectedly")))])).collect()
    });
    ctx.cancel.check()?;
    all.sort_by_key(|r| r.0);
    let (mut compared, mut changed, mut failed) = (0, Vec::new(), Vec::new());
    for (k, r) in all {
        let r = r?;
        let name = list[k].0.strip_prefix(&folder).unwrap_or(list[k].0).display().to_string().replace('\\', "/");
        compared += r.compared;
        changed.extend(r.changed.iter().map(|e| json!({"entry": format!("{e:#x}"), "file": name})));
        if let Some(why) = r.failed {
            failed.push(json!({"file": name, "why": why, "functions": list[k].1.len()}));
        }
    }
    Ok(ToolOutput::Value(json!({
        "summary": format!(
            "{} files compiled whole; of {compared} functions in them, {} are other code there than compiled alone{}.",
            list.len() - failed.len(),
            changed.len(),
            if failed.is_empty() { String::new() } else { format!("; {} files don't compile whole", failed.len()) }
        ),
        "files": list.len(),
        "functions": compared,
        "changed": changed,
        "failed": failed,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strings_number_in_its_file_is_no_difference_and_another_callee_is() {
        let t = |s: &[&str]| s.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert!(same(&t(&["push sym:$SG12", "call sym:_puts"]), &t(&["push sym:$SG907", "call sym:_puts"])));
        assert!(!same(&t(&["call sym:_puts"]), &t(&["call sym:_printf"])));
        assert!(!same(&t(&["push esi", "ret"]), &t(&["ret"])));
    }
}

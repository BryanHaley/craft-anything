//! The flags trial for code that isn't machine code (a .NET assembly, Java classes, a dex): each
//! candidate compiles the whole module, and the named units (methods) are scored against the
//! original's as `native_instructions_compare` scores them ([`unit_match`]).

use super::{Params, TRIAL_TOOL, best_and_ties, command_for, compile_one, wsl_path};
use crate::accuracy::{self, NamedTool, TrialCandidate, TrialRecord};
use crate::tool::{Ctx, ToolOutput};
use crate::tools::build_tools::{workspace, write_checked};
use crate::tools::native_toolchain;
use crate::tools::static_input::Input;
use craft_anything_analysis::unit_match::{self, Unit};
use craft_anything_evidence::{Confidence, Coverage, Limitation, ToolError};
use craft_anything_formats::toolchain::entry::{self, Code};
use craft_anything_platform::process::printable_command;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Most class files read from one compile's output folder.
const MAX_CLASS_FILES: usize = 20_000;

/// The unit `query` names: its full name, or, when that names just one, the part before its
/// signature (`pkg.Type::name`) or its bare name.
fn find<'a>(units: &'a [Unit], query: &str) -> Option<&'a Unit> {
    if let Some(u) = units.iter().find(|u| u.name == query) {
        return Some(u);
    }
    let head = format!("{query}(");
    let bare = format!("::{head}");
    let mut it = units.iter().filter(|u| u.name.starts_with(&head) || u.name.contains(&bare));
    match (it.next(), it.next()) {
        (Some(u), None) => Some(u),
        _ => None,
    }
}

/// The units a compile wrote: a file's, or every class file's in a folder (javac -d).
fn units_written(code: Code, out: &Path) -> Result<Vec<Unit>, String> {
    if out.is_file() {
        let bytes = std::fs::read(out).map_err(|e| e.to_string())?;
        return unit_match::units_of(code, &bytes);
    }
    let mut units = Vec::new();
    let mut stack = vec![out.to_path_buf()];
    let mut files = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x.eq_ignore_ascii_case("class")) && files < MAX_CLASS_FILES {
                files += 1;
                if let Ok(bytes) = std::fs::read(&path)
                    && let Ok(mut u) = unit_match::units_of(code, &bytes)
                {
                    units.append(&mut u);
                }
            }
        }
    }
    Ok(units)
}

pub(super) fn trial(ctx: &mut Ctx<'_>, p: &Params, params: Value, orig: Input, code: Code) -> Result<ToolOutput, ToolError> {
    let max_candidates = p.max_candidates.clamp(1, craft_anything_formats::toolchain::flags::MAX_CANDIDATES);
    let wsl = p.path_style.as_deref() == Some("wsl");
    let source = Path::new(&p.source);
    let ounits = unit_match::units_of(code, &orig.bytes).map_err(|e| ToolError::invalid(format!("the original: {e}")))?;
    ctx.cancel.check()?;
    let mut wanted = Vec::new();
    let mut unresolved = Vec::new();
    for f in &p.functions {
        match find(&ounits, &f.original) {
            // Paired by the name the rebuild gives it.
            Some(u) => wanted.push(Unit { name: f.rebuild.clone().unwrap_or_else(|| u.name.clone()), tokens: u.tokens.clone() }),
            None => unresolved.push(f.original.clone()),
        }
    }
    if wanted.is_empty() {
        return Err(ToolError::invalid(format!("none of the functions is a unit of the original: {}", unresolved.join(", "))));
    }
    let family = entry::code_of(&orig.bytes).map(|(_, f)| f.to_string());
    let recorded = workspace(ctx)
        .ok()
        .and_then(|ws| accuracy::read_toolchain(&accuracy::toolchain_path(&ws.app_dir(), p.module.as_deref()).ok()?).ok())
        .filter(|r| r.sha256.is_empty() || orig.subject.sha256.as_deref().is_none_or(|s| s.eq_ignore_ascii_case(&r.sha256)));
    let family = recorded.as_ref().and_then(|r| r.compiler.as_ref()).map(|c| c.family.clone()).or(family);
    let mut from = None;
    let candidates: Vec<Vec<String>> = if p.candidates.is_empty() {
        let Some(e) = family.as_deref().and_then(entry::entry) else {
            return Err(ToolError::invalid("the original's compiler has no catalogue entry with candidates: give candidates"));
        };
        let mut c = e.candidates.clone();
        // What the person states, and before it what the original's own PDB records.
        // A class records the javac options it was built with in its version and debug attributes.
        let from_classes = (code == Code::Jvm).then(|| unit_match::javac_options(&orig.bytes));
        for first in
            [recorded.as_ref().map(|r| r.stated_flags.clone()), from_classes, recorded.as_ref().and_then(|r| r.recorded.as_ref()).map(|b| b.flags.clone())]
                .into_iter()
                .flatten()
                .filter(|f| !f.is_empty())
        {
            c.retain(|x| *x != first);
            c.insert(0, first);
        }
        c.truncate(max_candidates);
        if c.is_empty() {
            return Err(ToolError::invalid(format!("the catalogue's {} entry names no candidates: give candidates", e.name)));
        }
        from = Some(format!("the catalogue's {} entry", e.name));
        c
    } else {
        p.candidates.iter().take(max_candidates).cloned().collect()
    };
    let skipped = p.candidates.len().saturating_sub(max_candidates);

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("craft-anything-trial-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display().to_string(), e))?;
    let cwd = p.cwd.as_ref().map(PathBuf::from).or_else(|| source.parent().map(Path::to_path_buf)).unwrap_or_else(|| dir.clone());
    let src_arg = if wsl { wsl_path(source) } else { source.display().to_string() };
    // Classes are written into a folder (javac -d); anything else under the original's own name,
    // which a .NET assembly takes as its name.
    let classes = code == Code::Jvm && !orig.name.to_ascii_lowercase().ends_with(".jar");
    let started = Instant::now();
    let total = Duration::from_secs(p.total_seconds);
    let mut tried: Vec<TrialCandidate> = Vec::new();
    let mut scored = Vec::new();
    let mut per_function = Vec::new();
    let mut stop_reason = None;
    for (k, flags) in candidates.iter().enumerate() {
        ctx.cancel.check()?;
        let left = total.saturating_sub(started.elapsed());
        if left.is_zero() {
            stop_reason = Some(format!("the {} s total ran out before candidate {}", p.total_seconds, k + 1));
            break;
        }
        ctx.report(Some(k as f32 / candidates.len() as f32), format!("Compiling with {}", flags.join(" ")));
        let slot = dir.join(format!("try{k}"));
        std::fs::create_dir_all(&slot).map_err(|e| ToolError::io(slot.display().to_string(), e))?;
        let out_path = if classes { slot.join("classes") } else { slot.join(p.object_extension.as_deref().map_or(orig.name.clone(), |x| format!("out{x}"))) };
        if classes {
            std::fs::create_dir_all(&out_path).map_err(|e| ToolError::io(out_path.display().to_string(), e))?;
        }
        let out_arg = if wsl { wsl_path(&out_path) } else { out_path.display().to_string() };
        let argv = command_for(&p.command, flags, &src_arg, &out_arg);
        let line = printable_command(std::ffi::OsStr::new(&argv[0]), &argv[1..]);
        let mut cand =
            TrialCandidate { flags: flags.clone(), command: line, status: String::new(), percent: None, matched: None, out_of: None, detail: String::new() };
        if let Some((status, detail)) = compile_one(ctx, p, &argv, &cwd, left, &out_path)? {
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
        let runits = match units_written(code, &out_path) {
            Ok(u) if !u.is_empty() => u,
            Ok(_) => {
                cand.status = "no_object".into();
                cand.detail = format!("the compile wrote no {} units", code.name());
                tried.push(cand);
                continue;
            }
            Err(e) => {
                cand.status = "object_unreadable".into();
                cand.detail = e;
                tried.push(cand);
                continue;
            }
        };
        // Compiled again: what two builds of one source disagree on (a random name, a time
        // stamp) doesn't count, on either side.
        let mut runits = runits;
        let mut want = wanted.clone();
        let again = slot.join("again");
        let again_out = if classes { again.join("classes") } else { again.join(out_path.file_name().unwrap_or_default()) };
        let left = total.saturating_sub(started.elapsed());
        if !left.is_zero() && std::fs::create_dir_all(if classes { &again_out } else { &again }).is_ok() {
            let again_arg = if wsl { wsl_path(&again_out) } else { again_out.display().to_string() };
            let argv2 = command_for(&p.command, flags, &src_arg, &again_arg);
            if compile_one(ctx, p, &argv2, &cwd, left, &again_out)?.is_none()
                && let Ok(second) = units_written(code, &again_out)
            {
                let noise = unit_match::Noise::between(&runits, &second);
                noise.apply(&mut want);
                noise.apply(&mut runits);
            }
        }
        let score = unit_match::score_units(&want, &runits);
        cand.status = "scored".into();
        cand.matched = Some(score.matched);
        cand.out_of = Some(score.out_of);
        cand.percent = Some(score.percent);
        let missing: Vec<&str> = score.units.iter().filter(|u| u.rebuild_insns.is_none()).map(|u| u.name.as_str()).collect();
        if !missing.is_empty() {
            cand.detail = format!("not in the object: {}", missing.join(", "));
        }
        per_function.push(json!({
            "candidate": k,
            "functions": score.units.iter().map(|u| json!({"original": u.name, "matched": u.matched, "out_of": u.out_of, "first_difference": u.first_difference})).collect::<Vec<_>>(),
        }));
        scored.push((k, score.matched, score.out_of));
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
            format!("Best: {} at {}% of {} units' {}, of {} candidates tried.{same}", t.flags.join(" "), t.percent, wanted.len(), code.name(), tried.len())
        }
        _ if !scored.is_empty() => format!("No candidate matched any of the units' instructions ({} scored at 0%).", scored.len()),
        _ => format!(
            "No candidate could be scored: {}.",
            stop_reason.clone().unwrap_or_else(|| tried.iter().map(|c| format!("{} {}", c.flags.join(" "), c.status)).collect::<Vec<_>>().join("; "))
        ),
    };
    let mut limits = Vec::new();
    if !unresolved.is_empty() {
        limits.push(Limitation::new("functions_not_found", format!("Not units of the original: {}", unresolved.join(", "))));
    }
    if let Some(r) = &stop_reason {
        limits.push(Limitation::new("stopped", r.clone()));
    }
    if skipped > 0 {
        limits.push(Limitation::new("candidates_capped", format!("{skipped} candidates beyond max_candidates weren't tried")));
    }
    limits.push(Limitation::new(
        "same_instructions_not_same_flags",
        "Option sets that give the same code for these units may differ on others; the trial names the options that reproduce these units, not every switch the original's build used.",
    ));
    let mut result = json!({
        "original": {"path": orig.path, "sha256": orig.subject.sha256, "code": code},
        "source": p.source,
        "candidates_from": from.unwrap_or_else(|| "given".to_string()),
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
                let mut r = native_toolchain::record(&orig.name, orig.subject.sha256.as_deref().unwrap_or_default(), &Default::default(), None);
                r.compiler = family.as_deref().and_then(entry::entry).map(|e| NamedTool {
                    family: family.clone().unwrap_or_default(),
                    name: e.name.clone(),
                    version: None,
                    product: None,
                    confidence: "likely".into(),
                    because: Vec::new(),
                });
                r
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
    let ev = crate::tools::native_formats::builder(ctx, TRIAL_TOOL, orig.subject.clone(), params)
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
    use serde_json::json;

    /// A class file is tried as a whole module: each candidate's output is read as classes and
    /// the named method scored; a name that isn't a method of the original is refused.
    #[test]
    fn a_class_files_trial_scores_its_methods() {
        let dir = crate::testing::temp_dir();
        let class = craft_anything_testkit::java::hello_class();
        let original = dir.join("Hello.class");
        std::fs::write(&original, &class).unwrap();
        // The "compiler" copies the class: the output is the original's code, whatever the flags.
        let source = dir.join("Hello.src");
        std::fs::write(&source, &class).unwrap();
        let (command, candidates) = if cfg!(windows) {
            (json!(["cmd", "/c", "copy", "{flags}", "/y", "{source}", r"{output}\Hello.class"]), json!([["/b"], ["/v"]]))
        } else {
            (json!(["sh", "-c", "cp {flags} \"$0\" \"$1/Hello.class\"", "{source}", "{output}"]), json!([["-f"], ["-p"]]))
        };
        let e = crate::Engine::new(crate::testing::session());
        let call = |f: &str| {
            let p = json!({"original": original, "functions": [{"original": f}], "source": source, "command": command, "candidates": candidates, "compile_seconds": 30, "total_seconds": 60});
            e.call(super::super::TRIAL_TOOL, p, crate::CallOptions::new(crate::Caller::Agent)).map(|o| o.to_json())
        };
        let v = call("run").unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(v["result"]["original"]["code"], json!("jvm"), "{v}");
        assert_eq!(v["result"]["best"]["percent"], json!(100.0), "{v}");
        assert_eq!(v["result"]["same_instructions"].as_array().map(Vec::len), Some(1), "both copies tie: {v}");
        let refused = call("no_such_method").unwrap_err();
        assert!(refused.message.contains("isn't a unit") || refused.message.contains("is a unit"), "{refused:?}");
    }
}

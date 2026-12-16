//! Instruction matching for a target of many modules (step 9): when `app/match/modules.json`
//! lists more than one module of the program's own, each is rebuilt in its own folder
//! (`app/match/<module>`), split and written in C (`native_reasm_hybrid`) or built whole by its
//! own toolchain (`native_reasm_whole`). Each round builds and scores every module, and the share
//! is the program's own instructions matched across all of them, weighted by each module's own
//! instructions; a module not started yet counts 0 of all of its. The rebuilt modules then run in
//! a copy of the original's folder in the originals' place, so each is checked among the others.

use super::matching::{MATCH_DIR, SHARE, scored, share};
use super::*;
use craft_anything_engine::tools::native_modules::{Inventory, Module};
use craft_anything_engine::tools::reasm_tools::{read_library, whole};
use craft_anything_engine::workspace::{Claim, Score};
use std::collections::BTreeSet;

/// Where a module's instruction count is kept once measured, in its folder.
const SIZE: &str = "size.json";
/// Largest original folder copied to run the rebuilt modules among the others.
const MAX_COPY: u64 = 2 << 30;

/// One module's part of the share this round.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ModuleShare {
    pub name: String,
    /// hybrid, whole, not_started, failed.
    pub state: &'static str,
    pub matched: u64,
    pub out_of: u64,
    pub note: String,
    /// The rebuilt module, when it built.
    #[serde(skip)]
    pub built: Option<PathBuf>,
}

/// The share across modules, weighted by each module's own instructions, in percent, and the
/// instructions it's out of; None when nothing is in scope.
pub fn combined(rows: &[ModuleShare]) -> Option<(f64, u64)> {
    let out_of: u64 = rows.iter().map(|r| r.out_of).sum();
    let matched: u64 = rows.iter().map(|r| r.matched.min(r.out_of)).sum();
    (out_of > 0).then(|| (100.0 * matched as f64 / out_of as f64, out_of))
}

/// A module's own instructions, measured once (the original scored against itself) and kept.
fn size_of(cx: &mut CheckCx, folder: &Path, original: &Path) -> Option<u64> {
    if let Some(n) = std::fs::read(folder.join(SIZE)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["instructions"].as_u64()) {
        return Some(n);
    }
    let p = original.display().to_string();
    let v = cx.call("native_instructions_compare", json!({"original": p, "rebuild": p, "detail": "summary"})).ok()?.to_json();
    let n = v.pointer("/result/out_of").and_then(Value::as_u64)?;
    let _ = std::fs::create_dir_all(folder).and_then(|()| std::fs::write(folder.join(SIZE), json!({"instructions": n}).to_string()));
    Some(n)
}

/// One module, built and scored this round.
fn score_module(cx: &mut CheckCx, inv: &Inventory, m: &Module) -> Result<ModuleShare, ToolError> {
    let folder = cx.ws.app_dir().join(MATCH_DIR).join(&m.name);
    let original = Path::new(&inv.folder).join(&m.path);
    let mut row = ModuleShare { name: m.name.clone(), state: "not_started", matched: 0, out_of: 0, note: String::new(), built: None };
    let seconds = cx.stop().time_left().map_or(3600, |t| t.as_secs().clamp(1, 3600));
    if folder.join("reasm.json").is_file() {
        row.state = "hybrid";
        let split: Value = std::fs::read(folder.join("reasm.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        match cx.call("native_reasm_hybrid", json!({"folder": folder.display().to_string(), "seconds": seconds})) {
            Ok(out) => {
                let hybrid = out.to_json().get("result").cloned().unwrap_or(Value::Null);
                let library: BTreeSet<u64> = read_library(&folder).map(|l| l.functions.iter().map(|f| f.entry).collect()).unwrap_or_default();
                let functions = scored(&split, &hybrid, &library);
                let own: u64 = functions.iter().filter(|f| !f.library).map(|f| u64::from(f.insns)).sum();
                row.out_of = own;
                if hybrid.get("built").and_then(Value::as_bool) == Some(true) {
                    let (s, _) = share(&functions).unwrap_or((0.0, 0));
                    row.matched = (s * own as f64 / 100.0).round() as u64;
                    row.built = hybrid.get("program").and_then(Value::as_str).map(|p| folder.join(p));
                    let in_c = functions.iter().filter(|f| f.in_c && !f.library).count();
                    row.note = format!("{in_c} of {} functions in C", functions.iter().filter(|f| !f.library).count());
                } else {
                    row.state = "failed";
                    row.note = format!("the hybrid didn't build: {}", hybrid.get("summary").and_then(Value::as_str).unwrap_or("no reason given"));
                }
            }
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => {
                row.state = "failed";
                row.note = format!("the hybrid couldn't be built: {}", e.message);
                row.out_of =
                    split.get("functions").and_then(Value::as_array).map_or(0, |f| f.iter().filter_map(|x| x.get("insns").and_then(Value::as_u64)).sum());
            }
        }
    } else if whole::read_whole(&folder).is_some() {
        row.state = "whole";
        match cx.call(whole::WHOLE_TOOL, json!({"folder": folder.display().to_string(), "seconds": seconds})) {
            Ok(out) => {
                let v = out.to_json();
                let r = &v["result"];
                if let Some(s) = r.get("score") {
                    row.matched = s["matched"].as_u64().unwrap_or(0);
                    row.out_of = s["out_of"].as_u64().unwrap_or(0);
                    row.built = r.get("program").and_then(Value::as_str).map(|p| if Path::new(p).is_absolute() { PathBuf::from(p) } else { folder.join(p) });
                    row.note = format!("{} of {} functions exactly", s["exact"].as_u64().unwrap_or(0), s["functions"].as_u64().unwrap_or(0));
                } else {
                    row.state = "failed";
                    row.note = v["summary"].as_str().unwrap_or("it didn't build").to_string();
                }
            }
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => {
                row.state = "failed";
                row.note = e.message;
            }
        }
    } else if let Some(why) = not_matched_yet(&folder) {
        row.state = "not_matched_yet";
        row.note = format!("not matched yet: {why}");
    } else {
        row.note = "not started: no split (native_reasm_split) or whole build (native_reasm_whole) in its folder yet".into();
    }
    if row.out_of == 0 {
        match size_of(cx, &folder, &original) {
            Some(n) => row.out_of = n,
            // Counted as nothing, and said: the share can't weigh what wasn't measured.
            None => row.note = format!("{}; its own instructions couldn't be measured, so the share leaves it out", row.note),
        }
    }
    Ok(row)
}

/// Why a module can't be matched yet, when its toolchain.json names a compiler the catalogue has
/// no entry for (or names none after it was identified).
fn not_matched_yet(folder: &Path) -> Option<String> {
    let rec = craft_anything_engine::accuracy::read_toolchain(&folder.join("toolchain.json")).ok()?;
    craft_anything_formats::toolchain::entry::matchable(rec.compiler.as_ref().map(|c| c.family.as_str())).err()
}

/// Copy the original's folder and put each rebuilt module in its original's place: the main
/// program, run from there, then runs among the others. In the project's bin/, so it always holds
/// the latest rebuild ready to run (a project from before the layout: the round's checks folder).
/// `None` when there's nothing rebuilt or the folder is too big to copy.
fn swapped(cx: &CheckCx, inv: &Inventory, rows: &[ModuleShare], round: u32) -> Result<Option<PathBuf>, String> {
    let rebuilt: Vec<(&Module, &PathBuf)> = rows.iter().filter_map(|r| Some((inv.modules.iter().find(|m| m.name == r.name)?, r.built.as_ref()?))).collect();
    if rebuilt.is_empty() {
        return Ok(None);
    }
    let from = PathBuf::from(&inv.folder);
    let to = match cx.ws.bin_dir() {
        // Copied over what's there: bin/ may hold what the builder put there too.
        Some(bin) => bin,
        None => {
            let to = cx.ws.checks_dir().join(format!("round-{round}")).join("modules");
            let _ = std::fs::remove_dir_all(&to);
            to
        }
    };
    let mut copied = 0u64;
    let mut stack = vec![from.clone()];
    while let Some(d) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("{} can't be read: {e}", d.display()))?;
        for e in rd.flatten() {
            let path = e.path();
            let rel = path.strip_prefix(&from).map_err(|e| e.to_string())?;
            let dest = to.join(rel);
            let ft = e.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                stack.push(path);
                std::fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
            } else if ft.is_file() {
                copied += e.metadata().map(|m| m.len()).unwrap_or(0);
                if copied > MAX_COPY {
                    return Err(format!("the original's folder is over {} GB, so it isn't copied to run the rebuilt modules in", MAX_COPY >> 30));
                }
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::copy(&path, &dest).map_err(|e| format!("{} can't be copied: {e}", path.display()))?;
            }
        }
    }
    for (m, built) in rebuilt {
        std::fs::copy(built, to.join(&m.path)).map_err(|e| format!("the rebuilt {} can't be put in place: {e}", m.name))?;
    }
    let main = inv.main.as_ref().and_then(|n| inv.modules.iter().find(|m| m.name == *n)).map(|m| to.join(&m.path));
    Ok(main)
}

/// The match check for a target of many modules.
pub fn run(cx: &mut CheckCx, inv: &Inventory) -> Result<CheckResult, ToolError> {
    let round = cx.round;
    let goal = cx.match_goal();
    // A module the person excluded isn't built or scored, and its original stays in place, even
    // when the list was saved before they excluded it.
    let exclude = cx.ws.manifest.match_exclude.clone();
    let own: Vec<Module> = inv.own_except(&exclude).into_iter().cloned().collect();
    let left_out: Vec<String> = inv
        .modules
        .iter()
        .filter(|m| m.owner == craft_anything_engine::tools::native_modules::EXCLUDED || inv.order.contains(&m.name) && !own.iter().any(|o| o.name == m.name))
        .map(|m| m.name.clone())
        .collect();
    cx.say(&format!("Building and scoring {} modules…", own.len()));
    let mut rows = Vec::new();
    for m in &own {
        rows.push(score_module(cx, inv, m)?);
    }
    let Some((share, out_of)) = combined(&rows) else {
        return Ok(CheckResult::new(super::matching::ID, round, false, "None of the program's own modules has instructions to score."));
    };
    let mut r = CheckResult::new(super::matching::ID, round, true, String::new());
    r.similarity = Some(share);
    r.good_enough = Some(goal.goal);
    r.scores.push(Score::higher(SHARE, share));
    for row in &rows {
        let s = if row.out_of == 0 { 0.0 } else { 100.0 * row.matched as f64 / row.out_of as f64 };
        r.scores.push(Score::higher(&format!("{SHARE} {}", row.name), s));
    }
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            let s = if row.out_of == 0 { 0.0 } else { 100.0 * row.matched as f64 / row.out_of as f64 };
            format!("{}: {s:.1}% ({} of {} instructions; {}): {}", row.name, row.matched.min(row.out_of), row.out_of, row.state.replace('_', " "), row.note)
        })
        .collect();
    r.note = format!(
        "{share:.1}% of the program's own instructions match across its {} modules (goal {:.1}%), out of {out_of}, weighted by each module's own instructions:\n- {}",
        rows.len(),
        goal.goal,
        lines.join("\n- ")
    );
    if !left_out.is_empty() {
        r.note.push_str(&format!("\nLeft out at the person's word (not rebuilt, not counted): {}.", left_out.join(", ")));
    }
    let failed: Vec<&str> = rows.iter().filter(|r| r.state == "failed").map(|r| r.name.as_str()).collect();
    if !failed.is_empty() {
        r.claims.push(Claim::new("Every started module builds", false, format!("These didn't: {}", failed.join(", "))));
    }
    let dir = cx.ws.checks_dir().join(format!("round-{round}"));
    let file = dir.join("match.json");
    let listed = file.strip_prefix(&cx.ws.root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
    if std::fs::create_dir_all(&dir)
        .and_then(|()| {
            std::fs::write(
                &file,
                serde_json::to_vec_pretty(&json!({"share": share, "goal": goal.goal, "instructions": out_of, "modules": rows})).unwrap_or_default(),
            )
        })
        .is_ok()
    {
        r.artifacts.push(PathBuf::from(listed));
    }
    match swapped(cx, inv, &rows, round) {
        Ok(Some(main)) => super::matching::behaviour_of(cx, &main, &mut r)?,
        Ok(None) => r.unknowns.push("No module is rebuilt yet, so none runs among the originals.".into()),
        Err(why) => r.unknowns.push(format!("The rebuilt modules weren't run among the originals: {why}.")),
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, matched: u64, out_of: u64) -> ModuleShare {
        ModuleShare { name: name.into(), state: "hybrid", matched, out_of, note: String::new(), built: None }
    }

    /// A module whose compiler the catalogue has no entry for says it's not matched yet, and why;
    /// one with an entry, or not identified yet, doesn't.
    #[test]
    fn a_module_no_entry_covers_is_listed_as_not_matched_yet() {
        let dir = std::env::temp_dir().join(format!("craft-anything-nmy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rec = |family: &str| json!({"original": "x.dll", "sha256": "", "compiler": {"family": family, "name": family, "confidence": "high"}}).to_string();
        assert_eq!(not_matched_yet(&dir), None, "nothing identified yet");
        std::fs::write(dir.join("toolchain.json"), rec("nim")).unwrap();
        assert!(not_matched_yet(&dir).is_some_and(|w| w.contains("nim") && w.contains("not matched yet")));
        std::fs::write(dir.join("toolchain.json"), rec("msvc")).unwrap();
        assert_eq!(not_matched_yet(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A big module weighs more than a small one, and one not started counts 0 of all of its.
    #[test]
    fn the_share_across_modules_is_weighted_by_their_own_instructions() {
        let (s, n) = combined(&[row("app.exe", 100, 100), row("big.dll", 0, 900)]).unwrap();
        assert_eq!(n, 1000);
        assert!(s < 50.0, "{s}");
        let (t, _) = combined(&[row("app.exe", 100, 100), row("big.dll", 900, 900)]).unwrap();
        assert!(t > s);
        assert!(combined(&[row("x.dll", 0, 0)]).is_none());
    }
}

//! Instruction matching's check ([`MatchCheck`]): in matching mode a program's rebuild is the
//! original split into assembly (`native_reasm_split` in `app/match`) with functions written in C
//! one by one (`native_reasm_hybrid`). Each round builds the hybrid again from what it records,
//! scores every C function against the original's instructions, and holds the share of the
//! program's own instructions that match to the project's goal. The toolchain's library code
//! (`native_reasm_library`) isn't the program's, so it isn't counted either way. The hybrid also
//! has to behave like the original: its runs are compared with the original's when Study kept
//! them, and the person's own check runs first; with neither, nothing compares its behaviour, which
//! is said and keeps it from passing.

use super::*;
use craft_anything_engine::tools::reasm_tools::read_library;
use craft_anything_engine::workspace::{Claim, MatchGoal, Score};
use std::collections::{BTreeMap, BTreeSet};

/// Where the split lives in the project's app folder.
pub const MATCH_DIR: &str = "match";
/// The check's id.
pub const ID: &str = "match";
/// The score the share is kept under, which High accuracy ratchets and the stall rule reads.
pub const SHARE: &str = "match share";
/// How many functions the note names of each list; all of them go to `checks/round-N/match.json`.
const SHOWN: usize = 8;
/// The longest a round's hybrid build may take.
const BUILD_SECONDS: u64 = 3600;
/// How long one run of the hybrid may take (as Study ran the original).
const RUN_MS: u64 = 8_000;

/// Matching mode's checks for a program: only this one (behind the person's own).
pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(MatchCheck)]
}

pub struct MatchCheck;

/// One function of the split, as scored this round.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Scored {
    pub entry: u64,
    pub name: String,
    pub insns: u32,
    /// Matched instructions: 0 for one still in assembly.
    pub matched: u32,
    pub in_c: bool,
    pub library: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<Value>,
}

/// The share of the program's own instructions (not the toolchain's library code) that its C
/// functions match, in percent; and the instructions it's out of. None when nothing is in scope.
pub fn share(functions: &[Scored]) -> Option<(f64, u64)> {
    let scope: Vec<&Scored> = functions.iter().filter(|f| !f.library).collect();
    let total: u64 = scope.iter().map(|f| u64::from(f.insns)).sum();
    let matched: u64 = scope.iter().filter(|f| f.in_c).map(|f| u64::from(f.matched.min(f.insns))).sum();
    (total > 0).then(|| (100.0 * matched as f64 / total as f64, total))
}

/// The C functions furthest off (most instructions left unmatched) first.
pub fn furthest_off(functions: &[Scored]) -> Vec<&Scored> {
    let mut v: Vec<&Scored> = functions.iter().filter(|f| f.in_c && !f.library && f.matched < f.insns).collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.insns - f.matched.min(f.insns)));
    v
}

/// The program's own functions still in assembly, biggest first: where the share has most to gain.
pub fn still_assembly(functions: &[Scored]) -> Vec<&Scored> {
    let mut v: Vec<&Scored> = functions.iter().filter(|f| !f.in_c && !f.library).collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.insns));
    v
}

fn entry_of(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16).ok(),
        _ => None,
    }
}

/// The split's functions with this round's hybrid scores and the library proof.
pub fn scored(split: &Value, hybrid: &Value, library: &BTreeSet<u64>) -> Vec<Scored> {
    let mut from_c: BTreeMap<u64, (u32, Option<Value>)> = BTreeMap::new();
    for f in hybrid.get("functions").and_then(Value::as_array).into_iter().flatten() {
        let Some(e) = f.get("entry").and_then(entry_of) else { continue };
        let matched = f.get("matched").and_then(Value::as_u64).unwrap_or(0);
        from_c.insert(e, (u32::try_from(matched).unwrap_or(u32::MAX), f.get("first_difference").filter(|d| !d.is_null()).cloned()));
    }
    split
        .get("functions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let entry = f.get("entry").and_then(entry_of)?;
            let insns = u32::try_from(f.get("insns").and_then(Value::as_u64)?).ok()?;
            let c = from_c.get(&entry);
            Some(Scored {
                entry,
                name: f.get("name").and_then(Value::as_str).unwrap_or_default().to_string(),
                insns,
                matched: c.map_or(0, |c| c.0),
                in_c: c.is_some(),
                library: library.contains(&entry),
                first_difference: c.and_then(|c| c.1.clone()),
            })
        })
        .collect()
}

fn line(f: &Scored) -> String {
    let diff = f.first_difference.as_ref().map_or_else(String::new, |d| {
        let side = |k: &str| d.get(k).and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str).unwrap_or("(end)").to_string();
        format!(
            ", first differs at instruction {}: {} where the original has {}",
            d.get("index").and_then(Value::as_u64).unwrap_or(0),
            side("rebuild"),
            side("original")
        )
    });
    format!("{} at {:#x}: {} of {} instructions match{diff}", f.name, f.entry, f.matched.min(f.insns), f.insns)
}

impl CheckCx<'_> {
    /// The bar this project's matching build is held to.
    pub fn match_goal(&self) -> MatchGoal {
        self.worker.engine.session().match_goal_for(self.ws.manifest.matching)
    }
}

/// What to do when there's no split yet.
const NO_SPLIT: &str = "There's no split of the original in app/match yet. Instruction matching builds the original itself: split it with native_reasm_split (folder: the project's app/match, moved: true), then write its functions in C one by one with native_reasm_hybrid.";

impl Check for MatchCheck {
    fn id(&self) -> &'static str {
        ID
    }

    fn applies(&self, cx: &CheckCx) -> bool {
        matches!(cx.ws.manifest.target, TargetRef::Local { .. })
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let goal = cx.match_goal();
        let folder = cx.ws.app_dir().join(MATCH_DIR);
        let split: Value = match std::fs::read(folder.join("reasm.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            Some(v) => v,
            None => return Ok(CheckResult::new(ID, round, false, NO_SPLIT)),
        };
        cx.say("Building the hybrid and scoring its C functions…");
        let seconds = cx.stop().time_left().map_or(BUILD_SECONDS, |t| t.as_secs().clamp(1, BUILD_SECONDS));
        let hybrid = match cx.call("native_reasm_hybrid", json!({"folder": folder.display().to_string(), "seconds": seconds})) {
            Ok(out) => out.to_json().get("result").cloned().unwrap_or(Value::Null),
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => {
                let fix = e.remediation.as_deref().map_or_else(String::new, |r| format!(" {r}"));
                return Ok(CheckResult::new(ID, round, false, format!("The hybrid couldn't be built: {}{fix}", e.message)));
            }
        };
        if hybrid.get("built").and_then(Value::as_bool) != Some(true) {
            let why = hybrid.get("summary").and_then(Value::as_str).unwrap_or("it didn't build");
            let detail = serde_json::to_string(&hybrid).unwrap_or_default();
            let detail: String = detail.chars().take(2000).collect();
            return Ok(CheckResult::new(ID, round, false, format!("The hybrid didn't build: {why}. {detail}")));
        }
        let library: BTreeSet<u64> = read_library(&folder).map(|l| l.functions.iter().map(|f| f.entry).collect()).unwrap_or_default();
        let functions = scored(&split, &hybrid, &library);
        let Some((share, out_of)) = share(&functions) else {
            return Ok(CheckResult::new(ID, round, false, "The split has no functions of the program's own to score."));
        };
        let in_c = functions.iter().filter(|f| f.in_c && !f.library).count();
        let own = functions.iter().filter(|f| !f.library).count();
        let exact = functions.iter().filter(|f| f.in_c && !f.library && f.matched >= f.insns).count();

        // Everything, where the builder can read it.
        let dir = cx.ws.checks_dir().join(format!("round-{round}"));
        let listed = format!("checks/round-{round}/match.json");
        let all = json!({
            "share": share, "goal": goal.goal, "instructions": out_of,
            "furthest_off": furthest_off(&functions), "still_assembly": still_assembly(&functions),
            "library_functions": library.len(),
        });
        let written =
            std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(cx.ws.root.join(&listed), serde_json::to_vec_pretty(&all).unwrap_or_default())).is_ok();

        let mut r = CheckResult::new(ID, round, true, String::new());
        r.similarity = Some(share);
        r.good_enough = Some(goal.goal);
        r.scores.push(Score::higher(SHARE, share));
        if let Some(b) = hybrid.get("compiler").and_then(|c| c.get("best_effort")).and_then(Value::as_str) {
            r.note.push_str(&format!("Best effort: {b}\n"));
        }
        behaviour(cx, &folder, &hybrid, &mut r)?;
        let lib_note = if library.is_empty() {
            " No library code was proven (native_reasm_library), so the toolchain's own runtime counts too.".to_string()
        } else {
            format!(" {} functions of the toolchain's library code aren't counted.", library.len())
        };
        let mut note = format!(
            "{share:.1}% of the program's own instructions match (goal {:.1}%): {in_c} of {own} functions are in C, {exact} of them exactly, out of {out_of} instructions.{lib_note}",
            goal.goal
        );
        let off = furthest_off(&functions);
        if !off.is_empty() {
            note.push_str(&format!("\nFurthest off:\n- {}", off.iter().take(SHOWN).map(|f| line(f)).collect::<Vec<_>>().join("\n- ")));
        }
        let next = still_assembly(&functions);
        if share < goal.goal && !next.is_empty() {
            note.push_str(&format!(
                "\nStill in assembly, biggest first:\n- {}",
                next.iter().take(SHOWN).map(|f| format!("{} at {:#x} ({} instructions)", f.name, f.entry, f.insns)).collect::<Vec<_>>().join("\n- ")
            ));
        }
        if written && (off.len() > SHOWN || next.len() > SHOWN) {
            note.push_str(&format!("\n(All of them in {listed}.)"));
        }
        if share >= goal.goal && share < 100.0 {
            note.push_str(&format!("\nAt the goal, not 100%: {} functions still differ from the original.", off.len() + next.len()));
        }
        r.note = format!("{}{note}", r.note);
        if written {
            r.artifacts.push(PathBuf::from(listed));
        }
        Ok(r)
    }
}

/// Whether the hybrid behaves like the original: each of the original's kept runs repeated with
/// the hybrid and compared. With none kept, and no check of the person's, nothing compares it.
fn behaviour(cx: &CheckCx, folder: &Path, hybrid: &Value, r: &mut CheckResult) -> Result<(), ToolError> {
    let originals = runs::captured(cx.ws);
    if originals.is_empty() {
        if cx.ws.manifest.check.is_none() {
            r.unknowns.push(
                "Nothing compares the hybrid's behaviour with the original's: Study kept no runs of it, and the project has no check of the person's (project_check_set) to run it."
                    .into(),
            );
        }
        return Ok(());
    }
    let Some(program) = hybrid.get("program").and_then(Value::as_str).map(|p| folder.join(p)) else {
        r.unknowns.push("The hybrid tool didn't say where its program is, so it wasn't run.".into());
        return Ok(());
    };
    let names: Vec<String> = [Some(runs::original_name(&cx.ws.manifest.target, true)), program.file_stem().map(|s| s.to_string_lossy().into_owned())]
        .into_iter()
        .flatten()
        .collect();
    for original in &originals {
        let args: Vec<String> =
            original.get("arguments").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        let mut params =
            json!({"executable": program.display().to_string(), "arguments": args, "timeout_ms": RUN_MS, "idle_timeout_ms": RUN_MS, "settle_ms": 200});
        if let Some(cwd) = program.parent() {
            params["working_directory"] = json!(cwd.display().to_string());
        }
        let name = original.get("name").and_then(Value::as_str).unwrap_or("an input");
        match cx.call("runtime_walkthrough_record", params) {
            Ok(out) => {
                let got = out.to_json().get("result").cloned().unwrap_or(Value::Null);
                let built = json!({
                    "name": name,
                    "arguments": args,
                    "reason": got.pointer("/exit/reason"),
                    "exit_code": got.pointer("/exit/code"),
                    "lines": got.pointer("/terminal/lines").cloned().unwrap_or_else(|| json!([])),
                });
                r.claims.extend(runs::run_claims(original, &built, &names));
            }
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => r.claims.push(Claim::new(format!("The hybrid runs like the original with {name}"), false, format!("It couldn't be run: {}", e.message))),
        }
    }
    Ok(())
}

/// The best share any check round reached and the first round that reached it; None before one
/// was scored. The builder's own checks (round 0) don't count: they're part of its turn.
pub fn best_share(checks: &[CheckResult]) -> Option<(f64, u32)> {
    let mut best: Option<(f64, u32)> = None;
    for c in checks.iter().filter(|c| c.check == ID && c.round != crate::rebuild::self_check::SELF_CHECK_ROUND) {
        let Some(s) = c.similarity.filter(|s| s.is_finite()) else { continue };
        if best.is_none_or(|(b, r)| s > b || (s == b && c.round < r)) {
            best = Some((s, c.round));
        }
    }
    best
}

/// The best share and its round, when it hasn't risen in `stall_rounds` check rounds up to
/// `round` (a round whose hybrid didn't build counts too: it didn't raise it).
pub fn stalled(checks: &[CheckResult], round: u32, stall_rounds: u32) -> Option<(f64, u32)> {
    best_share(checks).filter(|(_, at)| round.saturating_sub(*at) >= stall_rounds.max(1))
}

/// Why a stalled matching build stopped, for the person: the best share and its round, the
/// functions furthest off, and the toolchain it's built with, which is the usual cause.
pub fn stall_message(ws: &Workspace, best: (f64, u32), round: u32, goal: MatchGoal) -> String {
    let (share, at) = best;
    let mut out = format!(
        "Instruction matching stopped: the best share, {share:.1}% of the program's own instructions in round {at}, hasn't risen in {} rounds (to round {round}; the goal is {:.1}%). This isn't a pass.",
        round - at,
        goal.goal
    );
    let latest: Option<Value> = std::fs::read(ws.checks_dir().join(format!("round-{round}")).join("match.json"))
        .or_else(|_| std::fs::read(ws.checks_dir().join(format!("round-{at}")).join("match.json")))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let off: Vec<String> = latest
        .as_ref()
        .and_then(|v| v.get("furthest_off"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(SHOWN)
        .filter_map(|f| {
            let insns = f.get("insns").and_then(Value::as_u64)?;
            let matched = f.get("matched").and_then(Value::as_u64).unwrap_or(0).min(insns);
            Some(format!(
                "{} at {:#x} ({matched} of {insns} instructions match)",
                f.get("name").and_then(Value::as_str).unwrap_or("?"),
                f.get("entry").and_then(Value::as_u64).unwrap_or(0)
            ))
        })
        .collect();
    if !off.is_empty() {
        out.push_str(&format!(" Furthest off: {}.", off.join("; ")));
    }
    out.push_str(" A stall like this usually means the compiler or the build or link flags are wrong.");
    let tc = craft_anything_engine::accuracy::read_toolchain(
        &ws.app_dir().join(craft_anything_engine::accuracy::DIR).join(craft_anything_engine::accuracy::TOOLCHAIN),
    )
    .ok();
    match tc.as_ref().and_then(|t| t.compiler.as_ref()) {
        Some(c) => {
            let how = if c.confidence == "stated" { "the person's word".to_string() } else { format!("found with {} confidence", c.confidence) };
            out.push_str(&format!(" toolchain.json names {} {} ({how}).", c.name, c.version.as_deref().unwrap_or("(no version)")));
        }
        None => out.push_str(" toolchain.json names no compiler for the original."),
    }
    let hybrid: Option<Value> = std::fs::read(ws.app_dir().join(MATCH_DIR).join("hybrid.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(h) = &hybrid {
        let words = |k: &str| h.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default();
        let (flags, extra) = (words("flags"), words("extra_flags"));
        let from = h.get("flags_from").and_then(Value::as_str).unwrap_or("not recorded");
        let program = h.pointer("/compiler/program").and_then(Value::as_str).unwrap_or("?");
        out.push_str(&format!(
            " The hybrid compiles with {program}, flags \"{}\" (from {from}){}.",
            if flags.is_empty() { "(none)" } else { &flags },
            if extra.is_empty() { String::new() } else { format!(" and \"{extra}\" added") }
        ));
        if let Some(b) = h.get("best_effort").and_then(Value::as_str) {
            out.push_str(&format!(" It was built as best effort: {b}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(n: u32, share: Option<f64>) -> CheckResult {
        let mut r = CheckResult::new(ID, n, share.is_some(), "");
        r.similarity = share;
        r
    }

    /// The best share is the highest any real round reached, at the first round that reached
    /// it; a round that didn't raise it (lower, equal, or no hybrid at all) counts toward the
    /// stall, and the builder's own checks don't count.
    #[test]
    fn a_stall_counts_rounds_since_the_best_share_rose() {
        let checks = vec![round(1, Some(40.0)), round(2, Some(55.0)), round(3, Some(55.0)), round(4, None), round(5, Some(50.0)), round(0, Some(90.0))];
        assert_eq!(best_share(&checks), Some((55.0, 2)));
        assert_eq!(stalled(&checks, 5, 3), Some((55.0, 2)));
        assert_eq!(stalled(&checks, 4, 3), None);
        let mut rose = checks.clone();
        rose.push(round(6, Some(55.1)));
        assert_eq!(stalled(&rose, 6, 3), None, "it rose");
        assert_eq!(stalled(&[round(1, None)], 200, 1), None, "nothing scored yet: no best to stall at");
        assert_eq!(stalled(&checks, 2, 0), None, "0 rounds still waits one");
    }

    /// The stop says it isn't a pass, gives the best share and its round, the furthest-off
    /// functions, and the compiler and flags with where they came from.
    #[test]
    fn a_stall_says_what_was_reached_and_suspects_the_toolchain() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let ws = Workspace::create(d.path(), "m", "r", TargetRef::None).unwrap_or_else(|e| panic!("{e:?}"));
        let at = ws.checks_dir().join("round-9");
        std::fs::create_dir_all(&at).unwrap_or_default();
        std::fs::write(at.join("match.json"), json!({"furthest_off": [{"name": "deflate_slow", "entry": 4096, "insns": 300, "matched": 120}]}).to_string())
            .unwrap_or_default();
        let m = ws.app_dir().join(MATCH_DIR);
        std::fs::create_dir_all(&m).unwrap_or_default();
        std::fs::write(
            m.join("hybrid.json"),
            json!({"compiler": {"program": "cl.exe"}, "flags": ["/O2"], "flags_from": "the person's stated flags", "best_effort": "the person's word."})
                .to_string(),
        )
        .unwrap_or_default();
        let s = stall_message(&ws, (61.25, 4), 9, MatchGoal { goal: 99.0, stall_rounds: 5 });
        for want in [
            "61.2%",
            "round 4",
            "5 rounds",
            "isn't a pass",
            "deflate_slow at 0x1000 (120 of 300",
            "compiler or the build or link flags are wrong",
            "names no compiler",
            "cl.exe, flags \"/O2\" (from the person's stated flags)",
            "best effort",
        ] {
            assert!(s.contains(want), "{want:?} not in {s}");
        }
    }

    fn split() -> Value {
        json!({"functions": [
            {"entry": 0x1000, "name": "main", "insns": 100},
            {"entry": 0x2000, "name": "deflate", "insns": 300},
            {"entry": 0x3000, "name": "memcpy", "insns": 600},
            {"entry": 0x4000, "name": "crc32", "insns": 100},
        ]})
    }

    /// The share counts only the program's own instructions, a C function by its matched ones
    /// (never more than it has) and one still in assembly as none; the furthest-off and the next
    /// to write come out in order.
    #[test]
    fn the_share_is_of_the_programs_own_instructions() {
        let hybrid = json!({"functions": [
            {"entry": "0x1000", "matched": 100},
            {"entry": "0x2000", "matched": 150, "first_difference": {"index": 3, "original": ["mov"], "rebuild": ["lea"]}},
            {"entry": "0x3000", "matched": 600},
        ]});
        let lib: BTreeSet<u64> = [0x3000].into();
        let f = scored(&split(), &hybrid, &lib);
        let (s, out_of) = share(&f).unwrap_or_default();
        assert_eq!(out_of, 500, "the library function is out of scope");
        assert!((s - 50.0).abs() < 1e-9, "{s}");
        // Without the proof, the library counts.
        let (with_lib, _) = share(&scored(&split(), &hybrid, &BTreeSet::new())).unwrap_or_default();
        assert!(with_lib > s);
        assert_eq!(furthest_off(&f).iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["deflate"]);
        assert_eq!(still_assembly(&f).iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["crc32"]);
        assert!(line(furthest_off(&f)[0]).contains("lea where the original has mov"));
        // A matched count over the function's own size can't lift the share past it.
        let over = json!({"functions": [{"entry": "0x1000", "matched": 999}]});
        let (s, _) = share(&scored(&split(), &over, &lib)).unwrap_or_default();
        assert!((s - 20.0).abs() < 1e-9, "{s}");
        assert!(share(&[]).is_none());
    }
}

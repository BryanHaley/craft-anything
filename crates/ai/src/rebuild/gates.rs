//! High accuracy's gates: what a check round must also show before its verdict counts.
//!
//! - **Quiet machine**: a round starts with none of the build's emulated machines running, so a
//!   leftover one neither holds the check's files nor takes its CPU (the System 6 check's
//!   8-second stillness window failed on a busy host, and a machine left by a paused round held
//!   its ROM file).
//! - **Shown able to fail**: a check that passes counts only once it has been seen to fail, in
//!   this project before or on a sabotaged build ([`Sabotage`]); a check that can't fail looks
//!   just like one that passes.
//! - **Twin runs**: the first time a check with scores passes, it runs again on the same build;
//!   how far each score moved is its noise, and differences within it count as none.
//! - **Ratchet**: each score's best is kept; a round worse than the best by more than the noise
//!   is not a pass, whatever else it shows.
//! - **First divergence**: a check that can say where the build first parts from the original
//!   (a line of output, a trap, a tick) says so before anything else in its note.
//! - **Held-out cases** (`[build] holdout`, off by default): about one score in five is scored
//!   but never shown to the builder by name or value, so a build fitted only to what it was shown
//!   is caught. Their record is kept outside the project.
//!
//! None of this runs outside High accuracy.

use craft_anything_engine::workspace::{CheckResult, Claim, Score, Workspace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The gates' record, in the project's own records (the builder can read it, never write it).
pub use craft_anything_engine::workspace::GATES_FILE;
/// The claim a check passing before it has been shown able to fail carries, failed.
pub const UNPROVEN_CLAIM: &str = "This check has been shown able to fail";
/// How a check that couldn't be tried on a sabotaged build is recorded, before why.
pub const UNTRIED: &str = "untried: ";
/// One score in this many is held out, when held-out cases are on.
const HOLDOUT_ONE_IN: u64 = 5;

/// What the gates remember between rounds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GateRecord {
    /// The best value each score has reached, by [`score_key`].
    #[serde(default)]
    pub best: BTreeMap<String, f64>,
    /// How far each score moved between two runs on the same build, by [`score_key`].
    #[serde(default)]
    pub noise: BTreeMap<String, f64>,
    /// Checks seen to fail, by [`fingerprint`], with how they were seen.
    #[serde(default)]
    pub proven: BTreeMap<String, String>,
    /// Checks already run twice for their noise, by [`fingerprint`].
    #[serde(default)]
    pub twinned: BTreeSet<String>,
}

impl GateRecord {
    pub fn load(path: &Path) -> GateRecord {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(self).unwrap_or_default();
        craft_anything_platform::fs::write_atomic(path, text.as_bytes()).map_err(|e| std::io::Error::other(e.message))
    }
}

/// Where the held-out cases' record is kept: outside the project, where the builder can't read it.
pub fn holdout_file(store: &Path, project_root: &Path) -> PathBuf {
    let root = craft_anything_engine::workspace::normalized(project_root);
    store.join("holdout").join(format!("{:016x}.json", fnv(root.to_string_lossy().to_lowercase().as_bytes())))
}

/// FNV-1a: a stable hash for choosing held-out cases and naming files.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

/// Whether a score is held out from the builder (stable: the same cases every round).
pub fn held_out(check: &str, name: &str) -> bool {
    fnv(score_key(check, name).as_bytes()).is_multiple_of(HOLDOUT_ONE_IN)
}

/// A score's key in the record: the check, then the score.
pub fn score_key(check: &str, name: &str) -> String {
    format!("{check}/{name}")
}

/// Which version of a check a proof or twin run was for: its id, and the command for the
/// person's own check (a new command is a new check).
pub fn fingerprint(r: &CheckResult, command: Option<&str>) -> String {
    match command {
        Some(c) if r.check == crate::rebuild::kinds::project_check::ProjectCommandCheck::ID => format!("{}:{:016x}", r.check, fnv(c.trim().as_bytes())),
        _ => r.check.clone(),
    }
}

/// Every score a result carries: its own, its likeness, and each page's likeness.
pub fn scores_of(r: &CheckResult) -> Vec<Score> {
    let mut out = r.scores.clone();
    if let Some(s) = r.similarity {
        out.push(Score::higher("likeness", s));
    }
    out.extend(r.pages.iter().map(|p| Score::higher(&format!("likeness of {}", p.name), p.similarity)));
    out
}

/// A score worse than its best by more than its noise: `(name, value, best)`.
#[derive(Debug, Clone, PartialEq)]
pub struct Regression {
    pub name: String,
    pub value: f64,
    pub best: f64,
}

/// How near (relative to the score, at least 1) a score is to its best to count as the same.
const SAME_SCORE: f64 = 1e-9;

/// Compare `r`'s scores with their best in `record` (and `held` for held-out ones), keeping any
/// that are better as the new best. Returns the regressions, shown ones and held-out ones.
pub fn ratchet(r: &CheckResult, record: &mut GateRecord, held: &mut GateRecord, holdout: bool) -> (Vec<Regression>, usize) {
    let mut shown = Vec::new();
    let mut hidden = 0;
    for s in scores_of(r) {
        if !s.value.is_finite() {
            continue;
        }
        let key = score_key(&r.check, &s.name);
        let hide = holdout && held_out(&r.check, &s.name);
        let rec = if hide { &mut *held } else { &mut *record };
        let noise = rec.noise.get(&key).copied().unwrap_or(0.0).max(s.noise.unwrap_or(0.0));
        match rec.best.get(&key).copied() {
            // The same score summed another way differs in its last bits: FDNY's match check was
            // failed as "0.114 where its best was 0.114" with nothing changed.
            Some(best) if (s.value - best).abs() <= SAME_SCORE * best.abs().max(1.0) => {}
            Some(best) if s.worse_than(best, noise) => {
                if hide {
                    hidden += 1;
                } else {
                    shown.push(Regression { name: s.name.clone(), value: s.value, best });
                }
            }
            Some(best) if !s.better_than(best, 0.0) => {}
            _ => {
                rec.best.insert(key, s.value);
            }
        }
    }
    (shown, hidden)
}

/// Turn a result with regressions into a failure that says so, first in its note.
pub fn mark_regressions(r: &mut CheckResult, shown: &[Regression], hidden: usize) {
    if shown.is_empty() && hidden == 0 {
        return;
    }
    let mut parts: Vec<String> = shown.iter().map(|g| format!("{} is {} where its best was {}", g.name, short(g.value), short(g.best))).collect();
    if hidden > 0 {
        parts.push(format!("{hidden} held-out case(s) got worse than their best"));
    }
    let said = format!("Worse than its best (High accuracy keeps each score's best): {}.", parts.join("; "));
    r.passed = false;
    r.note = if r.note.is_empty() { said } else { format!("{said}\n{}", r.note) };
}

/// A number as a person reads it: no trailing zeros.
fn short(v: f64) -> String {
    let s = format!("{v:.3}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Take the held-out scores out of what the builder sees: from the scores, the pages and every
/// line of the note that names one. Returns their names and values, for the record outside.
pub fn hide_held_out(r: &mut CheckResult) -> Vec<(String, f64)> {
    let check = r.check.clone();
    let mut hidden: Vec<(String, f64)> = Vec::new();
    r.scores.retain(|s| {
        let hide = held_out(&check, &s.name);
        if hide {
            hidden.push((s.name.clone(), s.value));
        }
        !hide
    });
    r.pages.retain(|p| {
        let name = format!("likeness of {}", p.name);
        let hide = held_out(&check, &name);
        if hide {
            hidden.push((name, p.similarity));
        }
        !hide
    });
    if !hidden.is_empty() {
        // A score's own name ("15-list-view"), and a page's ("/about").
        let names: Vec<String> = hidden.iter().map(|(n, _)| n.strip_prefix("likeness of ").unwrap_or(n).to_string()).filter(|n| n.len() >= 3).collect();
        let kept: Vec<&str> = r.note.lines().filter(|l| !names.iter().any(|n| l.contains(n.as_str()))).collect();
        r.note = format!("{}\n({} held-out case(s) were scored and aren't shown.)", kept.join("\n"), hidden.len());
    }
    hidden
}

/// Put a result's first divergence at the top of its note, where the builder reads first.
pub fn lead_with_divergence(r: &mut CheckResult) {
    let Some(d) = &r.divergence else { return };
    let line = format!("First divergence from the original: at {}, the original has {} and the build has {}.", d.at, d.expected, d.got);
    if !r.note.contains(&line) {
        r.note = if r.note.is_empty() { line } else { format!("{line}\n{}", r.note) };
    }
}

/// The first place two texts part, line by line: `(line number from 1, original's line, build's)`;
/// a missing line reads as "nothing".
pub fn first_difference(original: &str, built: &str) -> Option<(usize, String, String)> {
    let (a, b): (Vec<&str>, Vec<&str>) = (original.lines().collect(), built.lines().collect());
    (0..a.len().max(b.len())).find(|&i| a.get(i) != b.get(i)).map(|i| {
        let line = |l: Option<&&str>| l.map_or_else(|| "nothing".to_string(), |s| format!("\"{}\"", s.chars().take(120).collect::<String>()));
        (i + 1, line(a.get(i)), line(b.get(i)))
    })
}

/// Whether an earlier failure in this project shows the check can fail: a failed result of the
/// same check that looked (and, for the person's own check, ran the same command).
pub fn failed_before(ws: &Workspace, r: &CheckResult, command: Option<&str>) -> bool {
    ws.manifest.checks.iter().any(|c| c.check == r.check && !c.passed && !c.inconclusive && command.is_none_or(|cmd| c.note.contains(&format!("`{cmd}`"))))
}

/// How far each score moved between two runs on the same build.
pub fn noise_between(first: &CheckResult, second: &CheckResult) -> Vec<(String, f64)> {
    let again: BTreeMap<String, f64> = scores_of(second).into_iter().map(|s| (s.name, s.value)).collect();
    scores_of(first).into_iter().filter_map(|s| Some((score_key(&first.check, &s.name), (s.value - again.get(&s.name)?).abs()))).collect()
}

/// The claim a passing check carries until it has been shown able to fail.
pub fn unproven(why: &str) -> Claim {
    Claim::new(UNPROVEN_CLAIM, false, why)
}

/// How a check is run to show it can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sabotage {
    /// The person's own check, told `CRAFT_SABOTAGE=1`: it should break what it checks (an empty
    /// ROM, a missing file) and fail.
    Told,
    /// A built-in check, on an empty copy of the project's app.
    EmptyApp,
}

/// An empty copy of the project to sabotage a built-in check with: its manifest, with no app.
pub fn empty_project(ws: &Workspace, dir: &Path) -> std::io::Result<Workspace> {
    std::fs::create_dir_all(dir)?;
    let copy = Workspace { root: dir.to_path_buf(), manifest: ws.manifest.clone() };
    std::fs::create_dir_all(copy.app_dir())?;
    Ok(copy)
}

//! The play check (games, when `[build] play_check` is on): play the original and the build the
//! same way and put them side by side, every round, so the builder sees where they differ as a
//! player would. The steps come from `app/play.json`, which the builder writes and grows (the intro,
//! the menus, the first moments of play); without it the two are only watched for a few seconds
//! after they start. It fails when it couldn't play (the build didn't start, `play.json` is
//! unreadable, no original to play), when either game stopped before every checkpoint was reached
//! (an incomplete comparison is never a pass), and when the builder's own model, looking at the
//! side-by-side pictures, finds them less alike than the picture bar. The pixel likeness score is
//! only a rough guide and decides nothing.

use super::{Check, CheckCx};
use crate::agent::ModelSlot;
use crate::config::Price;
use crate::model::{Block, Msg, Speaker, Stop, TurnRequest, Usage};
use craft_anything_engine::workspace::{CheckResult, TargetRef};
use craft_anything_evidence::{ErrorCode, ToolError};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The check's id in results.
pub const PLAY: &str = "play";
/// The builder's script, in app/.
pub const PLAY_FILE: &str = "play.json";

/// What the builder wrote in `app/play.json`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlayScript {
    #[serde(default)]
    pub version: u32,
    /// The original's program, when the target is a folder (its .exe inside it).
    #[serde(default)]
    pub original: Option<PathBuf>,
    /// Arguments for the original.
    #[serde(default)]
    pub args: Vec<String>,
    /// The steps, as runtime_games_compare takes them.
    #[serde(default)]
    pub steps: Vec<Value>,
    /// Milliseconds after each window appears before playing.
    #[serde(default)]
    pub settle_ms: Option<u32>,
}

/// What the builder is told to write, in the brief and when the file is missing or wrong.
pub const PLAY_CONTRACT: &str = "Each check also plays the original and your build the same way and shows them side by side. Write app/play.json to choose how: {\"version\": 1, \"original\": \"<the original's program, when the target is a folder>\", \"settle_ms\": 3000, \"steps\": [{\"wait_ms\": 2000, \"look\": true, \"label\": \"intro\"}, {\"key\": \"Enter\"}, {\"wait_ms\": 1500, \"look\": true, \"label\": \"menu\"}, {\"key\": \"Right\", \"hold_ms\": 800, \"look\": true, \"label\": \"walking right\"}]} (steps as runtime_games_compare takes them: at most 100 with look, and 30 minutes of steps). Cover the intro, the menus and the first moments of play, and add steps as more of the game works. Open the side-by-side pictures each check names (original left, your build right) and fix what differs.";

/// The default steps: watch the start for a few seconds.
fn default_steps() -> Vec<Value> {
    vec![json!({"wait_ms": 3000, "look": true, "label": "3 s in"}), json!({"wait_ms": 5000, "look": true, "label": "8 s in"})]
}

/// The original's program: play.json's, else the target when it's a program file.
pub fn original_program(script: &PlayScript, target: &TargetRef) -> Option<PathBuf> {
    if let Some(p) = &script.original {
        return Some(p.clone());
    }
    match target {
        TargetRef::Local { path } if path.is_file() => Some(path.clone()),
        _ => None,
    }
}

/// The note for the builder from the comparison's result (the evidence's `result`).
pub fn note_from(result: &Value) -> (String, Vec<PathBuf>) {
    let mut lines = Vec::new();
    let mut artifacts = Vec::new();
    for row in result.get("checkpoints").and_then(Value::as_array).into_iter().flatten() {
        let label = row.get("checkpoint").and_then(Value::as_str).unwrap_or("?");
        let score = row.get("likeness").and_then(Value::as_f64).unwrap_or(0.0);
        let pair = row.get("side_by_side").and_then(Value::as_str).unwrap_or("");
        let dark = if row.get("mostly_dark").and_then(Value::as_bool) == Some(true) { ", mostly dark: look rather than trust the score" } else { "" };
        lines.push(format!("{label}: likeness {score:.0}{dark} ({pair})"));
        if !pair.is_empty() {
            artifacts.push(PathBuf::from(pair));
        }
    }
    let mut note = format!("Played the original and the build the same way. {}.", lines.join("; "));
    for key in ["original_stopped", "rebuild_stopped"] {
        if let Some(why) = result.get(key).and_then(Value::as_str) {
            note.push_str(&format!(" {why}"));
        }
    }
    if let Some(o) = result.get("overview").and_then(Value::as_str) {
        note.push_str(&format!(" All of them: {o}."));
        artifacts.push(PathBuf::from(o));
    }
    note.push_str(" Open the side-by-side pictures (original left, your build right) and fix what differs.");
    (note, artifacts)
}

/// Stops that are the person's or the computer's doing, not the build's: the person took the mouse
/// or keyboard, another window came to the front, or the game couldn't be brought to it.
const NOT_THE_BUILDS: [&str; 3] = ["person_moved_mouse", "lost_focus", "not_in_front"];

/// Whether an incomplete comparison says nothing about the build: the original stopped (for any
/// reason: it isn't the builder's), or the build's play was stopped by something other than the
/// build. A build that closed or crashed by itself is the build's.
pub fn not_the_builds(result: &Value) -> bool {
    let code = |key: &str| result.get(key).and_then(Value::as_str);
    match code("rebuild_stop") {
        // The build closed (or crashed) by itself: that's for the builder to fix, whatever else stopped.
        Some(c) if !NOT_THE_BUILDS.contains(&c) => false,
        Some(_) => true,
        None => code("original_stop").is_some(),
    }
}

/// Why a comparison is incomplete: fewer checkpoints compared than planned, or a game stopped.
pub fn incomplete(result: &Value) -> Option<String> {
    let planned = result.get("planned").and_then(Value::as_u64);
    let compared = result.get("compared").and_then(Value::as_u64).unwrap_or(0);
    let stopped: Vec<(&str, &str)> = [("original", "original_stopped"), ("build", "rebuild_stopped")]
        .into_iter()
        .filter_map(|(side, key)| result.get(key).and_then(Value::as_str).map(|w| (side, w)))
        .collect();
    let short = planned.is_some_and(|p| compared < p);
    if !short && stopped.is_empty() {
        return None;
    }
    let mut why = match planned {
        Some(p) => format!("The comparison is incomplete: {compared} of {p} checkpoints were compared."),
        None => "The comparison is incomplete.".to_string(),
    };
    for (side, words) in stopped {
        why.push_str(&format!(" The {side} stopped early: {words}"));
    }
    why.push_str(" Nothing past that point was checked, so this check can't pass. If your build stopped or closed early, fix that first.");
    Some(why)
}

/// The builder's own model, asked by checks: it looks at the play check's side-by-side pictures as
/// a player would (when it can see pictures), and audits High accuracy builds line by line.
pub struct Judge {
    pub slot: ModelSlot,
    pub prices: BTreeMap<String, Price>,
    /// Whether it can look at pictures: the play check asks it only then.
    pub sees_pictures: bool,
}

/// What the judge is told.
pub const JUDGE_SYSTEM: &str = "You compare a game with its rebuild. Each picture shows the original on the left and the rebuild on the right, at the same moment of play, after the same inputs. Judge them as a player would: the same screen, layout, art, colours, text, characters, camera and what is happening. A blank, black, garbled or wrong screen on one side is very unalike, even if both are dark. The two may be drawn at different sizes or stretched differently (the original may fill a wide screen): don't count size, stretching or black bars as differences. Be strict: 100 means a player couldn't tell them apart, 50 means clearly the same game but plainly different, under 30 means it doesn't look like the same game at that moment. Reply with JSON only, no other text: {\"checkpoints\": [{\"label\": \"...\", \"alike\": 0-100, \"differences\": \"what differs, briefly and concretely\"}], \"overall\": 0-100, \"summary\": \"the biggest differences, most important first\"}";

/// The judge's answer.
#[derive(Debug, Deserialize)]
pub struct Verdict {
    #[serde(default)]
    pub checkpoints: Vec<VerdictRow>,
    pub overall: f64,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Deserialize)]
pub struct VerdictRow {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub alike: f64,
    #[serde(default)]
    pub differences: String,
}

/// The verdict in a reply (its outermost JSON object), when it has one.
pub fn parse_verdict(text: &str) -> Option<Verdict> {
    let a = text.find('{')?;
    let b = text.rfind('}')?;
    let v: Verdict = serde_json::from_str(text.get(a..=b)?).ok()?;
    v.overall.is_finite().then_some(v)
}

/// The verdict in words for the builder.
pub fn verdict_words(v: &Verdict, bar: f64) -> String {
    let rows: Vec<String> = v
        .checkpoints
        .iter()
        .map(|r| {
            let d = r.differences.trim();
            if d.is_empty() { format!("{}: {:.0}", r.label, r.alike) } else { format!("{}: {:.0} ({d})", r.label, r.alike) }
        })
        .collect();
    let mut s = format!("Looking at the pictures, your model judged them {:.0}% alike overall (the bar is {bar:.0}%).", v.overall);
    if !v.summary.trim().is_empty() {
        s.push_str(&format!(" {}", v.summary.trim()));
    }
    if !rows.is_empty() {
        s.push_str(&format!(" Per checkpoint: {}.", rows.join("; ")));
    }
    s
}

impl Judge {
    /// One turn, no tools: the pictures in `blocks` and the question. Returns the reply's text, its
    /// usage and cost.
    pub fn ask(&mut self, blocks: Vec<Block>, stop: &Stop) -> Result<(String, Usage, Option<f64>), ToolError> {
        self.ask_with(JUDGE_SYSTEM, blocks, stop)
    }

    /// One turn, no tools, with `system` as its instructions.
    pub fn ask_with(&mut self, system: &str, blocks: Vec<Block>, stop: &Stop) -> Result<(String, Usage, Option<f64>), ToolError> {
        let messages = [Msg { role: Speaker::User, blocks }];
        let req = TurnRequest { system, messages: &messages, tools: &[], effort: self.slot.effort.unwrap_or_default(), max_tokens: 16_000, reasoning: None };
        let r = self.slot.model.turn(&req, &mut |_| {}, stop)?;
        let cost = crate::price::cost(&r.model, &r.usage, &self.prices, self.slot.local);
        let text = r
            .message
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok((text, r.usage, cost))
    }
}

/// Pictures the judge is shown in one request. Services cap pictures per request (Anthropic at
/// 100, local servers far fewer) and a model judges a handful more carefully than a hundred, so
/// a long play is judged a batch at a time.
pub const JUDGE_BATCH: usize = 10;

/// One request to the judge: its message, and how many pictures it holds.
pub struct JudgeBatch {
    pub blocks: Vec<Block>,
    pub pictures: usize,
}

/// The judge's messages: each checkpoint's label and its side-by-side picture, [`JUDGE_BATCH`]
/// checkpoints to a message.
fn judge_batches(root: &Path, result: &Value) -> Vec<JudgeBatch> {
    let mut shown = Vec::new();
    for row in result.get("checkpoints").and_then(Value::as_array).into_iter().flatten() {
        let label = row.get("checkpoint").and_then(Value::as_str).unwrap_or("?");
        let Some(pair) = row.get("side_by_side").and_then(Value::as_str) else { continue };
        let rel = relative(root, Path::new(pair));
        match crate::picture::read(root, &rel.to_string_lossy()) {
            Ok(img) => shown.push((label.to_string(), img)),
            Err(e) => log::warn!("The play check couldn't show {pair} to the judge: {}", e.message),
        }
    }
    let total = shown.len();
    let mut batches = Vec::new();
    let mut first = 1usize;
    let mut rest = shown.into_iter().peekable();
    while rest.peek().is_some() {
        let batch: Vec<(String, Block)> = rest.by_ref().take(JUDGE_BATCH).collect();
        let last = first.saturating_add(batch.len()).saturating_sub(1);
        let intro = if total <= JUDGE_BATCH {
            "Here are the checkpoints, in order. Original left, rebuild right.".to_string()
        } else {
            format!("Here are checkpoints {first}–{last} of {total}, in order. Original left, rebuild right.")
        };
        let pictures = batch.len();
        let mut blocks = vec![Block::Text { text: intro }];
        for (label, img) in batch {
            blocks.push(Block::Text { text: format!("Checkpoint \"{label}\":") });
            blocks.push(img);
        }
        batches.push(JudgeBatch { blocks, pictures });
        first = last.saturating_add(1);
    }
    batches
}

/// The verdicts of several batches as one: every row, an overall weighted by each batch's
/// pictures, and each batch's summary.
pub fn merge_verdicts(parts: Vec<(Verdict, usize)>) -> Option<Verdict> {
    let total: usize = parts.iter().map(|(_, n)| *n).sum();
    if total == 0 {
        return None;
    }
    let overall = parts.iter().fold(0.0, |s, (v, n)| s + v.overall * *n as f64) / total as f64;
    let many = parts.len() > 1;
    let summaries: Vec<String> = parts
        .iter()
        .enumerate()
        .filter(|(_, (v, _))| !v.summary.trim().is_empty())
        .map(|(i, (v, _))| if many { format!("({}) {}", i + 1, v.summary.trim()) } else { v.summary.trim().to_string() })
        .collect();
    let checkpoints = parts.into_iter().flat_map(|(v, _)| v.checkpoints).collect();
    Some(Verdict { checkpoints, overall, summary: summaries.join(" ") })
}

/// The judge's verdict on every batch, or why there isn't one; None when there's no judge.
fn judge_all(cx: &CheckCx, batches: Vec<JudgeBatch>) -> Option<Result<Verdict, String>> {
    let mut parts = Vec::new();
    for batch in batches {
        let text = match cx.judge(batch.blocks)? {
            Ok(text) => text,
            Err(e) => return Some(Err(format!(" Your model couldn't judge the pictures ({}), so look at them yourself.", e.message))),
        };
        match parse_verdict(&text) {
            Some(v) => parts.push((v, batch.pictures)),
            None => return Some(Err(" Your model's judgement of the pictures couldn't be read, so look at them yourself.".into())),
        }
    }
    merge_verdicts(parts).map(Ok)
}

pub struct PlayCheck;

impl Check for PlayCheck {
    fn id(&self) -> &'static str {
        PLAY
    }

    /// Games of a program on this computer, when the person turned it on.
    fn applies(&self, cx: &CheckCx) -> bool {
        cx.build_settings().play_check && matches!(cx.ws.manifest.target, TargetRef::Local { .. }) && craft_anything_platform::window::SUPPORTED
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let fail = |note: String| Ok(CheckResult::new(PLAY, cx.round, false, note));
        let file = cx.ws.app_dir().join(PLAY_FILE);
        let script: PlayScript = match std::fs::read_to_string(&file) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(s) => s,
                Err(e) => return fail(format!("app/{PLAY_FILE} can't be read: {e}. {PLAY_CONTRACT}")),
            },
            Err(_) => PlayScript::default(),
        };
        let Some(original) = original_program(&script, &cx.ws.manifest.target) else {
            return fail(format!(
                "There's no original program to play: the target is a folder. Name its program as \"original\" in app/{PLAY_FILE}. {PLAY_CONTRACT}"
            ));
        };
        let steps = if script.steps.is_empty() { default_steps() } else { script.steps.clone() };
        let dir = cx.ws.root.join("checks").join(format!("round-{}", cx.round)).join("play");
        let params = json!({
            "original": {"program": original, "args": script.args},
            "rebuild": {"build": true},
            "steps": steps,
            "settle_ms": script.settle_ms.unwrap_or(3000),
            "wait_secs": 60,
            "frames_dir": dir,
        });
        match cx.call("runtime_games_compare", params) {
            Ok(out) => {
                let v = out.to_json();
                let result = v.get("result").cloned().unwrap_or(Value::Null);
                let (mut note, artifacts) = note_from(&result);
                if script.steps.is_empty() {
                    note.push_str(&format!(" Only the start was watched: {PLAY_CONTRACT}"));
                }
                let mut passed = true;
                if let Some(why) = incomplete(&result) {
                    // Interrupted by the person or stopped by the original: nothing to fix in
                    // the build, so it isn't sent to fix it. It's said, and the next check plays again.
                    if not_the_builds(&result) {
                        let mut r = CheckResult::couldnt_check(PLAY, cx.round, format!("{why} {note}"));
                        r.artifacts = artifacts.into_iter().map(|a| relative(&cx.ws.root, &a)).collect();
                        return Ok(r);
                    }
                    note = format!("{why} {note}");
                    passed = false;
                } else {
                    let bar = cx.build_settings().picture_good_enough.unwrap_or(60.0);
                    match judge_all(cx, judge_batches(&cx.ws.root, &result)) {
                        Some(Ok(v)) => {
                            passed = v.overall >= bar;
                            note = format!("{} {note}", verdict_words(&v, bar));
                        }
                        Some(Err(why)) => note.push_str(&why),
                        None => {}
                    }
                }
                let mut r = CheckResult::new(PLAY, cx.round, passed, note);
                r.artifacts = artifacts.into_iter().map(|a| relative(&cx.ws.root, &a)).collect();
                Ok(r)
            }
            // The comparison didn't run at all, so it says nothing about the build. A play.json the
            // tool refused (too many looks) is the builder's to fix, and the note says so.
            Err(e) => {
                let fix = if e.code == ErrorCode::BadInput { format!(" Fix app/{PLAY_FILE}: {PLAY_CONTRACT}") } else { String::new() };
                Ok(CheckResult::couldnt_check(
                    PLAY,
                    cx.round,
                    format!(
                        "the original and the build couldn't be played side by side: {}{}{fix}",
                        e.message,
                        e.remediation.map(|r| format!(" {r}")).unwrap_or_default()
                    ),
                ))
            }
        }
    }
}

/// A path relative to the project when it's inside it.
fn relative(root: &Path, p: &Path) -> PathBuf {
    p.strip_prefix(root).map(Path::to_path_buf).unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_names_the_original_and_its_steps() {
        let s: PlayScript = serde_json::from_str(r#"{"version": 1, "original": "C:\\Games\\Old.exe", "steps": [{"key": "Enter", "look": true}]}"#).unwrap();
        assert_eq!(original_program(&s, &TargetRef::None), Some(PathBuf::from(r"C:\Games\Old.exe")));
        assert_eq!(s.steps.len(), 1);
        assert!(serde_json::from_str::<PlayScript>(r#"{"stepz": []}"#).is_err(), "a misspelt field says so");
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("Game.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let none = PlayScript::default();
        assert_eq!(original_program(&none, &TargetRef::Local { path: exe.clone() }), Some(exe), "a program target is played as it is");
        assert_eq!(original_program(&none, &TargetRef::Local { path: d.path().to_path_buf() }), None, "a folder needs play.json to name it");
        assert_eq!(default_steps().len(), 2);
    }

    #[test]
    fn the_note_names_each_checkpoint_and_its_pictures() {
        let result = json!({
            "checkpoints": [
                {"checkpoint": "start", "likeness": 99.4, "mostly_dark": true, "side_by_side": "checks/round-2/play/side-by-side-00.png"},
                {"checkpoint": "menu", "likeness": 61.2, "side_by_side": "checks/round-2/play/side-by-side-01.png"},
            ],
            "overview": "checks/round-2/play/overview.png",
            "rebuild_stopped": "The person moved the mouse, so playing stopped.",
        });
        let (note, artifacts) = note_from(&result);
        assert!(note.contains("start: likeness 99, mostly dark") && note.contains("menu: likeness 61 (checks/round-2/play/side-by-side-01.png)"), "{note}");
        assert!(note.contains("person moved the mouse") && note.contains("overview.png"), "{note}");
        assert_eq!(artifacts.len(), 3);
    }

    #[test]
    fn an_incomplete_comparison_is_never_a_pass() {
        let full = json!({"planned": 3, "compared": 3});
        assert_eq!(incomplete(&full), None);
        let short = json!({"planned": 12, "compared": 3, "original_stopped": "Another window came to the front, so playing stopped."});
        let why = incomplete(&short).unwrap();
        assert!(why.contains("3 of 12") && why.contains("The original stopped early: Another window"), "{why}");
        assert!(incomplete(&json!({"planned": 2, "compared": 2, "rebuild_stopped": "x"})).is_some(), "a stop alone is incomplete");
    }

    /// Opus's SCZ build was sent to fix "The person moved the mouse" and the original closing.
    /// Those say nothing about the build; the build closing by itself does.
    #[test]
    fn only_a_stop_that_is_the_builds_fails_the_build() {
        for not_build in [
            json!({"planned": 12, "compared": 3, "rebuild_stop": "person_moved_mouse"}),
            json!({"planned": 12, "compared": 3, "rebuild_stop": "lost_focus"}),
            json!({"planned": 12, "compared": 3, "original_stop": "game_closed"}),
            json!({"planned": 12, "compared": 3, "original_stop": "game_closed", "rebuild_stop": "person_moved_mouse"}),
        ] {
            assert!(not_the_builds(&not_build), "{not_build}");
        }
        for build in [
            json!({"planned": 12, "compared": 3, "rebuild_stop": "game_closed"}),
            json!({"planned": 12, "compared": 3, "original_stop": "person_moved_mouse", "rebuild_stop": "game_closed"}),
            json!({"planned": 12, "compared": 3}),
        ] {
            assert!(!not_the_builds(&build), "{build}");
        }
        let unlooked = CheckResult::couldnt_check(PLAY, 4, "The person moved the mouse.");
        assert!(unlooked.inconclusive && unlooked.passed && unlooked.note.starts_with("Couldn't check: The person moved the mouse."));
    }

    #[test]
    fn the_judges_verdict_is_read_from_its_reply() {
        let reply = "Here you go:\n```json\n{\"checkpoints\": [{\"label\": \"menu\", \"alike\": 20, \"differences\": \"the menu is missing\"}], \"overall\": 25, \"summary\": \"Nothing but a grey screen.\"}\n```";
        let v = parse_verdict(reply).unwrap();
        assert_eq!(v.overall, 25.0);
        let words = verdict_words(&v, 60.0);
        assert!(
            words.contains("25% alike overall (the bar is 60%)") && words.contains("menu: 20 (the menu is missing)") && words.contains("grey screen"),
            "{words}"
        );
        assert!(parse_verdict("I can't tell.").is_none());
        assert!(parse_verdict("{\"summary\": \"no score\"}").is_none(), "a verdict needs its overall score");
    }

    #[test]
    fn a_long_play_is_judged_in_batches_and_weighed_by_pictures() {
        let dir = tempfile::tempdir().unwrap();
        let picture = image::DynamicImage::new_rgb8(4, 3);
        let rows: Vec<Value> = (0..23)
            .map(|i| {
                let path = dir.path().join(format!("side-by-side-{i:02}.png"));
                picture.save(&path).unwrap();
                json!({"checkpoint": format!("look {i}"), "side_by_side": path})
            })
            .collect();
        let batches = judge_batches(dir.path(), &json!({ "checkpoints": rows }));
        assert_eq!(batches.iter().map(|b| b.pictures).collect::<Vec<_>>(), vec![10, 10, 3]);
        assert!(matches!(&batches[2].blocks[0], Block::Text { text } if text.contains("checkpoints 21–23 of 23")));
        assert_eq!(batches[2].blocks.iter().filter(|b| matches!(b, Block::Image { .. })).count(), 3);

        let v = |overall: f64, summary: &str| Verdict { checkpoints: vec![], overall, summary: summary.into() };
        let merged = merge_verdicts(vec![(v(80.0, "close"), 10), (v(80.0, ""), 10), (v(20.0, "the street is missing"), 3)]).unwrap();
        assert!((merged.overall - 72.17).abs() < 0.01, "{}", merged.overall);
        assert_eq!(merged.summary, "(1) close (3) the street is missing");
        assert!(merge_verdicts(vec![]).is_none());
    }
}

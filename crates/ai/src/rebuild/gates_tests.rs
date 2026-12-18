//! High accuracy's gates (`gates.rs`), through a check round and on their own.

use super::gates::{self, GateRecord};
use super::kinds::*;
use super::tests::check_worker;
use craft_anything_engine::workspace::{CheckResult, Score, TargetRef, Workspace};
use craft_anything_evidence::ToolError;

/// Passes once app/ok.txt exists (so it fails on an empty app), scoring app/speed.txt.
struct Scored;

impl Check for Scored {
    fn id(&self) -> &'static str {
        "scored"
    }
    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let app = cx.ws.app_dir();
        let built = app.join("ok.txt").is_file();
        let speed: f64 = std::fs::read_to_string(app.join("speed.txt")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0.0);
        Ok(CheckResult { scores: vec![Score::higher("speed", speed)], ..CheckResult::new(self.id(), cx.round, built, "scored the build") })
    }
}

/// Passes whatever it is given: a check that can't fail.
struct Blind;

impl Check for Blind {
    fn id(&self) -> &'static str {
        "blind"
    }
    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        Ok(CheckResult::new(self.id(), cx.round, true, "looked"))
    }
}

struct Kind;

impl TargetKind for Kind {
    fn id(&self) -> &'static str {
        "gated"
    }
    fn words(&self) -> KindWords {
        KindWords { button: "Build it", icon: "code", ready: "It's ready", change_hint: "Ask for a change" }
    }
    fn detect(&self, _cx: &DetectCx) -> Option<u32> {
        Some(1000)
    }
    fn default_stack(&self, _cx: &DetectCx) -> &'static str {
        "Scripted stack"
    }
    fn goal(&self) -> &'static str {
        "a gated app"
    }
    fn checks(&self, _ws: &Workspace) -> Vec<Box<dyn Check>> {
        vec![Box::new(Scored), Box::new(Blind)]
    }
}

fn built(ws: &Workspace, speed: f64) {
    std::fs::create_dir_all(ws.app_dir()).unwrap();
    std::fs::write(ws.app_dir().join("ok.txt"), "ok").unwrap();
    std::fs::write(ws.app_dir().join("speed.txt"), speed.to_string()).unwrap();
}

#[test]
fn high_accuracy_counts_a_pass_only_from_a_check_that_can_fail_and_holds_scores_to_their_best() {
    let d = tempfile::tempdir().unwrap();
    let ws = Workspace::create(d.path(), "App", "The same app", TargetRef::Local { path: d.path().join("app.exe") }).unwrap();
    built(&ws, 10.0);

    // Off: no gates, no record.
    let off = check_worker(&ws, true);
    let plain = off.run_checks(&ws, &Kind, 1).unwrap();
    assert!(plain.iter().all(|r| r.good(0.0)), "{plain:?}");
    assert!(!ws.records_dir().join(gates::GATES_FILE).exists());

    let w = check_worker(&ws, true);
    w.engine.session().settings.accurate_mode = true;
    let first = w.run_checks(&ws, &Kind, 2).unwrap();
    let (scored, blind) = (&first[0], &first[1]);
    assert!(scored.good(0.0), "fails on an empty app, so its pass counts: {scored:?}");
    assert!(!blind.good(0.0), "passes on an empty app too, so its pass doesn't: {blind:?}");
    assert!(blind.failed_claims().any(|c| c.title == gates::UNPROVEN_CLAIM));
    let record = GateRecord::load(&ws.records_dir().join(gates::GATES_FILE));
    assert!(record.proven.contains_key("scored") && !record.proven.contains_key("blind"), "{record:?}");
    assert!(record.twinned.contains("scored"), "its first pass with scores ran twice");
    assert_eq!(record.best.get("scored/speed"), Some(&10.0));

    // Worse than its best: not a pass, and it says so first.
    built(&ws, 7.0);
    let worse = w.run_checks(&ws, &Kind, 3).unwrap().remove(0);
    assert!(!worse.passed && worse.note.starts_with("Worse than its best"), "{}", worse.note);
    // Better: a pass, and the new best.
    built(&ws, 12.0);
    assert!(w.run_checks(&ws, &Kind, 4).unwrap()[0].passed);
    assert_eq!(GateRecord::load(&ws.records_dir().join(gates::GATES_FILE)).best.get("scored/speed"), Some(&12.0));
}

#[test]
fn a_score_within_its_noise_is_no_worse_and_lower_can_be_better() {
    let mut record = GateRecord::default();
    let mut held = GateRecord::default();
    let at = |scores: Vec<Score>| CheckResult { scores, ..CheckResult::new("c", 1, true, "") };
    assert_eq!(gates::ratchet(&at(vec![Score::higher("likeness", 0.9), Score::lower("pixels", 100.0)]), &mut record, &mut held, false).0, vec![]);
    record.noise.insert("c/likeness".into(), 0.05);
    assert!(gates::ratchet(&at(vec![Score::higher("likeness", 0.86)]), &mut record, &mut held, false).0.is_empty(), "within its noise");
    assert_eq!(gates::ratchet(&at(vec![Score::higher("likeness", 0.8)]), &mut record, &mut held, false).0.len(), 1, "past its noise");
    assert_eq!(gates::ratchet(&at(vec![Score::lower("pixels", 150.0)]), &mut record, &mut held, false).0.len(), 1, "more pixels differ: worse");
    assert!(gates::ratchet(&at(vec![Score::lower("pixels", 40.0)]), &mut record, &mut held, false).0.is_empty());
    assert_eq!(record.best.get("c/pixels"), Some(&40.0), "fewer is the new best");
    assert_eq!(record.best.get("c/likeness"), Some(&0.9), "a worse round never lowers the best");
    // The same score summed another way, a last bit lower, is the same, with no noise known.
    let share = 0.114_337_228_861_355_13_f64;
    assert!(gates::ratchet(&at(vec![Score::higher("share", share)]), &mut record, &mut held, false).0.is_empty());
    assert!(gates::ratchet(&at(vec![Score::higher("share", share - 2e-17)]), &mut record, &mut held, false).0.is_empty(), "rounding isn't worse");
    assert_eq!(gates::ratchet(&at(vec![Score::higher("share", share - 1e-4)]), &mut record, &mut held, false).0.len(), 1, "a real drop is");
}

#[test]
fn held_out_cases_are_scored_but_never_shown() {
    let names: Vec<String> = (0..60).map(|i| format!("case-{i:02}")).collect();
    let hidden: Vec<&String> = names.iter().filter(|n| gates::held_out("c", n)).collect();
    assert!(!hidden.is_empty() && hidden.len() < names.len(), "some, not all");
    let mut r = CheckResult {
        scores: names.iter().map(|n| Score::higher(n, 1.0)).collect(),
        ..CheckResult::new("c", 1, true, names.iter().map(|n| format!("{n}: ok")).collect::<Vec<_>>().join("\n"))
    };
    gates::hide_held_out(&mut r);
    for n in &hidden {
        assert!(!r.scores.iter().any(|s| &&s.name == n) && !r.note.contains(n.as_str()), "{n} shown");
    }
    assert_eq!(r.scores.len(), names.len() - hidden.len());
    // A held-out regression fails the round without naming the case.
    let mut record = GateRecord::default();
    let mut held = GateRecord::default();
    let at = |v: f64| CheckResult { scores: names.iter().map(|n| Score::higher(n, v)).collect(), ..CheckResult::new("c", 1, true, "") };
    gates::ratchet(&at(1.0), &mut record, &mut held, true);
    assert!(record.best.keys().all(|k| !hidden.iter().any(|n| k.ends_with(n.as_str()))), "their best is kept elsewhere");
    let mut worse = at(0.5);
    let (shown, hid) = gates::ratchet(&worse, &mut record, &mut held, true);
    gates::mark_regressions(&mut worse, &shown, hid);
    assert!(!worse.passed && hid == hidden.len() && !hidden.iter().any(|n| worse.note.contains(n.as_str())), "{}", worse.note);
}

#[test]
fn the_first_divergence_leads_and_a_report_supplies_it() {
    assert_eq!(gates::first_difference("a\nb\nc", "a\nb\nc"), None);
    assert_eq!(gates::first_difference("a\nb\nc", "a\nx\nc"), Some((2, "\"b\"".into(), "\"x\"".into())));
    assert_eq!(gates::first_difference("a\nb", "a"), Some((2, "\"b\"".into(), "nothing".into())));

    let d = tempfile::tempdir().unwrap();
    let report = d.path().join(project_check::REPORT_FILE);
    std::fs::write(
        &report,
        r#"{"scores":[{"name":"boot ticks","value":3402,"better":"lower","noise":2},{"name":"","value":1},{"name":"x","value":"no"}],
            "first_divergence":{"at":"trap $A11E","expected":"$0000","got":"$FFFF"}}"#,
    )
    .unwrap();
    let project_check::Report { scores, divergence, couldnt_judge } = project_check::read_report(&report);
    assert_eq!(couldnt_judge, None);
    assert_eq!(scores.len(), 1, "unnamed and non-numeric scores are dropped");
    assert!(scores[0].lower_is_better && scores[0].noise == Some(2.0));
    let mut r = CheckResult { divergence, ..CheckResult::new("c", 1, false, "It failed.") };
    gates::lead_with_divergence(&mut r);
    assert!(r.note.starts_with("First divergence from the original: at trap $A11E") && r.note.ends_with("It failed."), "{}", r.note);
}

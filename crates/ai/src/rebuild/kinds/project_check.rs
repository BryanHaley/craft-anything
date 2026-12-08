//! The person's own check ([`craft_anything_engine::workspace::ProjectCheck`]): a command line they
//! set for a project (in the app's project panel, or with `project_check_set`), run in the
//! project's folder in every check round, which passes when it exits 0. For what Craft Anything
//! can't judge itself, such as a test program booted in an emulator. The builder isn't offered the
//! tool that sets it, so it can't lower the bar it's held to.

use super::*;
use craft_anything_engine::workspace::{Divergence, Score};

/// The most lines of the command's output the builder is shown (the end, where a test run sums up).
const SHOWN_LINES: usize = 80;

pub struct ProjectCommandCheck;

impl ProjectCommandCheck {
    pub const ID: &'static str = "project-check";
}

impl Check for ProjectCommandCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn applies(&self, cx: &CheckCx) -> bool {
        cx.ws.manifest.check.as_ref().is_some_and(|c| !c.command.trim().is_empty())
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let Some(check) = cx.ws.manifest.check.clone() else {
            return Ok(CheckResult::couldnt_check(Self::ID, round, "This project has no check of its own."));
        };
        let stop = cx.stop();
        stop.check()?;
        cx.say(&format!("Running your check: {}", check.command));
        let limit = Duration::from_secs(u64::from(check.minutes.max(1)) * 60);
        let timeout = stop.time_left().map_or(limit, |left| limit.min(left));
        let s = stop.clone();
        use craft_anything_engine::tools::build_tools::{utf8_output, with_tool_homes};
        let homes = cx.tool_homes();
        let began = std::time::SystemTime::now();
        // What the check may report besides its exit status (scores, where it first parts from
        // the original), read after it ends: High accuracy's gates use them.
        let report = cx.ws.checks_dir().join(format!("round-{round}")).join(REPORT_FILE);
        let _ = std::fs::remove_file(&report);
        if let Some(dir) = report.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut process = with_tool_homes(utf8_output(craft_anything_platform::process::shell(&check.command)), &homes).env("CRAFT_CHECK_REPORT", &report);
        if cx.sabotage {
            process = process.env("CRAFT_SABOTAGE", "1");
        }
        if let Some(dir) = cx.holdout_dir() {
            let _ = std::fs::create_dir_all(&dir);
            process = process.env("CRAFT_HOLDOUT_DIR", dir);
        }
        let ran = process
            .cwd(&cx.ws.root)
            .timeout(timeout)
            // A test program may say nothing for a long while (an emulator booting): only the
            // check's own limit applies.
            .idle_timeout(timeout)
            .stdout_cap(8 << 20)
            .cancel_when(move || s.paused())
            .run();
        // A check stopped by a pause or its limit leaves the machines it booted running (qvm's
        // supervisor outlives it): the System 6 check paused mid-round left one holding the ROM
        // file, and the next round failed deleting it before it built anything.
        let stopped_early = match &ran {
            Ok(o) => !o.success && o.code.is_none(),
            Err(e) => matches!(e.code, ErrorCode::Cancelled | ErrorCode::TimedOut),
        };
        if stopped_early {
            let left = cx.stop_machines_since(&check.command, began);
            if !left.is_empty() {
                cx.say(&format!("Stopped the emulated machines your check left running: {}", left.join(", ")));
            }
        }
        Ok(match ran {
            Ok(o) => {
                let out = format!("{}{}", o.stdout_text(), o.stderr_text());
                let tail = tail(&out, SHOWN_LINES);
                let how = match (o.success, o.code) {
                    (true, _) => "passed".to_string(),
                    (false, Some(code)) => format!("failed (exit status {code})"),
                    (false, None) => "failed (it was stopped)".to_string(),
                };
                let (scores, divergence) = read_report(&report);
                CheckResult {
                    scores,
                    divergence,
                    ..CheckResult::new(
                        Self::ID,
                        round,
                        o.success,
                        format!("The person's own check `{}` {how}. The end of what it printed:\n{tail}", check.command),
                    )
                }
            }
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            // A command that couldn't run, or ran past its limit, is a failed check with its
            // reason, so the builder and the person see why.
            Err(e) => CheckResult::new(
                Self::ID,
                round,
                false,
                format!(
                    "The person's own check `{}` didn't finish: {}{}",
                    check.command,
                    e.message,
                    e.remediation.map(|r| format!(" {r}")).unwrap_or_default()
                ),
            ),
        })
    }
}

/// The file a person's check may write what it measured to, in its round's checks folder; its
/// path is in the check's `CRAFT_CHECK_REPORT`. JSON: `{"scores": [{"name", "value",
/// "better": "lower" | "higher", "noise"}], "first_divergence": {"at", "expected", "got"}}`, every
/// part optional.
pub const REPORT_FILE: &str = "check-report.json";

/// The scores and first divergence in a check's report; none when it wrote none or it can't be read.
pub fn read_report(path: &std::path::Path) -> (Vec<Score>, Option<Divergence>) {
    let Some(v) = std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { return (Vec::new(), None) };
    let scores = v
        .get("scores")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let name = s.get("name")?.as_str()?.trim();
            let value = s.get("value")?.as_f64()?;
            (!name.is_empty() && value.is_finite()).then(|| Score {
                name: name.to_string(),
                value,
                lower_is_better: s.get("better").and_then(Value::as_str) == Some("lower"),
                noise: s.get("noise").and_then(Value::as_f64).filter(|n| n.is_finite() && *n >= 0.0),
            })
        })
        .collect();
    let text = |d: &Value, k: &str| d.get(k).map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string));
    let divergence = v.get("first_divergence").and_then(|d| Some(Divergence { at: text(d, "at")?, expected: text(d, "expected")?, got: text(d, "got")? }));
    (scores, divergence)
}

/// The last `n` lines of `out` that have something on them.
fn tail(out: &str, n: usize) -> String {
    let mut lines: Vec<&str> = out.lines().rev().filter(|l| !l.trim().is_empty()).take(n).collect();
    lines.reverse();
    lines.join("\n")
}

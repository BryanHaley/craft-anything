//! The code standards every build is held to: CODE-STANDARDS.md, written into the project for
//! the builder at the start of each run, and the lint check that requires their rulesets after
//! the build (the same run as the builder's `build_lint_run`).

use super::*;
use craft_anything_engine::lint::{self, Run};
use craft_anything_engine::tools::build_lint::{LINT_LIMIT, advice, conf_dir};
use craft_anything_engine::workspace::CODE_STANDARDS;
use std::sync::Arc;

/// The standards, written from what reviews of real rebuilds found (see the file).
const STANDARDS: &str = include_str!("../standards.md");
/// Findings named in a failed check's note (the builder lists the rest with `build_lint_run`).
const NAMED: usize = 8;

/// The whole file: the standards, then the lint rulesets as they're run.
pub fn standards() -> String {
    format!("{}\n{}", STANDARDS.trim_end(), lint::rules_markdown())
}

/// Write CODE-STANDARDS.md into the project, replacing an older copy, so the builder always reads
/// the standards this version of Craft Anything checks.
pub fn write_standards(ws: &Workspace) -> Result<(), ToolError> {
    craft_anything_engine::project::write_atomic(&ws.records_dir().join(CODE_STANDARDS), standards().as_bytes())
}

/// The app's own code passes the lint rulesets. Code no linter here can read is said, not failed.
pub struct LintCheck;

impl Check for LintCheck {
    fn id(&self) -> &'static str {
        CheckResult::LINT
    }
    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let stop = cx.stop();
        let timeout = stop.time_left().map_or(LINT_LIMIT, |left| left.min(LINT_LIMIT));
        let paused = stop.clone();
        let run = Run { timeout, cancel: Arc::new(move || paused.paused()), conf_dir: conf_dir(cx.ws), clang_tidy: true, compiler: None };
        let mut report = lint::lint(&cx.ws.app_dir(), &run);
        cx.cite_check(&mut report);
        stop.check()?;
        let unlinted = if report.unlinted.is_empty() { String::new() } else { format!(" Not linted: {}.", report.unlinted.join("; ")) };
        if report.passed() {
            let ran = if report.ran.is_empty() { "No Rust, C or C++ code to lint.".to_string() } else { format!("Lint passed: {}.", report.ran.join(", ")) };
            return Ok(CheckResult::new(self.id(), cx.round, true, format!("{ran}{unlinted}")));
        }
        let first: Vec<String> = report.findings.iter().take(NAMED).map(|f| format!("{}:{} [{}] {}", f.file, f.line, f.rule, f.message)).collect();
        let note = format!(
            "{} lint findings against CODE-STANDARDS.md ({}). First: {}. {} build_lint_run lists them all.{unlinted}",
            report.total,
            report.summary(),
            first.join("; "),
            advice(&report)
        );
        Ok(CheckResult::new(self.id(), cx.round, false, note))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_standards_carry_the_rulesets_and_the_reviewed_lessons() {
        let s = standards();
        for part in [
            "## 1. The original is the specification",
            "TRAPFRAME + 1",
            "## Lints",
            "clippy::unwrap_used",
            "modernize-use-nullptr",
            "-Wimplicit-fallthrough",
            "`build_lint_run` passes",
        ] {
            assert!(s.contains(part), "{part}");
        }
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Snake", "A snake game", TargetRef::None).unwrap();
        std::fs::write(ws.records_dir().join(CODE_STANDARDS), "old").unwrap();
        write_standards(&ws).unwrap();
        assert_eq!(std::fs::read_to_string(ws.records_dir().join(CODE_STANDARDS)).unwrap(), s, "an older copy is replaced");
        assert!(ws.is_own_record(&ws.records_dir().join(CODE_STANDARDS)), "the builder can't change it");
    }
}

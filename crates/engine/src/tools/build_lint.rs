//! `build_lint_run`: the builder runs the code standards' lint rulesets (crate::lint) on its app,
//! the same ones the rebuild's lint check requires after each build.

use super::build_tools::workspace;
use super::interaction_tools::approve;
use crate::lint::{self, Report, Run};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::Workspace;
use craft_anything_evidence::{ErrorCode, ToolError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// The most findings one call lists (`offset` pages through the rest).
const PAGE: usize = 30;
/// How long the linters may take together.
pub const LINT_LIMIT: Duration = Duration::from_secs(20 * 60);

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "build_lint_run",
        title: "Lint the app's code",
        summary: "Lint the app's code with the code standards' rulesets, as the check after each build does. Clippy (every warning an error) for each Cargo project; clang-tidy, or else the compiler's warnings as errors, for C and C++ (CODE-STANDARDS.md lists the rules). The same check runs after each build and a build with findings doesn't pass. Returns the count for each rule first, then the findings (file, line, rule, message), paged with offset; rule narrows them to one rule. Code that couldn't be linted (no linter installed) is listed, not failed.",
        beginner: "Checks the code against the project's code standards.",
        toolset: Toolset::Build,
        effects: Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM).union(Effects::EXECUTES_FOREIGN_CODE),
        requires: Requires::Nothing,
        input_schema: schema_of::<LintParams>,
        run: build_lint_run,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LintParams {
    /// Only this rule's findings, as `by_rule` names it.
    #[serde(default)]
    pub rule: Option<String>,
    /// Findings to skip (the next page).
    #[serde(default)]
    pub offset: Option<usize>,
}

/// Where Clippy's settings for a project's lint runs are kept: a folder of Craft Anything's in
/// the project, never the app.
pub fn conf_dir(ws: &Workspace) -> std::path::PathBuf {
    ws.root.join("checks").join("lint-settings")
}

/// What a fix needs to know, after a run with findings.
pub fn advice(report: &Report) -> &'static str {
    if report.ran.iter().any(|r| r.starts_with("Clippy")) {
        "Fix what each finding points at. Many Rust findings are fixed mechanically: run `cargo clippy --fix --allow-dirty` in that project with build_command_run, then lint again and fix the rest by hand. An exception the original forces is written #[expect(lint, reason = \"...\")] with the evidence; dead code is deleted, never excepted."
    } else {
        "Fix what each finding points at. An exception the original forces is written // NOLINT(check): reason, with the evidence; unused code is deleted, never excepted."
    }
}

fn build_lint_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LintParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    approve(ctx, "Bash", &json!({"command": "cargo clippy"}))?.map_err(|why| ToolError::new(ErrorCode::ConsentRequired, why))?;
    let cancel = ctx.cancel.clone();
    ctx.report(None, "Linting the app's code…");
    let run = Run { timeout: LINT_LIMIT, cancel: Arc::new(move || cancel.is_cancelled()), conf_dir: conf_dir(&ws), clang_tidy: true, compiler: None };
    let report = lint::lint(&ws.app_dir(), &run);
    let chosen: Vec<&lint::Finding> = report.findings.iter().filter(|f| p.rule.as_deref().is_none_or(|r| f.rule == r)).collect();
    let offset = p.offset.unwrap_or(0);
    let page: Vec<&&lint::Finding> = chosen.iter().skip(offset).take(PAGE).collect();
    let mut v = json!({
        "passed": report.passed(),
        "total": report.total,
        "by_rule": report.by_rule,
        "findings": page,
        "ran": report.ran,
    });
    if !report.unlinted.is_empty() {
        v["unlinted"] = json!(report.unlinted);
    }
    if offset + page.len() < chosen.len() {
        v["next_offset"] = json!(offset + page.len());
    }
    if report.total > report.findings.len() {
        v["note"] = json!(format!("Only the first {} findings are kept; fix these and lint again for the rest.", report.findings.len()));
    }
    if !report.passed() {
        v["fix"] = json!(advice(&report));
    }
    Ok(ToolOutput::Value(v))
}

#[cfg(test)]
mod tests {
    use crate::inbox::InboxDir;
    use crate::workspace::{TargetRef, Workspace};
    use crate::{CallOptions, Caller, Consent, Engine};
    use serde_json::json;
    use std::sync::Arc;

    /// A project with only a web page: nothing to lint, so it passes with nothing run.
    #[test]
    fn an_app_with_nothing_to_lint_passes() {
        let mut s = crate::testing::session();
        let ws = Workspace::create(&s.config_dir(), "Page", "A page", TargetRef::None).unwrap();
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        std::fs::write(ws.app_dir().join("index.html"), "<p>hi</p>").unwrap();
        s.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        let e = Engine::new(s);
        let v = e.call("build_lint_run", json!({}), CallOptions::new(Caller::Mcp).with_consent(Consent::Granted)).unwrap().to_json()["result"].clone();
        assert_eq!(v["passed"], true, "{v}");
        assert_eq!(v["total"], 0);
        assert!(v["ran"].as_array().unwrap().is_empty());
    }
}

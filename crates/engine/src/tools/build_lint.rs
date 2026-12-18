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
use std::collections::{BTreeMap, BTreeSet};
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
        summary: "Lint the app's code with the code standards' rulesets, as the check after each build does. Clippy (every warning an error) for each Cargo project; clang-tidy, or else the compiler's warnings as errors, for C and C++ (CODE-STANDARDS.md lists the rules). The same check runs after each build and a build with findings doesn't pass. Returns the count for each rule and for each file first, then the findings (file, line, rule, message), paged with offset; rule narrows them to one rule, file to one file or folder (`kernel/src/bio.rs`, `kernel/`). In Deep mode a constant on a line citing an address of the open original (`// $408006FE`), or a table under a comment citing one, that is a digit or bit off the original's is a finding too. Code that couldn't be linted (no linter installed) is listed, not failed.",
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
    /// Only the findings in this file, or under this folder, as `by_file` names them
    /// (`kernel/src/bio.rs`, `kernel/`).
    #[serde(default)]
    pub file: Option<String>,
    /// Findings to skip (the next page).
    #[serde(default)]
    pub offset: Option<usize>,
}

/// Where Clippy's settings for a project's lint runs are kept: a folder of Craft Anything's in
/// the project, never the app.
pub fn conf_dir(ws: &Workspace) -> std::path::PathBuf {
    ws.checks_dir().join("lint-settings")
}

/// What a fix needs to know, after a run with findings.
pub fn advice(report: &Report) -> &'static str {
    if report.ran.iter().any(|r| r.starts_with("Clippy")) {
        "Fix what each finding points at. Many Rust findings are fixed mechanically: run `cargo clippy --fix --allow-dirty` in that project with build_command_run, then lint again and fix the rest by hand. An exception the original forces is written #[expect(lint, reason = \"...\")] with the evidence; dead code is deleted, never excepted."
    } else {
        "Fix what each finding points at. An exception the original forces is written // NOLINT(check): reason, with the evidence; unused code is deleted, never excepted."
    }
}

/// The findings of one rule, in one file or folder, or all. A folder matches what's under it, with
/// or without a trailing `/`; `\` is read as `/`.
fn select<'a>(findings: &'a [lint::Finding], rule: Option<&str>, file: Option<&str>) -> Vec<&'a lint::Finding> {
    let file = file.map(|f| f.trim().replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_string());
    findings
        .iter()
        .filter(|f| rule.is_none_or(|r| f.rule == r))
        .filter(|f| file.as_deref().is_none_or(|want| f.file == want || f.file.starts_with(&format!("{want}/"))))
        .collect()
}

/// How many findings each file has, most first. A builder wrote its own lint script for this,
/// and with it the old rules, so its count went on including a rule the check no longer applies.
/// Only the findings asked for count: FDNY's builder linted match/Genesis.dll/src and was shown
/// D3DDrv's files at the top.
fn by_file<'a>(findings: impl IntoIterator<Item = &'a lint::Finding>) -> Vec<Value> {
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for f in findings {
        *counts.entry(f.file.as_str()).or_default() += 1;
    }
    let mut rows: Vec<(&str, usize)> = counts.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    rows.into_iter().map(|(file, n)| json!({"file": file, "findings": n})).collect()
}

/// The C files each split's hybrid.json builds, by split folder (`match/<module>`), as paths
/// relative to the app; a split without one is absent. FDNY's D3DDrv had 32 C files in src/ and
/// built 19: the lint's top findings were in two of the other 13.
fn split_sources(app: &std::path::Path) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    let Ok(dirs) = std::fs::read_dir(app.join(SPLIT)) else { return out };
    for d in dirs.flatten() {
        let Ok(text) = std::fs::read_to_string(d.path().join("hybrid.json")) else { continue };
        let Ok(record) = serde_json::from_str::<Value>(&text) else { continue };
        let split = format!("{SPLIT}/{}", d.file_name().to_string_lossy());
        let sources = record["functions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f["source"].as_str())
            .filter_map(|s| std::path::Path::new(s).strip_prefix(app).ok().map(|r| r.to_string_lossy().replace('\\', "/")))
            .collect();
        out.insert(split, sources);
    }
    out
}

/// A C file in a split with a hybrid.json that isn't among the files it builds.
fn not_built(built: &BTreeMap<String, BTreeSet<String>>, file: &str) -> bool {
    let c = [".c", ".cpp", ".cc", ".cxx"].iter().any(|x| file.to_ascii_lowercase().ends_with(x));
    c && built.iter().any(|(split, sources)| file.starts_with(&format!("{split}/")) && !sources.contains(file))
}

/// The folder a split's own C is written in (`match/<module>/`), as the hybrid build names it.
const SPLIT: &str = "match";

/// What a lint covers: a split's `match/` when the app has one and the call names nothing outside
/// it, since the rest of such an app is the person's source the builder adapts from (FDNY's
/// builder spent 129 s linting the original engine, its own C lost among those findings);
/// otherwise the whole app. A folder (or a file's folder) named inside `match/` is linted alone:
/// FDNY's builder linted match/Genesis.dll/src, the whole of match/ was linted, its first 300
/// findings kept were D3DDrv's, and Genesis's were cut before it saw any. Returns the folder, and
/// the prefix its findings' paths need.
fn lint_scope(app: &std::path::Path, file: Option<&str>) -> (std::path::PathBuf, Option<String>) {
    let file = file.map(|f| f.trim().replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_string());
    let inside = file.as_deref().is_none_or(|f| f == SPLIT || f.starts_with(&format!("{SPLIT}/")));
    if !(inside && app.join(SPLIT).is_dir()) {
        return (app.to_path_buf(), None);
    }
    let named = file.filter(|f| f != SPLIT && !f.split('/').any(|p| p == ".."));
    let folder = named.and_then(|f| {
        let at = app.join(&f);
        if at.is_dir() { Some(f) } else { f.rsplit_once('/').map(|(d, _)| d.to_string()).filter(|d| app.join(d).is_dir()) }
    });
    match folder {
        Some(f) => (app.join(&f), Some(f)),
        None => (app.join(SPLIT), Some(SPLIT.to_string())),
    }
}

/// A file or folder as the findings name it, relative to the app: one given from the project
/// (`rebuild/match/M/src`, with the app folder's own name first) or as a whole path is made
/// relative to the app. FDNY's builder asked for `rebuild/match/D3DDrv.dll/src`, which matched no
/// finding and lint_scope didn't read as under `match/`, so the whole app was linted again.
fn in_app(app: &std::path::Path, file: &str) -> String {
    let f = file.trim().replace('\\', "/");
    let app_path = app.to_string_lossy().replace('\\', "/");
    let app_path = app_path.trim_end_matches('/');
    if let Some(rest) = f.strip_prefix(app_path).filter(|r| r.is_empty() || r.starts_with('/')) {
        return rest.trim_start_matches('/').to_string();
    }
    let f = f.trim_start_matches("./");
    match app.file_name().map(|n| n.to_string_lossy().into_owned()) {
        Some(name) => f.strip_prefix(&format!("{name}/")).unwrap_or(f).to_string(),
        None => f.to_string(),
    }
}

fn build_lint_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LintParams = parse_params(params)?;
    let ws = workspace(ctx)?;
    let file = p.file.as_deref().map(|f| in_app(&ws.app_dir(), f));
    approve(ctx, "Bash", &json!({"command": "cargo clippy"}))?.map_err(|why| ToolError::new(ErrorCode::ConsentRequired, why))?;
    let cancel = ctx.cancel.clone();
    ctx.report(None, "Linting the app's code…");
    let run = Run { timeout: LINT_LIMIT, cancel: Arc::new(move || cancel.is_cancelled()), conf_dir: conf_dir(&ws), clang_tidy: true, compiler: None };
    let (root, prefix) = lint_scope(&ws.app_dir(), file.as_deref());
    let mut report = lint::lint(&root, &run);
    crate::cited::add_to(&mut report, &root, &crate::cited::originals(ctx.session));
    if let Some(prefix) = &prefix {
        for f in &mut report.findings {
            f.file = format!("{prefix}/{}", f.file);
        }
    }
    let chosen = select(&report.findings, p.rule.as_deref(), file.as_deref());
    let offset = p.offset.unwrap_or(0);
    let page: Vec<&&lint::Finding> = chosen.iter().skip(offset).take(PAGE).collect();
    let mut v = json!({
        "passed": report.passed(),
        "total": report.total,
        "by_rule": report.by_rule,
        "by_file": by_file(chosen.iter().copied()),
        "findings": page,
        "ran": report.ran,
    });
    if !report.unlinted.is_empty() {
        v["unlinted"] = json!(report.unlinted);
    }
    if prefix.is_some() {
        let built = split_sources(&ws.app_dir());
        let mut unbuilt = 0;
        for row in v["by_file"].as_array_mut().into_iter().flatten() {
            if row["file"].as_str().is_some_and(|f| not_built(&built, f)) {
                row["built"] = json!(false);
                unbuilt += 1;
            }
        }
        if unbuilt > 0 {
            v["not_built"] = json!(format!(
                "{unbuilt} of these files (built: false) are in a split that has a hybrid.json but aren't among its functions' sources, so no build compiles them and their findings don't touch the match: earlier versions, or the split's own units."
            ));
        }
    }
    if let Some(prefix) = prefix {
        v["scope"] = json!(format!(
            "Linted {prefix}/ only: the C you write for the split. The rest of the app is the person's source, which you adapt from; name a file or folder outside {prefix}/ to lint it."
        ));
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

    fn finding(file: &str, rule: &str) -> crate::lint::Finding {
        crate::lint::Finding { file: file.into(), line: 1, rule: rule.into(), message: String::new() }
    }

    /// Findings by file, most first, and narrowed to a file or a folder (not a name that only
    /// starts the same), alone or with a rule.
    #[test]
    fn findings_are_counted_by_file_and_narrowed_to_one() {
        let all = [
            finding("kernel/src/bio.rs", "clippy::a"),
            finding("kernel/src/bio.rs", "clippy::b"),
            finding("kernel/src/bio_extra.rs", "clippy::a"),
            finding("host/src/main.rs", "clippy::a"),
        ];
        let rows = super::by_file(&all);
        assert_eq!(rows[0], json!({"file": "kernel/src/bio.rs", "findings": 2}));
        assert_eq!(rows.len(), 3);
        let files = |v: Vec<&crate::lint::Finding>| v.iter().map(|f| f.file.clone()).collect::<Vec<_>>();
        assert_eq!(files(super::select(&all, None, Some("kernel/src/bio.rs"))), ["kernel/src/bio.rs", "kernel/src/bio.rs"]);
        assert_eq!(super::select(&all, None, Some("kernel\\")).len(), 3, "a folder, written either way");
        assert_eq!(super::select(&all, None, Some("./kernel/src/")).len(), 3);
        assert_eq!(files(super::select(&all, Some("clippy::a"), Some("kernel/src/bio.rs"))), ["kernel/src/bio.rs"]);
        assert_eq!(super::select(&all, None, None).len(), 4);
        let in_kernel = super::by_file(super::select(&all, None, Some("kernel")));
        assert!(in_kernel.iter().all(|r| r["file"].as_str().is_some_and(|f| f.starts_with("kernel/"))), "{in_kernel:?}");
        assert!(super::select(&all, None, Some("kernel/src/bio")).is_empty(), "a name that only starts the same isn't a folder");
    }
    use crate::workspace::{TargetRef, Workspace};
    use crate::{CallOptions, Caller, Consent, Engine};
    use serde_json::json;
    use std::sync::Arc;

    /// A split's `match/` is linted alone unless the call names something outside it; an app
    /// without one is linted whole.
    #[test]
    fn a_split_app_lints_its_match_folder_unless_asked_for_more() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path();
        assert_eq!(super::lint_scope(app, None), (app.to_path_buf(), None), "no split: the whole app");
        std::fs::create_dir_all(app.join("match/M.dll/src")).unwrap();
        assert_eq!(super::lint_scope(app, None), (app.join("match"), Some("match".to_string())));
        assert_eq!(
            super::lint_scope(app, Some("match\\M.dll\\src")),
            (app.join("match/M.dll/src"), Some("match/M.dll/src".to_string())),
            "one module's C alone"
        );
        assert_eq!(super::lint_scope(app, Some("match/M.dll/src/f.c")).0, app.join("match/M.dll/src"), "a file: its folder");
        assert_eq!(super::lint_scope(app, Some("match/Gone.dll")).0, app.join("match"), "a folder that isn't there");
        assert_eq!(super::lint_scope(app, Some("Engine/")), (app.to_path_buf(), None), "asked for the person's source");
        // A path given from the project, or whole, is read inside the app.
        let rebuild = dir.path().join("rebuild");
        assert_eq!(super::in_app(&rebuild, "rebuild/match/M.dll/src"), "match/M.dll/src");
        assert_eq!(super::in_app(&rebuild, &format!("{}\\match", rebuild.display())), "match");
        assert_eq!(super::in_app(&rebuild, "match/M.dll"), "match/M.dll", "already inside the app");
        assert_eq!(super::in_app(&rebuild, "rebuilder/x.c"), "rebuilder/x.c", "a name that only starts the same");
    }

    /// A C file in a split that its hybrid.json doesn't build is told apart; one it builds, a
    /// header, and a split with no hybrid.json aren't.
    #[test]
    fn c_files_a_split_does_not_build_are_marked() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path();
        std::fs::create_dir_all(app.join("match/M.dll/src")).unwrap();
        std::fs::create_dir_all(app.join("match/N.dll/src")).unwrap();
        let used = app.join("match/M.dll/src/used.c");
        std::fs::write(app.join("match/M.dll/hybrid.json"), json!({"functions": [{"source": used.to_string_lossy()}]}).to_string()).unwrap();
        let built = super::split_sources(app);
        assert!(!super::not_built(&built, "match/M.dll/src/used.c"));
        assert!(super::not_built(&built, "match/M.dll/src/sub_10008380.c"));
        assert!(!super::not_built(&built, "match/M.dll/include/fork_types.h"), "a header");
        assert!(!super::not_built(&built, "match/N.dll/src/any.c"), "no hybrid.json");
    }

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

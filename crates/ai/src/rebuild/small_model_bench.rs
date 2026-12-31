//! `native_match_benchmark`: how well a model and this harness match functions whose source is
//! known. Small model mode is run on functions of a split that already match, each with its source
//! hidden, in a copy, so a change to the harness (or another model) is measured on the same
//! functions instead of judged by how one build seemed to go. The split it is given is only read.

use super::small_model::{SmallModel, Split};
use super::*;
use craft_anything_engine::tool::{Ctx, Effects, Requires, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engine::tools::reasm_tools::small_model as sm;
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::BTreeMap;

pub(super) const BENCHMARK_TOOL: &str = "native_match_benchmark";
/// The report, in the work folder.
const REPORT: &str = "benchmark.json";
const MOST_FUNCTIONS: usize = 200;
const MOST_ANSWERS: u32 = 50;
const MOST_MINUTES: u64 = 7 * 24 * 60;

pub(super) fn spec() -> ToolSpec {
    ToolSpec {
        id: BENCHMARK_TOOL,
        title: "Benchmark matching with a model",
        summary: "In instruction matching, measure how well a model matches functions with small model mode: takes functions of a split that already match from source, and for each, in a copy with its source hidden (back to its assembly line; its name, prototype and types stay, as other functions use them), runs one session as a build would, the decompiler's source first, then up to attempts answers. The split given is only read. The functions are the ones named, else per_tier of each difficulty (easy, medium, hard, by instructions, branches and labels), the same ones each time. Reports, by language and difficulty, the share matched, answers per match, repeated answers, conversations started over and time, and each function's own; the same is written to benchmark.json in the work folder, beside the copy and each session's conversation. Asks the named AI backend, which may cost money, and runs the compiler, assembler and linker (Deep mode). It answers when every function has had its session or the time is up.",
        beginner: "Tests how good an AI model is at rewriting functions exactly, using ones whose answer is already known.",
        toolset: Toolset::Native,
        effects: Effects::LAUNCHES_PROCESS.union(Effects::ACCESSES_NETWORK).union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<Params>,
        run: native_match_benchmark,
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Params {
    /// Absolute path of a split's folder with functions that match from source. Only read.
    folder: PathBuf,
    /// Absolute path of a new or empty folder for the copy, the conversations and the report.
    work: PathBuf,
    /// The configured AI backend to ask, by name (ai list).
    backend: String,
    /// Entry addresses (0x…) of the functions to run, in place of a choice by difficulty.
    #[serde(default)]
    functions: Vec<String>,
    /// Functions of each difficulty (default 3).
    #[serde(default)]
    per_tier: Option<usize>,
    /// Answers each function gets (default 8, at most 50).
    #[serde(default)]
    attempts: Option<u32>,
    /// Time after which no other function is started (default 240 minutes).
    #[serde(default)]
    minutes: Option<u64>,
}

/// How hard a function is to match, from its size and its shape.
fn tier(c: &sm::Known) -> &'static str {
    if c.insns <= 40 && c.branches <= 4 && c.labels <= 4 {
        "easy"
    } else if c.insns <= 120 && c.branches <= 20 && c.labels <= 15 {
        "medium"
    } else {
        "hard"
    }
}

const TIERS: [&str; 3] = ["easy", "medium", "hard"];

/// The functions to run: those `named`, else `per_tier` of each difficulty, spread over the
/// program and the same each time.
fn chosen(known: &[sm::Known], named: &[u64], per_tier: usize) -> Result<Vec<sm::Known>, ToolError> {
    if !named.is_empty() {
        return named
            .iter()
            .map(|e| {
                known.iter().find(|k| k.entry == *e).cloned().ok_or_else(|| {
                    ToolError::invalid(format!("{e:#x} isn't a function of this split that matches from source small model mode can take apart"))
                })
            })
            .collect();
    }
    Ok(TIERS
        .iter()
        .flat_map(|t| {
            let of: Vec<&sm::Known> = known.iter().filter(|k| tier(k) == *t).collect();
            let n = per_tier.min(of.len());
            (0..n).filter_map(|i| of.get(i * of.len() / n).map(|k| (*k).clone())).collect::<Vec<_>>()
        })
        .collect())
}

fn native_match_benchmark(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params)?;
    if !p.folder.is_absolute() || !p.work.is_absolute() {
        return Err(ToolError::invalid("folder and work must be absolute paths"));
    }
    if p.work.starts_with(&p.folder) || p.folder.starts_with(&p.work) {
        return Err(ToolError::invalid("work must be a folder of its own, apart from the split's"));
    }
    let attempts = p.attempts.unwrap_or(craft_anything_engine::workspace::SMALL_MODEL_ATTEMPTS);
    let minutes = p.minutes.unwrap_or(240);
    if attempts == 0 || attempts > MOST_ANSWERS || minutes == 0 || minutes > MOST_MINUTES || p.functions.len() > MOST_FUNCTIONS {
        return Err(ToolError::invalid(format!("attempts must be 1 to {MOST_ANSWERS}, minutes 1 to {MOST_MINUTES} and functions at most {MOST_FUNCTIONS}")));
    }
    let named: Vec<u64> = p
        .functions
        .iter()
        .map(|f| u64::from_str_radix(f.trim().trim_start_matches("0x"), 16).map_err(|_| ToolError::invalid(format!("{f:?} isn't an address (0x…)"))))
        .collect::<Result<_, _>>()?;
    let known = sm::known(&p.folder)?;
    let run = chosen(&known.functions, &named, p.per_tier.unwrap_or(3).min(MOST_FUNCTIONS / TIERS.len()))?;
    if run.is_empty() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            "No function of this split matches from source small model mode can take apart, so there is nothing to measure on",
        )
        .with_details(json!({"left_out": known.left_out})));
    }
    let (hub, mut small, ws) = alone(ctx, &p.backend, &p.work)?;
    small.attempts = attempts;
    let model = small.slot.model.model();
    let mut worker = worker(&hub, &ws, ctx.cancel.clone());
    let deadline = Instant::now() + Duration::from_secs(minutes * 60);
    let mut say = |done: usize, of: usize, text: String| ctx.report(Some(done as f32 / of.max(1) as f32), text);
    let mut report = run_all(&mut worker, ws, &mut small, &p.folder, &run, deadline, &mut say)?;
    report["backend"] = json!(p.backend);
    report["model"] = json!(model);
    report["split"] = json!(p.folder.display().to_string());
    report["left_out"] = json!(known.left_out);
    let path = p.work.join(REPORT);
    let bytes = serde_json::to_vec_pretty(&report).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&path, &bytes)?;
    report["report"] = json!(path.display().to_string());
    Ok(ToolOutput::Value(report))
}

/// A model of `backend` and a workspace at `work`, for sessions a tool holds by itself.
pub(super) fn alone(ctx: &Ctx<'_>, backend: &str, work: &Path) -> Result<(AiHub, SmallModel, Workspace), ToolError> {
    let engine = ctx.session.ext.get::<craft_anything_engine::EngineRef>().and_then(|r| r.0.upgrade()).ok_or_else(|| {
        ToolError::new(ErrorCode::FeatureMissing, "Asking a model isn't available in this engine.").with_remediation("Use the app or craft-anything-cli.")
    })?;
    let cfg = crate::AiConfig::from_settings(&ctx.session.settings);
    let entry = builder_backend(&cfg, Some(backend))?;
    if entry.config.kind == BackendKind::AgentCli {
        return Err(ToolError::invalid(format!("{backend} is a coding agent: small model mode asks an API backend's model itself.")));
    }
    // An engine of its own, as a run has: this tool holds the session it was called in.
    let hub = AiHub::with_stores(engine, ctx.session.config_dir().join("config.toml"), crate::KeyStore::system()).for_a_run(true);
    let slot = hub.build_model(&entry)?;
    // One it was given before goes on.
    let ws = match Workspace::open(work) {
        Ok(ws) => ws,
        Err(_) => Workspace::create_at(work, "Matching benchmark", "Match functions whose source is known", TargetRef::None, None)?,
    };
    let small = SmallModel {
        slot,
        level: None,
        prices: cfg.prices.clone(),
        attempts: craft_anything_engine::workspace::SMALL_MODEL_ATTEMPTS,
        workers: Vec::new(),
        out: Default::default(),
        workers_level: None,
        permuter_passes: 0,
        second: Vec::new(),
        second_level: None,
    };
    Ok((hub, small, ws))
}

/// A worker for sessions alone: no window, no builder and no usage of a project's.
pub(super) fn worker(hub: &AiHub, ws: &Workspace, stop: CancelToken) -> Worker {
    hub.engine.session().ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
    let (tx, _) = std::sync::mpsc::channel();
    Worker {
        wake: Wake::default(),
        engine: hub.engine.clone(),
        tx,
        stop,
        quiet: Arc::default(),
        preview: Arc::default(),
        seen: HashSet::new(),
        inbox: Inbox::new(ws.inbox_dir()),
        editor: None,
        notes: Arc::default(),
        feed: Arc::new(Mutex::new(feed::FeedLog::open(ws))),
        assets: false,
        usage: None,
        self_check: None,
        reset_progress_after_notes: false,
        taken_in_turn: Vec::new(),
        keys: hub.keys.clone(),
        kept_checks: Mutex::default(),
        judge: None,
        small_model: None,
    }
}

/// One session each for `run`, functions of the split at `from`, in a copy in `ws` with that
/// function's source hidden; the report. A session that fails (the model can't be reached) is
/// said in its row, and the next goes on.
fn run_all(
    worker: &mut Worker,
    mut ws: Workspace,
    small: &mut SmallModel,
    from: &Path,
    run: &[sm::Known],
    deadline: Instant,
    say: &mut dyn FnMut(usize, usize, String),
) -> Result<Value, ToolError> {
    let started = Instant::now();
    let name = from.file_name().map_or_else(|| "split".to_string(), |n| n.to_string_lossy().into_owned());
    let folder = ws.app_dir().join(kinds::matching::MATCH_DIR).join(&name);
    // The split's own toolchain, or its program's: beside the folder its splits are in.
    let app = from.ancestors().find(|a| a.file_name().is_some_and(|n| n == "match")).and_then(Path::parent).unwrap_or(from);
    let toolchain = craft_anything_engine::accuracy::toolchain_for_folder(app, from);
    let split = Split { folder: folder.clone(), original: Some(folder.join("original.bin")), module: name };
    let mut opened = None;
    let mut rows: Vec<Value> = Vec::new();
    for (i, k) in run.iter().enumerate() {
        if Instant::now() >= deadline || worker.stop.is_cancelled() {
            break;
        }
        say(i, run.len(), format!("Matching {} ({} of {})", k.name, i + 1, run.len()));
        sm::copy_split(from, &folder, &toolchain, i > 0)?;
        // What was done with it before is another run's.
        let _ = std::fs::remove_file(folder.join(small_model::RECORD));
        sm::hide(&folder, k)?;
        let next = sm::next_function(&folder, &|e| e != k.entry)?.ok_or_else(|| ToolError::internal(format!("{} isn't left to match once hidden", k.name)))?;
        let at = Instant::now();
        let mut row = json!({
            "entry": format!("{:#x}", k.entry), "name": k.name, "language": k.language, "tier": tier(k),
            "instructions": k.insns, "branches": k.branches, "labels": k.labels,
        });
        match worker.small_model_function(&mut ws, small, &split, &next, &mut opened) {
            Ok(d) => {
                row["outcome"] = json!(d.outcome);
                row["matched"] = json!(d.outcome == "matched");
                row["best"] = json!(d.best.map(|(m, o)| json!({"matched": m, "out_of": o})));
                row["answers"] = json!(d.answers);
                row["repeats"] = json!(d.repeats);
                row["started_over"] = json!(d.stalls);
                row["tokens"] = json!({"input": d.input_tokens, "output": d.output_tokens});
            }
            Err(e) if e.code == ErrorCode::Cancelled => break,
            Err(e) => row["failed"] = json!(e.message),
        }
        row["seconds"] = json!(at.elapsed().as_secs());
        rows.push(row);
    }
    let summary = totals(&rows);
    Ok(json!({
        "summary": format!(
            "{} of {} functions matched{}.",
            summary["matched"],
            summary["functions"],
            if rows.len() < run.len() { format!(" ({} more weren't reached)", run.len() - rows.len()) } else { String::new() }
        ),
        "attempts": small.attempts,
        "all": summary,
        "by_language": by(&rows, "language"),
        "by_tier": by(&rows, "tier"),
        "functions": rows,
        "not_reached": run.iter().skip(rows.len()).map(|k| format!("{:#x}", k.entry)).collect::<Vec<_>>(),
        "seconds": started.elapsed().as_secs(),
        "work": ws.root.display().to_string(),
    }))
}

/// `rows`' totals by their `key`; under each language, by difficulty too.
fn by(rows: &[Value], key: &str) -> Value {
    let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for r in rows {
        groups.entry(r[key].as_str().unwrap_or("").to_string()).or_default().push(r.clone());
    }
    let out = groups.into_iter().map(|(name, of)| {
        let mut t = totals(&of);
        if key == "language" {
            t["by_tier"] = by(&of, "tier");
        }
        (name, t)
    });
    Value::Object(out.collect())
}

/// What a set of functions came to. A session that failed counts as a function not matched, and
/// is counted apart.
fn totals(rows: &[Value]) -> Value {
    let sum = |key: &str| rows.iter().filter_map(|r| r[key].as_u64()).sum::<u64>();
    let matched: Vec<&Value> = rows.iter().filter(|r| r["matched"] == true).collect();
    let round = |x: f64| (x * 100.0).round() / 100.0;
    let answers: u64 = matched.iter().filter_map(|r| r["answers"].as_u64()).sum();
    // The share of its instructions each function's best had, over them all.
    let near: f64 = rows
        .iter()
        .map(|r| match (r["best"]["matched"].as_u64(), r["best"]["out_of"].as_u64()) {
            (Some(m), Some(o)) if o > 0 => m as f64 / o as f64,
            _ => 0.0,
        })
        .sum();
    let share = |x: f64| if rows.is_empty() { Value::Null } else { json!(round(100.0 * x / rows.len() as f64)) };
    json!({
        "functions": rows.len(),
        "matched": matched.len(),
        "match_percent": share(matched.len() as f64),
        "instructions_percent": share(near),
        "answers_per_match": if matched.is_empty() { Value::Null } else { json!(round(answers as f64 / matched.len() as f64)) },
        "repeats": sum("repeats"),
        "started_over": sum("started_over"),
        "failed": rows.iter().filter(|r| r["failed"].is_string()).count(),
        "seconds": sum("seconds"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(entry: u64, insns: u32, branches: u32) -> sm::Known {
        sm::Known { entry, name: format!("f{entry:x}"), language: "C", insns, branches, labels: branches / 2 }
    }

    /// The same functions are chosen each time, some of each difficulty, spread over the program;
    /// one named that isn't known is refused.
    #[test]
    fn functions_of_each_difficulty_are_chosen_the_same_each_time() {
        let all: Vec<sm::Known> = (0..20).map(|i| known(i, 10, 1)).chain([known(50, 80, 9), known(60, 30, 18), known(70, 600, 3)]).collect();
        let picked = chosen(&all, &[], 2).unwrap();
        let tiers: Vec<&str> = picked.iter().map(tier).collect();
        assert_eq!(tiers, ["easy", "easy", "medium", "medium", "hard"]);
        assert!(picked[1].entry > picked[0].entry + 5, "spread out: {picked:?}");
        assert_eq!(picked, chosen(&all, &[], 2).unwrap());
        assert_eq!(chosen(&all, &[60], 2).unwrap(), [known(60, 30, 18)]);
        assert!(chosen(&all, &[99], 2).is_err());
    }

    /// Totals count what matched against all that ran, a failed session with them, and are given
    /// for each language apart.
    #[test]
    fn totals_are_by_language_and_difficulty() {
        let row = |language: &str, tier: &str, matched: bool, answers: u64| {
            json!({"language": language, "tier": tier, "matched": matched, "answers": answers, "repeats": 1, "started_over": 0, "seconds": 5,
                "best": {"matched": if matched { 10 } else { 5 }, "out_of": 10}})
        };
        let rows = [
            row("C", "easy", true, 1),
            row("C", "easy", true, 4),
            row("C", "hard", false, 8),
            row("C++", "easy", false, 8),
            json!({"language": "C++", "tier": "easy", "failed": "no route"}),
        ];
        let all = totals(&rows);
        assert_eq!((&all["functions"], &all["matched"], &all["failed"], &all["repeats"]), (&json!(5), &json!(2), &json!(1), &json!(4)));
        assert_eq!((&all["match_percent"], &all["answers_per_match"], &all["instructions_percent"]), (&json!(40.0), &json!(2.5), &json!(60.0)));
        let l = by(&rows, "language");
        assert_eq!((&l["C"]["matched"], &l["C"]["by_tier"]["hard"]["matched"], &l["C++"]["matched"]), (&json!(2), &json!(0), &json!(0)));
        assert_eq!(l["C++"]["answers_per_match"], Value::Null, "nothing matched");
    }
}

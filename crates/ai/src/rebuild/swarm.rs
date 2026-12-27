//! Small model mode's swarm: the lead model and its workers translate functions at the same time,
//! each on its own copy of the split, then the lead merges their answers into the build in the
//! program's order, as if it had answered each itself, and any that
//! does not hold up beside the others is done again by a lane in the next round.
//!
//! A hybrid build runs in an engine's session lock, so each lane builds in an engine of its own
//! (the project opened in a session with the run's settings), in a copy of each split under the
//! project's records. A lane's copy is put back after each function, so every answer is scored
//! against the split as the round found it, as the lead's own session would have scored it.

use super::permuter;
use super::small_model::{self as smm, Built, Hands, Round, SmallModel, Split, Tried, Wait};
use super::*;
use crate::agent::ModelSlot;
use crate::model::{Effort, Stop, Usage};
use craft_anything_engine::tools::reasm_tools::inside;
use craft_anything_engine::tools::reasm_tools::lookup;
use craft_anything_engine::tools::reasm_tools::quick::Quick;
use craft_anything_engine::tools::reasm_tools::roadmap::{NOTE_TOOL, SCORES};
use craft_anything_engine::tools::reasm_tools::shuffle;
use craft_anything_engine::tools::reasm_tools::small_model as sm;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicUsize;

/// The lanes at work, each with how many functions it had done before the one it is on.
#[derive(Default)]
struct AtWork(Mutex<BTreeMap<usize, usize>>);

impl AtWork {
    fn on(&self, lane: usize, done: usize) -> Working<'_> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).insert(lane, done);
        Working(self, lane)
    }

    /// Whether a lane that has done fewer than `done` is still at work: one that has would wait
    /// for it. A slow one isn't kept so by those that wait for it, which have done more.
    fn slower_than(&self, done: usize) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).values().any(|d| *d < done)
    }
}

/// A lane at work until this goes.
struct Working<'a>(&'a AtWork, usize);

impl Drop for Working<'_> {
    fn drop(&mut self) {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

/// The answers the lanes finished that the lead hasn't merged yet, in each split's folder: a pause
/// between the two keeps them.
const ANSWERED: &str = "swarm.json";
/// Where the lanes' copies of the splits are, under the project's records.
pub(super) const LANES_DIR: &str = "swarm";
/// The versions of a function a lane's permuter compiles at once.
const PERMUTER_WORKERS: usize = 3;

/// A lane's best answer to a function, waiting for the lead to merge it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Answered {
    /// The function's names: its symbol, its name and its split name.
    names: Vec<String>,
    /// 0 is the lead; workers count from 1.
    lane: usize,
    answers: u32,
    /// Its best answer that broke nothing, when one built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    best: Option<(u64, u64)>,
    matched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    impossible: Option<String>,
    /// It went through the whole cycle (first session, permuter, second session), so it has had
    /// its turns.
    #[serde(default)]
    cycle: bool,
    /// Why the merge put it back: the next round gives the function to a lane again, with this
    /// answer and what it broke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    put_back: Option<String>,
    /// It is an answer to that: put back again, the function is left as it was.
    #[serde(default)]
    redone: bool,
}

impl Answered {
    /// What a lane that takes the function again is told of this answer.
    fn told(&self) -> Option<String> {
        let what = self.put_back.as_deref()?;
        let (m, o) = self.best.unwrap_or((0, 0));
        Some(format!(
            "\nAnother session answered this function with the C below, which came to {m} of {o} instructions on its own, but in the build beside the functions answered at the same time it {what}. Write it so it holds up with the declarations as they are now.\n```c\n{}\n```\n",
            self.code.as_deref().unwrap_or_default().trim_end()
        ))
    }
}

fn read_answered(folder: &Path) -> BTreeMap<String, Answered> {
    std::fs::read(folder.join(ANSWERED)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_answered(folder: &Path, all: &BTreeMap<String, Answered>) -> Result<(), ToolError> {
    let path = folder.join(ANSWERED);
    if all.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(ToolError::io(path.display(), e)),
            _ => Ok(()),
        };
    }
    let bytes = serde_json::to_vec_pretty(all).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&path, &bytes)
}

/// A function given to a lane, with its brief as the round found the split.
struct Job {
    split: usize,
    next: sm::Next,
    text: String,
    names: [String; 3],
    /// The first session is to come; else an earlier round gave it one, and `current` is its C.
    first: bool,
    current: Option<String>,
    /// The brief's parts the second session's brief is made with again.
    pseudo: Option<String>,
    persons: Option<String>,
    note: Option<String>,
    /// What the first session's brief was made from.
    brief: sm::Brief,
    /// The decompiler's source as an answer, built before the first session's model is asked.
    decompiled: Option<String>,
    /// The function's answer the merge put back, when this is to do it again.
    again: Option<Answered>,
}

impl Job {
    /// What its briefs have beside the split's own, with what's been learned about the compiler.
    fn more<'a>(&'a self, compiler: Option<&'a str>) -> smm::More<'a> {
        smm::More { pseudo: self.pseudo.as_deref(), persons: self.persons.as_deref(), note: self.note.as_deref(), compiler }
    }
}

/// The tools that look inside the original's compiler, and the one that keeps what was learned, as
/// a session is offered them: without the split's folder, which the lane gives.
fn compiler_tools(engine: &Engine) -> Vec<crate::model::ToolDef> {
    let wanted = [inside::COMPARE_TOOL, inside::EXPLORE_TOOL, inside::WATCH_TOOL, NOTE_TOOL];
    let every = engine.registry().toolsets().into_iter().collect();
    let mut tools: Vec<_> = crate::agent::registry_tools(engine.registry(), &every).into_iter().filter(|t| wanted.contains(&t.name.as_str())).collect();
    for t in &mut tools {
        if let Some(p) = t.schema["properties"].as_object_mut() {
            p.remove("folder");
        }
        if let Some(r) = t.schema["required"].as_array_mut() {
            r.retain(|x| x != "folder");
        }
    }
    tools
}

/// Where to read on from a comparison: the first place that decided by something of its own, as
/// calls to make. FDNY's models were told of the place and compared another pair instead, 86 times
/// to 2 looks at the code there and none at its values.
fn read_on(result: &Value) -> Option<String> {
    let places = result["parts_at"].as_array()?;
    let place = places.iter().find(|p| p["goes_by_the_answer_of"].is_null()).or_else(|| places.first())?;
    let function = place["function"].as_str()?;
    let insns = place["branch"]["instructions"].as_array().map(Vec::as_slice).unwrap_or_default();
    // The comparison before the branch, with what it compares.
    let tested = insns.iter().filter_map(Value::as_str).rev().find_map(|i| {
        let (at, insn) = i.split_once("  ")?;
        let operands = insn.trim().strip_prefix("cmp ").or_else(|| insn.trim().strip_prefix("test "))?;
        let mut show: Vec<&str> = Vec::new();
        for o in operands.split(',').map(|o| o.trim().trim_start_matches("dword ptr ")) {
            // Numbers say themselves; a part of a register or another size is left to the model.
            if (o.starts_with('[') || o.len() == 3) && !o.contains(' ') && !show.contains(&o) {
                show.push(o);
            }
        }
        (!show.is_empty()).then(|| {
            format!("{} with one of your sources and points {} shows the values it decided by, and ", inside::WATCH_TOOL, json!([{"at": at, "show": show}]))
        })
    });
    Some(format!("{}{} at {function} its code. Neither uses up a comparison.", tested.unwrap_or_default(), inside::EXPLORE_TOOL))
}

/// What a call to one of the [`compiler_tools`] is, for the activity.
fn looking(name: &str, input: &Value) -> String {
    let word = |k: &str| input[k].as_str().map(|v| smm::cut(v, 120));
    if name == NOTE_TOOL {
        format!("notes about the compiler: {}", word("note").unwrap_or_default())
    } else if name == inside::COMPARE_TOOL {
        "looks in the compiler for where two versions part".to_string()
    } else if name == inside::WATCH_TOOL {
        "watches the compiler's values as it compiles".to_string()
    } else {
        word("at").or_else(|| word("find")).map_or_else(|| "looks around in the compiler".to_string(), |v| format!("looks in the compiler at {v}"))
    }
}

/// What a lane's model used, and why it stopped early, if it did.
struct LaneOut {
    usage: Vec<(Usage, String)>,
    error: Option<ToolError>,
}

/// What one lane works with.
struct Lane<'a> {
    lane: usize,
    slot: &'a mut ModelSlot,
    level: Option<Effort>,
    /// The second session's own model, when one is chosen, and its level.
    second: Option<&'a mut ModelSlot>,
    second_level: Option<Effort>,
    /// The permuter's passes.
    passes: u32,
    engine: &'a Engine,
    /// Its copy of each split, as `splits` lists them.
    folders: &'a [PathBuf],
    splits: &'a [Split],
    jobs: &'a [Job],
    queue: &'a AtomicUsize,
    /// The jobs that are the round's own; those after them are only for a lane that would wait for
    /// a slower one.
    own_jobs: usize,
    at_work: &'a AtWork,
    /// Another lane's model failed, so there may be no one to finish the queue.
    fewer: &'a AtomicBool,
    attempts: u32,
    records: &'a Path,
    answered: &'a Mutex<()>,
    cancel: CancelToken,
    quiet: Arc<AtomicBool>,
    say: &'a (dyn Fn(String) + Sync),
    /// Each reply's usage, saved as it comes (the model's name, and whether it runs here).
    spent: &'a (dyn Fn(&Usage, &str, bool) + Sync),
}

fn label(next: &sm::Next) -> String {
    let entry = format!("{:#x}", next.entry);
    if next.name == next.split_name { format!("{} ({entry})", next.name) } else { format!("{} ({}, {entry})", next.name, next.split_name) }
}

fn who(lane: usize) -> String {
    if lane == 0 { "the lead".to_string() } else { format!("worker {lane}") }
}

/// Record a function's session in its split's small-model.json, as small model mode does; one that
/// went through the whole `cycle` has had its turns.
fn record(folder: &Path, next: &sm::Next, attempts: u32, outcome: &str, best: Option<(u64, u64)>, cycle: bool) -> Result<(), ToolError> {
    let mut all = smm::read_record(folder);
    let key = format!("{:#x}", next.entry);
    let mut tried: Tried = all.get(&key).cloned().unwrap_or_default();
    tried.name.clone_from(&next.name);
    tried.sessions += 1;
    // One a pause cut short still has a session to come.
    tried.sessions = if cycle { tried.sessions.max(smm::SESSIONS_PER_FUNCTION) } else { tried.sessions.min(smm::SESSIONS_PER_FUNCTION - 1) };
    tried.answers_each = attempts;
    if best.is_some() {
        tried.best = best;
    }
    tried.outcome = outcome.to_string();
    all.insert(key, tried);
    let bytes = serde_json::to_vec_pretty(&all).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&folder.join(smm::RECORD), &bytes)
}

/// The function's `names` with the one it has in `code` too, when that is another: written as a
/// constructor it goes by its class's, and the permuter found no such function to rewrite in
/// FDNY's sub_465b90 and made none of its 1000 rewrites.
fn names_in(code: &str, names: &[String]) -> Vec<String> {
    let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    let own = sm::parse_answer(code, &wanted).ok().map(|a| a.symbol).filter(|s| !names.contains(s));
    names.iter().cloned().chain(own).collect()
}

/// The function at `entry` as the split has it now, while it still has turns to come.
fn pending(folder: &Path, entry: u64) -> Result<Option<sm::Next>, ToolError> {
    sm::next_function(folder, &|e| e != entry)
}

/// Bring `copy` up to `base`: each file that's missing or differs in length or time is copied
/// (a copy keeps its time, so an unchanged file is skipped next round). The decompiler's C and
/// the base's own hybrid build output stay out.
pub(super) fn mirror(base: &Path, copy: &Path) -> Result<(), ToolError> {
    std::fs::create_dir_all(copy).map_err(|e| ToolError::io(copy.display(), e))?;
    let entries = std::fs::read_dir(base).map_err(|e| ToolError::io(base.display(), e))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let (from, to) = (entry.path(), copy.join(&name));
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if name == "decompiled" || name == "build-hybrid" {
                continue;
            }
            mirror(&from, &to)?;
        } else if kind.is_file() {
            let (Ok(a), b) = (entry.metadata(), std::fs::metadata(&to)) else { continue };
            let same = b.is_ok_and(|b| b.len() == a.len() && b.modified().ok() == a.modified().ok());
            if !same {
                std::fs::copy(&from, &to).map_err(|e| ToolError::io(to.display(), e))?;
            }
        }
    }
    Ok(())
}

/// Every path in hybrid.json under `base` made the same path under `copy`, so a lane's build
/// compiles its own files.
pub(super) fn rebase_record(base: &Path, copy: &Path) -> Result<(), ToolError> {
    let path = copy.join("hybrid.json");
    let Ok(bytes) = std::fs::read(&path) else { return Ok(()) };
    let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) else { return Ok(()) };
    fn walk(v: &mut Value, base: &Path, copy: &Path) {
        match v {
            Value::String(s) => {
                if let Ok(rest) = Path::new(s.as_str()).strip_prefix(base) {
                    *s = copy.join(rest).display().to_string();
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, base, copy)),
            Value::Object(o) => o.values_mut().for_each(|x| walk(x, base, copy)),
            _ => {}
        }
    }
    walk(&mut v, base, copy);
    let out = serde_json::to_vec_pretty(&v).map_err(|e| ToolError::internal(e.to_string()))?;
    craft_anything_platform::fs::write_atomic(&path, &out)?;
    // Written now, so its time differs from the base's and the next round copies it again.
    Ok(())
}

/// The files an answer can change in a split (its sources, headers and records at the top), as
/// they are now, to put back when a merge doesn't hold up.
struct Snapshot {
    folder: PathBuf,
    files: BTreeMap<PathBuf, Vec<u8>>,
}

impl Snapshot {
    const DIRS: [&'static str; 2] = ["src", "include"];

    fn files_in(folder: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        let mut dirs: Vec<PathBuf> = Self::DIRS.iter().map(|d| folder.join(d)).collect();
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.is_file() {
                    out.push(p);
                }
            }
        }
        out
    }

    fn take(folder: &Path) -> Result<Snapshot, ToolError> {
        let mut files = BTreeMap::new();
        for p in Self::files_in(folder) {
            let bytes = std::fs::read(&p).map_err(|e| ToolError::io(p.display(), e))?;
            files.insert(p, bytes);
        }
        Ok(Snapshot { folder: folder.to_path_buf(), files })
    }

    fn put_back(&self) -> Result<(), ToolError> {
        for p in Self::files_in(&self.folder) {
            if !self.files.contains_key(&p) {
                std::fs::remove_file(&p).map_err(|e| ToolError::io(p.display(), e))?;
            }
        }
        for (p, bytes) in &self.files {
            if std::fs::read(p).ok().as_deref() != Some(bytes.as_slice()) {
                craft_anything_platform::fs::write_atomic(p, bytes)?;
            }
        }
        Ok(())
    }
}

/// One lane: it takes the next function from the round's queue until none is left, answers it
/// in a session of its own in its copy of the split, and keeps its best answer in the base split's
/// swarm.json for the lead's merge.
/// Keep a function's best so far as one whose cycle isn't over: merged when the run is next started,
/// and carried on from there. Its lane's own answer takes its place at the end.
fn keep_so_far(folder: &Path, job: &Job, lane: usize, best: (u64, u64), code: &str) -> Result<(), ToolError> {
    let mut all = read_answered(folder);
    let so_far = Answered { names: job.names.to_vec(), lane, answers: 1, code: Some(code.to_string()), best: Some(best), ..Answered::default() };
    all.insert(format!("{:#x}", job.next.entry), so_far);
    write_answered(folder, &all)
}

fn run_lane(cx: Lane<'_>) -> LaneOut {
    let Lane {
        lane,
        slot,
        level,
        mut second,
        second_level,
        passes,
        engine,
        folders,
        splits,
        jobs,
        queue,
        own_jobs,
        at_work,
        fewer,
        attempts,
        records,
        answered,
        cancel,
        quiet,
        say,
        spent,
    } = cx;
    let mut out = LaneOut { usage: Vec::new(), error: None };
    let call = |tool: &str, params: Value| {
        let opts = CallOptions::new(Caller::Ui).with_consent(craft_anything_engine::Consent::Granted).with_cancel(cancel.clone());
        engine.call(tool, params, opts)
    };
    let stop = Stop::for_tool(cancel.clone());
    let tools = compiler_tools(engine);
    let looks_first = if tools.is_empty() { String::new() } else { smm::look_first(attempts) };
    for taken in 0.. {
        // A pause asked from outside lands between functions.
        if quiet.load(Ordering::SeqCst) || cancel.is_cancelled() {
            break;
        }
        // The queue was made for every lane: fewer do a round's share each, and the rest is the
        // next round's.
        if fewer.load(Ordering::SeqCst) && taken >= smm::FUNCTIONS_PER_ROUND {
            break;
        }
        let at = queue.fetch_add(1, Ordering::SeqCst);
        if at >= own_jobs && !at_work.slower_than(taken) {
            break;
        }
        let _working = at_work.on(lane, taken);
        let Some(job) = jobs.get(at) else { break };
        let split = &splits[job.split];
        let folder = &folders[job.split];
        let Some(base_source) = job.next.source.clone() else { continue };
        let source = base_source.strip_prefix(&split.folder).map(|r| folder.join(r)).unwrap_or(base_source);
        let mut next = job.next.clone();
        next.source = Some(source.clone());
        say(format!("Swarm mode: {} takes {} in {}.", who(lane), label(&next), split.module));
        let at_start = sm::Saved::take(folder, &source);
        let scores_at_start = std::fs::read(folder.join(SCORES)).ok();
        let files = smm::keep_files(records, folder, &source);
        let best: RefCell<Option<((u64, u64), String)>> = RefCell::new(None);
        // The kind of difference the best has left.
        let left: RefCell<Option<String>> = RefCell::new(None);
        let pause = || {
            if quiet.load(Ordering::SeqCst) {
                stop.stop_between_requests();
            }
        };
        // One build of `code`, from the copy as the round found it; the best that broke nothing is kept.
        let attempt = |code: &str| -> Built {
            pause();
            let _ = at_start.put_back();
            let mut this = next.clone();
            let (built, own) = smm::build_answer(&call, folder, &mut this, &source, code, &job.names);
            if own.is_some() {
                say(format!(
                    "Swarm mode: {}, {}: kept with its own copies of declarations it changed, as others use the shared ones.",
                    who(lane),
                    label(&next)
                ));
            }
            let code = own.as_deref().unwrap_or(code);
            if let Built::Scored { matched, out_of, broke, difference } = &built
                && broke.is_empty()
                && best.borrow().as_ref().is_none_or(|((m, o), _)| smm::share(*matched, *out_of) > smm::share(*m, *o))
            {
                *best.borrow_mut() = Some(((*matched, *out_of), code.to_string()));
                // Kept at once, as a pause would: a restart of the computer took with it what five of
                // FDNY's lanes had come to in an hour and a half.
                let nearer = job.next.score.filter(|_| job.next.in_c).is_none_or(|(m, o)| smm::share(*matched, *out_of) > smm::share(m, o));
                if nearer && job.again.is_none() {
                    let _held = answered.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Err(e) = keep_so_far(&split.folder, job, lane, (*matched, *out_of), code) {
                        log::warn!("a lane's best so far wasn't kept: {}", e.message);
                    }
                }
                *left.borrow_mut() = difference.as_ref().and_then(smm::kind_left);
            }
            built
        };
        let said_of = |built: &Built| match built {
            Built::Failed(why) => format!("didn't build: {}", smm::cut(smm::error_line(why), 200)),
            Built::Impossible(_) => "can't be built from C".to_string(),
            Built::Scored { broke, .. } if !broke.is_empty() => format!("broke {}, so it was undone", broke.join(", ")),
            Built::Scored { matched, out_of, .. } => format!("{matched} of {out_of} instructions match"),
        };
        let look_up = |name: &str| sm::look_up(folder, name);
        // What's been learned about the compiler, for a function come back to.
        let learned = smm::compiler_notes(&split.folder);
        let usage = RefCell::new(&mut out.usage);
        // matched.h as the second session's brief shows it, with the best C's own declarations.
        let shown: RefCell<Option<String>> = RefCell::new(None);
        let header = || craft_anything_engine::tools::reasm_tools::shared::text(folder);
        // A session of the cycle: `which` names it in the log, `text` is its first message, and
        // one that starts over is told `brief` again, then `more`.
        // The answers a session had before a pause cut it short: it goes on from there.
        let had = smm::answers_had(records, &split.module, next.entry, "second session").min(attempts);
        // One that had them all, or is done again, has another whole.
        let had_first =
            Some(smm::answers_had(records, &split.module, next.entry, "first session")).filter(|n| *n < attempts && job.again.is_none()).unwrap_or(0);
        let sitting = |which: &str, model: &mut ModelSlot, level: Option<Effort>, text: &str, brief: &sm::Brief, more: &str| -> Result<smm::Ended, ToolError> {
            let had = if which.is_empty() { had_first } else { had };
            let all = attempts;
            let attempts = attempts - had;
            // The decompiler's source is the first session's alone: it would come to the same again.
            let decompiled = job.decompiled.as_deref().filter(|_| which.is_empty());
            let effort = model.effort.unwrap_or_default();
            let stall = model.stall.unwrap_or(crate::agent::STALL_LIMIT);
            let name = model.name.clone();
            let local = model.local;
            let step = if which.is_empty() { "first session" } else { which.trim_end_matches(", ") };
            let about_line = json!({"lane": who(lane), "step": step, "backend": name, "effort": level.unwrap_or(effort).as_str(), "files": files});
            let mut build = |of: smm::Which, code: &str| -> Built {
                let which = match of {
                    smm::Which::Decompiled => "the decompiler's version".to_string(),
                    smm::Which::Answer(n) => format!("{which}answer {} of {all}", n + had),
                    smm::Which::Shuffled => "its best answer with its locals in another order".to_string(),
                };
                // The first session's brief shows the best so far, the decompiler's at first, with
                // its declarations: told to give those "that aren't above", FDNY's model left out
                // the types of the source it changed, and matched.h didn't compile.
                let above = shown
                    .borrow()
                    .clone()
                    .or_else(|| best.borrow().as_ref().map(|(_, c)| sm::as_first_shown(c, code, next.entry)))
                    .or_else(|| job.pseudo.clone());
                let lent = above.map(|above| {
                    let _ = at_start.put_back();
                    sm::with_shown(&above, &header(), code)
                });
                let code = lent.as_deref().unwrap_or(code);
                let built = attempt(code);
                smm::keep_tried(records, &split.module, next.entry, &job.names, code, &built);
                smm::keep_built(records, &split.module, next.entry, &which, code, &built, &about_line);
                say(format!("Swarm mode: {}, {}, {which}: {}.", who(lane), label(&next), said_of(&built)));
                built
            };
            let mut heard = |u: &Usage, h: &smm::Heard<'_>| {
                pause();
                smm::keep_reply(records, &split.module, next.entry, u, h, &about_line);
                spent(u, h.model, local);
                usage.borrow_mut().push((*u, h.model.to_string()));
            };
            let wait = Wait { name: &name, stall, say };
            // From the second try on it can look inside the compiler. What it learns there is kept
            // beside the project's own split, a lane at a time, for every function's work.
            let mut call_tool = |name: &str, mut input: Value| -> Result<String, String> {
                say(format!("Swarm mode: {}, {}: {}.", who(lane), label(&next), looking(name, &input)));
                let at = if name == NOTE_TOOL { &split.folder } else { folder };
                if let Some(o) = input.as_object_mut() {
                    o.insert("folder".into(), json!(at.display().to_string()));
                    // Said nothing of, a source is in the function's own language: taken as C,
                    // first tries at C++ were lost to its keywords.
                    if [inside::COMPARE_TOOL, inside::WATCH_TOOL].contains(&name) && brief.language == "C++" {
                        o.entry("extension").or_insert_with(|| json!("cpp"));
                    }
                }
                let _held = (name == NOTE_TOOL).then(|| answered.lock().unwrap_or_else(PoisonError::into_inner));
                match call(name, input) {
                    Ok(out) => {
                        let mut result = out.to_json()["result"].clone();
                        if let Some(next) = (name == inside::COMPARE_TOOL).then(|| read_on(&result)).flatten() {
                            result["read_on"] = json!(next);
                        }
                        Ok(smm::look_text(&result))
                    }
                    Err(e) => Err(format!("{}{}", e.message, e.remediation.map(|r| format!(" {r}")).unwrap_or_default())),
                }
            };
            let again = !which.is_empty() || job.again.is_some();
            let look = (again && !tools.is_empty()).then(|| smm::Look {
                tools: tools.clone(),
                keeps: NOTE_TOOL,
                follows: &[inside::EXPLORE_TOOL, inside::WATCH_TOOL],
                call: &mut call_tool,
            });
            let mut start_over = |s: &smm::StartOver<'_>| smm::start_over_text(brief, &split.module, &job.more(learned.as_deref()), s, records) + more;
            smm::session(
                model.model.as_mut(),
                effort,
                level,
                text,
                attempts,
                &stop,
                Hands {
                    build: &mut build,
                    look_up: &look_up,
                    heard: &mut heard,
                    language: lookup::language(brief.language),
                    first: decompiled,
                    // The permuter tries the locals' orders once the session is over: a shuffler
                    // beside each lane would build at the same time as all of them.
                    found: None,
                    look,
                    start: brief.next.score.filter(|_| brief.current.is_some()),
                    start_over: &mut start_over,
                    wait,
                },
            )
        };
        let about = |step: &str, model: &ModelSlot, level: Option<Effort>, ended: &smm::Ended, used: Option<String>| {
            json!({
                "lane": who(lane),
                "step": step,
                "backend": model.name,
                "model": used,
                "effort": level.unwrap_or(model.effort.unwrap_or_default()).as_str(),
                "answers": ended.answers,
                "repeats": ended.repeats,
                "stalls": ended.stalls,
                "looks": ended.looks,
                "matched": ended.matched,
                "best": ended.best,
                "impossible": ended.impossible,
            })
        };
        let last_model = |usage: &RefCell<&mut Vec<(Usage, String)>>| usage.borrow().last().map(|(_, m)| m.clone());
        let exact = |b: &RefCell<Option<((u64, u64), String)>>| b.borrow().as_ref().is_some_and(|((m, o), _)| m == o && *o > 0);
        let mut answers = 0u32;
        let mut impossible = None;
        let mut failed = None;
        // 1 and 2: the first session, from the decompiler's C, unless an earlier round gave it one.
        if let (false, Some(code), Some(score)) = (job.first, &job.current, job.next.score) {
            *best.borrow_mut() = Some((score, code.clone()));
            *left.borrow_mut() = smm::left_over(folder, next.entry);
        }
        // Or a pause cut it short: FDNY's sub_407650 had three of its eight answers, and went on
        // to the permuter.
        let cut_short = !job.first && had_first > 0 && had == 0 && best.borrow().is_some() && !exact(&best);
        if job.first || cut_short {
            let more = job.again.as_ref().and_then(Answered::told).map(|t| t + &looks_first).unwrap_or_default();
            let tried = smm::tried_text(records, &split.module, next.entry, job.brief.current.as_deref());
            let text = if had_first > 0 { smm::brief_text(&job.brief, &split.module, &job.more(None), attempts - had_first) } else { job.text.clone() };
            match sitting("", slot, level, &(text + &tried + &more), &job.brief, &more) {
                Ok(ended) => {
                    answers += ended.answers;
                    impossible.clone_from(&ended.impossible);
                    let a = about(if job.again.is_some() { "redo session" } else { "first session" }, slot, level, &ended, last_model(&usage));
                    smm::keep_transcript(records, split, &job.next, &ended.messages, a);
                }
                Err(e) => failed = Some(e),
            }
        }
        // The permuter over the best C so far, once there is some and it doesn't match.
        let permute = |again: bool| -> Option<permuter::Run> {
            let (from, code) = best.borrow().clone().filter(|_| !exact(&best) && passes > 0)?;
            if !again && smm::permuted_already(records, &split.module, next.entry, from, passes) {
                return None;
            }
            say(format!("Swarm mode: {}, {}: the permuter takes {passes} passes from {} of {}.", who(lane), label(&next), from.0, from.1));
            let mut rng = permuter::Rng::new(next.entry ^ u64::from(again));
            let names = names_in(&code, &job.names);
            let stopping = || quiet.load(Ordering::SeqCst) || cancel.is_cancelled();
            let mut kept = |t: &permuter::Tried| {
                if let Some((m, o)) = t.score {
                    say(format!("Swarm mode: {}, {}: the permuter kept a rewrite ({}: {}), {m} of {o}.", who(lane), label(&next), t.kind.name(), t.said));
                }
            };
            // Only registers or stack slots differ: the locals' orders first, as small model mode does.
            let reorder = left.borrow().as_deref().is_some_and(shuffle::order_decides);
            // Each version compiled by itself, from the files as an answer is put into them.
            let _ = at_start.put_back();
            let declarations = craft_anything_engine::tools::reasm_tools::shared::text(folder);
            let halt = cancel.clone();
            let quick = Quick::open(folder, &next, PERMUTER_WORKERS, Arc::new(move || halt.is_cancelled()))
                .map_err(|e| log::warn!("the permuter builds the whole program for each version: {}", e.message))
                .ok();
            // What the compiler puts into it is its C too, though matched.h has it.
            let code = sm::with_inline(&declarations, &code);
            let mut build = |c: &str| attempt(&sm::without_given(&declarations, c));
            let score = |code: &str, worker: usize| quick.as_ref().and_then(|q| q.score(code, worker));
            let hooks = permuter::Hooks {
                reorder,
                declarations: &declarations,
                quick: quick.as_ref().map(|q| permuter::QuickScore { workers: q.workers(), score: &score }),
                build: &mut build,
                stop: &stopping,
                kept: &mut kept,
            };
            let mut run = permuter::run(&code, from, &names, passes, &mut rng, hooks);
            run.code = run.code.map(|c| sm::without_given(&declarations, &c));
            // A better order is noted beside the project's own split, for every function's work.
            if let Some(t) = run.kept().into_iter().rfind(|t| t.kind == permuter::Kind::LocalsOrder)
                && let Some((m, o)) = t.score
            {
                let _held = answered.lock().unwrap_or_else(PoisonError::into_inner);
                shuffle::note_order(&split.folder, &names[0], from.0, m, o, t.said.trim_start_matches("declared them as "));
            }
            say(format!(
                "Swarm mode: {}, {}: the permuter made {} rewrites and kept {}, from {} of {} to {} of {}.",
                who(lane),
                label(&next),
                run.passes,
                run.kept().len(),
                run.from.0,
                run.from.1,
                run.to.0,
                run.to.1
            ));
            smm::keep_permuter(records, split, &job.next, &run, json!({"lane": who(lane), "passes_set": passes}));
            Some(run)
        };
        // 3: the permuter, over the best C so far.
        let from_first = best.borrow().clone();
        let permuted = (failed.is_none() && impossible.is_none()).then(|| permute(false)).flatten();
        let permuted_to = best.borrow().as_ref().map(|(s, _)| *s);
        // 4: the second session, from the best so far, told what changed and every difference.
        // A pause before it leaves the cycle unfinished: a later round starts from here.
        // A function done again has had its second session, unless a pause came before it.
        let due = failed.is_none() && impossible.is_none() && !exact(&best) && !job.again.as_ref().is_some_and(|a| a.cycle);
        let paused = due && quiet.load(Ordering::SeqCst);
        if due && !paused && had < attempts {
            let now = best.borrow().clone();
            if let Some((_, code)) = &now {
                // The best in place, so the brief reads it and its differences.
                let _ = attempt(code);
            } else {
                let _ = at_start.put_back();
            }
            *shown.borrow_mut() = Some(header());
            // It has C now, though it had none when the round began: without this FDNY's
            // sub_459350 was told its best was 169 of 201 and not shown it, and went back to 118.
            let in_place = sm::Next { in_c: next.in_c || now.is_some(), ..next.clone() };
            let told = match sm::brief(folder, &in_place) {
                Ok(mut b) => {
                    b.first_difference = sm::every_difference(folder, next.entry);
                    b.next.score = now.as_ref().map(|(s, _)| *s);
                    let t = smm::brief_text(&b, &split.module, &job.more(learned.as_deref()), attempts - had);
                    let more =
                        smm::second_pass_text(from_first.as_ref().map(|(s, _)| *s), job.first, permuted.as_ref(), &job.brief.declarations, &b.declarations);
                    let tried = smm::tried_text(records, &split.module, next.entry, b.current.as_deref());
                    Some((t + &tried + &more + &looks_first + smm::START_FROM_IT, b, more))
                }
                Err(e) => {
                    failed = Some(e);
                    None
                }
            };
            if let Some((text, brief, more)) = told {
                let level2 = second_level.or(level);
                let model: &mut ModelSlot = match second.as_deref_mut() {
                    Some(m) => m,
                    None => &mut *slot,
                };
                match sitting("second session, ", model, level2, &text, &brief, &more) {
                    Ok(ended) => {
                        answers += ended.answers;
                        if impossible.is_none() {
                            impossible.clone_from(&ended.impossible);
                        }
                        let a = about("second session", model, level2, &ended, last_model(&usage));
                        smm::keep_transcript(records, split, &job.next, &ended.messages, a);
                    }
                    Err(e) => failed = Some(e),
                }
            }
        }
        // 5: the permuter again, where the second session got further than the C it had: what a
        // session leaves a few instructions short is what it finishes (FDNY's sub_49e790).
        let further = best.borrow().as_ref().map(|(s, _)| *s) != permuted_to;
        if failed.is_none() && impossible.is_none() && further && !quiet.load(Ordering::SeqCst) {
            permute(true);
        }
        // The copy goes back as the round found it, for the lane's next function.
        let _ = at_start.put_back();
        if let Some(bytes) = scores_at_start {
            let _ = craft_anything_platform::fs::write_atomic(&folder.join(SCORES), &bytes);
        }
        let best = best.into_inner();
        if let Some(e) = failed {
            let failed = e.code != ErrorCode::Cancelled;
            if failed {
                fewer.store(true, Ordering::SeqCst);
            }
            out.error = Some(e);
            // A pause in the middle of a session keeps the best it had come to, and so does a
            // model that gives out: a later round carries on from there.
            let new = best.as_ref().is_some_and(|(_, code)| job.first || job.current.as_ref() != Some(code));
            if !((failed || quiet.load(Ordering::SeqCst)) && new) {
                break;
            }
        }
        let done = Answered {
            names: job.names.to_vec(),
            lane,
            answers,
            best: best.as_ref().map(|(s, _)| *s),
            matched: best.as_ref().is_some_and(|((m, o), _)| m == o && *o > 0),
            code: best.map(|(_, code)| code),
            impossible,
            cycle: !paused && out.error.is_none(),
            put_back: None,
            redone: job.again.is_some(),
        };
        let _held = answered.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all = read_answered(&split.folder);
        all.insert(format!("{:#x}", job.next.entry), done);
        if let Err(e) = write_answered(&split.folder, &all) {
            out.error = Some(e);
        }
        if out.error.is_some() {
            break;
        }
    }
    out
}

/// How many functions a round is made for: a share for each lane whose model still answers.
fn own_jobs(small: &SmallModel) -> usize {
    (1 + small.workers.len() - small.out.len()) * smm::FUNCTIONS_PER_ROUND
}

/// What ends the run after a round of `worked` lanes: a stop, or that every one of them failed.
/// With any still at work the run goes on without the others: FDNY's had one service's eight
/// workers beside two local models, and its credit was about to run out.
fn stops_the_run(errors: Vec<ToolError>, worked: usize) -> Option<ToolError> {
    let all = errors.len() >= worked;
    errors.into_iter().find(|e| all || e.code == ErrorCode::Cancelled)
}

impl Worker {
    /// A round of swarm mode: what an earlier round's lanes left is merged, the lead and its
    /// workers answer the next functions at the same time, and the lead merges their answers.
    pub(super) fn swarm_round(&mut self, ws: &mut Workspace, small: &mut SmallModel, splits: &[Split]) -> Result<Round, ToolError> {
        let mut lines = self.swarm_merge(ws, small, splits)?;
        if self.quiet.load(Ordering::SeqCst) {
            self.stop.cancel();
        }
        self.stop.check()?;
        let lanes = 1 + small.workers.len();
        let working = lanes - small.out.len();
        let own_jobs = own_jobs(small);
        // As many again for lanes that would wait for a slower one: a local model takes hours over
        // a function.
        let jobs = self.swarm_jobs(ws, small, splits, 2 * own_jobs, &mut lines)?;
        if jobs.is_empty() {
            if lines.is_empty() {
                return Err(self.small_model_over(splits, small.attempts));
            }
            return Ok(Round::Ran(format!("Swarm mode, this round:\n- {}", lines.join("\n- "))));
        }
        let started = std::time::Instant::now();
        self.step(
            ws,
            Step::Build,
            Status::Building,
            &format!("Swarm mode: {} functions between {working} models, each in a session of its own…", jobs.len().min(own_jobs)),
        )?;
        let mut folders = Vec::new();
        let mut engines = Vec::new();
        for lane in 0..lanes {
            let mut own = Vec::new();
            for split in splits {
                let copy = ws.records_dir().join(LANES_DIR).join(format!("lane-{lane}")).join(split.folder.file_name().unwrap_or_default());
                mirror(&split.folder, &copy)?;
                rebase_record(&split.folder, &copy)?;
                own.push(copy);
            }
            folders.push(own);
            engines.push(self.lane_engine(ws)?);
        }
        let error = self.swarm_work(ws, small, splits, &jobs, &folders, &engines);
        let worked = started.elapsed().as_secs();
        lines.push(format!("{working} models answered at once for {} min {} s", worked / 60, worked % 60));
        lines.extend(self.swarm_merge(ws, small, splits)?);
        if let Some(e) = error {
            return Err(e);
        }
        Ok(Round::Ran(format!("Swarm mode, this round:\n- {}", lines.join("\n- "))))
    }

    /// An engine of the lane's own, with the run's settings and the project open, so its builds
    /// don't wait on the run's session.
    pub(super) fn lane_engine(&self, ws: &Workspace) -> Result<Engine, ToolError> {
        let settings = self.engine.session().settings.clone();
        let mut session = craft_anything_engine::Session::new(settings);
        // Attached as the run's own session is: the project's investigation, and its inbox, by
        // which the build tools find the project.
        session.open_project(Project::open(&ws.investigation_dir())?)?;
        session.ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        session.carry_on_matching(true);
        Ok(Engine::new(session))
    }

    /// The round's functions, in the program's order: each with its brief from the split as it is
    /// now. A function with nowhere to put its C is recorded and left out, as small model mode does.
    fn swarm_jobs(&self, ws: &Workspace, small: &SmallModel, splits: &[Split], most: usize, lines: &mut Vec<String>) -> Result<Vec<Job>, ToolError> {
        let mut jobs: Vec<Job> = Vec::new();
        let mut opened = None;
        for (i, split) in splits.iter().enumerate() {
            let tried = smm::read_record(&split.folder);
            let answered = read_answered(&split.folder);
            let mut picked = std::collections::BTreeSet::new();
            // Those the last merge put back come first.
            let mut again: Vec<u64> = answered
                .iter()
                .filter(|(_, a)| a.put_back.is_some())
                .rev()
                .filter_map(|(e, _)| u64::from_str_radix(e.trim_start_matches("0x"), 16).ok())
                .collect();
            while jobs.len() < most {
                let done = |e: u64| {
                    let key = format!("{e:#x}");
                    picked.contains(&e) || answered.contains_key(&key) || tried.get(&key).is_some_and(|t| smm::had_its_turns(t, small.attempts))
                };
                let next = match again.pop() {
                    Some(at) => {
                        let Some(next) = pending(&split.folder, at)? else { continue };
                        next
                    }
                    None => {
                        let Some(next) = sm::next_function(&split.folder, &done)? else { break };
                        next
                    }
                };
                picked.insert(next.entry);
                if next.source.is_none() {
                    record(&split.folder, &next, small.attempts, "none compiled", None, false)?;
                    // As small model mode: no file to put it in, so it has no more turns.
                    let mut all = smm::read_record(&split.folder);
                    if let Some(t) = all.get_mut(&format!("{:#x}", next.entry)) {
                        t.sessions = t.sessions.max(smm::SESSIONS_PER_FUNCTION);
                    }
                    let bytes = serde_json::to_vec_pretty(&all).map_err(|e| ToolError::internal(e.to_string()))?;
                    craft_anything_platform::fs::write_atomic(&split.folder.join(smm::RECORD), &bytes)?;
                    lines.push(format!("{}: no file in the split has its INCLUDE_ASM line or its C, so it was left out", label(&next)));
                    continue;
                }
                let brief = sm::brief(&split.folder, &next)?;
                let pseudo = smm::pseudo_c(&|tool, params| self.call(tool, params), split, &next, &mut opened);
                let persons = next.persons_source.as_deref().and_then(|at| smm::persons_function(&ws.root, at));
                let note = smm::small_model_note(ws);
                let text = {
                    let more = smm::More { pseudo: pseudo.as_deref(), persons: persons.as_deref(), note: note.as_deref(), compiler: None };
                    smm::brief_text(&brief, &split.module, &more, small.attempts)
                };
                let names = [brief.symbol.clone(), next.name.clone(), next.split_name.clone()];
                // A function an earlier round gave a session (before the cycle) starts at the
                // permuter from its C, when it has some.
                let sessions = tried.get(&format!("{:#x}", next.entry)).map_or(0, |t| t.sessions);
                let again = answered.get(&format!("{:#x}", next.entry)).cloned();
                let first = again.is_some() || sessions == 0 || !next.in_c || brief.current.is_none();
                let current = if first { None } else { brief.current.clone() };
                let decompiled = pseudo.as_deref().filter(|_| first && !next.in_c && again.is_none()).and_then(|p| {
                    let language = lookup::language(brief.language).filter(|l| l.decompiled.is_some())?;
                    smm::decompiled_answer(&sm::in_split_names(&split.folder, p, language), &brief.symbol, Some(language))
                });
                jobs.push(Job { split: i, next, text, names, first, current, pseudo, persons, note, brief, decompiled, again });
            }
        }
        Ok(jobs)
    }

    /// The lanes at work, each on its own thread with its own model, engine and copies; returns
    /// why the work stopped early, if it did. Each reply's usage is recorded as it comes: kept until
    /// the round's end, FDNY's usage.json didn't move for the two hours of a round.
    fn swarm_work(
        &mut self,
        ws: &Workspace,
        small: &mut SmallModel,
        splits: &[Split],
        jobs: &[Job],
        folders: &[Vec<PathBuf>],
        engines: &[Engine],
    ) -> Option<ToolError> {
        let queue = AtomicUsize::new(0);
        let own_jobs = own_jobs(small);
        let at_work = AtWork::default();
        let fewer = AtomicBool::new(false);
        let answered = Mutex::new(());
        let records = ws.records_dir();
        let attempts = small.attempts;
        let (lead_level, workers_level) = (small.level, small.workers_level);
        let (feed, tx, wake) = (self.feed.clone(), self.tx.clone(), self.wake.clone());
        let say = move |text: String| emit_event(&feed, &tx, &wake, RunEvent::Agent(AgentEvent::Status { text }));
        let root = self.usage.as_ref().map(|c| c.root.clone());
        let prices = small.prices.clone();
        let spent = move |u: &Usage, model: &str, local: bool| {
            let Some(root) = &root else { return };
            let cost = crate::price::cost(model, u, &prices, local);
            let input = u.input_tokens + u.cache_read_tokens + u.cache_write_tokens;
            if let Err(e) = ProjectUsage::update(root, |p| p.add_turn(input, u.output_tokens, cost, false)) {
                log::warn!("Couldn't save the swarm's usage in {}: {}", root.display(), e.message);
            }
        };
        let (passes, second_level) = (small.permuter_passes, small.second_level);
        let mut slots: Vec<(&mut ModelSlot, Option<Effort>)> = vec![(&mut small.slot, lead_level)];
        slots.extend(small.workers.iter_mut().map(|w| (w, workers_level)));
        let mut seconds: Vec<Option<&mut ModelSlot>> = small.second.iter_mut().map(Some).collect();
        seconds.resize_with(slots.len(), || None);
        let names: Vec<String> = slots.iter().map(|(s, _)| s.name.clone()).collect();
        let resting = small.out.clone();
        let outs: Vec<(usize, LaneOut)> = std::thread::scope(|scope| {
            let handles: Vec<_> = slots
                .into_iter()
                .zip(seconds)
                .enumerate()
                .filter(|(lane, _)| !resting.contains(lane))
                .map(|(lane, ((slot, level), second))| {
                    let cx = Lane {
                        lane,
                        slot,
                        level,
                        second,
                        second_level,
                        passes,
                        engine: &engines[lane],
                        folders: &folders[lane],
                        splits,
                        jobs,
                        queue: &queue,
                        own_jobs,
                        at_work: &at_work,
                        fewer: &fewer,
                        attempts,
                        records: &records,
                        answered: &answered,
                        cancel: self.stop.clone(),
                        quiet: self.quiet.clone(),
                        say: &say,
                        spent: &spent,
                    };
                    (lane, scope.spawn(move || run_lane(cx)))
                })
                .collect();
            handles
                .into_iter()
                .map(|(lane, h)| {
                    let crashed = |_| LaneOut { usage: Vec::new(), error: Some(ToolError::internal("A swarm lane stopped with a crash.")) };
                    (lane, h.join().unwrap_or_else(crashed))
                })
                .collect()
        });
        // The time worked; the tokens are in already.
        self.record_usage(None);
        let worked = outs.len();
        let errors: Vec<(usize, ToolError)> = outs.into_iter().filter_map(|(lane, out)| Some((lane, out.error?))).collect();
        for (lane, e) in errors.iter().filter(|(_, e)| e.code != ErrorCode::Cancelled) {
            let for_good = smm::no_use_asking(e);
            if for_good {
                small.out.insert(*lane);
            }
            let then = if for_good { "it's left out until the run is started again" } else { "it's tried again next round" };
            self.emit(RunEvent::Agent(AgentEvent::Status {
                text: format!("Swarm mode: {} stopped, as {} failed ({}); {then}.", who(*lane), names[*lane], smm::cut(&e.message, 200)),
            }));
        }
        stops_the_run(errors.into_iter().map(|(_, e)| e).collect(), worked)
    }

    /// The lead merges each split's waiting answers into the build in the program's order: as many
    /// as score together as they did alone in one build, the others one at a time after it; one
    /// that still doesn't hold up is done again next round, shown the lane's answer.
    fn swarm_merge(&mut self, ws: &mut Workspace, small: &mut SmallModel, splits: &[Split]) -> Result<Vec<String>, ToolError> {
        let mut lines = Vec::new();
        let records = ws.records_dir();
        // One line per decision in the records' merges.jsonl: which lane's answer, and what the
        // lead did with it and why.
        let log = |next: &sm::Next, module: &str, a: &Answered, decision: &str, score: Option<(u64, u64)>, why: &str| {
            smm::log_merge(
                &records,
                json!({"module": module, "entry": format!("{:#x}", next.entry), "function": next.name, "lane": who(a.lane), "lane_best": a.best,
                    "lane_answers": a.answers, "decision": decision, "score": score, "why": why}),
            );
        };
        for split in splits {
            let base = &split.folder;
            let answered = read_answered(base);
            if answered.is_empty() {
                continue;
            }
            // Each with the function as the split had it before the merge: one that matches once
            // merged is no longer pending.
            let mut placed: Vec<(sm::Next, Answered)> = Vec::new();
            // What stays for the next round: answers put back, now or before, to be done again.
            let mut left: BTreeMap<String, Answered> = BTreeMap::new();
            for (entry, a) in &answered {
                let Some(at) = u64::from_str_radix(entry.trim_start_matches("0x"), 16).ok() else { continue };
                let Some(next) = pending(base, at)? else { continue };
                if a.put_back.is_some() {
                    left.insert(entry.clone(), a.clone());
                } else if let Some(why) = &a.impossible {
                    record(base, &next, small.attempts, "can't be C", None, a.cycle)?;
                    log(&next, &split.module, a, "left in assembly", None, why);
                    lines.push(format!("{}: {why} It stays in assembly", label(&next)));
                } else if a.code.is_none() {
                    record(base, &next, small.attempts, "none compiled", None, a.cycle)?;
                    log(&next, &split.module, a, "left as it was", None, "no answer built");
                    lines.push(format!("{}: none of {} answers from {} built, so it was left as it was", label(&next), a.answers, who(a.lane)));
                } else if let (Some((m0, o0)), Some((m, o))) = (next.score.filter(|_| next.in_c), a.best)
                    && smm::share(m0, o0) >= smm::share(m, o)
                {
                    record(base, &next, small.attempts, "best kept", Some((m0, o0)), a.cycle)?;
                    log(&next, &split.module, a, "kept the C the split had", Some((m0, o0)), "the lane's best was no better");
                    lines.push(format!(
                        "{}: {}'s answers came to at most {m} of {o}, no better than the {m0} of {o0} its C already had, so that C was kept",
                        label(&next),
                        who(a.lane)
                    ));
                } else {
                    placed.push((next, a.clone()));
                }
            }
            placed.sort_by_key(|(next, _)| next.entry);
            let merged = merge_together(&|tool, params| self.call(tool, params), base, &placed)?;
            if placed.len() > 1 {
                self.emit(RunEvent::Agent(AgentEvent::Status {
                    text: format!("Swarm mode: {} of the round's {} answers merged in one build.", merged.len(), placed.len()),
                }));
            }
            let mut put_back_any = false;
            for (found, a) in &placed {
                let at = &found.entry;
                let together = merged.contains_key(at);
                let next = if together { found.clone() } else { pending(base, *at)?.unwrap_or_else(|| found.clone()) };
                let (Some(code), Some(source)) = (a.code.as_deref(), next.source.clone()) else { continue };
                let names: [String; 3] = std::array::from_fn(|i| a.names.get(i).cloned().unwrap_or_default());
                let lane_best = a.best.unwrap_or((0, 1));
                let mut own = merged.get(at).cloned();
                let held = if together {
                    Some(lane_best)
                } else {
                    let before = sm::Saved::take(base, &source);
                    let mut this = next.clone();
                    let (built, with_own) = smm::build_answer(&|tool, params| self.call(tool, params), base, &mut this, &source, code, &names);
                    own = with_own;
                    match built {
                        Built::Scored { matched, out_of, broke, .. }
                            if broke.is_empty() && smm::share(matched, out_of) >= smm::share(lane_best.0, lane_best.1) =>
                        {
                            Some((matched, out_of))
                        }
                        other => {
                            before.put_back()?;
                            put_back_any = true;
                            let what = match other {
                                Built::Scored { broke, .. } if !broke.is_empty() => format!("broke {}", broke.join(", ")),
                                Built::Scored { matched, out_of, .. } => format!("came to {matched} of {out_of}"),
                                Built::Failed(why) => format!("didn't build: {}", smm::cut(smm::error_line(&why), 300)),
                                Built::Impossible(why) => why,
                            };
                            if a.redone {
                                // Its second time: as many turns as a function gets.
                                let had = next.score.filter(|_| next.in_c);
                                record(base, &next, small.attempts, if had.is_some() { "best kept" } else { "didn't hold up" }, had, a.cycle)?;
                                log(&next, &split.module, a, "put back again; left as it was", had, &what);
                                lines.push(format!("{}: {}'s answer {what} in the merge again, so it was left as it was", label(&next), who(a.lane)));
                            } else {
                                log(&next, &split.module, a, "put back; done again next round", None, &what);
                                lines.push(format!("{}: {}'s answer {what} in the merge, so the next round does it again", label(&next), who(a.lane)));
                                left.insert(format!("{at:#x}"), Answered { put_back: Some(what), ..a.clone() });
                            }
                            None
                        }
                    }
                };
                let Some((m, o)) = held else { continue };
                let names_ref: Vec<&str> = names.iter().map(String::as_str).collect();
                if let Ok(answer) = sm::parse_answer(own.as_deref().unwrap_or(code), &names_ref)
                    && let Ok(learned) = sm::scrape(base, &next, &answer)
                    && !learned.is_empty()
                {
                    self.emit(RunEvent::Agent(AgentEvent::Status {
                        text: format!("Swarm mode: names kept for the functions after it: {}.", learned.join(", ")),
                    }));
                }
                let matched = m == o && o > 0;
                record(base, &next, small.attempts, if matched { "matched" } else { "best kept" }, Some((m, o)), a.cycle)?;
                let how = if together { "merged with the round's other answers in one build" } else { "merged on its own" };
                log(&next, &split.module, a, how, Some((m, o)), "it scored at least what it did on the lane's copy");
                lines.push(if matched {
                    format!("{} matches ({}, merged by the lead)", label(&next), who(a.lane))
                } else {
                    format!("{}: best {m} of {o} instructions match ({}, merged by the lead; not matched)", label(&next), who(a.lane))
                });
            }
            if put_back_any {
                let _ = self.call("native_reasm_hybrid", json!({"folder": base.display().to_string()}));
            }
            write_answered(base, &left)?;
        }
        Ok(lines)
    }
}

/// The builds [`merge_together`] tries before the rest go one at a time.
const TOGETHER_TRIES: usize = 4;

/// Merge as many of `placed` into the split at `base` as hold up in one build: each scores at
/// least what it did alone, and no other function matches less. Those that don't are left out and
/// the others tried again; where the build doesn't say which one is at fault, half are. Returns
/// the entries merged; the split has nothing of the others. One answer alone goes the
/// one-at-a-time way.
///
/// It was all or nothing, and put answers in place without what [`smm::place`] adds: none of
/// FDNY's 77 were merged so, at two minutes each with every lane waiting.
fn merge_together(
    call: &dyn Fn(&str, Value) -> Result<ToolOutput, ToolError>,
    base: &Path,
    placed: &[(sm::Next, Answered)],
) -> Result<BTreeMap<u64, String>, ToolError> {
    let scored_before = smm::scored_now(base);
    let build = || call("native_reasm_hybrid", json!({"folder": base.display().to_string()})).map_or(Value::Null, |o| o.to_json()["result"].clone());
    let mut trying: Vec<&(sm::Next, Answered)> = placed.iter().collect();
    // The addresses of names a link missed, for the tries after it.
    let mut found_for: BTreeMap<u64, BTreeMap<String, u64>> = BTreeMap::new();
    // Each with its own copies of the shared declarations it changes, once those hurt another.
    let mut own = false;
    for _ in 0..TOGETHER_TRIES {
        if trying.len() < 2 {
            break;
        }
        let snapshot = Snapshot::take(base)?;
        let mut in_place: Vec<InPlace> = Vec::new();
        for (index, (found, a)) in trying.iter().copied().enumerate() {
            let next = found.clone();
            let names: [String; 3] = std::array::from_fn(|i| a.names.get(i).cloned().unwrap_or_default());
            let (Some(code), Some(source)) = (a.code.as_deref(), next.source.clone()) else { continue };
            let code = sm::with_settled(base, &next, code).unwrap_or_else(|| code.to_string());
            let Ok((mut p, code)) = place_beside(base, &next, &source, code, &names, own) else { continue };
            p.symbols.extend(found_for.get(&next.entry).cloned().unwrap_or_default());
            if !sm::register(base, &next, &source, &p.symbol, &p.symbols)? {
                snapshot.put_back()?;
                return Ok(BTreeMap::new());
            }
            in_place.push(InPlace { index, best: a.best.unwrap_or((0, 1)), next, source, symbol: p.symbol, code });
        }
        let mut v = build();
        // The names their objects use as compiled, after a link that missed them.
        let undefined: Vec<String> = v["undefined"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        if v["built"] == false && !undefined.is_empty() {
            let mut named = false;
            for p in &in_place {
                let found = sm::addresses_for(base, p.next.entry, &undefined);
                named |= !found.is_empty() && sm::register(base, &p.next, &p.source, &p.symbol, &found)?;
                found_for.entry(p.next.entry).or_default().extend(found);
            }
            if named {
                v = build();
            }
        }
        let (mut held, others_hurt) = judge(&v, &in_place, &scored_before);
        let all_hold = |held: &BTreeSet<u64>, others_hurt: bool| !others_hurt && held.len() == in_place.len();
        let kept = |in_place: &[InPlace]| in_place.iter().map(|p| (p.next.entry, p.code.clone())).collect();
        if all_hold(&held, others_hurt) {
            return Ok(kept(&in_place));
        }
        // One that comes nearer compiled the other way was, on its lane's copy. Not one that
        // didn't compile: turned too, two of FDNY's failed the link for ten that held up.
        let compiled = |p: &&InPlace| matches!(smm::built_from(&v, &format!("{:#x}", p.next.entry), &scored_before), Built::Scored { .. });
        let mut turned = false;
        for p in in_place.iter().filter(|p| !others_hurt && !held.contains(&p.next.entry)).filter(compiled) {
            turned |= sm::other_way(base, &p.next, &p.code).is_some_and(|alone| sm::set_alone(base, &[p.next.entry], alone));
        }
        if turned {
            let (now, others_hurt) = judge(&build(), &in_place, &scored_before);
            if all_hold(&now, others_hurt) {
                return Ok(kept(&in_place));
            }
            // Those that held up before it are known to.
            if !others_hurt && now.len() > held.len() {
                held = now;
            }
        }
        snapshot.put_back()?;
        if others_hurt && !own {
            own = true;
            continue;
        }
        // None is shown to be at fault: the first half may do without whichever is.
        trying = if held.is_empty() || held.len() == in_place.len() {
            trying[..trying.len() / 2].to_vec()
        } else {
            in_place.iter().filter(|p| held.contains(&p.next.entry)).map(|p| trying[p.index]).collect()
        };
    }
    Ok(BTreeMap::new())
}

/// Put `code` in place among the answers merged with it: with `own`, going by its own copies of
/// the shared declarations it changes. Returns it as placed.
fn place_beside(folder: &Path, next: &sm::Next, source: &Path, code: String, names: &[String; 3], own: bool) -> Result<(smm::Placed, String), String> {
    let before = sm::Saved::take(folder, source);
    let placed = smm::place(folder, next, &code, names)?;
    if !own || placed.spliced.changed.is_empty() {
        return Ok((placed, code));
    }
    before.put_back().map_err(|e| e.message)?;
    let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    let answer = sm::parse_answer(&code, &wanted)?;
    let code = sm::own_copies(folder, next, &answer, &placed.spliced.changed, &code, false).unwrap_or(code);
    Ok((smm::place(folder, next, &code, names)?, code))
}

/// An answer [`merge_together`] put in place.
struct InPlace {
    /// Its place among those tried.
    index: usize,
    best: (u64, u64),
    next: sm::Next,
    source: PathBuf,
    symbol: String,
    code: String,
}

/// Which of the answers in place score in the build `v` at least what they did alone, and whether
/// it failed or another function matches less in it than `before`.
fn judge(v: &Value, in_place: &[InPlace], before: &BTreeMap<String, u64>) -> (BTreeSet<u64>, bool) {
    let scores = |p: &InPlace| {
        matches!(smm::built_from(v, &format!("{:#x}", p.next.entry), before),
            Built::Scored { matched, out_of, .. } if smm::share(matched, out_of) >= smm::share(p.best.0, p.best.1))
    };
    let held = in_place.iter().filter(|p| scores(p)).map(|p| p.next.entry).collect();
    let ours: BTreeSet<String> = in_place.iter().map(|p| format!("{:#x}", p.next.entry)).collect();
    let now: BTreeMap<&str, u64> =
        v["functions"].as_array().into_iter().flatten().filter_map(|f| Some((f["entry"].as_str()?, f["matched"].as_u64()?))).collect();
    let hurt = before.iter().any(|(e, m)| !ours.contains(e) && now.get(e.as_str()).copied().unwrap_or(0) < *m);
    (held, hurt || v["built"] == false || now.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a function had before a pause is counted from its records: its second session's
    /// answers, not its first's, and the permuter's whole run at the score it has.
    #[test]
    fn a_paused_functions_turns_are_counted() {
        let d = tempfile::tempdir().unwrap();
        smm::keep_built(d.path(), "a.exe", 0x1000, "the decompiler's version", "int f;", &Built::Failed(String::new()), &json!({"step": "first session"}));
        for step in ["first session", "second session", "second session"] {
            smm::keep_built(d.path(), "a.exe", 0x1000, "answer 1 of 8", "int f;", &Built::Failed(String::new()), &json!({"step": step}));
        }
        let had = |entry, step| smm::answers_had(d.path(), "a.exe", entry, step);
        assert_eq!((had(0x1000, "first session"), had(0x1000, "second session"), had(0x2000, "second session")), (1, 2, 0));
        let dir = d.path().join("small-model").join("permuter");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, passes, to) in [("a.exe_1000.json", 1000, [5, 9]), ("a.exe_1000_2.json", 12, [6, 9])] {
            std::fs::write(dir.join(name), json!({"run": {"passes": passes, "to": to}}).to_string()).unwrap();
        }
        let done = |score| smm::permuted_already(d.path(), "a.exe", 0x1000, score, 1000);
        assert!(done((5, 9)) && !done((6, 9)) && !done((7, 9)), "one cut short is made again");
    }

    /// A function written as its class's constructor still has rewrites to try.
    #[test]
    fn a_function_written_as_a_constructor_is_rewritten() {
        let code =
            "struct Box { int a; int b; Box(int n); };\nBox::Box(int n) : a(n)\n{\n    int i;\n    int j;\n    i = n;\n    j = n + 1;\n    b = n + 2;\n}\n";
        let names = ["sub_1000".to_string(), String::new(), "sub_1000".to_string()];
        let moves = craft_anything_decompile::rewrite::moves;
        assert!(moves(code, &names).is_empty() && !moves(code, &names_in(code, &names)).is_empty());
        let plain = "int sub_1000(int n) { return n; }";
        assert_eq!(names_in(plain, &names), names, "its own name is there already");
    }

    /// A lane's copy builds its own files: hybrid.json's paths into the split point into the copy,
    /// a later round brings the copy up to the split again, and the decompiler's C stays out.
    #[test]
    fn a_lanes_copy_builds_its_own_files_and_follows_the_split() {
        let d = tempfile::tempdir().unwrap();
        let (base, copy) = (d.path().join("match").join("D3DDrv.dll"), d.path().join("lane-1").join("D3DDrv.dll"));
        std::fs::create_dir_all(base.join("src")).unwrap();
        std::fs::create_dir_all(base.join("decompiled")).unwrap();
        std::fs::write(base.join("src").join("a.c"), "int a;").unwrap();
        std::fs::write(base.join("decompiled").join("1000_a.c"), "x").unwrap();
        let source = base.join("src").join("a.c").display().to_string();
        std::fs::write(base.join("hybrid.json"), serde_json::to_vec(&json!({"functions": [{"source": source}], "compiler": "C:/cl.exe"})).unwrap()).unwrap();
        mirror(&base, &copy).unwrap();
        rebase_record(&base, &copy).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(copy.join("hybrid.json")).unwrap()).unwrap();
        assert!(Path::new(v["functions"][0]["source"].as_str().unwrap()).starts_with(&copy), "{v}");
        assert_eq!(v["compiler"], "C:/cl.exe", "a path outside the split is left alone");
        assert!(!copy.join("decompiled").exists());
        std::fs::write(base.join("src").join("a.c"), "int a = 1;").unwrap();
        mirror(&base, &copy).unwrap();
        assert_eq!(std::fs::read_to_string(copy.join("src").join("a.c")).unwrap(), "int a = 1;");
    }

    /// A function's second session is kept beside its first, each with what it was.
    #[test]
    fn every_session_is_kept_with_its_lane() {
        let d = tempfile::tempdir().unwrap();
        let split = Split { folder: d.path().join("m"), original: None, module: "D3DDrv.dll".into() };
        let next = sm::Next {
            entry: 0x1000,
            name: "f".into(),
            split_name: "f".into(),
            insns: 3,
            asm_file: String::new(),
            source: None,
            in_c: false,
            score: None,
            persons_source: None,
            earlier: Vec::new(),
        };
        smm::keep_transcript(d.path(), &split, &next, &[crate::model::Msg::user_text("one")], json!({"lane": "worker 1"}));
        smm::keep_transcript(d.path(), &split, &next, &[crate::model::Msg::user_text("two")], json!({"lane": "lead"}));
        let dir = d.path().join("small-model");
        let sessions: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.path().is_file()).collect();
        assert_eq!(sessions.len(), 2, "the second didn't replace the first");
        for s in sessions {
            let about: Value = serde_json::from_slice(&std::fs::read(dir.join("about").join(s.file_name())).unwrap()).unwrap();
            assert!(about["lane"].is_string() && about["entry"] == "0x1000", "{about}");
        }
    }

    /// A comparison says where to read on: at the first place that decided something itself, with
    /// the values its branch tested.
    #[test]
    fn a_comparison_says_where_to_read_on() {
        let r = json!({"parts_at": [
            {"function": "0x10", "goes_by_the_answer_of": "0x99", "branch": {"instructions": ["0x11  test eax, eax", "0x13  jne 0x20"]}},
            {"function": "0x40", "goes_by_the_answer_of": null, "branch": {"instructions": ["0x41  mov ecx, edx", "0x43  cmp dword ptr [esi+8], ebx", "0x46  je 0x50"]}}]});
        let said = read_on(&r).unwrap();
        assert!(said.contains(r#"[{"at":"0x43","show":["[esi+8]","ebx"]}]"#) && said.contains("native_compiler_explore at 0x40"), "{said}");
        assert!(read_on(&json!({"parts_at": []})).is_none());
    }

    /// An answer the merge put back is told to the lane that does it again, with what it broke; one
    /// written before that was kept is read as not put back.
    #[test]
    fn a_put_back_answer_is_told_to_the_next_lane() {
        let old: Answered =
            serde_json::from_str(r#"{"names": ["f"], "lane": 1, "answers": 8, "code": "int f(void) { return 1; }", "best": [5, 9], "matched": false}"#)
                .unwrap();
        assert!(old.told().is_none() && !old.redone);
        let told = Answered { put_back: Some("broke g (0x20)".into()), ..old }.told().unwrap();
        assert!(told.contains("5 of 9") && told.contains("broke g (0x20)") && told.contains("return 1;"), "{told}");
    }

    /// A merge that doesn't hold up puts the split back: changed files as they were, new ones gone.
    #[test]
    fn a_merge_put_back_leaves_the_split_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        std::fs::create_dir_all(base.join("include")).unwrap();
        std::fs::create_dir_all(base.join("asm")).unwrap();
        std::fs::write(base.join("include").join("matched.h"), "old").unwrap();
        std::fs::write(base.join("hybrid.json"), "{}").unwrap();
        let snapshot = Snapshot::take(base).unwrap();
        std::fs::write(base.join("include").join("matched.h"), "new").unwrap();
        std::fs::write(base.join("include").join("added.h"), "x").unwrap();
        std::fs::write(base.join("hybrid.json"), "{\"f\": 1}").unwrap();
        snapshot.put_back().unwrap();
        assert_eq!(std::fs::read_to_string(base.join("include").join("matched.h")).unwrap(), "old");
        assert_eq!(std::fs::read_to_string(base.join("hybrid.json")).unwrap(), "{}");
        assert!(!base.join("include").join("added.h").exists());
    }

    /// One answer that doesn't hold up beside the others is left out, and they are merged.
    #[test]
    fn answers_that_hold_up_together_are_merged_without_the_one_that_does_not() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        for dir in ["src", "include"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let source = base.join("src/a.cpp");
        let entries = [0x30u64, 0x40, 0x50];
        let asm = |e: u64| format!("asm/0_text/{e:08x}_sub_{e:x}.s");
        std::fs::write(&source, entries.map(|e| format!("INCLUDE_ASM(\"{}\");\n", asm(e))).concat()).unwrap();
        std::fs::write(base.join("include/matched.h"), "").unwrap();
        std::fs::write(
            base.join("hybrid.json"),
            r#"{"version": 1, "compiler": {"family": "msvc", "program": "cl", "runs_in": "host"}, "flags": [], "flags_from": "", "functions": []}"#,
        )
        .unwrap();
        let placed: Vec<(sm::Next, Answered)> = entries
            .iter()
            .map(|e| {
                let name = format!("sub_{e:x}");
                let next = sm::Next {
                    entry: *e,
                    name: name.clone(),
                    split_name: name.clone(),
                    insns: 9,
                    asm_file: asm(*e),
                    source: Some(source.clone()),
                    in_c: false,
                    score: None,
                    persons_source: None,
                    earlier: Vec::new(),
                };
                let code = Some(format!("int {name}(void) {{ return {e}; }}\n"));
                (next, Answered { names: vec![name; 3], code, best: Some((5, 9)), ..Answered::default() })
            })
            .collect();
        // Which of them have their C in the source; 0x40 comes out worse beside another's.
        let build = |fails: bool| {
            let source = source.clone();
            move |_: &str, _: Value| -> Result<ToolOutput, ToolError> {
                let text = std::fs::read_to_string(&source).unwrap();
                let there: Vec<u64> = entries.into_iter().filter(|e| text.contains(&format!("int sub_{e:x}("))).collect();
                if fails && there.contains(&0x50) {
                    return Ok(ToolOutput::Value(json!({"built": false, "summary": "a.cpp(9) : error C2039: 'n'"})));
                }
                let score = |e: &u64| if *e == 0x40 && !fails && there.len() > 1 { 2 } else { 5 };
                let functions: Vec<Value> = there.iter().map(|e| json!({"entry": format!("{e:#x}"), "matched": score(e), "out_of": 9})).collect();
                Ok(ToolOutput::Value(json!({"built": true, "functions": functions})))
            }
        };
        let untouched = Snapshot::take(base).unwrap();
        assert_eq!(merge_together(&build(false), base, &placed).unwrap().into_keys().collect::<Vec<_>>(), [0x30, 0x50]);
        let text = std::fs::read_to_string(&source).unwrap();
        assert!(text.contains(&asm(0x40)) && !text.contains(&asm(0x30)) && !text.contains(&asm(0x50)), "{text}");
        // A build that doesn't say whose fault it is leaves the split as it was in the end.
        untouched.put_back().unwrap();
        assert!(merge_together(&build(true), base, &placed).unwrap().is_empty());
        // One that gives a type another function uses another shape has a copy of its own.
        std::fs::write(base.join("include/matched.h"), "class Str { int n; };\n").unwrap();
        std::fs::write(base.join("scores.json"), r#"{"0x10": {"matched": 4, "out_of": 4}}"#).unwrap();
        let mut two = placed[..2].to_vec();
        two[1].1.code = Some("class Str { char *p; };\nint sub_40(Str *s) { return s != 0; }\n".into());
        let shared = |_: &str, _: Value| -> Result<ToolOutput, ToolError> {
            let kept = std::fs::read_to_string(base.join("include/matched.h")).unwrap().contains("class Str { int n; };");
            let f = |e: &str, matched: u64| json!({"entry": e, "matched": matched, "out_of": 9});
            Ok(ToolOutput::Value(json!({"built": true, "functions": [f("0x10", if kept { 4 } else { 1 }), f("0x30", 5), f("0x40", 5)]})))
        };
        let merged = merge_together(&shared, base, &two).unwrap();
        assert!(merged.len() == 2 && merged[&0x40].contains("Str_in_sub_40"), "{merged:?}");
        untouched.put_back().unwrap();
        assert_eq!(std::fs::read_to_string(&source).unwrap(), entries.map(|e| format!("INCLUDE_ASM(\"{}\");\n", asm(e))).concat());
    }

    /// A lane with nothing left of the round takes more only while a slower one is at work, and
    /// the slower one doesn't in turn.
    #[test]
    fn a_fast_lane_works_on_while_a_slower_one_does() {
        let at_work = AtWork::default();
        let slow = at_work.on(0, 1);
        assert!(at_work.slower_than(5));
        let fast = at_work.on(1, 5);
        drop(slow);
        assert!(!at_work.slower_than(2) && !at_work.slower_than(5));
        drop(fast);
        assert!(!at_work.slower_than(9));
    }

    /// The run goes on while any lane's model still answers; a stop, or none left, ends it.
    #[test]
    fn a_run_goes_on_without_a_model_that_gave_out() {
        let credit = || ToolError::new(ErrorCode::BadInput, "no credit").with_details(json!({"status": 402}));
        assert!(smm::no_use_asking(&credit()) && !smm::no_use_asking(&ToolError::new(ErrorCode::TimedOut, "slow")));
        assert!(stops_the_run(vec![credit(), credit()], 3).is_none());
        assert!(stops_the_run(vec![credit(), credit()], 2).is_some());
        assert!(stops_the_run(vec![credit(), ToolError::cancelled()], 3).is_some_and(|e| e.code == ErrorCode::Cancelled));
    }
}

//! The steps instruction matching starts with, run by Craft Anything in small model and swarm mode
//! ([`craft_anything_engine::tools::reasm_tools::stages`] has what they are). Each round does one
//! piece of the step the project is at, and a step ends when its own gate holds: the program
//! builds, the check passes, every function's tests pass, no score fell. The models only write
//! source, test inputs and names; finding what breaks the check, running the tests, renaming and
//! moving code are done here. What each round leaves is committed.

use super::small_model::{self as smm, Round, SmallModel, Split};
use super::*;
use crate::agent::ModelSlot;
use crate::model::{Effort, Msg, Stop, TurnRequest, Usage};
use craft_anything_engine::tools::reasm_tools::format::{self, FORMAT_TOOL};
use craft_anything_engine::tools::reasm_tools::function_tests::{self, TEST_TOOL};
use craft_anything_engine::tools::reasm_tools::lookup;
use craft_anything_engine::tools::reasm_tools::stages::{self as st, Draft, Stage, Stages, key};
use craft_anything_engine::tools::reasm_tools::tidy::{self, Snapshot};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering as Order};

/// Answers a function's tests get to be written in, before what was written is taken as it is.
const TEST_ANSWERS: u32 = 5;
/// How much of the original's code a function's tests are asked to run.
const COVER: u64 = 80;
/// Sessions a function gets in a step before it's left built from the original's assembly.
const SESSIONS: u32 = 3;
/// Functions each model takes in a round before what they did is put together.
const EACH: usize = 3;
/// How much of the drafts one naming request shows, and how many requests a round has per model.
const NAMING_BYTES: usize = 24 * 1024;
const NAMING_EACH: usize = 4;
/// Functions one grouping request lists.
const GROUPING: usize = 400;
/// Times a sharing or grouping is done again without the functions it made worse.
const AGAIN: usize = 5;
const ASM_BYTES: usize = 16 * 1024;
const SOURCE_BYTES: usize = 32 * 1024;

const REPAIR: &str = "You work on one function of a program that is being rebuilt from its machine code. You get the original function's disassembly and the source written for it so far. The original is always right: where the two differ, the source is wrong. Change only what makes it behave otherwise than the original; keep the function's name and what it is given and gives back, as the rest of the program calls it.";
const NAMING: &str = "You give names to the parts of a program that was rebuilt from its machine code, whose names were made up from addresses. You name things for what they do or hold, as the program's author would have, and leave alone what you can't tell.";

/// What a talk with a model is sent through and told.
struct Line<'a> {
    stop: &'a Stop,
    say: &'a (dyn Fn(String) + Sync),
    spent: &'a (dyn Fn(&Usage, &str, bool) + Sync),
}

/// Ask `slot` until `judge` takes an answer (None) or `answers` are had; `judge` says what is wrong
/// with one it doesn't take. Whether one was taken.
fn talk(
    slot: &mut ModelSlot,
    level: Option<Effort>,
    system: &str,
    first: String,
    answers: u32,
    line: &Line<'_>,
    judge: &mut dyn FnMut(&str) -> Result<Option<String>, ToolError>,
) -> Result<bool, ToolError> {
    let mut messages = vec![Msg::user_text(&first)];
    let name = slot.name.clone();
    for _ in 0..answers {
        let own = slot.model.keeps_thinking_level();
        let request = TurnRequest {
            system,
            messages: &messages,
            tools: &[],
            effort: level.or(slot.effort).unwrap_or(Effort::Medium),
            max_tokens: if own { smm::LOCAL_TOKENS } else { smm::MAX_TOKENS },
            reasoning: level,
        };
        let wait = smm::Wait { name: &name, stall: slot.stall.unwrap_or(crate::agent::STALL_LIMIT), say: line.say };
        let Some((r, _)) = smm::ask(slot.model.as_mut(), &request, line.stop, &wait, None)? else { return Ok(false) };
        (line.spent)(&r.usage, &r.model, slot.local);
        let text = r.message.text();
        let told = if text.trim().is_empty() {
            Some("That answer had nothing in it. Answer with only the block asked for.".to_string())
        } else {
            judge(&text)?
        };
        let Some(told) = told else { return Ok(true) };
        messages.push(r.message);
        messages.push(Msg::user_text(&told));
    }
    Ok(false)
}

/// The last fenced block of `text` that reads as JSON, or `text` itself when it does.
fn json_in(text: &str) -> Option<Value> {
    let blocks: Vec<&str> = text.split("```").skip(1).step_by(2).collect();
    let body = |b: &str| b.trim_start_matches(|c: char| c.is_ascii_alphanumeric()).trim().to_string();
    blocks.iter().rev().find_map(|b| serde_json::from_str(&body(b)).ok()).or_else(|| serde_json::from_str(text.trim()).ok())
}

/// A piece of work for the models, and what came of it.
type Work<'a, J, R> = dyn Fn(usize, &mut ModelSlot, Option<Effort>, &J) -> Result<R, ToolError> + Sync + 'a;

/// Have the models at once work through `jobs`, each taking the next when it's done with one. What
/// came of each job done, in the jobs' order, and the first error that stopped a model.
fn on_all<J: Sync, R: Send>(small: &mut SmallModel, jobs: &[J], work: &Work<'_, J, R>) -> (Vec<(usize, R)>, Option<ToolError>) {
    let next = AtomicUsize::new(0);
    let out = small.out.clone();
    let (lead, others) = (small.level, small.workers_level);
    let mut slots: Vec<(&mut ModelSlot, Option<Effort>)> = vec![(&mut small.slot, lead)];
    slots.extend(small.workers.iter_mut().map(|w| (w, others)));
    let lanes: Vec<(usize, Vec<(usize, R)>, Option<ToolError>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = slots
            .into_iter()
            .enumerate()
            .filter(|(lane, _)| !out.contains(lane))
            .map(|(lane, (slot, level))| {
                let next = &next;
                scope.spawn(move || {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Order::SeqCst);
                        let Some(job) = jobs.get(i) else { return (lane, done, None) };
                        match work(lane, slot, level, job) {
                            Ok(r) => done.push((i, r)),
                            Err(e) => return (lane, done, Some(e)),
                        }
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_else(|_| (0, Vec::new(), Some(ToolError::internal("A model's work stopped with a crash."))))).collect()
    });
    let (mut done, mut error) = (Vec::new(), None);
    for (lane, d, e) in lanes {
        done.extend(d);
        if let Some(e) = e {
            if smm::no_use_asking(&e) {
                small.out.insert(lane);
            }
            // A pause is the one to give when there is one.
            if error.is_none() || e.code == ErrorCode::Cancelled {
                error = Some(e);
            }
        }
    }
    done.sort_by_key(|d| d.0);
    // A run goes on with the models it has left.
    let left = 1 + small.workers.len() > small.out.len();
    (done, error.filter(|e| e.code == ErrorCode::Cancelled || !left))
}

fn read_cut(p: &Path, most: usize) -> String {
    smm::cut(&std::fs::read_to_string(p).unwrap_or_default(), most)
}

fn fence_of(source: &Path) -> (&'static str, &'static str) {
    lookup::language_of(&source.to_string_lossy(), true).map_or(("source", ""), |l| (l.name, l.fences.first().copied().unwrap_or_default()))
}

/// The function as its session is first shown it.
fn shown(folder: &Path, module: &str, d: &Draft) -> String {
    let (language, fence) = fence_of(&d.source);
    format!(
        "The function at {:#x} of {module}, called {} in the source.\n\nThe original's disassembly (AT&T syntax; L_<address> is the original's address):\n```\n{}\n```\n\nIts source so far, a whole {language} file:\n```{fence}\n{}\n```",
        d.entry,
        d.symbol,
        read_cut(&folder.join(&d.asm_file), ASM_BYTES),
        read_cut(&d.source, SOURCE_BYTES)
    )
}

const TESTS_ASKED: &str = "Write unit tests for the original function. A test is only inputs; what it should come to is what the original does with them, which Craft Anything finds by running it. Answer with one ```json block:\n{\"returns\": \"int32\", \"cases\": [{\"name\": \"an empty list\", \"args\": [3, \"0x20000000\"], \"registers\": {\"ecx\": \"0x20001000\"}, \"memory\": [{\"address\": \"0x20000000\", \"values\": [1, {\"f32\": 1.5}, {\"u8\": 7}, {\"function\": \"0x401000\"}, {\"text\": \"abc\"}, {\"zeros\": 16}]}], \"calls\": {\"0x402000\": {\"return\": 1}, \"timeGetTime\": {\"return\": 100}}}]}\n- returns: \"nothing\", \"int32\" (pointers too), \"int16\", \"int8\" or \"float\".\n- args are the stack arguments in order; registers those it reads (ecx for a member function's object). A plain number is 32 bits.\n- Put the objects it is given at 0x20000000 and up, with every field it reads and valid pointers in them.\n- calls: what a function (by its address in the original) or an import (by name; add \"pops\", the bytes of arguments it takes off the stack) answers instead of running. Every import it calls needs one.\n- Between them the cases should take every branch: the ordinary case, the edges, and the failures it handles.";

/// What came of a function's session in steps 2 to 4.
struct Mended {
    draft: Draft,
    /// Its source, when the session changed it.
    source: Option<String>,
    tests: Option<Vec<u8>>,
    passed: bool,
    /// Why its tests couldn't be written, when none ran on the original.
    no_tests: Option<String>,
}

/// What [`Worker::mend`] calls and is told.
struct Bench<'a> {
    call: &'a dyn Fn(&str, Value) -> Result<ToolOutput, ToolError>,
    folder: &'a Path,
    module: &'a str,
    /// Answers with source it gets.
    answers: u32,
}

fn result_of(o: ToolOutput) -> Value {
    o.to_json()["result"].clone()
}

/// Why `entry` isn't built from its source in `v`, a hybrid build's result; None when it is.
fn not_built(v: &Value, entry: u64) -> Option<String> {
    let k = key(entry);
    let of = |list: &str| v[list].as_array().and_then(|a| a.iter().find(|f| f["entry"].as_str() == Some(&k)));
    if let Some(f) = of("set_aside").or_else(|| of("cant_be_c")) {
        return Some(f["why"].as_str().unwrap_or("it can't be built from source: other code uses labels inside it").to_string());
    }
    if v["built"] != true {
        let undefined = v["undefined"].as_array().filter(|u| !u.is_empty()).map(|u| format!("\nNothing defines: {}", u.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")));
        return Some(format!("{}\n{}{}", v["summary"].as_str().unwrap_or("The build failed"), v["why"].as_str().unwrap_or_default(), undefined.unwrap_or_default()));
    }
    None
}

/// The source in an answer, for a function whose file it replaces whole.
fn source_in(text: &str, symbol: &str) -> Result<String, String> {
    let code = smm::code_block(text).ok_or("There was no source in that answer. Give the whole file in one fenced block.")?;
    if !code.contains(symbol) {
        return Err(format!("The source doesn't define {symbol}. Keep the function's name, and give the whole file."));
    }
    Ok(code)
}

/// One function's session: tests that run on the original, then its source until it passes them.
fn mend(slot: &mut ModelSlot, level: Option<Effort>, b: &Bench<'_>, d: &Draft, line: &Line<'_>) -> Result<Mended, ToolError> {
    let mut out = Mended { draft: d.clone(), source: None, tests: None, passed: false, no_tests: None };
    let folder = b.folder.display().to_string();
    let build = || (b.call)("native_reasm_hybrid", json!({"folder": folder})).map(result_of);
    // Here it is built from its source, whatever the program is.
    if !d.in_place {
        let held: BTreeSet<u64> = st::drafts(b.folder).iter().filter(|x| !x.in_place && x.entry != d.entry).map(|x| x.entry).collect();
        st::build_from(b.folder, &held)?;
    }
    let built = build()?;
    let mut wrong = not_built(&built, d.entry);
    let test = |params: Value| (b.call)(TEST_TOOL, params).map(result_of);
    let mut last: Option<Value> = None;
    if function_tests::tests_of(b.folder, d.entry).is_some() {
        last = test(json!({"folder": folder, "entry": key(d.entry)})).ok();
    }
    if last.is_none() && wrong.is_none() {
        let first = format!("{}\n\n{TESTS_ASKED}", shown(b.folder, b.module, d));
        let mut why = "no answer had tests".to_string();
        let mut left = TEST_ANSWERS;
        talk(slot, level, REPAIR, first, TEST_ANSWERS, line, &mut |text| {
            left -= 1;
            let Some(mut v) = json_in(text).filter(Value::is_object) else { return Ok(Some("That isn't one JSON object in a ```json block.".into())) };
            v["folder"] = json!(folder);
            v["entry"] = json!(key(d.entry));
            match test(v) {
                Ok(r) => {
                    let covers = r["covers_percent"].as_u64().unwrap_or(0);
                    let told = (covers < COVER && left > 0).then(|| {
                        format!(
                            "They all run on the original, and take it through {covers}% of its code. Not run yet, by the original's addresses: {}. Give all the cases again with more that go there.",
                            r["not_run"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()
                        )
                    });
                    last = Some(r);
                    Ok(told)
                }
                Err(e) if e.code == ErrorCode::Cancelled => Err(e),
                Err(e) => {
                    why = format!("{}{}", e.message, e.remediation.map(|r| format!(" {r}")).unwrap_or_default());
                    Ok(Some(why.clone()))
                }
            }
        })?;
        if last.is_none() {
            out.no_tests = Some(why);
            return Ok(out);
        }
    }
    let failing = |r: &Value| {
        let lines: Vec<String> = r["cases"].as_array().into_iter().flatten().filter_map(|c| Some(format!("- {}: {}", c["name"].as_str()?, c["difference"].as_str()?))).collect();
        lines.join("\n")
    };
    out.passed = wrong.is_none() && last.as_ref().is_some_and(|r| r["passed"] == true);
    if !out.passed {
        let (language, fence) = fence_of(&d.source);
        let ask = format!("Answer with the function's whole {language} file, corrected, in one ```{fence} block.");
        let said = match (&wrong, &last) {
            (Some(why), _) => format!("Its source doesn't build:\n{}", smm::cut(why, 3000)),
            (None, Some(r)) => format!("Its source does otherwise than the original in these unit tests:\n{}", failing(r)),
            (None, None) => String::new(),
        };
        let first = format!("{}\n\n{said}\n\n{ask}", shown(b.folder, b.module, d));
        let own = std::fs::read(&d.source).map_err(|e| ToolError::io(d.source.display(), e))?;
        let mut best = None;
        out.passed = talk(slot, level, REPAIR, first, b.answers, line, &mut |text| {
            let code = match source_in(text, &d.symbol) {
                Ok(c) => c,
                Err(why) => return Ok(Some(why)),
            };
            craft_anything_platform::fs::write_atomic(&d.source, code.as_bytes())?;
            wrong = not_built(&build()?, d.entry);
            if let Some(why) = &wrong {
                return Ok(Some(format!("That doesn't build:\n{}\n\n{ask}", smm::cut(why, 3000))));
            }
            // Its tests are written once it builds: another session has them to write.
            if last.is_none() {
                best = Some(code);
                return Ok(None);
            }
            let r = test(json!({"folder": folder, "entry": key(d.entry)}))?;
            if r["passed"] == true {
                best = Some(code);
                return Ok(None);
            }
            Ok(Some(format!("It builds, and still differs from the original:\n{}\n\n{ask}", failing(&r))))
        })? && last.is_some();
        if best.is_none() {
            craft_anything_platform::fs::write_atomic(&d.source, &own)?;
        }
        out.source = best;
    }
    out.tests = std::fs::read(test_file(b.folder, d.entry)).ok();
    Ok(out)
}

fn test_file(folder: &Path, entry: u64) -> PathBuf {
    folder.join(function_tests::FOLDER).join(format!("{entry:08x}.json"))
}

/// A split's step, by the record its functions' sessions are in.
fn step_of(folder: &Path) -> Stages {
    st::of(folder, !smm::read_record(folder).is_empty())
}

/// The step a project is at: the earliest of its splits'.
pub(super) fn stage_of(splits: &[Split]) -> Stage {
    splits.iter().map(|s| step_of(&s.folder).stage).min().unwrap_or(Stage::Match)
}

/// What a round of naming came to.
#[derive(Default)]
struct Named {
    names: usize,
    refused: usize,
    undone: usize,
}

impl Worker {
    /// A round of the steps before each function is matched exactly; None once every split is there.
    pub(super) fn stage_round(&mut self, ws: &mut Workspace, small: &mut SmallModel, splits: &[Split]) -> Result<Option<Round>, ToolError> {
        let stage = stage_of(splits);
        if stage == Stage::Match {
            return Ok(None);
        }
        if self.quiet.load(Ordering::SeqCst) {
            self.stop.cancel();
        }
        self.stop.check()?;
        self.step(ws, Step::Build, Status::Building, &format!("{}…", stage.said()))?;
        let at: Vec<Split> = splits.iter().filter(|s| step_of(&s.folder).stage == stage).cloned().collect();
        let mut lines = Vec::new();
        match stage {
            Stage::Whole => {
                for s in &at {
                    lines.push(self.whole(s)?);
                }
            }
            // The check is of the whole program, so all of it is waited for.
            Stage::Check => lines.push(self.check_step(ws, small, splits, &at)?),
            Stage::Same => {
                for s in &at {
                    lines.push(self.same_step(ws, small, splits, s)?);
                }
            }
            Stage::Tidy => {
                for s in &at {
                    lines.push(self.tidy_step(ws, small, s)?);
                }
            }
            Stage::Match => {}
        }
        let said = format!("{}:\n- {}", stage.said(), lines.join("\n- "));
        self.commit(ws, &lines.iter().fold(stage.said().to_string(), |a, l| format!("{a}. {l}")));
        Ok(Some(Round::Ran(said)))
    }

    /// Keep what a round left in the project's history, laid out first once the source is kept so
    /// ([`format`]); why it can't be is said once a run.
    pub(super) fn commit(&mut self, ws: &Workspace, why: &str) {
        for s in smm::splits(ws).iter().filter(|s| format::kept(&s.folder)) {
            if let Err(e) = self.call(FORMAT_TOOL, json!({"folder": s.folder.display().to_string()}))
                && self.seen.insert(format!("said:no-format:{}", s.folder.display()))
            {
                self.tell(format!("{}'s source couldn't be laid out before this commit: {}", s.module, e.message));
            }
        }
        let on = self.engine.session().settings.build.history;
        if let Err(off) = craft_anything_engine::history::snapshot(ws, on, why)
            && self.seen.insert("said:no-commits".into())
        {
            self.tell(format!("The steps' work isn't being committed: {}.", off.words()));
        }
    }

    fn tell(&self, text: String) {
        self.emit(RunEvent::Agent(AgentEvent::Status { text }));
    }

    fn hybrid(&self, folder: &Path) -> Result<Value, ToolError> {
        self.call("native_reasm_hybrid", json!({"folder": folder.display().to_string()})).map(result_of)
    }

    /// Step 1: every draft in the program, but for those that don't build, which are the
    /// original's assembly until step 3.
    fn whole(&mut self, split: &Split) -> Result<String, ToolError> {
        let mut s = step_of(&split.folder);
        let count = st::drafts(&split.folder).len();
        let mut built = Value::Null;
        for _ in 0..=count.min(200) {
            self.stop.check()?;
            let held: BTreeSet<u64> = s.held.keys().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect();
            st::build_from(&split.folder, &held)?;
            built = self.hybrid(&split.folder)?;
            if built["built"] == true {
                break;
            }
            let which = smm::unlinked(&built, &BTreeMap::new());
            let which: Vec<String> = which.into_iter().filter(|e| !s.held.contains_key(e)).collect();
            if which.is_empty() {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} doesn't build from its first drafts: {}", split.module, not_built(&built, 0).unwrap_or_default()))
                    .with_remediation("Build it with native_reasm_hybrid to see all of what it said, and correct or remove the function it names."));
            }
            for e in which {
                s.held.insert(e, "it uses names nothing in the program defines".into());
            }
        }
        if built["built"] != true {
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} still doesn't link from its first drafts.", split.module)));
        }
        for f in built["set_aside"].as_array().into_iter().flatten() {
            if let Some(e) = f["entry"].as_str() {
                s.held.insert(e.to_string(), smm::cut(f["why"].as_str().unwrap_or("it doesn't build"), 400));
            }
        }
        let from_source = built["from_c"].as_u64().unwrap_or(0);
        s.next(Stage::Check);
        st::keep(&split.folder, &s)?;
        let rest = if s.held.is_empty() { String::new() } else { format!(". {} don't build yet, so they are the original's assembly until step 3", s.held.len()) };
        Ok(format!("{}: {from_source} functions are built from source{rest}", split.module))
    }

    /// Put each split's build where the check runs the program, and run it. None: there is nothing
    /// to check it with.
    fn check_whole(&self, ws: &Workspace, splits: &[Split]) -> Result<Option<(bool, String)>, ToolError> {
        let inventory = craft_anything_engine::tools::native_modules::read_inventory(&ws.app_dir());
        let mut main = None;
        for s in splits {
            let Some(original) = &s.original else { continue };
            let name = original.file_name().unwrap_or_default();
            let built = s.folder.join("build-hybrid").join(name);
            if !built.is_file() {
                continue;
            }
            let rel = inventory.as_ref().and_then(|i| original.strip_prefix(&i.folder).ok()).map_or_else(|| PathBuf::from(name), Path::to_path_buf);
            let to = ws.bin_dir().map(|b| b.join(rel));
            if let Some(to) = &to {
                if let Some(d) = to.parent() {
                    std::fs::create_dir_all(d).map_err(|e| ToolError::io(d.display(), e))?;
                }
                std::fs::copy(&built, to).map_err(|e| ToolError::io(to.display(), e))?;
            }
            if matches!(&ws.manifest.target, TargetRef::Local { path } if path == original) || splits.len() == 1 {
                main = Some(to.unwrap_or(built));
            }
        }
        let Some(mut c) = self.stage_check(ws, main.as_deref())? else { return Ok(None) };
        if c.inconclusive {
            c = self.stage_check(ws, main.as_deref())?.unwrap_or(c);
        }
        if c.inconclusive {
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("The check couldn't judge the rebuilt program, twice: {}", c.note)));
        }
        let claims: Vec<String> = c.claims.iter().filter(|c| !c.passed).map(|c| format!("{}: {}", c.title, c.detail)).collect();
        Ok(Some((c.passed && claims.is_empty(), format!("{}\n{}", c.note, claims.join("\n")))))
    }

    /// Step 2: the check on the whole program. When it fails, the function at fault is found by
    /// halving, and the lead mends its source; what it can't is the original's assembly for now.
    fn check_step(&mut self, ws: &mut Workspace, small: &mut SmallModel, splits: &[Split], at: &[Split]) -> Result<String, ToolError> {
        let Some((passes, said)) = self.check_whole(ws, splits)? else {
            for s in at {
                let mut r = step_of(&s.folder);
                r.next(Stage::Same);
                st::keep(&s.folder, &r)?;
            }
            return Ok("The project has no check of its own and no kept runs of the original, so nothing was checked here: only each function's unit tests will hold the rebuild to the original".into());
        };
        if passes {
            for s in at {
                let mut r = step_of(&s.folder);
                r.next(Stage::Same);
                st::keep(&s.folder, &r)?;
            }
            return Ok("The rebuilt program passes the check".into());
        }
        for s in at {
            if let Some(line) = self.breaker(ws, small, splits, s, &said)? {
                return Ok(line);
            }
        }
        // Not one draft of any is at fault: the check fails with what matches exactly too.
        Err(ToolError::new(
            ErrorCode::ProgramFailed,
            format!("The check fails even with every function that doesn't match built from the original's assembly, so it can't tell which of them is wrong. It said: {}", smm::cut(&said, 1500)),
        )
        .with_remediation("Run your check on the original program: it has to pass there before it can judge the rebuild."))
    }

    /// Find the next function of `split` that makes the check fail, and have the lead mend it.
    fn breaker(&mut self, ws: &mut Workspace, small: &mut SmallModel, splits: &[Split], split: &Split, said: &str) -> Result<Option<String>, ToolError> {
        let mut s = step_of(&split.folder);
        let all: Vec<Draft> = st::drafts(&split.folder).into_iter().filter(|d| !s.held.contains_key(&key(d.entry))).collect();
        let aside: BTreeSet<u64> = s.held.keys().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect();
        let mut last = said.to_string();
        let mut passes = |n: usize| -> Result<bool, ToolError> {
            self.stop.check()?;
            let held: BTreeSet<u64> = all[n..].iter().map(|d| d.entry).chain(aside.iter().copied()).collect();
            st::build_from(&split.folder, &held)?;
            let v = self.hybrid(&split.folder)?;
            if v["built"] != true {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} stopped building while looking for what breaks the check: {}", split.module, not_built(&v, 0).unwrap_or_default())));
            }
            let (ok, now) = self.check_whole(ws, splits)?.unwrap_or((true, String::new()));
            self.tell(format!("The check {} with {n} of {} drafts of {} from source.", if ok { "passes" } else { "fails" }, all.len(), split.module));
            if !ok {
                last = now;
            }
            Ok(ok)
        };
        let from = s.passed_with.min(all.len());
        // With none of them, it is what matches that fails, or another module.
        if !passes(from)? {
            if from > 0 {
                s.passed_with = 0;
                st::keep(&split.folder, &s)?;
                return Ok(Some(format!("{}: the check no longer passes where it did, so the search starts over", split.module)));
            }
            st::build_from(&split.folder, &aside)?;
            self.hybrid(&split.folder)?;
            return Ok(None);
        }
        let Some(at) = st::next_breaker(from, all.len(), &mut passes)? else {
            return Ok(Some(format!("{}: the check passes with every draft", split.module)));
        };
        let d = all[at].clone();
        s.passed_with = at;
        s.breaks(&split.folder, d.entry, "the check fails with its source")?;
        st::keep(&split.folder, &s)?;
        self.tell(format!("{} at {:#x} makes the check fail, so the lead mends it.", d.symbol, d.entry));
        // The lead's answers are judged by the check itself.
        let held: BTreeSet<u64> = all[at + 1..].iter().map(|d| d.entry).chain(aside.iter().copied()).collect();
        st::build_from(&split.folder, &held)?;
        let own = std::fs::read(&d.source).map_err(|e| ToolError::io(d.source.display(), e))?;
        let (language, fence) = fence_of(&d.source);
        let ask = format!("Answer with the function's whole {language} file, corrected, in one ```{fence} block.");
        let first = format!(
            "{}\n\nWith this source in place the rebuilt program fails its check, and with the original's code in its place it passes, so something here does otherwise than the original. The check said:\n{}\n\nFind what differs and correct only that. {ask}",
            shown(&split.folder, &split.module, &d),
            smm::cut(&last, 4000)
        );
        let stop = Stop::for_tool(self.stop.clone());
        let (say, spent) = self.told_to(small);
        let line = Line { stop: &stop, say: &say, spent: &spent };
        let level = small.level;
        let answers = small.attempts;
        let mended = talk(&mut small.slot, level, REPAIR, first, answers, &line, &mut |text| {
            let code = match source_in(text, &d.symbol) {
                Ok(c) => c,
                Err(why) => return Ok(Some(why)),
            };
            craft_anything_platform::fs::write_atomic(&d.source, code.as_bytes())?;
            if let Some(why) = not_built(&self.hybrid(&split.folder)?, d.entry) {
                return Ok(Some(format!("That doesn't build:\n{}\n\n{ask}", smm::cut(&why, 3000))));
            }
            let (ok, now) = self.check_whole(ws, splits)?.unwrap_or((true, String::new()));
            Ok((!ok).then(|| format!("It builds, and the check still fails with it:\n{}\n\n{ask}", smm::cut(&now, 4000))))
        });
        let mended = match mended {
            Ok(m) => m,
            Err(e) => {
                craft_anything_platform::fs::write_atomic(&d.source, &own)?;
                return Err(e);
            }
        };
        if mended {
            s.held.remove(&key(d.entry));
        } else {
            craft_anything_platform::fs::write_atomic(&d.source, &own)?;
        }
        st::keep(&split.folder, &s)?;
        // The whole program again, for the next round's check.
        let held: BTreeSet<u64> = s.held.keys().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect();
        st::build_from(&split.folder, &held)?;
        self.hybrid(&split.folder)?;
        Ok(Some(if mended {
            format!("{}: {} at {:#x} made the check fail and is mended", split.module, d.symbol, d.entry)
        } else {
            format!("{}: {} at {:#x} makes the check fail and isn't mended yet, so it is the original's assembly until its unit tests show why", split.module, d.symbol, d.entry)
        }))
    }

    /// Where a round's models say what they wait for, and what each reply cost is added up.
    fn told_to(&self, small: &SmallModel) -> (impl Fn(String) + Sync + use<>, impl Fn(&Usage, &str, bool) + Sync + use<>) {
        let (feed, tx, wake) = (self.feed.clone(), self.tx.clone(), self.wake.clone());
        let say = move |text: String| emit_event(&feed, &tx, &wake, RunEvent::Agent(AgentEvent::Status { text }));
        let root = self.usage.as_ref().map(|c| c.root.clone());
        let prices = small.prices.clone();
        let spent = move |u: &Usage, model: &str, local: bool| {
            let Some(root) = &root else { return };
            let cost = crate::price::cost(model, u, &prices, local);
            let input = u.input_tokens + u.cache_read_tokens + u.cache_write_tokens;
            if let Err(e) = ProjectUsage::update(root, |p| p.add_turn(input, u.output_tokens, cost, false)) {
                log::warn!("Couldn't save the steps' usage in {}: {}", root.display(), e.message);
            }
        };
        (say, spent)
    }

    /// Steps 3 and 4: unit tests for each function that doesn't match, and its source until it
    /// passes them, a few functions a round; then the check again with what they changed.
    fn same_step(&mut self, ws: &mut Workspace, small: &mut SmallModel, splits: &[Split], split: &Split) -> Result<String, ToolError> {
        let mut s = step_of(&split.folder);
        let left = st::untested(&split.folder, &s, SESSIONS);
        if left.is_empty() {
            return self.same_gate(ws, splits, split, s);
        }
        let lanes = 1 + small.workers.len();
        let jobs: Vec<Draft> = left.iter().take(lanes * EACH).cloned().collect();
        let mut folders = Vec::new();
        let mut engines = Vec::new();
        for lane in 0..lanes {
            let copy = ws.records_dir().join(super::swarm::LANES_DIR).join(format!("lane-{lane}")).join(split.folder.file_name().unwrap_or_default());
            super::swarm::mirror(&split.folder, &copy)?;
            super::swarm::rebase_record(&split.folder, &copy)?;
            folders.push(copy);
            engines.push(self.lane_engine(ws)?);
        }
        let stop = Stop::for_tool(self.stop.clone());
        let (say, spent) = self.told_to(small);
        let answers = small.attempts;
        let cancel = self.stop.clone();
        let base = split.folder.clone();
        let (done, error) = on_all(small, &jobs, &|lane, slot, level, d: &Draft| {
            let folder = &folders[lane];
            // Its own copy, as the split is: another function's session was here before.
            super::swarm::mirror(&base, folder)?;
            super::swarm::rebase_record(&base, folder)?;
            let source = d.source.strip_prefix(&base).map_or_else(|_| d.source.clone(), |r| folder.join(r));
            let call = |tool: &str, params: Value| engines[lane].call(tool, params, CallOptions::new(Caller::Ui).with_consent(craft_anything_engine::Consent::Granted).with_cancel(cancel.clone()));
            let b = Bench { call: &call, folder, module: &split.module, answers };
            let mut own = mend(slot, level, &b, &Draft { source, ..d.clone() }, &Line { stop: &stop, say: &say, spent: &spent })?;
            own.draft = d.clone();
            Ok(own)
        });
        let mut changed = Vec::new();
        let (mut passed, mut none) = (0, 0);
        for (_, m) in done {
            let k = key(m.draft.entry);
            *s.sessions.entry(k.clone()).or_default() += 1;
            if let Some(why) = m.no_tests {
                none += 1;
                if s.sessions[&k] >= SESSIONS {
                    s.untested.insert(k, why);
                }
                continue;
            }
            if let Some(t) = &m.tests {
                let to = test_file(&split.folder, m.draft.entry);
                std::fs::create_dir_all(split.folder.join(function_tests::FOLDER)).map_err(|e| ToolError::io(to.display(), e))?;
                craft_anything_platform::fs::write_atomic(&to, t)?;
            }
            if let Some(code) = m.source {
                let was = std::fs::read(&m.draft.source).map_err(|e| ToolError::io(m.draft.source.display(), e))?;
                craft_anything_platform::fs::write_atomic(&m.draft.source, code.as_bytes())?;
                changed.push((m.draft.clone(), was));
            }
            if m.passed {
                passed += 1;
                // It does as the original, so whatever kept it out is tried again.
                s.held.remove(&k);
            }
        }
        st::keep(&split.folder, &s)?;
        let mut line = format!("{}: {passed} functions do as the original now ({none} got no tests this time)", split.module);
        line.push_str(&self.put_together(ws, splits, split, &mut s, &changed)?);
        line.push_str(&format!("; {} left", st::untested(&split.folder, &s, SESSIONS).len()));
        match error {
            Some(e) => Err(e),
            None => Ok(line),
        }
    }

    /// Build what a round changed into the program, run every test on it, and the check.
    fn put_together(&mut self, ws: &Workspace, splits: &[Split], split: &Split, s: &mut Stages, changed: &[(Draft, Vec<u8>)]) -> Result<String, ToolError> {
        let entries = |s: &Stages| -> BTreeSet<u64> { s.held.keys().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect() };
        st::build_from(&split.folder, &entries(s))?;
        let mut v = self.hybrid(&split.folder)?;
        let back = |d: &Draft, was: &[u8]| craft_anything_platform::fs::write_atomic(&d.source, was);
        if v["built"] != true {
            for (d, was) in changed {
                back(d, was)?;
            }
            v = self.hybrid(&split.folder)?;
            if v["built"] != true {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} no longer builds: {}", split.module, not_built(&v, 0).unwrap_or_default())));
            }
            return Ok("; they didn't build together, so their new source was put back".into());
        }
        self.call(TEST_TOOL, json!({"folder": split.folder.display().to_string(), "all": true}))?;
        // Several at once can break the check where each alone didn't.
        let Some((false, said)) = self.check_whole(ws, splits)? else { return Ok(String::new()) };
        let drafts: Vec<Draft> = st::drafts(&split.folder).into_iter().filter(|d| !s.held.contains_key(&key(d.entry))).collect();
        let news: Vec<&Draft> = drafts.iter().filter(|d| changed.iter().any(|(c, _)| c.entry == d.entry) || s.sessions.contains_key(&key(d.entry))).collect();
        let passes = |n: usize| -> Result<bool, ToolError> {
            self.stop.check()?;
            let held: BTreeSet<u64> = news[n..].iter().map(|d| d.entry).chain(entries(s)).collect();
            st::build_from(&split.folder, &held)?;
            if self.hybrid(&split.folder)?["built"] != true {
                return Ok(false);
            }
            Ok(self.check_whole(ws, splits)?.is_none_or(|c| c.0))
        };
        if !passes(0)? {
            // Not one of these: step 2 finds what is.
            s.next(Stage::Check);
            s.passed_with = 0;
            st::keep(&split.folder, s)?;
            st::build_from(&split.folder, &entries(s))?;
            self.hybrid(&split.folder)?;
            return Ok(format!("; the check fails again ({}), so what breaks it is looked for first", smm::cut(said.trim(), 200)));
        }
        let mut found = Vec::new();
        let mut from = 0;
        while let Some(at) = st::next_breaker(from, news.len(), &mut |n| {
            self.stop.check()?;
            let held: BTreeSet<u64> = news[n..].iter().map(|d| d.entry).chain(entries(s)).chain(found.iter().copied()).collect();
            st::build_from(&split.folder, &held)?;
            Ok(self.hybrid(&split.folder)?["built"] == true && self.check_whole(ws, splits)?.is_none_or(|c| c.0))
        })? {
            found.push(news[at].entry);
            from = at;
        }
        for e in &found {
            s.breaks(&split.folder, *e, "the check fails with its source, though its unit tests pass: they miss what differs")?;
        }
        st::keep(&split.folder, s)?;
        st::build_from(&split.folder, &entries(s))?;
        self.hybrid(&split.folder)?;
        Ok(format!("; {} of them still make the check fail, so they get new tests", found.len()))
    }

    /// Step 4's gate: every test and the check, on the program as it now is.
    fn same_gate(&mut self, ws: &Workspace, splits: &[Split], split: &Split, mut s: Stages) -> Result<String, ToolError> {
        // One that never passed is the original's assembly: the program must do what the original does.
        let results = function_tests::results(&split.folder);
        for d in st::drafts(&split.folder) {
            let k = key(d.entry);
            if !results.get(&k).is_some_and(|r| r.passed) && !s.held.contains_key(&k) {
                let why = s.untested.get(&k).map_or_else(|| "its unit tests don't pass yet".to_string(), |w| format!("no unit test of it could be run: {w}"));
                s.held.insert(k, why);
            }
        }
        let held: BTreeSet<u64> = s.held.keys().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect();
        st::build_from(&split.folder, &held)?;
        let v = self.hybrid(&split.folder)?;
        if v["built"] != true {
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} no longer builds: {}", split.module, not_built(&v, 0).unwrap_or_default())));
        }
        if let Some((false, said)) = self.check_whole(ws, splits)? {
            s.next(Stage::Check);
            s.passed_with = 0;
            st::keep(&split.folder, &s)?;
            return Ok(format!("{}: every function's tests pass, and the check fails: {}", split.module, smm::cut(said.trim(), 300)));
        }
        let tested = results.values().filter(|r| r.passed).count();
        s.next(Stage::Tidy);
        st::keep(&split.folder, &s)?;
        let rest = if s.held.is_empty() {
            String::new()
        } else {
            format!("; {} functions couldn't be made to and stay the original's assembly until step 6 (why is in {})", s.held.len(), st::STAGES)
        };
        Ok(format!("{}: {tested} functions that don't match pass their unit tests{rest}", split.module))
    }

    /// Step 5, a part a round: shared declarations, then names, then files.
    fn tidy_step(&mut self, ws: &Workspace, small: &mut SmallModel, split: &Split) -> Result<String, ToolError> {
        let mut s = step_of(&split.folder);
        let folder = split.folder.clone();
        let movable = st::drafts(&folder).iter().map(|d| d.source.clone()).chain([PathBuf::from("a.cpp")]).all(|p| lookup::language_of(&p.to_string_lossy(), true).is_some_and(|l| l.taken_apart));
        if !s.shared {
            if movable && st::has_drafts_files(&folder) {
                let line = self.share(split, &mut s)?;
                s.shared = true;
                st::keep(&folder, &s)?;
                return Ok(line);
            }
            s.shared = true;
        }
        if !s.named {
            let mut line = self.name(ws, small, split, &mut s)?;
            if s.named {
                line.push_str(&self.lay_out(&folder)?);
            }
            st::keep(&folder, &s)?;
            return Ok(line);
        }
        let line = if movable { self.group(ws, small, split, &s)? } else { format!("{}: its language's source can't be moved between files here yet, so each function keeps its own file", split.module) };
        s.next(Stage::Match);
        st::keep(&folder, &s)?;
        Ok(line)
    }

    /// The source laid out once its names are real, and from then on before each commit.
    fn lay_out(&mut self, folder: &Path) -> Result<String, ToolError> {
        let before = self.scores(folder)?;
        let was = Snapshot::take(folder)?;
        let done = match self.call(FORMAT_TOOL, json!({"folder": folder.display().to_string()})) {
            Ok(o) => result_of(o),
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) => return Ok(format!(". The source couldn't be laid out: {}", e.message)),
        };
        let worse = self.worse(folder, &before)?;
        if !worse.is_empty() {
            was.put_back()?;
            let _ = std::fs::remove_file(folder.join(format::STYLE));
            self.hybrid(folder)?;
            return Ok(format!(". Laying out the source made {} functions come out worse, so it is as it was", worse.len()));
        }
        Ok(format!(". {} files are laid out in LLVM's style, and will be before each commit", done["changed"].as_u64().unwrap_or(0)))
    }

    /// The scores a build now gives, and which fell from `before`.
    fn worse(&self, folder: &Path, before: &BTreeMap<String, u64>) -> Result<Vec<u64>, ToolError> {
        let v = self.hybrid(folder)?;
        if v["built"] != true {
            // Those that keep it from building, when it says which; else it could be any.
            let named = |list: &str| v[list].as_array().into_iter().flatten().filter_map(|f| f.as_str().or_else(|| f["entry"].as_str())).map(str::to_string).collect::<Vec<_>>();
            let at_fault: Vec<u64> = ["unlinked", "set_aside", "cant_be_c"]
                .iter()
                .flat_map(|l| named(l))
                .filter(|e| before.contains_key(e))
                .filter_map(|e| u64::from_str_radix(e.trim_start_matches("0x"), 16).ok())
                .collect();
            if !at_fault.is_empty() {
                return Ok(at_fault);
            }
            return Ok(before.keys().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect());
        }
        let now: BTreeMap<String, u64> =
            v["functions"].as_array().into_iter().flatten().filter_map(|f| Some((f["entry"].as_str()?.to_string(), f["matched"].as_u64()?))).collect();
        Ok(st::fell(before, &now))
    }

    fn scores(&self, folder: &Path) -> Result<BTreeMap<String, u64>, ToolError> {
        let v = self.hybrid(folder)?;
        Ok(v["functions"].as_array().into_iter().flatten().filter_map(|f| Some((f["entry"].as_str()?.to_string(), f["matched"].as_u64()?))).collect())
    }

    fn share(&mut self, split: &Split, s: &mut Stages) -> Result<String, ToolError> {
        let folder = &split.folder;
        let before = self.scores(folder)?;
        let was = Snapshot::take(folder)?;
        let mut own: BTreeSet<u64> = s.own_copies.iter().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect();
        for _ in 0..AGAIN {
            self.stop.check()?;
            let done = tidy::share(folder, &own)?;
            let worse = self.worse(folder, &before)?;
            if worse.is_empty() {
                s.own_copies = own.iter().map(|e| key(*e)).collect();
                return Ok(format!("{}: {} functions share one of each of {} declarations; {} keep their own copies, as they came out worse without", split.module, done.functions, done.declarations, own.len()));
            }
            if worse.len() >= before.len() {
                break;
            }
            own.extend(worse);
        }
        was.put_back()?;
        self.hybrid(folder)?;
        Ok(format!("{}: sharing the declarations made functions come out worse, so each keeps its own", split.module))
    }

    /// A round of names: the models each name the things in a few functions, and what they give is
    /// put in everywhere at once.
    fn name(&mut self, ws: &Workspace, small: &mut SmallModel, split: &Split, s: &mut Stages) -> Result<String, ToolError> {
        let folder = split.folder.clone();
        let left: Vec<st::Unnamed> = st::unnamed(&folder).into_iter().filter(|u| s.sessions.get(&key(u.entry)).copied().unwrap_or(0) < 2).collect();
        if left.is_empty() {
            s.named = true;
            let more = st::unnamed(&folder);
            let rest: BTreeSet<&String> = more.iter().flat_map(|u| &u.left).collect();
            return Ok(format!("{}: every function has been named; {} made-up names are left that nobody could tell a meaning for", split.module, rest.len()));
        }
        let mut jobs: Vec<Vec<&st::Unnamed>> = Vec::new();
        let mut size = usize::MAX;
        for u in &left {
            if size.saturating_add(u.source.len()) > NAMING_BYTES {
                if jobs.len() >= (1 + small.workers.len()) * NAMING_EACH {
                    break;
                }
                jobs.push(Vec::new());
                size = 0;
            }
            size += u.source.len();
            if let Some(j) = jobs.last_mut() {
                j.push(u);
            }
        }
        let shared = craft_anything_engine::tools::reasm_tools::shared::text(&folder);
        let note = smm::small_model_note(ws).map(|n| format!("\n\nThe person's note: {n}")).unwrap_or_default();
        let stop = Stop::for_tool(self.stop.clone());
        let (say, spent) = self.told_to(small);
        let (done, error) = on_all(small, &jobs, &|_, slot, level, job: &Vec<&st::Unnamed>| {
            let mut given = Value::Null;
            let first = naming_text(&split.module, job, &shared) + &note;
            talk(slot, level, NAMING, first, 2, &Line { stop: &stop, say: &say, spent: &spent }, &mut |text| {
                Ok(match json_in(text).filter(Value::is_object) {
                    Some(v) => {
                        given = v;
                        None
                    }
                    None => Some("That isn't one JSON object in a ```json block. Answer with only that.".into()),
                })
            })?;
            Ok(given)
        });
        let mut given = Vec::new();
        for (i, v) in done {
            for u in &jobs[i] {
                *s.sessions.entry(key(u.entry)).or_default() += 1;
            }
            given.push(names_in(&v));
        }
        let before = self.scores(&folder)?;
        let mut came = Named::default();
        self.put_names(&folder, &before, &given, &mut came)?;
        st::keep(&folder, s)?;
        if let Some(e) = error {
            return Err(e);
        }
        let hurt = if came.undone == 0 { String::new() } else { format!("; {} answers changed what the compiler makes of a function and were put back", came.undone) };
        Ok(format!(
            "{}: {} things have real names ({} refused, as the name was taken or none){hurt}; {} functions left to look at",
            split.module,
            came.names,
            came.refused,
            left.len().saturating_sub(jobs.iter().map(Vec::len).sum())
        ))
    }

    /// Put `given` in at once and build: names change nothing the compiler makes, so one build does
    /// for them all. When a function does come out worse, each half is tried by itself, down to the
    /// answer at fault, which goes in without its members' names or not at all.
    fn put_names(&self, folder: &Path, before: &BTreeMap<String, u64>, given: &[tidy::Names], came: &mut Named) -> Result<(), ToolError> {
        if given.is_empty() {
            return Ok(());
        }
        self.stop.check()?;
        let was = Snapshot::take(folder)?;
        let (mut names, mut refused) = (0, 0);
        for g in given {
            let r = tidy::rename(folder, g)?;
            names += r.names;
            refused += r.refused.len();
        }
        if names == 0 || self.worse(folder, before)?.is_empty() {
            came.names += names;
            came.refused += refused;
            return Ok(());
        }
        was.put_back()?;
        match given {
            [one] if one.members.is_empty() => {
                came.undone += 1;
                Ok(())
            }
            [one] => self.put_names(folder, before, &[tidy::Names { members: BTreeMap::new(), ..one.clone() }], came),
            many => {
                let (a, b) = many.split_at(many.len() / 2);
                self.put_names(folder, before, a, came)?;
                self.put_names(folder, before, b, came)
            }
        }
    }

    fn group(&mut self, ws: &Workspace, small: &mut SmallModel, split: &Split, s: &Stages) -> Result<String, ToolError> {
        let folder = split.folder.clone();
        let list = st::listed(&folder);
        let known: BTreeSet<u64> = list.iter().map(|f| f.0).collect();
        let mut files: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let stop = Stop::for_tool(self.stop.clone());
        let (say, spent) = self.told_to(small);
        let note = smm::small_model_note(ws).map(|n| format!("\n\nThe person's note: {n}")).unwrap_or_default();
        let level = small.level;
        for part in list.chunks(GROUPING) {
            let first = grouping_text(&split.module, part, &files) + &note;
            let mut given: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            talk(&mut small.slot, level, NAMING, first, 2, &Line { stop: &stop, say: &say, spent: &spent }, &mut |text| {
                let Some(v) = json_in(text) else { return Ok(Some("That isn't one JSON object in a ```json block. Answer with only that.".into())) };
                given = files_in(&v, &known);
                Ok(given.is_empty().then(|| "It names no file under src/ with functions of the list. Answer as {\"src/Name.cpp\": [\"0x401000\"]}.".to_string()))
            })?;
            let placed: BTreeSet<u64> = files.values().chain(given.values()).flatten().copied().collect();
            for (f, e) in given {
                files.entry(f).or_default().extend(e);
            }
            // One it left out goes where its place in the original is.
            for (entry, _, _, place) in part.iter().filter(|p| !placed.contains(&p.0)) {
                files.entry(if place.is_empty() { "src/Program.cpp".into() } else { place.clone() }).or_default().push(*entry);
            }
        }
        // A function has one place.
        let mut seen = BTreeSet::new();
        for e in files.values_mut() {
            e.retain(|x| seen.insert(*x) && !s.own_copies.contains(&key(*x)));
        }
        files.retain(|_, e| !e.is_empty());
        let before = self.scores(&folder)?;
        let was = Snapshot::take(&folder)?;
        for _ in 0..AGAIN {
            self.stop.check()?;
            let done = tidy::group(&folder, &files)?;
            let worse: BTreeSet<u64> = self.worse(&folder, &before)?.into_iter().collect();
            if worse.is_empty() {
                let rest = before.len().saturating_sub(done.moved.len());
                return Ok(format!("{}: {} functions are in {} files by what they do, with {} headers; {rest} keep a file of their own", split.module, done.moved.len(), files.len(), done.headers));
            }
            was.put_back()?;
            if worse.len() >= before.len() {
                break;
            }
            for e in files.values_mut() {
                e.retain(|x| !worse.contains(x));
            }
            files.retain(|_, e| !e.is_empty());
        }
        self.hybrid(&folder)?;
        Ok(format!("{}: moving the functions made some come out worse however it was done, so each keeps its own file", split.module))
    }
}

/// What a naming request shows: a few functions whole, and what is known of the types they use.
fn naming_text(module: &str, job: &[&st::Unnamed], shared: &str) -> String {
    let left: BTreeSet<&String> = job.iter().flat_map(|u| &u.left).collect();
    let types: String = craft_anything_engine::tools::reasm_tools::small_model::items(shared)
        .iter()
        .filter(|i| left.iter().any(|n| i.key.ends_with(n.as_str())))
        .map(|i| format!("{}\n", &shared[i.start..i.end]))
        .collect();
    let functions: String = job
        .iter()
        .map(|u| format!("\n=== {} at {:#x} ===\nMade-up names in it: {}\n{}\n", u.symbol, u.entry, u.left.join(", "), smm::cut(&u.source, SOURCE_BYTES)))
        .collect();
    format!(
        "These functions of {module} still have names made up from addresses and numbers.\n\nWhat the program declares of them:\n{}\n{functions}\nGive each made-up name a real one. Answer with one ```json block:\n{{\"names\": {{\"sub_00401000\": \"Fire_Spread\", \"Class_00402000\": \"Fire\", \"DAT_00502b04\": \"g_spreadRate\"}}, \"members\": {{\"Class_00402000\": {{\"field_4\": \"heat\"}}}}, \"locals\": {{\"0x401000\": {{\"a1\": \"seconds\", \"i2\": \"next\"}}}}}}\n- names: functions, types and data, which the whole program shares. A name must not be used for two things anywhere, so make a function's say what it is of (Fire_Spread, not Update).\n- members: by the type that has them, under its name above. locals: parameters and variables, by the function's address.\n- Follow the names already given. Use the text and the calls in the code to tell what things are. Leave out what you can't tell.",
        smm::cut(&types, NAMING_BYTES)
    )
}

/// The names in an answer; whatever isn't as asked is left out.
fn names_in(v: &Value) -> tidy::Names {
    let pairs = |v: &Value| -> BTreeMap<String, String> { v.as_object().into_iter().flatten().filter_map(|(k, n)| Some((k.clone(), n.as_str()?.trim().to_string()))).collect() };
    tidy::Names {
        names: pairs(&v["names"]),
        members: v["members"].as_object().into_iter().flatten().map(|(k, m)| (k.clone(), pairs(m))).collect(),
        locals: v["locals"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, m)| Some((u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()?, pairs(m))))
            .collect(),
    }
}

fn grouping_text(module: &str, part: &[(u64, String, Vec<String>, String)], so_far: &BTreeMap<String, Vec<u64>>) -> String {
    let list: String = part
        .iter()
        .map(|(e, n, calls, place)| {
            let calls = if calls.is_empty() { String::new() } else { format!(" calls {}", calls.join(", ")) };
            let place = if place.is_empty() { String::new() } else { format!(" [{place}]") };
            format!("{e:#x} {n}{place}{calls}\n")
        })
        .collect();
    let files = if so_far.is_empty() { String::new() } else { format!("\nFiles named so far, to go on using: {}\n", so_far.keys().cloned().collect::<Vec<_>>().join(", ")) };
    format!(
        "Put the functions of {module} into source files by what they do, as its author would have. They are in the order the original has them, where functions of one file are next to each other; a name in brackets is the file the original's own text says a function is near.\n{files}\n{list}\nAnswer with one ```json block that has every address once: {{\"src/Fire.cpp\": [\"0x401000\", \"0x401040\"]}}. Name each file for its subject, straight under src/, with the extension of the program's language. Files of 5 to 40 functions read best."
    )
}

/// The files an answer names under src/, with the functions of the list each has.
fn files_in(v: &Value, known: &BTreeSet<u64>) -> BTreeMap<String, Vec<u64>> {
    let ok = |f: &str| f.strip_prefix("src/").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || "_.-".contains(c))) && lookup::language_of(f, true).is_some_and(|l| l.taken_apart);
    v.as_object()
        .into_iter()
        .flatten()
        .filter(|(f, _)| ok(f))
        .map(|(f, e)| {
            let entries = e.as_array().into_iter().flatten().filter_map(|a| u64::from_str_radix(a.as_str()?.trim_start_matches("0x"), 16).ok()).filter(|e| known.contains(e));
            (f.clone(), entries.collect::<Vec<u64>>())
        })
        .filter(|(_, e)| !e.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers with what it is given, in turn.
    struct Scripted(Vec<String>, Arc<Mutex<Vec<String>>>);

    impl crate::model::ChatModel for Scripted {
        fn model(&self) -> String {
            "scripted".into()
        }

        fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(crate::model::Delta), _: &Stop) -> Result<crate::model::TurnResult, ToolError> {
            self.1.lock().unwrap().push(req.messages.last().map(Msg::text).unwrap_or_default());
            if self.0.is_empty() {
                return Err(crate::http::status_error("DeepSeek", 402, r#"{"error":{"message":"Insufficient Balance"}}"#));
            }
            let message = Msg { role: crate::model::Speaker::Assistant, blocks: vec![crate::model::Block::Text { text: self.0.remove(0) }] };
            Ok(crate::model::TurnResult { message, stop: crate::model::StopReason::EndTurn, usage: Usage::default(), model: "scripted".into(), follow_up: None })
        }
    }

    fn slot(answers: &[&str]) -> (ModelSlot, Arc<Mutex<Vec<String>>>) {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let model = Box::new(Scripted(answers.iter().map(|a| (*a).to_string()).collect(), heard.clone()));
        (ModelSlot { name: "scripted".into(), model, local: true, effort: None, max_turns: 0, context_tokens: 0, compact: None, stall: None, tools: crate::config::ToolList::default() }, heard)
    }

    #[test]
    fn a_model_is_told_what_is_wrong_until_an_answer_is_taken() {
        let (mut s, heard) = slot(&["no block", "```json\n{\"returns\": \"int32\"}\n```", "never asked for"]);
        let stop = Stop::default();
        let line = Line { stop: &stop, say: &|_| {}, spent: &|_, _, _| {} };
        let taken = talk(&mut s, None, REPAIR, "first".into(), 3, &line, &mut |t| Ok(json_in(t).is_none().then(|| "not JSON".to_string()))).unwrap();
        assert!(taken);
        assert_eq!(*heard.lock().unwrap(), ["first", "not JSON"]);
    }

    #[test]
    fn an_answer_is_read_for_only_what_was_asked() {
        let v = json_in("Here:\n```json\n{\"src/Fire.cpp\": [\"0x1000\", \"0x9999\"], \"../evil.cpp\": [\"0x1000\"], \"src/a.exe\": [\"0x1000\"]}\n```").unwrap();
        assert_eq!(files_in(&v, &[0x1000].into()), [("src/Fire.cpp".to_string(), vec![0x1000])].into(), "files under src/ with functions of the list");
        let n = names_in(&json!({"names": {"sub_00001000": "Fire_Spread", "x": 3}, "locals": {"0x1000": {"a1": "seconds"}}}));
        assert_eq!(n.names, [("sub_00001000".to_string(), "Fire_Spread".to_string())].into());
        assert_eq!(n.locals[&0x1000]["a1"], "seconds");
        let e = source_in("```cpp\nint other(void) { return 1; }\n```", "sub_00001000").unwrap_err();
        assert!(e.contains("Keep the function's name"), "{e}");
    }

    #[test]
    fn work_goes_on_without_a_model_that_gave_out() {
        let (lead, _) = slot(&[]);
        let (worker, _) = slot(&["a", "b", "c", "d"]);
        let mut small = SmallModel {
            slot: lead, level: None, prices: BTreeMap::new(), attempts: 1, workers: vec![worker], out: BTreeSet::new(), workers_level: None, permuter_passes: 0, second: Vec::new(), second_level: None,
        };
        let stop = Stop::default();
        let jobs = [1, 2, 3];
        let (done, error) = on_all(&mut small, &jobs, &|_, slot, level, _: &i32| {
            talk(slot, level, NAMING, "name it".into(), 1, &Line { stop: &stop, say: &|_| {}, spent: &|_, _, _| {} }, &mut |_| Ok(None))
        });
        assert!(error.is_none(), "the worker has credit: {error:?}");
        assert!(done.len() >= 2 && small.out == [0].into(), "what the lead had taken waits for the next round: {} done", done.len());
    }
}

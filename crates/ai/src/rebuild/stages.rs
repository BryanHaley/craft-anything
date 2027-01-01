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
use craft_anything_engine::tools::reasm_tools::documents;
use craft_anything_engine::tools::reasm_tools::format::{self, FORMAT_TOOL};
use craft_anything_engine::tools::reasm_tools::function_tests::{self, TEST_TOOL};
use craft_anything_engine::tools::reasm_tools::light::{self, Verdict};
use craft_anything_engine::tools::reasm_tools::lookup;
use craft_anything_engine::tools::reasm_tools::stages::{self as st, Changed, Draft, Made, Stage, Stages, key};
use craft_anything_engine::tools::reasm_tools::tidy::{self, Snapshot};
use craft_anything_engine::tools::reasm_tools::whole_files::FILES_TOOL;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering as Order};

/// Where the conversations of the steps are kept, in the project.
pub(super) const TALKS: &str = "talks";
/// Answers a function's tests get to be written in, before what was written is taken as it is.
const TEST_ANSWERS: u32 = 5;
/// How much of the original's code a function's tests are asked to run.
const COVER: u64 = 80;
/// Sessions a function gets in a step before it's left built from the original's assembly.
const SESSIONS: u32 = 3;
/// Functions each model takes in a round before what they did is put together.
const EACH: usize = 3;
/// How much of the drafts one naming request shows, and how many requests a round has per model.
pub(super) const NAMING_BYTES: usize = 24 * 1024;
const NAMING_EACH: usize = 60;
/// The same where whole files are written again later: less at once is answered sooner and better.
const NAMING_AT_ONCE: usize = 9 * 1024;
const NAMED_AT_ONCE: usize = 90;
/// Times what the compiler says of names is put right before they're taken back.
const MENDS: usize = 8;
/// Times functions left out of the sharing are tried with what they can share.
const JOINS: usize = 6;
/// Examples kept of what names did wrong.
const WHYS: usize = 3;
/// Times a function's names are asked for.
const NAMING_SESSIONS: u32 = 3;
/// Times a sharing or grouping is done again without the functions it made worse.
const AGAIN: usize = 5;
/// The same where functions are compiled by themselves, which is quick.
const AGAIN_QUICK: usize = 12;
const ASM_BYTES: usize = 16 * 1024;
const SOURCE_BYTES: usize = 32 * 1024;

const REPAIR: &str = "You work on one function of a program that is being rebuilt from its machine code. You get the original function's disassembly and the source written for it so far. The original is always right: where the two differ, the source is wrong. Change only what makes it behave otherwise than the original; keep the function's name and what it is given and gives back, as the rest of the program calls it.";
/// Sessions a function gets to be made readable, and how many functions each model takes a round.
const READABLE_SESSIONS: u32 = 2;
const READABLE_EACH: usize = 8;
const READABLE: &str = "You make the source of a program that was rebuilt from its machine code read as its author would have written it. The compiler must still make exactly the same instructions of it: you change how it is said, never what it does or in what order. Craft Anything compiles each answer and drops one that comes out otherwise.";
const NAMING: &str = "You give names to the parts of a program that was rebuilt from its machine code, whose names were made up from addresses. You name things for what they do or hold, as the program's author would have, and leave alone what you can't tell.";

/// What a talk with a model is sent through and told.
pub(super) struct Line<'a> {
    pub stop: &'a Stop,
    pub say: &'a (dyn Fn(String) + Sync),
    /// Where what's said is kept.
    pub kept: &'a Path,
    pub spent: &'a (dyn Fn(&Usage, &str, bool) + Sync),
}

/// Ask `slot` until `judge` takes an answer (None) or `answers` are had; `judge` says what is wrong
/// with one it doesn't take. Whether one was taken.
pub(super) fn talk(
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
    // Under what's asked, so work that's started again has the answers it had.
    let log = line.kept.join(format!("{}.md", &craft_anything_evidence::sha256_hex(format!("{system}\n{first}").as_bytes())[..16]));
    let mut left = answers;
    if let Ok(said) = std::fs::read_to_string(&log) {
        for text in answers_in(&said) {
            left = left.saturating_sub(1);
            if !text.trim().is_empty() && judge(text)?.is_none() {
                return Ok(true);
            }
        }
        if left < answers {
            return Ok(false);
        }
    }
    let mut said = format!("# Asked\n\n{first}\n");
    let keep = |said: &str| {
        // Only for whoever wants to read it.
        let _ = std::fs::create_dir_all(line.kept).and_then(|()| std::fs::write(&log, said));
    };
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
        let began = Instant::now();
        let Some((r, _)) = smm::ask(slot.model.as_mut(), &request, line.stop, &wait, None)? else { return Ok(false) };
        (line.spent)(&r.usage, &r.model, slot.local);
        let text = r.message.text();
        said.push_str(&format!("\n# Answered in {} s, {} tokens\n\n{text}\n", began.elapsed().as_secs(), r.usage.output_tokens));
        keep(&said);
        let told =
            if text.trim().is_empty() { Some("That answer had nothing in it. Answer with only the block asked for.".to_string()) } else { judge(&text)? };
        let Some(told) = told else { return Ok(true) };
        said.push_str(&format!("\n# Told\n\n{told}\n"));
        keep(&said);
        messages.push(r.message);
        messages.push(Msg::user_text(&told));
    }
    Ok(false)
}

/// The answers in a conversation that was kept.
fn answers_in(said: &str) -> Vec<&str> {
    let parts = said.split("\n# Answered in ").skip(1).filter_map(|p| p.split_once("\n\n"));
    parts.map(|(_, a)| a.split("\n# Told\n").next().unwrap_or(a)).collect()
}

/// The last fenced block of `text` that reads as JSON, or `text` itself when it does.
fn json_in(text: &str) -> Option<Value> {
    let blocks: Vec<&str> = text.split("```").skip(1).step_by(2).collect();
    let body = |b: &str| b.trim_start_matches(|c: char| c.is_ascii_alphanumeric()).trim().to_string();
    blocks.iter().rev().find_map(|b| serde_json::from_str(&body(b)).ok()).or_else(|| serde_json::from_str(text.trim()).ok())
}

/// A piece of work for the models, and what came of it.
pub(super) type Work<'a, J, R> = dyn Fn(usize, &mut ModelSlot, Option<Effort>, &J) -> Result<R, ToolError> + Sync + 'a;

/// What one model did: which it is, each job's place and what came of it, and what stopped it.
type Lane<R> = (usize, Vec<(usize, R)>, Option<ToolError>);

/// Have the models at once work through `jobs`, each taking the next when it's done with one. What
/// came of each job done, in the jobs' order, and the first error that stopped a model.
pub(super) fn on_all<J: Sync, R: Send>(small: &mut SmallModel, jobs: &[J], work: &Work<'_, J, R>) -> (Vec<(usize, R)>, Option<ToolError>) {
    let next = AtomicUsize::new(0);
    let out = small.out.clone();
    let (lead, others) = (small.level, small.workers_level);
    let mut slots: Vec<(&mut ModelSlot, Option<Effort>)> = vec![(&mut small.slot, lead)];
    slots.extend(small.workers.iter_mut().map(|w| (w, others)));
    let lanes: Vec<Lane<R>> = std::thread::scope(|scope| {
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

pub(super) fn fence_of(source: &Path) -> (&'static str, &'static str) {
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
        let undefined = v["undefined"]
            .as_array()
            .filter(|u| !u.is_empty())
            .map(|u| format!("\nNothing defines: {}", u.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")));
        return Some(format!(
            "{}\n{}{}",
            v["summary"].as_str().unwrap_or("The build failed"),
            v["why"].as_str().unwrap_or_default(),
            undefined.unwrap_or_default()
        ));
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
        let lines: Vec<String> =
            r["cases"].as_array().into_iter().flatten().filter_map(|c| Some(format!("- {}: {}", c["name"].as_str()?, c["difference"].as_str()?))).collect();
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
    /// What the first of those did.
    why: Vec<String>,
    /// Each try, and the file it's kept in.
    log: Vec<String>,
    kept: Option<PathBuf>,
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
                    lines.push(self.tidy_step(ws, small, splits, s)?);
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
            if let Err(e) = self.laid_out(&s.folder)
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

    /// Build what was put back, where that's how functions are compared.
    fn built_again(&self, folder: &Path) -> Result<(), ToolError> {
        if light::of(folder).is_none() {
            self.hybrid(folder)?;
        }
        Ok(())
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
                return Err(ToolError::new(
                    ErrorCode::ProgramFailed,
                    format!("{} doesn't build from its first drafts: {}", split.module, not_built(&built, 0).unwrap_or_default()),
                )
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
        let rest =
            if s.held.is_empty() { String::new() } else { format!(". {} don't build yet, so they are the original's assembly until step 3", s.held.len()) };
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
                return Err(ToolError::new(
                    ErrorCode::ProgramFailed,
                    format!("{} stopped building while looking for what breaks the check: {}", split.module, not_built(&v, 0).unwrap_or_default()),
                ));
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
        let talks = ws.root.join(TALKS);
        let line = Line { stop: &stop, say: &say, kept: &talks, spent: &spent };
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
            format!(
                "{}: {} at {:#x} makes the check fail and isn't mended yet, so it is the original's assembly until its unit tests show why",
                split.module, d.symbol, d.entry
            )
        }))
    }

    /// Where a round's models say what they wait for, and what each reply cost is added up.
    pub(super) fn told_to(&self, small: &SmallModel) -> (impl Fn(String) + Sync + use<>, impl Fn(&Usage, &str, bool) + Sync + use<>) {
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
        let talks = ws.root.join(TALKS);
        let answers = small.attempts;
        let cancel = self.stop.clone();
        let base = split.folder.clone();
        let (done, error) = on_all(small, &jobs, &|lane, slot, level, d: &Draft| {
            let folder = &folders[lane];
            // Its own copy, as the split is: another function's session was here before.
            super::swarm::mirror(&base, folder)?;
            super::swarm::rebase_record(&base, folder)?;
            let source = d.source.strip_prefix(&base).map_or_else(|_| d.source.clone(), |r| folder.join(r));
            let call = |tool: &str, params: Value| {
                engines[lane].call(tool, params, CallOptions::new(Caller::Ui).with_consent(craft_anything_engine::Consent::Granted).with_cancel(cancel.clone()))
            };
            let b = Bench { call: &call, folder, module: &split.module, answers };
            let mut own = mend(slot, level, &b, &Draft { source, ..d.clone() }, &Line { stop: &stop, say: &say, kept: &talks, spent: &spent })?;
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

    /// Step 5, a part a round: shared declarations, then names, then each function's own code, then
    /// files; and the check on what came of it.
    fn tidy_step(&mut self, ws: &Workspace, small: &mut SmallModel, splits: &[Split], split: &Split) -> Result<String, ToolError> {
        let mut s = step_of(&split.folder);
        let folder = split.folder.clone();
        if let Some(line) = self.tidy_part(ws, small, split, &mut s)? {
            st::keep(&folder, &s)?;
            return Ok(line);
        }
        // A function's code is the same or passes its tests after each part, but tests miss things.
        let built = self.hybrid(&folder)?;
        if built["built"] != true {
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{} no longer builds: {}", split.module, not_built(&built, 0).unwrap_or_default())));
        }
        if let Some((false, said)) = self.check_whole(ws, splits)? {
            s.next(Stage::Check);
            s.passed_with = 0;
            st::keep(&folder, &s)?;
            return Ok(format!(
                "{}: the check fails on the tidied source, so what breaks it is looked for first: {}",
                split.module,
                smm::cut(said.trim(), 300)
            ));
        }
        s.next(Stage::Match);
        st::keep(&folder, &s)?;
        let wrote = documents::write_all(&folder, &BTreeMap::new())?;
        Ok(format!(
            "{}: the tidied source passes the check{}",
            split.module,
            if wrote.is_empty() { String::new() } else { format!("; {} say what is where", wrote.join(", ")) }
        ))
    }

    /// One part of the tidying: types shared by the whole program, then files, then names, then the
    /// files written again. None when all are done.
    pub(super) fn tidy_part(&mut self, ws: &Workspace, small: &mut SmallModel, split: &Split, s: &mut Stages) -> Result<Option<String>, ToolError> {
        let folder = split.folder.clone();
        let movable = st::drafts(&folder)
            .iter()
            .map(|d| d.source.clone())
            .chain([PathBuf::from("a.cpp")])
            .all(|p| lookup::language_of(&p.to_string_lossy(), true).is_some_and(|l| l.taken_apart));
        if !s.shared {
            let line = if movable && st::has_drafts_files(&folder) { Some(self.share(split, s)?) } else { None };
            s.shared = true;
            if line.is_some() {
                return Ok(line);
            }
        }
        if !s.agreed {
            s.agreed = true;
            if let Some(l) = light::of(&folder) {
                return Ok(Some(self.agree(split, &l, s)?));
            }
        }
        if !s.plain {
            s.plain = true;
            if let Some(l) = light::of(&folder) {
                return Ok(Some(self.plain(split, &l, s)?));
            }
        }
        if !s.grouped {
            let line = if movable {
                self.group(split, s)?
            } else {
                format!("{}: its language's source can't be moved between files here yet, so each function keeps its own file", split.module)
            };
            s.grouped = true;
            return Ok(Some(line));
        }
        if !s.named {
            let mut line = self.name(ws, small, split, s)?;
            if s.named && s.only.is_empty() {
                line.push_str(&self.lay_out(&folder)?);
            }
            return Ok(Some(line));
        }
        if !s.readable {
            let Some(l) = light::of(&folder) else { return self.readable(ws, small, split, s).map(Some) };
            if let Some(line) = self.write_files(ws, small, split, &l, s)? {
                return Ok(Some(line));
            }
            s.readable = true;
            s.sessions.clear();
            let jumps = self.jumps(split, &l, s)?;
            if !std::mem::replace(&mut s.named_again, true) && unnamed(&folder).iter().any(|u| s.works_on(u.entry)) {
                s.named = false;
            }
            // Whether they're the same compiled as anyone who builds the source will.
            let whole = if movable && s.only.is_empty() { self.whole_files(&folder)? } else { String::new() };
            return Ok(Some(format!("{}: every file has been written again as far as it could be, and {jumps}{whole}", split.module)));
        }
        Ok(None)
    }

    /// A round of making functions read as a person would write them. The code the compiler makes of
    /// each must stay the same to the instruction: one that comes out otherwise is put back.
    fn readable(&mut self, ws: &Workspace, small: &mut SmallModel, split: &Split, s: &mut Stages) -> Result<String, ToolError> {
        let folder = split.folder.clone();
        let had = |s: &Stages, e: u64| s.sessions.get(&key(e)).copied().unwrap_or(0);
        // The naming's sessions are not these: they start over once it's done.
        let left: Vec<st::Rough> = st::rough(&folder).into_iter().filter(|r| had(s, r.entry) < READABLE_SESSIONS).collect();
        if left.is_empty() {
            s.readable = true;
            s.sessions.clear();
            return Ok(format!(
                "{}: every function has been gone over to read as a person would write it; {} still have a decompiler's jumps or casts, as the compiler made other code of them without",
                split.module,
                st::rough(&folder).len()
            ));
        }
        let jobs: Vec<&st::Rough> = left.iter().take((1 + small.workers.len()) * READABLE_EACH).collect();
        let shared = craft_anything_engine::tools::reasm_tools::shared::text(&folder);
        let note = smm::small_model_note(ws).map(|n| format!("\n\nThe person's note: {n}")).unwrap_or_default();
        let stop = Stop::for_tool(self.stop.clone());
        let (say, spent) = self.told_to(small);
        let talks = ws.root.join(TALKS);
        let (done, error) = on_all(small, &jobs, &|_, slot, level, job: &&st::Rough| {
            let mut given = None;
            talk(slot, level, READABLE, readable_text(job, &shared) + &note, 2, &Line { stop: &stop, say: &say, kept: &talks, spent: &spent }, &mut |text| {
                Ok(match rewritten(text, job) {
                    Ok(code) => {
                        given = Some(code);
                        None
                    }
                    Err(why) => Some(why),
                })
            })?;
            Ok(given)
        });
        let was = Snapshot::take(&folder)?;
        let before = self.scores(&folder)?;
        let mut put: BTreeMap<u64, (&st::Rough, String)> = BTreeMap::new();
        for (i, code) in done {
            *s.sessions.entry(key(jobs[i].entry)).or_default() += 1;
            if let Some(c) = code.filter(|c| *c != jobs[i].text) {
                put.insert(jobs[i].entry, (jobs[i], c));
            }
        }
        let mut same = Vec::new();
        for _ in 0..AGAIN {
            self.stop.check()?;
            was.put_back()?;
            if put.is_empty() {
                break;
            }
            for (r, code) in put.values() {
                let text = std::fs::read_to_string(&r.source).map_err(|e| ToolError::io(r.source.display(), e))?;
                let Some(own) = tidy::commented(&text, &r.symbol) else { continue };
                craft_anything_platform::fs::write_atomic(&r.source, format!("{}{}{}", &text[..own.start], code.trim(), &text[own.end..]).as_bytes())?;
            }
            let unlike: BTreeSet<u64> = self.unlike(&folder, &before)?.into_iter().collect();
            if unlike.is_empty() {
                same = put.keys().copied().collect();
                break;
            }
            // Another function's source changed nothing here, so without one of these at fault it is all of them.
            let n = put.len();
            put.retain(|e, _| !unlike.contains(e));
            if put.len() == n {
                put.clear();
            }
        }
        if same.is_empty() {
            was.put_back()?;
            self.built_again(&folder)?;
        }
        st::keep(&folder, s)?;
        if let Some(e) = error {
            return Err(e);
        }
        Ok(format!(
            "{}: {} functions read better and compile to the same instructions ({} answers didn't, and were put back); {} left to look at",
            split.module,
            same.len(),
            jobs.len() - same.len(),
            left.len() - jobs.len()
        ))
    }

    /// Compile the grouped files whole, as anyone who builds the source will, and give a file of its
    /// own to each function that is other code beside the others.
    fn whole_files(&mut self, folder: &Path) -> Result<String, ToolError> {
        let ask = || self.call(FILES_TOOL, json!({"folder": folder.display().to_string()})).map(result_of);
        let mut alone = 0;
        for _ in 0..AGAIN {
            self.stop.check()?;
            let v = ask()?;
            let changed: BTreeMap<u64, String> = v["changed"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| Some((u64::from_str_radix(c["entry"].as_str()?.trim_start_matches("0x"), 16).ok()?, c["file"].as_str()?.to_string())))
                .collect();
            let failed = v["failed"].as_array().map_or(0, Vec::len);
            let not = if failed == 0 { String::new() } else { format!("; {failed} files don't compile whole yet, only function by function") };
            if changed.is_empty() {
                let own = if alone == 0 {
                    String::new()
                } else {
                    format!(", with {alone} functions in files of their own because they are other code beside the rest")
                };
                return Ok(format!("; compiled whole, the files give the same code{own}{not}"));
            }
            let before = self.scores(folder)?;
            let was = Snapshot::take(folder)?;
            let names: BTreeMap<u64, String> = st::listed(folder).into_iter().map(|f| (f.0, f.1)).collect();
            let files: BTreeMap<String, Vec<u64>> = changed
                .iter()
                .filter_map(|(e, from)| {
                    let extension = Path::new(from).extension()?.to_string_lossy().into_owned();
                    let name: String = names.get(e)?.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
                    Some((format!("src/{name}.{extension}"), vec![*e]))
                })
                .collect();
            let moved = tidy::group(folder, &files, &BTreeMap::new())?.moved.len();
            if moved == 0 || !self.worse(folder, &before)?.is_empty() {
                was.put_back()?;
                self.built_again(folder)?;
                return Ok(format!("; {} functions are other code when their file is compiled whole, and couldn't be moved out{not}", changed.len()));
            }
            alone += moved;
        }
        Ok(format!("; {alone} functions have files of their own because they are other code beside the rest, and there are more"))
    }

    /// The source laid out once its names are real, and from then on before each commit.
    fn lay_out(&mut self, folder: &Path) -> Result<String, ToolError> {
        Ok(match self.laid_out(folder) {
            Ok((changed, 0)) => format!(". {changed} files are laid out in LLVM's style, and will be before each commit"),
            Ok((changed, kept)) => {
                format!(
                    ". {changed} files are laid out in LLVM's style, and will be before each commit; {kept} functions keep the layout they had, as the compiler makes other code of them in a new one"
                )
            }
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) => format!(". The source couldn't be laid out: {}", e.message),
        })
    }

    /// Lay out the source, build it, and give back their layout to the functions whose code it
    /// changed. How many files changed, and functions given back theirs. As it was on an error.
    pub(super) fn laid_out(&self, folder: &Path) -> Result<(u64, usize), ToolError> {
        let first = !format::kept(folder);
        let was = Snapshot::take(folder)?;
        let done = result_of(self.call(FORMAT_TOOL, json!({"folder": folder.display().to_string()}))?);
        let files = done["changed"].as_u64().unwrap_or(0);
        if files == 0 {
            return Ok((0, 0));
        }
        let new = Snapshot::take(folder)?;
        let undo = || -> Result<(), ToolError> {
            was.put_back()?;
            if first {
                let _ = std::fs::remove_file(folder.join(format::STYLE));
            }
            Ok(())
        };
        let gate = || -> Result<usize, ToolError> {
            // What there was to compare with is the source before.
            was.put_back()?;
            let before = self.scores(folder)?;
            if before.is_empty() {
                new.put_back()?;
                return Ok(0);
            }
            new.put_back()?;
            let mut left: BTreeSet<u64> = BTreeSet::new();
            for _ in 0..AGAIN {
                self.stop.check()?;
                let worse = self.unlike(folder, &before)?;
                if worse.is_empty() {
                    return Ok(left.len());
                }
                let back = format::leave(folder, &was, &worse)?;
                if back.is_empty() {
                    break;
                }
                left.extend(back);
            }
            Err(ToolError::new(ErrorCode::ProgramFailed, "it made other code of some functions however it was done, so it is as it was"))
        };
        match gate() {
            Ok(n) => Ok((files, n)),
            Err(e) => {
                undo()?;
                Err(e)
            }
        }
    }

    /// Every function a build now makes other code of than `before`, or doesn't make.
    fn unlike(&self, folder: &Path, before: &BTreeMap<String, Made>) -> Result<Vec<u64>, ToolError> {
        Ok(match self.compared(folder, before)? {
            Ok(c) => c.fell.into_iter().chain(c.other).collect(),
            Err(at_fault) => at_fault,
        })
    }

    /// Those a build now makes worse than `before`: their score fell, or they are other code that
    /// doesn't pass its unit tests.
    pub(super) fn worse(&self, folder: &Path, before: &BTreeMap<String, Made>) -> Result<Vec<u64>, ToolError> {
        if light::of(folder).is_some() {
            let (mut worse, lower) = self.worse_or_lower(folder, before)?;
            worse.extend(lower.into_keys());
            return Ok(worse);
        }
        let c = match self.compared(folder, before)? {
            Ok(c) => c,
            Err(at_fault) => return Ok(at_fault),
        };
        let mut out = c.fell;
        for e in c.other {
            self.stop.check()?;
            // One without tests is as good as one that fails them: nothing says it still does the same.
            match self.call(TEST_TOOL, json!({"folder": folder.display().to_string(), "entry": key(e)})).map(result_of) {
                Ok(r) if r["passed"] == true => {}
                Err(x) if x.code == ErrorCode::Cancelled => return Err(x),
                _ => out.push(e),
            }
        }
        Ok(out)
    }

    /// Of the functions that changed: those that are worse, and those that aren't exact, do the same
    /// as they did and match less, each with how much. Where functions are compiled by themselves.
    fn worse_or_lower(&self, folder: &Path, before: &BTreeMap<String, Made>) -> Result<(Vec<u64>, BTreeMap<u64, String>), ToolError> {
        let Some(l) = light::of(folder) else { return Ok((self.worse(folder, before)?, BTreeMap::new())) };
        let (now, not) = st::graded(&l.grade()?);
        let c = st::changed(before, &now);
        let exact = |e: &u64| before.get(&key(*e)).is_some_and(|m| m.matched >= m.out_of);
        let (mut worse, open): (Vec<u64>, Vec<u64>) = c.fell.iter().partition(|e| not.contains(e) || exact(e));
        if !not.is_empty() {
            // One that doesn't compile may be why others are worse, or the other way round.
            return Ok((worse, BTreeMap::new()));
        }
        let ran = l.behaves(&open.iter().chain(&c.other).copied().collect())?;
        let same = |e: &u64| ran.get(e).is_some_and(|v| v.0 == Verdict::Same);
        // Where the runs can't tell, one that matches as much as before is as good.
        let doubt = |e: &u64| ran.get(e).is_some_and(|v| v.0 == Verdict::Doubt);
        worse.extend(open.iter().filter(|e| !same(e)).chain(c.other.iter().filter(|e| !same(e) && !doubt(e))));
        let less = |e: &u64| {
            Some((*e, format!("{} of {} instructions, {} before", now.get(&key(*e))?.matched, now.get(&key(*e))?.out_of, before.get(&key(*e))?.matched)))
        };
        Ok((worse, open.iter().filter(|e| same(e)).filter_map(less).collect()))
    }

    /// How a build now differs from `before`, or the functions that keep it from building (all of
    /// them when it doesn't say which).
    fn compared(&self, folder: &Path, before: &BTreeMap<String, Made>) -> Result<Result<Changed, Vec<u64>>, ToolError> {
        if let Some(l) = light::of(folder) {
            let (now, not) = st::graded(&l.grade()?);
            let not: Vec<u64> = not.into_iter().filter(|e| before.contains_key(&key(*e))).collect();
            return Ok(if not.is_empty() { Ok(st::changed(before, &now)) } else { Err(not) });
        }
        let number = |e: &str| u64::from_str_radix(e.trim_start_matches("0x"), 16).ok();
        let v = self.hybrid(folder)?;
        if v["built"] == true {
            return Ok(Ok(st::changed(before, &st::made(&v))));
        }
        let at_fault: Vec<u64> = ["unlinked", "set_aside", "cant_be_c"]
            .iter()
            .flat_map(|l| v[l].as_array().into_iter().flatten())
            .filter_map(|f| f.as_str().or_else(|| f["entry"].as_str()))
            .filter(|e| before.contains_key(*e))
            .filter_map(number)
            .collect();
        Ok(Err(if at_fault.is_empty() { before.keys().filter_map(|k| number(k)).collect() } else { at_fault }))
    }

    fn scores(&self, folder: &Path) -> Result<BTreeMap<String, Made>, ToolError> {
        if let Some(l) = light::of(folder) {
            return Ok(st::graded(&l.grade()?).0);
        }
        Ok(st::made(&self.hybrid(folder)?))
    }

    fn share(&mut self, split: &Split, s: &mut Stages) -> Result<String, ToolError> {
        let folder = &split.folder;
        let before = self.scores(folder)?;
        let was = Snapshot::take(folder)?;
        let mut rounds: Vec<String> = Vec::new();
        let mut own: BTreeSet<u64> = s.own_copies.iter().filter_map(|k| u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()).collect();
        for _ in 0..if light::of(folder).is_some() { AGAIN_QUICK } else { AGAIN } {
            self.stop.check()?;
            let done = tidy::share(folder, &own)?;
            own.clone_from(&done.left);
            let (worse, lower) = self.worse_or_lower(folder, &before)?;
            rounds.push(worse.len().to_string());
            if worse.is_empty() {
                let mut lower = lower;
                if light::of(folder).is_some() {
                    own = self.join(folder, &before, own, &mut lower)?;
                }
                s.lower.extend(lower.into_iter().map(|(e, n)| (key(e), format!("{n}: it does the same with the types the whole program shares"))));
                s.own_copies = own.iter().map(|e| key(*e)).collect();
                return Ok(format!(
                    "{}: {} functions share one of each of {} declarations; {} keep their own copies, as they came out worse without",
                    split.module,
                    done.functions,
                    done.declarations,
                    own.len()
                ));
            }
            if worse.len() >= before.len() {
                break;
            }
            own.extend(worse);
        }
        was.put_back()?;
        self.built_again(folder)?;
        Ok(format!(
            "{}: sharing the declarations made functions come out worse, so each keeps its own (worse in each round: {})",
            split.module,
            rounds.join(", ")
        ))
    }

    /// Have the functions that were left out share what they can. Which still keep their own: one that
    /// comes out worse for what was added for another does then too.
    fn join(&self, folder: &Path, before: &BTreeMap<String, Made>, own: BTreeSet<u64>, lower: &mut BTreeMap<u64, String>) -> Result<BTreeSet<u64>, ToolError> {
        let was = Snapshot::take(folder)?;
        tidy::join(folder, &own)?;
        let mut left = BTreeSet::new();
        for _ in 0..JOINS {
            self.stop.check()?;
            let (worse, less) = self.worse_or_lower(folder, before)?;
            if worse.is_empty() {
                *lower = less;
                return Ok(left);
            }
            if worse.iter().filter(|e| !own.contains(e)).count() > before.len() / 50 {
                break;
            }
            let worse: BTreeSet<u64> = worse.into_iter().collect();
            if tidy::own_again(folder, &worse)?.len() < worse.len() || worse.is_subset(&left) {
                break;
            }
            left.extend(worse);
        }
        was.put_back()?;
        Ok(own)
    }

    /// Declare members, data, parameters and results as what the whole program uses them as.
    fn agree(&self, split: &Split, l: &light::Light, s: &mut Stages) -> Result<String, ToolError> {
        use craft_anything_engine::tools::reasm_tools::agree;
        let before = self.scores(&split.folder)?;
        let was = Snapshot::take(&split.folder)?;
        let mut agreed = agree::agree(l, &|| self.stop.is_cancelled())?;
        // With its own copies one is the draft it was, which is no worse unless it was exact since.
        let exact = |e: &u64| before.get(&key(*e)).is_some_and(|m| m.matched >= m.out_of);
        let fine = |e: &u64, apart: &BTreeSet<u64>| apart.contains(e) && !exact(e);
        // The few that are worse for it keep their own copies.
        for _ in 0..3 {
            let worse: BTreeSet<u64> = self.worse(&split.folder, &before)?.into_iter().filter(|e| !fine(e, &agreed.apart)).collect();
            if worse.is_empty() {
                break;
            }
            agreed.log.push(format!("{} are worse for it: {}", worse.len(), worse.iter().take(40).map(|e| key(*e)).collect::<Vec<_>>().join(" ")));
            let _ = std::fs::write(split.folder.join("agree.log"), agreed.log.join("\n"));
            if worse.len() > 100 || worse.iter().any(|e| agreed.apart.contains(e)) || tidy::own_again(&split.folder, &worse)?.len() < worse.len() {
                was.put_back()?;
                agreed = agree::Agreed::default();
                break;
            }
            agreed.apart.extend(worse);
        }
        if self.worse(&split.folder, &before)?.iter().any(|e| !fine(e, &agreed.apart)) {
            was.put_back()?;
            agreed = agree::Agreed::default();
        }
        s.own_copies.extend(agreed.apart.iter().map(|e| key(*e)));
        self.stop.check()?;
        Ok(format!(
            "{}: {} things are declared as what the program uses them as; {} functions keep their own copies for it",
            split.module,
            agreed.changes,
            agreed.apart.len()
        ))
    }

    /// Say what the functions do more plainly wherever the compiler makes the same of it.
    fn plain(&self, split: &Split, l: &light::Light, s: &Stages) -> Result<String, ToolError> {
        use craft_anything_engine::tools::reasm_tools::plain;
        let was = Snapshot::take(&split.folder)?;
        let all: Vec<st::Rough> = st::written(&split.folder).into_iter().filter(|r| s.works_on(r.entry)).collect();
        let now = l.now()?;
        let count = |r: &st::Rough, t: &str| {
            lookup::language_of(&r.source.to_string_lossy(), true).map(|l| craft_anything_engine::tools::reasm_tools::reads::of(t, l)).unwrap_or_default()
        };
        let types = tidy::Typing::new(&[&craft_anything_engine::tools::reasm_tools::shared::text(&split.folder)]);
        let new = plain::plainer(l, &now, &all, &types, &|| self.stop.is_cancelled())?;
        let (mut before, mut after) = (0, 0);
        for r in &all {
            before += was.text_of(&r.source).and_then(|t| Some(count(r, &t[tidy::commented(&t, &r.symbol)?]).casts)).unwrap_or(0);
            let Some(text) = new.get(&r.entry) else {
                after += count(r, &r.text).casts;
                continue;
            };
            after += count(r, text).casts;
            let whole = std::fs::read_to_string(&r.source).map_err(|e| ToolError::io(r.source.display(), e))?;
            let Some(own) = tidy::commented(&whole, &r.symbol) else { continue };
            craft_anything_platform::fs::write_atomic(&r.source, format!("{}{}{}", &whole[..own.start], text.trim(), &whole[own.end..]).as_bytes())?;
        }
        self.stop.check()?;
        Ok(format!("{}: {} of {} functions say the same more plainly: {after} casts, {before} before", split.module, new.len(), all.len()))
    }

    /// The jumps that are left said as a person would, without a model.
    fn jumps(&self, split: &Split, l: &light::Light, s: &Stages) -> Result<String, ToolError> {
        let all: Vec<st::Rough> = st::written(&split.folder).into_iter().filter(|r| s.works_on(r.entry)).collect();
        let new = craft_anything_engine::tools::reasm_tools::jumps::fewer(l, &l.now()?, &all, &|| self.stop.is_cancelled())?;
        let count = |t: &str| t.matches("goto ").count();
        let before: usize = all.iter().map(|r| count(&r.text)).sum();
        let after: usize = all.iter().map(|r| count(new.get(&r.entry).unwrap_or(&r.text))).sum();
        craft_anything_engine::tools::reasm_tools::agree::write_all(&all.iter().collect::<Vec<_>>(), &new)?;
        Ok(format!("{after} jumps to labels are left of {before}"))
    }

    /// A round of names: the models each name the things in a few functions, and what they give is
    /// put in everywhere at once.
    fn name(&mut self, ws: &Workspace, small: &mut SmallModel, split: &Split, s: &mut Stages) -> Result<String, ToolError> {
        let folder = split.folder.clone();
        let mut left: Vec<st::Unnamed> =
            unnamed(&folder).into_iter().filter(|u| s.works_on(u.entry) && s.sessions.get(&key(u.entry)).copied().unwrap_or(0) < NAMING_SESSIONS).collect();
        // A file's functions together, those that had fewer turns first.
        left.sort_by_cached_key(|u| (s.sessions.get(&key(u.entry)).copied().unwrap_or(0), u.file.clone(), u.entry));
        if left.is_empty() {
            s.named = true;
            s.sessions.clear();
            let more: Vec<st::Unnamed> = unnamed(&folder).into_iter().filter(|u| s.works_on(u.entry)).collect();
            let rest: BTreeSet<&String> = more.iter().flat_map(|u| &u.left).collect();
            return Ok(format!("{}: every function has been named; {} made-up names are left that nobody could tell a meaning for", split.module, rest.len()));
        }
        let shared = craft_anything_engine::tools::reasm_tools::shared::text(&folder);
        let mut jobs: Vec<Naming> = Vec::new();
        let mut size = usize::MAX;
        // What's asked for in one request isn't in the next.
        let mut asked: BTreeSet<String> = BTreeSet::new();
        let mut looked = 0;
        for u in &left {
            let new: Vec<String> = asked_for(u, &with_own_types(&folder, &shared, [u])).into_iter().filter(|n| !asked.contains(n)).collect();
            let other = jobs.last().and_then(|j| j.of.last()).is_some_and(|l| l.file != u.file && l.file.starts_with("src/"));
            let many = jobs.last().is_some_and(|j| j.asked.len() + new.len() > NAMED_AT_ONCE);
            if other || many || size.saturating_add(source_shown(&u.source).len()) > NAMING_AT_ONCE {
                if jobs.len() >= (1 + small.workers.len()) * NAMING_EACH {
                    break;
                }
                jobs.push(Naming { of: Vec::new(), asked: Vec::new() });
                size = 0;
            }
            looked += 1;
            *s.sessions.entry(key(u.entry)).or_default() += 1;
            asked.extend(new.iter().cloned());
            if let Some(j) = jobs.last_mut().filter(|_| !new.is_empty()) {
                size += source_shown(&u.source).len();
                j.of.push(u);
                j.asked.extend(new);
            }
        }
        jobs.retain(|j| !j.asked.is_empty());
        let note = smm::small_model_note(ws).map(|n| format!("\n\nThe person's note: {n}")).unwrap_or_default();
        let stop = Stop::for_tool(self.stop.clone());
        let (say, spent) = self.told_to(small);
        let talks = ws.root.join(TALKS);
        let (done, error) = on_all(small, &jobs, &|_, slot, _, job: &Naming| {
            let mut given = tidy::Names { settle: true, ..tidy::Names::default() };
            let mut file = None;
            let first = naming_text(&split.module, job, &with_own_types(&folder, &shared, job.of.iter().copied())) + &note;
            // There's nothing to work out that the source shown doesn't say.
            talk(slot, Some(Effort::None), NAMING, first, 2, &Line { stop: &stop, say: &say, kept: &talks, spent: &spent }, &mut |text| {
                file = file.take().or_else(|| named_in(text, job, &mut given));
                let missing: Vec<&str> = job.asked.iter().filter(|n| !has_name(&given, n)).map(String::as_str).collect();
                Ok((!missing.is_empty()).then(|| {
                    format!("These have no name yet, or one made up from a number. Name them for how they're used, a line each:\n{}", missing.join("\n"))
                }))
            })?;
            Ok((given, file))
        });
        let mut given = Vec::new();
        for (i, (names, name)) in done {
            given.push(names);
            if let (Some(file), Some(name)) = (jobs[i].of.first().map(|u| &u.file), name) {
                let new = Path::new(file).with_file_name(name.trim().trim_start_matches("src/")).to_string_lossy().replace('\\', "/");
                // One the program itself names keeps its name.
                if tidy::is_made_up_file(file) {
                    tidy::rename_file(&folder, file, &new)?;
                }
            }
        }
        let before = self.scores(&folder)?;
        let mut came = Named { kept: Some(talks.join("names.log")), ..Named::default() };
        self.put_names(&folder, &before, &given, &mut came, s)?;
        st::keep(&folder, s)?;
        if let Some(e) = error {
            return Err(e);
        }
        let hurt = if came.undone == 0 {
            String::new()
        } else {
            format!("; {} answers changed what the compiler makes of a function and were put back ({})", came.undone, came.why.join("; "))
        };
        Ok(format!(
            "{}: {} things have real names ({} refused, as the name was taken or none){hurt}; {} functions left to look at",
            split.module,
            came.names,
            came.refused,
            left.len().saturating_sub(looked)
        ))
    }

    /// Put `given` in at once and build: names change nothing the compiler makes, so one build does
    /// for them all. When a function does come out worse, each half is tried by itself, down to the
    /// answer at fault, which goes in without its members' names or not at all.
    fn put_names(&self, folder: &Path, before: &BTreeMap<String, Made>, given: &[tidy::Names], came: &mut Named, s: &mut Stages) -> Result<(), ToolError> {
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
        let mut worse = if names == 0 { Vec::new() } else { self.worse(folder, before)? };
        // A few whose members weren't seen to be renamed: the compiler says which.
        if let Some(l) = light::of(folder) {
            let all = tidy::Names {
                names: given.iter().flat_map(|g| g.names.clone()).collect(),
                members: given.iter().flat_map(|g| &g.members).fold(BTreeMap::new(), |mut m, (t, x)| {
                    m.entry(t.clone()).or_insert_with(BTreeMap::new).extend(x.clone());
                    m
                }),
                ..tidy::Names::default()
            };
            for _ in 0..MENDS {
                if worse.is_empty() || worse.len() > before.len() / 4 {
                    break;
                }
                let wrong: BTreeMap<u64, String> = l.grade()?.into_iter().filter_map(|(e, g)| Some((e, g.err()?))).collect();
                let mended = tidy::mend(folder, &all, &wrong)?;
                came.log.push(format!("  {} worse, {} don't compile, {mended} lines mended", worse.len(), wrong.len()));
                if mended == 0 {
                    break;
                }
                worse = self.worse(folder, before)?;
            }
        }
        // A few others that can't follow say what they use themselves again.
        let mut alone: Vec<String> = Vec::new();
        let apart: BTreeSet<u64> = worse.iter().filter(|e| !s.works_on(**e)).copied().collect();
        if !apart.is_empty() && apart.len() <= before.len() / 50 {
            let shared = Snapshot::take(folder)?;
            let own = tidy::own_again(folder, &apart)?;
            let left = self.worse(folder, before)?;
            came.log.push(format!("  {} functions nobody works on have their own declarations again: {} worse", own.len(), left.len()));
            if left.len() < worse.len() {
                alone = own.iter().map(|e| key(*e)).collect();
                worse = left;
            } else {
                shared.put_back()?;
            }
        }
        let first = |w: &[u64]| w.iter().take(8).map(|e| key(*e)).collect::<Vec<_>>().join(", ");
        came.log.push(format!("{} answers, {names} names, {refused} refused: {} functions worse {}", given.len(), worse.len(), first(&worse)));
        self.tell(came.log.last().cloned().unwrap_or_default());
        if let Some(at) = &came.kept {
            // Only for whoever wants to read it.
            let _ = std::fs::write(at, came.log.join("\n") + "\n");
        }
        if worse.is_empty() {
            s.own_copies.extend(alone);
            came.names += names;
            came.refused += refused;
            return Ok(());
        }
        // Those that name what the compiler can't find are left out, before looking for them by halves.
        let faults = light::of(folder).map(|l| l.grade()).transpose()?.unwrap_or_default();
        let faults: BTreeMap<u64, String> =
            faults.into_iter().filter(|(e, _)| worse.contains(e)).map(|(e, g)| (e, g.err().unwrap_or_else(|| "it comes out otherwise".into()))).collect();
        came.log.extend(faults.iter().take(20).map(|(e, w)| format!("  {e:#x}: {}", w.lines().take(3).collect::<Vec<_>>().join(" / "))));
        came.why.extend(faults.iter().take(WHYS).map(|(e, w)| format!("{e:#x}: {}", w.lines().next().unwrap_or_default())));
        was.put_back()?;
        let said: Vec<&str> = faults.values().flat_map(|w| w.split('\'').skip(1).step_by(2)).flat_map(|q| q.split("::")).collect();
        let at_fault = |g: &tidy::Names| {
            g.names.iter().any(|(o, n)| said.contains(&o.as_str()) || said.contains(&n.as_str()))
                || g.members.iter().any(|(t, m)| said.contains(&t.as_str()) && m.iter().any(|(o, n)| said.contains(&o.as_str()) || said.contains(&n.as_str())))
        };
        let (bad, good): (Vec<tidy::Names>, Vec<tidy::Names>) = given.iter().cloned().partition(at_fault);
        if !bad.is_empty() && !good.is_empty() {
            self.put_names(folder, before, &good, came, s)?;
            return self.put_names(folder, before, &bad, came, s);
        }
        match given {
            [one] if one.members.is_empty() => {
                came.undone += 1;
                Ok(())
            }
            [one] => self.put_names(folder, before, &[tidy::Names { members: BTreeMap::new(), ..one.clone() }], came, s),
            many => {
                let (a, b) = many.split_at(many.len() / 2);
                self.put_names(folder, before, a, came, s)?;
                self.put_names(folder, before, b, came, s)
            }
        }
    }

    /// Put each function in the source file the program itself says it was in, or was next to.
    fn group(&mut self, split: &Split, s: &mut Stages) -> Result<String, ToolError> {
        let folder = split.folder.clone();
        let mut files = st::by_place(&folder);
        if !s.only.is_empty() {
            files.retain(|_, e| e.iter().any(|e| s.works_on(*e)));
        }
        let about: BTreeMap<String, String> = BTreeMap::new();
        // A function has one place.
        let mut seen = BTreeSet::new();
        for e in files.values_mut() {
            e.retain(|x| seen.insert(*x) && !s.own_copies.contains(&key(*x)));
        }
        files.retain(|_, e| !e.is_empty());
        let before = self.scores(&folder)?;
        let mut was = Snapshot::take(&folder)?;
        let mut at_last = String::new();
        for _ in 0..if light::of(&folder).is_some() { AGAIN_QUICK } else { AGAIN } {
            self.stop.check()?;
            let done = tidy::group(&folder, &files, &about)?;
            let worse: BTreeSet<u64> = self.worse(&folder, &before)?.into_iter().collect();
            if worse.is_empty() {
                let rest = before.len().saturating_sub(done.moved.len());
                documents::write_all(&folder, &about)?;
                return Ok(format!(
                    "{}: {} functions are in {} files, by the files the program names and where they are, with {} headers; {rest} keep a file of their own",
                    split.module,
                    done.moved.len(),
                    files.len(),
                    done.headers
                ));
            }
            at_last = worse.iter().take(12).map(|e| key(*e)).collect::<Vec<_>>().join(", ");
            was.put_back()?;
            if worse.len() >= before.len() {
                break;
            }
            // One that's worse where it was: what it uses is said otherwise now, so it says that itself.
            let stay: BTreeSet<u64> = worse.iter().filter(|x| !files.values().any(|e| e.contains(x))).copied().collect();
            if !stay.is_empty() {
                let own = tidy::own_again(&folder, &stay)?;
                let new = own.iter().filter(|e| s.own_copies.insert(key(**e))).count();
                if new == 0 && stay.len() == worse.len() {
                    break;
                }
                was = Snapshot::take(&folder)?;
            }
            for e in files.values_mut() {
                e.retain(|x| !worse.contains(x));
            }
            files.retain(|_, e| !e.is_empty());
        }
        self.built_again(&folder)?;
        Ok(format!("{}: moving the functions made some come out worse however it was done, at last {at_last}, so each keeps its own file", split.module))
    }
}

/// The functions with made-up names left to give a real one. Where whole files are written again,
/// a function's own variables are named then.
fn unnamed(folder: &Path) -> Vec<st::Unnamed> {
    let mut out = st::unnamed(folder);
    if light::of(folder).is_some() {
        for u in &mut out {
            u.left.retain(|n| !tidy::is_variable(n));
        }
        out.retain(|u| !u.left.is_empty());
    }
    out
}

/// A request for names: the functions it shows, and what's to be named, a member as `Type.field_4`.
struct Naming<'a> {
    of: Vec<&'a st::Unnamed>,
    asked: Vec<String>,
}

/// The shared declarations and those the source files of `of` have for themselves.
fn with_own_types<'a>(folder: &Path, shared: &str, of: impl IntoIterator<Item = &'a st::Unnamed>) -> String {
    use craft_anything_engine::tools::reasm_tools::small_model::{Kind, items};
    let files: BTreeSet<&String> = of.into_iter().map(|u| &u.file).filter(|f| f.starts_with("src/")).collect();
    let mut all = shared.to_string();
    for f in files {
        let text = std::fs::read_to_string(folder.join(f)).unwrap_or_default();
        for i in items(&text).iter().filter(|i| i.kind == Kind::Declaration && !i.key.starts_with("fwd ")) {
            all.push('\n');
            all.push_str(&text[i.start..i.end]);
        }
    }
    all
}

/// What a function has that needs a name. Bytes its declarations know nothing of need none until the
/// code uses them.
fn asked_for(u: &st::Unnamed, shared: &str) -> Vec<String> {
    let Some(l) = lookup::language_of(&u.file, true) else { return u.left.clone() };
    let mut members = tidy::members_used(&[&u.source], shared, l);
    use craft_anything_engine::tools::reasm_tools::small_model::{Kind, items};
    let code: String = items(&u.source).iter().filter(|i| i.kind == Kind::Definition).map(|i| &u.source[i.start..i.end]).collect();
    if !code.is_empty() {
        let said: BTreeSet<&str> = code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
        members.retain(|(_, m)| !m.starts_with("unknown_") || said.contains(m.as_str()));
    }
    let is_member = |n: &String| ["field_", "unknown_", "then_"].iter().any(|p| n.starts_with(p));
    // `T0` is another thing in each function that has one.
    let helper = |n: &String| n.len() < 9 && n[1..].split('_').all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()));
    u.left
        .iter()
        .filter(|n| !is_member(n) && !helper(n))
        .cloned()
        .chain(members.into_iter().filter(|(t, _)| !helper(t)).map(|(t, m)| format!("{t}.{m}")))
        .collect()
}

/// A function and the declarations its file has, without those that only say there's such a type.
/// Where not all of it fits, the function is what stays.
fn source_shown(source: &str) -> String {
    use craft_anything_engine::tools::reasm_tools::small_model::{Kind, items};
    let all = items(source);
    let Some(first) = all.iter().find(|i| i.kind == Kind::Definition) else { return smm::cut(source, SOURCE_BYTES).to_string() };
    let function = smm::cut(source[first.start..].trim(), SOURCE_BYTES).to_string();
    let mut room = SOURCE_BYTES.saturating_sub(function.len());
    let mut before: Vec<&str> = Vec::new();
    // The nearest to it are the calls it makes and the data it uses.
    for i in all.iter().rev().filter(|i| i.start < first.start && !i.key.starts_with("fwd ")) {
        let text = source[i.start..i.end].trim();
        if text.len() < room {
            room -= text.len() + 1;
            before.push(text);
        }
    }
    before.reverse();
    format!("{}\n{function}", before.join("\n"))
}

/// What a naming request shows: a few functions whole, and what's in the types they use.
fn naming_text(module: &str, job: &Naming<'_>, shared: &str) -> String {
    let types_of: BTreeSet<&str> = job.asked.iter().map(|n| n.split('.').next().unwrap_or(n)).collect();
    let types: String = craft_anything_engine::tools::reasm_tools::small_model::items(shared)
        .iter()
        .filter(|i| !i.key.starts_with("fwd ") && types_of.contains(i.key.rsplit([' ', ':']).next().unwrap_or_default()))
        // Which functions a class has is in its functions' own names.
        .flat_map(|i| shared[i.start..i.end].lines().filter(|l| !l.trim_end().ends_with(");")))
        .map(|l| format!("{l}\n"))
        .collect();
    let functions: String = job.of.iter().map(|u| format!("\n{}\n", source_shown(&u.source))).collect();
    let file = job.of.first().map(|u| u.file.as_str()).filter(|f| tidy::is_made_up_file(f));
    let last = match file {
        Some(f) => {
            format!("\nLast, a line `file = Fire.{}` with what their source file should be called, for its subject.", f.rsplit('.').next().unwrap_or("c"))
        }
        None => String::new(),
    };
    format!(
        "Functions of {module}, as they were rebuilt:\n{functions}\nTypes in them:\n{}\nThese names were made up from addresses and numbers. Give each a real one:\n{}\n\nAnswer with nothing but a line for each, in this form:\nsub_00401000 = SpreadFire\nClass_00402000 = Fire\nClass_00402000.field_4 = heat\nDAT_00502b04 = g_spreadRate\n\n- The texts and calls in the code tell what things are. Name one whose meaning they don't tell for how it's used.\n- A function's name says what it does and to what (SpreadFire, not Update); a type's is a noun; a constructor's helper or a tag is named for what it makes.\n- Follow the names there are already. No two alike, and no number or address in one.{last}",
        smm::cut(&types, NAMING_AT_ONCE),
        job.asked.join("\n")
    )
}

fn has_name(n: &tidy::Names, asked: &str) -> bool {
    match asked.split_once('.') {
        Some((t, m)) => n.members.get(t).is_some_and(|x| x.contains_key(m)),
        None => n.names.contains_key(asked),
    }
}

/// Take the names an answer gives to what `job` asks for, a line each, and give back what it calls
/// the file. A name that's made up from a number itself is none.
fn named_in(text: &str, job: &Naming<'_>, given: &mut tidy::Names) -> Option<String> {
    let l = job.of.first().and_then(|u| lookup::language_of(&u.file, true));
    let mut file = None;
    for line in text.lines() {
        let bare: String = line.chars().filter(|c| !"`*,;".contains(*c)).collect();
        let Some((old, new)) = bare.split_once('=').or_else(|| bare.split_once("->")) else { continue };
        let old = old.trim().trim_start_matches("- ").replace("::", ".");
        let new = new.split_whitespace().next().unwrap_or_default().rsplit("::").next().unwrap_or_default().to_string();
        if old == "file" {
            file = Some(new);
            continue;
        }
        // A function is asked for by its own name alone.
        let old = old.rsplit('.').next().filter(|n| job.asked.iter().any(|a| a == n)).map_or(old.clone(), str::to_string);
        // `pos.x` is said of a part of a member, whose name is one word.
        let new = new.split('.').filter(|p| !p.is_empty()).enumerate().fold(String::new(), |n, (i, p)| {
            let (first, rest) = p.split_at(p.chars().next().map_or(0, char::len_utf8));
            if i == 0 { p.to_string() } else { format!("{n}{}{rest}", first.to_uppercase()) }
        });
        // What a language has for itself is no name.
        let new = if tidy::reserved(&new) { format!("{new}Value") } else { new };
        if new.is_empty() || !job.asked.contains(&old) || l.is_some_and(|l| !tidy::made_up(&new, l).is_empty()) {
            continue;
        }
        match old.split_once('.') {
            Some((t, m)) => _ = given.members.entry(t.to_string()).or_default().insert(m.to_string(), new),
            None => _ = given.names.insert(old, new),
        }
    }
    file
}

/// What a request to make a function readable shows: it, and the declarations it uses.
fn readable_text(r: &st::Rough, shared: &str) -> String {
    let (language, fence) = fence_of(&r.source);
    let words = lookup::language_of(&r.source.to_string_lossy(), true).map(|l| tidy::words_of(&r.text, l)).unwrap_or_default();
    let types: String = craft_anything_engine::tools::reasm_tools::small_model::items(shared)
        .iter()
        .filter(|i| i.key.rsplit([' ', ':']).next().is_some_and(|n| words.contains(n)))
        .map(|i| format!("{}\n", &shared[i.start..i.end]))
        .collect();
    format!(
        "What the program declares that this function uses:\n```{fence}\n{}\n```\n\nThe function, in {language}:\n```{fence}\n{}\n```\n\nMake it read as a person would write it:\n- reach memory through the types' members and indexes, not through an address worked out from a number, wherever the declarations have the member;\n- write loops, conditions and early returns in place of jumps to labels;\n- leave out casts and variables that do nothing, and give a number that means something its meaning (a character as 'a', a mask in hexadecimal);\n- put a short comment above it if its name doesn't say all it does, and inside only where the code can't show why.\nKeep its name, its parameters, what it returns, and the order things happen in; use only what is declared. If it reads well already, give it back as it is. Answer with the whole function, and nothing else, in one ```{fence} block.",
        smm::cut(&types, NAMING_BYTES),
        smm::cut(&r.text, SOURCE_BYTES)
    )
}

/// The function in an answer, with the comment above it.
fn rewritten(text: &str, r: &st::Rough) -> Result<String, String> {
    let code = smm::code_block(text).ok_or("There was no source in that answer. Give the whole function in one fenced block.")?;
    let Some(own) = tidy::definition(&code, &r.symbol) else {
        return Err(format!("That doesn't define {}. Keep its name, and give the whole function.", r.symbol));
    };
    let others = craft_anything_engine::tools::reasm_tools::small_model::items(&code).len();
    if others > 1 {
        return Err("Give only the function: what else it uses is declared already.".into());
    }
    Ok(format!("{}{}", &code[..own.start], &code[own.start..own.end]).trim().to_string())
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
            Ok(crate::model::TurnResult {
                message,
                stop: crate::model::StopReason::EndTurn,
                usage: Usage::default(),
                model: "scripted".into(),
                follow_up: None,
            })
        }
    }

    fn slot(answers: &[&str]) -> (ModelSlot, Arc<Mutex<Vec<String>>>) {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let model = Box::new(Scripted(answers.iter().map(|a| (*a).to_string()).collect(), heard.clone()));
        (
            ModelSlot {
                name: "scripted".into(),
                model,
                local: true,
                effort: None,
                max_turns: 0,
                context_tokens: 0,
                compact: None,
                stall: None,
                tools: crate::config::ToolList::default(),
            },
            heard,
        )
    }

    #[test]
    fn a_model_is_told_what_is_wrong_until_an_answer_is_taken() {
        let (mut s, heard) = slot(&["no block", "```json\n{\"returns\": \"int32\"}\n```", "never asked for"]);
        let stop = Stop::default();
        let kept = tempfile::tempdir().unwrap();
        let talks = kept.path();
        let line = Line { stop: &stop, say: &|_| {}, kept: talks, spent: &|_, _, _| {} };
        let taken = talk(&mut s, None, REPAIR, "first".into(), 3, &line, &mut |t| Ok(json_in(t).is_none().then(|| "not JSON".to_string()))).unwrap();
        assert!(taken);
        assert_eq!(*heard.lock().unwrap(), ["first", "not JSON"]);
    }

    #[test]
    fn only_the_function_itself_is_taken_from_a_rewrite() {
        let r = st::Rough {
            entry: 0x1000,
            symbol: "Fire_Heat".into(),
            source: "Fire.cpp".into(),
            text: "int Fire_Heat(Fire *f) { return *(int *)((int)f + 4); }".into(),
        };
        let answer = |c: &str| rewritten(&format!("Here:\n```cpp\n{c}\n```"), &r);
        assert_eq!(
            answer("// How hot it is.\nint Fire_Heat(Fire *f)\n{\n    return f->heat;\n}").unwrap(),
            "// How hot it is.\nint Fire_Heat(Fire *f)\n{\n    return f->heat;\n}"
        );
        assert!(answer("int Heat(Fire *f) { return f->heat; }").unwrap_err().contains("Fire_Heat"), "it keeps its name");
        assert!(answer("struct Fire { int heat; };\nint Fire_Heat(Fire *f) { return f->heat; }").is_err(), "a type of its own could change what others are");
    }

    #[test]
    fn an_answer_is_read_for_only_what_was_asked() {
        let v = json_in("Here:\n```json\n{\"names\": {}}\n```").unwrap();
        assert!(v.is_object() && json_in("no block").is_none());
        let own = st::Unnamed { entry: 0x1000, symbol: "sub_00001000".into(), source: String::new(), file: "src/a.cpp".into(), left: Vec::new() };
        let asked = ["sub_00001000", "Class_00001000", "Class_00001000.field_4", "DAT_00002000"].map(String::from).to_vec();
        let (job, mut n) = (Naming { of: vec![&own], asked }, tidy::Names::default());
        let said = "Class_00001000::sub_00001000 = SpreadFire\n- `Class_00001000.field_4` = heat\nDAT_00002000 = DAT_2000\nother = thing\nfile = Fire.cpp";
        assert_eq!(named_in(said, &job, &mut n).as_deref(), Some("Fire.cpp"));
        assert_eq!(n.names, [("sub_00001000".to_string(), "SpreadFire".to_string())].into(), "only what's asked for, and no other made-up name");
        assert!(has_name(&n, "Class_00001000.field_4") && !has_name(&n, "DAT_00002000"));
        let e = source_in("```cpp\nint other(void) { return 1; }\n```", "sub_00001000").unwrap_err();
        assert!(e.contains("Keep the function's name"), "{e}");
    }

    #[test]
    fn work_goes_on_without_a_model_that_gave_out() {
        let (lead, _) = slot(&[]);
        let (worker, _) = slot(&["a", "b", "c", "d"]);
        let mut small = SmallModel {
            slot: lead,
            level: None,
            prices: BTreeMap::new(),
            attempts: 1,
            workers: vec![worker],
            out: BTreeSet::new(),
            workers_level: None,
            permuter_passes: 0,
            second: Vec::new(),
            second_level: None,
        };
        let stop = Stop::default();
        let jobs = [1, 2, 3];
        let kept = tempfile::tempdir().unwrap();
        let talks = kept.path();
        let (done, error) = on_all(&mut small, &jobs, &|_, slot, level, _: &i32| {
            talk(slot, level, NAMING, "name it".into(), 1, &Line { stop: &stop, say: &|_| {}, kept: talks, spent: &|_, _, _| {} }, &mut |_| Ok(None))
        });
        assert!(error.is_none(), "the worker has credit: {error:?}");
        assert!(done.len() >= 2 && small.out == [0].into(), "what the lead had taken waits for the next round: {} done", done.len());
    }
}

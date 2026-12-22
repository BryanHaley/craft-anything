//! Instruction matching's small model mode: Craft Anything, not the model, works through the
//! program. It picks each function, starts a session of its own for it holding only what that
//! function needs (its disassembly, the declarations it touches, the prototypes of what it calls,
//! the compiler and flags, its C so far, the decompiler's C as a guide), and loops: the model
//! answers with C, Craft Anything splices it into the split's file, records it in hybrid.json,
//! builds and scores it, and answers with only the compiler's errors or the score and the first
//! difference. After a set number of answers, or a match, the best answer is kept and the next
//! function gets a fresh session.
//!
//! FDNY's builder on a small local model matched nothing in a day in one conversation over the
//! whole program: it lost its place in a 2,800-line split file, left copies of its struct and
//! function there, and sent edits for text it had never seen. Here it never sees the roadmap,
//! FACTS.md, a whole split file or a tool list, and never edits a file.

use super::small_model_shuffle::{Found, Shuffler};
use super::*;
use crate::agent::ModelSlot;
use crate::model::{Block, ChatModel, Msg, Speaker, Stop, TurnRequest, Usage};
use craft_anything_engine::tools::reasm_tools::lookup::{self, Language};
use craft_anything_engine::tools::reasm_tools::small_model as sm;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Functions a round gives sessions to before the run's checks score the build.
pub(super) const FUNCTIONS_PER_ROUND: usize = 4;
/// Sessions a function gets (with the same number of answers each) before it's left as it is.
const SESSIONS_PER_FUNCTION: u32 = 2;
/// `LOOKUP:` answers a session takes, apart from its answers with C.
const LOOKUPS: u32 = 3;
/// Each split's record of what small model mode did with each function.
pub(super) const RECORD: &str = "small-model.json";
/// Where each session's conversation is kept, under the project's records.
pub(super) const SESSIONS_DIR: &str = "small-model";

/// The person's latest message, in the project's records beside the sessions: it goes in every
/// function's brief until they send another.
const NOTE_FILE: &str = "note.txt";

/// The definition a compile error in `source` is in, when it's another function than `own`: an
/// answer's changed declarations broke its C (FDNY's THandle_Destroy dropped a member of
/// geRDriver_THandle that CreateLightmapTHandle uses, and was told only of a line it hadn't written).
fn failed_in_other(why: &str, source: &Path, own: &str) -> Option<String> {
    // The first error's file and line: the answer's own file, or one beside it that it includes
    // (FDNY's SArray.h, holding another function's C, failed in every .cpp that included it, and
    // the models weren't told the error wasn't theirs).
    let re = regex::Regex::new(r"([A-Za-z0-9_.\-]+)\((\d+)\)\s*:\s*(?:fatal\s+)?error").ok()?;
    let c = re.captures(why)?;
    let line: usize = c[2].parse().ok()?;
    let own_file = source.file_name()?.to_string_lossy().to_lowercase();
    let path = if c[1].to_lowercase() == own_file { source.to_path_buf() } else { source.parent()?.join(&c[1]) };
    let text = std::fs::read_to_string(path).ok()?;
    let offset: usize = text.split_inclusive('\n').take(line.checked_sub(1)?).map(str::len).sum();
    let item = sm::items(&text).into_iter().find(|i| i.kind == sm::Kind::Definition && i.start <= offset && offset < i.end)?;
    let name = item.key.rsplit("::").next().unwrap_or(&item.key).to_string();
    (name != own).then_some(name)
}

/// Where a session's files as they were when it began are kept while it runs.
fn in_flight_dir(ws: &Workspace) -> PathBuf {
    ws.records_dir().join(SESSIONS_DIR).join("in-flight")
}

/// The note every function's session gets, if the person has left one.
pub(super) fn small_model_note(ws: &Workspace) -> Option<String> {
    let text = std::fs::read_to_string(ws.records_dir().join(SESSIONS_DIR).join(NOTE_FILE)).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}
/// The longest answer asked for, thinking included. An answer with its C has taken Qwen4 a few
/// thousand; a first answer given 32,000 thought them all away and wrote nothing, an hour each
/// time on FDNY, so a longer one is cut and asked again ([`CUT_OFFS`]).
const MAX_TOKENS: u32 = 12_000;
/// Answers cut off at [`MAX_TOKENS`] before any C that don't count as one of the session's.
const CUT_OFFS: u32 = 2;
/// Answers the same as an earlier one that don't count as one of the session's; more do, so a
/// model that keeps giving one answer still comes to the session's end.
const REPEATS: u32 = 3;
/// Answers in a row no better than the best before the session's conversation starts over.
const FLAT_ANSWERS: u32 = 3;
/// The most of a build's errors one message quotes.
const ERRORS_BYTES: usize = 3_000;
const PSEUDO_BYTES: usize = 8 * 1024;

/// At most this much of what's been learned about the compiler goes in a brief, the newest first
/// to stay.
const COMPILER_NOTES_BYTES: usize = 3 * 1024;

/// At most this much of the person's note goes in a brief.
const NOTE_BYTES: usize = 4 * 1024;
const PERSONS_LINES: usize = 200;
/// Tries at a request that failed, and the seconds waited before each next one.
const REQUEST_WAITS: &[u64] = &[30, 120];

/// What each session is told it is.
pub(super) const SYSTEM: &str = "You rewrite one function of a program in C (or C++) so that the program's own compiler, with its own flags, turns it into exactly the program's instructions. You see one function at a time and nothing else.\n\nAnswer with one ```c code block holding the declarations the function needs that aren't given to you (types, prototypes of the functions it calls, extern declarations of the data it uses), then the function's definition. Nothing else is needed: Craft Anything puts it in place, compiles it and tells you the compiler's errors, or how many instructions match and where the first difference is. Each answer is the whole function again. A small helper of your own that the compiler is to put in place (marked static __inline) goes before it. The compiler's own headers and the SDKs installed with it (the Windows and DirectX headers, for one) are on its include path: for a type or constant of the system or a library (HANDLE, GUID, DDSURFACEDESC2), #include its header, as the author's file does, instead of declaring it yourself.\n\nWrite it as its author did: values named for what they hold, memory reached through structures and their fields, real types, no inline assembly, and comments only on what the code does. Call the functions and use the data by the names given: Craft Anything links them. To give one a better name, declare it under that name with its address in a comment after it (`void Camera_Reset(struct TCamera *c); /* 0x43d300 */`): later functions get that name and declaration. To see a declaration or another function first, answer with the single line LOOKUP: <name>.";

/// The builder's model, for small model mode's sessions.
pub(super) struct SmallModel {
    pub slot: ModelSlot,
    pub prices: BTreeMap<String, crate::config::Price>,
    /// Answers each function's session gets.
    pub attempts: u32,
}

/// What a round of small model mode did.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Round {
    /// No split is ready for it (or the mode isn't on for this run).
    NotYet,
    /// Sessions ran: what came of each, for the run's reply.
    Ran(String),
}

/// What a build of one answer came to, as the session tells the model.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Built {
    /// It couldn't be put in place, compiled or linked: why.
    Failed(String),
    /// It compiled and was scored. `broke`: functions that matched before and don't now, through
    /// declarations this answer changed (the answer was undone).
    Scored { matched: u64, out_of: u64, difference: Option<Value>, broke: Vec<String> },
    /// The function can't be built from C at all (other code jumps into it): why.
    Impossible(String),
}

/// What came of one function's session.
#[derive(Debug, Default)]
pub(super) struct Done {
    /// Said of it in the round.
    pub line: String,
    /// As [`Tried::outcome`].
    pub outcome: String,
    pub best: Option<(u64, u64)>,
    pub answers: u32,
    pub repeats: u32,
    pub stalls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Ended {
    pub answers: u32,
    /// Answers that were an earlier one again, which weren't built.
    pub repeats: u32,
    /// Times it started over, its answers getting no better.
    pub stalls: u32,
    /// The best score of an answer that broke nothing.
    pub best: Option<(u64, u64)>,
    pub matched: bool,
    pub impossible: Option<String>,
    pub messages: Vec<Msg>,
}

/// What a session does outside the conversation: `build` puts an answer's C in place and builds
/// it, `look_up` answers `LOOKUP:`, and `heard` is told of each reply (its usage and model).
pub(super) struct Hands<'a> {
    pub build: &'a mut dyn FnMut(Which, &str) -> Built,
    pub look_up: &'a dyn Fn(&str) -> String,
    pub heard: &'a mut dyn FnMut(&Usage, &str),
    /// The language the answers are in, when the lookup has it.
    pub language: Option<&'static Language>,
    /// The decompiler's source for the function, when it is in the answers' language: built
    /// before the model is asked, as answer 0.
    pub first: Option<&'a str>,
    /// Where an order of the best answer's locals that matches turns up while the model writes
    /// ([`Shuffler`]).
    pub found: Option<Found>,
    /// The score of the C the brief gives as the function's so far: an answer below it is no better.
    pub start: Option<(u64, u64)>,
    /// The first message of a conversation that starts over ([`FLAT_ANSWERS`]).
    pub start_over: &'a mut dyn FnMut(&StartOver<'_>) -> String,
    /// How a request is waited on: the model's name, how long it may say nothing before it's
    /// asked again, and where the waiting notes go.
    pub wait: Wait<'a>,
}

/// Whose source a build is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Which {
    /// The decompiler's, before the model is asked.
    Decompiled,
    /// The model's answer of this number.
    Answer(u32),
    /// The best answer with its locals in another order.
    Shuffled,
}

/// How a session waits on the model, as the builder's own conversation does: a note every
/// [`crate::agent::WAIT_NOTE_MINUTES`] while nothing comes, and a request the model says nothing
/// to for `stall` given up and asked again (up to [`crate::agent::MAX_SILENT_RETRIES`] times, each
/// waiting twice as long). FDNY's first small-model session waited 40 minutes in silence on Qwen4
/// with nothing in the activity log.
pub(super) struct Wait<'a> {
    pub name: &'a str,
    pub stall: Duration,
    pub say: &'a (dyn Fn(String) + Sync),
}

/// The best answer of a session: its score, its source and its first difference.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Best {
    pub matched: u64,
    pub out_of: u64,
    pub code: String,
    pub difference: Option<Value>,
}

/// What a conversation that starts over is given beside the brief.
pub(super) struct StartOver<'a> {
    pub best: Option<&'a Best>,
    /// The answers left.
    pub left: u32,
    /// Which time this is, from 1.
    pub time: u32,
}

/// An answer already built in this session: its code as compared ([`lookup::same_code`]), its
/// number and what came of it.
struct Given {
    code: String,
    /// 0 for the decompiler's source.
    number: u32,
    came_to: String,
}

impl Given {
    fn called(&self) -> String {
        if self.number == 0 { "the decompiler's version".to_string() } else { format!("answer {}", self.number) }
    }
}

/// What an answer that is an earlier one again is told: which, what it came to, and that it needs
/// a change. Building it again would say what the model has already been told.
fn repeat_text(earlier: &Given) -> String {
    format!(
        "That is {} again, which {}. It wasn't built again, as it would come to the same. Change what its result said was wrong, and answer with the whole function again.",
        earlier.called(),
        earlier.came_to
    )
}

/// One function's session, apart from the files, which `hands` sees to.
pub(super) fn session(
    model: &mut dyn ChatModel,
    effort: crate::model::Effort,
    brief: &str,
    attempts: u32,
    stop: &Stop,
    hands: Hands<'_>,
) -> Result<Ended, ToolError> {
    let Hands { build, look_up, heard, language, first, found, start, start_over, wait } = hands;
    // The conversation in hand, and those before it that got no further.
    let mut messages = vec![Msg::user_text(brief)];
    let mut past: Vec<Msg> = Vec::new();
    let mut given: Vec<Given> = Vec::new();
    let (mut answers, mut lookups, mut cut_offs, mut repeats, mut stalls) = (0u32, 0u32, 0u32, 0u32, 0u32);
    // Answers in a row that didn't raise the best.
    let mut flat = 0u32;
    let mut best: Option<Best> = None;
    let fence = language.and_then(|l| l.fences.first()).copied().unwrap_or_default();
    // The answer asked for again after one that thought through the whole output limit is asked
    // at a lower level, then with no thinking: asked only in words, FDNY's Qwen4 thought through
    // the limit twice more on one function, 23 minutes each.
    let mut once: Option<crate::model::Effort> = None;
    macro_rules! ended {
        ($matched:expr, $impossible:expr) => {{
            past.append(&mut messages);
            let best = best.as_ref().map(|b| (b.matched, b.out_of));
            return Ok(Ended { answers, repeats, stalls, best, matched: $matched, impossible: $impossible, messages: past });
        }};
    }
    macro_rules! shuffled {
        ($code:expr) => {{
            let code: String = $code;
            if let Built::Scored { matched, out_of, difference, broke } = build(Which::Shuffled, &code)
                && broke.is_empty()
                && out_of > 0
                && matched == out_of
            {
                best = Some(Best { matched, out_of, code, difference });
                ended!(true, None);
            }
        }};
    }
    // The decompiler's own source is built before the model is asked anything: some functions
    // match as they are, and a score says how far off a guide it is.
    if let Some(code) = first {
        let built = build(Which::Decompiled, code);
        given.push(Given { code: lookup::same_code(language, code), number: 0, came_to: came_to(&built) });
        match built {
            Built::Impossible(why) => ended!(false, Some(why)),
            Built::Scored { matched, out_of, difference, broke } if broke.is_empty() => {
                let told = difference.as_ref().map(difference_text).unwrap_or_default();
                best = Some(Best { matched, out_of, code: code.to_string(), difference });
                if out_of > 0 && matched == out_of {
                    ended!(true, None);
                }
                messages = vec![Msg::user_text(format!(
                    "{brief}\n\nBuilt as it is, the decompiler's version above compiles, and {matched} of {out_of} instructions match.{told}"
                ))];
            }
            Built::Scored { .. } | Built::Failed(_) => {}
        }
    }
    // Set once it has thought through the limit more often than is let go: it thinks no more.
    let mut spent = false;
    while answers < attempts {
        let reasoning = once.take().or(spent.then_some(crate::model::Effort::None));
        let req = TurnRequest { system: SYSTEM, messages: &messages, tools: &[], effort, max_tokens: MAX_TOKENS, reasoning };
        let Some(r) = ask(model, &req, stop, &wait, found.as_ref())? else {
            // The best answer matches with its locals in another order: built here like any
            // other, that is the session's end. If it doesn't match here, the model is asked again.
            if let Some(code) = found.as_ref().and_then(Found::take) {
                shuffled!(code);
            }
            continue;
        };
        heard(&r.usage, &r.model);
        let text = r.message.text();
        messages.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: text.clone() }] });
        if let Some(name) = lookup_of(&text)
            && lookups < LOOKUPS
        {
            lookups += 1;
            messages.push(Msg::user_text(format!("{}\n\nNow answer with the function's source.", look_up(&name))));
            continue;
        }
        let code = code_block(&text);
        if r.stop == crate::model::StopReason::MaxTokens && code.is_none() && cut_offs < CUT_OFFS {
            cut_offs += 1;
            // A self-hosted model that thinks through the limit once does it again: one night on
            // FDNY, about eighteen of Qwen4's twenty long thinks ended so, 24 minutes each.
            spent |= model.keeps_thinking_level();
            // A self-hosted server keeps its level for its cache and reads only "none" (Qwen's
            // template switch): FDNY's Qwen4, only told in words, thought through the limit again.
            // A session's prompt is short, so the cache is worth less than the minutes.
            once = match cut_offs {
                1 if !model.keeps_thinking_level() => crate::agent::less_thinking(Some(effort)).or(Some(crate::model::Effort::None)),
                _ => Some(crate::model::Effort::None),
            };
            (wait.say)(format!("Small model mode: {}'s answer ran out of room before any source, so it was asked again, to answer straight away.", wait.name));
            messages.push(Msg::user_text(format!(
                "That answer ran out of room before it had any source. Think less this time: answer straight away with the function's source in one ```{fence} block, the declarations it needs, then its definition."
            )));
            continue;
        }
        let same = code.as_ref().map(|c| lookup::same_code(language, c)).unwrap_or_default();
        let mut better = false;
        let reply = if let Some(earlier) = given.iter().find(|g| code.is_some() && g.code == same) {
            repeats += 1;
            (wait.say)(format!("Small model mode: {} gave {} again, so it was asked for a change.", wait.name, earlier.called()));
            if repeats <= REPEATS {
                messages.push(Msg::user_text(repeat_text(earlier)));
                continue;
            }
            // Past the limit it uses up an answer, still without a build.
            answers += 1;
            repeat_text(earlier)
        } else if let Some(code) = code {
            answers += 1;
            let built = build(Which::Answer(answers), &code);
            given.push(Given { code: same, number: answers, came_to: came_to(&built) });
            match built {
                Built::Impossible(why) => ended!(false, Some(why)),
                Built::Failed(why) => {
                    format!("That didn't build:\n```\n{}\n```\nAnswer with the whole function again, corrected.", cut(&why, ERRORS_BYTES))
                }
                Built::Scored { matched, out_of, broke, .. } if !broke.is_empty() => format!(
                    "It compiled ({matched} of {out_of} instructions match), but the declarations it changed broke {}, which matched more before or no longer compiles, so it was undone. Keep what the declarations you were given have that other functions use, and answer again.",
                    broke.join(", ")
                ),
                Built::Scored { matched, out_of, difference, .. } => {
                    let told = difference.as_ref().map(difference_text).unwrap_or_default();
                    // Against the C it was given too: told that 151 was its best, FDNY's session on a
                    // function that stood at 172 was sent back to the worse one.
                    let now = share(matched, out_of);
                    let given_better = start.filter(|(m, o)| best.as_ref().is_none_or(|b| share(*m, *o) >= share(b.matched, b.out_of)));
                    let highest = best.as_ref().is_none_or(|b| now > share(b.matched, b.out_of));
                    better = highest && given_better.is_none_or(|(m, o)| now > share(m, o));
                    if highest {
                        best = Some(Best { matched, out_of, code, difference });
                    }
                    if out_of > 0 && matched == out_of {
                        ended!(true, None);
                    }
                    let best_note = given_better
                        .or(best.as_ref().map(|b| (b.matched, b.out_of)))
                        .filter(|_| !better)
                        .map(|(m, o)| format!(" (the best so far: {m} of {o})"))
                        .unwrap_or_default();
                    format!(
                        "It compiled: {matched} of {out_of} instructions match{best_note}.{told}\nChange the source where they differ and answer with the whole function again."
                    )
                }
            }
        } else {
            answers += 1;
            // Said: three such answers in a row on FDNY's sub_10004210 took 70 minutes with nothing
            // in the log but that the model started over.
            let ran_out = r.stop == crate::model::StopReason::MaxTokens;
            spent |= ran_out;
            (wait.say)(format!(
                "Small model mode: {}'s answer {answers} of {attempts} had no source in it{}.",
                wait.name,
                if ran_out { " (it ran out of room again), so it answers straight away for the rest of this session" } else { "" }
            ));
            format!(
                "There's no ```{fence} block in that answer. Answer with the function's source in one ```{fence} block: the declarations it needs, then its definition."
            )
        };
        flat = if better { 0 } else { flat + 1 };
        if answers >= attempts {
            break;
        }
        if flat < FLAT_ANSWERS {
            messages.push(Msg::user_text(reply));
            continue;
        }
        // A conversation that gets no further keeps circling what it has said: it starts over
        // with the brief and the best answer alone.
        stalls += 1;
        flat = 0;
        (wait.say)(format!(
            "Small model mode: {FLAT_ANSWERS} answers in a row no better, so {} starts over from {}.",
            wait.name,
            best.as_ref()
                .map(|b| (b.matched, b.out_of))
                .into_iter()
                .chain(start)
                .max_by(|a, b| share(a.0, a.1).total_cmp(&share(b.0, b.1)))
                .map_or_else(|| "the brief".to_string(), |(m, o)| format!("its best ({m} of {o})"))
        ));
        messages.push(Msg::user_text(reply));
        past.append(&mut messages);
        messages = vec![Msg::user_text(start_over(&StartOver { best: best.as_ref(), left: attempts - answers, time: stalls }))];
    }
    if let Some(code) = found.as_ref().and_then(Found::take) {
        shuffled!(code);
    }
    ended!(false, None)
}

/// What a build came to, as a repeat of its answer is told it.
fn came_to(built: &Built) -> String {
    match built {
        Built::Failed(why) => format!("didn't build ({})", cut(error_line(why), 200)),
        Built::Impossible(_) => "can't be built".to_string(),
        Built::Scored { broke, .. } if !broke.is_empty() => format!("was undone, as it broke {}", broke.join(", ")),
        Built::Scored { matched, out_of, .. } => format!("matched {matched} of {out_of} instructions"),
    }
}

fn share(matched: u64, out_of: u64) -> f64 {
    if out_of == 0 { 0.0 } else { matched as f64 / out_of as f64 }
}

/// One request, tried again after a wait when it fails for any reason but a stop. `None` when a
/// match was found meanwhile: the request is given up, as its answer isn't needed.
fn ask(
    model: &mut dyn ChatModel,
    req: &TurnRequest<'_>,
    stop: &Stop,
    wait: &Wait<'_>,
    found: Option<&Found>,
) -> Result<Option<crate::model::TurnResult>, ToolError> {
    let matched = || found.is_some_and(Found::ready);
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let mut waits = REQUEST_WAITS.iter();
    let mut silent = 0u32;
    loop {
        // A pause waits for the answer in hand, then stops before the next request.
        if stop.stops_before_request() {
            return Err(ToolError::cancelled());
        }
        if matched() {
            return Ok(None);
        }
        let stall = wait.stall.saturating_mul(1u32 << silent.min(4));
        let stalled = std::sync::Arc::new(AtomicBool::new(false));
        let request_stop = stop.with_request(stalled.clone());
        let heard = AtomicU64::new(0);
        let done = AtomicBool::new(false);
        let started = std::time::Instant::now();
        let r = std::thread::scope(|s| {
            s.spawn(|| {
                let mut told = 0u64;
                while !done.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    let since = started.elapsed().as_secs().saturating_sub(heard.load(Ordering::Relaxed));
                    if since >= stall.as_secs() || matched() {
                        stalled.store(true, Ordering::SeqCst);
                    }
                    let minutes = since / 60;
                    if minutes >= crate::agent::WAIT_NOTE_MINUTES && minutes > told && minutes.is_multiple_of(crate::agent::WAIT_NOTE_MINUTES) {
                        told = minutes;
                        (wait.say)(format!("Waiting for {}: nothing from it for {minutes} min (the request is still open).", wait.name));
                    }
                }
            });
            let r = model.turn(req, &mut |_| heard.store(started.elapsed().as_secs(), Ordering::Relaxed), &request_stop);
            done.store(true, Ordering::Relaxed);
            r
        });
        if matched() && !stop.is_stopped() {
            return Ok(None);
        }
        if stalled.load(Ordering::SeqCst) && !stop.is_stopped() {
            if silent >= crate::agent::MAX_SILENT_RETRIES {
                return Err(ToolError::new(
                    ErrorCode::TimedOut,
                    format!("{} said nothing for {} min, {} times; this session ends here.", wait.name, stall.as_secs() / 60, silent + 1),
                ));
            }
            silent += 1;
            (wait.say)(format!("{} said nothing for {} min, so the request is asked again.", wait.name, stall.as_secs() / 60));
            continue;
        }
        match r {
            Ok(r) => return Ok(Some(r)),
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) => {
                let Some(&wait) = waits.next() else { return Err(e) };
                log::info!("small model mode: a request failed ({}), trying again in {wait} s", e.message);
                for _ in 0..wait {
                    stop.check()?;
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }
}

/// The name in an answer that's only `LOOKUP: name`.
fn lookup_of(text: &str) -> Option<String> {
    let t = text.trim();
    if t.contains("```") {
        return None;
    }
    let rest = t.lines().find_map(|l| l.trim().strip_prefix("LOOKUP:"))?;
    let name = rest.trim();
    (!name.is_empty() && name.len() < 200).then(|| name.to_string())
}

/// The source in an answer: its code block, marked as a language the lookup has or not marked;
/// the longest when there are more.
fn code_block(text: &str) -> Option<String> {
    let mut best: Option<String> = None;
    let mut rest = text;
    while let Some(open) = rest.find("```") {
        let after = &rest[open + 3..];
        let line_end = after.find('\n')?;
        let lang = after[..line_end].trim().to_ascii_lowercase();
        let body = &after[line_end + 1..];
        let close = body.find("```").unwrap_or(body.len());
        let known = lang.is_empty() || lookup::LANGUAGES.iter().any(|l| l.fences.contains(&lang.as_str()));
        if known && best.as_ref().is_none_or(|b| b.len() < close) {
            best = Some(body[..close].to_string());
        }
        rest = body.get(close + 3..).unwrap_or_default();
    }
    best.filter(|b| !b.trim().is_empty())
}

/// The line of a failed build's reason that carries the error itself (a compiler's or linker's),
/// for the activity: the reason starts with a summary ("it failed (exit 2): unit_10001000.c") that
/// says only that it failed. The first line when none looks like an error.
fn error_line(why: &str) -> &str {
    const ERRORS: [&str; 8] = [" error C", " error LNK", "fatal error", "error:", "undefined symbol", "undefined reference", "Nothing defines:", " error A"];
    let lines = || why.lines().map(str::trim).filter(|l| !l.is_empty());
    lines().find(|l| ERRORS.iter().any(|e| l.contains(e))).or_else(|| lines().next()).unwrap_or("")
}

fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n… ({} more bytes)", &text[..end], text.len() - end)
}

/// A score's first difference (the scorer's `index`, `original` and `rebuild` instructions from
/// just before it), as the model is told it.
fn list_of(d: &Value, k: &str) -> String {
    d[k].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")).unwrap_or_default()
}

fn difference_text(d: &Value) -> String {
    let list = |k: &str| list_of(d, k);
    let index = d["index"].as_u64().map(|i| format!(" at instruction {i}")).unwrap_or_default();
    let mut text = format!(
        "\nThe first difference{index}. The original's instructions from there:\n```\n{}\n```\nYours:\n```\n{}\n```",
        list("original"),
        list("rebuild")
    );
    if let Some(line) = d["source_line"]["text"].as_str().filter(|l| !l.is_empty()) {
        text.push_str(&format!("\nThe line of the source that made your first instruction that differs: `{line}`"));
    }
    // The ones after it, where the two are back in step in between: the first alone was a
    // prologue FDNY's answers kept circling while the differences in the body went unseen.
    if let Some(later) = d["later"].as_array().filter(|l| !l.is_empty()) {
        text.push_str("\nDifferences after it, where the two agree again in between (fix what they show too, not only the first):");
        for l in later {
            let at = l["index"].as_u64().map(|i| format!(" at the original's instruction {i}")).unwrap_or_default();
            text.push_str(&format!("\n- {at}: the original\n```\n{}\n```\n  yours\n```\n{}\n```", list_of(l, "original"), list_of(l, "rebuild")));
        }
    }
    // The kind of difference left over the whole function, and what that kind comes from.
    if let Some(w) = d["wall"].as_str() {
        text.push_str(&format!("\nWhat differs, over the whole function: {w}"));
    }
    text
}

/// What a brief may have beside the split's own of the function.
#[derive(Clone, Copy, Default)]
pub(super) struct More<'a> {
    /// The decompiler's source for it.
    pub pseudo: Option<&'a str>,
    /// The person's own.
    pub persons: Option<&'a str>,
    /// The person's latest message.
    pub note: Option<&'a str>,
    /// What's been learned about the compiler ([`compiler_notes`]): given when the function is
    /// come back to, not the first time.
    pub compiler: Option<&'a str>,
}

/// The program's compiler notes (`native_match_note`), the newest that fit.
fn compiler_notes(folder: &Path) -> Option<String> {
    let all = craft_anything_engine::tools::reasm_tools::roadmap::notes_for(folder)?;
    let mut size = 0;
    let mut kept: Vec<&str> = all
        .lines()
        .rev()
        .take_while(|l| {
            size += l.len() + 1;
            size <= COMPILER_NOTES_BYTES
        })
        .collect();
    kept.reverse();
    (!kept.is_empty()).then(|| kept.join("\n"))
}

/// What a session's first message tells the model: the one function and what it needs.
pub(super) fn brief_text(b: &sm::Brief, module: &str, more: &More<'_>, attempts: u32) -> String {
    let More { pseudo, persons, note, compiler } = *more;
    let n = &b.next;
    let file = n.source.as_ref().and_then(|p| p.file_name()).map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    let mut p = format!(
        "Write {symbol}, the function at {entry:#x} in {module} ({insns} instructions{conv}), in {lang}. It goes in {file}, compiled as {lang} with {compiler}. You have {attempts} answers.\n\nIts instructions:\n```\n{asm}\n```\n",
        symbol = b.symbol,
        entry = n.entry,
        insns = n.insns,
        conv = b.convention.as_ref().map(|c| format!(", {c}")).unwrap_or_default(),
        lang = b.language,
        compiler = b.compiler,
        asm = b.asm.trim_end(),
    );
    if !b.calls.is_empty() {
        p.push_str("\nThe functions it calls, in order, by the names to call them by:\n");
        for c in &b.calls {
            let conv = c.convention.as_ref().map(|v| format!(", {v}")).unwrap_or_default();
            match &c.prototype {
                Some(proto) => p.push_str(&format!("- {} at {:#x} ({}{conv}): `{proto}`\n", c.name, c.address, c.state)),
                None => p.push_str(&format!("- {} at {:#x} ({}{conv}): declare it with the types it's called with\n", c.name, c.address, c.state)),
            }
        }
    }
    if !b.imports.is_empty() {
        p.push_str("\nThe functions of the system's and other libraries it calls, each through the pointer at the address given (`call *A_…`, or the pointer read into a register that is called). Call each by its own name, declared as its library's header has it (its parameters, its calling convention and `__declspec(dllimport)` where the compiler has that, or `#include` that header); never declare the pointer:\n");
        for i in &b.imports {
            p.push_str(&format!("- {} at {:#x}{}\n", i.name, i.address, i.library.as_ref().map(|l| format!(", from {l}")).unwrap_or_default()));
        }
    }
    if !b.headers.in_place.is_empty() || !b.headers.more.is_empty() {
        p.push_str("\nThe system's headers");
        if !b.headers.in_place.is_empty() {
            p.push_str(&format!(" already included for you: {}.", b.headers.in_place.join(", ")));
        }
        if !b.headers.more.is_empty() {
            p.push_str(&format!(" The compiler also has these, to `#include` when you use them: {}.", b.headers.more.join(", ")));
        }
        p.push_str(" Use their own types, constants and functions; never declare again or make up what they have.\n");
    }
    if !b.table_calls.is_empty() {
        p.push_str("\nIts calls through an object's table of functions (`call *0x58(%eax)`), named from those headers by the place in the table and the arguments pushed (the object is the first), each as the call C makes of it, with its parameters' types. C has no `object->Method(...)`: that is C++. Declare the data that holds the object a pointer to its interface, in place of any guess in the declarations below. Where several fit, take the interface that has every call made on the same object:\n");
        for c in &b.table_calls {
            p.push_str(&format!(
                "- {:#x} with {} arguments:\n{}\n",
                c.offset,
                c.arguments,
                c.methods.iter().map(|m| format!("  - {m}")).collect::<Vec<_>>().join("\n")
            ));
        }
    }
    if !b.data.is_empty() {
        p.push_str("\nThe data it reads or writes directly, by the names to declare them by:\n");
        for d in &b.data {
            if let Some(text) = &d.text {
                p.push_str(&format!("- {} at {:#x}: the string {text:?}. Write the string itself where it is used, as its author did.\n", d.name, d.address));
                continue;
            }
            match &d.declaration {
                Some(decl) if d.settled => p.push_str(&format!(
                    "- {} at {:#x}: `{decl}` (settled by the calls made on it: the C so far may still use an earlier guess at its type, which is wrong)\n",
                    d.name, d.address
                )),
                Some(decl) => p.push_str(&format!("- {} at {:#x}: `{decl}`\n", d.name, d.address)),
                None => p.push_str(&format!("- {} at {:#x}: declare it extern, with its type\n", d.name, d.address)),
            }
        }
    }
    if !b.constants.is_empty() {
        p.push_str("\nThe floating-point constants it reads from the program's read-only data, by address. Its compiler put them there for literals in the source, so write each as its literal (a double, or a float with f, as listed), never as a load through its address:\n");
        for k in &b.constants {
            p.push_str(&format!("- {:#x}: the {} {}\n", k.address, k.ty, k.value));
        }
    }
    if !b.declarations.trim().is_empty() {
        p.push_str(&format!(
"\nDeclarations already in place for what it uses, from earlier answers. Some were guesses by answers that didn't match, so they can be wrong for this function: repeat one changed (a parameter's type, a structure where it has a pointer) when this function's instructions show it is used otherwise. Functions that already match are built from them, and a change that breaks one is undone and you're told, so keep what they use in its place:\n```c\n{}\n```\n",
            b.declarations.trim_end()
        ));
    }
    if let Some(c) = &b.current {
        let score = n.score.map(|(m, o)| format!(" ({m} of {o} instructions match)")).unwrap_or_default();
        p.push_str(&format!("\nIts source so far{score}:\n```c\n{}\n```\n", c.trim_end()));
        if let Some(d) = &b.first_difference {
            p.push_str(&difference_text(d));
            p.push('\n');
        }
    }
    if let Some(src) = persons {
        p.push_str(&format!("\nThe program's author's own source for it: start from this and adapt it, keeping its names:\n```c\n{}\n```\n", src.trim_end()));
    }
    if let Some(c) = pseudo {
        p.push_str(&format!("\nThe decompiler's C for it, a rough guide (its types and names are guesses):\n```c\n{}\n```\n", cut(c.trim_end(), PSEUDO_BYTES)));
    }
    let fence = lookup::language(b.language).and_then(|l| l.fences.first()).copied().unwrap_or_default();
    for r in &b.references {
        let calls = if r.shared_calls.is_empty() { String::new() } else { format!(" and which calls {} too", r.shared_calls.join(", ")) };
        p.push_str(&format!(
            "\nA function of this program that already matches exactly, {} at {:#x}, whose instructions are {}% like this one's (in order){calls}. Its source:\n```{fence}\n{}\n```\n",
            r.name,
            r.entry,
            r.percent,
            r.source.trim_end()
        ));
        if !r.types.is_empty() {
            p.push_str(&format!("The types it uses:\n```{fence}\n{}\n```\n", r.types.trim_end()));
        }
        p.push_str(&format!("The instructions the compiler made of it, the original's exactly:\n```\n{}\n```\n", r.assembly.trim_end()));
    }
    if let Some(notes) = compiler {
        p.push_str(&format!("\nWhat has been learned about this compiler, from how it chooses its instructions. {} Where one of these explains a difference above, change what it names:\n{notes}\n", craft_anything_engine::tools::reasm_tools::roadmap::NOTES_CAUTION));
    }
    if let Some(note) = note {
        p.push_str(&format!("\nFrom the person this program is rebuilt for, about every function:\n{}\n", cut(note.trim(), NOTE_BYTES)));
    }
    p.push_str(&format!("\nAnswer with one ```c block: the declarations it needs that aren't above, then the definition of {}.", b.symbol));
    p
}

/// The decompiler's source `pseudo` as an answer for the function called `symbol`: under that
/// name rather than the decompiler's, when it is one function in `language` that can be put in
/// place. `None` for a language the decompiler doesn't write.
fn decompiled_answer(pseudo: &str, symbol: &str, language: Option<&Language>) -> Option<String> {
    language.filter(|l| l.decompiled.is_some() && l.taken_apart)?;
    let name = sm::parse_answer(pseudo, &[symbol]).ok()?.symbol;
    let word = regex::Regex::new(&format!(r"\b{}\b", regex::escape(&name))).ok()?;
    Some(word.replace_all(pseudo, regex::NoExpand(symbol)).into_owned())
}

/// The person's function at `at` (`supporting/x.c:12`, from the project folder): from that line to
/// the brace that closes its body, at most [`PERSONS_LINES`] lines, after the system headers its
/// file includes (`#include <ddraw.h>`), which the compiler's include path has and the function's
/// types often come from (FDNY's THandle_CreateSurfaces answers used DDSURFACEDESC2 without them).
pub(super) fn persons_function(project: &Path, at: &str) -> Option<String> {
    let body = persons_body(project, at)?;
    let path = at.rsplit_once(':')?.0;
    let text = String::from_utf8_lossy(&std::fs::read(project.join(path)).ok()?).into_owned();
    let headers: Vec<&str> =
        text.lines().map(str::trim).filter(|l| l.starts_with("#include") && l.contains('<') && !l.contains("//") && !l.contains("/*")).collect();
    Some(if headers.is_empty() { body } else { format!("{}\n\n{body}", headers.join("\n")) })
}

/// [`persons_function`]'s function alone.
fn persons_body(project: &Path, at: &str) -> Option<String> {
    let (path, line) = at.rsplit_once(':')?;
    let line: usize = line.parse().ok()?;
    let text = String::from_utf8_lossy(&std::fs::read(project.join(path)).ok()?).into_owned();
    let (mut depth, mut opened, mut out) = (0i32, false, Vec::new());
    for l in text.lines().skip(line.checked_sub(1)?).take(PERSONS_LINES) {
        out.push(l);
        for c in l.chars() {
            match c {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            break;
        }
    }
    (!out.is_empty()).then(|| out.join("\n"))
}

/// What small model mode did with one function, kept in each split's [`RECORD`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Tried {
    pub name: String,
    pub sessions: u32,
    /// The answers its last session had.
    pub answers_each: u32,
    /// Its best score: matched, out of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best: Option<(u64, u64)>,
    /// `matched`, `best kept`, `none compiled` or `can't be C`.
    pub outcome: String,
    /// The [`BRIEF`] its last session had.
    #[serde(default)]
    pub brief: u32,
}

/// What a brief knows, counted up when it learns something that changes what a function can come
/// to: one that ended without matching before gets one session more. 1: the functions of other
/// libraries by name, their headers, and the methods called through an object's table.
/// 2: those as whole calls, with their parameters. 3: each named on its line of the assembly.
/// 4: the types of the objects they are called on, and the text of its strings.
/// 5: which of the functions it calls take a variable number of arguments.
const BRIEF: u32 = 5;

pub(super) fn read_record(folder: &Path) -> BTreeMap<String, Tried> {
    std::fs::read(folder.join(RECORD)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Whether a function has had its turns: matched, impossible, or its sessions had, unless the
/// person has since given each more answers than it had.
pub(super) fn had_its_turns(t: &Tried, attempts: u32) -> bool {
    t.outcome == "matched" || t.outcome == "can't be C" || (t.sessions >= SESSIONS_PER_FUNCTION && t.answers_each >= attempts)
}

/// A split small model mode can work in: its folder, the original module and the module's name.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Split {
    pub folder: PathBuf,
    pub original: Option<PathBuf>,
    pub module: String,
}

/// The splits ready for small model mode, in rebuild order: split, their library code found, and
/// their compiler probed (or a hybrid build made).
pub(super) fn splits(ws: &Workspace) -> Vec<Split> {
    let app = ws.app_dir();
    let dir = app.join(kinds::matching::MATCH_DIR);
    let ready = |folder: &Path| super::small_model_setup::split_ready(&app, folder);
    if let Some(inv) = craft_anything_engine::tools::native_modules::read_inventory(&app)
        && inv.order.len() > 1
    {
        return inv
            .own_except(&ws.manifest.match_exclude)
            .into_iter()
            .filter(|m| ready(&dir.join(&m.name)))
            .map(|m| Split { folder: dir.join(&m.name), original: Some(Path::new(&inv.folder).join(&m.path)), module: m.name.clone() })
            .collect();
    }
    let original = match &ws.manifest.target {
        TargetRef::Local { path } if path.is_file() => Some(path.clone()),
        _ => None,
    };
    let module = original.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "the program".into());
    if ready(&dir) { vec![Split { folder: dir, original, module }] } else { Vec::new() }
}

/// The split's functions built from C now, each with the instructions it matches, from its scores.
/// Only exact matches were kept: FDNY's merged sub_448630 redeclared a global sub_43d330's C used,
/// which then didn't compile, and its 127 matched instructions went unnoticed.
/// The kind of difference left in the function at `entry`, from its score's first difference
/// (`registers`, `stack`, `calls` and so on), when it doesn't match.
fn left_over(folder: &Path, entry: u64) -> Option<String> {
    let scores: Value = serde_json::from_slice(&std::fs::read(folder.join(craft_anything_engine::tools::reasm_tools::roadmap::SCORES)).ok()?).ok()?;
    let wall = scores[format!("{entry:#x}")]["first_difference"]["wall"].as_str()?;
    wall.split(':').next().map(str::to_string)
}

fn scored_now(folder: &Path) -> BTreeMap<String, u64> {
    let scores: Value = std::fs::read(folder.join(craft_anything_engine::tools::reasm_tools::roadmap::SCORES))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    scores
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(e, s)| s["matched"].as_u64().filter(|m| *m > 0 && s["out_of"].as_u64().is_some_and(|o| o > 0)).map(|m| (e.clone(), m)))
                .collect()
        })
        .unwrap_or_default()
}

/// What a hybrid build's result says of `entry` (0x…): its score, or why it didn't build, and the
/// functions in `before` (each with what it matched) that now match less or aren't built from C.
pub(super) fn built_from(v: &Value, entry: &str, before: &BTreeMap<String, u64>) -> Built {
    let ours = |list: &str| v[list].as_array().and_then(|a| a.iter().find(|x| x["entry"].as_str() == Some(entry)).cloned());
    if let Some(c) = ours("cant_be_c") {
        let why = match c.get("labels_used_elsewhere") {
            Some(labels) => format!("other code uses labels inside it ({labels})"),
            None => "its C keeps constant pointers the program's load-time fixes wouldn't correct".to_string(),
        };
        if c.get("labels_used_elsewhere").is_some() {
            return Built::Impossible(format!("It can't be built from C: {why}."));
        }
        return Built::Failed(format!("It can't be built from C as written: {why}. Keep tables of pointers out of its C."));
    }
    if let Some(s) = ours("set_aside") {
        return Built::Failed(s["why"].as_str().unwrap_or("it didn't compile").to_string());
    }
    if v["built"] == false {
        let mut why = v["summary"].as_str().unwrap_or("The build failed").to_string();
        if let Some(w) = v["why"].as_str() {
            why.push_str(&format!(": {w}"));
        }
        if let Some(lines) = v["unplaced"].as_array().filter(|u| !u.is_empty()) {
            why.push_str(&format!("\n{}", lines.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")));
        } else if let Some(u) = v["undefined"].as_array().filter(|u| !u.is_empty()) {
            let names: Vec<&str> = u.iter().filter_map(Value::as_str).collect();
            why.push_str(&format!("\nNothing defines: {}. Call the functions and use the data by the names given.", names.join(", ")));
        }
        if let Some(a) = v["assembler_errors"].as_array() {
            why.push_str(&format!("\n{}", a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")));
        }
        return Built::Failed(why);
    }
    let functions = v["functions"].as_array().cloned().unwrap_or_default();
    let Some(f) = functions.iter().find(|f| f["entry"].as_str() == Some(entry)) else {
        return Built::Failed("It built, but the build has no score for it: its C may not define the function by the name given.".into());
    };
    let (Some(matched), Some(out_of)) = (f["matched"].as_u64(), f["out_of"].as_u64()) else {
        return Built::Failed("It built, but it couldn't be scored: the build has no function at its place.".into());
    };
    let now: BTreeMap<&str, u64> = functions.iter().filter_map(|f| Some((f["entry"].as_str()?, f["matched"].as_u64().unwrap_or(0)))).collect();
    let broke = before
        .iter()
        .filter(|(e, m)| e.as_str() != entry && now.get(e.as_str()).copied().unwrap_or(0) < **m)
        .map(|(e, _)| {
            functions.iter().find(|f| f["entry"].as_str() == Some(e)).and_then(|f| f["symbol"].as_str()).map_or_else(|| e.clone(), |s| format!("{s} ({e})"))
        })
        .collect();
    Built::Scored { matched, out_of, difference: f.get("first_difference").filter(|d| !d.is_null()).cloned(), broke }
}

impl Worker {
    /// A round of small model mode: up to [`FUNCTIONS_PER_ROUND`] functions, each in a session of
    /// its own. [`Round::NotYet`] when no split is ready (or the mode isn't on for this run); an
    /// error once every function has had its turns, saying where they stand.
    pub(super) fn small_model_round(&mut self, ws: &mut Workspace) -> Result<Round, ToolError> {
        let Some(small) = self.small_model.take() else { return Ok(Round::NotYet) };
        let mut small = small.into_inner().unwrap_or_else(PoisonError::into_inner);
        let result = self.small_model_round_with(ws, &mut small);
        self.small_model = Some(Mutex::new(small));
        result
    }

    /// Small model mode's part of each turn, in place of the builder's: a round of functions. The
    /// builder's conversation never runs in small model mode, so with no split ready (the setup
    /// makes it before the first round) the run ends and says so.
    pub(super) fn small_model_turn(&mut self, ws: &mut Workspace) -> Result<String, ToolError> {
        // What the person sent since the last round replaces the note: no conversation reads it.
        let mut notes = std::mem::take(&mut *self.notes.lock().unwrap_or_else(PoisonError::into_inner));
        let dir = notes::notes_dir(&ws.inbox_dir());
        for n in &notes {
            notes::forget(&dir, n.id);
        }
        notes.retain(|n| !n.text.trim().is_empty());
        for n in &notes {
            self.emit(RunEvent::Note { shown: n.shown.clone(), pictures: n.pictures.clone() });
        }
        self.small_model_note_from(ws, notes.into_iter().map(|n| n.text).collect());
        match self.small_model_round(ws)? {
            Round::Ran(done) => Ok(done),
            Round::NotYet => Err(ToolError::new(ErrorCode::NotFound, "Small model mode has no split ready to translate functions into.").with_remediation(
                "Make the split (native_reasm_split and native_reasm_library in app/match, with its compiler probed), or turn small model mode off for the builder to make it.",
            )),
        }
    }

    /// A session the app closed in the middle of left an answer's files in place: put them back as
    /// they were when it started, so the next session starts from files that built (FDNY's
    /// matched.h kept a failed answer's broken declarations after a restart, and nothing built).
    fn put_back_interrupted(&self, ws: &Workspace) -> bool {
        let dir = in_flight_dir(ws);
        if !dir.exists() {
            return false;
        }
        let line = match sm::Saved::kept(&dir).map(|s| s.put_back()) {
            Some(Ok(())) => "Small model mode: a session stopped in the middle left its files changed; they were put back as they were when it began.",
            Some(Err(_)) | None => "Small model mode: a session stopped in the middle, and its files couldn't be put back; they're left as it left them.",
        };
        let _ = std::fs::remove_dir_all(&dir);
        self.emit(RunEvent::Agent(AgentEvent::Status { text: line.to_string() }));
        true
    }

    /// Build and score a split again, once a run, when its scores aren't its files': after a
    /// session was stopped in the middle, or when a function built from source has no score. They
    /// are what each answer is held to, so a matched function without one could be broken unseen
    /// (a failed answer left FDNY's D3DDrv.dll with 1 of its 22), and be given to the model again.
    fn rescore(&mut self, split: &Split, interrupted: bool) {
        let library = sm::library_in_c(&split.folder);
        if !library.is_empty() {
            let which: Vec<String> = library.iter().map(|e| format!("{e:#x}")).collect();
            self.emit(RunEvent::Agent(AgentEvent::Status {
                text: format!(
                    "Small model mode: {} of {} are library code, not the program's own, so they go back to the original's assembly.",
                    which.join(", "),
                    split.module
                ),
            }));
            self.seen.insert(format!("rescored:{}", split.folder.display()));
            if let Err(e) = self.call("native_reasm_hybrid", json!({"folder": split.folder.display().to_string(), "remove": which})) {
                self.emit(RunEvent::Agent(AgentEvent::Status { text: format!("Small model mode: they couldn't be put back: {}", e.message) }));
            }
            return;
        }
        if !(interrupted || sm::unscored(&split.folder)) || !self.seen.insert(format!("rescored:{}", split.folder.display())) {
            return;
        }
        self.emit(RunEvent::Agent(AgentEvent::Status {
            text: format!("Small model mode: {}'s scores aren't its files' as they are now, so it is built and scored again first.", split.module),
        }));
        if let Err(e) = self.call("native_reasm_hybrid", json!({"folder": split.folder.display().to_string()})) {
            self.emit(RunEvent::Agent(AgentEvent::Status { text: format!("Small model mode: {} couldn't be scored again: {}", split.module, e.message) }));
        }
    }

    /// The person's messages, the latest last, kept as the note every function's session gets from
    /// now on and said in the activity. None: the note stays as it was.
    pub(super) fn small_model_note_from(&self, ws: &Workspace, said: Vec<String>) {
        let said: Vec<String> = said.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
        if said.is_empty() {
            return;
        }
        let text = said.join("\n\n");
        let path = ws.records_dir().join(SESSIONS_DIR).join(NOTE_FILE);
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let kept = craft_anything_platform::fs::write_atomic(&path, text.as_bytes()).is_ok();
        let line = if kept {
            format!("Small model mode: your message now goes to every function's session, until you send another: {}", cut(&text, 300))
        } else {
            "Small model mode: your message couldn't be kept, so the functions' sessions won't see it.".to_string()
        };
        self.emit(RunEvent::Agent(AgentEvent::Status { text: line }));
    }

    fn small_model_round_with(&mut self, ws: &mut Workspace, small: &mut SmallModel) -> Result<Round, ToolError> {
        let interrupted = self.put_back_interrupted(ws);
        let splits = splits(ws);
        if splits.is_empty() {
            return Ok(Round::NotYet);
        }
        for split in &splits {
            self.rescore(split, interrupted);
        }
        for split in &splits {
            if !self.seen.insert(format!("said:runs-on:{}", split.folder.display())) {
                continue;
            }
            for line in craft_anything_engine::tools::reasm_tools::roadmap::run_on_lines(&split.folder) {
                self.emit(RunEvent::Agent(AgentEvent::Status { text: format!("Small model mode leaves a function of {} out: {line}.", split.module) }));
            }
        }
        let mut lines = Vec::new();
        let mut opened = None;
        while lines.len() < FUNCTIONS_PER_ROUND {
            let mut picked = None;
            for split in &splits {
                let record = read_record(&split.folder);
                // Those that ended before the brief knew what it does now, where that says more of them.
                let older: Vec<u64> = record
                    .iter()
                    .filter(|(_, t)| t.brief < BRIEF && t.outcome != "matched" && t.outcome != "can't be C")
                    .filter_map(|(e, _)| u64::from_str_radix(e.trim_start_matches("0x"), 16).ok())
                    .collect();
                let again = sm::call_other_libraries(&split.folder, &older);
                let done = |e: u64| !again.contains(&e) && record.get(&format!("{e:#x}")).is_some_and(|t| had_its_turns(t, small.attempts));
                if let Some(next) = sm::next_function(&split.folder, &done)? {
                    picked = Some((split.clone(), next));
                    break;
                }
            }
            let Some((split, next)) = picked else { break };
            lines.push(self.small_model_function(ws, small, &split, &next, &mut opened)?.line);
        }
        if lines.is_empty() {
            return Err(self.small_model_over(&splits, small.attempts));
        }
        Ok(Round::Ran(format!("Small model mode, this round:\n- {}", lines.join("\n- "))))
    }

    /// Every function has had its turns: where they stand, as the run's end.
    fn small_model_over(&self, splits: &[Split], attempts: u32) -> ToolError {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for split in splits {
            for t in read_record(&split.folder).into_values() {
                *counts
                    .entry(match t.outcome.as_str() {
                        "matched" => "matched",
                        "best kept" => "kept at their best answer without matching",
                        "can't be C" => "can't be built from C",
                        _ => "left in assembly, no answer having compiled",
                    })
                    .or_default() += 1;
            }
        }
        let said: Vec<String> = counts.iter().map(|(what, n)| format!("{n} {what}")).collect();
        ToolError::new(
            ErrorCode::OverLimit,
            format!(
                "Small model mode has given every function it can its sessions ({SESSIONS_PER_FUNCTION} of {attempts} answers each): {}.",
                if said.is_empty() { "none of the program's own functions was left to do".to_string() } else { said.join(", ") }
            ),
        )
        .with_remediation("Give each function more answers (project_match_set small_model_attempts), or turn small model mode off for the builder to carry on in one conversation.")
    }

    /// One function's session, start to end: its files put back to its best answer (or as they
    /// were, when none compiled), and what came of it recorded. Returns a line for the round.
    pub(super) fn small_model_function(
        &mut self,
        ws: &mut Workspace,
        small: &mut SmallModel,
        split: &Split,
        next: &sm::Next,
        opened: &mut Option<PathBuf>,
    ) -> Result<Done, ToolError> {
        let folder = split.folder.clone();
        let entry = format!("{:#x}", next.entry);
        let label = if next.name == next.split_name { format!("{} ({entry})", next.name) } else { format!("{} ({}, {entry})", next.name, next.split_name) };
        // A pause asked from outside lands between functions.
        if self.quiet.load(Ordering::SeqCst) {
            self.stop.cancel();
        }
        self.step(ws, Step::Build, Status::Building, &format!("Small model mode: {label} in {}, in a session of its own…", split.module))?;
        let mut record = read_record(&folder);
        let mut tried = record.get(&entry).cloned().unwrap_or_default();
        tried.name.clone_from(&next.name);
        if tried.brief < BRIEF && had_its_turns(&tried, small.attempts) {
            tried.sessions = tried.sessions.min(SESSIONS_PER_FUNCTION - 1);
        }
        tried.brief = BRIEF;
        tried.sessions += 1;
        tried.answers_each = small.attempts;
        let finish = |record: &mut BTreeMap<String, Tried>, tried: Tried| -> Result<(), ToolError> {
            record.insert(entry.clone(), tried);
            let bytes = serde_json::to_vec_pretty(&*record).map_err(|e| ToolError::internal(e.to_string()))?;
            craft_anything_platform::fs::write_atomic(&folder.join(RECORD), &bytes)
        };
        let Some(source) = next.source.clone() else {
            tried.outcome = "none compiled".into();
            tried.sessions = SESSIONS_PER_FUNCTION.max(tried.sessions);
            let done = Done { outcome: tried.outcome.clone(), ..Done::default() };
            finish(&mut record, tried)?;
            return Ok(Done { line: format!("{label}: no file in the split has its INCLUDE_ASM line or its C, so it was left out"), ..done });
        };
        let brief = sm::brief(&folder, next)?;
        let pseudo = self.small_model_pseudo(split, next, opened);
        let persons = next.persons_source.as_deref().and_then(|at| persons_function(&ws.root, at));
        let note = small_model_note(ws);
        let learned = compiler_notes(&folder);
        let more = More { pseudo: pseudo.as_deref(), persons: persons.as_deref(), note: note.as_deref(), compiler: learned.as_deref() };
        // The first try is the function's alone; one come back to has what the compiler does too.
        let first = More { compiler: more.compiler.filter(|_| tried.sessions > 1), ..more };
        let text = brief_text(&brief, &split.module, &first, small.attempts);
        let at_start = sm::Saved::take(&folder, &source);
        // Kept on disk until the session ends, so closing the app in the middle can be undone.
        let in_flight = in_flight_dir(ws);
        if let Err(e) = at_start.keep(&in_flight) {
            log::warn!("small model mode couldn't keep the session's files: {}", e.message);
        }
        // The decompiler's source, built before the model is asked, in the function's first session:
        // it would come to the same in the next.
        let language = lookup::language(brief.language);
        let decompiled = pseudo
            .as_deref()
            .filter(|_| tried.sessions == 1 && !next.in_c)
            .and_then(|p| decompiled_answer(&sm::in_split_names(&folder, p, language.filter(|l| l.decompiled.is_some())?), &brief.symbol, language));
        let mut shuffler = Shuffler::new(&self.engine, ws, &folder, next.entry);
        let found = shuffler.found.clone();
        let mut best: Option<((u64, u64), sm::Saved, String)> = None;
        let mut last_best = false;
        // An answer was built and scored, so the build's scores follow the files put back.
        let mut scored = false;
        let names = [brief.symbol.clone(), next.name.clone(), next.split_name.clone()];
        let mut placed = false;
        let mut this = next.clone();
        let stop = Stop::for_tool(self.stop.clone());
        // A pause asked from outside lets the answer in hand finish, then stops before the next
        // request: a local model's server keeps working on a request nobody waits for.
        let pause = || {
            if self.quiet.load(Ordering::SeqCst) {
                stop.stop_between_requests();
            }
        };
        let effort = small.slot.effort.unwrap_or_default();
        let (backend, local) = (small.slot.name.clone(), small.slot.local);
        let prices = small.prices.clone();
        let attempts = small.attempts;
        let mut usage_seen: Vec<(Usage, String)> = Vec::new();
        let ended = {
            let mut build = |which: Which, code: &str| -> Built {
                pause();
                // Each answer from the files as the session found them: a failed answer's
                // declarations stayed in matched.h under the next one, which was then told of
                // errors that weren't its own (FDNY's THandle_Destroy: a `free` an earlier answer
                // declared wrongly failed two that didn't declare it).
                if placed {
                    let _ = at_start.put_back();
                    this = next.clone();
                }
                placed = true;
                let which = match which {
                    Which::Decompiled => "the decompiler's version".to_string(),
                    Which::Answer(n) => format!("answer {n} of {attempts}"),
                    Which::Shuffled => "its best answer with its locals in another order".to_string(),
                };
                let (built, own) = self.small_model_build(&folder, &mut this, &source, code, &names);
                let code = own.as_deref().unwrap_or(code);
                let said = match &built {
                    // The first line of why, so the activity says what went wrong, not only that it did.
                    Built::Failed(why) => format!("didn't build: {}", cut(error_line(why), 200)),
                    Built::Impossible(_) => "can't be built from C".to_string(),
                    Built::Scored { broke, .. } if !broke.is_empty() => format!("broke {}, so it was undone", broke.join(", ")),
                    Built::Scored { matched, out_of, .. } => format!("{matched} of {out_of} instructions match"),
                };
                self.emit(RunEvent::Agent(AgentEvent::Status { text: format!("Small model mode: {label}, {which}: {said}.") }));
                last_best = false;
                scored |= matches!(built, Built::Scored { .. });
                if let Built::Scored { matched, out_of, broke, .. } = &built
                    && broke.is_empty()
                    && best.as_ref().is_none_or(|((m, o), _, _)| share(*matched, *out_of) > share(*m, *o))
                {
                    best = Some(((*matched, *out_of), sm::Saved::take(&folder, &source), code.to_string()));
                    last_best = true;
                    if matched < out_of {
                        shuffler.try_orders(ws, &source, code, &names);
                    }
                }
                built
            };
            let look_up = |name: &str| sm::look_up(&folder, name);
            let mut heard = |u: &Usage, model: &str| {
                pause();
                usage_seen.push((*u, model.to_string()));
            };
            let (feed, tx, wake) = (self.feed.clone(), self.tx.clone(), self.wake.clone());
            let say = move |text: String| emit_event(&feed, &tx, &wake, RunEvent::Agent(AgentEvent::Status { text }));
            let stall = small.slot.stall.unwrap_or(crate::agent::STALL_LIMIT);
            let wait = Wait { name: &backend, stall, say: &say };
            // Starting over: the brief again with the best answer in place of what the function had,
            // unless that was better, and another look-alike than the ones shown, if there is one.
            let mut start_over = |s: &StartOver<'_>| {
                let mut b = brief.clone();
                if let Some(best) = s.best
                    && next.score.filter(|_| next.in_c).is_none_or(|(m, o)| share(best.matched, best.out_of) > share(m, o))
                {
                    b.current = Some(best.code.clone());
                    b.next.score = Some((best.matched, best.out_of));
                    b.first_difference = best.difference.clone();
                }
                if let Some(other) = brief.spare_references.get(s.time as usize - 1) {
                    b.references = vec![other.clone()];
                }
                brief_text(&b, &split.module, &more, s.left)
            };
            let hands = Hands {
                build: &mut build,
                look_up: &look_up,
                heard: &mut heard,
                language,
                first: decompiled.as_deref(),
                found: Some(found),
                start: next.score.filter(|_| next.in_c),
                start_over: &mut start_over,
                wait,
            };
            session(small.slot.model.as_mut(), effort, &text, attempts, &stop, hands)
        };
        // Its copy goes, and its last build ends, before the session's files are put in order.
        drop(shuffler);
        for (u, model) in &usage_seen {
            let cost = crate::price::cost(model, u, &prices, local);
            self.record_usage(Some(&AgentEvent::TurnDone {
                backend: backend.clone(),
                input_tokens: u.input_tokens + u.cache_read_tokens + u.cache_write_tokens,
                output_tokens: u.output_tokens,
                tokens_unknown: false,
                cost_usd: cost,
                cost_is_estimate: false,
            }));
        }
        // From here the files are each put back or kept on purpose.
        let _ = std::fs::remove_dir_all(&in_flight);
        let ended = match ended {
            Ok(e) => e,
            Err(e) => {
                if self.quiet.load(Ordering::SeqCst) {
                    self.stop.cancel();
                }
                // Stopped or the model failed: the files are left at the best answer when it beats
                // the C the session found, else as they were (closing the app in FDNY's
                // DestroySystemToVideoSurfaces session left an answer's 10 of 31 over its 18 of 30).
                let _ = match &best {
                    Some(((m, o), _, _)) if next.score.filter(|_| next.in_c).is_some_and(|(m0, o0)| share(m0, o0) >= share(*m, *o)) => at_start.put_back(),
                    Some((_, saved, _)) if !last_best => saved.put_back(),
                    Some(_) => Ok(()),
                    None => at_start.put_back(),
                };
                return Err(e);
            }
        };
        self.keep_session_transcript(ws, split, next, &ended.messages);
        let rebuild = || {
            let _ = self.call("native_reasm_hybrid", json!({"folder": folder.display().to_string()}));
        };
        // The names and declarations the kept answer brings, for the functions after it.
        let learn = |code: &str| {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let learned = sm::parse_answer(code, &names).map_err(|e| e.to_string()).and_then(|a| sm::scrape(&folder, &this, &a));
            match learned {
                Ok(l) if !l.is_empty() => self
                    .emit(RunEvent::Agent(AgentEvent::Status { text: format!("Small model mode: names kept for the functions after it: {}.", l.join(", ")) })),
                Ok(_) => {}
                Err(why) => log::warn!("small model mode couldn't keep an answer's names: {why}"),
            }
        };
        let mut line = if let Some(why) = &ended.impossible {
            at_start.put_back()?;
            if scored {
                rebuild();
            }
            tried.outcome = "can't be C".into();
            format!("{label}: {why} It stays in assembly")
        } else if ended.matched {
            if let Some((_, _, code)) = &best {
                learn(code);
            }
            tried.outcome = "matched".into();
            tried.best = ended.best;
            if ended.answers == 0 { format!("{label} matches as the decompiler wrote it") } else { format!("{label} matches ({} answers)", ended.answers) }
        } else if let Some(((m, o), _, _)) = &best
            && let Some((m0, o0)) = next.score.filter(|_| next.in_c)
            && share(m0, o0) >= share(*m, *o)
        {
            // The C the session found scored better than any answer: it stays (FDNY's
            // DestroySystemToVideoSurfaces had 18 of 30 from an earlier round, and an answer's 8 of
            // 41 would have replaced it).
            let (m, o) = (*m, *o);
            at_start.put_back()?;
            rebuild();
            tried.outcome = "best kept".into();
            tried.best = Some((m0, o0));
            format!("{label}: its answers came to at most {m} of {o} instructions, no better than the {m0} of {o0} its C already had, so that C was kept")
        } else if let Some(((m, o), saved, code)) = best {
            if !last_best {
                saved.put_back()?;
                // The build and its scores as the kept answer has them.
                rebuild();
            }
            learn(&code);
            tried.outcome = "best kept".into();
            tried.best = Some((m, o));
            format!("{label}: best {m} of {o} instructions match after {} answers (kept; not matched)", ended.answers)
        } else {
            at_start.put_back()?;
            if scored {
                rebuild();
            }
            tried.outcome = "none compiled".into();
            format!("{label}: none of {} answers built, so it was put back as it was", ended.answers)
        };
        // Kept without matching, and only registers or stack slots differ: the locals' order is
        // tried by the harness, not the model (see native_match_shuffle).
        if tried.outcome == "best kept"
            && let Some(kind) = left_over(&folder, next.entry)
            && (kind == "registers" || kind == "stack")
        {
            self.emit(RunEvent::Agent(AgentEvent::Status {
                text: format!("Small model mode: {label} differs only in its {kind}; trying its locals in other orders…"),
            }));
            match self.call(craft_anything_engine::tools::reasm_tools::shuffle::SHUFFLE_TOOL, json!({"folder": folder.display().to_string(), "entry": entry})) {
                Ok(out) => {
                    let r = out.to_json()["result"].clone();
                    if r["kept"] == true
                        && let (Some(m), Some(o)) = (r["matched"].as_u64(), r["out_of"].as_u64())
                    {
                        tried.best = Some((m, o));
                        if m >= o {
                            tried.outcome = "matched".into();
                        }
                    }
                    line.push_str(&format!("; {}", r["summary"].as_str().unwrap_or("its locals were tried in other orders").trim_end_matches('.')));
                }
                Err(e) => line.push_str(&format!("; trying its locals in other orders failed: {}", e.message)),
            }
        }
        self.emit(RunEvent::Agent(AgentEvent::Status { text: format!("Small model mode: {line}.") }));
        let tokens = |of: &dyn Fn(&Usage) -> u64| usage_seen.iter().map(|(u, _)| of(u)).sum();
        let done = Done {
            line,
            outcome: tried.outcome.clone(),
            best: tried.best,
            answers: ended.answers,
            repeats: ended.repeats,
            stalls: ended.stalls,
            input_tokens: tokens(&|u| u.input_tokens + u.cache_read_tokens + u.cache_write_tokens),
            output_tokens: tokens(&|u| u.output_tokens),
        };
        finish(&mut record, tried)?;
        Ok(done)
    }

    /// Build one answer, and when its declarations don't hold up beside the others' (it breaks
    /// another function, or doesn't build), build it again with its own copies of those it changed.
    /// When that holds up it is kept so, and its code as kept comes back too. FDNY's sub_10004210
    /// gave the surface it draws on its right type, and an older function written with a guess at
    /// that type no longer compiled.
    fn small_model_build(&self, folder: &Path, next: &mut sm::Next, source: &Path, code: &str, names: &[String; 3]) -> (Built, Option<String>) {
        let before = sm::Saved::take(folder, source);
        let as_given = next.clone();
        let (built, changed) = self.build_as_written(folder, next, source, code, names);
        let conflicts = match &built {
            Built::Failed(_) => true,
            Built::Scored { broke, .. } => !broke.is_empty(),
            Built::Impossible(_) => false,
        };
        if !conflicts || changed.is_empty() || before.put_back().is_err() {
            return (built, None);
        }
        let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
        let Some(own) = sm::parse_answer(code, &wanted).ok().and_then(|a| sm::own_copies(folder, &as_given, &a, &changed, code)) else {
            return (built, None);
        };
        let mut again = as_given;
        let (with_own, _) = self.build_as_written(folder, &mut again, source, &own, names);
        if matches!(&with_own, Built::Scored { broke, .. } if broke.is_empty()) {
            *next = again;
            return (with_own, Some(own));
        }
        let _ = before.put_back();
        // Neither held up. With the others out of the way, what failed is the answer's own.
        match (built, with_own) {
            (Built::Failed(_), Built::Failed(why)) => (Built::Failed(sm::without_own_copies(&why, next.entry)), None),
            (built, _) => (built, None),
        }
    }

    /// Put one answer in place and build it: its definition spliced in, its declarations in
    /// matched.h, hybrid.json told, and names a failed link left undefined given their addresses
    /// once. An answer that breaks a function that matched is undone.
    /// Returns the shared declarations it changed too.
    fn build_as_written(&self, folder: &Path, next: &mut sm::Next, source: &Path, code: &str, names: &[String; 3]) -> (Built, Vec<String>) {
        let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut answer = match sm::parse_answer(code, &wanted) {
            Ok(a) => a,
            Err(why) => return (Built::Failed(why), Vec::new()),
        };
        sm::leave_to_headers(folder, &mut answer);
        sm::declare_missing(folder, &mut answer);
        sm::declare_variable(folder, next, &mut answer);
        let before = sm::Saved::take(folder, source);
        let scored_before = scored_now(folder);
        let spliced = match sm::splice(folder, next, &answer) {
            Ok(s) => s,
            Err(why) => return (Built::Failed(why), Vec::new()),
        };
        if !next.earlier.contains(&answer.symbol) {
            next.earlier.push(answer.symbol.clone());
        }
        let next = &*next;
        let entry = format!("{:#x}", next.entry);
        let build = |symbols: &BTreeMap<String, u64>| -> Result<Value, ToolError> {
            let mut params = json!({"folder": folder.display().to_string()});
            if !sm::register(folder, next, source, &answer.symbol, symbols)? {
                params["functions"] = json!([{"entry": entry, "source": source.display().to_string(), "symbol": answer.symbol}]);
                params["symbols"] = symbols.iter().map(|(n, a)| (n.clone(), json!(format!("{a:#x}")))).collect::<serde_json::Map<_, _>>().into();
            }
            Ok(self.call("native_reasm_hybrid", params)?.to_json()["result"].clone())
        };
        // A build that couldn't run leaves the answer in place, as a compile error does: the next
        // answer replaces it, and the session's end keeps the best or puts the files back.
        // The program's names it uses that the name table knows link from the first build; the
        // names its object uses as compiled (C++'s mangled ones) after a link that missed them.
        let mut symbols = answer.addresses.clone();
        let used: Vec<String> = code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).map(str::to_string).collect();
        for (n, a) in sm::addresses_for(folder, next.entry, &used) {
            if used.contains(&n) {
                symbols.entry(n).or_insert(a);
            }
        }
        let mut v = match build(&symbols) {
            Ok(v) => v,
            Err(e) => return (Built::Failed(format!("{}{}", e.message, e.remediation.map(|r| format!(" {r}")).unwrap_or_default())), spliced.changed),
        };
        if v["built"] == false {
            let undefined: Vec<String> =
                v["undefined"].as_array().map(|u| u.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            let named = sm::addresses_for(folder, next.entry, &undefined);
            if !named.is_empty()
                && let Ok(again) = build(&named)
            {
                v = again;
            }
            let left: Vec<String> = v["undefined"].as_array().map(|u| u.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
            if v["built"] == false && !left.is_empty() {
                v["unplaced"] = json!(sm::unplaced(folder, &left));
            }
        }
        let mut built = built_from(&v, &entry, &scored_before);
        if let Built::Failed(why) = &mut built
            && let Some(other) = failed_in_other(why, &spliced.source, &answer.symbol)
        {
            let changed = if spliced.changed.is_empty() { String::new() } else { format!(" ({})", spliced.changed.join(", ")) };
            // Ahead of the errors, which the message to the model cuts at its end.
            *why = format!(
                "The error is in {other}, not in this function: the declarations this answer changed{changed} no longer have what {other} uses. Keep every member and parameter they had, adding to them rather than taking any away or renaming them.\n\n{why}"
            );
        }
        if let Built::Scored { broke, .. } = &built
            && !broke.is_empty()
        {
            let _ = before.put_back();
        }
        (built, spliced.changed)
    }

    /// The decompiler's C for the function, as a guide: from `decompiled/` in the split's folder,
    /// or decompiled now and kept there. `None` when the decompiler gives none.
    fn small_model_pseudo(&self, split: &Split, next: &sm::Next, opened: &mut Option<PathBuf>) -> Option<String> {
        let path = split.folder.join("decompiled").join(format!("{:x}_{}.c", next.entry, next.split_name));
        if let Ok(text) = std::fs::read_to_string(&path) {
            return Some(text);
        }
        let original = split.original.as_ref()?;
        if opened.as_ref() != Some(original) {
            self.call("core_target_open", json!({"path": original.display().to_string()})).ok()?;
            *opened = Some(original.clone());
        }
        let out = self
            .call(craft_anything_engine::tools::native_function::PSEUDOCODE_TOOL, json!({"function": format!("{:#x}", next.entry), "limit": 5000}))
            .ok()?
            .to_json();
        let code = out["result"]["pseudo_code"].as_str().filter(|c| !c.trim().is_empty())?.to_string();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = craft_anything_platform::fs::write_atomic(&path, code.as_bytes());
        Some(code)
    }

    /// Keep a session's conversation in the project's records, for the person to read.
    fn keep_session_transcript(&self, ws: &Workspace, split: &Split, next: &sm::Next, messages: &[Msg]) {
        let path = ws.records_dir().join(SESSIONS_DIR).join(format!("{}_{:x}.json", split.module.replace(['/', '\\', ' '], "_"), next.entry));
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(messages) {
            let _ = craft_anything_platform::fs::write_atomic(&path, &bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{StopReason, TurnResult};
    use std::sync::Arc;

    /// A compile error in another function's C is put down to the answer's declarations, by name.
    #[test]
    fn a_compile_error_in_another_function_names_it() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("unit_1.c");
        std::fs::write(&src, "#include \"x.h\"\nint Mine(void)\n{\n\treturn 1;\n}\n\nint Theirs(T *t)\n{\n\treturn t->Log;\n}\n").unwrap();
        let why = |line: u32| format!("D:\\p\\SRC\\Unit_1.c({line}) : error C2039: 'Log' : is not a member of 'T'");
        assert_eq!(failed_in_other(&why(9), &src, "Mine").as_deref(), Some("Theirs"));
        assert_eq!(failed_in_other(&why(4), &src, "Mine"), None, "its own error is its own");
        assert_eq!(failed_in_other("ld.lld: error: undefined symbol: _x", &src, "Mine"), None);
        // In a header beside it that it includes, holding another function's C (FDNY's SArray.h).
        std::fs::write(d.path().join("SArray.h"), "int Other(T *t)\n{\n\treturn t->Log;\n}\n").unwrap();
        let header = "D:\\p\\src\\SArray.h(3) : error C2227: left of '->Log' must point to class/struct/union";
        assert_eq!(failed_in_other(header, &src, "Mine").as_deref(), Some("Other"));
    }

    /// A model that answers from a script and keeps every request's messages.
    struct Scripted {
        answers: Vec<String>,
        seen: Arc<Mutex<Vec<Vec<Msg>>>>,
        efforts: Arc<Mutex<Vec<Option<crate::model::Effort>>>>,
        keeps_level: bool,
    }

    impl ChatModel for Scripted {
        fn turn(&mut self, req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.seen.lock().unwrap_or_else(PoisonError::into_inner).push(req.messages.to_vec());
            self.efforts.lock().unwrap_or_else(PoisonError::into_inner).push(req.reasoning);
            assert!(req.tools.is_empty(), "a session offers no tools");
            let text = if self.answers.is_empty() { "nothing".to_string() } else { self.answers.remove(0) };
            // An empty answer is one cut off at the token limit while still thinking.
            let stop = if text.is_empty() { StopReason::MaxTokens } else { StopReason::EndTurn };
            Ok(TurnResult {
                message: Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text }] },
                stop,
                usage: Usage::default(),
                model: "scripted".into(),
                follow_up: None,
            })
        }
        fn model(&self) -> String {
            "scripted".into()
        }
        fn keeps_thinking_level(&self) -> bool {
            self.keeps_level
        }
    }

    fn c(body: &str) -> String {
        format!("Here it is.\n```c\n{body}\n```\n")
    }

    /// Says nothing (until stopped) for its first `silent` requests, then answers.
    struct Silent {
        silent: u32,
    }

    impl ChatModel for Silent {
        fn turn(&mut self, _req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), stop: &Stop) -> Result<TurnResult, ToolError> {
            if self.silent > 0 {
                self.silent -= 1;
                while !stop.is_stopped() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                return Err(ToolError::cancelled());
            }
            Ok(TurnResult {
                message: Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: c("int f(void) { return 0; }") }] },
                stop: StopReason::EndTurn,
                usage: Usage::default(),
                model: "silent".into(),
                follow_up: None,
            })
        }
        fn model(&self) -> String {
            "silent".into()
        }
    }

    /// A request the model says nothing to is given up after the stall limit and asked again, and
    /// the activity hears of it; one that stays silent past the retries ends the session.
    #[test]
    fn a_silent_request_is_asked_again_then_gives_up() {
        let said = Mutex::new(Vec::<String>::new());
        let say = |t: String| said.lock().unwrap_or_else(PoisonError::into_inner).push(t);
        let wait = || Wait { name: "Qwen4", stall: Duration::from_secs(1), say: &say };
        let mut build = |_: Which, _: &str| Built::Scored { matched: 1, out_of: 1, difference: None, broke: Vec::new() };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: None,
            first: None,
            found: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: wait(),
        };
        let ended = session(&mut Silent { silent: 1 }, crate::model::Effort::default(), "Write f.", 2, &Stop::default(), hands).unwrap();
        assert!(ended.matched, "answered once asked again");
        assert!(said.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|t| t.contains("asked again")));
        let mut build = |_: Which, _: &str| Built::Failed("x".into());
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: None,
            first: None,
            found: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: wait(),
        };
        let err = session(&mut Silent { silent: 10 }, crate::model::Effort::default(), "Write f.", 2, &Stop::default(), hands).unwrap_err();
        assert_eq!(err.code, ErrorCode::TimedOut, "{}", err.message);
    }

    fn run(answers: Vec<String>, attempts: u32, build: &mut dyn FnMut(Which, &str) -> Built) -> (Ended, Vec<Vec<Msg>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut model = Scripted { answers, seen: seen.clone(), efforts: Arc::default(), keeps_level: false };
        let hands = Hands {
            build,
            look_up: &|n| format!("{n} is int {n}(void);"),
            heard: &mut |_, _| {},
            language: lookup::language("C"),
            first: None,
            found: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), "Write f.", attempts, &Stop::default(), hands).unwrap();
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        (ended, seen)
    }

    /// A session sends each answer's C to be built and tells the model only the errors or the
    /// score and first difference; it ends at a match, before its answers run out.
    #[test]
    fn a_session_builds_each_answer_and_ends_at_a_match() {
        let mut built = Vec::new();
        let mut build = |_: Which, code: &str| {
            built.push(code.to_string());
            match built.len() {
                1 => Built::Failed("error C2065: 'x': undeclared identifier".into()),
                2 => Built::Scored {
                    matched: 7,
                    out_of: 10,
                    difference: Some(json!({"index": 7, "original": ["ret"], "rebuild": ["leave"]})),
                    broke: Vec::new(),
                },
                _ => Built::Scored { matched: 10, out_of: 10, difference: None, broke: Vec::new() },
            }
        };
        let (ended, seen) =
            run(vec![c("int f(void) { return x; }"), c("int f(void) { return 1; }"), c("int f(void) { return 2; }"), c("never")], 8, &mut build);
        assert!(ended.matched && ended.answers == 3 && ended.best == Some((10, 10)), "{ended:?}");
        assert_eq!(built.len(), 3);
        assert!(built[0].contains("return x;") && !built[0].contains("```"), "only the C is built: {built:?}");
        let told: Vec<String> = seen.last().unwrap().iter().filter(|m| m.role == Speaker::User).map(Msg::text).collect();
        assert!(told[1].contains("C2065") && told[2].contains("7 of 10") && told[2].contains("leave"), "{told:?}");
    }

    /// An answer cut off at the token limit before any C is asked for again without using up one
    /// of the session's answers, a couple of times.
    #[test]
    fn an_answer_cut_off_before_its_c_doesnt_use_up_an_answer() {
        let mut build = |_: Which, _: &str| Built::Scored { matched: 10, out_of: 10, difference: None, broke: Vec::new() };
        let (ended, seen) = run(vec![String::new(), String::new(), c("int f(void) { return 1; }")], 1, &mut build);
        assert!(ended.matched && ended.answers == 1, "{ended:?}");
        assert!(seen[1].last().unwrap().text().contains("ran out of room"));
        let mut never = |_: Which, _: &str| Built::Scored { matched: 10, out_of: 10, difference: None, broke: Vec::new() };
        let (ended, _) = run(vec![String::new(); 5], 2, &mut never);
        assert!(!ended.matched && ended.answers == 2, "cut-offs past the limit count: {ended:?}");
    }

    /// The answer asked for again after a cut-off is asked at a lower level, after a second with
    /// no thinking, and the next one at the usual level again.
    #[test]
    fn an_answer_asked_again_after_a_cut_off_thinks_less() {
        use crate::model::Effort;
        let efforts = Arc::new(Mutex::new(Vec::new()));
        let mut model = Scripted {
            answers: vec![String::new(), String::new(), c("int f(void) { return 2; }"), c("int f(void) { return 1; }")],
            seen: Arc::default(),
            efforts: efforts.clone(),
            keeps_level: false,
        };
        let mut scores = vec![(9, 10), (10, 10)].into_iter();
        let mut build = |_: Which, _: &str| {
            let (matched, out_of) = scores.next().unwrap_or((10, 10));
            Built::Scored { matched, out_of, difference: None, broke: Vec::new() }
        };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: None,
            first: None,
            found: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        session(&mut model, Effort::High, "Write f.", 3, &Stop::default(), hands).unwrap();
        let asked = efforts.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let lower = |e: Option<Effort>| e.is_some_and(|e| e < Effort::High);
        assert_eq!(asked.len(), 4);
        assert!(asked[0].is_none() && lower(asked[1]) && asked[2] == Some(Effort::None) && asked[3].is_none(), "{asked:?}");
        // A self-hosted server reads only "none": its first re-ask already has no thinking.
        let efforts = Arc::new(Mutex::new(Vec::new()));
        let mut model =
            Scripted { answers: vec![String::new(), c("int f(void) { return 1; }")], seen: Arc::default(), efforts: efforts.clone(), keeps_level: true };
        let mut build = |_: Which, _: &str| Built::Scored { matched: 10, out_of: 10, difference: None, broke: Vec::new() };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: None,
            first: None,
            found: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        session(&mut model, Effort::Low, "Write f.", 3, &Stop::default(), hands).unwrap();
        assert_eq!(efforts.lock().unwrap_or_else(PoisonError::into_inner)[..2], [None, Some(Effort::None)]);
    }

    /// A self-hosted model that thinks through the limit thinks no more for the rest of the session,
    /// and each answer it uses up without a source is said.
    #[test]
    fn a_model_that_keeps_running_out_of_room_stops_thinking() {
        use crate::model::Effort;
        let efforts = Arc::new(Mutex::new(Vec::new()));
        let mut model = Scripted { answers: vec![String::new(); 6], seen: Arc::default(), efforts: efforts.clone(), keeps_level: true };
        let said = Mutex::new(Vec::new());
        let hands = Hands {
            build: &mut |_: Which, _: &str| Built::Failed("never built".into()),
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: None,
            first: None,
            found: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|s| said.lock().unwrap_or_else(PoisonError::into_inner).push(s) },
        };
        session(&mut model, Effort::Low, "Write f.", 4, &Stop::default(), hands).unwrap();
        let asked = efforts.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert!(asked.len() == 6 && asked[0].is_none() && asked[1..].iter().all(|e| *e == Some(Effort::None)), "{asked:?}");
        let said = said.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(said.iter().filter(|s| s.contains("had no source in it")).count(), 4, "each that counted: {said:?}");
    }

    /// An answer is held to the C the function came with too: one below it isn't called the best,
    /// though it is still the session's own.
    #[test]
    fn an_answer_below_the_c_it_was_given_is_no_better() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answers = (1..4).map(|n| c(&format!("int f(void) {{ return {n}; }}"))).collect();
        let mut model = Scripted { answers, seen: seen.clone(), efforts: Arc::default(), keeps_level: false };
        let mut scores = vec![5, 8, 6].into_iter();
        let mut build = |_: Which, _: &str| Built::Scored { matched: scores.next().unwrap(), out_of: 9, difference: None, broke: Vec::new() };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: lookup::language("C"),
            first: None,
            found: None,
            start: Some((7, 9)),
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), "Write f.", 3, &Stop::default(), hands).unwrap();
        assert_eq!(ended.best, Some((8, 9)));
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let told: Vec<String> = seen.iter().skip(1).map(|m| m.last().unwrap().text()).collect();
        assert!(told[0].contains("5 of 9 instructions match (the best so far: 7 of 9)") && !told[1].contains("best so far"), "{told:?}");
    }

    /// Without a match, a session stops at its answers' limit with its best score; an answer
    /// without C, one that broke another function and a lookup are each answered, and a lookup
    /// isn't an answer.
    #[test]
    fn a_session_stops_at_its_limit_keeping_its_best() {
        let mut n = 0;
        let mut build = |_: Which, _: &str| {
            n += 1;
            match n {
                1 => Built::Scored { matched: 9, out_of: 10, difference: None, broke: vec!["Other (0x10)".into()] },
                2 => Built::Scored { matched: 6, out_of: 10, difference: None, broke: Vec::new() },
                _ => Built::Scored { matched: 4, out_of: 10, difference: None, broke: Vec::new() },
            }
        };
        let answers = vec![
            "LOOKUP: sub_10".to_string(),
            "I think it's a loop.".into(),
            c("int f(void) { return 0; }"),
            c("int f(void) { return 1; }"),
            c("int f(void) { return 2; }"),
        ];
        let (ended, seen) = run(answers, 4, &mut build);
        assert_eq!((ended.answers, ended.best, ended.matched), (4, Some((6, 10)), false), "a broken answer isn't the best: {ended:?}");
        let told: Vec<String> = seen.last().unwrap().iter().filter(|m| m.role == Speaker::User).map(Msg::text).collect();
        assert!(told[1].contains("int sub_10(void)") && told[2].contains("no ```c block") && told[3].contains("Other (0x10)"), "{told:?}");
    }

    /// An answer given again, whatever its comments and layout, isn't built again or counted: the
    /// model is told which it was and what that came to. Given over and over, it still comes to
    /// the session's end.
    #[test]
    fn an_answer_given_again_is_refused_and_counts_only_past_the_limit() {
        let mut built = 0;
        let mut build = |_: Which, _: &str| {
            built += 1;
            Built::Scored { matched: 6, out_of: 10, difference: None, broke: Vec::new() }
        };
        let (ended, seen) =
            run(vec![c("int f(void) { return 1; }"), c("/* f */\nint f(void)\n{\n\treturn 1;\n}"), c("int f(void) { return 2; }")], 2, &mut build);
        assert_eq!((ended.answers, ended.repeats, built), (2, 1, 2));
        let told = seen[2].last().unwrap().text();
        assert!(told.contains("answer 1 again") && told.contains("6 of 10"), "{told}");
        let mut built = 0;
        let mut build = |_: Which, _: &str| {
            built += 1;
            Built::Failed("error C2065: 'x'".into())
        };
        let (ended, seen) = run(vec![c("int f(void) { return x; }"); 50], 4, &mut build);
        assert_eq!((ended.answers, built), (4, 1));
        assert!(seen[1].last().unwrap().text().contains("C2065"));
    }

    /// The decompiler's source is built before the model is asked: a match ends the session with
    /// no request, a score is kept as the best and told, and a failure is said nothing of. It
    /// isn't one of the answers.
    #[test]
    fn the_decompilers_source_is_built_before_the_model_is_asked() {
        let run0 = |score: Option<(u64, u64)>| {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mut model = Scripted { answers: vec![c("int f(void) { return 2; }")], seen: seen.clone(), efforts: Arc::default(), keeps_level: false };
            let mut built = 0;
            let mut build = |_: Which, _: &str| {
                built += 1;
                match score.filter(|_| built == 1) {
                    Some((matched, out_of)) => Built::Scored { matched, out_of, difference: Some(json!({"wall": "order: x"})), broke: Vec::new() },
                    None => Built::Failed("undefined4".into()),
                }
            };
            let hands = Hands {
                build: &mut build,
                look_up: &|n| n.to_string(),
                heard: &mut |_, _| {},
                language: lookup::language("C"),
                first: Some("int f(void) { return 1; }"),
                found: None,
                start: None,
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            let ended = session(&mut model, crate::model::Effort::default(), "Write f.", 1, &Stop::default(), hands).unwrap();
            let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
            (ended, seen)
        };
        let (ended, seen) = run0(Some((9, 9)));
        assert!(ended.matched && ended.answers == 0 && seen.is_empty(), "{ended:?}");
        let (ended, seen) = run0(Some((5, 9)));
        assert_eq!((ended.answers, ended.best), (1, Some((5, 9))));
        let told = seen[0][0].text();
        assert!(told.contains("5 of 9") && told.contains("order: x"), "{told}");
        let (ended, seen) = run0(None);
        assert_eq!((ended.answers, ended.best, seen[0][0].text().as_str()), (1, None, "Write f."));
        // Under the function's own name, and only where the decompiler writes the language.
        let pseudo = "int FUN_10(int a)\n{\n  return FUN_10(a) + FUN_100(a);\n}\n";
        let own = decompiled_answer(pseudo, "sub_10", lookup::language("C")).unwrap();
        assert!(own.contains("int sub_10(int a)") && own.contains("return sub_10(a) + FUN_100(a)"), "{own}");
        assert_eq!(decompiled_answer(pseudo, "sub_10", lookup::language("Pascal")), None);
        assert_eq!(decompiled_answer(pseudo, "sub_10", None), None);
    }

    /// Answers that get no better start the conversation over with the best one; a better answer
    /// starts the count again, and the whole session is kept.
    #[test]
    fn answers_that_get_no_better_start_the_conversation_over() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answers = (0..8).map(|i| c(&format!("int f(void) {{ return {i}; }}"))).collect();
        let mut model = Scripted { answers, seen: seen.clone(), efforts: Arc::default(), keeps_level: false };
        let mut scores = [3u64, 2, 2, 5, 1, 1, 1, 1].into_iter();
        let mut build = |_: Which, _: &str| Built::Scored { matched: scores.next().unwrap_or(0), out_of: 9, difference: None, broke: Vec::new() };
        let mut started = Vec::new();
        let mut start_over = |s: &StartOver<'_>| {
            started.push((s.best.map(|b| (b.matched, b.code.trim().to_string())), s.left, s.time));
            "Write f, from the best.".to_string()
        };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: lookup::language("C"),
            first: None,
            found: None,
            start: None,
            start_over: &mut start_over,
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), "Write f.", 8, &Stop::default(), hands).unwrap();
        assert_eq!(started, [(Some((5, "int f(void) { return 3; }".to_string())), 1, 1)], "only after three in a row");
        assert_eq!((ended.stalls, ended.best), (1, Some((5, 9))));
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert_eq!(seen[7].len(), 1, "a conversation of its own");
        assert!(ended.messages.len() > 14, "every conversation is kept: {}", ended.messages.len());
    }

    /// A match the shuffler finds while the model is writing ends its request and the session:
    /// built like an answer, but not one. If it doesn't match when built here, the model is asked
    /// again.
    #[test]
    fn a_match_found_while_the_model_writes_ends_the_session() {
        let run = |matches: bool| {
            let found = Found::default();
            let put = found.clone();
            let mut built = Vec::new();
            let mut build = |which: Which, code: &str| {
                built.push((which, code.trim().to_string()));
                match which {
                    Which::Shuffled if matches => Built::Scored { matched: 9, out_of: 9, difference: None, broke: Vec::new() },
                    _ => Built::Scored { matched: 7, out_of: 9, difference: None, broke: Vec::new() },
                }
            };
            // It says nothing until its request is given up, once; then it answers.
            let mut model = Silent { silent: 1 };
            let hands = Hands {
                build: &mut build,
                look_up: &|n| n.to_string(),
                heard: &mut |_, _| {},
                language: lookup::language("C"),
                first: None,
                found: Some(found),
                start: None,
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            let ended = std::thread::scope(|s| {
                s.spawn(move || {
                    std::thread::sleep(Duration::from_millis(300));
                    put.put("int f(void) { int b; int a; }".into());
                });
                session(&mut model, crate::model::Effort::default(), "Write f.", 1, &Stop::default(), hands).unwrap()
            });
            (ended, built)
        };
        let (ended, built) = run(true);
        assert!(ended.matched && ended.answers == 0 && ended.best == Some((9, 9)), "{ended:?}");
        assert_eq!(built, [(Which::Shuffled, "int f(void) { int b; int a; }".to_string())]);
        let (ended, built) = run(false);
        assert_eq!((ended.matched, ended.answers, built.len()), (false, 1, 2));
    }

    /// A build that can't be C ends the session at once.
    #[test]
    fn a_function_that_cant_be_c_ends_its_session() {
        let mut build = |_: Which, _: &str| Built::Impossible("other code jumps into it".into());
        let (ended, _) = run(vec![c("int f(void) { return 0; }"), c("again")], 5, &mut build);
        assert_eq!((ended.answers, ended.impossible.as_deref()), (1, Some("other code jumps into it")));
    }

    /// A hybrid build's result is read for the one function: its score and first difference, why
    /// it was set aside, a failed link's undefined names, and a matched function it broke.
    #[test]
    fn a_builds_result_is_read_for_the_one_function() {
        // 0x10 matched less, and 0x40, not an exact match, is gone: both are broken.
        let before: BTreeMap<String, u64> = [("0x10".to_string(), 4), ("0x20".to_string(), 4), ("0x40".to_string(), 3)].into();
        let v = json!({"built": true, "functions": [
            {"entry": "0x30", "matched": 5, "out_of": 9, "first_difference": {"index": 5}},
            {"entry": "0x10", "symbol": "Other", "matched": 3, "out_of": 4},
            {"entry": "0x20", "matched": 4, "out_of": 4}
        ]});
        assert_eq!(
            built_from(&v, "0x30", &before),
            Built::Scored { matched: 5, out_of: 9, difference: Some(json!({"index": 5})), broke: vec!["Other (0x10)".into(), "0x40".into()] }
        );
        let aside = json!({"built": true, "functions": [], "set_aside": [{"entry": "0x30", "why": "C2143: syntax error"}]});
        assert_eq!(built_from(&aside, "0x30", &BTreeMap::new()), Built::Failed("C2143: syntax error".into()));
        let link = json!({"built": false, "summary": "The hybrid build failed", "why": "undefined symbol", "undefined": ["_Foo"]});
        assert!(matches!(built_from(&link, "0x30", &BTreeMap::new()), Built::Failed(w) if w.contains("_Foo")));
        let jumped = json!({"built": false, "cant_be_c": [{"entry": "0x30", "labels_used_elsewhere": ["L_34"]}]});
        assert!(matches!(built_from(&jumped, "0x30", &BTreeMap::new()), Built::Impossible(_)));
    }

    /// The activity names a failed answer by the line with the compiler's or linker's error, not
    /// the build's summary line before it; with no such line, by the first.
    #[test]
    fn a_failed_answer_is_named_by_its_error_line() {
        let aside = json!({"built": true, "functions": [], "set_aside": [{"entry": "0x30", "why": "it failed (exit Some(2)): unit_10001000.c.\nunit_10001000.c\nunit_10001000.c(12) : error C2065: 'x' : undeclared identifier"}]});
        let Built::Failed(why) = built_from(&aside, "0x30", &BTreeMap::new()) else { panic!("failed") };
        assert!(error_line(&why).contains("error C2065"), "{why}");
        let link = json!({"built": false, "summary": "The hybrid build failed", "why": "the link failed", "undefined": ["_Foo"]});
        let Built::Failed(why) = built_from(&link, "0x30", &BTreeMap::new()) else { panic!("failed") };
        assert!(error_line(&why).contains("_Foo"), "{why}");
        assert_eq!(error_line("\n  it didn't compile\nmore"), "it didn't compile");
    }

    /// The C is read from the answer's code block; a lookup is a line of its own outside one.
    #[test]
    fn an_answers_c_and_lookups_are_read() {
        assert_eq!(code_block("x\n```cpp\nint f();\n```\ny").as_deref(), Some("int f();\n"));
        assert_eq!(code_block("```c\nint a;\n```\nand\n```c\nint f(void) { return 0; }\n```").as_deref(), Some("int f(void) { return 0; }\n"));
        assert_eq!(code_block("no code"), None);
        assert_eq!(lookup_of("LOOKUP: TCamera").as_deref(), Some("TCamera"));
        assert_eq!(lookup_of("```c\n// LOOKUP: x\n```"), None);
    }

    /// A function has had its turns once matched, impossible, or given its sessions, unless the
    /// person has since given each more answers.
    #[test]
    fn a_function_has_its_turns_until_it_matches_or_its_sessions_are_had() {
        let t = |outcome: &str, sessions: u32, each: u32| Tried { outcome: outcome.into(), sessions, answers_each: each, ..Tried::default() };
        assert!(had_its_turns(&t("matched", 1, 8), 8));
        assert!(had_its_turns(&t("can't be C", 1, 8), 8));
        assert!(!had_its_turns(&t("best kept", 1, 8), 8));
        assert!(had_its_turns(&t("best kept", SESSIONS_PER_FUNCTION, 8), 8));
        assert!(!had_its_turns(&t("best kept", SESSIONS_PER_FUNCTION, 8), 12), "more answers each now");
    }
}

#[cfg(test)]
mod round_tests {
    use super::*;
    use crate::model::{StopReason, TurnResult};
    use std::sync::Arc;

    /// What the model saw at each request: the messages it was sent, the split's file and
    /// hybrid.json as they were on disk then.
    type Seen = Arc<Mutex<Vec<(Vec<Msg>, String, String)>>>;

    /// A model that answers each request with C for the function, and notes what it was sent and
    /// what the split's files held as it was asked.
    struct Peeking {
        folder: PathBuf,
        seen: Seen,
    }

    impl ChatModel for Peeking {
        fn turn(&mut self, req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            let read = |f: &str| std::fs::read_to_string(self.folder.join(f)).unwrap_or_default();
            self.seen.lock().unwrap_or_else(PoisonError::into_inner).push((req.messages.to_vec(), read("src/SArray.h"), read("hybrid.json")));
            // Each answer of a session another one, as an answer given again isn't built.
            let n = req.messages.len();
            let text = format!("```c\nstruct TCamera {{ int mode; }};\nint Camera_Update(struct TCamera *c) {{ return c->mode + {n}; }}\n```");
            Ok(TurnResult {
                message: Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text }] },
                stop: StopReason::EndTurn,
                usage: Usage::default(),
                model: "peeking".into(),
                follow_up: None,
            })
        }
        fn model(&self) -> String {
            "peeking".into()
        }
    }

    const SPLIT: &str = "/* SArray.h */\n#include \"../include/context.h\"\n\n/* sub_43d300 */\nINCLUDE_ASM(\"asm/0_text/0043d300_sub_43d300.s\");\n\n/* sub_43d330 */\nINCLUDE_ASM(\"asm/0_text/0043d330_sub_43d330.s\");\n";

    /// A split of two small functions with its library code found and a hybrid build recorded.
    fn split(ws: &Workspace) -> PathBuf {
        let folder = ws.app_dir().join(kinds::matching::MATCH_DIR);
        std::fs::create_dir_all(folder.join("src")).unwrap();
        std::fs::create_dir_all(folder.join("asm/0_text")).unwrap();
        let f = |entry: u64, insns: u32| json!({"name": format!("sub_{entry:x}"), "entry": entry, "file_offset": 0, "end": entry + 16, "file": format!("asm/0_text/{entry:08x}_sub_{entry:x}.s"), "insns": insns, "as_bytes": 0, "data_bytes": 0});
        let manifest = json!({"version": 1, "program": "game.exe", "original_sha256": "", "processor": "x86", "file_len": 0,
            "assembler": {"kind": "clang", "program": "clang", "runs_in": "host", "args": []}, "linker": "ld.lld", "objcopy": "objcopy",
            "units": [], "moved_units": ["build-moved/all.o"], "functions": [f(0x43d300, 5), f(0x43d330, 9)], "as_bytes": []});
        std::fs::write(folder.join("reasm.json"), manifest.to_string()).unwrap();
        std::fs::write(
            folder.join(craft_anything_engine::tools::reasm_tools::LIBRARY),
            r#"{"version":1,"compiler":"cl","archives":[],"functions":[],"at_ms":0}"#,
        )
        .unwrap();
        let record = json!({"version": 1, "compiler": {"family": "msvc", "program": "cl.exe", "runs_in": "host", "version": "13.00"}, "flags": ["/O2"], "flags_from": "toolchain.json", "symbols": {}, "functions": []});
        std::fs::write(folder.join("hybrid.json"), serde_json::to_vec_pretty(&record).unwrap()).unwrap();
        std::fs::write(folder.join("asm/0_text/0043d300_sub_43d300.s"), "/* 43d300 */\tret\n").unwrap();
        std::fs::write(folder.join("asm/0_text/0043d330_sub_43d330.s"), "/* 43d330 */\tmovl 4(%esp),%eax\n/* 43d334 */\tmovl (%eax),%eax\n/* 43d336 */\tret\n")
            .unwrap();
        std::fs::write(folder.join("src/SArray.h"), SPLIT).unwrap();
        folder
    }

    fn small(folder: &Path, seen: &Seen, attempts: u32) -> SmallModel {
        let slot = ModelSlot {
            name: "Qwen".into(),
            model: Box::new(Peeking { folder: folder.to_path_buf(), seen: seen.clone() }),
            local: true,
            effort: None,
            max_turns: 1,
            context_tokens: 0,
            compact: None,
            stall: None,
            tools: Default::default(),
        };
        SmallModel { slot, prices: BTreeMap::new(), attempts }
    }

    /// Off (no model for it) or with no split ready, no round runs; and in small model mode a turn
    /// with no split ready ends the run, saying so, instead of falling back to the builder's
    /// conversation.
    #[test]
    fn with_no_split_ready_small_model_mode_ends_the_run_rather_than_the_builder_taking_the_turn() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "Match it", TargetRef::None).unwrap();
        let mut w = super::super::tests::check_worker(&ws, true);
        assert_eq!(w.small_model_round(&mut ws).unwrap(), Round::NotYet, "off");
        let seen = Seen::default();
        w.small_model = Some(Mutex::new(small(d.path(), &seen, 2)));
        assert_eq!(w.small_model_round(&mut ws).unwrap(), Round::NotYet, "no split yet");
        let e = w.small_model_turn(&mut ws).unwrap_err();
        assert!(e.message.contains("no split ready"), "{e:?}");
        assert!(seen.lock().unwrap_or_else(PoisonError::into_inner).is_empty(), "the model wasn't asked");
    }

    /// Each function gets a fresh session told only about it; each answer is spliced into the
    /// split's file and recorded in hybrid.json before its build; when no answer builds, the files
    /// are put back as they were and the outcome is recorded and said, never called a match.
    #[test]
    fn each_function_gets_its_own_session_and_the_harness_does_the_file_work() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "Match it", TargetRef::None).unwrap();
        let folder = split(&ws);
        let hybrid_before = std::fs::read(folder.join("hybrid.json")).unwrap();
        let seen = Seen::default();
        let mut w = super::super::tests::check_worker(&ws, true);
        w.small_model = Some(Mutex::new(small(&folder, &seen, 2)));
        let Round::Ran(said) = w.small_model_round(&mut ws).unwrap() else { panic!("a round ran") };
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        // Two functions, each given its sessions of two answers, each session started fresh.
        let firsts: Vec<&Vec<Msg>> = seen.iter().map(|(m, _, _)| m).filter(|m| m.len() == 1).collect();
        assert_eq!((seen.len(), firsts.len()), (2 * 2 * SESSIONS_PER_FUNCTION as usize, 2 * SESSIONS_PER_FUNCTION as usize), "{said}");
        let brief = firsts[0][0].text();
        assert!(brief.contains("movl 4(%esp),%eax") && brief.contains("msvc 13.00 /O2"), "{brief}");
        assert!(!brief.contains("ROADMAP") && !brief.contains("FACTS") && !brief.contains("sub_43d300"), "only its own function: {brief}");
        // The second answer's request: the first answer is in the split's file in place of the
        // function's line, the other function still in assembly, and hybrid.json has it.
        let (_, file, hybrid) = &seen[1];
        assert!(file.contains("int Camera_Update") && !file.contains("0043d330_sub_43d330.s") && file.contains("0043d300_sub_43d300.s"), "{file}");
        assert!(file.contains("matched.h") && !file.contains("struct TCamera {"), "{file}");
        assert!(hybrid.contains("Camera_Update") && hybrid.contains("SArray.h"), "{hybrid}");
        // Nothing built (no build is being run), so everything is as it was, and said so.
        assert_eq!(std::fs::read_to_string(folder.join("src/SArray.h")).unwrap(), SPLIT);
        assert_eq!(std::fs::read(folder.join("hybrid.json")).unwrap(), hybrid_before);
        assert!(said.contains("none of 2 answers built") && !said.contains("matches"), "{said}");
        let record = read_record(&folder);
        assert_eq!(record.get("0x43d330").map(|t| (t.outcome.as_str(), t.sessions)), Some(("none compiled", SESSIONS_PER_FUNCTION)), "{record:?}");
        assert!(ws.records_dir().join(SESSIONS_DIR).read_dir().unwrap().count() == 2, "each function's session is kept");
        // With every function given its sessions, the next round ends the run, saying where they stand.
        let over = w.small_model_round(&mut ws).unwrap_err();
        assert!(over.message.contains("2 left in assembly"), "{}", over.message);
    }

    /// Answers `Varying` gives in turn, the first declaring a struct the others don't, and what
    /// matched.h held when each was asked for.
    struct Varying {
        folder: PathBuf,
        headers: Arc<Mutex<Vec<String>>>,
    }

    impl ChatModel for Varying {
        fn turn(&mut self, req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            let header = std::fs::read_to_string(self.folder.join(sm::HEADER)).unwrap_or_default();
            self.headers.lock().unwrap_or_else(PoisonError::into_inner).push(header);
            let extra = if req.messages.len() == 1 {
                "struct Leftover { int x; };
"
            } else {
                ""
            };
            let text = format!(
                "```c
{extra}int Camera_Update(int c) {{ return c + {}; }}
```",
                req.messages.len()
            );
            Ok(TurnResult {
                message: Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text }] },
                stop: StopReason::EndTurn,
                usage: Usage::default(),
                model: "varying".into(),
                follow_up: None,
            })
        }
        fn model(&self) -> String {
            "varying".into()
        }
    }

    /// An answer is put in place over the files as the session found them, not over the answer
    /// before it: what an earlier answer declared is gone when the next is built.
    #[test]
    fn each_answer_starts_from_the_files_the_session_found() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "Match it", TargetRef::None).unwrap();
        let folder = split(&ws);
        let headers = Arc::new(Mutex::new(Vec::new()));
        let mut w = super::super::tests::check_worker(&ws, true);
        let mut sm = small(&folder, &Seen::default(), 3);
        sm.slot.model = Box::new(Varying { folder: folder.clone(), headers: headers.clone() });
        w.small_model = Some(Mutex::new(sm));
        let _ = w.small_model_round(&mut ws).unwrap();
        let headers = headers.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert!(headers[1].contains("struct Leftover"), "the first answer was put in place: {headers:?}");
        assert!(!headers[2].contains("struct Leftover"), "and gone under the third: {headers:?}");
    }

    /// What's been learned about the compiler is in the brief of a function come back to, not in
    /// its first.
    #[test]
    fn a_function_come_back_to_is_told_what_the_compiler_does() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "Match it", TargetRef::None).unwrap();
        let folder = split(&ws);
        craft_anything_engine::tools::reasm_tools::roadmap::add_note(&folder, "It expands a call costing under 74.").unwrap();
        let seen = Seen::default();
        let mut w = super::super::tests::check_worker(&ws, true);
        w.small_model = Some(Mutex::new(small(&folder, &seen, 1)));
        let _ = w.small_model_round(&mut ws).unwrap();
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let told: Vec<bool> = seen.iter().filter(|(m, _, _)| m.len() == 1).map(|(m, _, _)| m[0].text().contains("costing under 74")).collect();
        assert_eq!(told, [false, true, false, true], "each function's first session, then its second");
    }

    /// The author's function comes after the system headers its file includes, and only those.
    #[test]
    fn the_persons_function_comes_with_the_system_headers_its_file_includes() {
        let d = tempfile::tempdir().unwrap();
        let src = "#include <Windows.h>\n#include <DDraw.h>\n#include \"THandle.h\"\n// #include <old.h>\n\nint other(void) { return 0; }\n\nint f(DDSURFACEDESC2 *d)\n{\n\treturn 1;\n}\n";
        std::fs::write(d.path().join("t.c"), src).unwrap();
        let got = persons_function(d.path(), "t.c:8").unwrap();
        assert!(got.starts_with("#include <Windows.h>\n#include <DDraw.h>\n\nint f("), "{got}");
        assert!(!got.contains("THandle.h") && !got.contains("old.h") && !got.contains("other") && got.trim_end().ends_with('}'), "{got}");
    }

    /// Files a session left changed when the app closed in its middle are put back at the next
    /// round, from the copies kept when it began.
    #[test]
    fn a_session_the_app_closed_in_the_middle_of_is_put_back() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "Match it", TargetRef::None).unwrap();
        let folder = split(&ws);
        let source = folder.join("src/SArray.h");
        sm::Saved::take(&folder, &source).keep(&in_flight_dir(&ws)).unwrap();
        std::fs::write(&source, "broken by an answer").unwrap();
        std::fs::create_dir_all(folder.join("include")).unwrap();
        std::fs::write(folder.join(sm::HEADER), "struct broken {").unwrap();
        let seen = Seen::default();
        let mut w = super::super::tests::check_worker(&ws, true);
        w.small_model = Some(Mutex::new(small(&folder, &seen, 1)));
        let _ = w.small_model_round(&mut ws).unwrap();
        let first = seen.lock().unwrap_or_else(PoisonError::into_inner).first().cloned().expect("a session ran");
        assert_eq!(first.1, SPLIT, "the session began from the file as it was");
        assert!(!folder.join(sm::HEADER).exists() || !std::fs::read_to_string(folder.join(sm::HEADER)).unwrap().contains("struct broken"));
        assert!(!in_flight_dir(&ws).exists(), "nothing left in flight after the round");
    }

    /// The person's latest message goes in every function's brief, replacing the one before it;
    /// nothing said leaves the note as it was.
    #[test]
    fn the_persons_latest_message_goes_to_every_functions_session() {
        let d = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(d.path(), "Game", "Match it", TargetRef::None).unwrap();
        let folder = split(&ws);
        let seen = Seen::default();
        let mut w = super::super::tests::check_worker(&ws, true);
        w.small_model = Some(Mutex::new(small(&folder, &seen, 1)));
        w.small_model_note_from(&ws, vec!["Use int for counts.".into()]);
        w.small_model_note_from(&ws, vec!["Name every struct field.".into()]);
        w.small_model_note_from(&ws, vec!["  ".into()]);
        assert_eq!(small_model_note(&ws).as_deref(), Some("Name every struct field."));
        let Round::Ran(_) = w.small_model_round(&mut ws).unwrap() else { panic!("a round ran") };
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let briefs: Vec<String> = seen.iter().filter(|(m, _, _)| m.len() == 1).map(|(m, _, _)| m[0].text()).collect();
        assert!(briefs.len() >= 2 && briefs.iter().all(|b| b.contains("Name every struct field.") && !b.contains("Use int for counts.")), "{briefs:?}");
    }
}

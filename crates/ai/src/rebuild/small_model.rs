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
use craft_anything_engine::tools::reasm_tools::roadmap::SCORING;
use craft_anything_engine::tools::reasm_tools::small_model as sm;
use craft_anything_engine::tools::reasm_tools::{FIRST_SOURCE, first_source};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Functions a round gives sessions to before the run's checks score the build.
pub(super) const FUNCTIONS_PER_ROUND: usize = 4;
/// Sessions a function gets (with the same number of answers each) before it's left as it is.
pub(super) const SESSIONS_PER_FUNCTION: u32 = 2;
/// `LOOKUP:` answers a session takes between two of its answers with source.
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
pub(super) fn failed_in_other(why: &str, source: &Path, own: &str) -> Option<String> {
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
/// The longest answer asked for, thinking included, as an OpenAI-compatible server's default; a
/// backend's own limit (`reply_tokens` in Settings → AI) is below it where it counts. Qwen4 has
/// thought a whole answer away and written nothing, so a cut-off answer is asked again ([`CUT_OFFS`]).
pub(super) const MAX_TOKENS: u32 = crate::openai::DEFAULT_REPLY_CAP;
/// A self-hosted model's: Qwen4's long thinks end at the limit with nothing written, and at the
/// speed it answers here this much is 24 minutes already.
pub(super) const LOCAL_TOKENS: u32 = 12_000;
/// And one told not to think: of 435 of FDNY's answers all but a few were a sixth of this, and one
/// that ran on for 16 minutes had no function in it.
const STRAIGHT_TOKENS: u32 = 6_000;
/// The most of its own thinking a session's requests send back: about 95,000 tokens.
const THINKING_KEPT: usize = 300 * 1024;
/// The most of a cut-off answer's thinking it is given back: about a third of the longest.
const THOUGHT_BYTES: usize = 40 * 1024;
/// Answers cut off at a backend's limit before any C that don't count as one of the session's.
const CUT_OFFS: u32 = 2;
/// Versions the permuter compiles at once, beside the model's server.
const PERMUTER_WORKERS: usize = 3;
/// Answers the same as an earlier one that don't count as one of the session's; more do, so a
/// model that keeps giving one answer still comes to the session's end.
const REPEATS: u32 = 3;
/// Answers in a row no better than the best before the session's conversation starts over.
const FLAT_ANSWERS: u32 = 3;
/// Looks inside the compiler a session has, and the most of what one says that goes back.
const LOOKS: u32 = 12;
/// The answers [`LOOKS`] are for: a session given more has more in proportion.
const LOOKS_FOR: u32 = 8;
const LOOK_BYTES: usize = 16 * 1024;
/// Of those, the most before an answer: FDNY's second sessions spent all twelve before their first,
/// with none left to look at what came of it.
const LOOKS_AT_ONCE: u32 = 3;
/// Looks further into what one showed, before an answer: they are quick, and count for none.
const FOLLOWS_AT_ONCE: u32 = 4;
/// Looks whose sources didn't compile that count for none.
const FAILED_LOOKS: u32 = 4;
/// Messages of refused looks before an answer that cost it nothing: FDNY's second sessions each lost half
/// their answers to asking again after their last look.
const REFUSED: u32 = 2;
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
pub(super) const SYSTEM: &str = "You rewrite one function of a program in C (or C++) so that the program's own compiler, with its own flags, turns it into exactly the program's instructions. You see one function at a time and nothing else.\n\nAnswer with one ```c code block holding the declarations the function needs that aren't given to you (types, prototypes of the functions it calls, extern declarations of the data it uses), then the function's definition. Nothing else is needed: Craft Anything puts it in place, compiles it and tells you the compiler's errors, or how many instructions match and where the first difference is. Each answer is the whole function again. A small helper of your own that the compiler is to put in place (marked static __inline) goes before it. The compiler's own headers and the SDKs installed with it (the Windows and DirectX headers, for one) are on its include path: for a type or constant of the system or a library (HANDLE, GUID, DDSURFACEDESC2), #include its header, as the author's file does, instead of declaring it yourself.\n\nWrite it as its author did: values named for what they hold, memory reached through structures and their fields, real types, no inline assembly, and comments only on what the code does. Call the functions and use the data by the names given: Craft Anything links them. To give one a better name, declare it under that name with its address in a comment after it (`void Camera_Reset(struct TCamera *c); /* 0x43d300 */`): later functions get that name and declaration. A class's functions, its constructors and destructor too, are given theirs the same way in the class (`~TCamera(); /* 0x43d300 */`), and so are operator new and delete, declared outside one. To see a declaration or another function first, answer with the single line LOOKUP: <name>.";

/// The builder's model, for small model mode's sessions.
pub(super) struct SmallModel {
    pub slot: ModelSlot,
    /// The thinking level the person chose for it; `None`, the backend's own.
    pub level: Option<crate::model::Effort>,
    pub prices: BTreeMap<String, crate::config::Price>,
    /// Answers each function's session gets.
    pub attempts: u32,
    /// Swarm mode's workers, beside the lead (`slot`): empty when it's off.
    pub workers: Vec<ModelSlot>,
    /// Lanes (0 is the lead) whose model has no credit left or won't take its key: out until the
    /// run is started again.
    pub out: BTreeSet<usize>,
    /// The thinking level chosen for the workers.
    pub workers_level: Option<crate::model::Effort>,
    /// The permuter's passes per function in swarm mode's cycle.
    pub permuter_passes: u32,
    /// The second session's model for each lane (lead first), when one is chosen; else each lane's own.
    pub second: Vec<ModelSlot>,
    /// The second session's thinking level, when one is chosen; else each lane's.
    pub second_level: Option<crate::model::Effort>,
}

/// Small model mode's models as the project has chosen them: its own backend and level or the
/// builder's, and swarm mode's workers. Each slot is a model of its own, so the workers answer
/// at the same time as the lead.
pub(super) fn start(
    cfg: &crate::AiConfig,
    builder: &crate::config::BackendEntry,
    mode: &craft_anything_engine::workspace::SmallModelMode,
    build: &dyn Fn(&crate::config::BackendEntry) -> Result<ModelSlot, ToolError>,
) -> Result<SmallModel, ToolError> {
    let named = |name: &Option<String>, fallback: &crate::config::BackendEntry| -> Result<crate::config::BackendEntry, ToolError> {
        match name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            None => Ok(fallback.clone()),
            Some(n) => cfg.get(n).cloned().ok_or_else(|| {
                ToolError::new(ErrorCode::NotFound, format!("Small model mode's backend {n:?} isn't in Settings → AI."))
                    .with_remediation("Pick one of the backends Settings → AI lists for small model mode, or the builder's.")
            }),
        }
    };
    let lead = named(&mode.model, builder)?;
    let level = mode.effort.as_deref().and_then(crate::model::Effort::parse);
    let mut workers = Vec::new();
    let mut workers_level = level;
    let (mut permuter_passes, mut second, mut second_level) = (0, Vec::new(), None);
    if let Some(swarm) = &mode.swarm {
        let entry = named(&swarm.model, &lead)?;
        for _ in 0..swarm.workers {
            workers.push(build(&entry)?);
        }
        for name in &swarm.also {
            workers.push(build(&named(&Some(name.clone()), &lead)?)?);
        }
        if let Some(e) = swarm.effort.as_deref().and_then(crate::model::Effort::parse) {
            workers_level = Some(e);
        }
        permuter_passes = swarm.passes();
        second_level = swarm.second_effort.as_deref().and_then(crate::model::Effort::parse);
        if swarm.second_model.as_deref().is_some_and(|m| !m.trim().is_empty()) {
            let entry = named(&swarm.second_model, &lead)?;
            for _ in 0..=workers.len() {
                second.push(build(&entry)?);
            }
        }
    }
    Ok(SmallModel {
        slot: build(&lead)?,
        level,
        prices: cfg.prices.clone(),
        attempts: mode.attempts,
        workers,
        out: BTreeSet::new(),
        workers_level,
        permuter_passes,
        second,
        second_level,
    })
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
    /// Calls it made to look inside the compiler.
    pub looks: u32,
    /// The best score of an answer that broke nothing.
    pub best: Option<(u64, u64)>,
    pub matched: bool,
    pub impossible: Option<String>,
    /// An answer ran out of room before any source.
    pub ran_out: bool,
    pub messages: Vec<Msg>,
}

/// What a session does outside the conversation: `build` puts an answer's C in place and builds
/// it, `look_up` answers `LOOKUP:`, and `heard` is told of each reply (its usage and model).
pub(super) struct Hands<'a> {
    pub build: &'a mut dyn FnMut(Which, &str) -> Built,
    pub look_up: &'a dyn Fn(&str) -> String,
    pub heard: &'a mut dyn FnMut(&Usage, &Heard<'_>),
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
    /// Tools the model may call between its answers, when it has any.
    pub look: Option<Look<'a>>,
    /// The first message of a conversation that starts over ([`FLAT_ANSWERS`]).
    pub start_over: &'a mut dyn FnMut(&StartOver<'_>) -> String,
    /// How a request is waited on: the model's name, how long it may say nothing before it's
    /// asked again, and where the waiting notes go.
    pub wait: Wait<'a>,
}

/// One reply as it came, for the record that is kept of it ([`keep_reply`]).
pub(super) struct Heard<'a> {
    /// The model that answered.
    pub model: &'a str,
    /// What it was told since its last reply (the brief, at the start of a conversation).
    pub asked: &'a [Msg],
    pub reply: &'a Msg,
    /// What it thought before the reply, which the conversation itself leaves out.
    pub thinking: &'a str,
    pub stop: &'a crate::model::StopReason,
    /// Which of the session's conversations this is, from 0 (it starts over: [`FLAT_ANSWERS`]).
    pub conversation: u32,
    /// What it was sent with: the instructions, the tools and the limits.
    pub request: &'a TurnRequest<'a>,
}

/// Tools for a session: the ones that look inside the original's compiler.
pub(super) struct Look<'a> {
    pub tools: Vec<crate::model::ToolDef>,
    /// The one that keeps what was learned, which is no look.
    pub keeps: &'static str,
    /// Those that look further into what another showed.
    pub follows: &'static [&'static str],
    /// Calls one: what it answered, or why it couldn't.
    pub call: &'a mut dyn FnMut(&str, Value) -> Result<String, String>,
}

/// A tool's result as a model reads it: each part on its own, the shortest first, so what a long
/// one loses is the end of its listing and not the summary after it.
pub(super) fn look_text(result: &Value) -> String {
    let Some(parts) = result.as_object() else { return result.to_string() };
    let mut parts: Vec<(&String, String)> =
        parts.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k, v.as_str().map_or_else(|| v.to_string(), str::to_string))).collect();
    parts.sort_by_key(|(_, v)| v.len());
    parts.into_iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n")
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

/// The looks a session of `attempts` answers has.
fn looks_for(attempts: u32) -> u32 {
    LOOKS.max(attempts.saturating_mul(LOOKS) / LOOKS_FOR)
}

/// One function's session, apart from the files, which `hands` sees to.
pub(super) fn session(
    model: &mut dyn ChatModel,
    effort: crate::model::Effort,
    level: Option<crate::model::Effort>,
    brief: &str,
    attempts: u32,
    stop: &Stop,
    hands: Hands<'_>,
) -> Result<Ended, ToolError> {
    let Hands { build, look_up, heard, language, first, found, look, start, start_over, wait } = hands;
    let (tools, keeps, follows, mut call) = look.map_or((Vec::new(), "", &[][..], None), |l| (l.tools, l.keeps, l.follows, Some(l.call)));
    let (mut looks, mut refused, mut notes, mut failed_looks) = (0u32, 0u32, 0u32, 0u32);
    let most = looks_for(attempts);
    // Looks, and looks further, since the last answer.
    let (mut since, mut further) = (0u32, 0u32);
    // Where the last look said to read on, until it was: told so in the brief and in the result,
    // FDNY's models compared another pair every time.
    let mut read_on: Option<String> = None;
    // The look asked for meanwhile, had as soon as that is done: only turned away, FDNY's model
    // twice left the one comparison its function's last instructions hung on.
    let mut held: Option<(String, Value)> = None;
    // The conversation in hand, and those before it that got no further.
    let mut messages = vec![Msg::user_text(brief)];
    let mut past: Vec<Msg> = Vec::new();
    // How much of the conversation in hand came before the model's last reply, and that reply.
    let mut told = 0usize;
    let mut given: Vec<Given> = Vec::new();
    let (mut answers, mut lookups, mut cut_offs, mut repeats, mut stalls) = (0u32, 0u32, 0u32, 0u32, 0u32);
    // Answers in a row that didn't raise the best.
    let mut flat = 0u32;
    // The last score in this conversation, which one that goes on rising hasn't stopped at.
    let mut last: Option<f64> = None;
    // The last answer's differences, and how many answers before it in a row had the same.
    let (mut at_last, mut unmoved) = (Vec::new(), 0u32);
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
            return Ok(Ended { answers, repeats, stalls, looks, best, matched: $matched, impossible: $impossible, ran_out: cut_offs > 0, messages: past });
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
    // It has kept a note since its last answer: one is enough.
    let mut noted = false;
    while answers < attempts {
        // The level chosen for small model mode is sent as this request's own, so an OpenAI-style
        // backend is asked for it too (it otherwise sends only the backend's setting).
        let reasoning = once.take().or(spent.then_some(crate::model::Effort::None)).or(level);
        // One that goes on calling when told to answer isn't offered the tools until it has: FDNY's
        // Qwen kept one note twelve times over, then asked its other five answers away. Only where
        // the server takes a conversation with calls in it and no tools.
        let offered: &[crate::model::ToolDef] = if refused >= REFUSED && model.keeps_thinking_level() { &[] } else { &tools };
        let req = TurnRequest {
            system: SYSTEM,
            messages: &messages,
            tools: offered,
            effort: level.unwrap_or(effort),
            max_tokens: match (model.keeps_thinking_level(), reasoning) {
                (true, Some(crate::model::Effort::None)) => STRAIGHT_TOKENS,
                (true, _) => LOCAL_TOKENS,
                (false, _) => MAX_TOKENS,
            },
            reasoning,
        };
        let Some((r, thinking)) = ask(model, &req, stop, &wait, found.as_ref())? else {
            // The best answer matches with its locals in another order: built here like any
            // other, that is the session's end. If it doesn't match here, the model is asked again.
            if let Some(code) = found.as_ref().and_then(Found::take) {
                shuffled!(code);
            }
            continue;
        };
        let asked = messages.get(told..).unwrap_or_default();
        heard(&r.usage, &Heard { model: &r.model, asked, reply: &r.message, thinking: &thinking, stop: &r.stop, conversation: stalls, request: &req });
        told = messages.len() + 1;
        let mut text = r.message.text();
        let uses = r.message.tool_uses();
        if text.trim().is_empty()
            && uses.is_empty()
            && r.stop == crate::model::StopReason::EndTurn
            && let Some(answer) = answer_in_thinking(&thinking)
        {
            text = answer;
        }
        if let Some(call) = call.as_mut().filter(|_| !uses.is_empty()) {
            // The message goes back whole, as servers want what they sent with a call.
            let mut message = r.message;
            remember(&mut message, &thinking, model.keeps_thinking_level());
            messages.push(message);
            forget_oldest_thinking(&mut messages);
            let mut results = Vec::new();
            let mut turned_away = false;
            for (id, name, input) in uses {
                let (said, left) = if name == keeps && notes < LOOKS && !noted {
                    notes += 1;
                    noted = true;
                    (call(&name, input), String::new())
                } else if name == keeps {
                    turned_away = true;
                    (Err(format!("A note is kept already. Answer now with the function's source ({} answers left).", attempts - answers)), String::new())
                } else if follows.contains(&name.as_str()) && further < FOLLOWS_AT_ONCE {
                    further += 1;
                    read_on = None;
                    let said = call(&name, input);
                    match held.take().filter(|_| said.is_ok() && looks < most && since < LOOKS_AT_ONCE) {
                        Some((name, input)) => {
                            looks += 1;
                            since += 1;
                            let had = call(&name, input).unwrap_or_else(|e| e);
                            read_on = had.lines().find_map(|l| l.strip_prefix("read_on: ")).map(str::to_string);
                            (said, format!("\n\nThe comparison you asked for before this:\n{}", cut(&had, LOOK_BYTES)))
                        }
                        None => (said, String::new()),
                    }
                } else if looks >= most || since >= LOOKS_AT_ONCE || follows.contains(&name.as_str()) {
                    turned_away = true;
                    let why = if looks >= most {
                        "This session has no looks left. Answer now with the function's source"
                    } else {
                        "That is enough looking for one answer. Answer now with the function's source, changed by what you saw: its score says whether you read it right, and you can look again after it"
                    };
                    (Err(format!("{why} ({} answers left).", attempts - answers)), String::new())
                } else if let Some(next) = read_on.take() {
                    // Once: asked again, it has its look.
                    held = Some((name, input));
                    (
                        Err(format!(
                            "Not yet: read on from the last comparison first, as it only said where they part and not why. {next} This comparison is then made with it, without asking again. (This used up nothing.)"
                        )),
                        String::new(),
                    )
                } else {
                    held = None;
                    let said = call(&name, input);
                    read_on = said.as_ref().ok().and_then(|t| t.lines().find_map(|l| l.strip_prefix("read_on: "))).map(str::to_string);
                    if said.is_err() && failed_looks < FAILED_LOOKS {
                        // Sources that didn't compile showed nothing.
                        failed_looks += 1;
                        (said, "\n(That used up no look.)".to_string())
                    } else {
                        looks += 1;
                        since += 1;
                        let left = match (most - looks, LOOKS_AT_ONCE - since) {
                            (0, _) => format!(
                                "\nThat was the last look this session has. If it taught you a rule that holds for other functions, keep it with {keeps}, then answer with the function's source."
                            ),
                            (n, 0) => format!("\n({n} looks left, for after your next answer.)"),
                            (n, now) => format!("\n({n} looks left, {} before your next answer.)", now.min(n)),
                        };
                        (said, left)
                    }
                };
                let is_error = said.is_err();
                let content = said.unwrap_or_else(|e| e);
                results.push(Block::ToolResult { tool_use_id: id, content: cut(&content, LOOK_BYTES) + &left, is_error });
            }
            messages.push(Msg { role: Speaker::User, blocks: results });
            // One that goes on asking instead of answering uses up its answers.
            if turned_away {
                refused += 1;
                if refused > REFUSED {
                    answers += 1;
                }
            }
            continue;
        }
        let looked = since + further > 0;
        (refused, since, further, read_on, held) = (0, 0, 0, None, None);
        noted = false;
        let mut message = Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: text.clone() }] };
        remember(&mut message, &thinking, model.keeps_thinking_level());
        messages.push(message);
        forget_oldest_thinking(&mut messages);
        if let Some(name) = lookup_of(&text)
            && lookups < LOOKUPS
        {
            lookups += 1;
            messages.push(Msg::user_text(format!("{}\n\nNow answer with the function's source.", look_up(&name))));
            continue;
        }
        // Source cut off at the limit is no source: half of FDNY's sub_465b90 was built, and its
        // model told that it "holds no function definition".
        let open = r.stop == crate::model::StopReason::MaxTokens && text.matches("```").count() % 2 == 1;
        let code = code_block(&text).filter(|_| !open);
        if code.is_some() {
            lookups = 0;
        }
        let cut_off = r.stop == crate::model::StopReason::MaxTokens && code.is_none();
        if cut_off && cut_offs < CUT_OFFS {
            cut_offs += 1;
            // A self-hosted model that thinks through the limit once does it again: one night on
            // FDNY, about eighteen of Qwen4's twenty long thinks ended so, 24 minutes each.
            spent |= model.keeps_thinking_level();
            // A self-hosted server keeps its level for its cache and reads only "none" (Qwen's
            // template switch): FDNY's Qwen4, only told in words, thought through the limit again.
            // A session's prompt is short, so the cache is worth less than the minutes.
            once = match cut_offs {
                1 if !model.keeps_thinking_level() => crate::agent::less_thinking(Some(level.unwrap_or(effort))).or(Some(crate::model::Effort::None)),
                _ => Some(crate::model::Effort::None),
            };
            (wait.say)(format!(
                "Small model mode: {}'s answer ran out of room before its source was whole, so it was asked again, to answer straight away.",
                wait.name
            ));
            messages.push(Msg::user_text(cut_off_text(&thinking, fence)));
            continue;
        }
        let same = code.as_ref().map(|c| lookup::same_code(language, c)).unwrap_or_default();
        let mut better = false;
        let mut rising = false;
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
                    "It compiled ({matched} of {out_of} instructions match), but the declarations it changed broke {}, so it was undone. Keep what the declarations you were given have that other functions use, and answer again.",
                    broke.join(", ")
                ),
                Built::Scored { matched, out_of, difference, .. } => {
                    let mut told = difference.as_ref().map(difference_text).unwrap_or_default();
                    if let Some(d) = &difference {
                        let places = places_of(d);
                        unmoved = if places == at_last { unmoved + 1 } else { 0 };
                        at_last = places;
                        if unmoved > 0 {
                            told.push_str(&unmoved_text(unmoved + 1));
                        }
                    }
                    // Against the C it was given too: told that 151 was its best, FDNY's session on a
                    // function that stood at 172 was sent back to the worse one.
                    let now = share(matched, out_of);
                    let given_better = start.filter(|(m, o)| best.as_ref().is_none_or(|b| share(*m, *o) >= share(b.matched, b.out_of)));
                    let highest = best.as_ref().is_none_or(|b| now > share(b.matched, b.out_of));
                    better = highest && given_better.is_none_or(|(m, o)| now > share(m, o));
                    rising = last.replace(now).is_some_and(|l| now > l);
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
                    // What a look taught is worth keeping when it turned out right.
                    let keep = if better && looked && !keeps.is_empty() {
                        format!(
                            "\nThat is better than before you looked in the compiler. If a rule of the compiler's explains it that would hold for other functions, keep it with {keeps}."
                        )
                    } else {
                        String::new()
                    };
                    let told = told + &keep;
                    format!(
                        "It compiled: {matched} of {out_of} instructions match{best_note}.{told}\nChange the source where they differ and answer with the whole function again."
                    )
                }
            }
        } else {
            answers += 1;
            let looked_for = lookup_of(&text);
            // Said: three such answers in a row on FDNY's sub_10004210 took 70 minutes with nothing
            // in the log but that the model started over.
            let ran_out = r.stop == crate::model::StopReason::MaxTokens;
            spent |= ran_out;
            (wait.say)(format!(
                "Small model mode: {}'s answer {answers} of {attempts} had no source in it{}.",
                wait.name,
                if looked_for.is_some() {
                    " (another lookup, past the most it has between answers)"
                } else if ran_out {
                    " (it ran out of room again), so it answers straight away for the rest of this session"
                } else {
                    ""
                }
            ));
            // Past its cut-offs an answer can still be cut short: say so, not that it left the source out.
            let missing = if let Some(name) = looked_for {
                // Told there was no block in it, FDNY's Qwen4 wasn't told why its lookup went unanswered.
                format!("{}\n\nThat was the last lookup before your next answer.", look_up(&name))
            } else if cut_off {
                "That answer ran out of room before its source was whole again.".to_string()
            } else {
                format!("There's no ```{fence} block in that answer.")
            };
            format!("{missing} Answer with the function's source in one ```{fence} block: the declarations it needs, then its definition.")
        };
        // One nearer than the answer before it is getting somewhere, though its best is ahead yet:
        // FDNY's sub_10003be0 had begun to use the structure's members, 103 and then 106, when it
        // was sent back to the 117 that didn't.
        flat = if better { 0 } else { flat + u32::from(!rising) };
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
        (flat, last) = (0, None);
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
        let mut brief = start_over(&StartOver { best: best.as_ref(), left: attempts - answers, time: stalls });
        // Kept over the fresh start, which would circle the same way without it.
        if unmoved > 0 && best.as_ref().and_then(|b| b.difference.as_ref()).is_some_and(|d| places_of(d) == at_last) {
            brief.push_str(&unmoved_text(unmoved + 1));
        }
        messages = vec![Msg::user_text(brief)];
        told = 0;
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

pub(super) fn share(matched: u64, out_of: u64) -> f64 {
    if out_of == 0 { 0.0 } else { matched as f64 / out_of as f64 }
}

/// One request, tried again after a wait when it fails for any reason but a stop. `None` when a
/// match was found meanwhile: the request is given up, as its answer isn't needed. With the
/// answer comes what the model thought before it, where its server sends that.
pub(super) fn ask(
    model: &mut dyn ChatModel,
    req: &TurnRequest<'_>,
    stop: &Stop,
    wait: &Wait<'_>,
    found: Option<&Found>,
) -> Result<Option<(crate::model::TurnResult, String)>, ToolError> {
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
        let mut thinking = String::new();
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
            let mut on_delta = |d: crate::model::Delta| {
                heard.store(started.elapsed().as_secs(), Ordering::Relaxed);
                if let crate::model::Delta::Thinking(t) = d {
                    thinking.push_str(&t);
                }
            };
            let r = model.turn(req, &mut on_delta, &request_stop);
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
            Ok(r) => return Ok(Some((r, thinking))),
            Err(e) if e.code == ErrorCode::Cancelled || no_use_asking(&e) => return Err(e),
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

/// Whether a model's error comes again however often it is asked: no credit left, or a key it
/// won't take.
pub(super) fn no_use_asking(e: &ToolError) -> bool {
    use crate::failure::{FailureKind, TurnFailure};
    matches!(TurnFailure::from_api(e).kind, FailureKind::Billing | FailureKind::Authentication)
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

/// Keep what a model thought with its `message`, so the session's later requests send it back
/// (`sends`: an OpenAI-compatible server takes it). Without it DeepSeek worked each function out
/// again before every look in the compiler, which came to 44% of what FDNY's run cost.
fn remember(message: &mut Msg, thinking: &str, sends: bool) {
    let has = message.blocks.iter().any(|b| matches!(b, Block::Thinking { .. }));
    if sends && !has && !thinking.trim().is_empty() {
        message.blocks.insert(0, Block::Thinking { thinking: thinking.to_string(), signature: String::new() });
    }
}

/// Drop the oldest thinking kept in `messages` past [`THINKING_KEPT`]: a local model's window has
/// room for so much beside its next answer.
fn forget_oldest_thinking(messages: &mut [Msg]) {
    let mut kept = 0;
    for m in messages.iter_mut().rev() {
        m.blocks.retain(|b| match b {
            Block::Thinking { thinking, signature } if signature.is_empty() => {
                kept += thinking.len();
                kept <= THINKING_KEPT
            }
            _ => true,
        });
    }
}

/// What a model whose answer was cut off is asked: to answer now, from where its thinking had got to.
/// It isn't sent its own thinking otherwise, and FDNY's local models began again with nothing of the
/// 15 minutes each first answer had thought for.
fn cut_off_text(thinking: &str, fence: &str) -> String {
    let answer = format!("answer straight away with the function's source in one ```{fence} block, the declarations it needs, then its definition.");
    let thinking = thinking.trim();
    if thinking.is_empty() {
        return format!("That answer ran out of room before its source was whole. Think less this time: {answer}");
    }
    // Its end is where it had got to.
    let mut from = thinking.len().saturating_sub(THOUGHT_BYTES);
    while !thinking.is_char_boundary(from) {
        from += 1;
    }
    let from = if from == 0 { 0 } else { thinking[from..].find('\n').map_or(from, |n| from + n + 1) };
    format!(
        "That answer ran out of room before its source was whole. Your thinking had got this far:\n\n<thinking>\n{}\n</thinking>\n\nDon't go over it again: take what it found and {answer}",
        &thinking[from..]
    )
}

/// The fenced block a reply's thinking ends with, for a reply that is otherwise empty: DeepSeek
/// sometimes ends its turn without leaving its thinking, so the server hands over the finished
/// function as thinking and nothing as the answer (3 of the first 21 replies of an FDNY run).
fn answer_in_thinking(thinking: &str) -> Option<String> {
    const FENCE: &str = "```";
    let inside = thinking.trim_end().strip_suffix(FENCE)?;
    let block = &inside[inside.rfind(FENCE)?..];
    let answer = format!("{block}{FENCE}");
    code_block(&answer).map(|_| answer)
}

/// The source in an answer: its code block, marked as a language the lookup has or not marked;
/// the longest when there are more. An answer that is C from its first line to its last brace
/// needs no block round it: FDNY's Qwen4 left it out now and then.
pub(super) fn code_block(text: &str) -> Option<String> {
    if !text.contains("```") {
        let t = text.trim();
        let first = t.lines().next().unwrap_or_default().trim_end();
        let starts = first.starts_with(['#', '/']) || first.ends_with(['{', ';', ')', ',', '(', '/']);
        let whole = starts && t.ends_with('}') && sm::items(t).iter().any(|i| i.kind == sm::Kind::Definition);
        return whole.then(|| t.to_string());
    }
    let mut best: Option<String> = None;
    let mut rest = text;
    while let Some(open) = rest.find("```") {
        let after = &rest[open + 3..];
        // A stray one at the very end opens nothing, and takes nothing from the block before it.
        let Some(line_end) = after.find('\n') else { break };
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
pub(super) fn error_line(why: &str) -> &str {
    const ERRORS: [&str; 8] = [" error C", " error LNK", "fatal error", "error:", "undefined symbol", "undefined reference", "Nothing defines:", " error A"];
    let lines = || why.lines().map(str::trim).filter(|l| !l.is_empty());
    lines().find(|l| ERRORS.iter().any(|e| l.contains(e))).or_else(|| lines().next()).unwrap_or("")
}

pub(super) fn cut(text: &str, max: usize) -> String {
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
    // What the original's reach in a structure of the system's, where it is known.
    let reached = |n: usize| d["reached"][n.to_string().as_str()].as_str().filter(|_| k == "original").map(|s| format!("    ; {s}")).unwrap_or_default();
    d[k].as_array()
        .map(|a| a.iter().filter_map(Value::as_str).enumerate().map(|(n, l)| l.to_string() + &reached(n)).collect::<Vec<_>>().join("\n"))
        .unwrap_or_default()
}

/// The instructions of a score's differences alone: the same twice when nothing an answer changed
/// touched them.
fn places_of(d: &Value) -> Vec<(String, String)> {
    let pair = |v: &Value| (list_of(v, "original"), list_of(v, "rebuild"));
    std::iter::once(pair(d)).chain(d["later"].as_array().into_iter().flatten().map(pair)).collect()
}

/// Said when `answers` in a row left every difference shown as it was: FDNY's sub_405f70 had its
/// loop rewritten seven times while its differences were all in its class's inline constructors.
fn unmoved_text(answers: u32) -> String {
    format!(
        "\nThe last {answers} answers all left these differences the same, instruction for instruction: what changed between them doesn't make these instructions. They come from code those answers left alone. That can be in the declarations as well as in the function: an inline function (a constructor or a destructor too), a macro, or the type of a field, a variable or a parameter. Find what makes them and change that; a declaration already in place is changed by repeating it changed in your answer."
    )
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
pub(super) fn compiler_notes(folder: &Path) -> Option<String> {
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
    if !b.layouts.is_empty() {
        p.push_str("\nHow this compiler lays out the system's structures it may use, each member after its offset (those of a union, at one, with / between). Where one is found in the function's frame, the assembly above says after a line which member it reaches. Elsewhere count from where the structure starts, not from the register: with one at 0x20(%esp), 0x2c(%esp) is its member at 0xc (each push since moves what is said by %esp 4 further):\n");
        for l in &b.layouts {
            p.push_str(&format!("- {}\n", l.said()));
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
    if let Some(told) = &b.stack_check {
        p.push_str(&format!("\n{told}\n"));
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
        let what = if c.starts_with(FIRST_SOURCE) {
            "The matching decompiler's source for it, scored with the original's compiler. Start from its control flow and expressions, which are close to the original's, and give it real names and types"
        } else {
            "The decompiler's C for it, a rough guide (its types and names are guesses)"
        };
        p.push_str(&format!("\n{what}:\n```c\n{}\n```\n", cut(c.trim_end(), PSEUDO_BYTES)));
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

/// The first message of a conversation that starts over: the brief again with the best answer in
/// place of what the function had, unless that was better, and another look-alike than the ones
/// shown, if there is one.
pub(super) fn start_over_text(brief: &sm::Brief, module: &str, more: &More<'_>, s: &StartOver<'_>, records: &Path) -> String {
    let mut b = brief.clone();
    if let Some(best) = s.best
        && b.next.score.filter(|_| b.current.is_some()).is_none_or(|(m, o)| share(best.matched, best.out_of) > share(m, o))
    {
        b.current = Some(best.code.clone());
        b.next.score = Some((best.matched, best.out_of));
        b.first_difference = best.difference.clone();
    }
    if let Some(other) = brief.spare_references.get(s.time as usize - 1) {
        b.references = vec![other.clone()];
    }
    brief_text(&b, module, more, s.left) + &tried_text(records, module, b.next.entry, b.current.as_deref())
}

/// The decompiler's source `pseudo` as an answer for the function called `symbol`: under that
/// name rather than the decompiler's, when it is one function in `language` that can be put in
/// place. `None` for a language the decompiler doesn't write.
pub(super) fn decompiled_answer(pseudo: &str, symbol: &str, language: Option<&Language>) -> Option<String> {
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
    /// The score the permuter last worked from, so each best is given to it once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permuted: Option<(u64, u64)>,
    /// The [`PERMUTER`] that was.
    #[serde(default)]
    pub permuter: u32,
    /// Whether an answer of its last session that thought first ran out of room before any
    /// source; none before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_out: Option<bool>,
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
/// 6: where an array named at one of its fields starts, and the settled types declared for it.
/// 7: with an error, the real members, methods and names of the headers' for those it guessed, and
/// the functions it gives to others declared for it.
/// 8: a member's name put right for it; only those near a match have another for that.
/// 9: which member of a system's structure is at each offset.
/// 10: that on each line of the assembly that reaches one in the frame.
/// 11: and in the differences an answer is told.
/// 12: a conversation that is getting nearer isn't started over; for those near a match.
/// 13: that /GS's check of the stack is the compiler's, and what makes it; for those with one.
/// 14: which parameters come in registers the compiler chose, and the library functions it wrote
/// out in place; for those with either.
const BRIEF: u32 = 14;
/// The last of those that said more of the functions that check their stack.
const CHECK_BRIEF: u32 = 13;
/// The last of those that said more of the functions near a match.
const NEAR_BRIEF: u32 = 12;
/// The last of those that said more of the functions that call other libraries.
const LIBRARY_BRIEF: u32 = 11;

/// What the permuter knows, counted up when it learns something that can finish a function near a
/// match: those have it again. 1: to name an array at its start.
/// 2: to move a statement past several others at once. 3: to start from other near answers.
/// 4: to rewrite the inline code a function uses, and to look longer for a rewrite.
const PERMUTER: u32 = 4;

/// Beside a split's scores, the [`SCORING`]
/// they were counted by.
const SCORED_AS: &str = "scored-as.txt";

fn scored_as(folder: &Path) -> u32 {
    std::fs::read_to_string(folder.join(SCORED_AS)).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(1)
}

/// The record's bests as the split's scores, made anew, have them: an answer is held to those.
fn count_anew(folder: &Path) {
    let scores: Value = std::fs::read(folder.join(craft_anything_engine::tools::reasm_tools::roadmap::SCORES))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut record = read_record(folder);
    for (entry, t) in record.iter_mut().filter(|(_, t)| t.outcome == "best kept" || t.outcome == "matched") {
        if let (Some(m), Some(o)) = (scores[entry.as_str()]["matched"].as_u64(), scores[entry.as_str()]["out_of"].as_u64()) {
            t.best = Some((m, o));
            // One that matched and doesn't now is open again: three of FDNY's went unseen for days.
            t.outcome = if m == o { "matched".into() } else { "best kept".into() };
        }
    }
    let kept = serde_json::to_vec_pretty(&record).ok().map(|b| craft_anything_platform::fs::write_atomic(&folder.join(RECORD), &b));
    if kept.is_some_and(|k| k.is_ok()) {
        let _ = std::fs::write(folder.join(SCORED_AS), SCORING.to_string());
    }
}

/// Times a split is built again without the functions that kept it from linking.
const UNLINKED: usize = 8;

/// The functions a hybrid build that didn't link failed for: those using names nothing defines,
/// of the ones never `scored`, so never in a build that did.
pub(super) fn unlinked(built: &Value, scored: &BTreeMap<String, u64>) -> Vec<String> {
    let undefined = built["undefined"].as_array().is_some_and(|u| !u.is_empty());
    let Some(why) = built["why"].as_str().filter(|_| built["built"] == false && undefined) else { return Vec::new() };
    if let Some(all) = built["unlinked"].as_array().filter(|a| !a.is_empty()) {
        return all.iter().filter_map(Value::as_str).filter(|e| !scored.contains_key(*e)).map(str::to_string).collect();
    }
    // Each function's object is named by its address: `build-hybrid/c_100260e0.reached.o:(.text+0x1c)`.
    let Ok(re) = regex::Regex::new(r"\bc_([0-9a-f]+)\.[a-z.]*o(?:bj)?:") else { return Vec::new() };
    let of: BTreeSet<String> = re.captures_iter(why).map(|c| format!("0x{}", &c[1])).filter(|e| !scored.contains_key(e)).collect();
    of.into_iter().collect()
}

/// How much of a function matches when it is near enough that anything more said can finish it.
const NEAR: f64 = 0.9;

/// Whether a function that had its turns was left near a match: it has another when the brief comes
/// to say more, as one that calls other libraries does. FDNY's THandle_CheckCache stood at 61 of 62
/// with none left when what it lacked could first be told.
fn left_near(t: &Tried) -> bool {
    t.best.is_some_and(|(m, o)| m < o && share(m, o) >= NEAR)
}

pub(super) fn read_record(folder: &Path) -> BTreeMap<String, Tried> {
    std::fs::read(folder.join(RECORD)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Whether the permuter has had a function's best as it is, with all it knows that can finish it.
fn permuter_had(t: &Tried) -> bool {
    t.permuted == t.best && (t.permuter >= PERMUTER || !left_near(t))
}

/// Sessions of a split's functions that thought past their room, with none that didn't, after
/// which a self-hosted model isn't given the time in a function's first either.
const THOUGHT_OUT: usize = 2;

/// Whether a self-hosted model is to answer a function's session without thinking first: in one
/// come back to, unless its last is known to have thought within its room, and in any once that is
/// how the split's sessions go. Every one of FDNY's in a day began with 24 minutes of thinking cut
/// off before any source, a new function's too.
fn answers_straight(t: &Tried, record: &BTreeMap<String, Tried>) -> bool {
    let of = |ran_out| record.values().filter(|r| r.thought_out == Some(ran_out)).count();
    (t.sessions > 1 && t.thought_out != Some(false)) || (of(true) >= THOUGHT_OUT && of(false) == 0)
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

/// The kind of difference left in the function at `entry`, from its score's first difference
/// (`registers`, `stack`, `calls` and so on), when it doesn't match.
pub(super) fn left_over(folder: &Path, entry: u64) -> Option<String> {
    kind_left(&sm::every_difference(folder, entry)?)
}

/// The kind of difference a score's first `difference` says is left.
pub(super) fn kind_left(difference: &Value) -> Option<String> {
    difference["wall"].as_str()?.split(':').next().map(str::to_string)
}

/// The split's functions built from C now, each with the instructions it matches, from its scores.
/// Only exact matches were kept: FDNY's merged sub_448630 redeclared a global sub_43d330's C used,
/// which then didn't compile, and its 127 matched instructions went unnoticed.
pub(super) fn scored_now(folder: &Path) -> BTreeMap<String, u64> {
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
    // Each with what became of it: told only which, FDNY's models broke the same three functions
    // four answers in a row.
    let broke = before
        .iter()
        .filter(|(e, m)| e.as_str() != entry && now.get(e.as_str()).copied().unwrap_or(0) < **m)
        .map(|(e, m)| {
            let at = |list: &str| v[list].as_array().and_then(|a| a.iter().find(|f| f["entry"].as_str() == Some(e)));
            let name = at("functions").or_else(|| at("set_aside")).and_then(|f| f["symbol"].as_str().or_else(|| f["name"].as_str()));
            let name = name.map_or_else(|| e.clone(), |s| format!("{s} ({e})"));
            if let Some(why) = at("set_aside").and_then(|f| f["why"].as_str()) {
                return format!("{name}, which no longer compiles: {}", cut(error_line(why), 200));
            }
            now.get(e.as_str()).map_or_else(|| name.clone(), |n| format!("{name}, {n} instructions matching where {m} did"))
        })
        .collect();
    Built::Scored { matched, out_of, difference: f.get("first_difference").filter(|d| !d.is_null()).cloned(), broke }
}

/// Put one answer in place in the split at `folder` and build it with `call` (the run's engine, or a
/// swarm lane's own): its definition spliced in, its declarations in matched.h, hybrid.json told,
/// and names a failed link left undefined given their addresses once. An answer that breaks a
/// function that matched is undone. One whose declarations don't hold up beside the others'
/// (it breaks another function, or doesn't build) is built again with its own copies of those it
/// changed: when that holds up, it is kept so, and its code as kept comes back too.
pub(super) fn build_answer(
    call: &dyn Fn(&str, Value) -> Result<ToolOutput, ToolError>,
    folder: &Path,
    next: &mut sm::Next,
    source: &Path,
    code: &str,
    names: &[String; 3],
) -> (Built, Option<String>) {
    let settled = sm::with_settled(folder, next, code);
    let code = settled.as_deref().unwrap_or(code);
    let before = sm::Saved::take(folder, source);
    let as_given = next.clone();
    let (mut built, mut changed) = build_as_written(call, folder, next, source, code, names);
    let unnamed = match &built {
        Built::Failed(why) => with_real_members(code, why),
        _ => None,
    };
    if let Some(unnamed) = unnamed
        && before.put_back().is_ok()
    {
        *next = as_given.clone();
        (built, changed) = build_as_written(call, folder, next, source, &unnamed, names);
        if matches!(&built, Built::Scored { broke, .. } if broke.is_empty()) {
            return (built, None);
        }
    }
    let conflicts = match &built {
        Built::Failed(_) => true,
        Built::Scored { broke, .. } => !broke.is_empty(),
        Built::Impossible(_) => false,
    };
    if !conflicts || changed.is_empty() || before.put_back().is_err() {
        return (built, None);
    }
    let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    let Ok(answer) = sm::parse_answer(code, &wanted) else { return (built, None) };
    let mut last = None;
    // Its own copies of what it changed, then a name of its own too.
    for itself in [false, true] {
        let Some(own) = sm::own_copies(folder, &as_given, &answer, &changed, code, itself) else { continue };
        let mut again = as_given.clone();
        let (with_own, _) = build_as_written(call, folder, &mut again, source, &own, names);
        if matches!(&with_own, Built::Scored { broke, .. } if broke.is_empty()) {
            *next = again;
            return (with_own, Some(own));
        }
        if before.put_back().is_err() {
            return (built, None);
        }
        last = Some(with_own);
    }
    // Neither held up. With the others out of the way, what failed is the answer's own.
    match (built, last) {
        (Built::Failed(_), Some(Built::Failed(why))) => (Built::Failed(sm::without_own_copies(&why, next.entry)), None),
        // It compiled so, and broke another function: that is what is wrong with it, and not the
        // clash its copies settled, which FDNY's sub_406220 was told of.
        (Built::Failed(_), Some(Built::Scored { matched, out_of, difference, broke })) => {
            let broke = broke.iter().map(|b| sm::without_own_copies(b, next.entry)).collect();
            (Built::Scored { matched, out_of, difference, broke }, None)
        }
        (built, _) => (built, None),
    }
}

/// `code` without the names of unions that its compiler says a structure hasn't got: a system's
/// header names them (`u1`, `s2`) only for a compiler that can't do without, and their members are
/// the structure's own. FDNY's builder wrote `desc.u1.lPitch`, was told, and wrote `desc.u2` next.
/// So with a member written in other capitals than the header's (`ddscaps`), which `why` lists.
fn with_real_members(code: &str, why: &str) -> Option<String> {
    let said = regex::Regex::new(r"C2039: '([us]\d?)' : is not a member of '").ok()?;
    let mut out = code.to_string();
    for name in said.captures_iter(why).map(|c| c[1].to_string()).collect::<BTreeSet<_>>() {
        let used = regex::Regex::new(&format!(r"(\.|->)\s*{name}\s*\.\s*")).ok()?;
        out = used.replace_all(&out, "$1").into_owned();
    }
    let said = regex::Regex::new(r"C2039: '(\w+)' : is not a member of '").ok()?;
    let words = || why.lines().filter(|l| l.starts_with("The members of ")).flat_map(|l| l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')));
    for name in said.captures_iter(why).map(|c| c[1].to_string()).collect::<BTreeSet<_>>() {
        if let Some(real) = words().find(|w| *w != name && w.eq_ignore_ascii_case(&name)) {
            let used = regex::Regex::new(&format!(r"(\.|->)\s*{name}\b")).ok()?;
            out = used.replace_all(&out, format!("${{1}}{real}")).into_owned();
        }
    }
    (out != code).then_some(out)
}

/// An answer put in place in a split, not yet built.
pub(super) struct Placed {
    pub symbol: String,
    /// The program's names it uses that the name table knows, and the addresses its comments give.
    pub symbols: BTreeMap<String, u64>,
    pub spliced: sm::Spliced,
}

/// Put `code` in place for `next`, with the declarations it leaves out. Nothing is changed when it
/// can't be (the error says why).
pub(super) fn place(folder: &Path, next: &sm::Next, code: &str, names: &[String; 3]) -> Result<Placed, String> {
    let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut answer = sm::parse_answer(code, &wanted)?;
    sm::leave_to_headers(folder, &mut answer);
    sm::call_by_name(folder, &mut answer);
    sm::declare_missing(folder, &mut answer);
    sm::declare_variable(folder, &next.asm_file, &mut answer);
    sm::declare_in_class(folder, &mut answer);
    sm::declarations_first(folder, next, &mut answer);
    let spliced = sm::splice(folder, next, &answer)?;
    let mut symbols = answer.addresses.clone();
    let used: Vec<String> = code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).map(str::to_string).collect();
    for (n, a) in sm::addresses_for(folder, next.entry, &used) {
        if used.contains(&n) {
            symbols.entry(n).or_insert(a);
        }
    }
    Ok(Placed { symbol: answer.symbol, symbols, spliced })
}

/// [`build_answer`]'s build of `code` as it is, and the shared declarations it changed.
fn build_as_written(
    call: &dyn Fn(&str, Value) -> Result<ToolOutput, ToolError>,
    folder: &Path,
    next: &mut sm::Next,
    source: &Path,
    code: &str,
    names: &[String; 3],
) -> (Built, Vec<String>) {
    let before = sm::Saved::take(folder, source);
    let scored_before = scored_now(folder);
    let Placed { symbol, symbols, spliced } = match place(folder, next, code, names) {
        Ok(p) => p,
        Err(why) => return (Built::Failed(why), Vec::new()),
    };
    if !next.earlier.contains(&symbol) {
        next.earlier.push(symbol.clone());
    }
    let next = &*next;
    let entry = format!("{:#x}", next.entry);
    let build = |symbols: &BTreeMap<String, u64>| -> Result<Value, ToolError> {
        let mut params = json!({"folder": folder.display().to_string()});
        if !sm::register(folder, next, source, &symbol, symbols)? {
            params["functions"] = json!([{"entry": entry, "source": source.display().to_string(), "symbol": symbol}]);
            params["symbols"] = symbols.iter().map(|(n, a)| (n.clone(), json!(format!("{a:#x}")))).collect::<serde_json::Map<_, _>>().into();
        }
        Ok(call("native_reasm_hybrid", params)?.to_json()["result"].clone())
    };
    // A build that couldn't run leaves the answer in place, as a compile error does: the next
    // answer replaces it, and the session's end keeps the best or puts the files back.
    // The program's names it uses that the name table knows link from the first build; the
    // names its object uses as compiled (C++'s mangled ones) after a link that missed them.
    let mut v = match build(&symbols) {
        Ok(v) => v,
        Err(e) => return (Built::Failed(format!("{}{}", e.message, e.remediation.map(|r| format!(" {r}")).unwrap_or_default())), spliced.changed),
    };
    if v["built"] == false {
        let undefined: Vec<String> = v["undefined"].as_array().map(|u| u.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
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
    // One that its function, in sight above it, made other code for is compiled without it.
    if let Built::Scored { broke, .. } = &built
        && !broke.is_empty()
    {
        let at = regex::Regex::new(r"\(0x([0-9a-f]+)\)");
        let hurt: Vec<u64> = at.iter().flat_map(|r| broke.iter().filter_map(|b| r.captures(b))).filter_map(|c| u64::from_str_radix(&c[1], 16).ok()).collect();
        if sm::set_alone(folder, &hurt, true)
            && let Ok(again) = build(&symbols)
        {
            let now = built_from(&again, &entry, &scored_before);
            if matches!(&now, Built::Scored { broke, .. } if broke.is_empty()) {
                built = now;
            }
        }
    }
    // And it is compiled whichever way it comes nearer itself.
    if let Built::Scored { matched, out_of, broke, .. } = &built
        && broke.is_empty()
        && matched < out_of
        && let Some(alone) = sm::other_way(folder, next, code)
    {
        let was = share(*matched, *out_of);
        let mut nearer = false;
        if sm::set_alone(folder, &[next.entry], alone)
            && let Ok(again) = build(&symbols)
        {
            let now = built_from(&again, &entry, &scored_before);
            if matches!(&now, Built::Scored { matched, out_of, broke, .. } if broke.is_empty() && share(*matched, *out_of) > was) {
                (built, nearer) = (now, true);
            }
        }
        if !nearer {
            sm::set_alone(folder, &[next.entry], !alone);
            let _ = build(&symbols);
        }
    }
    if let Built::Failed(why) = &mut built {
        // Ahead of the errors, which the message to the model cuts at its end.
        let members = sm::members_said(folder, why);
        if !members.is_empty() {
            *why = format!("{members}\n{why}");
        }
    }
    if let Built::Failed(why) = &mut built
        && let Some(other) = failed_in_other(why, &spliced.source, &symbol)
    {
        let changed = if spliced.changed.is_empty() { String::new() } else { format!(" ({})", spliced.changed.join(", ")) };
        // Ahead of the errors, which the message to the model cuts at its end.
        *why = format!(
            "The error is in {other}, not in this function: the declarations this answer changed{changed} no longer have what {other} uses. Keep every member and parameter they had, adding to them rather than taking any away or renaming them.\n\n{why}"
        );
    }
    if let Built::Scored { broke, .. } = &mut built
        && let Some(last) = broke.last_mut()
    {
        // What it changed that they share: FDNY's models gave CString another shape in answer after
        // answer, told only which functions came out worse.
        if !spliced.changed.is_empty() {
            let changed: Vec<&str> = spliced.changed.iter().map(|k| k.strip_prefix("decl ").unwrap_or(k)).collect();
            last.push_str(&format!(" (this answer changed the shared declarations of {})", changed.join(", ")));
        }
        let _ = before.put_back();
    }
    (built, spliced.changed)
}

/// The decompiler's C for the function, as a guide: from `decompiled/` in the split's folder, or
/// decompiled now with `call` and kept there. `None` when the decompiler gives none.
pub(super) fn pseudo_c(
    call: &dyn Fn(&str, Value) -> Result<ToolOutput, ToolError>,
    split: &Split,
    next: &sm::Next,
    opened: &mut Option<PathBuf>,
) -> Option<String> {
    // The matching decompiler's, scored with the original's own compiler, before a rougher one.
    if let Some(text) = first_source(&split.folder, next.entry) {
        return Some(text);
    }
    let path = split.folder.join("decompiled").join(format!("{:x}_{}.c", next.entry, next.split_name));
    if let Ok(text) = std::fs::read_to_string(&path) {
        return Some(text);
    }
    let original = split.original.as_ref()?;
    if opened.as_ref() != Some(original) {
        call("core_target_open", json!({"path": original.display().to_string()})).ok()?;
        *opened = Some(original.clone());
    }
    let out =
        call(craft_anything_engine::tools::native_function::PSEUDOCODE_TOOL, json!({"function": format!("{:#x}", next.entry), "limit": 5000})).ok()?.to_json();
    let code = out["result"]["pseudo_code"].as_str().filter(|c| !c.trim().is_empty())?.to_string();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = craft_anything_platform::fs::write_atomic(&path, code.as_bytes());
    Some(code)
}

/// Keep a session's conversation in the project's records (`records`), for the person to read.
/// Every session is kept, a function's later ones beside its first (`<module>_<entry>.json`,
/// then `_2`, `_3`…), with what the session was (`about`: which model answered, at what level, in
/// which lane, and how it ended) in `about/` under the same name.
pub(super) fn keep_transcript(records: &Path, split: &Split, next: &sm::Next, messages: &[Msg], about: Value) {
    let dir = records.join(SESSIONS_DIR);
    let stem = format!("{}_{:x}", split.module.replace(['/', '\\', ' '], "_"), next.entry);
    let _ = std::fs::create_dir_all(dir.join(ABOUT_DIR));
    let name =
        (1..).map(|n| if n == 1 { format!("{stem}.json") } else { format!("{stem}_{n}.json") }).find(|name| !dir.join(name).exists()).unwrap_or_default();
    if let Ok(bytes) = serde_json::to_vec_pretty(messages) {
        let _ = craft_anything_platform::fs::write_atomic(&dir.join(&name), &bytes);
    }
    let mut about = about;
    about["session"] = json!(name);
    about["module"] = json!(split.module);
    about["entry"] = json!(format!("{:#x}", next.entry));
    about["function"] = json!(next.name);
    about["ended_unix"] = json!(unix_now());
    if let Ok(bytes) = serde_json::to_vec_pretty(&about) {
        let _ = craft_anything_platform::fs::write_atomic(&dir.join(ABOUT_DIR).join(&name), &bytes);
    }
}

/// Where every reply and what each answer came to are kept, a line each as it comes.
const REPLIES_DIR: &str = "replies";

/// Add a line to the function's record of replies (`replies/<module>_<entry>.jsonl`). A session's
/// transcript is written at its end and has no thinking: a pause or an error lost all of it.
fn keep_line(records: &Path, module: &str, entry: u64, mut line: Value) {
    use std::io::Write;
    line["at_unix"] = json!(unix_now());
    let dir = records.join(SESSIONS_DIR).join(REPLIES_DIR);
    let path = dir.join(format!("{}_{entry:x}.jsonl", module.replace(['/', '\\', ' '], "_")));
    let kept = std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::OpenOptions::new().create(true).append(true).open(&path))
        .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()));
    if let Err(e) = kept {
        log::warn!("a reply couldn't be kept in {}: {e}", path.display());
    }
}

/// The files a session's answers are put into as it found them (the shared declarations and the
/// function's source file) and what they are compiled with, each kept once under its content's
/// hash (`replies/files/`). They change as other answers are merged, so what an answer was built
/// with couldn't be had later.
pub(super) fn keep_files(records: &Path, folder: &Path, source: &Path) -> Value {
    let dir = records.join(SESSIONS_DIR).join(REPLIES_DIR).join("files");
    let _ = std::fs::create_dir_all(&dir);
    let kept = |path: &Path| {
        let bytes = std::fs::read(path).ok()?;
        let hash = craft_anything_evidence::sha256_hex(&bytes);
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("txt");
        let name = format!("{}.{ext}", hash.get(..20)?);
        if !dir.join(&name).is_file() {
            craft_anything_platform::fs::write_atomic(&dir.join(&name), &bytes).ok()?;
        }
        Some(name)
    };
    // The compiler and its flags, without the list of every function beside them.
    let hybrid = std::fs::read(folder.join("hybrid.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).unwrap_or_default();
    json!({
        "header": kept(&folder.join(sm::HEADER)),
        "context": kept(&folder.join("include/context.h")),
        "toolchain": kept(&folder.join("toolchain.json")),
        "source": kept(source),
        "source_file": source.file_name().map(|n| n.to_string_lossy()),
        "compiler": hybrid["compiler"],
        "extra_flags": hybrid["extra_flags"],
        "app": env!("CARGO_PKG_VERSION"),
    })
}

/// Keep one reply as it came: what the model was told, what it thought and what it said. `about`
/// is the session's (its lane, step and effort).
pub(super) fn keep_reply(records: &Path, module: &str, entry: u64, usage: &Usage, h: &Heard<'_>, about: &Value) {
    let mut line = json!({
        "kind": "reply", "model": h.model, "conversation": h.conversation, "asked": h.asked, "thinking": h.thinking,
        "reply": h.reply, "stop": h.stop, "usage": usage, "max_tokens": h.request.max_tokens, "reasoning": h.request.reasoning,
    });
    // The same in every request of a conversation, so with its first alone.
    if h.request.messages.len() == 1 {
        line["system"] = json!(h.request.system);
        line["tools"] = h.request.tools.iter().map(|t| json!({"name": t.name, "description": t.description, "schema": t.schema})).collect();
    }
    if let (Some(o), Some(a)) = (line.as_object_mut(), about.as_object()) {
        o.extend(a.clone());
    }
    keep_line(records, module, entry, line);
}

/// Keep what an answer came to beside its reply, with its whole source as it was built.
pub(super) fn keep_built(records: &Path, module: &str, entry: u64, which: &str, code: &str, built: &Built, about: &Value) {
    let result = match built {
        Built::Failed(why) => json!({"outcome": "didn't build", "why": why}),
        Built::Impossible(why) => json!({"outcome": "can't be built", "why": why}),
        Built::Scored { matched, out_of, difference, broke } => {
            json!({"outcome": if broke.is_empty() { "scored" } else { "undone" }, "matched": matched, "out_of": out_of, "difference": difference, "broke": broke})
        }
    };
    let mut line = json!({"kind": "built", "which": which, "code": code, "result": result});
    if let (Some(o), Some(a)) = (line.as_object_mut(), about.as_object()) {
        o.extend(a.clone());
    }
    keep_line(records, module, entry, line);
}

/// Keep a permuter run in the records beside the sessions (`permuter/<module>_<entry>.json`, then
/// `_2`…): where it started, what it tried and what it kept, with `about` (its lane).
pub(super) fn keep_permuter(records: &Path, split: &Split, next: &sm::Next, run: &super::permuter::Run, about: Value) {
    let dir = records.join(SESSIONS_DIR).join("permuter");
    let _ = std::fs::create_dir_all(&dir);
    let stem = format!("{}_{:x}", split.module.replace(['/', '\\', ' '], "_"), next.entry);
    let name =
        (1..).map(|n| if n == 1 { format!("{stem}.json") } else { format!("{stem}_{n}.json") }).find(|name| !dir.join(name).exists()).unwrap_or_default();
    let mut v = json!({"module": split.module, "entry": format!("{:#x}", next.entry), "function": next.name, "ended_unix": unix_now(), "run": run});
    if let (Some(o), Some(a)) = (v.as_object_mut(), about.as_object()) {
        o.extend(a.clone());
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&v) {
        let _ = craft_anything_platform::fs::write_atomic(&dir.join(name), &bytes);
    }
}

/// How many answers the function has had in its sessions of the kind `step` ("first session"), by
/// its replies: a pause cuts one short, and begun again from nothing at each, FDNY's sub_4647d0 had
/// twenty for its eight. The decompiler's version isn't one.
pub(super) fn answers_had(records: &Path, module: &str, entry: u64, step: &str) -> u32 {
    let path = records.join(SESSIONS_DIR).join(REPLIES_DIR).join(format!("{}_{entry:x}.jsonl", module.replace(['/', '\\', ' '], "_")));
    let kept = std::fs::read_to_string(path).unwrap_or_default();
    let had = kept
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["kind"] == "built" && v["step"] == step && v["which"].as_str().is_some_and(|w| w.contains("answer ")))
        .count();
    u32::try_from(had).unwrap_or(u32::MAX)
}

/// Whether the permuter has already made all `passes` of its rewrites of the source that scored
/// `score`: after a pause it would make the same ones again.
pub(super) fn permuted_already(records: &Path, module: &str, entry: u64, score: (u64, u64), passes: u32) -> bool {
    let stem = format!("{}_{entry:x}", module.replace(['/', '\\', ' '], "_"));
    let names = (1..).map(|n| if n == 1 { format!("{stem}.json") } else { format!("{stem}_{n}.json") });
    let runs = names.map_while(|n| std::fs::read(records.join(SESSIONS_DIR).join("permuter").join(n)).ok());
    runs.filter_map(|b| serde_json::from_slice::<Value>(&b).ok())
        .any(|v| v["run"]["to"] == json!([score.0, score.1]) && v["run"]["passes"].as_u64().is_some_and(|p| p >= u64::from(passes)))
}

/// The most earlier answers a brief tells of, how much of each one's difference, and how many are kept.
const TRIED_SHOWN: usize = 8;
const TRIED_BYTES: usize = 900;
const TRIED_KEPT: usize = 200;

/// An answer that was built and scored, as every later session of the function is told of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Scored {
    /// Its definition, after any helpers of its own.
    code: String,
    matched: u64,
    out_of: u64,
}

fn tried_file(records: &Path, module: &str, entry: u64) -> PathBuf {
    records.join(SESSIONS_DIR).join("tried").join(format!("{}_{entry:x}.json", module.replace(['/', '\\', ' '], "_")))
}

fn read_tried(path: &Path) -> Vec<Scored> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Keep what an answer came to, the moment it's scored: a conversation that started over, and the
/// next after a pause, began from the brief alone, and FDNY's model gave sub_49e790 the same three
/// versions in every one of them.
pub(super) fn keep_tried(records: &Path, module: &str, entry: u64, names: &[String; 3], code: &str, built: &Built) {
    let Built::Scored { matched, out_of, broke, .. } = built else { return };
    if !broke.is_empty() {
        return;
    }
    let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    let Ok(answer) = sm::parse_answer(code, &wanted) else { return };
    let mut parts: Vec<&str> = answer.declarations.iter().filter(|(_, t)| sm::is_helper(t)).map(|(_, t)| t.as_str()).collect();
    parts.push(&answer.definition);
    let code = parts.join("\n\n");
    let path = tried_file(records, module, entry);
    let mut all = read_tried(&path);
    if all.iter().any(|t| t.code == code) {
        return;
    }
    all.push(Scored { code, matched: *matched, out_of: *out_of });
    // The oldest go first once there are too many.
    let over = all.len().saturating_sub(TRIED_KEPT);
    all.drain(..over);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&all) {
        let _ = craft_anything_platform::fs::write_atomic(&path, &bytes);
    }
}

/// The most of a function's other answers the permuter starts from.
const OTHERS: usize = 2;

/// The source of a function's answers that came near a match, the nearest first and the newest of
/// those alike, one for each score: more of one score were most often one answer again.
fn near_answers(records: &Path, module: &str, entry: u64) -> Vec<String> {
    let mut all = read_tried(&tried_file(records, module, entry));
    all.retain(|t| t.matched < t.out_of && share(t.matched, t.out_of) >= NEAR);
    all.reverse();
    all.sort_by(|a, b| share(b.matched, b.out_of).total_cmp(&share(a.matched, a.out_of)));
    all.dedup_by_key(|t| (t.matched, t.out_of));
    all.into_iter().take(OTHERS).map(|t| t.code).collect()
}

/// What earlier answers changed in `current` (the C the brief gives) and came to: the closest
/// ones, the newest first among equals. Empty when there is nothing to tell.
pub(super) fn tried_text(records: &Path, module: &str, entry: u64, current: Option<&str>) -> String {
    let Some(current) = current else { return String::new() };
    let now = current.trim();
    let mut all = read_tried(&tried_file(records, module, entry));
    all.retain(|t| t.code.trim() != now);
    all.reverse();
    all.sort_by(|a, b| share(b.matched, b.out_of).total_cmp(&share(a.matched, a.out_of)));
    let mut told = String::new();
    for t in &all {
        let changed = super::permuter::diff(now, t.code.trim());
        // One that is another function altogether tells nothing of this one.
        if changed.trim().is_empty() || changed.len() > 4 * TRIED_BYTES {
            continue;
        }
        told.push_str(&format!("{} of {}:\n```diff\n{}\n```\n", t.matched, t.out_of, cut(&changed, TRIED_BYTES)));
        if told.matches("```diff").count() >= TRIED_SHOWN {
            break;
        }
    }
    if told.is_empty() {
        return told;
    }
    format!(
        "\nWhat earlier answers changed in the C above, and how many instructions each matched (- the C above, + the answer). Don't give one of these again. Where several ways of writing the same lines have been tried and none is right, the answer isn't among them: write those lines in a way that isn't here.\n{told}\nThose are parts of it only. Answer with the whole function, from its declarations and its first line, with its variables, to its last brace, and no + or - before a line."
    )
}

/// What a second session is told of the tools it has: from the second try at a function on, why
/// the compiler chose otherwise is worth more than another guess.
pub(super) fn look_first(attempts: u32) -> String {
    let looks = looks_for(attempts);
    format!(
        "\nBefore writing another version, find out why the compiler made other instructions where yours differ from the original's: you have the original's own compiler to look inside. native_compiler_compare takes two small sources, alike but for one thing, and shows where in the compiler they part and what decided it: start there, with the piece of this function that differs written two ways, not the whole function. Its answer names the place that decided: read on there before comparing another pair, native_compiler_watch for the values it decided by and native_compiler_explore for the function's code. Those two are free; you have {looks} comparisons for the whole session, at most 3 before each answer, so make each settle something, then answer and see whether you read it right. Hold both sides of a comparison against the original's instructions, not only against each other: when neither side makes them, stop comparing those two and try a third way. When you learn a rule of the compiler's that would hold for other functions too, keep it with native_match_note, in a line, with how you found it. Then answer with the function's source as always.\n"
    )
}

/// What ends a second session's first message.
pub(super) const START_FROM_IT: &str = "\nIts C so far, above, is the best so far, with every difference from the original listed after it. Start from it, and change what the differences point to. The decompiler writes out in full what the compiler put in place, so lines that come again and again in a function (the same fields copied, the same check) were probably a small inline function, a macro or a class's operator in the author's source: when no way of writing them out matches, write them as one, and vary how it is written.";

/// What a function's second session is told after its brief: where the first left off (`first`:
/// its best, when one scored; `had_first`: whether it ran in this cycle), what the permuter kept
/// and what didn't help, and the declarations that differ from the first session's (`before`, `now`).
pub(super) fn second_pass_text(first: Option<(u64, u64)>, had_first: bool, permuted: Option<&super::permuter::Run>, before: &str, now: &str) -> String {
    let mut t = String::from("\nThis is the function's second session.");
    t.push_str(&match (first, had_first) {
        (Some((m, o)), true) => format!(" Its first session's best answer came to {m} of {o} instructions."),
        (Some((m, o)), false) => format!(" An earlier session left it at {m} of {o} instructions."),
        (None, _) => " Its first session had no answer that built and scored.".to_string(),
    });
    match permuted {
        Some(run) => {
            let kept = run.kept();
            if kept.is_empty() {
                t.push_str(&format!(" Since then, the permuter made {} mechanical rewrites of that C, building each, and none matched more.", run.passes));
            } else {
                t.push_str(&format!(
                    " Since then, the permuter made {} mechanical rewrites of that C, building each, and kept {}, taking it to {} of {}:\n",
                    run.passes,
                    kept.len(),
                    run.to.0,
                    run.to.1
                ));
                for k in &kept {
                    t.push_str(&format!("- {}: {}\n", k.kind.name(), k.said));
                }
                t.push_str(&format!("The C it came to, against the first session's (- that, + now):\n```diff\n{}\n```\n", cut(&run.changes, 4_000)));
            }
            let unhelpful = run.unhelpful_summary();
            if !unhelpful.is_empty() {
                t.push_str(&format!(
                    "\nWhat the permuter tried that didn't help, by kind (the instructions it didn't change come from something else in the C):\n{unhelpful}\n"
                ));
            }
        }
        None => t.push_str(" The permuter didn't run on it."),
    }
    let changed = super::permuter::diff(before, now);
    if before != now && !changed.trim().is_empty() {
        t.push_str(&format!(
            "\nThe declarations in place now differ from those the first session was given (- then, + now):\n```\n{}\n```\n",
            cut(&changed, 3_000)
        ));
    }
    t
}

/// Seconds since 1970, for the records' order.
pub(super) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What each session was, beside its conversation.
const ABOUT_DIR: &str = "about";

/// Append one line to the swarm's record of the lead's merge decisions.
pub(super) fn log_merge(records: &Path, line: Value) {
    use std::io::Write;
    let dir = records.join(SESSIONS_DIR);
    let _ = std::fs::create_dir_all(&dir);
    let mut line = line;
    line["at_unix"] = json!(unix_now());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("merges.jsonl")) {
        let _ = writeln!(f, "{line}");
    }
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
            Round::Ran(done) => {
                // A step's round is committed as it ends, so this has only what matching changed.
                self.commit(ws, done.lines().next().unwrap_or("Matched functions"));
                Ok(done)
            }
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
        let counted_before = scored_as(&split.folder) < SCORING && !scored_now(&split.folder).is_empty();
        if !(interrupted || counted_before || sm::unscored(&split.folder)) || !self.seen.insert(format!("rescored:{}", split.folder.display())) {
            return;
        }
        self.emit(RunEvent::Agent(AgentEvent::Status {
            text: format!("Small model mode: {}'s scores aren't its files' as they are now, so it is built and scored again first.", split.module),
        }));
        let say = |text: String| self.emit(RunEvent::Agent(AgentEvent::Status { text }));
        // Those that don't match as they are compiled now may the other way.
        if counted_before {
            for entry in scored_now(&split.folder).keys().filter_map(|e| u64::from_str_radix(e.trim_start_matches("0x"), 16).ok()) {
                if let Ok(Some(next)) = sm::next_function(&split.folder, &|e| e != entry)
                    && next.in_c
                    && let Some(code) = sm::brief(&split.folder, &next).ok().and_then(|b| b.current)
                    && let Some(alone) = sm::other_way(&split.folder, &next, &code)
                {
                    sm::set_alone(&split.folder, &[entry], alone);
                }
            }
        }
        let mut params = json!({"folder": split.folder.display().to_string()});
        // One that doesn't link leaves the rest unbuilt, and every later answer's build with it, so
        // it goes back to assembly, its source kept, and has a session as the others do: FDNY's
        // Genesis.dll had built nothing since an earlier builder's one function in it.
        for _ in 0..UNLINKED {
            let built = match self.call("native_reasm_hybrid", params.clone()) {
                Ok(out) => out.to_json()["result"].clone(),
                Err(e) => {
                    say(format!("Small model mode: {} couldn't be scored again: {}", split.module, e.message));
                    return;
                }
            };
            let which = unlinked(&built, &scored_now(&split.folder));
            if which.is_empty() {
                if counted_before && built["built"] != false {
                    count_anew(&split.folder);
                }
                return;
            }
            say(format!(
                "Small model mode: {} in {} uses names nothing defines, so {} doesn't link: it goes back to the original's assembly until its turn. Its source is kept.",
                which.join(", "),
                split.module,
                split.module
            ));
            params["remove"] = json!(which);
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
        // The whole program comes first: built, checked, tested and readable. Then each function's match.
        if let Some(round) = self.stage_round(ws, small, &splits)? {
            return Ok(round);
        }
        if !small.workers.is_empty() {
            return self.swarm_round(ws, small, &splits);
        }
        for split in &splits {
            self.permute_kept(ws, split);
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
                let library: Vec<u64> = older.iter().copied().filter(|e| record.get(&format!("{e:#x}")).is_some_and(|t| t.brief < LIBRARY_BRIEF)).collect();
                let mut again = sm::call_other_libraries(&split.folder, &library);
                let unchecked: Vec<u64> = older.iter().copied().filter(|e| record.get(&format!("{e:#x}")).is_some_and(|t| t.brief < CHECK_BRIEF)).collect();
                again.extend(sm::check_their_stack(&split.folder, &unchecked));
                again.extend(sm::explained(&split.folder, &older));
                // Those near a match go first: they are the likeliest to come to one.
                let near: BTreeSet<u64> =
                    older.iter().copied().filter(|e| record.get(&format!("{e:#x}")).is_some_and(|t| t.brief < NEAR_BRIEF && left_near(t))).collect();
                if !near.is_empty()
                    && let Some(next) = sm::next_function(&split.folder, &|e| !near.contains(&e))?
                {
                    picked = Some((split.clone(), next));
                    break;
                }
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
    pub(super) fn small_model_over(&self, splits: &[Split], attempts: u32) -> ToolError {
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

    /// The permuter over a function's kept C: small rewrites that say the same, each compiled by
    /// itself, with no model. What it finds better stands only when the whole program's build says
    /// so. Whether it ran.
    fn small_model_permute(&self, ws: &Workspace, split: &Split, entry: u64, label: &str, tried: &mut Tried) -> bool {
        use super::permuter;
        use craft_anything_engine::tools::reasm_tools::{quick::Quick, shuffle};
        let folder = &split.folder;
        let Ok(Some(next)) = sm::next_function(folder, &|e| e != entry) else { return false };
        let (Some(from), Some(source), true) = (next.score, next.source.clone(), next.in_c && next.entry == entry) else { return false };
        let Ok(brief) = sm::brief(folder, &next) else { return false };
        let Some(code) = brief.current.clone() else { return false };
        let stop = self.stop.clone();
        let quick = match Quick::open(folder, &next, PERMUTER_WORKERS, std::sync::Arc::new(move || stop.is_cancelled())) {
            Ok(q) => q,
            Err(e) => {
                log::warn!("small model mode's permuter couldn't compile {label} by itself: {}", e.message);
                return false;
            }
        };
        let say = |text: String| self.emit(RunEvent::Agent(AgentEvent::Status { text }));
        say(format!("Small model mode: {label}: trying small rewrites of its best ({} of {}), without the model…", from.0, from.1));
        let at_start = sm::Saved::take(folder, &source);
        let names = [brief.symbol.clone(), next.name.clone(), next.split_name.clone()];
        let declarations = craft_anything_engine::tools::reasm_tools::shared::text(folder);
        // What the compiler puts into it is its C too, though matched.h has it.
        let mut code = sm::with_inline(&declarations, &code);
        let mut start = from;
        let built = std::cell::Cell::new(false);
        let mut build = |c: &str| {
            built.set(true);
            let _ = at_start.put_back();
            self.small_model_build(folder, &mut next.clone(), &source, &sm::without_given(&declarations, c), &names).0
        };
        // What is known to be wrong is put right first.
        if let Some(named) = brief.first_difference.as_ref().and_then(|d| sm::with_array_start(folder, d, &code))
            && let Built::Scored { matched, out_of, broke, .. } = build(&named)
            && broke.is_empty()
            && share(matched, out_of) > share(from.0, from.1)
        {
            say(format!("Small model mode: {label}: an array it named at one of its fields was named at its start, {matched} of {out_of}."));
            (code, start) = (named, (matched, out_of));
        }
        let run = permuter::run(
            &code,
            start,
            &names,
            craft_anything_engine::workspace::DEFAULT_PERMUTER_PASSES,
            &mut permuter::Rng::new(entry),
            permuter::Hooks {
                reorder: left_over(folder, entry).as_deref().is_some_and(shuffle::order_decides),
                declarations: &declarations,
                quick: Some(permuter::QuickScore { workers: quick.workers(), score: &|c: &str, worker: usize| quick.score(c, worker) }),
                build: &mut build,
                stop: &|| self.quiet.load(Ordering::SeqCst) || self.stop.is_cancelled(),
                kept: &mut |t: &permuter::Tried| {
                    if let Some((m, o)) = t.score {
                        say(format!("Small model mode: {label}: a rewrite was kept ({}: {}), {m} of {o}.", t.kind.name(), t.said));
                    }
                },
            },
        );
        keep_permuter(&ws.records_dir(), split, &next, &run, json!({"lane": "lead"}));
        // The best in place as the whole program's build has it, or the files as they were.
        let better = run.code.as_deref().filter(|_| share(run.to.0, run.to.1) > share(start.0, start.1)).or((start != from).then_some(code.as_str()));
        let now = better.map(build);
        match now {
            Some(Built::Scored { matched, out_of, broke, .. }) if broke.is_empty() && share(matched, out_of) > share(from.0, from.1) => {
                tried.best = Some((matched, out_of));
                if matched == out_of {
                    tried.outcome = "matched".into();
                }
            }
            _ if built.get() => {
                let _ = at_start.put_back();
                let _ = self.call("native_reasm_hybrid", json!({"folder": folder.display().to_string()}));
            }
            _ => {}
        }
        // Stopped in the middle, it has its turn again.
        let stopped = self.quiet.load(Ordering::SeqCst) || self.stop.is_cancelled();
        tried.permuted = tried.best.or(Some(from)).filter(|_| !stopped);
        tried.permuter = PERMUTER;
        let (m, o) = tried.best.unwrap_or(from);
        say(format!("Small model mode: {label}: {} rewrites tried, from {} of {} to {m} of {o}.", run.passes, from.0, from.1));
        true
    }

    /// The permuter from another answer than the C a function is kept with (`tried`, its best):
    /// one near a match that scored no more can still be the one to finish. FDNY's sub_10003be0 had
    /// 117 of 125 with a structure's wrong member compared, and an answer's 116 with the right one,
    /// which small rewrites took to 119. In place when it comes to more; else the files are as they
    /// were. What it came to, when more.
    fn polish_another(&self, ws: &Workspace, split: &Split, entry: u64, label: &str, code: &str, tried: &Tried) -> Option<Tried> {
        let folder = &split.folder;
        let ahead = tried.best?;
        let stopped = || self.quiet.load(Ordering::SeqCst) || self.stop.is_cancelled();
        let next = sm::next_function(folder, &|e| e != entry).ok()?.filter(|n| n.entry == entry && !stopped())?;
        let source = next.source.clone()?;
        let symbol = sm::parse_answer(code, &[next.name.as_str(), next.split_name.as_str()]).ok()?.symbol;
        let names = [symbol, next.name.clone(), next.split_name.clone()];
        let at_start = sm::Saved::take(folder, &source);
        // Closed in the middle, the files go back to the C that was ahead.
        let in_flight = in_flight_dir(ws);
        let _ = at_start.keep(&in_flight);
        let mut more = None;
        if let Built::Scored { matched, out_of, broke, .. } = self.small_model_build(folder, &mut next.clone(), &source, code, &names).0
            && broke.is_empty()
        {
            let mut of_it = Tried { best: Some((matched, out_of)), ..tried.clone() };
            self.small_model_permute(ws, split, entry, &format!("{label}, from another answer"), &mut of_it);
            more = of_it.best.filter(|(m, o)| share(*m, *o) > share(ahead.0, ahead.1)).map(|_| of_it);
        }
        if more.is_none() {
            let _ = at_start.put_back();
            let _ = self.call("native_reasm_hybrid", json!({"folder": folder.display().to_string()}));
        }
        let _ = std::fs::remove_dir_all(&in_flight);
        more
    }

    /// Each function kept at a best that the permuter hasn't had: given to it before the model's
    /// next session.
    fn permute_kept(&self, ws: &Workspace, split: &Split) {
        let mut record = read_record(&split.folder);
        let due: Vec<String> =
            record.iter().filter(|(_, t)| t.outcome == "best kept" && t.best.is_some() && !permuter_had(t)).map(|(e, _)| e.clone()).collect();
        for e in due {
            if self.quiet.load(Ordering::SeqCst) || self.stop.is_cancelled() {
                return;
            }
            let (Ok(entry), Some(mut t)) = (u64::from_str_radix(e.trim_start_matches("0x"), 16), record.get(&e).cloned()) else { continue };
            let label = format!("{} ({e})", t.name);
            let before = t.permuter;
            if !self.small_model_permute(ws, split, entry, &label, &mut t) {
                // Not one it can work on: it isn't asked again.
                (t.permuted, t.permuter) = (t.best, PERMUTER);
            }
            // Those of its answers that came near too, once.
            if left_near(&t) && before < PERMUTER {
                for code in near_answers(&ws.records_dir(), &split.module, entry) {
                    if let Some(more) = self.polish_another(ws, split, entry, &label, &code, &t) {
                        t = more;
                    }
                }
                if self.quiet.load(Ordering::SeqCst) || self.stop.is_cancelled() {
                    // Stopped in the middle, they have their turn again.
                    (t.permuted, t.permuter) = (None, before);
                }
            }
            record.insert(e, t);
            if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
                let _ = craft_anything_platform::fs::write_atomic(&split.folder.join(RECORD), &bytes);
            }
        }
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
        let straight = small.slot.model.keeps_thinking_level() && answers_straight(&tried, &record);
        let level = if straight { Some(crate::model::Effort::None) } else { small.level };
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
        let records = ws.records_dir();
        let text = brief_text(&brief, &split.module, &first, small.attempts) + &tried_text(&records, &split.module, next.entry, brief.current.as_deref());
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
        let about_line =
            json!({"lane": "lead", "backend": backend, "effort": level.unwrap_or(effort).as_str(), "files": keep_files(&records, &folder, &source)});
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
                let (mut built, own) = self.small_model_build(&folder, &mut this, &source, code, &names);
                if let Built::Scored { difference: Some(d), .. } = &mut built {
                    sm::say_reached(d, &brief.reached);
                }
                keep_tried(&records, &split.module, next.entry, &names, code, &built);
                keep_built(&records, &split.module, next.entry, &which, code, &built, &about_line);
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
            let mut heard = |u: &Usage, h: &Heard<'_>| {
                pause();
                keep_reply(&records, &split.module, next.entry, u, h, &about_line);
                usage_seen.push((*u, h.model.to_string()));
            };
            let (feed, tx, wake) = (self.feed.clone(), self.tx.clone(), self.wake.clone());
            let say = move |text: String| emit_event(&feed, &tx, &wake, RunEvent::Agent(AgentEvent::Status { text }));
            let stall = small.slot.stall.unwrap_or(crate::agent::STALL_LIMIT);
            let wait = Wait { name: &backend, stall, say: &say };
            let mut start_over = |s: &StartOver<'_>| start_over_text(&brief, &split.module, &more, s, &records);
            let hands = Hands {
                build: &mut build,
                look_up: &look_up,
                heard: &mut heard,
                language,
                first: decompiled.as_deref(),
                found: Some(found),
                look: None,
                start: next.score.filter(|_| next.in_c),
                start_over: &mut start_over,
                wait,
            };
            session(small.slot.model.as_mut(), effort, level, &text, attempts, &stop, hands)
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
        // One told not to think says nothing of how it goes when it does.
        if !straight {
            tried.thought_out = Some(ended.ran_out);
        }
        let about = json!({
            "lane": "lead",
            "backend": backend,
            "model": usage_seen.last().map(|(_, m)| m.clone()),
            "effort": level.unwrap_or(effort).as_str(),
            "answers": ended.answers,
            "repeats": ended.repeats,
            "stalls": ended.stalls,
            "matched": ended.matched,
            "best": ended.best,
            "impossible": ended.impossible,
        });
        self.keep_session_transcript(ws, split, next, &ended.messages, about);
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
            let its_own = best.as_ref().filter(|_| share(m, o) >= NEAR).map(|(_, _, code)| code.clone());
            match its_own.and_then(|code| self.polish_another(ws, split, next.entry, &label, &code, &tried)) {
                Some(of_it) => {
                    tried = of_it;
                    let (m, o) = tried.best.unwrap_or((m0, o0));
                    format!("{label}: small rewrites of its best answer came to {m} of {o} instructions, more than the {m0} of {o0} its C had, so that is kept")
                }
                None => {
                    format!(
                        "{label}: its answers came to at most {m} of {o} instructions, no better than the {m0} of {o0} its C already had, so that C was kept"
                    )
                }
            }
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
        let permuted = tried.outcome == "best kept" && !permuter_had(&tried) && self.small_model_permute(ws, split, next.entry, &label, &mut tried);
        // Kept without matching, and only registers or stack slots differ: the locals' order is
        // tried by the harness, not the model (see native_match_shuffle).
        if tried.outcome == "best kept"
            && !permuted
            && let Some(kind) = left_over(&folder, next.entry)
            && craft_anything_engine::tools::reasm_tools::shuffle::order_decides(&kind)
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

    fn small_model_build(&self, folder: &Path, next: &mut sm::Next, source: &Path, code: &str, names: &[String; 3]) -> (Built, Option<String>) {
        build_answer(&|tool, params| self.call(tool, params), folder, next, source, code, names)
    }

    /// The decompiler's C for the function, as a guide: from `decompiled/` in the split's folder,
    /// or decompiled now and kept there. `None` when the decompiler gives none.
    fn small_model_pseudo(&self, split: &Split, next: &sm::Next, opened: &mut Option<PathBuf>) -> Option<String> {
        pseudo_c(&|tool, params| self.call(tool, params), split, next, opened)
    }

    /// Keep a session's conversation in the project's records, for the person to read.
    fn keep_session_transcript(&self, ws: &Workspace, split: &Split, next: &sm::Next, messages: &[Msg], about: Value) {
        keep_transcript(&ws.records_dir(), split, next, messages, about);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{StopReason, TurnResult};
    use std::sync::Arc;

    /// A session's later requests carry what the model thought, the newest that fits.
    #[test]
    fn a_session_sends_back_what_its_model_thought() {
        let said = |thinking: &str, sends: bool| {
            let mut m = Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "int f(void);".into() }] };
            remember(&mut m, thinking, sends);
            m
        };
        let sent = |m: &Msg| crate::openai::messages_json(m, false)[0].get("reasoning_content").cloned();
        assert_eq!(sent(&said("the loop counts down", true)), Some(json!("the loop counts down")));
        assert!(sent(&said("the loop counts down", false)).is_none() && sent(&said(" ", true)).is_none());
        let mut messages = vec![said("old", true), said(&"x".repeat(THINKING_KEPT - 3), true), said("new", true)];
        forget_oldest_thinking(&mut messages);
        assert!(sent(&messages[0]).is_none() && sent(&messages[1]).is_some() && sent(&messages[2]) == Some(json!("new")));
    }

    /// A cut-off answer is asked again with the end of its thinking, from the start of a line.
    #[test]
    fn a_cut_off_answer_is_given_its_thinking_back() {
        let long = format!("first idea\n{}\nthe loop counts down — so", "é\n".repeat(THOUGHT_BYTES));
        let text = cut_off_text(&long, "cpp");
        assert!(text.contains("the loop counts down — so\n</thinking>") && !text.contains("first idea") && text.contains("```cpp"));
        assert!(text.len() < THOUGHT_BYTES + 1024);
        assert!(cut_off_text("short", "c").contains("<thinking>\nshort\n") && !cut_off_text(" ", "c").contains("<thinking>"));
    }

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
        fn turn(&mut self, req: &TurnRequest<'_>, on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            on(crate::model::Delta::Thinking("Let me ".into()));
            on(crate::model::Delta::Thinking("think.".into()));
            self.seen.lock().unwrap_or_else(PoisonError::into_inner).push(req.messages.to_vec());
            self.efforts.lock().unwrap_or_else(PoisonError::into_inner).push(req.reasoning);
            assert!(req.tools.is_empty(), "a session offers no tools");
            let text = if self.answers.is_empty() { "nothing".to_string() } else { self.answers.remove(0) };
            // An empty answer is one cut off at the token limit while still thinking, and one whose
            // fence isn't closed is cut off in its source.
            let stop = if text.is_empty() || text.matches("```").count() % 2 == 1 { StopReason::MaxTokens } else { StopReason::EndTurn };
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

    /// Ends its turn while still thinking: the answer comes as thinking, after a draft.
    struct AnswersInThinking(Scripted);

    impl ChatModel for AnswersInThinking {
        fn turn(&mut self, req: &TurnRequest<'_>, on: &mut dyn FnMut(crate::model::Delta), stop: &Stop) -> Result<TurnResult, ToolError> {
            let mut r = self.0.turn(req, on, stop)?;
            on(crate::model::Delta::Thinking(format!("{}So:\n{}", c("int draft(void) { return 0; }"), r.message.text())));
            r.message.blocks.clear();
            Ok(r)
        }
        fn model(&self) -> String {
            self.0.model()
        }
        fn keeps_thinking_level(&self) -> bool {
            self.0.keeps_thinking_level()
        }
    }

    /// A finished function in the thinking of an empty reply is the answer: it is built, and the
    /// conversation goes on from it. Thinking that ends in words is no answer.
    #[test]
    fn a_function_left_in_the_thinking_is_the_answer() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answers = vec![c("int f(void) { return 1; }"), "No source yet.".to_string(), c("int f(void) { return 2; }")];
        let mut model = AnswersInThinking(Scripted { answers, seen: seen.clone(), efforts: Arc::default(), keeps_level: false });
        let mut built = Vec::new();
        let mut build = |_: Which, code: &str| {
            built.push(code.trim().to_string());
            Built::Scored { matched: 3 * built.len() as u64, out_of: 6, difference: None, broke: Vec::new() }
        };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: lookup::language("C"),
            first: None,
            found: None,
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 4, &Stop::default(), hands).unwrap();
        assert!(ended.matched && ended.answers == 3, "{} answers", ended.answers);
        assert_eq!(built, ["int f(void) { return 1; }", "int f(void) { return 2; }"]);
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(seen[1].iter().any(|m| m.role == Speaker::Assistant && m.text().contains("return 1;")), "{:?}", seen[1]);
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
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: wait(),
        };
        let ended = session(&mut Silent { silent: 1 }, crate::model::Effort::default(), None, "Write f.", 2, &Stop::default(), hands).unwrap();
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
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: wait(),
        };
        let err = session(&mut Silent { silent: 10 }, crate::model::Effort::default(), None, "Write f.", 2, &Stop::default(), hands).unwrap_err();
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
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", attempts, &Stop::default(), hands).unwrap();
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

    /// An answer cut off at the token limit, before any C or partway through it, is asked for again
    /// without using up one of the session's answers, a couple of times; half a C isn't built.
    #[test]
    fn an_answer_cut_off_before_its_c_doesnt_use_up_an_answer() {
        let mut build = |_: Which, _: &str| Built::Scored { matched: 10, out_of: 10, difference: None, broke: Vec::new() };
        let half = "```c\nint g(void);\nint f(void) { return".to_string();
        let (ended, seen) = run(vec![String::new(), half, c("int f(void) { return 1; }")], 1, &mut build);
        assert!(ended.matched && ended.answers == 1, "{ended:?}");
        assert!(seen[1].last().unwrap().text().contains("ran out of room") && ended.ran_out);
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
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        session(&mut model, Effort::High, None, "Write f.", 3, &Stop::default(), hands).unwrap();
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
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        session(&mut model, Effort::Low, None, "Write f.", 3, &Stop::default(), hands).unwrap();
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
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|s| said.lock().unwrap_or_else(PoisonError::into_inner).push(s) },
        };
        session(&mut model, Effort::Low, None, "Write f.", 4, &Stop::default(), hands).unwrap();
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
            look: None,
            start: Some((7, 9)),
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 3, &Stop::default(), hands).unwrap();
        assert_eq!(ended.best, Some((8, 9)));
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let told: Vec<String> = seen.iter().skip(1).map(|m| m.last().unwrap().text()).collect();
        assert!(told[0].contains("5 of 9 instructions match (the best so far: 7 of 9)") && !told[1].contains("best so far"), "{told:?}");
    }

    /// An answer that left every difference where it was is told so, and one that moved any isn't.
    #[test]
    fn an_answer_that_moves_no_difference_is_told_so() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answers = (1..6).map(|n| c(&format!("int f(void) {{ return {n}; }}"))).collect();
        let mut model = Scripted { answers, seen: seen.clone(), efforts: Arc::default(), keeps_level: false };
        let mut later = vec!["ret", "ret", "nop", "nop"].into_iter();
        let mut build = |_: Which, _: &str| {
            let d = json!({"index": 1, "original": ["push esi"], "rebuild": ["push edi"], "later": [{"original": ["pop esi"], "rebuild": [later.next().unwrap_or("nop")]}]});
            Built::Scored { matched: 5, out_of: 9, difference: Some(d), broke: Vec::new() }
        };
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: lookup::language("C"),
            first: None,
            found: None,
            look: None,
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        session(&mut model, crate::model::Effort::default(), None, "Write f.", 4, &Stop::default(), hands).unwrap();
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let told: Vec<bool> = seen.iter().skip(1).map(|m| m.last().unwrap().text().contains("instruction for instruction")).collect();
        assert_eq!(told, [false, true, false]);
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

    /// The lookups between two answers have a limit, not the session's: one past it is still
    /// answered but uses up an answer, and source opens them again.
    #[test]
    fn a_lookup_past_the_limit_is_still_answered() {
        let mut build = |_: Which, _: &str| Built::Scored { matched: 4, out_of: 10, difference: None, broke: Vec::new() };
        let look = || "LOOKUP: sub_10".to_string();
        let mut answers: Vec<String> = (0..LOOKUPS).map(|_| look()).collect();
        answers.extend([c("int f(void) { return 1; }"), look(), c("int f(void) { return 2; }")]);
        let (ended, seen) = run(answers, 2, &mut build);
        assert_eq!(ended.answers, 2, "none was an answer: {ended:?}");
        assert!(seen.last().unwrap().iter().rev().find(|m| m.role == Speaker::User).unwrap().text().contains("int sub_10(void)"));

        let mut answers: Vec<String> = (0..=LOOKUPS).map(|_| look()).collect();
        answers.push(c("int f(void) { return 1; }"));
        let (ended, seen) = run(answers, 2, &mut build);
        let told = seen.last().unwrap().last().unwrap().text();
        assert!(ended.answers == 2 && told.contains("int sub_10(void)") && !told.contains("no ```c block"), "{told}");
    }

    /// A session with tools calls them between its answers, none of which a call uses up; past its
    /// last look it is told to answer, and one that never does still ends.
    #[test]
    fn a_session_looks_in_the_compiler_between_answers() {
        struct Looks {
            calls: u32,
            seen: Vec<Vec<Msg>>,
        }
        impl ChatModel for Looks {
            fn turn(&mut self, req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
                self.seen.push(req.messages.to_vec());
                assert_eq!(req.tools.len(), 1);
                let block = if self.calls > 0 {
                    self.calls -= 1;
                    Block::ToolUse { id: format!("c{}", self.seen.len()), name: "native_compiler_compare".into(), input: json!({"a": ["x"]}) }
                } else {
                    Block::Text { text: c("int f(void) { return 1; }") }
                };
                let message = Msg { role: Speaker::Assistant, blocks: vec![block] };
                Ok(TurnResult { message, stop: StopReason::ToolUse, usage: Usage::default(), model: "m".into(), follow_up: None })
            }
            fn model(&self) -> String {
                "looks".into()
            }
        }
        let go = |calls: u32| {
            let mut model = Looks { calls, seen: Vec::new() };
            let mut called = 0;
            let mut call = |name: &str, input: Value| {
                called += 1;
                if called == 2 { Err("no such place".to_string()) } else { Ok(format!("{name} saw {input}")) }
            };
            let mut build = |_: Which, _: &str| Built::Scored { matched: 9, out_of: 9, difference: None, broke: Vec::new() };
            let tools = vec![crate::model::ToolDef { name: "native_compiler_compare".into(), description: String::new(), schema: json!({"type": "object"}) }];
            let hands = Hands {
                build: &mut build,
                look_up: &|n| n.to_string(),
                heard: &mut |_, _| {},
                language: lookup::language("C"),
                first: None,
                found: None,
                look: Some(Look { tools, keeps: "native_match_note", follows: &["native_compiler_watch"], call: &mut call }),
                start: None,
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 2, &Stop::default(), hands).unwrap();
            (ended, called, model.seen)
        };
        let (ended, called, seen) = go(2);
        assert!(ended.matched && (ended.answers, ended.looks, called) == (1, 1, 2), "{ended:?}");
        let results: Vec<(String, bool)> = seen[2]
            .iter()
            .flat_map(|m| &m.blocks)
            .filter_map(|b| if let Block::ToolResult { content, is_error, .. } = b { Some((content.clone(), *is_error)) } else { None })
            .collect();
        assert!(results[0].0.contains("compare saw") && !results[0].1 && results[1].0.starts_with("no such place\n") && results[1].1, "{results:?}");
        let told = look_text(&json!({"deciding_function": "int f()\n{\n}".repeat(9), "summary": "They part at 0x10.", "none": null}));
        assert!(told.starts_with("summary: They part at 0x10.\ndeciding_function: int f()\n{"), "{told}");
        // Three before an answer, then it is told to give one; that costs none of its answers.
        let results = |seen: &[Vec<Msg>]| {
            seen.last()
                .unwrap()
                .iter()
                .flat_map(|m| &m.blocks)
                .filter_map(|b| if let Block::ToolResult { content, .. } = b { Some(content.clone()) } else { None })
                .collect::<Vec<_>>()
        };
        // The second look fails, so a fourth call is the third that counts.
        let (ended, called, seen) = go(LOOKS_AT_ONCE + 1 + REFUSED);
        assert!(ended.matched && ended.answers == 1 && called == LOOKS_AT_ONCE as usize + 1, "{ended:?}");
        let told = results(&seen);
        assert!(told[0].contains("11 looks left, 2 before your next answer") && told[1].contains("used up no look"), "{told:?}");
        assert!(
            told[3].contains("9 looks left, for after your next answer") && told[4].contains("enough looking") && told[4].contains("2 answers left"),
            "{told:?}"
        );
        // One that goes on asking instead still comes to the session's end.
        let (ended, called, _) = go(500);
        assert!(!ended.matched && ended.answers == 2 && called == LOOKS_AT_ONCE as usize + 1, "{ended:?}");
    }

    /// A model that keeps the same note over and over is told once is enough, then has no tools to
    /// call, and answers with none of its answers used up.
    #[test]
    fn a_model_stuck_on_a_note_answers() {
        struct Stuck(Vec<usize>);
        impl ChatModel for Stuck {
            fn turn(&mut self, req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
                self.0.push(req.tools.len());
                let block = if req.tools.is_empty() {
                    Block::Text { text: c("int f(void) { return 1; }") }
                } else {
                    Block::ToolUse { id: format!("c{}", self.0.len()), name: "native_match_note".into(), input: json!({"note": "x"}) }
                };
                let message = Msg { role: Speaker::Assistant, blocks: vec![block] };
                Ok(TurnResult { message, stop: StopReason::ToolUse, usage: Usage::default(), model: "m".into(), follow_up: None })
            }
            fn model(&self) -> String {
                "stuck".into()
            }
            fn keeps_thinking_level(&self) -> bool {
                true
            }
        }
        let mut model = Stuck(Vec::new());
        let mut kept = 0;
        let mut call = |_: &str, _: Value| {
            kept += 1;
            Ok("kept".to_string())
        };
        let mut build = |_: Which, _: &str| Built::Scored { matched: 9, out_of: 9, difference: None, broke: Vec::new() };
        let tools = vec![crate::model::ToolDef { name: "native_match_note".into(), description: String::new(), schema: json!({"type": "object"}) }];
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut |_, _| {},
            language: lookup::language("C"),
            first: None,
            found: None,
            look: Some(Look { tools, keeps: "native_match_note", follows: &[], call: &mut call }),
            start: None,
            start_over: &mut |_| String::new(),
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 8, &Stop::default(), hands).unwrap();
        assert!(ended.matched && ended.answers == 1 && kept == 1, "{ended:?}");
        assert!(model.0.ends_with(&[1, 0]), "{:?}", model.0);
    }

    #[test]
    fn bests_are_counted_anew_with_the_scores() {
        let d = tempfile::tempdir().unwrap();
        let of = |outcome: &str, best| Tried { outcome: outcome.into(), best, ..Tried::default() };
        let record = BTreeMap::from([
            ("0x10".to_string(), of("best kept", Some((121, 125)))),
            ("0x20".to_string(), of("matched", Some((9, 9)))),
            ("0x30".to_string(), of("matched", Some((59, 59)))),
        ]);
        std::fs::write(d.path().join(RECORD), serde_json::to_vec(&record).unwrap()).unwrap();
        std::fs::write(
            d.path().join("scores.json"),
            r#"{"0x10": {"matched": 123, "out_of": 125}, "0x20": {"matched": 9, "out_of": 9}, "0x30": {"matched": 34, "out_of": 68}}"#,
        )
        .unwrap();
        assert!(scored_as(d.path()) < SCORING);
        count_anew(d.path());
        assert_eq!(scored_as(d.path()), SCORING);
        let now = read_record(d.path());
        assert_eq!((now["0x10"].best, now["0x20"].best), (Some((123, 125)), Some((9, 9))));
        assert_eq!((now["0x20"].outcome.as_str(), now["0x30"].outcome.as_str()), ("matched", "best kept"));
    }

    #[test]
    fn the_answers_that_came_near_are_worked_from() {
        let d = tempfile::tempdir().unwrap();
        let names = ["f".to_string(), "f".to_string(), "f".to_string()];
        for (n, matched) in [(1, 90), (2, 112), (3, 116), (4, 113), (5, 116), (6, 125), (7, 115)] {
            let built = Built::Scored { matched, out_of: 125, difference: None, broke: Vec::new() };
            keep_tried(d.path(), "a.dll", 0x10, &names, &format!("int f(void) {{ return {n}; }}"), &built);
        }
        let near = near_answers(d.path(), "a.dll", 0x10);
        assert_eq!(near.iter().map(|c| c.trim()).collect::<Vec<_>>(), ["int f(void) { return 5; }", "int f(void) { return 7; }"], "the newest of each score");
        assert!(near_answers(d.path(), "a.dll", 0x20).is_empty());
    }

    /// What was tried is told to a later conversation as changes to the C it's given, helpers of
    /// the answer's own included, the closest first; one that broke another function isn't, nor
    /// the C itself.
    #[test]
    fn a_later_conversation_is_told_what_was_tried() {
        let d = tempfile::tempdir().unwrap();
        let names = ["f".to_string(), "f".to_string(), "sub_10".to_string()];
        let scored = |matched, broke: Vec<String>| Built::Scored { matched, out_of: 9, difference: None, broke };
        let now = "void f(T *a, T *b)\n{\n    memcpy(a, b, 12);\n}";
        let keep = |code: &str, built: &Built| keep_tried(d.path(), "a.exe", 0x10, &names, code, built);
        keep(&format!("struct T {{ int a[3]; }};\n{now}"), &scored(7, Vec::new()));
        assert!(tried_text(d.path(), "a.exe", 0x10, Some(now)).is_empty(), "the C itself is nothing tried");
        keep(&now.replace("memcpy(a, b, 12)", "a[1] = b[1]"), &scored(2, Vec::new()));
        keep(&now.replace("memcpy(a, b, 12)", "a[2] = b[2]"), &scored(6, vec!["g".into()]));
        keep(&format!("static __inline void Copy(T *d, T *s) {{ *d = *s; }}\n{}", now.replace("memcpy(a, b, 12)", "Copy(a, b)")), &scored(5, Vec::new()));
        let told = tried_text(d.path(), "a.exe", 0x10, Some(now));
        assert!(told.trim_end().rsplit('\n').next().is_some_and(|l| l.contains("whole function")), "what is asked comes last: {told}");
        let (helper, other) = (told.find("+ static __inline void Copy"), told.find("a[1] = b[1]"));
        assert!(helper.is_some() && helper < other && told.contains("5 of 9") && !told.contains("a[2]"), "{told}");
        assert!(tried_text(d.path(), "a.exe", 0x20, Some(now)).is_empty() && tried_text(d.path(), "a.exe", 0x10, None).is_empty());
    }

    /// A second comparison waits, once, for the first to be read on from; reading on lets it through.
    #[test]
    fn a_comparison_is_read_on_from_before_the_next() {
        struct Script(Vec<&'static str>, Vec<Msg>);
        impl ChatModel for Script {
            fn turn(&mut self, req: &TurnRequest<'_>, _on: &mut dyn FnMut(crate::model::Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
                self.1 = req.messages.to_vec();
                let block = match self.0.pop() {
                    Some(name) => Block::ToolUse { id: format!("c{}", req.messages.len()), name: name.into(), input: json!({}) },
                    None => Block::Text { text: c("int f(void) { return 1; }") },
                };
                let message = Msg { role: Speaker::Assistant, blocks: vec![block] };
                Ok(TurnResult { message, stop: StopReason::ToolUse, usage: Usage::default(), model: "m".into(), follow_up: None })
            }
            fn model(&self) -> String {
                "script".into()
            }
        }
        // Called last to first.
        let go = |mut calls: Vec<&'static str>| {
            calls.reverse();
            let mut model = Script(calls, Vec::new());
            let mut called = Vec::new();
            let mut call = |name: &str, _: Value| {
                called.push(name.to_string());
                Ok(if name == "compare" { "summary: they part\nread_on: watch at 0x10.".to_string() } else { "eax 3".to_string() })
            };
            let mut build = |_: Which, _: &str| Built::Scored { matched: 9, out_of: 9, difference: None, broke: Vec::new() };
            let hands = Hands {
                build: &mut build,
                look_up: &|n| n.to_string(),
                heard: &mut |_, _| {},
                language: lookup::language("C"),
                first: None,
                found: None,
                look: Some(Look { tools: Vec::new(), keeps: "note", follows: &["watch"], call: &mut call }),
                start: None,
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 2, &Stop::default(), hands).unwrap();
            assert!(ended.matched && ended.answers == 1, "{ended:?}");
            (called, format!("{:?}", model.1))
        };
        let (called, told) = go(vec!["compare", "compare", "compare"]);
        assert_eq!(called, ["compare", "compare"], "the second waited, and had its look when asked again");
        assert!(told.contains("Not yet") && told.contains("watch at 0x10."), "{told}");
        let (called, told) = go(vec!["compare", "watch", "compare"]);
        assert!(called == ["compare", "watch", "compare"] && !told.contains("Not yet"), "{called:?}");
        // One that waited is had with what it waited for.
        let (called, told) = go(vec!["compare", "compare", "watch"]);
        assert!(called == ["compare", "watch", "compare"] && told.contains("The comparison you asked for before this"), "{called:?}");
    }

    /// An answer whose class doesn't hold up beside another function's is kept with a copy of its
    /// own, the shared one as it was; one that builds as written has none, and one that fails both
    /// ways is told of its own errors in its own names.
    #[test]
    fn an_answer_that_breaks_another_is_kept_with_its_own_copies() {
        let d = tempfile::tempdir().unwrap();
        for dir in ["src", "include"] {
            std::fs::create_dir_all(d.path().join(dir)).unwrap();
        }
        let source = d.path().join("src/a.cpp");
        let asm = "asm/0_text/00000030_sub_30.s";
        std::fs::write(&source, format!("INCLUDE_ASM(\"{asm}\");\n")).unwrap();
        let header = d.path().join("include/matched.h");
        std::fs::write(&header, "class Str { int n; };\n").unwrap();
        std::fs::write(d.path().join("scores.json"), r#"{"0x10": {"matched": 4, "out_of": 4}}"#).unwrap();
        let next = sm::Next {
            entry: 0x30,
            name: "sub_30".into(),
            split_name: "sub_30".into(),
            insns: 9,
            asm_file: asm.into(),
            source: Some(source.clone()),
            in_c: false,
            score: None,
            persons_source: None,
            earlier: Vec::new(),
        };
        let names = ["sub_30".to_string(), "sub_30".to_string(), "sub_30".to_string()];
        // The other function matches only while the shared Str is as it was written for it.
        let go = |code: &str, own_builds: bool, breaks: bool| {
            let builds = std::cell::Cell::new(0);
            let call = |_: &str, _: Value| -> Result<ToolOutput, ToolError> {
                builds.set(builds.get() + 1);
                let h = std::fs::read_to_string(&header).unwrap();
                if h.contains("Str_in_sub_30") && !own_builds {
                    return Ok(ToolOutput::Value(json!({"built": false, "summary": "a.cpp(3) : error C2065: 'q' in 'Str_in_sub_30'"})));
                }
                if !h.contains("class Str { int n; };") && (!own_builds || breaks) {
                    return Ok(ToolOutput::Value(json!({"built": false, "summary": "a.cpp(9) : error C2039: 'n'"})));
                }
                let other = if h.contains("class Str { int n; };") && !breaks { 4 } else { 1 };
                Ok(ToolOutput::Value(
                    json!({"built": true, "functions": [{"entry": "0x30", "matched": 5, "out_of": 9}, {"entry": "0x10", "matched": other, "out_of": 4}]}),
                ))
            };
            let before = sm::Saved::take(d.path(), &source);
            let out = build_answer(&call, d.path(), &mut next.clone(), &source, code, &names);
            let now = std::fs::read_to_string(&header).unwrap();
            before.put_back().unwrap();
            (out.0, out.1, now, builds.get())
        };
        let code = "class Str { char *p; };\nint sub_30(Str *s) { return s != 0; }\n";
        let (built, own, now, builds) = go(code, true, false);
        assert!(matches!(&built, Built::Scored { matched: 5, broke, .. } if broke.is_empty()), "{built:?}");
        assert!(own.is_some_and(|c| c.contains("int sub_30(Str_in_sub_30 *s)")) && builds == 2);
        assert!(now.contains("class Str { int n; };") && now.contains("class Str_in_sub_30 { char *p; };"), "{now}");
        let (built, own, _, builds) = go("int sub_30(void) { return 1; }\n", true, false);
        assert!(matches!(built, Built::Scored { .. }) && own.is_none() && builds == 1);
        let (built, own, _, _) = go(code, false, false);
        assert!(matches!(&built, Built::Failed(why) if why.contains("C2065") && why.contains("'Str'")) && own.is_none(), "{built:?}");
        // As written it doesn't compile, and with its own copies it breaks another: it is told that.
        let (built, own, _, _) = go(code, true, true);
        assert!(matches!(&built, Built::Scored { broke, .. } if !broke.is_empty()) && own.is_none(), "{built:?}");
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
                look: None,
                start: None,
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 1, &Stop::default(), hands).unwrap();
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

    /// Answers each nearer than the one before go on, though the function's C is ahead of them;
    /// ones that come to the same don't.
    #[test]
    fn a_conversation_that_is_rising_goes_on() {
        let stalls = |scores: [u64; 5]| {
            let mut n = 0;
            let mut build = |_: Which, _: &str| {
                n += 1;
                Built::Scored { matched: scores[n - 1], out_of: 125, difference: None, broke: Vec::new() }
            };
            let mut model = Scripted {
                answers: (0..5).map(|i| c(&format!("int f(void) {{ return {i}; }}"))).collect(),
                seen: Arc::default(),
                efforts: Arc::default(),
                keeps_level: false,
            };
            let hands = Hands {
                build: &mut build,
                look_up: &|n| n.to_string(),
                heard: &mut |_, _| {},
                language: lookup::language("C"),
                first: None,
                found: None,
                look: None,
                start: Some((117, 125)),
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            session(&mut model, crate::model::Effort::default(), None, "Write f.", 5, &Stop::default(), hands).unwrap().stalls
        };
        assert_eq!(stalls([102, 103, 106, 109, 112]), 0);
        assert_eq!(stalls([112, 112, 112, 112, 112]), 1);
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
        let dir = tempfile::tempdir().unwrap();
        let mut heard = |u: &Usage, h: &Heard<'_>| keep_reply(dir.path(), "a.exe", 0x10, u, h, &json!({"lane": "lead"}));
        let hands = Hands {
            build: &mut build,
            look_up: &|n| n.to_string(),
            heard: &mut heard,
            language: lookup::language("C"),
            first: None,
            found: None,
            look: None,
            start: None,
            start_over: &mut start_over,
            wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
        };
        let ended = session(&mut model, crate::model::Effort::default(), None, "Write f.", 8, &Stop::default(), hands).unwrap();
        // The replies kept as they came hold the whole session but its last result, each with its thinking.
        let kept = std::fs::read_to_string(dir.path().join(SESSIONS_DIR).join(REPLIES_DIR).join("a.exe_10.jsonl")).unwrap();
        let kept: Vec<Value> = kept.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert!(kept.iter().all(|l| l["thinking"] == "Let me think."), "{kept:?}");
        assert!(kept[0]["conversation"] == 0 && kept[7]["conversation"] == 1, "{kept:?}");
        let said: Vec<Value> = kept.iter().flat_map(|l| l["asked"].as_array().unwrap().iter().cloned().chain([l["reply"].clone()])).collect();
        let whole = serde_json::to_value(&ended.messages).unwrap();
        let texts = |v: &[Value]| v.iter().map(|m| m["blocks"][0]["text"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        for t in texts(&said) {
            assert!(texts(whole.as_array().unwrap()).contains(&t), "{t}");
        }
        assert_eq!(kept.len(), 8);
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
                look: None,
                start: None,
                start_over: &mut |_| String::new(),
                wait: Wait { name: "m", stall: Duration::from_secs(3600), say: &|_| {} },
            };
            let ended = std::thread::scope(|s| {
                s.spawn(move || {
                    std::thread::sleep(Duration::from_millis(300));
                    put.put("int f(void) { int b; int a; }".into());
                });
                session(&mut model, crate::model::Effort::default(), None, "Write f.", 1, &Stop::default(), hands).unwrap()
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
            Built::Scored {
                matched: 5,
                out_of: 9,
                difference: Some(json!({"index": 5})),
                broke: vec!["Other (0x10), 3 instructions matching where 4 did".into(), "0x40".into()]
            }
        );
        // One that no longer compiles is said with its error.
        let mut worse = v.clone();
        worse["set_aside"] = json!([{"entry": "0x40", "symbol": "Third", "why": "it failed:\nx.c(3) : error C2039: 'a' : is not a member of 'T'"}]);
        let Built::Scored { broke, .. } = built_from(&worse, "0x30", &before) else { panic!("scored") };
        assert!(broke[1].starts_with("Third (0x40), which no longer compiles") && broke[1].contains("C2039"), "{broke:?}");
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
        let stray = "```c\nint f(void) { return 1; }\n```\n\nIt returns 1.\n```";
        assert_eq!(code_block(stray).as_deref(), Some("int f(void) { return 1; }\n"));
        let bare = "typedef struct {\n    int a;\n} T;\n\nint f(T *t)\n{\n    return t->a;\n}";
        assert_eq!(code_block(bare).as_deref(), Some(bare));
        assert_eq!(code_block("I think f() is a loop {and a call}"), None);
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
        let near = |best| left_near(&Tried { best, ..t("best kept", SESSIONS_PER_FUNCTION, 8) });
        let link = json!({"built": false, "undefined": ["__i"], "why": "ld.lld: error: undefined symbol: __i\n>>> referenced by D:\\x\\a.c\n>>>               build-hybrid/c_100260e0.reached.o:(.text+0x1c)\n>>>               build-hybrid/c_10001000.kept.o:(.text+0x2)"});
        assert_eq!(unlinked(&link, &BTreeMap::from([("0x10001000".to_string(), 0)])), ["0x100260e0"]);
        assert!(unlinked(&json!({"built": true}), &BTreeMap::new()).is_empty());
        let said = "x.c(3) : error C2039: 'u1' : is not a member of '_DESC'\nx.c(4) : error C2039: 's2' : is not a member of '_DESC'";
        let code = "int f(void) { d.u1.lPitch = p->u1 . n; d.s2.a = d.u3.b; return u1.c; }";
        assert_eq!(with_real_members(code, said).as_deref(), Some("int f(void) { d.lPitch = p->n; d.a = d.u3.b; return u1.c; }"));
        assert_eq!(
            with_real_members("int f(void) { return d.u.lPitch; }", "x.c(3) : error C2039: 'u' : is not a member of '_DESC'").as_deref(),
            Some("int f(void) { return d.lPitch; }")
        );
        assert_eq!(with_real_members(code, "x.c(3) : error C2039: 'lPitch' : is not a member of '_DESC'"), None);
        let said = "The members of _DESC: DWORD dwSize; DDSCAPS2 ddsCaps;\n\nx.c(3) : error C2039: 'ddscaps' : is not a member of '_DESC'";
        assert_eq!(
            with_real_members("int f(void) { ddscaps = 1; return d.ddscaps.dwCaps; }", said).as_deref(),
            Some("int f(void) { ddscaps = 1; return d.ddsCaps.dwCaps; }")
        );
        let had = |best, permuted, permuter| permuter_had(&Tried { best, permuted, permuter, ..t("best kept", 2, 8) });
        assert!(had(Some((46, 190)), Some((46, 190)), 0) && !had(Some((47, 190)), Some((46, 190)), PERMUTER) && !had(Some((46, 190)), None, 0));
        assert!(!had(Some((61, 62)), Some((61, 62)), 0) && had(Some((61, 62)), Some((61, 62)), PERMUTER));
        let one = |sessions, thought_out| Tried { thought_out, ..t("best kept", sessions, 8) };
        let straight = |sessions, thought_out, others: &[bool]| {
            let record = others.iter().enumerate().map(|(i, o)| (format!("{i:#x}"), one(1, Some(*o)))).collect();
            answers_straight(&one(sessions, thought_out), &record)
        };
        assert!(straight(2, Some(true), &[]) && straight(2, None, &[]) && !straight(2, Some(false), &[]) && !straight(1, None, &[]));
        assert!(straight(1, None, &[true, true]) && !straight(1, None, &[true]) && !straight(1, None, &[true, true, false]));
        assert!(near(Some((61, 62))) && !near(Some((62, 62))) && !near(Some((20, 62))) && !near(None));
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
        SmallModel {
            slot,
            level: None,
            prices: BTreeMap::new(),
            attempts,
            workers: Vec::new(),
            out: BTreeSet::new(),
            workers_level: None,
            permuter_passes: 0,
            second: Vec::new(),
            second_level: None,
        }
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
        assert!(
            ws.records_dir().join(SESSIONS_DIR).read_dir().unwrap().flatten().filter(|e| e.path().is_file()).count() == 2 * SESSIONS_PER_FUNCTION as usize,
            "every session of each function is kept, none over another: {:?}",
            ws.records_dir().join(SESSIONS_DIR).read_dir().unwrap().flatten().map(|e| e.file_name()).collect::<Vec<_>>()
        );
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

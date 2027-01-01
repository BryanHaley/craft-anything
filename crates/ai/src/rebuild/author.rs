//! Making a rebuilt program's source read as its author would have written it, a file at a time.
//! A model writes a file's functions again, all in view of one another; each is then compiled and
//! compared here. One is kept when it does what the original's does, and it either matches as much
//! as before or the reason it doesn't is written down; one that matched exactly must go on doing so.
//! Where a better text matches less, other wordings of it are tried first.
//!
//! `native_match_readable` runs the steps from shared types to this one on a split by itself.

use super::permuter::{self, Hooks, QuickScore, Rng};
use super::small_model::{self as smm, Built, SmallModel, Split};
use super::stages::{Line, NAMING_BYTES, TALKS, fence_of, on_all, talk};
use super::*;
use crate::model::{Effort, Stop};
use craft_anything_engine::tool::{Ctx, Effects, Requires, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engine::tools::reasm_tools::light::{self, Graded, Light, Now, Verdict};
use craft_anything_engine::tools::reasm_tools::quick::Near;
use craft_anything_engine::tools::reasm_tools::reads::{self, Reads};
use craft_anything_engine::tools::reasm_tools::stages::{self as st, Rough, Stages, key};
use craft_anything_engine::tools::reasm_tools::{lookup, tidy};
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const READABLE_TOOL: &str = "native_match_readable";
/// How much of a file's source one request shows, how many a round has per model, and the answers
/// each gets.
const WRITING_BYTES: usize = 7 * 1024;
const WRITING_EACH: usize = 12;
const WRITING_ANSWERS: u32 = 3;
/// Lines of a function a second turn names.
const LINES_LEFT: usize = 20;
/// Times a function is written again.
const WRITING_SESSIONS: u32 = 2;
/// What still stands between a function and a person's source for it to be written once more.
const WORTH_AGAIN: usize = 4;
/// Wordings tried for a better text that matches less.
const WORDINGS: u32 = 160;
const AT_ONCE: usize = 6;
/// The report, in the work folder.
const REPORT: &str = "readable.json";
const MOST_MINUTES: u64 = 7 * 24 * 60;

const WRITING: &str = "You make the source of a program that was rebuilt from its machine code read as its author would have written it. Each function goes on doing exactly the same, in the same order, with the same calls: Craft Anything compiles what you write and runs it beside the original.";

/// How the functions were before.
struct Was {
    graded: BTreeMap<u64, Graded>,
    behaved: BTreeMap<u64, Verdict>,
    /// Functions that still have declarations of their own, in place of the program's.
    apart: BTreeSet<u64>,
}

impl Was {
    /// A function's text as it's compiled: one with declarations of its own is to do without them.
    fn as_tried(&self, entry: u64, text: &str) -> (u64, String) {
        (entry, if self.apart.contains(&entry) { format!("{}\n\n{text}\n", tidy::INCLUDE_LINE) } else { text.to_string() })
    }
}

/// A text that's kept for a function.
struct Taken {
    text: String,
    graded: Graded,
    /// Why it's kept though it matches less.
    lower: Option<String>,
    /// What matched of it before another wording was found.
    reworded: Option<u64>,
}

/// What came of a text.
enum Came {
    Kept(Taken),
    /// It does the same and matches less.
    Less(String, Graded),
    /// It isn't better, so what was there stays.
    No,
    /// What the model is told.
    Wrong(String),
}

fn language(r: &Rough) -> Option<&'static lookup::Language> {
    lookup::language_of(&r.source.to_string_lossy(), true)
}

fn reads(r: &Rough, text: &str) -> Reads {
    language(r).map(|l| reads::of(text, l)).unwrap_or_default()
}

/// Whether a text is nearer to a person's than another: by what's counted, else by its length.
fn better(new: &Reads, old: &Reads) -> bool {
    new.cost() < old.cost() || new.cost() == old.cost() && new.lines < old.lines
}

/// Whether so much less matches that how near it was said more than how it reads now.
fn falls_far(new: &Graded, before: &Graded) -> bool {
    before.exact && !new.exact || before.matched.saturating_sub(new.matched) * 10 > before.out_of
}

/// One function's new text, judged.
fn judge(l: &Light, now: &Now, r: &Rough, was: &Was, text: String) -> Result<Came, ToolError> {
    let text = language(r).map_or(text.clone(), |l| tidy::without_thoughts(&text, l));
    let (Some(before), one) = (was.graded.get(&r.entry), [was.as_tried(r.entry, &text)]) else { return Ok(Came::No) };
    let graded = match l.grade_these(now, &one)?.pop() {
        Some(Ok(g)) => g,
        Some(Err(why)) if let Some(older) = language(r).and_then(|l| tidy::in_older_words(&text, l, &why)) => return judge(l, now, r, was, older),
        Some(Err(why)) => return Ok(Came::Wrong(format!("{} doesn't compile:\n{}", r.symbol, smm::cut(&why, 700)))),
        None => return Ok(Came::No),
    };
    let same = graded.print == before.print;
    if !(same || graded.exact) {
        if before.exact {
            // Whatever it does, one that matched goes on matching.
            return Ok(Came::Less(text, graded));
        }
        let behaves = l.these_behave(now, &one)?;
        let (v, why) = behaves.get(&r.entry).cloned().unwrap_or((Verdict::Unknown, String::new()));
        let fine = v == Verdict::Same || v == Verdict::Doubt && was.behaved.get(&r.entry).is_some_and(|b| matches!(b, Verdict::Doubt | Verdict::Different));
        if !fine {
            let why = if why.is_empty() { "it can't be told whether it does the same".to_string() } else { why };
            return Ok(Came::Wrong(format!("{} doesn't do what the original does ({why})", r.symbol)));
        }
        if v == Verdict::Doubt && graded.matched < before.matched {
            // Where running it doesn't tell, how near it is to the original is all that does.
            return Ok(Came::Wrong(format!(
                "{} can't be told to do what the original does ({why}), and {} of its instructions match for {} before: say it in a way nearer to how it was",
                r.symbol, graded.matched, before.matched
            )));
        }
        if graded.matched < before.matched {
            return Ok(Came::Less(text, graded));
        }
    }
    // The same code, or no worse: what decides is how it reads.
    let apart = was.apart.contains(&r.entry);
    if !apart && (text.trim() == r.text.trim() || !better(&reads(r, &text), &reads(r, &r.text))) {
        return Ok(Came::No);
    }
    Ok(Came::Kept(Taken { text, graded, lower: None, reworded: None }))
}

/// Other wordings of a text that does the same and matches less, until it matches as much as
/// before. None when none does.
fn reworded(l: &Light, now: &Now, r: &Rough, was: &Was, from: &Graded, text: &str, stop: &(dyn Fn() -> bool + Sync)) -> Option<Taken> {
    let before = was.graded.get(&r.entry)?;
    let near = |code: &str, _: usize| {
        let g = l.grade_these(now, &[was.as_tried(r.entry, code)]).ok()?.pop()?.ok()?;
        let code = u64::from_str_radix(g.print.get(..16)?, 16).ok()?;
        Some(Near { matched: g.matched, out_of: g.out_of, alike: g.strict, code })
    };
    let fine = |g: &Graded, code: &str| {
        g.exact
            || g.print == from.print
            || l.these_behave(now, &[was.as_tried(r.entry, code)]).is_ok_and(|b| b.get(&r.entry).is_some_and(|b| b.0 == Verdict::Same))
    };
    let mut build = |code: &str| match l.grade_these(now, &[was.as_tried(r.entry, code)]).ok().and_then(|mut g| g.pop()) {
        Some(Ok(g)) if fine(&g, code) => Built::Scored { matched: g.matched, out_of: g.out_of, difference: None, broke: Vec::new() },
        Some(Ok(_)) => Built::Failed("it doesn't do the same".into()),
        Some(Err(why)) => Built::Failed(why),
        None => Built::Failed(String::new()),
    };
    let declarations = now.declared(text);
    let hooks = Hooks {
        reorder: true,
        declarations: &declarations,
        quick: Some(QuickScore { workers: AT_ONCE, score: &near }),
        build: &mut build,
        stop: &|| stop(),
        kept: &mut |_| {},
    };
    let run = permuter::run(text, (from.matched, from.out_of), std::slice::from_ref(&r.symbol), WORDINGS, &mut Rng::new(r.entry), hooks);
    let code = run.code?;
    let graded = l.grade_these(now, &[was.as_tried(r.entry, &code)]).ok()?.pop()?.ok()?;
    let enough = if before.exact { graded.exact } else { graded.matched >= before.matched };
    (enough && (was.apart.contains(&r.entry) || better(&reads(r, &code), &reads(r, &r.text)))).then_some(Taken {
        text: code,
        graded,
        lower: None,
        reworded: Some(from.matched),
    })
}

/// What a request to write functions again shows.
fn writing_text(file: &str, parts: &[&Rough], now: &Now) -> String {
    let all: String = parts.iter().map(|r| format!("{}\n\n", r.text.trim())).collect();
    let (name, fence) = parts.first().map(|r| fence_of(&r.source)).unwrap_or(("source", ""));
    format!(
        "What the program declares that these functions use:\n```{fence}\n{}\n```\n\nFunctions of {file}, in {name}, in the file's order:\n```{fence}\n{}\n```\n\nWrite them as their author would have:\n- Reach memory through the types' members, indexes and functions, never through an address worked out from a number. Leave out every cast the declarations make needless.\n- Write loops, conditions and early returns in place of jumps to labels, and a condition the way it's thought of.\n- Leave out variables that only carry a value to its one use, and give each that stays, and each parameter, a name that says what it holds (a1, i3 and o2 are made up). Give a number that means something its meaning (a character as 'a', a mask in hexadecimal, a fraction as one).\n- A short comment above a function whose name doesn't say all it does; inside, only where the code can't show why.\nKeep each function's name, its parameters' types and what it returns, the order things happen in and the order of the functions. Use only what is declared, and only what {} knows of the language. One that reads well already comes back as it is. Answer with every function, whole, in one ```{fence} block, and nothing else in it.",
        now.shown_for(&all, NAMING_BYTES),
        all.trim(),
        now.compiler()
    )
}

/// The lines of a function that don't read as a person's, as many as say what's wrong with it.
fn left_in(r: &Rough) -> String {
    let lines = r.text.lines().filter(|l| reads(r, l).cost() > 0).take(LINES_LEFT);
    lines.map(|l| format!("{}\n", smm::cut(l.trim(), 200))).collect()
}

/// What the parameters and variables of functions are called by an answer, by function: a line is
/// `Function.a1 = name`.
fn variables_in(answer: &str, texts: &BTreeMap<u64, (String, String)>) -> BTreeMap<u64, BTreeMap<String, String>> {
    let mut out: BTreeMap<u64, BTreeMap<String, String>> = BTreeMap::new();
    for line in answer.lines() {
        let bare: String = line.chars().filter(|c| !"`*,;".contains(*c)).collect();
        let Some((old, new)) = bare.split_once('=') else { continue };
        let (old, new) = (old.trim().trim_start_matches("- "), new.split_whitespace().next().unwrap_or_default());
        let Some((of, old)) = old.rsplit_once('.').or_else(|| old.rsplit_once("::")) else { continue };
        if !tidy::is_variable(old) || tidy::is_variable(new) {
            continue;
        }
        for e in texts.iter().filter(|t| t.1.0 == of || t.1.0.rsplit("::").next() == Some(of)).map(|t| t.0) {
            out.entry(*e).or_default().entry(old.to_string()).or_insert_with(|| new.to_string());
        }
    }
    out
}

/// What a request for the names of variables shows.
fn variables_text(file: &str, job: &[&Rough], texts: &BTreeMap<u64, (String, String)>) -> String {
    let (name, fence) = job.first().map(|r| fence_of(&r.source)).unwrap_or(("source", ""));
    let all: String = texts.values().map(|t| format!("{}\n\n", t.1.trim())).collect();
    let mut left = String::new();
    for r in job {
        let (Some((symbol, text)), Some(l)) = (texts.get(&r.entry), language(r)) else { continue };
        for v in tidy::made_up(text, l).iter().filter(|n| tidy::is_variable(n)) {
            left.push_str(&format!("{symbol}.{v}\n"));
        }
    }
    format!(
        "Functions of {file}, in {name}:\n```{fence}\n{}\n```\n\nThe names of these parameters and variables were made up. Name each for what it holds there, as the author would have (one that's used for several things in turn, for what they have in common):\n{left}\nAnswer with a line for each, and nothing else: {}.a1 = name",
        all.trim(),
        texts.values().next().map(|t| t.0.as_str()).unwrap_or_default()
    )
}

/// The functions of `parts` an answer has, each with its comment.
fn texts_in(code: &str, parts: &[&Rough]) -> BTreeMap<u64, String> {
    parts.iter().filter_map(|r| Some((r.entry, code[tidy::commented(code, &r.symbol)?].trim().to_string()))).collect()
}

/// The next requests: functions of one file that are next to each other, as much as one shows.
fn requests(all: &[Rough], most: usize) -> Vec<Vec<&Rough>> {
    let mut out: Vec<Vec<&Rough>> = Vec::new();
    let mut size = 0;
    for r in all {
        let fits = out.last().and_then(|j| j.last()).is_some_and(|l| l.source == r.source) && size + r.text.len() <= WRITING_BYTES;
        if !fits {
            if out.len() >= most {
                break;
            }
            out.push(Vec::new());
            size = 0;
        }
        size += r.text.len();
        if let Some(j) = out.last_mut() {
            j.push(r);
        }
    }
    out
}

impl Worker {
    /// A round of writing files again. None when every function has had its turns.
    pub(super) fn write_files(
        &mut self,
        ws: &Workspace,
        small: &mut SmallModel,
        split: &Split,
        l: &Light,
        s: &mut Stages,
    ) -> Result<Option<String>, ToolError> {
        let folder = split.folder.clone();
        let had = |s: &Stages, e: u64| s.sessions.get(&key(e)).copied().unwrap_or(0);
        let mut left: Vec<Rough> = st::written(&folder)
            .into_iter()
            .filter(|r| {
                let most = if had(s, r.entry) == 0 { 0 } else { WORTH_AGAIN };
                s.works_on(r.entry) && had(s, r.entry) < WRITING_SESSIONS && (st::is_rough(&r.text) || reads(r, &r.text).cost() > most)
            })
            .collect();
        if left.is_empty() {
            return Ok(None);
        }
        let turns_left = left.len();
        // A second turn takes the model many times as long, so each has its first before.
        if left.iter().any(|r| had(s, r.entry) == 0) {
            left.retain(|r| had(s, r.entry) == 0);
        }
        let jobs = requests(&left, (1 + small.workers.len()) * WRITING_EACH);
        let now = l.now()?;
        let graded: BTreeMap<u64, Graded> = l.grade()?.into_iter().filter_map(|(e, g)| Some((e, g.ok()?))).collect();
        let which: BTreeSet<u64> = jobs.iter().flatten().map(|r| r.entry).collect();
        let behaved = l.behaves(&which)?.into_iter().map(|(e, v)| (e, v.0)).collect();
        // One that can't do with what's shared is written again with its own.
        let mut was = Was { graded, behaved, apart: which.iter().filter(|e| s.own_copies.contains(&key(**e))).copied().collect() };
        let own: Vec<&&Rough> = jobs.iter().flatten().filter(|r| was.apart.contains(&r.entry)).collect();
        let tried: Vec<(u64, String)> = own.iter().map(|r| was.as_tried(r.entry, &r.text)).collect();
        let can: BTreeSet<u64> = own.iter().zip(l.grade_these(&now, &tried)?).filter(|(_, g)| g.is_ok()).map(|(r, _)| r.entry).collect();
        was.apart.retain(|e| can.contains(e));
        let note = smm::small_model_note(ws).map(|n| format!("\n\nThe person's note: {n}")).unwrap_or_default();
        let stop = Stop::for_tool(self.stop.clone());
        let cancel = self.stop.clone();
        let (say, spent) = self.told_to(small);
        let talks = ws.root.join(TALKS);
        let reasons = s.lower.clone();
        let first: BTreeSet<u64> = which.iter().filter(|e| had(s, **e) == 0).copied().collect();
        let (done, error) = on_all(small, &jobs, &|_, slot, _, job: &Vec<&Rough>| {
            // Without long thought: most answers are right without it, and take minutes less. What a
            // second turn needs is to be told what the first left.
            let level = Some(Effort::None);
            let mut taken: BTreeMap<u64, Taken> = BTreeMap::new();
            let mut less: BTreeMap<u64, (String, Graded)> = BTreeMap::new();
            let file = job.first().map(|r| r.source.file_name().unwrap_or_default().to_string_lossy().into_owned()).unwrap_or_default();
            let mut ask = writing_text(&file, job, &now) + &note;
            let rest: String = job.iter().filter(|r| !first.contains(&r.entry)).map(|r| left_in(r)).collect();
            if !rest.is_empty() {
                ask.push_str(&format!("\n\nThey were gone over once. These lines still have a needless cast, a jump, an address from a number or a made-up name; change what the declarations let you:\n{rest}"));
            }
            for r in job.iter().filter(|r| was.apart.contains(&r.entry)) {
                if let Some(Err(why)) = l.grade_these(&now, &[was.as_tried(r.entry, &r.text)])?.pop() {
                    ask.push_str(&format!(
                        "\n\n{} was written with other declarations than these, and doesn't compile with them yet:\n{}",
                        r.symbol,
                        smm::cut(&why, 500)
                    ));
                }
            }
            let mut open: BTreeSet<u64> = job.iter().map(|r| r.entry).collect();
            talk(slot, level, WRITING, ask, WRITING_ANSWERS, &Line { stop: &stop, say: &say, kept: &talks, spent: &spent }, &mut |text| {
                let Some(code) = smm::code_block(text) else {
                    return Ok(Some("There was no source in that answer. Give the functions in one fenced block.".into()));
                };
                let given = texts_in(&code, job);
                let mut wrong = Vec::new();
                let asked = open.clone();
                for r in job.iter().filter(|r| asked.contains(&r.entry)) {
                    let Some(text) = given.get(&r.entry) else {
                        wrong.push(format!("{} isn't there", r.symbol));
                        continue;
                    };
                    match judge(l, &now, r, &was, text.clone())? {
                        Came::Kept(t) => {
                            open.remove(&r.entry);
                            less.remove(&r.entry);
                            taken.insert(r.entry, t);
                        }
                        Came::No => _ = open.remove(&r.entry),
                        Came::Less(text, g) => {
                            let before = &was.graded[&r.entry];
                            let better = less.get(&r.entry).is_none_or(|(_, b)| g.matched > b.matched);
                            if before.exact {
                                wrong.push(format!(
                                    "{} compiled to exactly the original's instructions and no longer does ({} of {} now): say it in a way nearer to how it was, with what reads better kept",
                                    r.symbol, g.matched, g.out_of
                                ));
                            } else if falls_far(&g, before) {
                                wrong.push(format!(
                                    "{} had {} of the original's {} instructions and has {} now: say it in a way nearer to how it was, with what reads better kept",
                                    r.symbol, before.matched, before.out_of, g.matched
                                ));
                            } else {
                                open.remove(&r.entry);
                            }
                            if better {
                                less.insert(r.entry, (text, g));
                            }
                        }
                        Came::Wrong(why) => wrong.push(why),
                    }
                }
                Ok((!wrong.is_empty())
                    .then(|| format!("Not taken:\n- {}\n\nGive only these again, whole, in one block. The others are taken.", wrong.join("\n- "))))
            })?;
            for r in job {
                let Some((text, g)) = less.get(&r.entry).filter(|_| !taken.contains_key(&r.entry)) else { continue };
                let (before, old, new) = (&was.graded[&r.entry], reads(r, &r.text), reads(r, text));
                if !was.apart.contains(&r.entry) && !better(&new, &old) {
                    continue;
                }
                if let Some(t) = reworded(l, &now, r, &was, g, text, &|| cancel.is_cancelled()) {
                    taken.insert(r.entry, t);
                } else if !falls_far(g, before) {
                    let why = format!(
                        "{} of {} instructions, {} before: it does the same with {} casts for {}, {} jumps for {} and {} made-up names for {}, and no wording tried matched more",
                        g.matched, g.out_of, before.matched, new.casts, old.casts, new.jumps, old.jumps, new.made_up_names, old.made_up_names
                    );
                    taken.insert(r.entry, Taken { text: text.clone(), graded: g.clone(), lower: Some(why), reworded: None });
                }
            }
            // Names for the variables that are left change nothing the compiler makes.
            let mut texts: BTreeMap<u64, (String, String)> = BTreeMap::new();
            for r in job {
                let text = taken.get(&r.entry).map_or(&r.text, |t| &t.text);
                if language(r).is_some_and(|l| tidy::made_up(text, l).iter().any(|n| tidy::is_variable(n))) {
                    texts.insert(r.entry, (r.symbol.clone(), text.clone()));
                }
            }
            if !texts.is_empty() {
                let mut given = BTreeMap::new();
                let ask = variables_text(&file, job, &texts);
                talk(slot, Some(Effort::None), WRITING, ask, 1, &Line { stop: &stop, say: &say, kept: &talks, spent: &spent }, &mut |answer| {
                    given = variables_in(answer, &texts);
                    Ok(None)
                })?;
                for r in job {
                    let (Some(names), Some((_, old)), Some(l2)) = (given.get(&r.entry), texts.get(&r.entry), language(r)) else { continue };
                    let text = tidy::with_names(old, l2, names);
                    let Some(Ok(g)) = l.grade_these(&now, &[was.as_tried(r.entry, &text)])?.pop() else { continue };
                    let (before, lower, reworded) = match taken.get(&r.entry) {
                        Some(t) => (t.graded.print.clone(), t.lower.clone(), t.reworded),
                        None => (was.graded[&r.entry].print.clone(), None, None),
                    };
                    if g.print == before && text != *old {
                        let lower = lower.or_else(|| reasons.get(&key(r.entry)).cloned());
                        taken.insert(r.entry, Taken { text, graded: g, lower, reworded });
                    }
                }
            }
            Ok(taken)
        });
        let (mut better, mut lower) = (0, 0);
        // For whoever wants to read it.
        let mut log = String::new();
        let mut joined: BTreeSet<u64> = BTreeSet::new();
        for (i, taken) in done {
            for r in &jobs[i] {
                *s.sessions.entry(key(r.entry)).or_default() += 1;
            }
            for r in &jobs[i] {
                let (b, now) = (&was.graded.get(&r.entry), taken.get(&r.entry));
                let count = |t: &str| {
                    let c = reads(r, t);
                    format!("{} casts, {} raw, {} names, {} jumps", c.casts, c.raw_offsets, c.made_up_names, c.jumps)
                };
                log.push_str(&format!(
                    "{:#x} {}{}: {} of {}, {} -> {}\n",
                    r.entry,
                    r.symbol,
                    if was.apart.contains(&r.entry) { " (its own declarations)" } else { "" },
                    b.map_or(0, |b| b.matched),
                    b.map_or(0, |b| b.out_of),
                    count(&r.text),
                    now.map_or("as it was".to_string(), |t| {
                        let by = t.reworded.map_or(String::new(), |n| format!(" ({n} before another wording)"));
                        format!("{} matched{by}, {}", t.graded.matched, count(&t.text))
                    })
                ));
                let Some(t) = taken.get(&r.entry) else { continue };
                if was.apart.contains(&r.entry) {
                    craft_anything_platform::fs::write_atomic(&r.source, was.as_tried(r.entry, t.text.trim()).1.as_bytes())?;
                    s.own_copies.remove(&key(r.entry));
                    joined.insert(r.entry);
                    better += 1;
                    if let Some(why) = &t.lower {
                        lower += 1;
                        s.lower.insert(key(r.entry), why.clone());
                    }
                    continue;
                }
                let text = std::fs::read_to_string(&r.source).map_err(|e| ToolError::io(r.source.display(), e))?;
                let Some(own) = tidy::commented(&text, &r.symbol) else { continue };
                craft_anything_platform::fs::write_atomic(&r.source, format!("{}{}{}", &text[..own.start], t.text.trim(), &text[own.end..]).as_bytes())?;
                better += 1;
                match &t.lower {
                    Some(why) => {
                        lower += 1;
                        s.lower.insert(key(r.entry), why.clone());
                    }
                    None if was.graded.get(&r.entry).is_some_and(|b| t.graded.matched >= b.matched) => _ = s.lower.remove(&key(r.entry)),
                    None => {}
                }
            }
        }
        // One that does with the program's own declarations now can go in its file.
        let mut files = st::by_place(&folder);
        files.values_mut().for_each(|e| e.retain(|e| joined.contains(e)));
        files.retain(|_, e| !e.is_empty());
        if !files.is_empty() {
            let before = st::graded(&l.grade()?).0;
            let kept = tidy::Snapshot::take(&folder)?;
            tidy::group(&folder, &files, &BTreeMap::new())?;
            if !self.worse(&folder, &before)?.is_empty() {
                kept.put_back()?;
            }
        }
        st::keep(&folder, s)?;
        if let Some(e) = error {
            return Err(e);
        }
        let _ = std::fs::write(talks.join("written.log"), std::fs::read_to_string(talks.join("written.log")).unwrap_or_default() + &log);
        let turns: usize = jobs.iter().map(Vec::len).sum();
        Ok(Some(format!(
            "{}: {better} of {turns} functions written again and kept, {lower} of them matching less for a reason that's recorded; {} turns left",
            split.module,
            turns_left - turns
        )))
    }
}

pub(super) fn spec() -> ToolSpec {
    ToolSpec {
        id: READABLE_TOOL,
        title: "Make matched source readable",
        summary: "In instruction matching, turn a split's first drafts into source a person would write, without anyone watching: types shared by the whole program, functions into source files by the file names the program's own texts give and by where they are, real names, then each file written again by a model as its author would have. Every change is compiled and compared: a function that matches exactly goes on doing so, any other one still does what the original does when run beside it, and one that matches less is kept only with the reason recorded. files or functions limits which are worked on. Asks the named AI backend, which may cost money, and runs the split's compiler (Deep mode). Call it again to go on where it stopped. The report, with each file's casts, raw offsets, made-up names, jumps and lines before and after, is readable.json in the work folder.",
        beginner: "Rewrites the recovered source so people can read it, checking that it still does the same.",
        toolset: Toolset::Native,
        effects: Effects::LAUNCHES_PROCESS.union(Effects::ACCESSES_NETWORK).union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<Params>,
        run: native_match_readable,
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Params {
    /// Absolute path of a split's folder with first drafts (native_match_first_pass). It is changed.
    folder: PathBuf,
    /// Absolute path of a folder for the conversations and the report.
    work: PathBuf,
    /// The configured AI backend to ask, by name (ai list).
    backend: String,
    /// Entry addresses (0x…) of the functions to work on. Default: all.
    #[serde(default)]
    functions: Vec<String>,
    /// Time after which no other round is started (default 240 minutes).
    #[serde(default)]
    minutes: Option<u64>,
}

fn native_match_readable(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params)?;
    if !p.folder.is_absolute() || !p.work.is_absolute() || p.work.starts_with(&p.folder) {
        return Err(ToolError::invalid("folder and work must be absolute paths, and work a folder apart from the split's"));
    }
    let minutes = p.minutes.unwrap_or(240);
    if minutes == 0 || minutes > MOST_MINUTES {
        return Err(ToolError::invalid(format!("minutes must be 1 to {MOST_MINUTES}")));
    }
    let Some(l) = light::of(&p.folder) else {
        return Err(ToolError::invalid(
            "This split's functions can't be compared without building the program: only 32-bit Windows programs from Visual C++ can.",
        ));
    };
    let mut s = st::read(&p.folder).unwrap_or_default();
    if !p.functions.is_empty() {
        let own: Result<BTreeSet<String>, ToolError> = p
            .functions
            .iter()
            .map(|f| {
                u64::from_str_radix(f.trim().trim_start_matches("0x"), 16).map(key).map_err(|_| ToolError::invalid(format!("{f:?} isn't an address (0x…)")))
            })
            .collect();
        s.only = own?;
    }
    let (hub, mut small, ws) = small_model_bench::alone(ctx, &p.backend, &p.work)?;
    let mut worker = small_model_bench::worker(&hub, &ws, ctx.cancel.clone());
    let module = p.folder.file_name().map_or_else(|| "split".to_string(), |n| n.to_string_lossy().into_owned());
    let split = Split { folder: p.folder.clone(), original: Some(p.folder.join("original.bin")), module };
    let started = Instant::now();
    let first = p.work.join("before.json");
    let state = |s: &Stages| -> Result<Value, ToolError> {
        let graded = l.grade()?;
        let good: Vec<(&u64, &Graded)> = graded.iter().filter_map(|(e, g)| Some((e, g.as_ref().ok()?))).collect();
        let exact: Vec<String> = good.iter().filter(|g| g.1.exact).map(|g| key(*g.0)).collect();
        Ok(json!({
            "functions": graded.len(), "compile": good.len(), "exact": exact.len(), "exact_functions": exact,
            "matched": good.iter().map(|g| g.1.matched).sum::<u64>(), "out_of": good.iter().map(|g| g.1.out_of).sum::<u64>(),
            "files": reads_of(&p.folder, s)?,
        }))
    };
    let before: Value = match std::fs::read(&first).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
        Some(b) => b,
        None => {
            let b = state(&s)?;
            craft_anything_platform::fs::write_atomic(&first, b.to_string().as_bytes())?;
            b
        }
    };
    let mut said: Vec<String> = Vec::new();
    let mut stopped = None;
    while started.elapsed().as_secs() < minutes * 60 && !worker.stop.is_cancelled() {
        ctx.report(None, said.last().cloned().unwrap_or_else(|| "Sharing the types".into()));
        match worker.tidy_part(&ws, &mut small, &split, &mut s) {
            Ok(Some(line)) => {
                st::keep(&p.folder, &s)?;
                let line = format!("{:.0} min: {line}", started.elapsed().as_secs_f64() / 60.0);
                let mut log = std::fs::read_to_string(p.work.join("rounds.txt")).unwrap_or_default();
                log.push_str(&format!("{line}\n"));
                craft_anything_platform::fs::write_atomic(&p.work.join("rounds.txt"), log.as_bytes())?;
                said.push(line);
            }
            Ok(None) => break,
            Err(e) => {
                stopped = Some(e.to_string());
                break;
            }
        }
    }
    st::keep(&p.folder, &s)?;
    let after = state(&s)?;
    let lost: Vec<&Value> = {
        let now: BTreeSet<&str> = after["exact_functions"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        before["exact_functions"].as_array().into_iter().flatten().filter(|e| e.as_str().is_some_and(|e| !now.contains(e))).collect()
    };
    let report = json!({
        "summary": format!("{} exact functions, {} before, {} lost; {} match less than they did, each with a reason.", after["exact"], before["exact"], lost.len(), s.lower.len()),
        "done": s.shared && s.grouped && s.named && s.readable,
        "stopped": stopped,
        "exact_lost": lost,
        "lower": s.lower,
        "before": before,
        "after": after,
        "rounds": said,
        "seconds": started.elapsed().as_secs(),
    });
    let path = p.work.join(REPORT);
    craft_anything_platform::fs::write_atomic(&path, &serde_json::to_vec_pretty(&report).map_err(|e| ToolError::internal(e.to_string()))?)?;
    Ok(ToolOutput::Value(json!({
        "summary": report["summary"], "done": report["done"], "stopped": report["stopped"], "exact_lost": report["exact_lost"],
        "rounds": report["rounds"], "report": path.display().to_string(), "seconds": report["seconds"],
    })))
}

/// What's counted of the functions worked on, by file.
fn reads_of(folder: &Path, s: &Stages) -> Result<BTreeMap<String, Reads>, ToolError> {
    let mut out: BTreeMap<String, Reads> = BTreeMap::new();
    for r in st::written(folder).iter().filter(|r| s.works_on(r.entry)) {
        let name = r.source.strip_prefix(folder).unwrap_or(&r.source).to_string_lossy().replace('\\', "/");
        let e = out.entry(name).or_default();
        *e += reads(r, &r.text);
        e.functions += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rough(entry: u64, file: &str, text: &str) -> Rough {
        Rough { entry, symbol: format!("f{entry}"), source: PathBuf::from(file), text: text.to_string() }
    }

    #[test]
    fn a_request_has_neighbours_of_one_file() {
        let long = "x".repeat(WRITING_BYTES * 2 / 3);
        let all = [rough(1, "a.cpp", "short"), rough(2, "a.cpp", &long), rough(3, "a.cpp", &long), rough(4, "b.cpp", "short")];
        let entries = |most| requests(&all, most).iter().map(|j| j.iter().map(|r| r.entry).collect::<Vec<_>>()).collect::<Vec<_>>();
        assert_eq!(entries(9), [vec![1, 2], vec![3], vec![4]]);
        assert_eq!(entries(2), [vec![1, 2], vec![3]]);
    }

    #[test]
    fn an_answers_functions_come_with_their_comments() {
        let (a, b) = (rough(1, "a.cpp", ""), rough(2, "a.cpp", ""));
        let code = "// Counts.\nint f1(int n)\n{\n    return n + 1;\n}\n\nvoid Other() {}\n";
        let got = texts_in(code, &[&a, &b]);
        assert_eq!(got.len(), 1);
        assert!(got[&1].starts_with("// Counts.") && got[&1].ends_with('}'));
    }

    #[test]
    fn a_functions_variables_get_the_names_an_answer_gives() {
        let text = "int Fire::Heat(int a1)\n{\n    int i2;\n    i2 = this->i2 + a1;\n    return i2 + other;\n}";
        let texts = [(1, ("Fire::Heat".to_string(), text.to_string()))].into();
        let names = variables_in("- `Heat.a1 = other`\nFire::Heat.i2 = sum\nHeat.sum = i9\nCool.a1 = no\n", &texts);
        let l = lookup::language("C++").unwrap();
        let new = tidy::with_names(text, l, &names[&1]);
        assert_eq!(new, "int Fire::Heat(int other2)\n{\n    int sum;\n    sum = this->i2 + other2;\n    return sum + other;\n}");
    }
}

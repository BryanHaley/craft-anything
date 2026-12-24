//! The permuter: after a function's first session, its best C is rewritten mechanically, one
//! small change at a time ([`rewrite`], as the matching decompiler's search does), each compiled with the
//! project's own compiler and kept only
//! when it matches more instructions. No model is asked, and the C stays the model's: the rewrites
//! change how it is written, not what it says it does, apart from the types it is tried with and
//! when a value kept in a local is read, which the original's instructions decide.
//! What the compiler puts into the function is rewritten too: its helpers, and the functions
//! written in the classes it uses, of which it gets a copy of its own where others need them as is.
//!
//! Each version is compiled by itself ([`Near`]), many a second between a few workers, and one that
//! comes nearer is then built with the whole program, which alone says what it scores and whether
//! another function suffers. The search takes some steps that are no better, as two changes are
//! often needed at once, and goes back to the best when that leads nowhere.

use super::small_model::{self as smm, Built};
pub(super) use craft_anything_decompile::rewrite::{self, Kind, Rng};
use craft_anything_decompile::rewrite::{Step, Version, Walk, moves};
use craft_anything_engine::tools::reasm_tools::quick::Near;
use craft_anything_engine::tools::reasm_tools::shuffle::{DEFAULT_TRIES, Locals};
use serde::Serialize;
use std::collections::BTreeMap;
/// The longest a rewrite's description is.
const SAID_BYTES: usize = 160;
/// Versions compiled before the next are made from what they came to.
const BATCH: usize = 6;
/// The most versions a run builds when each takes the whole program's build.
pub(super) const SLOW_PASSES: u32 = 30;
/// How far the quick score of the C it starts from may be from the build's, in percent of its
/// instructions: further, and it isn't a guide to this function.
const APART: u64 = 10;

/// One rewrite tried, and what came of it.
#[derive(Debug, Clone, Serialize)]
pub(super) struct Tried {
    pub kind: Kind,
    pub said: String,
    /// "kept", "made the same code", "no better", "scored less", "didn't build" or "broke another
    /// function".
    pub result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<(u64, u64)>,
}

/// A permuter run's result.
#[derive(Debug, Clone, Serialize)]
pub(super) struct Run {
    pub passes: u32,
    pub from: (u64, u64),
    pub to: (u64, u64),
    /// The best C it came to, when that is better than where it started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// What it changed to come to that, as a line diff.
    #[serde(skip)]
    pub changes: String,
    pub tried: Vec<Tried>,
}

impl Run {
    /// What it tried that didn't help, grouped by kind, for the second session's brief.
    pub(super) fn unhelpful_summary(&self) -> String {
        let mut by: BTreeMap<Kind, Tally<'_>> = BTreeMap::new();
        for t in self.tried.iter().filter(|t| t.result != "kept") {
            let e = by.entry(t.kind).or_default();
            e.0 += 1;
            *e.1.entry(t.result).or_default() += 1;
            if e.2.len() < 2 {
                e.2.push(&t.said);
            }
        }
        by.iter()
            .map(|(k, (n, results, examples))| {
                let how: Vec<String> = results.iter().map(|(r, c)| format!("{c} {r}")).collect();
                format!("- {} ({n} tried: {}), e.g. {}", k.name(), how.join(", "), examples.join("; "))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The rewrites it kept, in order.
    pub(super) fn kept(&self) -> Vec<&Tried> {
        self.tried.iter().filter(|t| t.result == "kept").collect()
    }
}

/// A kind's rewrites that didn't help: how many, each result's count, and a few of them.
type Tally<'a> = (usize, BTreeMap<&'a str, usize>, Vec<&'a str>);

/// Says how near a version comes, compiled by itself by one of `workers`; None when it doesn't
/// compile.
pub(super) struct QuickScore<'a> {
    pub workers: usize,
    pub score: &'a (dyn Fn(&str, usize) -> Option<Near> + Sync),
}

/// What a permuter run builds with and answers to.
pub(super) struct Hooks<'a> {
    /// True to try the locals in other orders before anything else.
    pub reorder: bool,
    /// The declarations the C is compiled with beside its own, for the types of what it uses.
    pub declarations: &'a str,
    /// Compiles a version by itself, when that can be done.
    pub quick: Option<QuickScore<'a>>,
    /// Builds an answer with the whole program and scores it.
    pub build: &'a mut dyn FnMut(&str) -> Built,
    /// True when it is to stop (a pause).
    pub stop: &'a dyn Fn() -> bool,
    /// Hears each rewrite kept.
    pub kept: &'a mut dyn FnMut(&Tried),
}
/// How near a version is, as the search over the rewrites reads it.
fn nearness(n: Near) -> rewrite::Near {
    rewrite::Near { share: smm::share(n.matched, n.out_of), alike: smm::share(n.alike, n.out_of), code: n.code }
}

/// Run the permuter over `code` (an answer: declarations and the definition of one of `names`),
/// which scored `from`: up to `passes` versions, each a rewrite or two away from the last, the best
/// kept. `hooks.stop` ends it early (a pause); `hooks.kept` hears each improvement.
pub(super) fn run(code: &str, from: (u64, u64), names: &[String], passes: u32, rng: &mut Rng, hooks: Hooks<'_>) -> Run {
    let Hooks { reorder, declarations, quick, build, stop, kept } = hooks;
    // Compiled by itself the C it starts from must come to about what the build said of it.
    let near = quick.as_ref().and_then(|q| (q.score)(code, 0)).filter(|n| n.matched.abs_diff(from.0) * 100 <= from.1 * APART);
    let quick = quick.filter(|_| near.is_some());
    let passes = if quick.is_some() { passes } else { passes.min(SLOW_PASSES) };
    let mut best = from;
    let mut tried: Vec<Tried> = Vec::new();
    let locals = Locals::of(code, names).filter(|_| reorder);
    let orders = locals
        .iter()
        .flat_map(|l| l.orders(DEFAULT_TRIES).into_iter().map(|o| (Kind::LocalsOrder, format!("declared them as {}", l.declared(&o)), l.with_order(&o))));
    // Then each statement at each place it can go, where a version costs little.
    let places = if quick.is_some() { moves(code, names) } else { Vec::new() };
    let first = orders.chain(places.into_iter().map(|(said, code)| (Kind::StatementOrder, said, code)));
    let mut walk = Walk::new(code, near.map(nearness), names, declarations, rng.clone()).with_first(first);
    let left = |tried: &[Tried]| usize::try_from(passes).unwrap_or(usize::MAX).saturating_sub(tried.len());
    while left(&tried) > 0 && !stop() && best.0 != best.1 {
        let batch = walk.propose(if quick.is_some() { BATCH.min(left(&tried)) } else { 1 });
        if batch.is_empty() {
            break;
        }
        let scores: Vec<Option<Near>> = quick.as_ref().map_or_else(|| vec![None; batch.len()], |q| at_once(q, &batch));
        for (v, near) in batch.into_iter().zip(scores) {
            // An order is noted for other functions' work, so it is kept whole.
            let said = if v.kind == Kind::LocalsOrder { v.said.join("; then ") } else { smm::cut(&v.said.join("; then "), SAID_BYTES * v.said.len().min(4)) };
            let kind = v.kind;
            let mut done = |result, score| {
                let t = Tried { kind, said: said.clone(), result, score };
                if result == "kept" {
                    kept(&t);
                }
                tried.push(t);
            };
            if quick.is_some() {
                let Some(n) = near else {
                    done("didn't build", None);
                    continue;
                };
                let result = match walk.judge(&v, nearness(n)) {
                    Step::Better => "",
                    Step::Same => "made the same code",
                    Step::Less => "scored less",
                    Step::NoBetter => "no better",
                };
                if !result.is_empty() {
                    done(result, Some((n.matched, n.out_of)));
                    continue;
                }
            }
            if stop() {
                break;
            }
            let (result, score) = match build(&v.code) {
                Built::Scored { broke, matched, out_of, .. } if !broke.is_empty() => ("broke another function", Some((matched, out_of))),
                Built::Scored { matched, out_of, .. } => {
                    let (was, is) = (smm::share(best.0, best.1), smm::share(matched, out_of));
                    if is > was {
                        best = (matched, out_of);
                        walk.keep(v, near.map(nearness));
                        ("kept", Some(best))
                    } else {
                        (if is < was { "scored less" } else { "no better" }, Some((matched, out_of)))
                    }
                }
                Built::Failed(_) | Built::Impossible(_) => ("didn't build", None),
            };
            done(result, score);
            if best.0 == best.1 {
                break;
            }
        }
    }
    let now = (best != from).then(|| walk.best().to_string());
    *rng = walk.rng();
    let changes = now.as_deref().map(|c| diff(code, c)).unwrap_or_default();
    Run { passes: u32::try_from(tried.len()).unwrap_or(u32::MAX), from, to: best, code: now, changes, tried }
}

/// How near each version comes, between the workers.
fn at_once(q: &QuickScore<'_>, batch: &[Version]) -> Vec<Option<Near>> {
    let workers = q.workers.max(1);
    let mut out = vec![None; batch.len()];
    std::thread::scope(|s| {
        let running: Vec<_> = (0..workers)
            .map(|w| {
                let mine = batch.iter().enumerate().skip(w).step_by(workers);
                s.spawn(move || mine.map(|(i, v)| (i, (q.score)(&v.code, w))).collect::<Vec<_>>())
            })
            .collect();
        for (i, near) in running.into_iter().filter_map(|h| h.join().ok()).flatten() {
            if let Some(slot) = out.get_mut(i) {
                *slot = near;
            }
        }
    });
    out
}

/// `before` and `after` as a line diff (`-` and `+` lines, with a line of context each side).
pub(super) fn diff(before: &str, after: &str) -> String {
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    // Longest common subsequence, by table: functions are short.
    let (n, m) = (a.len(), b.len());
    if n * m > 4_000_000 {
        return format!("(too long to compare: {n} and {m} lines)");
    }
    let mut t = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i][j] = if a[i] == b[j] { t[i + 1][j + 1] + 1 } else { t[i + 1][j].max(t[i][j + 1]) };
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if j < m && (i == n || t[i][j + 1] >= t[i + 1][j]) {
            ops.push(('+', b[j]));
            j += 1;
        } else {
            ops.push(('-', a[i]));
            i += 1;
        }
    }
    let near = |k: usize| ops[k.saturating_sub(1)..(k + 2).min(ops.len())].iter().any(|(c, _)| *c != ' ');
    ops.iter().enumerate().filter(|(k, _)| near(*k)).map(|(_, (c, l))| format!("{c} {l}")).collect::<Vec<_>>().join("\n")
}
#[cfg(test)]
mod tests {
    use super::*;

    const F: &str = "struct S { int a; };\nint __fastcall F(struct S *s, int n)\n{\n    int i = n * 2;\n    unsigned k = 3;\n    float f = 1.0f;\n    s->a = n + 1;\n    k = k + (int)n;\n    return i + s->a;\n}\n";

    fn names() -> Vec<String> {
        vec!["F".to_string()]
    }

    /// A run keeps only what scores better, and stops at a match.
    #[test]
    fn a_run_keeps_only_improvements() {
        let mut n = 0;
        let mut build = |c: &str| {
            n += 1;
            // Better whenever `unsigned` is gone from k's declaration.
            let m = if c.contains("unsigned k") { 5 } else { 10 };
            Built::Scored { matched: m, out_of: 10, difference: None, broke: Vec::new() }
        };
        let mut rng = Rng::new(11);
        let mut heard = 0;
        let r = run(
            F,
            (5, 10),
            &names(),
            200,
            &mut rng,
            Hooks { reorder: false, declarations: "", quick: None, build: &mut build, stop: &|| false, kept: &mut |_| heard += 1 },
        );
        assert_eq!((r.to, heard), ((10, 10), 1), "{:?}", r.tried);
        assert!(r.code.as_deref().is_some_and(|c| !c.contains("unsigned k")));
        assert!(r.tried.last().is_some_and(|t| t.result == "kept"), "it stops at the match");
    }

    /// Compiled by itself, only what comes nearer is built with the program; a step that is no
    /// worse can lead to one that is, and what the program's build says is what counts.
    #[test]
    fn a_quick_search_builds_only_what_comes_nearer() {
        // Two changes are needed at once: neither alone matches more.
        let near = |c: &str, _: usize| {
            let (k, i) = (!c.contains("unsigned k"), !c.contains("int i = n * 2"));
            let matched = if k && i { 10 } else { 5 };
            Some(Near { matched, out_of: 10, alike: matched, code: u64::from(k) * 2 + u64::from(i) })
        };
        let built = std::cell::Cell::new(0);
        let go = |answers: (u64, u64), from| {
            built.set(0);
            let mut build = |_: &str| {
                built.set(built.get() + 1);
                Built::Scored { matched: answers.0, out_of: answers.1, difference: None, broke: Vec::new() }
            };
            let quick = Some(QuickScore { workers: 2, score: &near });
            let hooks = Hooks { reorder: false, declarations: "", quick, build: &mut build, stop: &|| false, kept: &mut |_| {} };
            run(F, from, &names(), 600, &mut Rng::new(4), hooks)
        };
        let r = go((10, 10), (5, 10));
        assert!(r.to == (10, 10) && built.get() == 1 && r.tried.len() > 1, "{:?}", r.tried.last());
        let r = go((4, 10), (5, 10));
        assert!(r.code.is_none() && r.to == (5, 10) && built.get() > 1, "the program's build has the last word");
        // A quick score nowhere near the build's is no guide: each version is built.
        let r = go((5, 10), (9, 10));
        assert!(r.tried.len() <= SLOW_PASSES as usize && built.get() == r.tried.len());
    }

    /// With every single rewrite tried and none changing the code, several at once are tried too.
    #[test]
    fn a_search_goes_deeper_when_single_rewrites_run_out() {
        let near = |_: &str, _: usize| Some(Near { matched: 9, out_of: 10, alike: 9, code: 1 });
        let hooks = Hooks {
            reorder: false,
            declarations: "",
            quick: Some(QuickScore { workers: 1, score: &near }),
            build: &mut |_: &str| panic!("nothing came nearer"),
            stop: &|| false,
            kept: &mut |_| {},
        };
        let code = "int F(int a, int b)\n{\n    int c = a * b;\n    int d = a + b;\n    return c + d;\n}\n";
        let r = run(code, (9, 10), &names(), 300, &mut Rng::new(2), hooks);
        assert!(r.tried.iter().any(|t| t.said.matches("; then ").count() >= 2), "{}", r.tried.len());
    }

    /// Every kind of rewrite, on every answer a project has saved: none fails, whatever C a model wrote.
    #[test]
    #[ignore = "live: needs a project's saved answers; set CRAFT_ANYTHING_TRIED to its small-model/tried folder"]
    fn live_no_saved_answer_fails_a_rewrite() {
        let (mut codes, mut made, mut failed) = (0, 0, BTreeMap::<String, usize>::new());
        for e in std::fs::read_dir(std::env::var("CRAFT_ANYTHING_TRIED").unwrap()).unwrap().flatten() {
            let entry = e.path().file_stem().unwrap().to_string_lossy().rsplit('_').next().unwrap().to_string();
            let all: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(e.path()).unwrap()).unwrap();
            for code in all.iter().filter_map(|a| a["code"].as_str()) {
                codes += 1;
                // The function is the last thing defined, whatever it is called.
                let last = code.rfind("\n{").map_or(code, |i| &code[..i]);
                let name = last.rsplit('(').nth(1).and_then(|h| h.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).find(|w| !w.is_empty()));
                let names = vec![format!("sub_{entry}"), name.unwrap_or_default().to_string()];
                let types = rewrite::Types::of("", code);
                for (kind, _) in Kind::WEIGHTS {
                    for seed in 0..12 {
                        let mut rng = Rng::new(seed * 977 + 5);
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rewrite::rewrite(code, &names, kind, &types, &mut rng))) {
                            Ok(r) => made += usize::from(r.is_some()),
                            Err(_) => *failed.entry(format!("{entry} {}", kind.name())).or_default() += 1,
                        }
                    }
                }
            }
        }
        println!("{codes} answers, {made} rewrites made");
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// Run on a real function: what the search finds of it, by the quick score alone.
    #[test]
    #[ignore = "live: needs a split with a hybrid build and its compiler; set CRAFT_ANYTHING_QUICK_SPLIT to its folder, and CRAFT_ANYTHING_QUICK_ENTRIES"]
    fn live_a_real_function_is_searched() {
        use craft_anything_engine::tools::reasm_tools::{quick::Quick, small_model as sm};
        let folder = std::path::PathBuf::from(std::env::var("CRAFT_ANYTHING_QUICK_SPLIT").unwrap());
        for e in std::env::var("CRAFT_ANYTHING_QUICK_ENTRIES").unwrap().split(',') {
            let entry = u64::from_str_radix(e.trim_start_matches("0x"), 16).unwrap();
            let next = sm::next_function(&folder, &|x| x != entry).unwrap().unwrap();
            let given = std::fs::read_to_string(folder.join(sm::HEADER)).unwrap();
            let code = sm::with_inline(&given, &sm::brief(&folder, &next).unwrap().current.unwrap());
            let quick = Quick::open(&folder, &next, 3, std::sync::Arc::new(|| false)).unwrap();
            let score = |c: &str, w: usize| quick.score(c, w);
            let at = quick.score(&code, 0).unwrap();
            let declarations = std::fs::read_to_string(folder.join(sm::HEADER)).unwrap();
            let mut build = |c: &str| {
                let n = quick.score(c, 0).unwrap();
                Built::Scored { matched: n.matched, out_of: n.out_of, difference: None, broke: Vec::new() }
            };
            let names = [next.name.clone(), next.split_name.clone()];
            let t = std::time::Instant::now();
            let mut kept = |k: &Tried| println!("  {:?} {}: {} ({:?})", k.score, k.kind.name(), k.said, t.elapsed());
            let quick = Some(QuickScore { workers: 3, score: &score });
            let hooks = Hooks { reorder: false, declarations: &declarations, quick, build: &mut build, stop: &|| false, kept: &mut kept };
            let passes = std::env::var("CRAFT_ANYTHING_QUICK_PASSES").ok().and_then(|p| p.parse().ok()).unwrap_or(300);
            let r = run(&code, (at.matched, at.out_of), &names, passes, &mut Rng::new(entry), hooks);
            println!("{e}: {:?} to {:?} in {} tries, {:?}\n{}", r.from, r.to, r.passes, t.elapsed(), r.unhelpful_summary());
        }
    }

    /// Where only registers differ, the locals' orders are tried first, each from the C as it was.
    #[test]
    fn the_locals_orders_come_first_when_asked_for() {
        let code = "int f(int a)\n{\n    int i;\n    char *p;\n    i = a;\n    p = (char *)i;\n    return *p;\n}";
        let mut build = |c: &str| {
            let m = if c.contains("char *p;\n    int i;") { 9 } else { 5 };
            Built::Scored { matched: m, out_of: 10, difference: None, broke: Vec::new() }
        };
        let mut go = |reorder| {
            let hooks = Hooks { reorder, declarations: "", quick: None, build: &mut build, stop: &|| false, kept: &mut |_| {} };
            run(code, (5, 10), &["f".to_string()], 1, &mut Rng::new(3), hooks)
        };
        let r = go(true);
        assert_eq!((r.to, r.tried[0].kind, r.tried[0].result), ((9, 10), Kind::LocalsOrder, "kept"));
        assert!(go(false).tried.iter().all(|t| t.kind != Kind::LocalsOrder));
    }

    /// The diff shows the changed lines with their neighbours.
    #[test]
    fn a_diff_shows_what_changed() {
        let d = diff("a\nb\nc\nd\ne", "a\nb\nC\nd\ne");
        assert!(d.contains("- c") && d.contains("+ C") && d.contains("  b") && !d.contains("  a"), "{d}");
    }
}

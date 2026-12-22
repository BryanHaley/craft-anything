//! Instruction matching's register shuffler: `native_match_shuffle` builds a function's C again
//! with its locals declared in other orders, keeping the order that matches most. When all that is
//! left between a function's instructions and the original's is which registers (or which stack
//! slots) hold its values, the source's structure is already right: the compiler's choice follows
//! from things as small as the order its locals are declared in. Matching projects run a
//! permuter for exactly this residue and only for it, because its other rewrites (variables reused,
//! `do {} while (0)`) read as noise a model then chases (Snowboard Kids' agent fell into "doom
//! loops" on them). Reordering declarations changes nothing a reader would notice, so the kept
//! C stays C an author would have written.

use super::hybrid::load_record;
use super::roadmap::{Score, read_scores, write_scores};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SHUFFLE_TOOL: &str = "native_match_shuffle";
/// The most orders built, and the most and default time for all of them.
const MAX_TRIES: usize = 48;
pub const DEFAULT_TRIES: usize = 24;
const MAX_SECONDS: u64 = 3600;
/// All orders are tried for this many locals or fewer (24 orders); more get rotations and swaps.
const ALL_ORDERS: usize = 4;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: SHUFFLE_TOOL,
        title: "Try other orders of a function's locals",
        summary: "In instruction matching, for a function from C whose instructions differ from the original's only in registers or stack offsets (its score's first_difference says `registers` or `stack`): builds the hybrid again with the local variables declared at the top of its body in other orders (every order for up to 4, else rotations and swaps; at most tries builds), and keeps the order whose instructions match most, if one matches more and no other function matches less; otherwise the C is put back as it was. Changes only the order of those declarations. Reports each order's score. Writes the function's C file and the hybrid build (Deep mode).",
        beginner: "Tries declaring a function's variables in other orders, which changes which registers the compiler picks, and keeps the order that matches best.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<ShuffleParams>,
        run: native_match_shuffle,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShuffleParams {
    /// Absolute path of a split's folder, with its hybrid build.
    pub folder: String,
    /// The function's entry address (0x…), as hybrid.json has it.
    pub entry: String,
    /// The most orders built (at most 48, default 24).
    #[serde(default)]
    pub tries: Option<usize>,
    /// Time for all of them (at most 3600 seconds, default 1800).
    #[serde(default)]
    pub seconds: Option<u64>,
}

/// The local declarations at the top of a function's body: each one's text, and the span of all
/// of them in the definition (from the first's start to the last's end). Only plain ones count:
/// `type name;`, `type *name, other;`, `type name[4];` and those with a literal initializer, as
/// moving a declaration whose initializer calls or reads something could change what it does.
pub(super) fn locals(definition: &str) -> Option<(Vec<String>, std::ops::Range<usize>)> {
    let open = definition.find('{')? + 1;
    let mut at = open;
    let mut found: Vec<String> = Vec::new();
    let mut span: Option<std::ops::Range<usize>> = None;
    loop {
        let rest = &definition[at..];
        let skip = rest.len() - rest.trim_start().len();
        let start = at + skip;
        let Some(end) = definition[start..].find(';').map(|e| start + e + 1) else { break };
        let text = &definition[start..end];
        if !is_plain_declaration(text) {
            break;
        }
        found.push(text.to_string());
        span = Some(span.map_or(start..end, |s| s.start..end));
        at = end;
    }
    (found.len() >= 2).then(|| (found, span.unwrap_or(0..0)))
}

fn is_plain_declaration(text: &str) -> bool {
    let body = text.trim_end_matches(';').trim();
    if body.is_empty() || body.contains(['(', ')', '{', '}', '"', '\n']) && !body.contains("/*") || body.contains("//") || body.contains("/*") {
        return false;
    }
    let (head, init) = body.split_once('=').map_or((body, None), |(h, i)| (h.trim(), Some(i.trim())));
    if let Some(i) = init {
        let literal = i.trim_start_matches('-').trim_end_matches(['f', 'F', 'u', 'U', 'l', 'L']);
        let numeric = !literal.is_empty() && literal.chars().all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X' || c == '.');
        if !(numeric || literal.starts_with('\'') || i == "NULL" || i == "0") || head.contains(',') {
            return false;
        }
    }
    let words: Vec<&str> = head.split(|c: char| c.is_whitespace() || c == '*').filter(|w| !w.is_empty()).collect();
    const NOT: &[&str] = &["return", "goto", "break", "continue", "case", "default", "if", "else", "while", "for", "do", "switch"];
    let first = words.first().copied().unwrap_or("");
    words.len() >= 2
        && !NOT.contains(&first)
        && words.iter().all(|w| w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == ']' || c == ','))
}

/// The orders to try for `n` locals (indices), the one written first left out: every order for
/// up to [`ALL_ORDERS`], else the reversed one, each rotation, each neighbour swap and each moved
/// to the front. At most `max`.
pub(super) fn orders(n: usize, max: usize) -> Vec<Vec<usize>> {
    let start: Vec<usize> = (0..n).collect();
    let mut out: Vec<Vec<usize>> = Vec::new();
    let push = |o: Vec<usize>, out: &mut Vec<Vec<usize>>| {
        if o != start && !out.contains(&o) {
            out.push(o);
        }
    };
    if n <= ALL_ORDERS {
        let mut all = vec![start.clone()];
        for k in 1..n {
            let mut more = Vec::new();
            for o in &all {
                for j in 0..k {
                    let mut x = o.clone();
                    x.swap(j, k);
                    more.push(x);
                }
            }
            all.extend(more);
        }
        all.sort();
        for o in all {
            push(o, &mut out);
        }
    } else {
        push(start.iter().rev().copied().collect(), &mut out);
        for i in 0..n - 1 {
            let mut x = start.clone();
            x.swap(i, i + 1);
            push(x, &mut out);
        }
        for r in 1..n {
            let mut x = start.clone();
            x.rotate_left(r);
            push(x, &mut out);
        }
        for i in 1..n {
            let mut x = start.clone();
            let v = x.remove(i);
            x.insert(0, v);
            push(x, &mut out);
        }
    }
    out.truncate(max);
    out
}

/// A function's C with the plain locals at the top of its body ([`locals`]), to write again with
/// them in another order.
pub struct Locals {
    before: String,
    after: String,
    decls: Vec<String>,
    /// What is between the declarations (newlines and indents), kept as written.
    separators: Vec<String>,
}

impl Locals {
    /// The locals of the definition of one of `names` in `text`; None with fewer than two.
    pub fn of(text: &str, names: &[String]) -> Option<Locals> {
        let definition = super::small_model::definition_in(text, names)?;
        let at = text.find(definition)?;
        let (decls, span) = locals(definition)?;
        let inner = &definition[span.clone()];
        let mut separators = Vec::new();
        let mut pos = 0;
        for d in &decls {
            let i = inner[pos..].find(d.as_str()).map_or(pos, |i| pos + i);
            separators.push(inner[pos..i].to_string());
            pos = i + d.len();
        }
        Some(Locals { before: text[..at + span.start].to_string(), after: text[at + span.end..].to_string(), decls, separators })
    }

    /// The other orders to try, at most `max`.
    pub fn orders(&self, max: usize) -> Vec<Vec<usize>> {
        orders(self.decls.len(), max)
    }

    /// The whole text with its locals declared in `order`.
    pub fn with_order(&self, order: &[usize]) -> String {
        let mut out = self.before.clone();
        for (slot, i) in order.iter().enumerate() {
            out.push_str(self.separators.get(slot).map_or("", String::as_str));
            out.push_str(self.decls.get(*i).map_or("", String::as_str));
        }
        out.push_str(&self.after);
        out
    }

    /// The declarations in `order`, on one line.
    pub fn declared(&self, order: &[usize]) -> String {
        order.iter().filter_map(|i| self.decls.get(*i)).map(|d| d.trim()).collect::<Vec<_>>().join(" ")
    }
}

/// Whether a difference of this kind (a score's `wall`) is one the locals' order decides.
pub fn order_decides(wall: &str) -> bool {
    matches!(wall.split(':').next(), Some("registers" | "stack"))
}

/// Note beside the split at `folder` that `symbol` went from `from` to `to` of `out_of` matching
/// with its locals declared as `declared`, for the work on the program's other functions.
pub fn note_order(folder: &Path, symbol: &str, from: u64, to: u64, out_of: u64, declared: &str) {
    let _ = super::roadmap::add_note(
        folder,
        &format!(
            "The order locals are declared in changes this compiler's choice of registers and stack slots: {symbol} went from {from} to {to} of {out_of} matching with them declared as {declared}."
        ),
    );
}

/// A hybrid build's scores, by entry: matched and out of.
fn scored(v: &Value) -> BTreeMap<String, (u64, u64)> {
    v["functions"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| Some((f["entry"].as_str()?.to_string(), (f["matched"].as_u64()?, f["out_of"].as_u64().unwrap_or(0))))).collect())
        .unwrap_or_default()
}

fn native_match_shuffle(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ShuffleParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let tries = p.tries.unwrap_or(DEFAULT_TRIES);
    let seconds = p.seconds.unwrap_or(1800);
    if tries == 0 || tries > MAX_TRIES || seconds == 0 || seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("tries must be 1 to {MAX_TRIES} and seconds 1 to {MAX_SECONDS}")));
    }
    let entry = u64::from_str_radix(p.entry.trim().trim_start_matches("0x").trim_start_matches("0X"), 16)
        .map_err(|_| ToolError::invalid(format!("{:?} isn't an address (0x…)", p.entry)))?;
    let key = format!("{entry:#x}");
    let record = load_record(&folder)?.ok_or_else(|| ToolError::invalid("This split has no hybrid build (hybrid.json) yet"))?;
    let f = record
        .functions
        .iter()
        .find(|f| f.entry == entry)
        .ok_or_else(|| ToolError::invalid(format!("{key} isn't built from C in this split's hybrid.json")))?;
    let source = {
        let s = Path::new(&f.source);
        if s.is_absolute() { s.to_path_buf() } else { folder.join(s) }
    };
    // Its locals are read as C's: another language's file is left alone, and said so.
    let language = super::lookup::language_of(&f.source, super::hybrid::split_is_cpp(&folder));
    if !language.is_some_and(|l| l.taken_apart) {
        let what = language.map_or_else(|| "its file's language".to_string(), |l| l.name.to_string());
        return Ok(ToolOutput::Value(json!({
            "summary": format!("{}'s locals can't be put in other orders: declarations in {what} aren't read here.", f.symbol),
            "kept": false,
        })));
    }
    let original = std::fs::read_to_string(&source).map_err(|e| ToolError::io(source.display(), e))?;
    let names = [f.symbol.clone(), f.name.clone()];
    if super::small_model::definition_in(&original, &names).is_none() {
        return Err(ToolError::invalid(format!("{} has no definition of {}", source.display(), f.symbol)));
    }
    let Some(written) = Locals::of(&original, &names) else {
        return Ok(ToolOutput::Value(json!({
            "summary": format!("{} declares fewer than two plain locals at the top of its body, so there's no order to change.", f.symbol),
            "kept": false,
        })));
    };
    let scores_before = read_scores(&folder);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let build = |ctx: &mut Ctx<'_>| -> Result<Value, ToolError> {
        let out = super::hybrid::native_reasm_hybrid(ctx, json!({"folder": folder.display().to_string()}))?;
        Ok(match out {
            ToolOutput::Value(v) => v,
            other => serde_json::to_value(other.to_json()).unwrap_or(Value::Null),
        })
    };
    let baseline = build(ctx)?;
    if baseline["built"] != true {
        return Err(ToolError::invalid("The hybrid doesn't build as it is, so no order can be scored")
            .with_remediation("Build it with native_reasm_hybrid and fix what it says first."));
    }
    let base = scored(&baseline);
    let Some(&(start, out_of)) = base.get(&key) else { return Err(ToolError::invalid(format!("The hybrid build scored no {key}"))) };
    let mut best: (u64, Option<Vec<usize>>) = (start, None);
    let mut tried = Vec::new();
    let mut last_built: Option<Vec<usize>> = None;
    for order in written.orders(tries) {
        ctx.cancel.check()?;
        if Instant::now() >= deadline || best.0 >= out_of {
            break;
        }
        super::write(&source, written.with_order(&order).as_bytes())?;
        let v = build(ctx)?;
        last_built = Some(order.clone());
        let now = scored(&v);
        let matched = now.get(&key).map_or(0, |s| s.0);
        // An order that makes any other function match less isn't taken.
        let others_kept = base.iter().filter(|(k, _)| **k != key).all(|(k, (m, _))| now.get(k).is_some_and(|s| s.0 >= *m));
        let names: Vec<&str> =
            order.iter().filter_map(|i| written.decls.get(*i)).map(|d| d.trim_end_matches(';').rsplit([' ', '*']).next().unwrap_or("")).collect();
        tried.push(json!({"order": names, "built": v["built"], "matched": matched, "others_kept": others_kept}));
        if v["built"] == true && others_kept && matched > best.0 {
            best = (matched, Some(order));
        }
    }
    let kept = best.1.is_some();
    let final_text = best.1.as_ref().map_or_else(|| original.clone(), |o| written.with_order(o));
    super::write(&source, final_text.as_bytes())?;
    if last_built != best.1 {
        build(ctx)?;
    }
    // Trying orders isn't the function's builds getting nowhere: each function's count of builds
    // without a rise stays as it was, and this one's starts again if it rose.
    let mut scores: BTreeMap<String, Score> = read_scores(&folder);
    for (k, s) in scores.iter_mut() {
        if let Some(b) = scores_before.get(k) {
            s.flat = if *k == key && kept { 0 } else { b.flat };
        }
    }
    write_scores(&folder, &scores);
    if let Some(order) = &best.1 {
        note_order(&folder, &f.symbol, start, best.0, out_of, &written.declared(order));
    }
    let summary = if kept {
        format!(
            "{} now matches {} of {out_of} instructions (from {start}) with its locals declared in another order; that order is kept in {}.",
            f.symbol,
            best.0,
            source.display()
        )
    } else {
        format!("No order of {}'s {} locals matched more than the {start} of {out_of} it has, so its C is as it was.", f.symbol, written.decls.len())
    };
    Ok(ToolOutput::Value(json!({
        "summary": summary,
        "kept": kept,
        "matched_before": start,
        "matched": best.0,
        "out_of": out_of,
        "tried": tried,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain declarations at the top of a body are its locals, up to the first statement; one
    /// with a call in its initializer ends them, and fewer than two give nothing to reorder.
    #[test]
    fn a_functions_plain_locals_are_found_up_to_its_first_statement() {
        let def = "int f(int a)\n{\n    int i;\n    struct T *p, *q;\n    char buf[8];\n    int n = 0;\n    i = a;\n    return i;\n}";
        let (found, span) = locals(def).unwrap();
        assert_eq!(found, ["int i;", "struct T *p, *q;", "char buf[8];", "int n = 0;"]);
        assert!(def[span].starts_with("int i;"));
        assert!(locals("int f(void)\n{\n    int i;\n    int n = g();\n    return n;\n}").is_none(), "a call ends them, leaving one");
        assert!(locals("int f(void)\n{\n    return 1;\n}").is_none());
    }

    /// A function in a language whose declarations aren't read is left as it is, and told so.
    #[test]
    fn a_language_whose_locals_arent_read_is_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("Unit1.pas");
        let text = "function F: Integer; var A: Integer; B: Integer; begin F := 1; end;\n";
        std::fs::write(&source, text).unwrap();
        let record = json!({"version": 1, "compiler": {"family": "borland", "program": "dcc32", "runs_in": "host"}, "flags": [], "flags_from": "",
            "functions": [{"entry": 16, "name": "F", "source": source.display().to_string(), "symbol": "F", "from": "c"}]});
        std::fs::write(d.path().join("hybrid.json"), record.to_string()).unwrap();
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        let opts = crate::CallOptions::new(crate::Caller::Cli).with_consent(crate::Consent::Granted);
        let out = crate::Engine::new(s).call(SHUFFLE_TOOL, json!({"folder": d.path().display().to_string(), "entry": "0x10"}), opts).unwrap().to_json();
        assert!(out["result"]["kept"] == false && out["result"]["summary"].as_str().unwrap().contains("Pascal"), "{out}");
        assert_eq!(std::fs::read_to_string(&source).unwrap(), text);
    }

    /// Another order changes only where the locals are declared, in a text with more around them.
    #[test]
    fn another_order_moves_only_the_declarations() {
        let text = "int g;\nint f(int a)\n{\n    int i;\n    char *p;\n    i = a;\n    return i;\n}\nint h;\n";
        let l = Locals::of(text, &["f".to_string()]).unwrap();
        assert_eq!(l.orders(9), [[1, 0]]);
        assert_eq!(l.with_order(&[0, 1]), text);
        assert_eq!(l.with_order(&[1, 0]), text.replace("int i;\n    char *p;", "char *p;\n    int i;"));
        assert!(Locals::of(text, &["g".to_string()]).is_none());
    }

    /// Every other order for a few locals, and a bounded set of rotations and swaps for more,
    /// never the order as written and never one twice.
    #[test]
    fn orders_are_every_one_for_few_locals_and_some_for_many() {
        let three = orders(3, 48);
        assert_eq!(three.len(), 5, "3! less the one written: {three:?}");
        assert!(!three.contains(&vec![0, 1, 2]));
        let many = orders(8, 20);
        assert_eq!(many.len(), 20);
        let mut seen = many.clone();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), many.len());
        assert!(many.iter().all(|o| o.len() == 8 && o != &(0..8).collect::<Vec<_>>()));
    }
}

//! High accuracy mode's last pass: every function the rebuild maps to one of the original's
//! routines (`app/accuracy/map.json`) is audited line by line against that routine's pseudo-C by
//! the builder's own model, one function to a request, so a small model sees one pair at a time.
//! A local model costs nothing but time, and it catches what it got wrong while translating (the
//! lz4 run's Qwen recalled XXH32's tail step instead of reading it). Verdicts are kept in the
//! project's `checks/audit.json` (the harness's own folder, which the builder doesn't write) with a
//! hash of the code they judged, so a later round audits only the functions that changed. They
//! were once in `app/accuracy/audit.json`, where the xv6 builder had written its own audit notes
//! in another shape, which the first save would have replaced.

use super::*;
use craft_anything_engine::accuracy;
use craft_anything_engine::workspace::Claim;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The audit's record, next to the other High accuracy files.
pub const AUDIT: &str = "audit.json";
/// Differences shown in the check's note, at most.
const SHOWN: usize = 12;

/// What the auditor is told.
pub const AUDIT_SYSTEM: &str = "You audit one function of a rebuild against the original program's routine it claims to translate. You get the rebuild's function and the original's decompiled pseudo-C. Go through the rebuild line by line, and for each line find what the original does at that point. Report every difference in behaviour: a constant or a magic number, an operator, a comparison (< against <=), signed against unsigned, an integer's width or overflow, a shift, a mask, the order of steps, a loop's bounds or step, a branch missing, added or inverted, a value read or written in another place, a call missing or added, an error case handled differently. Don't report what doesn't change behaviour: names, formatting, comments, the language's own idioms (a for loop for a while loop, an iterator for an index), or the decompiler's artefacts (casts, temporary variables, goto for a loop). If the rebuild does something the original doesn't, that's a difference; if the original does something the rebuild leaves out, that's one too. Be exact and strict: a difference you aren't sure of is still worth reporting, marked as unsure. Reply with JSON only, no other text: {\"matches\": true or false, \"differences\": [{\"rebuild\": \"the rebuild's line or expression\", \"original\": \"the original's matching pseudo-C, or none\", \"problem\": \"what differs, briefly\", \"sure\": true or false}]}";

/// One function's audit, as kept in audit.json.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Audited {
    /// The hash of the code and pseudo-C it judged: when either changes, it's audited again.
    pub hash: String,
    pub original: String,
    pub matches: bool,
    #[serde(default)]
    pub differences: Vec<Difference>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Difference {
    #[serde(default)]
    pub rebuild: String,
    #[serde(default)]
    pub original: String,
    #[serde(default)]
    pub problem: String,
    #[serde(default = "yes")]
    pub sure: bool,
}

fn yes() -> bool {
    true
}

/// audit.json: each audited function by name.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(default = "version")]
    pub version: u32,
    #[serde(default)]
    pub functions: BTreeMap<String, Audited>,
}

fn version() -> u32 {
    accuracy::ACCURACY_VERSION
}

/// What the auditor said, when it said it in the asked shape.
#[derive(Debug, Deserialize)]
struct Answer {
    matches: bool,
    #[serde(default)]
    differences: Vec<Difference>,
}

/// The answer in a reply (its outermost JSON object); a "matches" with differences listed isn't a
/// match.
pub fn parse_answer(text: &str) -> Option<(bool, Vec<Difference>)> {
    let a = text.find('{')?;
    let b = text.rfind('}')?;
    let answer: Answer = serde_json::from_str(text.get(a..=b)?).ok()?;
    let real: Vec<Difference> = answer.differences.into_iter().filter(|d| !d.problem.trim().is_empty()).collect();
    Some((answer.matches && real.is_empty(), real))
}

/// The hash a verdict is kept under.
pub fn hash_of(code: &str, pseudo: &str) -> String {
    let mut h = Sha256::new();
    h.update(code.as_bytes());
    h.update([0u8]);
    h.update(pseudo.as_bytes());
    hex::encode(h.finalize()).chars().take(16).collect()
}

/// The question for one function.
pub fn question(name: &str, file: &str, code: &str, original: &str, pseudo: &str) -> String {
    format!("The rebuild's function {name} (app/{file}):\n```\n{code}\n```\n\nThe original's routine {original}, decompiled:\n```\n{pseudo}\n```")
}

/// The question when the original is data, not a routine (a table of strings a function of the
/// rebuild looks things up in): its contents as read from the file, instead of pseudo-C.
pub fn data_question(name: &str, file: &str, code: &str, original: &str, contents: &str) -> String {
    format!(
        "The rebuild's function {name} (app/{file}):\n```\n{code}\n```\n\nThe original's {original} is data, not a routine: the rebuild's function stands in for it (looks things up in it, or makes it). Its contents, as read from the original's file:\n```\n{contents}\n```\nCompare what the function gives for each entry with the data: every entry, in order, with its exact value (a string's spaces and padding count). In each difference, `original` is the data's entry."
    )
}

/// The original's `original` read as data, when there is data there to read: what it looks like
/// (a pointer table with each entry and what it points to, a string, a number), as text.
fn data_contents(cx: &CheckCx, original: &str) -> Option<String> {
    let out = cx.call("native_data_show", json!({"address": accuracy::original_ref(original)})).ok()?.to_json();
    let r = out.get("result")?;
    let shown = json!({"name": r.get("name"), "section": r.get("section"), "type": r.get("type"), "value": r.get("value")});
    serde_json::to_string_pretty(&shown).ok()
}

/// Write the audit's record (verdicts by function) to `path`, in the project's checks folder.
fn save_record(cx: &CheckCx, path: &std::path::Path, record: &mut AuditRecord) {
    record.version = accuracy::ACCURACY_VERSION;
    if let Ok(json) = serde_json::to_vec_pretty(record) {
        let _ = std::fs::create_dir_all(cx.ws.checks_dir());
        let _ = craft_anything_platform::fs::write_atomic(path, &json);
    }
}

pub struct AccuracyAuditCheck;

impl AccuracyAuditCheck {
    pub const ID: &'static str = "accuracy-audit";
}

impl Check for AccuracyAuditCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    /// High accuracy mode on a program, once the build has a map, with a model to ask (an API
    /// builder; a coding agent isn't one the checks can ask).
    fn applies(&self, cx: &CheckCx) -> bool {
        matches!(cx.ws.manifest.target, TargetRef::Local { .. })
            && cx.accurate()
            && cx.can_ask_builder_model()
            && cx.ws.app_dir().join(accuracy::DIR).join(accuracy::MAP).is_file()
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let app = cx.ws.app_dir();
        let dir = app.join(accuracy::DIR);
        let map = accuracy::read::<accuracy::FunctionMap>(&dir.join(accuracy::MAP)).map_err(|e| ToolError::invalid(format!("High accuracy audit: {e}.")))?;
        let path = cx.ws.checks_dir().join(AUDIT);
        let mut record: AuditRecord = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut claims = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        let mut couldnt: Vec<String> = Vec::new();
        let (mut asked, mut kept) = (0usize, 0usize);
        // Decompiling reads the original: open it if the study left nothing open.
        if let Err(e) = cx.open_original() {
            return Ok(CheckResult::couldnt_check(self.id(), round, format!("the original couldn't be opened to audit against: {}", e.message)));
        }
        // C, C++ and C# functions are found through clang's and Roslyn's syntax trees, once for
        // every file the map names, and each body is cut from its file by its lines.
        let compiled: Vec<std::path::PathBuf> = {
            let mut files: Vec<std::path::PathBuf> = map
                .functions
                .iter()
                .filter(|m| m.original.as_deref().is_some_and(|o| !o.trim().is_empty()))
                .map(|m| app.join(&m.file))
                .filter(|p| craft_anything_engine::source_fns::reads(p) && p.is_file())
                .collect();
            files.sort();
            files.dedup();
            files
        };
        let read = if compiled.is_empty() {
            craft_anything_engine::source_fns::SourceRead::default()
        } else {
            let s = cx.stop();
            craft_anything_engine::source_fns::read(
                &app,
                &compiled,
                &cx.store_dir(),
                std::time::Duration::from_secs(600),
                std::sync::Arc::new(move || s.paused()),
            )
        };
        for m in &map.functions {
            let Some(original) = m.original.as_deref().map(str::trim).filter(|o| !o.is_empty()) else { continue };
            let cx_stop = cx.stop();
            cx_stop.check()?;
            if let Some((_, why)) = read.unread.iter().find(|(f, _)| *f == m.file) {
                couldnt.push(format!("{} (app/{} couldn't be read for its functions: {why})", m.name, m.file));
                continue;
            }
            let code = std::fs::read_to_string(app.join(&m.file)).ok().and_then(|text| {
                if craft_anything_engine::source_fns::reads(&app.join(&m.file)) {
                    let f = read.functions.iter().find(|f| f.file == m.file && f.name == m.name)?;
                    craft_anything_engine::source_fns::lines_of(&text, f.first_line, f.last_line)
                } else {
                    accuracy::function_source(&text, &m.name)
                }
            });
            let Some(code) = code else {
                // A map entry for a function that isn't there is a wrong map, not an unknown: the
                // xv6 build mapped one that didn't exist.
                problems.push(format!("{} isn't in app/{}: correct map.json (the function's name and file) or remove the entry", m.name, m.file));
                claims.push(Claim::new(format!("{} is in app/{} as map.json says", m.name, m.file), false, "not found"));
                continue;
            };
            let (pseudo, data) = match cx
                // "start (0x80000058)" is asked for by its address.
                .call(
                    "native_function_pseudocode",
                    json!({"function": accuracy::original_ref(original), "limit": craft_anything_engine::tools::native_function::PSEUDO_MAX_PAGE}),
                ) {
                Ok(out) => (out.to_json().pointer("/result/pseudo_code").and_then(Value::as_str).unwrap_or_default().to_string(), false),
                // Not a routine: data the function stands in for (xv6's `states.0`, the table of
                // process-state names `state_name` looks up) is audited against its contents.
                Err(e) => match data_contents(cx, original) {
                    Some(contents) => (contents, true),
                    None => {
                        couldnt.push(format!("{} (the original's {original} couldn't be decompiled: {})", m.name, e.message));
                        continue;
                    }
                },
            };
            let hash = hash_of(&code, &pseudo);
            let verdict = match record.functions.get(&m.name).filter(|a| a.hash == hash) {
                Some(done) => {
                    kept += 1;
                    done.clone()
                }
                None => {
                    cx.say(&format!("Auditing {} against the original's {original}, line by line…", m.name));
                    let ask = |extra: &str| {
                        let asked =
                            if data { data_question(&m.name, &m.file, &code, original, &pseudo) } else { question(&m.name, &m.file, &code, original, &pseudo) };
                        let text = format!("{asked}{extra}");
                        cx.ask_builder_model(AUDIT_SYSTEM, vec![crate::model::Block::Text { text }])
                    };
                    // A reply not in the asked shape is asked for once more.
                    let reply = match ask("") {
                        None => break,
                        Some(r) => r?,
                    };
                    let parsed = match parse_answer(&reply) {
                        Some(p) => Some(p),
                        None => match ask("\n\nReply with the JSON object only.") {
                            None => break,
                            Some(r) => parse_answer(&r?),
                        },
                    };
                    let Some((matches, differences)) = parsed else {
                        couldnt.push(format!("{} (the audit's answer wasn't readable)", m.name));
                        continue;
                    };
                    asked += 1;
                    let a = Audited { hash, original: original.to_string(), matches, differences };
                    record.functions.insert(m.name.clone(), a.clone());
                    // Kept as it's made: an audit of every function takes many hours, and a pause
                    // or a stop part way once lost them all (the xv6 run's second audit, 88 in).
                    save_record(cx, &path, &mut record);
                    a
                }
            };
            let sure: Vec<&Difference> = verdict.differences.iter().filter(|d| d.sure).collect();
            let detail = verdict
                .differences
                .iter()
                .map(|d| {
                    format!("{}{} (original: {})", if d.sure { "" } else { "maybe: " }, d.problem, if d.original.is_empty() { "none" } else { &d.original })
                })
                .collect::<Vec<_>>()
                .join("; ");
            claims.push(Claim::new(format!("{} does what the original's {original} does", m.name), sure.is_empty(), detail));
            for d in sure {
                problems.push(format!(
                    "{}: {} (rebuild: {}; original: {})",
                    m.name,
                    d.problem,
                    d.rebuild,
                    if d.original.is_empty() { "none" } else { &d.original }
                ));
            }
        }
        save_record(cx, &path, &mut record);
        // What a review would find that no behaviour check does.
        for f in super::hygiene::scan(&app) {
            claims.push(Claim::new(f.title, false, f.shown()));
            problems.push(format!("{} ({}): {}", f.title.to_lowercase(), f.shown(), f.fix));
        }
        let audited = claims.len();
        if audited == 0 && !couldnt.is_empty() {
            return Ok(CheckResult::couldnt_check(self.id(), round, format!("no function could be audited: {}.", couldnt.join("; "))));
        }
        let passed = problems.is_empty();
        let mut note = if passed {
            format!("All {audited} mapped functions do what the original's routines do ({asked} audited now, {kept} unchanged since their last audit).")
        } else {
            format!(
                "The line-by-line audit found {} differences from the original: {}. Fix each to do what the original's pseudo-C does (read it again with native_function_pseudocode).",
                problems.len(),
                problems.iter().take(SHOWN).cloned().collect::<Vec<_>>().join("; ")
            )
        };
        if !couldnt.is_empty() {
            note.push_str(&format!(" Not audited: {}.", couldnt.join("; ")));
        }
        Ok(CheckResult { claims, ..CheckResult::new(self.id(), round, passed, note) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A "matches" that lists differences isn't a match; empty problems don't count; the JSON may
    /// come with words around it; anything else isn't an answer.
    #[test]
    fn answers_are_read_strictly() {
        let (ok, diffs) =
            parse_answer(r#"Here: {"matches": true, "differences": [{"rebuild": "a", "original": "b", "problem": "a shift by 3, not 2"}]} done"#).unwrap();
        assert!(!ok && diffs.len() == 1 && diffs[0].sure, "unsure only when it says so");
        assert_eq!(parse_answer(r#"{"matches": true, "differences": [{"problem": " "}]}"#).map(|(m, d)| (m, d.len())), Some((true, 0)));
        assert!(parse_answer("looks right").is_none() && parse_answer(r#"{"differences": []}"#).is_none());
        assert_ne!(hash_of("a", "b"), hash_of("a", "c"));
        assert_ne!(hash_of("ab", ""), hash_of("a", "b"), "the code and the pseudo-C are kept apart");
    }
}

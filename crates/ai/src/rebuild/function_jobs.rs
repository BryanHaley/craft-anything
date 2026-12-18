//! Instruction matching, function by function: each of the program's own functions is matched in
//! a small conversation of its own (a job), holding only what that function needs: its
//! disassembly, its decompiled C, the person's source for it when they gave some, and the types
//! and names it uses. A job ends when its function matches, or when the builder stops; the next
//! function then gets a job of its own. Once every function is matched or waiting, the build goes
//! back to the one conversation for the rest: grouping the files, the functions that waited, the
//! names, and whatever the checks ask.
//!
//! FDNY's Qwen builder, in one long conversation, read the same twenty disassembly files three and
//! four times each with every copy still in its context, and wrote no C between them: a small
//! model given the whole program at once loses its place.

use super::*;
use crate::tool_pick::SelectionSink;
use craft_anything_engine::tools::native_modules::read_inventory;
use craft_anything_engine::tools::reasm_tools::roadmap::{JOB_TRIES, NEXT_TOOL};
use std::collections::BTreeSet;

/// Jobs run before the round's checks: the check then shows the share rising as they go.
const JOBS_PER_ROUND: usize = 6;
/// The most of each part a job's first message quotes, in bytes.
const ASM_BYTES: usize = 14 * 1024;
const PSEUDO_BYTES: usize = 14 * 1024;
const PERSONS_LINES: usize = 200;
const TYPES_BYTES: usize = 8 * 1024;
/// Where each job's conversation is kept, under the project's records.
const JOBS_DIR: &str = "jobs";
/// The decompiled C of each function, written in the split's folder before its job.
pub(crate) const DECOMPILED_DIR: &str = "decompiled";

/// Starts a fresh builder conversation kept at the path it's given.
pub(super) type JobMaker = Box<dyn Fn(&Path) -> Result<crate::agent::ApiConversation, ToolError> + Send>;

/// Where the function-by-function work stands.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Phase {
    /// The split isn't there yet (the matching phases before it come first).
    NotYet,
    /// Jobs ran this round; what they did.
    Ran(String),
    /// Every function of the program's own is matched or waiting.
    Over,
}

/// One split to match: its folder and the original module it was made from.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Split {
    pub folder: PathBuf,
    pub original: Option<PathBuf>,
    /// The module's file name (D3DDrv.dll), for the shared header's name.
    pub module: String,
}

/// The splits to match, in the inventory's order (dependencies first); one when the target has a
/// single module.
pub(super) fn splits(ws: &Workspace) -> Vec<Split> {
    let app = ws.app_dir();
    let dir = app.join(kinds::matching::MATCH_DIR);
    let split =
        |folder: PathBuf| (folder.join("reasm.json").is_file() && folder.join(craft_anything_engine::tools::reasm_tools::LIBRARY).is_file()).then_some(folder);
    if let Some(inv) = read_inventory(&app) {
        return inv
            .own_except(&ws.manifest.match_exclude)
            .into_iter()
            .filter_map(|m| {
                let folder = split(dir.join(&m.name))?;
                Some(Split { folder, original: Some(Path::new(&inv.folder).join(&m.path)), module: m.name.clone() })
            })
            .collect();
    }
    let original = match &ws.manifest.target {
        TargetRef::Local { path } if path.is_file() => Some(path.clone()),
        _ => None,
    };
    let module = original.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "program".into());
    split(dir).map(|folder| Split { folder, original, module }).into_iter().collect()
}

/// `text` cut to at most `max` bytes at a line end, saying how much was left out.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let end = text[..end].rfind('\n').unwrap_or(end);
    format!("{}\n… ({} more bytes: read the file for the rest)", &text[..end], text.len() - end)
}

/// The identifiers in `text` (C or assembly), longer than two characters.
fn identifiers(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| w.len() > 2 && !w.starts_with(|c: char| c.is_ascii_digit())).collect()
}

/// The declarations in a split's generated header (`include/context.h`: a comment line, then the
/// declaration it's about) that name something `uses` uses, with their comments.
pub(super) fn types_for(header: &str, uses: &str) -> String {
    let wanted = identifiers(uses);
    let lines: Vec<&str> = header.lines().collect();
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("/*") || t.starts_with("//") || t.starts_with('#') {
            continue;
        }
        if identifiers(t).iter().any(|w| wanted.contains(w)) {
            if let Some(prev) = i.checked_sub(1).and_then(|p| lines.get(p)).filter(|p| p.trim_start().starts_with("/*")) {
                out.push_str(prev);
                out.push('\n');
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The person's function at `at` (`rebuild/<path>:<line>`, as the roadmap gives it): from that
/// line to the brace that closes its body, at most [`PERSONS_LINES`] lines.
pub(super) fn persons_function(rebuild: &Path, at: &str) -> Option<String> {
    let (path, line) = at.rsplit_once(':')?;
    let line: usize = line.parse().ok()?;
    let rel = path.strip_prefix("rebuild/").unwrap_or(path);
    let text = String::from_utf8_lossy(&std::fs::read(rebuild.join(rel)).ok()?).into_owned();
    let mut depth = 0i32;
    let mut opened = false;
    let mut out = Vec::new();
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

/// What a job starts with besides its function: the texts its first message quotes.
pub(super) struct JobParts<'a> {
    pub asm: &'a str,
    pub pseudo: Option<&'a str>,
    pub persons: Option<&'a str>,
    /// The split header's declarations it uses ([`types_for`]).
    pub types: &'a str,
    /// The module's shared header's file name.
    pub header: &'a str,
    pub compiler_line: &'a str,
}

/// What a job's conversation is told first: the one function, everything it needs to start, and
/// how the job ends.
pub(super) fn job_prompt(split: &Split, function: &Value, parts: &JobParts<'_>) -> String {
    let JobParts { asm, pseudo, persons, types, header, compiler_line } = *parts;
    let s = |k: &str| function[k].as_str().unwrap_or_default().to_string();
    let (entry, name) = (s("entry"), s("name"));
    let folder = split.folder.display();
    let mut p = format!(
        "This conversation has one job: make one function of {module} match the original, instruction for instruction, in real C. Only this function: the rest of the program is done in jobs of their own.\n\n\
Function: {name} at {entry} ({insns} instructions), {state}.\nSplit folder: {folder}\nIts disassembly: {asm_file}\n{module} is the program open for the native tools (native_function_disassemble, native_function_pseudocode and the rest take its addresses).\n",
        module = split.module,
        insns = function["instructions"].as_u64().unwrap_or(0),
        state = s("state"),
        asm_file = s("disassembly"),
    );
    if let (Some(m), Some(o)) = (function["matched"].as_u64(), function["out_of"].as_u64()) {
        p.push_str(&format!("Its last score: {m} of {o} instructions match"));
        if !function["first_difference"].is_null() {
            p.push_str(&format!("; the first difference: {}", function["first_difference"]));
        }
        p.push_str(".\n");
    }
    p.push_str(&format!("\nThe disassembly:\n```\n{}\n```\n", cut(asm, ASM_BYTES)));
    if let Some(src) = persons {
        p.push_str(&format!(
            "\nThe person's own source for it ({}): start from this and adapt it; keep its names, comments and shape:\n```c\n{}\n```\n",
            s("persons_source"),
            src
        ));
    }
    match pseudo {
        Some(c) => p.push_str(&format!(
            "\nThe decompiled C (Ghidra's; a starting point, not the source: its types, names and casts are guesses){}:\n```c\n{}\n```\n",
            if persons.is_some() { ", for where the person's source and the original differ" } else { "" },
            cut(c, PSEUDO_BYTES)
        )),
        None => p.push_str("\nThere's no decompiled C for it (native_function_pseudocode couldn't give any): write it from the disassembly.\n"),
    }
    if !types.trim().is_empty() {
        p.push_str(&format!("\nWhat the split's header ({folder}/include/context.h) says about the names it uses:\n```c\n{}\n```\n", cut(types, TYPES_BYTES)));
    }
    p.push_str(&format!(
        "\nThe job, in order:\n\
1. Write the function as real C in {folder}/src/{name}.c, one file for this function alone: from the person's source when it's there, else by turning the decompiled C into what its author wrote, with meaningful names for its values (never after registers like edi or esi), memory reached through structures and their fields (never a cast pointer plus an offset), and no assembly. Types and prototypes other functions share go in the module's shared header, {folder}/include/{header}: create it if it isn't there yet, otherwise add to it and keep what's there.\n\
2. Name things as you understand them: give this function a meaningful name (the person's name for it when their source has one; set it as the symbol in step 3), and name what it uses (the functions it calls, the globals it reads and writes, each struct and its fields) with native_name_set, with your confidence and the evidence, so every later function's decompiled C reads with those names. When a name already set turns out wrong for what this function shows, change it, here and where it's used: a wrong name misleads every function after.\n\
3. Add it with native_reasm_hybrid: folder {folder}, functions [{{\"entry\": \"{entry}\", \"source\": \"{folder}/src/{name}.c\", \"symbol\": <its name>}}]. Read its score and first difference.\n\
4. Change the C where it differs and add it again, until all its instructions match. Everything this function needs from include/context.h is quoted above, so don't read that header or scratch/FACTS.md whole: search them for a name you need instead. Compile errors and differing instructions mean the C isn't yet what its author wrote: the compiler ({compiler_line}) is the original's, so never write around it. Read other files only for what this function needs, and don't read again what's above.\n\
5. When it matches, end your turn with one line: the function's name and its score. If it won't come closer after several tries, end your turn saying what stands in the way: it waits, and the build moves on.",
    ));
    p
}

/// A one-line account of a job, for the run's reply.
fn job_line(name: &str, after: &Value) -> String {
    match (after["matched"].as_u64(), after["out_of"].as_u64()) {
        (Some(m), Some(o)) if m == o && o > 0 => format!("{name} matches ({m}/{o})"),
        (Some(m), Some(o)) => format!("{name} {m}/{o}"),
        _ => format!("{name} not built yet"),
    }
}

impl Worker {
    /// Run up to [`JOBS_PER_ROUND`] function jobs: each split in order, its next function from
    /// the roadmap (native_match_next), until every function is matched or waiting.
    pub(super) fn function_phase(&mut self, ws: &mut Workspace, deep: bool) -> Result<Phase, ToolError> {
        let Some(maker) = self.job_maker.take() else { return Ok(Phase::NotYet) };
        let result = self.function_jobs(ws, deep, &maker);
        self.job_maker = Some(maker);
        result
    }

    fn function_jobs(&mut self, ws: &mut Workspace, deep: bool, maker: &JobMaker) -> Result<Phase, ToolError> {
        // A module's jobs start once its split and library code are there, even while another
        // module's phases are still to do.
        let splits = splits(ws);
        if splits.is_empty() {
            return Ok(Phase::NotYet);
        }
        let mut done: Vec<String> = Vec::new();
        let mut opened: Option<PathBuf> = None;
        while done.len() < JOBS_PER_ROUND {
            let Some((split, next)) = self.next_function(&splits)? else { break };
            let line = self.function_job(ws, deep, maker, &split, &next, &mut opened)?;
            done.push(line);
        }
        if !done.is_empty() {
            return Ok(Phase::Ran(format!("Function jobs this round: {}.", done.join("; "))));
        }
        // Nothing left to do function by function: over, unless a module's phases are still to
        // do (the one conversation does them, and its jobs follow).
        let phases_left = !kinds::matching::missing_match_phases_except(&ws.app_dir(), &ws.manifest.match_exclude).trim().is_empty();
        Ok(if phases_left { Phase::NotYet } else { Phase::Over })
    }

    /// The function to work on (native_match_next's) and its split: one already in C and not
    /// matching first, in any split, so a module is finished before the next is started; then the
    /// first split with one not started.
    fn next_function(&self, splits: &[Split]) -> Result<Option<(Split, Value)>, ToolError> {
        let mut first_new = None;
        for split in splits {
            let out = self.call(NEXT_TOOL, json!({"folder": split.folder.display().to_string()}))?.to_json();
            let f = &out["result"]["function"];
            let state = f["state"].as_str().unwrap_or_default();
            if !f.is_object() || state.starts_with("waiting") {
                continue;
            }
            if state.starts_with("in C") {
                return Ok(Some((split.clone(), f.clone())));
            }
            first_new.get_or_insert_with(|| (split.clone(), f.clone()));
        }
        Ok(first_new)
    }

    /// One function's job: its decompiled C written ahead, a fresh conversation told only about
    /// it, and the roadmap told when it ends without a match.
    fn function_job(
        &mut self,
        ws: &mut Workspace,
        deep: bool,
        maker: &JobMaker,
        split: &Split,
        f: &Value,
        opened: &mut Option<PathBuf>,
    ) -> Result<String, ToolError> {
        let s = |k: &str| f[k].as_str().unwrap_or_default().to_string();
        let (entry, name) = (s("entry"), s("name"));
        let asm = std::fs::read_to_string(s("disassembly")).unwrap_or_default();
        // The job reads its module with the native tools, so it's the one open, whether or not
        // its decompiled C was written before (FDNY's job, resumed in a new app, found another
        // program open and couldn't disassemble the functions its function calls).
        self.open_module(split, opened);
        let pseudo = self.decompiled(split, &entry, &name, opened);
        let persons = f["persons_source"].as_str().and_then(|at| persons_function(&ws.app_dir(), at));
        let header_text = std::fs::read_to_string(split.folder.join("include").join("context.h")).unwrap_or_default();
        let uses = format!("{asm}\n{}", pseudo.as_deref().unwrap_or_default());
        let types = types_for(&header_text, &uses);
        let stem = Path::new(&split.module).file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "module".into());
        let header = format!("{stem}_types.h");
        let compiler_line = std::fs::read_to_string(split.folder.join("hybrid.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .map(|h| {
                format!(
                    "{} {}",
                    h["compiler"]["family"].as_str().unwrap_or("the original's"),
                    h["flags"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default()
                )
            })
            .unwrap_or_else(|| "the original's, as toolchain.json gives it".into());
        let parts =
            JobParts { asm: &asm, pseudo: pseudo.as_deref(), persons: persons.as_deref(), types: &types, header: &header, compiler_line: compiler_line.trim() };
        let prompt = job_prompt(split, f, &parts);
        let transcript = ws.records_dir().join(JOBS_DIR).join(format!("{}_{entry}.json", split.module));
        if let Some(dir) = transcript.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        crate::context::forget(&transcript);
        self.emit(RunEvent::Agent(AgentEvent::Status {
            text: format!("A job of its own for {name} at {entry} in {}: one function, from its decompiled C.", split.module),
        }));
        let mut job = maker(&transcript)?;
        if let Some((offered, required)) = self.offered.lock().unwrap_or_else(PoisonError::into_inner).clone() {
            job.require_tools(required);
            if let Some(picked) = job.take_tool_picking() {
                let _ = crate::tool_pick::SharedSink(picked).apply(&offered);
            }
        }
        let reply = self.turn(ws, &mut job, &prompt, deep, None);
        job.stop();
        drop(job);
        reply?;
        // Where it stands now: a job that ended without a match is counted, so one that won't
        // come right waits for the others.
        let folder = split.folder.display().to_string();
        let scores: Value = std::fs::read(split.folder.join(craft_anything_engine::tools::reasm_tools::roadmap::SCORES))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let after = &scores[entry.as_str()];
        let matched = after["out_of"].as_u64().is_some_and(|o| o > 0 && after["matched"].as_u64() == Some(o));
        if matched {
            return Ok(job_line(&name, after));
        }
        let _ = self.call(NEXT_TOOL, json!({"folder": folder, "ended": entry}));
        Ok(format!("{} (no match yet; after {JOB_TRIES} such jobs it waits)", job_line(&name, after)))
    }

    /// Open the split's original module, unless this round already did.
    fn open_module(&self, split: &Split, opened: &mut Option<PathBuf>) {
        let Some(original) = &split.original else { return };
        if opened.as_ref() != Some(original) && self.call("core_target_open", json!({"path": original.display().to_string()})).is_ok() {
            *opened = Some(original.clone());
        }
    }

    /// The function's decompiled C, from `decompiled/` in the split's folder or decompiled now
    /// (and written there); `None` when the decompiler gives none.
    fn decompiled(&self, split: &Split, entry: &str, name: &str, opened: &mut Option<PathBuf>) -> Option<String> {
        let path = split.folder.join(DECOMPILED_DIR).join(format!("{}_{name}.c", entry.trim_start_matches("0x")));
        if let Ok(text) = std::fs::read_to_string(&path) {
            return Some(text);
        }
        self.open_module(split, opened);
        opened.as_ref().filter(|o| split.original.as_ref() == Some(*o))?;
        let out = self.call(craft_anything_engine::tools::native_function::PSEUDOCODE_TOOL, json!({"function": entry, "limit": 5000})).ok()?.to_json();
        let code = out["result"]["pseudo_code"].as_str().filter(|c| !c.trim().is_empty())?.to_string();
        let text = format!("/* {name} at {entry}: the decompiler's C, a starting point for its job (not the source). */\n{code}\n");
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = craft_anything_platform::fs::write_atomic(&path, text.as_bytes());
        Some(text)
    }
}

/// What the one conversation is told once the function-by-function phase is over.
pub(super) const AFTER_FUNCTIONS: &str = "The function-by-function phase is over: every function of the program's own is matched or waiting (each split's ROADMAP.md), each in a file of its own under src/. Now the rest of the work, back in this conversation:\n\
- Group the functions into files by what they do: the person's own layout where they gave source, otherwise one file per part of the program (its rendering, its input, its files). Move each function whole, update its source with native_reasm_hybrid, and keep every function matching after the move. No folder of thousands of loose files.\n\
- Review the names across each module (functions, globals, structs and their fields) now that every function is written: change any that turned out wrong or vague, with native_name_set and in the C, so each says what it is.\n\
- Then the functions that wait (the roadmap lists them) and whatever the checks ask for.";

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the declarations naming what the function uses come along, each with its comment.
    #[test]
    fn a_jobs_types_are_the_declarations_it_uses() {
        let header = "/* About names. */\n#include <x.h>\n/* 0x100: the window */\nextern int g_window;\n/* 0x200: unused */\nextern int g_other;\n";
        let got = types_for(header, "mov eax, [g_window]\ncall sub_1");
        assert!(got.contains("g_window") && got.contains("the window"), "{got}");
        assert!(!got.contains("g_other") && !got.contains("include"), "{got}");
    }

    /// The person's function is taken from its definition's line to the brace closing its body.
    #[test]
    fn the_persons_function_is_its_whole_body() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.c"), "int x;\nint f(int a)\n{\n    if (a) { return 1; }\n    return 0;\n}\nint g(void) { return 2; }\n").unwrap();
        let body = persons_function(d.path(), "rebuild/a.c:2").unwrap();
        assert!(body.starts_with("int f(int a)") && body.ends_with('}') && !body.contains("int g"), "{body}");
    }

    /// The job is told the one function, starts from what's written, names as it goes and is
    /// told where its shared types go.
    #[test]
    fn a_job_is_about_one_function_and_names_what_it_uses() {
        let split = Split { folder: PathBuf::from("C:/p/match/D.dll"), original: None, module: "D.dll".into() };
        let f = json!({"entry": "0x10", "name": "sub_10", "instructions": 40, "state": "not started", "disassembly": "C:/p/match/D.dll/asm/a.s"});
        let parts = JobParts { asm: "push ebp", pseudo: Some("int sub_10(void) {}"), persons: None, types: "", header: "D_types.h", compiler_line: "msvc /O2" };
        let p = job_prompt(&split, &f, &parts);
        let at = |s: &str| p.find(s).unwrap_or_else(|| panic!("{s:?} not in {p}"));
        assert!(at("push ebp") < at("int sub_10(void)") && at("int sub_10(void)") < at("The job"));
        assert!(p.contains("src/sub_10.c") && p.contains("D_types.h") && p.contains("native_name_set") && p.contains("native_reasm_hybrid"));
    }
}

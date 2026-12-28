//! Instruction matching's check ([`MatchCheck`]): in matching mode a program's rebuild is the
//! original split into assembly (`native_reasm_split` in `app/match`) with functions written in C
//! one by one (`native_reasm_hybrid`). Each round builds the hybrid again from what it records,
//! scores every C function against the original's instructions, and holds the share of the
//! program's own instructions that match to the project's goal. The toolchain's library code
//! (`native_reasm_library`) isn't the program's, so it isn't counted either way. The hybrid also
//! is run as the original was: its runs are compared with the original's when Study kept them. The
//! share is always taken, first in every round; the person's own check is in addition to it, run
//! after it once the share reaches the goal (before then the program is mostly the original's
//! assembly, so it says little), and both must pass. With neither runs nor a check of theirs, nothing compares its
//! behaviour: that's said, and the share alone decides.

use super::*;
use craft_anything_engine::tools::reasm_tools::library_entries;
use craft_anything_engine::workspace::{Claim, MatchGoal, Score};
use std::collections::{BTreeMap, BTreeSet};

/// Where the split lives in the project's app folder.
pub const MATCH_DIR: &str = "match";
/// The check's id.
pub const ID: &str = "match";
/// The score the share is kept under, which High accuracy ratchets and the stall rule reads.
pub const SHARE: &str = "match share";
/// How many functions the note names of each list; all of them go to `checks/round-N/match.json`.
const SHOWN: usize = 8;
/// The longest a round's hybrid build may take.
const BUILD_SECONDS: u64 = 3600;
/// How long one run of the hybrid may take (as Study ran the original).
const RUN_MS: u64 = 8_000;

/// Matching mode's checks for a program: only this one (the person's own, when they set one, runs after it once the share is at the goal).
pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(MatchCheck)]
}

pub struct MatchCheck;

/// One function of the split, as scored this round.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Scored {
    pub entry: u64,
    pub name: String,
    pub insns: u32,
    /// Matched instructions: 0 for one still in assembly.
    pub matched: u32,
    pub in_c: bool,
    pub library: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<Value>,
}

/// The share of the program's own instructions (not the toolchain's library code) that its C
/// functions match, in percent; and the instructions it's out of. None when nothing is in scope.
pub fn share(functions: &[Scored]) -> Option<(f64, u64)> {
    let scope: Vec<&Scored> = functions.iter().filter(|f| !f.library).collect();
    let total: u64 = scope.iter().map(|f| u64::from(f.insns)).sum();
    let matched: u64 = scope.iter().filter(|f| f.in_c).map(|f| u64::from(f.matched.min(f.insns))).sum();
    (total > 0).then(|| (100.0 * matched as f64 / total as f64, total))
}

/// The C functions furthest off (most instructions left unmatched) first.
pub fn furthest_off(functions: &[Scored]) -> Vec<&Scored> {
    let mut v: Vec<&Scored> = functions.iter().filter(|f| f.in_c && !f.library && f.matched < f.insns).collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.insns - f.matched.min(f.insns)));
    v
}

/// The program's own functions still in assembly, biggest first: where the share has most to gain.
pub fn still_assembly(functions: &[Scored]) -> Vec<&Scored> {
    let mut v: Vec<&Scored> = functions.iter().filter(|f| !f.in_c && !f.library).collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.insns));
    v
}

fn entry_of(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16).ok(),
        _ => None,
    }
}

/// The split's functions with this round's hybrid scores and the library proof.
pub fn scored(split: &Value, hybrid: &Value, library: &BTreeSet<u64>) -> Vec<Scored> {
    let mut from_c: BTreeMap<u64, (u32, Option<Value>)> = BTreeMap::new();
    for f in hybrid.get("functions").and_then(Value::as_array).into_iter().flatten() {
        let Some(e) = f.get("entry").and_then(entry_of) else { continue };
        let matched = f.get("matched").and_then(Value::as_u64).unwrap_or(0);
        from_c.insert(e, (u32::try_from(matched).unwrap_or(u32::MAX), f.get("first_difference").filter(|d| !d.is_null()).cloned()));
    }
    split
        .get("functions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let entry = f.get("entry").and_then(entry_of)?;
            let insns = u32::try_from(f.get("insns").and_then(Value::as_u64)?).ok()?;
            let c = from_c.get(&entry);
            Some(Scored {
                entry,
                name: f.get("name").and_then(Value::as_str).unwrap_or_default().to_string(),
                insns,
                matched: c.map_or(0, |c| c.0),
                in_c: c.is_some(),
                library: library.contains(&entry),
                first_difference: c.and_then(|c| c.1.clone()),
            })
        })
        .collect()
}

fn line(f: &Scored) -> String {
    let diff = f.first_difference.as_ref().map_or_else(String::new, |d| {
        let side = |k: &str| d.get(k).and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str).unwrap_or("(end)").to_string();
        format!(
            ", first differs at instruction {}: {} where the original has {}",
            d.get("index").and_then(Value::as_u64).unwrap_or(0),
            side("rebuild"),
            side("original")
        )
    });
    let wall = f.first_difference.as_ref().and_then(|d| d.get("wall")).and_then(Value::as_str).map(|w| format!(". What differs: {w}")).unwrap_or_default();
    format!("{} at {:#x}: {} of {} instructions match{diff}{wall}", f.name, f.entry, f.matched.min(f.insns), f.insns)
}

impl CheckCx<'_> {
    /// The bar this project's matching build is held to.
    pub fn match_goal(&self) -> MatchGoal {
        self.worker.engine.session().match_goal_for(self.ws.manifest.matching)
    }
}

/// What a matching build of a program is told first (step 7): its own phases before High
/// accuracy's, then the C, one function at a time into the hybrid (native_match_next's roadmap), each until it matches, to the goal.
/// Where a function's C starts from, said in the brief and again whenever a matching build starts
/// or carries on: the person's own source when they gave some, else the decompiler's C, and only
/// then the disassembly by hand, which keeps nothing of the original's shape.
pub const HEAD_START: &str = "Start each function's C from what's already written, not from the assembly by hand: first the person's own source in rebuild/ when it has the function (adapt it); otherwise the decompiled C (core_target_open with the module, then native_function_pseudocode with the function's address), reworked into C the original's compiler accepts (its types, names and calls made real, its control flow kept) and adjusted until it matches. Write from the disassembly alone only when neither gives a start. Either way the result is the program's own code as its author wrote it, in its own language: values named for what they hold (never after registers like edi or esi), memory reached through structures and their fields (not a cast pointer plus an offset), and no assembly of your own anywhere in rebuild/, inline or in a file (the person's own inline assembly in their source is theirs: keep it or adapt it as it is). The hybrid refuses C that is the disassembly written out, and a write that adds assembly is refused. The original's compiler and flags made the original, so they are given, not something to get around: a compile error or an instruction that differs means the C isn't yet what its author wrote, never a compiler bug, and rewriting the C only to dodge an error or an optimisation is the wrong way. The aim is the input this compiler turns into those instructions, however it behaves.";

const MATCHING_BRIEF: &str = "\n\nInstruction matching mode is on: the rebuild is the original program itself, taken apart into assembly in app/match and rewritten in C one function at a time, compiled with the original's own compiler and flags, until the share of the program's own instructions that compile to the original's reaches the goal ({goal}%). Don't start a new program or choose another stack: app/match is the build, and the check builds it.\n\
Work in these phases first, each its own checklist step, in this order, before High accuracy's three below:\n\
1. Compiler: native_toolchain_identify with save: true names the original's compiler, its version and flags from its tells. If it names none or isn't sure (confidence none or low), ask the person with core_person_ask and compiler: true (it reaches them even when they let you decide other questions): give its best guess and how sure it is, and its question (the result's guess.ask). Then record their answer, as they give it, with native_toolchain_identify's stated (family, version, flags, and because: what they said), even if it's approximate, and build on it.\n\
2. Set it up: engines_compilers_list with save: true picks that compiler on this computer (or says how to get it); native_compiler_probe compiles a probe with it. A compiler the person stated goes ahead as best effort when its probe doesn't confirm it.\n\
3. Flags: native_flags_trial with save: true compiles one of the original's functions you have in C with candidate flag sets (from the tells, or the person's stated flags first) and keeps the best.\n\
4. Split: native_reasm_split with the original program, folder {folder} and moved: true; it must build back byte-identical. Then native_reasm_library with the same folder finds the toolchain's own library code (its C runtime), which isn't scored and isn't yours to write.\n\
{first_version}Before them, the modules: native_modules_inventory with save lists the target's programs and libraries and whose each is (ask the person about the unclear ones with core_person_ask, and give their answers as owners). With one module of the program's own, the phases above are for it. With more, each is rebuilt in its own folder, {folder}/<module>, in the inventory's order (dependencies first): the phases with module: <its file name> and the split's folder {folder}/<module>; a module whose toolchain rebuilds it whole (native_toolchain_identify's matching.rebuild says whole: Rust, Go, Swift, Delphi, Visual Basic 6, .NET, Java) is built from its rewritten source by its own build with native_reasm_whole in its folder instead of a split, and a library keeps the names and ordinals in its exports.def. One module at a time too, in that order, its functions one at a time. The share is across all of them, weighted by each one's own instructions, and the rebuilt modules run in the originals' place among the others.\n\
Then High accuracy's three phases, then the C:\n\
- Write each function as a C file under app/match/src/ and add it with native_reasm_hybrid (folder {folder}, functions: [{entry, source, symbol}]): it builds the hybrid and scores each C function against the original's instructions (matched of out_of, and the first difference). native_instructions_compare and native_reasm_swap show what differs; a function the hybrid refuses stays assembly for now.\n\
- {head_start}\n\
- One function at a time, each until it matches: native_match_next (folder {folder}) gives the function to work on now and writes ROADMAP.md in the folder with every function of the program's own and where it stands (the hybrid refreshes it after each build). The cycle: read that function's disassembly once, and the person's source for it when it has one; write its C; add it with native_reasm_hybrid and read its score and first difference; change the C where it differs and build again until it matches. Read anything else only to finish that function, and don't reread files you've read for it. Then native_match_next again. When only registers or stack offsets differ (the first difference says what differs), native_match_shuffle (folder {folder}, entry) tries its locals declared in other orders and keeps the best. The first try at a function is from its decompiled C and what you know. From the second on, don't feed the compiler variations: find out why it chose otherwise, by looking in it. The compiler is a program like the original, analysed with Ghidra too, and understanding it pays for every function after this one. Write two small sources alike but for the one thing in question that come out differently, and native_compiler_compare (folder {folder}, a, b) reports where in the compiler itself they part and the values that decided it. native_compiler_explore (folder {folder}) looks anywhere in the compiler with Ghidra: find a word in its messages, read a function as pseudo-C, follow what calls it and what it calls; use it whenever you wonder how the compiler does something, not only after a comparison. native_compiler_watch gives the values it has at any instruction of its own. Say the rule as you understand it, foretell what it does with a source or two you haven't tried, and compile those: a rule that holds tells you what to write, or that no source for this function alone can match (a function it calls has to be in another file, say). Each time a rule holds, add it to the compiler notes with native_match_note before going on, saying how you found it out: native_match_next shows them for every function. Then go back to the function: a rule that says what to change is enough, and the compiler doesn't have to be understood whole. The notes are earlier builders' work and can be wrong: when one doesn't fit what the compiler does, believe the compiler, find out why, and correct it (native_match_note with replaces). One that hasn't improved after a few builds waits, and native_match_next moves on by itself; don't retry it in a loop.\n\
- Each round the check builds the hybrid, scores the share against the goal and runs it like the original. The build is done at the goal once it behaves like the original: aim for 100%, but stop there. If the best share doesn't rise for {stall} rounds the build stops, as that usually means the compiler or the flags are wrong.";

/// How the program is made whole, right and readable before any function is made to match: the same
/// steps small model and swarm mode run by themselves ([`crate::rebuild::stages`]).
const FIRST_VERSION: &str = "5. The whole program first, in these steps, each its own checklist step, before a single function is matched by hand (when native_match_first_pass can't write for the original's compiler or processor, leave these out and start with the functions):\n\
   a. Whole: native_match_first_pass with the same folder and seconds: {seconds} writes source for every function without you and puts all that compile in the hybrid, matching or not. Build it with native_reasm_hybrid; what doesn't build stays assembly for now (native_reasm_swap).\n\
   b. Check: rebuild_check runs the project's check on that program. If it fails, find the function at fault by halving: native_reasm_swap builds half of those that don't match from assembly, and the check says which half has it. Correct only what makes that function do otherwise than the original, and go on until the check passes.\n\
   c. The same: for each function that doesn't match, write unit tests with native_match_test. A test is only inputs; the original says what they come to. Take every branch (covers_percent), then correct the function until it passes. Go on until every one passes and the check still does; one that can't be made to stays assembly, and say which.\n\
   d. Readable, one kind of change at a time, with a build after each: native_match_share gives the functions one of each declaration; native_match_rename replaces the made-up names (sub_…, Class_…, field_…, a1) with what things are, the same everywhere; native_match_format lays the source out (and it is laid out again before each commit from there on). Then go over each function that still reads as a decompiler's: members and indexes in place of addresses worked out from numbers, loops and returns in place of goto, no cast that does nothing, a short comment where the name doesn't say it all. Then native_match_group puts the functions into files by what they do, with headers beside them; native_match_files compiles those files whole and says which functions are other code beside the others: give each a file of its own. Last, native_match_document writes README.md, MATCHING.md and names.csv.\n\
   None of this may change a function's code: its `print` in the build's result (its instructions and what they refer to) stays the same. A score that didn't fall says less: one whose print changed has to pass its unit tests again or go back to how it was. When it's done, rebuild_check has to pass on the tidied source.\n\
   Only then match functions exactly, one at a time, as below, to the goal. native_match_next gives each with the source it has.\n";

/// The brief for a matching build whose split goes in `folder`, held to `goal`.
pub fn matching_brief(folder: &Path, goal: MatchGoal, first_pass_minutes: u32) -> String {
    let first = if first_pass_minutes == 0 { String::new() } else { FIRST_VERSION.replace("{seconds}", &(60 * first_pass_minutes).to_string()) };
    MATCHING_BRIEF
        .replace("{first_version}", &first)
        .replace("{head_start}", HEAD_START)
        .replace("{folder}", &folder.display().to_string())
        .replace("{goal}", &format!("{:.1}", goal.goal))
        .replace("{stall}", &goal.stall_rounds.to_string())
}

/// What a matching build still lacks of its own phases, in order, when it starts or carries on;
/// empty when it has them all.
pub fn missing_match_phases(app: &Path) -> String {
    missing_match_phases_except(app, &[])
}

/// [`missing_match_phases`], leaving out the modules the person excluded (the project's
/// `match_exclude`).
pub fn missing_match_phases_except(app: &Path, exclude: &[String]) -> String {
    use craft_anything_engine::accuracy as acc;
    use craft_anything_engine::tools::native_modules as nm;
    let Some(inv) = nm::read_inventory(app) else {
        return "\n\nStill missing for instruction matching, first: the target's modules listed (native_modules_inventory with save).".to_string();
    };
    if inv.order.len() > 1 {
        return missing_module_phases(app, &inv, exclude);
    }
    let tc = acc::read_toolchain(&app.join(acc::DIR).join(acc::TOOLCHAIN)).ok();
    let mut missing = Vec::new();
    if tc.as_ref().and_then(|t| t.compiler.as_ref()).is_none() {
        missing.push("the original's compiler (native_toolchain_identify with save, or the person's word with stated)");
    }
    if tc.as_ref().and_then(|t| t.setup.as_ref()).and_then(|s| s.probe.as_ref()).is_none() {
        missing.push("that compiler set up and probed (engines_compilers_list with save, native_compiler_probe)");
    }
    if tc.as_ref().is_none_or(|t| t.trial.is_none()) {
        missing.push("its flags tried (native_flags_trial with save)");
    }
    let folder = app.join(MATCH_DIR);
    if !folder.join("reasm.json").is_file() {
        missing.push("the split in app/match (native_reasm_split with moved)");
    }
    if !folder.join(craft_anything_engine::tools::reasm_tools::LIBRARY).is_file() {
        missing.push("the toolchain's library code found (native_reasm_library)");
    }
    if missing.is_empty() {
        return String::new();
    }
    format!(
        "

Still missing for instruction matching, in this order: {}. Finish these before writing C.",
        missing.join("; ")
    )
}

/// What each of a target's own modules still lacks, in rebuild order: its compiler, set up and
/// probed, and a split or a whole build in its folder.
fn missing_module_phases(app: &Path, inv: &craft_anything_engine::tools::native_modules::Inventory, exclude: &[String]) -> String {
    use craft_anything_engine::accuracy as acc;
    let mut lines = Vec::new();
    for m in inv.own_except(exclude) {
        let folder = app.join(MATCH_DIR).join(&m.name);
        let tc = acc::toolchain_path(app, Some(&m.name)).ok().and_then(|p| acc::read_toolchain(&p).ok());
        let mut missing = Vec::new();
        if tc.as_ref().and_then(|t| t.compiler.as_ref()).is_none() {
            missing.push("its compiler (native_toolchain_identify with save and module)");
        }
        if tc.as_ref().and_then(|t| t.setup.as_ref()).and_then(|s| s.probe.as_ref()).is_none() {
            missing.push("that compiler set up and probed (with module)");
        }
        if !folder.join("reasm.json").is_file() && !folder.join(craft_anything_engine::tools::reasm_tools::whole::WHOLE).is_file() {
            missing.push("a split (native_reasm_split) or a whole build (native_reasm_whole) in its folder");
        }
        if !missing.is_empty() {
            lines.push(format!("{}: {}", m.name, missing.join("; ")));
        }
    }
    if lines.is_empty() {
        return String::new();
    }
    format!("\n\nStill missing for instruction matching, module by module in rebuild order:\n- {}", lines.join("\n- "))
}

/// What to do when there's no split yet.
const NO_SPLIT: &str = "There's no split of the original in app/match yet. Instruction matching builds the original itself: split it with native_reasm_split (folder: the project's app/match, moved: true), then write its functions in C one by one with native_reasm_hybrid.";

impl Check for MatchCheck {
    fn id(&self) -> &'static str {
        ID
    }

    fn applies(&self, cx: &CheckCx) -> bool {
        matches!(cx.ws.manifest.target, TargetRef::Local { .. })
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let goal = cx.match_goal();
        // A target of many modules of its own: each is built and scored, and the share is across them.
        if let Some(inv) = craft_anything_engine::tools::native_modules::read_inventory(&cx.ws.app_dir()).filter(|i| i.order.len() > 1) {
            return super::matching_modules::run(cx, &inv);
        }
        let folder = cx.ws.app_dir().join(MATCH_DIR);
        let split: Value = match std::fs::read(folder.join("reasm.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            Some(v) => v,
            None => return Ok(CheckResult::new(ID, round, false, NO_SPLIT)),
        };
        cx.say("Building the hybrid and scoring its C functions…");
        let seconds = cx.stop().time_left().map_or(BUILD_SECONDS, |t| t.as_secs().clamp(1, BUILD_SECONDS));
        let hybrid = match cx.call("native_reasm_hybrid", json!({"folder": folder.display().to_string(), "seconds": seconds})) {
            Ok(out) => out.to_json().get("result").cloned().unwrap_or(Value::Null),
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => {
                let fix = e.remediation.as_deref().map_or_else(String::new, |r| format!(" {r}"));
                return Ok(CheckResult::new(ID, round, false, format!("The hybrid couldn't be built: {}{fix}", e.message)));
            }
        };
        if hybrid.get("built").and_then(Value::as_bool) != Some(true) {
            let why = hybrid.get("summary").and_then(Value::as_str).unwrap_or("it didn't build");
            let detail = serde_json::to_string(&hybrid).unwrap_or_default();
            let detail: String = detail.chars().take(2000).collect();
            return Ok(CheckResult::new(ID, round, false, format!("The hybrid didn't build: {why}. {detail}")));
        }
        let library: BTreeSet<u64> = library_entries(&folder);
        let functions = scored(&split, &hybrid, &library);
        let Some((share, out_of)) = share(&functions) else {
            return Ok(CheckResult::new(ID, round, false, "The split has no functions of the program's own to score."));
        };
        let in_c = functions.iter().filter(|f| f.in_c && !f.library).count();
        let own = functions.iter().filter(|f| !f.library).count();
        let exact = functions.iter().filter(|f| f.in_c && !f.library && f.matched >= f.insns).count();

        // Everything, where the builder can read it.
        let dir = cx.ws.checks_dir().join(format!("round-{round}"));
        let file = dir.join("match.json");
        let listed = file.strip_prefix(&cx.ws.root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let all = json!({
            "share": share, "goal": goal.goal, "instructions": out_of,
            "furthest_off": furthest_off(&functions), "still_assembly": still_assembly(&functions),
            "library_functions": library.len(),
        });
        let written = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&file, serde_json::to_vec_pretty(&all).unwrap_or_default())).is_ok();

        let mut r = CheckResult::new(ID, round, true, String::new());
        r.similarity = Some(share);
        r.good_enough = Some(goal.goal);
        r.scores.push(Score::higher(SHARE, share));
        if let Some(b) = hybrid.get("compiler").and_then(|c| c.get("best_effort")).and_then(Value::as_str) {
            r.note.push_str(&format!("Best effort: {b}\n"));
        }
        behaviour(cx, &folder, &hybrid, &mut r)?;
        let lib_note = if library.is_empty() {
            " No library code was proven (native_reasm_library), so the toolchain's own runtime counts too.".to_string()
        } else {
            format!(" {} functions of the toolchain's library code aren't counted.", library.len())
        };
        let mut note = format!(
            "{share:.1}% of the program's own instructions match (goal {:.1}%): {in_c} of {own} functions are in C, {exact} of them exactly, out of {out_of} instructions. A function still built from the split's assembly counts as none matched, however identical its bytes: only the instructions the compiler makes from C count.{lib_note}",
            goal.goal
        );
        let off = furthest_off(&functions);
        if !off.is_empty() {
            note.push_str(&format!("\nFurthest off:\n- {}", off.iter().take(SHOWN).map(|f| line(f)).collect::<Vec<_>>().join("\n- ")));
        }
        let next = still_assembly(&functions);
        if share < goal.goal && !next.is_empty() {
            note.push_str(&format!(
                "\nStill in assembly, biggest first:\n- {}",
                next.iter().take(SHOWN).map(|f| format!("{} at {:#x} ({} instructions)", f.name, f.entry, f.insns)).collect::<Vec<_>>().join("\n- ")
            ));
        }
        if written && (off.len() > SHOWN || next.len() > SHOWN) {
            note.push_str(&format!("\n(All of them in {listed}.)"));
        }
        if share >= goal.goal && share < 100.0 {
            note.push_str(&format!("\nAt the goal, not 100%: {} functions still differ from the original.", off.len() + next.len()));
        }
        r.note = format!("{}{note}", r.note);
        if written {
            r.artifacts.push(PathBuf::from(listed));
        }
        Ok(r)
    }
}

/// Whether the hybrid behaves like the original: each of the original's kept runs repeated with
/// the hybrid and compared. With none kept, and no check of the person's, nothing compares it.
fn behaviour(cx: &CheckCx, folder: &Path, hybrid: &Value, r: &mut CheckResult) -> Result<(), ToolError> {
    // The rebuilt program goes in bin/ under the original's name, so bin/ holds the latest rebuild.
    if let (Some(bin), Some(program), craft_anything_engine::workspace::TargetRef::Local { path }) =
        (cx.ws.bin_dir(), hybrid.get("program").and_then(Value::as_str).map(|p| folder.join(p)), &cx.ws.manifest.target)
        && program.is_file()
        && let Some(name) = path.file_name()
        && let Err(e) = std::fs::create_dir_all(&bin).and_then(|()| std::fs::copy(&program, bin.join(name)))
    {
        r.unknowns.push(format!("The rebuilt program couldn't be put in bin/: {e}"));
    }
    let originals = runs::captured(cx.ws);
    if originals.is_empty() {
        no_behaviour_compared(cx, r);
        return Ok(());
    }
    let Some(program) = hybrid.get("program").and_then(Value::as_str).map(|p| folder.join(p)) else {
        r.unknowns.push("The hybrid tool didn't say where its program is, so it wasn't run.".into());
        return Ok(());
    };
    behaviour_of(cx, &program, r)
}

/// Said when nothing compares the rebuild's behaviour (Study kept no runs, and the person set no
/// check of their own): the share alone decides, as the instruction match always does, and the
/// note says so rather than keeping a build at its goal from passing.
fn no_behaviour_compared(cx: &CheckCx, r: &mut CheckResult) {
    if cx.ws.manifest.check.is_none() {
        let said = "Nothing compared the rebuild's behaviour with the original's (Study kept no runs of it, and the project has no additional check of the person's), so the instruction match alone decides.";
        r.note = if r.note.is_empty() { said.to_string() } else { format!("{}\n{said}", r.note) };
    }
}

/// Each of the original's kept runs repeated with `program` (the hybrid, or the main program
/// among rebuilt modules) and compared with the original's.
pub fn behaviour_of(cx: &CheckCx, program: &Path, r: &mut CheckResult) -> Result<(), ToolError> {
    let originals = runs::captured(cx.ws);
    if originals.is_empty() {
        no_behaviour_compared(cx, r);
        return Ok(());
    }
    let names: Vec<String> = [Some(runs::original_name(&cx.ws.manifest.target, true)), program.file_stem().map(|s| s.to_string_lossy().into_owned())]
        .into_iter()
        .flatten()
        .collect();
    for original in &originals {
        let args: Vec<String> =
            original.get("arguments").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        let mut params =
            json!({"executable": program.display().to_string(), "arguments": args, "timeout_ms": RUN_MS, "idle_timeout_ms": RUN_MS, "settle_ms": 200});
        if let Some(cwd) = program.parent() {
            params["working_directory"] = json!(cwd.display().to_string());
        }
        let name = original.get("name").and_then(Value::as_str).unwrap_or("an input");
        match cx.call("runtime_walkthrough_record", params) {
            Ok(out) => {
                let got = out.to_json().get("result").cloned().unwrap_or(Value::Null);
                let built = json!({
                    "name": name,
                    "arguments": args,
                    "reason": got.pointer("/exit/reason"),
                    "exit_code": got.pointer("/exit/code"),
                    "lines": got.pointer("/terminal/lines").cloned().unwrap_or_else(|| json!([])),
                });
                r.claims.extend(runs::run_claims(original, &built, &names));
            }
            Err(e) if e.code == craft_anything_evidence::ErrorCode::Cancelled => return Err(e),
            Err(e) => r.claims.push(Claim::new(format!("The hybrid runs like the original with {name}"), false, format!("It couldn't be run: {}", e.message))),
        }
    }
    Ok(())
}

/// The best share any check round reached and the first round that reached it; None before one
/// was scored. The builder's own checks (round 0) don't count: they're part of its turn.
pub fn best_share(checks: &[CheckResult]) -> Option<(f64, u32)> {
    let mut best: Option<(f64, u32)> = None;
    for c in checks.iter().filter(|c| c.check == ID && c.round != crate::rebuild::self_check::SELF_CHECK_ROUND) {
        let Some(s) = c.similarity.filter(|s| s.is_finite()) else { continue };
        if best.is_none_or(|(b, r)| s > b || (s == b && c.round < r)) {
            best = Some((s, c.round));
        }
    }
    best
}

/// The best share and its round, when it hasn't risen in `stall_rounds` check rounds up to
/// `round` (a round whose hybrid didn't build counts too: it didn't raise it).
pub fn stalled(checks: &[CheckResult], round: u32, stall_rounds: u32) -> Option<(f64, u32)> {
    best_share(checks).filter(|(_, at)| round.saturating_sub(*at) >= stall_rounds.max(1))
}

/// Why a stalled matching build stopped, for the person: the best share and its round, the
/// functions furthest off, and the toolchain it's built with, which is the usual cause.
pub fn stall_message(ws: &Workspace, best: (f64, u32), round: u32, goal: MatchGoal) -> String {
    let (share, at) = best;
    let mut out = format!(
        "Instruction matching stopped: the best share, {share:.1}% of the program's own instructions in round {at}, hasn't risen in {} rounds (to round {round}; the goal is {:.1}%). This isn't a pass.",
        round - at,
        goal.goal
    );
    let latest: Option<Value> = std::fs::read(ws.checks_dir().join(format!("round-{round}")).join("match.json"))
        .or_else(|_| std::fs::read(ws.checks_dir().join(format!("round-{at}")).join("match.json")))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let off: Vec<String> = latest
        .as_ref()
        .and_then(|v| v.get("furthest_off"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(SHOWN)
        .filter_map(|f| {
            let insns = f.get("insns").and_then(Value::as_u64)?;
            let matched = f.get("matched").and_then(Value::as_u64).unwrap_or(0).min(insns);
            Some(format!(
                "{} at {:#x} ({matched} of {insns} instructions match)",
                f.get("name").and_then(Value::as_str).unwrap_or("?"),
                f.get("entry").and_then(Value::as_u64).unwrap_or(0)
            ))
        })
        .collect();
    if !off.is_empty() {
        out.push_str(&format!(" Furthest off: {}.", off.join("; ")));
    }
    out.push_str(" A stall like this usually means the compiler or the build or link flags are wrong.");
    // Many modules (step 9): the round's match.json has a row per module, not functions. The
    // modules with the most instructions left go first, each with the compiler its own
    // toolchain.json names, since one module's toolchain can be wrong while the others' are right.
    let mut modules: Vec<(String, u64, u64, String)> = latest
        .as_ref()
        .and_then(|v| v.get("modules"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| {
            let out_of = m.get("out_of").and_then(Value::as_u64)?;
            let matched = m.get("matched").and_then(Value::as_u64).unwrap_or(0).min(out_of);
            let state = m.get("state").and_then(Value::as_str).unwrap_or("?").replace('_', " ");
            Some((m.get("name").and_then(Value::as_str)?.to_string(), matched, out_of, state))
        })
        .collect();
    modules.sort_by_key(|(_, matched, out_of, _)| std::cmp::Reverse(out_of - matched));
    if !modules.is_empty() {
        let lines: Vec<String> = modules
            .iter()
            .take(SHOWN)
            .map(|(name, matched, out_of, state)| {
                let file = ws.app_dir().join(MATCH_DIR).join(name).join(craft_anything_engine::accuracy::TOOLCHAIN);
                let compiler = craft_anything_engine::accuracy::read_toolchain(&file).ok().and_then(|t| t.compiler).map_or_else(
                    || "its toolchain.json names no compiler".to_string(),
                    |c| format!("built with {} {} ({} confidence)", c.name, c.version.as_deref().unwrap_or("(no version)"), c.confidence),
                );
                format!("{name}: {matched} of {out_of} instructions match ({state}; {compiler})")
            })
            .collect();
        out.push_str(&format!(" Modules furthest off, most instructions left first: {}.", lines.join("; ")));
    }
    let tc = craft_anything_engine::accuracy::read_toolchain(
        &ws.app_dir().join(craft_anything_engine::accuracy::DIR).join(craft_anything_engine::accuracy::TOOLCHAIN),
    )
    .ok();
    match tc.as_ref().and_then(|t| t.compiler.as_ref()) {
        Some(c) => {
            let how = if c.confidence == "stated" { "the person's word".to_string() } else { format!("found with {} confidence", c.confidence) };
            out.push_str(&format!(" toolchain.json names {} {} ({how}).", c.name, c.version.as_deref().unwrap_or("(no version)")));
        }
        None => out.push_str(" toolchain.json names no compiler for the original."),
    }
    let hybrid: Option<Value> = std::fs::read(ws.app_dir().join(MATCH_DIR).join("hybrid.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(h) = &hybrid {
        let words = |k: &str| h.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default();
        let (flags, extra) = (words("flags"), words("extra_flags"));
        let from = h.get("flags_from").and_then(Value::as_str).unwrap_or("not recorded");
        let program = h.pointer("/compiler/program").and_then(Value::as_str).unwrap_or("?");
        out.push_str(&format!(
            " The hybrid compiles with {program}, flags \"{}\" (from {from}){}.",
            if flags.is_empty() { "(none)" } else { &flags },
            if extra.is_empty() { String::new() } else { format!(" and \"{extra}\" added") }
        ));
        if let Some(b) = h.get("best_effort").and_then(Value::as_str) {
            out.push_str(&format!(" It was built as best effort: {b}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The brief puts the compiler (asking the person when it's unknown), its set-up, the flags
    /// and the split before the C, names the project's split folder, goal and stall limit, and
    /// says one function at a time and stop at the goal.
    #[test]
    fn the_matching_brief_puts_its_phases_first_and_stops_at_the_goal() {
        let b = matching_brief(Path::new("C:/p/app/match"), MatchGoal { goal: 97.5, stall_rounds: 40 }, 0);
        assert!(!b.contains("native_match_first_pass"), "none when it is turned off");
        let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("{s:?} not in {b}"));
        assert!(at("native_toolchain_identify") < at("engines_compilers_list") && at("engines_compilers_list") < at("native_flags_trial"));
        assert!(at("native_flags_trial") < at("native_reasm_split") && at("native_reasm_split") < at("native_reasm_hybrid"));
        assert!(at("core_person_ask") < at("stated"), "an unknown compiler is asked about, then stated");
        assert!(b.contains("C:/p/app/match") && b.contains("97.5%") && b.contains("40 rounds"), "{b}");
        assert!(at("native_match_next") < at("stop there") && !b.contains("Broad strokes"), "one function at a time, never broad strokes");
        assert!(b.contains("native_modules_inventory") && b.contains("native_reasm_whole") && b.contains("C:/p/app/match/<module>"), "many modules: {b}");
        assert!(!b.contains("{folder}") && !b.contains("{goal}") && !b.contains("{stall}"));
    }

    /// Each missing phase is named in order until its file is there; then nothing is said.
    #[test]
    fn a_matching_builds_missing_phases_are_named_in_order() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let app = d.path();
        assert!(missing_match_phases(app).contains("native_modules_inventory"), "the modules come first");
        let m = app.join(MATCH_DIR);
        std::fs::create_dir_all(&m).unwrap_or_default();
        let inventory = |own: &[&str]| {
            json!({"version": 1, "folder": "C:/t", "modules": own.iter().map(|n| json!({"name": n, "path": n, "sha256": "", "size": 1, "format": "pe", "kind": "executable",
                "code": "native", "owner": "own", "because": "", "imports": [], "depends_on": [], "exports": []})).collect::<Vec<_>>(), "order": own, "outside": []})
            .to_string()
        };
        std::fs::write(m.join("modules.json"), inventory(&["sort.exe"])).unwrap_or_default();
        let all = missing_match_phases(app);
        let at = |s: &str| all.find(s).unwrap_or_else(|| panic!("{s:?} not in {all}"));
        assert!(at("compiler") < at("set up") && at("set up") < at("flags") && at("flags") < at("split") && at("split") < at("library"));
        let acc = app.join("accuracy");
        std::fs::create_dir_all(&acc).unwrap_or_default();
        std::fs::write(
            acc.join("toolchain.json"),
            json!({"version": 3, "original": "o", "sha256": "", "compiler": {"family": "gcc", "name": "GCC", "confidence": "stated", "because": []}, "tells": [],
                "setup": {"probe": {"result": "passed", "why": "", "program": "gcc", "runs_in": "host", "flags": [], "flags_from": "", "commands": [], "at_ms": 0}},
                "trial": {"flags": ["-O2"], "command": "gcc -O2", "percent": 100.0, "functions": [], "candidates": []}})
            .to_string(),
        )
        .unwrap_or_default();
        std::fs::write(m.join("reasm.json"), "{}").unwrap_or_default();
        let some = missing_match_phases(app);
        assert!(!some.contains("split") && some.contains("library"), "{some}");
        std::fs::write(m.join(craft_anything_engine::tools::reasm_tools::LIBRARY), "{}").unwrap_or_default();
        assert!(missing_match_phases(app).is_empty(), "{}", missing_match_phases(app));
        // Two modules of its own: each is named with what it lacks, until its folder has a split
        // or a whole build and its own toolchain.json.
        std::fs::write(m.join("modules.json"), inventory(&["snmpapi.dll", "netstat.exe"])).unwrap_or_default();
        let both = missing_match_phases(app);
        assert!(both.find("snmpapi.dll").is_some_and(|a| both.find("netstat.exe").is_some_and(|b| a < b)), "rebuild order: {both}");
        for name in ["snmpapi.dll", "netstat.exe"] {
            let f = m.join(name);
            std::fs::create_dir_all(&f).unwrap_or_default();
            std::fs::copy(acc.join("toolchain.json"), f.join("toolchain.json")).unwrap_or_default();
            std::fs::write(f.join(if name.ends_with(".dll") { "reasm.json" } else { "whole.json" }), "{}").unwrap_or_default();
        }
        assert!(missing_match_phases(app).is_empty(), "{}", missing_match_phases(app));
    }

    /// High accuracy's text for a matching build keeps its rule and three phases, not how a new
    /// program's --interfaces and --routine-tests are built.
    #[test]
    fn a_matching_build_gets_high_accuracys_phases_not_its_new_program() {
        let p = super::super::accuracy::accuracy_phases();
        assert!(p.contains("Routine analysis") && p.contains("Symbol analysis"));
        assert!(!p.contains("--routine-tests") && !p.contains("map.json, one entry"));
    }

    fn round(n: u32, share: Option<f64>) -> CheckResult {
        let mut r = CheckResult::new(ID, n, share.is_some(), "");
        r.similarity = share;
        r
    }

    /// The best share is the highest any real round reached, at the first round that reached
    /// it; a round that didn't raise it (lower, equal, or no hybrid at all) counts toward the
    /// stall, and the builder's own checks don't count.
    #[test]
    fn a_stall_counts_rounds_since_the_best_share_rose() {
        let checks = vec![round(1, Some(40.0)), round(2, Some(55.0)), round(3, Some(55.0)), round(4, None), round(5, Some(50.0)), round(0, Some(90.0))];
        assert_eq!(best_share(&checks), Some((55.0, 2)));
        assert_eq!(stalled(&checks, 5, 3), Some((55.0, 2)));
        assert_eq!(stalled(&checks, 4, 3), None);
        let mut rose = checks.clone();
        rose.push(round(6, Some(55.1)));
        assert_eq!(stalled(&rose, 6, 3), None, "it rose");
        assert_eq!(stalled(&[round(1, None)], 200, 1), None, "nothing scored yet: no best to stall at");
        assert_eq!(stalled(&checks, 2, 0), None, "0 rounds still waits one");
    }

    /// With many modules, the stop names the modules with the most instructions left, most
    /// first, each with the compiler its own folder's toolchain.json names.
    #[test]
    fn a_stall_across_modules_names_the_modules_furthest_off_and_their_compilers() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let ws = Workspace::create(d.path(), "m", "r", TargetRef::None).unwrap_or_else(|e| panic!("{e:?}"));
        let at = ws.checks_dir().join("round-3");
        std::fs::create_dir_all(&at).unwrap_or_default();
        let rows = json!({"modules": [
            {"name": "fmifs.dll", "state": "hybrid", "matched": 1500, "out_of": 1900},
            {"name": "chkdsk.exe", "state": "hybrid", "matched": 300, "out_of": 1200},
        ]});
        std::fs::write(at.join("match.json"), rows.to_string()).unwrap_or_default();
        let folder = ws.app_dir().join(MATCH_DIR).join("chkdsk.exe");
        std::fs::create_dir_all(&folder).unwrap_or_default();
        std::fs::write(
            folder.join(craft_anything_engine::accuracy::TOOLCHAIN),
            json!({"original": "chkdsk.exe", "sha256": "", "compiler": {"family": "msvc", "name": "MSVC", "version": "19.29", "confidence": "high"}})
                .to_string(),
        )
        .unwrap_or_default();
        let s = stall_message(&ws, (60.0, 1), 3, MatchGoal { goal: 99.0, stall_rounds: 2 });
        let (Some(chk), Some(fm)) = (s.find("chkdsk.exe: 300 of 1200"), s.find("fmifs.dll: 1500 of 1900")) else { panic!("modules not named: {s}") };
        assert!(chk < fm, "the module with more left comes first: {s}");
        assert!(s.contains("built with MSVC 19.29"), "{s}");
        assert!(s.contains("fmifs.dll: 1500 of 1900 instructions match (hybrid; its toolchain.json names no compiler)"), "{s}");
    }

    /// The stop says it isn't a pass, gives the best share and its round, the furthest-off
    /// functions, and the compiler and flags with where they came from.
    #[test]
    fn a_stall_says_what_was_reached_and_suspects_the_toolchain() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let ws = Workspace::create(d.path(), "m", "r", TargetRef::None).unwrap_or_else(|e| panic!("{e:?}"));
        let at = ws.checks_dir().join("round-9");
        std::fs::create_dir_all(&at).unwrap_or_default();
        std::fs::write(at.join("match.json"), json!({"furthest_off": [{"name": "deflate_slow", "entry": 4096, "insns": 300, "matched": 120}]}).to_string())
            .unwrap_or_default();
        let m = ws.app_dir().join(MATCH_DIR);
        std::fs::create_dir_all(&m).unwrap_or_default();
        std::fs::write(
            m.join("hybrid.json"),
            json!({"compiler": {"program": "cl.exe"}, "flags": ["/O2"], "flags_from": "the person's stated flags", "best_effort": "the person's word."})
                .to_string(),
        )
        .unwrap_or_default();
        let s = stall_message(&ws, (61.25, 4), 9, MatchGoal { goal: 99.0, stall_rounds: 5 });
        for want in [
            "61.2%",
            "round 4",
            "5 rounds",
            "isn't a pass",
            "deflate_slow at 0x1000 (120 of 300",
            "compiler or the build or link flags are wrong",
            "names no compiler",
            "cl.exe, flags \"/O2\" (from the person's stated flags)",
            "best effort",
        ] {
            assert!(s.contains(want), "{want:?} not in {s}");
        }
    }

    fn split() -> Value {
        json!({"functions": [
            {"entry": 0x1000, "name": "main", "insns": 100},
            {"entry": 0x2000, "name": "deflate", "insns": 300},
            {"entry": 0x3000, "name": "memcpy", "insns": 600},
            {"entry": 0x4000, "name": "crc32", "insns": 100},
        ]})
    }

    /// The share counts only the program's own instructions, a C function by its matched ones
    /// (never more than it has) and one still in assembly as none; the furthest-off and the next
    /// to write come out in order.
    #[test]
    fn the_share_is_of_the_programs_own_instructions() {
        let hybrid = json!({"functions": [
            {"entry": "0x1000", "matched": 100},
            {"entry": "0x2000", "matched": 150, "first_difference": {"index": 3, "original": ["mov"], "rebuild": ["lea"]}},
            {"entry": "0x3000", "matched": 600},
        ]});
        let lib: BTreeSet<u64> = [0x3000].into();
        let f = scored(&split(), &hybrid, &lib);
        let (s, out_of) = share(&f).unwrap_or_default();
        assert_eq!(out_of, 500, "the library function is out of scope");
        assert!((s - 50.0).abs() < 1e-9, "{s}");
        // Without the proof, the library counts.
        let (with_lib, _) = share(&scored(&split(), &hybrid, &BTreeSet::new())).unwrap_or_default();
        assert!(with_lib > s);
        assert_eq!(furthest_off(&f).iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["deflate"]);
        assert_eq!(still_assembly(&f).iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["crc32"]);
        assert!(line(furthest_off(&f)[0]).contains("lea where the original has mov"));
        // A matched count over the function's own size can't lift the share past it.
        let over = json!({"functions": [{"entry": "0x1000", "matched": 999}]});
        let (s, _) = share(&scored(&split(), &over, &lib)).unwrap_or_default();
        assert!((s - 20.0).abs() < 1e-9, "{s}");
        assert!(share(&[]).is_none());
    }
}

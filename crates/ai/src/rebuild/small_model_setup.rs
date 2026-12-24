//! Small model mode's setup: before the first function's session, Craft Anything itself makes
//! what the sessions work in, for each of the program's own modules in rebuild order, by calling
//! the tools a matching build's first phases use, each only when its record is missing:
//! `native_modules_inventory` (save), `native_toolchain_identify` (save), `engines_compilers_list`
//! (save), `native_compiler_probe` (save), `native_reasm_split` and `native_reasm_library`. The
//! model never runs a phase: it only translates functions. A step that needs a judgement (a
//! compiler nothing names surely, one that isn't on this computer or fails its probe, a split that
//! doesn't build back byte-identical) ends the run and says what the person must do.

use super::*;
use craft_anything_engine::accuracy as acc;
use craft_anything_engine::tools::native_modules as nm;
use craft_anything_engine::tools::reasm_tools::LIBRARY;
use craft_anything_formats::toolchain::entry::{Rebuild, matchable};

/// A tool call as the setup makes it: the tool's id and parameters, answered with its result.
pub(super) type Call<'a> = dyn FnMut(&str, Value) -> Result<Value, ToolError> + 'a;

/// What one remediation says when small model mode can't go on without the person.
const TURN_OFF: &str = "or turn small model mode off (the project's settings) for the builder to do it in its own conversation";

/// The libraries an older version's library.json in `folder` read (none when it read the set-up
/// compiler's and found none), or None when it is this version's or can't be read.
fn older_library(folder: &Path) -> Option<Vec<String>> {
    let v: Value = serde_json::from_slice(&std::fs::read(folder.join(LIBRARY)).ok()?).ok()?;
    let version = v["version"].as_u64()?;
    if version >= u64::from(craft_anything_engine::tools::reasm_tools::LIBRARY_VERSION) {
        return None;
    }
    let read = v["archives"].as_array().map(Vec::as_slice).unwrap_or_default();
    Some(read.iter().filter(|a| a["skipped"].is_null()).filter_map(|a| a["path"].as_str().map(str::to_string)).collect())
}

/// Whether a split in `folder` is ready for small model mode's sessions: split, its library code
/// found, and its compiler probed (or a hybrid build already made).
pub(super) fn split_ready(app: &Path, folder: &Path) -> bool {
    let probed = acc::read_toolchain(&acc::toolchain_for_folder(app, folder)).ok().and_then(|t| t.setup).and_then(|s| s.probe).is_some();
    folder.join("reasm.json").is_file() && folder.join(LIBRARY).is_file() && (probed || folder.join("hybrid.json").is_file())
}

/// Make every split small model mode needs that isn't there yet, through `call`, saying each step
/// through `say`. Errs, saying what the person must do, at a step that needs their judgement.
///
/// `first_pass`: minutes the matching decompiler has for each module before the first session.
pub(super) fn prepare(ws: &Workspace, first_pass: u32, call: &mut Call<'_>, say: &mut dyn FnMut(String)) -> Result<(), ToolError> {
    let app = ws.app_dir();
    if nm::read_inventory(&app).is_none() {
        say("Small model mode: listing the target's programs and libraries…".into());
        call(nm::INVENTORY_TOOL, json!({"save": true}))?;
    }
    let inv = nm::read_inventory(&app).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, "Small model mode couldn't list the target's programs and libraries (app/match/modules.json wasn't written).")
            .with_remediation(format!("List them (native_modules_inventory with save), {TURN_OFF}."))
    })?;
    let unclear: Vec<&str> = inv.modules.iter().filter(|m| m.owner == "unclear").map(|m| m.name.as_str()).collect();
    if !unclear.is_empty() {
        say(format!(
            "Small model mode works on the program's own modules only; whose these are isn't known, so they're left out until you say (native_modules_inventory with owners): {}.",
            unclear.join(", ")
        ));
    }
    let own = inv.own_except(&ws.manifest.match_exclude);
    if own.is_empty() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            "None of the target's modules is the program's own, so small model mode has no functions to translate.",
        )
        .with_remediation(format!("Say which modules are the program's own (native_modules_inventory with owners), {TURN_OFF}.")));
    }
    let many = inv.order.len() > 1;
    let mut whole = Vec::new();
    let mut tried = 0;
    for m in &own {
        tried += 1;
        let folder = if many { app.join(kinds::matching::MATCH_DIR).join(&m.name) } else { app.join(kinds::matching::MATCH_DIR) };
        let program = Path::new(&inv.folder).join(&m.path);
        let module = many.then_some(m.name.as_str());
        match prepare_module(&app, module, &m.name, &program, &folder, call, say)? {
            Some(why) => whole.push(why),
            None if first_pass > 0 => write_first(&folder, &m.name, first_pass, call, say),
            None => {}
        }
        if !many {
            break;
        }
    }
    if whole.len() == tried {
        return Err(ToolError::new(ErrorCode::NotSupported, format!("Small model mode translates functions into a split, and {}.", whole.join("; ")))
            .with_remediation(format!("Rebuild it whole from its source (native_reasm_whole), {TURN_OFF}.")));
    }
    for why in whole {
        say(format!("Small model mode leaves a module out: {why}."));
    }
    Ok(())
}

/// One module's setup, each step only when its record is missing. `Some(why)` for a module whose
/// toolchain rebuilds it whole, which has no functions to translate one at a time.
/// Have the matching decompiler write its source once, for every function not from C yet: a project
/// begun before there was one gets it too. It only helps, so a program it can't do (another
/// processor or compiler) goes on without.
fn write_first(folder: &Path, shown: &str, minutes: u32, call: &mut Call<'_>, say: &mut dyn FnMut(String)) {
    use craft_anything_engine::tools::reasm_tools::{FIRST_PASS_TOOL, first_pass_done};
    if first_pass_done(folder) {
        return;
    }
    say(format!("Small model mode: writing a first version of {shown} without the AI, for up to {minutes} minutes…"));
    match call(FIRST_PASS_TOOL, json!({"folder": folder.display().to_string(), "seconds": 60 * minutes})) {
        Ok(r) => say(format!("Small model mode: {}", r["summary"].as_str().unwrap_or("the first version is written."))),
        Err(e) => say(format!("Small model mode: no first version of {shown} was written ({}), so each function starts from its decompiled C.", e.message)),
    }
}

fn prepare_module(
    app: &Path,
    module: Option<&str>,
    shown: &str,
    program: &Path,
    folder: &Path,
    call: &mut Call<'_>,
    say: &mut dyn FnMut(String),
) -> Result<Option<String>, ToolError> {
    let tc = acc::toolchain_path(app, module).map_err(ToolError::invalid)?;
    let read = || acc::read_toolchain(&tc).ok();
    let with_module = |mut v: Value| {
        if let Some(m) = module {
            v["module"] = json!(m);
        }
        v
    };
    let hybrid = folder.join("hybrid.json").is_file();
    if read().and_then(|t| t.compiler).is_none() {
        say(format!("Small model mode: finding which compiler built {shown}…"));
        call(craft_anything_engine::tools::native_toolchain::TOOLCHAIN_TOOL, with_module(json!({"path": program.display().to_string(), "save": true})))?;
    }
    let rec = read();
    let named = rec.as_ref().and_then(|r| r.compiler.clone());
    let Some(compiler) = named.clone().filter(|c| c.confidence != "low") else {
        let weak = named.as_ref().map_or_else(String::new, |c| format!(" (only a weak tell points to {})", c.name));
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("Nothing in {shown} names the compiler that built it surely{weak}, and small model mode doesn't guess it."),
        )
        .with_remediation(format!(
            "Say which compiler built it (native_toolchain_identify with save and stated: its family, version and flags as you know them), {TURN_OFF}."
        )));
    };
    match matchable(Some(&compiler.family)) {
        Err(why) => return Err(ToolError::new(ErrorCode::NotSupported, format!("{shown} can't be matched yet: {why}."))),
        Ok(e) if matches!(e.rebuild, Rebuild::Whole) => {
            return Ok(Some(format!("{shown} is rebuilt whole by {}'s own build, not function by function", e.name)));
        }
        Ok(_) => {}
    }
    if rec.as_ref().and_then(|r| r.setup.as_ref()).and_then(|s| s.compiler.as_ref()).is_none() {
        say(format!("Small model mode: looking for {} on this computer…", compiler.name));
        call(craft_anything_engine::tools::compiler_tools::LIST_TOOL, with_module(json!({"save": true}))).map_err(|e| {
            let why = e.message.clone();
            e.with_remediation(format!("Get the original's compiler (engines_compiler_install, or engines_compiler_ask for one that can't be downloaded) and save it as the build's ({why}), {TURN_OFF}."))
        })?;
    }
    // A probe on the tells' suggestion, saved by an older reading of them, is done again when
    // the tells now suggest other flags: FDNY's modules were built without the /GS an older
    // reading left out, so no function with a cookie check could match.
    let stale = read().filter(|r| r.flags.as_ref().is_none_or(|f| f.reading < craft_anything_formats::toolchain::flags::READING));
    if let Some(was) = stale.and_then(|r| r.setup.and_then(|s| s.probe)).filter(|p| p.flags_from == craft_anything_engine::tools::compiler_probe::FROM_TELLS) {
        call(craft_anything_engine::tools::native_toolchain::TOOLCHAIN_TOOL, with_module(json!({"path": program.display().to_string(), "save": true})))?;
        let now = read().and_then(|r| r.flags).map(|f| f.suggested).unwrap_or_default();
        if !now.is_empty() && now != was.flags {
            say(format!(
                "Small model mode: the tells of {shown} now suggest {} (it was built with {}), so its compiler is probed again…",
                now.join(" "),
                was.flags.join(" ")
            ));
            // The compiler the probe passed with, which may not be the one set up (FDNY's
            // D3DDrv.dll had Visual Studio 2022 set up and .NET 2002 probed).
            let family = was.named.as_ref().map_or(compiler.family.clone(), |n| n.family.clone());
            call(
                craft_anything_engine::tools::compiler_probe::PROBE_TOOL,
                with_module(json!({"save": true, "program": was.program, "family": family, "runs_in": was.runs_in})),
            )?;
        }
    }
    // A split whose C was built with one compiler, and whose last probe was of another that
    // failed, has the compiler its C was built with probed again.
    if hybrid
        && let Some(probe) = read().and_then(|r| r.setup).and_then(|s| s.probe).filter(|p| p.result != "passed")
        && let Some(built) =
            std::fs::read(folder.join("hybrid.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).map(|v| v["compiler"].clone())
        && let Some(with) = built["program"].as_str().filter(|p| *p != probe.program)
    {
        say(format!("Small model mode: {shown}'s C was built with {with}, not the {} its last probe tried, so it is probed again…", probe.program));
        let family = built["family"].as_str().unwrap_or(&compiler.family);
        let runs_in = built["runs_in"].as_str().unwrap_or("host");
        call(
            craft_anything_engine::tools::compiler_probe::PROBE_TOOL,
            with_module(json!({"save": true, "program": with, "family": family, "runs_in": runs_in})),
        )?;
    }
    if !hybrid {
        let rec = read();
        let set_up = rec.as_ref().and_then(|r| r.setup.as_ref()).and_then(|s| s.compiler.as_ref()).map(|c| c.program.clone());
        let probed = rec.as_ref().and_then(|r| r.setup.as_ref()).and_then(|s| s.probe.as_ref()).is_some_and(|p| Some(&p.program) == set_up.as_ref());
        if !probed {
            say(format!("Small model mode: compiling a probe with {}…", compiler.name));
            call(craft_anything_engine::tools::compiler_probe::PROBE_TOOL, with_module(json!({"save": true})))?;
        }
        let Some(rec) = read() else {
            return Err(ToolError::new(ErrorCode::NotFound, format!("{shown}'s toolchain.json can't be read after its probe.")));
        };
        let Some(probe) = rec.setup.as_ref().and_then(|s| s.probe.clone()) else {
            return Err(ToolError::new(ErrorCode::NotFound, format!("The probe of {shown}'s compiler wasn't recorded.")));
        };
        let usable = probe.result == "passed"
            || craft_anything_engine::tools::compiler_probe::best_effort(&probe, rec.compiler.as_ref(), rec.processor.as_deref()).is_some();
        if !usable {
            return Err(ToolError::new(
                ErrorCode::ProgramFailed,
                format!("{shown}'s compiler ({}) didn't pass its probe ({}: {}), so no function can be built from C with it.", probe.program, probe.result, probe.why),
            )
            .with_remediation(format!(
                "Set up the original's compiler (engines_compilers_list, engines_compiler_install or engines_compiler_ask with save) and probe it (native_compiler_probe with save) until it passes, or state the compiler (native_toolchain_identify with stated), {TURN_OFF}."
            )));
        }
    }
    if !folder.join("reasm.json").is_file() {
        say(format!("Small model mode: splitting {shown} into its functions' assembly…"));
        let r = call(
            craft_anything_engine::tools::reasm_tools::SPLIT_TOOL,
            json!({"program": program.display().to_string(), "folder": folder.display().to_string()}),
        )?;
        let summary = r["summary"].as_str().unwrap_or("the split's build differs from the original");
        if r["byte_identical"] != true || r.pointer("/portable/moved/built") == Some(&json!(false)) {
            return Err(ToolError::new(
                ErrorCode::ProgramFailed,
                format!("The split of {shown} doesn't build back byte-identical with its code moved ({summary}), so small model mode can't put functions' C into it."),
            )
            .with_remediation(format!("Fix the split (native_reasm_split, native_reasm_build), {TURN_OFF}.")));
        }
    }
    if !folder.join(LIBRARY).is_file() {
        say(format!("Small model mode: finding the toolchain's library code in {shown}…"));
        call(craft_anything_engine::tools::reasm_tools::LIBRARY_TOOL, json!({"folder": folder.display().to_string()}))?;
    } else if let Some(archives) = older_library(folder) {
        // An older reading misses library code a newer one finds (near versions of the runtime's
        // functions), which a session would otherwise spend its answers on. The same libraries are
        // read again; if that fails, the older record stands.
        say(format!("Small model mode: finding the toolchain's library code in {shown} again, with this version's matching…"));
        let mut p = json!({"folder": folder.display().to_string()});
        if !archives.is_empty() {
            p["archives"] = json!(archives);
        }
        if let Err(e) = call(craft_anything_engine::tools::reasm_tools::LIBRARY_TOOL, p) {
            say(format!("Small model mode: {shown}'s library code couldn't be found again ({}), so its earlier list stands.", e.message));
        }
    }
    if !split_ready(app, folder) {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("Small model mode's setup of {shown} ran, but its split isn't ready (app/match needs reasm.json, library.json and a probed compiler)."),
        ));
    }
    Ok(None)
}

impl Worker {
    /// How long the matching decompiler has before the AI starts, from Settings.
    pub(super) fn first_pass_minutes(&self) -> u32 {
        self.engine.session().settings.match_first_pass_minutes()
    }

    /// [`prepare`], with the run's own tool calls, each said in the activity.
    pub(super) fn small_model_prepare(&self, ws: &Workspace) -> Result<(), ToolError> {
        let mut call = |tool: &str, params: Value| self.call(tool, params).map(|o| o.to_json().get("result").cloned().unwrap_or(Value::Null));
        let mut say = |text: String| self.emit(RunEvent::Agent(AgentEvent::Status { text }));
        prepare(ws, self.first_pass_minutes(), &mut call, &mut say)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tools' records as each would write them, for a one-module program built with MSVC.
    fn fake_tool(app: &Path, target: &Path, tool: &str, probe_result: &str) -> Value {
        let tc = app.join(acc::DIR).join(acc::TOOLCHAIN);
        let edit_tc = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = std::fs::read(&tc)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_else(|| json!({"version": 3, "original": "game.exe", "sha256": ""}));
            f(&mut v);
            std::fs::create_dir_all(tc.parent().unwrap()).unwrap();
            std::fs::write(&tc, v.to_string()).unwrap();
        };
        let folder = app.join(kinds::matching::MATCH_DIR);
        match tool {
            nm::INVENTORY_TOOL => {
                let m = json!({"name": "game.exe", "path": "game.exe", "sha256": "", "size": 1, "format": "pe", "kind": "executable", "code": "native",
                    "owner": "own", "because": "", "imports": [], "depends_on": [], "exports": []});
                let inv = json!({"version": 1, "folder": target.parent().unwrap().display().to_string(), "main": "game.exe", "modules": [m], "order": ["game.exe"], "outside": []});
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::write(folder.join(nm::MODULES), inv.to_string()).unwrap();
            }
            "native_toolchain_identify" => {
                edit_tc(&|v| v["compiler"] = json!({"family": "msvc", "name": "Microsoft C/C++", "version": "13.00", "confidence": "high"}))
            }
            "engines_compilers_list" => {
                edit_tc(&|v| v["setup"] = json!({"compiler": {"family": "msvc", "program": "C:/vc7/cl.exe", "runs_in": "host", "found_by": "folder"}}))
            }
            "native_compiler_probe" => edit_tc(
                &|v| v["setup"]["probe"] = json!({"result": probe_result, "why": "it names 13.00", "program": "C:/vc7/cl.exe", "runs_in": "host", "flags": ["/O2"], "flags_from": "tells", "commands": [], "at_ms": 0}),
            ),
            "native_reasm_split" => {
                std::fs::write(folder.join("reasm.json"), "{}").unwrap();
                return json!({"byte_identical": true, "summary": "Split it", "portable": {"moved": {"built": true}}});
            }
            "native_reasm_library" => std::fs::write(folder.join(LIBRARY), "{}").unwrap(),
            other => panic!("the setup called {other}"),
        }
        json!({})
    }

    fn project(d: &Path) -> (Workspace, PathBuf) {
        let target = d.join("orig").join("game.exe");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"MZ").unwrap();
        let ws = Workspace::create(&d.join("p"), "Game", "Match it", TargetRef::Local { path: target.clone() }).unwrap();
        (ws, target)
    }

    /// The first version is written once, after the split, and a program it can't be written for
    /// goes on without it.
    #[test]
    fn a_first_version_is_written_once_after_the_split() {
        let d = tempfile::tempdir().unwrap();
        let (ws, target) = project(d.path());
        let app = ws.app_dir();
        let mut called = Vec::new();
        let mut call = |tool: &str, p: Value| {
            called.push(tool.to_string());
            if tool == "native_match_first_pass" {
                assert_eq!(p["seconds"], 300);
                return Err(ToolError::invalid("not this processor"));
            }
            Ok(fake_tool(&app, &target, tool, "passed"))
        };
        prepare(&ws, 5, &mut call, &mut |_| {}).unwrap();
        assert_eq!(called.last().map(String::as_str), Some("native_match_first_pass"));
        let made = app.join(kinds::matching::MATCH_DIR).join("first_pass");
        std::fs::create_dir_all(&made).unwrap();
        std::fs::write(made.join("first_pass.json"), "{}").unwrap();
        prepare(&ws, 5, &mut |tool: &str, _: Value| -> Result<Value, ToolError> { panic!("{tool} called again") }, &mut |_| {}).unwrap();
    }

    /// With nothing made yet, the setup makes the split itself, one phase after another, each
    /// tool called once, and leaves a split the function sessions can start on.
    #[test]
    fn the_harness_makes_the_split_itself_in_phase_order() {
        let d = tempfile::tempdir().unwrap();
        let (ws, target) = project(d.path());
        let app = ws.app_dir();
        let mut called = Vec::new();
        let mut call = |tool: &str, _: Value| {
            called.push(tool.to_string());
            Ok(fake_tool(&app, &target, tool, "passed"))
        };
        prepare(&ws, 0, &mut call, &mut |_| {}).unwrap();
        assert_eq!(
            called,
            [
                "native_modules_inventory",
                "native_toolchain_identify",
                "engines_compilers_list",
                "native_compiler_probe",
                "native_reasm_split",
                "native_reasm_library"
            ]
        );
        assert!(split_ready(&app, &app.join(kinds::matching::MATCH_DIR)));
        // Ready: a second start calls nothing.
        let mut again = |tool: &str, _: Value| -> Result<Value, ToolError> { panic!("{tool} called again") };
        prepare(&ws, 0, &mut again, &mut |_| {}).unwrap();
        // A library list of an older version is made again, from the same libraries.
        let lib = app.join(kinds::matching::MATCH_DIR).join(LIBRARY);
        let old = json!({"version": 1, "compiler": "given", "archives": [{"path": "C:/vc7/lib/LIBCMT.LIB", "members": 9, "functions": 9}], "functions": [], "at_ms": 0});
        std::fs::write(&lib, old.to_string()).unwrap();
        let mut asked = Vec::new();
        let mut redo = |tool: &str, p: Value| {
            asked.push((tool.to_string(), p["archives"].clone()));
            Ok(fake_tool(&app, &target, tool, "passed"))
        };
        prepare(&ws, 0, &mut redo, &mut |_| {}).unwrap();
        assert_eq!(asked, [("native_reasm_library".to_string(), json!(["C:/vc7/lib/LIBCMT.LIB"]))]);
    }

    /// A step that needs the person's judgement ends the setup, saying what to do, before any
    /// later step: a compiler named only by a weak tell, or one whose probe fails.
    #[test]
    fn a_step_that_needs_judgement_stops_the_setup_and_says_what_to_do() {
        let d = tempfile::tempdir().unwrap();
        let (ws, target) = project(d.path());
        let app = ws.app_dir();
        let mut called = Vec::new();
        let mut call = |tool: &str, _: Value| {
            called.push(tool.to_string());
            let v = fake_tool(&app, &target, tool, "failed");
            if tool == "native_toolchain_identify" {
                let tc = app.join(acc::DIR).join(acc::TOOLCHAIN);
                let mut rec: Value = serde_json::from_slice(&std::fs::read(&tc).unwrap()).unwrap();
                rec["compiler"]["confidence"] = json!("low");
                std::fs::write(&tc, rec.to_string()).unwrap();
            }
            Ok(v)
        };
        let e = prepare(&ws, 0, &mut call, &mut |_| {}).unwrap_err();
        assert!(e.remediation.as_deref().unwrap_or_default().contains("stated"), "{e:?}");
        assert_eq!(called.last().map(String::as_str), Some("native_toolchain_identify"), "nothing after it: {called:?}");

        // Named surely now, the compiler set up fails its probe: no split is made on it.
        let tc = app.join(acc::DIR).join(acc::TOOLCHAIN);
        let mut rec: Value = serde_json::from_slice(&std::fs::read(&tc).unwrap()).unwrap();
        rec["compiler"]["confidence"] = json!("high");
        std::fs::write(&tc, rec.to_string()).unwrap();
        called.clear();
        let mut call = |tool: &str, _: Value| {
            called.push(tool.to_string());
            Ok(fake_tool(&app, &target, tool, "failed"))
        };
        let e = prepare(&ws, 0, &mut call, &mut |_| {}).unwrap_err();
        assert!(e.message.contains("probe"), "{e:?}");
        assert!(!called.iter().any(|t| t == "native_reasm_split"), "no split on a compiler that failed its probe: {called:?}");
    }

    /// A split already made whose probe took the tells' suggestion from an older reading of them
    /// has its tells read again, and its compiler probed again on what they now suggest; the
    /// next start reads nothing again.
    #[test]
    fn a_probe_on_an_older_reading_of_the_tells_is_done_again() {
        let d = tempfile::tempdir().unwrap();
        let (ws, target) = project(d.path());
        let app = ws.app_dir();
        let tc = app.join(acc::DIR).join(acc::TOOLCHAIN);
        prepare(&ws, 0, &mut |tool: &str, _: Value| Ok(fake_tool(&app, &target, tool, "passed")), &mut |_| {}).unwrap();
        std::fs::write(app.join(kinds::matching::MATCH_DIR).join("hybrid.json"), "{}").unwrap();
        let mut rec: Value = serde_json::from_slice(&std::fs::read(&tc).unwrap()).unwrap();
        rec["setup"]["probe"]["flags_from"] = json!(craft_anything_engine::tools::compiler_probe::FROM_TELLS);
        rec["flags"] = json!({"findings": [], "suggested": ["/O2"]});
        // Another compiler set up than the one its probe passed with: the probed one is probed again.
        rec["setup"]["compiler"]["program"] = json!("C:/vs2022/cl.exe");
        std::fs::write(&tc, rec.to_string()).unwrap();
        let mut called = Vec::new();
        let mut probed = Vec::new();
        let mut call = |tool: &str, params: Value| {
            called.push(tool.to_string());
            let mut v: Value = serde_json::from_slice(&std::fs::read(&tc).unwrap()).unwrap();
            match tool {
                "native_toolchain_identify" => {
                    v["flags"] = json!({"findings": [], "suggested": ["/O2", "/GS"], "reading": craft_anything_formats::toolchain::flags::READING});
                }
                "native_compiler_probe" => {
                    v["setup"]["probe"]["flags"] = v["flags"]["suggested"].clone();
                    v["setup"]["probe"]["program"] = params["program"].clone();
                    probed.push((params["program"].clone(), v["flags"]["suggested"].clone()));
                }
                other => panic!("the setup called {other}"),
            }
            std::fs::write(&tc, v.to_string()).unwrap();
            Ok(json!({}))
        };
        prepare(&ws, 0, &mut call, &mut |_| {}).unwrap();
        assert_eq!(called, ["native_toolchain_identify", "native_compiler_probe"]);
        assert_eq!(probed, [(json!("C:/vc7/cl.exe"), json!(["/O2", "/GS"]))]);
        let mut again = |tool: &str, _: Value| -> Result<Value, ToolError> { panic!("{tool} called again") };
        prepare(&ws, 0, &mut again, &mut |_| {}).unwrap();
    }

    /// A split whose C was built with one compiler, whose last probe failed on another, has the
    /// compiler its C was built with probed again.
    #[test]
    fn a_failed_probe_of_another_compiler_than_the_splits_is_done_again_with_its() {
        let d = tempfile::tempdir().unwrap();
        let (ws, target) = project(d.path());
        let app = ws.app_dir();
        let tc = app.join(acc::DIR).join(acc::TOOLCHAIN);
        prepare(&ws, 0, &mut |tool: &str, _: Value| Ok(fake_tool(&app, &target, tool, "passed")), &mut |_| {}).unwrap();
        let hybrid = json!({"compiler": {"family": "msvc", "program": "C:/vc7/cl.exe", "runs_in": "host"}});
        std::fs::write(app.join(kinds::matching::MATCH_DIR).join("hybrid.json"), hybrid.to_string()).unwrap();
        let mut rec: Value = serde_json::from_slice(&std::fs::read(&tc).unwrap()).unwrap();
        rec["flags"] = json!({"findings": [], "suggested": ["/O2"], "reading": craft_anything_formats::toolchain::flags::READING});
        rec["setup"]["probe"]["program"] = json!("C:/vs2022/cl.exe");
        rec["setup"]["probe"]["result"] = json!("failed");
        std::fs::write(&tc, rec.to_string()).unwrap();
        let mut probed = Vec::new();
        let mut call = |tool: &str, params: Value| {
            assert_eq!(tool, "native_compiler_probe");
            probed.push(params["program"].clone());
            let mut v: Value = serde_json::from_slice(&std::fs::read(&tc).unwrap()).unwrap();
            v["setup"]["probe"]["program"] = params["program"].clone();
            v["setup"]["probe"]["result"] = json!("passed");
            std::fs::write(&tc, v.to_string()).unwrap();
            Ok(json!({}))
        };
        prepare(&ws, 0, &mut call, &mut |_| {}).unwrap();
        assert_eq!(probed, [json!("C:/vc7/cl.exe")]);
        let mut again = |tool: &str, _: Value| -> Result<Value, ToolError> { panic!("{tool} called again") };
        prepare(&ws, 0, &mut again, &mut |_| {}).unwrap();
    }
}
